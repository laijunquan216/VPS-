import importlib
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest import mock

from cryptography.fernet import Fernet


def _load_app_module(db_path, cred_key, flask_secret=None):
    os.environ["VPS_PANEL_DB"] = db_path
    os.environ["FLASK_SECRET"] = flask_secret or secrets.token_hex(32)
    os.environ["PANEL_CREDENTIAL_KEY"] = cred_key
    import app as panel_app

    panel_app.DB_PATH = db_path
    panel_app.CREDENTIAL_FERNET = panel_app._build_credential_fernet(cred_key)
    return panel_app


class CredentialEncryptionTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_panel.db")
        self.cred_key = Fernet.generate_key().decode("ascii")
        self.app_mod = _load_app_module(self.db_path, self.cred_key)
        self._init_pwd_patcher = mock.patch.object(self.app_mod, "_write_initial_admin_password", return_value=None)
        self._init_pwd_patcher.start()
        self.app_mod.init_db()

    def tearDown(self):
        self._init_pwd_patcher.stop()
        self.tmpdir.cleanup()

    def _raw_query_one(self, sql, params=()):
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(sql, params).fetchone()

    def _login_client(self):
        client = self.app_mod.app.test_client()
        with client.session_transaction() as sess:
            sess["logged_in"] = True
        return client

    def test_encrypt_decrypt_roundtrip_and_key_errors(self):
        mod = self.app_mod
        self.assertEqual(mod.encrypt_credential(""), "")
        self.assertEqual(mod.decrypt_credential(""), "")
        self.assertEqual(mod.decrypt_credential(None), "")

        secret_val = "S3cr3t!Pass#2026"
        cipher = mod.encrypt_credential(secret_val)
        self.assertTrue(mod.is_encrypted_credential(cipher))
        self.assertTrue(cipher.startswith(mod.CREDENTIAL_CIPHER_PREFIX))
        self.assertNotIn(secret_val, cipher)
        self.assertEqual(mod.decrypt_credential(cipher), secret_val)

        # Idempotent on already-encrypted value
        self.assertEqual(mod.encrypt_credential(cipher), cipher)

        # Legacy plaintext read compatibility
        self.assertEqual(mod.decrypt_credential("legacy-plain-value"), "legacy-plain-value")

        # Missing / invalid key raises explicit error
        with self.assertRaises(mod.CredentialEncryptionError):
            mod._build_credential_fernet("")
        with self.assertRaises(mod.CredentialEncryptionError):
            mod._build_credential_fernet("not-a-valid-fernet-key")

        # Wrong key fails decryption explicitly
        wrong_key = Fernet.generate_key().decode("ascii")
        old_fernet = mod.CREDENTIAL_FERNET
        try:
            mod.CREDENTIAL_FERNET = mod._build_credential_fernet(wrong_key)
            with self.assertRaises(mod.CredentialEncryptionError):
                mod.decrypt_credential(cipher)
        finally:
            mod.CREDENTIAL_FERNET = old_fernet

    def test_plaintext_db_migration_on_startup_and_wrong_key_protection(self):
        mod = self.app_mod
        # Seed legacy plaintext values directly into SQLite
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT INTO servers(name, ip, ssh_port, ssh_user, ssh_password, reset_day)
                VALUES('legacy-srv', '198.51.100.10', 22, 'root', 'plain-root-pw', 15)
                """
            )
            conn.execute("UPDATE global_config SET smtp_password='plain-smtp-pw', notify_email_enabled=1, smtp_host='smtp.example.com', smtp_from='a@example.com', notify_email_to='b@example.com' WHERE id=1")
            conn.execute(
                """
                INSERT INTO scp_accounts(name, username, password, refresh_token, created_at, updated_at)
                VALUES('acc1', 'u1', 'legacy-scp-pw', 'plain-refresh-tok', '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """
            )
            conn.commit()

        # Run startup init_db() migration
        mod.init_db()

        raw_srv = self._raw_query_one("SELECT ssh_password FROM servers WHERE name='legacy-srv'")
        raw_cfg = self._raw_query_one("SELECT smtp_password FROM global_config WHERE id=1")
        raw_acc = self._raw_query_one("SELECT password, refresh_token FROM scp_accounts WHERE name='acc1'")

        self.assertTrue(mod.is_encrypted_credential(raw_srv["ssh_password"]))
        self.assertNotIn("plain-root-pw", raw_srv["ssh_password"])
        self.assertTrue(mod.is_encrypted_credential(raw_cfg["smtp_password"]))
        self.assertNotIn("plain-smtp-pw", raw_cfg["smtp_password"])
        self.assertTrue(mod.is_encrypted_credential(raw_acc["password"]))
        self.assertTrue(mod.is_encrypted_credential(raw_acc["refresh_token"]))
        self.assertNotIn("plain-refresh-tok", raw_acc["refresh_token"])

        # Decrypted reads through app helpers
        srv = mod.list_servers()[0]
        self.assertEqual(srv["ssh_password"], "plain-root-pw")
        self.assertEqual(mod.get_server(srv["id"])["ssh_password"], "plain-root-pw")
        self.assertEqual(mod.list_detail_rows()[0]["ssh_password"], "plain-root-pw")
        self.assertEqual(mod.get_global_config()["smtp_password"], "plain-smtp-pw")
        self.assertEqual(mod.get_smtp_config()["password"], "plain-smtp-pw")
        acc = mod.list_scp_accounts()[0]
        self.assertEqual(acc["refresh_token"], "plain-refresh-tok")
        self.assertEqual(acc["password"], "legacy-scp-pw")

        # Wrong key on startup must raise and NOT corrupt/clear DB rows
        wrong_key = Fernet.generate_key().decode("ascii")
        old_fernet = mod.CREDENTIAL_FERNET
        try:
            mod.CREDENTIAL_FERNET = mod._build_credential_fernet(wrong_key)
            with self.assertRaises(mod.CredentialEncryptionError):
                mod.init_db()
        finally:
            mod.CREDENTIAL_FERNET = old_fernet

        # Original ciphertext intact and still decryptable with original key
        self.assertEqual(mod.get_server(srv["id"])["ssh_password"], "plain-root-pw")

    def test_backup_export_has_no_plaintext_and_roundtrip_restore_works(self):
        mod = self.app_mod
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT INTO servers(
                    name, ip, ssh_port, ssh_user, ssh_password, reset_day,
                    reserved_renter_name, reserved_renter_email,
                    traffic_sample_interval_minutes, traffic_throttled,
                    snapshot_auto_enabled, snapshot_keep_count, snapshot_schedule_cron
                )
                VALUES('srv-backup', '198.51.100.20', 22, 'root', ?, 10, 'bob', 'bob@example.com', 15, 1, 1, 5, '0 4 * * *')
                """,
                (mod.encrypt_credential("root-secret-999"),),
            )
            conn.execute(
                "UPDATE global_config SET smtp_password=?, auto_delivery_delay_minutes=45 WHERE id=1",
                (mod.encrypt_credential("smtp-secret-888"),),
            )
            conn.execute(
                """
                INSERT INTO scp_accounts(name, username, password, refresh_token, created_at, updated_at)
                VALUES('acc-b', 'user-b', '', ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
                (mod.encrypt_credential("oidc-refresh-777"),),
            )
            conn.commit()

        payload = mod.export_backup_payload()
        serialized = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("root-secret-999", serialized)
        self.assertNotIn("smtp-secret-888", serialized)
        self.assertNotIn("oidc-refresh-777", serialized)
        self.assertTrue(mod.is_encrypted_credential(payload["servers"][0]["ssh_password"]))
        self.assertTrue(mod.is_encrypted_credential(payload["global_config"]["smtp_password"]))
        self.assertTrue(mod.is_encrypted_credential(payload["scp_accounts"][0]["refresh_token"]))

        # Restore with wrong key must fail BEFORE wiping existing DB
        wrong_key = Fernet.generate_key().decode("ascii")
        old_fernet = mod.CREDENTIAL_FERNET
        try:
            mod.CREDENTIAL_FERNET = mod._build_credential_fernet(wrong_key)
            with self.assertRaises(mod.CredentialEncryptionError):
                mod.restore_backup_payload(payload)
        finally:
            mod.CREDENTIAL_FERNET = old_fernet
        self.assertEqual(len(mod.list_servers()), 1)

        # Wipe DB and restore with correct key
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("DELETE FROM servers")
            conn.execute("DELETE FROM scp_accounts")
            conn.commit()
        mod.restore_backup_payload(payload)

        restored_srv = mod.list_servers()[0]
        self.assertEqual(restored_srv["ssh_password"], "root-secret-999")
        self.assertEqual(restored_srv["reserved_renter_name"], "bob")
        self.assertEqual(restored_srv["traffic_sample_interval_minutes"], 15)
        self.assertEqual(restored_srv["traffic_throttled"], 1)
        self.assertEqual(restored_srv["snapshot_auto_enabled"], 1)
        self.assertEqual(restored_srv["snapshot_keep_count"], 5)
        self.assertEqual(mod.get_global_config()["smtp_password"], "smtp-secret-888")
        self.assertEqual(float(mod.get_global_config()["auto_delivery_delay_minutes"]), 45.0)
        self.assertEqual(mod.list_scp_accounts()[0]["refresh_token"], "oidc-refresh-777")

    def test_legacy_plaintext_backup_import_encrypts_credentials(self):
        mod = self.app_mod
        legacy_payload = {
            "meta": {"version": 2},
            "global_config": {
                "smtp_host": "smtp.legacy.test",
                "smtp_password": "old-plaintext-smtp-pass",
                "panel_password_hash": mod.generate_password_hash("testpass"),
            },
            "servers": [
                {
                    "id": 1,
                    "name": "old-srv",
                    "ip": "203.0.113.5",
                    "ssh_port": 22,
                    "ssh_user": "root",
                    "ssh_password": "old-plaintext-root-pass",
                    "reset_day": 5,
                }
            ],
            "scp_accounts": [
                {
                    "id": 1,
                    "name": "old-scp",
                    "username": "u-old",
                    "password": "old-scp-password",
                    "refresh_token": "old-plaintext-refresh-token",
                }
            ],
            "job_logs": [],
            "task_queue": [],
            "notification_batches": [],
            "notification_batch_items": [],
            "server_groups": [],
        }

        mod.restore_backup_payload(legacy_payload)

        raw_srv = self._raw_query_one("SELECT ssh_password FROM servers WHERE id=1")
        raw_cfg = self._raw_query_one("SELECT smtp_password FROM global_config WHERE id=1")
        raw_acc = self._raw_query_one("SELECT password, refresh_token FROM scp_accounts WHERE id=1")

        self.assertTrue(mod.is_encrypted_credential(raw_srv["ssh_password"]))
        self.assertTrue(mod.is_encrypted_credential(raw_cfg["smtp_password"]))
        self.assertTrue(mod.is_encrypted_credential(raw_acc["password"]))
        self.assertTrue(mod.is_encrypted_credential(raw_acc["refresh_token"]))

        self.assertEqual(mod.get_server(1)["ssh_password"], "old-plaintext-root-pass")
        self.assertEqual(mod.get_global_config()["smtp_password"], "old-plaintext-smtp-pass")
        self.assertEqual(mod.get_scp_account(1)["refresh_token"], "old-plaintext-refresh-token")
        self.assertEqual(mod.get_scp_account(1)["password"], "old-scp-password")

    def test_settings_form_does_not_prefill_passwords_and_details_shows_plaintext_root(self):
        mod = self.app_mod
        client = self._login_client()
        headers = {"Origin": "http://localhost"}

        # Save global SMTP password
        resp = client.post(
            "/global-tasks",
            data={
                "smtp_host": "smtp.example.com",
                "smtp_port": "587",
                "smtp_user": "mailer",
                "smtp_password": "TopSecretSmtpPassword123",
                "smtp_from": "mailer@example.com",
                "notify_email_to": "admin@example.com",
                "traffic_sample_interval_minutes": "60",
            },
            headers=headers,
        )
        self.assertEqual(resp.status_code, 302)

        # Add server with root password
        resp = client.post(
            "/servers",
            data={
                "name": "de-node-1",
                "ip": "198.51.100.55",
                "ssh_port": "22",
                "ssh_user": "root",
                "ssh_password": "RootClearPassword456",
                "reset_day": "12",
                "reset_hour": "1",
                "reset_minute": "0",
                "max_retries": "2",
                "retry_backoff_seconds": "60,180",
                "reinstall_mode": "ssh",
            },
            headers=headers,
        )
        self.assertEqual(resp.status_code, 302)
        srv_id = mod.list_servers()[0]["id"]

        # GET /settings must NOT contain plaintext smtp_password or ssh_password
        settings_resp = client.get("/settings")
        self.assertEqual(settings_resp.status_code, 200)
        settings_html = settings_resp.get_data(as_text=True)
        self.assertNotIn("TopSecretSmtpPassword123", settings_html)
        self.assertNotIn("RootClearPassword456", settings_html)

        # GET /details MUST continue to show plaintext root password
        details_resp = client.get("/details")
        self.assertEqual(details_resp.status_code, 200)
        details_html = details_resp.get_data(as_text=True)
        self.assertIn("RootClearPassword456", details_html)

        # Submitting empty smtp_password keeps existing password
        client.post(
            "/global-tasks",
            data={
                "smtp_host": "smtp.example.com",
                "smtp_port": "587",
                "smtp_user": "mailer",
                "smtp_password": "",
                "smtp_from": "mailer@example.com",
                "notify_email_to": "admin@example.com",
                "traffic_sample_interval_minutes": "60",
            },
            headers=headers,
        )
        self.assertEqual(mod.get_global_config()["smtp_password"], "TopSecretSmtpPassword123")

        # Submitting empty ssh_password keeps existing password
        client.post(
            f"/servers/{srv_id}/update",
            data={
                "name": "de-node-1-renamed",
                "ip": "198.51.100.55",
                "ssh_port": "22",
                "ssh_user": "root",
                "ssh_password": "",
                "reset_day": "12",
                "reset_hour": "1",
                "reset_minute": "0",
                "sort_order": "1",
                "max_retries": "2",
                "retry_backoff_seconds": "60,180",
                "reinstall_mode": "ssh",
            },
            headers=headers,
        )
        self.assertEqual(mod.get_server(srv_id)["name"], "de-node-1-renamed")
        self.assertEqual(mod.get_server(srv_id)["ssh_password"], "RootClearPassword456")

        # Submitting a new ssh_password updates and encrypts it
        client.post(
            f"/servers/{srv_id}/update",
            data={
                "name": "de-node-1-renamed",
                "ip": "198.51.100.55",
                "ssh_port": "22",
                "ssh_user": "root",
                "ssh_password": "NewRootPassword789",
                "reset_day": "12",
                "reset_hour": "1",
                "reset_minute": "0",
                "sort_order": "1",
                "max_retries": "2",
                "retry_backoff_seconds": "60,180",
                "reinstall_mode": "ssh",
            },
            headers=headers,
        )
        self.assertEqual(mod.get_server(srv_id)["ssh_password"], "NewRootPassword789")
        raw_srv = self._raw_query_one("SELECT ssh_password FROM servers WHERE id=?", (srv_id,))
        self.assertTrue(mod.is_encrypted_credential(raw_srv["ssh_password"]))

    def test_oidc_refresh_token_rotation_persists_encrypted(self):
        mod = self.app_mod
        with closing(sqlite3.connect(self.db_path)) as conn:
            cur = conn.execute(
                """
                INSERT INTO scp_accounts(name, username, password, refresh_token, created_at, updated_at)
                VALUES('acc-rot', 'u-rot', '', ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
                (mod.encrypt_credential("initial-rt"),),
            )
            acc_id = cur.lastrowid
            conn.commit()

        acc = mod.get_scp_account(acc_id)
        with mock.patch.object(
            mod,
            "_scp_oidc_post_form",
            return_value={"access_token": "acc-tok-1", "refresh_token": "rotated-rt-2"},
        ) as mocked_post:
            token = mod._scp_rest_refresh_access_token(acc)
            self.assertEqual(token, "acc-tok-1")
            sent_form = mocked_post.call_args[0][1]
            self.assertEqual(sent_form["refresh_token"], "initial-rt")

        raw_acc = self._raw_query_one("SELECT refresh_token FROM scp_accounts WHERE id=?", (acc_id,))
        self.assertTrue(mod.is_encrypted_credential(raw_acc["refresh_token"]))
        self.assertNotIn("rotated-rt-2", raw_acc["refresh_token"])
        self.assertEqual(mod.get_scp_account(acc_id)["refresh_token"], "rotated-rt-2")


if __name__ == "__main__":
    unittest.main()
