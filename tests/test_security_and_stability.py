import os
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from unittest import mock
from urllib import parse as urlparse
from urllib import request as urlrequest

from cryptography.fernet import Fernet


def _load_app_module(db_path, cred_key, upload_dir):
    os.environ["VPS_PANEL_DB"] = db_path
    os.environ["FLASK_SECRET"] = secrets.token_hex(32)
    os.environ["PANEL_CREDENTIAL_KEY"] = cred_key
    os.environ["VPS_PANEL_UPLOAD_DATA_DIR"] = upload_dir
    import app as panel_app

    panel_app.DB_PATH = db_path
    panel_app.UPLOAD_DATA_DIR = upload_dir
    os.makedirs(upload_dir, exist_ok=True)
    panel_app.CREDENTIAL_FERNET = panel_app._build_credential_fernet(cred_key)
    return panel_app


class SecurityAndStabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_panel.db")
        self.upload_dir = os.path.join(self.tmpdir.name, "uploaded_data")
        self.cred_key = Fernet.generate_key().decode("ascii")
        self.app_mod = _load_app_module(self.db_path, self.cred_key, self.upload_dir)
        self._init_pwd_patcher = mock.patch.object(self.app_mod, "_write_initial_admin_password", return_value=None)
        self._init_pwd_patcher.start()
        self.app_mod.SCP_ACCESS_TOKEN_CACHE.clear()
        with self.app_mod._LOGIN_ATTEMPTS_LOCK:
            self.app_mod._LOGIN_ATTEMPTS.clear()
        self.app_mod.init_db()

    def tearDown(self):
        self._init_pwd_patcher.stop()
        self.tmpdir.cleanup()

    def test_oidc_concurrent_refresh_only_calls_endpoint_once_and_reuses_cache(self):
        mod = self.app_mod
        with closing(sqlite3.connect(self.db_path)) as conn:
            cur = conn.execute(
                """
                INSERT INTO scp_accounts(name, username, password, refresh_token, created_at, updated_at)
                VALUES('concurrent-acc', 'u-conc', '', ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
                (mod.encrypt_credential("rt-v1"),),
            )
            acc_id = cur.lastrowid
            conn.commit()

        acc = mod.get_scp_account(acc_id)
        calls = []
        calls_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def fake_oidc_post(path, form_data, timeout_seconds=30):
            with calls_lock:
                calls.append(dict(form_data))
                call_num = len(calls)
            time.sleep(0.05)
            return {
                "access_token": f"access-tok-{call_num}",
                "refresh_token": f"rt-v{call_num + 1}",
                "expires_in": 300,
            }

        def worker():
            barrier.wait()
            return mod._scp_rest_refresh_access_token(acc)

        with mock.patch.object(mod, "_scp_oidc_post_form", side_effect=fake_oidc_post):
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: worker(), range(8)))

            # All 8 concurrent callers must get the same token with only 1 OIDC HTTP call.
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["refresh_token"], "rt-v1")
            self.assertEqual(set(results), {"access-tok-1"})

            # Subsequent call within TTL uses cache (no new HTTP call).
            self.assertEqual(mod._scp_rest_refresh_access_token(acc), "access-tok-1")
            self.assertEqual(len(calls), 1)

            # Force expiry and verify next refresh uses rotated token persisted in DB.
            mod.SCP_ACCESS_TOKEN_CACHE[f"id:{acc_id}"]["expires_at"] = time.time() - 10
            self.assertEqual(mod._scp_rest_refresh_access_token(acc), "access-tok-2")
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[1]["refresh_token"], "rt-v2")

        self.assertEqual(mod.get_scp_account(acc_id)["refresh_token"], "rt-v3")

    def test_vt_packaging_whitelist_symlink_escape_and_expiring_signed_urls(self):
        mod = self.app_mod
        allowed_root = os.path.join(self.tmpdir.name, "vt_allowed")
        outside_dir = os.path.join(self.tmpdir.name, "outside_secret")
        os.makedirs(allowed_root, exist_ok=True)
        os.makedirs(outside_dir, exist_ok=True)

        legit_file = os.path.join(allowed_root, "config.json")
        with open(legit_file, "w", encoding="utf-8") as f:
            f.write('{"ok": true}')

        secret_file = os.path.join(outside_dir, "secret.txt")
        with open(secret_file, "w", encoding="utf-8") as f:
            f.write("DO_NOT_LEAK")

        # Create symlinks inside allowed_root pointing outside
        os.symlink(secret_file, os.path.join(allowed_root, "escape_file.txt"))
        os.symlink(outside_dir, os.path.join(allowed_root, "escape_dir"))

        old_env = os.environ.get("PANEL_VT_ALLOWED_ROOTS")
        old_mod_roots = mod.PANEL_VT_ALLOWED_ROOTS
        try:
            os.environ["PANEL_VT_ALLOWED_ROOTS"] = allowed_root
            mod.PANEL_VT_ALLOWED_ROOTS = allowed_root

            # Outside directory must be rejected
            with self.assertRaises(ValueError):
                mod.package_local_vt_data_to_zip(outside_dir)

            # Allowed directory succeeds and excludes symlink escapes
            signed_url = mod.package_local_vt_data_to_zip(allowed_root)
            parsed = urlparse.urlsplit(signed_url)
            filename = os.path.basename(parsed.path)
            query = dict(urlparse.parse_qsl(parsed.query))
            self.assertIn("exp", query)
            self.assertIn("sig", query)

            zip_path = os.path.join(self.upload_dir, filename)
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = zf.namelist()
            self.assertTrue(any(name.endswith("config.json") for name in names))
            self.assertFalse(any("escape_file.txt" in name or "secret.txt" in name or "escape_dir" in name for name in names))

            # /files download checks: valid passes, legacy no-exp fails, expired fails, tampered fails
            client = mod.app.test_client()
            ok_resp = client.get(f"{parsed.path}?{parsed.query}")
            self.assertEqual(ok_resp.status_code, 200)
            ok_resp.close()

            legacy_resp = client.get(f"{parsed.path}?sig={query['sig']}")
            self.assertEqual(legacy_resp.status_code, 404)

            expired_ts = int(time.time()) - 10
            expired_sig = mod._uploaded_file_signature(filename, expired_ts)
            expired_resp = client.get(f"{parsed.path}?exp={expired_ts}&sig={expired_sig}")
            self.assertEqual(expired_resp.status_code, 403)

            tampered_resp = client.get(f"{parsed.path}?exp={int(query['exp']) + 100}&sig={query['sig']}")
            self.assertEqual(tampered_resp.status_code, 404)

            # Refresh helper produces a new valid link
            refreshed = mod._refresh_local_signed_file_url(f"http://127.0.0.1:5000/files/{filename}?exp={expired_ts}&sig={expired_sig}")
            ref_parsed = urlparse.urlsplit(refreshed)
            ref_resp = client.get(f"{ref_parsed.path}?{ref_parsed.query}")
            self.assertEqual(ref_resp.status_code, 200)
            ref_resp.close()
        finally:
            if old_env is None:
                os.environ.pop("PANEL_VT_ALLOWED_ROOTS", None)
            else:
                os.environ["PANEL_VT_ALLOWED_ROOTS"] = old_env
            mod.PANEL_VT_ALLOWED_ROOTS = old_mod_roots

    def test_login_brute_force_lockout_unlock_and_proxy_trust(self):
        mod = self.app_mod
        mod.update_panel_password("CorrectPass123!")
        client = mod.app.test_client()
        headers = {"Origin": "http://localhost"}

        old_trust = mod.PANEL_TRUST_PROXY
        old_max = mod.LOGIN_MAX_FAILURES
        old_base = mod.LOGIN_BASE_LOCK_SECONDS
        try:
            mod.PANEL_TRUST_PROXY = False
            mod.LOGIN_MAX_FAILURES = 5
            mod.LOGIN_BASE_LOCK_SECONDS = 900

            # 4 failed attempts -> 302 redirect back to login; spoofed XFF ignored when PANEL_TRUST_PROXY=False
            for i in range(4):
                resp = client.post(
                    "/login",
                    data={"password": "wrong"},
                    headers={**headers, "X-Forwarded-For": f"203.0.113.{i + 1}"},
                    environ_base={"REMOTE_ADDR": "198.51.100.7"},
                )
                self.assertEqual(resp.status_code, 302)

            # 5th failure triggers 429 lockout (15 min)
            resp = client.post(
                "/login",
                data={"password": "wrong"},
                headers={**headers, "X-Forwarded-For": "203.0.113.99"},
                environ_base={"REMOTE_ADDR": "198.51.100.7"},
            )
            self.assertEqual(resp.status_code, 429)
            self.assertEqual(int(resp.headers["Retry-After"]), 900)

            # Even correct password is blocked while locked
            resp = client.post(
                "/login",
                data={"password": "CorrectPass123!"},
                headers=headers,
                environ_base={"REMOTE_ADDR": "198.51.100.7"},
            )
            self.assertEqual(resp.status_code, 429)

            # Expire lock window -> second lockout round doubles duration to 1800s
            with mod._LOGIN_ATTEMPTS_LOCK:
                mod._LOGIN_ATTEMPTS["198.51.100.7"]["lock_until"] = time.time() - 1
            for _ in range(5):
                resp = client.post(
                    "/login",
                    data={"password": "wrong"},
                    headers=headers,
                    environ_base={"REMOTE_ADDR": "198.51.100.7"},
                )
            self.assertEqual(resp.status_code, 429)
            self.assertEqual(int(resp.headers["Retry-After"]), 1800)

            # Expire lock -> successful login clears failures and lock_level
            with mod._LOGIN_ATTEMPTS_LOCK:
                mod._LOGIN_ATTEMPTS["198.51.100.7"]["lock_until"] = time.time() - 1
            resp = client.post(
                "/login",
                data={"password": "CorrectPass123!"},
                headers=headers,
                environ_base={"REMOTE_ADDR": "198.51.100.7"},
            )
            self.assertEqual(resp.status_code, 302)
            with mod._LOGIN_ATTEMPTS_LOCK:
                self.assertNotIn("198.51.100.7", mod._LOGIN_ATTEMPTS)

            # When PANEL_TRUST_PROXY=True, X-Forwarded-For isolates distinct client IPs
            mod.PANEL_TRUST_PROXY = True
            for _ in range(5):
                client.post(
                    "/login",
                    data={"password": "wrong"},
                    headers={**headers, "X-Forwarded-For": "203.0.113.10"},
                    environ_base={"REMOTE_ADDR": "127.0.0.1"},
                )
            other_ip_resp = client.post(
                "/login",
                data={"password": "CorrectPass123!"},
                headers={**headers, "X-Forwarded-For": "203.0.113.11"},
                environ_base={"REMOTE_ADDR": "127.0.0.1"},
            )
            self.assertEqual(other_ip_resp.status_code, 302)
        finally:
            mod.PANEL_TRUST_PROXY = old_trust
            mod.LOGIN_MAX_FAILURES = old_max
            mod.LOGIN_BASE_LOCK_SECONDS = old_base

    def test_scheduled_reset_grace_window_and_deduplication(self):
        mod = self.app_mod
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT INTO servers(name, ip, ssh_port, ssh_user, ssh_password, reset_day, reset_hour, reset_minute, auto_reset)
                VALUES('grace-srv', '198.51.100.30', 22, 'root', ?, 15, 1, 0, 1)
                """,
                (mod.encrypt_credential("pw-grace"),),
            )
            conn.commit()

        triggered = []

        def fake_run_for_server(server_id, trigger_type="manual", batch_key=""):
            triggered.append((server_id, trigger_type, batch_key))
            return True, "queued", 1

        with mock.patch.object(mod, "run_for_server", side_effect=fake_run_for_server), mock.patch.object(
            mod, "maybe_send_batch_email", return_value=None
        ):
            # 1) Beyond grace window (01:06) -> must NOT trigger
            mod.check_scheduled_reset_jobs(datetime(2026, 4, 15, 1, 6, 0, tzinfo=mod.TIMEZONE))
            self.assertEqual(len(triggered), 0)

            # 2) Within grace window (01:03, after missed 01:00) -> catch-up trigger!
            mod.check_scheduled_reset_jobs(datetime(2026, 4, 15, 1, 3, 0, tzinfo=mod.TIMEZONE))
            self.assertEqual(len(triggered), 1)
            self.assertEqual(triggered[0][2], "2026-04-15 01:00")

            # 3) Still within grace window (01:04) -> must NOT duplicate-trigger
            mod.check_scheduled_reset_jobs(datetime(2026, 4, 15, 1, 4, 0, tzinfo=mod.TIMEZONE))
            self.assertEqual(len(triggered), 1)

            # 4) Next month on-time trigger (01:00) -> triggers once
            mod.check_scheduled_reset_jobs(datetime(2026, 5, 15, 1, 0, 0, tzinfo=mod.TIMEZONE))
            self.assertEqual(len(triggered), 2)
            self.assertEqual(triggered[1][2], "2026-05-15 01:00")

            # 5) If last_reset_at is already >= target_dt (even if trigger_key cleared), do NOT re-trigger
            with closing(sqlite3.connect(self.db_path)) as conn:
                conn.execute("UPDATE servers SET last_scheduled_trigger_key='', last_reset_at='2026-06-15 01:01:00' WHERE name='grace-srv'")
                conn.commit()
            mod.check_scheduled_reset_jobs(datetime(2026, 6, 15, 1, 2, 0, tzinfo=mod.TIMEZONE))
            self.assertEqual(len(triggered), 2)

    def test_fetch_server_network_metrics_fetches_31d_only_once(self):
        mod = self.app_mod
        with closing(sqlite3.connect(self.db_path)) as conn:
            cur = conn.execute(
                """
                INSERT INTO servers(name, ip, ssh_port, ssh_user, ssh_password, reset_day)
                VALUES('metrics-srv', '198.51.100.40', 22, 'root', ?, 10)
                """,
                (mod.encrypt_credential("pw-metrics"),),
            )
            srv_id = cur.lastrowid
            conn.commit()

        srv = mod.get_server(srv_id)
        requested_paths = []
        now_dt = datetime(2026, 4, 15, 12, 0, 0, tzinfo=mod.TIMEZONE)

        def fake_rest_request(account, method, path, **kwargs):
            requested_paths.append(path)
            return {
                "2026-04-15T03:00:00Z": {"eth0 OUT": 1000, "eth0 IN": 2000},
                "2026-04-15T03:10:00Z": {"eth0 OUT": 1000, "eth0 IN": 2000},
            }

        fake_account = {"id": 1, "name": "acc", "api_endpoint": "https://example.test/api/v1"}
        with mock.patch.object(mod, "ensure_scp_server_account_binding", return_value=(fake_account, "srv-123")), mock.patch.object(
            mod, "scp_rest_login", return_value=("https://example.test/api/v1", "tok")
        ), mock.patch.object(mod, "scp_rest_request", side_effect=fake_rest_request):
            windows, daily_rows, steps, samples = mod._fetch_server_network_metrics(srv, now_dt=now_dt)

        self.assertEqual(len(requested_paths), 5)
        self.assertEqual(sum(1 for p in requested_paths if "hours=744" in p), 1)
        self.assertIn("31d", windows)
        self.assertGreater(len(daily_rows), 0)
        self.assertEqual(samples["daily_31d"], samples["31d"])

    def test_waitress_wsgi_servers_smoke(self):
        mod = self.app_mod
        panel_srv = mod.create_panel_wsgi_server(host="127.0.0.1", port=0, threads=2)
        stock_srv = mod.create_public_stock_wsgi_server(host="127.0.0.1", port=0, threads=2)
        panel_port = panel_srv.effective_port
        stock_port = stock_srv.effective_port

        t1 = threading.Thread(target=panel_srv.run, daemon=True)
        t2 = threading.Thread(target=stock_srv.run, daemon=True)
        t1.start()
        t2.start()
        try:
            with urlrequest.urlopen(f"http://127.0.0.1:{panel_port}/login", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("登录", resp.read().decode("utf-8"))
            with urlrequest.urlopen(f"http://127.0.0.1:{stock_port}/inventory", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("现货", resp.read().decode("utf-8"))
        finally:
            panel_srv.close()
            stock_srv.close()

    def test_controlled_api_key_record_delete_requires_revoked_and_login(self):
        mod = self.app_mod
        with closing(sqlite3.connect(self.db_path)) as conn:
            cur = conn.execute(
                """
                INSERT INTO servers(name, ip, ssh_port, ssh_user, ssh_password, reset_day)
                VALUES('key-srv', '198.51.100.77', 22, 'root', ?, 10)
                """,
                (mod.encrypt_credential("pw-key-srv"),),
            )
            srv_id = cur.lastrowid
            conn.commit()

        # Unauthenticated DELETE is redirected to login
        anon = mod.app.test_client()
        unauth_resp = anon.delete("/api/controlled-api-keys/1/record")
        self.assertEqual(unauth_resp.status_code, 302)

        client = mod.app.test_client()
        with client.session_transaction() as sess:
            sess["logged_in"] = True
        headers = {"Origin": "http://localhost"}

        create_resp = client.post(
            "/api/controlled-api-keys",
            json={"name": "test-key", "server_ids": [srv_id]},
            headers=headers,
        )
        self.assertEqual(create_resp.status_code, 200)
        keys = client.get("/api/controlled-api-keys").get_json()["keys"]
        self.assertEqual(len(keys), 1)
        key_id = keys[0]["id"]

        # Deleting an ACTIVE key must be rejected (400) and record preserved
        del_active = client.delete(f"/api/controlled-api-keys/{key_id}/record", headers=headers)
        self.assertEqual(del_active.status_code, 400)
        self.assertEqual(len(client.get("/api/controlled-api-keys").get_json()["keys"]), 1)

        # Revoke first, then deleting the history record succeeds (200)
        rev_resp = client.delete(f"/api/controlled-api-keys/{key_id}", headers=headers)
        self.assertEqual(rev_resp.status_code, 200)

        del_revoked = client.delete(f"/api/controlled-api-keys/{key_id}/record", headers=headers)
        self.assertEqual(del_revoked.status_code, 200)
        self.assertEqual(len(client.get("/api/controlled-api-keys").get_json()["keys"]), 0)

        # Deleting non-existent record returns 404
        del_missing = client.delete(f"/api/controlled-api-keys/{key_id}/record", headers=headers)
        self.assertEqual(del_missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()
