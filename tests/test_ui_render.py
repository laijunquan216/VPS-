import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest import mock

from cryptography.fernet import Fernet


def _load_app_module(db_path, cred_key):
    os.environ["VPS_PANEL_DB"] = db_path
    os.environ["FLASK_SECRET"] = secrets.token_hex(32)
    os.environ["PANEL_CREDENTIAL_KEY"] = cred_key
    import app as panel_app

    panel_app.DB_PATH = db_path
    panel_app.CREDENTIAL_FERNET = panel_app._build_credential_fernet(cred_key)
    return panel_app


class UIRenderSmokeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "ui_panel.db")
        self.cred_key = Fernet.generate_key().decode("ascii")
        self.app_mod = _load_app_module(self.db_path, self.cred_key)
        self._init_pwd_patcher = mock.patch.object(self.app_mod, "_write_initial_admin_password", return_value=None)
        self._init_pwd_patcher.start()
        self.app_mod.init_db()

        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute(
                """
                INSERT INTO servers(name, ip, ssh_port, ssh_user, ssh_password, reset_day, renter_name, renter_email)
                VALUES('UI-Node-1', '198.51.100.88', 22, 'root', ?, 15, 'Alice', 'alice@example.com')
                """,
                (self.app_mod.encrypt_credential("VisibleRootPass#1"),),
            )
            conn.execute(
                "UPDATE global_config SET smtp_password=?, smtp_host='smtp.example.com' WHERE id=1",
                (self.app_mod.encrypt_credential("HiddenSmtpPass#2"),),
            )
            conn.commit()

    def tearDown(self):
        self._init_pwd_patcher.stop()
        self.tmpdir.cleanup()

    def _logged_in_client(self):
        client = self.app_mod.app.test_client()
        with client.session_transaction() as sess:
            sess["logged_in"] = True
        return client

    def test_all_panel_and_public_pages_render_200_with_key_bindings(self):
        mod = self.app_mod
        anon_client = mod.app.test_client()
        login_resp = anon_client.get("/login")
        self.assertEqual(login_resp.status_code, 200)
        login_html = login_resp.get_data(as_text=True)
        self.assertIn('name="password"', login_html)
        self.assertIn('action="/login"', login_html)

        client = self._logged_in_client()

        # /details: plaintext root password visible, mobile nav chips, & copySummary binding intact
        r = client.get("/details")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("UI-Node-1", html)
        self.assertIn("VisibleRootPass#1", html)
        self.assertIn("copySummary(", html)
        self.assertIn("startEditRenter(", html)
        self.assertIn("details-mobile-nav", html)

        # /settings: passwords NOT prefilled, key forms intact
        r = client.get("/settings")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertNotIn("VisibleRootPass#1", html)
        self.assertNotIn("HiddenSmtpPass#2", html)
        self.assertIn('id="global-task-form"', html)
        self.assertIn('id="scp-device-form"', html)
        self.assertIn('name="smtp_password"', html)
        self.assertIn('name="ssh_password"', html)

        # /throttle-keys: Tools dropdown active & delete record JS present
        r = client.get("/throttle-keys")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn('id="create-key-form"', html)
        self.assertIn('id="key-history-table"', html)
        self.assertIn("nav-dropdown active", html)
        self.assertIn("/record", html)

        # /rentals & /rentals?section=settings
        r = client.get("/rentals")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn('id="sortByRefreshBtn"', html)
        self.assertIn("openReserveDialog(", html)

        r = client.get("/rentals?section=settings")
        self.assertEqual(r.status_code, 200)
        self.assertIn('name="renew_notice_days"', r.get_data(as_text=True))

        # /traffic
        r = client.get("/traffic")
        self.assertEqual(r.status_code, 200)
        self.assertIn("UI-Node-1", r.get_data(as_text=True))

        # /management
        r = client.get("/management")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn('name="backup_file"', html)
        self.assertIn('name="current_password"', html)

        # /snapshots
        r = client.get("/snapshots")
        self.assertEqual(r.status_code, 200)
        self.assertIn('name="server_id"', r.get_data(as_text=True))

        # Public inventory app (/ and /inventory)
        pub_client = mod.public_app.test_client()
        for path in ("/", "/inventory"):
            r = pub_client.get(path)
            self.assertEqual(r.status_code, 200)
            html = r.get_data(as_text=True)
            self.assertIn("现货服务器", html)
            self.assertIn("可预订服务器", html)


if __name__ == "__main__":
    unittest.main()
