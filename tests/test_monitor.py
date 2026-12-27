import json
import os
import re
from contextlib import ExitStack
from pathlib import Path
from queue import Queue
import secrets
import tempfile
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
import monitor_deploy
import monitor_remote
from monitor_tasks import valid_url


OUTPUT = """安装完成
IP address: 192.0.2.7
🌐 Vertex
管理地址: http://192.0.2.7:54696
用户名: admin
密码: Vertex-Pass73
--------
🧩 qBittorrent
管理地址: http://192.0.2.7:48812
--------
📁 FileBrowser
管理地址: http://192.0.2.7:35074
--------"""


class PanelTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.dict(os.environ, FLASK_SECRET=secrets.token_hex(32),
                                    PANEL_CREDENTIAL_KEY=Fernet.generate_key().decode()))
        import app
        self.app = app
        stack.enter_context(patch.object(app, "DB_PATH", tmp + "/test.db"))
        stack.enter_context(patch.object(app, "TASK_QUEUE", Queue()))
        stack.enter_context(patch.object(app, "_write_initial_admin_password"))
        app.init_db()
        app.init_db()
        self.m = app.monitor
        stack.enter_context(patch.object(self.m, 'queue', Queue()))
        with self.m.db() as db:
            db.execute("""INSERT INTO servers(name,ip,ssh_port,ssh_user,ssh_password,reset_day,renter_email)
                          VALUES('test','192.0.2.7',22,'root',?,24,'test@example.com')""",
                       (app.encrypt_credential("root-secret"),))
            db.execute("UPDATE monitor_settings SET url='https://panel.test',retries=0")
        self.row = app.get_server(1)
        self.base = app.extract_summary(self.row, OUTPUT)
        self.log = app.save_log(1, "success", self.base, OUTPUT)
        self.c = app.app.test_client()
        self.headers = {"Origin": "http://localhost"}
        with self.c.session_transaction() as session:
            session["logged_in"] = True
        self.transport = stack.enter_context(patch.object(monitor_deploy, "execute", side_effect=self.remote))
        self.tokens = []

    def remote(self, row, payload, pin, progress):
        progress("health")
        if "key" in payload:
            self.tokens.append(payload["key"])
            header = {"Authorization": "Bearer " + payload["key"]}
            resp = self.c.get("/api/v1/instances", headers=header)
            self.assertEqual([x["id"] for x in resp.json["instances"]], [1])
            self.assertEqual(self.c.get("/api/v1/pt-configs", headers=header).status_code, 403)
            self.assertEqual(self.c.get("/api/v1/instances/2/throttle", headers=header).status_code, 403)
        return dict(bound=True, port=34567, qb=True, fresh=True, client=True, vertex=True,
                    password_ok=payload["password"] == "Vertex-Pass73", fingerprint="a", version="v1",
                    monitor_only=True)

    def job(self, action):
        job = self.m.submit(1, action)
        self.assertEqual(self.m.queue.get_nowait(), job)
        self.assertTrue(self.app.TASK_QUEUE.empty())
        self.m.process(job)
        return self.c.get("/servers/1/monitor").json

    def test_provision_rotate_and_summary(self):
        data = self.job("deploy")
        self.assertEqual(data["job"]["status"], "success")
        payload = self.transport.call_args.args[1]
        self.assertEqual(payload["password"], "Vertex-Pass73")
        self.assertEqual(payload["pt"]["qb"]["port"], 48812)
        self.assertTrue(data["summary"].startswith(self.base))
        self.assertEqual(data["summary"], self.base + "\n📊 Netcup 限速面板\n管理地址: http://192.0.2.7:34567\n--------")
        self.assertEqual(data["summary"].count("Vertex-Pass73"), 1)
        self.assertNotIn(payload["key"], json.dumps(data))
        self.assertEqual(self.job("inject")["summary"].count("📊 Netcup"), 1)
        self.assertIn(data["summary"], self.c.get("/details").text)
        with self.m.db() as db:
            keys = db.execute("SELECT * FROM controlled_api_keys ORDER BY id").fetchall()
            self.assertTrue(keys[0]["revoked_at"])
            self.assertIsNone(keys[1]["revoked_at"])
            self.assertNotIn("Vertex-Pass73", str(dict(db.execute("SELECT * FROM monitor_deployments").fetchone())))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM job_logs").fetchone()[0], 1)
        self.assertIsNone(self.app.get_server(1)["last_reset_at"])
        self.assertEqual(self.job("uninstall")["summary"], self.base)

    def test_failed_rotation_retains_old(self):
        old = self.job("deploy")
        self.transport.side_effect = monitor_deploy.DeployError("master")
        failure = self.job("inject")
        self.assertEqual(failure["job"]["status"], "failed")
        self.assertEqual(old["summary"], failure["summary"])
        with self.m.db() as db:
            keys = db.execute("SELECT * FROM controlled_api_keys ORDER BY id").fetchall()
            self.assertIsNone(keys[0]["revoked_at"])
            self.assertTrue(keys[1]["revoked_at"])

    def test_only_current_pt_and_safe_defaults(self):
        self.m.after_pt(1, self.log, OUTPUT)
        self.assertTrue(self.m.queue.empty())
        self.assertTrue(self.app.TASK_QUEUE.empty())
        self.app.save_log(1, "success", "no pt", "no pt")
        self.assertEqual(self.job("deploy")["job"]["status"], "failed")
        self.transport.assert_not_called()
        for u in ["http://example.org", "https://u:p@example.org", "https://example.org?x"]:
            with self.assertRaises(ValueError):
                valid_url(u)

    def test_auto_and_delivery(self):
        self.c.post("/monitor/settings", data=dict(url="https://panel.test", auto="on", retries=1),
                    headers=self.headers)
        self.m.after_pt(1, self.log, OUTPUT)
        job = self.m.queue.get_nowait()
        self.m.process(job)
        self.assertEqual(self.m.summary(self.row, self.base, delivery=True), self.base)
        with self.m.db() as db:
            db.execute("UPDATE monitor_settings SET delivery=1")
        with patch.object(self.app, "send_email_to_recipient", return_value=True) as send:
            self.c.post("/servers/1/send-delivery-email", headers=self.headers)
            self.assertIn("📊 Netcup", send.call_args.args[1])
            self.assertNotIn(self.tokens[0], send.call_args.args[1])
            with self.m.db() as db:
                db.execute("UPDATE servers SET pending_delivery_done=0,pending_delivery_at='2001-01-01 00:00:00'")
            self.app.run_scheduled_auto_delivery()
            self.assertEqual(send.call_count, 2)
            for sent in send.call_args_list:
                self.assertEqual(sent.args[1].count("Vertex-Pass73"), 1)
                self.assertTrue(sent.args[1].endswith("管理地址: http://192.0.2.7:34567\n--------"))
            self.assertIn("📊 Netcup", send.call_args.args[1])
        with self.m.db() as db:
            self.m.reset(db, 1)
        self.assertEqual(self.m.summary(self.row, self.base), self.base)

    def test_https_proxy_login_save_and_reload(self):
        client = self.app.app.test_client()
        headers = {"Origin": "https://panel.example.test", "Sec-Fetch-Site": "same-origin"}
        login = client.get("/login")
        token = re.search(r'name="_csrf" value="([^"]+)"', login.text)[1]
        with patch.object(self.app, "verify_panel_password", return_value=True):
            result = client.post("/login", headers=headers, data={"_csrf": token, "password": "test"})
        self.assertEqual(result.status_code, 302)
        page = client.get("/settings")
        self.assertTrue(page.cache_control.no_store)
        new_token = re.search(r'name="csrf-token" content="([^"]+)"', page.text)[1]
        self.assertNotEqual(new_token, token)
        form = page.text.split('action="/monitor/settings"', 1)[1].split('</form>', 1)[0]
        self.assertIn(f'name="_csrf" value="{new_token}"', form)
        data = dict(url=headers["Origin"], auto="on", delivery="on", retries="2", port="")
        rejected = client.post("/monitor/settings", headers={**headers, "Accept": "text/html"},
                               data=dict(data, _csrf=token))
        self.assertEqual(rejected.status_code, 403)
        self.assertIn("操作未执行", rejected.text)
        self.assertEqual(self.m.settings()["url"], "https://panel.test")
        saved = client.post("/monitor/settings", headers=headers, data=dict(data, _csrf=new_token))
        self.assertEqual(saved.status_code, 302)
        self.assertIn("限速面板设置已保存", client.get("/settings").text)
        page = client.get("/settings").text
        self.assertIn('value="https://panel.example.test"', page)
        self.assertIn('name="auto" checked', page)
        self.assertIn('name="delivery" checked', page)
        self.assertEqual(self.m.settings()["retries"], 2)

    def test_https_proxy_key_lifecycle_and_monitor(self):
        keys = "/api/controlled-api-keys"
        token = re.search(r'name="csrf-token" content="([^"]+)"', self.c.get("/throttle-keys").text)[1]
        headers = {"Origin": "https://panel.example.test", "X-CSRF-Token": token}
        create = self.c.post(keys, json={"server_ids": [1]}, headers=headers)
        self.assertTrue(create.json["ok"])
        path = keys + "/" + str(self.c.get(keys).json["keys"][0]["id"])
        self.assertEqual(self.c.delete(path + "/record", headers=headers).status_code, 400)
        self.assertTrue(self.c.delete(path, headers=headers).json["ok"])
        self.assertTrue(self.c.get(keys).json["keys"][0]["revoked_at"])
        self.assertTrue(self.c.delete(path + "/record", headers=headers).json["ok"])
        self.assertEqual(self.c.get(keys).json["keys"], [])
        check = self.c.post("/servers/1/monitor", headers=headers, json={"action": "check"})
        self.assertEqual(check.status_code, 202)

    def test_proxy_rejects_untrusted_and_mismatched_requests(self):
        token = re.search(r'name="csrf-token" content="([^"]+)"', self.c.get("/details").text)[1]
        other = self.app.app.test_client()
        with other.session_transaction() as session:
            session["logged_in"] = True
        other.get("/details")
        for client, headers in [
            (self.c, {"Origin": "https://panel.example.test", "Sec-Fetch-Site": "same-origin"}),
            (self.c, {"Origin": "https://localhost", "X-Forwarded-Proto": "https"}),
            (self.c, {"Origin": "http://localhost", "X-CSRF-Token": "wrong"}),
            (self.c, {"Origin": "null", "X-CSRF-Token": token}),
            (self.c, {"Sec-Fetch-Site": "cross-site", "X-CSRF-Token": token}),
            (self.c, {"Sec-Fetch-Site": "same-site", "X-CSRF-Token": token}),
            (other, {"X-CSRF-Token": token}),
        ]:
            result = client.post("/api/controlled-api-keys", headers=headers, json={"server_ids": [1]})
            self.assertEqual(result.status_code, 403)
            self.assertEqual(result.json["error"], "csrf_origin_check_failed")
        self.assertEqual(self.c.get("/api/controlled-api-keys").json["keys"], [])

    def test_install_sampling_is_scoped_and_reversible(self):
        with self.m.db() as db:
            db.execute("UPDATE global_config SET traffic_sample_interval_minutes=240")
            db.execute("""INSERT INTO servers(name,ip,ssh_port,ssh_user,ssh_password,reset_day)
                          VALUES('other','192.0.2.8',22,'root','',24)""")
        self.job("deploy")
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 10)
        self.assertEqual(self.app.get_server(2)["traffic_sample_interval_minutes"], 0)
        self.assertEqual(self.app.get_global_config()["traffic_sample_interval_minutes"], 240)
        with self.m.db() as db:
            db.execute("UPDATE servers SET last_traffic_sample_attempt_at='2026-01-01 01:00:00'")
        with patch.object(self.app, "refresh_server_traffic_via_scp") as refresh:
            self.app.refresh_all_traffic_data_via_scp(self.app.datetime(2026, 1, 1, 1, 9))
            refresh.assert_not_called()
            self.app.refresh_all_traffic_data_via_scp(self.app.datetime(2026, 1, 1, 1, 10))
            self.assertEqual([call.args[0]["id"] for call in refresh.call_args_list], [1])
        self.job("check")
        self.job("uninstall")
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 0)

    def test_sampling_migration_and_override(self):
        self.job("install")
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 10)
        with self.m.db() as db:
            db.execute("UPDATE monitor_deployments SET previous_interval=NULL")
            db.execute("UPDATE servers SET traffic_sample_interval_minutes=50")
        self.app.init_db()
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 10)
        self.job("uninstall")
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 50)
        self.job("deploy")
        with self.m.db() as db:
            db.execute("UPDATE servers SET traffic_sample_interval_minutes=15")
        self.app.init_db()
        self.job("update")
        self.job("uninstall")
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 15)
        self.transport.side_effect = monitor_deploy.DeployError("ssh")
        self.assertEqual(self.job("deploy")["job"]["status"], "failed")
        self.assertEqual(self.app.get_server(1)["traffic_sample_interval_minutes"], 15)

    def test_custom_delivery_preview_copy_mail_and_backup(self):
        import delivery_template as dt
        with self.m.db() as db:
            db.execute("UPDATE servers SET rental_rollover_key=?", (self.app._server_rental_cycle_key(self.row),))
        def save(text, action="save"):
            return self.c.post("/delivery-template", data=dict(template=text, action=action), headers=self.headers)
        self.assertEqual(dt.format_delivery(dt.DEFAULT, self.row, self.base, 0), self.base)
        template = dt.DEFAULT.replace("需要续租请提前下单", "请提前续租").replace("（名称）", "")
        preview = save(template, "preview").json
        self.assertNotIn("Vertex-Pass73", preview["preview"])
        self.assertFalse(self.m.settings()["delivery_template"])
        self.assertTrue(save(template).json["saved"])
        self.assertEqual(save("{{invalid}}").status_code, 400)
        self.assertEqual(save("[[broken").status_code, 400)
        without = self.base.replace("需要续租请提前下单", "请提前续租").replace("（名称）", "")
        self.assertEqual(self.m.summary(self.row, self.base), without)
        full = self.job("deploy")["summary"]
        self.assertEqual(full, self.m.append_address(without, self.row["ip"], 34567))
        self.assertIn(full, self.c.get("/details").text)
        self.assertEqual(self.m.summary(self.row, "原任务异常"), self.m.append_address("原任务异常", self.row["ip"], 34567))
        with patch.object(self.app, "send_email_to_recipient", return_value=True) as send:
            self.c.post("/servers/1/send-delivery-email", headers=self.headers)
            self.assertEqual(send.call_args.args[1], without)
            with self.m.db() as db:
                db.execute("UPDATE monitor_settings SET delivery=1")
                db.execute("UPDATE servers SET pending_delivery_done=0,pending_delivery_at='2001-01-01 00:00:00'")
                self.assertEqual(db.execute("SELECT summary FROM job_logs").fetchone()[0], self.base)
            self.app.run_scheduled_auto_delivery()
            self.assertEqual(send.call_args.args[1], full)
        backup = self.app.export_backup_payload()
        self.app.restore_backup_payload(backup)
        self.assertEqual(self.m.summary(self.row, self.base), full)
        self.assertTrue(save(dt.DEFAULT).json["saved"])
        self.assertEqual(self.m.settings()["delivery_template"], "")

    def test_mutation_guards_and_recovery(self):
        path = "/servers/1/monitor"
        post = lambda: self.c.post(path, headers=self.headers, json={"action": "deploy"})
        self.assertEqual(self.c.post(path).status_code, 403)
        self.assertEqual(self.c.post(path, headers=self.headers, json={"action": "uninstall"}).status_code, 400)
        self.assertEqual(post().status_code, 202)
        self.assertEqual(post().status_code, 400)
        self.assertFalse(self.app.run_for_server(1)[0])
        task = self.m.queue.get_nowait()
        self.m.recover()
        self.assertEqual(self.m.queue.get_nowait(), task)
        self.m.process(task)
        self.assertFalse(self.m.busy(1))
        self.assertTrue(self.app.run_for_server(1)[0])
        self.assertEqual(post().status_code, 400)


    def test_worker_pt_then_monitor_no_reset_retry(self):
        class Once(Queue):
            def get(self):
                if self.empty():
                    raise StopIteration
                return super().get()

        def pt(row, log_id, **kwargs):
            self.app.update_log(log_id, "success", self.base, OUTPUT)

        with self.m.db() as db:
            db.execute("UPDATE monitor_settings SET auto=1")
        with patch.object(self.app, "TASK_QUEUE", Once()), patch.object(self.app, "run_remote", side_effect=pt) as reset:
            self.transport.side_effect = monitor_deploy.DeployError("master")
            self.assertTrue(self.app.run_for_server(1)[0])
            with self.assertRaises(StopIteration):
                self.app.task_worker_loop()
            self.assertEqual(reset.call_count, 1)
            self.transport.assert_not_called()
            self.m.process(self.m.queue.get_nowait())
            self.transport.assert_called_once()
            with self.m.db() as db:
                self.assertEqual(db.execute("SELECT status FROM monitor_tasks").fetchone()[0], "failed")
                self.assertEqual(db.execute("SELECT status FROM task_queue").fetchone()[0], "success")
            self.assertTrue(self.app.run_for_server(1, "binreinstall:debian-12")[0])
            with self.assertRaises(StopIteration):
                self.app.task_worker_loop()
            self.assertEqual(reset.call_count, 2)
            self.transport.assert_called_once()

    def test_backup_round_trip(self):
        data = self.job("deploy")
        backup = self.app.export_backup_payload()
        self.assertNotIn("Vertex-Pass73", json.dumps(backup["monitor"]))
        self.app.restore_backup_payload(backup)
        self.assertEqual(self.m.summary(self.row, self.base), data["summary"])

    def test_retry_redacts_password_and_keys(self):
        with self.m.db() as db:
            db.execute("UPDATE monitor_settings SET retries=2")
        self.transport.side_effect = monitor_deploy.DeployError("ssh")
        with patch("monitor_tasks.threading.Timer") as timer:
            first = self.job("deploy")
            self.assertEqual(first["job"]["status"], "retrying")
            timer.return_value.start.assert_called_once()
            self.assertNotIn("Vertex-Pass73", json.dumps(first["job"]))
            self.transport.side_effect = self.remote
            self.m.process(first["job"]["id"])
            with self.m.db() as db:
                self.assertEqual(db.execute("SELECT attempt,status FROM monitor_tasks").fetchone()[:], (2, "success"))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM controlled_api_keys WHERE revoked_at IS NULL").fetchone()[0], 1)


    def run_reset_once(self):
        q = self.app.TASK_QUEUE
        with patch.object(q, "get", side_effect=[q.get_nowait(), StopIteration]):
            with self.assertRaises(StopIteration):
                self.app.task_worker_loop()

    def test_failed_ssh_before_reset_keeps_key_and_binding(self):
        self.job("deploy")
        with self.m.db() as db:
            db.execute("UPDATE global_config SET reset_command='bash InstallNET.sh -pwd dummy'")
        with patch.object(self.app, "connect_ssh", side_effect=RuntimeError("preflight failed")), \
                patch.object(self.app, "send_result_email"):
            self.assertTrue(self.app.run_for_server(1)[0])
            self.run_reset_once()
        self.assertIn("📊 Netcup", self.m.summary(self.row, self.base))
        self.assertEqual(self.c.get("/api/v1/instances", headers={
            "Authorization": "Bearer " + self.tokens[0]}).status_code, 200)

    def test_api_failed_then_submitted_only_revokes_auto_key(self):
        self.job("deploy")
        manual = self.c.post("/api/controlled-api-keys", json={"server_ids": [1]}, headers=self.headers).json
        with patch.object(self.app, "scp_reinstall_system", side_effect=RuntimeError("no image")):
            self.app.run_remote(self.row, self.log, force_api_reinstall=True, notify_on_failure=False)
        self.assertIn("📊 Netcup", self.m.summary(self.row, self.base))
        with patch.object(self.app, "scp_reinstall_system"), patch.object(self.app.time, "sleep"), \
                patch.object(self.app, "wait_for_ssh_reconnect", side_effect=RuntimeError("not ready")):
            self.app.run_remote(self.row, self.log, force_api_reinstall=True, notify_on_failure=False)
        self.assertEqual(self.m.summary(self.row, self.base), self.base)
        for token, status in ((self.tokens[0], 401), (manual["token"], 200)):
            self.assertEqual(self.c.get("/api/v1/instances", headers={"Authorization": "Bearer " + token}).status_code, status)

    def test_renewal_during_monitor_wait_cancels_scheduled_reset(self):
        job = self.m.submit(1, "deploy")
        with self.m.db() as db:
            db.execute("UPDATE monitor_tasks SET status='running' WHERE id=?", (job,))
        self.assertTrue(self.app.run_for_server(1, "scheduled")[0])
        with patch.object(self.app, "run_remote") as reset, patch.object(self.app.time, "sleep"):
            self.run_reset_once()
            self.assertEqual(self.app.TASK_QUEUE.qsize(), 1)
            self.c.post("/servers/1/toggle-renew", headers=self.headers)
            self.run_reset_once()
            reset.assert_not_called()
        self.assertEqual(self.app.get_server(1)["is_renewed"], 1)

    def test_other_server_reset_independent_of_monitor_worker(self):
        job = self.m.submit(1, "deploy")
        with self.m.db() as db:
            db.execute("UPDATE monitor_tasks SET status='running' WHERE id=?", (job,))
            db.execute("""INSERT INTO servers(name,ip,ssh_port,ssh_user,ssh_password,reset_day)
                          VALUES('second','192.0.2.8',22,'root',?,24)""", (self.app.encrypt_credential("fake"),))
        self.assertTrue(self.app.run_for_server(2, "scheduled")[0])
        def done(row, log_id, **kwargs):
            self.app.update_log(log_id, "success", "second", "ok")
        with patch.object(self.app, "run_remote", side_effect=done) as reset:
            self.run_reset_once()
            self.assertEqual(reset.call_args.args[0]["id"], 2)
        self.assertTrue(self.m.busy(1))

    def test_monitor_fault_does_not_interfere_with_copy_or_mail(self):
        self.job("deploy")
        with self.m.db() as db:
            db.execute("UPDATE servers SET is_rented=1,renter_name='Alice',rental_rollover_key=?",
                       (self.app._server_rental_cycle_key(self.row),))
            db.execute("UPDATE monitor_deployments SET password='enc:fernet:v1:broken'")
            db.execute("UPDATE monitor_settings SET delivery=1")
        self.assertIn("📊 Netcup", self.c.get("/details").text)
        self.assertEqual(self.c.get("/servers/1/monitor").json["summary"].count("密码:"), 1)
        with patch.object(self.app, "send_email_to_recipient", return_value=True) as send:
            self.c.post("/servers/1/send-delivery-email", headers=self.headers)
            self.assertIn("📊 Netcup", send.call_args.args[1])
            self.assertEqual(send.call_args.args[1].count("密码:"), 1)
        with self.m.db() as db:
            db.execute("UPDATE monitor_settings SET delivery=0")
        self.assertEqual(self.m.summary(self.row, self.base, delivery=True), self.base)

    def test_long_renewal_and_one_cycle_renewal_keep_monitor(self):
        self.job("deploy")
        now = self.app.datetime(2026, 12, 24, 1, 0, tzinfo=self.app.TIMEZONE)
        with self.m.db() as db:
            db.execute("""UPDATE servers SET auto_reset=1,reset_hour=1,reset_minute=0,
                        renew_until_date='2027-01-10',is_renewed=1""")
        with patch.object(self.app, "maybe_send_batch_email"):
            self.app.check_scheduled_reset_jobs(now)
            self.assertTrue(self.app.TASK_QUEUE.empty())
            with self.m.db() as db:
                db.execute("UPDATE servers SET renew_until_date='',is_renewed=1")
            self.app.check_scheduled_reset_jobs(now.replace(year=2027, month=1))
            self.assertTrue(self.app.TASK_QUEUE.empty())
            self.assertFalse(self.app.get_server(1)["is_renewed"])
        self.assertIn("📊 Netcup", self.m.summary(self.row, self.base))

    def test_queued_monitor_yields_to_scheduled_reset(self):
        job = self.m.submit(1, "deploy")
        self.assertTrue(self.app.run_for_server(1, "scheduled")[0])
        self.m.process(job)
        self.transport.assert_not_called()
        self.assertFalse(self.m.busy(1))
        self.assertTrue(self.app.has_pending_or_running(1))


class RemoteTest(unittest.TestCase):
    def test_previous_image_check_and_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            conf = data / "config.json"
            conf.write_text("original")
            compose = root / "compose"
            with patch.multiple(monitor_remote, ROOT=root, DATA=data, CONFIG=conf, COMPOSE=compose), \
                    patch.object(monitor_remote.os, "geteuid", return_value=0), \
                    patch.object(monitor_remote.os, "umask"), patch.object(monitor_remote, "stage"), \
                    patch.object(monitor_remote, "image") as prepare, \
                    patch.object(monitor_remote, "dependencies", return_value=["docker-compose"]), \
                    patch.object(monitor_remote, "existing", return_value=(monitor_remote.PREVIOUS_IMAGE, 30001, True)), \
                    patch.object(monitor_remote, "run"), patch.object(monitor_remote, "bootstrap", return_value={"bound": True}), \
                    patch.object(monitor_remote, "healthy"):
                self.assertTrue(monitor_remote.apply({"action": "check"})["previous"])
                self.assertTrue(monitor_remote.apply({"action": "inject"})["previous"])
                prepare.assert_not_called()
                self.assertEqual(json.loads(compose.read_text())["services"][monitor_remote.NAME]["image"],
                                 monitor_remote.PREVIOUS_IMAGE)
                updated = monitor_remote.apply({"action": "update"})
                self.assertFalse(updated["previous"])
                self.assertEqual(updated["port"], 30001)
                self.assertEqual(json.loads(compose.read_text())["services"][monitor_remote.NAME]["image"],
                                 monitor_remote.IMAGE)
                self.assertEqual(conf.read_text(), "original")

    def test_rollback_and_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            conf = data / "config.json"
            conf.write_text("original")
            def apply(payload):
                conf.write_text("new")
                return {"bound": True}
            with patch.multiple(monitor_remote, ROOT=root, DATA=data, CONFIG=conf, COMPOSE=root / "compose"), \
                    patch.object(monitor_remote.os, "geteuid", return_value=0), \
                    patch.object(monitor_remote.os, "umask"), patch.object(monitor_remote, "stage"), \
                    patch.object(monitor_remote, "image"), patch.object(monitor_remote, "dependencies", return_value=["docker-compose"]), \
                    patch.object(monitor_remote, "existing", return_value=(monitor_remote.IMAGE, 30001, True)), \
                    patch.object(monitor_remote, "run") as run, patch.object(monitor_remote, "bootstrap", side_effect=apply), \
                    patch.object(monitor_remote, "healthy", side_effect=monitor_remote.Failure("health")):
                with self.assertRaisesRegex(monitor_remote.Failure, "health"):
                    monitor_remote.apply({"action": "inject"})
                self.assertEqual(conf.read_text(), "original")
                run.assert_any_call("docker", "start", "netcup-monitor", code="rollback")
        with patch.object(monitor_remote, "run", return_value=""):
            self.assertTrue(20000 <= monitor_remote.choose_port(0) <= 60000)
