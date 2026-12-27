import json
import os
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
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, FLASK_SECRET=secrets.token_hex(32),
                                    PANEL_CREDENTIAL_KEY=Fernet.generate_key().decode()))
        import app
        self.app = app
        self.enterContext(patch.object(app, "DB_PATH", tmp.name + "/test.db"))
        self.enterContext(patch.object(app, "TASK_QUEUE", Queue()))
        self.enterContext(patch.object(app, "_write_initial_admin_password"))
        app.init_db()
        app.init_db()
        self.m = app.monitor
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
        self.transport = self.enterContext(patch.object(monitor_deploy, "execute", side_effect=self.remote))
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
        self.assertEqual(self.app.TASK_QUEUE.get(), ("monitor", job))
        self.m.process(job)
        return self.c.get("/servers/1/monitor").json

    def test_provision_rotate_and_summary(self):
        data = self.job("deploy")
        self.assertEqual(data["job"]["status"], "success")
        payload = self.transport.call_args.args[1]
        self.assertEqual(payload["password"], "Vertex-Pass73")
        self.assertEqual(payload["pt"]["qb"]["port"], 48812)
        self.assertTrue(data["summary"].startswith(self.base))
        self.assertTrue(data["summary"].endswith("管理地址: http://192.0.2.7:34567\n密码: Vertex-Pass73\n--------"))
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
        _, job = self.app.TASK_QUEUE.get_nowait()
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
            self.assertIn("📊 Netcup", send.call_args.args[1])
        with self.m.db() as db:
            self.m.reset(db, 1)
        self.assertEqual(self.m.summary(self.row, self.base), self.base)

    def test_mutation_guards_and_recovery(self):
        path = "/servers/1/monitor"
        post = lambda: self.c.post(path, headers=self.headers, json={"action": "deploy"})
        self.assertEqual(self.c.post(path).status_code, 403)
        self.assertEqual(self.c.post(path, headers=self.headers, json={"action": "uninstall"}).status_code, 400)
        self.assertEqual(post().status_code, 202)
        self.assertEqual(post().status_code, 400)
        self.assertFalse(self.app.run_for_server(1)[0])
        task = self.app.TASK_QUEUE.get_nowait()
        self.m.recover()
        self.assertEqual(self.app.TASK_QUEUE.get_nowait(), task)
        self.m.process(task[1])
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


class RemoteTest(unittest.TestCase):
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
