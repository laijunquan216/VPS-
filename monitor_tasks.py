"""Separate serial worker for monitor tasks. Reset jobs retain their own queue."""
import hashlib
import ipaddress
import json
import secrets
import threading
from contextlib import contextmanager
from datetime import datetime
from queue import Queue
from urllib.parse import urlsplit

from flask import flash, jsonify, redirect, request, url_for

import monitor_deploy as remote
import delivery_template as delivery_text

ACTIONS = {"deploy", "install", "inject", "sync", "check", "restart", "update", "uninstall"}
ACTIVE = "('queued','running','retrying')"


def valid_url(value):
    u = urlsplit(value)
    if (u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None
            or u.query or u.fragment or any(c.isspace() for c in value) or "\\" in value):
        raise ValueError("请先在服务器设置中配置主控机的 HTTPS 地址")
    _ = u.port
    return value.rstrip("/")


def parse_port(value):
    port = int(value or 0)
    if port and not 1024 <= port <= 65535:
        raise ValueError("端口范围为 1024–65535，留空自动选择")
    return port


def one(db, query, *params):
    row = db.execute(query, params).fetchone()
    return dict(row) if row else {}


class Monitor:
    def __init__(self, panel):
        self.panel = panel
        self.lock = threading.RLock()
        self.queue = Queue()

    def now(self):
        return datetime.now(self.panel.TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")

    @contextmanager
    def db(self):
        conn = self.panel.get_conn()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def schema(self, db):
        self.panel.ensure_column(db, "controlled_api_keys", "monitor_server_id INTEGER")
        db.execute("""CREATE TABLE IF NOT EXISTS monitor_settings(
            id INTEGER PRIMARY KEY, url TEXT DEFAULT '', auto INTEGER DEFAULT 0,
            delivery INTEGER DEFAULT 0, port INTEGER DEFAULT 0, retries INTEGER DEFAULT 2)""")
        self.panel.ensure_column(db, "monitor_settings", "delivery_template TEXT DEFAULT ''")
        db.execute("INSERT OR IGNORE INTO monitor_settings(id) VALUES(1)")
        db.execute("""CREATE TABLE IF NOT EXISTS monitor_deployments(
            server_id INTEGER PRIMARY KEY, ip TEXT, port INTEGER, password TEXT,
            key_id INTEGER, report TEXT, checked TEXT, fingerprint TEXT)""")
        self.panel.ensure_column(db, "monitor_deployments", "previous_interval INTEGER")
        # One-time migration for existing installations; never reapply on restart.
        for dep in db.execute("""SELECT m.server_id FROM monitor_deployments m JOIN servers s
                                  ON s.id=m.server_id AND s.ip=m.ip WHERE m.previous_interval IS NULL""").fetchall():
            self.enable_sampling(db, dep[0])
        db.execute("""CREATE TABLE IF NOT EXISTS monitor_tasks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, ip TEXT, action TEXT,
            status TEXT, message TEXT, attempt INTEGER DEFAULT 0, port INTEGER,
            password TEXT, log_id INTEGER, pending_key INTEGER, updated TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS monitor_history ON monitor_tasks(server_id, id)")
        db.execute(f"""CREATE UNIQUE INDEX IF NOT EXISTS monitor_active ON monitor_tasks(server_id)
                   WHERE status IN {ACTIVE}""")

    def settings(self):
        with self.db() as db:
            cfg = one(db, "SELECT * FROM monitor_settings WHERE id=1")
        if not cfg["url"]:
            url = self.panel.resolve_panel_base_url(self.panel.get_global_config())
            if url.startswith("https://"):
                cfg["url"] = url
        return cfg

    def busy(self, sid):
        with self.db() as db:
            return bool(one(db, f"SELECT id FROM monitor_tasks WHERE server_id=? AND status IN {ACTIVE}", sid))

    def revoke(self, db, sid, key):
        db.execute("""UPDATE controlled_api_keys SET revoked_at=? WHERE id=?
                   AND monitor_server_id=? AND revoked_at IS NULL""", (self.now(), key, sid))

    @staticmethod
    def enable_sampling(db, sid):
        db.execute("""UPDATE monitor_deployments SET previous_interval=(
                      SELECT traffic_sample_interval_minutes FROM servers WHERE id=?)
                      WHERE server_id=? AND previous_interval IS NULL""", (sid, sid))
        db.execute("UPDATE servers SET traffic_sample_interval_minutes=10 WHERE id=?", (sid,))

    @staticmethod
    def restore_sampling(db, sid):
        db.execute("""UPDATE servers SET traffic_sample_interval_minutes=COALESCE((
                      SELECT previous_interval FROM monitor_deployments
                      WHERE server_id=servers.id AND ip=servers.ip),traffic_sample_interval_minutes)
                      WHERE id=? AND traffic_sample_interval_minutes=10""", (sid,))

    def reset(self, db, sid):
        self.restore_sampling(db, sid)
        db.execute("""UPDATE controlled_api_keys SET revoked_at=? WHERE monitor_server_id=?
                   AND revoked_at IS NULL""", (self.now(), sid))
        db.execute("DELETE FROM monitor_deployments WHERE server_id=?", (sid,))
        db.execute("DELETE FROM monitor_tasks WHERE server_id=?", (sid,))

    def reset_submitted(self, sid):
        # Never let a failed cleanup trigger another OS reinstall.
        try:
            with self.db() as db:
                self.reset(db, sid)
        except Exception:
            self.panel.app.logger.exception("重装已提交，限速绑定清理失败 server_id=%s", sid)

    @staticmethod
    def append_address(base, ip, port):
        lines = [base.rstrip()] if base else []
        if lines and not lines[0].endswith("--------"):
            lines.append("--------")
        lines.extend(["📊 Netcup 限速面板", f"管理地址: http://{ip}:{port}", "--------"])
        return "\n".join(lines)

    def format_summary(self, row, base, port, template):
        links = None
        if template and any('{' + field + '}' in template for field in delivery_text.LINKS):
            links = self.panel.tenant_portal.delivery_links(self.panel)
        custom = delivery_text.format_delivery(template, row, base, port, links)
        if custom:
            return custom
        return self.append_address(base, row["ip"], port) if port else base

    def summary(self, row, base, delivery=False):
        # Never decrypt a monitor credential to format the PT result or delivery email.
        with self.db() as db:
            item = one(db, """SELECT m.port, c.delivery, c.delivery_template FROM monitor_settings c
                       LEFT JOIN monitor_deployments m ON m.server_id=? AND m.ip=? WHERE c.id=1""",
                       row["id"], row["ip"])
        port = item.get("port") if not delivery or item.get("delivery") else None
        return self.format_summary(row, base, port, item.get("delivery_template"))

    def delivery_pending(self, sid):
        with self.db() as db:
            return bool(one(db, f"""SELECT 1 FROM monitor_tasks WHERE server_id=? AND status IN {ACTIVE}
                             AND (SELECT delivery FROM monitor_settings WHERE id=1)=1""", sid))

    def submit(self, sid, action, port=0, password="", auto_log=None):
        cfg = self.settings()
        if not isinstance(action, str) or action not in ACTIONS:
            raise ValueError("未知操作")
        if action in ("deploy", "inject"):
            valid_url(cfg["url"])
        if not isinstance(password, str):
            raise ValueError("密码格式错误")
        if password and (action not in ("install", "deploy") or len(password) < 8 or len(password) > 128
                         or not password.isprintable()):
            raise ValueError("手动密码须为 8–128 个可打印字符")
        with self.lock, self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = one(db, "SELECT * FROM servers WHERE id=?", sid)
            if not row:
                raise ValueError("找不到服务器")
            ipaddress.IPv4Address(row["ip"])
            if one(db, f"SELECT id FROM task_queue WHERE server_id=? AND status IN {ACTIVE}", sid) or self.busy(sid):
                raise ValueError("该服务器已有任务，请等待任务完成")
            latest = one(db, "SELECT id FROM job_logs WHERE server_id=? ORDER BY id DESC LIMIT 1", sid)
            if auto_log and latest.get("id") != auto_log:
                raise ValueError("已有更新的重置任务")
            job = db.execute("""INSERT INTO monitor_tasks
                (server_id,ip,action,status,message,port,password,log_id,updated)
                VALUES (?,?,?,'queued','等待执行',?,?,?,?)""",
                (sid, row["ip"], action, parse_port(port or cfg["port"]), self.panel.encrypt_credential(password),
                 latest.get("id"), self.now())).lastrowid
        self.queue.put(job)
        return job

    def after_pt(self, sid, log_id, output):
        # Never let a monitor failure re-enter the PT retry path.
        try:
            if "qBittorrent" in output and "安装完成" in output and self.settings()["auto"]:
                self.submit(sid, "deploy", auto_log=log_id)
        except Exception:
            self.panel.app.logger.exception("限速面板自动任务未入队 server_id=%s", sid)

    def recover(self):
        with self.db() as db:
            jobs = db.execute(f"SELECT * FROM monitor_tasks WHERE status IN {ACTIVE} ORDER BY id").fetchall()
            for job in jobs:
                self.revoke(db, job["server_id"], job["pending_key"])
                db.execute("UPDATE monitor_tasks SET status='queued',pending_key=NULL WHERE id=?", (job["id"],))
        for job in jobs:
            self.queue.put(job["id"])

    def worker(self):
        while True:
            job_id = self.queue.get()
            try:
                self.process(job_id)
            except Exception:
                self.panel.app.logger.exception("限速任务异常中断 id=%s", job_id)
                try:
                    with self.db() as db:
                        job = one(db, f"SELECT * FROM monitor_tasks WHERE id=? AND status IN {ACTIVE}", job_id)
                        if job:
                            self.revoke(db, job["server_id"], job["pending_key"])
                            db.execute("""UPDATE monitor_tasks SET status='failed', pending_key=NULL,
                                       message='限速任务异常中断', password='', updated=? WHERE id=?""",
                                       (self.now(), job_id))
                except Exception:
                    self.panel.app.logger.exception("限速任务清理失败 id=%s", job_id)
            finally:
                self.queue.task_done()

    def progress(self, job_id, message):
        with self.db() as db:
            db.execute("UPDATE monitor_tasks SET message=?,updated=? WHERE id=?", (message, self.now(), job_id))

    def create_key(self, job):
        token = secrets.token_urlsafe(40)
        sid = job["server_id"]
        with self.db() as db:
            kid = db.execute("""INSERT INTO controlled_api_keys
                (name,token_hash,token_prefix,server_ids_json,created_at,monitor_server_id)
                VALUES(?,?,?,?,?,?)""", (f"Monitor-{sid}", hashlib.sha256(token.encode()).hexdigest(),
                                         token[:10], json.dumps([sid]), self.now(), sid)).lastrowid
            db.execute("UPDATE monitor_tasks SET pending_key=? WHERE id=?", (kid, job["id"]))
        job["pending_key"] = kid
        return token

    def pt(self, row, log):
        if log.get("status") != "success" or self.panel.has_pt_install_failure(log.get("output")):
            return None
        pt = self.panel._parse_pt_install_output(log["output"], row, log["created_at"])
        if not pt or not pt.get("vertex") or not pt.get("qb"):
            return None
        ip = row["ip"]
        if (pt["reported_ip"] and pt["reported_ip"] != ip) or pt["qb"]["host"] != ip:
            return None
        if urlsplit(pt["vertex"]["api_url"]).hostname != ip:
            return None
        return pt

    def perform(self, job, cfg):
        sid, action = job["server_id"], job["action"]
        row = self.panel.get_server(sid)
        with self.db() as db:
            old = one(db, "SELECT * FROM monitor_deployments WHERE server_id=? AND ip=?", sid, job["ip"])
            log = one(db, "SELECT * FROM job_logs WHERE server_id=? ORDER BY id DESC LIMIT 1", sid)
        if not row or row["ip"] != job["ip"] or log.get("id") != job["log_id"]:
            raise remote.DeployError("stale")
        pt = self.pt(row, log) if action in ("deploy", "install", "sync", "inject", "update", "check") else None
        password = (self.panel.decrypt_credential(job["password"] or old.get("password"))
                    or (pt or {}).get("vertex", {}).get("api_password", ""))
        if action in ("deploy", "install") and not password and not old:
            raise remote.DeployError("password")
        if action == "sync" and not pt:
            raise remote.DeployError("pt")
        payload = dict(action=action, ip=row["ip"], server_id=sid, port=job["port"], password=password)
        if action in ("deploy", "inject", "sync") and pt:
            payload["pt"] = pt
        if action in ("deploy", "inject"):
            payload["url"] = valid_url(cfg["url"])
            payload["key"] = self.create_key(job)
        report = remote.execute(row, payload, old.get("fingerprint"), lambda m: self.progress(job["id"], m))
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            key = old.get("key_id")
            if job["pending_key"]:
                new = one(db, """SELECT last_used_at FROM controlled_api_keys WHERE id=? AND
                          monitor_server_id=? AND revoked_at IS NULL""", job["pending_key"], sid)
                if not report["bound"] or not new.get("last_used_at"):
                    raise remote.DeployError("revoked")
                self.revoke(db, sid, key)
                key = job["pending_key"]
            if action == "uninstall":
                self.revoke(db, sid, key)
                self.restore_sampling(db, sid)
                db.execute("DELETE FROM monitor_deployments WHERE server_id=?", (sid,))
                message = "已卸载，保留配置和历史数据"
            else:
                saved = self.panel.encrypt_credential(password) if report["password_ok"] else ""
                fingerprint = report.pop("fingerprint")
                db.execute("""INSERT OR REPLACE INTO monitor_deployments
                    (server_id,ip,port,password,key_id,report,checked,fingerprint,previous_interval)
                    VALUES(?,?,?,?,?,?,?,?,?)""",
                    (sid, row["ip"], report["port"], saved, key, json.dumps(report), self.now(),
                     fingerprint, old.get("previous_interval")))
                if not old or action in ("install", "deploy"):
                    self.enable_sampling(db, sid)
                message = "运行正常"
                if not report["bound"]:
                    message = "已安装，待验证主控连接"
                elif not report["fresh"]:
                    message = "已绑定，等待主控更新限速状态"
                elif not all(report[k] for k in ("qb", "vertex", "client")):
                    message = "已绑定，PT 配置或服务待检查"
            db.execute("""UPDATE monitor_tasks SET status='success',message=?,password='',pending_key=NULL,
                          updated=? WHERE id=?""", (message, self.now(), job["id"]))

    def process(self, job_id):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            job = one(db, "SELECT * FROM monitor_tasks WHERE id=? AND status IN ('queued','retrying')", job_id)
            if not job:
                return
            if one(db, f"SELECT id FROM task_queue WHERE server_id=? AND status IN {ACTIVE}", job["server_id"]):
                db.execute("""UPDATE monitor_tasks SET status='failed', message='已让位于本机重置任务',
                           password='', updated=? WHERE id=?""", (self.now(), job_id))
                return
            db.execute("""UPDATE monitor_tasks SET status='running',attempt=attempt+1,
                      message='正在连接 SSH',updated=? WHERE id=?""", (self.now(), job_id))
        cfg = {"retries": 0}
        try:
            cfg = self.settings()
            self.perform(job, cfg)
            return
        except remote.DeployError as exc:
            code = exc.code
        except Exception:
            code = "internal"
        retry = code in remote.RETRY and job["attempt"] < cfg["retries"]
        with self.db() as db:
            self.revoke(db, job["server_id"], job["pending_key"])
            db.execute("""UPDATE monitor_tasks SET status=?,message=?,pending_key=NULL,password=?,
                       updated=? WHERE id=?""", ("retrying" if retry else "failed", remote.ERRORS[code],
                       job["password"] if retry else "", self.now(), job_id))
        if retry:
            timer = threading.Timer(15 * (job["attempt"] + 1), self.queue.put, args=(job_id,))
            timer.daemon = True
            timer.start()

    def routes(self):
        panel = self.panel

        @panel.app.post("/delivery-template")
        @panel.login_required
        def delivery_template_settings():
            value = request.form.get("template", "").replace("\r\n", "\n").strip()
            preview = request.form.get("action") == "preview"
            try:
                delivery_text.validate(value)
            except ValueError as exc:
                return jsonify(error=str(exc)), 400
            sample = delivery_text.render(value, delivery_text.EXAMPLE)
            if not preview:
                with self.db() as db:
                    db.execute("UPDATE monitor_settings SET delivery_template=? WHERE id=1",
                               ("" if value == delivery_text.DEFAULT else value,))
            return jsonify(preview=sample, saved=not preview)

        @panel.app.post("/monitor/settings")
        @panel.login_required
        def monitor_settings():
            try:
                f = request.form
                url = f.get("url", "").strip()
                retries = int(f.get("retries", "2"))
                if not 0 <= retries <= 5:
                    raise ValueError("重试次数为 0–5")
                if url or f.get("auto"):
                    url = valid_url(url)
                with self.db() as db:
                    db.execute("""UPDATE monitor_settings SET url=?,auto=?,delivery=?,port=?,retries=? WHERE id=1""",
                               (url, int("auto" in f), int("delivery" in f), parse_port(f.get("port")), retries))
                flash("限速面板设置已保存", "success")
            except ValueError as exc:
                flash(str(exc), "error")
            return redirect(url_for("settings_page", _anchor="monitor-settings"))

        @panel.app.route("/servers/<int:sid>/monitor", methods=["GET", "POST"])
        @panel.login_required
        def monitor_control(sid):
            row = panel.get_server(sid)
            if not row:
                return jsonify(error="找不到服务器"), 404
            if request.method == "POST":
                data = request.get_json(silent=True) or {}
                if not isinstance(data, dict):
                    return jsonify(error="请求格式错误"), 400
                try:
                    if data.get("action") == "uninstall" and data.get("confirm") is not True:
                        raise ValueError("请确认卸载")
                    task_id = self.submit(sid, data.get("action"), data.get("port"), data.get("password", ""))
                    return jsonify(task=task_id), 202
                except (TypeError, ValueError) as exc:
                    return jsonify(error=str(exc)), 400
            with self.db() as db:
                deployment = one(db, """SELECT m.port,m.report,m.checked,k.revoked_at,k.id AS key_id
                    FROM monitor_deployments m LEFT JOIN controlled_api_keys k ON k.id=m.key_id
                    WHERE m.server_id=? AND m.ip=?""", sid, row["ip"])
                job = one(db, """SELECT id,status,message,attempt,updated,action FROM monitor_tasks
                                  WHERE server_id=? ORDER BY id DESC LIMIT 1""", sid)
                log = one(db, "SELECT summary FROM job_logs WHERE server_id=? ORDER BY id DESC LIMIT 1", sid)
            if deployment:
                deployment["report"] = json.loads(deployment["report"])
            cfg = self.settings()
            resp = jsonify(name=row["name"], ip=row["ip"], job=job, deployment=deployment,
                           default_port=cfg["port"], configured=bool(cfg["url"]),
                           summary=self.summary(row, log.get("summary", "")))
            resp.headers["Cache-Control"] = "no-store"
            return resp

    def backup(self, db):
        return {"settings": one(db, "SELECT * FROM monitor_settings WHERE id=1"),
                "deployments": [dict(r) for r in db.execute("SELECT * FROM monitor_deployments")]}

    def restore(self, db, data):
        # Never resurrect an old/revoked token during import. A new host needs a fresh injection.
        cfg = data.get("settings")
        if cfg:
            url = valid_url(cfg["url"]) if cfg.get("url") else ""
            db.execute("UPDATE monitor_settings SET url=?,auto=?,delivery=?,port=?,retries=? WHERE id=1",
                       (url, int(bool(cfg["auto"])), int(bool(cfg["delivery"])), parse_port(cfg["port"]),
                        min(5, max(0, int(cfg["retries"])))))
            template = cfg.get("delivery_template")
            if isinstance(template, str) and template:
                db.execute("UPDATE monitor_settings SET delivery_template=? WHERE id=1",
                           (delivery_text.validate(template),))
        for d in data.get("deployments", []):
            sid = int(d["server_id"])
            ip = str(ipaddress.IPv4Address(d["ip"]))
            if not one(db, "SELECT id FROM servers WHERE id=? AND ip=?", sid, ip):
                continue
            secret = self.panel.ensure_encrypted_credential(d.get("password", ""))
            key = one(db, """SELECT id FROM controlled_api_keys WHERE id=? AND monitor_server_id=?
                      AND revoked_at IS NULL""", d.get("key_id"), sid)
            report = json.loads(d["report"])
            if not key:
                report.update(bound=False, fresh=False)
            db.execute("""INSERT INTO monitor_deployments
                (server_id,ip,port,password,key_id,report,checked,fingerprint) VALUES(?,?,?,?,?,?,?,?)""",
                (sid, ip, parse_port(d["port"]), secret, key.get("id"), json.dumps(report),
                 d["checked"], d.get("fingerprint")))
            if d.get("previous_interval") is None:
                self.enable_sampling(db, sid)
            else:
                db.execute("UPDATE monitor_deployments SET previous_interval=? WHERE server_id=?",
                           (max(0, min(1440, int(d["previous_interval"]))), sid))
        db.execute("""UPDATE controlled_api_keys SET revoked_at=? WHERE monitor_server_id IS NOT NULL
            AND revoked_at IS NULL AND NOT EXISTS (
              SELECT 1 FROM monitor_deployments m WHERE m.key_id=controlled_api_keys.id
              AND m.server_id=controlled_api_keys.monitor_server_id)""", (self.now(),))
