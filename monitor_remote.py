"""Runs on the target via SSH, with JSON on stdin. Never print child output."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

PREVIOUS_VERSION = "29451851129a6831e8301f3a4133bde5df47126d"
VERSION = "d2e1cfc8c83ecd3425076d22f06030a6fd048069"
REPO = "laijunquan216/netcup-monitor-2"
IMAGE = "ghcr.io/" + REPO + ":sha-" + VERSION
PREVIOUS_IMAGE = "ghcr.io/" + REPO + ":sha-" + PREVIOUS_VERSION
DIGEST = "ghcr.io/" + REPO + "@sha256:a1ccf445b072aceb8781fcc3fd72e2e704015ec9696a5777c1a9f9a6102402b3"
SOURCES = {
    "app.py": "d2d0fe62e9a8fa5d06db5f6ba0fcf829937cba5c9fc9f6d759a99d50f1647520",
    "bootstrap.py": "b59c0e5a4089acee49bbd18b74aa015cc4fa2fafcf3d2241a184ebd3bcaf8a04",
    "Dockerfile": "1f12b56008e4094ee623a0cfe49365b2bd17e51c8454f0995edf538dd6f23373",
    "requirements.txt": "8da4f24266f29a25c90a382809b347cc44675aba96b73ec87b5966dc179cd6ef",
    "templates/index.html": "07f4ff931ab9807b5543d12ce717fb15ba3b42f4b6ecbd9f2f83d4c8d1af668d",
}
NAME = "netcup-monitor"
ROOT = Path("/root/netcup-monitor")
DATA = ROOT / "data"
CONFIG = DATA / "config.json"
COMPOSE = ROOT / "vps-monitor.json"


class Failure(Exception):
    pass


def run(*args, data=None, timeout=100, optional=False, code="docker"):
    try:
        p = subprocess.run(args, input=data or "", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=timeout)
        if p.returncode == 0:
            return p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    if not optional:
        raise Failure(code)
    return None


def stage(name):
    print(json.dumps({"stage": name}), flush=True)


def dependencies():
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    if not shutil.which("docker"):
        run("apt-get", "update", timeout=240, code="deps")
        run("apt-get", "install", "-y", "docker.io", "ca-certificates", timeout=420, code="deps")
    if run("docker", "info", optional=True) is None:
        run("systemctl", "enable", "--now", "docker", code="deps")
    if run("docker", "compose", "version", optional=True) is not None:
        return ["docker", "compose"]
    if not shutil.which("docker-compose"):
        run("apt-get", "update", timeout=240, code="deps")
        for pkg in ("docker-compose-plugin", "docker-compose-v2", "docker-compose"):
            if run("apt-get", "install", "-y", pkg, timeout=420, optional=True) is not None:
                break
        if run("docker", "compose", "version", optional=True) is not None:
            return ["docker", "compose"]
    run("docker-compose", "version", code="deps")
    return ["docker-compose"]


def image():
    if run("docker", "image", "inspect", IMAGE, optional=True) is not None:
        return
    if run("docker", "pull", DIGEST, timeout=360, optional=True) is not None:
        run("docker", "tag", DIGEST, IMAGE, code="image")
        return
    # A new GHCR package may be private. Only build the reviewed, pinned sources.
    stage("source")
    with tempfile.TemporaryDirectory() as tmp:
        for path, expected in SOURCES.items():
            url = f"https://raw.githubusercontent.com/{REPO}/{VERSION}/{path}"
            try:
                with urllib.request.urlopen(url, timeout=30) as response:
                    raw = response.read(1024 * 1024)
            except OSError:
                raise Failure("image") from None
            if hashlib.sha256(raw).hexdigest() != expected:
                raise Failure("digest")
            out = Path(tmp) / path
            out.parent.mkdir(exist_ok=True)
            out.write_bytes(raw)
        run("docker", "build", "--tag", IMAGE, tmp, timeout=900, code="image")


def choose_port(requested):
    for _ in range(64):
        port = requested or 20000 + secrets.randbelow(40001)
        if not 1024 <= port <= 65535:
            raise Failure("port")
        try:
            with socket.socket() as s:
                s.bind(("0.0.0.0", port))
            if not run("docker", "ps", "--filter", "publish=" + str(port), "-q"):
                return port
        except OSError:
            pass
        if requested:
            break
    raise Failure("port")


def existing():
    names = run("docker", "ps", "-a", "--format", "{{.Names}}").splitlines()
    if NAME not in names:
        return None
    obj = json.loads(run("docker", "inspect", NAME))[0]
    mounts = [m for m in obj["Mounts"] if m["Destination"] == "/app/data"]
    ports = obj["HostConfig"]["PortBindings"] or {}
    mapping = ports.get("5000/tcp") or []
    if (len(mounts) != 1 or mounts[0]["Source"] != str(DATA) or len(mapping) != 1 or
            mapping[0]["HostIp"] not in ("", "0.0.0.0") or set(ports) != {"5000/tcp"}):
        raise Failure("layout")
    actual = obj["Config"]["Image"]
    if actual != IMAGE:
        pinned = run("docker", "image", "inspect", "--format", "{{.Id}}", IMAGE, optional=True)
        digests = run("docker", "image", "inspect", "--format", "{{json .RepoDigests}}", obj["Image"], optional=True)
        if pinned == obj["Image"] or DIGEST in (json.loads(digests or "[]") or []):
            actual = IMAGE
    return actual, int(mapping[0]["HostPort"]), obj["State"]["Running"]


def bootstrap(payload, live=False, image_name=IMAGE):
    cmd = (["docker", "exec", "-i", NAME] if live else
           ["docker", "run", "--rm", "-i", "-v", str(DATA) + ":/app/data", image_name])
    try:
        result = subprocess.run(cmd + ["python", "app.py", "bootstrap"], text=True,
                                input=json.dumps(payload), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=150)
        report = json.loads(result.stdout)
    except Exception:
        raise Failure("protocol") from None
    if result.returncode or report.get("protocol") != 1:
        raise Failure(report.get("error", "protocol"))
    return report


def healthy():
    for _ in range(25):
        response = run("docker", "exec", NAME, "curl", "-fsS", "--max-time", "3",
                       "http://127.0.0.1:5000/healthz", timeout=6, optional=True)
        if response and json.loads(response).get("protocol") == 1:
            return
        time.sleep(1)
    raise Failure("health")


def apply(payload):
    action = payload["action"]
    if os.geteuid() != 0:
        raise Failure("root")
    os.umask(0o077)
    if any(p.is_symlink() for p in (ROOT, DATA, CONFIG, COMPOSE)):
        raise Failure("layout")
    stage("inspect")
    manage = action in ("deploy", "install", "update", "sync", "inject")
    compose = dependencies() if manage else None
    use_previous = False
    old = existing()
    if not old and action not in ("deploy", "install"):
        raise Failure("missing")
    if old:
        prior_image, port, running = old
        # Keep checks, restarts and key/config changes usable on the previous release.
        use_previous = prior_image == PREVIOUS_IMAGE and action not in ("deploy", "install", "update")
        if prior_image not in (IMAGE, PREVIOUS_IMAGE) and action != "update":
            raise Failure("legacy")
        if action == "uninstall":
            run("docker", "rm", "-f", NAME)
            return {"removed": True}
        if not manage:
            if action == "restart":
                run("docker", "restart", NAME)
            healthy()
            return dict(bootstrap(dict(payload, action="check"), live=True), port=port, previous=use_previous)
    else:
        port = choose_port(payload["port"])
    stage("image")
    if not use_previous:
        image()
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if action == "update" and not CONFIG.is_file():
        raise Failure("config")
    marker = secrets.token_hex(6)
    backup = ROOT / ("backup-" + marker)
    backup.mkdir(mode=0o700)
    previous = NAME + "-prev-" + marker
    renamed = stopped = started = backed_up = False
    files = (CONFIG, COMPOSE)
    try:
        if old:
            if running:
                run("docker", "stop", NAME)
                stopped = True
            run("docker", "rename", NAME, previous)
            renamed = True
        for path in files:
            if path.exists():
                shutil.copyfile(path, backup / path.name)
        backed_up = True
        stage("config")
        if action == "update":
            # Explicit upgrade of an existing install must preserve its login and history.
            payload = dict(payload, action="install")
        report = bootstrap(payload, image_name=PREVIOUS_IMAGE) if use_previous else bootstrap(payload)
        stage("start")
        service = {"image": PREVIOUS_IMAGE if use_previous else IMAGE, "container_name": NAME, "restart": "unless-stopped",
                   "network_mode": "bridge",
                   "ports": [f"{port}:5000"], "volumes": [str(DATA) + ":/app/data"],
                   "environment": {"TZ": "Asia/Shanghai"}}
        COMPOSE.write_text(json.dumps({"version": "3.8", "services": {NAME: service}}, indent=2))
        started = True
        run(*compose, "-p", "vpsmonitor" + marker, "-f", str(COMPOSE), "up", "-d",
            timeout=180, code="start")
        stage("health")
        healthy()
        if report["bound"] or (old and payload["action"] == "install"):
            expected = report["bound"]
            try:
                report = bootstrap(dict(payload, action="check"), live=True)
            except Failure:
                if expected:
                    raise
            if expected and not report["bound"]:
                raise Failure("master")
        if renamed:
            run("docker", "rm", previous, optional=True)
        return dict(report, port=port, previous=use_previous)
    except Exception:
        stage("rollback")
        if started:
            run("docker", "rm", "-f", NAME, optional=True)
        for path in (files if backed_up else ()):
            saved = backup / path.name
            if saved.exists():
                shutil.copyfile(saved, path)
            elif path.exists():
                path.unlink()
        if renamed:
            run("docker", "rename", previous, NAME, code="rollback")
        if stopped:
            run("docker", "start", NAME, code="rollback")
        raise


if __name__ == "__main__":
    try:
        with open("/run/vps-monitor.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = apply(json.load(sys.stdin))
        print(json.dumps({"ok": result}))
    except Failure as exc:
        print(json.dumps({"error": str(exc)}))
    except Exception:
        print(json.dumps({"error": "remote"}))
