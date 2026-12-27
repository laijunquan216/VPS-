"""Disposable GitHub-hosted runner only. No cloud accounts or real PT services."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor_remote as remote


def call(payload):
    result = subprocess.run([sys.executable, remote.__file__], input=json.dumps(payload),
                            text=True, stdout=subprocess.PIPE, check=True)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    print("Steps", [r.get("stage") for r in rows[:-1]], rows[-1].get("error", "OK"))
    return rows[-1]


def main():
    if os.getenv("VPS_DISPOSABLE_RUNNER") != "yes" or remote.ROOT.exists():
        sys.exit("Requires a clean, disposable CI worker")
    if remote.existing():
        sys.exit("Refusing to modify an existing installation")
    data = dict(server_id=1, ip="192.0.2.5", password=secrets.token_urlsafe(18), port=0)
    install = call(dict(data, action="install"))["ok"]
    assert install["monitor_only"] and install["password_ok"]
    url = "http://127.0.0.1:" + str(install["port"])

    def login():
        request = urllib.request.Request(url + "/api/auth/login",
                                         data=json.dumps({"password": data["password"]}).encode(),
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=10) as response:
            assert json.load(response)["status"] == "success"

    login()
    original = remote.CONFIG.read_bytes()
    failed = call(dict(data, action="inject", url="https://127.0.0.1:1", key=secrets.token_urlsafe(40)))
    assert failed["error"] == "master" and remote.CONFIG.read_bytes() == original
    remote.healthy()
    login()
    for action in ("check", "update", "restart"):
        checked = call(dict(data, action=action))["ok"]
        assert checked["password_ok"] and checked["port"] == install["port"]
        login()
    assert call(dict(data, action="uninstall"))["ok"]["removed"]
    assert remote.CONFIG.exists() and not remote.existing()


if __name__ == "__main__":
    main()
