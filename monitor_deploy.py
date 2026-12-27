"""SSH transport. No credentials, remote output or exception details in task logs."""
import base64
import hashlib
import json
from pathlib import Path
import zlib

import paramiko

import monitor_remote

STEPS = {"inspect": "检查 Docker、Compose 和端口", "image": "准备固定版本镜像",
         "source": "镜像不可用，校验源码并构建", "config": "校验授权并初始化配置",
         "start": "启动限速面板", "health": "验证服务与主控连接", "rollback": "回滚本次变更"}
ERRORS = {
    "root": "目标需要 root 权限", "missing": "未找到 netcup-monitor 容器",
    "docker": "Docker 操作失败，请检查服务与磁盘", "deps": "Docker 或 Compose 安装失败，请检查 apt 源",
    "layout": "容器端口或数据目录不兼容，已停止接管", "legacy": "现有版本需先执行更新，原数据不变",
    "image": "无法获取固定版本镜像或构建源码", "digest": "源码校验不通过",
    "port": "端口冲突，请改用随机端口", "start": "容器启动失败，请检查端口和 Compose",
    "config": "无法读取或保存原配置", "multi": "已有多实例配置，不自动接管",
    "scope": "授权范围与目标不一致", "identity": "实例或 PT 地址不匹配",
    "master": "主控机验证失败，请检查 HTTPS 地址、证书及授权", "https": "主控地址必须为 HTTPS",
    "pt": "缺少本轮有效 PT 安装记录", "password": "缺少本轮 VT 密码，请指定登录密码",
    "health": "容器健康检查失败", "protocol": "初始化协议错误，请检查镜像版本",
    "rollback": "恢复旧容器失败，请检查远端备份", "remote": "远程任务异常或有其他部署在运行",
    "host": "SSH 主机指纹已变化，请先核实服务器身份", "ssh": "SSH 连接或通信失败，请检查凭据和网络",
    "python": "目标机需要 Python 3.8 或更高版本", "stale": "服务器或 PT 记录已变化，请重新提交",
    "internal": "部署处理异常，请检查主控配置", "revoked": "新密钥未通过主控验证",
}
FLAGS = ("bound", "fresh", "password_ok", "monitor_only", "qb", "vertex", "client")
RETRY = {"ssh", "deps", "image", "master", "health", "start", "remote", "docker"}


class DeployError(Exception):
    def __init__(self, code):
        self.code = code if code in ERRORS else "remote"
        super().__init__(ERRORS[self.code])


class Pin(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        self.fingerprint = hashlib.sha256(key.asbytes()).hexdigest()
        if self.expected and self.fingerprint != self.expected:
            raise DeployError("host")


def execute(row, payload, fingerprint, progress):
    source = Path(monitor_remote.__file__).read_bytes()
    packed = base64.b64encode(zlib.compress(source)).decode("ascii")
    command = ("python3 -c 'import sys,zlib,base64; assert sys.version_info >= (3,8); "
               f'exec(compile(zlib.decompress(base64.b64decode("{packed}")), "monitor", "exec"))' + "'")
    pin = Pin(fingerprint)
    try:
        with paramiko.SSHClient() as client:
            client.set_missing_host_key_policy(pin)
            client.connect(row["ip"], port=row["ssh_port"], username=row["ssh_user"],
                           password=row["ssh_password"], timeout=20, auth_timeout=25,
                           banner_timeout=25, look_for_keys=False, allow_agent=False)
            client.get_transport().set_keepalive(20)
            stdin, stdout, _ = client.exec_command(command, timeout=1800)
            stdin.write(json.dumps(payload))
            stdin.flush()
            stdin.channel.shutdown_write()
            for _ in range(16):
                line = stdout.readline(4096)
                if not line:
                    raise DeployError("python" if stdout.channel.recv_exit_status() in (1, 127) else "ssh")
                item = json.loads(line)
                if item.get("stage") in STEPS:
                    progress(STEPS[item["stage"]])
                    continue
                if "error" in item:
                    raise DeployError(item["error"])
                result = item["ok"]
                if payload["action"] == "uninstall" and result.get("removed") is True:
                    return {"removed": True}
                port = int(result["port"])
                if result.get("protocol") != 1 or not 1024 <= port <= 65535:
                    raise DeployError("protocol")
                version = monitor_remote.PREVIOUS_VERSION if result.get("previous") else monitor_remote.VERSION
                return dict({k: result.get(k) is True for k in FLAGS}, port=port,
                            fingerprint=pin.fingerprint, version=version[:8])
            raise DeployError("protocol")
    except DeployError:
        raise
    except Exception:
        raise DeployError("ssh") from None
