#!/usr/bin/env bash
set -euo pipefail

APP_DIR=${APP_DIR:-/opt/vps-panel}
SRC_DIR=${SRC_DIR:-/opt/vps-panel-src}
REPO_URL=${REPO_URL:-https://github.com/laijunquan216/VPS-.git}
PYTHON_BIN=${PYTHON_BIN:-python3}
cd "$(dirname "$0")"
SOURCE_ROOT="$(pwd -P)"
MAINT="$SOURCE_ROOT/scripts/panel_maintenance.py"
case "${1:-}" in
  --check)
    if [ -x "$APP_DIR/.venv/bin/python" ]; then PYTHON_BIN="$APP_DIR/.venv/bin/python"; fi
    exec "$PYTHON_BIN" -B "$MAINT" check "$APP_DIR" ;;
  "") ;;
  *) echo "用法: bash install_panel.sh [--check]" >&2; exit 2 ;;
esac
"$PYTHON_BIN" -B "$MAINT" key "$APP_DIR"
INSTALL_BRANCH="$(git branch --show-current 2>/dev/null || true)"
PANEL_PORT=${PANEL_PORT:-5000}
PANEL_HOST=${PANEL_HOST:-127.0.0.1}
CHECK_INTERVAL_MINUTES=${CHECK_INTERVAL_MINUTES:-60}
EXISTING_PANEL_COOKIE_SECURE=""
EXISTING_PANEL_VT_ALLOWED_ROOTS=""
EXISTING_UPLOADED_FILE_URL_TTL_SECONDS=""
EXISTING_PANEL_TRUST_PROXY=""
if [ -f "$APP_DIR/.env" ]; then
  EXISTING_PANEL_COOKIE_SECURE="$(sed -n 's/^PANEL_COOKIE_SECURE=//p' "$APP_DIR/.env" | tail -n 1)"
  EXISTING_PANEL_VT_ALLOWED_ROOTS="$(sed -n 's/^PANEL_VT_ALLOWED_ROOTS=//p' "$APP_DIR/.env" | tail -n 1)"
  EXISTING_UPLOADED_FILE_URL_TTL_SECONDS="$(sed -n 's/^UPLOADED_FILE_URL_TTL_SECONDS=//p' "$APP_DIR/.env" | tail -n 1)"
  EXISTING_PANEL_TRUST_PROXY="$(sed -n 's/^PANEL_TRUST_PROXY=//p' "$APP_DIR/.env" | tail -n 1)"
fi
PANEL_COOKIE_SECURE=${PANEL_COOKIE_SECURE:-${EXISTING_PANEL_COOKIE_SECURE:-0}}
PANEL_VT_ALLOWED_ROOTS=${PANEL_VT_ALLOWED_ROOTS:-${EXISTING_PANEL_VT_ALLOWED_ROOTS:-}}
UPLOADED_FILE_URL_TTL_SECONDS=${UPLOADED_FILE_URL_TTL_SECONDS:-${EXISTING_UPLOADED_FILE_URL_TTL_SECONDS:-86400}}
PANEL_TRUST_PROXY=${PANEL_TRUST_PROXY:-${EXISTING_PANEL_TRUST_PROXY:-0}}

# Preserve a previously generated strong key across updates; replace known weak defaults.
EXISTING_FLASK_SECRET=""
if [ -f "$APP_DIR/.env" ]; then
  EXISTING_FLASK_SECRET="$(sed -n 's/^FLASK_SECRET=//p' "$APP_DIR/.env" | tail -n 1)"
fi
if [ -n "${FLASK_SECRET:-}" ] && [ "${#FLASK_SECRET}" -ge 64 ] && [ "$FLASK_SECRET" != "change-me" ] && [ "$FLASK_SECRET" != "change-me-please" ]; then
  PANEL_FLASK_SECRET="$FLASK_SECRET"
elif [ "${#EXISTING_FLASK_SECRET}" -ge 64 ] && [ "$EXISTING_FLASK_SECRET" != "change-me" ] && [ "$EXISTING_FLASK_SECRET" != "change-me-please" ]; then
  PANEL_FLASK_SECRET="$EXISTING_FLASK_SECRET"
else
  PANEL_FLASK_SECRET="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(32))')"
  echo "[SECURITY] Generated a new random FLASK_SECRET."
fi

# Preserve PANEL_CREDENTIAL_KEY across updates so encrypted DB credentials remain decryptable.
is_valid_fernet_key() {
  "$PYTHON_BIN" - "$1" <<'PY' >/dev/null 2>&1
import base64, sys
key = (sys.argv[1] if len(sys.argv) > 1 else "").strip()
raw = base64.urlsafe_b64decode(key.encode("ascii"))
assert len(raw) == 32
assert base64.urlsafe_b64encode(raw).decode("ascii") == key
PY
}

EXISTING_PANEL_CREDENTIAL_KEY=""
if [ -f "$APP_DIR/.env" ]; then
  EXISTING_PANEL_CREDENTIAL_KEY="$(sed -n 's/^PANEL_CREDENTIAL_KEY=//p' "$APP_DIR/.env" | tail -n 1)"
fi
if [ -n "${PANEL_CREDENTIAL_KEY:-}" ]; then
  if ! is_valid_fernet_key "$PANEL_CREDENTIAL_KEY"; then
    echo "[ERROR] 环境变量 PANEL_CREDENTIAL_KEY 不是合法的 Fernet 密钥，请检查后重试。"
    exit 1
  fi
  RESOLVED_PANEL_CREDENTIAL_KEY="$PANEL_CREDENTIAL_KEY"
elif [ -n "$EXISTING_PANEL_CREDENTIAL_KEY" ]; then
  if ! is_valid_fernet_key "$EXISTING_PANEL_CREDENTIAL_KEY"; then
    echo "[ERROR] $APP_DIR/.env 中的 PANEL_CREDENTIAL_KEY 格式无效，为防止凭据损坏已中止安装，请人工检查 .env。"
    exit 1
  fi
  RESOLVED_PANEL_CREDENTIAL_KEY="$EXISTING_PANEL_CREDENTIAL_KEY"
else
  RESOLVED_PANEL_CREDENTIAL_KEY="$("$PYTHON_BIN" -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"))')"
  echo "[SECURITY] Generated a new random PANEL_CREDENTIAL_KEY."
fi

install_python_venv_deps() {
  if "$PYTHON_BIN" -m ensurepip --version >/dev/null 2>&1; then
    return
  fi

  echo "[INFO] 检测到 ensurepip 不可用，尝试自动安装 python3-venv/python3-pip ..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y python3-venv python3-pip
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 python3-pip
  elif command -v yum >/dev/null 2>&1; then
    yum install -y python3 python3-pip
  else
    echo "[ERROR] 无法自动安装 Python 依赖，请手动安装 python3-venv 和 python3-pip 后重试。"
    exit 1
  fi
}

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "[ERROR] python3 未安装，请先安装 Python 3.11+（兼容已有的 3.9 和 3.10 环境）"
  exit 1
fi

# Check the interpreter used by systemd, which may differ from python3 on PATH.
mkdir -p "$APP_DIR"
VENV_PY="$APP_DIR/.venv/bin/python"
if [ ! -x "$VENV_PY" ] || ! "$VENV_PY" -m pip --version >/dev/null 2>&1; then
  install_python_venv_deps
  "$PYTHON_BIN" -m venv "$APP_DIR/.venv"
fi

# Leave the running panel's code and templates untouched if dependency setup fails.
"$VENV_PY" - <<'PYTHON'
import sys
print("[INFO] 面板 Python", sys.version.split()[0])
if sys.version_info < (3, 9):
    sys.exit("面板需要 Python 3.9 或更高版本")
PYTHON
"$VENV_PY" -m pip install --upgrade pip
"$VENV_PY" -m pip install -r requirements.txt
"$VENV_PY" - <<'PYTHON'
from io import BytesIO
from PIL import Image
from tenant_portal import encode_image, references
from tenant_guides import guide_pictures, seed

keys = references(seed()['pages'])
for key, raw in guide_pictures(keys.copy()):
    with Image.open(BytesIO(raw), formats=['WEBP']) as picture:
        picture.load()
    keys.remove(key)
if keys:
    raise SystemExit("教程图片缺失，请重新拉取完整仓库")

buf = BytesIO()
Image.new("RGBA", (2, 2)).save(buf, "PNG")
with Image.open(BytesIO(encode_image(buf.getvalue()))) as image:
    image.load()
    if image.format != "WEBP":
        raise SystemExit("教程图片 WebP 编解码检查失败")
print("[INFO] Pillow", Image.__version__, "教程图片读写检查通过")
PYTHON

"$VENV_PY" -B "$MAINT" check "$APP_DIR"
mkdir -p "$APP_DIR/guide_images"
cp -f guide_images/*.webp "$APP_DIR/guide_images/"
cp -f app.py tenant_portal.py tenant_guides.py pt_sites.json pt_evidence.json delivery_template.py monitor_tasks.py monitor_deploy.py monitor_remote.py nc_sales.py nc_research.py nc_knowledge.py nc_dialogue.py nc_consult.py nc_memory.py nc_support.py nc_orders.py nc_delivery.py nc_ydisks.py nc_console.py nc_assistant.py nc_ops.py nc_renewal.py nc_purchase.py ydisks_bridge.py ydisks_sandbox.py requirements.txt "$APP_DIR"/
mkdir -p "$APP_DIR/templates" "$APP_DIR/static"
cp -f templates/*.html "$APP_DIR/templates/"
cp -f static/style.css static/monitor.js static/tenant.css static/tenant.js "$APP_DIR/static/"

cd "$APP_DIR"

ENV_TMP="$(mktemp "$APP_DIR/.env.XXXXXXXX")"
trap 'rm -f "$ENV_TMP"' EXIT
cat > "$ENV_TMP" <<EOF
VPS_PANEL_DB=$APP_DIR/panel.db
CHECK_INTERVAL_MINUTES=$CHECK_INTERVAL_MINUTES
FLASK_SECRET=$PANEL_FLASK_SECRET
PANEL_CREDENTIAL_KEY=$RESOLVED_PANEL_CREDENTIAL_KEY
PANEL_HOST=$PANEL_HOST
PANEL_PORT=$PANEL_PORT
PANEL_COOKIE_SECURE=$PANEL_COOKIE_SECURE
# 本机 VT 数据打包白名单目录（逗号分隔绝对路径，例如 /root/vertex/data）；默认仅允许已配置的 local_vt_data_path 及其子目录
PANEL_VT_ALLOWED_ROOTS=$PANEL_VT_ALLOWED_ROOTS
# /files 签名下载链接有效期（秒，默认 86400 = 24 小时）
UPLOADED_FILE_URL_TTL_SECONDS=$UPLOADED_FILE_URL_TTL_SECONDS
# 仅在面板前面有可信反向代理（如 Nginx/Caddy）且正确覆盖 X-Forwarded-For 时设为 1
PANEL_TRUST_PROXY=$PANEL_TRUST_PROXY
SSH_RECONNECT_TIMEOUT_SECONDS=${SSH_RECONNECT_TIMEOUT_SECONDS:-1800}
SSH_RETRY_INTERVAL_SECONDS=${SSH_RETRY_INTERVAL_SECONDS:-15}
POST_REINSTALL_WAIT_SECONDS=${POST_REINSTALL_WAIT_SECONDS:-30}
EOF
"$VENV_PY" -B "$MAINT" merge "$APP_DIR" "$ENV_TMP"
trap - EXIT
mkdir -p "$APP_DIR/uploaded_data"
chmod 700 "$APP_DIR/uploaded_data"
for sensitive_file in "$APP_DIR/panel.db" "$APP_DIR/panel.db.guides" "$APP_DIR/panel.db.sales" "$APP_DIR/panel.db-wal" "$APP_DIR/panel.db-shm" "$APP_DIR/initial_admin_password"; do
  if [ -f "$sensitive_file" ]; then
    chmod 600 "$sensitive_file"
  fi
done

cat > /etc/systemd/system/vps-panel.service <<EOF
[Unit]
Description=VPS Auto Reset Panel
After=network.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/app.py
Restart=always
RestartSec=3
UMask=0077

[Install]
WantedBy=multi-user.target
EOF

# 提供持久化更新命令，避免 /tmp 目录重启后丢失
{
  printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail'
  printf 'SRC_DIR=%q\nAPP_DIR=%q\nREPO_URL=%q\nBRANCH=%q\n' "$SRC_DIR" "$APP_DIR" "$REPO_URL" "$INSTALL_BRANCH"
  cat <<'UPDATE'
if [ -z "$BRANCH" ]; then
  echo "安装来源没有可确认的分支，请手动核对源目录并更新。"; exit 1
fi
if ! git -C "$SRC_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  # git clone refuses a nonempty directory. Never remove a user-supplied path.
  git clone --branch "$BRANCH" --single-branch "$REPO_URL" "$SRC_DIR"
else
  if [ "$(git -C "$SRC_DIR" branch --show-current)" != "$BRANCH" ]; then
    echo "更新中止：源码分支与已安装版本不一致。"; exit 1
  fi
  git -C "$SRC_DIR" pull --ff-only origin "refs/heads/$BRANCH"
fi
cd "$SRC_DIR"
sudo env APP_DIR="$APP_DIR" SRC_DIR="$SRC_DIR" REPO_URL="$REPO_URL" bash install_panel.sh
UPDATE
} > /usr/local/bin/vps-panel-update
chmod +x /usr/local/bin/vps-panel-update

systemctl daemon-reload
systemctl enable vps-panel.service
# 更新安装时重启面板服务即可，无需重启整台服务器
systemctl restart vps-panel.service

echo "[OK] 安装完成"
echo "[INFO] 面板服务已重启"
echo "[INFO] 监听地址和端口请检查 $APP_DIR/.env 及 systemd 覆盖配置，请通过 HTTPS 反向代理访问。"
if [ -f "$APP_DIR/initial_admin_password" ]; then
  echo "[SECURITY] 初始管理员密码文件: $APP_DIR/initial_admin_password (权限 600；首次登录后会自动删除)"
fi
echo "[INFO] 服务状态: systemctl status vps-panel.service"
echo "[INFO] 后续更新命令: sudo vps-panel-update"
