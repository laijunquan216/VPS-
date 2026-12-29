#!/usr/bin/env bash
# 使用本地源码与命令替身检查部署顺序，不接触 Docker 服务。
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export NC_YD_HOME="$tmp/home" NC_YD_SOURCE="${1:?请传入从 V1.8 仓库包克隆的目录}"
export PATH="$tmp:$PATH" TRACE="$tmp/log"
cat >"$tmp/docker" <<'MOCK'
#!/usr/bin/env bash
set -eu
echo "$*" >>"$TRACE"
if [[ $1 == build ]]; then
  context=${!#}
  test -f "$context/.docker/playwright-runtime/.gitkeep"
  test -f "$context/internal/nccontract/catalog.go"
  grep -q 'func CheckNC(' "$context/internal/application/orders/nc_consign.go"
  grep -q '/nc-check' "$context/internal/server/versioned_order_routes.go"
  test ! -e "$context/data"
  test ! -e "$context/.git"
  test -z "${FAIL_BUILD:-}"
elif [[ $* == *' up -d '* ]]; then
  test -z "${FAIL_HEALTH:-}"
fi
MOCK
chmod 700 "$tmp/docker"
[[ $(command -v docker) == "$tmp/docker" ]] || exit 1
run() { bash "$here/manage.sh" "$@"; }
run up
if run up; then exit 1; fi
echo fixture >"$NC_YD_HOME/data/sample"
if FAIL_BUILD=1 run update; then exit 1; fi
if grep -q ' stop$' "$TRACE"; then exit 1; fi
run update
tar -xOzf "$NC_YD_HOME"/backups/*.tar.gz data/sample | grep -qx fixture
if FAIL_HEALTH=1 run update; then exit 1; fi
tail -1 "$TRACE" | grep -q ' stop$'
run resume
run status
run stop
echo '部署脚本模拟通过'
