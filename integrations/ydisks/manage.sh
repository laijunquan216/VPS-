#!/usr/bin/env bash
# 独立管理 Ydisks。绝不启动 NC 的销售开关。
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
base=f540c7a2dac8f8cf1c2d502997d7a48646070028
upstream=https://github.com/Christ9038/Ydisks-Xianyu-Helper.git
fail() { echo "$*" >&2; exit 1; }
prepare() {
  local dest=$1 patch
  [[ ! -e "$dest" && ! -L "$dest" ]] || fail "目标已存在，拒绝覆盖"
  if [[ -n ${NC_YD_BASE:-} ]]; then
    git clone -q --no-local --single-branch --no-checkout -- "$NC_YD_BASE" "$dest"
    [[ $(git -C "$dest" rev-parse HEAD) == "$base" ||
       $(git -C "$dest" rev-parse HEAD^{tree}) == 2be956498b0cfe350f54b970e3901b93d8690c6e ]] || fail "本地源码与锁定的上游版本不符"
    git -C "$dest" checkout -q -b codex/ydisks-nc-v18 HEAD
    git -C "$dest" remote remove origin
  else
    git init -q -- "$dest"
    git -C "$dest" fetch --depth=1 --no-tags "$upstream" "$base"
    git -C "$dest" checkout -q -b codex/ydisks-nc-v18 "$base"
  fi
  for patch in nc-v16.patch nc-v18.patch; do
    git -C "$dest" apply --index --check "$here/$patch"
    git -C "$dest" apply --index "$here/$patch"
  done
  git -C "$dest" -c user.name=NC -c user.email=builder@localhost commit -qm "集成 NC V1.8，基于 $base"
  git -C "$dest" rev-parse 'HEAD^{tree}'
}

case ${1:-} in
  prepare) prepare "${2:?请指定新源码目录}"; exit ;;
  verify) exec bash "$here/verify.sh" "${2:?请指定已打补丁的源码目录}" ;;
  build|up|update|status|stop|resume) ;;
  *) fail "用法 manage.sh prepare 新目录 | verify 源码目录 | build | up | update | status | stop | resume" ;;
esac

export NC_YD_HOME="${NC_YD_HOME:-$HOME/.local/share/nc-ydisks}"
home=$NC_YD_HOME
[[ "$home" == /* && "$home" != / && "$home" != *:* ]] || fail "请指定专属绝对数据目录"
mkdir -p -- "$home"
exec 9>"$home/lock"
flock -n 9 || fail "已有部署任务"
compose() {
  docker compose --env-file /dev/null -p nc-ydisks -f "$here/compose.yaml" "$@"
}
export NC_YD_IMAGE=nc-ydisks:uninitialized
if [[ -f "$home/current" ]]; then
  NC_YD_IMAGE=$(<"$home/current")
  [[ $NC_YD_IMAGE =~ ^nc-ydisks:[0-9a-f]{40}$ ]] || fail "镜像记录异常"
fi
case $1 in
  status) compose ps -a; exit ;;
  stop) compose stop; exit ;;
  resume) [[ -f "$home/current" && -d "$home/data" && -d "$home/browser_data" ]] || fail "缺少镜像记录或数据"
          compose up -d --wait --wait-timeout 180; exit ;;
  up) [[ ! -e "$home/current" && ! -e "$home/data" && ! -e "$home/browser_data" ]] || fail "数据目录已存在，请核对后使用 update"
      [[ -z $(compose ps -a -q) ]] || fail "已有同名项目" ;;
  update) [[ -f "$home/current" && -d "$home/data" && -d "$home/browser_data" ]] || fail "请检查原安装目录" ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
src=$tmp/src
if [[ -n ${NC_YD_SOURCE:-} ]]; then
  src=$NC_YD_SOURCE
else
  prepare "$src"
fi
tree=$(git -C "$src" rev-parse 'HEAD^{tree}')
# 独立 bundle 与按固定上游 prepare 的基础树均已验证，归档只取核对过的树。
case "$tree" in
  61b8ce9bfe47bf0290bfe73c9fb8d9f37a16a2d0|0bce1fc339cecb565a5713b1b46870d2a12321f3) ;;
  *) fail "源码版本不匹配，拒绝构建" ;;
esac
mkdir "$tmp/context"
git -C "$src" archive "$tree" | tar -x -C "$tmp/context"
git -C "$tmp/context" apply "$here/order-title.patch"
git -C "$tmp/context" apply --unidiff-zero "$here/nc-v117.patch"
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
revision=$(cat "$here/order-title.patch" "$here/nc-v117.patch" | git hash-object --stdin)
image=nc-ydisks:$(printf '%s' "$tree-$revision-nc-v1.8.2" | git hash-object --stdin)
docker build --build-arg "BUILD_TIME=$built" --label "org.opencontainers.image.created=$built" \
  --label "org.opencontainers.image.revision=$tree" --label "nc.order-patch=$revision" \
  --build-arg APP_VERSION=nc-v1.8.2 --build-arg "VCS_REF=$tree" \
  -t "$image" -f "$tmp/context/Dockerfile.debian13" "$tmp/context"
if [[ $1 == build ]]; then exit 0; fi
compose config -q
if [[ $1 == update ]]; then
  mkdir -p "$home/backups"
  backup=$(mktemp "$home/backups/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
  compose stop
  if ! tar -C "$home" -czf "$backup" current data browser_data || ! tar -tzf "$backup" >/dev/null; then
    echo '备份失败，重新启动原容器' >&2
    compose start
    exit 1
  fi
  mv "$backup" "$backup.tar.gz"
  echo "可恢复备份 $backup.tar.gz"
fi
mkdir -p "$home/data" "$home/browser_data"
export NC_YD_IMAGE="$image"
echo "$image" >"$home/current.next"
mv -f "$home/current.next" "$home/current"
if ! compose up -d --wait --wait-timeout 180; then
  compose stop
  fail "新容器未通过检查，已尝试停止，请核对日志和备份后再恢复"
fi
echo 'Ydisks 在本机 http://127.0.0.1:59188 运行。请单独核对 NC 的销售开关。'
