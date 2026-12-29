#!/usr/bin/env bash
# 只运行本机模拟店铺，禁止扩大为上游全量测试。
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
src=$(cd -- "${1:?请指定已集成 NC 的 Ydisks 源码目录}" && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export NC_TEST_DRIVER="$here/testdata/driver.py"
NC_TEST_PYTHON=$("${PYTHON:-python3}" -c 'import sys; print(sys.executable)')
export NC_TEST_PYTHON
"$NC_TEST_PYTHON" - "$src" "$here" >"$tmp/overlay.json" <<'PY'
import json, sys
target = sys.argv[1] + '/internal/server/nc_panel_test.go'
json.dump({'Replace': {target: sys.argv[2] + '/testdata/nc_panel_test.go'}}, sys.stdout)
PY
cd "$src"
go test -count=1 -timeout 180s -overlay="$tmp/overlay.json" -run '^TestNCPanelHTTP$' -v ./internal/server | tee "$tmp/results"
for scenario in success failure price handoff assistant renewal multi; do
  grep -Fq -- "--- PASS: TestNCPanelHTTP/$scenario " "$tmp/results"
done
