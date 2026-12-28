# Ydisks 源码补丁 · NC V1.6

针对 [Christ9038/Ydisks-Xianyu-Helper](https://github.com/Christ9038/Ydisks-Xianyu-Helper/tree/f540c7a2dac8f8cf1c2d502997d7a48646070028) 的独立改动。上游代码及文档遵循本目录的 LICENSE 与 NOTICE。补丁涉及令牌权限、后台节流、订单确认、档期编辑、前端权限选项、OpenAPI 和测试。没有打包上游的编译产物。不要将补丁用于其他版本或直接覆盖正在运行的程序。

## 在隔离目录构建

从 VPS- 源码根目录启动。需 Git、Node.js、npm 和符合上游 go.mod 的 Go 工具链（本次构建用 Go 1.26.6）。以下命令只构建和测试，不启动销售服务。

```sh
set -eu
patch="$PWD/integrations/ydisks/nc-v16.patch"
work="$(mktemp -d)"
git clone --no-checkout https://github.com/Christ9038/Ydisks-Xianyu-Helper.git "$work/yd"
cd "$work/yd"
git checkout --detach f540c7a2dac8f8cf1c2d502997d7a48646070028
git apply --check "$patch"
git apply "$patch"
(cd frontend && npm ci --ignore-scripts && npm run build)
go test -count=1 -run '^TestNC' ./internal/server ./internal/application/orders ./internal/xianyu/mtop
go test -count=1 -run '^TestOpenAPIOperationsHaveContractScenarios$/^(postNCConsign|putNCSpecs)$' ./internal/server
go build -o "$work/ydisks-nc" ./cmd/server
echo "$work/ydisks-nc"
```

## 接口约定

限后台受信任的 Bearer 令牌。原有权限不含新增操作。适配器携带的发货回执来自 NC，Ydisks 依赖该适配器核实邮件结果，不能独立向 SMTP 验证。勿把令牌提供给客服模型、浏览器页面或买家。

| 接口 | 权限 | 处理 |
|---|---|---|
| `POST /api/v1/orders/{order_id}/nc-consign` | `nc:consign` | 核对店铺、买家、商品、金额、数量和规格，刷新订单，再按 status_only 确认。只接受 sent 和正整数 revision。已发货或已完成返回 already_shipped。 |
| `PUT /api/v1/items/{cookie_id}/{item_id}/nc-specs` | `nc:specs` | 对照最新详情核实 expected 中全部键、日期、价格、数量。按 add 和 remove 调整规格，保留未删除规格的键。 |
| 原有库存读写 | `items:read` / `items:manage` | 后台适配器加 `X-NC-Background: 1`，沿用上游后台请求节流。 |

只在本地模拟服务验证，对平台接口变动、商品类目限制、平台审核及真实送达不做保证。上游全量路由测试包含外部登录请求，隔离验证仅运行指定场景。回退时先停止适配器，复核待处理任务并撤销令牌，用原版构建产物替换。已完成的发货、库存或规格变更不会随代码回退自动撤销。

[返回 NC 接入说明](../../YDISKS.md)
