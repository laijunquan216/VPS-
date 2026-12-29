# Ydisks nc-v1.8.2 × NC V1.17.1

从 NC 开发分支的源码根目录执行。首次使用先做隔离联调。安装 Ydisks 不会替你启用 NC 自动销售。上游原版镜像没有 NC 的两个专用权限。

## 先验证，不使用闲鱼账号

管理脚本构建时对临时源码应用 order-title.patch 和 nc-v117.patch，重编译订单页。镜像标签综合源码树和补丁版本，健康页 commit 对应基础源码树，镜像 nc.order-patch 标签记录补丁。旧镜像无需为 NC 只读检测升级。

销售页面检查需要 Node，浏览器检查还需要 Playwright 和 Chromium。Linux 需要 Git、Bash、与上游 go.mod 对应的 Go 工具链及已安装 NC requirements.txt 的 Python。这里使用 Go 1.26.6。以下两种方式任选其一。

**已有独立仓库包**。把解压出的 Ydisks-NC-v1.8.bundle 放到 NC 源码的上一级目录。

```bash
git clone ../Ydisks-NC-v1.8.bundle ../ydisks-nc
export NC_YD_SOURCE="$(cd ../ydisks-nc && pwd)"
bash integrations/ydisks/manage.sh verify "$NC_YD_SOURCE"
```

**仅有 NC 源码**。prepare 从锁定的上游版本创建独立分支，依次应用 nc-v16.patch、nc-v18.patch 并提交到本地。必须使用新目录。也可设置 NC_YD_BASE 指向该版本未打补丁的本地 Git 仓库。此方式构建镜像时重新编译前端，不要直接使用上游附带的旧静态资源。

```bash
unset NC_YD_SOURCE
bash integrations/ydisks/manage.sh prepare ../ydisks-nc
bash integrations/ydisks/manage.sh verify ../ydisks-nc
```

若未激活 NC 的虚拟环境，可在命令前指定 `PYTHON=/绝对路径/.venv/bin/python`。首次运行可能需要下载依赖。verify 将测试文件临时注入 Go 编译过程，调用 NC 后台表单及定时任务，并通过回环 HTTP 访问 Ydisks 的真实路由、鉴权和临时数据库。闲鱼操作、买家及邮件使用测试替身。测试不读取正式店铺数据，不验证真实平台的写入许可或邮件送达。

| 子测试 | 预期结果 |
| --- | --- |
| multi | 2 件合计 144 元，复核后只发一封邮件，附教程，确认一次 |
| split | 三笔 72 元订单分别复核，合并一封邮件，附教程，分三轮确认不同单号 |
| success | 现货 3 台下调到 1 台，移除零库存旧日期、新增 1 月 26 日并回读。买家确认邮箱后模拟发送一次，平台确认一次 |
| failure | 模拟发信失败，禁止确认平台发货 |
| price | 72.00 元商品实付 72.01 元，拦截接单与发信 |
| handoff | 人工接管会话，不自动发消息或邮件 |
| renewal | 模拟续租，核对延长结果及重复处理保护 |
| assistant | 只开客服，买家询问现货。核对商品型号与价格，多轮仅发送一条聊天消息，不发邮件、不确认发货 |

客服复用 V1.8 的本地会话查询和文本发送接口，无须新增 Ydisks 补丁。详见 [客服使用与权限](../../YDISKS.md)。

## Docker 安装与更新

需要支持 `up --wait` 的 Docker Compose v2、BuildKit、flock 和 tar。以下操作管理单台主机的独立 Ydisks 服务，项目名固定为 nc-ydisks。不要复用上游的数据目录。默认持久化位置为 `$HOME/.local/share/nc-ydisks`，可在首次安装前指定绝对目录 NC_YD_HOME，以后始终用相同的用户和目录执行。

```bash
bash integrations/ydisks/manage.sh up
bash integrations/ydisks/manage.sh status
```

up 仅用于首次安装。只想构建时用 build。设置了 NC_YD_SOURCE 时，脚本接受已核对的独立包或 prepare 基础树，忽略工作区改动。未设置时，脚本从固定上游源码和本分支补丁重新构建。不会拉取最新上游代码。首次构建需要联网下载镜像、依赖和浏览器运行环境。

1. 端口只绑定 127.0.0.1。远程电脑通过 SSH 转发 `ssh -N -L 59188:127.0.0.1:59188 用户@服务器`，再打开 [本机页面](http://127.0.0.1:59188) 设置管理员密码。
2. 同机、非容器运行的 NC 在 **工具 → 销售与客服 → 自动销售** 填 `http://127.0.0.1:59188`。若 NC 在另一台主机或容器内，不能照填此地址。请使用经验证的私有 HTTPS 入口。
3. 需要真实店铺时才绑定账号并按[开关权限表](../../YDISKS.md)创建专用令牌。使用平台确认发货需启用 Ydisks 账号的自动发货及自动确认，并排除同商品的其他发货规则。检查 NC 邮件配置。保存草稿后先模拟，不要同时启动独立命令行适配器。

更新前在 NC 暂停联动，核对已提交的邮件队列与未完成订单。更新 NC 开发分支后，按版本更换 NC_YD_SOURCE 或取消此变量，再执行以下命令。

```bash
bash integrations/ydisks/manage.sh update
```

更新先构建，再停旧容器，备份 current、data、browser_data 至 backups，校验压缩包后启动并等待健康检查。备份包含密钥和会话，按敏感数据保管。构建失败不会停止原服务。备份失败时尝试重启旧容器。新服务未通过健康检查时尝试停止容器，保留备份以便人工恢复。旧镜像请保留到验收完成。

**回退**。先暂停联动，执行 `bash integrations/ydisks/manage.sh stop`。在数据目录将当前 data、browser_data、current 移至另一安全目录留存，将匹配的备份解压回原位置，确保 current 指向的旧镜像仍在本机。执行 `bash integrations/ydisks/manage.sh resume`，复核订单、库存、发信结果后再考虑恢复联动。外部已完成的动作无法通过恢复文件撤销。NC 面板代码回退基线为 V1.7 的 `c0a3f7c`，须另存 NC 数据库、加密密钥和店铺任务记录。

部署顺序可用 `bash integrations/ydisks/testdata/deploy.sh "$NC_YD_SOURCE"` 配合独立仓库包或 prepare 输出目录在临时目录测试。该测试模拟 Docker 命令，不启动容器。

## 手工构建与接口说明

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
git apply "$(dirname "$patch")/nc-v18.patch"
git apply --unidiff-zero "$(dirname "$patch")/nc-v117.patch"
(cd frontend && npm ci --ignore-scripts && npm run build)
go test -count=1 -run '^TestNC' ./internal/nccontract ./internal/server ./internal/application/orders ./internal/xianyu/mtop
go test -count=1 -run '^TestOpenAPIOperationsHaveContractScenarios$/^(postNCConsign|putNCSpecs)$' ./internal/server
go build -o "$work/ydisks-nc" ./cmd/server
echo "$work/ydisks-nc"
```

## 接口约定

限后台受信任的 Bearer 令牌。原有权限不含新增操作。适配器携带的发货回执来自 NC，Ydisks 依赖该适配器核实邮件结果，不能独立向 SMTP 验证。勿把令牌提供给客服模型、浏览器页面或买家。

| 接口 | 权限 | 处理 |
|---|---|---|
| `POST /api/v1/orders/{order_id}/nc-check` | `nc:consign` | delivery=check，逐笔刷新，不执行发货。仅 success=true 且 status=payable 时继续。quantity 为字符串 1–10，默认 1，金额为该订单实付总分。 |
| `POST /api/v1/orders/{order_id}/nc-consign` | `nc:consign` | 核对店铺、买家、商品、金额、数量和规格，刷新订单，再按 status_only 确认。只接受 sent 和正整数 revision。已发货或已完成返回 already_shipped。 |
| `PUT /api/v1/items/{cookie_id}/{item_id}/nc-specs` | `nc:specs` | 对照最新详情核实 expected 中全部键、日期、价格、数量。按 add 和 remove 调整规格，保留未删除规格的键。 |
| 原有库存读写 | `items:read` / `items:manage` | 后台适配器加 `X-NC-Background: 1`，沿用上游后台请求节流。 |

只在本地模拟服务验证，对平台接口变动、商品类目限制、平台审核及真实送达不做保证。上游全量路由测试包含外部登录请求，隔离验证仅运行指定场景。回退时先停止适配器，复核待处理任务并撤销令牌，用原版构建产物替换。已完成的发货、库存或规格变更不会随代码回退自动撤销。

[返回 NC 接入说明](../../YDISKS.md)
