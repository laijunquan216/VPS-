# VPS 自动重置与 PT 部署面板

轻量 Web 面板，用于统一管理多台 VPS 的定时重置、SSH 自动化任务、流量统计与通知。

## 快速安装

```bash
git clone https://github.com/laijunquan216/VPS-.git /opt/vps-panel-src
cd /opt/vps-panel-src
sudo bash install_panel.sh
```

安装后：
- 访问：`http://<你的服务器IP>:5000`
- 服务：`vps-panel.service`
- 查看状态：`systemctl status vps-panel.service`
- 查看日志：`journalctl -u vps-panel.service -f`

更新：

```bash
cd /opt/vps-panel-src
git pull
sudo bash install_panel.sh
```

## 核心功能

- 三个页面：`服务器详情`、`服务器设置`、`面板管理`。
- 全局任务：重置任务 + SSH任务2 + SSH任务3（一次配置，多机复用）。
- 定时重置：按每台服务器自定义 `重置日 + 时/分` 执行。
- 强容错队列：串行执行、失败可重试（可配置次数与退避秒数）、重启后自动恢复未完成任务。
- 状态控制：续租中自动跳过定时重置；支持已出租/未出租标记。
- 自动密码处理：
  - DD 重装命令 `InstallNET.sh -pwd` 自动替换随机 root 密码并回写。
  - SSH任务2 固定 `-p` 自动替换为随机 12 位密码。
- 内置 Agent 流量统计：显示上传/下载/总流量（按重置周期）。
- 邮件通知：
  - 支持 SMTP 配置 + 测试邮件按钮。
  - 定时重置按同一时间批次合并发送一封汇总邮件（成功/失败/跳过）。
- 备份与恢复：支持面板数据导出/导入迁移。
- 面板登录保护：默认密码 `admin`，可在面板管理页修改。

## 使用要点

### 1) DD 重装密码自动注入
当重置任务中包含 `InstallNET.sh -pwd` 时，面板会自动注入随机密码并回写服务器密码字段。

### 2) Agent 上报地址
请在全局任务中正确填写“面板公网地址（Agent上报地址）”，例如：

```text
http://你的面板IP:5000
```

否则远端 VPS 无法回传流量数据。

### 3) 邮件通知说明
- 手动“立即执行”：按单台任务结果记录。
- 定时任务：同一时刻触发的服务器会合并成一封汇总邮件，避免刷屏。

## 环境变量

- `VPS_PANEL_DB`：数据库路径（默认 `panel.db`）
- `FLASK_SECRET`：会话密钥（至少 64 字符随机值，`install_panel.sh` 会自动生成并写入 `.env`）
- `PANEL_CREDENTIAL_KEY`：凭据加密密钥（Fernet 密钥，必填；`install_panel.sh` 会自动生成并写入 `/opt/vps-panel/.env`，权限 `600`，升级时自动保留）
- `PANEL_HOST`：监听地址（`install_panel.sh` 默认 `127.0.0.1`）
- `PANEL_PORT`：监听端口（默认 `5000`，生产由 `waitress` 提供 WSGI 服务）
- `PANEL_VT_ALLOWED_ROOTS`：允许本机 VT 数据打包的目录白名单（逗号分隔绝对路径）；默认仅允许已保存的 `local_vt_data_path` 及其子目录
- `UPLOADED_FILE_URL_TTL_SECONDS`：`/files/<filename>` 签名下载链接有效期（秒，默认 `86400` 即 24 小时）
- `PANEL_TRUST_PROXY`：是否信任反向代理传入的 `X-Forwarded-For`（默认 `0`；仅在 Nginx/Caddy 等可信反代后设为 `1`）
- `LOGIN_MAX_FAILURES` / `LOGIN_BASE_LOCK_SECONDS`：登录防爆破阈值与基础锁定时长（默认连续失败 `5` 次锁定 `900` 秒并逐级加倍）
- `SSH_RECONNECT_TIMEOUT_SECONDS`：重连超时秒数（默认 `1800`）
- `SSH_RETRY_INTERVAL_SECONDS`：重连重试间隔秒数（默认 `15`）
- `POST_REINSTALL_WAIT_SECONDS`：DD命令后台启动后首次等待秒数（默认 `30`）
- `BIN_REINSTALL_REBOOT_DELAY_SECONDS`：兼容旧版本变量名；未设置时会跟随 `POST_REINSTALL_WAIT_SECONDS`
- `DD_NEW_PASSWORD_GRACE_SECONDS`：DD后仅用新密码重连的宽限秒数（默认 `900`），超时后会尝试旧密码判定是否重置失败
- `DEFAULT_MAX_RETRIES`：默认重试次数（默认 `2`）
- `DEFAULT_RETRY_BACKOFF_SECONDS`：默认退避秒数（默认 `60,180`）

## 常见问题

### 1) 更新后源码目录丢失
请固定使用 `/opt/vps-panel-src`，不要放在 `/tmp`（重启可能被清空）。

### 2) 缺少 venv/pip
Debian/Ubuntu 可执行：
- 支持重置结果邮件通知：可配置 SMTP（host/port/user/password）与收件人，并支持“邮箱测试”按钮。
- 定时重置时邮件会按批次合并发送：同一时刻触发的服务器在全部完成后统一发一封汇总邮件（成功/失败/续租跳过）。
- 当重置任务是 `InstallNET.sh -pwd` 时，会自动生成随机 root 密码并回写到面板。
- 重装后重连会优先尝试新生成密码，同时回退尝试旧密码；若最终可登录密码与预设不同，会自动回写面板。
- 系统会自动纠正常见中文引号（“”‘’），避免命令粘贴后执行异常。
- SSH任务执行时会自动设置 `TERM=xterm`，并清理 ANSI 颜色控制符；`tput`、虚拟化提示、防火墙放行建议等非致命告警会归类为提示，不再误报为错误。
- SSH任务2中的 `-p` 参数会在每次执行时自动替换为随机 12 位密码，避免固定密码。
- 服务器详情摘要支持“一键复制结果”。
- `服务器设置` 中完整任务日志改为按服务器分组展示，并支持折叠/展开查看。
- `面板管理` 支持数据备份下载与恢复，便于迁移到新服务器。
- 新增面板登录密码保护（初始密码 `admin`），可在 `面板管理` 页面修改。
- `服务器详情` 页面展示运行状态、摘要信息和一键执行入口，任务启动后状态会显示“执行中”。
- 多台服务器同一时段触发时会进入队列按顺序依次执行，避免面板主机并发过高导致失败（状态会先显示“排队中”再进入“执行中”）。
- 新增强容错重试机制：每台服务器可设置失败重试次数与退避秒数（例如 `60,180`），仅网络类可重试错误会自动重试；状态会显示 `重试中`。
- 队列任务已持久化到数据库，面板重启后会自动恢复未完成任务。
- 每台服务器可单独配置重置时间（时/分），不再固定为凌晨 01:00。
- `服务器详情` 每台服务器新增“是否续租”开关：开启续租后将跳过该服务器的定时重置；关闭后恢复按计划重置。
- `服务器详情` 支持“已出租/未出租”状态切换，并以卡片底色区分：未出租浅绿、已出租浅红，便于快速管理。
- `服务器设置` 支持手动填写“排序序号”，可自定义服务器显示顺序（序号越小越靠前）。
- `服务器详情` 移动端布局已优化（导航换行、卡片化展示、按钮栅格），安卓浏览器可更正常显示。
- 规则说明：`到期自动重置` 仅表示“允许进入定时重置流程”；若该服务器在详情页被切为`续租中`，则会被优先跳过，不会自动重置。

## 配置

可通过环境变量配置：

- `VPS_PANEL_DB`：数据库路径，默认 `panel.db`
- `CHECK_INTERVAL_MINUTES`：计划任务检测间隔（分钟），默认 `60`
- `FLASK_SECRET`：Flask 会话密钥（务必修改）
- `PANEL_HOST`：监听地址，默认 `0.0.0.0`
- `PANEL_PORT`：监听端口，默认 `5000`

## 安全建议（强烈建议）

1. 请把面板放在仅你可访问的管理机上（配合安全组/IP 白名单）。
2. 初次部署后妥善保管 `/opt/vps-panel/.env` 中的 `FLASK_SECRET` 与 `PANEL_CREDENTIAL_KEY`（文件权限 `600`）。
3. 建议反向代理到 HTTPS（Nginx/Caddy）。
4. 脚本中避免打印敏感 Token（日志会保存输出）。

### 凭据加密与备份恢复说明

- **加密范围**：数据库中的 `servers.ssh_password`、`global_config.smtp_password`、`scp_accounts.refresh_token`（及历史 `scp_accounts.password`）使用 `cryptography.fernet.Fernet` 加密后存储，密文以 `enc:fernet:v1:` 为前缀；页面表单（设置页）不再回填 SMTP 密码与 SSH 密码，留空保存表示保留原值（服务器详情页仍保留明文 root 密码显示以便发货）。
- **密钥位置**：加密密钥 `PANEL_CREDENTIAL_KEY` 独立存放在数据库之外的 `/opt/vps-panel/.env` 中（权限 `600`）。通过 `install_panel.sh` 安装时会自动生成，后续升级会自动保留已有密钥，不会覆盖。
- **旧库自动迁移**：首次升级启动时，面板会自动将旧 `panel.db` 中的明文凭据就地加密；若 `PANEL_CREDENTIAL_KEY` 缺失、格式错误或与密文不匹配，启动会直接报错并中止，不会静默清空或写坏凭据。
- **密钥丢失后果**：`PANEL_CREDENTIAL_KEY` 一旦丢失且无备份，数据库中已加密的 SSH 密码、SMTP 密码与 SCP Refresh Token 将**无法解密**，只能重新录入凭据并重新进行 Netcup OIDC 授权。请务必与数据库分开妥善备份 `.env` 中的该密钥。
- **备份与恢复注意事项**：
  - 手动下载与定时邮件发送的 JSON 备份均**不含明文凭据**（凭据以密文导出）。
  - 迁移或恢复到新机器时，必须**同时迁移旧机器 `.env` 中的 `PANEL_CREDENTIAL_KEY`**，否则无法恢复或解密备份中的凭据（校验失败会在清空当前库之前直接报错）。
  - 旧版明文 JSON 备份仍兼容导入，导入时会自动使用当前 `PANEL_CREDENTIAL_KEY` 加密入库。
- **VT 目录打包与签名下载链接说明**：
  - 本机 VT 数据打包仅允许白名单目录（`PANEL_VT_ALLOWED_ROOTS` 或已保存的 `local_vt_data_path` 及其子目录），通过 `realpath` 校验且不跟随指向白名单外的符号链接。首次在新目录打包前，请先在 `.env` 中配置 `PANEL_VT_ALLOWED_ROOTS`。
  - `/files/<filename>` 签名链接现已带有效期（`exp` 参数，默认 24 小时）。**升级后旧版永不过期的签名链接将立即失效**；面板在执行 SSH 任务 2 注入链接时会自动生成新的有效签名链接，不影响正常部署流程。
- **登录防爆破与生产 WSGI**：
  - `/login` 按来源 IP 限制连续失败次数（默认 5 次锁定 15 分钟，再次触发逐级加倍，登录成功自动清零）；仅当 `PANEL_TRUST_PROXY=1` 时读取 `X-Forwarded-For`。
  - 管理面板与公开库存页均改由 `waitress` 提供生产 WSGI 服务，升级时需通过 `install_panel.sh`（或 `pip install -r requirements.txt`）安装 `waitress`。

## 注意事项

1. DD 系统命令可能导致机器重启、断开 SSH，这是预期行为。
2. 受目标机器网络、镜像源、系统兼容性影响，DD/安装脚本可能失败，请从日志排查。


## 常见安装问题

### 报错：`ensurepip is not available` / `python3-venv` 缺失

这个项目的安装脚本现在会自动尝试安装 `python3-venv` 和 `python3-pip`（Debian/Ubuntu 会走 `apt-get`）。
如果你的系统源有问题，也可以手动执行：

```bash
sudo apt-get update
sudo apt-get install -y python3-venv python3-pip
```

### 3) 服务异常

```bash
systemctl status vps-panel.service --no-pager
journalctl -u vps-panel.service -n 200 --no-pager
sudo systemctl restart vps-panel.service
```

### 4) 每月重置前自检（推荐）

可在重置前 5 分钟执行下面脚本，提前确认：
- 本轮应触发服务器清单
- DB 写锁状态
- 邮件配置是否齐全

```bash
cd /opt/vps-panel-src
python3 scripts/monthly_reset_precheck.py --db /opt/vps-panel/panel.db --target "2026-03-13 01:00"
```

不传 `--target` 时，默认检查“当前分钟”对应轮次。

## Netcup 限速面板 V1.0 / V1.1

更新主控时在源码目录执行 `git pull --ff-only` 和 `sudo bash install_panel.sh`。安装脚本保留凭据加密密钥并复制部署模块。更新本身不会接管任何 VPS。

1. 在「服务器设置 → 限速面板自动部署」填写目标 VPS 能访问、证书有效的主控机 HTTPS 根地址。已有 HTTPS 上报地址会作为默认值。保存后可按需开启 PT 部署联动、发货邮件附带面板地址。两个开关初始均关闭。
2. 在「服务器详情 → 限速面板」选择「一键安装并注入密钥」。新装端口随机选取 20000–60000，也可指定。需要 root SSH、IPv4、Python 3.8+、Docker 和 Compose。Debian/Ubuntu 缺少 Docker 或 Compose 时尝试从 apt 安装。请按需限制面板端口的访问来源，公网登录建议使用 HTTPS 反代。
3. 新装默认采用本轮成功 PT 安装的 Vertex 密码。主控无法核对记录时，可在「首次安装选项」指定登录密码。容器启动后先仅监控，检查 qB、Vertex、Client ID 和 HR/保留分类后再决定是否启用托管。限速状态超过 3 小时未更新会显示待核实。
4. 旧实例需为单机 `netcup-monitor`，标准挂载 `/root/netcup-monitor/data:/app/data`，单个 IPv4 端口映射到容器 5000。旧版本请先点「更新面板」再注入。更新保留登录密码和配置，按标准模板重建容器，不沿用额外容器参数和 Docker Socket。自定义部署请先核对挂载。主控使用 `/root/netcup-monitor/vps-monitor.json`，请勿再用旧 Compose 文件启动同名服务。
5. 详情摘要、一键复制和已开启联动的发货邮件只追加面板地址。新装默认使用上方 Vertex 密码，原有自定义密码不变。卸载保留数据并撤销自动密钥。迁移主控后如缺少有效密钥，重新注入即可。

自动部署密钥仅可读取本机状态，PT 配置使用 SSH 标准输入传送。手动密钥仍拥有所选实例的 PT 读取权限，请勿跨租户共享。首次部署沿用面板已保存的 SSH 目标，成功后固定主机指纹。面板触发系统重装会清除旧绑定。新版本镜像按固定摘要拉取，若 GHCR 不允许匿名访问，则从同一提交下载经过 SHA-256 校验的必要文件并在目标机本地构建。

限速任务使用独立的表和后台队列，同一台服务器的重置与限速任务互斥，不写重置结果或修改上次重置时间。自动联动只在 PT 成功后执行，单独 DD/API 重装不触发。安装失败不重复重置系统，查看弹窗中的错误后可单独重试。部署变更前在目标机目录下生成受限的 backup-* 配置备份。备份含旧配置，按需在服务器上管理其保留期限。

### 巡检与单机采样

新版主控启动时会为已有部署记录且 IP 一致的服务器一次性设置 10 分钟的 SCP 当月流量采样间隔。新装成功后同样按单机设置，全局值不变。以后仍可手动调整。卸载或重装系统时，若该机仍为 10 分钟，恢复之前的单机值（0 表示继承全局）。「应用全局采样设置到所有服务器」仍会清除所有单机覆盖。

已有实例在主控「服务器详情 → 限速面板 → 更新面板」升级后启用新版巡检。已配置实例启动即执行一次只读巡检，不触发删种、RSS 修改或额外通知。仅安装且尚未绑定的实例在绑定后巡检。正常巡检间隔仍为 5 分钟，页面显示最近一次实际结束的时间。主控不可用或采样过期会显示状态未知。

### 自定义发货

「服务器设置 → 发货模板」支持编辑纯文本、插入变量和示例预览。请用变量代替真实密码。用双层方括号包住可选内容，例如 `[[限速面板 {限速地址}]]`，缺少变量时整段隐藏。未开启邮件附带限速地址时，邮件中的该段也会隐藏。恢复默认后需点保存。

保存后，详情、一键复制、手动和定时发货会重新渲染当前服务器的标准安装摘要，不改历史任务和原始输出。无法识别的旧摘要和错误信息沿用原展示方式。
