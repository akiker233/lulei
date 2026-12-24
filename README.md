# 路垒 Lulei

运行在单台 VPS 上的多站点反向代理面板。Go 提供管理界面，SQLite 保存站点，OpenResty 负责转发、缓存和执行封禁。

<img src="web/static/logo.png" alt="路垒 Logo" width="128">

## 第一版功能

- 在同一个后台新增、编辑、暂停和删除站点。每个站点可绑定多个完整域名或一级通配域名。内容来自 HTTP(S) 源站或 VPS 的本地静态目录。
- 按“站点 + 客户端 IP”统计请求，超过阈值后自动临时封禁。封禁期间响应 HTTP 429 和 `Retry-After`，到期自动解除。改变请求头里的 IP 不会重置计数。同一 IP 在其他站点有独立计数。
- 可开启每 IP 并发限制、单请求下载限速和公开目录缓存。缓存默认关闭，所有站点共享 1 GB 目标上限。带 Cookie、Authorization、Range 或 Upgrade 的请求跳过缓存。站点停用时缓存文件会按正常回收策略清理。
- 支持本地 PEM 证书、HTTP 到 HTTPS 跳转、源站 HTTPS 验证及 WebSocket 转发。HTTP-01 验证目录可给外部 ACME 客户端使用。
- 后台默认监听回环地址。对外监听时启用 HTTPS，并配置面板访问地址。保存前让 OpenResty 检查配置，确认新配置已生效后才提交 SQLite 变更。

封禁状态保存在 OpenResty 共享内存里，常规配置重载会保留状态，重启进程后重新计数。自动封禁以站点为范围，默认同一 IP 在 10 秒窗口内超过 180 次请求时封禁 120 秒。站点还有一条 300 请求/秒的总量保护。触发封禁可在服务日志中查到站点编号、客户端 IP 和时长。

路垒面向直接接收访客流量的节点。如果额外套了一层 CDN 或代理，当前版本会按上游代理的实际连接 IP 计数，需要在启用前评估这一拓扑。应用层限制挡不住已经占满线路的流量攻击。通用 WAF 规则库留待后续版本。

## 防护与流量

- **路径防护**按站点和路径设置阈值，匹配的是归一化后的路径段。比如 `/api` 可以匹配 `/api/search`，不会匹配 `/apiary`。多个规则命中时采用最长前缀。观察模式记录超限，拦截模式按路径规则和客户端 IP 临时封禁。可以给单条规则加精确 IP 白名单。
- **安全事件**按站点查询观察和封禁记录，可手动解除当前实例中尚未结束的封禁。事件最多保留最近 7 天、5000 条；客户端地址和路径用于排查，不收集请求正文、查询参数和 Cookie。
- **流量预算**每 10 秒采集，按天持久化。全机读取 Linux 默认公网网卡的收发字节，单站统计 OpenResty 收到与送出的客户端 HTTP 字节。单站用量是定位用的估算，服务商账单是计费依据。全机默认 500 GB，可以调整账单起始日，并补录部署之前的本期用量。
- 到达额度的 70% 时显示告警，到达单站或全机额度的 85% 时执行为该站显式选择的路径动作。可以只告警、限制单请求下载速度或暂停指定路径。暂停返回 HTTP 503。统计是按周期采样的，适合预留余量。
- **流量防刷**给站点的指定路径设置每 IP 上限、所有 IP 合计上限，或同时启用两项。按固定窗口统计 HTTP 响应正文，最长路径前缀优先。超过额度的响应会中止，同一窗口内额度耗尽的新请求返回 HTTP 429。计数保留在 OpenResty 共享内存中，配置重载会保留，进程重启后重置。计数不包括 WebSocket、上传和 HTTP 响应头。
- **站外告警**支持企业微信群机器人、通用 HTTPS JSON Webhook 和 SMTP 邮件。在「设置 → 站外告警」可同时启用一个 Webhook 和一个收件邮箱，分别查看发送结果和发送测试消息。邮件使用公网 SMTP 服务器，支持 TLS 和 STARTTLS。可接收流量预算 70% / 85%、证书到期、申请或续期失败、等待手动 DNS 验证的通知。各渠道独立去重和重试，面板隐藏已保存的 Webhook 地址和 SMTP 授权码。

## 部署到 Linux VPS

### 从发行版安装

适用于使用 systemd 的 Linux amd64 和 arm64。先安装 [OpenResty 官方软件包](https://openresty.org/en/linux-packages.html)，再执行以下命令。安装脚本会下载 GitHub Release、校验 SHA-256，并注册 systemd 服务。

```sh
curl -fL -o install.sh https://raw.githubusercontent.com/akiker233/lulei/main/install.sh
sudo bash install.sh
```

初次安装会把随机管理密码写入 `/etc/lulei.env`。用户名为 `admin`，默认可通过 SSH 转发访问管理端口 8090。

运行 `sudo lulei` 或 `sudo luleictl` 打开管理菜单，支持查看状态、启停、更新、卸载以及修改登录账号和密码。修改登录信息会重启正在运行的服务。原有命令也可直接调用。

```sh
sudo lulei
sudo luleictl status
sudo luleictl logs -f
sudo luleictl username
sudo luleictl password
sudo luleictl restart
sudo luleictl update
sudo luleictl update --version v0.1.0
sudo luleictl uninstall
```

更新会保留现有服务文件和环境配置。启动检查失败时会恢复原程序。卸载会移除程序和 systemd 服务，并保留 `/var/lib/lulei` 和 `/etc/lulei.env`。离线安装可以使用 `sudo bash install.sh --archive /path/lulei-linux-amd64.tar.gz`，同时将对应的 `.sha256` 放在安装包旁。

### 从源码安装

先安装 [OpenResty 官方软件包](https://openresty.org/en/linux-packages.html)。路垒会自行启动一套 OpenResty，先确认 80、443、8090 和 9081 没有被其他服务占用。已有服务占用端口时，可以先用下表中的环境变量在其他端口试跑。

在 VPS 上有 Go 1.25 或更新版本时，可在项目目录编译。也可以把对应 Linux 架构的二进制和 `deploy/lulei.service` 复制到 VPS，先把二进制命名为 `lulei`，再从 `useradd` 开始。

```sh
go build -trimpath -o lulei .
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin lulei
sudo install -m 0755 lulei /usr/local/bin/lulei
sudo install -m 0755 manage.sh /usr/local/bin/luleictl
sudo install -d -m 0755 /usr/local/lib/lulei
sudo install -m 0755 install.sh /usr/local/lib/lulei/install.sh
(git describe --tags --always 2>/dev/null || printf 'source\n') | sudo tee /usr/local/lib/lulei/VERSION
sudo install -m 0644 deploy/lulei.service /etc/systemd/system/lulei.service
sudo test -e /etc/lulei.env || sudo install -m 0600 /dev/null /etc/lulei.env
sudoedit /etc/lulei.env
```

初次部署时，在 `/etc/lulei.env` 写入一行 `LULEI_ADMIN_PASSWORD=你的长随机密码`，至少 16 个字符。系统服务示例使用 `/usr/bin/openresty`，如果 OpenResty 安装在其他路径，需相应修改服务文件中的启动参数和重载命令。

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lulei
sudo journalctl -u lulei -n 40 --no-pager
```

在**本地电脑**打开 SSH 隧道，再访问 `http://127.0.0.1:8090` 的登录页。用户名为 `admin`，密码为刚才设置的值。登录状态在 12 小时后或服务重启时失效，也可以从后台右上角退出。

```sh
ssh -N -L 8090:127.0.0.1:8090 user@your-vps
```

点击「添加站点」，填写站点域名和源站地址，再把要访问的域名解析到 VPS。源站地址可以是本机其他端口，也可以是远端地址。若源站依赖原域名识别站点，勾选「保留访问域名回源」。域名只采用 ASCII 写法，国际化域名填其 Punycode。

### 通配域名和静态文件

- 在「站点域名」中每行填写一个域名，第一行为主域名。每个站点最多 32 个域名。填 `*.example.com` 可以接住 `blog.example.com` 或 `img.example.com`。根域名 `example.com` 和更深的 `a.b.example.com` 可单独添加。完整域名优先于通配规则。同站域名共用该站点的防护和流量设置，缓存按实际访问域名区分。
- 直接提供本地静态文件时，清空 HTTP(S) 源站地址，在「静态文件目录」填部署产物目录，例如 `/var/www/my-site`。服务自动查找 `index.html`，隐藏路径和符号链接不对外提供。静态文件本身就在节点上，可以清空代理缓存路径。
- Linux 默认允许发布 `/srv/www` 和 `/var/www` 下的目录。使用其他目录时，将允许发布的路径写入 `LULEI_STATIC_ROOTS`，并赋予 `lulei` 用户读取权限。请指向公开静态产物，避免把项目源码、证书或环境文件放进去。

### HTTPS

在面板打开「证书 → 导入 PEM」，粘贴 PEM 证书链与私钥。编辑各个站点，勾选「启用 HTTPS」，在「HTTPS 证书」中选用这份证书。通配证书和多域名证书可以跨站点共用，保存时会校验覆盖域名。

证书列表会显示从证书读取的签发机构名称，并标注自签名证书。在「证书 → 管理」中，可以重命名、下载证书链或导出含私钥的 ZIP。替换手动导入的 PEM 时会校验关联站点和管理面板的访问地址。ACME 证书可重命名。若要更换域名或验证方式，请先申请新证书，再切换关联配置。删除 ACME 证书会停止对应的续期任务。

### 管理面板证书

在「设置 → 管理面板 HTTPS」选择证书并填写访问地址，保存后运行 `sudo lulei restart` 生效。证书须覆盖填写的域名或 IP。选择已托管的 ACME 证书后，管理面板会随签发或续期加载新证书。选择「使用服务配置」可恢复从服务环境变量读取证书和访问地址。

#### 自动申请与续期

在「证书 → 自动申请」填写名称、邮箱和域名。通配域名可选 Cloudflare DNS-01 或手动 DNS-01。若一张证书需要同时覆盖根域名和子域名，把 `example.com` 和 `*.example.com` 都填上。

- **Cloudflare DNS-01** 在「设置 → DNS 服务商」保存仅授权到目标区域的 API Token，权限为 Zone Read 和 DNS Edit。面板 Token 优先用于新申请和续期。未配置时，旧任务仍可使用原先保存的 Token，也支持服务端的 `LULEI_ACME_CLOUDFLARE_TOKEN_FILE`。
- **华为云 DNS-01** 在同一设置页填写区域、Access Key ID 和 Secret Access Key，申请时选择「华为云 DNS-01」。请使用有目标公有域名 DNS 权限的访问密钥。
- **手动 DNS-01** 使用任何可添加 TXT 记录的 DNS 服务，无需 API Token。在 DNS 服务商处添加证书页显示的全部记录。若记录名相同，每个值各建一条。等待记录生效后，返回路垒点击「已添加 TXT，开始验证」。证书到续期时路垒会发起新申请，若 CA 要求再次验证，证书页会显示待添加的新记录。
- **HTTP-01** 适用于普通域名。公网 80 端口的 `/.well-known/acme-challenge/` 必须到达路垒的 HTTP 监听器。已有其他入口占用 80 时，可以在原入口转发这一验证路径，或选择 DNS-01。
- 签发后可在站点或面板 HTTPS 中选择证书。「设置 → 续期与时区」可设置提前续期天数和执行时刻。提前天数填 0 时，沿用有效期剩约三分之一、最多提前 30 天的策略。执行时刻以配置的时区解释，安排在目标续期时间之前最接近的时刻。临近到期时尽快处理。签发失败时保留原证书，可修正设置中的凭据再重试。
- 配置 IANA 时区（例如 `Asia/Shanghai`）后，证书、续期、安全事件和告警时间会在面板显示为该时区并标注偏移。流量账期统计继续以服务器日期为准。

默认使用 Let's Encrypt 正式环境。隔离测试可配置 `LULEI_ACME_DIRECTORY` 和 `LULEI_ACME_CA_FILE`。备份自动证书时，需要保留 SQLite、`certificates` 和 `acme-private`。

将证书链和私钥分别放到 `/var/lib/lulei/tls/<站点域名>/fullchain.pem`、`privkey.pem`，保证 `lulei` 服务用户可以读取。然后在面板勾选「启用 HTTPS」。使用 Certbot 等工具的 HTTP-01 webroot 模式时，webroot 为 `/var/lib/lulei/acme`，80 端口需能从公网访问。替换 PEM 文件后运行 `sudo systemctl reload lulei`。

通配站点 `*.example.com` 的证书目录为 `/var/lib/lulei/tls/_wildcard.example.com/`。使用 Let's Encrypt 等 ACME 服务签发通配证书时，选择 DNS-01 验证。

### 常用环境变量

| 变量 | 默认值或作用 |
| --- | --- |
| `LULEI_ADMIN_PASSWORD` | 必填，至少 16 个字符 |
| `LULEI_ADMIN_USERNAME` | 管理员账号，默认为 `admin` |
| `LULEI_OPENRESTY` | `openresty`，服务文件使用 `/usr/bin/openresty` |
| `LULEI_DATA` | 直接运行时为 `./data`，系统服务为 `/var/lib/lulei` |
| `LULEI_HTTP_PORT` / `LULEI_HTTPS_PORT` | `80` / `443` |
| `LULEI_ADMIN_PORT` / `LULEI_CONTROL_PORT` | `8090` / `9081`，控制接口固定监听 `127.0.0.1` |
| `LULEI_ADMIN_BIND` | 默认 `127.0.0.1`，设为 `0.0.0.0` 时监听所有 IPv4 网卡 |
| `LULEI_ADMIN_HOST` | 对外访问面板用的域名或 IP，不带端口，必须与证书匹配 |
| `LULEI_ADMIN_TLS_CERT` / `LULEI_ADMIN_TLS_KEY` | 面板自己的 PEM 证书和私钥，需由服务用户读取，对外监听时必填 |
| `LULEI_BIND` / `LULEI_IPV6` | `0.0.0.0` / `false`，启用 IPv6 后另监听 IPv6 公网地址 |
| `LULEI_CA_FILE` | HTTPS 源站的 CA 证书文件，优先自动检测常见 Linux 路径 |
| `LULEI_STATIC_ROOTS` | Linux 默认 `/srv/www:/var/www`，多个允许发布的目录以冒号分隔 |
| `LULEI_TRAFFIC_INTERFACE` | Linux 公网计量网卡。省略时使用默认 IPv4 路由的网卡 |

## 本地验证

集成测试会启动两个本地源站及一套临时 OpenResty，验证站点隔离、缓存、自动封禁和解除，以及配置错误时旧站点继续工作。在 PowerShell 指向安装好的 OpenResty 后运行：

```powershell
$env:LULEI_TEST_OPENRESTY = 'C:/path/to/openresty/nginx.exe'
go test -count=1 -v ./...
```

Linux 下让 `LULEI_TEST_OPENRESTY` 指向 `/usr/bin/openresty`。测试只用本机回环地址和临时端口。
