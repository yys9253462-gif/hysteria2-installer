# Hysteria 2 一键部署与管理脚本

[![GitHub License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu%20%7C%20CentOS-success.svg)](#)
[![Hysteria Version](https://img.shields.io/badge/Hysteria-v2.x-orange.svg)](https://v2.hysteria.network/)

**Hysteria 2** 官方服务端一键部署脚本，自带 Web 控制台、多用户管理与集群接入，针对高丢包与 UDP QoS 环境做了优化。

## ✨ 功能

- **Hysteria 2 主协议**：官方二进制（amd64 / arm64 / armv7），默认开启端口跳跃（UDP 20000-40000）与 Salamander 混淆；证书支持自签、已有证书或域名自动申请 Let's Encrypt。
- **备用通道（可选，网页一键启停）**：
  - **VLESS-Reality**（TCP）：借用大厂证书握手，无需域名；
  - **VMess-WS-TLS**、**VLESS Encryption**（后量子密钥交换）、**AnyTLS**：需要域名与可信证书；
  - **VLESS-XHTTP**（支持 HTTP/2 与 HTTP/3 QUIC，双模切换）：TLS 模式同端口并行监听 TCP（HTTP/2）与 UDP（HTTP/3），优先选用 Cloudflare 兼容端口并避开跳跃区间，支持过 CDN；Reality 模式免域名免证书支持 HTTP/2 直连。原生计入用户已用流量，Clash（Mihomo）订阅自动纳入；官方原版 sing-box 暂未原生支持，不下发至 `sing-box.json`；
  - **TUIC v5**（QUIC / UDP，sing-box 承载）：需要域名与可信证书，端口自动从 41000-49999 选取（避开端口跳跃区间），云安全组需放行该 UDP 端口。
  - 订阅里与 Hy2 一起下发，Clash / sing-box 用 url-test 自动择优，UDP 被限时自动走 TCP。
  - ⚠️ **AnyTLS 和 TUIC v5 都不计入用户已用流量，也不占用「同时在线 IP」名额**。两者由独立的 sing-box 服务承载，目前不提供所需的逐用户统计。停用、到期或超额时仍会收回登录凭据。仅使用这两种协议不会触发按用户流量计算的限额，计费场景请优先使用 Hy2 或 Xray 协议。
- **核心管理页**：集中查看 Hysteria 2 / Xray / sing-box / GOST / WARP / AmneziaWG 的安装状态、版本与服务状态，Xray 与 sing-box（AnyTLS / TUIC 共用）可在此安装 / 卸载。
- **扩展服务**：GOST 入站代理（SOCKS5 / HTTP / HTTPS）、Cloudflare WARP 分流（AI 站点走干净出口）、AmneziaWG 抗 DPI VPN。
- **多用户**：每个用户独立的到期时间、流量额度、同时在线 IP 限制，按真实流量计量；停用 / 到期 / 超额 / 删除即时在所有协议上收回并断开现有连接。
- **集群节点**：内置 REST API，可接入 Teyir 控制台或发卡商城，支持整机流量超额停用 / 恢复。
- **安全下载**：所有核心都从官方发布下载并校验 SHA256；面板与脚本更新先锁定到具体 commit 并逐文件核对，失败不会覆盖现有版本，更新后健康检查不过会自动回滚。

## 🚀 安装

以 `root` 运行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/hysteria2-installer/main/install.sh)
```

> `raw.githubusercontent.com` 有几分钟 CDN 缓存，刚更新过的话稍等再执行。

### 免交互安装

```bash
HY2_CERT_TYPE=3 HY2_DOMAIN=hy2.example.com HY2_EMAIL=me@example.com bash install.sh install
```

| 环境变量 | 说明 |
| :--- | :--- |
| `HY2_PORT` | UDP 监听端口，留空自动选取 |
| `HY2_PASSWORD` | 机主账号密码，留空自动生成 |
| `HY2_NODE_NAME` | 订阅节点自定义名称（可选，例如 `HK\香港`、`JP\日本`，最多 64 字符；留空沿用已有设置或使用默认名称） |
| `HY2_CERT_TYPE` | `1` 自签 / `2` 指定证书文件（交互选择；免交互用下面的 `HY2_CUSTOM_CERT_FILE`）/ `3` 域名申请 Let's Encrypt / `4` 扫描本机已有证书 |
| `HY2_DOMAIN` | 域名（SNI），`HY2_CERT_TYPE=3` 时必填 |
| `HY2_EMAIL` | Let's Encrypt 通知邮箱 |
| `HY2_PRESERVE_PORTAL` | 已装过时是否沿用门户（凭据、API Key、用户）：`1` 默认保留，`0` 重建 |
| `HY2_CUSTOM_CERT_FILE` + `HY2_CUSTOM_KEY_FILE` | 免交互使用已有证书：两个文件都要可读、未过期且互相配对；域名取 `HY2_DOMAIN`，缺省用公网 IP |
| `HY2_CUSTOM_INSECURE` | 配合上一项：证书不被客户端信任（如自签）时设 `1`，订阅里会带上跳过校验 |
| `HY2_CF_TOKEN` | 80 / 443 被占时改用 DNS API 签发：Cloudflare API Token（推荐，需该域名的 DNS 编辑权限） |
| `HY2_CF_KEY` + `HY2_CF_EMAIL` | 同上，Cloudflare Global API Key 写法 |
| `HY2_ALICLOUD_KEY` + `HY2_ALICLOUD_SECRET` | 同上，阿里云 AccessKey（两项都要） |
| `HY2_DP_TOKEN` | 同上，DuckDNS Token |
| `HY2_REGEN_SELF_SIGNED` | `1` 强制重新生成自签证书（默认沿用现有证书，pin 不变，已发放的链接不失效） |
| `HY2_LOG_LEVEL` | Hysteria 日志级别：`debug` / `info`（默认）/ `warn` / `error` |
| `HY2_ALLOW_CUSTOM_CORE_REPLACE` | `1` 允许用官方核心覆盖当前的定制核心（默认拒绝，避免丢掉定制补丁） |
| `HY2_NODE_MODE` | 只接受留空或 `2`（商城版）；单机私密模式已移除 |
| `HY2_APT_ETC_DIR` | 依赖安装时扫描/禁用光盘源与补全镜像源所用的 APT 配置目录，默认 `/etc/apt`（常规环境留空即可，亦用于自定义目录或离线测试） |
| `HY2_OS_RELEASE_FILE` | 依赖安装时识别 Debian / Ubuntu 发行版与代号所读取的系统信息文件，默认 `/etc/os-release`（常规环境留空即可，亦用于自定义路径或离线测试） |

### 用域名申请证书

证书方式选 `3` 前，先把域名 A 记录指向本机，并在云安全组放行 **TCP 80** 和安装结束时显示的**订阅端口**。脚本会先校验 DNS 解析，不指向本机时默认中止。

80 端口已被 **Nginx** 占用时会自动借 Nginx 签发：该域名已有站点就用 acme.sh 的 `--nginx` 模式（不改动原配置），没有则新增一份独立的验证配置；Nginx 现有配置有错时不会动它，签发失败会撤掉新增的配置。借 Nginx 走不通或被其它程序占用时，会尝试用 acme.sh 的 DNS API 签发（需提供 DNS 服务商凭据）。

## 📋 管理

再次执行脚本即可打开管理菜单：

```
  1. 重新安装 Hysteria 2          9. 启动服务
  2. 更新 Hysteria 2 核心         10. 停止服务
  3. 查看信息页地址和登录凭据      11. 重启服务
  4. 重新修改配置                 12. 查看实时日志
  5. 安装 WARP 出口               13. 彻底卸载
  6. 安装 GOST 入站代理            14. 刷新信息页与订阅
  7. 安装 AmneziaWG               15. 重启门户
  8. AmneziaWG 管理               16. 显示接入 Teyir 控制台的信息
  0. 退出
```

已安装时第 1 / 4 项默认**沿用现有门户**，用户与控制台接入不受影响。

常用命令：

| 命令 | 功能 |
| :--- | :--- |
| `bash install.sh install` | 免交互安装 / 重装（参数见上方「免交互安装」的环境变量；已装机时默认沿用现有门户与证书） |
| `bash install.sh info` | 显示信息页地址与登录凭据 |
| `bash install.sh refresh-page` | 刷新信息页与订阅，不改配置 |
| `bash install.sh status` / `restart` | 查看 Hysteria 2 与门户的运行状态（任一不在运行时退出码非零，可直接用于监控）/ 重启 Hysteria 2 |
| `bash install.sh update` | 更新 Hysteria 2 核心 |
| `bash install.sh uninstall` | 彻底卸载 |
| `bash install.sh awg-install --line 3 --endpoint vpn.example.com --client phone` | 免交互安装 AmneziaWG |
| `bash install.sh awg-menu` / `awg-status` / `awg-update` / `awg-uninstall` | AmneziaWG 管理 |
| `bash install.sh awg <子命令>` | 直接调用底层工具 `hy2-awgctl`，如 `bash install.sh awg peer-list --json`；会重启服务的 `install` / `update` / `resync` 在流量超额停用期间会被拒绝 |

AmneziaWG 的底层工具是 `hy2-awgctl`（`peer-add`、`peer-del`、`qr`、`client-conf`、`update --line 2` 等）。注意：AWG 端口不能落在 20000-40000（会被端口跳跃规则劫持），默认从 50000-59000 选取；切换 2.x / 3.x 协议线会让已发放的客户端配置全部失效。

## Web 控制中心

在「系统与版本」中选择「一键更新面板」即可更新门户。面板和 Hysteria 2 核心分别更新。更新前请保留终端访问方式，确认服务有足够内存完成下载和语法校验。如果出现 502，先检查 `journalctl -u hysteria-portal --since "10 minutes ago"` 和 `systemctl show hysteria-portal -p MemoryMax -p MemorySwapMax`，确认服务恢复后再核对版本。

桌面端可以收起侧栏，手机端点左上角打开菜单。用顶部的「快速查找」或 `Ctrl+K`（Mac 用 `⌘K`）搜索页面、协议和服务。按方向键选择，回车打开，Esc 关闭。搜索只使用导航名称和关键词，不会读取账号和密钥。原有的页面书签继续有效。

「节点导入」展示有效用户、用户累计流量、节点限额使用比例和证书剩余时间。点指标可进入相应管理页，点二维码可放大。「用户管理」的实时速率图从第二次有效采样开始显示，保留最近 24 次采样。

登录页、控制中心和个人订阅页都支持深色模式，主题偏好保存在本机。节点导入页和个人订阅页的「隐藏凭据」只遮住当前页的连接信息，复制和下载仍然可用。地址栏、剪贴板和下载的文件仍可能包含敏感信息，请勿公开分享。

## 📲 客户端

安装结束会显示私密信息页地址和登录凭据，登录后可以：

- 扫码或复制 `hysteria2://` 链接（v2rayN、NekoBox、Shadowrocket 等）；
- 复制 Clash.Meta / Mihomo 订阅地址，或下载 sing-box 配置；
- 在「用户管理」里点击「专属连接」获取个人订阅页（免登录，只能看自己的配置）。

## 🔗 接入 Teyir 控制台

**完整网页联动**需要四项信息。请在安装器菜单 **16「显示接入 Teyir 控制台的信息」** 或网页的「接入 Teyir 控制台」卡片查看带随机路径的门户地址、门户用户名、门户密码和 API Key，并在控制台的节点门户绑定界面填写。支持粘贴凭据 JSON 的界面也可以使用节点上的 `/etc/hysteria/portal-access.json`。仅在受信终端和控制台中使用，切勿公开分享。

**基础 API 登记**只需要 API 根地址和 API Key。`panel-join.py` 读取这两项，并可随节点名提交至 `POST /api/nodes`。根地址不带随机管理路径。脚本不会读取或上报网页密码，需使用网页操作的节点还须按上面的步骤补充绑定。

```bash
curl -fsSLO https://raw.githubusercontent.com/yys9253462-gif/hysteria2-installer/main/panel-join.py
python3 panel-join.py    # 在私有终端查看登记信息，输出包含节点 API Key
```

如需直接登记，先将示例中的控制台地址改为自己的 HTTPS 地址。在 Bash 子 shell 中隐藏输入管理员令牌，结束后变量随子 shell 退出。

```bash
(
  read -rsp '管理员令牌 ' PANEL_ADMIN_TOKEN || exit 1
  export PANEL_ADMIN_TOKEN
  python3 panel-join.py --register --panel https://panel.example.com
)
```

### REST API

请求头 `Authorization: Bearer <API Key>`，请求体 JSON，每秒最多 50 次。

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| POST | `/api/v1/users/create` | 开户（同名则更新） |
| POST | `/api/v1/users/update` | 改密码 / 到期 / IP 限制 / 状态 / 专属节点名称 |
| POST | `/api/v1/users/renew` | 续期、加流量 |
| POST | `/api/v1/users/set_status` | 启用 / 停用 |
| POST | `/api/v1/users/delete` | 注销 |
| POST | `/api/v1/users/ip-deny` | 跨节点设备上限：下发超额 IP（整份替换，带有效期） |
| GET / POST | `/api/v1/users/list` | 全部用户及用量 |
| GET | `/api/v1/users/get/<user_id>` | 单个用户 |
| GET / POST | `/api/v1/proxy-services/list`、`add`、`delete` | GOST 入站代理 |
| GET | `/api/v1/node/meta`、`node/traffic` | 节点参数、网卡累计流量 |
| POST | `/api/v1/node/suspend` | 整机超额停用 / 恢复 |
| GET | `/api/v1/capabilities`、`speedtest` | 节点能力、三网延迟 |
| GET | `/api/v1/unlock-check` | 节点本机检测流媒体 / AI 服务解锁情况 |
| GET | `/api/health` | 存活探针（无需鉴权） |

> 各协议的启停（Reality / VMess / VLESS Encryption / XHTTP / AnyTLS / TUIC v5）与核心安装都在**网页控制台**里，
> 走 Basic / 会话鉴权，不在上表的 Bearer 通道内。`capabilities` 会返回各协议是否安装、是否启用。

撤销类操作要确认旧连接已断开才返回成功，做不到时返回 503 并在后台重试。

## ⚙️ 文件位置

| 路径 | 内容 |
| :--- | :--- |
| `/etc/hysteria/config.yaml` | Hysteria 2 服务端配置 |
| `/etc/hysteria/client_meta.json` | 域名、端口、密码、证书信任方式 |
| `/etc/hysteria/portal*.py`、`usage-meter-*.py` | 门户程序（6 个文件，面板可自更新） |
| `/etc/hysteria/portal.json` | 用户、协议配置、计量数据（0600） |
| `/etc/hysteria/portal-access.json` | 门户地址、登录凭据、API Key |
| `/etc/hysteria/xray.json` | Reality / VMess / VLESS Encryption / VLESS-XHTTP（HTTP/2 与 HTTP/3） |
| `/etc/hysteria/anytls.json` | AnyTLS（sing-box） |
| `/etc/hysteria/tuic.json` | TUIC v5（sing-box） |
| `/etc/hysteria/gost.yml` | GOST 代理 |
| `/etc/wireguard/` | WARP（wgcf / wireproxy） |
| `/etc/amnezia/amneziawg/` | AmneziaWG |

## 🔒 安全说明

- 门户只监听 `127.0.0.1`，由 Hysteria 在订阅端口上做 HTTPS 转发；门户同时是 Hysteria 的鉴权后端，门户停了用户就连不上。
- 页面路径与登录密码都是 256-bit 随机值（凭据文件丢失后自动重建的密码也一样）；会话 cookie 为 `HttpOnly`、`SameSite=Strict`，经 HTTPS 访问时带 `Secure`（运维用 `ssh -L` 以 HTTP 直连门户时不带，否则浏览器会丢弃它、登录后反复跳回登录页）。
- 网页、API、`/auth`、登录各自限流；代理用户无法访问节点本机、内网与云元数据地址。
- 下载校验的摘要与产物来自同一上游发布，挡得住镜像和中间人篡改，挡不住上游账号本身被攻破。
- GitHub 匿名 API 每 IP 每小时 60 次；同一台机器上其它程序也在调用时，面板的版本检测与更新会失败。可把一个**无任何权限的** GitHub token 写入 `/etc/hysteria/github-token`（权限 0600），面板与安装脚本只在访问 `api.github.com` 时带上它，额度提高到每小时 5000 次。

## 🧰 辅助脚本

| 脚本 | 用途 |
| :--- | :--- |
| `panel-join.py` | 打印或登记 Teyir 基础 API 信息 |
| `fix_cert_chain.sh` | 修复只有叶证书导致的 `x509: certificate signed by unknown authority` |
| `alpine2debian.sh` | 把 Alpine 救援环境刷成 Debian 12 |
| `reinstall-debian13.sh` | 从 Alpine 救援环境重装 Debian 13 |

> ⚠️ 两个重装脚本会清空整块系统盘。本脚本依赖 systemd，不支持 OpenRC 的 Alpine。

## 🛠️ 开发

```bash
bash -n install.sh
HY2_CORE_OPERATION_LOCK=/tmp/hy2-core.lock python3 -m unittest discover -s tests -p 'test_*.py'
```

改代码前请先读 [AGENTS.md](AGENTS.md)。

## 📄 许可证

[MIT License](LICENSE)
