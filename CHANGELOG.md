## 门户 3.0 — 新增 VLESS-XHTTP 备用通道（TLS/Reality 双模，全面支持 HTTP/2 与 HTTP/3 QUIC）

- 门户「备用通道与网络加速」新增独立 `XHTTP` 子页（管理写接口 `POST /<token>/manage-xhttp`、状态读接口 `GET /<token>/xhttp-status`），复用共享 `xray.service` 单进程与用户真实流量计量：
  - **TLS 模式（支持 HTTP/2 + HTTP/3 双开与 Cloudflare CDN）**：复用节点域名完整可信证书链，在同一空闲端口上以托管双入站 `vless-xhttp-in`（TCP，`alpn: ["h2", "http/1.1"]`）与 `vless-xhttp-h3-in`（UDP，`alpn: ["h3"]`）并行承载 HTTP/2 与 HTTP/3 QUIC，支持选择 `both`/`h2`/`h3`、传输模式 `auto`/`packet-up`/`stream-up`/`stream-one` 与可选 CDN 优选连接地址；选口优先 Cloudflare 兼容 HTTPS 端口并硬拦 `20000-40000` 及自定义跳跃区间，防火墙自动同步放行与精准回收 TCP/UDP 规则。
  - **Reality 模式（免域名免证书 HTTP/2 直连）**：无域名或自签证书节点一键可用，独立维护 X25519 密钥对与 `short_id`（支持面板重置且不连坐原有 Reality 配置），明确提示 Reality 仅支持 HTTP/2（TCP），杜绝空头配置。
- 订阅与生态全链路接入：直链支持 HTTP/2 与 HTTP/3 双直链与双二维码预览，自动并入 `clash.yaml`（Mihomo `network: xhttp` + `xhttp-opts`，不叠 `smux`）的 `url-test` 组、个人分享页、专属连接弹窗与 `/api/v1/users/create` 回包；为防止原版 `sing-box` 报未知传输字段导致整份订阅加载失败，`sing-box.json` 默认不下发 `xhttp` 节点；`/api/v1/capabilities` 白名单暴露公开参数（绝不外泄 Reality 私钥）；同步接入用户撤权同步、启动恢复、核心卸载占用守卫、整机超额停用/恢复及 `install.sh` 端口避让与卸载清理。

## 门户 2.99 — 自定义订阅节点名称（支持节点默认与按用户覆盖）

- 控制中心「节点导入」页新增「订阅节点名称」卡片（对应认证写接口 `POST /<token>/node-name`），支持中文与 `HK\香港`、`JP\日本` 等分组前缀，保存后自动同步 `hysteria2://` 直链、二维码、`clash.yaml`、`sing-box.json` 及客户端订阅标题头 `profile-title`，留空即可一键恢复默认命名。
- 用户管理支持按用户单独设置专属节点名称（创建用户表单、「专属连接」弹窗实时修改接口 `POST /<token>/user-node-name` 以及集群接口 `/api/v1/users/create`、`/api/v1/users/update`），按「用户专属名称 > 节点默认自定义名称 > 原有默认名称」优先级生效，且统一同步至全部五类备用协议（Reality、VMess、VLESS-Enc、AnyTLS、TUIC）直链与订阅组，不额外拼接用户名，方便 Clash / Mihomo / Sing-box 按地区前缀分组。
- 安装脚本新增可选环境变量 `HY2_NODE_NAME`（安装前完成控制字符、64 字符长度与客户端保留词校验），并在重装或重新修改配置重写 `client_meta.json` 时自动保留已配置的节点名称；同步在 `/api/v1/capabilities` 与 `/api/v1/node/meta` 公开元数据中暴露清洗后的自定义节点名称。

## 门户 2.98 — 节点概览、快速查找与移动端改版

- 节点导入页增加四个可点击指标与二维码大图。所有页面使用内嵌的雪山湖面插图、统一的颜色和表单样式，适配深色模式与减少动态效果的偏好。
- 快速查找可直达 16 个页面和服务。用户管理页增加最近 24 次有效采样的上下行趋势，缩短翻阅用户、筛选用量与查看限额的路径。
- 调整扩展服务、备用通道、核心管理、控制台接入和版本页的布局。接入凭据和代理密码默认遮挡，个人订阅页也可手动隐藏凭据。
- 面板更新遇到 HTTP 502、503 或 504 时，标记结果尚未确认，提示先检查服务与版本，避免误操作。

## 2026-12-12 — 控制中心与个人订阅页改版，门户 2.97

- 重排节点导入、用户管理、扩展服务、备用通道、核心管理、控制台接入和系统版本页面。桌面支持收起侧栏，手机支持抽屉导航和卡片式列表，已有书签继续可用。
- 登录页、管理端和个人订阅页共用明暗主题，偏好保存在本机。节点导入页可以遮住二维码与链接，剪贴板不可用时会提示手动复制。
- 改善键盘导航、弹窗焦点、用户翻页和窄屏长地址展示。保留脚本内容哈希校验，无需加载外部字体或图标。
- 安装器在替换文件前检查门户实际导入的前端资源，防止新程序混用旧资源。修复网页安装 GOST 时缺少服务文件写入函数的问题。

## 2026-12-08 — 修正四项过度安全限制恢复自签证书访问、带密码出站测试与反代同源兼容，门户 2.96

- 自签证书与裸地址模式绝不下发长期强制加密响应头（`portal.py`，控制中心主程序）：新增 `_host_is_ip_literal()` 与按元信息文件签名缓存的 `_is_self_signed_cert()`，仅在使用正式受信任域名加密访问时下发 `Strict-Transport-Security: max-age=31536000`，彻底消除无域名自签证书安装后被浏览器强制锁死 1 年无法打开控制中心的问题。
- 恢复管理面板新建带账号密码的 `SOCKS5` 落地出站「测试连通」按钮功能（`portal.py`、`portal_assets.py`）：前端 `obTestForm()` 将代理账号密码拆为独立表单字段提交，后端 `_read_ob_probe_params()` 同时支持独立凭据字段与旧版直传格式，并保持通过标准输入 `curl --config -` 传入代理串杜绝进程列表泄密。
- 优化网页写路由同源校验消除外层反代与老核心场景误报 403（`portal.py`）：`_check_web_same_origin()` 严谨兼容浏览器受保护标头 `Sec-Fetch-Site: same-origin`（即使外层反代强加 `no-referrer` 致提交表单发出 `Origin: null` 也不误杀，同时跨站仍严格拦截），兼容明文回源未透传 `X-Forwarded-Proto` 时来自同主机同端口的加密来源，并在 `_is_trusted_proxy_peer()` 中精准支持显式配置的单个可信网关地址 `PORTAL_TRUSTED_CADDY_IP`。
- 放宽已登录管理员后台出站探测对本机回环、局域网与组网代理的支持（`portal.py`）：`_is_blocked_probe_ip()` 与 `_resolve_probe_host()` 保留对高危链路本地/云元数据（`169.254.0.0/16`、`fe80::/10`、`metadata.google.internal`）、未指定、多播与保留地址以及混合元数据域名重绑定的拦截，同时放行管理员自用的本机分流端口与私网/组网落地代理测试（外部客户端节点转发的 22 条私网拒访黑洞维持不变）。

## 2026-12-08 — 修复同源表单来源策略误拦登录与管理写请求，门户 2.95

- 将网页、接口与表单重定向响应的 `Referrer-Policy`（来源引用策略）从 `no-referrer` 调整为 `same-origin`（`portal.py`，控制中心主程序）：修复现代内核浏览器在 `no-referrer` 页面下提交原生登录/登出/管理表单时发出 `Origin: null` 且省略 `Referer` 导致被同源校验误判为跨站写请求返回 `403` 的问题；`same-origin` 既保证同源写请求正常携带真实来源头，又对全部跨站外链保持零来源泄露；同时 `reply()` 支持通过 `extra_headers` 去重覆写 `Referrer-Policy`，使不含写表单且含分享密钥参数的客户专属只读分享页 `/u/<uid>` 与 `awg-conf` 配置下载响应继续维持最严 `no-referrer`。

## 2026-12-07 — 第八十一批七项门户安全加固与私网规则同步，门户 2.94

- 封堵出口公网地址探测服务端请求伪造与域名重绑定漏洞（`portal.py`，控制中心主程序）：新增 `_is_blocked_probe_ip()`、`_resolve_probe_host()`、`_validate_probe_host()`、`_format_curl_resolve_entry()`、`_normalize_http_proxy_url()`、`_resolve_outbound_probe_target()` 与 `validate_outbound_probe_target()`，全面拦截回环、私网、链路本地、云元数据、运营商级共享段（`100.64.0.0/10`）、地址转换前缀（`64:ff9b::/96`、`64:ff9b:1::/48`）、基准测试段（`198.18.0.0/15`）、第四版映射第六版私网及保留主机名（`localhost`/`metadata.google.internal`/`*.local`/`*.internal`）；对多记录混合解析按故障闭合整单拒访，未显式写端口的网页代理补齐标准端口，并在 `detect_outbound_ip()` 通过 `--resolve` 锁定已校验解析地址阻断域名重绑定；直传代理地址禁带凭据符号，已保存出站内部解析保留认证能力但仍严拦内网目标，仅在显式内部标志下豁免旧版回环隧道端口 `127.0.0.1:40000`。
- 升级全协议私网拒访黑洞至 22 条并同步安装脚本全部三处内联规则（`portal.py`、`install.sh`）：在 `PRIVATE_REJECT_RULES`、`XRAY_PRIVATE_REJECT_IPS` 与 `install.sh` 的 `generate_server_config()` 及内嵌 `toggle_warp.sh` 开关全部三处内联访问控制列表中同步补齐 `64:ff9b:1::/48`（本地地址转换段）与 `::ffff:198.18.0.0/111`（映射基准测试段），保持四引擎与安装脚本逐项零漂移。
- 为全部网页管理写路由补齐同源校验防范跨站请求伪造并兼容无会话基础认证运维通道（`portal.py`）：新增 `_parse_origin_tuple()`、`_single_header_str()`、`_check_web_same_origin()` 与 `_verify_web_same_origin()`，在 `do_POST()` 网页管理通道最前端校验 `Origin`/`Referer` 与 `Host` 协议主机端口三元组一致并拒绝重复冲突头与畸形主机头，缺失来源头时仅放行不携带任何浏览器会话凭证的纯基础认证运维面板通道，跨站写请求统一返回 HTTP `403`。
- 收紧门户可信外层网关真实来源地址提取并封堵鉴权接口伪造头（`portal.py`）：新增 `_normalize_ip_literal()` 与 `_extract_web_source_ip()`，仅当转发头末跳精确匹配可信网关（默认 `172.19.0.7`，支持 `PORTAL_TRUSTED_CADDY_IP` 环境变量覆盖）时采信 `X-Caddy-Client-IP`，防前置伪造绕过限流；同步在 `/auth` 接口代理头黑名单补齐 `'X-Caddy-Client-IP'`。
- 为全部六处响应出口统一补齐严格传输安全与权限策略响应标头（`portal.py`）：新增 `_send_transport_security_headers()` 并挂载至全部 6 处 `send_response()` 分支，加密传输下发 `Strict-Transport-Security: max-age=31536000`，全分支下发 `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`。
- 规范网页登录失败状态码为 401 并输出登录审计响应标头对接外层网关冷却与告警（`portal.py`）：抽出 `_parse_login_form_body()` 校验表单请求体，密码错误改返 HTTP `401` 附 `X-Login-Result: invalid_credentials`，限流返 `429` 附 `X-Login-Result: rate_limited`，请求体畸形返 `400`/`413` 附 `X-Login-Result: invalid_payload`，登录成功 `302` 附 `X-Login-Success: admin`。
- 阻断专属用户页路由访问保留用户标识并消除测试正则表达式语法告警（`portal.py`、`tests/test_meter_bundle_guard.py`）：`/u/` 路由命中 `RESERVED_USER_IDS` 直接返回 HTTP `403`；修正 `tests/test_meter_bundle_guard.py` 中 3 处非原始字符串 `\?` 转义，零告警通过严格语法校验。

## 2026-12-05 — 第八十批十项高/中危安全与并发可靠性修复，门户 2.93

- 修复节点总流量限额锁外采样网卡计数遇并发清零或保存触发 64 位回绕误判致全机误熔断（`portal.py`，控制中心主程序）：将 `step_node_traffic_quota()` 与 `_h_post_node_traffic_quota()` 中未显式传参时的当前时间戳采集及 `node_traffic_counters()` 网卡计数采样整体移入 `node_quota_lock` 内部且保持在 `data_lock` 之前（不占全局数据锁，不阻塞 `/auth` 鉴权），彻底杜绝锁外旧采样落后于并发新建基线误判回绕并将全机历史流量灌爆新周期关停 6 个代理服务；同步将 `_h_get_node_traffic_quota()` 调整为先在 `data_lock` 内拷贝限额与用户快照、再于锁外采样网卡计数，与 `_h_get_traffic_speed()` 保持一致。
- 封堵混淆隧道卸载目录守卫连续斜杠与点段绕过防止误删系统受保护目录（`awgctl.sh`，混淆隧道管理脚本）：在 `cmd_uninstall()` 软链检查之后增加完整路径规范化清洗与双保险复核，拒绝含控制字符或任意斜杠/反斜杠点段（`*/./*`、`*/.`、`*/../*`、`*/..` 及反斜杠等价形式）的路径，循环折叠连续分隔符并剥除全部尾部分隔符，规范化后再次校验非符号链接、至少包含两级非空路径段（兼容类 Unix 根路径与视窗盘符测试路径）及完整系统目录黑名单（含 `/`、`/etc`、`/usr`、`/var`、`/home`、`/root`、`/opt`、`/bin`、`/sbin`、`/lib`、`/boot`、`/proc`、`/sys`、`/dev`、`/tmp`、`/run` 等），彻底阻断 `/etc//`、`///`、`/etc/.`、`/etc/./` 穿透执行递归删除。
- 修正门户状态落盘先抢全局数据锁再等跨进程文件锁阻塞全节点鉴权并免疫交叉持锁死锁（`portal.py`）：将 `save_data()` 升级为外层先获取跨进程状态文件锁 `portal_state_file_lock(portal_path.parent)` 再配合 `data_lock.acquire(timeout=0.05)` 短超时礼让退避，拿到锁后短暂执行 `_prepare_save_payload()` 即刻释放 `data_lock` 并在文件锁内完成 `atomic_write_private()` 原子落盘与摘要更新；若普通调用者超时未获 `data_lock` 则先退出文件锁礼让已持 `data_lock` 重入落盘的计量线程并在 5 毫秒后重试，既彻底消除慢盘或外部刷新持有文件锁时阻塞全节点 `/auth`，又在数学上严格打破与计量线程之间的 AB-BA 死锁。
- 为证书运行态重载补齐宿主机第三方服务归属守卫并阻止坏证书触发全机强重载（`portal.py`、`tests/test_batch74_security_and_reliability_guards.py`、`tests/test_cert_trust_heal.py`）：`sync_cert_runtime()` 在重启各非 `hysteria-server` 服务单元前通过 `_unit_owned_for_suspend()` 校验托管归属，命中第三方单元时直接跳过且不计入失败，防止越权重启宿主机第三方 `xray`/`gost`/`sing-box` 及陷入无限重载死循环；`selfheal()` 完整接收 `_resolve_live_cert()` 返回的主体与自签标志并计算 `cert_valid = bool(live_cn or live_sans or live_self_signed)`，仅在配置路径存在且证书解析有效时调用 `sync_cert_runtime()`，阻断截断或损坏半成品证书打瘫 5 协议，同时同步更新旧单测中模拟有效证书的桩返回值。
- 修复混淆隧道同名多条目删除残留运行态公钥后门并补齐回滚重启恢复在线能力（`awgctl.sh`）：`cmd_peer_del()` 改为收集全部同名记录的非空去重合法公钥列表并逐条执行 `peer_apply_live_del`，多条热移除任一失败或同名条目存在缺失/非法公钥时统一触发一次 `awg_restart_service` 全量对齐；`cmd_peer_add()` 与 `cmd_peer_del()` 在热操作前记录原运行态 `was_active`，当热同步失败且 `restore_peer_files` 回滚旧配置成功后，若原在线而当前已停服则立即调用 `awg_restart_service` 恢复服务在线（二次拉起失败明确告警）并确保明文私钥临时备份彻底清零。
- 封堵混淆隧道客户端渲染空混淆参数与畸形地址放行并修正更新流程跨线先覆写后停旧服务缺陷（`awgctl.sh`）：`render_client_config()` 对全部 11 项混淆参数强制非空数字校验（保留 `S4` 合法区间 `^[0-9]{1,5}$`）并在循环中缓存至局部变量供渲染消除重复读盘，对 `priv`/`pub`/`psk` 严格拒绝任意空白与控制字符，对隧道地址 `addr` 严格校验四段 `0-255` 无前导零合法地址；`cmd_update()` 在建立事务快照与退出陷阱后、覆盖二进制与配置之前，若原服务活跃则先用旧二进制与旧配置干净执行 `systemctl stop` 卸除旧接口与旧防火墙规则，再落位新版本并重启。
- 补齐用户配置接口实时分享密钥下发并修复弹窗关闭后晚到回包污染与密钥同步（`portal.py`、`portal_assets.py`，控制中心主程序与前端资产）：`GET /user-config` 路由采用与 `/u/` 路由完全一致的动态密钥源计算当前 `user_view_key()` 并在 200 响应中新增 `share_key` 字段；前端 `closeUserModal()` 递增 `userModalSeq` 拦截关闭后晚到回包写入弹窗，`.btn-user-connect` 收到非空 `json.share_key` 后即时刷新局部 `userKey` 与按钮 `dataset.key` 同步生成最新专属链接与订阅地址。
- 修复用户表单提交与面板自更新触发重载完成前在收尾块提前解锁防重入标志缺陷（`portal_assets.py`、`tests/test_portal_update_wait.py`）：`submitUserForm()` 引入 `reloading` 标记并在重定向或成功分支先置 `reloading = true` 再执行 `location.reload()`，`finally` 仅在 `!reloading` 时恢复 `form._submitting` 与按钮可点击态；`doUpgrade()` 在 `target === 'portal'` 确认面板恢复准备刷新前同步置位 `reloading = true`，彻底消除页面重载完成前连点触发重复提交或二次升级，并同步适配旧单测同进程连续两次模拟场景的重置状态。
- 为混淆隧道前端四类写操作建立跨按钮共享互斥并等待状态刷新完成后再解锁（`portal_assets.py`）：引入跨独立切片安全的共享互斥标志 `globalThis._awgMutating`，在 `[data-awg-del]`、`btnAddAwgPeer`、`btnSwitchAwgLine`、`btnUpdateAwg` 四处写操作入口与确认框返回后统一判重加锁并在 `finally` 解锁；将四处成功分支的 `loadAwgState()` 统一升级为 `await loadAwgState()`，确保 `awgCurrentLine` 与客户端列表刷新完毕后再解锁按钮。
- 补齐节点限额手动刷新互斥与三按钮联动禁用及云端代理规则删除确认防重入和重置共享互斥（`portal_assets.py`）：节点限额 `nqEls.btnRefresh` 点击入口接入 `nqMutating` 守卫，`btnSave` 与 `btnReset` 请求在途联动禁用 `btnSave`/`btnReset`/`btnRefresh` 并在 `finally` 统一恢复；云端代理 `btnResetWarpRules` 接入跨切片安全的 `warpRuleBusy` 共享互斥（确认前后均判重、在途置真、收尾置假），`delWarpRule()` 补齐 `delWarpRule._confirming` 确认弹窗期防重入守卫。

## 2026-12-05 — 第七十九批十项高危安全与重磅中危修复，门户 2.92

- 补齐网页一键安装云端代理整机停用熔断、归属标记、软链防篡改、加密重定向锁定与服务启用校验（`portal.py`，控制中心主程序）：`_h_post_install_warp()` 在持安装锁后与改写配置及状态落盘前双重校验整机停用熔断（涵盖 `unit_suspended('wireproxy')`、`traffic_suspension_active()` 与 `suspend_state(data)`），命中停用即拒绝安装返回 HTTP `409`，严禁拉起 `wireproxy` 与 `hy2-warp-watchdog.timer` 或改写 `data['warp_enabled']`；内嵌安装脚本搬移 `${WG_DIR}/wgcf-profile.conf` 与 `/root/wgcf-profile.conf` 及收紧 `chmod 600 "$WGCF_CONF"` 前均增加非符号链接与 `.hy2-wgcf-owned` 校验，下载落盘 `wgcf` 后安全写入 `/etc/hysteria/.hy2-wgcf-owned` 归属标记，两处探活补齐 `--proto-redir '=https'`（保持 `--max-filesize 65536` 空格写法），并移除吞错 `|| true` 严格核验 `wireproxy` 启用重启活跃态及守护定时器启用结果。
- 修复备用单盒协议撤权同步遇瞬态或超时静默清队并新增盘面待重启追踪（`portal.py`）：`sync_anytls_users()` 与 `sync_tuic_users()` 抽取状态解析 `_singbox_sync_service_state()` 严格区分确定未运行态（`inactive`/`failed`）与非确定瞬态或超时空串（`activating`/`reloading`/`deactivating`/空串/未知），默认生产路径遇非确定态且存在撤权需求或配置缺失时按故障关闭抛出 `RuntimeError`，绝不以 `restart=False` 返回成功并清空待撤销队列；引入模块级线程安全待重启集合 `_singbox_pending_restart`，在 `restart=False` 写盘后按服务与配置路径登记待重启，后续活跃态再同步时即便磁盘 `inbound['users'] == wanted` 或 `force_ids` 非空仍强制执行重启踢断旧长连接，重启确认成功后才清除标记，完整保持显式 `service_active` 回调签名兼容。
- 统一射线事务与五大备用协议启停及在线统计的宿主机第三方单元归属熔断（`portal.py`）：新增受控拒绝异常 `_ForeignUnitError`（映射 HTTP `409`），在 `apply_xray_config_transaction()` 触碰 `systemd` 与配置文件前以及 `_generate_and_apply_reality()`、`Reality`/`VMess`/`VLESS Encryption` 启停与 `_h_post_do_upgrade_impl()` 的 `reality-online` 分支持锁入口统一校验 `xray_unit_foreign()`；在 `_apply_anytls_enable()`、`_h_post_manage_anytls()`、`_apply_tuic_enable()`、`_h_post_manage_tuic()` 持锁入口统一校验 `singbox_unit_foreign()`，检测到宿主机第三方服务单元时立刻返回 `409`，严禁覆写配置、重启、启用或回滚停用第三方服务。
- 修复恢复准入账号残留待撤销队列致误踢或持续报错并隔离改密待踢防绕过（`portal.py`）：新增持久化换密待踢集合 `_pending_password_kicks` 与健壮读取函数 `pending_password_kicks()` 及锁内清理辅助 `_clear_restored_pending_revocation_in_lock()`，仅当改密踢断失败时同步记入 `_pending_password_kicks` 并于 `apply_access()` 踢断成功后一并清理；在 `users/set_status(active=true)`、`users/renew`、`users/update`（未改密）主变更落盘后，若锁内重判 `user_access_allowed(u)` 为真且该用户不在 `_pending_password_kicks` 中，则安全移出 `_pending_revocations`（不遗留空键）并在锁外持久化，消除合法用户被误踢及统计接口抖动持续返 `503`，同时严防改密踢败后借续费跳过旧密码踢断。
- 修复复用既有证书配置不支持行内域名数组与校验前污染全局变量缺陷（`install.sh`，主安装脚本）：`reuse_existing_cert_config()` 的 `acme:` 解析分支兼容行内列表 `domains: [a.example.com, ...]`（取首项并安全剥离单双引号与行内注释），先对候选域名（含 `client_meta.json` 回退）与候选邮箱完成合法性及控制字符校验（优先调用 `is_valid_domain`/`is_valid_email` 并具备零外部依赖内联兜底），全部校验通过后才一次性赋值给全局 `CERT_TYPE`/`SERVER_NAME`/`ACME_EMAIL`/`IS_INSECURE`，任一非法即原样保持全局变量不被污染并返回 `1`。
- 将证书续期重载钩子收敛为托管归属检查脚本防误重启第三方服务与停用复活（`install.sh`）：新增原子写入函数 `hy2_install_cert_reload_hook()` 生成带唯一托管标记与 `0755` 权限的 `/usr/local/bin/hy2-cert-reload.sh`（拒父目录及目标符号链接、`umask 077` 临时文件原子替换），续期触发时先按故障关闭校验整机流量停用态，非停用时重载 `hysteria-server` 并逐一核验 `xray`、`hy2-anytls`、`hy2-tuic`、`gost` 归属为本工具托管非软链单元后才执行 `systemctl try-restart`；`setup_cert_via_nginx()` 与 `setup_cert_via_dns_api()` 两处 `--reloadcmd` 统一收敛至该脚本，`uninstall_all()` 校验非软链与唯一托管标记后安全清理。
- 增强既有反代站点头多形式识别防重复追加并补齐占位页提取与超时回滚重启兜底（`install.sh`）：`setup_cert_via_existing_caddy()` 改用去注释 `awk` 站点头逐项解析，精确兼容 `https://`、`http://`、`:443` 端口后缀、逗号/空白多域名列表及大小写差异，避免重复追加致校验失败；`scrub_caddy_identity()` 同步增强站点头域名提取并过滤无点号子块指令，防止占位页退化为 `localhost`；签发超时回滚段为 `systemctl reload caddy` 补齐 `systemctl restart caddy` 兜底。
- 为拥塞控制切换按钮引入共享互斥与确认防重入并保真状态接口禁用态（`portal_assets.py`，控制中心前端资产）：`checkBbrStatus()` 返回可用算法刷新结果布尔值；`.btn-apply-bbr` 处理器新增共享互斥 `bbrApplyBusy` 与确认期 `bbrConfirming`，请求期间锁定全部 `.btn-apply-bbr` 并快照原禁用态，遇 `409`（非 `401`）同步调用 `checkBbrStatus()` 刷新算法可用性，`finally` 先恢复文案，仅当未成功刷新时按快照还原禁用态，绝不无条件解禁内核不支持的算法按钮。
- 修正云端代理开关收尾顺序先等状态刷新再解锁防弱网连点反向误切与文案卡死（`portal_assets.py`）：将 `btnToggleWarp` 的 `finally` 调整为内层 `try ... catch ... finally` 包裹 `await checkWarpStatus()`，待状态刷新完成后再于文案仍为「切换中...」时恢复 `prevText`，最后解锁 `btnToggleWarp.disabled = false`，杜绝刷新在途按旧样式发反向请求及异常泄漏致文案永久卡死。
- 加固管理页复制按钮防重入与定时器清理并补齐五处重型按钮确认期防重入守卫（`portal_assets.py`、`tests/test_portal_assets_async_seq_reentry_and_svg_guards.py`）：管理页 `[data-copy]` 增加 `button.dataset.copyBusy` 异步防重入、首次点击缓存原文至 `button.dataset.orig`、`clearTimeout(button._restoreTimer)` 防止旧定时器覆写新提示并保留剪贴板兜底；为 `btnInstallWarp`、`installCore`、`uninstallCore`、`btnInstallGost`、`btnDoInstallAwg` 五处补齐弹窗期 `_confirming` 守卫并保留确认后 `disabled` 复核，同步适配既有核心按钮双触发单测夹具。

## 2026-12-05 — 第七十八批十项高危安全与重磅中危修复，门户 2.91

- 封堵域名接口证书凭据命令注入并收紧签发私钥与账户配置权限（`install.sh`，主安装脚本）：在 `setup_cert_via_dns_api()`（域名接口签发证书）中对 `HY2_CF_TOKEN`、`HY2_CF_KEY`、`HY2_ALICLOUD_KEY`、`HY2_ALICLOUD_SECRET`、`HY2_DP_TOKEN` 施加 C 区域严格白名单校验（仅放行 `[A-Za-z0-9._:+/@=-]+`，拦截全部空白、控制字符及脚本元字符）并对 `HY2_CF_EMAIL` 与通知邮箱复用合法邮箱校验，阻断写入 `account.conf` 后在定时续期阶段被外壳引用触发高权限命令执行；将 `setup_cert_via_dns_api()` 与 `setup_cert_via_nginx()`（借反向代理签发证书）全部 `"$acct" --issue` 调用包裹在 `(umask 077; ...)` 中，并在签发成功后对非符号链接的 `account.conf` 与签发私钥强制 `chmod 600`。
- 补齐延迟端口跳跃降级补偿防止全客户端下发不可达跳跃区间断连（`install.sh`）：保持正常成功路径 `generate_server_config` → `setup_system_firewall` → `setup_iptables_port_hopping` → `setup_systemd` → `close_replaced_ports` 顺序不变，在交互安装、重新配置与命令行安装三处主流程记录计划跳跃区间 `_planned_hop`；当 `setup_iptables_port_hopping` 因内核或工具限制降级清空 `HOP_PORT_RANGE` 并返回 `0` 时，立即调用 `_reconcile_skipped_port_hopping()` 原子清空 `client_meta.json` 中的 `hop_port_range`、在门户已安装时调用 `refresh_portal` 移除订阅与直链中的跳跃端口参数，并仅回收刚放行的跳跃区间防火墙规则且绝不动主监听口与订阅口。
- 收敛实境协议选口与密钥校验生成至协议锁临界区并前置发布启用态与最新客户表（`portal.py`，控制中心主程序）：将 `_generate_and_apply_reality()` 中读取旧配置与旧端口、校验并在损坏（非字符串、空、含控制字符或非法字符）时重生成 `private_key`/`public_key`/`short_id`、读取 `xray.json`（射线核心配置）、汇总保留端口与选口整体迁入 `reality_apply_lock`（实境应用锁）内；写入 `xray.json` 前在 `data_lock`（全局数据锁）内深拷贝旧配置并提前发布启用态与同步构造最新准入客户端列表，使并发撤权立即可见并在锁上排队补同步，写配置或写盘失败（目录同步不确定异常除外）按既有增量回滚完整还原内存与磁盘配置，最终返回锁内实际写入的最新客户端列表。
- 加固整机超额停服归属保护防误杀宿主机第三方服务并补齐恢复阶段已卸载单盒协议退役识别（`portal.py`）：新增模块级归属判定辅助 `_unit_owned_for_suspend()` 并接入 `_set_traffic_suspension(True)`、节点限额防复活复核与门户启动重放，当宿主机或虚拟文件系统存在明确属于第三方的 `xray.service`、`gost.service` 或命中 `singbox_unit_foreign` 的 `hy2-anytls`/`hy2-tuic` 单元时跳过停服，未落盘的纯内存单测桩默认放行保持完全兼容；同时在 `_set_traffic_suspension(False)` 的 `_unit_assets_missing()` 与退役候选集中补齐 `hy2-anytls` 与 `hy2-tuic`（单元文件或 `sing-box` 二进制缺失），杜绝卸载单盒核心后解除停服永久卡死熔断态。
- 修复系统防火墙见新工具即跳过传统兜底并增强带修饰前缀末端拒绝规则识别（`install.sh`）：在 `setup_system_firewall()` 的 `nft`（新防火墙工具）处理段引入标志 `_nft_handled`（仅当至少成功解析并处理一条有效入站拦截链时置 `1`），将传统兜底条件由 `! command -v nft` 升级为 `[[ "$_nft_handled" == "0" ]]`，使装有 `nft` 但实际启用传统规则或无有效拦截链的主机正常落入 `iptables`/`ip6tables` 兜底；同时在规则集解析器新增 `is_unconditional_drop()` 剥除 `counter`、`log`、`limit` 等标准无条件修饰前缀以精准识别带前缀末端拒绝规则，且绝不误判 `tcp dport 23 drop` 等条件规则。
- 消除自定义出站列表接口与编辑表单向浏览器明文暴露代理密码并支持编辑保留原密码（`portal.py`、`portal_assets.py`）：后端新增 `_mask_http_outbound_url()` 与 `_sanitize_outbound_for_client()`，在 `_ob_list()` 返回前将 `socks5` 密码清空并附 `has_password`、将 `http` 地址认证密码段脱敏为 `******` 并附 `has_password`；`_ob_manage()` 保存同名已存在出站时，若 `socks5` 留空密码且未传清除标志，或 `http` 地址保留脱敏段且协议、用户名、主机、端口未变，自动保留已存原密码与原认证串；前端 `obFillForm()` 绝不回填明文密码并在 `has_password` 为真时提示「留空保持原密码不变」。
- 统一写入入口传输编码与内容长度校验阻断分块空体执行与请求走私解同步（`portal.py`）：抽出模块级 `_header_values_ci()` 与 `_parse_request_body_length()` 及处理器公共辅助 `_read_request_body_length()`，接入 `do_POST()` 最前端及核心写入子处理器，大小写不敏感兼容标准消息头与普通字典测试桩；同时携带非空 `Transfer-Encoding` 与 `Content-Length` 立即拒绝返回 HTTP `400`，仅携带非空 `Transfer-Encoding` 拒绝返回 HTTP `501` 并强制关闭连接，正常仅带长度头或无两者的请求行为保持不变。
- 为自定义出站管理与云端代理分流引入共享变更互斥锁消除失败回滚抹除并发提交（`portal.py`）：在 `serve()` 中新增共享互斥锁 `egress_mutate_lock` 并严守固定锁序（先申领 `egress_mutate_lock`，内部仅短暂持 `data_lock` 改内存、释 `data_lock` 后执行 `save_data()` 及必要失败回滚，最后释 `egress_mutate_lock` 再写响应）；`_ob_manage()` 与 `_h_post_manage_warp()` 均采用非阻塞申领（孤立单测未注入时回退无锁），并发冲突立即返回 HTTP `409` 中文提示，彻底杜绝请求甲落盘失败回滚抹除请求乙已成功提交的分流或出站规则。
- 修复前端出站删除选中项致分流下拉框置空并补齐五项异步操作跨按钮互斥与确认防重入（`portal_assets.py`，控制中心前端资产）：`renderOutboundRules()` 仅在原选中值仍存在于最新候选列表时恢复，否则显式回退至首个可用出站避免 `<select>` 置空导致添加规则必返 `400`；新增共享异步互斥标志 `obMutating`（全量以 `typeof obMutating !== 'undefined'` 保护以兼容单函数切片单测）统一包裹保存、删出站、删规则、加规则与切模式五处操作，并为删除出站按钮补齐 `dataset.confirming` 确认弹窗防重入守卫。
- 修复射线设备上限路由在后置已有直连标签时重复插入同标签出站导致配置拒载（`usage-meter-xray-config-20261007-v1.py`，射线计量配置模块）：`add_iplimit_routing()` 在首位为托管黑洞需确立默认直连出站时，若后续已存在 `tag == 'direct'` 的自由出站则优先将其提升至首位，若存在非自由协议同名标签则省略首位默认自由出站 `tag` 键，并对冗余重复直连自由出站做幂等去重；`iplimit_routing_ready()` 同步补齐全出站非空 `tag` 唯一性校验，且完整保持 `enable_iplimit_routing()` 就绪跳过重启契约。

## 2026-12-05 — 第七十七批十项高危安全与重磅可靠性修复，门户 2.90

- 封堵入站代理配置损坏凭据退化公网免密开放代理与非法协议降级明文传输漏洞（`portal.py`、`tests/test_runtime_workers_counters_and_gost_config_guards.py`、`tests/test_proxy_services_corrupt.py`，控制中心主程序）：`write_gost_config()` 严格按白名单校验协议类型属于 `('socks5', 'http', 'https')`，非白名单类型向标准错误输出告警并跳过；清洗控制字符并去首尾空白后要求用户名与密码同时非空（超文本与加密超文本代理额外禁止用户名含冒号），任一缺失或非法均按失败闭合跳过该条且绝不写入 `gost.yml`（入站代理配置文件）与 `gost_written_ports`（已写入监听端口表），并将端口去重登记延至全部校验及证书检查通过之后，同步修订固化空凭据行为的旧断言与漏填凭据的旧测试夹具。
- 消除实境设备上限后台线程锁外判态竞态绕过整机熔断并避免误锁退避（`portal.py`）：`reality_iplimit_worker()`（实境设备上限后台线程）在进入 `access_apply_lock`（撤权应用锁）与 `reality_apply_lock`（实境应用锁）之后、调用 `enable_iplimit_routing()` 之前二次复核 `_unit_suspended('xray')` 与 `_systemd_state('xray') != 'active'`，命中停服即标记跳过、释放全部锁后退出本轮且绝不触碰 `xray.json`（射线核心配置）或重启服务，同时将 600 秒退避计时 `enable_retry_at` 延至复核通过之后赋值，防止跳过本轮时误锁 10 分钟。
- 补齐双通道用户注销落盘后立即前置踢断主协议在线会话防止核心锁忙继续占线（`portal.py`）：`/api/v1/users/delete`（集群用户删除接口）与网页管理表单 `_h_post_manage_user(action='delete')` 在 `save_data()`（状态持久化保存，含目录同步不确定异常分支）之后、页面重建与备用协议同步之前，立即调用 `_kick_old_password_sessions(user_id)` 踢断既有主协议在线会话，并完整保留写盘前入队 `_pending_revocations`（待撤权队列）及同步失败返回可重试状态码 `503` 的既有契约。
- 消除访问权限同步冗余全盘落盘并捕获目录同步不确定异常防五条用户接口错返服务端错误（`portal.py`）：`apply_access()` 仅当 `_pending_revocations` 实际发生变化（剩余集合与原集合不同或需移除空键）时才执行 `save_data()`，无待撤权变更时跳过冗余落盘；确需落盘且捕获 `AtomicWriteDurabilityError`（原子写入持久性不确定异常）时，先刷新 `last_enforced_blocked`（最近生效封禁集）避免后台线程每 5 秒高频重试，记录告警日志并返回 `False`，使五条集群用户接口与网页表单统一落入可重试 `503` 而非穿透为 `500`。
- 升级门户防火墙放行支持末端拒绝型输入链并将追加规则改为链首插入（`portal.py`、`tests/test_batch69_portal_security_and_reliability_guards.py`）：对齐主安装脚本逻辑重写 `_nft_input_chains()`（防火墙输入链探测），按表与链缓冲状态收集全部含 `hook input` 且默认策略为 `policy drop` 或链内含无条件末端 `drop`/`reject` 规则的链；`firewall_port()`（端口防火墙控制）放行分支将 `nft add rule` 升级为 `nft insert rule`（插入链首，确保位于末端拒绝规则之前），并同步更新既有回归断言。
- 加固彻底卸载流程保护宿主机第三方共享单盒核心二进制并补齐五处非符号链接守卫（`install.sh`，主安装脚本）：`uninstall_all()`（彻底卸载函数）在删除 `/usr/local/bin/sing-box` 前扫描 `/etc/systemd/system`、`/usr/lib/systemd/system` 与 `/lib/systemd/system` 下全部 `.service` 单元（排除本工具 `hy2-anytls.service` 与 `hy2-tuic.service`），若发现 `sing-box.service` 或任意第三方单元引用 `/usr/local/bin/sing-box` 则仅清本工具单元、保留共享二进制并输出中文告警；同时为 `xray.service`、`hy2-anytls.service`、`hy2-tuic.service`、`/usr/local/bin/xray` 与 `/usr/local/bin/sing-box` 全部补齐 `! -L` 非符号链接守卫。
- 修复借网页反代签发空邮箱参数阻断签发并统一域名大小写规范化与历史残留清理（`install.sh`、`tests/test_install_port_cleanup_leading_zero_and_uninstall_core_update_guards.py`）：`setup_cert_via_nginx()`（借反向代理签发证书）开头统一将域名规范为小写并构造数组 `_ng_acme_args`，仅当邮箱非空时才追加 `--accountemail "$email"` 并在两条签发分支统一展开，`nginx_has_server_name()` 与 `nginx_name_conflict()` 升级为不区分大小写匹配；`setup_cert_via_existing_caddy()`（借既有反代签发证书）校验通过后立即采用小写 `domain="$domain_lc"` 并改用 `grep -qiE` 匹配已有域名块；`uninstall_all()` 清理 `hy2-acme-*.conf` 的域名正则放宽支持 `[A-Za-z0-9]` 以兼容清理历史大写残留验证站点。
- 将备用单盒核心占用判定升级为故障关闭防止配置损坏或服务在役时卸载撕裂业务（`portal.py`）：`_core_users('sing-box')` 对齐 `_core_users('xray')` 的故障关闭口径，当 `_active_anytls_config()`/`_active_tuic_config()` 非空、内存 `anytls_config.enabled is True`/`tuic_config.enabled is True`、`systemctl is-active` 检测到 `hy2-anytls`/`hy2-tuic` 正在运行，或磁盘存在 `anytls.json`/`tuic.json` 且为符号链接、非常规文件、超 4 MiB 或 JSON 顶层损坏时均判定核心仍被占用并拒绝卸载，同时保证无启用、服务未运行且无损坏配置时返回空列表完全兼容空目录卸载。
- 修复云端代理域名增删重置吞掉异步应用报错与开关未授权残留卡死文案（`portal_assets.py`，控制中心前端资产）：在 `addWarpRule()`、`delWarpRule()` 与 `btnResetWarpRules` 三处写路径中，若服务端返回 `json.applying` 且存在 `waitForEgressApply()`，均等待异步轮询完成并捕获弹窗提示后端 `apply_error`，随后统一执行 `checkWarpStatus()` 刷新真实状态；在 `btnToggleWarp` 点击入口记录原按钮文案 `prevText`，于收尾逻辑补齐当文案仍停留在「切换中...」时恢复原文本，防止 `401` 会话过期或状态查询失败导致按钮文案永久卡死。
- 修复证书续期定时器被注释计划任务行绕过导致九十天静默过期与卸载服务残留（`install.sh`）：`hy2_acme_ensure_renew_timer()`（证书续期定时器安装）在检查 `crontab -l` 时先通过 `grep -vE '^[[:space:]]*(#|$)'` 剥除空白行与 `#` 注释行再匹配 `acme.sh --cron`，杜绝被注释旧行跳过安装系统定时器；`uninstall_all()` 对 `hy2-acme-renew.timer` 与 `hy2-acme-renew.service` 分别执行独立的 `! -L`、`-f` 常规文件与 `(hysteria2-installer)` 归属核验后再停用删除，消除 `.service` 独立残留与软链误删风险。

## 2026-12-05 — 第七十六批十项高危安全与重磅可靠性修复，门户 2.89

- 消除多协议节点启用滞后发布引发的并发撤权逃逸并将旧配置读取与选口整体纳入协议锁（`portal.py`，控制中心主程序）：`_apply_anytls_enable()` 将读取旧配置、构造保留端口快照、选口及密钥复用全部迁入 `anytls_apply_lock`（协议应用锁）内部，保留 `data_lock`（全局数据锁）内深拷贝 `previous_cfg` 原语句；在校验、写盘与重启服务之前先于 `data_lock` 内发布 `data['anytls_config'] = new_cfg` 再调用 `anytls_users(data)`，确保并发删号或停权立即观测到启用态并在协议锁上排队补同步，失败时严格按锁内 `previous_cfg` 原子回滚内存与文件（原无配置时弹出脏键），并依据锁内 `previous_cfg.get('port')` 回收旧端口。
- 补齐集群用户更新接口在立即到期或超额停权场景下的前置踢断会话与失败入队兜底（`portal.py`）：`/api/v1/users/update`（集群用户更新接口）在 `data_lock` 内更新用户对象后按 `now_ts = int(time.time())` 经 `user_access_allowed()`（极简测试沙箱未注入时按同源规则内联校验状态、到期时间与流量配额）计算 `access_revoked`；落盘后在备用协议同步前将踢断条件扩展为 `password_changed or status_disabled or access_revoked`，立即踢断既有主协议在线会话并在踢断失败时入队 `_pending_revocations`（待撤权队列）落盘重试，正常续期与扩容绝不误踢。
- 补齐保留端口汇总防溢出与全协议覆盖并实现定制协议与入站代理对自定义跳跃区间避让（`portal.py`）：`managed_reserved_ports()` 全部端口解析收口至 `_valid_port()` 捕获 `OverflowError` 与非有限浮点，补纳门户监听端口 `data.get('port')`、`tuic_config`、`warp_config` 及可读且存在的非软链 `awg_meta` 端口；新增 `_port_in_hop_range()` 常数时间判定跳跃区间；`pick_tuic_port()` 在保持旧签名兼容前提下新增可选 `hop_range` 避让自定义跳跃区间；`_apply_tuic_enable()` 于 `tuic_apply_lock` 内深拷贝 `previous_cfg`、汇总保留端口与自定义跳跃区间选口并保留失败弹出脏键回滚；`_manage_proxy_operation()` 同步拒绝落入跳跃区间的手动与自动端口。
- 修复证书域名匹配在存在主题备用名称时错误回落通用名与通配符过宽问题并封堵命名管道阻塞（`portal.py`）：`certificate_covers_domain()` 改为仅当清洗后的非空主题备用名称列表为空时才回落 `common_name`，有主题备用名称时严格仅匹配主题备用名称，同时要求通配符模式 `*.suffix` 至少包含两段合法非空主机标签（彻底拒绝 `*.com`、`*.`、`*..example.com`）；`_vmess_certificate()` 改用 `os.open(..., os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))` 配合 `os.fstat()` 核验常规文件（兼容合法证书续签软链）并施加 256 KiB 体积上限与 `finally` 句柄关闭，杜绝命名管道永久阻塞与描述符泄漏。
- 阻断混淆隧道服务端渲染对非数组客户端列表静默清零现役客户端与空混淆参数骗过自检（`awgctl.sh`，混淆隧道管理脚本）：`render_server_config()` 在保留 `select(type=="object"` 既有过滤语义的前提下，将 `.peers` 解析收紧为遇非空且非数组类型时直接抛出 `error("peers not array")` 报错退出且绝不覆写原 `awg0.conf`；混淆参数校验改为强制非空数字（`[[ -z "$_pv" || ! "$_pv" =~ ^[0-9]{1,12}$ ]]`）；`cmd_install()` 落盘自检收紧为 `grep -cE '^(S[1-4]|H[1-4]) = [0-9]+$'`，杜绝空值参数蒙混过关。
- 修复混淆隧道事务回滚残留网卡致报文件已存在永久停服并补齐首户命名与跨协议避让（`awgctl.sh`）：抽出与卸载同源的公共清理辅助 `awg_cleanup_link_and_rules()`（先尝 `awg-quick down`，残留则 `ip link delete`，兜底循环清净 8 网段转发拦截、输入链拦截、回程放行与地址转换规则），在 `awg_transaction_restore()` 停服之后、重启旧配置之前及首次安装回滚时统一调用，消除残留 `awg0` 致重启失败与防火墙污染；`cmd_install()` 将 `--client` 校验对齐为 `^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`，并与 `pick_port()` 同步避让 `tuic_config.port` 与自定义 `hop_port_range`。
- 修复系统重装脚本跨默认路由张冠李戴、点对点掩码提取崩溃与动态地址模式误阻断（`reinstall-debian13.sh`，系统重装脚本）：保留 `MAIN_IFACE=` 与 `MAIN_GATE=` 顶格单行及关键字提取契约，`MAIN_IFACE=` 锚定 `^default` 优先选取首条同时含 `via` 与 `dev` 的主默认路由，`MAIN_GATE=` 限定匹配同源网卡 `dev == MAIN_IFACE` 保证网卡与网关同源；地址与掩码提取补加 `scope global` 并用 `awk` 兼容常规 `inet IP/CIDR` 与点对点 `inet IP peer GW/CIDR`（缺掩码默认 `32`）；`NET_MODE=dhcp` 模式跳过静态参数强制中止，全程保持纯可移植外壳零双中括号语法。
- 加固系统重装脚本下载防降级校验并将磁盘释放严格收敛至目标磁盘作用域及消除擦签吞错（`reinstall-debian13.sh`）：`download_installnet()` 在原安全拒放码尾部追加 `|53|54|59|66|80|90|91|98` 阻断加密校验失败跌落备选工具；对外部精简 `BusyBox wget` 缺 `--server-response` 时明确拒绝静默降级；对完整版 `wget` 保留 `^ *location: *http://` 同时追加拦截 `ftp://`/`ftps://`/`file://` 等非加密协议及协议相对 `//` 重定向；`release_disk()` 改为仅按精确子分区关闭目标盘交换区并经 `lsblk` 仅停用挂于目标盘下的逻辑卷、加密映射与软阵列（彻底移除全局拆毁命令）；`wipe_disk()` 逐偏移擦除无有效项或任一失败时返回非零绝不吞错。
- 加固订阅主机标量规范化、统一套接字路径清洗并打破订阅节点保留策略组名自环崩溃（`portal.py`、`tests/test_batch70_security_and_reliability_guards.py`）：`_clean_host_scalar()` 剥离外层合法方括号并经 `ipaddress.ip_address()` 校验含冒号字符串必须为纯 IPv6 字面量（拒绝 `host:port` 等伪装值）及拦截 `[`、`]`、`,`、`;`、`!` 非法字符；`artifacts()` 与 `vmess_uri_for_user()` 统一复用 `_clean_ws_path()` 与节点能力接口保持同口径；`artifacts()` 对清洗后节点名大小写无关命中 `proxy`/`direct`/`reject`/`dns-out`/`block` 时自动追加 `-node` 后缀消除策略组自环与出站重名。
- 修正主安装与重配流程端口跳跃延迟应用与旧防火墙回收顺序并补齐启动失败自动回滚（`install.sh`，主安装脚本）：`setup_ports_and_obfs()` 支持内部非环境变量开关 `--defer-hopping`（及内部非 `HY2_` 局部变量 `_DEFER_HOPPING`，未设时完全保留既有立即生效行为），延迟模式下仅做只读环境与单元归属探测、暂不改写内核规则与持久化单元；在 `flow_install()`、`flow_reconfigure()` 与命令行安装入口统一启用延迟跳跃，待 `generate_server_config` 与门户预检全部通过后再放行新防火墙、切换端口跳跃并执行 `setup_systemd`，仅在确认新服务活跃之后才调用 `close_replaced_ports` 回收旧端口；若 `setup_systemd` 失败则由 `_rollback_port_hopping()` 按旧监听端口与旧跳跃区间自动回滚跳跃规则与持久化单元且绝不提前关闭旧防火墙端口。

## 2026-12-05 — 第七十五批十项全栈高危与重磅中危修复，门户 2.88

- 同步安装脚本与切换脚本全部三处内联访问控制列表至完整 20 条私网拒访规则防服务端请求伪造回退（`install.sh`、`tests/test_toggle_warp_script.py`，主安装脚本）：在 `generate_server_config()` 及内嵌 `toggle_warp.sh` 开启与关闭全部三处内联访问控制列表中，保持原有 10 条规则在前并在 `direct_ipv4(all)` 之前紧接补齐 `198.18.0.0/15`、`::/128`、`64:ff9b::/96` 与 7 条 `::ffff:*` 映射私网拦截，与门户 `PRIVATE_REJECT_RULES` 逐项一致，彻底消除安装初始化及执行切换脚本导致第 70 批内网防线退化缺口。
- 为出站公网地址探测补齐强制加密协议锁定与响应体体积上限防内存耗尽拒服（`portal.py`，控制中心主程序）：在 `detect_outbound_ip()` 调用 `curl` 参数清单中以空格写法追加 `--proto =https`、`--proto-redir =https` 与 `--max-filesize 65536`（保留 `--disable`、标准输入代理凭据隔离及 `--noproxy` 原有语义），阻断恶意代理明文降级或持续吐出超大响应体撑爆内存强杀门户致全节点鉴权中断，超限退出码 `63` 安全返回空串。
- 收敛备用协议启用选口与路径或后量子密钥生成至三锁临界区消除并发撞口覆写（`portal.py`）：将 `_apply_vmess_enable()` 与 `_apply_vlessenc_enable()` 中读取旧配置、严格读取并校验 `xray.json`、组装保留端口集合（完整保留 `blocked_ports = { ... }` 赋值形态以兼容语法树单测）、`_pick_reality_port()` 选口及生成或复用套接字路径与后量子密钥对整体移入 `core_operation_lock`、`core_operation_file_lock()`、`reality_apply_lock` 三锁内部，严守 `data_lock` 仅短暂包裹内存读写，杜绝并发启用互相覆写已下发订阅或端口冲突。
- 新增第三方单盒核心服务归属校验阻断核心装卸误覆写或误删宿主机自有服务（`portal.py`）：参照 `xray_unit_foreign()` 新增 `singbox_unit_foreign()` 与中文错误常量 `SINGBOX_FOREIGN_ERROR`，严格检测 `hy2-anytls.service`/`hy2-tuic.service` 非法篡改或软链以及宿主机第三方 `sing-box.service` 引用 `/usr/local/bin/sing-box`（全部单元均不存在时返回 `False` 兼容空环境卸载）；在 `_h_post_install_core()` 与 `_h_post_uninstall_core()` 核心锁内 `sing-box` 分支调用并在命中时返回 HTTP `409`、零系统服务操作且不删除不覆写二进制。
- 收紧混淆隧道客户端名称正则并补齐三处显式入口选项与路径遍历守卫（`portal.py`）：将 `VALID_AWG_NAME_RE` 收紧为 `^[A-Za-z0-9][A-Za-z0-9_.\-]{0,31}$` 与底层脚本和安装脚本保持一致并更新中文提示；在 `manage-amneziawg` 的 `peer_add`、`peer_del` 及下载接口 `awg-conf`/`awg-qr.svg` 三处入口额外显式前置拦截 `name.startswith('-')` 与 `.`/`..`，即便隔离桩注入旧正则也能直接返回 `400` 且零调用底层脚本、不占重型并发槽。
- 修复实境协议密钥重置锁外判态竞态复活已停用入站并校正停用回收端口来源（`portal.py`）：`_h_post_manage_reality()` 的 `reset` 分支进入核心锁与文件锁后重新执行严格读盘 `_read_xray_json(xray_path, strict=True)` 并复核 `REALITY_INBOUND_TAG` 存在性，已被并发停用时立即退锁返回 HTTP `409`（严禁锁内写响应）；`disable` 分支改在三锁内优先基于当前待移除入站端口 `prev_inbound.get('port')` 与最新内存配置计算真实 `old_reality_port`，防止依据锁外过期端口误关防火墙。
- 统一缺失公网地址时多协议直链回落节点域名消除回环死链并补齐管理弹窗备用协议（`portal.py`）：新增 `_resolve_node_public_host()` 在存在合法 `public_ip` 或 `server_name` 时优先经 `clean_node_identity(m)[2]` 取值（空元信息保留 `'127.0.0.1'` 兼容兜底），接入 `/api/v1/users/create`、`_generate_and_apply_reality()`、`_apply_vmess_enable()` 与 `_apply_vlessenc_enable()` 杜绝下发 `127.0.0.1` 死链；`GET /<token>/user-config` 改传 `_raw_ip or _raw_sn`，使管理弹窗备用协议直链与客户分享页及订阅完全一致。
- 修复云端代理停用状态徽章掩盖回滚故障并在开关异步应用时等待结果确认（`portal_assets.py`，控制中心前端资源）：`checkWarpStatus()` 停用分支细分为三态——应用在途展示提示色「● 正在应用直连配置...」，应用失败回滚（`applied === false`）展示告警红底「● 停用未生效（配置已回滚，请检查）」并悬停显示 `apply_error`，仅确认生效或兼容缺省字段时保持原灰底「○ 已停用 (直连模式)」；`btnToggleWarp` 成功回包携带 `applying` 时先等待 `waitForEgressApply()` 并对失败异常弹窗提示后再刷新状态。
- 维护出站探测工具栏已保存出站绑定并拦截脱敏掩码二次外发破坏认证（`portal_assets.py`）：点击列表「测出口」回填脱敏地址时在 `obEls.probeAddr.dataset` 同步绑定出站名、类型与证书跳过标记，输入框 `input` 与类型切换 `change` 立即解除绑定；点击工具栏「探测」按钮时若绑定有效且类型匹配则继续按 `outbound_name` 安全探测，手工编辑后残留 `:******@` 或 `******@` 掩码占位符则明确中文提示拦截不发网络请求。
- 为安装脚本与守护脚本全部五处探活及版本探测补齐强制加密协议锁定（`install.sh`、`tests/test_issue76_version_fetch_regressions.py`）：在 `install_binary()` 与内嵌 `do_upgrade.sh` 两处官方下载站单跳版本探测，以及内嵌 `toggle_warp.sh`、`install_warp_local_proxy()` 与根权限每 3 分钟定时守护脚本 `hy2-warp-watchdog.sh` 三处代理探活 `curl` 中统一补齐 `--proto '=https' --proto-redir '=https'`（全部保持空格 `--max-filesize` 与既有参数邻接形态），封堵传输降级劫持面。

## 2026-12-05 — 第七十四批十项跨端安全与可靠性修复，门户 2.87

- 修复节点能力接口误用主机标量清洗函数吞掉合法套接字路径致合并订阅握手必败问题（`portal.py`，控制中心主程序）：新增专用路径清洗函数 `_clean_ws_path()`，仅放行以 `/` 开头、长度在 `1` 至 `128` 字符内且不含空白、控制字符、`?`、`#`、反斜杠与引号的纯路径字符串，其余非法或非字符串脏值一律返回空串省略；`/api/v1/capabilities`（节点能力接口）改用 `_clean_ws_path()` 清洗 `vmess_config.ws_path`，完整恢复合法路径（如 `/ws_abc12345`）透传并兼容仅注入旧清洗函数的既有单测沙箱。
- 消除系统换装脚本分区设备号模糊匹配与漏列数字结尾整盘导致的误格式化整盘风险（`alpine2debian.sh`、`tests/test_alpine2debian_disk_symlink.py`，系统换装脚本）：在 `mk_partnode()`、`_node` 与 `ROOT_PART` 三处统一采用标准可移植规则（末尾为数字则拼接 `p` 加分区号，其余直接拼接分区号），完整覆盖 `nvme`、`mmcblk`、`loop`、`nbd`、`md`、`rbd` 等全部数字结尾块设备；`mk_partnode()` 在系统块设备树优先按目标父盘目录与 `partition` 标记定位唯一分区节点，回落 `/proc/partitions` 时仅精确匹配 `$4 == part`，彻底阻断前缀重叠时（如 `nvme0n11` 先于 `nvme0n1p1`）命中无关整盘并保持 `/dev/vda` 既有单测兼容。
- 为系统换装封闭根环境装包补齐守护进程启动屏蔽策略及异常退出双重安全清理（`alpine2debian.sh`）：新增 `install_chroot_policy_rcd()`，在第 7 步进入封闭根环境装包前依次校验挂载目录、`$MOUNT_DIR/usr`、`$MOUNT_DIR/usr/sbin` 及 `$MOUNT_DIR/usr/sbin/policy-rc.d` 均非符号链接后以 `0755` 权限写入返回码 `101` 的屏蔽脚本，防止远程登录等守护服务在封闭根环境中抢占 22 端口报错中断或占句柄致卸载卡死；在装包收尾及 `_on_exit_cleanup()`、`cleanup_target_mounts()` 中无条件仅针对非符号链接路径安全删除该临时脚本，确保新系统正常开机自启。
- 修复实境协议应用保存失败整文件回写复活已撤销用户、换口顺序颠倒及管理页缓存滞后问题（`portal.py`）：`_generate_and_apply_reality()` 在协议应用锁内记录原实境入站副本 `prev_inbound`，`save_data()` 失败回滚时在 `data_lock`（全局数据锁）内重读最新准入名单 `reality_clients(data)`，通过 `_build_xray_inbound_rollback_config()` 仅增量恢复 `REALITY_INBOUND_TAG` 入站并刷新准入名单，绝不覆盖并发新增入站或复活已删停用户；换端口改为先调用 `firewall_port(new_port, 'tcp', open_=True)` 放行新端口再通过 `close_protocol_port()` 回收旧端口；`_h_post_manage_reality()` 的 `enable` 与 `reset` 成功分支补齐调用 `regenerate_page()` 刷新管理页摘要与订阅缓存。
- 封堵删除入站代理跳过核心与射线端口保护导致误关门户与主协议防火墙漏洞（`portal.py`）：`_manage_proxy_operation()` 删除分支优先调用 `close_protocol_port(item.get('port'), 'tcp', None)`（不排除 `proxy_services`，同步校验其余同端口代理、门户端口、主协议监听与订阅端口、混淆隧道端口及射线入站端口）；针对未注入 `close_protocol_port` 的孤立单测桩，兜底分支显式保护 `_PROTECTED_FIREWALL_CLOSE_PORTS`、门户端口、`read_meta_file()` 的监听与订阅端口及混淆隧道端口，并以关键字参数 `xray_config=_read_xray_json(portal_path.parent / 'xray.json')` 传入 `protocol_port_in_use()`。
- 补齐集群用户创建接口对账停权既有用户先踢断主协议会话与失败入队兜底（`portal.py`）：`/api/v1/users/create`（集群用户创建与对账接口）在 `data_lock` 内同步计算 `existing_revoked = (existing is not None) and (status_after != 'active' or not user_access_allowed(record, now=now_ts))`，仅针对既有账号停权或超期超额生效而不误踢新建禁用账号；落盘后在备用协议同步前同步满足 `password_changed or existing_revoked` 即刻调用 `_kick_old_password_sessions()` 踢断主协议会话，踢断失败立即补入 `_pending_revocations`（待撤权队列）落盘重试。
- 修复引导内核参数写入漏改多行覆盖配置且误对非经典命名网卡强切经典命名导致重启失联问题（`alpine2debian.sh`）：移除 `ensure_grub_classic_ifnames()` 内 `awk` 仅处理首条匹配行的 `if (!found)` 限制，对每一条非注释 `GRUB_CMDLINE_LINUX=` 赋值行均幂等补齐 `net.ifnames=0 biosdevname=0` 并保留缺行尾部追加语义；第 9 步刷新引导前改为仅当当前主网卡 `MAIN_IFACE` 精确匹配经典 `eth<数字>` 命名时才调用 `ensure_grub_classic_ifnames "$MOUNT_DIR/etc/default/grub"`，防止对 `ens3`/`enp*` 云主机强改网卡名造成重启断网。
- 为证书自愈全链路补齐跨进程核心操作文件锁与状态文件锁并严格锁定全局锁序（`portal.py`）：`sync_cert_runtime()` 检测到证书摘要变更准备执行 `systemctl try-restart` 前，先释放状态锁再非阻塞申领 `core_operation_file_lock(root)`，核心操作正忙时直接跳过本轮返回 `False` 不重启不覆写，持核心锁后于 `portal_state_file_lock(root)` 内完成二次摘要复核与增量原子写盘；`record_cert_heal()` 读写 `cert-selfheal.json` 及 `selfheal()` 读写 `client_meta.json` 并调用 `sync_cert_trust()`/`sync_pin()` 均纳入 `portal_state_file_lock(root)`，并在释放状态锁后再调用 `sync_cert_runtime()` 与 `refresh()`，彻底杜绝跨进程撞车、指纹覆写与反向锁序死锁。
- 封堵证书链修复脚本符号链接父目录逻辑与物理路径解析分叉绕过公钥指纹校验漏洞（`fix_cert_chain.sh`，证书链修复脚本）：将 `CONFIG` 与 `FULL` 的目录规范化统一升级为物理路径 `cd -P -- "$(dirname -- ...)" && pwd -P`，仅拼接原 `basename` 绝不解开叶文件自身的自动续签符号链接；规范化 `CONFIG` 后复核 `[[ ! -L "$CONFIG" && -f "$CONFIG" ]]`，规范化 `FULL` 后对最终拟写入路径 `$FULL` 复核文件存在性、证书链数量与叶公钥指纹 `leaf_pub "$FULL" == "$_want"`，彻底阻断校验对象与写入对象分离。
- 统一计量核心与运行时合法服务纪元判据阻断脏持久化纪元逃逸自愈错扣整进程历史流量（`usage-meter-core-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`，计量累计核心与计量运行时）：在累计核心抽出公共校验函数 `_is_valid_epoch()`（非空字符串且不含任意空白或控制字符），双向覆盖输入 `epoch` 与持久化 `previous.get('epoch')`，遇空白、制表、换行或控制字符等脏旧纪元统一安全回落 `corrupt_state_reset` 重建基线零错扣；运行时 `_measurement_total()` 与 `poll()` 同步复用 `core._is_valid_epoch()`，面对脏持久化纪元准确返回 `None` 绝不伪判已初始化。

## 2026-12-04 — 第七十三批十项外壳安全与计量核心高危修复，门户 2.86

- 流量超额熔断判定升级为严格故障关闭防软链并封堵配置自愈非布尔假值绕过（`install.sh`，主安装脚本）：`traffic_suspended()` 严格区分「首装完全无文件（`! -e && ! -L`）」与「路径存在或为符号链接」，只要存在路径或软链即先拒符号链接、非常规与不可读文件，再经隔离模式解析器（`O_NOFOLLOW | O_NONBLOCK` 与 16 MiB 体积上限）或严格 `jq` 表达式核验顶层对象、`traffic_suspend` 缺省/为空或对象且 `suspended` 缺省/严格为布尔 `false` 才放行，任意格式损坏、非法类型、非布尔值或缺少解析工具一律故障关闭返回 `0`（判定停用并拦截）；内嵌 `repair-config.sh` 中 `PYSUSPEND` 与 `_core_portal_unsuspended()` 严格对齐，拒绝 `0`、`""`、`None` 与非对象绕过重启核心。
- 收紧本地快路径目录与脚本权限核验并补齐门户发布事务锁常规文件及目标符号链接防线（`install.sh`）：`portal_ensure_py()` 与 `awg_ensure_ctl()` 改用物理路径解析（`cd -P` / `pwd -P`），保留 `0o002` 判定并对源目录与全部候选脚本文件统一核验非符号链接、属主与写权限位（超级用户运行严格拒绝非超级用户属主及同组/全局写位 `0o020`/`0o002`；非超级用户运行拒绝全局写位 `0o002`、非自身/超级用户属主以及非主组或含其他成员属组的 `0o020`，同时兼容用户私有组 `umask 002`）；`PYINSTALLBUNDLE` 打开 `.portal-update.lock` 并入 `O_NONBLOCK` 与 `ELOOP`/`ENXIO` 拦截、补齐 `stat.S_ISREG(os.fstat(_lock_fd).st_mode)` 核验拒绝管道与设备节点，并在备份替换前显式拒绝符号链接目录与符号链接目标文件。
- 为彻底卸载执行证书客户端补齐离线属主权限硬核验与官方固定提交哈希双重闸门（`install.sh`）：`uninstall_all()` 保留原有目录与可执行文件非软链判据，在收集待注销证书域名后依次执行两道闸门——先离线核验 `$HOME/.acme.sh` 与 `acme.sh` 属主必为 `0` 或当前有效用户且绝无全局写位 `0o002` 与超级用户同组写位 `0o020`（解析工具缺失时故障关闭），再在存在 `hy2_acme_verify_existing` 时于子壳调用官方固定提交哈希核验（不破坏外层 `RETURN` 核心锁释放陷阱）；任一闸门不通过均输出中文告警并跳过续期注销，绝不阻断后续卸载清理。
- 消除在线升级脚本三处安全与一致性失步防密钥永久失配、备份软链穿透及静默覆盖定制核心（`install.sh`）：内嵌 `repair-config.sh` 的 `PYEOF2` 同步移植 `portal_write_meter_config()` 原段 `trafficStats:` 补写与修正 `secret:` 逻辑（保留行首 `masquerade:` 锚点），写回 `config.yaml` 后立即回读核验密钥逐字符一致才落盘 `usage-meter-config.json`；`PYBUNDLE` 在建备份目录前拦截符号链接与非目录类型的目标/备份路径；`do_upgrade.sh core` 获取升级锁后、发起远端下载前同步检查当前核心版本号是否含 `+` 定制后缀，未显式设置既有 `HY2_ALLOW_CUSTOM_CORE_REPLACE=1` 时拒绝覆盖并提示。
- 隔离入站代理安装明文备份至独占私密目录并消除反代配置备份宽松权限窗口与回滚权限降级（`install.sh`、`tests/test_install_core_lock_caddy_renew_timer_and_selfsigned_symlink_guards.py`）：`install_gost()` 创建单一独占 `0700` 私密临时目录 `_gost_bak_dir` 并纳入退出陷阱、回滚与收尾清理，`_backup_gost_asset()` 全部备份落盘于该目录并为 `cp -p` 补齐 `--`，彻底阻断非特权本地用户读取 `gost.yml` 明文密码与私钥；`setup_cert_via_existing_caddy()` 备份改用 `(umask 077 && cat -- "$cf" > "$bak" && chmod 600 -- "$bak")` 消除 `cp -a` 宽松权限暴露窗口，超时回滚前经 `chmod --reference` 与 `chown --reference` 还原原生产配置权限与属主属组（兜底原地写回保原属性），避免将可读配置误改为 `0600` 致反代重载失败。
- 阻断重装脚本首选工具安全拒放后跌落同源绕过加密防线并为备选工具补齐明文降级跳转检测（`reinstall-debian13.sh`，重装脚本）：`download_installnet()` 为 `curl` 补齐 `--max-redirs 5` 并显式捕获退出码 `_curl_rc`，当收包未过脚本校验（`_curl_rc = 0`）或命中协议/证书/重定向/体积安全拒放码（`1|35|47|51|58|60|63|77|83`）时立即删临时文件并跳下一候选源，严禁对同源跌落至 `wget` 复试，同时保留连接失败类退出码（如 `7`/`6`/`28`）回退能力；外部 `wget` 保留 `--max-redirect=5` 与体积截断并探测 `--server-response` 记录响应头至独立临时文件，检出大小写不敏感 `Location: http://` 明文降级跳转即刻拒收并清理（严格保持纯 POSIX `sh`/`dash` 兼容）。
- 修复多协议删号裁剪退役名单后次来源漏重设基线与缺省活跃用户集误清重设标记错扣旧流量（`usage-meter-core-20261007-v1.py`、`tests/test_usage_meter_accounting.py`，计量累计核心）：`apply_sample()` 将跨来源同步待重设基线集合由仅限同轮 `recreated` 扩展为 `purged_users`（`retired | recreated`），删号阶段即同步写入其余已有来源的 `rebaseline_users`，保留 `new['retired_users'] = sorted(retired & held)` 防退役名单无界增长的同时杜绝删号后重建将旧户历史流量错扣给新户；将重设判定条件修正为 `uid in rebaseline_users and (active_users is None or uid in active_users)`，避免未传 `active_users` 时误丢标记追缴旧账。
- 加固计量读取器常规配置文件打开路径防命名管道永久挂死与时间差竞态（`usage-meter-readers-20261007-v1.py`，计量读取器）：`_read_bounded_json()` 在保留前置 `Path.lstat()` 兼容既有测试桩的基础上，向 `os.open` 并入 `os.O_NONBLOCK`，并将打开阶段 `errno.ELOOP` 与 `errno.ENXIO` 统一转为 `ValueError('config path must be regular file')`，随后经 `os.fstat(fd)` 复核 `S_ISREG` 与体积上限并由 `finally` 确保关闭未移交描述符，彻底杜绝命名管道竞态永久阻塞唯一计量线程。
- 兼容射线统计接口零值省略键防止单用户单向零字节导致全服停采与超额漏踢（`usage-meter-readers-20261007-v1.py`）：`parse_xray()` 严格区分「键省略（兼容 Xray `json:"value,omitempty"` 序列化规范，按 `0` 字节计）」与「显式非法值（仍严格拒收 `None`、布尔、负数、超长与全角数字）」，并维持显式 `seen` 集合去重拦截重复零值省略条目。
- 隔离射线在线地址单户瞬断故障、引入逐户采集总超时预算并将冷却计时移入收尾防轮询风暴（`usage-meter-readers-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`、`tests/test_current_online_ips.py`）：运行时 `poll()` 将 `self.live_next_at = time.monotonic() + 15` 移入 `try ... finally:` 的 `finally:` 块确保无论快慢或异常均在采集完成后起算 15 秒冷却；读取器 `cmd(args, timeout=8)` 新增向后兼容超时参数（配合 `_call_cmd` 兼容既有单参测试桩），`read_live_connections()` 逐户 `statsonlineiplist` 循环设置 10 秒总预算截止时间，超预算即停派新进程并仅将未查完用户标 `reality_ok=False` 与超时错误，同时将单户查询解析纳入用户级 `try ... except Exception:` 仅清零出错用户自身射线地址，保留其他正常用户的准确在线地址快照以维持跨协议设备上限有效。

## 2026-12-04 — 第七十二批十项控制中心核心稳定性与前端安全修复，门户 2.85

- 加固射线设备上限回环地址与符号链接校验并消除跨节点封禁挤占合法设备名额（`portal.py`，控制中心主程序）：新增模块级回环地址校验函数 `_valid_loopback_xray_addr()`（严格要求 `127.0.0.1:<1..65535>` 且无空白与控制字符），统一接入 `read_reality_online_ips()`、`apply_reality_iplimit()` 与 `reality_iplimit_worker()`（非回环直接抛出 `ValueError` 或跳过执行，不发起外部控制接口调用），并在 `reality_iplimit_worker()` 补充校验 `not Path(binary).is_symlink()`；为 `plan_reality_iplimit()` 新增向后兼容可选参数 `denied_ips=None`，规划前先将跨节点封禁地址从既有放行与本轮候选池剔除并直接归入拦截集合，`reality_live_ips()` 同步过滤 `active_ip_deny()`，彻底恢复「跨节点封禁地址绝不挤占合法设备名额」不变量。
- 扩展整机停用恢复的已退役服务判定覆盖停用或已卸载的射线、入站代理与混淆隧道服务（`portal.py`）：在 `_set_traffic_suspension(False)`（解除整机流量停用逻辑）中，除既有 `hy2-anytls` 与 `hy2-tuic` 外，补充识别停用期间全部子协议已关闭或服务单元与二进制均已卸载的 `xray`、已无启用代理服务或单元/二进制已卸载的 `gost`、以及单元或二进制已卸载的 `amneziawg-server`，在确保正常在役但临时启动失败的服务仍保留于待重试列表的前提下豁免已退役单元启动（落盘失败补偿回滚同步跳过 `_retired`），杜绝恢复流量时永久卡死熔断态并高频刷盘。
- 补齐配置与证书自愈四处常规文件防软链防命名管道守卫，加固密钥修复跨进程锁与启动磁盘摘要同步（`portal.py`）：新增通用安全读盘辅助函数 `_read_regular_file_bytes()`（拒绝符号链接、`lstat` 核验常规文件与体积上限，类 Unix 环境采用 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` 配合 `fstat` 核验防命名管道永久阻塞与竞态），接入 `read_masquerade_port()`、`_config_tls_cert_path()`、`_find_cert_key()` 及证书自愈读盘路径（`selfheal()`、`sync_cert_trust()`、`_config_acme_cert_path()`、`cert_status()`、`sync_cert_runtime()`、`record_cert_heal()`，证书本体保留自动续签软链支持并阻断命名管道）；`repair_missing_api_key()` 整体纳入 `portal_state_file_lock()` 跨进程文件锁并经 `_scrub_nonfinite_json()` 清洗历史非有限浮点；`serve()` 在启动修复密钥或持久化中断核心任务写盘后立即刷新 `disk_state['digest']`，避免首次保存误触发带外合并。
- 核心后台升级纳入重型并发槽管控并与整机重启、面板及混淆隧道热更新严格互斥（`portal.py`）：在 `_h_post_reboot_server()`（整机重启接口）与 `_h_post_do_upgrade_impl()` 的 `target in ('portal', 'awg')`（面板与混淆隧道更新分支）入口统一校验 `data['core_upgrade']['state'] == 'running'`，核心升级运行中直接返回 HTTP `409`；`target='core'` 启动后台 `upgrade_worker()` 前先非阻塞申领 `self.server.heavy_slots`（满槽返 `409`），槽位交接后仅在 `upgrade_worker()` 的 `finally` 归还，若落盘或启动线程异常则立即归还槽位并清理状态，彻底杜绝并发打断核心升级或泄漏重型槽位。
- 重构退出信号处理器为异步信号安全优雅关闭机制消除死锁与丢流量风险（`portal.py`）：`_flush_and_exit()`（系统终止与中断信号处理器）严禁在异步信号帧内获取 `data_lock`、写盘或抛出 `SystemExit`，改为仅做防重入置位并通过非阻塞自管道字节唤醒独立关闭守护线程调用 `server.shutdown()`，待主线程 `server.serve_forever()` 平稳返回后在正常上下文执行最后一次 `save_data()` 落盘并清理套接字与管道描述符，兼顾在途持锁事务完整性与快速干净退出。
- 修复出站配置异步应用线程启动失败卡死与应用队列落盘失败破坏并发计数缺陷（`portal.py`）：`_reply_with_egress_apply()` 在队列标记落盘抛出 `OSError` 时不再用旧快照覆写内存中的 `_egress_pending` 与 `egress_applying`，保障并发引用计数由工作线程退出时精确递减；将工作线程 `Thread.start()` 前移至返回 HTTP `200` 之前并捕获 `(RuntimeError, OSError)`，启动失败时在 `data_lock` 内立即递减计数（归零清除 `egress_applying` 与 `warp_applying`）、写入有界截断错误信息并尽力落盘后返回 HTTP `503`。
- 修复前端出站列表加载误过滤字符串型内建出站导致分流下拉框丢失云端代理与直连选项（`portal_assets.py`，控制中心前端资源）：修正 `loadOutbounds()` 中对 `json.builtin` 的过滤逻辑，由错误的仅保留对象改为标准化提取非空字符串并兼容 `{name}` 对象形态、剔除空值/数字/空白，确保后端返回的 `['warp_socks', 'direct_ipv4']` 完整透传至 `renderOutboundRules()` 并在分流目标下拉框 `#ob-rule-outbound` 正常可选。
- 补齐前端会话过期守卫阻断切页未鉴权风暴并隔离重启探活对全局会话状态的误污染（`portal_assets.py`）：在 `checkWarpStatus`、`loadOutbounds`、`checkRealityStatus`、`checkVmessStatus`、`checkVlessencStatus`、`checkAnytlsStatus`、`checkTuicStatus`、`loadCores` 入口及 `[data-tab]`、`.subtab-btn`、`gotoTarget` 切页分发处统一前置 `portalSessionExpired` 守卫；全局 `fetch` 拦截器支持 `_suppressSessionExpired` 内部标记并在转发底层请求前剥除该字段，`waitPortalBack()` 探活携带该标记，使重启等待收到预期 `401` 时正常判定恢复而不误置过期标志或误弹过期提示。
- 为节点总流量限额引入状态代次序号、编辑脏标记与变更互斥锁消除慢回包覆盖与横幅回滚（`portal_assets.py`）：新增 `nqStateGen`（单调状态代次）、`nqFormDirty`（任一限额表单控件修改即置位）与 `nqMutating`（保存/清零在途互斥锁）；`pollTrafficSpeed()` 与 `loadNodeQuota()` 均在发包前捕获代次、渲染前校验在途互斥锁与代次一致性，丢弃落后慢回包绝不回滚熔断横幅，且 `nqFormDirty` 为真时仅刷新上方监控摘要卡绝不覆写用户输入；保存或清零发起时置位互斥锁并推进代次，完成后强制同步最新服务端状态并复位脏标记。
- 消除自定义出站列表与测出口按钮在页面文档节点及可见输入框中明文暴露代理密码（`portal_assets.py`、`portal.py`）：前端新增 `obMaskProxyUrl()`，在 `obMetaOf()` 中对 HTTP/HTTPS 与 SOCKS5 内嵌认证凭据统一掩码脱敏，`renderOutboundList()` 移除含明文密码的 `data-ob-addr` 属性改为脱敏 `data-ob-display` 与出站名 `data-ob-test`，点击列表「测出口」绝不向 `#ob-probe-addr` 写入明文密码；后端 `/outbounds/probe`（`_ob_probe()`）在兼容既有 `addr` 参数的基础上新增支持 `outbound_name`，从已保存出站中于服务端安全读取真实类型、凭据与证书校验选项完成探测且绝不回显明文密码。

## 2026-12-04 — 第七十一批十项安全与可靠性修复，门户 2.84

- 分享页与门户二维码引入有界内存缓存与独立低容量并发信号量防挤占鉴权池（`portal.py`，控制中心主程序）：新增线程安全有界最近最少使用内存缓存 `_qr_svg_cache`（按直链摘要键控，容量上限 `256`，仅缓存经矢量图白名单清洗后的非空安全结果）与独立并发信号量 `_share_qr_sem = threading.BoundedSemaphore(4)`（与 `quick_slots(32)` 严格隔离），抽出统一辅助函数 `_render_qr_svg_cached()` 接入 `/u/<uid>` 分享页主码、`_user_extra_links()` 备用码、`/u/<uid>/qr.svg`、管理员 `/user-config`、`/awg-qr.svg` 及各协议状态二维码入口；命中缓存零子进程开销，未命中且信号量繁忙（获取超时 `0.2` 秒）时快速降级——分享页主码展示繁忙提示文案且备用码无图降级，`/u/<uid>/qr.svg` 与 `/awg-qr.svg` 立即返回 `429`（附 `Retry-After: 2`），迅速释放连接槽彻底杜绝单个普通买家拖垮全节点 `/auth` 鉴权。
- 加固流媒体解锁探测重定向与入口地址校验阻断内网元数据服务端请求伪造与明文降级（`portal.py`）：`_UnlockHttpOnlyRedirectHandler.redirect_request()` 复用 `_is_forbidden_redirect_host()` 拦截全部回环、私网、链路本地、云元数据、运营商共享私网、保留地址、非标准进制与 `localhost`/`*.localhost` 跳转，并严格禁止 `https` 原请求降级跳转 `http`（保留最大 5 跳与非超文本协议/控制字符拦截）；`_unlock_fetch()` 入口初始地址同步接入 `_is_forbidden_redirect_host()` 阻断，并将 `HTTPError` 错误响应体读取上限收敛为 `min(limit, 200000)`（仅当 `limit > 0` 时读取）。
- 消除混淆隧道防火墙启动钩子位序绕过、补齐三段隔离网段与宿主机输入链隔离并完善卸载兜底清理（`awgctl.sh`，混淆隧道管理脚本）：`render_server_config()` 顶部补齐 `$AWG_DIR`、`$AWG_CONFIG` 与 `$AWG_PEERS_FILE` 符号链接拒检；`PostUp` 改为先用容错循环清净 `FORWARD` 既有去程放行与全部隔离 `DROP`（及 `INPUT` 既有隔离规则），再按严格确定顺序先插 `FORWARD` 去程放行、后以 `-I` 顶置全部 8 条隔离 `DROP`（新增 `127.0.0.0/8`、`0.0.0.0/8`、`198.18.0.0/15`）并在 `INPUT` 链顶置 `-i ${AWG_LINK} -m conntrack --ctstate NEW -j DROP` 阻断客户端直连宿主机本地端口（`PostDown` 同步循环清净全部 8 条 `FORWARD DROP` 与该条 `INPUT DROP`）；`cmd_uninstall()` 在 `awg-quick` 缺失或 `awg-quick down` 失败时幂等循环兜底清理全部 `FORWARD`/`INPUT`/`POSTROUTING` 规则。
- 加固混淆隧道二进制下载仓库与标签防穿越校验、加密限跳下载、解包权限剥离与版本文件原子落盘回滚（`awgctl.sh`）：`download_binaries()` 入口严格校验 `AWG_REPO` 满足双段白名单且不含 `.`/`..`、`AWG_RELEASE_TAG` 满足单段白名单且非 `.`/`..`；两处 `curl` 下载统一补齐 `--proto '=https' --proto-redir '=https' --max-redirs 5`（保留超时、空格 `--max-filesize` 与 `9>&-` 锁释放）；`tar -xzf` 按环境能力叠加 `--no-same-owner --no-same-permissions` 防继承归档属主权限；`$AWG_VERSION_FILE` 改拒符号链接并经同目录临时文件 `install -m 0600` 原子替换，落盘或设权任一失败先调 `_restore_bins` 还原三个二进制后再清理退出。
- 内嵌云端代理安装脚本与守护探活强制加密协议并收敛最大重定向跳数（`portal.py`）：为 `_h_post_install_warp()` 内嵌脚本 `install_warp_sh` 中全部 6 处 `curl -fsSL` 下载（`wgcf` 与 `wireproxy` 的版本查询、官方校验清单与安装包）补齐 `--proto '=https' --proto-redir '=https' --max-redirs 5`，并为安装探活与生成的看门狗守护脚本探活 `curl` 补齐 `--proto '=https'`（保留原有超时与空格 `--max-filesize`）。
- 拆分匿名网页速率桶并使用无副作用轻量凭据预判防零凭据洪泛瘫痪全站管理与客户订阅（`portal.py`）：对齐集群接口匿名拆分设计，在 `serve()` 初始化 `server.web_anon_requests = []`，`check_rate_limit()` 新增 `bucket='web_anon'` 分支（懒初始化兼容简版单测假服务器，保持 1 秒 50 次窗口并与单源 `web_failure_limiter` 联动）；`do_GET` 与 `do_POST` 网页分支先只读获取秘密前缀，经无副作用轻量方法 `_has_valid_web_credential()` 预判合法会话凭证、合法基础认证或 `/u/<uid>` 合法分享 `?k=` 密钥（严禁调用带失败计数副作用的鉴权方法），未命中前缀或无有效凭据的匿名请求统一扣减 `web_anon`，已认证管理会话与合法客户订阅/分享页独占受保护 `web` 桶且不引入秘密路径枚举侧信道。
- 消除整机流量超额熔断停服检查与使用竞态，为八条射线与混淆隧道路径补齐锁内停用态复核（`portal.py`）：保留全部锁外快速拦截，引入受控异常 `_UnitSuspendedError` 精准映射 HTTP `409`；`do-upgrade(target='reality-online')`、`manage-amneziawg`（`start`/`restart`）、`awg_run(..., refuse_if_suspended=True)`（覆及 `install-amneziawg`、`manage-amneziawg` 的 `set_line`/`update` 与 `do-upgrade(target='awg')`，`peer-add`/`peer-del` 保持默认放行）、`_apply_vmess_enable`、`_apply_vlessenc_enable`、`manage-reality` 启用分支及 `install-xray` 写入单元与配置前均在锁内复核停用态，命中即刻拒启并返 `409`，不写盘、不开端口、不谎报运行态。
- 修复节点总流量限额重启用与手动校准遇空网卡采样残留过期基线触发误熔断问题（`portal.py`）：在 `_h_post_node_traffic_quota()` 的从关闭转为开启分支及 `calibrate_used_gb` 手动校准的双向与默认出站分支中，无有效网卡采样时显式重置 `iface_baseline_ready = False`（有有效采样且网卡列表非空时同步刷新 `last_interfaces`），杜绝短暂空采样残留陈旧基线致恢复采样瞬间叠加历史流量触发误熔断。
- 补齐默认出口网卡路由标志与零掩码校验并实现网卡集合漂移无损重建基线（`portal.py`）：`node_default_ifaces()` 在向后兼容 3 列单测夹具前提下，对 `/proc/net/route` 校验标志含 `RTF_UP`（`& 1`）且掩码为 `00000000`（剔除 `/1` 拆半隧道与停用路由），对 `/proc/net/ipv6_route` 校验标志含 `RTF_UP` 且不含 `RTF_REJECT`（`0x200`）；`advance_node_traffic_quota()` 在默认出口网卡集合发生变化时保留既有累计并以新网卡集合当前读数无损重建基线（本轮增量记 `0` 并标注 `'iface_rebased': True`），避免异构网卡读数相减或误判回绕引发误熔断。
- 修复混淆隧道客户端热生效失败提前销毁备份致僵尸连接问题，并补齐核心与主协议端口保护（`awgctl.sh`）：`peer_apply_live_add()` 与 `peer_apply_live_del()` 在热生效与服务重启双败时返回非零并保留原日志文案，`cmd_peer_add()` 与 `cmd_peer_del()` 推迟至热生效成功后再销毁备份文件，失败则先调用 `restore_peer_files()` 还原 `awg_peers.json` 与 `awg0.conf` 并清理备份后报错退出，支持幂等重试；`revoke_firewall()` 硬跳过 `22`/`80`/`443` 核心端口并检查非符号链接 `/etc/hysteria/client_meta.json` 主监听端口与 `/etc/hysteria/portal.json` 的 `tuic_config.port`（占用则告警跳过）；`cmd_install()` 对显式 `--port` 同步拒绝与主协议端口冲突。

## 2026-12-04 — 第七十批十项高危安全与可靠性修复，门户 2.83

- 管理接口基础认证接入登录防爆破与按来源失败计数并增设集群接口独立滑窗限流（`portal.py`，控制中心主程序）：在 `is_authenticated()`（会话与基础认证鉴权方法）中严格区分携带 `Authorization: Basic`（基础认证请求头）与匿名/失效会话凭证——携带基础认证头时先检查 `login_rate_limited()`（每来源 10 次/10 分钟与全局 200 次兜底），已锁定立即拒验并令全部 41 处管理端点、用户分享页及收尾分支返回 `429`，验密失败或超长基础认证头同时记入 `record_login_failure()` 与 `record_failure()`；未带基础认证头的匿名或过期请求返回 `401` 时仅计入 `record_failure()`（60 次/分钟网页失败桶），绝不误触 10 次登录锁；同步为 `/api/v1/`（集群接口）增设按来源鉴权失败滑窗限流（每来源 60 秒 30 次失败锁定返 `429`，不影响其他合法来源与同机控制台）。
- 跨进程状态合并防止已登出会话纪元回退并改为动态读取最新会话密钥与路径令牌（`portal.py`）：`merge_cli_owned_state()`（命令行状态合并函数）将 `session_epoch`（会话纪元）改为单调不减 `max(当前有效纪元, 磁盘有效纪元)` 杜绝定时刷新覆盖导致已登出 30 天会话复活；将 `'token'`（门户路径令牌）纳入 `CLI_OWNED_PORTAL_KEYS` 并执行纯 ASCII、非空、禁斜杠与反斜杠及控制字符校验；机主密码合并收紧为非空、非纯空白且无控制字符；`serve()`（门户主服务函数）移除静态局部闭包变量 `session_secret`，改由 `current_session_secret()` 在 `data_lock`（全局数据锁）下动态读取最新有效 `data.get('session_secret')`（缺失或损坏时回落 `data['auth_hash']`），覆盖会话签名、首页与页面刷新及用户分享页校验。
- 补齐四大代理引擎共用内网拒访网段的 IPv6 未指定、映射私网与转换前缀（`portal.py`）：在 `PRIVATE_REJECT_RULES`（内网与云元数据拒访规则清单）追加 `'::/128'`、七段精确 IPv4 映射 IPv6 私有/回环/元数据子网（`'::ffff:127.0.0.0/104'`、`'::ffff:10.0.0.0/104'`、`'::ffff:172.16.0.0/108'`、`'::ffff:192.168.0.0/112'`、`'::ffff:169.254.0.0/112'`、`'::ffff:100.64.0.0/106'`、`'::ffff:0.0.0.0/104'`）、NAT64 转换前缀 `'64:ff9b::/96'` 及基准私网 `'198.18.0.0/15'`（不误封合法公网双栈地址 `::ffff:1.1.1.1`），Hysteria 2、Xray、sing-box 与 GOST 四大代理引擎自动继承，彻底封堵借双栈地址直连本机回环鉴权、统计与云元数据漏洞。
- 加固反向代理来源头与协议头解析防多头伪造，并将登录成功清桶收窄至当前来源（`portal.py`）：新增 `_is_trusted_proxy_peer()` 与 `_last_forwarded_header_item()`，使 `_web_source_key()`（来源键提取）与 `_is_https_request()`（加密连接判定）仅在对端为本机回环反代（或测试桩未提供对端地址）时采信转发头，并通过 `headers.get_all(...)`（缺失时回落单头读取）合并全部同名头后取逗号分隔最后一个非空项；`clear_login_failures()`（登录成功清桶函数）改为仅清除当前来源的失败记录并按数量精确剔除全局桶对应条目，绝不清空其他被锁攻击者与全局防分布式爆破计数。
- 系统换装脚本显式安装动态地址客户端并在刷新引导前固定经典网卡命名（`alpine2debian.sh`，系统换装脚本）：容器内 `apt-get install`（装包阶段）按发行代号显式安装动态地址客户端（`trixie` 优先装 `dhcpcd-base` 回退 `isc-dhcp-client`，其余版本优先装 `isc-dhcp-client` 回退 `dhcpcd-base`），彻底解决禁用推荐依赖漏装客户端导致云主机重启失联问题；新增 `ensure_grub_classic_ifnames()` 在调用 `update-grub` 前校验 `/etc/default/grub`（引导默认配置）及其父目录均非符号链接常规文件，幂等向 `GRUB_CMDLINE_LINUX` 追加 `net.ifnames=0 biosdevname=0` 并原子替换，防止系统守护进程改名网卡引发断网。
- 系统换装脚本改为先卸净挂载再擦签、卸载失败立即中止并建立统一退出清理与防误重启守卫（`alpine2debian.sh`）：对齐第六十六批重装脚本规范，循环内先执行 `release_disk "$DISK"` 再查 `disk_mounts "$DISK"`，仅在确认挂载完全清空（`_clean_ok=1`）后才擦除整盘与子分区签名，三轮常规卸载失败立即 `die` 中止（绝不懒卸载后继续清盘写分区表）；挂载目标目录前双重校验 `[ ! -L "$MOUNT_DIR" ]`；新增统一清理函数 `cleanup_target_mounts()` 挂接 `EXIT`/`INT`/`TERM`（退出与中断信号），逆序清理临时密码文件、按 `sys`/`proc`/`dev` 卸除绑定挂载再卸 `$MOUNT_DIR`，收尾卸载失败明确报错并拒绝自动重启。
- 主安装脚本与升级脚本消除全部残留裸解释器调用并隔离门户服务启动环境（`install.sh`，主安装脚本）：将脚本前半段与内嵌 `do_upgrade.sh`（在线升级脚本）残留的 7 处裸 `python3` 内联调用（域名解析兜底、端口绑定探测、订阅端口挑选、解释器版本检查与门户升级三处校验）统一升级为 `python3 -I -c` / `python3 -I -`（解释器隔离模式），阻断公共临时目录同名模块劫持提权与语法校验绕过；`hysteria-portal.service`（门户系统服务单元）启动命令同步升级为 `/usr/bin/python3 -E -s ${HY2_DIR}/portal.py serve ${HY2_DIR}/portal.json`。
- 全脚本及在线升级脚本全部 29 处远端加密下载强制防协议降级重定向与跳数上限（`install.sh`）：为全部 29 处带重定向的远端加密 `curl -L`（证书客户端、核心二进制、升级脚本、门户整包、出口/入站代理与混淆隧道下载）显式补齐 `--proto '=https' --proto-redir '=https'` 与 `--max-redirs 5`（保留 `http://${domain}/` 触发签发调用不变，全部 `--max-filesize` 严格采用空格写法），并为公网地址探测补齐 `--proto '=https' --max-filesize 1024`，阻断明文降级泄漏访问令牌与无限跳转挂起。
- 加固多协议主机标量防定界符注入、统一查询串与订阅凭据编码并对齐 VMess 主机头（`portal.py`）：`_clean_host_scalar()`（主机标量清洗函数）拦截 `@`/`/`/`?`/`#`/`&`/`=`/`%`/`\`/引号/尖括号等链接保留定界符；`reality_uri_for_user()` 改用 `urlencode` 按既定键序拼接查询串防止参数注入；`prepare()` 与 `_refresh_portal_state()` 统一以 `quote(str(...), safe='')` 编码管理员订阅链接中的用户名与密码，消除链接截断与页面摘要漂移；`vmess_uri_for_user()` 中 `'host'` 对齐 `_sni` 与 Clash/Sing-box 配置保持一致。
- 扩展端口跳跃服务单元归属核验支持存量旧版无注释单元四重强特征安全迁移（`install.sh`）：保留 `[[ ! -L "$unit" && -f "$unit" ]]` 符号链接防护，在命中现行 `--comment hy2-installer` 之外，允许同时通过非符号链接常规文件、精确描述行与 `Before=hysteria-server.service`、非符号链接常规 `client_meta.json` 合法跳跃区间与监听端口、以及单元内精确匹配 `--dport <start>:<end> -j REDIRECT --to-ports <target>` 四重核验的存量旧版单元安全清理并升级，彻底打通旧节点升级与改配置路径并继续拒绝第三方同名或软链单元。

## 2026-12-04 — 第六十九批十项门户核心安全与可靠性修复，门户 2.82

- 回环统计请求显式禁用环境代理防止统计密钥外泄与踢人绕过（`portal.py`，控制中心主程序）：`_open_loopback_stats()`（回环统计请求封装函数）改为 `urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectStatsHandler)`，覆盖宿主机或服务单元中的代理环境变量，阻断发往 `/online` 与 `/kick` 的明文鉴权头外发至代理服务器及伪造响应绕过撤权下线，同时保留测试打桩替换 `urllib.request.urlopen` 的兼容语义。
- 门户自更新重启回滚脚本加固隔离探针并消除非原子覆写与符号链接跟随风险（`portal.py`）：`portal_update_restart_script()`（自更新重启回滚脚本构造函数）将健康探针升级为 `python3 -I -c` 隔离模式并内联禁用环境代理、禁用 3xx 重定向、校验 HTTP 200 状态码与 65536 字节读上限；回滚备份恢复改为先校验目标与备份均非符号链接再经同目录 `mktemp` + `cp -p -f` + `mv -f` 原子替换以保留原有权限位（`0600`）；双重失败标记落盘改拒符号链接并以同目录临时文件原子替换写入。
- 收紧节点总流量限额三处网卡采样有效性判据杜绝路由瞬断误熔断（`portal.py`）：将 `advance_node_traffic_quota()` 跨月重置与增量推进分支以及 `_h_post_node_traffic_quota()` 共三处 `has_iface_sample` 统一收紧为 `bool(ifaces) or tx_raw > 0 or rx_raw > 0`，严禁仅凭 `boot_id` 非空误判空网卡采样有效，彻底修复短暂无默认路由抖动清零 `last_raw_tx`/`last_raw_rx` 导致 5 秒恢复后把开机历史流量计入新周期触发误熔断的严重故障。
- 强化门户防火墙端口收回核心端口硬保护与双栈输入链全覆盖（`portal.py`）：`firewall_port(..., open_=False)` 顶部硬拒绝收回 22、80、443 关键端口（保留 `open_=True` 正常放行）；`close_protocol_port()` 在 `data_lock` 内深拷贝配置快照消除并发修改竞态，并合并保护门户自身端口、`client_meta.json` 监听与订阅端口及 `awg_meta.json` 混淆隧道端口；将 `_nft_input_chain()` 升级为 `_nft_input_chains()` 返回全部 `hook input` + `policy drop` 链（保留原函数名兼容包装）并在 `firewall_port()` 中逐链同步增删，修补双栈主机遗漏 IPv6 放行与收回残留。
- 封堵整机停用态未收录托管单元绕过、补齐锁内复查与启动全原因补扫（`portal.py`）：`unit_suspended()` 收紧为 `state.get('suspended') is True and (unit in state['units'] or unit in TRAFFIC_SUSPEND_UNITS)`，阻断低权限代理接口与备用协议入口拉起停用瞬间未运行的托管服务并继续对非法服务名返回假；`_apply_anytls_enable()` 与 `_apply_tuic_enable()` 在进入各自协议锁后复查 `unit_suspended()` 拒启，消除并发停服竞态；服务启动重放停服逻辑取消仅限 `local_quota` 条件，任一停用原因均补扫全部托管单元误活服务并停止。
- 用户改密与停用接口在备用协议同步前即刻踢断旧会话防止同步失败重试永久漏踢（`portal.py`）：`/api/v1/users/create`（同名改密）、`/api/v1/users/update`（改密与停用）及 `/api/v1/users/set_status`（停用）在 `save_data()` 落盘后、`_sync_reality_clients()` 返回 503 之前即刻调用 `_kick_old_password_sessions(user_id)` 断开 Hysteria 2 旧会话，避免备用协议临时故障阻断断连及 503 重试因密码差分归零造成永久漏踢，并在显式踢人失败时自动补入待撤权队列兜底重试。
- 扩展协议启停事务三锁作用域、补齐无原配置停服与增量合并回滚杜绝复活已删用户（`portal.py`）：`_h_post_manage_reality` / `manage-vmess` / `manage-vlessenc` / `manage-anytls` / `manage-tuic` 停用及 `_apply_vmess_enable` / `_apply_vlessenc_enable` 将更新内存配置、`save_data()` 与异常回滚整体纳入核心锁 + 跨进程核心文件锁 + 协议锁临界区（严守 `data_lock` 不包裹 `save_data()`）；VMess 与 VLESS-Enc 首次无原配置回滚参照 Reality 调用 `_restore_systemd_service_state('xray', previous_service_state)` 确认停服；新增 `_build_xray_inbound_rollback_config()` 在锁内重读当前 `xray.json` 并仅按最新准入名单恢复/移除本协议入站，杜绝用陈旧整文件快照复活已撤销用户或覆写并发协议入站。
- 加固入站代理安装停用态拦截、锁内资产替换事务并禁止回滚覆写并发代理列表（`portal.py`）：`_h_post_install_gost()` 入口检测 `unit_suspended('gost')` 明确返回 409 拒绝（覆盖首次安装与已有资产修复），彻底消除停用态自检误删资产与 200 谎报已运行；将网络下载与可执行探针留在锁外，进入 `gost_operation_lock` 后复查停用态并原子串行化完成快照旧资产、替换二进制与单元、重载校验及异常回滚；`restore_gost_assets()` 在本流程未修改代理列表时绝不覆写并发变更后的 `data['proxy_services']`。
- 前后端二维码矢量图全面升级严格白名单解析与沙箱隔离渲染并加固图像内容安全策略（`portal.py`、`portal_assets.py`）：后端 `_is_safe_svg_payload()` 改用顶层 `xml.etree.ElementTree.fromstring()` 白名单 XML 解析，拒绝 `<!DOCTYPE`/`<!ENTITY`/`<![CDATA[`、`<?xml-stylesheet` 等任意 XML 处理指令、闭合逃逸、非白名单标签、事件/`style` 属性及非 `#id` 外链引用，并在 `_normalize_qr_svg()` 与全部状态接口统一复用；为全部 `image/svg+xml` 响应下发独立严格沙箱内容安全策略头（`default-src 'none'; sandbox; ...`）；前端 `portal_assets.py` 抽取统一安全清洗与隔离渲染函数 `sanitizeQrSvg()` / `renderSafeQrHtml()`（拦截 XML 处理指令，浏览器环境走 `DOMParser` 严格白名单验证 + `<img src="data:image/svg+xml;charset=utf-8,...">` 隔离渲染）并全面接入 7 处二维码展示点。
- 收紧全局重定向处理器防明文降级与内网跳转并锁定核心升级安全协议（`portal.py`）：`_PreserveHeadRedirectHandler.redirect_request()` 新增安全守卫，收敛最大重定向次数为 5 次，严格禁止 `https` 降级 `http` 及任意 `ftp`/`file`/控制字符/空主机名重定向，拦截字面量回环、私网、运营商共享私网（`100.64.0.0/10`）、链路本地、非标准 IPv4 字面量（短段/纯十进制/八进制/十六进制）、保留/多播/未指定地址及 `localhost`/`*.localhost` 跳转防服务端请求伪造；`_upgrade_core_binary_locked()` 两处最终跳转链接协议校验同步收紧为仅放行 `https`。

## 2026-12-04 — 第六十八批十项安全与缺陷修复，门户 2.81

- 只读体检模式彻底隔离系统写操作并补齐域名解析探测（`reinstall-debian13.sh`，重装脚本）：在 `CHECK_ONLY=1` 或 `DRY_RUN=1` 模式下禁用截断覆写生产默认日志 `/root/reinstall-debian13.log`，并隔离第 2 步无默认路由与解析失败分支中的全部写操作（不运行 `apk update/add`、`ip link set up`、`udhcpc`，不删除覆写 `/etc/resolv.conf`），仅输出只读体检告警；同步为域名解析探测补齐 `getent hosts github.com` 与 `alpine2debian.sh` 对齐，避免精简系统未装 `nslookup` 时误判。
- 证书链修复脚本防顶格注释截断段落并规范化相对配置与证书目录路径（`fix_cert_chain.sh`，证书链修复脚本）：将 `cert_of`、`set_tls_cert`、`masq_https_port` 三处配置段落退出正则统一改为 `/^[^[:space:]#]/ {f=0}`，防止顶格注释行提前截断 `tls:` 或 `masquerade:` 段落；校验常规配置文件后立即绝对化 `CONFIG`（保留相对证书路径拼接语句），选中 `$FULL` 后仅规范化其父目录绝对路径并保留原文件名，消除错位前缀与 `..` 段同时完整保护自动续签软链接。
- 拒绝 IPv6 区域标识与控制字符穿透地址和主机白名单（`usage-meter-readers-20261007-v1.py`、`panel-join.py`）：在流量采集读取器的 `_norm_ip()`、`_addr_ip()` 与面板接入脚本的 `_safe_host()` 中前置拦截控制字符并显式拒绝携带 `scope_id` 区域后缀的 IPv6 地址，杜绝恶意区域后缀挟带控制符或元字符穿透名单，同时保持常规 IPv6（`2001:db8::1`、`::1`）与 IPv4 映射地址正常通过。
- 堵住双端地址尾缀边界与编码路径穿越缺口，并收紧面板端口回退缩进判定（`panel-join.py`、`usage-meter-readers-20261007-v1.py`）：在 `--panel` 校验与 `_validate_loopback_http_base()` 中拦截原始地址含 `?`、`#`、`;`、`\`、非 ASCII 字符及 `netloc` 以 `:` 结尾的空端口绕过；`panel-join.py` 路径穿越检验新增多轮百分号解码检测，拒绝 `%2f`/`%5c`/`%00`、反斜杠与解码后 `..` 目录段；`listenHTTPS` 回退扫描记录 `masquerade:` 首个有效子行缩进，仅匹配一级子键防止深层嵌套同名键泄漏。
- 混淆隧道脚本建立全局临时与备份路径登记及统一退出信号清理钩子（`awgctl.sh`，混淆隧道管理脚本）：新增 `AWG_TEMP_PATHS` 登记数组、`awg_register_temp`/`awg_unregister_temp`/`awg_cleanup_temp_paths` 辅助函数及串联 `awg_transaction_on_exit` 的全局 `EXIT`/`INT`/`TERM` 清理钩子（先清临时与备份文件再决定事务回滚），全面覆盖 `download_binaries`、`peer_apply_live_add`、`cmd_peer_add` 与 `cmd_peer_del` 并为未护栏的 `mktemp`/`chmod`/`mv`/`cp`/`awg_atomic_copy_file` 补齐显式失败清理分支，彻底消除 `set -e` 异常退出或信号中断后的明文私钥与预共享密钥滞留。
- 计量配置读盘防命名管道永久阻塞并消除缺口缓存布尔整数键碰撞（`usage-meter-runtime-20261007-v1.py`、`usage-meter-xray-config-20261007-v1.py`）：在 `from_file()` 与 `_read_regular_config_bytes()` 的 POSIX `os.open` 标志并入 `getattr(os, 'O_NONBLOCK', 0)`，使命名管道立即返回描述符并被 `S_ISREG` 拒绝，消除门户启动阻塞与时间差挂死；新增 `_typed_cache_fingerprint()` 将 `_recent_gaps()` 与 `_has_recent_gaps()` 缓存键转为严格区分 `bool`/`int`/`float` 的不可变类型指纹，杜绝 Python `1 == True` 与 `0 == False` 隐式相等污染缺口缓存。
- 本机证书扫描收窄受控路径、强化属主与写权限校验并消除分隔符截断（`install.sh`，主安装脚本）：`select_local_certificate()` 收窄扫描范围为 `/etc/letsencrypt/live`、`/root/.acme.sh` 与最多三层深度的 `/home/*/.acme.sh`，严格校验目录/证书/私钥（含软链自身与目标）属主等于当前有效用户且不含组写/他人可写位（`022`）并校验证书链完整性；废弃 `|` 拼接改用平行数组 `cert_files`/`key_files` 与 `find -print0` + `IFS= read -r -d ''` 防止路径含 `|` 或换行截断；`fullchain.cer` 优先匹配同域名前缀 `.key` 避免多私钥错配。
- 加固反代占位页替换事务与证书客户端凭据备份权限及目录链接拒检（`install.sh`）：`scrub_caddy_identity()` 补齐 `! -L "$cf"` 与 `! -L "$bak"`、同目录 `umask 077` 候选文件挂 `RETURN` 清理陷阱、先执行 `caddy validate` 通过后再继承原权限原子 `mv -f`，绝不先截断生产 `Caddyfile`；`hy2_acme_disable_auto_upgrade()` 拒绝目录/文件/备份符号链接，废弃 `cp -a` 改为私有掩码重定向备份并显式 `chmod 600` 消除 `0644` 明文 DNS 凭据泄漏；`hy2_acme_install_verified()` 补齐 `[[ -L "$home" || -L "$acct" ]]` 拒检。
- 前置门户初始化与刷新符号链接守卫并补齐重启核心前停用态复核（`install.sh`）：`setup_portal()` 在调用 `portal.py` 前即校验全部 5 个关键路径非符号链接，杜绝沿用模式遇链接静默跌入 `prepare` 清空全量用户；命令行 `install` 拒绝符号链接 `portal.json` 并收紧沿用判定为 `! -L && -f`；`refresh_portal()` 补齐 `portal-access.json`、`client_meta.json`、`config.yaml` 的 `-L` 拒检；`setup_systemd()` 与 `warp_migrate_legacy_outbound()` 在重启核心服务前复核 `traffic_suspended`，停用态仅完成写盘与重载并跳过拉起核心。
- 加固云端代理安装归属与状态核验并修复彻底卸载多处残留与链接缺口（`install.sh`）：`install_warp_local_proxy()` 前置 `-L` 检查补入 `/root/wgcf-profile.conf`、`${WGCF_DIR}/wgcf-profile.conf` 与 `.hy2-wgcf-owned`，补齐 `$WGCF_BIN` 归属守卫与独立归属标记，入口注册统一 `RETURN` 清理陷阱，移动前复检 `! -L`，将 `wireproxy` 改为 `enable` + `restart` 后核验 `systemctl is-active --quiet wireproxy` 不再吞错谎报成功；`uninstall_all()` 废弃证书自愈三文件 `&&` 改为逐一核验 `! -L` 与归属特征独立清理 `.timer`/`.path`/`.service` 及自愈脚本，执行 `acme.sh --remove` 前补齐目录与脚本 `! -L` 校验，AWG 兜底卸载补停服失败保资产、反斜杠 `..` 穿越校验与 `rm -rf --`。

## 2026-12-04 — 第六十七批十项高危修复，门户 2.80

- 收窄二进制构建工作流权限、禁检出持久化令牌并补齐工具链标签校验（`.github/workflows/build-awg.yml`，构建发布工作流）：将顶层权限收窄为 `permissions: {}`，仅在 `release`（发布）作业显式声明 `contents: write`，彻底杜绝第三方源码编译作业携带仓库写令牌；全部 3 处 `actions/checkout@v5` 显式增加 `persist-credentials: false`；`tools`（工具链）作业检出前补齐 `LC_ALL=C` 标签白名单正则及 `..` 拦截并通过步骤输出传入 `ref:`；`go`（数据面）作业写入 `version.go` 改走 `env:` 传参消除脚本正文直接插值。
- 门户语法校验启用解释器隔离、本地快路径拦截公共可写目录并隔离全部门户脚本启动（`install.sh`，主安装脚本）：`portal_files_ok()` 改为 `python3 -I -c` 阻断工作目录同名模块提权与校验绕过；`portal_ensure_py()` 与 `awg_ensure_ctl()` 本地快路径改用 `python3 -I` 核验源目录与全部候选文件均非符号链接常规文件、源目录无他人可写位（`mode & 0o002 == 0`）且属主为 `0` 或当前进程有效用户编号，拦截 `/tmp` 等公共可写目录投毒；4 处调用 `portal.py`（刷新、沿用、初始化及证书自愈脚本）统一改为 `python3 -E -s` 阻断环境变量与用户站点包劫持。
- 修正证书客户端校验清单与 DuckDNS 插件错配并补齐接口签发参数（`install.sh`、`tests/test_download_integrity.py`）：`HY2_ACME_FILES` 更新为 `acme.sh dnsapi/dns_cf.sh dnsapi/dns_ali.sh dnsapi/dns_duckdns.sh`，消除既有安装绕过 `dns_duckdns.sh` 哈希核验与新装必败问题；`setup_cert_via_dns_api()` 补齐 `--server letsencrypt --keylength ec-256` 及经前缀与空白控制字符校验的可选第 2 参 `--accountemail`，`setup_acme_certificate()` 透传 `"$ACME_EMAIL"`。
- 加固门户升级内嵌配置自愈脚本，消除注释锚点误插、符号链接覆写与单元权限错配（`install.sh`）：`do_upgrade.sh` 内嵌 `repair-config.sh` 顶部启用 `set -euo pipefail`；`PYEOF2` 改用行首正则 `(?m)^masquerade:[ \t]*(?:#.*)?$` 匹配且经同目录原子临时文件写盘并拒绝符号链接；`usage-meter-config.json`、`client_meta.json`、`hy2-cert-selfheal.sh` 及 3 个系统服务单元均校验父目录与目标非符号链接并同目录原子替换，显式设权（配置 `0600`、脚本 `0755`、服务单元 `0644`）；`_cwd` 增加 `[[:cntrl:]%$]` 与符号链接过滤。
- 门户事务锁与状态读盘禁用符号链接、环回探针免疫环境代理、临时目录检错与停用态故障拒绝（`install.sh`）：`do_upgrade.sh` 的 `PYBUNDLE` 环回健康探针改用禁环境代理与禁重定向开启器 `build_opener(ProxyHandler({}), _NoRedirectHandler())` 并限读 `65536` 字节（同时保留单测 `urlopen` 桩兼容），重启门户前容错执行 `systemctl reset-failed hysteria-portal`；`.portal-update.lock` 与 `portal.json` 改用 `O_NOFOLLOW` + 常规文件及 16 MiB 体积上限校验；全部 4 处 `mktemp` 补齐 `|| exit 1` 与非空检查防写穿根目录；`core` 分支拒绝符号链接 `$HY2_BIN`；`do_upgrade.sh core` 与 `toggle_warp.sh` 停用判定统一改为故障拒绝（`portal.json` 为符号链接、不可读或损坏一律拒重启核心）。
- 根除证书信任模型自愈四重漏洞（`install.sh`）：`sync_cert_meta()` 相对路径 `tls.cert` 无条件按 `${HY2_DIR}/${cert_file}` 解析并拒绝 `..` 穿越段与反斜杠，杜绝工作目录同名文件劫持；显式声明 `tls.cert` 但证书文件暂缺时告警返回，绝不回退旧自签导致传输层信任降级；解析前预检 `openssl x509 -noout` 且 `cn`/`sans`/`subject` 全空时拒写；`for _san` 改用 `while IFS= read -r _san` + `[[:space:]]*DNS:` 逐行读取彻底消除通配符路径展开污染与制表符漏匹配。
- 入站代理安装前置拦证书目录符号链接、回滚校验父目录防穿越删改并补统一清理陷阱（`install.sh`）：`install_gost()` 前置符号链接检查补入 `$HY2_DIR/gost-cert`、`cert.pem` 与 `key.pem`；`_restore_gost_asset()` 与全部 `else rm -f` 回滚删除分支均校验父目录非符号链接防穿越篡改或误删宿主目录文件；函数入口注册统一 `RETURN` 清理陷阱并在辅助函数返回后重挂防明文备份残留；`openssl req` 改先写同目录 `umask 077` 临时文件并 `chmod 600` 后原子 `mv -f` 替换。
- 端口收回全面补齐符号链接防护、远程登录端口 22 保护、归属与停用感知及旧跳跃区间回收（`install.sh`）：`close_installer_ports()` 与 `close_replaced_ports()` 补全 `HY2_META_FILE` 与 `portal.json` 的 `! -L` 拒检并硬排除 TCP `22`、`80`、`443`；`close_installer_ports()` 新增可选参数感知 `uninstall_all()` 保留的宿主服务/已停用协议/保留中的混淆隧道端口，统计失败数不再吞错谎报成功；`close_replaced_ports()` 升级为按 `proto:port` 精确比对并纳入混淆隧道 UDP 端口及旧跳跃区间回收，同步接入菜单重装与命令行 `install` 换端口流程。
- 重装脚本补全救援环境下载工具、阻断明文降级重定向并隔离私有临时目录（`reinstall-debian13.sh`）：缺 `curl` 且存在 `apk` 时独立尝试安装 `curl ca-certificates` 使体积上限与严格证书校验真实生效；`download_installnet()` 仅放行加密协议地址，`curl` 补齐 `--proto '=https' --proto-redir '=https'`（保留空格写法 `--max-filesize 2097152`），外部 `wget` 兜底补 `--max-redirect=5` 与 `2097153` 字节截断上限；主流程将 `IN_FILE` 迁入 `(umask 077 && mktemp -d)` 独占 `0700` 临时目录并挂 `EXIT`/`INT`/`TERM` 清理陷阱。
- 证书链修复脚本消除备份权限放宽窗口、保留属主属组并防止回滚剥离原组读权限（`fix_cert_chain.sh`）：备份前记录原配置权限与属主属组，备份改用 `(umask 077 && cat -- "$CONFIG" > "$BK" && chmod 600 "$BK")` 彻底消除 `cp -a` 短暂放宽权限窗口；`set_tls_cert()` 补充 `chown --reference="$1" "$tmp"`；`restore_config_file()` 还原时显式恢复原权限与属主属组，杜绝回滚将 `0640` 永久降级为 `0600` 致非特权服务双败停服；临时文件清理陷阱扩展至 `INT`/`TERM`。

## 2026-12-04 — 第六十六批十项高危修复，门户 2.79

- 环回统计请求禁用环境代理防明文密钥泄露与劫持（`usage-meter-readers-20261007-v1.py`，流量采集读取器）：`_open_no_redirect()`（无重定向请求函数）显式传入空代理处理器 `urllib.request.ProxyHandler({})` 覆盖默认环境代理变量，杜绝节点存在代理环境变量时把环回接口的明文鉴权头统计密钥发往外部代理或遭伪造响应劫持，同时保留测试桩替换 `urllib.request.urlopen` 的兼容行为。
- 解耦计量相邻采样集与待重设基线集，修复首轮与瞬断丢流量及同轮删号重建串账（`usage-meter-core-20261007-v1.py`，流量计量核心模块）：`apply_sample()`（采样入账函数）将瞬时速率相邻采样集 `sampled_users` 与停用/退役待重设基线集 `rebaseline_users` 彻底解耦，修复新用户首轮突增、短暂空响应恢复及换纪元后流量静默清零问题；并在移除退役名单前先记录同轮同名重建集 `recreated`，统一清理旧累计 `totals` 与旧偏移 `adjustments` 且跨来源同步标记重设基线，杜绝新旧账号串账。
- 锚定连接事件日志列位防日志注入瘫痪与伪造，并统一排序时钟域（`usage-meter-readers-20261007-v1.py`，流量采集读取器）：`parse_events()`（连接事件解析函数）对控制台日志收紧为仅接受行首简写或标准四列格式（事件名精准位于第 3 列），彻底阻断普通错误/伪装请求日志夹带连接关键词触发整机在线识别瘫痪或伪造受害用户在线记录；当同批日志存在单调时钟缺失时整批统一改按实时墙钟排序，消除开机微秒与纪元微秒混比乱序。
- 在线采集二次读数同步与服务换纪元严格作废陈旧计数（`usage-meter-readers-20261007-v1.py`，流量采集读取器）：`read_live_connections()`（实时在线连接采集函数）在回退路径发起二次 `read_hysteria_online()` 前先将陈旧的 `core_counts` 置空，待二次读数与服务实例编号复核全部通过后再刷新，防止二次读数失败或服务重启换纪元时沿用过期零在线计数绕过设备并发限制；异常零在线兜底分支同步剥离旧地址列表中的残留项。
- 计量运行时统一过滤含控制字符脏用户键，防单条坏键拖死全节点计量（`usage-meter-runtime-20261007-v1.py`，流量计量运行时调度器）：新增与计量核心同源的 `_is_valid_uid()`（合法用户标识校验函数），统一覆盖 `registered_users`、`active_users`、`adjusted` 预校验、写回循环与 `_measurement_total()`，隔离历史迁移或手工编辑混入的控制字符脏键，同时完整保留正常用户损坏账本整批拒绝的金融一致性语义。
- 收紧射线设备上限路由就绪判定与在线统计严格布尔检查（`usage-meter-xray-config-20261007-v1.py`，射线计量配置模块）：`iplimit_routing_ready()`（设备上限路由就绪检查函数）与 `add_iplimit_routing()` 不变量全面对齐，逐项校验接口标识 `api.tag == 'usage-meter-api'`、全部出站为字典、`outbounds[0]` 非托管黑洞、`outbounds[1:]` 恰有唯一一条协议为 `blackhole` 的 `iplimit-block` 出站及首位规则为 `API_RULE`，堵住误判已就绪跳过修复导致的断网或封禁绕过；同步将 `enable_reality_online()` 的 `statsUserOnline` 变更判定收紧为严格 `is True`。
- 混淆隧道防火墙钩子改幂等写入与容错循环清理（`awgctl.sh`，混淆隧道管理脚本）：`render_server_config()`（服务端配置渲染函数）中 `PostDown` 每条规则改为 `while iptables -D ...; do :; done` 容错循环清理，彻底修复跨版更新或防火墙重载后遇缺失规则在遇错即退模式下中止导致后续规则泄漏；`PostUp` 改为先检查存在再写入的幂等规则，且在主放行规则缺失时先行清理残留拒绝规则再插回，严格确保五条私网与云元数据拒绝规则始终顶置在放行规则之上。
- 混淆隧道事务快照与回滚兼容真实系统服务管理器空串输出并修正目录清理顺序（`awgctl.sh`，混淆隧道管理脚本）：`awg_transaction_snapshot()`（事务快照函数）对未安装单元且 `systemctl is-enabled` 输出空串归一化记为 `not-found`；`awg_transaction_restore()`（事务回滚函数）统一识别原本无单元场景，删单元前先容错停服与取消自启、重载单元后跳过报错型停用/禁用，并将二进制与版本文件 `$AWG_VERSION_FILE` 清理提前到 `rmdir -- "$AWG_DIR"` 之前，消除首次安装失败回滚必败与脏目录残留。
- 换装脚本分区节点创建函数移除前置短路并修正设备号探测时序（`alpine2debian.sh`，系统换装脚本）：`mk_partnode()`（分区节点创建函数）移除首行 `[ -b "$_node" ] && return 0` 短路，改为始终先依次尝试 `partprobe`、`blockdev --rereadpt`、`partx -u`/`partx -a -n` 与 `mdev -s` 强制刷新内核分区表后再判定块设备就绪，杜绝重写分区表禁重读后沿用旧分区错位格式化变砖；将 `_sysdev` 路径探测移至重载与等待之后并为读取命令补齐 `|| true`。
- 重装脚本改为先卸净挂载再擦除签名并严格兑现卸载失败中止承诺（`reinstall-debian13.sh`，重装脚本）：调整清盘段顺序为先执行最多三轮常规卸载并确认 `disk_mounts` 清空后再对整盘与子分区执行 `wipe_disk`；未显式传入强制参数 `--force-rescue-disk` 时，卸载失败绝不执行延迟卸载或擦签，立即调用 `die` 中止重装保护运行中系统盘；同步补齐仅子分区含光盘映像签名（`_iso_signature = 1`）的清理触发条件。

## 2026-12-01 — 节点总流量限额界面紧凑精修与三处边角缺陷修复，门户 2.78

- 节点总流量限额控制中心界面重构精修（`portal.py`、`portal_assets.py`）：标题去除英文缩写升级为「节点总流量限额与自动熔断」；采用默认折叠设置区的紧凑监控概览卡，桌面端折叠态高度大幅收窄、把首屏空间还给多用户列表，并在概览区顶部提供轻量「刷新」与「修改设置 / 收起设置」折叠切换按钮；新增醒目「剩余额度」展示（`#nq-remaining-text`）与三态渐变进度条，下排改为自适应紧凑元数据栏并对日期时间片段实施不可折行保护，杜绝日期时间从中间劈断；熔断告警条置于折叠区之外确保折叠态一目了然，点击顶部红色熔断横幅跳转按钮自动展开设置区；配置区启用现代纯样式滑动开关、左右两列控件严格像素级齐平（小时/分钟子标签采用屏读隐藏类 `.sr-only` 兼顾无障碍与齐平）、精简重复解释文字并完整适配移动端单列零横向溢出。
- 修复三处流量限额边角缺陷（`portal.py`、`portal_assets.py`）：① 修复停用跨月后重新启用或手动校准时未重对齐周期锚点、导致保存后 5 秒被守护线程误判跨月归零的问题（`_h_post_node_traffic_quota` 在重启用或校准时立即将 `cycle_key`/`cycle_start_ts` 对齐当前周期）；② 修复物理网卡仅出站口径（`iface_tx`）手动校准未同步清零历史入站累计（`iface_rx_accum`）、导致后续切回双向总计（`iface_both`）时数值暴涨或误熔断的问题；③ 修复熔断提示触发时间硬编码协调世界时的问题，`node_traffic_quota_summary` 新增按当前所选结算时区格式化的 `tripped_at_display`（非东八区自动附折合北京时间），前端优先渲染该字段并与所选时区保持一致。

## 2026-11-28 — 节点总流量限额升级多时区与精确周期重置计划，门户 2.77

- 周期重置引擎支持自由选择每月几号、几点几分与结算时区（`portal.py`）：在 `node_traffic_quota` 中新增 `reset_hour`（`0..23`）、`reset_minute`（`0..59`）与 `reset_tz` 字段；支持北京时间（全新配置默认 `Asia/Shanghai`）、协调世界时、美国太平洋时间（谷歌云免费层计费，自动夏令时）、美国东部时间、东京、新加坡、香港、台北、伦敦、欧洲中部/法兰克福及完整固定偏移 `UTC-12:00` 至 `UTC+14:00`（分钟支持 `00/15/30/45`）；内置零外部依赖的夏令时回退引擎 `_QuotaRuleDstTz`（精准支持北美与欧洲夏令时、春跳与秋叠 `fold=0`），在缺少 `tzdata` 的精简 Linux 容器与 Windows 环境下绝不抛异常；存量 `2.76` 无 `reset_tz` 配置自动兼容为 `UTC 00:00` 原周期零漂移；修改重置日、时分或时区保存时自动重新对齐周期锚点，绝不误清零本周期已用流量；`node_traffic_quota_summary` 增补 `reset_hour`/`reset_minute`/`reset_tz`/`reset_tz_label`/`reset_tz_offset`/`next_reset_display`/`next_reset_beijing_display`。
- 网页会话接口校验与控制中心界面升级（`portal.py`、`portal_assets.py`）：`POST <prefix>node-traffic-quota` 严格校验小时、分钟与时区并支持累计模式省略隐藏字段；网页卡片在按月重置模式下提供结算时区、每月 1–31 日与 24 小时制小时/分钟下拉选择器（全量配置可达标签，切至累计模式统一隐藏且不提交脏参数），顶部状态栏实时展示完整定时规则与非北京时间时的折合北京时间。

## 2026-11-28 — 新增节点总流量限额与自动硬熔断防超量功能，门户 2.76

- 新增节点总流量限额与自动硬熔断引擎（`portal.py`）：支持三种统计口径自由切换（`iface_tx` 默认物理出口网卡仅出站，排除隧道与虚拟网卡、`users_total` 所有用户累计总流量、`iface_both` 物理出口网卡双向总计），支持 `monthly`（UTC+00:00 账单日 1–31 日、2 月等短月自动钳制至月末自动归零恢复）与 `cumulative`（累计上限不自动重置）两种周期模式，并支持可选手动校准当前周期已用流量（GB）。
- 硬熔断防复活与主控和平共存（`portal.py`）：新增独立 5 秒后台守护线程 `node_traffic_quota_worker`（`except BaseException` 永生兜底且不吞退出信号），触达限额瞬间立即调用整机停用引擎关停全部 6 个对外代理服务（`hysteria-server`、`xray`、`gost`、`amneziawg-server`、`hy2-anytls`、`hy2-tuic`）并绕过节流强制落盘，始终保留控制中心与远程登录；熔断期间每 5 秒持续防复活，重启后门户自动保持停用；在 `data['traffic_suspend']` 中维护 `reasons` 原因隔离列表（`controller` / `local_quota`，兼容旧版无 `reasons` 视为 `['controller']`），确保外部主控制台与本机限额互不误解封、互不越权启动；通过 `last_boot_id` + 网卡增量与 `users_accum` + `last_user_bytes` 正增量保障重启、回绕、首次启用与删除用户均不丢流量、不倒退、不自锁。
- 新增网页会话路由与实时面板界面（`portal.py`、`portal_assets.py`）：新增 `GET / POST <prefix>node-traffic-quota` 网页会话鉴权路由（带严格 `Content-Length` 位数守卫、零锁内写盘、CLI 状态合并保护），并将实时限额摘要并入 `GET <prefix>traffic-speed`；在多用户管理页紧邻「总已用流量」新增实时限额徽章与「节点总流量限额与自动熔断（防 VPS 超量）」卡片，触发熔断时在页面顶部展示醒目红色熔断横幅并提供一键跳转按钮。

## 2026-11-24 — 第六十五批十项修复，门户 2.75

- 门户代理服务数量上限、端口与密码严格边界、深拷贝端口快照及 GOST 备份常规文件校验（`portal.py`）：`_manage_proxy_operation()` 新增代理服务总数上限（`<= 128`）防配置与端口表无限膨胀，端口入参拒绝非字符串/非整数与前导零（收紧为 `^[1-9][0-9]{0,4}$`），统一限制 HTTP/HTTPS 代理密码 `<= 256` 字符，并将新建与删除分支锁内端口快照由浅拷贝 `dict(data)` 升级为深拷贝消除并发迭代崩溃隐患；`_h_post_install_gost()` 备份现有 GOST 资产前校验 `stat.S_ISREG` 与体积上限（二进制 `128 MiB`、其余资产 `4 MiB`），防范 FIFO 阻塞与超大文件耗尽内存。
- 面板自更新备份/回滚常规文件校验与目录刷盘及 sing-box 协议启用加固（`portal.py`）：面板自更新备份与异常回滚读盘前均以 `lstat()` + `stat.S_ISREG` + `16 MiB` 上限拦截符号链接与非常规文件，并在回滚结束后对 `base_dir` 执行 `O_DIRECTORY` 目录 `fsync` 保证落盘持久；`_apply_anytls_enable()` 将端口避让快照升级为深拷贝并在读盘前补充 `stat.S_ISREG` 校验；`_apply_tuic_enable()` 清洗含空白或控制字符的旧 `secret` 并为单元与配置文件补齐 `stat.S_ISREG` 防线。
- 门户跳转头防注入、出站探活并发限流、BBR 状态常规文件校验与 WARP 内嵌脚本前置防线（`portal.py`）：`_h_post_manage_user()` 302 跳转 `Location` 过滤控制字符防响应头拆分，同步失败回滚改以 `previous_had_user` 精确判定；`_ob_probe()` 限制 `addr <= 512` 且拒绝控制字符，并新增有界非阻塞信号量 `_ob_probe_sem`（最多 4 路并发，超限返 `429`）防止连点探活占满门户线程槽阻塞 `/auth`；`_h_get_bbr_status()` 改用单次 `stat.S_ISREG` 读 `99-bbr.conf` 并清洗 `sysctl` 输出控制字符；`_h_post_install_warp()` 内嵌脚本在归属探测 `grep` 前先行拒绝符号链接资产。
- 安装脚本 WARP 代理、Nginx 借证与 DNS API 证书签发符号链接、权限掩码与私钥收紧守卫（`install.sh`）：`install_warp_local_proxy()` 入口遍历全部 11 项 WARP 资产路径拒绝符号链接，核验解压出的 `wireproxy` 为常规文件且非符号链接，将 `wireproxy`/看门狗三个 systemd 单元暂存统一收紧为 `umask 077`，并为探活 `curl` 补齐 `--max-filesize 65536`；`setup_cert_via_nginx()` 检查 `[[ -e "$conf" || -L "$conf" ]]` 堵住悬空符号链接绕过、拒绝证书目标符号链接并在 `chmod 600 "$out_key"` 失败时回滚配置并中止；`setup_cert_via_dns_api()` 落盘前同步拒绝符号链接证书路径。
- 混淆隧道事务快照与原子复制防符号链接及客户端读取命令与删除控制字符守卫（`awgctl.sh`）：`awg_transaction_snapshot()` 对全部 8 个关键配置与二进制路径拒绝符号链接；`awg_atomic_copy_file()`、`awg_atomic_install_bin()` 与 `awg_transaction_restore()` 入口拒绝符号链接目标并为 `dirname`/`mkdir`/`chmod`/`rmdir` 补 `--`；`cmd_peer_list()`、`cmd_client_conf()` 与 `cmd_qr()` 读取 `peers.json` 前统一拒绝符号链接；`cmd_peer_del()` 拦截含控制字符名称，`restore_peer_files()` 为 `rm -f` 补齐 `--`。
- Xray 计量配置零 TOCTOU 读取与核心计量控制字符及退役表清洗（`usage-meter-xray-config-20261007-v1.py`、`usage-meter-core-20261007-v1.py`）：`_read_regular_config_bytes()` 保留前置 `lstat` 并在 POSIX 平台升级为 `O_NOFOLLOW + os.fstat(fd)` 有界读盘消除符号链接 TOCTOU 窗口，`_fsync_parent_dir()` 补齐 `O_DIRECTORY`，`enable_iplimit_routing()` 与 `enable_reality_online()` 替换固定备份前拒绝符号链接；`total_bytes()` 与 `adjusted_bytes()` 拒绝含控制字符的 `uid`，`apply_sample()` 对损坏为非列表或含控制字符元素的 `retired_users` 自动清洗并记录 `corrupt_retired_reset` 缺口。
- 门户前端弹窗焦点容错、子页选择器校验、删除表单防重入及代理协议与 AWG 属性转义（`portal_assets.py`）：`focusModal()` 与 `restoreModalFocus()` 包裹 `try/catch` 防止已卸载元素 `focus()` 抛错阻断关窗；`switchSubtab()` 入口正则校验 `paneId`/`subId` 防非法选择器抛 `DOMException`；`bindUserForms()` 删除用户表单在弹窗前拦截 `_submitting`/`_confirming` 防连点叠弹；`loadProxyServices()` 改用白名单 `safeScheme` 拼接代理链接；`renderAwgPeers()` 对 `data-awg-*` 属性值包 `obEsc(enc)` 防属性注入并为删除按钮补齐确认重入锁。
- 安装脚本 AWG 菜单参数校验对齐、Caddyfile 回滚防符号链接与自签落盘选项防护（`install.sh`）：`install_amneziawg()` 与 `awg_menu_add_peer()` 客户端名称校验收紧为 `^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$` 与 `awgctl.sh` 完全对齐（拦截前导 `-` 与 `.`），并拦截前导 `-` 或含空白/控制字符的 `endpoint`；`awg_menu_del_peer()` 拒绝前导 `-` 与控制字符名称；`awg_suggest_endpoint()`、`awg_current_line()` 与 `install_amneziawg()` 读盘前拒绝符号链接并用安全 `jq` 过滤非数组/非对象脏项；`setup_cert_via_existing_caddy()` 回滚前核验非符号链接并补 `--`，`generate_self_signed_cert()` 为 `chmod`/`mv` 补齐 `--`。
- 门户 AWG 安装端口边界、状态查询死线续期、WARP 常规文件校验与响应头全控制字符过滤（`portal.py`）：`_h_post_install_amneziawg()` 限制超长数字端口并改用 `clean_hop_range()` 严格解析跳跃区间；`GET /awg-state` 与 `POST /manage-amneziawg(state)` 补齐 `_extend_deadline(30)` 防止高负载下子进程排队触顶截断；`_h_get_warp_status()` 改用单次 `stat.S_ISREG` 校验 `config.yaml`；`_h_get_cores_status()` 清洗版本号控制字符并限制长度；`reply()` 清洗 `Content-Type` 并拦截全部控制字符及空白响应头名。
- 安装脚本端口密码长度边界、订阅端口隔离读盘与核心更新回滚防线（`install.sh`）：`setup_ports_and_obfs()` 校验认证密码长度 `<= 256` 且首尾无空白、限制 `NODE_API_KEY <= 256`、遇到含控制字符的旧 `obfs_password` 自动重生成，并为全部 `client_meta.json`/`portal.json` 读取拒绝符号链接；`select_subscription_port()` 沿用分支拒绝符号链接，本地端口内嵌 `python3` 启用 `-I` 隔离且两处均以 `os.lstat` + `stat.S_ISREG` + `16 MiB` 上限安全读盘；`flow_update_core()` 备份补 `--` 并在回滚前复检非符号链接；`flow_reconfigure()`、`close_replaced_ports()` 与 `close_installer_ports()` 读取配置前统一拒绝符号链接。

## 2026-11-22 — 第六十四批十项修复，门户 2.74

- 门户证书自愈防符号链接与坏编码、令牌防 FIFO 阻塞、指纹计算零 TOCTOU 及目录刷盘守卫（`portal.py`）：`sync_cert_trust()` 读取 `config.yaml` 拒绝符号链接、改用 `lstat()` 与 `read_bytes().decode('utf-8', errors='replace')`，修复含非 UTF-8 注释时将 ACME 节点误降级为 `custom` 的缺陷；`github_token()` 校验文件类型位拒绝 FIFO 等非常规文件阻塞读盘，并与 `_read_xray_json()` 统一为回落 `read_text()` 兼容 `errors='replace'`；`_openssl_sha256_hex()` 改用 `os.fdopen(fd, 'wb')` 直接接管 `mkstemp` 句柄消除先关再开 TOCTOU 窗口；`atomic_write_private()` Windows 回落写盘拒绝符号链接；升级与 BBR 目录 `fsync` 补齐 `O_DIRECTORY` 并隔离 `os.close` 异常。
- 证书链修复脚本前导连字符/控制字符/符号链接防护与接面板脚本零 TOCTOU 读盘及断连容错（`fix_cert_chain.sh`、`panel-join.py`）：`fix_cert_chain.sh` 的 `n_certs()` 与查找目录 `dirname` 补 `--`，`leaf_pub()`/`cert_sni()` 与主流程拒绝控制字符并归一化前导 `-` 路径，`set_tls_cert()` 与 `restore_config_file()` 拒符号链接、前导 `-` 目标及全部 `[[:cntrl:]]` 控制字符；`panel-join.py` 的 `read()` 在 POSIX 平台改用 `O_NOFOLLOW + os.fstat(fd)` 消除读盘 TOCTOU，`--register` 的 `HTTPError` 分支捕获 `e.read()`/`e.close()` 断连 `OSError` 避免未处理崩溃。
- 系统重装脚本主机名与时区边界、扇区数防八进制求值、限流 `curl` 优先与符号链接防护（`alpine2debian.sh`、`reinstall-debian13.sh`）：`alpine2debian.sh` 限制 `HOSTNAME <= 63` 字节并禁连续点号/尾随连字符，拒绝前导 `-` 的 `TIMEZONE` 并在 `chroot` 内校验 `zoneinfo` 存在再建 `/etc/localtime`，保护宿主机 `/etc/resolv.conf` 与目标 `etc/fstab` 防符号链接；两份脚本统一为 `readlink -f`/`basename` 补 `--` 并剥离 `_raw_sectors` 前导零防 POSIX shell 八进制求值出错；`reinstall-debian13.sh` 保护 `/etc/resolv.conf` 并在 `download_installnet()` 优先使用带 `--max-filesize 2097152` 的 `curl` 防异常大包撑爆内存救援盘。
- 门户用户密码长度上限、创建接口严格校验、更新与续费锁外落盘及分流规则与出站数量上限（`portal.py`）：统一为 `POST /api/v1/users/create`、`POST /api/v1/users/update` 与网页表单 `_h_post_manage_user` 增加密码长度 `<= 256` 字符限制；`users/create` 拦截非字符串 `user_id`（防抛 `AttributeError`）与 `bool` 型数值参数（防 `True` 被当作 `1`）；将 `users/update` 与 `users/renew` 的 `save_data()` 迁至 `data_lock` 锁外执行并在失败时加锁回滚，避免慢盘刷盘阻塞全节点 `/auth`；为 WARP 与出站分流增设 `<= 500` 条分流规则上限与 `<= 64` 个自定义出站上限。
- 清零全门户全局数据锁内阻塞落盘调用（`portal.py`）：通过全文件 AST 巡检将最后 3 处留在 `with data_lock:` 内的 `save_data()`（`users/create` 对账分支、普通创建分支与 `users/set_status`）全部迁出锁外执行并保留完整原子回滚语义，建立全文件不变量回归守卫确保除 `save_data` 自身外 `data_lock` 内零阻塞 I/O，彻底消除慢盘刷盘卡顿并发鉴权。
- 前端确认弹窗焦点异常容错、WARP 轮询防堆积、高危按钮重入锁与出站脏项过滤（`portal_assets.py`）：`showConfirm()` 在打开与关闭恢复焦点时包裹 `try/catch`，避免原焦点节点已移除时抛异常导致 `Promise` 永久挂起；`checkWarpStatus()` 维护 `warpStatusPending` 在途计数，10 秒定时轮询发现请求未返回时自动跳过杜绝弱网叠发；为重置分流规则、重置 Reality 密钥、切换 AWG 协议线、更新 AWG 与出站测速 `[data-ob-test]` 补齐防连点重入保护；`loadOutbounds()` 过滤数组内非对象脏条目，`waitForCoreUpgrade()` 进循环前先检查 `portalSessionExpired`。
- 混淆隧道网卡名拒前导连字符、安装 3.x 脏头部保护密钥清洗与状态文件拒符号链接（`awgctl.sh`）：`detect_wan_iface()` 拒绝以 `-` 开头的网卡名防止 `iptables -o` 选项注入；`cmd_install()` 读取 `client_meta.json` 拒绝符号链接，安装/升级 3.x 前清洗含空白或控制字符的脏 `HeaderProtectionKey` 并校验新密钥合法性；`cmd_status()` 读取 `peers.json` 与版本文件拒绝符号链接；`cmd_uninstall()` 为 `rmdir`/`dirname`/`readlink -f` 补齐 `--`。
- 安装脚本卸载防符号链接删穿目录、服务单元拦截说明符与 `nft` 标识拒前导连字符（`install.sh`）：`uninstall_all()` 清理 `$HY2_DIR`、兜底清理 `$AWG_DIR` 与删除 `hy2-acme-renew.timer`/`$HY2_LOG_DROPIN` 前均拒绝符号链接防止删穿宿主机目标目录；`setup_systemd()` 前置校验拒绝符号链接 `$HY2_DIR` 与 drop-in 父目录，并拦截路径中的全部 `[[:cntrl:]]` 控制字符及 `%`/`$` systemd 说明符；`setup_system_firewall()` 收紧 `nft` 族/表/链标识正则禁止前导 `-`。
- 计量模块零 TOCTOU 有界读盘与热路径缺口判据零深拷贝优化（`usage-meter-readers-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`）：`_read_bounded_json()` 与 `from_file()` 在 POSIX 平台改用 `O_NOFOLLOW + os.fstat(fd)` 消除读盘前后的符号链接 TOCTOU 窗口（遇 `ELOOP` 统一返回原有 `ValueError` 并兼容单测桩）；新增轻量布尔函数 `_has_recent_gaps()` 供 `summary()` 与 `hot_summary()` 复用，缓存命中时零 `copy.deepcopy`，大幅降低 `/traffic-speed` 高频轮询在全局锁内的 CPU 开销。
- 安装脚本 GOST 与门户部署前置符号链接防护、回滚目标校验与 `umask 077` 暂存（`install.sh`）：`install_gost()` 入口拒绝 `$HY2_DIR`、`$GOST_BIN`、`$GOST_CONFIG`、`$GOST_UNIT`、`/usr/local/lib/hy2-gost-selfcheck` 与 `.hy2-gost-owned` 为符号链接，回滚函数 `_restore_gost_asset()` 同步拒绝符号链接目标，自检脚本临时文件改用 `umask 077` 创建；`setup_portal()` 将 `$HY2_DIR` 符号链接与 `[[:cntrl:]%$]` 校验前置到调用 `portal.py` 之前，并在 `chmod 600` 前逐一核验核心文件非符号链接。

## 2026-11-22 — 第六十三批十项修复，门户 2.73

- 核心配置与单元读取六处辅助函数防符号链接、体积上限与坏编码容错（`portal.py`）：`_existing_outbound_names()`、`gost_tls_paths()` 与 `_config_acme_cert_path()` 读取 `config.yaml` 时统一拒绝符号链接、限制 `<= 4 MiB` 并改用 `errors='replace'` 宽容解码；`xray_unit_foreign()` 对符号链接或超 `1 MiB` 服务单元返回 `True` 视作外部不可信单元拒覆盖，`write_xray_unit()` 拒绝符号链接目标并限 `1 MiB` 读盘；`protocol_port_in_use()` 读取 `anytls.json`/`tuic.json` 遇到符号链接或超 `4 MiB` 文件时按失败关闭返回 `True` 避免误关活跃端口。
- 踢人与访问撤权链路防符号链接、禁 3xx 重定向泄密、校二进制路径与补子进程解码（`portal.py`）：新增 `_NoRedirectStatsHandler` 与 `_open_loopback_stats()`，生产环境向回环统计接口发送带 `Authorization` 凭据请求时禁止跟随 3xx 重定向防止密钥泄露（并自动兼容单测 `urlopen` 打桩）；`kick_hy2_users()` 与 `_enforce_node_access_xray_hy2()` 读取 `usage-meter-config.json` 拒绝符号链接、限制 `1 MiB` 并改用替换解码；`_enforce_node_access_xray_hy2()` 与 `_apply_xray_access_snapshot_locked()` 三处读取 `xray.json`（含并发复读窗口）统一拒绝符号链接与超 `4 MiB` 文件、校验 `binary` 拒绝前导 `-` 与控制字符、写盘强制 `allow_nan=False` 并补齐 3 处 `systemctl` 的 `errors='replace'`。
- 门户生命周期入口、启动恢复与 GOST 单元读盘防符号链接及体积上限（`portal.py`）：`prepare()`、`_adopt_locked()`、`ensure_portal_access()`、`restore_egress_into_config()`、`repair_missing_api_key()` 与 `serve()` 读取 `client_meta.json`/`portal.json`/`portal-access.json`/`config.yaml` 时统一拒绝符号链接、施加 `1 MiB`/`4 MiB`/`8 MiB` 体积上限并改用替换解码；`recover_xray_service_on_start()` 与 `reality_iplimit_worker()` 同步拒绝符号链接并改用 `lstat()` 限体积；`reload_gost()` 限制 `gost.yml <= 2 MiB`，`ensure_gost_unit()` 拒绝符号链接 `gost.service`、限 `1 MiB` 并补齐 `O_NOFOLLOW`。
- 内嵌 WARP 安装脚本下载上限、双列校验、防配置注入与旧端口迁移读盘守卫（`portal.py`）：`_h_post_install_warp()` 内嵌安装脚本的 `claim_warp_assets()` 与 `atomic_write_mode()` 拒绝符号链接目标（后者补齐 `RETURN` 清理陷阱）；`manifest_sha256()` 忽略注释行、收紧为严格双列 `NF != 2` 并循环剥离多层 `./`；`tar_member()` 改为循环剥离多层 `./` 并拦截冒号与控制字符；全部 `curl` 补齐 `--max-filesize` 上限（API/校验单 `2 MiB`、二进制 `160 MiB`、探活与看门狗 `64 KiB`）；临时目录统一 `umask 077`；拒绝符号链接 `WireGuard` 配置资产并拦截含控制字符的 `WG_PRIV`/`WG_PUB`/`WG_EP`/`WG_ADDR` 防 `wp.conf` 注入；`hy2_conf` 迁移旧 40000 端口拒绝符号链接、限 `4 MiB` 并容错坏 UTF-8。
- 前端确认弹窗防并发重入、AWG 字段类型守卫、用户密钥编码与代理凭据校验（`portal_assets.py`）：为 `btnRebootServer`、`doUpgrade()` 与 `[data-proxy-del]` 在 `showConfirm` 异步弹窗等待期间增加防连点重入锁，杜绝双击叠弹确认框；`loadAwgState()` 校验 `endpoint`/`line` 为字符串与 `peers` 为数组防止非数组崩溃或渲染 `[object Object]`；用户连接弹窗对 `userKey` 统一 `encodeURIComponent` 防止特殊字符截断查询串、判空 `uModalTitle`/`uModalSub` 并校验 `json.note` 为字符串；`loadProxyServices()` 校验代理账号密码为字符串。
- 混淆隧道客户端渲染防注入溢出、服务单元防符号链接与 peer 回滚私钥清理（`awgctl.sh`）：`render_client_config()` 拒绝符号链接 `peers.json`、收紧 `S4` 为 `^[0-9]{1,5}$` 防 64 位整数溢出、校验 `HeaderProtectionKey`/混淆参数无非法控制字符并拒绝空/非法 `endpoint`；`write_service()` 拒绝符号链接 `$AWG_SERVICE` 并拦截含控制字符或 `%`/`$` 的单元参数；`cmd_peer_add()` 与 `cmd_peer_del()` 拒绝符号链接配置，并在 `restore_peer_files` 失败退出前显式清理明文私钥临时备份。
- 安装脚本服务端配置生成、`toggle_warp`、证书信任自愈与门户刷新守卫（`install.sh`）：`generate_server_config()` 拒绝符号链接 `$HY2_DIR`/`$HY2_CONFIG` 并在写盘前校验监听端口、门户端口与订阅端口合法性；内嵌 `toggle_warp.sh` 拒绝符号链接 `config.yaml` 与 `portal.json`、为探活 `curl` 增设 `--max-filesize 65536` 并容错非对象 `traffic_suspend`；`sync_cert_meta()` 拒绝符号链接配置/元数据、拦截以 `-` 开头或含控制字符证书路径并联合校验 `chmod`/`mv` 返回码；`refresh_portal()` 拒绝符号链接目录及核心文件。
- 计量模块拦截在线与流量控制字符 `uid`、前置校验配置对象与隔离目录刷盘关闭异常（`usage-meter-readers-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`、`usage-meter-xray-config-20261007-v1.py`）：`read_hysteria()` 与 `read_hysteria_online()` 拦截空串及含控制字符的 `uid` 键并统一改用 `errors='replace'` 解码；`from_file()` 在构造 `PortalMeter` 前显式校验配置顶层为 JSON 对象；`usage-meter-xray-config` 的 `_fsync_parent_dir()` 隔离 `os.close(dir_fd)` 异常，`enable_reality_online()` 与 `enable_iplimit_routing()` 统一使用替换解码并校验顶层字典。
- 清零全门户裸 `os.close` 异常掩盖与最后五处漏写 `allow_nan=False` 序列化（`portal.py`）：全文件清零全部 11 处未捕获 `OSError` 的 `os.close()` 调用（覆盖 `atomic_write_private`、`portal_update_process_lock`、`_upgrade_core_binary_locked`、`core_operation_file_lock`、`acquire_core_operation_lock`、`upgrade_core_binary`、`_write_private_bytes`、`apply_access`、`_h_post_do_upgrade_impl`），防止退出清理抛异常覆盖主错误或干扰外层释放；补齐 `page_html()`、`kick_hy2_users()`、`_enforce_node_access_xray_hy2()`、`_apply_xray_access_snapshot_locked()` 与 `sync_pin()` 中最后 5 处缺失的 `allow_nan=False`，实现全 `portal.py` 100% 覆盖。
- 安装脚本 tar 安全清单、主核心二进制安装、证书复用布尔保真与凭据原样输出（`install.sh`）：`hy2_tar_listing_safe()` 改为循环剥离多层 `./` 并拦截冒号与控制字符成员；`install_binary()` 拒绝符号链接 `$HY2_BIN`、为下载站回落探测限制 `--max-redirs 5 --max-filesize=2097152` 并补齐 `--` 与替换后清零临时变量；`reuse_existing_cert_config()` 拒绝符号链接配置/元数据、拦截前导 `-` 与控制字符路径并改用 `if has("is_insecure")` 避免 `jq` 的 `//` 把 `false` 吃成空串；`setup_certificates()` 拦截迁移证书/私钥前导 `-` 与控制字符；`show_teyir_access()` 拒绝符号链接凭据文件并改用 `printf` 原样输出含反斜杠的密码与密钥。

## 2026-11-22 — 第六十二批十项修复，门户 2.72

- GitHub 令牌防符号链接坏编码、日志提示防选项注入、Xray 配置事务防符号链接刷盘及元数据/访问凭据读盘上限（`portal.py`）：`github_token()` 拒绝符号链接（兼容无 `is_symlink`/`read_bytes` 的测试桩）、限制文件体积 `<= 4 KiB` 并改用 `errors='replace'` 防坏编码崩溃；`_unit_failure_hint()` 拒绝以 `-` 开头或含空白/控制字符的 `unit`、限制 `lines <= 50` 并补齐 UTF-8 替换解码；`apply_xray_config_transaction()` 拒绝符号链接与超 `4 MiB` 原配置、隔离 `os.close` 异常、补齐正反向目录刷盘及 5 处 `errors='replace'`；`read_meta_file()` 与 `read_access_file()` 拒绝符号链接与超 `1 MiB` 文件并改用替换解码。
- 证书主体与状态防选项注入、自愈读盘上限、systemd 服务状态与回滚守卫及 Reality 设备上限脏数据防护（`portal.py`）：`_parse_cert_subject()` 与 `cert_status()` 拒绝前导 `-` 或含控制字符证书路径并补齐 `errors='replace'`，后者读取 `selfheal_state_path` 拒绝符号链接、限制 `1 MiB` 并清洗 `NaN`/`Infinity`/超长数字；`_systemd_state()` 与 `_systemd_service_snapshot()` 拒绝非法 `unit` 并补齐 `errors='replace'`；`_restore_systemd_unit_file()` 拒绝符号链接、兼容无 `os.fchmod` 环境、补齐目录刷盘并隔离失败清理异常；`apply_reality_iplimit()` 强制 `allow_nan=False` 并隔离 `os.unlink` 异常；`read_reality_online_ips()` 过滤不可哈希与含控制字符的 `uids` 防 `TypeError` 崩溃。
- 前端出站三接口 `401` 置位与出口 IP 校验、快速填写空 DOM 防护、AWG 空响应容错及客户分享页复制防重入（`portal_assets.py`）：`waitForEgressApply()`、`loadOutbounds()` 与 `obTestForm()` 遇 `401` 统一置位 `portalSessionExpired = true`（`obTestForm` 同步校验 `typeof json.ip === 'string'`）；`obApplyQuick()` 与 `obEls.btnEye` 补齐缺失 DOM 元素判空；AWG 4 处回调改用 `if (json && json.ok)` 防空对象抛异常；`USER_SCRIPT` 客户分享页复制按钮加 `dataset.copyBusy` 锁防连点并发重入。
- 安装脚本核心锁防符号链接追加打开、Caddy 借证与续期定时器及自签证书符号链接防护（`install.sh`）：`acquire_installer_core_lock()` 拒绝符号链接 `$HY2_DIR` 与锁文件并改以 `umask 077` 追加模式 `exec {lock_fd}>>` 打开；`setup_cert_via_existing_caddy()` 拒绝符号链接 Caddyfile、以 `umask 077` 加 `--` 备份并为探活 `curl` 增加 `--max-filesize 65536`；`hy2_acme_ensure_renew_timer()` 拒绝含 `%`/`$` 路径与符号链接目标单元并校验 `chmod` 返回码；`generate_self_signed_cert()` 拒绝符号链接目录/证书/私钥、挂 `RETURN` 清理陷阱、`chmod 700` 证书目录并精确转义 CN 点号。
- 门户 AWG 读盘与执行防符号链接、超长端口字符串防 DoS 及 GOST 自检与归属读盘守卫（`portal.py`）：`awg_read_json()` 拒绝符号链接与超 `2 MiB` 文件并改用替换解码；`_local_blob_sha()` 拒绝符号链接与超 `8 MiB` 文件；`ensure_awgctl()` 与 `awg_run()` 拒绝符号链接 `AWG_CTL`（前者补目录刷盘、后者校验 `timeout` 并与 `awg_active()` 补齐 `errors='replace'`）；`awg_state()` 对字符串端口限制 `len(_ps) <= 5` 堵死超长数字转换 DoS；`write_gost_selfcheck()` 与 `gost_owned()` 拒绝符号链接（前者补句柄防泄漏与目录刷盘，后者限 `1 MiB`）。
- 混淆隧道元数据与卸载防符号链接、下载双列校验与清理陷阱重挂及子命令参数校验（`awgctl.sh`）：`meta_get()` 与 `meta_set()` 拒绝符号链接且 `meta_get` 在 `jq` 校验 `type=="object"`；`download_binaries()` 校验 `line`/`arch`、收紧 `SHA256SUMS` 为严格双列 `NF != 2`、拒绝符号链接目录与二进制并在调用原子写入辅助函数后重挂 `RETURN` 清理陷阱；`cmd_uninstall()` 拒绝符号链接 `$AWG_DIR` 并为 `rm` 补 `--`；`cmd_resync()` 拒绝多余参数；`parse_name_endpoint()` 拒绝 `--endpoint` 空值或前导 `-`。
- 门户 GOST 安装多层路径穿越与符号链接防护及状态刷新防符号链接与读盘上限（`portal.py`）：`_h_post_install_gost()` 修复 tar 成员只剥一次 `./` 的多层路径穿越漏检（改循环剥离）、拦截控制字符/冒号盘符与 FIFO/设备节点、拒绝符号链接资产、改用 `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` 写暂存文件并隔离清理异常与补齐 `errors='replace'`；`_refresh_portal_state()` 与 `refresh()` 读取 `client_meta.json`/`portal.json`/`portal-access.json` 时统一拒绝符号链接、施加体积上限并改用替换解码。
- 统一安全读取 `xray.json` 消除全文件 16 处裸读盘并拒符号链接与超大文件（`portal.py`）：新增模块级辅助函数 `_read_xray_json(path, *, strict=False)`（鸭子类型兼容测试替身，生产环境拒绝符号链接、非常规文件与超过 `4 MiB` 的异常文件，改用 `errors='replace'` 解码并按模式校验顶层字典），一次性替换关闭协议端口、三大活跃协议配置查询、代理选端口、Reality/VMess/VLESS Encryption 启用禁用与状态查询及启动自检等全部 16 处裸 `read_text()`，并补齐 Reality 停用状态查询 `errors='replace'`。
- 补齐 TUIC/AnyTLS/BBR 符号链接与超大配置防护并清零全门户剩余子进程文本解码隐患（`portal.py`）：`_apply_tuic_enable()` 与 AnyTLS/TUIC 禁用分支统一拒绝符号链接服务单元及配置并施加 `1 MiB`/`4 MiB` 体积上限（鸭子类型兼容测试替身）；`_set_bbr_locked()` 读/写 `bbr.conf` 与 `99-bbr.conf` 前拒绝符号链接与超 `1 MiB` 原文件并隔离临时文件清理 `OSError`；清零门户内剩余 15 处 `subprocess.run(..., text=True)`（覆盖 `_hy2_runtime_identity`、`generate_vless_encryption_pair`、`_nft_input_chain`、`_generate_and_apply_reality`、AWG/Xray/核心状态/BBR/WARP/版本检测）缺失 `errors='replace'` 的崩溃隐患。
- 安装脚本端口跳跃单元、门户服务单元、证书自愈四件套与 WARP 迁移防符号链接及占位注入（`install.sh`）：`_hy2_iptables_unit_owned()`、`clear_all_hopping_rules()` 与 `setup_iptables_port_hopping()` 拒绝符号链接单元与元数据、收紧临时文件为 `umask 077` 并补 `--`；`setup_portal()` 拒绝符号链接单元及含 `%`/`$`/控制字符的 `$HY2_DIR`；`setup_cert_selfheal()` 拒绝 4 个目标文件为符号链接、补齐 `timer`/`path` 的 `umask 077`、过滤 `cert_watch_dir` 的符号链接与 `%`/`$` 并校验 `systemctl daemon-reload` 返回码；`warp_migrate_legacy_outbound()` 校验目标代理地址非空且无空白/控制字符、拒绝符号链接 `$HY2_CONFIG` 并注册 `RETURN` 清理陷阱。

## 2026-11-22 — 第六十一批十项修复，门户 2.71

- 出站配置与多协议同步防符号链接及体积上限、随机候选文件与异常隔离（`portal.py`）：`apply_egress_config()` 拒绝符号链接与超 `4 MiB` 配置、补齐 `errors='replace'` 并在 `finally` 中隔离 `os.unlink` 异常；`_restore_config_atomically()` 隔离目录刷盘与失败清理 `OSError`；`apply_anytls_config()` 校验 `service` 合法性、拒绝符号链接与超 `4 MiB` 原配置并将候选文件改为随机后缀 `.candidate.<hex>.json`；`sync_anytls_users()` 与 `sync_tuic_users()` 拒绝符号链接与超 `4 MiB` 配置；`_generate_and_apply_reality()` 消除对旧端口裸调 `int()`（防 `float('inf')` 抛 `OverflowError`）、校验 `xray.json`/`usage-meter-config.json` 体积/符号链接/字典结构并对 `_stats_spec.loader` 判空。
- 计量配置端口与体积守卫、精确证书链计数及多协议启用脏端口与密钥校验（`portal.py`）：`apply_xray_config_with_meter()` 拒绝符号链接与超 `1 MiB` 计量配置并拦截前导零与超 5 位端口；`_vmess_certificate()` 拒绝前导 `-` 与含控制字符证书路径、补齐 `errors='replace'`、限证书读盘 `<= 4 MiB` 并改用逐行精确匹配 `-----BEGIN CERTIFICATE-----` 防把证书签发请求（CSR）误计入证书链；`_apply_vmess_enable()` 与 `_apply_vlessenc_enable()` 改经 `_valid_port()` 收集避让端口防不可哈希脏值崩溃、锁内读 `xray.json` 拒绝符号链接/限 `4 MiB`/验顶层字典（后者并校验 `decryption`/`encryption` 合法字符串）；`_apply_anytls_enable()` 校验复用 `secret` 合法性并限制 `unit_path`/`cfg_path` 读盘。
- 安装脚本服务单元防符号链接与换行、门户更新锁 `O_NOFOLLOW`、计量密钥防注入与 GOST 证书半缺失修复（`install.sh`）：`setup_systemd()` 拒绝 `.hy2-installer-owned`/`$HY2_SERVICE`/`$HY2_LOG_DROPIN` 符号链接、以 `umask 077` 建临时文件并拦截路径换行控制字符；`portal_ensure_py()` 内联安装片段改用 `O_NOFOLLOW` 打开 `.portal-update.lock` 并拒绝符号链接 `backups` 目录；`portal_write_meter_config()` 双端正则校验 `METER_SECRET` 防 YAML 顶层注入、限 `config.yaml <= 4 MiB`、挂 `RETURN` 清理陷阱并联合检查 `chmod`/`mv`；`install_gost()` 检查临时目录创建失败、拒绝 GOST 证书目录及文件符号链接、在 `cert.pem` 或 `key.pem` 任一缺失时重签配对并设目录权限 `700`。
- 前端五大协议状态与切换按钮 `401` 会话过期处理、二维码拦截 `javascript:` 伪协议及按钮判空（`portal_assets.py`）：`checkRealityStatus()`、`checkVmessStatus()`、`checkVlessencStatus()`、`checkAnytlsStatus()`、`checkTuicStatus()` 及 6 个协议开关/重置按钮遇 `401` 统一置位 `portalSessionExpired = true` 并给出中文登录过期提示；5 处协议二维码 SVG 校验补齐拦截 `javascript:` 伪协议；5 处协议开关按钮文案更新补齐判空防空 DOM 抛异常。
- 混淆隧道快照防符号链接、防火墙实话日志、升级清理脏密钥与子命令参数校验（`awgctl.sh`）：`awg_transaction_snapshot()` 拒绝符号链接 `$AWG_DIR` 并为 `cp -a` 补 `--`，`awg_transaction_restore()` 为 `rm -f` 补 `--`；`allow_firewall()` 与 `revoke_firewall()` 仅在 `ufw`/`firewall-cmd` 真实成功时报告成功、失败改为告警；`cmd_update()` 升级至 3.x 前清理含空白或控制字符的脏 `HeaderProtectionKey` 并校验新密钥无控制字符；`cmd_client_conf()` 与 `cmd_qr()` 校验名称正则并在 `peers.json` 损坏时给出清晰中文报错；`main()` 拒绝 `peer-del` 多余参数与 `peer-list` 未知选项。
- 根治计量运行时保存失败嵌套锁死锁、坏数据非有限浮点清洗及 Xray 计量并发复读防符号链接（`usage-meter-core-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`、`usage-meter-xray-config-20261007-v1.py`）：根治 `PortalMeter.poll()` 在 `self.save()` 失败回滚路径中嵌套二次 `with self.lock:` 导致非可重入 `threading.Lock()` 永久死锁的严重并发缺陷；`summary()` 与 `hot_summary()` 容错非字典 `self.data` 并清洗 `NaN`/`Infinity` 的 `legacy_auth_value`，`from_file()` 补齐 `errors='replace'`；`usage-meter-core` 拦截含控制字符的 `active_users`、过滤脏 `sampled_users` 与 `baseline_at`；`usage-meter-xray-config` 并发复读改走 `_read_regular_config_bytes(path)[0] != original` 堵死竞态符号链接绕过、隔离 `_write_private_bytes()` 的 `os.close(fd)` 异常并在 `enable_iplimit_routing()` 探测循环捕获 `OSError`。
- 门户解锁重定向限协议、自更新防符号链接原子落盘、内核参数覆写上限与出站列表错误清洗（`portal.py`）：`sysctl_conf_overrides()` 校验 `wanted` 为字典且限制文件读盘 `<= 2 MiB`；`_unlock_fetch()` 新增 `_UnlockHttpOnlyRedirectHandler` 仅允许 http/https 重定向（最多 5 跳），拒绝无主机/含控制字符 URL 及布尔/非有限/非正 `timeout`；`_h_post_do_upgrade_impl()` 在 `reality-online` 读 `usage-meter-config.json` 时拒绝符号链接并限 `1 MiB`，`portal` 自更新拒绝目标符号链接、所有备份/新文件/回滚临时写盘改用 `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` 并隔离清理异常与补目录刷盘；`_ob_list()` 清洗非字符串与含控制字符的 `apply_error`。
- 安装脚本核心升级锁防符号链接、AWG 拉取与安装清理陷阱、重配快照防符号链接与旧端口收回准确汇报（`install.sh`）：`flow_update_core()` 拒绝符号链接核心锁与二进制路径并改以 `umask 077` 追加模式 `>>` 打开锁文件；`awg_fetch_ctl()` 与 `awg_ensure_ctl()` 拒绝符号链接目标与父目录、注册 `RETURN` 清理陷阱并在调用 `awg_fetch_ctl()` 后重挂；`backup_state_before_reconfigure()` 显式跳过符号链接源文件、校验快照目标非符号链接并补 `--`；`close_replaced_ports()` 仅在活跃防火墙真实删除成功时报告已收回，无防火墙时不谎报、失败改为告警。
- 根治状态锁 `.resolve()` 绕过 `O_NOFOLLOW` 与关锁线程死锁、重启握手句柄防泄漏、`ufw` 前导警告兼容及监听端口过滤（`portal.py`）：`portal_state_file_lock()` 改先检验锁文件非符号链接且仅解析父目录规范路径，彻底堵死 `.resolve()` 提前解引符号链接绕过 `O_NOFOLLOW` 的安全漏洞，并隔离 `finally` 中 `os.close(lock_fd)` 异常防止 `thread_lock.release()` 被跳过致进程死锁；`portal_start_update()` 清洗非法 `ready_timeout` 并在 `finally` 逐一隔离管道 `os.close` 异常防句柄泄漏；`firewall_port()` 补齐 UTF-8 替换解码并改为逐行匹配 `Status: active` 修复 `ufw status` 带前导 `WARN:` 行时漏放行/漏收回端口；`_listening_ports_detail()` 补齐 UTF-8 替换解码并过滤非 ASCII 数字与越界端口；`_upgrade_core_binary_locked()` 拒绝符号链接二进制与备份目录、校验下载站重定向协议并补目录刷盘。
- 清零前端剩余 10 处接口 `401` 会话过期置位与代理及用户弹窗二维码 SVG 脚本注入防护（`portal_assets.py`）：为 `addWarpRule()`、`delWarpRule()`、`checkCertStatus()`、`btnRebootServer`、`installCore()`、`uninstallCore()`、`.btn-quick-proxy`、`btnInstallGost`、`[data-proxy-del]` 与 `loadAwgState()` 共 10 处剩余接口补齐 `401` 时置位 `portalSessionExpired = true` 并给出中文登录过期提示；`showProxyResult()` 补齐 `<svg\b` 根锚定及 `<foreignObject>`、`on*` 内联事件与 `javascript:` 伪协议拦截；用户连接弹窗二维码渲染同步补齐 `javascript:` 伪协议拦截。

## 2026-11-22 — 第六十批十项修复，门户 2.70

- 计量采集器防 3xx 重定向泄露密钥、流量结构校验、脏 `uid` 拦截及配置符号链接与体积上限守卫（`usage-meter-readers-20261007-v1.py`）：`_validate_loopback_xray_addr()` 限制端口数字长度 `<= 5` 位；新增 `_NoRedirectHandler` 与 `_open_no_redirect()` 禁止自动跟随 3xx 重定向防泄露回环接口 `Authorization` 凭据；`read_hysteria()` 校验用户项字典结构与非布尔非负整型 `tx`/`rx`；`parse_xray()` 与 `parse_events()` 拦截空串及含控制字符 `uid`（后者同步拒小数时间戳）；新增 `_read_bounded_json()` 在真实盘上通过 `lstat()` 拒绝符号链接与体积超限，`read_live_connections()` 过滤脏 `uid` 键并将 Xray 在线名单转为集合查表。
- 证书密钥配对防空哈希假匹配、OpenSSL 防选项注入、自愈计数与嵌套 `NaN` 递归清洗及配置读盘上限（`portal.py`）：`cert_key_matches()` 拒绝前导 `-` 路径与空公钥并排除空输入 SHA256（`e3b0c442...`）假匹配；`_openssl_sha256_hex()` 拒绝前导 `-` 或含控制字符路径并平滑处理空输出；`_config_tls_cert_path()`、`_find_cert_key()` 与 `selfheal()` 统一对配置读盘施加 `<= 4 MiB` 上限；新增 `_scrub_nonfinite_json()` 递归清洗嵌套 `NaN`/`Infinity`，应用于 `sync_cert_runtime()` 与 `record_cert_heal()`（前者限制证书 `<= 4 MiB` 与状态 `<= 1 MiB`，后者限制字符串 `heal_count <= 16` 位）。
- 11 处 POST 入口超长请求体防 DoS、核心用户非字典失败关闭、协议启用读盘上限及 WARP 缓存防时钟回拨（`portal.py`）：为 11 处 POST 接口统一增加 `Content-Length` 位数 `<= 10` 上限，堵死 5000 位数字触发 Python 3.11+ 整数转换异常打成 500；`_core_users()` 读取 `xray.json` 拒绝符号链接、限制 `4 MiB` 且校验顶层字典走 fail-closed；4 处协议启用读 `xray.json` 同步拒符号链接与限体积；`_h_post_uninstall_core()` 补齐 `errors='replace'`，`_ob_manage()` 对未知操作名清洗并截断 64 字符；`_h_get_warp_status()` 缓存改用单调钟免疫时钟回拨并限制 `config.yaml` 读盘。
- 升级脚本 `do_upgrade.sh` 防符号链接锁与写盘、版本标签防穿越、校验清单双列解析、下载上限与原子落盘（`install.sh`）：写 `do_upgrade.sh` 前清除符号链接；`do_upgrade.sh core` 拒绝符号链接核心锁并改用 `exec 9>>`、以严格正则校验 `TAG` 防止路径穿越、解析 `hashes.txt` 忽略注释并要求双列 `NF==2` 与循环剥离多层 `./`、全部 `curl` 补齐 `--max-filesize`、`xForwarded: true` 改用同目录 `mktemp` 原子替换替代非原子 `sed -i`；`do_upgrade.sh portal` 补齐 `_bundle_dir`/`_bundle_map` 的 `EXIT` 清理陷阱并拦截 `PathChanged=$_cwd` 换行注入。
- 前端 WARP/BBR/版本/升级/代理 401 停轮询与中文提示、弹窗防重入、非 JSON 容错与主机校验（`portal_assets.py`）：`checkWarpStatus()`、`btnToggleWarp`、`btnInstallWarp`、`btnResetWarpRules`、`set-bbr`、`checkVersions()`、`waitForCoreUpgrade()`、`doUpgrade()` 与 `loadProxyServices()` 遇 `401` 均置位 `portalSessionExpired = true` 并显示中文登录过期提示；WARP 三按钮与 `set-bbr` 补弹窗前后防重入与反代非 JSON 容错（`set-bbr` 并隔离 `bbrLabels` 原型链键）；`loadProxyServices()` 校验 `typeof json.host === 'string'`。
- 混淆隧道热增删防选项注入与空 PSK、备份失败防残留私钥、列表损坏报错及服务单元防换行注入（`awgctl.sh`）：`awg_atomic_copy_file()` 与 `awg_atomic_install_bin()` 补齐 `RETURN` 清理陷阱与 `--` 参数隔离；`write_service()` 拦截含换行或控制字符的路径与变量；`peer_apply_live_add()` 与 `peer_apply_live_del()` 拦截以 `-` 开头或含空白/控制字符的公钥（前者空 `psk` 不传 `preshared-key`）；`cmd_peer_add()` 与 `cmd_peer_del()` 在备份失败调用 `die` 退出前显式删除临时备份防残留私钥；`cmd_peer_list()` 损坏 `peers.json` 输出清晰中文报错且 `awk` 仅累加纯数字流量列。
- 鉴权与 REST 写接口超长数字防 DoS、节点停用持久化异常 503、代理锁内拷贝、续期拒小数限额及 IP 拦截硬容量上限（`portal.py`）：`/auth` 与 `/api/v1/*` 限制 `Content-Length <= 10` 位、`/auth` 方括号端口限制 `<= 5` 位、`/api/v1/users/*` 数值串限制 `<= 24` 位并拒绝非有限浮点；`POST /api/v1/users/renew` 拒绝损坏的非整数浮点 `limit_bytes`/`expires_at` 防止 `0.5` 被截断成 `0` 变无限流量；`POST /api/v1/users/ip-deny` 清理过期条目后仍超 `4096` 条时按最早过期逐条淘汰确保有界内存；`POST /api/v1/proxy-services/list` 锁内浅拷贝字典；`POST /api/v1/node/suspend` 捕获 `AtomicWriteDurabilityError`/`OSError` 返回结构化 `503`。
- 重装脚本镜像拒绝 `#`/`?` 防 APT 截断、`is_whole_disk` 防横杠注入、`mk_partnode` 纯数字、`grub.cfg` 非空及符号链接防护（`alpine2debian.sh`、`reinstall-debian13.sh`）：两份脚本的 `is_whole_disk()` 为 `readlink -f`/`basename` 补齐 `--` 防选项注入；镜像 URL 白名单收紧为 `A-Za-z0-9._~:/%+-` 拦截 `#` 与 `?` 防破坏 `sources.list` 致清盘后失联；`alpine2debian.sh` 的 `mk_partnode()` 校验主次设备号为纯数字 `<= 5` 位，写 `resolv.conf`/`interfaces`/`swapfile` 前防符号链接，`swapfile` 失败清理并终止，第 9 步验证 `grub.cfg` 非空；`reinstall-debian13.sh` 的 `installnet_looks_valid()` 拒绝符号链接并限数字长度 `<= 8`。
- GOST 双端自检脚本禁用 IPv6 容错、脏项与越界端口过滤、单调钟超时及 WARP 安装脚本守卫（`install.sh`、`portal.py`）：双端同步重构 `GOST_SELFCHECK_SCRIPT`（逐字节一致）：`listening()` 将 `socket.socket()` 纳入 `try/finally` 修复纯 IPv4 禁 IPv6 内核建 `AF_INET6` 抛未捕获 `OSError` 令 `gost.service` 启动崩溃的缺陷；`main()` 拒绝符号链接与 `> 4 MiB` 配置、跳过非字典 `services` 项、限纯 ASCII `<= 5` 位合法端口 `1..65535`，超时循环改用 `time.monotonic()` 免疫墙钟回拨；`install.sh` 的 `install_warp_local_proxy()` 改以 `umask 077` 建 `TMP_EXTRACT`、拦截 `WG_PRIV`/`WG_PUB`/`WG_EP`/`WG_ADDR` 控制字符、为 watchdog 探活 `curl` 增加 `--max-filesize 65536` 并补齐 `chmod`/`mv` 失败清理。
- 清零门户残余请求体长度拒绝服务与全量二维码 SVG 安全校验并加固 TUIC 端口阻塞集合（`portal.py`）：为全门户最后 6 处 POST 接口（`_h_post_manage_proxy`、`_h_post_manage_anytls`、`_h_post_manage_tuic`、`_set_bbr_locked`、`_h_post_manage_user`、`_h_post_login`）补齐 `Content-Length <= 10` 位上限返回 `413`（`_h_post_manage_user` 同步限配额字段 `<= 24` 位）；为全部 9 处残余 `qrencode` SVG 出口（`prepare`、`qr_svg_for`、代理/用户配置及五大协议状态接口）统一补齐 `errors='replace'` 与 `_is_safe_svg_payload()` 校验彻底堵死 `<foreignObject>`/`javascript:`/内联事件 XSS；`_apply_tuic_enable()` 改用 `_valid_port()` 收集 `listen_port` 避让端口防布尔与超长串污染。

## 2026-11-22 — 第五十九批十项修复，门户 2.69

- 门户备份清理守卫、重启脚本参数校验、受限流正整数守卫、校验清单双列解析、核心升级编码与锁 `O_NOFOLLOW`（`portal.py`）：`_prune_portal_backups()` 保底 `keep >= 1` 并跳过符号链接隔离单条 `OSError`；`portal_update_restart_script()` 拒绝小数、`NaN`、前导零与超长数字 `port`/`wait_seconds`；`_read_bounded_bytes()` 与 `_copy_stream_bounded()` 拒绝非正数或布尔上限及块大小；`parse_checksum_manifest()` 拒绝非字符串 `asset` 并要求严格双列防止注释尾词误匹配；`_upgrade_core_binary_locked()` 版本命令补齐 `encoding='utf-8', errors='replace'`，回滚写盘改用 `r+b` 模式 `fsync` 并保护清理异常；三处锁文件打开统一叠加 `O_NOFOLLOW`。
- Xray 内网黑洞首位防护与去重、出口 IP 拒整型假地址、不可达探测、回滚超时隔离、出站剥离段限定与死线封顶（`portal.py`）：`add_private_network_guard()` 过滤非字典脏出站、将 `block-private` 移离首位并去重旧版不完整黑洞规则；`detect_outbound_ip()` 拒绝非字符串 `addr`、补齐 `errors='replace'` 并校验字符串结果堵死整型假 IP 拼出 `'0.0.0.123'`；`_unreachable_outbounds()` 校验列表容器、有限正数 `timeout` 与纯 ASCII 无前导零 5 位端口；`_rollback_outbounds()` 拒绝非字符串 `original` 并隔离单轮 `is-active` 超时；`strip_managed_outbounds()` 限定仅在顶层 `outbounds:` 段内移除自定义出站；`ThreadingHTTPServer.extend_deadline()` 封顶 `3600.0` 秒，`process_request()` 捕获 `BaseException` 归还信号量。
- 证书自愈脏 SAN 与主机清洗、计量辅助函数守卫、`prepare`/`adopt` 严格 JSON 与凭据过滤及启动恢复读盘上限（`portal.py`）：`sync_cert_trust()` 限制 `config.yaml <= 4 MiB`、过滤非字符串 SAN、经 `_clean_host_scalar` 清洗主机名并与 `sync_pin()` 统一强制 `allow_nan=False`；`drop_meter_totals()`、`restore_meter_user()` 与 `reconcile_meter_usage()` 校验字典与非空字符串 `user_id`，`legacy_used_bytes()` 拒绝非法 `uid` 与负用量；`prepare()` 二维码拦截 `<script`/`<foreignObject` 并全量 `allow_nan=False`；`_adopt_locked()` 拒绝纯空白或含控制字符的 `auth_password` 与 `session_secret` 并强制 `allow_nan=False`；`recover_xray_service_on_start()` 限制 `xray.json <= 4 MiB` 并校验顶层字典，`repair_missing_api_key()` 补齐 `allow_nan=False`。
- 防火墙 `nftables` 区分 `drop` 与 `accept` 放行、ACME 签发对校验与自签失败透传及卸载目录防误删守卫（`install.sh`）：`setup_system_firewall()` 校验 `nft` 族/表/链合法标识符且 `_nft_has()` 必须匹配含 `accept` 的放行规则，修复已有 `drop` 规则被误判为已放行的漏洞；`setup_acme_certificate()` 校验 Nginx/DNS 返回的证书对含 `|` 且证书与私钥文件非空存在，退回自签失败改为透传返回 `1`；`uninstall_all()` 为 `$HY2_DIR` 与 `$AWG_DIR` 增加防误删系统根目录守卫，并跳过 `acme-*.crt` 符号链接且容错 `head -n 1`。
- 前端出站防重入与空编辑、BBR 与流量轮询 `401` 停轮询、AWG 命名正则对齐与弹窗容错及登录显隐判空（`portal_assets.py`）：`setOutboundMode()` 与出站删除在弹窗确认后补齐二次防重入，`obEls.btnSave` 入口判 `disabled`，出站编辑容错脏元素且 `!found` 早退；`checkBbrStatus()` 与 `pollTrafficSpeed()` 遇 `401` 均置位 `portalSessionExpired = true` 终结用户页 2 秒死循环请求（前者并隔离算法映射原型链键）；`renderAwgPeers()` 为 `decodeURIComponent` 包裹 `try/catch`；`btnAddAwgPeer` 命名正则收紧为 `/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/` 并校验 `!confTab.closed` 与 `json && json.ok`；`LOGIN_SCRIPT` 的 `toggleSecret()` 判空 `btn`。
- 混淆隧道服务端渲染防换行注入与溢出、`peer-add` 命名对齐、状态取首行及操作锁防符号链接截断（`awgctl.sh`）：`render_server_config()` 收紧 `port` 为 `^[1-9][0-9]{0,4}$`、`s4v` 为 `^[0-9]{1,5}$`、拒绝含空白或控制字符的 `server_private_key`/`HeaderProtectionKey`、清洗 `wan` 注释控制字符、校验混淆参数纯数字并在 `jq` 校验 peer `.address` 四段 `0..255` 无前导零；`cmd_peer_add()` 命名正则收紧为 `^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$` 并校验从 `meta` 回落的 `endpoint`；`cmd_status()` 版本解析加 `exit` 仅取首行；`acquire_lock()` 拒绝符号链接并改用 `umask 077; exec 9>>"$lock_file"` 避免截断目标文件。
- Xray 计量配置超长数字、脏出站与符号链接防护及计量核心空白 `epoch` 与控制字符拦截（`usage-meter-xray-config-20261007-v1.py`、`usage-meter-core-20261007-v1.py`）：Xray 计量配置新增 `_read_regular_config_bytes()`（`lstat()` 拒绝符号链接、目录、非常规文件与 `> 4 MiB`），`_validate_loopback_address()`、`_client_level_key()` 与 `_inbound_uses_port()` 限制数字长度防超过 4300 位触发整数转换崩溃，`add_iplimit_routing()` 先过滤非字典脏出站；`usage-meter-core` 的 `apply_sample()` 拒绝含空白 `epoch`、含控制字符 `sampled_at`/`uid` 及非字典 `adjustments`。
- 撤权入参过滤、流量数字上限、服务状态编码与防选项注入、时钟回拨免疫、GOST 端口去重与自检落盘 `fsync`（`portal.py`）：`apply_access()` 过滤 `force_ids` 中的非字符串/非法元素并拒绝标量字符串拆字符；`node_traffic_counters()` 限制 `/proc/net/dev` 字节列为纯 ASCII 且长度 `<= 24` 位防超长或全角数字异常；`_unit_active()` 拒绝非字符串、空白/控制字符及 `-` 开头参数，与 `gost_status()` 同步补齐 `encoding='utf-8', errors='replace'`；`save_meter_data()` 与 `_remote_root_shas()` 改用 `0 <= now - last < interval` 免疫时钟回拨（后者并校验 7~64 位十六进制 SHA 并规整小写）；`write_gost_config()` 限制端口串长度 `<= 16` 并对重复端口去重；`write_gost_selfcheck()` 补齐 `flush`/`fsync` 并隔离清理 `OSError`。
- SVG 二维码防 XSS 校验、登录登出 Cookie 路径防注入及 `capabilities`/`bbr-status`/`_ob_list` 读盘上限与编码守卫（`portal.py`）：新增 `_is_safe_svg_payload()` 统一覆盖用户 `qr.svg`、用户页内嵌 `qr_svg`、`awg-qr.svg` 与管理员 `qr.svg` 四处出口，拦截 `<script`、`<foreignObject`、`javascript:`、内联事件处理器及超大体积；新增 `_safe_cookie_path_token()` 加固登录与登出 `Set-Cookie` 路径并清洗 `Location` 控制字符；`/api/v1/capabilities`、`_h_get_bbr_status()` 与 `_ob_list()` 读取 `xray.json`/`99-bbr.conf`/`config.yaml` 时统一拒绝符号链接并施加体积上限与 `errors='replace'`，同时为 `systemctl`/`sysctl` 补齐 UTF-8 替换解码、`PORTAL_VERSION` 解析剥除行内注释及过滤非字符串 `bbr_target_version`。
- 面板接入防 3xx 重定向泄露令牌/符号链接/深层 YAML 同名键与路径穿越及证书链脚本安全备份与回读校验（`panel-join.py`、`fix_cert_chain.sh`）：`panel-join.py` 的 `read()` 改用 `os.lstat()` 拒绝符号链接与非常规文件，`parse_simple_yaml()` 限定顶层一级子缩进防止深层同名键覆盖 `masquerade.listenHTTPS`，`--panel` 校验主机合法性并拒绝 `..` 路径穿越段、`--name` 限长 256 字符，新增 `_NoRedirectHandler` 与 `_open_no_redirect()` 禁止自动跟随 3xx 重定向防泄露管理员 JWT 与节点 `api_key`；`fix_cert_chain.sh` 规范化前导 `-` 路径防选项注入、拒绝符号链接主配置、改用 `mktemp` 创建 0600 备份防符号链接覆写、写盘后新增回读一致校验不符即自动回滚并收紧 `Verify return code: 0` 边界正则。

## 2026-11-22 — 第五十八批十项修复，门户 2.68

- 伪装端口段限定与超长数字、AnyTLS/TUIC 重置超时隔离、出站去重与限流时钟回拨（`portal.py`）：`read_masquerade_port()` 施加 `4 MiB` 读盘上限、限定仅在顶层 `masquerade:` 段内解析且限制端口数字 `<= 16` 位；`apply_anytls_config()` 强制 `allow_nan=False` 并将正向与回滚 `systemctl reset-failed` 超时独立隔离避免跳过 `restart`；`normalize_route_rules()` 按 `(domain, outbound)` 保序去重，`render_egress_config()` 校验字符串入参；`check_rate_limit()`、`login_rate_limited()` 与 `record_login_failure()` 改用 `0 <= now - t < window` 免疫系统时钟回拨并限制失败记录内存上限，`_web_source_key()` 容错 `headers=None`；`_singbox_version()` 校验 `binary` 合法性与数字长度。
- 版本号解析防超长与全角数字、单元坏编码容错、四协议直链控制字符清洗与小数配额拦截（`portal.py`）：`core_version_key()` 与 `_version_tuple()` 拒绝非字符串、全角及超长数字，`_xray_version()` 校验 `binary` 与纯 ASCII 限长；`xray_unit_foreign()`、`gost_owned()` 与 `ensure_gost_unit()` 容错 `UnicodeDecodeError`（`ensure_gost_unit` 同步补 `fsync`）；`vmess`/`anytls`/`tuic`/`vlessenc` 四协议直链拒绝空/非字符串 `user_id`、剥离标签控制字符并拦截脏 `secret`；`user_access_denial()` 拒绝小数 `limit_bytes`/`used_bytes`（防止 `0.5` 被截断成 `0` 无限流量）与非有限/布尔 `now`。
- 混淆隧道 CIDR 地址冲突防护、损坏 `peers.json` 容错、安装参数预检、混淆参数位数与清理陷阱（`awgctl.sh`）：`peers_init()` 补 `RETURN` 清理陷阱；`peer_exists()` 容错损坏 `peers.json` 避免打断 `set -e`；`next_peer_address()` 在 `jq` 中用 `split("/")[0]` 剥离 CIDR 掩码彻底堵死 `.2/32` 冲突；`cmd_install()` 入口前置校验 `--client` 与 `--server-name`；`cmd_install()` 与 `cmd_update()` 限制混淆参数 S1~S4 为 1~5 位防 64 位整数溢出，`cmd_update()` 统一改用 `awg_transaction_on_exit`。
- 前端核心状态原型链键隔离、`probeOutbound`/`awgPost` 401 与非串 IP 及用户弹窗类型防护（`portal_assets.py`）：`renderCore()` 用 `Object.prototype.hasOwnProperty.call` 隔离 `CORE_STATE_TEXT` 原型链键（`constructor` 等）并过滤 `used_by` 空脏项；`probeOutbound()` 与 `awgPost()` 遇 `401` 置位 `portalSessionExpired` 给出中文登录过期提示（前者同步拦截非字符串 `ip`）；`loadCores()`/`installCore()`/`uninstallCore()` 补 `401` 置位与判空；用户连接弹窗拦截布尔 `traffic_limit`/`ip_limit` 与非法 `expires_at` 防止渲染异常文本。
- 安装脚本 acme 目标目录防误删、Nginx/DNS 签发拒裸 IP、邮箱防注入、IPv6 原子去行与凭据控制字符拦截（`install.sh`）：`hy2_acme_install_verified()` 入口增加 `$home` 防误删系统目录守卫；`setup_cert_via_nginx()` 与 `setup_cert_via_dns_api()` 排除纯数字末段裸 IPv4；`setup_cert_via_nginx()` 拒绝以 `-` 开头或含空白/控制字符的邮箱并用同目录临时文件原子去 IPv6 替代非原子 `sed -i`；`setup_cert_via_dns_api()` 拦截含控制字符的各家 DNS API 凭据防污染 `account.conf`。
- `sing-box` 压缩包多层穿越/特殊文件/`armhf`、VLESS 密钥生成校验、分流域名、`outbounds` 空数组与 ACL 去重（`portal.py`）：`install_singbox()` 循环剥离多层 `./` 堵死 `././/etc/passwd`、拒绝控制字符/冒号盘符与 FIFO/设备节点并补充 `'armhf': 'armv7'`，与 `install_xray_binary()` 同以 `O_CREAT|O_EXCL|O_NOFOLLOW` 安全写暂存文件并隔离 `finally` 清理异常；`generate_vless_encryption_pair()` 校验 `binary` 与 `VLESSENC_ENCRYPTION_RE` 并将子进程异常转为 `RuntimeError`；`_valid_route_domain()` 限长 253 并拒边缘连字符；`upsert_outbound_block()` 正确展开 `outbounds: []` 内联空数组；`build_acl_block()`/`build_warp_acl_config()` 去重重复规则并过滤脏 `existing_names`。
- 重装脚本整数防溢出、网络配置格式校验、镜像主机防注入与符号链接防护（`alpine2debian.sh`、`reinstall-debian13.sh`）：两份脚本均前置拦截前导零与超长位数 `SWAP_MB`（`reinstall-debian13.sh` 同步限 `PORT <= 5` 位、`RELEASE <= 2` 位），并新增纯 POSIX `sh` 的 `valid_iface()`/`valid_ipv4()`/`valid_cidr()` 在第 3 步抽取网络配置后即刻校验防脏配置致重装后失联；`alpine2debian.sh` 校验提取的 `DNS_HOST` 防选项注入并在写 chroot 临时脚本与密码文件前 `rm -f` 防符号链接覆盖；`reinstall-debian13.sh` 的 `init_log()`/`log_line()` 拒绝符号链接防覆写系统文件、二次体积复核补齐 `2 MiB` 上限与符号链接检查，随机密码生成补空/过短显式报错。
- Reality 直链清洗、端口限长、订阅脏凭据拦截、刷新与合并状态类型守卫及 SNI 清洗（`portal.py`）：`reality_uri_for_user()` 拒绝空/非串/纯空白/含控制字符 `user_id` 并剥离 `label` 控制字符；`_valid_port()` 限制数字串长度 `<= 16`；`artifacts()` 统一清洗 `user_id` 并拒绝纯空白或含控制字符的 AnyTLS/TUIC `secret`；`_refresh_portal_state()` 自愈缺失或非法 `token` 与纯空白/控制字符 `session_secret`，全部落盘序列化强制 `allow_nan=False`；`merge_cli_owned_state()` 守卫密钥与派生资源非空字符串及机主密码/到期类型；`_generate_and_apply_reality()` 经 `_clean_host_scalar` 清洗 `dest_sni`、用 `_valid_port` 收集避让端口并初始化子进程句柄安全解析公钥。
- 安装脚本邮箱防注入、公网 IP 多源回退与保留段过滤、域名解析防注入、端口本地列匹配与自愈防护（`install.sh`）：`is_valid_email()` 禁止本地部分以 `-` 开头防选项注入；`get_public_ip()` 将 0~255 段值与私有/回环/多播保留段（`>= 224`）校验移入多源循环，单一源返回非法或回环 IP 时自动回退尝试下一源；`resolve_domain_ips()` 拒绝空串、前导 `-` 与空白/控制字符并在 `getent`/`host` 加 `--`；`port_owner()` 内联端口校验并改用 `awk` 仅精确匹配 `ss -H` 第 4 列本地端口；`select_local_certificate()` 拒绝前导零编号防八进制报错并改用 `-nameopt multiline` 提取 CN；`setup_portal()` 补 `RETURN` 清理陷阱与 `umask 077`，`setup_cert_selfheal()` 拦截含控制字符证书路径。
- 计量运行时 `max_age` 与缺口缓存隔离、脏用户键与非法 `epoch` 早退、旧值清洗及配置防符号链接（`usage-meter-runtime-20261007-v1.py`）：`_source_fresh()` 校验 `max_age` 为有限正数；`_recent_gaps()` 容错非字典容器并对缓存命中返回元素级深拷贝防止外部篡改污染全局缓存；`PortalMeter.poll()` 在锁外拦截非法/含空白控制字符 `epoch`、跳过空串或非字符串脏 `uid` 防拖死整批采样事务、清洗写入 `legacy_auth_value` 的损坏 `used_bytes`、校验 `on_speed` 的 `interval`/`pair` 并在 `except` 兜底容错非字典 `self.data`；`configured_sources()` 与 `_measurement_total()` 补类型与空串守卫；`from_file()` 改用 `lstat()` 拒绝符号链接与非常规文件。

## 2026-11-22 — 第五十七批十项修复，门户 2.67

- 活跃拦截防永封、限流器时钟回拨、踢人脏值过滤、设备上限防崩与启动自愈（`portal.py`）：`active_ip_deny()` 拦截非字符串 `uid`/`ip` 与 `NaN`/`Infinity` 过期时间防止制造永久幽灵封禁；`AuthLimiter._prune()` 在检测到系统时钟回拨（`now < items[0]`）时主动清理未来时间戳并防护非有限 `now` 与不可哈希 `key`；`kick_hy2_users()` 过滤非字符串 `uid` 并拒绝裸字符串防止被拆成单字符逐个踢出；`plan_reality_iplimit()` 清理非有限时间戳并修复 `tuple` 型 `blocked[ip]` 原地赋值崩溃，`reality_iplimit_rules()` 过滤脏键值；`persist_interrupted_core_job()` 强制 `allow_nan=False` 自动清洗非有限浮点；`serve()` 启动拒绝前导零端口并自动重建含空白、控制字符或非 ASCII 的损坏 `api_key`。
- 压缩包多层穿越防护、备份清理跳符号链接、会话与请求体超长数字 DoS 及异常日志脱敏（`portal.py`）：`safe_tar_members()` 与 `safe_zip_members()` 循环剥离多层 `./` 堵死 `././/etc/passwd` 路径穿越，并拒绝控制字符、冒号盘符与空成员名；`_prune_core_backups()` 跳过符号链接、隔离单条 `OSError` 并保底 `keep >= 1`；`hysteria_asset_arch()` 补充 `'armhf': 'armv7'` 映射并容错非字符串；`verify_session()` 限制 `issued_at` 最长 12 位无前导零彻底堵死 Python 3.11+ 超 4300 位数字触发 `ValueError` 的拒绝服务漏洞并拦截损坏 `expected_token`；`handle_one_request()` 异常日志剥离查询串 `?k=...` 与控制字符防密钥泄露及日志注入；`do_POST()` 拦截超 10 位 `Content-Length` 数字直接返回 `413`。
- 安装脚本端口跳跃前导零、证书元数据空摘要与多字段 CN 及安装重配锁重挂（`install.sh`）：`setup_iptables_port_hopping()` 将端口正则收紧为 `^[1-9][0-9]{0,4}$` 并为 `_ipt_unit_tmp` 补齐 `RETURN` 清理陷阱；`generate_server_config()` 为 `_cfg_tmp` 补齐 `RETURN` 清理并在写 `toggle_warp.sh` 前防符号链接；`sync_cert_meta()` 改用 `-nameopt multiline` 精确提取 CN、排除空 DER 的 SHA256（`e3b0c442...`）、写盘前断言 JSON 对象并补齐 `RETURN` 清理；`flow_install()` 与 `flow_reconfigure()` 在 `setup_ports_and_obfs` 与 `generate_server_config` 后重挂 `_lock_trap` 防止全局单槽 `RETURN` 陷阱被覆盖。
- 前端代理链接解析/自动命名/表单校验、用户表单 401/错误截断及升级刷新锁（`portal_assets.py`）：`obParseLink()` 与 `obTestForm()` 拒绝前导零端口（后者同步判空 DOM 元素）；`obAutoName()` 修复 HTTP IPv6 代理名在首个冒号处截断的问题；`obSuggestName()` 确保追加数字后缀后总长永不超过 32 字符；`submitUserForm()` 遇到 `401` 给出中文登录过期提示并置位 `portalSessionExpired`，优先提取 JSON `error` 并对原始错误文本截断 200 字符防止 502 HTML 撑爆弹窗；`doUpgrade()` 用 `hasOwnProperty` 校验目标键并在安排页面刷新期间保持 `_busy` 锁不提前放开防止并发二次升级。
- 混淆隧道网卡校验、选口避跳跃段、事务恢复、下载校验与卸载防误删（`awgctl.sh`）：`detect_wan_iface()` 严格校验网卡名正则并拒绝 `.`/`..` 防 `/sys/class/net/..` 误判与规则注入；`pick_port()` 强制跳过 Hysteria 2 端口跳跃区间 `20000..40000`、限定合法端口范围并对超长 `hy2_port` 安全免疫；`awg_transaction_restore()` 校验 `service-state` 存在并对非法 `AWG_TRANSACTION_DIR_MODE` 安全回退 `700`；`download_binaries()` 解析 `SHA256SUMS` 忽略注释并循环剥离多层 `./`，同时循环剥离 `tar` 成员多层 `./` 拦截 `././/etc/passwd` 与控制字符；`cmd_uninstall()` 仅对合法端口收回防火墙并为 `rm -rf "$AWG_DIR"` 增加根目录与系统顶层目录防误删守卫（兼容 Windows 单测盘符路径）。
- 系统服务回滚隔离、端口与防火墙校验、流量停用补偿、凭据恢复与密码查重（`portal.py`）：`_restore_systemd_service_state()` 校验单元名与字典快照、独立隔离 `systemctl reset-failed` 超时不跳过 `restart`，且原状态非 `active` 时接受 `failed` 回滚结果；`protocol_port_in_use()` 与 `firewall_port()` 统一采用零外部依赖严格端口校验，拒绝 `0`、`Inf`/`NaN`、小数与前导零并消除 `OverflowError`；`suspend_state()` 去重保序并清洗非有限 `since`，`_set_traffic_suspension(True)` 在落盘失败补偿时仅拉起本次确实从运行态停掉的服务，绝不误拉已停用服务；`ensure_portal_access()` 拦截含冒号或控制字符的损坏凭据并规整非字符串 `token`/`api_key`；`password_taken()` 拒空/非字符串密码并改用常量时间比对。
- 面板接入脚本读盘上限/超长端口/非 ASCII 凭据/域名校验与证书链脚本加固（`panel-join.py`、`fix_cert_chain.sh`）：`panel-join.py` 的 `read()` 施加 `4 MiB` 读盘上限；端口数字串长度限制 `<= 16` 防止 Python 3.11+ 超长数字崩溃；`api_key` 与 `--admin-token` 拒绝非 ASCII 与空白字符防 HTTP 头编码异常；`_safe_host()` 与 `acme_first_domain()` 拒绝 `..`、前导连字符与超 253 字符脏域名并全量 `allow_nan=False`；`fix_cert_chain.sh` 的 `n_certs()` 排除注释行证书头、`restore_config_file()` 补 `RETURN` 清理陷阱、`masq_https_port()` 兼容 `mawk` 并在保留剥离前导零契约的同时限制数字长度防超长数字、`cert_sni()` 改用 `-nameopt multiline` 并消毒非法 SNI。
- 计量核心非法用户标识/空白时代与读取器密钥、超长数字、地址及布尔计数加固（`usage-meter-core-20261007-v1.py`、`usage-meter-readers-20261007-v1.py`）：`total_bytes()` 与 `adjusted_bytes()` 拒绝空串与不可哈希 `uid`，`apply_sample()` 拒绝空 `uid` 及空白或含控制字符的 `epoch`；`_validate_loopback_http_base()` 拒绝非 ASCII `secret` 与含空白/控制字符 URL；`parse_xray()` 拒非文本入参并限制数字串长度 `<= 30`；`_norm_ip()` 与 `_addr_ip()` 拒非字符串入参且限制端口数字 `<= 5` 位防超长整数 DoS；`parse_events()` 拒非序列入参并限时间戳长度 `<= 30`，`confirmed_ips()` 严格要求非布尔非负整数 `count` 走 fail-closed。
- 前端标签选择器防注入、`obApi` 401/空响应、重启刷新锁、复制清理与用户表容错（`portal_assets.py`）：`switchTab()` 前置白名单校验 `tabId`/`subId` 且先确认目标存在再移除旧激活状态，杜绝非法哈希抛选择器异常并清空页面；`obApi()` 遇 `401` 置位 `portalSessionExpired` 给中文过期提示并容错 JSON `null`；`waitPortalBack()` 校验超时与间隔边界并兼容无 `AbortController` 环境，`btnRebootServer` 触发页面刷新前保持禁用防止重复重启；`copyWithFeedback()` 与复制兜底将隐藏 `textarea` 移除放进 `finally`；`initUserTable()` 容错缺失 `data-search` 的行。
- 安装脚本下载回退防 `pipefail`、复用证书去引号注释、Caddy 域名清理、续期定时器原子写与 AWG 首客户端守卫（`install.sh`）：`install_binary()` 下载站回退分支补齐 `|| resolved=""`，修复 `set -eo pipefail` 下双源失败直接中途退出跳过报错的缺陷；`reuse_existing_cert_config()` 解析 `tls`/`acme` 段时正确剥离单/双引号与行尾注释并兼容 Tab 缩进；`setup_cert_via_existing_caddy()` 增加零外部依赖内联域名校验（拒绝前导连字符、纯数字末段 IP 与超 253 字符）、挂 `RETURN` 临时文件清理陷阱并为备份名加 `.$$`；`hy2_acme_ensure_renew_timer()` 拒含空白/控制字符/引号的 `home` 并经同目录 `mktemp` 原子写入 `.service`/`.timer`；`install_amneziawg()` 校验首个客户端名称合法性，并在未填连接地址时不再追加 `--client`。

## 2026-11-22 — 第五十六批十项修复，门户 2.66

- 证书指纹空路径误判、订阅产物控制字符剥离、用户列表脏值规整与初始化密码校验（`portal.py`）：修复 `sync_pin()` 在 `_resolve_live_cert` 返回空路径 `''` 时因 `Path('').exists()` 为真而误把当前目录当作证书文件跳过回落 `get_cert_pin_sha256` 的缺陷，改为显式判非空且为普通文件；`artifacts()` 剥除 `name_override`/`password`/`obfs_password` 中的控制字符并为 Clash/Sing-box 序列化强制 `allow_nan=False`；`users_list_entry()` 规整布尔、非有限浮点与非法字符串类型的到期时间/配额/用量/创建时间及状态；`prepare()` 拒绝 `client_meta.json` 中含控制字符的 `auth_password`。
- GOST 重载超时兜底、代理配置清洗、Xray 事务前置校验、证书自愈防非标准 JSON 与远端摘要清洗（`portal.py`）：`reload_gost()` 将 `systemctl reload` 与 `systemctl reset-failed` 各自包入独立异常隔离，防止偶发超时跳出外层导致 `restart` 兜底被跳过；`write_gost_config()` 拒绝前导零端口字符串、剥除代理账号密码控制字符并强制 `allow_nan=False`；`apply_xray_config_transaction()` 入口校验 `binary` 合法性（拒空/控制字符/连字符开头）、强制 `allow_nan=False` 并隔离 `finally` 临时文件清理异常防吞掉原始错误；`sync_cert_runtime()` 入口拦截 `None` 证书路径，与 `record_cert_heal()` 共同过滤旧状态中的 `NaN`/`Infinity` 写出严格 JSON；`_remote_root_shas()` 过滤非字符串 `name`/`sha` 并返回缓存副本。
- 升级引用解析回退、IP 拦截入参校验、API 鉴权长度/空白限制、状态落盘防非有限浮点与 `iplimit` 校验（`portal.py`）：`resolve_update_ref()` 拒绝非字符串 `ref` 并把 GitHub API 返回的 `{"sha": null}` 规整为空串以正常回落 `commits/main.atom`；`parse_ip_deny()` 严查字典请求体、字符串 `user_id`/IP 项及有限数值 `now`；`verify_api_key()` 增加 `1024` 字节请求头上限并拒绝含空白或控制字符的持久化 `api_key`，与 `is_authenticated()` 共同容错 `None` 请求头；`_prepare_save_payload()` 强制 `allow_nan=False` 并自动将脏非有限浮点清洗为 `null`；`reality_iplimit_worker()` 前置校验 `binary` 合法性并捕获 `Path.is_file()` 异常避免反复误清在线状态。
- 前端三大列表竞态序号防覆盖、弹窗确认后二次防重入与 SVG 二维码安全过滤（`portal_assets.py`）：为 `loadOutbounds()`、`loadProxyServices()` 与 `loadAwgState()` 补齐零外部依赖的函数自挂序号 `_seq`，丢弃早发慢回旧响应，并对 `loadOutbounds()` 强制数组类型清洗；为五大协议开关（Reality/VMess/VLESS Encryption/AnyTLS/TUIC）、重置 Reality 密钥以及 `installCore()`/`uninstallCore()` 全部补齐确认弹窗返回后的二次 `disabled` 校验，杜绝弹窗期连点双发；六处前端 `qr_svg` 渲染点统一叠加 `<svg` 前缀校验并拦截 `<foreignObject` 与 `on*=` 事件属性。
- 安装脚本精确证书链计数、校验清单解析对齐、占位页防注入与端口前导零拒绝（`install.sh`）：`pem_cert_count()` 改用 `tr -d '\r' | grep -cx -- '-----BEGIN CERTIFICATE-----'` 精确计数并前置文件可读校验，避免将证书签名请求或注释误计入证书链；`hy2_manifest_sha256()` 先剥前导空白再判注释行并循环剥除多层 `./` 与门户侧对齐；`hy2_fetch_manifest()` 补充 `--max-filesize 2097152` 上限；`caddy_decoy_directives()` 清洗 `$domain` 剔除反引号与 HTML 特殊字符防破坏 Caddyfile；`select_subscription_port()` 两段内嵌端口扫描拒绝前导零端口字符串。
- 计量运行时窗口/标识/配置体积防护与 Xray 计量配置严格 JSON 及清理隔离（`usage-meter-runtime-20261007-v1.py`、`usage-meter-xray-config-20261007-v1.py`）：`_parse_iso_utc_ts()` 补首尾去空白并兼容小写 `z`；`_recent_gaps()` 校验 `window_seconds` 为有限正数防止传入 `NaN` 令近期缺口被静默抹除；`configured_sources()` 与采集器对齐拒绝含控制字符或连字符开头的 `binary`；`summary()`/`hot_summary()`/`_measurement_total()` 安全处理不可哈希或非字符串 `uid`；`from_file()` 施加 `2 MiB` 体积上限；`enable_iplimit_routing()` 与 `enable_reality_online()` 强制 `allow_nan=False` 并隔离 `finally` 临时文件清理 `OSError`。
- 混淆隧道双端端点校验对齐与 `meta_set`/`peer_list`/`qr`/`awg_rand` 加固（`awgctl.sh`、`portal.py`）：`awgctl.sh` 的 `validate_endpoint()` 与 `portal.py` 的 `awg_endpoint_error()` 双端对齐拒绝超 253 字符域名并保持 5 位十进制端口兼容（`awg_endpoint_error` 同时拦截非字符串输入）；`cmd_peer_list()` 表格模式 `@tsv` 将非字符串字段规整为空串防 `jq` 崩溃；`meta_set()` 拒绝非对象顶层 JSON 并补 `mktemp` 失败检查与 `RETURN` 清理陷阱；`cmd_qr()` 先捕获配置渲染成功再交 `qrencode`；`awg_rand()` 前置校验非负整数上下界。
- 重装系统脚本整盘边界、挂载前缀精确匹配、镜像主机提取、密码控制符拦截与脚本上限（`alpine2debian.sh`、`reinstall-debian13.sh`）：两份脚本的 `is_whole_disk()` 显式拒绝空串、`.`、`..`、`/` 及含斜杠设备名；`disk_mounts()` 改用纯字符串前缀加数字后缀比对，消除设备名含 `.` 时拼入 `awk` 正则引发的通配误命中；`alpine2debian.sh` 提取 `DNS_HOST` 正确剥离端口与 IPv6 方括号，且在清盘前拦截含控制字符的 `ROOT_PWD` 防止 `chpasswd` 中断；`reinstall-debian13.sh` 的 `installnet_looks_valid()` 补充 `2 MiB` 上限校验与 `curl` 限流对齐。
- 管理页与用户分享页 HTML 属性转义、SVG 脚本拦截与非字符串入参容错（`portal.py`）：`user_page_html()` 严格校验 `qr_svg` 以 `<svg` 开头并拦截 `<script`、`<foreignObject` 与 `on*=` 事件属性，对下载文件名 `uid`、链接 `token`/`user_key` 与 `obfs_badge` 全面转义并容错非字符串 `uri`/`clash`/`sing`/`host`；`page_html()` 对全部 4 处表单/属性中的 `token`、`user_key` 及 API 凭据展示字段做安全转义并过滤非字符串 `uid` 与非字符串入参，彻底杜绝属性逃逸与脏参数引发的 500。
- 解锁读取截断、测速参数隔离、仓库拉取路径校验、`ensure_awgctl` 句柄回收与升级模块判空（`portal.py`）：`_unlock_read()` 对 `IncompleteRead.partial` 强制按 `limit` 截断并拦截非正上限；`_ping_one()` 前置拒绝以 `-` 开头或含控制字符的 `host` 并添加 `--` 参数分隔符；`_fetch_repo_file()` 与 `_remote_blob_sha()` 严格校验 `filename` 合法性防路径穿越与查询串注入（后者同步校验 `ref`）；`ensure_awgctl()` 在 `finally` 中安全关闭未移交的临时文件描述符；`_h_post_do_upgrade_impl()` 的 `reality-online` 分支判空 `spec`/`spec.loader` 并返回清晰中文 500 提示。

## 2026-11-22 — 第五十五批十项修复，门户 2.65

- 跨函数 `RETURN` 陷阱覆写治理与全仓清理陷阱自清（`install.sh`、`awgctl.sh`）：修复 Bash 全局单槽 `RETURN` 陷阱在调用同样注册 `RETURN` 陷阱的子函数后被静默清空的隐患；`portal_ensure_py` 在 `portal_fetch_py` 后重挂清理陷阱、`setup_cert_via_nginx` 将陷阱注册移至 `hy2_acme_ensure` 之后、`flow_install`/`flow_reconfigure`/`uninstall_all` 在跨子函数调用后重挂锁释放陷阱，并为 `install.sh` 与 `awgctl.sh` 全部局部 `RETURN` 陷阱统一补齐 `trap - RETURN;` 自清，防止泄漏核心锁句柄与临时目录。
- 五大协议状态接口二维码/端口/脏字段清洗、版本检查死线与代理快照隔离（`portal.py`）：`_h_get_vmess_status`、`_h_get_anytls_status`、`_h_get_tuic_status`、`_h_get_vlessenc_status` 与 `_h_get_reality_status` 统一拦截含 `<script` 的二维码 SVG、经 `_valid_port` 规整端口防非法 `Infinity`/`NaN`、清洗非字符串与含控制字符脏字段，并为 AnyTLS/TUIC 直链生成增加异常容错；`_h_get_check_version` 补齐 45 秒死线续期；`_h_get_proxy_services` 在锁内浅拷贝字典条目并过滤非字典脏项。
- 五大协议、WARP 安装与代理管理持久化异常统一返回 `503` 及代理删权/证书名加固（`portal.py`）：修复 `_h_post_manage_reality`、`_h_post_manage_vmess`、`_h_post_manage_anytls`、`_h_post_manage_tuic`、`_h_post_manage_vlessenc` 与 `_h_post_install_warp` 外层异常将 `AtomicWriteDurabilityError` 吞为 `500` 的缺陷，统一返回 `503`；`_manage_proxy_operation` 删除遇持久化不确定时仍尝试 `reload_gost()` 撤权并返 `503`、新增代理拦截含 `<script` 二维码并剥除备注控制字符；`_h_post_manage_reality` 的 `reset` 捕获读盘 `OSError` 并隔离 `systemctl is-active` 超时，`_vmess_certificate` 过滤非字符串 SAN/CN 防排序抛 `TypeError`。
- 前端 WARP 规则脏项过滤与防双击、BBR/证书/版本竞态序号与非有限天数防护（`portal_assets.py`）：`renderWarpRules` 先判 `Array.isArray(rules)` 并过滤缺失非空字符串域名的脏项防表格崩溃；`addWarpRule`/`delWarpRule` 增加并发防双击锁并兼容反代非 JSON 错误页；`checkBbrStatus`、`checkCertStatus` 与 `checkVersions` 均以零外部依赖自挂序号丢弃晚到旧响应；`checkCertStatus` 严格校验 `expires_in_days` 有限数值与 `healed_at` 有效时间戳并过滤非字符串 SAN，杜绝渲染绿色假正常与 `NaN` 日期。
- 计量采集器端口地址/`binary` 路径与输出上限校验及核心 `active_users` 拦截（`usage-meter-readers-20261007-v1.py`、`usage-meter-core-20261007-v1.py`）：`_validate_loopback_xray_addr` 与 `_addr_ip` 严格校验无前导零合法 `1..65535` 端口；`read_xray` 与 `read_live_connections` 统一拒绝空值、控制字符及以 `-` 开头的非法 `binary` 路径并捕获 `Path.is_file()` 异常防止炸毁整机 Hy2 在线 IP 快照，同时为 Xray 在线查询响应施加 `8 MiB` 上限并校验 `uid`；`apply_sample` 拦截 `active_users` 中不可哈希或非字符串元素并转为 `ValueError`，拒绝延续非有限 `baseline_at`。
- 混淆隧道服务端/客户端配置防换行注入、缺服务端公钥拦截与 `update` 密钥校验（`awgctl.sh`）：`render_server_config` 补齐 `RETURN` 清理陷阱并在 `jq` 中过滤含换行/控制字符的密钥/地址及清洗 `.name` 防注入 `awg0.conf`；`render_client_config` 拦截空 `server_public_key` 与含换行密钥并跳过空 `PresharedKey`；`cmd_update` 跨协议线生成 3.x `HeaderProtectionKey` 补齐非空校验；`awg_atomic_install_bin` 施加 `umask 077`。
- 迁移证书空 SHA256 假匹配修复、系统防火墙前导零拦截及 WARP/GOST 下载限流（`install.sh`）：`setup_certificates` 迁移复用分支先校验非空普通文件并验证提取出的原始公钥非空且排除空输入 SHA256；`setup_system_firewall` 将端口正则收紧为 `^[1-9][0-9]{0,4}$` 拦截前导零端口；`install_warp_local_proxy` 与 `install_gost` 全部下载 `curl` 补齐 `--max-filesize` 上限且临时目录施加 `umask 077`。
- 门户 `reply_json` 禁 `NaN`/`Infinity`、`reply` 防 CRLF 注入、`awg_state` 清洗与状态接口死线（`portal.py`）：`reply_json` 强制 `allow_nan=False` 并在遇到非有限浮点时自动递归清洗为 `null` 输出合法 RFC 8259 JSON；`reply()` 过滤非法 `extra_headers` 头名并剥离头值中的 CR/LF/NUL；`awg_state()` 经 `_valid_port` 清洗端口并过滤损坏 `endpoint` 与脏 peer 条目；`_h_get_warp_status` 与 `_h_get_cert_status` 补齐 30 秒死线续期并清洗非字符串错误/域名字段。
- 面板接入脚本主机/段限定与参数校验及证书链修复脚本精确 PEM 计数（`panel-join.py`、`fix_cert_chain.sh`）：`panel-join.py` 的 `_safe_host` 拦截非 IPv6 含冒号脏主机并规范化 IPv6，回退解析 `listenHTTPS` 严格限定在顶层 `masquerade:` 段内不跨段误抓，同时拒绝含空白 `api_key` 与含控制字符 `--name`；`fix_cert_chain.sh` 的 `n_certs` 精确匹配 `-----BEGIN CERTIFICATE-----` 防把 CSR 误算为证书，`leaf_pub` 排除空 SHA256，`set_tls_cert` 补齐 `RETURN` 清理陷阱与空路径拦截。
- REST 用户停用立即踢断 Hy2 在线会话、更新深拷贝快照、代理列表快照与损坏门户令牌拦截（`portal.py`）：修复 `POST /api/v1/users/set_status`（`active=false`）与 `POST /api/v1/users/update`（`status='disabled'`）停用用户后仅同步 Xray 却漏踢 Hysteria 2 活跃会话的问题，立即调用 `_kick_old_password_sessions` 断开在线连接；`users/update` 仅在无冲突时构造深拷贝响应快照；`GET /api/v1/proxy-services/list` 在锁内浅拷贝字典条目并过滤脏项；`do_GET` 与 `do_POST` 入口拒绝含控制字符或斜杠的损坏门户 `token` 并返回 `503`。

## 2026-11-22 — 第五十四批十项修复，门户 2.64

- 门户 REST 用户删除持久化异常保撤权、开户脏旧额容错与续费全角流量拦截（`portal.py`）：修复 `POST /api/v1/users/delete` 遭遇 `AtomicWriteDurabilityError` 时直接抛出 `500` 并跳过 `apply_access([user_id])` 踢人撤权的高危缺陷，改为保留已替换磁盘状态、跳过 `regenerate_page()`、继续执行撤权并返回统一 `503`；`users/create` 容错历史记录中非有限/布尔 `used_bytes`（防 `OverflowError`）与损坏 `limit_bytes`（防响应前除法 `TypeError`），并将 `{"note": null}` 规范化为空串而非 `'None'`；`users/renew` 拒绝全角数字 `add_traffic_gb`；`/api/v1/*` 入口拒绝重复与全角 `Content-Length`。
- 网页用户管理与 BBR 落盘持久化异常返回 `503`、全角配额拦截与 `O_NOFOLLOW` 写入（`portal.py`）：修复 `_h_post_manage_user` 遇 `AtomicWriteDurabilityError` 跳过 `_sync_reality_clients()` 撤权的问题，改为仍同步协议状态并返回 `503`；开户拒绝全角 `duration_days`/`ip_limit`/`traffic_gb`、剥除 `note` 控制字符并容错重名记录的非有限 `used_bytes`；`_set_bbr_locked` 拒绝重复与全角 `Content-Length`，`_write_bbr_file` 叠加 `O_NOFOLLOW` 防符号链接替换并刷盘父目录，落盘持久化不确定时返回 `503`。
- 安装脚本前导零端口回收防崩溃、卸载域名与符号链接防穿越及核心升级清理陷阱（`install.sh`）：修复 `close_replaced_ports` 与 `close_installer_ports` 中 `jq` 遇前导零端口字符串（如 `"08443"`）时 `tonumber` 报错致 `in_use` 为空进而误删在用防火墙端口的问题，改为正则 `^[1-9][0-9]{0,4}$` 与 `1..65535` 校验并将 `grep -qx` 改为 `grep -qxF`；`uninstall_all` 对 `nginx_domain` 增加零依赖内联域名校验并在删除 `99-hysteria2.conf` 与 `bbr.conf`/`99-bbr.conf` 前拒绝符号链接；`flow_update_core` 注册 `RETURN` 清理陷阱统一释放锁文件描述符与回滚暂存目录。
- 分享页与 `user-config` 脏节点身份拦截、有限到期过滤与二维码防脚本注入（`portal.py`）：修复 `GET /<tok>/u/<uid>` 与 `GET /<tok>/user-config` 因 `clean_node_identity` 自动回落 `'www.bing.com'` 导致空/含控制字符 `server_name`/`public_ip` 逃逸返回 `200` 并输出假链接的问题，改为直接经 `_clean_host_scalar` 校验原始字段非空；前置非法子路径返回 `404` 避免浪费生成 `artifacts()`；`user-config` 过滤非有限 `expires_at` 防输出非法 JSON 并净化非字符串 `note`；分享页、弹窗与附加链接卡片统一拦截含 `<script` 的二维码并容错非字符串 `label` 与非字典用户信息。
- 前端代理服务列表脏项与原型键隔离、用户弹窗二维码净化及 AWG 防双击（`portal_assets.py`）：`loadProxyServices` 过滤 `null`/非对象脏项防表格渲染崩溃，并用 `safeTypeClass ? typeLabel[safeTypeClass] : ...` 隔离 `type='constructor'` 原型链键碰撞；`showProxyResult` 白名单清洗 `proxy-type` 类名并拦截含 `<script` 的二维码；用户连接弹窗拦截含 `<script` 的 `qr_svg` 并容错脏 `extra_links`；`renderAwgPeers` 过滤缺失字符串 `name` 的脏条目防渲染幽灵删除按钮；为代理删除与 AWG 客户端删除按钮补齐防双击禁用保护。
- Xray 计量配置非字典入口拦截、重复规则/黑洞去重、`binary` 路径校验与客户端不变式（`usage-meter-xray-config-20261007-v1.py`）：`add_iplimit_routing` 与 `api_rule_first` 在非字典入参时显式抛出 `ValueError` 而非 `AttributeError`；`api_rule_first` 去重所有重复 `API_RULE` 保持首条唯一，`add_iplimit_routing` 去重重复 `iplimit-block` 出站保持唯一非首位 `blackhole`；新增 `_validate_binary` 在 `enable_iplimit_routing` 与 `enable_reality_online` 入口拒绝空值、控制字符及以 `-` 开头的非法路径；`enable_reality_online` 补齐入站客户端列表不变式校验。
- 出站全局模式与 WARP 覆盖可渲染口径统一、持久化不确定返 `503` 及请求体长度加固（`portal.py`）：彻底统一 `apply_egress_config`、`_ob_manage`（切换全局出站、删除出站降级、新增分流规则校验）与 `_h_get_warp_status`（`overridden` 标记）的可渲染出站口径；`_ob_manage` 与 `_h_post_manage_warp` 遇 `AtomicWriteDurabilityError` 返回明确 `503`；`_ob_manage`、`_ob_probe` 与 `_h_post_manage_warp` 拒绝重复与全角 `Content-Length`；`apply_egress_config` 隔离父目录刷盘 `OSError` 避免虚拟文件系统误触发回滚。
- 混淆隧道裸 IPv6 端点自动补方括号、脏 `peers.json` 防删不掉客户端与密钥非空校验（`awgctl.sh`）：`render_client_config` 为不含端口的裸 IPv6 `endpoint` 自动补全方括号输出 `[addr]:port`；`cmd_peer_del` 与 `cmd_peer_add` 归一化 `.peers` 数组并过滤非对象脏元素，修复单个脏条目导致 `jq` 报错删不掉合法客户端的问题；`cmd_client_conf` 与 `cmd_qr` 统一补齐 `first(...) // empty` 防止同名多条拼接出换行；`cmd_peer_add` 与 `cmd_install` 校验新生成的私钥与公钥非空。
- 证书配对空 SHA256 假匹配阻断、Web 证书扫描防词分割及门户整包安全落盘（`install.sh`）：修复 `_cert_key_usable` 在证书与私钥提取公钥均失败返回空串时因空输入 SHA256 相等而假匹配通过的隐患；`find_cert_in_webserver` 前置域名正则防穿越并改用 `while IFS= read -r` 逐行读取候选路径消除空格与通配符词分割；`portal_ensure_py` 为暂存目录施加 `umask 077`、挂 `RETURN` 清理陷阱并在整包替换后刷盘父目录；`backup_state_before_reconfigure` 淘汰旧快照时跳过符号链接。
- 全仓剩余 POST 处理函数请求体长度解析统一加固（`portal.py`）：将 `/auth`、`_h_post_do_upgrade_impl`、`_h_post_manage_proxy`、`_h_post_install_amneziawg`、`_h_post_manage_amneziawg`、`_h_post_manage_reality`、`_h_post_manage_vmess`、`_h_post_install_core`、`_h_post_uninstall_core`、`_h_post_manage_anytls`、`_h_post_manage_tuic`、`_h_post_manage_vlessenc` 与 `_h_post_login` 共 13 处剩余裸 `int(self.headers.get('Content-Length', 0))` 全部替换为零外部依赖的严格长度解析，统一拒绝重复头、全角数字、带符号数字与越界长度并在拒绝时不读取请求体，全仓裸 `Content-Length` 整型强转彻底清零。

## 2026-11-22 — 第五十三批十项修复，门户 2.63

- 计量缺口缓存浅拷贝、数值时间戳容错与脏用户列表隔离（`usage-meter-core-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`、`usage-meter-readers-20261007-v1.py`）：`_recent_gaps` 与 `_source_fresh` 兼容有限数值时间戳、拦截 `NaN`/`Inf` 并返回缓存浅拷贝防外部就地篡改；`summary()` 清洗非字典 `health` 与异常 `online_devices`；`apply_sample` 仅跳过 `sampled_users` 中的单个脏元素而保留全部合法用户；`service_epoch` 补充 `errors='replace'`，`parse_events` 捕获 `OverflowError` 转为 `ValueError`。
- 节点标识与备用协议订阅控制字符清洗及二维码/初始化校验（`portal.py`）：新增 `_clean_host_scalar` 拦截非字符串、控制字符与内部空白并应用于 `clean_node_identity`、`reality_uri_for_user` 及 `artifacts()` 四大备用协议（`vmess`/`vlessenc`/`anytls`/`tuic`）；`clean_hop_range` 拒绝前导零端口；`reality_uri_for_user` 容错非字符串 `label`；`prepare()` 校验非空 `auth_password` 且 `prepare()`/`qr_svg_for()` 统一校验 `b'<svg'`。
- 沿用端口校验、门户凭据损坏自愈、CLI 状态合并守卫与测速解析加固（`portal.py`）：`_adopt_locked` 复用 `_valid_port` 拒绝小数与全角数字；`ensure_portal_access` 在 `username`/`password` 缺失或非字符串时重建凭据防写坏 `auth_hash`；`merge_cli_owned_state` 容错非字典入参并守卫核心关键键不被坏值覆盖；`restore_egress_into_config` 改用 `_renderable_outbounds`；`_ping_one` 补充 `encoding='utf-8', errors='replace'`、收紧往返时延正则并校验 `math.isfinite`。
- 前端出站与核心列表脏项过滤、网速原型键隔离与防双击保护（`portal_assets.py`）：`obMetaOf`、`renderOutboundList` 与 `renderOutboundRules` 过滤 `null`/非对象/非数组脏输入防止渲染崩溃与写出 `'null'` 幽灵规则；`renderCore` 与 `loadCores` 兼容非数组 `used_by` 与非对象条目；`pollTrafficSpeed` 使用 `Object.prototype.hasOwnProperty.call` 隔离原型链键（如 `constructor`/`toString`）并校验 `Number.isFinite`；`btnRebootServer` 与 `btnRecheckUpdate` 补齐防双击，`LOGIN_SCRIPT` 对 `btn.parentElement` 判空。
- 混淆隧道脏 `peers.json` 过滤防 IP 碰撞与空私钥渲染及防火墙前导零拦截（`awgctl.sh`）：`render_client_config`、`peer_exists` 与 `next_peer_address` 过滤 `peers.json` 中的非对象脏条目，避免单个坏元素导致 `next_peer_address` 崩溃回退重复分配已占用 `.2` 地址碰撞或生成 `PrivateKey = null`，同时校验配置端口合法性；`allow_firewall`/`revoke_firewall` 拒绝前导零端口；`write_service` 补充 `umask 077` 与 `RETURN` 清理；`pick_port`/`validate_endpoint` 补充 `python3 -I` 隔离与纯 ASCII 端口范围校验。
- 托管协议直链字段与标签容错、端口挑选防溢出及布尔到期拦截（`portal.py`）：`protocol_host_sni` 复用 `_clean_host_scalar` 拦截控制字符与空白；`vmess_uri_for_user`、`vlessenc_uri_for_user`、`anytls_uri_for_user` 与 `tuic_uri_for_user` 清洗损坏的 `ws_path`/`encryption` 并容错非字符串 `label`；`pick_tuic_port` 与 `_pick_reality_port` 复用 `_valid_port` 防止 `float('inf')` 抛出 `OverflowError` 并拒绝小数/全角数字；`user_access_denial` 拦截布尔型 `expires_at` 并返回 `'Invalid user record'`。
- Nginx 与 DNS 签发域名校验、证书非空回滚、自愈脚本原子落盘与端口范围校验（`install.sh`）：`setup_cert_via_nginx` 与 `setup_cert_via_dns_api` 前置内联域名正则校验防路径穿越与 Nginx 配置注入，补全证书与私钥非空落地校验、失败回滚、`umask 077` 及 `RETURN` 清理；`setup_cert_selfheal` 改用同目录原子临时文件替换 `/usr/local/bin/hy2-cert-selfheal.sh` 并挂 `RETURN` 清理；`setup_systemd` 拒绝符号链接 `99-hysteria2.conf` 并挂 `RETURN` 清理；`enabled_protocol_ports` 校验 `1..65535` 端口范围。
- 门户本地与订阅端口避让计量/托管端口及消除 CI 端口偶发冲突（`install.sh`、`tests/test_sub_port_avoids_managed.py`）：`select_subscription_port` 订阅端口保留集补充 `19996/19997` 并改用 `with open()`；`PORTAL_LOCAL_PORT` 分配同步避开保留/计量/WARP 端口、`20000-40000` 跳跃区间与 `portal.json` 已登记托管端口；`setup_ports_and_obfs` 前置拦截含控制字符的 `AUTH_PASSWORD` 与非法 `NODE_API_KEY`；修复 `test_sub_port_avoids_managed.py` 硬编码 `45002` 与系统临时端口撞车导致的持续集成偶发失败。
- POST 请求体长度严格解析、`/auth` 方括号 IPv6 后缀校验、限流键防日志注入与能力接口清洗（`portal.py`）：`Handler.do_POST` 拒绝重复 `Content-Length` 头及全角/带符号/非纯 ASCII 长度并返回 `400`；`/auth` 校验方括号 IPv6 后尾缀必为空或合法无前导零 `:1..65535` 端口，拒绝 `[2001:db8::1]garbage` 畸形后缀；`auth_rate_key` 兜底剥除控制字符防止日志伪造注入；`GET /api/v1/capabilities` 续期连接死线（45 秒）并清洗 `node` 与四大备用协议中的非字符串或含控制字符脏字段。
- 分流 ACL 防注入、不可哈希目标容错、出站严格渲染与悬空全局出站防护（`portal.py`）：`_renderable_outbounds` 经 `validate_outbound` 严格过滤不可安全写入 YAML 的损坏出站；`build_acl_block` 与 `build_warp_acl_config` 复用 `_valid_route_domain` 阻断换行/括号/双点域名注入、容错不可哈希 `outbound` 并清洗非法 `tail_outbound`；`normalize_route_rules` 仅接受合法字符串域名并净化异常 `outbound`；`routing_state` 与 `render_egress_config` 容错非字典输入，并在全局模式下所有自定义出站均损坏不可渲染时自动降级为 `rules` 模式，彻底杜绝生成指向不存在出站的悬空 `global` ACL 导致服务重启失败。

## 2026-11-22 — 第五十二批十项修复，门户 2.62

- 重装系统脚本默认路由关键字解析、扇区数值清洗与私密受限下载（`reinstall-debian13.sh`、`alpine2debian.sh`）：提取默认路由改为按 `dev`/`via` 关键字定位，修复带 `proto static` 等字段时错抽网卡或网关导致重装失联；清洗 `/sys/block/*/size` 扇区值防空值或非数字触发算术崩溃；`alpine2debian.sh` 增 `/dev/nvme0n1` 磁盘探测、跳过无匹配 `*` 网卡并通过位置参数 `$1` 安全传入 `dd` 镜像路径；`reinstall-debian13.sh` 下载脚本施加 `umask 077` 与 `curl --max-filesize 2097152`。
- 门户更新死线顺序、核心更新线程失败回滚与版本/Reality 接口防御（`portal.py`）：`_h_post_do_upgrade_impl` 的 `target=='awg'` 将 `self._extend_deadline(480, heavy=True)` 移到 `ensure_awgctl(force=True)` 之前避免下载期被 30 秒死线截断；`target=='core'` 捕获工作线程 `start()` 异常并立即落盘恢复状态，防止 `core_upgrade` 永久卡死在 `running`；`_h_get_check_version` 忽略非字符串 `tag_name`，`_h_get_reality_status` 校验 `<svg` 与 `_valid_port`。
- 核心卸载多单元停服超时回滚与四大域名协议非字符串域名清洗（`portal.py`）：`_h_get_cores_status` 补 `self._extend_deadline(45)`；`_h_post_uninstall_core` 捕获初始 `is-enabled` / `disable --now` 超时以触发完整多单元回滚，并隔离回滚与收尾阶段 `daemon-reload`/`reset-failed` 超时不阻断二进制清理；VMess、VLESS Encryption、AnyTLS 与 TUIC 启用路径安全清洗非字符串 `server_name`。
- 出站写锁回滚快照缩窄、探测死线、缺失 `sysctl` 降级与登录口令校验（`portal.py`）：`_ob_manage` 将 `previous_egress` 回滚快照下沉至各分支实际写锁内，杜绝校验或落盘失败回滚冲掉并发修改；`_ob_probe` 补 `self._extend_deadline(45)`；`_h_get_bbr_status` 统一经 `_sysctl_read` 隔离缺失 `sysctl` 或超时降级返回 `200`；`_h_post_login` 拦截空或含控制字符的异常 `portal_token` 并返回 `503`。
- 核心二进制升级标签校验与受限流下载、GOST 证书自动回退与解锁协议白名单（`portal.py`）：`_upgrade_core_binary_locked` 校验远端 `tag` 格式防路径穿越、改用 `_copy_stream_bounded` 限流下载并补齐 `armhf`/`armv7` 架构映射；`gost_tls_paths` 容忍损坏 UTF-8 的 `config.yaml` 并支持 `fullchain.pem` 自动回退匹配 `privkey.pem`；`_write_private_bytes` 叠加 `O_NOFOLLOW`；`_unlock_fetch` 拦截非 `http`/`https` 方案防止误触发 `file://` 读取。
- 门户启动顶层对象与端口校验、超额停用逐单元隔离、死线参数防护与退出信号防重入（`portal.py`）：`serve()` 启动前校验 `portal.json` 顶层必为对象且经 `_valid_port` 校验规整监听端口；启动重放超额停用逐单元隔离 `systemctl stop` 超时并过滤非法或以 `-` 开头的脏单元名，杜绝首单元超时导致其余协议漏停；`ThreadingHTTPServer.extend_deadline` 拦截布尔、非正与 `NaN`/`Inf` 秒数防逃逸看门狗；`_h_get_cert_status` 过滤非字符串 `sans`/`common_name`；`_flush_and_exit` 增加重入保护并同时注册 `SIGTERM` 与 `SIGINT`。
- 节点流量读盘容错、速率采样有限性、在线 IP 快照安全与 GOST 凭据净化（`portal.py`）：`node_traffic_counters` 捕获 `/proc/net/dev` 读盘 `OSError` 优雅降级；`_meter_speed_sample` 拒绝 `NaN`/`Inf`/布尔/负数采样防止污染实时速率快照；`live_online_ips` 校验快照结构与有限数值 `sampled_at` 并过滤非字典条目，避免热加载计量异常拖垮 `/auth`；`reality_iplimit_worker` 原地容错损坏 `usage-meter-config.json` 并校验模块 `spec` 非空；`write_gost_config` 复用 `_valid_port` 拦截小数端口并将非字符串账号密码净化为空串。
- 前端出站 IPv6/端口校验、探测竞态序号、协议二维码 SVG 净化与防双击加固（`portal_assets.py`）：`obParseLink` 与 `obTestForm` 完整支持 `[IPv6]:port` 并严格校验端口 `1..65535`；`probeOutbound` 引入请求序号丢弃晚到旧响应；`submitUserForm`、`obTestForm` 及出站删除/规则增删按钮补齐防重入与防双击禁用保护；五大协议状态卡片二维码渲染统一校验合法 SVG 并拦截 `<script>`；`waitForEgressApply` 遇 `portalSessionExpired` 立即中止，`waitForCoreUpgrade` 容错非对象响应。
- 安装脚本下载体积上限、私有原子替换与缺失密钥 `trafficStats` 段自愈（`install.sh`）：`install_binary`、`portal_fetch_files`、`portal_remote_blob_shas`、`portal_fetch_py` 与 `awg_fetch_ctl` 统一为 `curl` 补齐 `--max-filesize` 上限，私有临时文件与目录统一使用 `umask 077` 并挂 `RETURN` 清理；`awg_fetch_ctl` 改用同目录暂存 `mv -f` 原子替换并校验 API 返回必为 JSON 对象；`portal_write_meter_config` 内联 Python 补齐 `-I` 隔离、拒绝符号链接配置，并在已有 `trafficStats:` 段但缺失/损坏 `secret` 时自动就地补齐。
- 出站 YAML 换行注入阻断、坏条目空段防护与 AnyTLS/TUIC 配置校验（`portal.py`）：`_yaml_scalar` 剔除控制与换行字符，`render_outbound_yaml` 严格按白名单校验 `direct.mode` 阻断 YAML 注入；新增 `_renderable_outbounds` 在 `upsert_outbound_block` 渲染前过滤缺少 `addr`/`url` 或含控制字符的损坏条目，全部被过滤时不再写出孤立空 `outbounds:` 段；`validate_outbound` 拒绝 SOCKS5 端口前导零与含 `/@?#` 脏主机；`build_anytls_config` 与 `build_tuic_config` 校验端口并清洗非字符串 `server_name`。

## 2026-11-22 — 第五十一批十项修复，门户 2.61

- 证书多域名 SAN 解析与损坏证书信任自愈防护（`portal.py`）：`_parse_cert_subject` 按逗号逐段剥离每一项 `DNS:` 前缀并忽略混排的 `IP Address:` 条目，修复多域名证书第二项起残留 `DNS:` 导致 `certificate_covers_domain` 匹配失败与 SNI 误漂移；`_config_tls_cert_path`、`_config_acme_cert_path`、`_find_cert_key` 与 `sync_cert_trust` 捕获 `UnicodeDecodeError` 与未闭合引号 `ValueError`，`_find_cert_key` 剥离 YAML 行尾注释并跳过空值；`_is_dns_name` 拒绝非字符串与宽松 `www.bing.com` 前缀伪造；`sync_cert_trust` 在证书文件损坏或解析结果全空时跳过自愈避免破坏现有信任配置，并清洗非字符串 `server_name`/`public_ip`。
- 首页直渲染订阅凭据编码、在线 IP 同步与 GET 路由加固（`portal.py`）：`_render_index_page` 对首页订阅链接中的账号密码执行 `quote(..., safe='')` URL 编码（与 `regenerate_page` 一致），并同步填充 `online_ips` 过滤无效非有限时间窗口，修复首页用户表在线 IP 数恒为 0 及与摘要不一致的问题；`subscription_userinfo` 兼容非字典输入，`subscription_profile_headers` 净化扩展名防响应头注入；`/api/v1/users/get/<uid>` 锁内深拷贝快照防并发序列化异常；分享页与 `user-config` 校验二维码含 `<svg`，`awg-conf`/`awg-qr.svg` 过滤非字符串脏 `endpoint`。
- 核心二进制受限流安装与 GOST 代理参数及异常回滚加固（`portal.py`）：新增 `_copy_stream_bounded` 受限流复制（归档上限 `160 MiB`、解压上限 `256 MiB`），覆盖 `install_xray_binary`、`install_singbox` 与 `_h_post_install_gost` 的下载与解压防异常流或压缩炸弹写爆磁盘；`install_xray_binary` 拒绝 zip 符号链接成员并改为流式直写暂存文件；`_h_post_install_gost` 拒绝不支持的 CPU 架构并隔离旧二进制探针、配置坏编码与 `is-enabled` 异常；`_manage_proxy_operation` 拦截全角/布尔端口及非字符串账号密码，并在 `reload_gost()` 抛异常时完整回滚。
- 前端升级、入站代理与 AWG 交互非 JSON 容错及 IPv6/SVG 防护（`portal_assets.py`）：`doUpgrade` 增并发锁防双击、兼容反代 502 非 JSON 页并同步更新状态文案；`showProxyResult` 为 IPv6 回退链接补方括号并拦截非 SVG 字符串写入二维码容器；`.btn-quick-proxy`、`btnInstallGost`、`[data-proxy-del]`、`.btn-user-connect` 与 `awgPost` 统一兼容非 JSON 错误页并展示 HTTP 状态码；`renderAwgPeers` 过滤空/非对象元素，AWG 表单操作按钮补齐防双击保护。
- 混淆隧道受限下载清理、前置 `jq` 依赖校验与损坏 `peers.json` 过滤（`awgctl.sh`）：`download_binaries` 在 `umask 077` 下建临时目录、注册 `RETURN` 清理陷阱并为 `curl` 增 `--max-filesize` 限制；`cmd_update` 在下载前前置调用 `require_jq`；`render_server_config` 校验 `meta.json` 端口范围 `1..65535`，并与 `cmd_peer_list`、`cmd_status`、`cmd_client_conf`、`cmd_qr` 统一过滤 `peers.json` 中的 `null`/非对象脏条目，防止写出非法 `awg0.conf`。
- ACME 账号配置原子替换、受限下载与防火墙端口回收加固（`install.sh`）：`hy2_acme_disable_auto_upgrade` 改为同目录 `umask 077 && mktemp` 原子 `mv -f` 替换，杜绝 `cat` 截断覆写损毁 DNS API 密钥；`hy2_acme_pin_commit`/`hy2_acme_tree_json`/`hy2_acme_fetch_verified` 补齐 `--max-filesize`，`hy2_acme_install_verified`/`hy2_acme_verify_existing` 设 `umask 077` 并挂 `RETURN` 清理；`hy2_acme_same_except_shebang` 拒绝符号链接目标；`close_replaced_ports` 与 `close_installer_ports` 兼容字符串端口、去重并拒绝倒置跳跃区间。
- Xray 计量配置异常客户端等级清洗、字符串/区间端口冲突检测与超时重试（`usage-meter-xray-config-20261007-v1.py`）：`add_stats` 与 `enable_reality_online` 规整 `client.level`，过滤 `null`/布尔/非法值避免污染 `policy.levels`；`add_stats` 识别字符串单端口及 `lo-hi` 端口区间冲突；`_restart_xray` 隔离 `systemctl reset-failed` 超时异常；`enable_iplimit_routing` 在 `lsrules` 探测超时时重试而非误回滚，两处事务暂存文件改用随机后缀并在替换后刷盘父目录。
- 节点面板接入脚本行内 ACME 域名解析与主机/畸形参数校验（`panel-join.py`）：`acme_first_domain` 支持 YAML 行内列表 `domains: [...]` 且严格匹配顶层 `acme:` 段避免前缀误认；`meta_host` 拦截含空白、控制字符及 `/\\@?#` 的非法主机名，`read` 遇目录或 `OSError` 优雅返回 `None`；收紧 `listenHTTPS` 回退正则防止 `:abc8443` 误抽端口；捕获畸形 IPv6 `--panel` 解析异常并拒绝纯空白 `--admin-token`。
- 证书链修复脚本 `masquerade` 段限定、空证书拦截与备份权限加固（`fix_cert_chain.sh`）：`masq_https_port` 限定仅在顶层 `masquerade:` 段内读取 `listenHTTPS` 防跨段误抓；证书不含有效 PEM 块（`COUNT < 1`）时直接报错退出不再误报「仅 1 张证书」；配置备份强制 `chmod 600`；`cert_sni` 与验证链路兼容无 `timeout` 命令环境并防 `pipefail` 异常中断。
- AWG 离线启停与重型死线续期顺序及空证书运行态防误重启（`portal.py`）：`_h_post_install_amneziawg` 严格校验纯 ASCII 端口、去前导零、拦截与已启用 TUIC UDP 端口冲突，并将 `self._extend_deadline(480, heavy=True)` 提到 `ensure_awgctl()` 之前；`_h_post_manage_amneziawg` 使 `start`/`stop`/`restart` 脱离 `ensure_awgctl()` 支持断网环境启停，其余重型动作先申请死线槽再拉取控制脚本；`selfheal` 校验普通文件且 `sync_cert_runtime` 拒绝为 0 字节截断证书触发全线服务重启。

## 2026-11-22 — 第五十批十项修复，门户 2.60

- `/auth` 与 `/api/v1/*` 请求体长度边界、裸 IPv6 完整解析与全角数字拦截（`portal.py`）：`/auth` 限制请求体长度 `0..65536` 并校验对象形态，优先直解析裸 IPv4/IPv6 地址避免无端口 IPv6 被 `rsplit(':')` 截断绕过跨节点设备黑名单，同时为 `ip_tracker` 过滤补齐 `math.isfinite`；`POST /api/v1/*` 限制请求体长度 `0..1048576` 防负长度绕过与大包内存耗尽，用户参数解析拒绝全角数字字符串。
- REST 用户删除并发回滚保护、退役用户还原与 API 密码控制字符拦截（`portal.py`）：`POST /api/v1/users/delete` 与 `_h_post_manage_user` 在落盘失败回滚时仅撤回当前用户的待撤销标记与单用户 `usage_meter.totals`/`adjustments`/`retired_users`，保留并发新增的其它待撤销用户与最新累计计量；`users/create` 与 `users/update` 统一拒绝含控制字符的密码并返回 `400`，`users/create` 补齐 `reconcile_meter_usage`/`restore_meter_user` 失败回滚，`users/ip-deny` 过滤补齐 `math.isfinite`。
- 端口跳跃参数校验与单元原子落盘、YAML 字段安全转义及纯 ASCII 端口解析（`install.sh`）：`setup_iptables_port_hopping` 内联校验监听与起止端口位于 `1..65535` 且起点不大于终点，防注入 `ExecStart`，并将 `hy2-iptables.service` 改为同目录 `mktemp` 原子落盘；`generate_server_config` 对 `SERVER_NAME`/`ACME_EMAIL`/`CERT_FILE`/`KEY_FILE` 经 `jq -Rn` 安全转义输出 YAML；`select_subscription_port` 校验端口字符串纯 ASCII 数字。
- 整机停用恢复 `reset-failed` 超时隔离、自更新脚本参数界限与出站纯 ASCII 端口校验（`portal.py`）：`_set_traffic_suspension` 在恢复启动与落盘失败补偿拉起中将 `systemctl reset-failed` 独立隔离，超时不再跳过 `systemctl start`；`portal_update_restart_script` 校验 `port`（`1..65535`）与 `wait_seconds`（`1..600`）并拒绝布尔值；`validate_outbound` 将 SOCKS5 端口正则收紧为 `[0-9]{1,5}` 拦截全角数字。
- 防火墙端口前置校验、无管道策略解析与门户文件身份映射过滤加固（`install.sh`）：`setup_system_firewall` 校验主监听、订阅端口与跳跃区间合法性，为 `ufw status` 补 `2>/dev/null`，并将裸 `iptables`/`ip6tables` 策略解析改为单次 `awk` 提取避免大输出 SIGPIPE；`portal_remote_blob_shas` 与 `portal_ensure_py` 在 `umask 077` 下创建临时文件与目录，并过滤非字符串 `sha` 与含空白/换行的异常 `name`。
- 计量核心退役用户坏累计清理与参数校验及运行时坏二进制路径容错（`usage-meter-core-20261007-v1.py`、`usage-meter-runtime-20261007-v1.py`）：`apply_sample` 拒绝误传字符串/字节串或非可迭代的 `active_users`，并先剔除清理已退役用户的残留脏 `totals` 再校验活跃用户，防止已删用户坏条目卡死全机计量；运行时 `configured_sources()` 捕获 `binary` 路径 `OSError`/`ValueError` 并拦截空字节，`summary()` 为采样时间补齐 `math.isfinite`。
- 混淆隧道控制脚本防火墙端口校验、peer 随机私密备份清理与自删参数安全传递（`awgctl.sh`）：`allow_firewall` 与 `revoke_firewall` 校验端口处于 `1..65535`；`cmd_peer_add` 与 `cmd_peer_del` 改为 `umask 077 && mktemp` 随机备份文件并注册 `RETURN` 清理陷阱杜绝明文私钥备份残留；`cmd_uninstall` 自删通过位置参数 `$1` 安全传递路径。
- 端口与跳跃区间纯 ASCII 校验、`artifacts`/`page_html`/`sync_pin` 非字典容错与 `prepare` 密钥校验（`portal.py`）：`_valid_port` 与 `clean_hop_range` 拒绝全角数字、正负号及非有限浮点；`artifacts`、`page_html` 与 `sync_pin` 入口容忍非字典 `client_meta` 避免 `AttributeError`；`prepare` 复用 `_valid_port` 并拒绝含空白、控制字符或非 ASCII 的 `node_api_key`。
- 前端 BBR、服务器重启、证书与核心管理非 JSON 错误页及坏字段容错（`portal_assets.py`）：`checkCertStatus`、`loadCores`、`btnRebootServer` 与 `.btn-apply-bbr` 兼容反代 502 等非 JSON HTML 响应并输出含 HTTP 状态码的清晰提示；`certShortIssuer` 与 `pin_sha256` 安全转字符串防非字符串字段崩溃；`.btn-apply-bbr`、`installCore` 与 `uninstallCore` 补齐防双击保护。
- 实时网速非有限与负速率过滤、伪装端口坏编码容错及出站替换前失败防误回滚（`portal.py`）：`_h_get_traffic_speed` 过滤 `NaN`/`Inf` 与负速率样本，确保响应始终为严格合法 JSON；`read_masquerade_port` 捕获 `UnicodeDecodeError` 并校验纯 ASCII 数字端口；`apply_egress_config` 仅在已 `os.replace` 替换配置后才触发 `_rollback_outbounds`，替换前写盘失败不再惊扰正在运行的服务，并在替换后刷盘父目录。

## 2026-11-22 — 第四十九批十项修复，门户 2.59

- 协议启停死线续期与 AnyTLS/TUIC 停用核心锁序及停服超时回滚（`portal.py`）：五大协议启停接口（Reality / VMess / VLESS Encryption / AnyTLS / TUIC）在持锁前补齐 `self._extend_deadline(120)` 防触发 30 秒连接死线；AnyTLS 与 TUIC 停用及回滚统一纳入 `core_operation_lock` 与跨进程文件锁 `core_operation_file_lock()`；`systemctl disable --now` 捕获超时与 `OSError` 并经 `_restore_systemd_service_state` 完整回滚。
- 沿用配置校验、页面重建凭据编码与 WARP 锁外探测（`portal.py`）：`_adopt_locked` 拦截布尔/越界端口及含空白、控制字符或非 ASCII 的 `node_api_key`；`regenerate_page` 安全读取 `token`、对订阅凭据做 `quote(..., safe='')` 编码并补充 `math.isfinite(t)` 过滤非有限时间；`restore_egress_into_config` 依据清洗后有效配置决定是否写回；`_h_post_manage_warp` 将 `warp_backend_installed()` 移出 `data_lock` 避免子进程阻塞鉴权。
- 门户与安装脚本双端 WARP 安装加固（`portal.py` 与 `install.sh`）：`atomic_write_mode` 叠加 `umask 077`；`tar_member` 增 `tar -tvzf` 校验拦截符号/硬链接、设备节点与反斜杠；`wgcf`/`wireproxy` 增加版本格式正则校验与随机 `mktemp` 暂存；`install.sh` 校验提取出的 `WG_PRIV`/`WG_PUB`/`WG_EP` 非空并将 `hy2-warp-watchdog.sh` 改为原子落盘。
- 归档安全扫描加固与借 Caddy 签发证书先验后原子替换（`portal.py` 与 `install.sh`）：`hy2_tar_listing_safe` 全面拦截符号/硬链接、设备节点、反斜杠与空归档；`setup_cert_via_existing_caddy` 增加合法域名格式校验，先在同目录候选文件上运行 `caddy validate --config "$cand" --adapter caddyfile` 校验通过再原子 `mv -f` 替换正式 `Caddyfile`，回滚同步改为原子替换。
- Xray 配置事务初始探针与 `reset-failed` 异常隔离及 `O_NOFOLLOW` 私有写盘（`portal.py`）：`apply_xray_config_transaction` 隔离初始 `is-active`/`is-enabled` 探测超时及启用/回滚阶段 `systemctl reset-failed` 超时异常，避免辅助清理失败触发误回滚或打断恢复；`_write_priv` 叠加 `O_NOFOLLOW` 防止临时路径符号链接覆写。
- 会话签验锁保护、Cookie 放大边界防护与重启接口命令探针（`portal.py`）：`sign_session` 在 `data_lock` 内原子读取 `session_epoch()`；`verify_session` 限制 `Cookie` 头总长不超过 `16384` 字节、最多验签前 `16` 个同名 `hy2_session` 候选防 HMAC CPU 放大，并对时间戳补充 `.isascii()` 拒绝全角数字；`_h_post_reboot_server` 先探测 `systemctl`/`reboot`/`/sbin/reboot` 可用性，缺失直接回 `500` 而不谎报 `200`，执行时通过 `exec "$@"` 安全传参。
- Xray 准入快照损坏容错、回滚异常保留与计量/保留端口防护（`portal.py`）：`_apply_xray_access_snapshot_locked` 容忍托管入站 `settings: null` 与非字符串 `binary`（回退 `/usr/local/bin/xray`），回滚写盘包裹独立 `OSError` 捕获避免磁盘满掩盖原始重启异常；`apply_xray_config_with_meter` 兼容非对象计量配置并严格校验回环纯 ASCII 端口 `1..65535`；`managed_reserved_ports` 拦截布尔端口及损坏 `config`/`inbounds` 元素防崩溃。
- 网页用户管理删除回滚并发保护与密码控制字符拦截（`portal.py`）：`_h_post_manage_user` 将回滚快照推迟至实际写锁内拍摄；删除落盘失败回滚时仅移除当前用户的待撤销标记并按单用户恢复 `usage_meter.totals`/`adjustments`，避免覆盖并发新增的其它待撤销用户与最新计量；新建用户拦截含换行/空字节等控制字符的密码并返回 `400`。
- 计量读取器纯 ASCII 端口与计数、方括号地址尾缀及在线时间戳边界加固（`usage-meter-readers-20261007-v1.py`）：`_validate_loopback_xray_addr` 与 `parse_xray` 补充 `.isascii()` 拦截全角数字绕过；`read_xray` 校验 `binary` 非空无空字节并限制标准输出上限 `8 MiB`；`_addr_ip` 校验方括号 IPv6 后尾缀必为空或合法 `:port`；`cmd` 使用 `errors='replace'` 防非 UTF-8 中断采集；Reality 在线 `seen` 时间戳拒绝负数、`NaN`/`Inf`、浮点与全角数字串。
- 前端五大协议开关失败恢复文案、空配置渲染防护与非 JSON 错误页提示（`portal_assets.py`）：Reality / VMess / VLESS Encryption / AnyTLS / TUIC 开关记录切换前文案，网络异常或状态刷新失败时自动还原不再永久卡在「切换中…」；`btnToggleReality` 补齐双击防护，与 `btnResetRealityKeys`、`obTestForm` 统一兼容反代 502 等非 JSON HTML 响应并输出含 HTTP 状态码的清晰错误；`checkVmessStatus` 与 `checkVlessencStatus` 提前判空 `json.config` 消除 `config: null` 引发的渲染异常。

## 2026-11-22 — 第四十八批十项修复，门户 2.58

- 出站探测协议与超时校验、WARP 旧端口回退及出站模式清洗口径统一（`portal.py`）：`detect_outbound_ip` 先于空白裁剪拦截控制字符、去重 `socks5://`/`socks5h://` 前缀并按白名单拦截非 HTTP(S)/SOCKS5 协议方案，拒绝布尔与非有限 `timeout`；`_ob_probe` 探测 WARP 19898 不可达时自动回退探测旧官方 `127.0.0.1:40000`；`routing_state`、`_ob_list`、`_ob_manage`、`_h_get_warp_status` 与 `apply_egress_config` 统一按 `clean_outbounds` 与合法 `rules`/`global` 模式判定，消除坏出站条目导致的模式与覆盖状态漂移。
- 证书运行态自愈损坏容错、缺失显式证书防护与启动恢复 Xray 异常隔离（`portal.py`）：`sync_cert_runtime` 拆分证书读取与 `cert-selfheal.json` 解析，状态文件损坏时降级重建而不阻断证书运行态重载；`record_cert_heal` 拒绝布尔与负 `heal_count`；`selfheal` 在 `config.yaml` 显式指向缺失证书时跳过 `sync_cert_runtime` 避免拿旧自签证书误重载；`recover_xray_service_on_start` 容忍入站 `settings: null` 并隔离 `systemctl` 超时与缺失异常，不打断门户启动。
- 代理删除防火墙误判、布尔端口/非对象配置防护与撤销队列并发合并（`portal.py`）：`_manage_proxy_operation` 删除代理回收防火墙时去除 `exclude_key='proxy_services'`，避免误关仍在运行的其余同端口代理；创建代理跳过历史布尔端口并将非对象 `xray.json` 置空；`apply_access` 落盘失败回滚 `_pending_revocations` 时合并锁外并发新增的待撤销项，杜绝待撤销用户丢失。
- 计量配置安全序列化与 `install_gost` 安全性与原子落盘加固（`install.sh`）：`portal_write_meter_config` 补写 `config.yaml` 后执行 `flush()` + `os.fsync()`，写出 `usage-meter-config.json` 改为经标准输入传密由 `python3` `json.dumps` 序列化并刷盘，修复含引号/反斜杠密钥写出非法 JSON 的问题；`install_gost` 增加 `GOST_LATEST` 版本格式校验、改用随机 `mktemp` 暂存并在替换前探针验证 `-V`，同时将 `gost.service` 改为原子落盘。
- 混淆隧道归档链接与反斜杠拦截、首次半写回滚清理及 `umask 077` 私有创建（`awgctl.sh`）：`download_binaries` 通过 `tar -tvzf` 拦截符号链接、硬链接、设备节点与反斜杠路径，解压后拒绝符号链接组件与 `VERSION`，备份目录与首次半写回滚清理孤儿二进制；`meta_set` 与 `awg_transaction_snapshot` 在 `umask 077` 下创建私有临时文件与快照目录。
- Xray 计量配置损坏段容错、ASCII 回环端口校验与 `O_NOFOLLOW` 落盘（`usage-meter-xray-config-20261007-v1.py`）：`_validate_loopback_address` 校验纯 ASCII 数字端口并拒绝前导零；`add_stats`、`add_iplimit_routing`、`api_rule_first`、`iplimit_routing_ready`、`enable_iplimit_routing` 与 `enable_reality_online` 全面容忍 `settings: null`/`policy: null`/`routing: null` 及非对象条目并返回清晰 `ValueError`；`_write_private_bytes` 叠加 `O_NOFOLLOW` 防临时路径符号链接覆写。
- 证书链修复脚本相对路径解析与面板接入脚本端口/凭据校验（`fix_cert_chain.sh` 与 `panel-join.py`）：`fix_cert_chain.sh` 按 `config.yaml` 所在目录解析相对 `tls.cert` 路径，在 `set_tls_cert`/`restore_config_file` 的 `mv` 失败时清理临时文件并拒绝含引号/反斜杠/换行的路径，回滚后复核服务是否真正拉起；`panel-join.py` 为全部端口校验补充 `.isascii()` 拦截全角数字，拒绝含控制字符的 `api_key` 及带内嵌账号密码的 `--panel` 地址。
- 鉴权限流防全局配额耗尽放大与 API 密钥/基础认证加锁容错（`portal.py`）：`AuthLimiter.limited` 优先校验单来源失败封禁上限，已封禁来源不再消耗 `global_requests` 配额防止拖死全节点合法用户；`verify_api_key` 与 `is_authenticated` 统一在 `data_lock` 内安全读取存储凭据，容忍缺失、非字符串及非 ASCII 脏值而不抛 `KeyError`/`TypeError`。
- Hysteria2 撤销统计接口回环端口、密钥与 `/online` 响应边界加固（`portal.py`）：`kick_hy2_users` 与 `_enforce_node_access_xray_hy2` 统一校验回环统计地址端口范围 `1..65535` 与无控制字符的非空 `secret`；`_enforce_node_access_xray_hy2` 经 `_read_bounded_bytes` 限长读取响应并严格校验 `/online` 为字典且在线计数为非布尔整数，避免 `KeyError`/`AttributeError` 与异常响应放大。
- 前端升级按钮超时恢复、安装按钮文案防覆写与代理样式类白名单（`portal_assets.py`）：`doUpgrade` 在面板重启等待超时后恢复按钮可点并切换为重试；`btnInstallWarp` 与 `btnInstallGost` 等待状态刷新且仅在未成功时恢复旧文案，避免 `finally` 覆写刷新后的状态文案；`loadProxyServices` 对 `proxy-type` 类名采用白名单过滤。

## 2026-11-22 — 第四十七批十项修复，门户 2.57

- 端口占用排除键与布尔端口防护及 BBR 状态缺失工具容错（`portal.py` 的 `protocol_port_in_use`、`firewall_port` 与 `_h_get_bbr_status`）：`protocol_port_in_use` 遵循 `exclude_key='proxy_services'` / `'anytls_config'` / `'tuic_config'` 避免自排冲突，拦截 `xray_config.inbounds` 非列表损坏，并与 `firewall_port` 统一拒绝布尔型 `port`（防 `int(True)` 误认端口 1）；`_h_get_bbr_status` 容忍 `99-bbr.conf` 非 UTF-8 损坏编码及精简系统缺失 `modinfo` 导致的 `FileNotFoundError`。
- Xray 一键安装停用护栏与门户初始化校验（`portal.py` 的 `_h_post_install_xray` 与 `prepare`）：`_h_post_install_xray` 在申领重型槽前拦截整机流量超额停用状态返回 409，并在 `data_lock` 内读取 `reality_config.port`；`prepare` 校验 `client_meta.json` 顶层必为 JSON 对象并拦截布尔与越界门户端口。
- Reality 启停状态持久化与保存失败回滚（`portal.py` 的 `_generate_and_apply_reality` 与 `_h_post_manage_reality`）：启用写入 `'enabled': True`，停用分支与 VMess / VLESS Encryption 对齐持久化 `data['reality_config']['enabled'] = False`，修复停用 Reality 后旧端口仍被 `protocol_port_in_use` 永久占用的缺陷，并在 `save_data()` 失败时完整回滚 Xray 配置与内存状态。
- AmneziaWG 启停死线续期与 BBR 应用落盘刷盘（`portal.py` 的 `_h_post_manage_amneziawg` 与 `_set_bbr_locked`）：AWG `start`/`stop`/`restart` 在等待 `awg_operation_lock` 前补齐 `self._extend_deadline(120)` 防撞 30 秒连接死线，且 `systemctl reset-failed` 隔离超时异常不阻断主操作；`_set_bbr_locked` 容忍 `modprobe` 缺失不阻断内核已内建 `tcp_bbr`，`_write_bbr_file` 自动建父目录并在替换前执行 `flush()` + `os.fsync()`。
- 流量计量运行时 UTC 时区修正、新建用户在线占位与坏源配置校验（`usage-meter-runtime-20261007-v1.py`）：`_source_fresh` 与 `_recent_gaps` 解析不带时区的 naive ISO 时间戳时默认按 UTC 处理，消除非 UTC 时区主机 8 小时偏移误判；`summary()` 对未出现在上轮 `live_snapshot` 中的新建用户返回完整标准不可用结构而非缺字段空字典 `{}`；`_read()` 拦截非字典源配置统一抛出 `ValueError`。
- REST 接口用户更新布尔/溢出校验、续费布尔存量防护与停用死线续期（`portal.py`）：`POST /api/v1/users/update` 拦截 `expires_at`/`ip_limit` 传入 JSON 布尔、浮点或非纯数字串并捕获 `OverflowError`；`users/renew` 拦截存量用户损坏的布尔 `expires_at`/`limit_bytes`；`node/suspend` 补齐 `self._extend_deadline(120)` 覆盖多单元启停耗时。
- 节点能力接口子进程去重与门户路由令牌加锁读取（`portal.py`）：`GET /api/v1/capabilities` 单次调用 `_singbox_version()` 与 `_bbr_now()` 消除重复子进程开销，并在端口非法时省略 `port` 键避免输出 `port: null`；`do_GET` 与 `do_POST` 统一在 `data_lock` 内读取门户令牌并在缺失或损坏时回 503。
- 专属分享路由防爆破、二维码降级图与端口清洗（`portal.py` 的 `u/<uid>`）：未鉴权密钥错误记入 `record_failure()` 限流桶并校验 `expected_k.isascii()`；`u/<uid>/qr.svg` 在 `qrencode` 缺失或输出异常时回退可读提示图 `QR_UNAVAILABLE_SVG`；渲染分享页复用锁内已读 `_portal_tok` 并经 `_valid_port` 清洗 `listen_port`。
- 主安装脚本重配置快照权限加固与订阅端口避让补全（`install.sh`）：`backup_state_before_reconfigure` 在 `umask 077` 下创建副本并收紧 `chmod 600`，旧快照淘汰改用内存数组彻底移除 `.snapshot-list-$$` 磁盘临时文件；`select_subscription_port` 将 `tuic_config` 与 `proxy_services` 全部端口纳入 `RESERVED` 避让集合。
- 重装脚本明文密码防泄漏与登录脚本判空（`reinstall-debian13.sh`、`alpine2debian.sh` 与 `portal_assets.py`）：`reinstall-debian13.sh` 自动生成随机 root 密码仅输出到终端不再经 `warn()` 写入持久化日志；`alpine2debian.sh` 写明文 `_rootpw` 前注册 `EXIT INT TERM` 清理陷阱防止中断残留；`LOGIN_SCRIPT` 的 `toggleSecret` 增加缺失元素判空。

## 2026-11-22 — 第四十六批十项修复，门户 2.56

- 核心升级候选刷盘、回滚异常隔离与核心锁描述符防泄漏（`portal.py` 的 `_upgrade_core_binary_locked` 与 `acquire_core_operation_lock`）：候选核心落盘后执行 `flush()` 与 `os.fsync()` 刷盘再替换；回滚阶段的 `tempfile.mkstemp` 与文件写入移入独立 `try` 块，避免磁盘写满掩盖原升级失败并跳过 `_restart_hy2()` 恢复；`acquire_core_operation_lock` 遇非 `BlockingIOError` 异常同样关闭 `lock_fd` 消除文件描述符泄漏。
- AnyTLS 配置应用回滚异常隔离（`portal.py` 的 `apply_anytls_config`）：将启动失败回滚阶段的旧配置删除（`unlink`）与恢复（`_restore_config_atomically`）包裹在独立异常捕获中，确保磁盘异常不掩盖原始启动失败且继续尝试重启恢复旧服务。
- sing-box 与 Xray 核心安装版本号校验、归档成员链接拦截与落盘刷盘（`portal.py` 的 `install_singbox` 与 `install_xray_binary`）：`install_singbox` 前置校验远端 `tag_name` 符合安全版本格式且不含 `..`，解压前遍历全部 tar 成员拦截路径穿越、反斜杠、空字节及符号/硬链接；两处核心二进制写入暂存文件后均执行 `flush()` 与 `os.fsync()` 刷盘再校验替换。
- 网页端 GOST 安装版本号校验、归档链接拦截、单元原子落盘与回滚完整度加固（`portal.py` 的 `_h_post_install_gost`）：远端 `tag_name` 经安全正则校验不合法即回退固定安全版；解压前全量拦截符号/硬链接与非法路径成员；暂存二进制与回滚文件写入均执行 `os.fsync()` 刷盘；`gost.service` 改用 `_atomic_write_text` 原子落盘；`restore_gost_assets` 单资产失败不早退，尽力恢复其余资产、内存数据与服务状态后再抛出异常。
- 引擎拉取同目录原子刷盘落盘、证书自愈状态容错与 Xray 单元编码自愈（`portal.py` 的 `ensure_awgctl`、`cert_status` 与 `write_xray_unit`）：`ensure_awgctl` 改在目标同目录创建临时文件并用 `os.fdopen` 写入、`os.fsync()` 刷盘、`os.replace` 原子替换且失败必清理临时文件（消除 `/tmp` 跨分区非原子覆写与残留）；`cert_status` 对 `healed_at`/`heal_count` 逐项校验并拒绝布尔值避免丢失 `last_pin`；`write_xray_unit` 捕获坏编码 `UnicodeDecodeError` 自动触发自愈覆写。
- 混淆隧道控制脚本渲染清理、MTU 下限钳位与原子落盘（`awgctl.sh`）：`render_server_config` 与 `render_client_config` 对损坏 `S4` 实施 `MTU >= 1280` 下限钳位；`render_server_config` 在 `umask 077` 下创建临时文件且渲染/落盘失败即刻删除含明文私钥的临时文件；`write_service` 与 `peers_init` 改为同目录 `mktemp` 原子替换；`peer_apply_live_add` 为预共享密钥临时文件增加 `umask 077` 与 `RETURN` 清理陷阱。
- 主安装脚本核心下载版本号校验与证书私钥原子落盘（`install.sh`）：`install_binary` 前置校验 `LATEST_TAG` 安全格式并用同目录随机 `mktemp` 替代固定 `${HY2_BIN}.new`；`setup_cert_via_dns_api` 在 `umask 077` 子壳内安装证书消除私钥 `0644` 暴露窗口；`generate_self_signed_cert` 改用 `umask 077` 同目录临时文件生成密钥与证书并双步校验后原子替换；`setup_acme_certificate` 修正未定义变量 `$acct` 为 `${HOME}/.acme.sh/acme.sh`。
- 归档成员反斜杠/空字节拦截、服务器死线看门狗锁外关闭与启动校验类型安全（`portal.py`）：`safe_tar_members` 与 `safe_zip_members` 拦截非字符串、反斜杠与 `\x00`；`ThreadingHTTPServer.claim_heavy` 二次加锁判重归还多余信号量防重型槽泄漏；`watch_deadlines` 改为锁内摘出超时连接、锁外执行 `shutdown` 并兜底异常防后台线程死亡；`serve()` 启动一致性检查改用 `config_section(data, k)` 容忍非字典配置。
- 前端纯 IPv6 代理链接修复、核心卸载按钮恢复与 BBR 空字段容错（`portal_assets.py`）：`loadProxyServices` 对纯 IPv6 主机补全方括号 `[host]` 并校验 `json.services` 为数组，修复纯 IPv6 节点列表展示与一键复制链接无法解析的缺陷；`uninstallCore` 在 `finally` 恢复按钮状态与原文字防永久灰显锁死；`checkBbrStatus` 对缺失的 `configured`/`current` 转字符串再调用 `.toUpperCase()` 避免空值报错覆盖整张卡片。
- 流量计量读取器回环地址与日志时间戳严格校验（`usage-meter-readers-20261007-v1.py`）：`read_hysteria`、`read_hysteria_online` 与 `read_live_connections` 统一经 `_validate_loopback_http_base` 拦截查询串、片段、userinfo、非法端口及含换行/空字节的 `secret`；`read_xray` 与在线统计经 `_validate_loopback_xray_addr` 严格校验 `127.0.0.1:1..65535` 防止参数注入；`parse_events` 在 `__MONOTONIC_TIMESTAMP` 为 `None` 时正确回退 `__REALTIME_TIMESTAMP` 并拦截布尔时间戳；`read_live_connections` 校验 `raw_ips` 仅含字符串。

## 2026-11-22 — 第四十五批十项修复，门户 2.55

- AnyTLS 与 TUIC 启用路径加锁与回滚键清理（`portal.py` 的 `_apply_anytls_enable` 与 `_apply_tuic_enable`）：将 `_apply_anytls_enable` 对 `data['anytls_config']` 的深拷贝移入 `data_lock`（数据锁）内部消除并发迭代隐患；`_apply_tuic_enable` 启用失败回滚时，若原无 `tuic_config` 则执行 `data.pop('tuic_config', None)` 而非残留空字典。
- 核心安装与卸载处理器参数前置校验与回滚隔离（`portal.py` 的 `_h_post_install_core` 与 `_h_post_uninstall_core`）：前置校验 `0 <= Content-Length <= 65536` 与合法核心名后再申领 `heavy=True` 重型槽，防止非法请求空占重型槽；卸载停服失败回滚循环逐单元隔离超时与子进程异常，避免首个单元恢复超时中断其余单元恢复，并统一兜底 500 错误格式。
- 流量计量核心非对象状态与非法采样时间拦截（`usage-meter-core-20261007-v1.py`）：`apply_sample`、`total_bytes` 与 `adjusted_bytes` 统一拦截非字典 `state` 抛出 `ValueError`；`apply_sample` 前置校验 `sampled_at` 为非空字符串或非布尔有限数字，拒绝 `None`、布尔值、空串及非有限数且不污染原状态。
- 全门户剩余五处表单长度校验清零与鉴权布尔时间戳过滤（`portal.py`）：`_h_post_manage_proxy`、`_h_post_install_amneziawg`、`_h_post_manage_amneziawg`、`_set_bbr_locked` 与 `_h_post_manage_user` 补齐 `0 <= Content-Length <= 65536` 拦截；`/auth` 两处 `ip_tracker` 过滤补齐 `not isinstance(t, bool)` 排除损坏布尔时间戳。
- 网页端安装 AmneziaWG 停用护栏与动态端口冲突校验（`portal.py` 的 `_h_post_install_amneziawg`）：整机流量超额停用期间返回 409 拒绝绕过停用启动服务；用户指定端口时额外读取 `client_meta.json`，提前拦截与 Hysteria2 主监听端口或自定义端口跳跃区间冲突的端口。
- 借 Nginx 签发证书原子落盘与核心操作锁/回滚备份加固（`install.sh`）：`setup_cert_via_nginx` 改为同目录 `mktemp` 原子写入 Nginx 验证站点配置，并将私钥安装与归属标记纳入 `umask 077`；`uninstall_all` 持锁后补充 `RETURN` 释放陷阱防中途退出漏锁；`flow_update_core` 在 `umask 077` 下创建核心回滚副本。
- 入站代理安装脚本原子落盘与 HTTPS 私钥权限保护（`install.sh` 的 `install_gost`）：自签 HTTPS 代理证书与私钥生成纳入 `umask 077` 并显式 `chmod 600`（消除此前 0644 暴露私钥窗口）；初始配置 `gost.yml` 与启动自检脚本 `hy2-gost-selfcheck` 改为同目录 `mktemp` 原子替换；归属标记在 `umask 077` 下创建。
- 四协议状态接口补齐死线续期（`portal.py` 的 `_h_get_vmess_status`、`_h_get_anytls_status`、`_h_get_tuic_status` 与 `_h_get_vlessenc_status`）：四个调用 `qrencode` 子进程的状态查询接口均补齐 `self._extend_deadline(30)`，与 Reality 状态接口对齐，避免低配机多并发下撞上默认 30 秒连接死线断连。
- 入站代理证书路径解析容错与 Reality 设备上限线程布尔时间戳过滤（`portal.py` 的 `gost_tls_paths` 与 `reality_iplimit_worker`）：`gost_tls_paths` 捕获 `shlex.split` 的未闭合引号 `ValueError` 并校验备用自签证书/私钥非空字节；`reality_iplimit_worker` 过滤 `ip_tracker` 排除布尔时间戳并复用单次时钟扫描黑名单。
- Xray 配置事务回滚三步独立隔离（`portal.py` 的 `apply_xray_config_transaction`）：将配置恢复、开机自启恢复与服务启停恢复拆分为三段独立异常处理，确保写盘失败不掩盖原始启动错误，且 `systemctl enable/disable` 超时不跳过后续服务恢复。

## 2026-11-22 — 第四十四批十项修复，门户 2.54

- 在线更新处理器四重加固（`portal.py` 的 `_h_post_do_upgrade_impl`）：校验 `Content-Length` 处于 `0..65536` 拦截负值或超大正文防止读取阻塞；`reality-online` 分支前置 `self._extend_deadline(60)` 并校验 `usage-meter-config.json` 顶层与 `reality` 字段（`binary`/`address`）有效后再执行；`awg` 分支检查 `ensure_awgctl(force=True)` 返回值，刷新失败立即报错中止；门户更新生成重启脚本时加锁读取门户端口。
- 七处协议与出站表单长度校验与 WARP 锁窗口消除（`portal.py`）：`manage-warp`、`manage-reality`、`manage-vmess`、`manage-anytls`、`manage-tuic`、`manage-vlessenc` 与 `_ob_manage` 全部校验 `0 <= Content-Length <= 65536`，杜绝负长度静默回落成 `action='toggle'` 意外翻转协议开关；`_h_post_manage_warp` 将未装 WARP 判定并入首次锁内写入条件，消除先写脏规则再二次加锁回滚的竞态窗口。
- 网页端安装 WARP 原子落盘、私钥保护与并发互斥（`portal.py` 的 `_h_post_install_warp`）：新增模块级 `_warp_install_lock` 串行保护安装避免并发覆写；内嵌脚本中 `wgcf-account.toml` 与 `wgcf.conf` 在 `umask 077` 下生成并设 `chmod 600`、改用私有临时日志取代固定 `/tmp/wgcf-*.log`；`wireproxy.service` 与看门狗脚本及单元全部改为同目录 `mktemp` 原子落盘；`save_data()` 失败时完整回滚内存 `warp_enabled` 与 `warp_rules`。
- 门户刷新与沿用流程非对象容错与损坏字段自愈（`portal.py` 的 `_refresh_portal_state` 与 `_adopt_locked`）：显式拦截非 JSON 对象的 `client_meta.json` 与 `portal.json` 并抛出清晰 `ValueError`；`_refresh_portal_state` 对空串或非字符串 `api_key`、非字典 `users` 与非列表 `proxy_services` 执行自愈修复。
- 版本检查缓存与升级线程并发加锁（`portal.py`）：新增模块级 `_ver_cache_lock` 保护 `_remote_root_shas`、`_h_get_check_version` 与 `upgrade_worker` 对 `_ver_cache`、`_core_ver_cache` 的原子读写与失效重置，同时保持网络请求在锁外执行不阻塞。
- 跨节点设备黑名单损坏追踪容错与过期清理（`portal.py` 的 `users/ip-deny`）：校验 `ip_tracker` 条目必为字典且时间戳为合法非布尔数字（过滤时钟回拨），防止损坏条目引发 500；`global_ip_deny` 超过 4096 条时自动回收全部已过期条目防内存无限增长。
- Xray 计量配置助手校验前置、超时重试与回滚隔离（`usage-meter-xray-config-20261007-v1.py`）：`add_stats`、`enable_iplimit_routing` 与 `enable_reality_online` 统一校验配置为对象且回环地址端口合法（`127.0.0.1:1..65535`）；`enable_reality_online` 重启后 gRPC 探活循环兼容 `TimeoutExpired` 重试；回滚写回原配置隔离 `OSError` 不掩盖原始异常。
- 面板接入脚本参数安全校验（`panel-join.py`）：校验 `--panel` 禁止空白与控制字符且显式端口处于 `1..65535`，拦截无效端口输出坏命令；`--admin-token` 拒绝换行与控制字符防止请求头注入；对 `portal.json` 异常 `port` 字段做安全类型校验。
- 安装脚本本地 WARP 部署私钥保护与原子落盘（`install.sh` 的 `install_warp_local_proxy`）：`wgcf` 账号与配置纳入 `umask 077` 并执行 `chmod 600` 保护私钥，日志改用私有 `mktemp` 并在退出前清理；归属标记在 `umask 077` 下创建；`wireproxy.service`、`hy2-warp-watchdog.service` 与 `hy2-warp-watchdog.timer` 改用同目录临时文件原子替换，二进制替换失败立即清理 `.new` 残片。
- 门户前端后台轮询节能、防连点与异常提示补齐（`portal_assets.py`）：网速 2 秒轮询补充 `!document.hidden && !portalSessionExpired` 护栏，切后台或会话过期立即停止；WARP 重置规则按钮增加请求中禁用防连点；AmneziaWG 安装、新增客户端、切协议线与升级四处操作全部补齐网络异常捕获弹窗提示，消除未处理 Promise 拒绝。

## 2026-11-22 — 第四十三批十项修复，门户 2.53

- 节点启动时间解析消除夏令时偏移（`portal.py` 的 `_hy2_config_loaded`）：解析 systemd 服务启动时间中的 `UTC`/`GMT` 时间戳时，改为纯整数格里高利历转纪元秒公式，彻底消除欧美夏令时下因 `time.mktime` 与 `time.timezone` 差 3600 秒导致的配置重载误判。
- 流量超额停用补偿恢复加固（`portal.py` 的 `_set_traffic_suspension`）：保存失败补偿恢复服务时统一捕获 `Exception`（覆盖子进程超时避免中止后续服务恢复），拉起服务前先执行 `systemctl reset-failed` 清除失败计数；恢复失败补偿停服时跳过已退役（`_retired`）协议服务。
- 网页端用户管理落盘回滚与安全响应头修复（`portal.py` 的 `_h_post_manage_user`）：`save_data()` 抛出磁盘异常时完整回滚内存中的 `users`、`_pending_revocations`、`usage_meter`、`ip_tracker`、`speed_tracker` 与 `global_ip_deny`，彻底消除磁盘满创建用户残留幽灵账号；回滚保存隔离异常；成功 302 跳转补齐 `Connection: close`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。
- 登录接口损坏哈希容错与安全响应头补齐（`portal.py` 的 `_h_post_login`）：拒绝负的 `Content-Length` 请求头；在 `data_lock`（数据锁）内读取 `token` 与 `auth_hash` 并校验 `auth_hash` 为纯 ASCII 字符串后再调用 `hmac.compare_digest`，避免损坏配置触发 `TypeError`；成功 302 跳转补齐断连与全套安全响应头。
- 删除最后一个自定义出站同步清理全局模式（`portal.py` 的 `_ob_manage`）：在同一次 `data_lock` 内删除最后一个自定义出站时，将残留的 `outbound_mode == 'global'` 一并重置为 `'rules'` 并随本次 `save_data()` 原子持久化，避免界面与实际出站模式脱节。
- 全门户用户表损坏容错清零与登出接口加固（`portal.py`）：清零全文件剩余 11 处裸用 `data.get('users', {})`，统一改为 `user_table(data)` 防御非对象损坏结构（写入前确保为字典）；登出处理改为在 `data_lock` 内读取 `token` 并补齐安全响应头。
- 流量计量运行时非对象配置与损坏时间戳容错（`usage-meter-runtime-20261007-v1.py`）：`PortalMeter.__init__` 与 `from_file` 对非字典配置立即抛出 `ValueError('invalid usage meter config')` 避免延迟崩溃；`summary()` 校验 `live_sampled_at` 与 `online_sampled_at` 为非布尔数字，防止损坏缓存触发 `TypeError`。
- 门户服务、证书自愈单元与旧出站迁移原子落盘（`install.sh` 的 `setup_portal`、`setup_cert_selfheal` 与 `warp_migrate_legacy_outbound`）：`hysteria-portal.service` 及 `hy2-cert-selfheal.{service,timer,path}` 改为同目录 `mktemp` 加 `chmod 644` 与 `mv -f` 原子替换；`warp_migrate_legacy_outbound` 移除非原子 `sed -i`，改为 `umask 077` 下同目录临时文件配合 `awk` 字面量替换、`chmod 600` 与 `mv -f` 原子落盘。
- 自定义出站校验支持 IPv6 代理并拦截控制字符与非法端口（`portal.py` 的 `validate_outbound`）：`socks5` 出站地址支持 `[IPv6]:port` 并经 `ipaddress.ip_address` 校验合法性；拦截 `socks5` 与 `http` 代理配置中的换行及控制字符；`http` 代理经 `urlsplit` 严格校验主机名非空与端口位于 `1..65535`。
- WARP 探测缓存并发加锁与多处接口细节加固（`portal.py`）：新增 `_warp_probe_lock` 保护 `_h_get_warp_status` 原子读写缓存，消除并发撕裂；`user-config` 接口调 `qrencode` 前补充 `self._extend_deadline(30)` 续期并校验节点元信息非空（缺失返回 503 JSON）；`awg-conf` 下载响应补齐 `X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`；未认证登录页改为在 `data_lock` 内读取门户令牌。

## 2026-11-22 — 第四十二批十项修复，门户 2.52

- 节点能力接口门户版本截断修复（`portal.py` 的 `/api/v1/capabilities`）：此前按前 80 行扫描 `PORTAL_VERSION`，但常量定义已位于第 215 行，导致运维面板读取的 `portal_version` 恒为空串；改为流式逐行扫描命中即停并回落模块常量，同时省去每次请求将整份门户源码读入内存的开销。
- Reality 停用订阅清理与配置结构校验（`portal.py` 的 `_h_post_manage_reality`）：停用 Reality 后同步调用 `regenerate_page()` 刷新连接页与下载订阅缓存，消除停用后订阅仍残留旧节点的缺陷；增加对非对象 `xray.json`（如数组）的拦截并给出清晰中文 500 提示。
- 混淆隧道升 3.x 参数全量校验与列表输出加固（`awgctl.sh` 的 `cmd_install`、`cmd_update`、`cmd_peer_list` 与配置渲染）：升级或安装 AWG 3.x 时逐项检查 `S1`~`S4` 全部为纯数字且不小于 12（修复此前只检 `S4` 遗漏 `S1`~`S3` 的协议违规缺陷）；`cmd_peer_list` 改用环境变量 `ENVIRON["AWG_TR"]` 传递多行流量表消除 `mawk` 遇换行报错；渲染服务端与客户端配置计算 MTU 前校验 `S4` 为纯数字并按十进制解析。
- 会话验签多同名 Cookie 兼容与 GitHub 令牌缓存失效修复（`portal.py` 的 `verify_session` 与 `github_token`）：`verify_session` 收集全部同名 `hy2_session` 候选逐个验签并在数据锁内校验字符串类型，避免排在后面的旧路径失效 Cookie 覆盖有效会话或损坏 `token` 触发 `TypeError`；`github_token` 将文件权限位、`ctime`、索引节点与体积纳入缓存键并加锁，修复 `chmod` 放宽权限后缓存不失效仍沿用不安全令牌的问题。
- 页面重建与用户分享路由损坏数据容错（`portal.py` 的 `regenerate_page`、`/u/<uid>` 与 `/user-config`）：`regenerate_page` 过滤非数字或时钟回拨产生的异常 `ip_tracker` 时间戳，避免渲染时抛出 `TypeError` 白屏，并改在数据锁内读取门户令牌；`/u/<uid>` 与 `/user-config` 统一经 `user_table(data)` 访问用户表，且 `/u/<uid>` 校验清洗后的非空字符串节点身份防止非字符串绕过退回 `localhost`。
- 多协议停用路径配置校验与回滚容错加固（`portal.py` 的 `_h_post_manage_vmess`、`_h_post_manage_vlessenc`、`_h_post_manage_anytls` 与 `_h_post_manage_tuic`）：VMess 与 VLESS-Enc 停用增加 `xray.json` 非法与非对象校验，且 `save_data()` 失败回滚时若原无配置则清除脏键；AnyTLS 与 TUIC 停用回滚时隔离配置文件恢复异常，确保必定继续恢复原服务状态（AnyTLS 同步补齐原无配置时的清理）。
- 安装脚本主配置、元数据与系统服务单元原子落盘（`install.sh` 的 `generate_server_config` 与 `setup_systemd`）：`config.yaml`（连同末尾 `obfs:` 段）与 `client_meta.json` 改在 `umask 077` 下写入同目录临时文件、设 `0600` 后原子替换，消除写盘中断截断现役配置与私钥权限窗口；`99-hysteria2.conf`、`hysteria-server.service` 与日志级别 drop-in 同步改为同目录临时文件原子替换。
- 门户整包回滚异常隔离、常规令牌校验与证书链脚本私有备份（`install.sh` 与 `fix_cert_chain.sh`）：`portal_ensure_py` 发布事务失败回滚时逐个隔离文件 `OSError` 并使用 `unlink(missing_ok=True)`，避免单次恢复失败打断其余文件回滚；`install.sh` 的 `curl()` 包装器读取令牌前增加 `-f` 常规文件校验；`fix_cert_chain.sh` 备份配置增加进程号防同秒撞名并在 `umask 077` 下创建、失败即清理残片。
- 防火墙兜底补齐 IPv6 与末尾拦截规则识别（`install.sh` 的 `setup_system_firewall`）：裸 `iptables` 兜底块同步支持 `ip6tables` 避免双栈主机 IPv6 端口漏放行，并同时识别 `policy DROP/REJECT` 及云镜像常见的 `policy ACCEPT` 加末尾 `DROP`/`REJECT` 拦截规则；移除 `ufw` 与 `firewalld` 分支中重复放行订阅端口的冗余调用。
- Reality 状态页子进程按需调用与混淆隧道管理参数前置校验（`portal.py` 的 `_h_get_reality_status` 与 `_h_post_manage_amneziawg`）：Reality 未启用时跳过无意义的 `qrencode` 子进程调用；将 `peer_del` 客户端名与 `set_line` 协议线校验前置到安装检查与重型槽申领之前；`update` 分支检查 `ensure_awgctl(force=True)` 返回值，刷新失败立即报错中止。

## 2026-11-22 — 第四十一批十项修复，门户 2.51

- 辅助协议服务单元原子落盘与回滚隔离（`portal.py` 的 AnyTLS / TUIC 启用路径）：写入服务单元文件改用 `_restore_systemd_unit_file` 同目录临时文件原子替换；启用失败回滚时逐项隔离配置恢复、单元恢复与 `systemctl daemon-reload` 异常，防止重载超时或非零退出跳过原有服务状态恢复。
- 门户在线自更新与代理服务单元原子写入（`portal.py` 的 `do-upgrade`、`write_xray_unit` 与 `ensure_gost_unit`）：门户自更新的备份与失败回滚改用同目录临时文件落盘、刷盘并原子替换，新建文件清理逐个隔离文件系统异常；Xray 与 GOST 系统服务单元写入统一改为原子替换，消除半写入残片窗口。
- 订阅产物畸形配置容错与单节点分流去冗余（`portal.py` 的 `artifacts`）：校验 `vmess`、`vlessenc`、`anytls`、`tuic` 子段必为对象且核心字符串字段合法，防止手工损坏配置引发全站订阅 500；`sing-box` 订阅仅在存在真实 `sing-box` 可用备用节点（`sing_alternates`）时才生成 `urltest` 自动测速组，修复仅启用 Hy2 加 VLESS-Enc 时生成单节点空转测速组的问题。
- 网页端用户管理锁粒度与页面一致性修复（`portal.py` 的 `_h_post_manage_user`）：移除持有 `data_lock` 期间调用 `save_data()` 的阻塞路径；调整为先落盘再同步 Reality 客户端，消除成功路径重复两次重建订阅页；修复创建用户同步失败回滚后 `data['page']` 残留幽灵用户的问题，删除同步失败回滚时同样重建页面保持一致。
- 集群接口落盘锁释放与损坏用量限额容错（`portal.py` 的 `apply_access`、`users/set_status`、`users/create` 与 `users/renew`）：`apply_access` 失败持久化待撤销队列时移出 `data_lock` 并捕获落盘异常防阻塞鉴权与抛穿；`users/set_status` 补齐落盘持久性不确定时的跳过护栏防穿透 `AtomicWriteDurabilityError`；创建与续期接口安全容忍已有用量或限额为空值及损坏值。
- 门户前端安全属性、数值格式化与异常恢复修复（`portal_assets.py`）：所有新标签页链接与窗口补齐 `rel="noopener noreferrer"` / `noopener,noreferrer` 与 `opener = null` 防反控；速率格式化函数 `fmtUnits` 对非有限数与负数归零，避免界面显示 `NaN B/s`；出站规则域名去重改用 `Set` 消除对象原型属性污染；重启等待轮询 `waitPortalBack` 与混淆隧道删除接口补齐异步异常捕获恢复按钮状态。
- 安装脚本入站代理二进制原子回滚与残留清理（`install.sh` 的 `install_gost`）：新增私有掩码备份辅助函数 `_backup_gost_asset`（中途失败立即清理临时备份）与同目录临时文件原子回滚函数 `_restore_gost_asset`，免疫回滚覆写运行中 `gost` 二进制触发 `ETXTBSY`（文本文件忙）；替换失败时立即删除 `gost.new` 暂存文件。
- 证书域名接口退出码兼容与混淆隧道控制脚本原子部署（`install.sh` 的 `setup_cert_via_dns_api` 与 `awg_ensure_ctl`）：准确捕获 `acme.sh` 真实退出码并将退出码 `2`（有效证书未到期跳过）按成功处理；配置 `HY2_CF_KEY` 但缺少 `HY2_CF_EMAIL` 时返回非零并明确报错；部署 `awgctl.sh` 改用同目录临时文件原子替换目标脚本。
- 流量计量读取器结构校验与句柄释放加固（`usage-meter-readers-20261007-v1.py`）：`parse_xray` 对非对象根节点、行项或名称统一抛出 `ValueError`；`parse_events` 校验每行必为对象且时间戳合法，并以容错 `utf-8` 解码日志防止非 UTF-8 字节崩溃；`read_live_connections` 在 404 回退分支于 `finally` 中关闭 `HTTPError` 句柄，显式按 `utf-8` 读取配置并校验嵌套结构。
- 入站代理管理控制字符校验、回滚容错与端口快照加锁（`portal.py` 的 `_manage_proxy_operation` 与 `write_gost_config`）：拒绝代理账号或密码中包含换行及控制字符（返回 400）；`reload_gost` 失败与防火墙放行失败回滚均独立隔离 `save_data()` 和二次 `reload_gost()` 异常，确保落盘失败也能还原运行中的 `gost.yml`；`write_gost_config` 在 `data_lock` 内更新 `gost_written_ports`，删除回收防火墙前持锁拍取数据快照。

## 2026-11-22 — 第四十批十项修复，门户 2.50

- 混淆隧道控制脚本（`awgctl.sh`）三项稳定性与权限修复：`cmd_uninstall` 卸载前检查服务单元是否存在，跳过从未安装过的服务单元避免半装残留卡死卸载；`cmd_install` 与 `cmd_update` 在比较 `S4 < 12` 前先校验纯数字格式，防止畸形参数触发算术表达式报错；`cmd_peer_add` 与 `cmd_peer_del` 生成空备份占位文件时纳入 `umask 077` 私有掩码。
- 安装脚本归档查找与元数据自愈加固（`install.sh`）：`hy2_tar_find_member` 改为先捕获 `tar -tzf -` 成员清单并严格校验退出码与目标成员唯一性，拒绝截断压缩包及重复同名成员；`sync_cert_meta` 与内嵌 `do_upgrade.sh` 重写 `client_meta.json` 统一改为 `umask 077` 加同目录 `mktemp` 及 `chmod 600` 原子替换，消除可预测临时文件名与权限暴露窗口。
- 安装脚本核心操作锁与升级锁释放修复（`install.sh`）：新增 `release_installer_core_lock` 并在 `acquire_installer_core_lock` 中记录锁描述符 `_INSTALLER_CORE_LOCK_FD`、拿锁失败立即关闭描述符；`flow_update_core` 在所有退出与错误路径自包含关闭 `update_lock_fd`；`flow_install`、`flow_reconfigure`、`uninstall_all` 及直通安装分支在退出或完成核心变更后主动释放 `.core-operation.lock`，消除描述符泄漏与持续占锁阻塞门户问题。
- 入站代理面板安装与回滚加固（`portal.py` 的 `_h_post_install_gost` 与 `write_gost_selfcheck`）：安装暂存二进制改用随机后缀 `gost.new.<随机串>` 并在 `finally` 中保证未替换即清理；`write_gost_selfcheck` 改用同目录私有临时文件加 `os.replace` 原子落地；`restore_gost_assets` 改用同目录私有临时文件原子替换避免覆写运行中二进制触发 `ETXTBSY`（文本文件忙）及敏感配置权限窗口，并逐条隔离 `systemctl` 超时异常防回滚中途断裂。
- 救援环境重装脚本前置护栏与清理加固（`alpine2debian.sh`）：在清空磁盘前校验 `SWAP_MB`、`DEBIAN_SUITE`、`HOSTNAME`、`TIMEZONE`、`MIRROR` 与 `SECURITY_MIRROR`，拦截非法数值、路径穿越与命令注入字符；`chroot` 内部校验根分区 `ROOT_UUID` 非空并补齐 `PermitRootLogin yes` / `PasswordAuthentication yes` 追加兜底；无论 `chroot` 成功或失败均立即清除临时脚本与明文密码文件 `/tmp/_rootpw`。
- 流媒体解锁并发超时上限与证书自愈状态容错（`portal.py` 的 `run_unlock_checks`、`_unlock_fetch`、`_unlock_read` 与 `cert_status`）：`run_unlock_checks` 改为共享单轮 30 秒总截止时间，修复六线程串行等待最坏阻塞 180 秒拖死接口死线；`_unlock_fetch` 在捕获 `HTTPError` 后 `finally` 关闭连接句柄防止描述符泄漏；`_unlock_read` 兼容 `IncompleteRead.partial` 为空值；`cert_status` 校验自愈状态文件顶层为对象再读取字段。
- 拥塞控制状态解析与登录限流器内存边界修复（`portal.py` 的 `_h_get_bbr_status`、`login_rate_limited` 与 `record_login_failure`）：读取 `/etc/sysctl.d/99-bbr.conf` 时跳过 `#` / `;` 注释行并剥离行尾注释、精确匹配键名，修复注释旧值覆盖有效配置导致虚假「需要重启」提示；登录限流器及时淘汰 600 秒以外过期失败记录、清理空来源桶，并为 `_login_lock_logged_at` 去重表增加 4096 上限封顶防内存持续增长。
- 出口探测代理凭据脱敏与输入校验（`portal.py` 的 `detect_outbound_ip`）：含账号密码（`@`）的代理地址改由标准输入传入 `curl --config -`，彻底避免明文代理凭据暴露在系统进程表（`ps` / `/proc/<pid>/cmdline`）；拦截含空白或控制字符的畸形代理地址；直连模式省略空的 `--proxy` 参数仅传 `--noproxy '*'`。
- 重装脚本参数校验、下载超时与最小权限加固（`reinstall-debian13.sh`）：前置校验 `MIRROR` 仅允许安全 `http://` / `https://` 地址，拒绝前导零端口与 0 号版本；`download_installnet` 为 `wget` 增加 `-T 120` 超时防远端卡死无限挂起；`init_log` 使用 `umask 077` 与 `chmod 600` 保护重装日志，下载后的 `InstallNET.sh` 收紧为 `chmod 700`。
- 安装脚本计量配置锚点与证书借签回滚修复（`install.sh` 的 `portal_write_meter_config` 与 `setup_cert_via_existing_caddy`）：补写 `trafficStats:` 时改为按行首正则匹配真实顶层 `masquerade:` 段，避免命中注释行内的 `masquerade:` 写坏 `config.yaml`，并将 `config.yaml` 与 `usage-meter-config.json` 均改为同目录私有临时文件原子替换；借本机 Caddy 签发证书等待 60 秒超时失败时，若本次自动追加了占位域名块则自动从备份回滚并重载 Caddy，避免生产 `Caddyfile` 残留无效站点。

## 2026-11-21 — 第三十九批十项修复，门户 2.49

- 计量配置更新助手（`usage-meter-xray-config-20261007-v1.py`）新增 `_write_private_bytes` 直接以目标权限创建并落盘候选与备份配置，消除 `enable_iplimit_routing` 与 `enable_reality_online` 默认掩码暴露私钥窗口及非原子 `shutil.copy2` 备份问题；将候选文件写入移入 `try` 块确保失败必清理，并隔离回滚重启超时异常避免覆盖原始失败原因。
- 计量核心与运行时边界加固（`usage-meter-core-20261007-v1.py` 与 `usage-meter-runtime-20261007-v1.py`）：`apply_sample` 在空采样周期同样校验 `totals` 容器类型并显式报 `ValueError('invalid totals')`；`poll` 遇到损坏的非对象 `usage_meter` 容器时将对应来源记入 `failed_sources`；`summary` 对 `live_snapshot`、`online_counts` 增加结构校验与时钟回拨下界检查，防止异常快照报错或未来时间戳缓存永久判鲜。
- 门户敏感候选配置私有化与回滚加固（`portal.py` 新增 `_write_private_bytes`）：覆盖 `apply_xray_config_transaction`、`apply_anytls_config`、`_apply_xray_access_snapshot_locked` 与 `record_cert_heal`，消除明文候选文件默认掩码创建窗口与 `chmod` 失败残留，原子替换 `xray.expiry-last-good.json` 备份，并在回滚服务重启时隔离 `OSError` / 超时异常不掩盖原错。
- 入站代理重载与凭据修复加固（`portal.py` 的 `reload_gost` 与 `repair_missing_api_key`）：`reload_gost` 走 `systemctl restart gost` 兜底前先执行 `systemctl reset-failed gost`，防止触发重启频率上限后永久拉不起来；移除 `gost_ports_ready` 末尾不可达死代码；`repair_missing_api_key` 校验 `portal-access.json` 顶层必为对象。
- 门户前端脚本健壮性与安全修复（`portal_assets.py`）：`Response.prototype.json` 拦截器将合法但非对象的 JSON 负载（如 `null`、数字、字符串、布尔）统一包装成可读中文错误对象，防止调用点读取 `.ok` 抛出 `TypeError`；入站代理列表移除对 `fullUrl` 的双重 HTML 转义避免破坏复制链接；用户专属弹窗到期时间、流量与 IP 限制字段补齐 `obEsc` 转义。
- 证书链修复脚本加固（`fix_cert_chain.sh`）：`set_tls_cert` 在未实际匹配到 `tls.cert` 行时返回非零退出码而非静默成功并重启服务，临时文件在 `umask 077` 下创建；`masq_https_port` 去除端口前导零；新增 `restore_config_file` 通过同目录临时文件原子回滚原配置。
- 混淆隧道控制脚本原子替换改造（`awgctl.sh`）：新增 `awg_atomic_copy_file` 与 `awg_atomic_install_bin`，使 `awg_transaction_restore`、`download_binaries` 与 `restore_peer_files` 均通过同目录临时文件原子替换目标文件，避免覆写运行中 `amneziawg-go` 触发 `ETXTBSY` 导致回滚或更新失败；`download_binaries` 改为先在临时目录对新 `awg` 做冒烟校验再替换现役二进制。
- 设备上限守护线程容错与单调时钟改造（`portal.py` 的 `reality_iplimit_worker`）：安全校验 `usage-meter-config.json` 顶层与 `reality` 子段类型；`enable_retry_at` 10 分钟退避改用单调时钟 `time.monotonic()` 防系统时间回拨拉长退避；遍历 `ip_tracker` 时校验容器类型、数值时间戳与时钟回拨下界，避免单条坏记录触发全节点拦截规则清空放行。
- 拥塞控制切换原子写入与回滚隔离（`portal.py` 的 `_set_bbr_locked`）：`/etc/modules-load.d/bbr.conf` 与 `/etc/sysctl.d/99-bbr.conf` 的写入与回滚均改用同目录临时文件原子替换；`save_data()` 失败时优先恢复内存 `bbr_target_version` 并逐项隔离文件与 `sysctl -w` 回滚异常，防止某次内核参数恢复超时导致内存版本永久脏留。
- 整机网卡流量采集与鉴权追踪边界防护（`portal.py` 的 `node_default_ifaces`、`node_traffic_counters` 与 `/auth`）：读取 `/proc/net/route`、`/proc/net/ipv6_route`、`/proc/net/dev` 与 `boot_id` 统一采用 `utf-8` 容错解码并跳过列数不足或非法计数行，避免容器非 ASCII 网卡名引发 500；`/auth` 清洗非对象 `ip_tracker` 条目并过滤时钟回拨产生的未来时间戳，防止合法用户被异常阻断。

## 2026-11-21 — 第三十八批十项修复，门户 2.48

- 独立生成的升级与自愈脚本（`install.sh` 产出的 `do_upgrade.sh` 与 `repair-config.sh`）内联 `config_tls_cert()` 证书路径解析函数定义：此前两处调用了仅存在于 `install.sh` 运行时的未定义函数，导致自定义证书或反向代理证书节点在门户在线升级或自愈时回退为自签模式，且证书监控路径单元盯错目录。
- 核心在线升级失败回滚（`portal.py` 的 `_upgrade_core_binary_locked`）改为先写入同目录临时文件、赋权 `0o755` 再通过 `os.replace` 原子替换回目标路径，并隔离回滚重启异常避免掩盖原始失败原因：此前 `shutil.copy2` 直接覆写正在运行的二进制在 Linux 上可能触发 `ETXTBSY`（文本文件忙）导致回滚失败。
- 门户超文本服务（`portal.py` 的 `do_HEAD`）在入口与 `finally` 块中重置 `self._head_body_started = False`：修复超文本长连接（`HTTP/1.1` 复用）连续发送两次 `HEAD` 请求时，第二次响应头被 `_HeadersOnly.write` 全部吞掉导致客户端报空响应或协议错误的缺陷。
- 核心卸载接口（`portal.py` 的 `_h_post_uninstall_core`）补齐三项安全护栏：入口申领重型任务槽位（防止并发核心操作）；持有跨进程核心锁后拒绝卸载非本脚本托管的宿主机 `xray` 服务与二进制；采集伴随服务单元状态时识别从未安装过的单元（如未启用过的 `hy2-tuic`）并在停服与回滚中跳过，且回滚恢复活跃服务前先执行 `systemctl reset-failed`（同时统一核心锁冲突中文文案）。
- 节点身份与展示主机清洗统一收口（`portal.py` 共十处）：将 `cert_status`、`sync_cert_trust`、`ensure_portal_access`、`regenerate_page`、`_render_admin_page`、`_h_get_proxy_services`、`_manage_proxy_operation` 以及 `/api/v1/capabilities` 与 `proxy-services/list` 接口全部改用 `clean_node_identity` / `meta_display_host`，消除手工或旧版写入 `"is_insecure": "false"` 字符串假值导致的错拼公网地址与缺键报错。
- 出口分流脚本全面加固（`portal.py` 内嵌安装脚本与 `install.sh` 内嵌 `toggle_warp.sh`、`install_warp_local_proxy` 及看门狗脚本）：`tar_member()` 改为先从标准输入捕获归档清单并校验退出码，杜绝进程替换丢弃错误码放行截断压缩包；写入含私钥的 `wp.conf` 与重写 `config.yaml` 全部改用 `umask 077` 加同目录 `mktemp` 原子替换；五处重启或拉起 `wireproxy` 前均先执行 `systemctl reset-failed wireproxy`，防止撞上启动频率上限后看门狗永久自愈失败。
- 核心二进制安装流程加固（`portal.py` 的 `install_xray_binary` 与 `install_singbox`）：暂存文件改用同目录随机后缀并在 `finally` 中保证未替换即清理，消除异常中断后 `/usr/local/bin/*.new` 长期残留；`install_xray_binary` 解压路径改为严格对齐校验成员；`install_singbox` 为发布元数据拉取增加 2 MiB 体积上限及非对象、非列表条目容错，避免异常接口返回触发未捕获异常。
- 外部元数据与门户更新包拉取统一限流与容错（`portal.py` 新增 `_read_bounded_bytes`）：覆盖 `resolve_update_ref`（接口与提交订阅源）、`fetch_text`、`_remote_root_shas`、`fetch_portal_file`（4 MiB 上限）、`_remote_blob_sha`、`_h_post_install_gost` 与 `_h_get_check_version`，防止异常超大响应耗尽门户进程内存并拦截非对象数据结构。
- 分流规则域名增删逻辑统一（`portal.py` 的 `_h_post_manage_warp` 与 `_ob_manage` 抽出 `_clean_route_domain` 与 `_valid_route_domain`）：删除域名规则时采用与添加完全一致的协议头、路径、查询串、锚点、端口与首尾点清洗，修复粘贴完整地址能添加却删不掉的问题；同时拒绝包含连续点（`..`）的非法域名。
- 节点接入辅助脚本加固（`panel-join.py`）：`meta_host` 改用严格布尔解析并支持双字段回落，修复 `"is_insecure": "false"` 错选公网地址；`listenHTTPS` 与 `listen` 端口去除前导零并做端口范围校验；`--panel` 拒绝含 `?` 或 `#` 的地址避免拼坏登记路径；`--register` 改用上下文管理器关闭连接、加读取上限并用 `errors="replace"` 解码避免非 UTF-8 网关报错页引发解码崩溃。

## 2026-11-21 — 第三十七批十项修复，门户 2.47

- 实时在线地址采集（`usage-meter-readers-20261007-v1.py` 的 `read_live_connections` 与 `parse_events`）兼容空切片或空映射序列化产生的空值（`{"users": null}`、`{"ips": null}`、核心条目 `ips: null`），避免单次空在线状态把全机采集标成异常；同步补齐 `/online/ips` 与回退 `/online` 的 4 MiB 体积上限、日志非对象负载拦截与同协议双栈地址去重。
- 自定义出站可达性预检（`portal.py` 的 `_unreachable_outbounds`）改用标准库地址拆分器解析超文本与加密超文本出站，并剥离加密隧道协议地址的方括号：修复带认证信息代理（如 `http://user:pass@host:port`）被截成用户名、加密代理默认端口误用 80 以及双栈字面量地址被误判为无法连通的问题。
- 门户自更新重启脚本（`portal.py` 的 `portal_update_restart_script`）在升级后重启与失败自动回滚重启前均先执行 `systemctl reset-failed hysteria-portal`：避免新版本启动崩溃触发服务重启频率上限后，连自动回滚重启也被系统管理器拒绝而导致整机鉴权后端离线。
- 系统服务回滚恢复函数（`portal.py` 的 `_restore_systemd_service_state`）在还原原运行中服务时改为先执行 `systemctl reset-failed` 再执行 `systemctl restart`（而非 `systemctl start`）：既避免回滚撞上启动频率上限被拒，又解决服务仍以新配置运行时 `start` 静默空操作而未重载旧配置的缺陷。
- 备选传输协议（`AnyTLS` 与 `TUIC`）启停失败回滚的配置文件恢复全部改用原子私有落盘（`_restore_config_atomically`）替代裸 `cfg_path.write_bytes`，消除停用删除后再写回导致权限退化为全局可读并暴露用户密码及半写风险；两处停用回滚同时加回协议互斥锁防止与并发撤销线程竞态覆盖。
- 出站配置回滚（`_rollback_outbounds` 写回 `config.yaml`）与门户元数据自愈（`sync_cert_trust`、`sync_pin`、`prepare` 写回 `client_meta.json`）统一改用 `atomic_write_private` 原子落盘并保持仅机主可读权限，避免写入中断或并发读取产生半截配置并泄露机主密码。
- 入站代理安装失败回滚（`_h_post_install_gost` 的 `restore_gost_assets`）在重启旧服务前先清理失败计数，并按安装前快照独立还原开机自启与启停状态：修复原有禁用但运行中的服务被误设自启、以及原有已启用但停运的服务回滚时未被停止的问题。
- 证书链修复脚本（`fix_cert_chain.sh`）修复 `leaf_pub` 在损坏证书上对空输出求摘要导致两张损坏证书假匹配的缺陷（先确认公钥非空再算摘要），并让 `cert_of` 与 `set_tls_cert` 兼容带行尾注释的 `tls:` 顶格配置段。
- 系统重装脚本（`alpine2debian.sh` 与 `reinstall-debian13.sh`）统一采用精确整盘与分区枚举助手（`disk_mounts` 与 `disk_devices`），彻底清除卸载遍历、残留挂载检查与子分区签名探测中的前缀通配模糊匹配，避免多盘环境下 `/dev/sda` 误伤 `/dev/sdaa1` 或 `/dev/nvme0n1` 误伤 `/dev/nvme0n10p1`。
- 混淆隧道控制脚本（`awgctl.sh`）的 `render_client_config` 在渲染客户端连接地址时将带前导零的十进制显式端口规范化（如 `:08080` → `:8080`），避免非规范前导零端口直接落入客户端配置；同时 `cmd_uninstall` 延迟自删后台子进程关闭继承的锁文件描述符（`9>&-`），避免卸载退出后短时占锁阻塞后续命令。

## 2026-11-19 — 第三十六批十项修复，门户 2.46

- 计量核心（`usage-meter-core-20261007-v1.py`）在清理已删除用户累计流量（`totals`）时同步清除平级流量偏移（`adjustments[uid]`），同时保留暂未删除的停用用户偏移：此前仅遍历废弃的嵌套结构，导致带负偏移的已删用户被同名重建后 `adjusted_bytes` 算得负值并触发整机计量循环持续失败。
- Xray 计量配置助手（`usage-meter-xray-config-20261007-v1.py`）在 `enable_iplimit_routing` 与 `enable_reality_online` 失败回滚时恢复原 `xray.json` 文件权限（避免 `0600` 退化为默认掩码泄露私钥与用户列表）；同时 `enable_reality_online` 重启后轮询等待统计接口就绪（最多 10 次 × 0.5 秒），不再因单次立即探测连接被拒而误触回滚。
- 门户核心准入同步（`portal.py` 的 `_apply_xray_access_snapshot_locked`）失败回滚时同样恢复原 `xray.json` 权限，并在回滚重启 `xray` 前先执行 `systemctl reset-failed xray`：此前若重启刚撞上启动频率上限，回滚重启也会被 systemd 拒绝导致服务持续停机。
- 实时在线 IP 采集（`usage-meter-readers-20261007-v1.py` 的 `read_live_connections`）在 Xray 已安装但服务未运行时按空闲处理，不再每 15 秒报「Reality在线IP读取失败」；同时 `service_running` 捕获 `systemctl` 缺失或超时异常按约定返回在跑，不再在受限环境抛出未捕获异常。
- 门户选新端口避让（`managed_reserved_ports` 在 `keep_disabled=True` 时）同步避开已停用 AnyTLS 保留的端口：此前对 `anytls_config` 的提前跳过位于 `keep_disabled` 判断之前，停用 AnyTLS 后启用其它 TCP 协议或入站代理会抢走其保留端口，导致 AnyTLS 重新启用时被迫换端口、旧订阅失效。
- `install.sh` 内嵌的 `toggle_warp.sh` 改为按顶格缩进仅提取 `acl:` 块本身对比变更：此前用 `sed -n '/^acl:/,$p'` 连带读入排在后面的 `obfs:` 段，删旧 `acl:` 并追加新 `acl:` 到末尾后两者必然不等，导致规则无实质变化也误重启 `hysteria-server` 掐断全部在线连接。
- GOST 入站代理创建成功弹窗（`portal_assets.py` 的 `showProxyResult`）在服务器未安装 `qrencode` 或生成失败时，覆盖掉初始「生成中...」或上一次创建的旧二维码，并展示中文复制指引：此前保留旧二维码会导致扫码连错代理。
- `reinstall-debian13.sh` 为七个带值选项补齐参数个数校验（缺值直接中文报错退出，不再在 bash 下死循环或 sh 下裸崩），并将 `/proc/mounts` 匹配收敛为精确整盘或分区（`disk_mounts`），避免 `/dev/nvme0n1` 误命中 `/dev/nvme0n10p1` 或 `/dev/sda` 误命中 `/dev/sdaa1`。
- `install.sh` 重启核心服务（主服务 `hysteria-server`、门户 `hysteria-portal`、入站代理 `gost` 及其失败回滚）前统一先执行 `systemctl reset-failed`：此前服务刚撞上 `StartLimitBurst` 时，即便重装已写入完好配置仍会被 systemd 拒绝启动。
- 网页管理接口残余英文参数报错与代理删除提示统一中文化，覆盖 `do-upgrade`（更新目标、版本标识）、五个协议管理接口（Reality / VMess / AnyTLS / TUIC / VLESS Encryption）、BBR 版本切换及入站代理删除响应（`/api/v1/*` 外部接口契约与状态码保持不变）。

## 2026-11-18 — 第三十五批十项修复，门户 2.45

- 新建用户表单在浏览器里即按服务端规则校验：用户标识限制 1–64 位合法字符，连接密码首尾禁止空白，流量限额步长改为任意小数并设上限 1000000 GB，备注限长 200 字符。此前填了含空格的标识要提交后才被拒，填 0.3 GB 反被原步长 0.5 拦下，超长备注则被无声截断。
- 网页增删 GOST 入站代理（`manage-proxy`）的报错全部改为中文并说明怎么处理，包括请求无效、代理类型限定、端口范围、缺少编号、代理服务已被删除。此前原样弹出「Invalid port」「Proxy service not found」等英文。
- 出站连通性探测（`outbounds/probe`）：选了 SOCKS5 或 HTTP 代理却未填地址时前端直接提示并把焦点放到地址框，不再发出空请求；服务端探测接口的参数错误也改为中文说明。此前空地址照样发请求，结果区显示一行英文报错。
- 「安全重启服务器」确认框按危险操作处理（焦点默认停在「取消」，回车不会误触重启），并写明重启期间所有用户的连接都会中断。此前用普通警告样式，焦点停在「确定」。
- 网络中断或服务器正在重启时，浏览器的底层请求失败在统一入口转为中文「无法连接服务器（网络中断，或服务器正在重启）」，主动中止的请求（`AbortError`）原样放行。此前二十多个按钮弹出「请求异常: Failed to fetch / Load failed」。
- 用户表的分页按钮补齐中文无障碍名称（「上一页」「下一页」「第 N 页」），当前页标上 `aria-current="page"`。此前读屏对翻页箭头只念符号名，也听不出当前在哪一页。
- 计量模块采集 Reality（Xray `statsonlineiplist`）在线 IP 时与 Hy2 一致还原双栈监听下的 IPv4 映射地址（`::ffff:a.b.c.d` → `a.b.c.d`）：此前保留 `::ffff:` 前缀，同一台双协议测速设备在 Hy2 与 Reality 上被算成两个不同在线 IP，且与纯 IPv4 的跨节点设备拦截名单对不上。
- `awgctl.sh` 的 `validate_port` 与 `install.sh` 的 AmneziaWG 交互安装统一拒收带前导零的端口：此前 bash 算术把 `020000` 按八进制算成 `8192`，绕过了 `20000-40000` 端口跳跃区间拦截并原样写进 `awg0.conf`（`amneziawg-go` 按十进制监听 `20000`，握手包全被劫持）；填 `08080` / `09000` 则直接触发 bash 进制报错中断。
- `panel-join.py` 在缺少 `client_meta.json` 时只从 `config.yaml` 的 `acme.domains` 段提取域名（兼容 `acme:` 排在文件末尾或无尾部换行），同时 `portal.json` 顶层不是 JSON 对象时以退出码 2 友好报错：此前 `tls:` 模式无 `client_meta.json` 时会把 `acl` 等段落里的首个列表项（如 `direct`）当成节点域名拼进 `api_url` 并返回成功。
- 用户「专属连接」弹窗先解析响应内容再报错，并把 `user-config` 与出站管理（`_ob_manage`）的错误提示改为中文，同时在锁内清洗 `custom_outbounds` 后再判断是否允许切到全局出口（并对弹窗 Clash 订阅属性补齐 HTML 转义）：此前弹窗一遇非 200 就报「网络请求异常 (HTTP 404 / 503)」，吞掉了密码损坏、用户已删除、请求过频等真实原因；`custom_outbounds` 含损坏条目时还会放行切到无有效出站的全局模式。

## 2026-11-13 — 第三十四批十项修复，门户 2.44

- 测试 `test_portal` 在没装 qrencode 的机器上不再失败：上一批起二维码生成不出来时回一张说明图，这条测试还断言回空内容。现在不管装没装 qrencode 都要求回 SVG。
- 网页上所有二次确认都改用页内确认框，包括删除 AWG 客户端、出站、代理、WARP 分流域名，切换 AWG 协议线，重新生成 Reality 密钥，升级核心，安装 WARP / GOST / AmneziaWG 等。破坏性操作用危险样式，焦点默认停在「取消」。此前用浏览器原生确认框，默认按钮是「确定」，回车即执行。核心带定制补丁时，升级确认里还显示出字面的「\n」，现已修正。
- AmneziaWG「下载配置」「二维码」出错时说中文并说明怎么办，例如客户端名称不合法、客户端已被删除、没有可用的连接地址、服务器没装 qrencode 时改用「下载配置」。这两个地址是在新标签页里直接打开的，此前管理员看到的是「Client not found」这类英文。状态码不变。
- 管理页 API 文档里 `GET /api/v1/node/meta` 的说明与接口一致：列出实际返回的字段，并写明 `users_count` 包括机主账号与已停用、已过期的账号。此前写着返回「混淆模式以及当前有效用户数与总流量统计」，接口既不给混淆模式也不给流量。
- 网页切换 AmneziaWG 协议线直接切到另一条线（与终端菜单一致），确认框写明从哪条切到哪条。此前先弹原生输入框让人手打 2 / 3，打成当前线还要再弹一次「无需切换」。
- `manage-reality` 也接受明确的 `enable` / `disable`，与 VMess 等协议一致；状态已经符合时什么都不动。`toggle` 照常可用。
- Reality / VMess / VLESS-Enc / AnyTLS / TUIC 的开关按卡片显示的状态发送明确的开启 / 关闭，关闭前先确认，提示正在使用该协议的用户会立即断开。此前一律发 `toggle` 由服务端翻转：页面停留久了或在别处改过时，卡片写着「已关闭（点击开启）」，点下去却把协议关掉；关闭也没有任何确认。
- WARP 开关等状态查到才显示，并按状态发送明确的开启 / 关闭。此前页面一加载就显示「切换中...」且可点，状态查询失败时一直停在那里，点下去全凭运气。
- 出站「全局 / 按域名分流」切换：切到全局前先确认，提示全局模式下所有网站都走列表里的第一个出站，它不通时所有人断网。切换期间两个按钮禁用，点当前模式不再发请求。此前连点两下要重启两次服务，点当前模式也会重启一次。
- 登录过期后，各按钮的报错显示「登录已过期，请刷新页面重新登录」。多数端点的 401 回的是 JSON，此前弹出的是英文单词「Unauthorized」。

## 2026-11-13 — 第三十三批十项修复，门户 2.43

- 入站代理（gost）的启动自检脚本丢失时自动补回：单元的 `ExecStartPost` 指向这个脚本，脚本不在时 systemd 把每次启动都判为失败并停掉 gost，入站代理全部不可用。此前单元内容齐全就不再看脚本在不在，写脚本失败也悄悄吞掉、照样换上引用它的新单元；现在写不进去时保留旧单元并记日志，网页「安装入站代理服务」直接报错说明原因。
- 确认弹窗打开时焦点移到按钮上（删除这类危险操作停在「取消」，回车不会误删），Tab 只在「确定 / 取消」之间切换，关闭后焦点回到原来的按钮：此前焦点留在弹窗背后，键盘用户要按好几下 Tab 才摸到按钮，Tab 还会跑到弹窗背后的页面。
- 「入站代理创建成功」和用户「专属连接」两个弹窗同样处理：打开时焦点放到关闭按钮，关闭后还回去；两个弹窗标注为对话框并关联标题，关闭按钮读作「关闭」而不是「乘号」；页内提示条改为读屏会自动播报的状态区。
- 用户「专属连接」弹窗里的流量与用户表、后端同一写法：此前同一个用量在表格里是「1.5 KB」，在弹窗里是「1.50 KB」。
- 管理页、客户分享页和弹窗里的链接框、输入框、下拉框都有了中文无障碍名称（如「Hy2 节点直链」「Clash 订阅链接」「要走 WARP 的域名」）：此前读屏念的是元素 id（`hy2-link`、`teyir-access-json`），各协议的直链框、出站选择下拉框干脆没有名称。
- 门户凭据文件丢失后自动重建的登录密码与首次安装一样是 256 位随机值，此前只有 144 位。README 的安全说明同步写清：`Secure` cookie 只在经 HTTPS 访问时带，运维用 `ssh -L` 以 HTTP 直连门户时不带。
- `alpine2debian.sh` 的提示跟着 `--suite` 走：此前写死 Debian 12，换成 trixie 时清盘确认说「安装 Debian 12（trixie）」，装完的核验说明还让人去对 bookworm，像是装错了。
- 客户分享页的备用协议直链（Reality / VMess / VLESS-Enc / AnyTLS / TUIC）各带一个可展开的二维码，手机扫码即可导入：此前只给文字，而客户在电脑上打开分享页、UDP 不通时要的恰恰是这些节点。每张二维码最多等 5 秒，协议全开时页面也不会卡上一分多钟。
- 服务器生成不出二维码时（`qrencode` 是可选依赖）如实说明：管理页的二维码图片显示「二维码生成失败，请复制节点直链导入」，不再是一张裂开的图；客户分享页不再留一个空框、下面还写着「扫描即可直接接入」；弹窗不再一直显示「二维码生成中...」。
- 菜单「启动 / 重启 Hysteria」（以及 `bash install.sh restart`）成功后，如果门户没在运行就提醒用菜单 15 重启门户：门户是 Hy2 的鉴权后端，它停着用户照样连不上，此前只报「已启动 / 已重启」。

## 2026-11-13 — 第三十二批十项修复，门户 2.42

- `/api/v1/node/meta` 改为真正按白名单返回节点参数（公网 IP、域名、端口、跳跃区间、证书类型、是否跳过校验、订阅端口）：注释写的是白名单，实现却只剔除三个已知密钥，`client_meta.json` 以后新增的任何字段（包括新的密钥）都会自动发给只持有低权限 API Key 的一方。控制台用到的字段不变。
- 核心管理页的状态不再夹英文：systemd 查询失败、正在停止、正在重载时分别显示「状态未知」「停止中」「重载中」，此前显示「已安装 · ● unknown」。
- 客户分享页的 Sing-box 区块给出订阅链接（SFA / SFI 用「远程配置」即可自动更新），原始配置收进「查看/复制」；此前只有整段配置和下载按钮。
- 主菜单状态栏按实际状态显示：服务失败显示「运行失败（菜单 12 查看日志）」，崩溃自动重启中显示「启动中 / 自动重启中」，AWG 那一行同样处理；此前一律显示「已停止」或「已安装但未运行」，像是有人把服务停了。
- 核心管理页「重新安装 / 修复」后，如果该核心的服务正在运行，提示里说明它仍在用旧核心、重启该服务后才换成新版本；此前只说「安装完成」，卡片上的版本号却已经是新的。
- Web 登录锁定按来源留日志并写明来源：此前全局只记一条、有人登录成功才重置，之后别的来源被锁、同一来源 10 分钟后再被锁都没有日志，那唯一一条里也没有来源。
- 用户「专属连接」弹窗与客户分享页一样列出其它已启用协议的直链（Reality / VMess / VLESS-Enc / AnyTLS / TUIC，UDP 不通时用）；此前只有 Hy2 一条。
- `bash install.sh awg-status`（`hy2-awgctl status`）在已安装但服务没运行时退出码为 3，可直接用于监控；此前一律返回 0。未安装照旧返回 0。
- 用户表每 2 秒刷新的已用流量与网速和服务端渲染同一写法：此前首屏的「1.00 MB」两秒后被改写成「1024.00 KB」、「1.5 KB」变成「1.50 KB」，网速会显示「1024 B/s」，接口缺字段时甚至是「NaN MB/s」。
- 网页新建 / 删除用户的报错改成中文并说明怎么改（用户标识格式、保留名、数值范围、用户已不存在、旧连接尚未确认断开、登录失效等）：页内提交后这些文字原样弹给管理员，此前一半是英文。

## 2026-11-13 — 第三十一批十项修复，门户 2.41

- 门户启动时恢复 Xray 的结果如实记日志：重启后等它真的起来才写「启动时恢复了 xray 服务」，起不来时写明失败和最近日志。clients 与 portal.json 不一致时，按 portal.json 重写成功后会把停着的 Xray 拉起来；重写没成功就不拉起，旧配置里可能还有该收回的用户。这段逻辑改由可测的函数实现，测试不再测一个早已没人调用的旧版本。
- 网页里 AmneziaWG 的「启动 / 重启」先清失败计数：连续加客户端（热加入失败会兜底重启）再点几次重启就会撞上启动频率上限，此前 5 分钟内点「启动」只会报失败。
- `bash install.sh status` 同时显示门户（Hy2 鉴权后端）的状态；核心或门户不在运行时退出码非零，可直接用于监控。此前服务停着或已失败也返回 0，而且不看门户。
- README 的常用命令表补上 `bash install.sh install` 与 `bash install.sh awg <子命令>`；新增测试，以后脚本新增子命令而文档漏写会直接失败。
- AmneziaWG 客户端列表的「创建时间」按浏览器本地时间显示（原始 UTC 时间放在悬停提示里）：此前原样显示 UTC，国内看到的钟点差 8 小时。
- 菜单安装 WARP 时，只在配置里确实有旧版 `127.0.0.1:40000` 出站时才改写并重启 Hysteria：此前无条件重启，装一次 WARP 就把所有在线用户断开一次。
- `reinstall-debian13.sh` 把体检、确认过的磁盘通过 `-setdisk` 交给 InstallNET：此前不传，InstallNET 自己挑盘，用 `--disk /dev/vdb` 避开救援盘时实际被清空的可能是 vda，多块盘又有 LVM 时甚至是所有磁盘。`--disk` 给 `/dev/disk/by-id/...` 链接时先解析成真实设备，「正被挂载」这条救援盘特征不再漏判。
- `alpine2debian.sh` 的 `--disk` 给符号链接时先解析成真实设备：此前分区名按链接名推导，分区表写完、到格式化这步才失败，盘上数据没了、系统也没装上。
- 用户「专属连接」弹窗与客户分享页一样给出 sing-box 订阅链接（复制、下载、查看配置文本）：接口一直回着 sing-box 配置，弹窗此前只用了 Clash 那份。
- 菜单「查看实时运行日志」同时跟踪核心与门户的日志：用户连不上时原因常在门户这边（鉴权失败、收回失败、计量异常），此前只看核心。

## 2026-11-13 — 第三十批十项修复，门户 2.40

- 计量模块给 Xray 打开 IP 限制路由或在线统计时，重启前先清失败计数：Xray 刚连续重启过、撞上启动频率上限时，重启会被直接拒绝，回滚那次同样起不来，Xray 一直停着。
- 终端菜单「启动 / 重启 Hysteria」「重启门户」，以及 AmneziaWG 的安装、更新、切协议线、resync 和热加入 / 移除失败后的兜底重启，都先清失败计数：配置写坏时崩溃重启约 50 秒就撞上限，此前修好配置后启动会被拒绝长达 5 分钟。
- 版本检测失败时三栏显示「检测失败（可点「重新检测」重试）」，BBR 卡片的「当前内核拥塞控制」显示「读取失败」，不再永远停在「检测中…」/「读取中…」；已经显示过的结果不会被之后某次失败覆盖。
- 一键安装 WARP 失败时只提示原因，不再把整段 JSON 原文（会话过期或反代出错时是整页 HTML）拼进提示。
- 流量超额停用期间，终端菜单与命令行（`awg-install`、`awg install / update / resync`、菜单里的 resync、切协议线、更新）不再拉起 AmneziaWG：此前点一下停用就形同虚设。`awg peer-list` 这类只读命令照常可用。
- 核心管理页的 sing-box 卡片同时看 AnyTLS 与 TUIC 两个服务：只开 TUIC 时不再显示「无服务」；任一服务失败即显示失败。
- 网页「更新面板」后等门户真正恢复再刷新（最长 5 分钟）：此前固定 5 秒后刷新，重启稍慢或新版本起不来走了回滚，页面就落到浏览器的「无法访问此网站」。
- 菜单「刷新信息页」（`bash install.sh refresh-page`）重启门户后等 3 秒再确认：刚换上的门户文件起不来时不再报「网页已更新」，改为报错并打印最近日志；重启前同样先清失败计数。
- 证书自愈单元启用失败时如实报告：「刷新信息页」给出「证书自愈单元未能补齐」提示，全新安装给出警告但不判安装失败；此前一律报「已启用」。
- 登录页：凭据首尾带空白（从聊天软件或终端复制时常见）也能登录；两个输入框关闭手机输入法的自动大写与纠错（用户名是小写随机串，被改一个字母就登不进去）；输错后保留已填的用户名，焦点直接放到密码框。

## 2026-11-12 — 第二十九批十项修复，门户 2.39

- README 的环境变量表补齐 `install.sh` 实际读取的全部 `HY2_*`（指定证书文件、DNS API 各家凭据、`HY2_REGEN_SELF_SIGNED`、`HY2_LOG_LEVEL` 等），证书类型 `2` 不再写成「需交互」；新增测试，以后脚本新增变量而文档漏写会直接失败。
- WARP 未安装或状态查询失败时，分流名单的数量与列表照常显示（或说明读取失败），不再永远停在「加载中…」/「正在拉取规则…」。
- 门户开着时改地址栏的 `#` 或打开同页书签（如 `#cores`、`#proxies/awg`）会切到对应页面并刷新状态：此前没有任何反应，地址栏与显示的页面对不上；直达 `#reality` 时控制台也不再报 5 个「Cannot access … before initialization」错误。
- 账号收回确认不了时（统计接口不通、计量未配置等）不再每 5 秒整份重写一次 `portal.json`；日志写明具体原因，同一原因只在首次和此后每小时提醒一次，恢复时打一行「已恢复」。
- WARP 分流名单增删的起点与页面显示一致：WARP 关着、没保存过名单时页面是空表，点「+ Netflix」只加这一个，不再冒出整套默认域名；关着时点「停用」不再写入默认名单；域名不合法时内存里的名单也不会被改动。
- 装了 Xray 但没在运行时，计量不再把所有用户标成「计量异常」：此前每 5 秒去读 Xray 必然失败，Xray 从没启动过时 `measured_bytes` 还是 null（页面「计量未就绪」）。Xray 再启动后照常采样，按换 epoch 衔接。
- 网页「新建用户 / 删除用户」在页内提交：重名、密码已被占用、收回未完成、用户已不存在等错误就地提示并保留填好的表单，不再跳到一张只有一行纯文本的错误页；成功后自动刷新回到用户列表。
- 用户「专属连接」弹窗对停用 / 到期 / 超额 / 资料异常的账号顶部给出警示：此前照样展示「可直接发给客户」的链接，发出去客户也连不上。
- 后台轮询只在对应页面可见时进行：网速（每 2 秒）只在用户页、WARP 状态（每 10 秒）只在 WARP 子页轮询，切进页面时立即刷新。此前停在任何一页都在轮询，`/traffic-speed` 在全局锁内给每个用户算用量、`/warp-status` 每次起 `systemctl` 并定期经 WARP 探测出口。
- 复制按钮在文字恢复前再点一下不再卡住：用户分享页与管理弹窗此前会把「已复制 ✓」/「已选中，请按 Ctrl+C」当成原文，按钮永远停在那句话上。

## 2026-11-12 — 第二十八批十项修复，门户 2.38

- 卸载时收回本工具放行过的 ufw / firewalld 端口（UDP 主端口、跳跃区间、TCP 订阅端口、各协议与代理端口）：此前只有「改端口」会收回旧端口，卸载后这些端口一直开着。TCP 80 / 443 保留，机主自己的 gost 的代理端口也保留。
- 用户订阅带 `subscription-userinfo` 头：Clash Verge / Stash / Shadowrocket / sing-box 在订阅列表里直接显示已用、总量与到期，不限量与永久账号写 0。
- 安装收尾与 `bash install.sh info` 的安全组提示列出门户里已启用的 Reality / VMess / VLESS-Enc / AnyTLS / TUIC、入站代理与 AmneziaWG 端口：此前只列 Hy2 自己的端口，照着放行仍连不上这些协议。
- 出站分流面板与入站代理表格加载失败时显示原因，不再永远停在「加载中…」；已经显示过的数据不会因之后某次刷新失败被清空。
- 用户订阅带配置文件名（`节点-用户.yaml / .json`）与 24 小时自动更新间隔：客户端不再把订阅命名成网址或「Remote File」，节点改端口 / 换协议后自己跟上。
- 证书到期时间改用标准库解析（`ssl.cert_time_to_seconds`），不再起 `date -d` 子进程：与 locale 无关，没有 GNU date 的系统上证书卡片也不再退化成「未知」。
- DNS API 签发：Cloudflare 只给 API Token（官方推荐）即可，不再强制邮箱；Global API Key 改用 `HY2_CF_KEY + HY2_CF_EMAIL` 走 `CF_Key`（此前只能塞进 Token，被当成 Bearer 认证失败）；阿里云缺 `HY2_ALICLOUD_SECRET` 时直接说明，不去签发。
- 安装依赖时等 dpkg 锁（最多 5 分钟，门户在线装 WARP 时 60 秒）：新开的云主机开机后 unattended-upgrades 常占着锁，此前立刻失败，以「关键依赖缺失：jq」中止，看不出真正原因。
- `alpine2debian.sh` / `reinstall-debian13.sh` 拒绝把分区当成目标磁盘：`/dev/vda1` 也是块设备，此前照收，随后在分区里再建分区表或只擦掉这个分区，装不成系统。
- `users/renew` 给永久账号（未设到期）续费只加流量：此前把它当成早已过期，写成「今天 + N 天」（`extend_days` 缺省 30），只想加流量的永久用户 30 天后被停。

## 2026-11-12 — 第二十七批十项修复，门户 2.37

- iptables 在、nat 表却不可用（OpenVZ / 部分 LXC 容器），或加端口跳跃规则失败时，跳过端口跳跃继续安装：此前在 `set -e` 下直接退出，停在「二进制与证书已就位、配置与门户还没写」，重跑每次都卡在同一步。
- 清理死代码：门户未使用的 `SimpleCookie` 导入与变量、`selfheal` 每 30 分钟白算两遍的证书哈希；`install.sh` 里不会传给 awgctl 的 `AWG_RELEASE_TAG`（改它不起作用）与未使用的变量；`awgctl.sh` 未使用的局部变量。
- `reinstall-debian13.sh` 拒收会被 InstallNET 改写的 root 密码（空格、`* ? [`、`-` 开头等）：InstallNET 生成哈希时不给密码加引号，磁盘清空后新系统的 root 密码就不是输入的那个，SSH 登不上。
- `reinstall-debian13.sh --help` 只打印开头说明：此前按写死的行号把后面的常量与默认值代码一起打出来。
- 测试卫生：假 trafficStats 服务的 `shutdown()` 一并关闭监听 socket，两处子进程输出从「没人读的管道」改为文件，全量测试的 ResourceWarning 从 18 条降为 0；也消除了管道写满让门户卡在写日志上的偶发超时。
- `portal.py` 命令行缺参数时报用法并以 2 退出，不再抛 `IndexError` 堆栈；未知子命令的提示补上漏掉的 `adopt`。
- 门户读取 `config.yaml` 的 `tls.cert` 按 YAML 处理引号与行尾注释，cert / key 顺序任意：此前 `cert: /a.crt  # 注释` 读成带注释的路径，`key` 写在 `cert` 前面时取不到，证书状态、pin 与自愈都拿错证书。
- `install.sh` 四处各抄一份的 `tls.cert` 解析合并为 `config_tls_cert`，与门户同一规则：此前带行尾注释时 `sync_cert_meta` 找不到证书、证书自愈的 path 单元盯错目录。
- `fix_cert_chain.sh` 重启 hysteria-server 前先清失败计数：服务已撞上 StartLimitBurst 时 restart 会被直接拒绝，修好的证书链被当成「起不来」回滚。
- AmneziaWG 连接地址拒收末段全是数字却不是 IPv4 的值（`999.1.1.1`、`1.2.3`、`12345`），门户与 awgctl 同一规则：此前写进客户端配置后被当成域名解析，永远握不上手。

## 2026-11-12 — 第二十六批十项修复，门户 2.36

- `reinstall-debian13.sh` 下载 InstallNET 时 raw.githubusercontent.com 不通会退回 jsDelivr 镜像，并拒收错误页：此前「镜像」与主源是同一个地址且从未被使用，主源一断就只能失败。
- `fix_cert_chain.sh` 修复后的自检按门户同一规则读 `listenHTTPS`：`0.0.0.0:8443`、带引号、带行尾注释的写法与被注释掉的行，不再让自检连错端口、把修好的链报成「验证未通过」。
- 同一自检的 SNI 先取证书 SAN 里的域名（通配符换成 www.），没有再退回 CN 且只取 CN 本身：此前 CN 后面还有字段时截成 `a.com,O=X`，不带 CN 的证书退回 localhost 握手。
- 门户读取 masquerade 端口时忽略 YAML 行尾注释：此前 `listenHTTPS: :8443  # 订阅端口` 读不出端口，缺 `subscription_port` 的老 meta 订阅链接被拼成 443。
- `panel-join.py` 认安装脚本自己写的带引号 `acme.domains`：此前 `my-node.example.com` 被截成 `node.example.com` 登记到面板，不带连字符的域名则取不到。
- `panel-join.py` 去掉配置值的行尾注释与引号，`listen` 带主机时只取端口，对外端口必须在 1–65535，被注释掉的 `listenHTTPS` 不再当成端口：此前带注释的配置误报「没有对外可达的 API 通道」，`:0` 拼出永远连不上的地址还返回成功。
- `alpine2debian.sh` 的安全更新源跟随 `--mirror` / `MIRROR`（`…/debian` → `…/debian-security`，否则用 security.debian.org）：此前固定阿里云，拉取失败时 chroot 里的 `apt-get update` 中止，磁盘已清空却没装上内核与引导；`--help` 不再按写死的行号截掉末尾的警告。
- 管理页各状态卡片（WARP、Reality、VMess、VLESS-Enc、AnyTLS、TUIC、BBR、GOST、AmneziaWG）查询失败时显示「状态未知（请求失败）」，服务端错误放进悬停提示：此前接口报错、回 ok:false 或网络中断时徽章永远停在「检测中...」。
- 「重置 WARP 规则」失败时提示原因，成功后刷新状态：此前失败毫无反应，WARP 生效中仍显示「N 个已配置」。
- 「重启服务器」倒计时结束后等门户真正响应再刷新，5 分钟仍未恢复则提示去服务商控制台查看：此前 25 秒到点无条件刷新，多半落在浏览器的错误页。

## 2026-11-06 — 第二十五批十项修复，门户 2.35

- `portal.json` 的 `users` 不是对象时门户启动即报明确错误：此前照常启动，随后开户、改密、续费、分享页十几处 500。
- 单个用户条目被改成数字 / 字符串 / 列表时，`users/update`、用户详情、分享页按「不存在」处理，不再 500。
- 同一类损坏条目在 `users/renew` 与用户启用 / 停用接口上同样按「不存在」处理（此前停用接口崩溃，滥用用户停不掉）。
- 同一类损坏条目在 `users/create`（API 与 Web 表单）上按「不存在」处理，可以直接重建修好。
- `users/get/<id>` 遇到损坏条目回 404 而不是 500。
- 协议配置段（`reality_config` / `vmess_config`）被改成非对象时，VLESS Encryption 启用、VMess ws_path 读取、Reality 安装回执不再抛异常。
- `is_valid_port` 拒收前导零：`020000` 被 bash 当八进制（8192）导致跳跃区间检查漏判，`08` / `09` 直接报错，`0443` 让端口占用检测找不到占用者。
- 证书域名匹配只看 SAN / CN：此前在 `-subject` 整行里 grep，`O=` 里出现目标域名也会被当成匹配，复用到一张不覆盖该域名的证书。
- 安装结束的安全组提示列出 Hysteria 主监听 UDP 端口（直连走它）。
- nftables 放行覆盖所有会拦截的 input 链，包括 `policy accept` + 末尾 `drop` 的写法与 IPv6 链。

## 2026-11-06 — 第二十四批十项修复，门户 2.34

- nftables 放行覆盖所有会拦截的 input 链：此前只处理第一条 policy drop 链，双栈主机的 IPv6 链没放行；「policy accept + 末尾 drop」写法的链被完全跳过。
- 安装结束的安全组提示列出 Hysteria 2 主监听 UDP 端口：直连走它，不走跳跃区间，此前照着提示放行的用户直连全部超时。
- 订阅生成先清洗 client_meta.json：server_name / public_ip 为数字或 null、is_insecure 写成字符串、hop_port_range 为乱码或倒序时，不再输出 `server: 123`、`skip-cert-verify: 'false'`、`server_ports: ["garbage"]` 这种客户端拒收的配置。
- Reality 的 sni / 公钥 / short_id 被改坏时不再写进订阅（此前会出现 `servername: 123`、丢掉前导零的 short-id、被 & 截断的直链）。
- VMess / VLESS Encryption / AnyTLS / TUIC 的 domain / sni 被改坏时，直链退回公网 IP 或不生成，不再拼出 `@['d']:41000` 这类假地址。
- 分享页与 sync_pin 使用同一套 meta 清洗：server_name 为数字时分享页不再 500；is_insecure 为 "false" 时不再给可信证书节点写 pin。
- 管理页：server_name / public_ip / is_insecure 被改坏时不再 500 或显示错误的标题与提示。
- 管理页：pin_sha256 为非字符串时不再 500。
- 管理页的 API 基础地址给 IPv6 加方括号并转义主机名。
- 选新协议端口时避开停用协议保留的端口：再启用时不必换端口，已发的订阅继续可用。

## 2026-11-06 — 第二十三批十项修复，门户 2.33

- 机主手工加的、带自己 tag 的 Reality 入站不再被门户认领：此前一次开关就会被删掉或改写，门户用户还会被写进它的 clients。
- 计量模块上报的在线 IP 把 `::ffff:a.b.c.d` 还原成 IPv4，与拦截名单、/auth 同一写法。
- `do_upgrade.sh` 重启 Hysteria 前清失败计数：新核心起不来时回滚再启动旧核心，不再因撞上 StartLimitBurst 而回滚失败。
- 卸载 AmneziaWG 时收回其 UDP 监听端口的 ufw / firewalld 放行。
- 「重新修改配置」收回被换掉的端口时，若该端口仍被 gost 代理使用则保留放行。
- `bash install.sh <拼错的命令>` 报错并以 2 退出，不再进菜单、无终端时以 0 退出。
- 菜单 9（启动）在核心启动后立即退出时报失败并给出日志，不再显示「已启动」。
- 菜单 10（停止）停不掉时报失败，不再显示「已停止」。
- `bash install.sh status` 未安装时以非 0 退出。
- 菜单 16 遇到损坏的 `portal-access.json` 时提示用 `refresh-page` 重建。

## 2026-11-06 — 第二十二批十项修复，门户 2.32

- `toggle_warp.sh` 开启 WARP 时所有分流规则都排在兜底规则之前：此前有 9 条写在 `direct_ipv4(all)` 之后，永远不生效；切换时改为清失败计数再启动，流量超额停用期间不拉起服务。
- 内置 ACME 节点上，证书元数据自愈（刷新门户 / 在线升级）不再拿残留的旧自签证书，把 meta 改回 self_signed / www.bing.com / insecure。
- `HY2_CUSTOM_INSECURE` 归一成 true / false 再写入：此前 `yes` 让 jq 失败、client_meta.json 被截空，`1` 则让自愈每次都判漂移。
- /auth 把双栈监听报来的 `::ffff:a.b.c.d` 还原成 IPv4：拦截名单与设备上限此前对这类客户端永远对不上。
- AWG 客户端配置 / 二维码下载会延长连接死线：AWG 更新持锁期间不再 30 秒就被掐断。
- GitHub 版本检查失败缓存 60 秒：此前限流后每次打开页面都再请求两次 GitHub，GitHub 不通时页面多等 16 秒。
- BBR 设置串行化：两个请求同时改时不再互相把对方的结果当成「原状」回滚。
- 复制按钮在 http 下（没有 navigator.clipboard）走 execCommand 兜底：管理页不再对 API Key / pin 这类字段提示「已选中」却什么都没选；用户页不再静默失败。
- 核心更新进度显示任务自己的结果（如「未替换现有补丁」「停用中已就位」），会话过期时立即提示而不是空等 5 分钟。
- Esc 可关闭专属连接与代理详情弹窗。

## 2026-11-04 — 第二十一批十项修复，门户 2.31

- 「重新修改配置」沿用现有自签证书：此前每次重新生成，pin 跟着变，已发放的自签链接全部握手失败（强制换新：`HY2_REGEN_SELF_SIGNED=1`）。
- 只缺 `portal-access.json` 时「重新修改配置」照样询问并默认沿用门户：此前直接重建门户，token / API Key 全换、子账号清空。
- 没有 cron 的机器上 acme.sh 以 `--nocron` 安装，并由 `hy2-acme-renew.timer` 每日续期：此前安装器直接拒绝，Nginx / DNS API 签发都失败，装上也不会续期。
- 收回用户时的 Hy2 兜底重启改走清失败计数的重启，并等统计接口就绪：此前一阵连续收回就撞上启动次数上限，服务锁死、全员掉线。
- 同名旧账号收回未完成时拒绝重建（Web 与 API），新账号不再每 5 秒被踢。
- 新增 / 删除代理不再改写、重启不归本工具管理的 gost.service。
- AnyTLS 启用在协议锁内读取用户表，与撤销流程不再互相覆盖。
- `bash install.sh info` 遇到损坏或不完整的 `portal-access.json` 时提示用 `refresh-page` 重建，不再报 jq 错误或打印 `null`。
- 门户文件包下载失败时报出具体是哪个文件。
- 完整卸载一并移除本工具装的 acme.sh 续期定时器。

## 2026-11-04 — 第二十批十项修复，门户 2.30

- DNS API 签发把凭据以环境变量交给 acme.sh：此前传 `--dns_cf_token` 等 acme.sh 不认识的参数，Cloudflare / 阿里云 / DuckDNS 签发从未成功过；DuckDNS 改用正确的 `dns_duckdns` 插件。
- 内置 ACME 只要 TCP 80 空闲即可签发：此前 443 被占（本项目 Reality 默认就在 443）也判成端口冲突，被推去 Caddy / DNS API / 自签。
- 「重新修改配置」沿用门户时，把网页上保存的 WARP 分流与自定义出站写回新生成的 config.yaml，不再静默消失。
- WARP 安装中途失败（wgcf 注册被限流等）后，完整卸载也会清掉本工具下载的 wgcf / wireproxy。
- 分享页给出所有已启用协议的直链（Reality / VMess / VLESS-Enc / AnyTLS / TUIC），UDP 不通时用 v2rayNG / Shadowrocket 也能导入备用节点。
- 到期时间带上服务器的 UTC 偏移，用户弹窗与用户表 / 分享页显示同一段文本。
- 流量显示先取整再定单位，不再出现「1024.0 KB」（后端与弹窗同一规则）。
- 用量进度条只有真正用满才显示 100%。
- 门户保存状态时写盘与 fsync 不再占着数据锁，慢盘上 /auth 不再跟着卡。
- 设备上限 worker 先拿核心锁再改 xray.json，核心安装 / 升级 / 卸载途中不再重启 Xray。

## 2026-11-04 — 第十九批十项修复，门户 2.29

- `fix_cert_chain.sh` 只改 `tls:` 段里的 `cert:` 行并按字面替换：此前全文 sed，同前缀的 `key:` 路径一起被改坏，hysteria 起不来；新配置下起不来时自动恢复原配置。
- `fix_cert_chain.sh` 只接受叶证书与当前证书一致的 fullchain，多域名机器上不再换成别的域名的证书链。
- `fix_cert_chain.sh` 非 root 时拒绝实际修改（`--dry-run` 照常）。
- `fix_cert_chain.sh` `--config` 缺少取值时退出，不再死循环。
- `panel-join.py --format curl` 输出的每个值都按 shell 规则引用，节点名里的引号不能再拼出额外命令；不再原样打印管理员 JWT，改用 `$PANEL_ADMIN_TOKEN`。`--panel` 必须是 https。
- `panel-join.py` `listenHTTPS: 0.0.0.0:8443` 这类带主机的写法拼出正确的 api_url。
- `users/ip-deny` 拒收保留账号与带 zone 的 IPv6，IPv4 映射地址还原成 IPv4。
- adopt / refresh 不在门户状态锁内运行 qrencode：此前重装沿用门户时 /auth 最长卡 20 秒。
- 出口应用 worker 保存结果失败时不再整份回滚 data（此前会把同期删掉的用户救活、界面卡在「应用中」）。
- 核心更新 worker 结果落盘失败时不再让线程带着异常退出，结果照常显示。

## 2026-11-04 — 第十八批十二项修复，门户 2.28

- `reinstall-debian13.sh` 在用户输入 yes 确认之后才清盘：此前确认前就 wipefs，回答 no 时分区表已经没了。
- `reinstall-debian13.sh` 屏显与日志里遮掉新系统 root 密码。
- `alpine2debian.sh` 救援系统里手工配的静态 IPv4 写成静态地址，不再一律写 DHCP 导致重启后失联。
- `alpine2debian.sh` 判断默认路由改看输出（`ip route` 无默认路由时也返回 0），DHCP 会继续尝试后面的网卡。
- `alpine2debian.sh` 提示输入遇到 EOF 时给出明确错误，不再在 `set -eu` 下无声退出（含装完后的重启提问）。
- `alpine2debian.sh` `--disk` / `--mirror` / `--suite` / `--pwd` 缺少取值时报明确错误。
- `alpine2debian.sh` 分区未就绪的报错提示不再顺手执行 `partx`（反引号被当成命令替换）。
- 流量超额停用期间，1 号菜单「安装」与命令行 `install` 拒绝执行，不再重启服务绕过限额。
- 主监听端口被占时答 y 就地重选端口，而不是照样中止安装。
- AWG 菜单的各个提示在 EOF 时正常返回，不再被 `set -e` 静默杀掉或空转。
- AWG 混淆参数保证四类报文填充后的长度互不相同（此前约 0.9% 的参数组撞车）。
- CI 补上两个重装脚本及其测试的 `sh -n` / `bash -n` 语法校验。

## 2026-11-04 — 第十七批十项修复，门户 2.27

- 依赖安装：关键依赖先单独装、可选依赖逐个装。RHEL / Alma / Rocky 未开 EPEL 时，dnf 因找不到 qrencode 整批不装、jq 跟着缺而中止安装的问题不再出现。
- WARP 分流规则按域名层级排序：更具体的 `mail.google.com` 不再被先加的 `google.com` 吞掉。
- 出口列表在 `custom_outbounds` / `warp_rules` 损坏时照常返回，出口编辑器不再整块空白。
- 托管协议选端口时避开 gost 代理服务的端口：gost 停着时不再被新启用的协议占用。
- 用户专属连接弹窗只显示最后一次点击的结果：A 的晚到回包不再覆盖 B 的链接与二维码。
- 用户专属连接弹窗的设备上限与流量按用户表同一规则显示（不再出现「true IP」「NaN B」）。
- WARP 与 Reality 卡片丢弃晚到的旧状态回包，开关后不再被刷回旧状态。
- 「立即重启服务器」网络出错后按钮恢复可点。
- AWG 切换协议线 / 更新 / 删除客户端在请求期间禁用按钮，防止重复提交。
- Reality 重置密钥在请求期间禁用按钮，防止连续重置两次。

## 2026-11-04 — 第十六批十项修复，门户 2.26

- 证书自愈在 Caddy / 手工换证后会重载 Hysteria、Xray、AnyTLS、TUIC、gost：此前第二轮起永远看不到证书变化，服务一直握着旧证书直到过期。
- 流量超额停用期间，「重新修改配置」「WARP」「gost」菜单拒绝执行，不再重启服务绕过限额。
- 停用期间被关掉的 AnyTLS / TUIC 不再阻塞恢复：此前恢复每轮都失败、节点一直停着，Web 端也无法重新启用。
- 重新配置换了 Hysteria / 订阅端口后，收回旧端口的 ufw / firewalld 放行。
- 重选订阅端口时避开托管协议记下的端口，协议重新启用时不再撞车。
- AWG 换端口重装后收回旧端口的放行。
- AWG 客户端列表损坏时 peer-add / peer-del 拒绝执行，不再用空内容覆盖、删光全部客户端。
- 同域其它不合规范的 cookie 不再让管理员登录后立刻掉线。
- Web 与 API 建户使用同一密码规则：首尾带空白的密码直接拒绝，不再被静默截掉。
- 安装 Xray 时不覆盖不归本工具管理的 xray.service（如官方脚本装的 Xray）。

## 2026-11-04 — 第十五批十项修复，门户 2.25

- 端口跳跃的 OUTPUT 规则只重定向发往本机的 UDP：此前代理替用户访问远端 20000-40000 端口的 UDP（游戏、WebRTC、语音）全被截到本机监听口而断流。
- 导入证书（选项 2）拒绝过期 / 一天内过期的证书和不配对的私钥，回退自签而不是标成可信。
- 扫描本机证书（选项 4）跳过过期或私钥不配对的候选；SNI 必须合法且在证书上。
- 复用 Nginx / Caddy 已有证书时跳过过期证书。
- 通配符证书 `*.example.com` 可用于 `hy2.example.com`。
- `users/update` 不接受纯空白密码（与 create 一致）。
- `users/create` 的 `limit_bytes` / `used_bytes` 不能超过 int64，否则之后永远续不了期。
- `users/renew` 给不限流量的用户加流量时保持不限量，不再变成只剩本次加的量。
- 分享页的拒绝说明与准入判据同源，到期那一秒显示「服务已到期」。
- Xray 补 iplimit 路由时，首个出站就是托管黑洞也不会把黑洞复制成默认出站。

## 2026-11-04 — 第十四批十项修复，门户 2.24

- 重装沿用门户、刷新门户后重启服务时，旧进程退出前的保存不再把 adopt / refresh 刚写入的 API Key、登录凭据、机主密码盖回去（此前控制台重绑后立即 401）。
- 刷新门户时二维码在状态锁外生成，运行中门户的保存不再因此卡住 /auth 最长 20 秒。
- 缺少 `users` / `proxy_services` 的老 portal.json 刷新后补全的字段会真正落盘，门户不再因缺 users 拒绝启动。
- adopt 遇到 `users` 为 null / 列表、机主条目损坏时不再崩溃。
- client_meta.json 缺 `is_insecure` / `server_name` 时 prepare / refresh 不再 KeyError。
- 代理服务列表里的 IPv6 节点地址加上方括号，复制的 socks5:// / http:// 链接可用。
- AWG：首个客户端创建失败不再让已完成的安装报「安装失败」。
- AWG：首次安装失败回滚时执行 daemon-reload，不再总报「原状态恢复不完整」并留下事务目录。
- AWG：在 2.x 安装上 `install --line 3` 会重新生成不满足 3.x 的混淆参数，换协议线不再必然回滚。
- 完整卸载删除本工具创建的 ACME webroot（仍被其他 Nginx 配置引用时保留）。

## 2026-11-04 — 第十三批十项修复，门户 2.23

- AmneziaWG 客户端配置把 IPv6 也导进隧道（`AllowedIPs = 0.0.0.0/0, ::/0`），双栈网络上不再从本地出口泄露真实 IPv6。
- AnyTLS / TUIC 服务崩溃时不再写进订阅（整机超额停用期间照旧保留）。
- client_meta.json 的 `listen_port` 被改坏时，管理页、用户页和所有账号操作的页面重建不再 500。
- 手动导入证书时绑定域名必须合法：此前回车会退回公网 IP 并标成可信证书，链接 `sni=<IP>` 必然校验失败。DNS 不一致等提示在无人值守时读到 EOF 也不再让脚本静默退出。
- BBR 被 `/etc/sysctl.conf` 覆盖时指出冲突的那一行，不再一直提示「重启后生效」。
- AWG 连接地址必须真是主机：「...」「[:]」「[1.2.3.4]」等不再被接受（门户与 awgctl 两侧）。
- `hy2-awgctl qr` 先确认客户端存在，并校验存下的连接地址，与 client-conf 一致。
- `users/ip-deny` 的 ttl 为 Infinity / 小数 / true 时回 400，不再 500 或被静默截断。
- 代理服务 API 的错误回复不再带出内部异常里的文件路径（主动给出的说明照常返回）。
- `custom_outbounds` 为 null 或被改坏时，新增出站照常成功，不再 500。

## 2026-11-04 — 第十二批十项修复，门户 2.22

- 老版本 systemd（< 247）在申请证书之前就被拦下，不再先签完 ACME 证书（占 Let's Encrypt 配额）才中止。
- AmneziaWG 热添加客户端失败时按新配置重启接口，不再报「已创建」而客户端永远握不上手。
- 通过门户删除 AWG 客户端时延长连接死线，不再在等锁时被 30 秒死线掐断、重试又报「不存在」。
- AWG 的启动 / 停止 / 重启与客户端增删、更新串行执行。
- 内核缺少 `tcp_notsent_lowat` 等可选调优项时仍能开启 BBR，只是不写这一项。
- 证书文件存在但读不出有效期时，卡片显示「证书不可读」，不再显示温和的「到期时间未知」。
- 证书状态取不到时卡片说明原因，不再一直停在「检测中…」。
- 会话过期后后台轮询停止并提示刷新，不再每 2 秒发未认证请求、显示冻结的网速。
- users/list 缺 created_at 时报 0（未知），不再每次轮询都给一个新时间戳；`ip_limit: true` 报 0，与鉴权一致。
- 用户断开后网速立即归零，不再在 15 秒内继续显示断开前的速度。

## 2026-11-04 — 第十一批十项修复，门户 2.21

- `HY2_PRESERVE_PORTAL` 只接受 0 / 1：写成 `true` / `yes` / 带空格时，此前会静默重建门户（凭据、API Key、订阅地址全部重生成，除机主外的用户全部清空）。
- 门户收到 SIGTERM（重启、关机、自更新）时先把内存状态落盘：计量每 60 秒才写一次，此前最多丢一分钟流量，关机时还补算不回来。
- AmneziaWG 的 NAT 按隧道网段匹配，不再写死安装时的出口网卡：网卡改名或默认路由换网卡后，客户端不再出现「握手成功但上不了网」。SE 上在独立网络命名空间里验证了规则。
- 菜单 15 重启门户后确认它仍在运行，不再门户起不来也报「已重启」。
- 网页的「重启服务器」按钮在服务器拒绝时（有重型任务 / 会话过期）报错并恢复按钮，不再倒计时刷新、机器其实没重启。
- HEAD 请求按 GET 处理、不带正文，不再回 501（订阅管理器用 HEAD 探测时不再误报失效）。
- 网页安装 WARP 时，旧版 40000 端口的出站改在出站应用锁内迁移并原子落盘，不再由安装脚本在锁外 `sed -i`。
- 重置 Reality 密钥后没有新二维码时清掉旧的，不再让用户扫到旧 pbk。
- 核心版本读不出来时显示「读取失败」，不再显示「（最新）」并隐藏更新按钮。
- 计量的在线设备计数与采样时间在锁内一起更新，用户页不再偶发 500。

## 2026-11-04 — 第十批十项修复，门户 2.20

- `trafficStats.secret` 按原值读取：此前 `gsub(/[^0-9a-f]/,"")` 把手工改过的 secret（如 `AbCd-Efgh_123456`）截成 `bdf123456`，计量每次 401。install.sh 与 do_upgrade.sh 两处都已修改。
- 没装 WARP（wireproxy）时开启 WARP 返回 409，不再把默认分流域名导向没人监听的端口。
- 网页安装 WARP 在写入第一个 wireproxy 资产时才落归属标记，下载失败不再留下标记、导致之后误覆盖 / 误删机主自己的 wireproxy。
- 只由点组成的 user_id（`.` / `..`）不能再开户：分享链接会被浏览器折叠成机主订阅地址。已存在的这类用户仍可删除。
- 证书自愈在 config.yaml 指向的证书不存在时不改任何字段，不再退回旧自签证书、把订阅改成跳过校验。
- 自签证书缺 pin 时按实际在用的证书计算，不再固定读 `cert/server.crt`。
- 菜单 3 / `install.sh info` 在 ACME 节点上提示放行 TCP 80。
- 网页用户表单的中文错误回复声明 UTF-8，不再显示乱码。
- 网页用户表单在保存 / 同步阶段失败时回 500 并说明原因，不再一律回 400「Bad request」。
- 面板自更新成功后清掉上一次留下的「回滚失败」标记。

## 2026-11-04 — 第九批十项修复，门户 2.19

- 重建 Reality（开启、重置密钥）时在锁内重新取用户名单：此前锁外拍的快照可能包含等锁期间刚被撤销的用户，写回后他又能连 Reality，且不会再被撤销。
- 重新开启 Reality 时，保留的端口若已被 Caddy / Nginx 等占用会换一个，不再绑定失败报 500。
- Reality 已关闭时「重置密钥」返回 409，不再顺手把 Reality 重新打开、重新放行端口。
- 借 Nginx + certbot 已有证书：certbot 的 `live/` 目录是符号链接、私钥叫 `privkey.pem`，此前两者都没认出来，永远复用不上（SE 上实测）。
- 证书第一个 SAN 是通配符时，不再把 `*.example.com` 当成节点 SNI。
- 获取公网 IP 时，第一个源返回错误页会继续试下一个，不再直接报「无法获取公网 IP」。
- 网页安装 GOST 时先确认新二进制能在本机运行，跑不起来不会覆盖正在用的版本。
- 测速与解锁检测同一时刻只跑一轮，并发请求回 429，不再占满请求槽导致 /auth 拿不到槽。
- 控制台 API 里 `traffic_gb: true` 被拒绝，不再当成 1 GB 配额。

## 2026-11-03 — 第八批十项修复，门户 2.18

- 门户启动时发现 xray.json 的 clients 与 portal.json 不一致，会按 portal.json 重写并重启 Xray；此前只重启，Xray 重读的仍是旧文件，崩溃前刚开户 / 续费的用户一直连不上 Reality / VMess。
- GOST 生效判定只等实际写进 gost.yml 的端口：一条端口被改坏的代理不再让所有代理的增删都判失败并回滚。
- 一条 HTTPS 代理拿不到证书时只跳过它，不再让所有代理变更失败（包括删掉它本身）。
- `proxy_services` 为 null 或被改坏时，新增代理不再 500。
- 用户页与管理表里 `ip_limit: true` 显示为不限，与鉴权实际行为一致。
- 到期时间为 inf / NaN 时显示「到期时间无效」，与鉴权拒绝一致，不再显示「永久有效」。
- `hy2-awgctl peer-del` 遇到缺公钥的记录时重启接口把它断开，不再静默留着连接。
- 卸载会撤掉安装器登记的 acme.sh 续期（SE 上用 acme.sh 3.1.1 确认 `--remove` 行为）。
- 门户写的 BBR 文件带归属标记，卸载时删除；没有标记的文件保留。
- 代理详情的 URL / 格式 / 链接复制在剪贴板不可用时退回兼容方式。

## 2026-11-03 — 第七批十项修复，门户 2.17

- 核心升级（菜单与 `do_upgrade.sh core`）在重启后再确认 Hysteria 仍在运行：单元是 Type=simple，新核心不认配置或绑不上端口时 restart 照样返回成功，旧实现随即删掉回滚副本、报升级成功，节点崩溃循环且无法回滚。现在会回滚到本次旧核心。
- 重新启用已停用的协议时，保留的端口若已被别的服务占用会换一个，不再沿用后绑定失败、在对方让出端口前永远启用不了。
- 重新配置 / 重装时换成被 TUIC / AWG 等占用的新端口会被拦下；只有沿用 Hysteria 正在用的端口时跳过检查。
- 协议换端口后收回旧端口的防火墙放行规则（VMess / VLESS Encryption / AnyTLS / TUIC，与 Reality 一致）。
- 控制台读到的 AmneziaWG 运行状态改查真正的 systemd 单元 `amneziawg-server`，此前每台节点都显示停止。
- capabilities 遇到被改坏的协议端口时不再整体 500。
- 删除出站时，列表里有坏条目也能删掉，引用它的分流规则一并清除。
- 出站列表的「测出口」会带上 SOCKS5 账号密码，需要认证的出站不再总是探测失败。
- 重置 Reality 密钥后显示服务端的说明，不再写死「UUID 已重新生成并生效」。
- 代理详情里的单字段复制在剪贴板不可用时退回兼容方式，不再点了没反应。

## 2026-11-03 — 第六批十项修复，门户 2.16

- 用户超额或到期后仍在跑的流量照常记账：此前撤销延迟期间的流量从不进 used_bytes，续费后的第一次采样又被当作新基线，这段流量永久丢失。只有停用的用户不记账。
- WARP（wireproxy）同时走 IPv4 与 IPv6：使用 wgcf 下发的双栈地址和 `::/0`。此前只走 IPv4，解析到 IPv6 的分流域名连不上（SE 上用真 wgcf + wireproxy 实测）。install.sh 与网页安装都已修改。
- 调低用户的设备上限后，已在 Reality 上放行的多余设备会被拦下，不再一直在线。
- 端口跳跃的 IPv6 规则在开机时同样恢复。
- firewalld 规则写进默认区，不再写死 public：默认区是 drop / external 的机器上之前端口照样不通。
- 不限设备用户的 IP 记录会剪掉过期项，不再无界增长。
- 已删用户的计量记录在不再需要时清掉，不再随开号删号无界增长。
- 管理面板遇到限流（429）或会话过期（401）时给出可读原因，不再显示 JSON 解析错误。
- AmneziaWG 自动选端口改读 `ss` 监听表，不再用 socket bind 探测。
- 连接日志里出现不带端口的 IPv6 地址时，在线 IP 快照不再整体失败。

## 2026-11-03 — 第五批十项修复，门户 2.15

- Clash / mihomo 订阅里的 Reality 节点改用 mihomo 的字段写法（`tls: true`、`reality-opts`）：此前 mihomo v1.19.15 整份配置加载失败（SE 上用真 mihomo 校验）。
- 启用 VLESS Encryption 后 sing-box 订阅重新可用：sing-box 不支持这个协议，带 `encryption` 字段时整份 sing-box.json 加载失败，连 Hy2 节点一起不可用（SE 上 sing-box 1.14.4 校验）。sing-box 订阅里不再下发这一条，Clash 订阅照旧。
- 不带有效 key 的 API 请求单独限流，打满也不影响控制台的停用 / 删除。
- Web 失败请求按来源计数：拿到分享链接的人不再能让管理页和所有人的订阅更新都 429。
- 登录失败按来源计数（每来源 10 次 / 10 分钟，全局 200 次兜底），别人刷错误密码不再把机主锁在门外。来源取 Hysteria masquerade 写入的 X-Forwarded-For（v2.13.0 实测会覆盖客户端自带的值）。
- 门户访问凭据重建后，用旧密码登录的会话失效；分享链接不受影响。
- AnyTLS 端口被改坏时停用不再报错，面板状态与实际一致。
- 卸载时 AmneziaWG 移除失败会如实报错，并保留 `hy2-awgctl`。
- `hy2-awgctl resync` 新配置起不来时回滚到原配置。
- `hy2-awgctl peer-add` 失败（例如地址池满）不再留下含全部客户端私钥的备份文件。

## 2026-11-03 — 第四批十项修复，门户 2.14

- GOST 代理拒绝访问内网、云元数据与本机地址：此前买家拿到的 SOCKS5 / HTTP 代理能读 169.254.169.254，也能连本机的门户与 Xray API（SE 节点用真 gost 3.2.6 实测）。GOST 只按请求里的目标地址匹配，解析到内网的域名仍能穿过。
- AmneziaWG 客户端经隧道访问内网与云元数据的流量被丢弃，客户端之间互访不受影响。
- 手动导入证书时，不含任何证书的文件不再被当成完整证书链直接使用。
- `ip_limit` 写成 `true` 时 Hy2 与 Reality 都视为不限设备；此前 Hy2 限 1 台、Reality 不限。
- 开启 Reality 在线统计只保留一份备份，不再随每次改动累积；回滚重启失败时报告真正的失败原因。
- 出站、分流规则与 WARP 的变更重新能下发：此前每次保存都在写盘后报 500（NameError），配置写进 portal.json 却从未应用。
- 一条缺 domain 的分流规则不再让所有规则增删报 500。
- 机主账号的到期时间改为 9999-12-31；老节点上 2036-02-07 的旧值在 adopt 时一并改掉。
- 改用户密码（users/update，或 users/create 覆盖已有用户）后，用旧密码连着的 Hy2 会话会被断开。
- 退出登录在服务端作废会话：此前只清浏览器 Cookie，被复制走的 Cookie 在 30 天内照样能用。不带有效会话的登出请求不影响别人的登录。

## 2026-11-03 — 第三批十项修复，门户 2.13

- Xray 内网保护对域名目标也生效（`routing.domainStrategy` 设为 `IPIfNonMatch`）：此前用 `localhost.localdomain`、`localtest.me` 等解析到回环的域名能绕过拦截，访问本机门户、计量端口与云元数据（SE 节点用真 Xray 实测）。
- 网页安装 WARP 与 install.sh 用同一套归属规则：不再覆盖机器上别人的 wireproxy；写入归属标记，install.sh 卸载能把它清干净。
- `do_upgrade.sh portal` 自愈重写 client_meta.json 时保持 0600，主密码不再对本地用户可读。
- `do_upgrade.sh` 自愈按门户同一规则选 SNI：多域名证书不再把 SNI 换成另一个域名，第一个 SAN 是通配符时也能自愈。
- client_meta.json 是合法 JSON 但不是对象时，证书自愈安静跳过，不再每 30 分钟报错一次。
- Reality「重新生成密钥对」的提示改正（用户 UUID 不变，只需更新 pbk）；节点停用期间重置时如实说明新密钥在恢复后生效。
- portal-access.json 被截断或写坏时，管理页仍能打开。
- 门户地址与订阅地址里的 IPv6 主机加上方括号，控制台存下的门户地址可以正常解析。
- 借 Nginx 签发证书时，签发成功但复制证书失败，会撤掉新增的验证配置，不再留下无归属的站点。
- 安装 Xray 核心前先确认新二进制能运行，跑不起来不会覆盖正在用的旧核心。

## 2026-11-03 — 第二批十项修复，门户 2.12

- 撤销用户时若某个协议刚被停用，clients 不再被写进计量 API 入站（之后启用任何协议都会失败）。
- 停用 VMess / VLESS Encryption 保留 ws_path、密钥对与端口（只标 `enabled: false`）；再启用不再换参数，已发订阅继续有效。
- 已在 8443 等内置黑名单端口上服务的协议，重置密钥 / 重启开关时不再被挪到别的端口。
- 首次启用 VMess / VLESS Encryption / AnyTLS 时，默认端口（2087 / 2088 / 2096）也要查监听表，被占用就换一个，不再撞车回滚。
- `hy2-awgctl` 拿到操作锁后不再吞掉 stderr；AWG 出错时门户能看到真实原因。
- `hy2-awgctl` 下载有总时长上限，且 curl 不再继承锁；下载卡住不会永久占锁。
- Hysteria 服务端日志级别默认改回 `info`：官方核心没有 `/online/ips`，在线 IP 要靠 journal 的 INFO 行重建，`error` 级下设备上限会退化（SE 节点实测）。
- 安装 / 重装时先取门户整包再写 config.yaml；取不到时现有配置保持原样，不会让鉴权指向没人监听的端口。
- 菜单 2 更新核心时不再静默覆盖带 `+` 的定制核心；确需替换请 `export HY2_ALLOW_CUSTOM_CORE_REPLACE=1`。
- ACME 域名与通知邮箱按主机名 / 邮箱格式校验（含 `HY2_DOMAIN` / `HY2_EMAIL`），不再能把引号、分号、换行写进 config.yaml / nginx / Caddy 配置。

## 2026-11-03 — 十项修复，门户 2.11

- 网页自更新清理旧备份时只认门户六个文件的 `.bak-*`；此前第 4 次自更新会删掉 install.sh 改配置前留的 portal.json / client_meta.json / config.yaml / 证书快照。
- `anytls.json` 不在但 sing-box 仍在运行时，不再把撤销当作已完成（与 TUIC 一致），停用 / 到期 / 删除的用户不会继续用 AnyTLS 连。
- 用户详情弹窗里永久用户不再显示成 1970-01-01 到期。
- `panel-join.py` 按门户同一规则取主机名（自签用 public_ip，可信证书用 server_name），不再输出 `https://<端口>`；取不到主机名时退出码 3。
- 整机流量超额停用期间，AWG 的启动 / 重启 / 更新 / 切换协议线返回 409，不再把停用的 AWG 拉起来。
- 一条密码不是字符串的旧用户记录不再让管理页渲染失败。
- `fix_cert_chain.sh` 能读带引号的 `tls.cert`（install.sh 就是这样写的）。
- peers.json 里有坏条目时，AWG 客户端配置与二维码仍能下载。
- 停用期间在网页更新 Hysteria 核心：新核心保留，恢复节点时生效，不再被回滚并报「新核心未成功加载」（与 install.sh 一致）。
- 管理页与客户页的状态徽标取自同一准入判据；`/auth` 拒绝的坏记录不再显示「正常」。
- 启用 VMess / VLESS Encryption 不再自锁挂起；此前请求永远不返回，核心锁一直被占，之后每轮撤销都失败，停用 / 到期用户一直能连，直到门户重启。
- 用户记录被写成 null / 0 / 空串 / 空列表时，Reality / VMess / VLESS Encryption / AnyTLS / TUIC 不再给它可用身份（`/auth` 本来就拒绝）。
- REST API 收到含孤立代理项的 JSON 字符串时返回 400；此前它会让之后所有的落盘都失败，直到门户重启。
- AnyTLS / TUIC 配置文件丢失而服务仍在运行时：只有确有人要收回才报「无法确认」，不再让开户 / 续费全部 503；停用操作在这种状态下也能真正停掉服务。

## 2026-11-02 — /auth 按来源限流，门户 2.10

- `/auth` 的失败桶与速率桶改为按 Hysteria 鉴权体里的 `addr` 分桶（IPv4 单地址、IPv6 按 /64），旧实现是进程全局桶：任何人 60 秒内用错误密码连 30 次，全节点合法用户都被回 `Auth service busy`。全局只保留每秒 500 次的兜底，桶数上限 4096、淘汰最久未活动者。返回格式不变。
- 门户监听 backlog 从默认 5 调到 128（实测开机以来溢出 208 次）。
- Hysteria 服务端日志级别默认 `error`，写在 `hysteria-server.service.d/loglevel.conf`（`HYSTERIA_LOG_LEVEL`）；安装前 `export HY2_LOG_LEVEL=info` 可覆盖，重装时保留已有 drop-in。（2026-11-03 已改回默认 `info`，见上方条目。）
- 新增按来源限流、IPv6 归并、全局兜底、桶上限、backlog 与日志 drop-in 回归测试。

## 2026-10-12 — 可核验批量更新与 Hy2 在线实例统计

- 门户更新支持固定到不可变提交 SHA；GitHub API、jsDelivr、raw 三条回退源使用同一提交，杜绝更新途中 main 漂移。
- 同节点门户更新加互斥锁，重复下发明确返回 409，不再并发替换鉴权程序。
- 真实计量同时读取 Hysteria `/online`，单独返回 Hy2 客户端实例数；读取失败保持未知，不伪装成 0，也不冒充 Reality/在线 IP。
- 用户状态在到期、停用之外同时考虑真实流量配额，避免列表显示“启用”但新连接已因超额被拒。
- 新增不可变来源、并发更新锁、在线实例与未知状态回归测试。

## 2026-10-12 — 防止新面板混装旧计量模块

- 实机确认旧运行时强制等待未安装的 Reality，并且没有同步用户累计，造成 Hy2 采样成功但页面仍显示“计量未就绪 / 0 B”。
- 安装、Web 更新和运行时检查计量核心/运行时修订号，拒绝语法正确但接口过时的缓存文件。
- 终端更新先下载并校验完整六文件，再备份落地；获取失败保持整包不变，写入失败恢复旧包。
- 未启用来源不再污染计量健康摘要；升级继续沿用旧计量累计与游标，不重复计费、不清零。
- 新增历史数据迁移、缺 Xray、模块版本一致性和终端更新失败不改文件的回归测试。

## 2026-10-12 — 修复 ACME 证书状态误报

- 面板读取内置 ACME 实际缓存，不再错误读取自签模式的 `cert/server.crt`。
- 支持默认目录、`acme.dir` 相对/绝对路径、同进程环境变量覆盖，以及 Let's Encrypt、ZeroSSL、自定义 CA；只选择配置域名与 CA。
- ACME 证书未生成时保持缺失状态，不使用旧自签证书掩盖失败；TLS、自签模式保持原行为。
- 原路径随自动续期继续生效，无需复制证书或重启 Hysteria。
- 新增 12 项路径、缺失、续期与兼容性回归测试。

## 2026-10-12 — 修复真实流量统计链路

- 真实累计同步至用户用量，统一页面、API 与鉴权配额检查；旧值保存到 legacy_auth_value，不混入新计量窗口。
- 实时速率按实际采样间隔计算，分来源合并，空闲归零；页面累计用量随轮询更新。
- 未安装 Xray 时不要求 Reality 统计可用；采集未就绪在页面明确提示。
- 持久化失败同时回滚用户用量与计量游标，失败采样不发布速率。
- 新增累计、配额、来源、速率、重启、回退及保存失败回归测试。

# 变更记录

## 未发布

### 新增：TUIC v5 通道（2026-10-31）
- 由独立的 sing-box 进程 `hy2-tuic` 承载（配置 `/etc/hysteria/tuic.json`），与 AnyTLS / Xray 互不影响启停。
- 需要域名与可信证书；UDP 端口自动从 41000-49999 选取，避开 Hy2 端口跳跃区间，云安全组需放行。
- 每个用户的 UUID / 密码由节点 secret 派生；停用、到期、超额、删除同步收回，整机超额停用一并停服。
- 订阅（Clash / sing-box url-test）、`tuic://` 直链、REST API 的 `tuic_uri`、核心管理页与卸载流程同步支持。

### 新增：AnyTLS 通道与核心管理页（2026-10-28）
- AnyTLS 由 sing-box（`hy2-anytls`）承载，需要域名与可信证书。
- 新增「核心管理」页：集中查看各核心的版本与服务状态，Xray / sing-box 可在此安装、卸载（仍有协议在用时拒绝卸载）。

### 新增：跨节点统一设备上限（2026-10-30）
- `POST /api/v1/users/ip-deny`：控制台把各节点合并后超出总名额的 IP 下发到每台节点，整份替换、带 30-3600 秒有效期。
- Hy2 在 `/auth` 拒绝被拦 IP，新加入且在线的 IP 踢下线一次；Reality 并入 iplimit 黑洞规则。只存内存，过期或重启即失效。

### 增强：80 端口被 Nginx 占用时自动借 Nginx 签发证书（2026-10-29）
- 域名已有站点时用 acme.sh `--nginx` 模式，原站点配置不改动；没有时新增独立验证配置并走 webroot。
- 现有 Nginx 配置本身有错时直接放弃，不碰；签发失败撤掉新增的验证配置。续期后自动重启 Hy2 / Xray / AnyTLS / TUIC。

### 增强：可选 GitHub token（2026-10-28）
- 把无权限 token 写入 `/etc/hysteria/github-token`（0600），面板与安装脚本只在访问 `api.github.com` 时带上，避免匿名 60 次/小时额度被同机程序耗尽导致版本检测失败。

### 增强：自定义出站页改版（2026-10-31）
- 模式切换并入标题栏，出口探测与出站列表并排，分流规则在全局模式下变灰。
- 新增出站支持粘贴 `socks5://`、`http(s)://`、`user:pass@host:port`、`host:port:user:pass` 自动填写，类型按钮选择，名称自动生成，保存前可「测试连通」；编辑时锁定名称。

### 增强：证书页明确显示自动续期方式
- 内置 Hysteria ACME 证书显示“到期前自动尝试续期”，并提醒续期依赖域名解析与验证条件正常。
- 自签证书明确提示不会自动续期；外部/手动证书提示由 Caddy、acme.sh 等外部任务负责。
- 增加内置 ACME / 自签续期状态分类回归测试。

### 修复：换证后 clash/sing/二维码端点仍发旧节点（真机容器演练才发现）
- **发现方式**：在**干净的 Debian 12 容器**里从头装一遍（systemd 252 / Debian 12，
  走菜单 1 + 一路回车，13.1 秒装完），然后模拟 Caddy 续期覆盖证书，观察四个出口。
- **症状**：换证后自愈确实把 `client_meta.json` 修对了，但四个出口**不一致**：
  ```
  meta / portal.json / 页面直链 / sing-box.json = round2.example.com   ✅
  clash.yaml 端点                = newnode.example.com  ❌
  ```
  用户「扫二维码导入」或「下载配置」拿到的仍是换证前的旧节点 → `CRYPTO_ERROR 0x150`，
  而面板看起来一切正常。
- **根因**：`selfheal` 跑在**另一个短命进程**里（systemd timer / path unit 调
  `portal.py selfheal`），把修好的产物写进 `portal.json`；而长期运行的门户进程持有的
  `data` 是**启动时的内存快照**，对这些磁盘写入一无所知。
  页面之所以正确，只因`subpath==''` 分支恰好会调 `regenerate_page()`；
  而 `clash.yaml` / `sing-box.json` / `qr.svg` 直接读 `data[key]`。
- **修法**：这三个下载类端点在吐数据**之前**先 `regenerate_page()`。
- **注意**：这不是上一条「`sync_download_artifacts` 只在 prepare 写过」的重复 ——
  那条修的是「refresh 不更新 clash/sing/qr」，这条修的是「即使 refresh 写了磁盘，
  运行中的进程也读不到」。两条都必须修，缺一个都会继续发旧节点。
- **实测**：修复后同一演练，四个出口全部 = `round2.example.com`。
- **回归**：新增 `test_download_routes_regenerate_before_serving`（纯静态检查，
  不依赖运行时，两平台都跑；变异测试确认能抓到回退）。

### 修复：小白安装链路全面排查（2 个严重安全漏洞 + 8 个装不上的坑）
本轮做法：静态审查 `install.sh` 与 `portal.py` 两条链，**逐条在测试机 `se` 上实测复现**
（不是纸面推断），确认后再修，每条都补了回归用例。

#### 🔴 严重：`/auth` 无限流 = 公网可无限爆破密码
- **实测证据**：原注释写「来自 127.0.0.1 豁免限流」，但 `config.yaml` 的 masquerade 把
  **公网 HTTPS 流量代理进本机 127.0.0.1:PORTAL**（`type: proxy → http://127.0.0.1:PORT/`），
  于是公网攻击者打到的仍是这个 loopback 端口，那条假设根本不成立。
  用正确 SNI 打 masquerade 端口：`/auth` 返回 **200**，连发 20 次**全部放行**，
  且四种可区分回复（`User not found` / `inactive` / `expired` / `Traffic quota exceeded`）
  构成完美的密码 oracle。
- **修法**：新增 `auth_rate_limited()`（1 秒 20 次的速率桶 **+** 60 秒 30 次的失败桶，
  叠成两层——只限速率挡不住每秒 1 次的低速爆破），失败也计数；拒绝时用与成功路径
  同形态的 200 + JSON，不给爆破者区分信号。已装机器**无需任何操作**即生效（升级 portal）。
- **实测**：修复后连发 30 次 → 前 20 次正常、后 10 次被拦；**正确密码 3 次仍全部
  `ok: true`**，确认不会误伤真实客户端。

#### 🔴 严重：`/api/v1/node/meta` 把机主密码送给了低权限 api_key
- **实测证据**：该端点原样返回整个 `client_meta.json`，其中含 `auth_password` 与
  `obfs_password`。而 `api_key` 是**低权限**凭据（页面文案自己写着「权限较低，够不着门户
  网页端」），文档还建议把它发给商城/自动化脚本 —— 等于用低权限凭据换到无限流量、
  永不过期的机主密码。已实测确认两个密码都被返回。
- **修法**：改成白名单（对齐 `capabilities` 既有做法）。
- **实测**：修复后返回的键只剩
  `cert_type / hop_port_range / is_insecure / listen_port / public_ip / server_name / subscription_port`，
  真实密码字符串不再出现在响应里；运维需要的非敏感字段全部保留。

#### 装不上的坑（按严重度）
1. **DNS 预校验把安装直接杀掉**：`verify_domain_resolves_to_this_host` 返回 1/2 时的
   **裸调用**在 `set -eo pipefail` 下当场终止 —— 下面那句「仍要继续申请 ACME 证书吗?」
   是**死代码**。实测 exit=2。域名刚买、A 记录还没生效（本该是最常见的场景）时，
   新手看到红色报错后脚本静默退出，只能重装。改为 `|| dns_rc=$?`。
2. **GitHub API 失败时回退分支不可达**：`install_binary` 的版本获取是命令替换里的 curl，
   失败即终止（实测 exit=6），专门为「api.github.com 被墙」写的直链回退形同虚设 ——
   而这恰是本工具用户最常见的处境。`install_gost` 同一处同样的坑，一并修。
3. **`get_public_ip` 兜底 `127.0.0.1`**：函数**永远返回 0**，所以所有 `|| exit 1` 都是死代码；
   更糟的是把 `127.0.0.1` 当公网 IP 写进 `client_meta.json`、印在信息页 URL 上。
   用户节点「看起来装好了」但订阅/二维码指向 `127.0.0.1`，永远连不上且毫无提示。
   改为取不到就**报错并中止**，并显式拒绝回环/私有地址。
4. **菜单 4「重新修改配置」静默换掉所有凭据**：`RANDOM_PASS` / `OBFS_PASSWORD` 原先
   无条件重新随机 —— 用户只想改个端口，所有已发放客户端立刻失效；`prepare()` 还会按
   只剩机主的 users 表重建 `portal.json`，**商城开的子账号直接消失**；
   全仓库**没有任何一处 .bak**。现在：默认**沿用旧密码**、改配前留带时间戳的快照、
   菜单里明确告知后果并要求确认。
5. **选证书方式 4 无退路**：`select_local_certificate` 失败即终止安装（机器上只有叶证书时
   必然发生），而自签本来是菜单里的合法选项。改为自动回退自签。
6. **`install_dependencies` 装完不校验**：缺 `jq` 这类致命问题要等到几百行后第一次调用才炸，
   用户看到的报错完全看不出所以然。改为逐个校验关键依赖并给出可直接复制的安装命令；
   `qrencode` 缺失只降级提示。
7. **订阅端口分配失败会写出 `listenHTTPS: :`**：python 缺失或 100 次都撞占用端口时，
   命令替换失败被 set -e 变成 traceback。改为判空 + 明确报错。
8. **acme 域名/邮箱未加引号**：`SERVER_NAME` 里出现空格或 `#` 会被 YAML 解析成另一个值、
   或把 `#` 之后整行当注释吃掉 → hysteria 语法错、服务反复重启，错误信息指不到输入框。

#### 装了但用不了
9. **换证后二维码与下载配置仍是旧节点**：`clash`/`sing`/`qr` 三个键**只在 `prepare()` 里写过**，
   `refresh()` / `regenerate_page()` 重算出的 clash/sing 只喂给 `page_html` 就丢弃 ——
   页面文本框显示新 sni、二维码和「下载配置」却是换证前的旧节点，扫了码立刻
   `CRYPTO_ERROR 0x150`。抽出 `sync_download_artifacts()` 三处统一调用（qr 失败时**保留旧图**
   而不是清空成白框）。
10. **`prepare()` 遇缺 `qrencode` 直接崩**：`check=True` 让一个可选二维码能弄崩整个安装。
    改为降级为空，并修掉随之暴露的过时断言。
11. **本地化 locale 让两处功能静默失效**：`ping` 与 `date -d` 的输出被正则/`date` 解析，
    但全文件**没有任何 `LC_ALL`**。实测 `zh_CN` 下测速丢包率解析不到、`de_DE` 下连 avg 都
    解析不到；`LC_TIME` 非 C 时 `date -d` 解析英文月份失败 → 证书倒计时退化，
    而前端**没有 `unknown` 分支**，会显示成「● 正常 · null 天后到期」的**绿色假象**。
    两处钉 `LC_ALL=C` + `ping -n`，前端补 `unknown` 分支与对应告警文案。
12. **自签模式门户标题显示伪装域名**：`<h1>` 用的是 `server_name`（自签时是 `www.bing.com`
    这个诱饵域名），全页最大字号那行偏偏是错的。改用真实 `host`，并把伪装 SNI 单独标注。
13. **网页「创建用户」静默覆盖同名用户**：无条件赋值导致密码被改、**`used_bytes` 归零**
    （已购流量凭空消失）、有效期重算，而用户拿到 200 成功响应。改为 409 拒绝并回显密码尾号。
14. **非 ASCII `Authorization` 头打崩请求处理**：`hmac.compare_digest` 对非 ASCII str 抛
    `TypeError` → 连接被掐断、浏览器只见通用错误，还分不清是鉴权失败还是服务端坏了。
    补 `isascii()` 前置判断。
15. **主监听端口从不查占用**：脚本明明有现成的 `port_owner()`（80/443 检测在用），主端口却
    从没查过；撞上占用时 hysteria bind 失败、服务反复重启，错误信息指不到「端口被占」。
    补检测 + 报出占用进程名。
16. **卸载先问 AWG 再问主确认**：用户对第一个破坏性问题答 `n` 之后，却已经对另一个组件
    做了表态；两个 `read` 也都没有 `|| true`。改为先问主确认。
17. **信息页在菜单 3 / `info` 下打印空的 `TCP`**（`HY2_SUB_PORT` 压根没被赋值），
    新手以为安装漏了东西。改为从 URL 提取端口。

#### 回归
- 新增 `tests/test_novice_install_audit.py`（27 例）：shell 侧**抽取 install.sh 里的真实函数
  真跑一遍**（验证 set -e 下的可达性、兜底、备份、密码复用），python 侧**真起一个 portal**
  验证限流 / 脱敏 / 下载产物同步 / 非 ASCII 头，另有仓库不变量防回退。
  测试机 se（Linux）全绿，本机（Windows）跳过缺 bash/jq 的 7 例。
- 顺带修好 `tests/test_meter_config.py` 的两处**平台假设**（`pwd -W`、`'/'→'\\'`），
  它此前在 Linux 上是「必失败」的；现在两平台 8/8 全绿。

#### 真机容器演练（`tests/rehearsal/`，可复现）
在干净 Debian 12 容器（systemd 252）里从头装一遍，**每步单独计时、逐份留日志**：
- **安装 13.1 秒**完成，`hysteria-server` / `hysteria-portal` 均 active，
  hysteria 自己的日志证实三个监听全部起来（主端口 / trafficStats / masquerade HTTPS）。
- **真实客户端自连成功**：用节点自身凭据起 hysteria 客户端，
  日志出现 `connected to server`，经其 SOCKS5 请求外网拿到出口 IP `13.63.71.232`，
  与节点公网 IP 一致 —— 证明 TLS + pin + salamander obfs + 鉴权整条链真的通。
- **真实计量在工作**：`/traffic` 返回 `{"user":{"tx":4271,"rx":12729}}`。
- **换证自愈 1 秒内完成**，四个出口最终一致（本条修复的直接来源，见上）。
- 日常操作（菜单 3 / `status` / `info` / restart / 菜单 11 / 卸载回答 n 取消）全部正常。
- 演练脚本：`tests/rehearsal/{harness,stage1-interactive,stage2-usability,
  stage3-daily-ops,stage4-certrotation}.sh`。

### 增强：证书状态卡片 + 到期前告警（把静默的「证书过期」变可见）
- **动机**：上一条把「证书被换掉」修成了自动对齐，但**证书过期**这件事仍然是静默的 ——
  自愈只对齐信任模型、不会去续期证书。而「昨天还好好的、今天突然连不上」这类报障里，
  最高频的真凶就是证书过期/续期失败，用户却只能在**掉线之后**才发现。
- **修法**：
  1. `portal.py::cert_status()` —— 以门户实际在用的那张证书为唯一事实来源，输出
     CN / SAN / 签发方 / notBefore / notAfter / 剩余天数 / 判级，并读出自愈痕迹。
     判级阈值提为常量 `CERT_EXPIRY_WARN_DAYS=30` / `CERT_EXPIRY_CRITICAL_DAYS=7` ——
     界面文案、API 返回、日志措辞共用同一组数字，避免「界面说 10 天、日志说 30 天」。
  2. 新端点 `GET /cert-status`（Basic 鉴权，与其它状态端点一致），额外返回
     `live_server_name` 与 `meta_matches_cert` —— 直接告诉用户「订阅用的 SNI 与证书
     实际覆盖的域名是否一致」，这是漂移是否复发的一眼判据。
  3. `capabilities.extras.cert` 同步带出摘要（Bearer 通道），主面板可在节点列表里
     把临期节点提前标出来，而不必等用户报障。该字段异常一律吞掉（退化成 `{'ok': False}`），
     绝不拖累主面板拉全量状态。
  4. 门户新增「🔐 证书状态与到期提醒」卡片：剩余天数 + 到期时刻 + CN/SAN/签发方/
     证书类型/订阅 SNI/pin，四档告警条（已过期 / 剩 ≤7 天 / 剩 ≤30 天 / 元数据不一致），
     并显示「最近一次自动对齐」时间与累计次数 —— 让静默发生过什么变可见。
  5. 自愈发生时写 `cert-selfheal.json` 痕迹（时间/次数/变更字段），由卡片展示。
- **顺带收敛一处隐患**：证书解析统一走 `_resolve_live_cert()` —— 自愈与界面显示
  必须读同一张证书，否则会出现「卡片显示 A、自愈修 B」这种更隐蔽的不一致。
- **实测证据（测试机 se，真实节点 + 真实 HTTP 鉴权）**：
  - 真实 LE 证书：`expires_in_days=89`、`warn_level=ok`、`meta_matches_cert=true`；
    `capabilities.extras.cert` 同步返回。
  - 注入 5 天到期证书：`warn_level=critical`、正确识别为自签 —— 告警链路生效。
  - 篡改 meta 触发自愈后：`fields=["server_name"]` 落盘、`healed_at` 显示为
    「2026-10-09 00:21」、`meta_matches_cert` 转回 true；再触发一次 `heal_count`
    不变（幂等）。
  - 真实页面（Basic 鉴权取回 136KB HTML）7 个卡片 id 全部存在，CSP 头正确放行新脚本。
- **回归**：`tests/test_cert_trust_heal.py` 扩到 26 例（新增 cert_status 4 例：
  正式证书字段、阈值判级用真证书+打补丁 time 走真实代码路径、证书缺失、摘要不抛异常；
  端点鉴权、卡片 11 个 id、JS 接线、CSP 仍覆盖新脚本等不变量）。
  `PORTAL_VERSION` 2.3 → 2.4。

### 增强：证书一致性自愈常驻化（定时 + 事件双保险，覆盖外部续期）
- **动机**：上一条修复只在**安装 / 手动刷新**时对齐信任模型。若证书由**外部**程序
  续期（Caddy 抢证、`acme.sh --cron` 等），换证当下没有任何本项目的代码被触发 ——
  用户不点「刷新」就一直带着旧 sni，表现为「都换正式证书了还 CRYPTO_ERROR 0x150」。
- **修法**：
  1. `portal.py::selfheal()` —— 独立的轻量入口。只在**检测到漂移**时才动盘：
     先修 meta，meta 真变了才顺带 `refresh()` 重生成 portal.json 里的页面
     （避免每 30 分钟无谓重写大 JSON、也让门户 mtime 不再无意义地变）。
  2. `portal.py` CLI 新增 `selfheal` 子命令；`refresh()` 也补上 `sync_cert_trust`
     （原先只有 `sync_pin`，等于手动刷新也修不全四个字段）。
  3. `install.sh::setup_cert_selfheal()` 装三个单元：
     - `hy2-cert-selfheal.timer`（`OnUnitActiveSec=30min`）—— 兜底扫，覆盖任何换证方式；
     - `hy2-cert-selfheal.path`（`PathChanged=<证书目录>`）—— 换证落盘即刻触发。
       盯**目录**而非单文件：Caddy/acme.sh 续期是「写新文件再 rename 覆盖」，
       单文件 `PathChanged` 在 rename 场景下可能因 inode 变化而漏触发。
     - `hy2-cert-selfheal.service`（oneshot，执行体只调 `portal.py selfheal`）。
  4. 老装机无需重装：`refresh_portal()` 与 `do_upgrade.sh portal` 都会幂等补齐单元。
  5. `uninstall_all()` 清理 timer / path / service 与执行脚本。
- **顺带修掉两个真坑**：
  * **未知子命令不再落进 `serve`**：旧版门户没有 `selfheal`，`python3 portal.py selfheal <meta>`
    会掉进 `else: serve(...)` 分支，于是「自愈」实际去**启动第二个门户进程**
    （实测还伴随无关的 `KeyError: 'auth_hash'`），而调用方只看到「命令跑过了」。
    现在未知子命令显式报错并 `exit 2`。
  * **自愈脚本不再吞掉 stderr**：原来 `>/dev/null 2>&1 || true`，失败完全无痕 ——
    「服务显示成功、其实啥也没修」又是本项目最忌的静默降级。现在输出进 journal，
    并在 portal.py 缺 `def selfheal(` 时明确记「版本过旧，请升级门户」。
- **实测证据（测试机 se，模拟 Caddy 续期）**：把证书换成 `CN=www.bing.com` 自签、
  meta 仍记 `se.zy3a.com/custom`（漂移），`touch` 证书目录后
  path unit **自动触发**并自愈为 `self_signed/www.bing.com/true`，
  `pin_sha256` 与证书真实 SHA-256 指纹逐字符一致，journal 留痕完整；
  再触发两次均零写入零日志（幂等）；换回真实 Let's Encrypt 证书后自愈**反向**修正为
  `custom/se.zy3a.com/false`。`hysteria-portal` / `hysteria-server` /
  `hy2-cert-selfheal.timer` / `hy2-cert-selfheal.path` 全部 active。
- **回归**：`tests/test_cert_trust_heal.py` 扩到 18 例（新增 selfheal 入口 3 例 +
  严格 CLI 1 例 + 版本守卫标记一致性 1 例 + 定时/事件单元不变量 1 例），
  测试机 se 上 18/18 绿。两个新坑都用变异测试验证过用例能抓到。

### 修复：真实计量从未启用（`install.sh` 从不写 `trafficStats`，portal 静默降级）
- **现象（真实故障）**：装完后仪表盘「真实计量」永远显示「未开始计量」，
  `/traffic-speed` 恒为 `0`，`users/list` 的 `measurement_ok` 恒为 `false`，
  而安装过程**看起来完全成功**——是本项目最忌的静默降级。
- **根因链**：`install.sh` 生成的 `config.yaml` **从来没有 `trafficStats:` 段** →
  portal 启动时 `usage-meter-config.json` 缺失 → `真实计量未初始化: FileNotFoundError`
  → `usage_meter=None` → `poll()` 从不运行 → speed_tracker 为空 → `/traffic-speed` 返回 0。
- **修法**：
  1. `generate_server_config()` 生成 `METER_SECRET`（`openssl rand -hex 16`）并把
     `trafficStats: {listen: 127.0.0.1:19996, secret: ...}` 写进配置模板。
  2. `portal_ensure_py()` 由「缺 secret 就 `log_warn` 后继续」改为**幂等补写 + 硬失败**：
     补不上就 `return 1`，拒绝以静默降级的方式继续安装。
  3. `do_upgrade.sh portal` 路径同样幂等补写 `trafficStats` 并重建
     `usage-meter-config.json`（老装机在线升级也能修好）。
- **实测证据（测试机 se）**：修复后 `/traffic` 返回 `{"user":{"tx":3297,"rx":92021}}`，
  `/traffic-speed` 返回 `rx=26310.67`，`measurement_scope` 变为
  `since_measurement_started`（此前为 `unavailable`）。
- **回归**：新增 `tests/test_meter_config.py`（8 例，含动态执行真实
  `do_upgrade.sh` 自愈片段的用例）。

### 修复：证书信任模型漂移导致 `CRYPTO_ERROR 0x150`（`sync_pin` 只管 pin）
- **现象（真实故障）**：证书文件在安装后被带外替换（Caddy 抢证续期、手工 `cp`、
  菜单 4 只换证书没重跑 `generate_server_config`）后，客户端连不上，
  只能看到笼统的握手失败；用错误 SNI（如 `www.bing.com`）连接时报
  `CRYPTO_ERROR 0x150`。
- **根因**：`client_meta.json` 的 `cert_type` / `server_name` / `is_insecure` /
  `pin_sha256` 是**安装那一刻**写死的。证书被替换后四个字段同时与真实证书漂移
  （实测：config 用 `CN=se.zy3a.com` 的真 Let's Encrypt 证书，meta 却仍是
  `cert_type=self_signed / server_name=www.bing.com / is_insecure=true /` 旧自签 pin），
  面板于是把 `sni=www.bing.com` 发给客户端。而既有的 `sync_pin()` **只修 pin，
  从不碰另外三个字段**，自愈永远不会发生。
- **修法**：以**证书文件本身**为唯一事实来源，新增幂等自愈：
  1. `portal.py::sync_cert_trust()`——读 `config.yaml` 的 `tls.cert`
     （相对路径显式相对配置目录解析；acme 模式退回 `cert/server.crt`），
     由 `CN`/`SAN`/`issuer==subject` 推断
     `cert_type` / `is_insecure` / `server_name`（SAN 优先）/ `pin_sha256`，
     仅在漂移时写盘。已在 `prepare()` 中**先于** `sync_pin()` 调用（顺序有依赖：
     `sync_pin` 需要正确的 `is_insecure` 才决定 pin 去留）。
  2. `install.sh::sync_cert_meta()` 做同样的事，挂到 `refresh_portal()`；
     `do_upgrade.sh portal` 内联同一段自愈。
- **踩坑记录**：
  * 证书路径必须**相对配置目录**解析，否则 `-f`/`.exists()` 拿进程 CWD 判、永远失败
    （`portal.py` 与 `install.sh` 两侧各踩到一次）。
  * jq 的 `//` 把布尔 `false` 当 `null`，`.is_insecure // empty` 会把 `false`
    变成空串 → 自愈每轮都判成漂移、反复写盘。改用
    `if has("is_insecure") then (.is_insecure|tostring) else "" end`。
  * 解析证书不能用一次 `openssl x509 -subject -ext subjectAltName -issuer` 再切字符串：
    SAN 块夹在 subject 与 issuer 之间，按 issuer 切会把 SAN 并进 CN。改为分别调用。
- **实测证据（测试机 se，真实漂移状态）**：自愈前
  `cert_type=self_signed, server_name=www.bing.com, is_insecure=true, pin=8037cef0…`；
  自愈后 `cert_type=custom, server_name=se.zy3a.com, is_insecure=false, pin=""`，
  门户输出的 URI 变为 `…@se.zy3a.com:19906?sni=se.zy3a.com…`（此前是
  `sni=www.bing.com`），且二次运行确认为 no-op（幂等）。
- **回归**：新增 `tests/test_cert_trust_heal.py`（10 例：`portal.py` 侧 4 例 +
  真实执行 `install.sh` 自愈片段的 shell 侧 4 例 + 仓库不变量 2 例；
  在测试机 se 上 10/10 绿）。已用变异测试验证新用例能真正抓到上述两个坑。

### 修复与增强：Reality 停用同步、端口冲突规避与能力参数白名单
- 停用用户时同步移除其 Reality 客户端身份；重新启用时恢复原映射，避免已停用账号仍可连接。
- Reality 自动选择端口时检查当前监听端口、保留端口和额外冲突端口；已有可用配置端口继续沿用。
- 能力接口仅通过白名单提供客户端必需的公开 Reality 参数，不透传服务端私钥或其他未知字段。
- 新增回归用例覆盖停用用户过滤、公开参数白名单与端口选择边界。

### 修复：门户新建 gost 入站代理后端口一直不监听（`reload_gost()` 静默失效）
- **现象（真实故障）**：在门户里新建 HTTP / SOCKS5 代理，页面提示「创建成功」、
  二维码和连接串都正常显示，但**代理就是连不上** —— 对应的端口从未被监听。
  `systemctl is-active gost` 是 `active`，`journalctl` 里也没有任何错误，极具误导性。
- **根因**：`reload_gost()` 依赖 `subprocess.run` 的**异常**来判断 reload 是否成功：

  ```python
  try:
      subprocess.run(['systemctl', 'reload', 'gost'], timeout=2)
  except Exception:            # ← 以为失败会抛异常
      ... kill -HUP ...
      except Exception:
          ... restart ...
  ```

  但 `subprocess.run` **不检查退出码**，只在超时或找不到命令时才抛异常。
  而 `portal.py` 生成的 unit **没有 `ExecReload`**（`CanReload=no`），
  此时 `systemctl reload` 会打印
  `Job type reload is not applicable for unit gost.service.`
  并且**以退出码 3 正常返回** —— 不抛异常。
  于是 `kill -HUP` 与 `restart` 两个 fallback **全是永不执行的死代码**。
  结果：`gost.yml` 写进了新服务，gost 进程却从未重载。
- **实测证据（服务器上复现）**：
  ```
  systemctl reload gost                    -> 退出码 3
  subprocess.run(...)                      -> 不抛异常, returncode=3
  写配置含 :42194 后等 3 秒                -> ss 里没有 42194   ← BUG
  ```
- **修法（四层防护，每一层都单独能救场）**：
  1. **`reload_gost()` 显式检查 `returncode`**：返回 0 才算成功，否则退化为
     `systemctl restart`（restart 一定生效）。不再依赖异常判断，也删掉了
     那套手工 `kill -HUP` 的死代码。
  2. **unit 加 `ExecReload=/bin/kill -HUP $MAINPID`** —— gost v3 支持 SIGHUP 重载
     配置（实测：改 `gost.yml` 后 `kill -HUP`，端口 42197 → 42198 成功切换）。
  3. **unit 的 `ExecStart` 加 `-R 30s`** —— gost 官方的周期自动重载，作为兜底。
     实测 v3.3.0 有效（改配置后 2 秒内完成重载）。即使门户侧 reload / restart
     全部失败，配置也会在 30 秒内自动生效。
  4. **unit 加 `ExecStartPost` 启动自检**（`/usr/local/lib/hy2-gost-selfcheck`）：
     解析 `gost.yml` 里声明的端口，逐个确认真的在监听；任一端口 5 秒内未监听
     就返回非 0 —— 把「`active` 但无监听」的**假健康**变成**启动失败**，
     交给 systemd 重试。无代理配置时放行（那是合法状态）。
- **顺带修掉的两处不一致 / 隐患**：
  - `install.sh` 与 `portal.py` 生成的 unit **此前不一致**（前者有 `ExecReload`、
    后者没有），这正是「命令行装的 gost 能被 reload、门户装的不能」的原因。
    现在统一为一处定义、两处逐字节一致，并加了断言钉死。
  - 新增 **`ensure_gost_unit()`**：每次改配置前幂等自愈 unit。
    否则**老机器不重装就永远拿不到修复** —— 它们的 unit 缺 `ExecReload`，
    reload 会一直静默失败。自愈判据用「逐项包含」而非整体比对，
    避免注释措辞变化触发无谓重写。
  - `Path.as_posix()` 替代 `str(Path)` 拼接 unit 内容：
    后者在 Windows 上会把路径渲染成反斜杠（`\usr\local\lib\...`）。
- 新增 `tests/test_portal_gost_reload.py`（**15 项**）：
  锁死「reload 必须看 `returncode`」「两处 unit 必须一致且含三项关键配置」
  「自检脚本在端口未监听时必须返回非 0」。
  做过两组反向验证：① 去掉 `returncode` 检查 → 2 项失败；
  ② 去掉 `-R 30s` → 2 项失败（含两处一致性断言）。
- **真机端到端验证（us 节点）**：走门户 API 新建代理 → 新端口 42188 在 4 秒内
  成功监听；经该代理 `curl https://api.ipify.org` 返回 `200` 与出口 IP；
  错误密码被拒（HTTP 000）；删除代理后端口正常关闭；
  `systemctl show -p CanReload gost` 由 `no` 变为 **`yes`**。

### 修复：订阅链接端口兜底成伪造的 8443，导致客户端导入失败
- **现象**：面板生成的 Clash 订阅链接指向 `:8443`，而机器上**根本没有 8443 在监听**，
  客户端只报一句笼统的「订阅导入失败」，用户完全无从下手。
- **根因**：多处用 `m.get("subscription_port", 8443)` 取订阅端口 —— 一旦
  `client_meta.json` 缺这个键（历史遗留 / 手工改过），就兜底成 **8443**。
  但 8443 在本项目的端口分配里是**被主动避开**的黑名单成员，
  这个兜底值在真实部署里**几乎总是错的**。
  其中**用户专属页**更严重：它从 `uinfo`（用户对象）取 `subscription_port`，
  而该键只存在于节点 meta 里 —— 所以**必然**落到 8443。
- **修法**：
  - 新增 `resolve_subscription_port(m)`，按优先级取值：
    `client_meta.subscription_port` → **config.yaml 的 `masquerade.listenHTTPS`**（权威来源）→ 兜底。
    并返回来源标记，便于排障时说明端口来自哪里。
  - 新增 `read_masquerade_port()` 解析 config.yaml 的 `listenHTTPS`
    （兼容 `:11690` / `0.0.0.0:11690` 两种写法）。
  - `prepare()` 初始化时**把解析结果写回 `client_meta.json`（自愈）**，幂等、不重复写，
    并打印一行来源日志。
  - 修掉用户专属页从 `uinfo` 取端口的错误（改为由调用方传入节点 meta 的解析结果）。
  - 顺带修掉 3 处 `m['subscription_port']` 的**硬取值**（缺键会 KeyError 崩溃）。
- **install.sh 同步**：`select_subscription_port()` 不再优先尝试 8443，
  直接从高位随机端口挑，并显式避开黑名单与 20000-40000 跳跃区间；
  `HY2_SUB_PORT` 初始值由 `"8443"` 改为空（表"尚未确定"）。
- 新增 `tests/test_portal_sub_port.py`（**11 项**），锁死「缺键时绝不返回伪造的 8443」这条不变量；
  做过反向验证（把兜底改回 8443，测试立即失败）。

### 修复：防火墙自动放行漏掉了 nftables，且从未放行过「UDP 主监听端口」
- **背景（真实故障复现）**：在一台只跑 nftables 的机器上装完后，`hysteria-server` 显示 `active`、配置与证书全对，但客户端**连不上**，面板节点测试恒为 **-1（超时）**。诡异之处在于 `hysteria client` 连 `127.0.0.1:<listen>` **成功**、连 `<公网IP>:<listen>` **超时**。
- **根因一（覆盖面缺口）**：`setup_system_firewall()` 只处理 `ufw` 与 `firewalld`。函数名与日志里写着 `iptables`，但函数体里**没有任何 iptables/nftables 的 INPUT 放行逻辑**。纯 nft 的机器因此完全不被覆盖（`iptables-nft` 兜底也不会去碰自定义的 nft 表）。
- **根因二（更隐蔽）**：所有分支都遗漏了**UDP 主监听端口**。客户端订阅里的 `port: <listen>` 是**直连主端口**的（`ports: "<listen>,20000-40000"` 里的跳跃段是可选项），而此前只放行了跳跃段 `20000-40000`。于是「跳跃段通、主端口不通」—— `hysteria client` 连跳跃端口测试会成功，让人误判为服务正常。
- **修复**：
  - 新增 **nftables 分支**：用 `nft list ruleset` 的层级结构解析出那条 `hook input` + `policy drop` 的 base chain（**只在确有条目会 DROP 时才动它**，默认放行的机器不受影响），幂等追加放行 `udp <listen>`、`udp <hop 起-止>`、`tcp <订阅端口>`，并在 ACME 模式下放行 `tcp 80`。
  - 新增**裸 iptables 兜底分支**：仅在既无 ufw/firewalld 也无 nft 时生效，且只在 `INPUT` 链 policy 为 `DROP` 时才插入规则。
  - **刻意不做「把端口并入已有 dport 集合」的优化**：那需要解析 `nft -a` 的 handle 再跑 `nft replace rule`，handle 的输出格式在不同 nft 版本间有差异，猜测成本高于收益；追加独立规则语义等价且天然幂等。
  - nft 规则默认不持久化，因此会打印明确警告，提示用户若有 `/etc/nftables.conf` 或自建加载服务需同步写入。
- **验证**：解析/拆分/幂等/数字边界（`14617` 不会误命中 `146170`）/不误伤 `policy accept` 机器 —— 共 9 项单元测试全通过。

### 新增：AmneziaWG (AWG) 抗 DPI 协议支持
- **一键部署 WireGuard 的抗审查分支**。密钥与加密内核完全沿用 WireGuard（Curve25519 / ChaCha20-Poly1305 / BLAKE2s / Noise_IK），只把数据包的头部、长度与时序特征随机化，使 DPI 无法按固定签名识别。
- **走用户态部署，不碰内核、不引入 Docker、不在服务器上编译**：
  - 上游 `amneziawg-go` 官方**只发布 Docker 镜像**（无独立二进制），`amneziawg-tools` 官方只发布 `ubuntu-22.04` / `alpine-3.19` 两个包（无通用 Linux 包）；
  - 因此新增 `.github/workflows/build-awg.yml`，用 GitHub Actions 交叉编译 **amd64 / arm64 / armv7** 三个架构、并以 **`-static` 全静态链接**（消除 glibc 版本依赖，CI 跑在较新 Ubuntu 上、动态链接产物在 Debian 12 上会因 glibc 版本不足无法运行），产物发布到 Release 标签 `awg-binaries`；
  - `install.sh` 侧只做"下载静态二进制 + systemd"，与本项目既有扩展（WARP / gost）完全同构。
- **新增 `awgctl.sh`（安装为 `/usr/local/bin/hy2-awgctl`）**：把 AWG 的安装、配置生成、客户端管理全部收敛到一个文件，命令行菜单与 Web 门户都只做调用，**杜绝两份配置生成逻辑漂移**（考虑到 `S1`-`S4`/`H1`-`H4` 必须两端逐字节一致，重复实现的风险不可接受）。
- **双协议线可切换**：AWG 3.x（`amneziawg-go` `v3.1.20260828`，含 `HeaderProtectionKey` / 时序随机化 / 随机包尾）与 AWG 2.x（`v0.2.19`）。切换会重新生成混淆参数并明确提示"所有客户端配置将失效"。
- **端口安全**：Hysteria 2 的端口跳跃会装上 `udp --dport 20000:40000 -j REDIRECT`，落在该区间的 AWG 端口**收不到任何握手包**。因此默认从 **50000-59000** 选空闲端口，并在命令行与 Web 两处都硬拦截 20000-40000；同时避开 `51820`（WireGuard 默认端口本身是弱指纹）。
- **参数生成遵循上游全部硬约束**：`Jc` 4~12、`Jmin`/`Jmax` = 8/80、`S1`/`S2`/`S3` 15~150 且 `S1+56 ≠ S2`、`S4` 3.x 时 ≥12（头部保护要求）、`H1`~`H4` 用**四分带取值**天然满足"范围不得重叠"。
- **`MTU` 自动扣减 `S4`**（`1420 - S4`）：`S4` 是每个 Data 包的随机填充，不扣掉外层会分片。
- **Web 控制台接入**："入站代理与 WARP 扩展服务"页面新增 AmneziaWG 卡片 —— 状态徽章、协议线选择、一键安装、客户端增删、`.conf` 下载、二维码、切换协议线、更新二进制。
- **客户端私钥绝不下发前端**：`awg-state` 只回传 `name` / `address` / `created_at`。
- **卸载不牵连**：`uninstall_all()` 对 AmneziaWG 单独询问，避免"卸载 Hysteria 2"顺带删掉用户还想保留的客户端配置。

### 修复（由本次新增的测试发现）
- **门户 `awg-conf` / `awg-qr.svg` 路由完全失效**：门户里 `subpath` 是**含查询串**的（上游就是这样切分的），原先用 `subpath in ('awg-conf', 'awg-qr.svg')` 比对，带 `?name=` 的请求永远匹配不上、会静默落到 404。改为先剥掉 `?query` 再比对。
- **协议线空值误判**：原先写成 `(value or '3').strip()`，纯空格能通过 `or` 判定、再被 `strip()` 成空串，导致误报"协议线非法"。改为先去空白再取默认。
- **`manage-amneziawg` 未知动作报错误导**：原先先检查安装状态再校验动作名，未安装时会返回"尚未安装"而不是"未知操作"，排障容易被带偏。已调整为先校验动作名。

### 修复（由真实 Debian 12 端到端验证发现）
- **卸载后残留空的 `/etc/amnezia` 目录**：`rm -rf /etc/amnezia/amneziawg` 只删子目录，父目录留成空壳，与"彻底卸载"不符。改为删完子目录后用 `rmdir` 收拾父目录 —— 用 `rmdir` 而非 `rm -rf` 是有意的：只在确实为空时删除，万一用户在该目录下还有别的东西（例如官方 Amnezia 包的其他组件）不会被误删。
- **`hy2-awgctl` 一旦存在就永不更新**：`awg_ensure_ctl` 原本看到文件存在就直接返回，导致已经装过 AWG 的机器会把引擎**永久冻结在首次安装的版本**上——后续所有引擎侧修复都下发不到。新增 `awg_ensure_ctl --refresh`（内容一致则不改写），并接入菜单「更新二进制」与 CLI `awg-update`；门户侧 `ensure_awgctl(force=True)` 同样接入 `manage-amneziawg` 的 `update` 动作。
- **改用多源回退获取 `awgctl.sh`，不再依赖 `raw.githubusercontent.com`**：实测 raw 在 push 之后数分钟仍返回旧内容，导致刚修好的问题在测试里复现不出来、用户也可能拿到旧引擎。**而且它不把查询串算进缓存键** —— 用三个不同的 `?cb=<时间戳>` 请求，返回的是同一份旧文件，所以"加缓存破坏参数"这条路是走不通的（一开始就是这么写的，实测后被推翻）。同一时刻实测：`api.github.com` + `Accept: application/vnd.github.raw` 与 `cdn.jsdelivr.net/gh/<repo>@main` 都返回最新，raw 滞后。现改为 **GitHub API（权威）→ jsDelivr（无限速）→ raw（兜底）** 三级回退，与项目里 gost 安装用多镜像的做法一致。
- **`hy2-awgctl uninstall` 不移除控制工具自身**：菜单路径会删，直接调用不会，两边行为不一致。已补上（延迟到进程退出后再删，避免删掉正在被 bash 读取的脚本；且仅当运行的确实是已安装的那份才删，不会误删用户仓库里的副本）。

### 端到端验证（真实 Debian 12）
- 新增 `tests/awg-e2e-smoke.sh`：在真实机器上走完整链路 —— 通过 `install.sh awg-install` 非交互安装、校验端口避让、拒绝落入劫持区间的端口、**用导出的客户端配置在本机起第二个实例并从隧道内 ping 服务端**、切换协议线后重验、最后卸载并核对无残留。
- 在 `se`（Debian 12 / 内核 6.1.0-50-cloud-amd64，**该机 20000-40000 的 UDP 确实已被 Hysteria2 的跳跃规则劫持**）上实测：**37 项断言全部通过**，其中关键结论：
  - 自动选中端口 52369 且在跳跃区间之外，`ss` 可见 `amneziawg-go` 真实监听；
  - 手动指定 25000 被拒绝并说明原因；
  - **AWG 3.x 与 AWG 2.x 两条协议线的隧道内 ping 均 3/3 通、0% 丢包、握手建立、有真实收发字节** —— 这才真正证明了「两端参数逐字节一致」成立；
  - 3.x 含 `HeaderProtectionKey`、2.x 不含，两端各自一致；
  - 卸载后 `/etc/amnezia`、服务单元、二进制、接口全部清理，AWG 自己的 `MASQUERADE` / `FORWARD` 规则归零，且 **Hysteria2 服务与其端口跳跃规则毫发无伤**。
- 踩到的两个"假故障"值得记录：判定 iptables 残留时**不能比对整张表** —— 本机跑着 Docker，它会在任意时刻动态增删自己的 `br-*` 规则，导致误报（本测试先后用行数比较和全表比对各误报过一次）；改为只比对 AWG 自己的规则。

### 新手体验与交互逻辑优化（五轮走查 + 真机实测）
- 🔴 **`curl … | bash` 会把脚本体当输入吃掉**（新手最容易踩的坑）。
  README 推荐的是 `bash <(curl …)`，但很多人习惯直接 `curl … | bash` ——
  此时 bash 把 stdin 当脚本来读，脚本里每条 `read` 都会去读**脚本体自身**，
  表现为「菜单一闪而过 / 装到一半卡住 / 选项乱跳」，且没有任何有意义的报错。
  现在检测 `BASH_SOURCE[0]` 为空（= 脚本来自 stdin）时把 stdin 接回 `/dev/tty`；
  确实没有终端时打印正确用法并退出。
  **同时区分了另一种情况**：`printf '1\n' | bash install.sh`（脚本是文件、答案来自 stdin）
  是正常自动化用法，**不能**被劫持 —— 靠 `BASH_SOURCE[0]` 是否为空精确判别。
- 🔴 **主监听端口完全没有合法性校验**。输错（`abc` / `99999` / `0`）会一路写进配置，
  装完表现为「显示安装成功但服务起不来」，新手根本想不到是自己打错了。
  新增 `is_valid_port()`，交互输入与环境变量两条路径走同一套校验；
  且**环境变量在动工之前就校验**（不再装到一半才报错）。
- **默认监听端口会落在 20000-40000 这个端口跳跃区间内**（随机区间是 10000-49999）。
  主监听端口落在跳跃区间里会和 REDIRECT 规则互相干扰。现在默认值主动避开该区间，
  用户手填落在区间内时会给出警告。
- **装完之后没有任何"下一步"引导**。原来只吐一串凭据就结束，新手完全不知道接着做什么。
  现在收尾输出改成清晰的三步走：打开信息页 → 扫码/复制直链导入客户端 → 确认云安全组放行
  （并明确列出该放行 UDP 跳跃区间与信息页 TCP 端口，注明"装好了却连不上十有八九是这里"）。
- **支持免交互部署**：新增 `HY2_PORT` / `HY2_PASSWORD` / `HY2_NODE_MODE` / `HY2_CERT_TYPE` /
  `HY2_DOMAIN` / `HY2_EMAIL` 环境变量，`bash install.sh install` 可完全无人值守
  （此前只有 AmneziaWG 支持 `--line/--endpoint/--client`，核心安装做不到，不对称）。
- **已安装时选择「1. 全新安装」没有任何确认**，会静默重生成配置、可能换掉端口/密码/证书
  并让已发放的客户端配置失效。现在会二次确认，并提示可改用第 4 项「重新修改配置」。
- **操作完成后直接把用户丢回 shell**。原来只有第 7 项会停留，其余全部直接退出，
  想接着做点别的就得重跑脚本。现在统一回到主菜单（输入 q 退出），
  同时把主菜单从递归调用改成循环（原来连续输错会不断叠加递归）。
- **stdin 到 EOF 时会静默以退出码 1 结束**（管道输入用尽或用户按 Ctrl+D）。
  现在给出明确提示后正常退出。
- **加了 Ctrl+C 中断保护**：中断时告知"已完成的步骤不会回滚，重新运行即可继续"，
  而不是让用户对着半成品不知所措。
- **证书选择提示自相矛盾**：第 3 项标着「推荐」，默认值却是第 1 项（自签名）。
  现在把权衡写清楚（有域名选 3、没域名选 1 且客户端要开 insecure），
  且选 1 后明确提示客户端需要跳过证书校验、直链已自动带 pinSHA256。
- **Web 面板里 AmneziaWG 找不到**：它是 README 的重点功能，却藏在标签「入站代理 & WARP」
  下的第三张卡片里。标签改为「🧩 代理 · WARP · AWG」，并在页首加一段说明讲清
  这一页是三块互相独立的功能。

### 测试
- `.github/workflows/tests.yml` 新增「交互逻辑行为测试」：**真的把脚本跑起来验行为**，
  而不只是 `bash -n`。覆盖：`curl|bash` 必须被拦截且非零退出、管道喂答案不能被误拦、
  端口校验的合法/非法用例、三个环境变量的非法值必须在动工前被拦。
  （真机 `se` 上已逐条验证通过。）
- 回归：按钮冒烟 63 项、门户配置编辑 7 项、门户资源 7 项、门户 AWG 20 项、AWG 逻辑 102 项全过。

### 修复（线上事故：门户点一下 WARP 开关会把 Hysteria 打成「连上没网」）
- **根因**：`apply_hy2_acl()` 重写 `config.yaml` 时用的是「**从 `acl:` 那行一路删到文件尾**」，
  而 `install.sh` 是把 `obfs` 段**追加在配置末尾**的（排在 `acl:` 之后）——
  于是混淆配置被一起删掉。服务端不再有 obfs，客户端却仍带着 salamander 混淆去连，
  **QUIC 握手直接超时**。
- **现象极具误导性**：客户端报 `connect error: timeout: no recent network activity`，
  而**服务端一行日志都没有**；`systemctl is-active` 是 active、端口在监听、
  REDIRECT 规则计数正常增长 —— 每个单点看起来都是好的，唯独连不上。
- **修法**：新增模块级 `strip_acl_block()`，**只删 `acl:` 块**（从顶格的 `acl:` 到下一个
  顶格非空行为止），保留文件里其它所有内容。
- **验证**：新增 `tests/test_portal_config_edit.py`（7 项）。核心回归是
  「acl 之后的 obfs 段必须原样保留」。做了反向验证：把实现换回旧逻辑后 7 项里
  **4 项立刻失败**（含核心那条），证明测试不是空转。
  端到端实测：通过门户点一次 WARP 开关 → `obfs` 段仍在、salamander 密码仍在、
  Hysteria 仍 active；外部客户端（Windows）连 `rd.hejige.com:21242` 成功，
  `www.baidu.com`/`www.google.com` 均 HTTP 200、`api4.ipify.org` 按 ACL 走 WARP 出口。

  > 这次是**在按钮冒烟测试里点 WARP 开关时触发的**，把测试机 `se` 的 Hysteria
  > 打成了上述状态。教训：**凡是"重写配置文件某一段"的代码，都必须按块替换、
  > 绝不能按"从这里删到结尾"处理** —— 因为追加在末尾的段落（本项目就是 `obfs`）
  > 会被无声吞掉，而且症状与原因隔得很远。

### 修复（用户报「AmneziaWG 连上了但没网」）
- 🔴 **服务端 PostUp 只放行了 FORWARD 的去程，回程被丢 —— 表现就是"握手成功但上不了网"**。
  原规则只有 `-i awg0 -j ACCEPT`（客户端→公网）。而**回程包是 `in=<出口网卡> out=awg0`**，
  不匹配 `-i`，于是落到链尾的 policy。多数发行版的 `FORWARD` 默认策略是 `DROP`，
  **装了 Docker 更是必然被设成 `DROP`** —— 结果就是隧道内一切正常（能 ping 通服务端、
  收发字节都在涨、去程的 FORWARD 计数也在正常增长），**唯独客户端上不了网**。
  这与"没连上"的现象很像，极易误判。WireGuard 官方文档同样是两个方向都放行。
  现补上回程方向，并用 `conntrack --ctstate RELATED,ESTABLISHED` 限定为已建立连接
  （比官方写法更严，避免任意来源的包都被转发进隧道，对"客户端上网"完全够用）。

  定位过程值得记录：先怀疑端口/参数/MTU，抓包后发现内层包**已经出现在服务端的 `awg0` 上**
  却从未从出口网卡发出；在 raw/nat/forward 三个钩子上挂计数器，看到包只到达最早的
  `raw PREROUTING`（-300）就消失了 —— 说明死在路由判定；最后确认是回程方向的 FORWARD 缺放行。

- 🔴 **`hy2-awgctl update` 在协议线未变时完全不重建配置**，导致上面这类"引擎侧的配置修复"
  永远下发不到老安装（用户点了更新也没用）。现改为无论协议线是否变化都重新渲染服务端配置；
  混淆参数来自 meta、未改动，所以已发放的客户端配置依然有效。
  **已实测**：把配置人为退回有 bug 的版本 → 上不了网；跑一次 `hy2-awgctl update` → 自动修复、上网恢复。

### 测试（新增「能不能真的上网」这一层）
- 新增 `tests/awg-internet-netns.sh`：把客户端放进 **network namespace**（独立网络栈，
  等价于真实设备），在 netns 内起完整隧道并 ping 公网。默认路由的改动只发生在 netns 内，
  绝不影响宿主机 SSH。
- 新增 `tests/awg-internet-capture.sh`：逐跳抓包（客户端 TUN / 加密 UDP / 服务端 TUN / 出口网卡），
  一眼看出包在哪一段消失，供后续排障复用。
- ⚠️ **踩到的测试方法坑**：一开始把客户端也跑在宿主机上，结果导出的客户端地址（10.66.66.2）
  成了**本机地址**，服务端在 `accept_local=0`（默认）下会按 martian source 丢弃 ——
  于是"复现"出一个假故障。实测把 `accept_local` 打开后 FORWARD 计数立刻从 0 涨到 189，
  证明转发链路本身没问题。**结论：验证"客户端能否上网"必须让客户端处于独立网络栈**
  （netns 或另一台机器），同机测法会得到假结果。
- `tests/awg-e2e-smoke.sh` 头部补上说明：它**只测到隧道内互通为止**，
  证明不了"能上网"，必须另跑 netns 脚本。

### 修复（真机按钮冒烟测试发现）
- 🔴 **Web 端点一下 WARP 开关会把 Hysteria 打成 failed，整台机器的 Hysteria 全挂**（严重）。
  门户的 `manage-warp` 无条件往 `config.yaml` 的 ACL 末尾写 `direct_ipv4(all)`，但**从不确保该出站存在**。而 `direct_ipv4` 出站是由 config 模板定义的，`toggle_warp.sh` 重写配置时可能把它连 `outbounds` 段一起删掉 —— 一旦两条路径混用，写出的 ACL 就引用了悬空出站，hysteria 启动即 FATAL：

  ```
  invalid config: acl.inline: error at line N: outbound direct_ipv4 not found
  ```

  且因为 `hysteria-server.service` 配了 `StartLimitBurst=5`，连续失败 5 次后 systemd 直接放弃（`Start request repeated too quickly`），**必须手工 `reset-failed` 才能恢复**。
  修复：写 ACL 前先探测实际存在的出站 —— `direct_ipv4` 存在才用它（保留强制 IPv4 的意图），否则退回 hysteria 内置的 `direct`；出站名同样探测（`warp_socks` / `warp`），不再假定模板布局。
- **给 WARP 配置写入加了「校验 + 自动回滚」兜底**：改配置前留备份，重启后确认 `systemctl is-active`；起不来就自动还原备份并重启，把失败信息记进 `portal_data['warp_apply_error']`。光靠"写对了"不够 —— 一个引用错出站的 ACL 就足以让服务起不来。
- **门户与 `toggle_warp.sh` 的出站命名不一致**：门户用旧名 `warp_socks`，而某些版本的 `toggle_warp.sh` 已迁移到 `warp`，导致配置里两个出站并存、ACL 引用哪一个全靠运气。现在按实际存在者取值。
- **`awg-conf` 查不存在的客户端返回 500**，语义上应是 404（前端需要区分「查无此人」与「服务端出错」）。

### 新增：Web 端更新面板
- **修好「更新面板」按钮不显示**：`portal_has_update` 依赖 `data['portal_sha']`，而该字段**只被读取、从未被写入**（全仓库 grep 只有两处读取、零处写入），导致它恒为 `False`、按钮永远 `display:none`。改用 **git blob sha 比对文件内容**（本地算 `sha1("blob <len>\0" + content)`，远端从 contents API 的 JSON 取 sha），并把写死的 `portal_current = '2026.09.21'` 一并换掉。
- **面板自更新不再走 `do_upgrade.sh`**：那个脚本从 `raw.githubusercontent.com` 拉 portal.py，会踩 raw 的 CDN 缓存（push 后数分钟仍是旧内容）。改为 portal.py 内部用三级回退取文件、留 `.bak` 备份后原子替换、`start_new_session=True` 延迟重启。
- 更新面板新增 **AmneziaWG 引擎** 一行（支持 `do-upgrade target=awg`）与「🔄 重新检测」按钮；版本文案区分「未安装 / 远端未取到 / 有新版本 / 最新」四种情况，避免拿不到远端时误报「最新」。
- 版本检查的远端结果**服务端缓存 5 分钟**，并改用「目录列表」接口一次取回所有文件 sha —— 版本检查每次页面加载都会触发，而 GitHub 未认证 API 限 60 次/小时/IP。

### 测试
- 新增 `.github/workflows/tests.yml`：在 push / PR 时校验 shell 脚本语法、**强制校验 `install.sh` 内嵌的 `portal.py` 副本与 `portal.py` 逐字节一致**（这条不变量极易悄悄退化，本次开发中就差一点把门户改动丢掉），并跑完整测试套件。
- 新增 `tests/test_awgctl.sh`（纯逻辑，无需 root，可跨平台运行）：覆盖混淆参数的**全部上游硬约束**、端口跳跃区间避让、**服务端与客户端配置的 11 个参数逐字节一致性**、peer 生命周期与地址回收、meta 读写、随机数边界、命令行参数解析。做了反向验证（故意注入 `H2=H1` 与"客户端 S1 不一致"两个缺陷，确认测试能抓到）。
- 新增 `tests/test_portal_awg.py`：页面渲染（含 **f-string 无残留占位符** 回归检查）、**CSP `sha256` 白名单跟随 `SCRIPT` 变化**、端点鉴权、路径穿越与非法名称拦截、端口区间拦截、**私钥不泄露**、`awg-conf` 路由可达性。
- 新增 `tests/portal-buttons-smoke.sh`：逐个调用每个按钮背后的端点，**走成功路径**而不只是验错误路径。在 se 上实测 **58 项断言全部通过**。其中专门为上面那个 WARP bug 加了回归断言：真的点一次 WARP 开关，并确认 Hysteria 仍然 active（两次切换各验一次）。
- 新增 `tests/portal-update-cycle.sh`：验证「推送后 Web 端能真的更新过去」的完整循环 —— 起点一致 → 扰动本地 → 检测到差异 → 点更新 → **内容逐字节收敛到 main**。在 se 上实测 15 项全过。
- 三个真机脚本（`awg-e2e-smoke.sh` / `portal-buttons-smoke.sh` / `portal-update-cycle.sh`）都需要 root + 已部署服务（会真的装/卸 AWG、创建删除用户、重启面板），因此 CI 里只做 `bash -n` 语法校验。
- 迭代轮数可用 `AWG_TEST_ROUNDS` 调整（CI/Linux 默认 1500；Windows 上每次 `awg_rand` 都要起 `od` 子进程，建议调低）。

### WARP 实现统一 (wgcf + wireproxy)
- **统一出口实现为 `wgcf` + `wireproxy`（socks5 `127.0.0.1:19898`）**，彻底废弃官方 `cloudflare-warp` / `warp-cli` / `warp-svc`（`127.0.0.1:40000`）那套 —— 原方案在 Debian 12 / bookworm 上因 apt keyring 解析缺陷永远装不上。此前「命令行主菜单装一套新版、Web 控制台却装另一套旧版」的分裂已全部对齐：
  - `install.sh`：config 模板默认 outbound、主菜单第 5 项 `install_warp_local_proxy()`、`toggle_warp.sh` 的出口探活；
  - `portal.py`（及 `install.sh` 内嵌副本，二者重新保持逐字节一致）：Web 控制台「一键安装 WARP」接口、`warp-status` 状态检测、出口探活、动态 ACL 注入、前端确认文案。
- **修复 32 位 ARM 资产名映射错误**：`wireproxy` 的 armv7 资产实际名为 `wireproxy_linux_arm.tar.gz`，原代码拼成 `armv7` 必然 404，已拆分为独立架构映射（`wgcf` 仍使用 `armv7`）。
- **版本探测不再强依赖 `jq`**：实测部分服务器未安装 `jq`，无 `jq` 时自动回退到 `grep` + `cut` 解析 `tag_name`，避免整段安装中断。
- **自动清理旧出口残留**：部署新版时若检测到 `warp-svc`，在 wireproxy 探活成功之后自动 `disable --now`，杜绝两套 WARP 并存互相打架。
- **WARP 开关不再无谓重启**：`toggle_warp.sh` 仅在 ACL 段实际发生变化时才 `systemctl restart hysteria-server`，避免「点一次开关就掐断全部在线用户」。
- **兼容过渡不误报**：`warp-status` 同时识别 `wireproxy` 与旧的 `warp-cli`，探活按 `19898` → `40000` 顺序回退，尚未升级的存量节点不会被误判为「未安装 WARP」。

### Security & Performance
- 引入 `ThreadingHTTPServer` 多线程并发模型与全局数据锁，彻底解决单线程 HTTP 服务下并发阻塞与数据竞争问题。
- 本地 `/auth` 动态鉴权通道豁免外部限流，同时将 REST API 与 Web 访问的限流桶解耦，杜绝误伤高频合法握手。
- 对所有用户标识 `user_id`（创建/续费/删除/用户专属直连）施加严格字符白名单正则校验（`^[a-zA-Z0-9_\-\.]{1,64}$`），防范路径遍历与标头注入风险。
- `ip_tracker` 增加过期键自动回收机制，防止长久运行下产生内存膨胀。

### Fixed & Hardened (全面排查与安全加固)
- 彻底修复 GOST 一键安装下载包格式失效问题：
  - 根除旧版硬编码过期的 `v3.0.0-nightly.20240128` 与失效反代源（404 导致报 `gzip: stdin: not in gzip format`）；
  - 全面升级为 Python 原生下载引擎，动态探测并锁定官方稳定正式版（`v3.3.0`），增加文件类型与 `tarfile` 完整性深度校验，多镜像源自动降级重试；
  - 同步更新 `portal.py` 及 `install.sh` 内嵌实现，杜绝代码分裂。
- 根除代码分裂与覆盖倒退 (P0)：将最新 `portal.py`（含独立代理与WARP扩展专区、一键安装GOST、秒级无表单生成、居中弹窗、SVG二维码）完整同步内嵌至 `install.sh`，杜绝终端重配时覆盖降级。
- 证书签发崩溃死循环熔断保护 (P1)：`hysteria-server.service` 增加 `Restart=on-failure`、`RestartSec=10`、`StartLimitIntervalSec=300`、`StartLimitBurst=5`，彻底避免因域名解析延迟打满 Let's Encrypt 配额被惩罚锁死 1 小时。
- 端口跳跃开机自愈守护 (P2)：新增 `hy2-iptables.service` 开机持久化守护服务，解决 Debian 12 / Ubuntu 默认缺少 `netfilter-persistent` 导致系统重启后端口跳跃全失效的隐患。
- 代理生成结果现代轻奢 UI 重构 + 动态 SVG 二维码：彻底消灭排版留白，顶部横幅大字体突出呈现「域名:端口」与彩色协议胶囊；中间对称布局用户名与密码卡片；左侧动态生成矢量 SVG 二维码支持 Shadowrocket/NekoBox 手机端扫码一键导入，右侧提供直链 URL 与通用格式的双模式快捷复制。
- 入站代理秒级一键生成模式：移除繁琐输入表单，支持直接点击「⚡ 一键生成 SOCKS5 / HTTP / HTTPS」，后端自动寻找高位空闲端口（智能避开跳跃段与系统服务）并生成高安全随机凭据。
- 代理生成成功高亮卡片：创建后立即在上方展开专属结果卡片，清晰呈现「代理协议、连接域名、端口号、用户名、密码」，并支持一键复制标准直连 URL（`protocol://user:pass@host:port`）与工具格式（`host:port:user:pass`）。
- 代理列表展示增强：表格中新增完整连接直链预览与「一键复制链接」快捷按钮，无需再手动拼装地址。
- Web 控制台支持一键安装/修复 GOST：新增 `/install-gost` 接口与前端一键安装交互，自动根据系统架构（x86_64 / aarch64）拉取官方二进制，自动化配置 `gost.service`、开机自启与配置热重载。
- 独立「入站代理 & WARP」扩展专区：将入站代理（GOST 驱动）与 Cloudflare WARP 智能分流从「多用户管理」页面彻底解耦，在顶部导航栏开设全新专属 Tab 页面（`#pane-proxies`），让用户管理页面回归纯粹。
- 入站代理服务管理：集成 gost 引擎，在 Web 控制台一键添加/删除 SOCKS5 / HTTP / HTTPS 三种入站代理服务（独立账号密码认证），客户端无需安装 Hysteria 也能直接把服务器当普通代理用；配置动态生成并平滑热重载。
- 节点实时吞吐与用户网速看板：利用 `/auth` 增量流量与 10 秒时间滑动窗口算法，在 Web 控制台实时渲染节点上行/下行并发带宽仪表盘与各个买家用户的瞬时网速（如 `↓ 12.4 MB/s · ↑ 1.2 MB/s`），每 2 秒无感轮询更新。
- Web 控制台双重版本检测与一键升级：在线比对 Hysteria 2 官方内核与控制面板自身版本，支持在 Web 端一键无损升级与平滑热重启。
- Web 控制台一键启闭 Cloudflare WARP 智能分流出口（AI 加速），秒级切换 OpenAI / Claude / Gemini 路由与 VPS 原生直连。
- 内置 Cloudflare WARP Local Proxy（端口 40000 · MASQUE）一键自动化配置与 3 分钟探活自愈 Watchdog（Systemd Timer 守护）。
- Hysteria 2 默认配置文件集成 `outbounds` 与 `acl` 私网回穿防御（`block(geoip:private)`）。
- 多租户集群 Agent 节点模式：支持外部电商/控制台（如 pay.isoziyuan.com）通过安全 REST API（`/api/v1/users/create`, `renew`, `delete`, `node/meta`）实时动态开户、延期续费与状态上报。
- Hysteria 2 HTTP 动态鉴权集成：基于本地高速 HTTP 认证通道（`/auth`），买家开通/续费/到期注销零中断，完全无需重启 Hysteria 2 核心服务。
- 私密 HTTPS 信息页，集中提供 HY2 链接、本地生成的二维码、Clash 完整订阅及 Sing-box 出站配置。
- 页面、二维码和下载均要求 Basic Auth，随机路径与密码、限流、禁缓存及安全响应头保护节点信息。
- 独立回环网页服务使用 systemd 动态用户和凭据隔离；卸载自动清理。

### Changed
- 一键安装流程极致精简：默认全自动开启端口跳跃（UDP 20000-40000 -> 监听端口）与 Salamander 混淆（自动生成高熵密钥），彻底取消冗余交互询问，实现真正的零打扰极速安装。
- 私密信息页将浏览器原生 Basic Auth 弹窗重构为高颜值 Web 登录界面，支持密码显隐切换、错误友好提示、30天安全免密 Session 保持；同时维持代理客户端（Clash/Sing-box）标准 Basic Auth 自动订阅兼容性。
- 信息页改为响应式卡片布局，提供复制按钮、二维码卡片和可折叠配置；使用 CSP 哈希白名单允许内置样式与脚本。refresh-page 可单独更新现有网页。
- 终端仅显示网页地址与登录凭据，重新配置会轮换访问凭据。
- TCP 端口通过真实 bind 检测选择；无 TERM 时菜单不会直接退出。
- 认证与混淆密码使用 OpenSSL 随机数生成，不再在输入提示中打印。

### Requirements
- Python 3.9+、systemd 247+ 和 qrencode。自签证书模式需要手动核对并信任证书；推荐使用有效域名证书。
