#!/usr/bin/env python3
"""打印（或直接上报）本节点接入 hy2-ops-console 面板所需的全部信息。

## 为什么要有这个脚本

面板导入节点只需要两个字段：api_url 和 api_key。但这两个值在节点上
分散在两处，而且 api_url 不是「随便哪个端口」：

  * portal.py 只监听 127.0.0.1:<portal.json 里的 port>，面板从外部连不到
  * 真正对外可达的是 hysteria 的 masquerade 反代端口，即 config.yaml 里的
    `masquerade.listenHTTPS`
  * 这个端口**每台机器可能不一样** ——实测三台机器分别是 8443 / 8443 / 11690。
    照抄 8443 会在第三台上直接失败，且报错只是「连接不上」，很难联想到是端口抄错。

于是「把一台已经跑着的 hy2 节点接进面板」原本要手工做四步：
  1. ssh 上机器
  2. 从 portal.json 里找 api_key 和 portal 端口
  3. 从 config.yaml 里找域名和 listenHTTPS 端口
  4. 自己拼成 https://域名:端口 再粘到面板

这个脚本把 2~4 步合成为一条命令。

## 用法

    # 只打印（最常用）：把两行结果粘进面板导入框
    python3 panel-join.py

    # 输出可直接粘贴的 curl 命令 / JSON
    python3 panel-join.py --format json
    python3 panel-join.py --format curl --panel https://mb.teyir.com --admin-token <JWT>

    # 直接上报，连面板都不用开：脚本自己 POST /api/nodes
    python3 panel-join.py --register --panel https://mb.teyir.com --admin-token <JWT>

    # 令牌不想出现在 ps / shell 历史里，就改用环境变量：
    PANEL_ADMIN_TOKEN=<JWT> python3 panel-join.py --register --panel https://mb.teyir.com

## 退出码

    0  成功拿到 api_url + api_key
    2  缺少文件（portal.json / config.yaml）
    3  节点没有对外可达的 API 通道（没有 masquerade.listenHTTPS），需要人工处理
"""
import argparse
import ipaddress
import json
import os
import re
import shlex
import stat
import sys
import urllib.parse
import urllib.request
import urllib.error

_ORIG_URLOPEN = urllib.request.urlopen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止跟随 HTTP 3xx 重定向，防止把管理员 JWT 与节点密钥泄露给跳转目标。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"已拒绝跟随重定向({msg})",
            headers,
            fp,
        )


def _open_no_redirect(req, timeout=30):
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)

CONFIG = "/etc/hysteria/config.yaml"
PORTAL = "/etc/hysteria/portal.json"
META = "/etc/hysteria/client_meta.json"


MAX_CONFIG_BYTES = 4 * 1024 * 1024
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def _safe_host(value):
    if not isinstance(value, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return ""
    host = value.strip()
    if not host or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() or ch in "/\\@?#" for ch in host):
        return ""
    if ":" in host:
        inner = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        try:
            ip = ipaddress.ip_address(inner)
        except ValueError:
            return ""
        return str(ip) if (ip.version == 6 and getattr(ip, "scope_id", None) is None) else ""
    if len(host) > 253 or ".." in host or not _HOST_RE.match(host):
        return ""
    return host


def meta_host(meta_text):
    """与门户同一条规则取对外地址：自签用 public_ip，可信证书用 server_name。

    只看 config.yaml 的 acme.domains 不够：证书来自 Caddy / 手工路径（tls 段）
    或自签时根本没有这一段，旧逻辑拼出 `https://13427` 这种没有主机的地址
    （2026-11-03 在瑞典节点实测）。
    """
    try:
        meta = json.loads(meta_text or "")
    except ValueError:
        return ""
    if not isinstance(meta, dict):
        return ""
    flag = meta.get("is_insecure", False)
    is_insecure = flag is True or (isinstance(flag, str) and flag.strip().lower() == "true")
    primary, fallback = ("public_ip", "server_name") if is_insecure else ("server_name", "public_ip")
    for key in (primary, fallback):
        host = _safe_host(meta.get(key))
        if host:
            return host
    return ""


def read(path):
    # 先用 lstat 快速拦截符号链接与非常规文件（兼顾跨平台与测试桩），
    # POSIX 下再以 O_NOFOLLOW + fstat 消除 check-then-open 窗口。
    try:
        st0 = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st0.st_mode):
        return None
    if st0.st_size > MAX_CONFIG_BYTES:
        print(f"配置文件过大（超过 {MAX_CONFIG_BYTES} 字节），已拒绝读取：{path}", file=sys.stderr)
        return None
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow:
        fd = None
        try:
            fd = os.open(path, os.O_RDONLY | nofollow)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if st.st_size > MAX_CONFIG_BYTES:
                print(f"配置文件过大（超过 {MAX_CONFIG_BYTES} 字节），已拒绝读取：{path}", file=sys.stderr)
                return None
            with os.fdopen(fd, "rb") as f:
                fd = None
                raw = f.read(MAX_CONFIG_BYTES + 1)
            if len(raw) > MAX_CONFIG_BYTES:
                print(f"配置文件过大（超过 {MAX_CONFIG_BYTES} 字节），已拒绝读取：{path}", file=sys.stderr)
                return None
            return raw.decode("utf-8", errors="replace")
        except OSError:
            return None
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            print(f"配置文件过大（超过 {MAX_CONFIG_BYTES} 字节），已拒绝读取：{path}", file=sys.stderr)
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def yaml_scalar(v):
    """去掉外层引号与行尾注释：`":8443"  # 订阅` → `:8443`。

    旧实现把行尾注释当成值的一部分，`listenHTTPS: :8443  # 订阅` 判不出端口，
    报「没有对外可达的 API 通道」并返回 3（2026-11-12 修）。
    """
    v = v.strip()
    if v[:1] in ('"', "'"):
        end = v.find(v[0], 1)
        if end > 0:
            return v[1:end]
    return re.split(r"\s+#", v, maxsplit=1)[0].strip()


def parse_simple_yaml(text):
    """只取需要的几个键，不引第三方依赖（节点上不一定装了 PyYAML）。

    hy2 的 config.yaml 结构很浅，缩进两级，按缩进扫一遍足够。
    仅提取每个顶层段的一级子键，防止更深层嵌套同名子键覆盖顶层段键值。
    """
    out = {}
    # 记录每个顶层键下面的子键值对及其一级子缩进宽度
    top = None
    sub_indent = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        body = line.strip()
        if indent == 0:
            sub_indent = None
            if ":" in body and not body.startswith("-"):
                k, _, v = body.partition(":")
                top = k.strip()
                out[top] = {"__value__": yaml_scalar(v)}
            else:
                top = None
            continue
        if top is None:
            continue
        if sub_indent is None:
            sub_indent = indent
        if indent != sub_indent or ":" not in body or body.startswith("-"):
            continue
        k, _, v = body.partition(":")
        out[top][k.strip()] = yaml_scalar(v)
    return out


def acme_first_domain(text):
    """只从 config.yaml 的 acme.domains 段取首个域名，不跨段误认其它列表项。

    旧实现在 acme 段排在文件末尾或末尾无换行时匹配不到 acme_block，退回全文首个 `- xxx`，
    会把 acl 里的 `- direct` 等列表项当成节点对外域名拼进 api_url。
    """
    in_acme = False
    domains_indent = None
    item_re = re.compile(r'^\s*-\s*["\']?([A-Za-z0-9._-]+)["\']?\s*(?:#.*)?$')
    inline_re = re.compile(r'^domains:\s*\[([^\]]*)\]\s*(?:#.*)?$')
    token_re = re.compile(r'^[A-Za-z0-9._-]+$')
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent == 0:
            in_acme = bool(re.match(r"^acme:\s*(?:#.*)?$", stripped))
            domains_indent = None
            continue
        if not in_acme:
            continue
        if domains_indent is not None:
            if indent < domains_indent or (indent == domains_indent and not stripped.startswith("-")):
                domains_indent = None
            else:
                m = item_re.match(raw)
                if m:
                    cand = _safe_host(m.group(1))
                    if cand:
                        return cand
                continue
        m_inline = inline_re.match(stripped)
        if m_inline:
            for item in m_inline.group(1).split(","):
                cand = item.strip().strip('"').strip("'").strip()
                if cand and token_re.match(cand):
                    cand = _safe_host(cand)
                    if cand:
                        return cand
            continue
        if re.match(r"^domains:\s*(?:#.*)?$", stripped):
            domains_indent = indent
    return ""


def main():
    ap = argparse.ArgumentParser(description="生成本节点接入 hy2-ops-console 所需的信息")
    ap.add_argument("--config", default=CONFIG)
    ap.add_argument("--portal", dest="portal_file", default=PORTAL)
    ap.add_argument("--meta", dest="meta_file", default=META)
    ap.add_argument("--panel", help="面板地址，如 https://mb.teyir.com")
    # 也可用环境变量 PANEL_ADMIN_TOKEN 传：命令行参数会出现在 ps / shell 历史里。
    ap.add_argument("--admin-token", default=os.environ.get("PANEL_ADMIN_TOKEN"),
                    help="面板管理员 JWT（用于 --register 或 --format curl；也可设环境变量 PANEL_ADMIN_TOKEN）")
    ap.add_argument("--name", help="节点名，默认用 域名-端口")
    ap.add_argument("--format", choices=["text", "json", "curl"], default="text")
    ap.add_argument("--register", action="store_true", help="直接 POST 到面板完成登记")
    args = ap.parse_args()

    cfg_text, portal_text = read(args.config), read(args.portal_file)
    if cfg_text is None or portal_text is None:
        missing = [p for p, t in ((args.config, cfg_text), (args.portal_file, portal_text))
                   if t is None]
        print("找不到：" + "、".join(missing), file=sys.stderr)
        print("本脚本要在已经装好 hysteria2 的节点上跑。", file=sys.stderr)
        return 2

    try:
        meta = json.loads(portal_text)
    except Exception as e:
        print(f"portal.json 解析失败：{e}", file=sys.stderr)
        return 2
    if not isinstance(meta, dict):
        print("portal.json 格式损坏：顶层必须是 JSON 对象。", file=sys.stderr)
        return 2

    raw_api_key = meta.get("api_key")
    api_key = raw_api_key.strip() if isinstance(raw_api_key, str) else ""
    if (not api_key.isascii()
            or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in api_key)):
        print("portal.json 中的 api_key 包含非法空白、非 ASCII 或控制字符，请检查配置文件。", file=sys.stderr)
        return 2
    if args.name is not None:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in args.name):
            print("--name 不能包含换行或控制字符", file=sys.stderr)
            return 2
        args.name = args.name.strip()
        if len(args.name) > 256:
            print("--name 长度不能超过 256 个字符", file=sys.stderr)
            return 2
    raw_portal_port = meta.get("port")
    if isinstance(raw_portal_port, int) and not isinstance(raw_portal_port, bool) and 1 <= raw_portal_port <= 65535:
        portal_port = raw_portal_port
    elif (isinstance(raw_portal_port, str) and raw_portal_port.strip().isascii()
          and raw_portal_port.strip().isdigit() and len(raw_portal_port.strip()) <= 16
          and 1 <= int(raw_portal_port.strip()) <= 65535):
        portal_port = int(raw_portal_port.strip())
    else:
        portal_port = None
    if not api_key:
        print("portal.json 里没有 api_key —— 这台节点的 portal 版本太旧，"
              "请先升级 hysteria2-installer。", file=sys.stderr)
        return 2

    cfg = parse_simple_yaml(cfg_text)
    masq = cfg.get("masquerade", {})

    # 域名：优先 client_meta.json（门户发订阅用的同一个地址），
    # 再退回 acme.domains 的第一项（绝不跨段抓 acl 等无关段落里的列表项）。
    domain = meta_host(read(args.meta_file)) or acme_first_domain(cfg_text)

    # 对外可达端口 = masquerade.listenHTTPS
    # 可能写成 `:8443` 或 `0.0.0.0:8443`：只取最后一个冒号后的数字（2026-11-04 修），
    # 旧实现拼出 https://a.com:0.0.0.0:8443 还返回 0；且只读取 masquerade 段内，绝不跨段误抓。
    https_port = (masq.get("listenHTTPS") or "").rpartition(":")[2].strip()
    if not (https_port.isascii() and https_port.isdigit()):
        # 回退解析同样限定在顶层 masquerade: 块内，仅匹配首个子行缩进对应的一级子键，防止深层嵌套同名键泄漏。
        in_masq = False
        masq_sub_indent = None
        https_port = ""
        for raw_line in cfg_text.splitlines():
            s_line = raw_line.strip()
            if not s_line or s_line.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip())
            if indent == 0:
                in_masq = bool(re.match(r"^masquerade:\s*(?:#.*)?$", s_line))
                masq_sub_indent = None
                continue
            if in_masq:
                if masq_sub_indent is None:
                    masq_sub_indent = indent
                if indent != masq_sub_indent:
                    continue
                m2 = re.match(r"^listenHTTPS:\s*[\"']?(?:[^\s#\"']*:)?([0-9]+)[\"']?\s*(?:#.*)?$", s_line)
                if m2:
                    https_port = m2.group(1)
                    break
    # 端口 0 / 越界拼出的地址永远连不上，旧实现照样输出并返回 0（2026-11-12 修）；
    # 同时去掉十进制前导零（如 08443 -> 8443），避免严格 URL 解析器拒绝，并限制数字串长度防止超大整数异常。
    if https_port.isascii() and https_port.isdigit() and len(https_port) <= 16 and 1 <= int(https_port) <= 65535:
        https_port = str(int(https_port))
    else:
        https_port = ""

    if not https_port:
        print("=" * 60, file=sys.stderr)
        print("这台节点没有对外可达的 API 通道。", file=sys.stderr)
        print("portal.py 只监听 127.0.0.1:%s，面板在另一台机器上连不到它。" % portal_port,
              file=sys.stderr)
        print("需要在 config.yaml 的 masquerade 段加一行：", file=sys.stderr)
        print("    listenHTTPS: :8443      # 或别的未被占用的端口", file=sys.stderr)
        print("然后重启 hysteria-server，再跑一次本脚本。", file=sys.stderr)
        print("=" * 60, file=sys.stderr)
        return 3

    # `listen` 也可能带主机（`0.0.0.0:443` / `[::]:443`）：旧实现只去掉开头的冒号，
    # listen_port 变成 null、建议节点名成了 `a.com-0.0.0.0:443`（2026-11-12 修）。
    listen = (cfg.get("listen", {}).get("__value__") or "").rpartition(":")[2].strip()
    if listen.isascii() and listen.isdigit() and len(listen) <= 16 and 1 <= int(listen) <= 65535:
        listen = str(int(listen))
    else:
        listen = ""
    if not domain:
        # 没有主机名就拼不出能用的地址；旧实现输出 `https://<端口>` 并返回 0。
        print("取不到节点的对外地址：client_meta.json 没有 server_name / public_ip，"
              "config.yaml 里也没有 acme.domains。", file=sys.stderr)
        return 3
    host = f"[{domain}]" if ":" in domain and not domain.startswith("[") else domain
    api_url = f"https://{host}:{https_port}"

    result = {
        "api_url": api_url,
        "api_key": api_key,
        "domain": domain,
        "listen_port": int(listen) if listen.isdigit() else None,
        "portal_port": portal_port,
        "masquerade_https_port": int(https_port) if https_port.isdigit() else None,
        "suggested_name": (f"{domain}-{listen}" if domain and listen else domain),
    }

    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 0

    if args.format == "curl" or args.register:
        if not args.panel:
            print("--format curl / --register 需要 --panel", file=sys.stderr)
            return 2
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in args.panel):
            print("--panel 不能包含控制字符", file=sys.stderr)
            return 2
        raw_panel = args.panel.strip()
        if (not raw_panel or not raw_panel.isascii()
                or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_panel)
                or any(ch in "?#;\\" for ch in raw_panel)):
            print("--panel 不能包含空白、非 ASCII、控制字符或 ? # ; \\", file=sys.stderr)
            return 2
        # 只接受 https 且不含查询串、锚点、参数或空端口：避免把 /api/nodes 拼进错误位置。
        try:
            _p = urllib.parse.urlsplit(raw_panel)
            _panel_port = _p.port
            _panel_host = _p.hostname
        except ValueError:
            print("--panel 地址或端口格式不合法", file=sys.stderr)
            return 2
        if _panel_port is not None and not (1 <= _panel_port <= 65535):
            print("--panel 端口不合法（必须在 1-65535 之间）", file=sys.stderr)
            return 2
        if (_p.scheme != "https" or not _panel_host or not _safe_host(_panel_host)
                or _p.netloc.endswith(":")
                or _p.username is not None or _p.password is not None or _p.query or _p.fragment):
            print("--panel 必须是 https:// 开头的面板地址（不能包含凭据、空端口、? 或 #）", file=sys.stderr)
            return 2
        _path_stage = _p.path or ""
        _path_bad = False
        for _round in range(4):
            _lower_stage = _path_stage.lower()
            if ("%2f" in _lower_stage or "%5c" in _lower_stage or "%00" in _lower_stage
                    or "\\" in _path_stage
                    or any(ord(ch) < 32 or ord(ch) == 127 for ch in _path_stage)
                    or any(seg == ".." for seg in re.split(r"[/\\]", _path_stage))):
                _path_bad = True
                break
            _decoded_stage = urllib.parse.unquote(_path_stage)
            if _decoded_stage == _path_stage:
                break
            _path_stage = _decoded_stage
        else:
            _lower_stage = _path_stage.lower()
            if ("%2f" in _lower_stage or "%5c" in _lower_stage or "%00" in _lower_stage
                    or "\\" in _path_stage
                    or any(ord(ch) < 32 or ord(ch) == 127 for ch in _path_stage)
                    or any(seg == ".." for seg in re.split(r"[/\\]", _path_stage))):
                _path_bad = True
        if _path_bad:
            print("--panel 路径不能包含上级目录穿越段（..）或编码分隔符", file=sys.stderr)
            return 2
        panel = raw_panel.rstrip("/")

    if args.format == "curl":
        body = json.dumps({
            "name": args.name or result["suggested_name"],
            "api_url": result["api_url"],
            "api_key": result["api_key"],
        }, ensure_ascii=False, allow_nan=False)
        # 每个值都按 shell 规则引用（2026-11-04 修）：旧实现原样放进单引号，--name 里一个 '
        # 就能拼出任意命令，用户粘贴即执行。JWT 不原样打印，用环境变量引用，免得留在终端/历史里。
        print("curl -X POST %s \\" % shlex.quote(panel + "/api/nodes"))
        print('  -H "Authorization: Bearer ${PANEL_ADMIN_TOKEN:?请先 export PANEL_ADMIN_TOKEN=<管理员JWT>}" \\')
        print("  -H 'Content-Type: application/json' \\")
        print("  -d %s" % shlex.quote(body))
        return 0

    if args.register:
        if not args.panel:
            print("--register 需要 --panel", file=sys.stderr)
            return 2
        if not args.admin_token or not args.admin_token.strip():
            print("--register 需要 --admin-token", file=sys.stderr)
            return 2
        admin_token = args.admin_token.strip()
        if (not admin_token.isascii()
                or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in admin_token)):
            print("--admin-token 不能包含空白、非 ASCII 或控制字符", file=sys.stderr)
            return 2
        body = json.dumps({
            "name": args.name or result["suggested_name"],
            "api_url": result["api_url"],
            "api_key": result["api_key"],
        }, ensure_ascii=False, allow_nan=False).encode()
        req = urllib.request.Request(panel + "/api/nodes", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + admin_token)
        try:
            with _open_no_redirect(req, timeout=30) as r:
                if 300 <= getattr(r, "status", 200) < 400:
                    print(f"登记失败：面板返回重定向 HTTP {r.status}，已拒绝跟随以防泄露令牌", file=sys.stderr)
                    return 1
                print(f"登记成功 HTTP {r.status}")
                print(r.read(65536).decode("utf-8", errors="replace"))
            return 0
        except urllib.error.HTTPError as e:
            try:
                detail = e.read(4096).decode("utf-8", errors="replace")[:300]
            except OSError as read_exc:
                detail = f"(响应体读取失败: {read_exc})"
            finally:
                try:
                    e.close()
                except OSError:
                    pass
            print(f"登记失败 HTTP {e.code}: {detail}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"登记失败：{type(e).__name__}: {e}", file=sys.stderr)
            return 1

    # 默认：人类可读
    print("=" * 58)
    print("把下面两行粘进面板的「登记节点」对话框")
    print("=" * 58)
    print(f"  节点 API 地址 (api_url) : {result['api_url']}")
    print(f"  通信密钥      (api_key) : {result['api_key']}")
    print("-" * 58)
    print(f"  建议节点名              : {result['suggested_name']}")
    print(f"  hy2 监听端口 (UDP)      : {listen or '—'}")
    print(f"  portal 内网端口         : {portal_port}")
    print(f"  对外 API 端口           : {https_port}  ← 取自 masquerade.listenHTTPS")
    print("=" * 58)
    return 0


if __name__ == "__main__":
    sys.exit(main())
