#!/usr/bin/env bash
# fix_cert_chain.sh — 修复 Hysteria 2 节点的「TLS 证书链不完整」问题
#
# 症状：
#   * 节点进程正常、端口在监听，客户端也能建立 QUIC 连接；
#   * 但客户端立即报 `x509: certificate signed by unknown authority`
#     （v2rayNG / v2rayN / Xray / 官方 hysteria 客户端都一样）；
#   * 服务端日志类似 sni guard / failed to verify certificate。
#
# 根因：
#   config.yaml 的 tls.cert 指向仅含【叶证书】的 <domain>.cer，
#   而不是携带中间证书的 fullchain。Go 系客户端不会通过 AIA 自动补链，
#   于是验证不到受信任根。把 tls.cert 换成 fullchain(.cer/.pem) 即可。
#
# 用法：
#   sudo bash fix_cert_chain.sh                 # 自动修复并重启
#   sudo bash fix_cert_chain.sh --dry-run       # 只检查，不改动、不重启
#   sudo bash fix_cert_chain.sh --config /etc/hysteria/config.yaml
#
set -uo pipefail

CONFIG="/etc/hysteria/config.yaml"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        # 缺值时 shift 2 失败而 $1 不变，旧实现在这里死循环（2026-11-04 修）
        --config)  [[ $# -ge 2 ]] || { echo "--config 需要取值"; exit 2; }; CONFIG="$2"; shift 2 ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "未知参数: $1"; exit 2 ;;
    esac
done
[[ "$CONFIG" == -* ]] && CONFIG="./$CONFIG"

c_red=$'\033[31m'; c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_cyn=$'\033[36m'; c_rst=$'\033[0m'
info(){ echo "${c_cyn}[*]${c_rst} $*"; }
ok(){   echo "${c_grn}[✓]${c_rst} $*"; }
warn(){ echo "${c_ylw}[!]${c_rst} $*"; }
err(){  echo "${c_red}[✗]${c_rst} $*"; }

cert_of () {   # 从 config.yaml 取出 tls.cert 路径
    # install.sh 写的是 `cert: "/path"`（带引号）：引号与行尾注释都要去掉，
    # 否则拿 "\"/path\"" 去找文件，必然报「证书文件不存在」（2026-11-03 修）。
    # 顶格 `tls:` 允许带行尾注释（如 `tls: # 自定义证书`）。
    awk '/^tls:[[:space:]]*(#.*)?$/{f=1;next} /^[^[:space:]#]/{f=0}
         f && /^[[:space:]]+cert:/{
             sub(/^[[:space:]]+cert:[[:space:]]*/,"")
             if ($0 ~ /^"/) { sub(/^"/,""); sub(/".*$/,"") }
             else if ($0 ~ /^\047/) { sub(/^\047/,""); sub(/\047.*$/,"") }
             else { sub(/[[:space:]]+#.*$/,""); sub(/[[:space:]]+$/,"") }
             print; exit
         }' "$1"
}
n_certs () { local n; n="$(grep -Ec '^-----BEGIN CERTIFICATE-----[[:space:]]*$' -- "$1" 2>/dev/null)" || true; echo "${n:-0}"; }
# 复用同一密钥签出的不同域名或不同批次证书不可互换。
leaf_digest () {
    openssl x509 -in "$1" -outform DER 2>/dev/null | openssl sha256 | awk '{print $NF}'
}

verify_chain () {
    python3 -I - "$1" "$_want" "$SNI" "$_cfg_dir/client_meta.json" <<'PYCHAIN'
import base64, hashlib, json, os, re, stat, subprocess, sys, tempfile
from pathlib import Path

def read(path, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError
        return data

def verify(*args):
    subprocess.run(['openssl', 'verify', *args], check=True, capture_output=True, timeout=8)

try:
    path, expected, name, meta = sys.argv[1:]
    if os.path.lexists(meta):
        if os.path.islink(meta):
            raise ValueError
        name = json.loads(read(meta, 1024 * 1024)).get('server_name') or name
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}', name):
        raise ValueError
    raw = read(path, 4 * 1024 * 1024)
    block = re.compile(rb'-----BEGIN CERTIFICATE-----\s+([a-zA-Z0-9+/=\s]+)-----END CERTIFICATE-----')
    certs = list(block.finditer(raw))
    if not 2 <= len(certs) <= 16 or block.sub(b'', raw).strip():
        raise ValueError
    ids = [hashlib.sha256(base64.b64decode(b''.join(c[1].split()), validate=True)).hexdigest() for c in certs]
    if ids[0] != expected or len(set(ids)) != len(ids):
        raise ValueError
    with tempfile.TemporaryDirectory() as tmp:
        files = [Path(tmp) / str(i) for i in range(len(certs))]
        for file, cert in zip(files, certs):
            file.write_bytes(cert[0] + b'\n')
        # 逐对核实链顺序和签名，再以系统信任库校验全链、用途和原目标域名。
        for child, issuer in zip(files, files[1:]):
            verify('-partial_chain', '-trusted', issuer, child)
        issuers = Path(tmp) / 'issuers.pem'
        issuers.write_bytes(b''.join(c[0] + b'\n' for c in certs[1:]))
        verify('-purpose', 'sslserver', '-verify_hostname', name, '-untrusted', issuers, files[0])
    print(name)
except (OSError, ValueError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
    sys.exit(1)
PYCHAIN
}
# 只改 tls: 段里的 cert: 行，按字面替换（2026-11-04 修）：旧实现 sed 全文替换且把路径当
# 正则，key: "/x/a.cer.key" 这种同前缀路径会一起被改坏，hysteria 随即起不来。
set_tls_cert () {   # $1=config $2=new path
    local tmp=""
    trap 'trap - RETURN; trap - INT TERM; rm -f "${tmp:-}"' RETURN
    trap 'rm -f "${tmp:-}"; exit 130' INT
    trap 'rm -f "${tmp:-}"; exit 143' TERM
    [[ -n "${1:-}" && "$1" != -* && ! -L "$1" && -f "$1" ]] || return 1
    [[ -n "${2:-}" ]] || return 1
    case "$2" in
        *'"'*|*'\'*|*$'\n'*|*$'\r'*|*$'\t'*) return 1 ;;
    esac
    [[ ! "$2" =~ [[:cntrl:]] ]] || return 1
    tmp="$(umask 077 && mktemp "${1}.XXXXXX")" || return 1
    NEW_CERT="$2" awk '
        /^tls:[[:space:]]*(#.*)?$/ {f=1; print; next}
        /^[^[:space:]#]/ {f=0}
        f && !done && /^[[:space:]]+cert:/ {
            match($0, /^[[:space:]]+cert:/); print substr($0, 1, RLENGTH) " \"" ENVIRON["NEW_CERT"] "\""
            done=1; next
        }
        {print}
        END { if (!done) exit 1 }' "$1" > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod --reference="$1" "$tmp" 2>/dev/null || chmod 600 "$tmp" 2>/dev/null || true
    chown --reference="$1" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$1" || { rm -f "$tmp"; return 1; }
}
# 通过同目录临时文件原子回滚配置，避免覆盖过程中断留下半截 config.yaml，并显式恢复原权限与属主属组。
restore_config_file () {   # $1=backup $2=target [$3=orig_mode] [$4=orig_owner]
    local tmp="" orig_mode="${3:-}" orig_owner="${4:-}"
    trap 'trap - RETURN; trap - INT TERM; rm -f "${tmp:-}"' RETURN
    trap 'rm -f "${tmp:-}"; exit 130' INT
    trap 'rm -f "${tmp:-}"; exit 143' TERM
    [[ -n "${1:-}" && -n "${2:-}" && "$2" != -* && ! -L "$2" ]] || return 1
    tmp="$(umask 077 && mktemp "${2}.restore.XXXXXX")" || return 1
    cp -a -- "$1" "$tmp" || { rm -f "$tmp"; return 1; }
    if [[ -n "$orig_mode" ]]; then
        chmod "$orig_mode" "$tmp" 2>/dev/null || chmod --reference="$2" "$tmp" 2>/dev/null || true
    elif [[ -f "$2" ]]; then
        chmod --reference="$2" "$tmp" 2>/dev/null || true
    fi
    if [[ -n "$orig_owner" ]]; then
        chown "$orig_owner" "$tmp" 2>/dev/null || chown --reference="$2" "$tmp" 2>/dev/null || true
    elif [[ -f "$2" ]]; then
        chown --reference="$2" "$tmp" 2>/dev/null || true
    fi
    mv -f "$tmp" "$2" || { rm -f "$tmp"; return 1; }
}
# 重启前先清失败计数（2026-11-12 修，与 do_upgrade.sh 同理）：证书出问题时服务常已反复崩溃、
# 撞上 StartLimitBurst，这时 restart 被直接拒绝，修好的链被当成「起不来」回滚。
restart_hysteria () {
    systemctl reset-failed hysteria-server 2>/dev/null || true
    systemctl restart hysteria-server 2>/dev/null || true
}
# masquerade 的对外端口，与门户 read_masquerade_port 同一规则（2026-11-12 修）：
# 跳过注释行，去掉引号与行尾注释，只取最后一个冒号后的数字。旧实现遇到
# `0.0.0.0:8443` / `":8443"` 拿整串去连，修好的链被报成「验证未通过」。
masq_https_port () {   # $1=config
    awk '
        /^masquerade:[[:space:]]*(#.*)?$/ { f=1; next }
        /^[^[:space:]#]/ { f=0 }
        f && /^[[:space:]]+listenHTTPS:/ {
            v = $0
            sub(/^[[:space:]]+listenHTTPS:[[:space:]]*/, "", v)
            sub(/[[:space:]]+#.*$/, "", v)
            gsub(/["\047[:space:]]/, "", v)
            n = split(v, parts, ":"); v = parts[n]
            if (v ~ /^[0-9]+$/ && length(v) <= 16 && v + 0 >= 1 && v + 0 <= 65535) { print v + 0; exit }
        }' "$1"
}
# 验证用的 SNI：先取 SAN 里第一个 DNS 名（通配符换成 www.），没有 SAN 再退回 CN，
# 且只取 CN 本身（2026-11-12 修）。旧实现从 -subject 整行截 CN 之后的全部内容：
# `CN = a.com, O = X` 截成 `a.com,O=X`；不带 CN 的证书得到空串，退回 localhost 去握手。
cert_sni () {   # $1=cert
    local p="${1:-}" s=""
    [[ -n "$p" && ! "$p" =~ [[:cntrl:]] ]] || return 0
    [[ "$p" == -* ]] && p="./$p"
    s="$(openssl x509 -in "$p" -noout -ext subjectAltName 2>/dev/null \
         | grep -o 'DNS:[^,[:space:]]*' | head -n1 | cut -d: -f2)" || true
    if [[ -z "$s" ]]; then
        s="$(openssl x509 -in "$p" -noout -subject -nameopt multiline 2>/dev/null \
             | sed -n 's/^[[:space:]]*commonName[[:space:]]*=[[:space:]]*//p' | head -n1)" || true
    fi
    [[ "$s" == \*.* ]] && s="www.${s#\*.}"
    if [[ ! "$s" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; then
        s=""
    fi
    printf '%s' "$s"
}

[[ ! -L "$CONFIG" && -f "$CONFIG" ]] || { err "找不到有效的常规配置文件（不允许符号链接）：$CONFIG"; exit 1; }
# 校验常规配置文件后立即按物理父目录绝对化，避免以相对路径或符号链接父目录调用 --config 时产生逻辑与物理路径分叉。
_cfg_dir="$(cd -P -- "$(dirname -- "$CONFIG")" && pwd -P)" || { err "无法解析配置文件所在目录：$CONFIG"; exit 1; }
_cfg_base="$(basename -- "$CONFIG")"
if [[ "$_cfg_dir" == "/" ]]; then
    CONFIG="/${_cfg_base}"
else
    CONFIG="${_cfg_dir}/${_cfg_base}"
fi
[[ ! -L "$CONFIG" && -f "$CONFIG" ]] || { err "规范化后的配置文件无效或为符号链接：$CONFIG"; exit 1; }
if [[ "$DRY_RUN" != "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "需要 root 运行（要改 $CONFIG 并重启服务）；只检查请加 --dry-run。"; exit 1
fi

# 与安装器、门户共同使用配置目录中的核心操作锁。只读检查不创建锁。
lock_core_for_repair () {
    local lock_file="${_cfg_dir}/.core-operation.lock" old_umask
    [[ ! -L "$lock_file" && ( ! -e "$lock_file" || -f "$lock_file" ) ]] || return 1
    old_umask="$(umask)" || return 1
    umask 077
    if ! exec {repair_lock_fd}>>"$lock_file"; then
        umask "$old_umask"
        return 1
    fi
    umask "$old_umask"
    flock -n "$repair_lock_fd" || return 1
    [[ ! -L "$lock_file" && -f "$lock_file" && "$lock_file" -ef "/proc/self/fd/$repair_lock_fd" ]]
}

repair_can_restart () {
    local state="${_cfg_dir}/portal.json"
    [[ -e "$state" || -L "$state" ]] || return 0
    [[ ! -L "$state" && -f "$state" && -r "$state" ]] || return 1
    python3 -I - "$state" 2>/dev/null <<'PYSTATE'
import json, os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd, 'rb') as stream:
    info = os.fstat(fd)
    limit = 16 * 1024 * 1024
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        sys.exit(1)
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        sys.exit(1)
state = json.loads(raw.decode('utf-8'))
if not isinstance(state, dict):
    sys.exit(1)
flag = state.get('traffic_suspend')
sys.exit(0 if flag is None or (isinstance(flag, dict) and flag.get('suspended', False) is False) else 1)
PYSTATE
}

if [[ "$DRY_RUN" != "1" ]] && ! lock_core_for_repair; then
    err "无法取得核心操作锁，未修改配置。请检查锁文件、flock 或正在执行的升级。"
    exit 1
fi
CERT_FILE="$(cert_of "$CONFIG")"

if [[ -z "$CERT_FILE" ]]; then
    if grep -qE '^acme:' -- "$CONFIG"; then
        ok "配置使用 hysteria 内置 ACME（acme: 段），由服务端自动下发完整链，无需修复。"
    else
        warn "未找到 tls.cert，也没有 acme: 段 —— 请人工确认证书配置。"
    fi
    exit 0
fi

if [[ "$CERT_FILE" =~ [[:cntrl:]] ]]; then
    err "证书路径包含非法控制字符，已中止：$CERT_FILE"
    exit 1
fi
[[ "$CERT_FILE" != /* && ! "$CERT_FILE" =~ ^[A-Za-z]:[/\\] ]] && CERT_FILE="$(dirname "$CONFIG")/${CERT_FILE}"
[[ "$CERT_FILE" == -* ]] && CERT_FILE="./$CERT_FILE"
info "当前证书文件：$CERT_FILE"
[[ -f "$CERT_FILE" && -r "$CERT_FILE" ]] || { err "证书文件不存在或不可读：$CERT_FILE"; exit 1; }

COUNT="$(n_certs "$CERT_FILE")"
info "该文件包含证书数量：$COUNT"
CHANGED=0
_want="$(leaf_digest "$CERT_FILE")" || _want=""
SNI="$(cert_sni "$CERT_FILE")"

if [[ ! "$COUNT" =~ ^[0-9]+$ || "$COUNT" -lt 1 ]]; then
    err "证书文件不含有效 PEM 证书块（COUNT=${COUNT:-0}）：$CERT_FILE"
    exit 1
elif [[ "$COUNT" -ge 2 ]]; then
    SNI="$(verify_chain "$CERT_FILE")" || { err "现有证书链、域名或系统信任校验失败，未修改配置。"; exit 1; }
    ok "证书文件已包含完整链（$COUNT 张），无需修改。"
else
    warn "仅 1 张证书 = 只有叶证书，缺少中间证书。开始查找同目录的 fullchain。"

    DIR="$(dirname -- "$CERT_FILE")"
    FULL=""
    # 候选链的叶证书必须就是当前这张（2026-11-04 修）：多域名机器上上级目录的
    # fullchain 可能属于别的域名，旧实现照单全收，服务端随即出示错的证书。
    for cand in "$DIR/fullchain.cer" "$DIR/fullchain.pem" "$DIR/../fullchain.cer" "$DIR/../fullchain.pem"; do
        if [[ -f "$cand" ]] && [[ "$(n_certs "$cand")" -ge 2 ]] \
                && [[ -n "$_want" ]] && verify_chain "$cand" >/dev/null; then
            FULL="$cand"; break
        fi
    done

    if [[ -z "$FULL" ]]; then
        err "未找到可用的 fullchain 文件。请检查叶证书是否一致、目标域名、链顺序和系统信任库。"
        exit 1
    fi
    # 仅按物理路径规范化完整链父目录并保留原文件名，消除符号链接父目录逻辑/物理路径分叉且绝不解开叶文件自动续签软链接。
    if [[ ! "$FULL" =~ ^[A-Za-z]:[/\\] || "$FULL" == *"/.."* || "$FULL" == *"\\.."* ]]; then
        _full_dir="$(cd -P -- "$(dirname -- "$FULL")" && pwd -P)" || { err "无法解析完整链证书目录：$FULL"; exit 1; }
        _full_base="$(basename -- "$FULL")"
        if [[ "$_full_dir" == "/" ]]; then
            FULL="/${_full_base}"
        else
            FULL="${_full_dir}/${_full_base}"
        fi
    fi
    # 规范化后重新校验两端，避免验证和写入之间的路径分叉或证书轮换。
    if [[ ! -f "$FULL" || -z "$_want" || "$(leaf_digest "$CERT_FILE" || true)" != "$_want" ]] \
            || ! SNI="$(verify_chain "$FULL")"; then
        err "规范化后的完整链文件校验未通过（可能存在路径解析分叉或文件变更）：$FULL"
        exit 1
    fi
    ok "找到完整链文件：$FULL"

    if [[ "$DRY_RUN" == "1" ]]; then
        info "[dry-run] 将把 tls.cert：$CERT_FILE"
        info "[dry-run]        改为：$FULL"
        info "[dry-run] 然后重启 hysteria-server。"
        exit 0
    fi

    ORIG_MODE="$(stat -c '%a' -- "$CONFIG" 2>/dev/null || stat -f '%Lp' -- "$CONFIG" 2>/dev/null || true)"
    ORIG_OWNER="$(stat -c '%u:%g' -- "$CONFIG" 2>/dev/null || stat -f '%u:%g' -- "$CONFIG" 2>/dev/null || true)"
    BK="$(umask 077 && mktemp "${CONFIG}.bak.$(date +%Y%m%d%H%M%S).$$.XXXXXX")" || { err "创建备份文件失败，未做任何修改。"; exit 1; }
    # 以私有掩码重定向复制内容而非 cp -a，彻底消除备份期间短暂放宽原宽松权限的泄露窗口。
    (umask 077 && cat -- "$CONFIG" > "$BK" && chmod 600 "$BK") || { rm -f "$BK"; err "备份配置失败，未做任何修改。"; exit 1; }
    info "已备份原配置：$BK"

    set_tls_cert "$CONFIG" "$FULL" || { restore_config_file "$BK" "$CONFIG" "$ORIG_MODE" "$ORIG_OWNER" || true; err "写入配置失败，已恢复备份。"; exit 1; }
    NEW="$(cert_of "$CONFIG")"
    if [[ "$NEW" != "$FULL" ]]; then
        restore_config_file "$BK" "$CONFIG" "$ORIG_MODE" "$ORIG_OWNER" || true
        err "写入后回读校验不一致（期望：$FULL，实际：${NEW:-空}），已恢复备份。"
        exit 1
    fi
    ok "tls.cert 已更新为：$NEW"
    CHANGED=1
fi

if [[ "$DRY_RUN" == "1" ]]; then
    info "[dry-run] 当前配置无需改动，未重启任何服务。"
    exit 0
fi

if ! repair_can_restart; then
    warn "节点已停用或停用状态不可确认。保留当前配置，跳过重启与在线验证，待恢复后生效。"
    exit 0
fi
if [[ "$CHANGED" == "1" ]]; then
    info "重启 hysteria-server ..."
    restart_hysteria
    sleep 3
    # 起不来就恢复原配置（2026-11-04 修）：旧实现留着改坏的配置，节点直接掉线。
    if ! systemctl is-active --quiet hysteria-server 2>/dev/null; then
        err "新配置下 hysteria-server 未能启动，已恢复原配置：$BK"
        restore_config_file "$BK" "$CONFIG" "$ORIG_MODE" "$ORIG_OWNER" || true
        if ! repair_can_restart; then
            warn "节点已停用或停用状态不可确认，已跳过回滚重启。"
            exit 1
        fi
        restart_hysteria
        sleep 2
        if ! systemctl is-active --quiet hysteria-server 2>/dev/null; then
            err "回滚后 hysteria-server 仍未恢复运行，请立即检查 journalctl -u hysteria-server。"
        fi
        exit 1
    fi
fi
systemctl is-active --quiet hysteria-server 2>/dev/null || { warn "hysteria-server 当前不是 active，请人工确认。"; }

SUB_PORT="$(masq_https_port "$CONFIG")"
[[ -n "$SUB_PORT" ]] || SUB_PORT=8443

if command -v openssl >/dev/null 2>&1; then
    info "验证 127.0.0.1:${SUB_PORT} 服务出的证书链 (SNI=${SNI:-localhost}) ..."
    if command -v timeout >/dev/null 2>&1; then
        CHAIN="$(echo | timeout 8 openssl s_client -connect "127.0.0.1:${SUB_PORT}" -servername "$SNI" -verify_hostname "$SNI" 2>/dev/null \
                 | grep -E 's:|i:|Verify return code' || true)"
    else
        CHAIN="$(echo | openssl s_client -connect "127.0.0.1:${SUB_PORT}" -servername "$SNI" -verify_hostname "$SNI" 2>/dev/null \
                 | grep -E 's:|i:|Verify return code' || true)"
    fi
    echo "$CHAIN" | sed 's/^/    /'
    if echo "$CHAIN" | grep -Eq 'Verify return code: 0([^0-9]|$)'; then
        ok "证书链完整，客户端可正常校验。完成。"
    else
        warn "验证未通过（可能 SNI 不匹配或链仍不完整），请人工复查。"
    fi
fi
