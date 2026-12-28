#!/usr/bin/env bash
# ==============================================================================
# hy2-awgctl —— AmneziaWG (AWG) 服务端控制工具
#
# 隶属项目: hysteria2-installer
# GitHub:   https://github.com/yys9253462-gif/hysteria2-installer
#
# 为什么是独立脚本：
#   install.sh 的菜单（命令行）和 portal.py（Web 门户）都要管理 AmneziaWG。
#   把引擎收敛到这一个文件，两边都只做调用，避免同一套配置生成逻辑写两遍。
#
# 部署形态：用户态（amneziawg-go），不编译内核模块、不引入 Docker。
#   理由见 install.sh 中 AmneziaWG 段落顶部注释。
#
# 重要约束（改这个文件前务必读完）：
#   1. S1-S4 / H1-H4 / HeaderProtectionKey 必须与客户端【逐字节一致】，
#      任何一端改动都会导致完全连不上。改这里 = 改所有已发放的客户端配置。
#   2. 监听端口必须避开 Hysteria2 的端口跳跃区间 20000-40000，否则入站 UDP
#      会被 iptables REDIRECT 到 Hysteria 主端口，AWG 收不到任何握手包。
#   3. H1~H4 之间不得重叠（官方硬性要求），本脚本用四分带取值天然满足。
#   4. AWG 3.x 的头部保护要求 S1-S4 全部 >= 12。
# ==============================================================================

set -euo pipefail

VERSION="1.0.0"

# ------------------------------------------------------------------ 常量
AWG_DIR="/etc/amnezia/amneziawg"
AWG_LINK="awg0"
AWG_CONFIG="${AWG_DIR}/${AWG_LINK}.conf"
AWG_GO_BIN="/usr/local/bin/amneziawg-go"
AWG_BIN="/usr/local/bin/awg"
AWG_QUICK_BIN="/usr/local/bin/awg-quick"
AWG_SERVICE_NAME="amneziawg-server"
AWG_SERVICE="/etc/systemd/system/${AWG_SERVICE_NAME}.service"
AWG_META_FILE="${AWG_DIR}/awg_meta.json"
AWG_PEERS_FILE="${AWG_DIR}/awg_peers.json"
AWG_VERSION_FILE="${AWG_DIR}/binaries.VERSION"
AWG_CTL_INSTALLED="/usr/local/bin/hy2-awgctl"
HY2_CLIENT_META_FILE="/etc/hysteria/client_meta.json"
HY2_PORTAL_FILE="/etc/hysteria/portal.json"
AWG_TRANSACTION_DIR=""
AWG_TEMP_PATHS=()

awg_register_temp() {
    local p
    for p in "$@"; do
        [[ -n "$p" ]] || continue
        AWG_TEMP_PATHS+=("$p")
    done
}

awg_unregister_temp() {
    local target p drop
    local -a kept=()
    for p in ${AWG_TEMP_PATHS[@]+"${AWG_TEMP_PATHS[@]}"}; do
        drop=0
        for target in "$@"; do
            if [[ "$p" == "$target" ]]; then
                drop=1
                break
            fi
        done
        (( drop == 0 )) && kept+=("$p")
    done
    AWG_TEMP_PATHS=(${kept[@]+"${kept[@]}"})
}

awg_cleanup_temp_paths() {
    local p
    for p in ${AWG_TEMP_PATHS[@]+"${AWG_TEMP_PATHS[@]}"}; do
        [[ -n "$p" ]] || continue
        rm -rf -- "$p" 2>/dev/null || true
    done
    AWG_TEMP_PATHS=()
}

AWG_REPO="${AWG_REPO:-yys9253462-gif/hysteria2-installer}"
AWG_RELEASE_TAG="${AWG_RELEASE_TAG:-awg-binaries}"

AWG_SUBNET="10.66.66"
# 规避 Hysteria2 端口跳跃区间(20000-40000) 与 WireGuard 默认端口(51820)
AWG_PORT_MIN=50000
AWG_PORT_MAX=59000

# 颜色（非终端时自动关闭）
if [[ -t 1 ]]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'
    BLUE='\033[0;34m'; CYAN='\033[0;36m'; PLAIN='\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; PLAIN=''
fi

log_info() { echo -e "${GREEN}[INFO]${PLAIN} $*" >&2; }
log_warn() { echo -e "${YELLOW}[WARN]${PLAIN} $*" >&2; }
log_err()  { echo -e "${RED}[ERROR]${PLAIN} $*" >&2; }
log_step() { echo -e "${CYAN}==>${PLAIN} ${BLUE}$*${PLAIN}" >&2; }

die() { log_err "$*"; exit 1; }

# need_value <选项名> <当前剩余参数个数> <该选项最少需要的参数个数>
# 用法： `--port) need_value "$1" "$#" 2 && port="$2"; shift 2 ;;`
# 目的：把「选项后面缺值」变成一句人话，而不是 `set -u` 的 unbound variable。
# 注意写成 `cmd && assign; shift 2`：need_value 失败时 die 已 exit 1，
# 不会走到 shift；成功时返回 0 才赋值。
need_value() {
    local opt="$1" have="$2" need="$3"
    if [[ "$have" -lt "$need" ]]; then
        die "${opt} 缺少取值（当前只剩 $((have - 1)) 个参数）"
    fi
}

require_root() {
    [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "本工具必须以 root 运行。"
}

require_jq() {
    command -v jq >/dev/null 2>&1 || die "缺少 jq，请先安装：apt-get install -y jq"
}

# ==============================================================================
# 基础工具
# ==============================================================================

# [min,max] 闭区间随机整数。用 /dev/urandom 而非 $RANDOM —— 后者只有 15 位，
# 覆盖不了 H1~H4 需要的 5..2147483647 区间。
awg_rand() {
    local min="${1:-}" max="${2:-}" span r
    [[ "$min" =~ ^[0-9]+$ && "$max" =~ ^[0-9]+$ ]] || return 1
    span=$(( 10#$max - 10#$min + 1 ))
    (( span > 0 )) || return 1
    # od 不可用时（极简镜像）会得到空串，直接参与算术会语法错误。
    r=$(od -An -N4 -tu4 /dev/urandom 2>/dev/null | tr -d ' \n')
    [[ "$r" =~ ^[0-9]+$ ]] || r="${RANDOM:-0}"
    echo $(( 10#$min + r % span ))
}

# 读取 meta 字段
meta_get() {
    local key="$1"
    if [[ -L "$AWG_META_FILE" || ! -f "$AWG_META_FILE" ]]; then
        echo ""
        return 0
    fi
    jq -r --arg k "$key" 'if type=="object" then .[$k] // empty else empty end' "$AWG_META_FILE" 2>/dev/null || echo ""
}

# 写入 meta 字段（原子替换）
meta_set() {
    local key="$1" value="$2" tmp=""
    trap 'rm -f -- "${tmp:-}"; trap - RETURN' RETURN
    if [[ -L "$AWG_DIR" || -L "$AWG_META_FILE" ]]; then
        die "AWG 配置目录或 meta 文件为符号链接，已拒绝写入 (key=${key})"
    fi
    mkdir -p "$AWG_DIR"
    chmod 700 "$AWG_DIR"
    [[ -f "$AWG_META_FILE" ]] || (umask 077; echo '{}' > "$AWG_META_FILE")
    tmp="$(umask 077; mktemp "${AWG_DIR}/.meta.XXXXXX")" || die "创建 meta 临时文件失败 (key=${key})"
    if jq --arg k "$key" --arg v "$value" \
        'if type=="object" then .[$k] = $v else error("meta not object") end' \
        "$AWG_META_FILE" > "$tmp" 2>/dev/null \
        && chmod 600 "$tmp" \
        && mv -f "$tmp" "$AWG_META_FILE"; then
        tmp=""
    else
        rm -f -- "$tmp"
        tmp=""
        die "写入 meta 失败 (key=${key})"
    fi
}

# 重启前先清失败计数：单元设了 StartLimitBurst=5 / 300 秒，5 分钟内第 6 次重启（安装、更新、
# 切协议线、resync、热加入失败的兜底）会被直接拒绝，事务回滚那次同样起不来，AWG 一直停着。
awg_restart_service() {
    systemctl reset-failed "$AWG_SERVICE_NAME" >/dev/null 2>&1 || true
    systemctl restart "$AWG_SERVICE_NAME"
}

is_installed() {
    [[ -x "$AWG_GO_BIN" && -x "$AWG_BIN" && -x "$AWG_QUICK_BIN" && -f "$AWG_CONFIG" ]]
}

service_active() {
    systemctl is-active --quiet "$AWG_SERVICE_NAME" 2>/dev/null
}

awg_transaction_snapshot() {
    local path index=0 state_file
    [[ ! -L "$AWG_DIR" ]] || { log_err "${AWG_DIR} 为符号链接，拒绝建立回滚快照"; return 1; }
    AWG_TRANSACTION_DIR="$(umask 077; mktemp -d "${TMPDIR:-/tmp}/hy2-awg-transaction.XXXXXX")" || return 1
    chmod 700 "$AWG_TRANSACTION_DIR" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
    AWG_TRANSACTION_DIR_MODE=0
    if [[ -d "$AWG_DIR" ]]; then
        AWG_TRANSACTION_DIR_MODE="$(stat -c '%a' "$AWG_DIR" 2>/dev/null || stat -f '%Lp' "$AWG_DIR" 2>/dev/null || echo 755)"
        : > "$AWG_TRANSACTION_DIR/original-dir.present" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
    else
        : > "$AWG_TRANSACTION_DIR/original-dir.absent" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
    fi
    for path in "$AWG_META_FILE" "$AWG_CONFIG" "$AWG_PEERS_FILE" "$AWG_SERVICE"; do
        [[ ! -L "$path" ]] || { log_err "${path} 为符号链接，拒绝建立回滚快照"; rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
        if [[ -e "$path" ]]; then
            cp -a -- "$path" "$AWG_TRANSACTION_DIR/$index" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
            : > "$AWG_TRANSACTION_DIR/$index.present" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
        fi
        index=$((index + 1))
    done
    index=4
    for path in "$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
        [[ ! -L "$path" ]] || { log_err "${path} 为符号链接，拒绝建立回滚快照"; rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
        if [[ -e "$path" ]]; then
            cp -a -- "$path" "$AWG_TRANSACTION_DIR/bin.$index" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
            : > "$AWG_TRANSACTION_DIR/bin.$index.present" || { rm -rf "$AWG_TRANSACTION_DIR"; AWG_TRANSACTION_DIR=""; return 1; }
        fi
        index=$((index + 1))
    done
    local snap_active snap_enabled
    snap_active="$(systemctl is-active "$AWG_SERVICE_NAME" 2>/dev/null || true)"
    snap_enabled="$(systemctl is-enabled "$AWG_SERVICE_NAME" 2>/dev/null || true)"
    # 真实 systemd 对尚未安装的单元执行 is-enabled 往往输出空串，此处统一归一化为 not-found。
    if [[ ! -e "$AWG_SERVICE" && -z "$snap_enabled" ]]; then
        snap_enabled="not-found"
    fi
    state_file="$AWG_TRANSACTION_DIR/service-state"
    if ! printf '%s\n%s\n' "$snap_active" "$snap_enabled" > "$state_file"; then
        rm -rf "$AWG_TRANSACTION_DIR"
        AWG_TRANSACTION_DIR=""
        return 1
    fi
}

# 通过同目录临时文件原子复制还原目标，避免覆盖运行中二进制触发 ETXTBSY 或留下半截配置。
awg_atomic_copy_file() {
    local src="$1" dst="$2" tmp=""
    [[ ! -L "$dst" ]] || return 1
    trap 'trap - RETURN; rm -f "${tmp:-}"' RETURN
    mkdir -p -- "$(dirname -- "$dst")" || return 1
    tmp="$(umask 077 && mktemp "${dst}.restore.XXXXXX")" || return 1
    if ! cp -a -- "$src" "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    if ! mv -f -- "$tmp" "$dst"; then
        rm -f -- "$tmp"
        return 1
    fi
}

awg_atomic_install_bin() {
    local src="$1" dst="$2" tmp=""
    [[ ! -L "$dst" ]] || return 1
    trap 'trap - RETURN; rm -f "${tmp:-}"' RETURN
    mkdir -p -- "$(dirname -- "$dst")" || return 1
    tmp="$(umask 077 && mktemp "${dst}.new.XXXXXX")" || return 1
    if ! install -m 0755 -- "$src" "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    if ! mv -f -- "$tmp" "$dst"; then
        rm -f -- "$tmp"
        return 1
    fi
}

awg_cleanup_link_and_rules() {
    local _down_ok=0 _cidr _subnet="${AWG_SUBNET:-10.66.66}"
    if command -v ip >/dev/null 2>&1 && ip link show dev "$AWG_LINK" >/dev/null 2>&1; then
        if [[ -x "$AWG_QUICK_BIN" ]] && "$AWG_QUICK_BIN" down "$AWG_LINK" >/dev/null 2>&1; then
            _down_ok=1
        fi
        if ip link show dev "$AWG_LINK" >/dev/null 2>&1; then
            ip link delete dev "$AWG_LINK" 2>/dev/null || true
        fi
    fi
    if [[ "$_down_ok" != "1" ]] && command -v iptables >/dev/null 2>&1; then
        while iptables -D FORWARD -i "$AWG_LINK" -j ACCEPT 2>/dev/null; do :; done
        for _cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
            while iptables -D FORWARD -i "$AWG_LINK" ! -o "$AWG_LINK" -d "$_cidr" -j DROP 2>/dev/null; do :; done
        done
        while iptables -D INPUT -i "$AWG_LINK" -m conntrack --ctstate NEW -j DROP 2>/dev/null; do :; done
        while iptables -D FORWARD -o "$AWG_LINK" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
        while iptables -t nat -D POSTROUTING -s "${_subnet}.0/24" ! -o "$AWG_LINK" -j MASQUERADE 2>/dev/null; do :; done
    fi
    return 0
}

awg_transaction_restore() {
    local index=0 path state_file active enabled unit_dir dir_mode unit_absent=0
    local -a paths=("$AWG_META_FILE" "$AWG_CONFIG" "$AWG_PEERS_FILE" "$AWG_SERVICE")
    local -a binaries=("$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN")
    [[ -n "${AWG_TRANSACTION_DIR:-}" && -d "$AWG_TRANSACTION_DIR" ]] || return 1
    state_file="$AWG_TRANSACTION_DIR/service-state"
    [[ -f "$state_file" ]] || return 1
    active="$(sed -n '1p' "$state_file")"
    enabled="$(sed -n '2p' "$state_file")"
    # 局部自包含清理封装：整文件加载时复用 awg_cleanup_link_and_rules，单函数抽取单测下亦能独立清理接口与规则。
    _tx_cleanup_link_and_rules() {
        if declare -F awg_cleanup_link_and_rules >/dev/null 2>&1; then
            awg_cleanup_link_and_rules
            return 0
        fi
        local _down_ok=0 _cidr _subnet="${AWG_SUBNET:-10.66.66}"
        if command -v ip >/dev/null 2>&1 && ip link show dev "$AWG_LINK" >/dev/null 2>&1; then
            if [[ -x "$AWG_QUICK_BIN" ]] && "$AWG_QUICK_BIN" down "$AWG_LINK" >/dev/null 2>&1; then
                _down_ok=1
            fi
            if ip link show dev "$AWG_LINK" >/dev/null 2>&1; then
                ip link delete dev "$AWG_LINK" 2>/dev/null || true
            fi
        fi
        if [[ "$_down_ok" != "1" ]] && command -v iptables >/dev/null 2>&1; then
            while iptables -D FORWARD -i "$AWG_LINK" -j ACCEPT 2>/dev/null; do :; done
            for _cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
                while iptables -D FORWARD -i "$AWG_LINK" ! -o "$AWG_LINK" -d "$_cidr" -j DROP 2>/dev/null; do :; done
            done
            while iptables -D INPUT -i "$AWG_LINK" -m conntrack --ctstate NEW -j DROP 2>/dev/null; do :; done
            while iptables -D FORWARD -o "$AWG_LINK" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
            while iptables -t nat -D POSTROUTING -s "${_subnet}.0/24" ! -o "$AWG_LINK" -j MASQUERADE 2>/dev/null; do :; done
        fi
        return 0
    }
    # 原本无服务单元且快照未启用（兼容旧快照或真实 systemd 输出空串），删单元前先容错停服、取消自启并清净接口与防火墙规则。
    if [[ ! -f "$AWG_TRANSACTION_DIR/3.present" && ( "$enabled" == "not-found" || -z "$enabled" ) ]]; then
        unit_absent=1
        systemctl stop "$AWG_SERVICE_NAME" 2>/dev/null || true
        systemctl disable "$AWG_SERVICE_NAME" 2>/dev/null || true
        _tx_cleanup_link_and_rules
    fi
    for path in "${paths[@]}"; do
        if [[ -f "$AWG_TRANSACTION_DIR/$index.present" ]]; then
            awg_atomic_copy_file "$AWG_TRANSACTION_DIR/$index" "$path" || return 1
        else
            rm -f -- "$path" || return 1
        fi
        index=$((index + 1))
    done
    # 二进制与目录内版本文件必须在清理配置目录前还原或删除，防止目录非空导致 rmdir 失败残留脏目录。
    index=4
    for path in "${binaries[@]}"; do
        if [[ -f "$AWG_TRANSACTION_DIR/bin.$index.present" ]]; then
            awg_atomic_copy_file "$AWG_TRANSACTION_DIR/bin.$index" "$path" || return 1
        else
            rm -f -- "$path" || return 1
        fi
        index=$((index + 1))
    done
    if [[ -f "$AWG_TRANSACTION_DIR/original-dir.present" ]]; then
        [[ ! -L "$AWG_DIR" ]] || return 1
        mkdir -p -- "$AWG_DIR" || return 1
        dir_mode="${AWG_TRANSACTION_DIR_MODE:-700}"
        [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || dir_mode="700"
        chmod "$dir_mode" -- "$AWG_DIR" || return 1
    else
        [[ ! -L "$AWG_DIR" ]] && rmdir -- "$AWG_DIR" 2>/dev/null || true
    fi
    unit_dir="$(dirname -- "$AWG_SERVICE")"
    # 单元文件可能刚被删除或还原：一律重载，否则 systemd 留着过期单元
    if [[ -d "$unit_dir" ]]; then
        systemctl daemon-reload || return 1
    fi
    state_file="$AWG_TRANSACTION_DIR/service-state"
    active="$(sed -n '1p' "$state_file")"
    enabled="$(sed -n '2p' "$state_file")"
    if (( unit_absent == 0 )); then
        case "$enabled" in
            enabled) systemctl enable "$AWG_SERVICE_NAME" || return 1 ;;
            enabled-runtime) systemctl enable --runtime "$AWG_SERVICE_NAME" || return 1 ;;
            disabled) systemctl disable "$AWG_SERVICE_NAME" || return 1 ;;
            static|indirect|'') systemctl disable "$AWG_SERVICE_NAME" 2>/dev/null || return 1 ;;
            not-found) systemctl disable "$AWG_SERVICE_NAME" 2>/dev/null || true ;;
            masked) systemctl mask "$AWG_SERVICE_NAME" || return 1 ;;
            *) return 1 ;;
        esac
        if [[ "$enabled" != "not-found" ]]; then
            case "$active" in
                active)
                    # 重启旧配置前先容错停服并清理可能残留的接口与防火墙规则，防止 awg-quick up 报 File exists 致永久停服。
                    systemctl stop "$AWG_SERVICE_NAME" 2>/dev/null || true
                    _tx_cleanup_link_and_rules
                    awg_restart_service || return 1
                    ;;
                inactive|failed)
                    systemctl stop "$AWG_SERVICE_NAME" || return 1
                    _tx_cleanup_link_and_rules
                    ;;
                '') ;;
                *) return 1 ;;
            esac
        fi
    fi
    rm -rf "$AWG_TRANSACTION_DIR"
    AWG_TRANSACTION_DIR=""
}

awg_transaction_finish() {
    if [[ -n "${AWG_TRANSACTION_DIR:-}" ]]; then
        rm -rf "$AWG_TRANSACTION_DIR"
        AWG_TRANSACTION_DIR=""
    fi
}

awg_transaction_on_exit() {
    local rc=$?
    # 先清理全部已登记的临时/备份明文密钥文件与临时目录，再决定事务回滚（防止目录内残留临时目录阻塞 rmdir）。
    awg_cleanup_temp_paths
    if [[ $rc -ne 0 && -n "${AWG_TRANSACTION_DIR:-}" ]]; then
        if ! awg_transaction_restore; then
            log_err "事务失败且原状态恢复不完整，请立即检查 ${AWG_DIR} 与 ${AWG_SERVICE_NAME}"
        fi
    fi
    return "$rc"
}

awg_on_signal_int() {
    awg_cleanup_temp_paths
    exit 130
}

awg_on_signal_term() {
    awg_cleanup_temp_paths
    exit 143
}

trap awg_transaction_on_exit EXIT
trap awg_on_signal_int INT
trap awg_on_signal_term TERM

# 协议线：2 = AWG 2.x，3 = AWG 3.x
version_line() {
    local v
    v="$(meta_get line)"
    if [[ "$v" == "2" || "$v" == "3" ]]; then
        echo "$v"
    else
        echo "3"
    fi
}

# 默认出口网卡（用于 MASQUERADE）
detect_wan_iface() {
    local wan
    wan="$(ip -4 route show default 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -n "$wan" ]]; then
        if [[ "$wan" == "." || "$wan" == ".." || "$wan" == -* ]] || ! ( export LC_ALL=C; [[ "$wan" =~ ^[A-Za-z0-9._:@-]{1,32}$ ]] ); then
            log_err "默认出口网卡名非法: ${wan}"
            return 1
        fi
        if [[ -d "/sys/class/net/$wan" ]]; then
            echo "$wan"; return 0
        fi
    fi
    # 探测失败时**不能**静默回退到 eth0：现代发行版普遍是 ens3/enp0s3，
    # 那条 MASQUERADE 规则会静默不生效 —— 表现是客户端握手成功、
    # 隧道也通，但上不了网，属于最难排查的一类故障（2026-10-29 修）。
    log_err "无法确定默认出口网卡（ip route 输出为空或网卡不存在）。"
    return 1
}

# 找一个可用的 UDP 端口（必须避开 Hysteria2 的端口跳跃区间）
# 只读 ss 的监听表，不用 socket bind 探测（2026-11-03 修，见 AGENTS.md：某些环境
# 下 bind 会卡住）。ss 拿不到监听表时直接失败，不猜。
pick_port() {
    local hy2_port="${1:-}" tuic_port="${2:-}" hop_range="${3:-}" xhttp_h3_port="${4:-}" listening port
    if [[ -n "${HY2_PORTAL_FILE:-}" && ! -L "$HY2_PORTAL_FILE" && -f "$HY2_PORTAL_FILE" ]] && command -v jq >/dev/null 2>&1; then
        if [[ -z "$tuic_port" ]]; then
            tuic_port="$(jq -r 'if type=="object" and (.tuic_config | type)=="object" then (.tuic_config.port // empty | tostring) else empty end' "$HY2_PORTAL_FILE" 2>/dev/null || true)"
        fi
        if [[ -z "$xhttp_h3_port" ]]; then
            xhttp_h3_port="$(jq -r 'if type=="object" and (.xhttp_config | type)=="object" and (.xhttp_config.enabled != false) and ((.xhttp_config.security // "tls") == "tls") and (((.xhttp_config.http_version // "both") == "both") or ((.xhttp_config.http_version // "") == "h3")) then (.xhttp_config.port // empty | tostring) else empty end' "$HY2_PORTAL_FILE" 2>/dev/null || true)"
        fi
    fi
    if [[ -z "$hop_range" && -n "${HY2_CLIENT_META_FILE:-}" && ! -L "$HY2_CLIENT_META_FILE" && -f "$HY2_CLIENT_META_FILE" ]] && command -v jq >/dev/null 2>&1; then
        hop_range="$(jq -r 'if type=="object" then (.hop_port_range // empty | tostring) else empty end' "$HY2_CLIENT_META_FILE" 2>/dev/null || true)"
    fi
    listening="$(ss -Hlun 2>/dev/null)" || return 1
    port="$(printf '%s
' "$listening" | python3 -I -c '
import re, secrets, sys
raw_lo, raw_hi, hy2, tuic, hop_raw, xhttp_h3 = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
if not (raw_lo.isascii() and raw_lo.isdigit() and len(raw_lo) <= 5 and not raw_lo.startswith("0")):
    raise SystemExit("bad-port-range")
if not (raw_hi.isascii() and raw_hi.isdigit() and len(raw_hi) <= 5 and not raw_hi.startswith("0")):
    raise SystemExit("bad-port-range")
lo, hi = max(1, int(raw_lo)), min(65535, int(raw_hi))
if lo > hi:
    raise SystemExit("bad-port-range")
used = set()
for line in sys.stdin:
    parts = line.split()
    if len(parts) >= 4 and ":" in parts[3]:
        tail = parts[3].rsplit(":", 1)[1]
        if tail.isascii() and tail.isdigit() and len(tail) <= 5 and not tail.startswith("0"):
            p = int(tail)
            if 1 <= p <= 65535:
                used.add(p)
for raw_p in (hy2, tuic, xhttp_h3):
    if raw_p.isascii() and raw_p.isdigit() and len(raw_p) <= 5 and not raw_p.startswith("0"):
        p = int(raw_p)
        if 1 <= p <= 65535:
            used.add(p)
hop_lo = hop_hi = 0
m = re.fullmatch(r"\s*([1-9][0-9]{0,4})\s*[-:]\s*([1-9][0-9]{0,4})\s*", hop_raw or "", re.ASCII)
if m:
    a, b = int(m.group(1)), int(m.group(2))
    if 1 <= a <= b <= 65535:
        hop_lo, hop_hi = a, b
free = [
    p for p in range(lo, hi + 1)
    if p not in used and not (20000 <= p <= 40000) and not (hop_lo <= p <= hop_hi)
]
if not free:
    raise SystemExit("no-free-udp-port")
print(free[secrets.randbelow(len(free))])
' "$AWG_PORT_MIN" "$AWG_PORT_MAX" "$hy2_port" "$tuic_port" "$hop_range" "$xhttp_h3_port")" || true
    [[ -n "$port" ]] || return 1
    echo "$port"
}

# 端口合规校验。返回 0 通过；非 0 时把原因打到 stderr。
validate_port() {
    local port="$1"
    # 拒绝前导零：bash 算术把 020000 当八进制 8192，会绕过 20000-40000 跳跃区间检查，
    # 而 amneziawg-go 按十进制解析成 20000 监听；08080 / 09000 则直接触发算术进制错误。
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || { log_err "端口必须是 1-65535 的十进制整数（不含前导零）: ${port}"; return 1; }
    (( 10#$port >= 1 && 10#$port <= 65535 )) || { log_err "端口超出范围 1-65535: ${port}"; return 1; }
    if (( 10#$port >= 20000 && 10#$port <= 40000 )); then
        log_err "端口 ${port} 落在 Hysteria2 的端口跳跃区间 20000-40000 内。"
        log_err "该区间的 UDP 已被 iptables REDIRECT 到 Hysteria 主端口，AmneziaWG 将收不到任何握手包。"
        log_err "请改用区间外的端口（推荐 50000-59000）。"
        return 1
    fi
    if (( 10#$port == 51820 )); then
        log_warn "端口 51820 是 WireGuard 的默认端口，本身就是一个弱指纹，建议改用其他端口。"
    fi
    return 0
}

# 连接地址（endpoint）：域名或 IP 字面量，可带可选端口。
# 🔴 必须拦掉换行/空白：endpoint 会被渲染进客户端 .conf
# （render_client_config 的 `Endpoint = ${endpoint}:${port}`），
# 带换行的值能往配置里注入任意行。门户侧有同一校验（VALID_AWG_ENDPOINT_RE），
# 这里是纵深防御 —— CLI 直调同样走 render_client_config。
endpoint_has_port() {
    # 已带端口的形式：host:port 或 [v6]:port。用于渲染时避免拼两次。
    local ep="$1"
    ( export LC_ALL=C; [[ "$ep" =~ ^\[[0-9A-Fa-f:.]+\]:[0-9]+$ ]] || [[ "$ep" =~ ^[A-Za-z0-9_.-]+:[0-9]+$ ]] )
}

validate_endpoint() {
    local ep="$1" port="" host=""
    # 放行合法裸 IPv6（不带方括号与端口）；渲染客户端配置时由 render_client_config 自动补方括号。
    if ( export LC_ALL=C; [[ "$ep" =~ ^[0-9A-Fa-f:.]+$ ]] ) && [[ "$ep" == *:*:* ]]; then
        python3 -I -c 'import ipaddress,sys; ipaddress.IPv6Address(sys.argv[1])' "$ep" 2>/dev/null \
            && return 0
        log_err "连接地址不是有效的 IPv6 地址: ${ep}"
        return 1
    fi
    local _saved_lc="${LC_ALL-}" _had_lc=0 _ep_ok=0
    [[ -v LC_ALL ]] && _had_lc=1
    LC_ALL=C
    if [[ "$ep" =~ ^[A-Za-z0-9_.-]+(:([0-9]{1,5}))?$ ]] || [[ "$ep" =~ ^\[[0-9A-Fa-f:.]+\](:([0-9]{1,5}))?$ ]]; then
        port="${BASH_REMATCH[2]}"
        _ep_ok=1
    fi
    if (( _had_lc )); then LC_ALL="$_saved_lc"; else unset LC_ALL; fi
    if (( _ep_ok )); then
        # 形状对了还得真是个主机（2026-11-04 修）：旧规则放过 "..."、"-"、"[:]"、"[1.2.3.4]"，
        # 写进客户端配置后永远握不上手，管理员却看到成功。
        host="${ep%:"$port"}"; [[ -n "$port" ]] || host="$ep"
        if [[ "$host" == \[*\] ]]; then
            host="${host#[}"; host="${host%]}"
            python3 -I -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_address(sys.argv[1]).version == 6 else 1)' \
                "$host" 2>/dev/null || { log_err "方括号里必须是 IPv6 地址: ${ep}"; return 1; }
        elif (( ${#host} > 253 )) || ! ( export LC_ALL=C; [[ "$host" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] ); then
            log_err "连接地址不是有效的域名或 IPv4: ${ep}"
            return 1
        elif [[ "${host##*.}" =~ ^[0-9]+$ ]] \
                && ! python3 -I -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$host" 2>/dev/null; then
            # 末段全是数字只能是 IPv4（顶级域不会全是数字，2026-11-12 修，与门户同一规则）。
            log_err "连接地址不是有效的域名或 IPv4: ${ep}"
            return 1
        fi
        # 只校验形状会放过 99999 这种端口：它会被原样写进客户端配置（保留 5 位以内十进制解析）。
        if [[ -n "$port" ]]; then
            port="$((10#$port))"
        fi
        if [[ -n "$port" ]] && (( port < 1 || port > 65535 )); then
            log_err "连接地址里的端口超出范围（1-65535）: ${ep}"
            return 1
        fi
        if [[ -n "$port" ]] && (( port >= 20000 && port <= 40000 )); then
            log_err "连接地址端口落在 Hysteria2 跳跃区间 20000-40000 内: ${ep}"
            return 1
        fi
        return 0
    fi
    log_err "连接地址只能是域名或 IP（可带 :端口），不允许换行、空格或特殊字符: ${ep}"
    return 1
}

# ==============================================================================
# 二进制获取
# ==============================================================================

download_binaries() {
    local line="$1" arch="$2"
    local url tmpd="" bakd=""
    if [[ "$line" != "2" && "$line" != "3" ]]; then
        log_err "不支持的 AmneziaWG 协议线: ${line}"
        return 1
    fi
    if [[ "$arch" != "amd64" && "$arch" != "arm64" && "$arch" != "armv7" ]]; then
        log_err "不支持的目标架构: ${arch}"
        return 1
    fi
    if ! ( export LC_ALL=C; [[ "${AWG_REPO:-}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] ) \
            || [[ "${AWG_REPO%%/*}" == "." || "${AWG_REPO%%/*}" == ".." \
                  || "${AWG_REPO#*/}" == "." || "${AWG_REPO#*/}" == ".." ]]; then
        log_err "AWG_REPO 格式非法（防路径穿越），已拒绝下载: ${AWG_REPO:-}"
        return 1
    fi
    if ! ( export LC_ALL=C; [[ "${AWG_RELEASE_TAG:-}" =~ ^[A-Za-z0-9._-]+$ ]] ) \
            || [[ "${AWG_RELEASE_TAG}" == "." || "${AWG_RELEASE_TAG}" == ".." ]]; then
        log_err "AWG_RELEASE_TAG 格式非法（防路径穿越），已拒绝下载: ${AWG_RELEASE_TAG:-}"
        return 1
    fi

    url="https://github.com/${AWG_REPO}/releases/download/${AWG_RELEASE_TAG}/amneziawg-linux-${arch}-awg${line}.tar.gz"
    log_step "下载 AmneziaWG 二进制 (协议线 AWG ${line}.x / 架构 ${arch})"
    log_info "来源: ${url}"

    tmpd="$(umask 077 && mktemp -d)" || return 1
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$tmpd"; fi
    local _dl_trap='trap - RETURN; rm -rf "${tmpd:-}" "${bakd:-}" 2>/dev/null || true'
    trap "$_dl_trap" RETURN
    # --max-time 与 `9>&-`（2026-11-03 修）：门户 420 秒超时只杀 bash，不杀 curl；
    # curl 又继承了持锁的 fd 9。下载卡住时孤儿 curl 一直占着锁，之后每个改 AWG
    # 的命令都等 300 秒再失败，EXIT 回滚也不会执行。两次下载 + 校验必须在 420 秒内完。
    if ! curl -fL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 20 --max-time 240 --max-filesize 167772160 --retry 2 --retry-delay 2 \
            -o "${tmpd}/awg.tar.gz" "$url" 2>/dev/null 9>&-; then
        rm -rf "$tmpd"
        log_err "下载失败。可能原因："
        log_err "  1) 仓库 Release 尚未构建 —— 请在 GitHub Actions 中手动运行"
        log_err "     'Build AmneziaWG binaries' 工作流，它会产出标签 ${AWG_RELEASE_TAG}"
        log_err "  2) 本机无法访问 github.com"
        return 1
    fi

    # 用同一 Release 里 CI 生成的 SHA256SUMS 校验，挡住下载损坏/被截断的包。
    # 🔴 取不到 SHA256SUMS 一律失败（2026-10-27 从 fail-open 改为 fail-closed）：
    #    旧的「只告警继续装」意味着删掉 SHA256SUMS 就能让校验被完全跳过。
    #    这里**不提供任何跳过开关**（既无 CLI 选项也不读环境变量）：
    #    缺摘要就拒绝安装，不存在绕过路径。
    local sums_url want got
    sums_url="https://github.com/${AWG_REPO}/releases/download/${AWG_RELEASE_TAG}/SHA256SUMS"
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 20 --max-time 60 --max-filesize 1048576 --retry 2 -o "${tmpd}/SHA256SUMS" "$sums_url" 2>/dev/null 9>&-; then
        # curl -o 会先建文件：失败时可能留下空/半截的 SHA256SUMS，
        # 一并清掉，避免被当成"清单存在但没有该资产"。
        rm -rf "$tmpd"
        log_err "未取到 ${AWG_RELEASE_TAG} 的 SHA256SUMS，无法校验安装包，已放弃安装。"
        return 1
    fi
    # 精确资产名、唯一匹配、64 位十六进制，否则视为失败（不取"第一条"）。
    want="$(awk -v f="amneziawg-linux-${arch}-awg${line}.tar.gz" \
            '$1 ~ /^#/ || NF != 2 { next } { n=$2; sub(/^\*/, "", n); while (sub(/^\.\//, "", n)) {} if (n==f) print $1 }' \
            "${tmpd}/SHA256SUMS" | tr 'A-F' 'a-f' | sort -u)"
    if ! ( export LC_ALL=C; [[ "$want" =~ ^[0-9a-f]{64}$ ]] ); then
        rm -rf "$tmpd"
        log_err "SHA256SUMS 中安装包的摘要缺失或不唯一（实际: [${want}]），已放弃安装"
        return 1
    fi
    got="$(sha256sum "${tmpd}/awg.tar.gz" | awk '{print $1}')"
    if [[ "$want" != "$got" ]]; then
        rm -rf "$tmpd"
        log_err "校验失败：安装包的 SHA256 与 Release 中的 SHA256SUMS 不一致，已放弃安装"
        return 1
    fi
    log_info "SHA256 校验通过"

    # 拒绝含绝对路径 / `..` / 反斜杠以及符号链接、硬链接、设备节点的成员，防止以 root 写出临时目录之外。
    # ⚠️ 必须先把清单读出来并检查 tar 的返回码：旧写法用进程替换，
    # `tar -t` 失败时循环一次都不执行，检查被当成「通过」（fail-open，
    # 2026-10-29 修）。install.sh 的同名逻辑一直是 fail-closed。
    local member norm_member listing verbose_listing vline
    if ! listing="$(tar -tzf "${tmpd}/awg.tar.gz" 2>/dev/null)"; then
        rm -rf "$tmpd"; log_err "无法读取安装包清单（包可能已损坏），已放弃安装"; return 1
    fi
    [ -n "$listing" ] || { rm -rf "$tmpd"; log_err "安装包为空，已放弃安装"; return 1; }
    while IFS= read -r member; do
        if [[ -z "$member" || "$member" == *\\* || "$member" =~ [[:cntrl:]] ]]; then
            rm -rf "$tmpd"; log_err "安装包内含不安全路径成员，已放弃安装"; return 1
        fi
        norm_member="$member"
        while [[ "$norm_member" == ./* ]]; do
            norm_member="${norm_member#./}"
        done
        case "$norm_member" in
            /*|..|../*|*/../*|*/..) rm -rf "$tmpd"; log_err "安装包内含不安全路径成员，已放弃安装"; return 1 ;;
        esac
    done <<< "$listing"
    if ! verbose_listing="$(tar -tvzf "${tmpd}/awg.tar.gz" 2>/dev/null)"; then
        rm -rf "$tmpd"; log_err "无法校验安装包成员类型（包可能已损坏），已放弃安装"; return 1
    fi
    [ -n "$verbose_listing" ] || { rm -rf "$tmpd"; log_err "安装包成员清单为空，已放弃安装"; return 1; }
    while IFS= read -r vline; do
        case "$vline" in
            -*|d*) ;;
            *) rm -rf "$tmpd"; log_err "安装包内含不允许的链接或特殊文件成员，已放弃安装"; return 1 ;;
        esac
    done <<< "$verbose_listing"

    local _tar_help="" _tar_opts=()
    _tar_help="$(tar --help 2>&1 || true)"
    if [[ "$_tar_help" == *"--no-same-owner"* ]]; then
        _tar_opts+=(--no-same-owner)
    fi
    if [[ "$_tar_help" == *"--no-same-permissions"* ]]; then
        _tar_opts+=(--no-same-permissions)
    fi
    if ! tar ${_tar_opts[@]+"${_tar_opts[@]}"} -xzf "${tmpd}/awg.tar.gz" -C "$tmpd" 2>/dev/null; then
        rm -rf "$tmpd"; log_err "解压失败（包可能已损坏）"; return 1
    fi

    local f
    for f in amneziawg-go awg awg-quick; do
        if [[ ! -f "${tmpd}/${f}" || -L "${tmpd}/${f}" ]]; then
            rm -rf "$tmpd"; log_err "包内缺少组件或组件为非法符号链接: ${f}"; return 1
        fi
    done

    # 替换现役二进制前先在临时目录冒烟校验新 awg 可执行（架构不对/文件损坏时不触碰现役文件）。
    chmod 0755 "${tmpd}/awg" 2>/dev/null || true
    if ! { "${tmpd}/awg" --version >/dev/null 2>&1 || "${tmpd}/awg" version >/dev/null 2>&1; }; then
        rm -rf "$tmpd"
        log_err "新二进制无法执行（架构不符或文件损坏），原二进制未改动"
        return 1
    fi

    if [[ -L "$AWG_DIR" ]]; then
        rm -rf "$tmpd"
        log_err "配置目录不得为符号链接: ${AWG_DIR}"
        return 1
    fi
    for f in "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
        if [[ -L "$f" ]]; then
            rm -rf "$tmpd"
            log_err "目标二进制路径不得为符号链接: ${f}"
            return 1
        fi
    done

    mkdir -p "$AWG_DIR"
    # 覆盖现役二进制前先备份，并使用同目录临时文件原子替换，避免覆写运行中程序触发 ETXTBSY。
    local f
    bakd="$(umask 077; mktemp -d "${AWG_DIR}/.binbak.XXXXXX")" || {
        rm -rf -- "$tmpd"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$tmpd"; fi
        tmpd=""
        log_err "创建二进制备份临时目录失败，现有版本未改动"
        return 1
    }
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$bakd"; fi
    for f in "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
        if [[ -e "$f" ]]; then
            if ! cp -a -- "$f" "$bakd/$(basename "$f")"; then
                rm -rf -- "$bakd" "$tmpd"
                if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$bakd" "$tmpd"; fi
                bakd=""; tmpd=""
                log_err "备份现有二进制失败，现有版本未改动"
                return 1
            fi
        fi
    done
    _restore_bins() {
        for f in "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
            if [[ -e "$bakd/$(basename "$f")" ]]; then
                awg_atomic_install_bin "$bakd/$(basename "$f")" "$f" || true
            else
                rm -f "$f" || true
            fi
        done
        rm -rf -- "$bakd"
    }
    local _inst_rc=0
    if ! awg_atomic_install_bin "${tmpd}/amneziawg-go" "$AWG_GO_BIN" \
            || ! awg_atomic_install_bin "${tmpd}/awg" "$AWG_BIN" \
            || ! awg_atomic_install_bin "${tmpd}/awg-quick" "$AWG_QUICK_BIN"; then
        _inst_rc=1
    fi
    trap "$_dl_trap" RETURN
    if [[ "$_inst_rc" -ne 0 ]]; then
        _restore_bins
        trap "$_dl_trap" RETURN
        unset -f _restore_bins
        rm -rf -- "$tmpd"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$bakd" "$tmpd"; fi
        bakd=""; tmpd=""
        log_err "写入二进制失败，已恢复原有版本"
        return 1
    fi
    if [[ -f "${tmpd}/VERSION" && ! -L "${tmpd}/VERSION" ]]; then
        local _ver_tmp="" _ver_rc=0
        if [[ -L "$AWG_VERSION_FILE" ]]; then
            _ver_rc=1
        else
            _ver_tmp="$(umask 077 && mktemp "$(dirname -- "$AWG_VERSION_FILE")/.version.XXXXXX")" || _ver_rc=1
            if [[ "$_ver_rc" -eq 0 ]]; then
                if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$_ver_tmp"; fi
                if ! install -m 0600 -- "${tmpd}/VERSION" "$_ver_tmp" \
                        || ! chmod 600 -- "$_ver_tmp" \
                        || ! mv -f -- "$_ver_tmp" "$AWG_VERSION_FILE"; then
                    _ver_rc=1
                fi
                if [[ "$_ver_rc" -ne 0 ]]; then
                    rm -f -- "$_ver_tmp" 2>/dev/null || true
                fi
                if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$_ver_tmp"; fi
            fi
        fi
        if [[ "$_ver_rc" -ne 0 ]]; then
            _restore_bins
            trap "$_dl_trap" RETURN
            unset -f _restore_bins
            rm -rf -- "$tmpd"
            if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$bakd" "$tmpd"; fi
            bakd=""; tmpd=""
            log_err "写入版本记录文件失败，已恢复原有二进制"
            return 1
        fi
        trap "$_dl_trap" RETURN
    fi
    rm -rf -- "$bakd" "$tmpd"
    if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$bakd" "$tmpd"; fi
    bakd=""; tmpd=""
    unset -f _restore_bins
    log_info "已安装: ${AWG_GO_BIN} / ${AWG_BIN} / ${AWG_QUICK_BIN}"
}

# 二进制完整性预检。
# 必要性：awg-quick 在"内核模块不可用 + PATH 里找不到 amneziawg-go"时会直接静默退出，
# 退出码来自 `ip link add` 的失败，报错完全看不出真正原因。这里提前拦住。
preflight_binaries() {
    local missing=0 b
    for b in "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"; do
        if [[ ! -x "$b" ]]; then
            log_err "缺少可执行文件或权限不足: $b"
            missing=1
        fi
    done
    [[ "$missing" -eq 0 ]] || return 1

    if [[ -e /sys/module/amneziawg ]]; then
        log_info "检测到 amneziawg 内核模块，awg-quick 将优先使用内核态（性能更好）"
    else
        log_info "未检测到内核模块，使用用户态 amneziawg-go（本项目默认形态）"
    fi
    return 0
}

# ==============================================================================
# 密钥与混淆参数
# ==============================================================================

genkey() { "$AWG_BIN" genkey; }
pubkey_of() { printf '%s' "$1" | "$AWG_BIN" pubkey; }
genpsk() { "$AWG_BIN" genpsk; }

# 生成一组随机混淆参数并写入全局变量。
#
# 参数约束来源：amneziawg-linux-kernel-module README + amneziawg-go README
#   Jc      1 ~ 128（官方推荐 4~12）
#   Jmin/Jmax  0 <= Jmin < Jmax < 1280（官方推荐 8 / 80）
#   S1      <= 1132 = 1280 - 148     S2 <= 1188 = 1280 - 92
#           S1 + 56 != S2
#           官方推荐区间 15~150
#   H1~H4   官方推荐 5 ~ 2147483647，且四者必须互不相同、范围不得重叠
#   AWG 3.x 头部保护要求 S1~S4 全部 >= 12
AWG_JC=""; AWG_JMIN=""; AWG_JMAX=""
AWG_S1=""; AWG_S2=""; AWG_S3=""; AWG_S4=""
AWG_H1=""; AWG_H2=""; AWG_H3=""; AWG_H4=""

gen_obfs_params() {
    local line="$1"

    AWG_JC=$(( RANDOM % 9 + 4 ))     # 4~12
    AWG_JMIN=8
    AWG_JMAX=80

    # S4 是 Data 包的随机填充。3.x 的头部保护硬性要求 >= 12。
    if [[ "$line" == "3" ]]; then
        AWG_S4="$(awg_rand 12 32)"
    else
        AWG_S4="$(awg_rand 0 32)"
    fi

    while :; do
        AWG_S1="$(awg_rand 15 150)"
        AWG_S2="$(awg_rand 15 150)"
        # S1 + 56 != S2 是官方硬约束（否则会与 Response 包的基准长度撞车）
        [[ $(( AWG_S1 + 56 )) -ne "$AWG_S2" ]] && break
    done
    # 四类报文填充后的长度必须两两不同（2026-11-04 修）：接收端靠长度区分 Init(148+S1) /
    # Response(92+S2) / Cookie(64+S3) / Data(32+S4)。旧实现 S3 不做检查，约 0.9% 的参数组
    # 撞车，表现为偶发的「装不上 / 换协议线回滚」，重试又好了。
    while :; do
        AWG_S3="$(awg_rand 15 150)"
        (( 64 + AWG_S3 != 148 + AWG_S1 && 64 + AWG_S3 != 92 + AWG_S2            && 32 + AWG_S4 != 64 + AWG_S3 && 32 + AWG_S4 != 92 + AWG_S2 && 32 + AWG_S4 != 148 + AWG_S1 )) && break
    done

    # H1~H4：把整个取值空间四等分，各取一段。
    # 这样即使将来把单值改写成范围，也天然满足"范围不得重叠"的硬要求。
    local band h1 h2 h3 h4
    band=$(( (2147483647 - 5) / 4 ))
    h1="$(awg_rand 5 "$band")"
    h2="$(awg_rand $(( band + 1 )) $(( band * 2 )))"
    h3="$(awg_rand $(( band * 2 + 1 )) $(( band * 3 )))"
    h4="$(awg_rand $(( band * 3 + 1 )) 2147483647)"
    AWG_H1="$h1"; AWG_H2="$h2"; AWG_H3="$h3"; AWG_H4="$h4"
}

# ==============================================================================
# 配置渲染
# ==============================================================================

# 生成服务端配置。以 meta + peers 为唯一事实来源，本函数只做渲染。
render_server_config() {
    require_jq

    if [[ -L "$AWG_DIR" || -L "$AWG_CONFIG" || -L "$AWG_PEERS_FILE" ]]; then
        die "配置目录、服务端配置或客户端列表不允许为符号链接"
    fi

    local line port priv wan mtu hp s4v
    line="$(version_line)"
    port="$(meta_get port)"
    priv="$(meta_get server_private_key)"
    hp="$(meta_get HeaderProtectionKey)"
    # 出口网卡只写进注释：NAT 规则按隧道网段匹配，不依赖网卡名（见下方 PostUp）。
    wan="$(detect_wan_iface 2>/dev/null)" || wan="（未探测到默认路由，按隧道网段 NAT）"
    wan="$(printf '%s' "$wan" | tr -d '[:cntrl:]')"

    [[ -n "$port" ]] || die "meta 中缺少 port，无法渲染配置"
    if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
        die "meta 中 port 非法: ${port}"
    fi
    [[ -n "$priv" ]] || die "meta 中缺少 server_private_key，无法渲染配置"
    if [[ "$priv" =~ [[:space:][:cntrl:]] ]]; then
        die "meta 中 server_private_key 含非法空白或控制字符"
    fi
    if [[ -n "$hp" && "$hp" =~ [[:space:][:cntrl:]] ]]; then
        die "meta 中 HeaderProtectionKey 含非法空白或控制字符"
    fi

    local jc jmin jmax s1 s2 s3 h1 h2 h3 h4 _pk _pv
    jc="$(meta_get Jc)"; jmin="$(meta_get Jmin)"; jmax="$(meta_get Jmax)"
    s1="$(meta_get S1)"; s2="$(meta_get S2)"; s3="$(meta_get S3)"
    h1="$(meta_get H1)"; h2="$(meta_get H2)"; h3="$(meta_get H3)"; h4="$(meta_get H4)"
    for _pv in "$jc" "$jmin" "$jmax" "$s1" "$s2" "$s3" "$h1" "$h2" "$h3" "$h4"; do
        if [[ -z "$_pv" || ! "$_pv" =~ ^[0-9]{1,12}$ ]]; then
            die "meta 中混淆参数缺失或含非法值: ${_pv:-<空>}"
        fi
    done

    # MTU 必须扣掉 S4：S4 是每个 Data 包的随机填充，不扣掉外层会分片。
    # 基准 1420 = 1500 - 20(IP) - 8(UDP) - 32(WG 数据包头+认证标签) - 20(预留)。
    s4v="$(meta_get S4)"
    if [[ -n "$s4v" && ! "$s4v" =~ ^[0-9]{1,5}$ ]]; then
        die "meta 中 S4 非法: ${s4v}"
    fi
    [[ "$s4v" =~ ^[0-9]{1,5}$ ]] || s4v=0
    mtu=$(( 1420 - 10#$s4v ))
    (( mtu < 1280 )) && mtu=1280

    local tmp=""
    trap 'trap - RETURN; rm -f "${tmp:-}"' RETURN
    tmp="$(umask 077 && mktemp "${AWG_DIR}/.conf.XXXXXX")"
    if ! {
        echo "# ============================================================"
        echo "# AmneziaWG 服务端配置 —— 由 hy2-awgctl 自动生成，请勿手工编辑"
        echo "# 协议线: AWG ${line}.x    监听: UDP ${port}    出口网卡: ${wan}"
        echo "#"
        echo "# ⚠️ S1~S4 / H1~H4 / HeaderProtectionKey 必须与客户端逐字节一致。"
        echo "#    改这里等于让所有已发放的客户端配置立即失效。"
        echo "# 如需调整，请用: hy2-awgctl resync"
        echo "# ============================================================"
        echo "[Interface]"
        echo "PrivateKey = ${priv}"
        echo "Address = ${AWG_SUBNET}.1/24"
        echo "ListenPort = ${port}"
        echo "MTU = ${mtu}"
        echo "Jc = ${jc}"
        echo "Jmin = ${jmin}"
        echo "Jmax = ${jmax}"
        echo "S1 = ${s1}"
        echo "S2 = ${s2}"
        echo "S3 = ${s3}"
        echo "S4 = ${s4v}"
        echo "H1 = ${h1}"
        echo "H2 = ${h2}"
        echo "H3 = ${h3}"
        echo "H4 = ${h4}"
        # HeaderProtectionKey 只有 3.x 支持
        if [[ "$line" == "3" && -n "$hp" ]]; then
            echo "HeaderProtectionKey = ${hp}"
        fi
        # 🔴 FORWARD 必须【两个方向】都放行 —— 这里踩过一个极难定位的坑。
        # 原先只写了 `-i ${AWG_LINK} -j ACCEPT`（去程：客户端→公网）。
        # 而回程包是 in=<出口网卡> out=${AWG_LINK}，不匹配 -i，于是落到链尾的
        # policy。多数发行版的 FORWARD 默认策略是 DROP（装了 Docker 更是必然被设成 DROP），
        # 结果就是：握手成功、隧道也通、去程的 FORWARD 计数还在正常增长，
        # 但客户端【上不了网】—— 现象与"没连上"很像，实际是回程被丢。
        # WireGuard 官方文档同样是两个方向都放行。
        # 回程方向额外用 conntrack 限定为已建立连接：比官方写法更严
        # （避免任意来源的包都被转发进隧道），对"客户端上网"这个场景完全够用。
        # NAT 按隧道网段匹配、不写死出口网卡名（2026-11-04 修）：旧规则 -o <安装时的网卡>，
        # 网卡改名或默认路由换到另一张网卡后，重启时 MASQUERADE 落在旧网卡上，客户端
        # 握手成功却上不了网，直到有人手动 resync。SE 上在独立网络命名空间里验证过规则。
        # 客户端不能经隧道访问内网、回环、未指定网段、基准测试网段与云元数据，也不得主动直连宿主机本地端口：
        # PostUp 先容错清净 FORWARD 中既有 ACCEPT 与全部 8 条隔离 DROP（以及 INPUT 隔离规则），
        # 再按严格确定顺序先插 FORWARD ACCEPT、后用 -I 顶置全部 8 条 FORWARD DROP 与 INPUT NEW DROP，
        # 彻底杜绝已有规则位序倒挂导致隔离绕过；PostDown 同步容错循环清理全部 8 条 FORWARD DROP 与 INPUT DROP。
        local guard_up="" guard_down="" guard_reset="" cidr
        for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
            guard_reset+="; while iptables -D FORWARD -i ${AWG_LINK} ! -o ${AWG_LINK} -d ${cidr} -j DROP 2>/dev/null; do :; done"
            guard_up+="; iptables -I FORWARD -i ${AWG_LINK} ! -o ${AWG_LINK} -d ${cidr} -j DROP"
            guard_down+="; while iptables -D FORWARD -i ${AWG_LINK} ! -o ${AWG_LINK} -d ${cidr} -j DROP 2>/dev/null; do :; done"
        done
        echo "PostUp = sysctl -qw net.ipv4.ip_forward=1; while iptables -D FORWARD -i ${AWG_LINK} -j ACCEPT 2>/dev/null; do :; done${guard_reset}; while iptables -D INPUT -i ${AWG_LINK} -m conntrack --ctstate NEW -j DROP 2>/dev/null; do :; done; iptables -I FORWARD -i ${AWG_LINK} -j ACCEPT${guard_up}; iptables -I INPUT -i ${AWG_LINK} -m conntrack --ctstate NEW -j DROP; iptables -C FORWARD -o ${AWG_LINK} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I FORWARD -o ${AWG_LINK} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -C POSTROUTING -s ${AWG_SUBNET}.0/24 ! -o ${AWG_LINK} -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s ${AWG_SUBNET}.0/24 ! -o ${AWG_LINK} -j MASQUERADE"
        echo "PostDown = while iptables -D FORWARD -i ${AWG_LINK} -j ACCEPT 2>/dev/null; do :; done${guard_down}; while iptables -D INPUT -i ${AWG_LINK} -m conntrack --ctstate NEW -j DROP 2>/dev/null; do :; done; while iptables -D FORWARD -o ${AWG_LINK} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done; while iptables -t nat -D POSTROUTING -s ${AWG_SUBNET}.0/24 ! -o ${AWG_LINK} -j MASQUERADE 2>/dev/null; do :; done"

        if [[ -s "$AWG_PEERS_FILE" ]]; then
            jq -r '
                if (.peers == null) then empty elif (.peers | type) == "array" then .peers[] else error("peers not array") end |
                select(type=="object"
                    and (.public_key | type=="string" and length>0 and (test("[\r\n\t\u0000-\u001f\u007f ]") | not))
                    and (.address | type=="string"
                         and test("^(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}$")
                         and (split(".") | all((tonumber) <= 255)))
                ) |
                "\n[Peer]\n# \((.name | if type=="string" then gsub("[\r\n\t\u0000-\u001f\u007f]"; "") else "peer" end) | if length>0 then . else "peer" end)\nPublicKey = \(.public_key)" +
                (if (.preshared_key | type=="string" and length>0 and (test("[\r\n\t\u0000-\u001f\u007f ]") | not)) then "\nPresharedKey = \(.preshared_key)" else "" end) +
                "\nAllowedIPs = \(.address)/32"
            ' "$AWG_PEERS_FILE"
        fi
    } > "$tmp"; then
        rm -f "$tmp"
        die "渲染 AmneziaWG 服务端配置失败"
    fi

    if ! chmod 600 "$tmp" || ! mv -f "$tmp" "$AWG_CONFIG"; then
        rm -f "$tmp"
        die "落盘 AmneziaWG 服务端配置失败"
    fi
}

# 生成客户端配置文本
render_client_config() {
    local name="$1" endpoint="$2"
    require_jq

    [[ -L "$AWG_PEERS_FILE" ]] && die "客户端列表不允许为符号链接: ${AWG_PEERS_FILE}"
    [[ -f "$AWG_PEERS_FILE" ]] || die "尚无任何客户端，请先执行 peer-add"

    local line port hp mtu priv pub psk addr s4v _k _ov
    local _ov_Jc="" _ov_Jmin="" _ov_Jmax="" _ov_S1="" _ov_S2="" _ov_S3="" _ov_S4="" _ov_H1="" _ov_H2="" _ov_H3="" _ov_H4=""
    line="$(version_line)"
    port="$(meta_get port)"
    hp="$(meta_get HeaderProtectionKey)"
    pub="$(meta_get server_public_key)"

    priv="$(jq -r --arg n "$name" 'first((.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (.private_key | if type=="string" then . else empty end)) // empty' "$AWG_PEERS_FILE")"
    psk="$(jq  -r --arg n "$name" 'first((.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (.preshared_key | if type=="string" then . else empty end)) // empty' "$AWG_PEERS_FILE")"
    addr="$(jq -r --arg n "$name" 'first((.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (.address | if type=="string" then . else empty end)) // empty' "$AWG_PEERS_FILE")"
    [[ -n "$endpoint" ]] || endpoint="$(jq -r --arg n "$name" \
        'first((.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (.endpoint | if type=="string" and length>0 then . else empty end)) // empty' "$AWG_PEERS_FILE")"
    [[ -n "$endpoint" ]] || endpoint="$(meta_get endpoint)"

    [[ -n "$priv" && -n "$addr" ]] || die "找不到客户端或客户端记录损坏: ${name}"
    [[ -n "$pub" ]] || die "meta 中缺少 server_public_key，无法生成客户端配置"
    if [[ "$priv" =~ [[:space:][:cntrl:]] || "$pub" =~ [[:space:][:cntrl:]] ]]; then
        die "客户端密钥或服务端公钥包含非法空白或控制字符，已中止渲染: ${name}"
    fi
    if [[ -n "$psk" && "$psk" =~ [[:space:][:cntrl:]] ]]; then
        die "客户端预共享密钥包含非法空白或控制字符，已中止渲染: ${name}"
    fi
    # 严格校验客户端隧道地址为四段 0-255 且无前导零的合法 IPv4
    local _ip_valid=0 _o1 _o2 _o3 _o4 _oct
    if [[ "$addr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        _o1="${BASH_REMATCH[1]}" _o2="${BASH_REMATCH[2]}" _o3="${BASH_REMATCH[3]}" _o4="${BASH_REMATCH[4]}"
        _ip_valid=1
        for _oct in "$_o1" "$_o2" "$_o3" "$_o4"; do
            if (( ${#_oct} > 1 )) && [[ "$_oct" == 0* ]]; then
                _ip_valid=0; break
            fi
            if (( 10#$_oct > 255 )); then
                _ip_valid=0; break
            fi
        done
    fi
    [[ "$_ip_valid" == "1" ]] || die "客户端隧道地址不是合法 IPv4，已中止渲染: ${name}"
    if [[ -n "$hp" && "$hp" =~ [[:space:][:cntrl:]] ]]; then
        die "HeaderProtectionKey 包含非法空白或控制字符，已中止渲染"
    fi
    [[ -n "$endpoint" ]] || die "缺少有效的连接地址 (Endpoint)，请通过 --endpoint 指定"
    if declare -F validate_endpoint >/dev/null 2>&1; then
        validate_endpoint "$endpoint" >/dev/null 2>&1 || die "连接地址 (Endpoint) 非法，已中止渲染: ${name}"
    elif [[ "$endpoint" =~ [[:space:][:cntrl:]] ]]; then
        die "连接地址 (Endpoint) 非法，已中止渲染: ${name}"
    fi
    if ! endpoint_has_port "$endpoint"; then
        [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || die "AWG 服务端端口配置无效: ${port}"
    fi
    for _k in Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4; do
        _ov="$(meta_get "$_k")"
        if [[ -z "$_ov" || ! "$_ov" =~ ^[0-9]{1,10}$ ]]; then
            die "混淆参数 ${_k} 缺失或非法，已中止渲染客户端配置"
        fi
        if [[ "$_k" == "S4" && ! "$_ov" =~ ^[0-9]{1,5}$ ]]; then
            die "混淆参数 S4 超出合法范围，已中止渲染客户端配置"
        fi
        printf -v "_ov_${_k}" '%s' "$_ov"
    done
    s4v="$_ov_S4"
    mtu=$(( 1420 - 10#$s4v ))
    (( mtu < 1280 )) && mtu=1280

    echo "# AmneziaWG 客户端配置 (AWG ${line}.x) —— ${name}"
    echo "# ⚠️ 下方 S1~S4 / H1~H4 等混淆参数必须与服务端完全一致，请勿改动。"
    echo "[Interface]"
    echo "PrivateKey = ${priv}"
    echo "Address = ${addr}/32"
    echo "DNS = 1.1.1.1"
    echo "MTU = ${mtu}"
    echo "Jc = ${_ov_Jc}"
    echo "Jmin = ${_ov_Jmin}"
    echo "Jmax = ${_ov_Jmax}"
    echo "S1 = ${_ov_S1}"
    echo "S2 = ${_ov_S2}"
    echo "S3 = ${_ov_S3}"
    echo "S4 = ${_ov_S4}"
    echo "H1 = ${_ov_H1}"
    echo "H2 = ${_ov_H2}"
    echo "H3 = ${_ov_H3}"
    echo "H4 = ${_ov_H4}"
    if [[ "$line" == "3" && -n "$hp" ]]; then
        echo "HeaderProtectionKey = ${hp}"
    fi
    echo ""
    echo "[Peer]"
    echo "PublicKey = ${pub}"
    if [[ -n "$psk" ]]; then
        echo "PresharedKey = ${psk}"
    fi
    # endpoint 允许自带端口（validate_endpoint 接受 host:port）；
    # 无脑再拼一次会得到 host:51820:54321，客户端直接握手失败（2026-10-29 修）。
    if endpoint_has_port "$endpoint"; then
        local ep_host="${endpoint%:*}" ep_port="${endpoint##*:}"
        echo "Endpoint = ${ep_host}:$((10#$ep_port))"
    elif [[ "$endpoint" == *:* && "$endpoint" != \[*\] ]]; then
        echo "Endpoint = [${endpoint}]:${port}"
    else
        echo "Endpoint = ${endpoint}:${port}"
    fi
    # IPv6 也进隧道（2026-11-04 修）：只写 0.0.0.0/0 时，双栈网络上的手机把全部 IPv6 流量
    # 走本地出口，真实 IPv6 地址照样暴露。服务端没有 IPv6 路由，进隧道的 IPv6 会被丢弃，
    # 客户端随之回落到 IPv4 —— 不通，但不泄露。
    echo "AllowedIPs = 0.0.0.0/0, ::/0"
    echo "PersistentKeepalive = 25"
}

# ==============================================================================
# systemd 服务
# ==============================================================================

write_service() {
    local svc_dir tmp="" _v
    trap 'trap - RETURN; rm -f -- "${tmp:-}"' RETURN
    if [[ -L "$AWG_SERVICE" ]]; then
        die "服务单元路径不允许为符号链接: ${AWG_SERVICE}"
    fi
    for _v in "$AWG_REPO" "$AWG_GO_BIN" "$AWG_QUICK_BIN" "$AWG_BIN" "$AWG_LINK"; do
        case "$_v" in
            *$'\n'*|*$'\r'*) die "服务单元参数包含非法换行控制字符" ;;
        esac
        if [[ "$_v" =~ [[:cntrl:]] || "$_v" =~ [%\$] ]]; then
            die "服务单元参数包含非法控制或占位字符"
        fi
    done
    svc_dir="$(dirname "$AWG_SERVICE")"
    mkdir -p "$svc_dir"
    tmp="$(umask 077 && mktemp "${svc_dir}/.awg-service.XXXXXX")"
    if ! cat > "$tmp" <<EOF
[Unit]
Description=AmneziaWG Server (userspace daemon via awg-quick)
Documentation=https://github.com/${AWG_REPO}
After=network-online.target nss-lookup.target
Wants=network-online.target nss-lookup.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=oneshot
RemainAfterExit=yes
# 显式指定用户态实现，避免 awg-quick 依赖 PATH 查找而静默失败
Environment=WG_QUICK_USERSPACE_IMPLEMENTATION=${AWG_GO_BIN}
Environment=WG_ENDPOINT_RESOLUTION_RETRIES=infinity
ExecStart=${AWG_QUICK_BIN} up ${AWG_LINK}
ExecStop=${AWG_QUICK_BIN} down ${AWG_LINK}
ExecReload=/bin/bash -c 'exec ${AWG_BIN} syncconf ${AWG_LINK} <(exec ${AWG_QUICK_BIN} strip ${AWG_LINK})'
TimeoutStopSec=20
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    then
        rm -f -- "$tmp"
        die "写入 ${AWG_SERVICE} 失败"
    fi
    if ! chmod 644 -- "$tmp" || ! mv -f -- "$tmp" "$AWG_SERVICE"; then
        rm -f -- "$tmp"
        die "替换 ${AWG_SERVICE} 失败"
    fi
    systemctl daemon-reload
}

# ==============================================================================
# 防火墙放行
# ==============================================================================

allow_firewall() {
    local port="$1"
    if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
        log_warn "跳过无效防火墙端口放行: ${port}"
        return 1
    fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
        if ufw allow "${port}/udp" >/dev/null 2>&1; then
            log_info "已放行 UFW: ${port}/udp"
        else
            log_warn "UFW 放行 ${port}/udp 失败，请手工核查防火墙规则"
        fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
        local _fw_rc=0
        firewall-cmd --add-port="${port}/udp" --permanent >/dev/null 2>&1 \
            && firewall-cmd --reload >/dev/null 2>&1 || _fw_rc=$?
        if (( _fw_rc == 0 )); then
            log_info "已放行 firewalld: ${port}/udp"
        else
            log_warn "firewalld 放行 ${port}/udp 失败，请手工核查防火墙规则"
        fi
    fi
    return 0
}

revoke_firewall() {
    local port="$1" revoked=0
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 0
    local _pnum=$((10#$port))
    case "$_pnum" in
        22|80|443)
            if declare -F log_warn >/dev/null 2>&1; then
                log_warn "跳过收回核心保护端口 ${port}/udp（22/80/443 不允许回收）"
            else
                echo "[WARN] 跳过收回核心保护端口 ${port}/udp（22/80/443 不允许回收）" >&2
            fi
            return 0
            ;;
    esac
    local _hy2_meta="$HY2_CLIENT_META_FILE"
    local _hy2_portal="$HY2_PORTAL_FILE"
    local _hy2_p="" _tuic_p="" _xhttp_h3_p=""
    if command -v jq >/dev/null 2>&1; then
        if [[ ! -L "$_hy2_meta" && -f "$_hy2_meta" ]]; then
            _hy2_p="$(jq -r '.listen_port // empty' "$_hy2_meta" 2>/dev/null || true)"
            if [[ "$_hy2_p" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$_hy2_p == _pnum )); then
                if declare -F log_warn >/dev/null 2>&1; then
                    log_warn "跳过收回防火墙端口 ${port}/udp（正被 Hysteria2 主监听端口占用）"
                else
                    echo "[WARN] 跳过收回防火墙端口 ${port}/udp（正被 Hysteria2 主监听端口占用）" >&2
                fi
                return 0
            fi
        fi
        if [[ ! -L "$_hy2_portal" && -f "$_hy2_portal" ]]; then
            _tuic_p="$(jq -r 'if (.tuic_config | type) == "object" and (.tuic_config.enabled != false) then (.tuic_config.port // empty) else empty end' "$_hy2_portal" 2>/dev/null || true)"
            if [[ "$_tuic_p" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$_tuic_p == _pnum )); then
                if declare -F log_warn >/dev/null 2>&1; then
                    log_warn "跳过收回防火墙端口 ${port}/udp（正被 TUIC 协议占用）"
                else
                    echo "[WARN] 跳过收回防火墙端口 ${port}/udp（正被 TUIC 协议占用）" >&2
                fi
                return 0
            fi
            _xhttp_h3_p="$(jq -r 'if (.xhttp_config | type) == "object" and (.xhttp_config.enabled != false) and ((.xhttp_config.security // "tls") == "tls") and (((.xhttp_config.http_version // "both") == "both") or ((.xhttp_config.http_version // "") == "h3")) then (.xhttp_config.port // empty) else empty end' "$_hy2_portal" 2>/dev/null || true)"
            if [[ "$_xhttp_h3_p" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$_xhttp_h3_p == _pnum )); then
                if declare -F log_warn >/dev/null 2>&1; then
                    log_warn "跳过收回防火墙端口 ${port}/udp（正被 VLESS-XHTTP HTTP/3 协议占用）"
                else
                    echo "[WARN] 跳过收回防火墙端口 ${port}/udp（正被 VLESS-XHTTP HTTP/3 协议占用）" >&2
                fi
                return 0
            fi
        fi
    fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
        if ufw delete allow "${port}/udp" >/dev/null 2>&1; then
            revoked=1
        else
            log_warn "UFW 收回 ${port}/udp 失败，请手工核查防火墙规则"
        fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
        local _fw_rc=0
        firewall-cmd --remove-port="${port}/udp" --permanent >/dev/null 2>&1 \
            && firewall-cmd --reload >/dev/null 2>&1 || _fw_rc=$?
        if (( _fw_rc == 0 )); then
            revoked=1
        else
            log_warn "firewalld 收回 ${port}/udp 失败，请手工核查防火墙规则"
        fi
    fi
    if [[ "$revoked" == "1" ]]; then
        log_info "已收回旧端口 ${port}/udp 的防火墙放行"
    fi
    return 0
}

# ==============================================================================
# Peer（客户端）管理
# ==============================================================================

peers_init() {
    local tmp=""
    trap 'trap - RETURN; rm -f "${tmp:-}"' RETURN
    if [[ ! -f "$AWG_PEERS_FILE" ]]; then
        mkdir -p "$AWG_DIR"
        tmp="$(umask 077 && mktemp "${AWG_DIR}/.peers-init.XXXXXX")"
        if ! printf '{"peers":[]}\n' > "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$AWG_PEERS_FILE"; then
            rm -f "$tmp"
            die "初始化客户端列表失败：${AWG_PEERS_FILE}"
        fi
    fi
}

peer_exists() {
    local name="$1" n="0"
    [[ -f "$AWG_PEERS_FILE" ]] || return 1
    n="$(jq -r --arg n "$name" '[(.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n)] | length' "$AWG_PEERS_FILE" 2>/dev/null)" || n="0"
    [[ "$n" =~ ^[1-9][0-9]*$ ]]
}

# 分配下一个隧道内网地址（.2 起，.1 留给服务端）
next_peer_address() {
    local used n
    used="$(jq -r '[(.peers // []) | if type=="array" then .[] else empty end | select(type=="object") | .address | select(type=="string") | split("/")[0]] | join(" ")' "$AWG_PEERS_FILE" 2>/dev/null || echo "")"
    for n in $(seq 2 254); do
        if [[ " ${used} " != *" ${AWG_SUBNET}.${n} "* ]]; then
            echo "${AWG_SUBNET}.${n}"
            return 0
        fi
    done
    return 1
}

# 把 peer 热加入运行中的接口（不重启服务，不断其他客户端）
peer_apply_live_add() {
    local pub="$1" psk="$2" addr="$3"
    service_active || return 0
    local pskf="" live_ok=0
    trap 'trap - RETURN; rm -f "${pskf:-}"' RETURN
    if [[ -n "$pub" && "$pub" != -* && ! "$pub" =~ [[:space:][:cntrl:]] && -n "$addr" && ! "$addr" =~ [[:space:][:cntrl:]] ]]; then
        if [[ -n "$psk" ]]; then
            pskf="$(umask 077 && mktemp)" || { log_err "创建预共享密钥临时文件失败"; return 1; }
            if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$pskf"; fi
            if ! chmod 600 -- "$pskf" || ! printf '%s\n' "$psk" > "$pskf"; then
                rm -f -- "$pskf"
                if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$pskf"; fi
                pskf=""
                die "写入预共享密钥临时文件失败"
            fi
            if "$AWG_BIN" set "$AWG_LINK" peer "$pub" preshared-key "$pskf" allowed-ips "${addr}/32" 2>/dev/null; then
                live_ok=1
            fi
            rm -f -- "$pskf"
            if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$pskf"; fi
            pskf=""
        else
            if "$AWG_BIN" set "$AWG_LINK" peer "$pub" allowed-ips "${addr}/32" 2>/dev/null; then
                live_ok=1
            fi
        fi
    fi
    if [[ "$live_ok" != "1" ]]; then
        # 热添加失败时按刚渲染好的配置重启接口（2026-11-04 修，与 peer-del 一致）：旧实现
        # 只打一句「请 resync」并照报创建成功，用户拿到的配置永远握不上手。
        if ! awg_restart_service; then
            log_err "客户端已写入配置，但未能加入运行中的 AWG 接口（重启 ${AWG_SERVICE_NAME} 失败）"
            return 1
        fi
        log_warn "无法热添加该客户端，已按新配置重启 AmneziaWG（其他客户端会短暂重连）。"
        return 0
    fi
    return 0
}

peer_apply_live_del() {
    local pub="$1"
    service_active || return 0
    # 记录缺公钥（jq 输出 null / 空）、含空白控制字符、以横杠开头或热移除失败时，按刚渲染好的配置重启接口
    # （2026-11-03 修）：旧实现只打一句「请执行 resync」并照报删除成功，
    # 被删的客户端一直连着，直到有人手动 resync。
    if [[ -n "$pub" && "$pub" != null && "$pub" != -* && ! "$pub" =~ [[:space:][:cntrl:]] ]] \
            && "$AWG_BIN" set "$AWG_LINK" peer "$pub" remove 2>/dev/null; then
        return 0
    fi
    if ! awg_restart_service; then
        log_err "客户端已从配置删除，但无法移除运行中的连接（重启 ${AWG_SERVICE_NAME} 失败）"
        return 1
    fi
    _AWG_LIVE_DEL_RESTARTED=1
    log_warn "无法热移除该客户端，已按新配置重启 AmneziaWG（其他客户端会短暂重连）。"
}

restore_peer_files() {
    local peers_backup="$1" config_backup="$2" had_config="$3"
    awg_atomic_copy_file "$peers_backup" "$AWG_PEERS_FILE" || return 1
    if [[ "$had_config" == "1" ]]; then
        awg_atomic_copy_file "$config_backup" "$AWG_CONFIG" || return 1
    else
        rm -f -- "$AWG_CONFIG"
    fi
}

cmd_peer_add() {
    local name="${1:-}" endpoint="${2:-}"
    require_root
    require_jq
    is_installed || die "AmneziaWG 尚未安装，请先执行: hy2-awgctl install"

    [[ -n "$name" ]] || die "用法: hy2-awgctl peer-add <名称> [--endpoint HOST]"
    ( export LC_ALL=C; [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]] ) || die "客户端名称须以字母/数字开头，仅允许字母/数字/._- 且不超过 32 字符"
    if [[ -n "$endpoint" ]]; then
        validate_endpoint "$endpoint" || die "连接地址非法"
    fi

    if peer_exists "$name"; then
        die "客户端已存在: ${name}"
    fi

    [[ -L "$AWG_PEERS_FILE" || -L "$AWG_CONFIG" ]] && die "客户端列表或服务端配置不允许为符号链接"
    peers_init
    if [[ -z "$endpoint" ]]; then
        endpoint="$(meta_get endpoint)"
        if [[ -n "$endpoint" ]] && ! validate_endpoint "$endpoint" >/dev/null 2>&1; then
            log_warn "meta 中记录的默认连接地址格式异常，已忽略: ${endpoint}"
            endpoint=""
        fi
    fi

    local priv pub psk addr tmp="" peers_backup="" config_backup="" had_config=0
    trap 'rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; trap - RETURN' RETURN
    # 先生成密钥、分配地址，再做备份（2026-11-03 修）：地址池满 / genkey 失败时
    # 旧实现在备份之后 die，每次都留下一份带全部客户端私钥的备份文件。
    priv="$(genkey)"
    pub="$(pubkey_of "$priv")"
    psk="$(genpsk)"
    [[ -n "$priv" && -n "$pub" && -n "$psk" ]] || die "生成客户端密钥失败"
    addr="$(next_peer_address)" || die "隧道地址池已满（10.66.66.0/24 上限 253 个客户端）"
    peers_backup="$(umask 077 && mktemp "${AWG_DIR}/.peers-backup.XXXXXX")" || die "无法创建客户端列表备份临时文件"
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$peers_backup"; fi
    config_backup="$(umask 077 && mktemp "${AWG_DIR}/.conf-backup.XXXXXX")" || { rm -f -- "${tmp:-}" "${peers_backup:-}"; if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}"; fi; die "无法创建服务端配置备份临时文件"; }
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$config_backup"; fi
    (umask 077; cp -- "$AWG_PEERS_FILE" "$peers_backup" && chmod 600 -- "$peers_backup") || { rm -f "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; die "无法备份客户端列表"; }
    if [[ -f "$AWG_CONFIG" ]]; then
        (umask 077; cp -- "$AWG_CONFIG" "$config_backup" && chmod 600 -- "$config_backup") || { rm -f "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; die "无法备份服务端配置"; }
        had_config=1
    fi

    tmp="$(umask 077 && mktemp "${AWG_DIR}/.peers.XXXXXX")" || {
        rm -f -- "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
        die "无法创建客户端列表临时文件"
    }
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$tmp"; fi
    # 同 peer-del：jq 失败时空输出不能盖掉原有客户端（2026-11-04 修）；
    # 若 .peers 顶层非数组则报错保持原文件完整，若为数组则过滤其中非对象脏项。
    if ! jq --arg n "$name" --arg ip "$addr" --arg priv "$priv" \
       --arg pub "$pub" --arg psk "$psk" --arg ep "$endpoint" \
       --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
       'if (.peers | type) == "array" then .peers = ((.peers | map(select(type=="object"))) + [{name:$n, address:$ip, private_key:$priv, public_key:$pub,
                    preshared_key:$psk, endpoint:$ep, created_at:$ts, enabled:true}]) else error("peers not array") end' \
       "$AWG_PEERS_FILE" > "$tmp" || [[ ! -s "$tmp" ]]; then
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; fi
        die "客户端列表无法解析，未做任何修改：${AWG_PEERS_FILE}"
    fi
    chmod 600 -- "$tmp" || {
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; fi
        die "设置客户端列表临时文件权限失败"
    }
    mv -f -- "$tmp" "$AWG_PEERS_FILE" || {
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; fi
        die "原子替换客户端列表失败"
    }
    if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$tmp"; fi
    tmp=""

    if ! (render_server_config); then
        if ! restore_peer_files "$peers_backup" "$config_backup" "$had_config"; then
            rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
            if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
            die "客户端创建失败，且无法恢复原客户端与服务端配置，请立即检查 ${AWG_DIR}"
        fi
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
        die "服务端配置渲染失败，客户端创建已回滚"
    fi
    local was_active=0
    if declare -F service_active >/dev/null 2>&1 && service_active; then
        was_active=1
    fi
    if ! peer_apply_live_add "$pub" "$psk" "$addr"; then
        trap 'rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; trap - RETURN' RETURN
        if ! restore_peer_files "$peers_backup" "$config_backup" "$had_config"; then
            rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
            if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
            peers_backup=""; config_backup=""
            die "客户端未能加入运行中的 AWG 接口，且无法恢复原客户端与服务端配置，请立即检查 ${AWG_DIR}"
        fi
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
        peers_backup=""; config_backup=""
        if [[ "$was_active" == "1" ]] && declare -F service_active >/dev/null 2>&1 && ! service_active; then
            if declare -F awg_restart_service >/dev/null 2>&1 && awg_restart_service; then
                log_warn "已回滚配置并重新拉起 ${AWG_SERVICE_NAME} 服务。"
            else
                log_err "配置已回滚，但未能重新拉起 ${AWG_SERVICE_NAME} 服务，请立即检查 systemctl status ${AWG_SERVICE_NAME}"
            fi
        fi
        die "客户端未能加入运行中的 AWG 接口（重启 ${AWG_SERVICE_NAME} 失败），客户端创建已回滚，可重试"
    fi
    trap 'rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; trap - RETURN' RETURN
    rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
    if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
    peers_backup=""; config_backup=""

    log_info "客户端已创建: ${name}  (隧道地址 ${addr})"
    if [[ -n "$endpoint" ]]; then
        echo ""
        render_client_config "$name" "$endpoint"
    else
        log_warn "未记录连接地址(Endpoint)，如需输出客户端配置请执行:"
        log_warn "  hy2-awgctl client-conf ${name} --endpoint <域名或公网IP>"
    fi
}

cmd_peer_del() {
    local name="${1:-}"
    require_root
    require_jq
    [[ -L "$AWG_PEERS_FILE" || -L "$AWG_CONFIG" ]] && die "客户端列表或服务端配置不允许为符号链接"
    peers_init
    [[ -n "$name" ]] || die "用法: hy2-awgctl peer-del <名称>"
    [[ "$name" =~ [[:cntrl:]] ]] && die "客户端名称不能包含换行或控制字符"
    peer_exists "$name" || die "客户端不存在: ${name}"

    local tmp="" peers_backup="" config_backup="" had_config=0
    local _pub_line _need_full_restart=0 _matched_rows=0 _dup _ep
    local -a del_pubs=()
    trap 'rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; trap - RETURN' RETURN
    # 收集全部同名条目的非空去重公钥列表，存在缺失或非法公钥时标记统一重启全量对齐。
    while IFS= read -r _pub_line; do
        _matched_rows=$((_matched_rows + 1))
        if [[ -z "$_pub_line" || "$_pub_line" == "null" || "$_pub_line" == -* || "$_pub_line" =~ [[:space:][:cntrl:]] ]]; then
            _need_full_restart=1
        else
            _dup=0
            if (( ${#del_pubs[@]} > 0 )); then
                for _ep in "${del_pubs[@]}"; do if [[ "$_ep" == "$_pub_line" ]]; then _dup=1; break; fi; done
            fi
            if [[ "$_dup" == "0" ]]; then del_pubs+=("$_pub_line"); fi
        fi
    done < <(jq -r --arg n "$name" '(.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (if (.public_key | type) == "string" then (if (.public_key | test("[\\r\\n]")) then "-INVALID" else .public_key end) else "" end)' "$AWG_PEERS_FILE")
    if [[ "$_matched_rows" -eq 0 || "${#del_pubs[@]}" -eq 0 ]]; then _need_full_restart=1; fi
    peers_backup="$(umask 077 && mktemp "${AWG_DIR}/.peers-backup.XXXXXX")" || die "无法创建客户端列表备份临时文件"
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$peers_backup"; fi
    config_backup="$(umask 077 && mktemp "${AWG_DIR}/.conf-backup.XXXXXX")" || { rm -f -- "${tmp:-}" "${peers_backup:-}"; if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}"; fi; die "无法创建服务端配置备份临时文件"; }
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$config_backup"; fi
    (umask 077; cp -- "$AWG_PEERS_FILE" "$peers_backup" && chmod 600 -- "$peers_backup") || { rm -f "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; die "无法备份客户端列表"; }
    if [[ -f "$AWG_CONFIG" ]]; then
        (umask 077; cp -- "$AWG_CONFIG" "$config_backup" && chmod 600 -- "$config_backup") || { rm -f "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; die "无法备份服务端配置"; }
        had_config=1
    fi

    tmp="$(umask 077 && mktemp "${AWG_DIR}/.peers.XXXXXX")" || {
        rm -f -- "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
        die "无法创建客户端列表临时文件"
    }
    if declare -F awg_register_temp >/dev/null 2>&1; then awg_register_temp "$tmp"; fi
    # jq 失败（peers.json 结构被改坏）时不能拿空输出覆盖原文件（2026-11-04 修）：
    # 那会一次删光全部客户端；.peers 顶层非数组时报失败保原文件，为数组时过滤非对象脏项。
    if ! jq --arg n "$name" 'if (.peers | type) == "array" then .peers |= map(select(type=="object" and .name != $n)) else error("peers not array") end' "$AWG_PEERS_FILE" > "$tmp" || [[ ! -s "$tmp" ]]; then
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; fi
        die "客户端列表无法解析，未做任何修改：${AWG_PEERS_FILE}"
    fi
    chmod 600 -- "$tmp" || {
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; fi
        die "设置客户端列表临时文件权限失败"
    }
    mv -f -- "$tmp" "$AWG_PEERS_FILE" || {
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; fi
        die "原子替换客户端列表失败"
    }
    if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "$tmp"; fi
    tmp=""

    if ! (render_server_config); then
        if ! restore_peer_files "$peers_backup" "$config_backup" "$had_config"; then
            rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
            if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
            die "客户端删除失败，且无法恢复原客户端与服务端配置，请立即检查 ${AWG_DIR}"
        fi
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
        die "服务端配置渲染失败，客户端删除已回滚"
    fi
    local was_active=0 _live_ok=1 _p _del_failed=0
    if declare -F service_active >/dev/null 2>&1 && service_active; then was_active=1; fi
    _AWG_LIVE_DEL_RESTARTED=0
    if [[ "$_need_full_restart" == "1" ]]; then
        if declare -F service_active >/dev/null 2>&1; then
            if service_active; then
                if awg_restart_service; then log_warn "同名记录含缺失或非法公钥，已重启 AmneziaWG 全量对齐。"; else log_err "存在缺失或非法公钥且重启 ${AWG_SERVICE_NAME} 失败"; _live_ok=0; fi
            fi
        elif ! peer_apply_live_del "${del_pubs[0]:-}"; then
            _live_ok=0
        fi
    else
        for _p in "${del_pubs[@]}"; do
            _AWG_LIVE_DEL_RESTARTED=0
            if ! peer_apply_live_del "$_p"; then _del_failed=1; break; fi
            if [[ "${_AWG_LIVE_DEL_RESTARTED:-0}" == "1" ]]; then break; fi
        done
        if [[ "$_del_failed" == "1" ]]; then
            if [[ "${#del_pubs[@]}" -gt 1 ]] && declare -F awg_restart_service >/dev/null 2>&1 && (! declare -F service_active >/dev/null 2>&1 || service_active); then
                if awg_restart_service; then log_warn "多条同名客户端热移除未全部成功，已重启 AmneziaWG 全量对齐。"; else _live_ok=0; fi
            else
                _live_ok=0
            fi
        fi
    fi
    if [[ "$_live_ok" != "1" ]]; then
        trap 'rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; trap - RETURN' RETURN
        if ! restore_peer_files "$peers_backup" "$config_backup" "$had_config"; then
            rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
            if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
            peers_backup=""; config_backup=""
            die "客户端未能从运行中的 AWG 接口移除，且无法恢复原客户端与服务端配置，请立即检查 ${AWG_DIR}"
        fi
        rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
        if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
        peers_backup=""; config_backup=""
        if [[ "$was_active" == "1" ]] && declare -F service_active >/dev/null 2>&1 && ! service_active; then
            if declare -F awg_restart_service >/dev/null 2>&1 && awg_restart_service; then
                log_warn "已回滚配置并重新拉起 ${AWG_SERVICE_NAME} 服务。"
            else
                log_err "配置已回滚，但未能重新拉起 ${AWG_SERVICE_NAME} 服务，请立即检查 systemctl status ${AWG_SERVICE_NAME}"
            fi
        fi
        die "客户端未能从运行中的 AWG 接口移除（重启 ${AWG_SERVICE_NAME} 失败），客户端删除已回滚，可重试"
    fi
    trap 'rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"; trap - RETURN' RETURN
    rm -f -- "${tmp:-}" "${peers_backup:-}" "${config_backup:-}"
    if declare -F awg_unregister_temp >/dev/null 2>&1; then awg_unregister_temp "${peers_backup:-}" "${config_backup:-}"; fi
    peers_backup=""; config_backup=""
    log_info "客户端已删除: ${name}"
}

cmd_peer_list() {
    require_jq
    [[ -L "$AWG_PEERS_FILE" ]] && die "客户端列表不允许为符号链接：${AWG_PEERS_FILE}"
    if [[ ! -f "$AWG_PEERS_FILE" ]]; then
        if [[ "${1:-}" == "--json" ]]; then
            echo '[]'
        else
            log_warn "尚无任何客户端。"
        fi
        return 0
    fi

    if [[ "${1:-}" == "--json" ]]; then
        # 不输出私钥，避免门户页面泄露；过滤非对象脏项
        jq '[(.peers // []) | if type=="array" then .[] else empty end | select(type=="object") | {name, address, endpoint, public_key, created_at, enabled}]' "$AWG_PEERS_FILE" \
            || die "客户端列表无法解析：${AWG_PEERS_FILE}"
        return 0
    fi

    local count
    count="$(jq '[(.peers // []) | if type=="array" then .[] else empty end | select(type=="object")] | length' "$AWG_PEERS_FILE" 2>/dev/null)" \
        || die "客户端列表无法解析：${AWG_PEERS_FILE}"
    if [[ "$count" == "0" ]]; then
        log_warn "尚无任何客户端。"
        return 0
    fi

    # 用单条 awk 管道拼表：避免把 while 放进子 shell，也避免在循环里踩 set -e
    local transfer_data=""
    if service_active && [[ -x "$AWG_BIN" ]]; then
        transfer_data="$("$AWG_BIN" show "$AWG_LINK" transfer 2>/dev/null || true)"
    fi

    {
        printf '%-20s %-16s %-20s %s\n' "名称" "隧道地址" "创建时间" "流量(下行/上行)"
        printf -- '--------------------------------------------------------------------------------\n'
        jq -r '(.peers // []) | if type=="array" then .[] else empty end | select(type=="object") | [(.name | if type=="string" then . else "" end), (.address | if type=="string" then . else "" end), (.created_at | if type=="string" then . else "" end), (.public_key | if type=="string" then . else "" end)] | @tsv' "$AWG_PEERS_FILE"
    } | AWG_TR="$transfer_data" awk -F'\t' '
        BEGIN {
            tr = ENVIRON["AWG_TR"]
            n = split(tr, lines, "\n")
            for (i = 1; i <= n; i++) {
                if (split(lines[i], f, /[ \t]+/) >= 3 && f[2] ~ /^[0-9]+$/ && f[3] ~ /^[0-9]+$/) { rx[f[1]] = f[2]; tx[f[1]] = f[3] }
            }
        }
        NF < 4 { print; next }
        {
            if ($4 in rx) {
                printf "%-20s %-16s %-20s ↓%.1fMB / ↑%.1fMB\n", $1, $2, $3, rx[$4]/1048576, tx[$4]/1048576
            } else {
                printf "%-20s %-16s %-20s %s\n", $1, $2, $3, "-"
            }
        }
    '
}

cmd_client_conf() {
    local name="${1:-}" endpoint="${2:-}"
    require_root
    require_jq
    is_installed || die "AmneziaWG 尚未安装。"
    [[ -L "$AWG_PEERS_FILE" ]] && die "客户端列表不允许为符号链接：${AWG_PEERS_FILE}"
    [[ -n "$name" ]] || die "用法: hy2-awgctl client-conf <名称> [--endpoint HOST]"
    ( export LC_ALL=C; [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]] ) || die "客户端名称不合法（仅允许字母/数字/点/下划线/短横，1-32 字符）: ${name}"
    peer_exists "$name" || die "客户端不存在: ${name}"

    if [[ -z "$endpoint" ]]; then
        endpoint="$(jq -r --arg n "$name" \
            'first((.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (.endpoint | if type=="string" and length>0 then . else empty end)) // empty' "$AWG_PEERS_FILE" 2>/dev/null)" \
            || die "客户端列表无法解析：${AWG_PEERS_FILE}"
    fi
    [[ -n "$endpoint" ]] || endpoint="$(meta_get endpoint)"
    [[ -n "$endpoint" ]] || die "未指定连接地址，请加 --endpoint <域名或公网IP>"
    validate_endpoint "$endpoint" || die "连接地址非法"

    render_client_config "$name" "$endpoint"
}

# ==============================================================================
# 安装 / 卸载 / 状态 / 更新
# ==============================================================================

cmd_install() {
    local line="" port="" endpoint="" client="" server_name=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            # 🔴 2026-10-31：全部改成「先验取值，再 shift」。原写法在
            # `--port` 后面缺值时于 `set -u` 下抛 `$2: unbound variable`，
            # 而面板把这些 stderr 原样回给用户 —— 看到的是 shell 内部报错，
            # 完全看不出是自己少填了一个值。
            --line)
                need_value "$1" "$#" 2
                [[ -n "$2" ]] || die "--line 不能为空（应为 2 或 3）"
                line="$2"; shift 2 ;;
            --port)
                need_value "$1" "$#" 2
                [[ -n "$2" ]] || die "--port 不能为空（须为 1-65535 整数）"
                port="$2"; shift 2 ;;
            --endpoint)    need_value "$1" "$#" 2 && endpoint="$2"; shift 2 ;;
            --client)      need_value "$1" "$#" 2 && client="$2"; shift 2 ;;
            --server-name) need_value "$1" "$#" 2 && server_name="$2"; shift 2 ;;
            *) die "install 未知参数: $1" ;;
        esac
    done

    require_root
    require_jq
    command -v ip >/dev/null 2>&1 || die "缺少 ip 命令，请安装 iproute2"
    command -v python3 >/dev/null 2>&1 || die "缺少 python3（用于端口探测与随机数）"
    # iptables 是本配置 PostUp/PostDown 的硬依赖（做 FORWARD 放行与 MASQUERADE）。
    # 缺它时 awg-quick up 会在执行 hook 时失败，而报错只会显示 hook 的退出码，
    # 完全看不出是缺 iptables —— 所以在这里提前拦。
    command -v iptables >/dev/null 2>&1 || die "缺少 iptables（PostUp/PostDown 需要它做 NAT 转发），请先安装：apt-get install -y iptables"

    # 协议线：显式指定 > 已有 meta > 默认 3
    if [[ -z "$line" ]]; then
        line="$(version_line)"
    fi
    [[ "$line" == "2" || "$line" == "3" ]] || die "协议线只能是 2 或 3，收到: ${line}"

    # 连接地址（可选，但要给就必须是合法形态：防止注入客户端配置行）
    if [[ -n "$endpoint" ]]; then
        validate_endpoint "$endpoint" || die "连接地址非法"
    fi
    if [[ -n "$client" ]]; then
        if ! ( export LC_ALL=C; [[ "$client" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]] ); then
            die "客户端名称非法（须以字母/数字开头，仅允许字母/数字/._- 且不超过 32 字符）: ${client}"
        fi
    fi
    if [[ -n "$server_name" && "$server_name" =~ [[:cntrl:]] ]]; then
        die "--server-name 不能包含换行或控制字符"
    fi

    # 架构
    local arch
    case "$(uname -m)" in
        x86_64|amd64)   arch="amd64" ;;
        aarch64|arm64)  arch="arm64" ;;
        armv7l|armhf)   arch="armv7" ;;
        *) die "不支持的 CPU 架构: $(uname -m)" ;;
    esac

    local existing=0
    is_installed && existing=1
    if [[ "$existing" == "1" ]]; then
        log_warn "检测到已有 AmneziaWG 安装，将保留现有密钥与客户端，只刷新二进制与配置。"
        log_warn "如需更换协议线，原有客户端配置会失效，必须重新导出。"
    fi

    # 端口（同时避让 Hysteria2 主监听端口、自定义跳跃区间、TUIC 端口及 VLESS-XHTTP HTTP/3 UDP 端口）
    local hy2_port="" hy2_hop_range="" tuic_port="" xhttp_h3_port="" _hop_lo="" _hop_hi=""
    if [[ "$HY2_CLIENT_META_FILE" == "/etc/hysteria/client_meta.json" ]]; then
        if [[ ! -L /etc/hysteria/client_meta.json && -f /etc/hysteria/client_meta.json ]]; then
            hy2_port="$(jq -r '.listen_port // empty' /etc/hysteria/client_meta.json 2>/dev/null || true)"
            hy2_hop_range="$(jq -r 'if type=="object" then (.hop_port_range // empty | tostring) else empty end' /etc/hysteria/client_meta.json 2>/dev/null || true)"
        fi
    elif [[ ! -L "$HY2_CLIENT_META_FILE" && -f "$HY2_CLIENT_META_FILE" ]]; then
        hy2_port="$(jq -r '.listen_port // empty' "$HY2_CLIENT_META_FILE" 2>/dev/null || true)"
        hy2_hop_range="$(jq -r 'if type=="object" then (.hop_port_range // empty | tostring) else empty end' "$HY2_CLIENT_META_FILE" 2>/dev/null || true)"
    fi
    if [[ -n "${HY2_PORTAL_FILE:-}" && ! -L "$HY2_PORTAL_FILE" && -f "$HY2_PORTAL_FILE" ]]; then
        tuic_port="$(jq -r 'if type=="object" and (.tuic_config | type)=="object" then (.tuic_config.port // empty | tostring) else empty end' "$HY2_PORTAL_FILE" 2>/dev/null || true)"
        xhttp_h3_port="$(jq -r 'if type=="object" and (.xhttp_config | type)=="object" and (.xhttp_config.enabled != false) and ((.xhttp_config.security // "tls") == "tls") and (((.xhttp_config.http_version // "both") == "both") or ((.xhttp_config.http_version // "") == "h3")) then (.xhttp_config.port // empty | tostring) else empty end' "$HY2_PORTAL_FILE" 2>/dev/null || true)"
    fi
    if [[ -z "$port" ]]; then
        if [[ "$existing" == "1" ]]; then
            port="$(meta_get port)"
        fi
        if [[ -z "$port" ]]; then
            port="$(pick_port "$hy2_port" "$tuic_port" "$hy2_hop_range" "$xhttp_h3_port")" || die "无法找到空闲的 UDP 端口（${AWG_PORT_MIN}-${AWG_PORT_MAX}）"
            log_info "自动选择监听端口: ${port}"
        fi
    fi
    validate_port "$port" || exit 1
    if [[ "$hy2_port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port == 10#$hy2_port )); then
        die "端口 ${port} 已被 Hysteria2 主监听端口占用，请更换其它 UDP 端口"
    fi
    if [[ "$tuic_port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port == 10#$tuic_port )); then
        die "端口 ${port} 已被 TUIC 监听端口占用，请更换其它 UDP 端口"
    fi
    if [[ "$xhttp_h3_port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$port == 10#$xhttp_h3_port )); then
        die "端口 ${port} 已被 VLESS-XHTTP (HTTP/3) 监听端口占用，请更换其它 UDP 端口"
    fi
    if [[ "$hy2_hop_range" =~ ^[[:space:]]*([1-9][0-9]{0,4})[[:space:]]*[-:][[:space:]]*([1-9][0-9]{0,4})[[:space:]]*$ ]]; then
        _hop_lo="${BASH_REMATCH[1]}"
        _hop_hi="${BASH_REMATCH[2]}"
        if (( 10#$_hop_lo >= 1 && 10#$_hop_hi <= 65535 && 10#$_hop_lo <= 10#$_hop_hi && 10#$port >= 10#$_hop_lo && 10#$port <= 10#$_hop_hi )); then
            die "端口 ${port} 落在 Hysteria2 自定义端口跳跃区间 ${_hop_lo}-${_hop_hi} 内，请更换其它 UDP 端口"
        fi
    fi

    log_step "安装 AmneziaWG（协议线 AWG ${line}.x，架构 ${arch}，UDP ${port}）"

    # 二进制、meta、配置及服务共同构成一个安装事务。
    awg_transaction_snapshot || die "无法为 AWG 安装创建回滚快照"
    trap awg_transaction_on_exit EXIT
    download_binaries "$line" "$arch"
    preflight_binaries

    # 服务端密钥（已存在则保留，避免让全部客户端失效）
    local priv pub
    priv="$(meta_get server_private_key)"
    if [[ -z "$priv" ]]; then
        priv="$(genkey)"
        log_info "已生成服务端密钥对"
    else
        log_info "沿用已有服务端密钥"
    fi
    pub="$(pubkey_of "$priv")"
    [[ -n "$priv" && -n "$pub" ]] || die "生成服务端密钥对失败"

    local old_port
    old_port="$(meta_get port)"
    meta_set line "$line"
    meta_set port "$port"
    meta_set server_private_key "$priv"
    meta_set server_public_key "$pub"
    meta_set arch "$arch"
    if [[ -n "$server_name" ]]; then
        meta_set server_name "$server_name"
    fi

    # 混淆参数（已存在则保留 —— 否则所有客户端立刻失效）。
    # 例外同 cmd_update：在 2.x 安装上 install --line 3 时，旧 S1~S4 任一项 < 12 均不满足
    # 3.x 头部保护，沿用会让服务起不来、事务回滚，换协议线永远装不上。
    local _s4
    _s4="$(meta_get S4)"
    if [[ -n "$(meta_get S1)" && "$line" == "3" ]]; then
        local _sk _sv _need_regen=0
        if [[ ! "$_s4" =~ ^[0-9]{1,5}$ ]] || (( 10#$_s4 < 12 )); then
            log_warn "旧 S4=${_s4} 不满足 3.x 头部保护的 >=12 要求，重新生成全部混淆参数（已发放的客户端需重新导入）"
            _need_regen=1
        else
            for _sk in S1 S2 S3; do
                _sv="$(meta_get "$_sk")"
                if [[ -n "$_sv" ]] && { [[ ! "$_sv" =~ ^[0-9]{1,5}$ ]] || (( 10#$_sv < 12 )); }; then
                    log_warn "旧 ${_sk}=${_sv} 不满足 3.x 头部保护的 >=12 要求，重新生成全部混淆参数（已发放的客户端需重新导入）"
                    _need_regen=1
                    break
                fi
            done
        fi
        if [[ "$_need_regen" == "1" ]]; then
            meta_set S1 ""
        fi
    fi
    if [[ -z "$(meta_get S1)" ]]; then
        gen_obfs_params "$line"
        meta_set Jc "$AWG_JC";     meta_set Jmin "$AWG_JMIN"; meta_set Jmax "$AWG_JMAX"
        meta_set S1 "$AWG_S1";     meta_set S2 "$AWG_S2"
        meta_set S3 "$AWG_S3";     meta_set S4 "$AWG_S4"
        meta_set H1 "$AWG_H1";     meta_set H2 "$AWG_H2"
        meta_set H3 "$AWG_H3";     meta_set H4 "$AWG_H4"
        log_info "已生成随机混淆参数 (Jc=${AWG_JC} S=[${AWG_S1},${AWG_S2},${AWG_S3},${AWG_S4}])"
    else
        log_info "沿用已有混淆参数"
    fi

    # 3.x 头部保护密钥（若已有密钥被损坏含空白/控制字符，先清空再重新生成）
    local _cur_hp=""
    if [[ "$line" == "3" ]]; then
        _cur_hp="$(meta_get HeaderProtectionKey)"
        if [[ -n "$_cur_hp" && "$_cur_hp" =~ [[:space:][:cntrl:]] ]]; then
            meta_set HeaderProtectionKey ""
        fi
    fi
    if [[ "$line" == "3" && -z "$(meta_get HeaderProtectionKey)" ]]; then
        local _hp_key
        _hp_key="$(genkey)"
        [[ -n "$_hp_key" ]] || die "生成 3.x 头部保护密钥失败"
        [[ ! "$_hp_key" =~ [[:space:][:cntrl:]] ]] || die "生成 3.x 头部保护密钥含非法字符"
        meta_set HeaderProtectionKey "$_hp_key"
        log_info "已生成 3.x 头部保护密钥 (HeaderProtectionKey)"
    fi

    if [[ -n "$endpoint" ]]; then
        meta_set endpoint "$endpoint"
    fi

    peers_init
    render_server_config

    # 落盘前做一次自检：服务端与客户端必须共享同一组非空数字混淆参数
    local chk
    chk="$(grep -cE '^(S[1-4]|H[1-4]) = [0-9]+$' "$AWG_CONFIG" || true)"
    if [[ "$chk" -ne 8 ]]; then
        die "服务端配置自检失败：期望 8 个混淆参数(S1-S4/H1-H4)，实际 ${chk} 个"
    fi

    write_service
    systemctl enable "$AWG_SERVICE_NAME" >/dev/null 2>&1

    # 接口已存在时先拆掉，避免 awg-quick 报 "already exists"
    if ip link show dev "$AWG_LINK" >/dev/null 2>&1; then
        log_info "清理已存在的 ${AWG_LINK} 接口..."
        "$AWG_QUICK_BIN" down "$AWG_LINK" >/dev/null 2>&1 || ip link delete dev "$AWG_LINK" 2>/dev/null || true
    fi

    log_step "启动 AmneziaWG 服务..."
    awg_restart_service
    sleep 2

    if ! service_active; then
        log_err "服务未处于 active 状态，最近日志："
        journalctl -u "$AWG_SERVICE_NAME" -n 25 --no-pager >&2 || true
        exit 1
    fi
    ip link show dev "$AWG_LINK" >/dev/null 2>&1 \
        || die "服务显示 active 但 ${AWG_LINK} 接口不存在，请检查 journalctl -u ${AWG_SERVICE_NAME}"

    allow_firewall "$port"
    # 重装换了端口：收回旧端口的放行（2026-11-04 修），否则它永久开着，之后谁绑上去谁就暴露。
    if [[ -n "${old_port:-}" && "$old_port" != "$port" ]]; then
        revoke_firewall "$old_port"
    fi

    # 服务与端口已确认就绪，事务提交后保留统一 EXIT 临时文件清理钩子（AWG_TRANSACTION_DIR 已清空不会回滚）。
    awg_transaction_finish
    trap awg_transaction_on_exit EXIT

    # 首个客户端：仅在显式传 --client，或未传且当前有效客户端数为 0 时自动创建默认 client1
    local ep _existing_peers=0
    if [[ -z "$client" ]]; then
        if [[ ! -L "$AWG_PEERS_FILE" && -f "$AWG_PEERS_FILE" ]]; then
            _existing_peers="$(jq -r '[(.peers // []) | if type=="array" then .[] else empty end | select(type=="object")] | length' "$AWG_PEERS_FILE" 2>/dev/null || echo 0)"
            [[ "$_existing_peers" =~ ^[0-9]+$ ]] || _existing_peers=0
        fi
        if (( _existing_peers == 0 )); then
            client="client1"
        fi
    fi
    ep="${endpoint:-$(meta_get endpoint)}"
    if [[ -n "$client" ]]; then
    if ! peer_exists "$client"; then
        if [[ -n "$ep" ]]; then
            log_step "创建首个客户端: ${client}"
            # die 会直接 exit：放进子 shell，首个客户端失败不让已提交的安装报错退出
            if ! ( cmd_peer_add "$client" "$ep" ); then
                log_warn "自动创建首个客户端失败，请手动执行:"
                log_warn "  hy2-awgctl peer-add ${client} --endpoint ${ep}"
            fi
        else
            log_warn "未提供客户端连接地址（Endpoint），已跳过首个客户端创建。"
            log_warn "请手动执行: hy2-awgctl peer-add ${client} --endpoint <域名或公网IP>"
        fi
    fi
    fi

    awg_transaction_finish
    trap awg_transaction_on_exit EXIT
    log_info "AmneziaWG 安装完成。"
    log_info "别忘了在云厂商安全组放行 UDP ${port}。"
    echo ""
    cmd_status || true   # 只是收尾展示；服务是否起来上面已经核实过
}

cmd_uninstall() {
    local keep_binaries=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --keep-binaries) keep_binaries=1; shift ;;
            *) die "uninstall 未知参数: $1" ;;
        esac
    done

    require_root

    log_step "停止并移除 AmneziaWG 服务..."
    local was_active=0 was_enabled=0 state enabled_state unit_absent=0
    systemctl is-active --quiet "$AWG_SERVICE_NAME" 2>/dev/null && was_active=1 || true
    enabled_state="$(systemctl is-enabled "$AWG_SERVICE_NAME" 2>/dev/null || true)"
    [[ "$enabled_state" == enabled ]] && was_enabled=1
    if [[ "$was_active" == 0 && ! -e "$AWG_SERVICE" && ( "$enabled_state" == "not-found" || -z "$enabled_state" ) ]]; then
        unit_absent=1
    fi
    if [[ "$unit_absent" == 0 ]]; then
        if ! systemctl stop "$AWG_SERVICE_NAME" 2>/dev/null; then
            die "无法停止 ${AWG_SERVICE_NAME}，保留服务单元、二进制和客户端配置。"
        fi
        state="$(systemctl is-active "$AWG_SERVICE_NAME" 2>/dev/null || true)"
        if [[ "$state" != inactive && "$state" != failed ]]; then
            die "无法确认 ${AWG_SERVICE_NAME} 已停止（state=${state:-unknown}），保留全部资产。"
        fi
        if ! systemctl disable "$AWG_SERVICE_NAME" 2>/dev/null; then
            if [[ "$was_enabled" == 1 ]]; then systemctl enable "$AWG_SERVICE_NAME" >/dev/null 2>&1 || true; fi
            if [[ "$was_active" == 1 ]]; then awg_restart_service >/dev/null 2>&1 || true; fi
            die "无法禁用 ${AWG_SERVICE_NAME}，服务已按原状态恢复且未删除资产。"
        fi
    fi

    # awg-quick down 会执行 PostDown，顺带清掉 FORWARD / INPUT 与 MASQUERADE 规则；
    # 若 awg-quick 缺失或 down 失败，由公共辅助（或单函数测试内联兜底）幂等执行接口与 iptables 循环清理。
    if declare -F awg_cleanup_link_and_rules >/dev/null 2>&1; then
        awg_cleanup_link_and_rules
    else
        local _down_ok=0
        if command -v ip >/dev/null 2>&1 && ip link show dev "$AWG_LINK" >/dev/null 2>&1; then
            if [[ -x "$AWG_QUICK_BIN" ]] && "$AWG_QUICK_BIN" down "$AWG_LINK" >/dev/null 2>&1; then
                _down_ok=1
            fi
            ip link delete dev "$AWG_LINK" 2>/dev/null || true
        fi
        if [[ "$_down_ok" != "1" ]] && command -v iptables >/dev/null 2>&1; then
            local _cidr _subnet="${AWG_SUBNET:-10.66.66}"
            while iptables -D FORWARD -i "$AWG_LINK" -j ACCEPT 2>/dev/null; do :; done
            for _cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
                while iptables -D FORWARD -i "$AWG_LINK" ! -o "$AWG_LINK" -d "$_cidr" -j DROP 2>/dev/null; do :; done
            done
            while iptables -D INPUT -i "$AWG_LINK" -m conntrack --ctstate NEW -j DROP 2>/dev/null; do :; done
            while iptables -D FORWARD -o "$AWG_LINK" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
            while iptables -t nat -D POSTROUTING -s "${_subnet}.0/24" ! -o "$AWG_LINK" -j MASQUERADE 2>/dev/null; do :; done
        fi
    fi
    rm -f -- "$AWG_SERVICE"
    systemctl daemon-reload 2>/dev/null || true

    if [[ "$keep_binaries" != "1" ]]; then
        rm -f -- "$AWG_GO_BIN" "$AWG_BIN" "$AWG_QUICK_BIN"
        log_info "已移除二进制"
    fi

    # 删 meta 之前收回监听端口的放行（2026-11-06 修）：meta 一删就没人知道开过哪个端口，
    # 旧实现卸载后 ufw / firewalld 里的 UDP 放行永久留着。
    local old_port
    old_port="$(meta_get port)"
    if [[ "$old_port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$old_port >= 1 && 10#$old_port <= 65535 )); then
        revoke_firewall "$old_port"
    fi

    # 防止异常环境变量将 AWG_DIR 指向根目录、顶层系统目录、点段路径或符号链接导致误删（同时兼容 Windows 单测盘符路径）。
    if [[ -L "$AWG_DIR" ]]; then
        die "AWG_DIR 为符号链接（${AWG_DIR}），已拒绝递归删除。"
    fi
    local clean_awg_dir="${AWG_DIR:-}" _bs='\'
    if [[ -z "$clean_awg_dir" || "$clean_awg_dir" =~ [[:cntrl:]] ]]; then
        die "AWG_DIR 路径不安全（${AWG_DIR:-<empty>}），已拒绝删除目录。"
    fi
    # 拒绝包含任意斜杠或反斜杠点段（. / ..）的原始路径，再折叠连续分隔符并循环剥除全部尾部分隔符。
    if [[ "$clean_awg_dir" == *"/./"* || "$clean_awg_dir" == *"/." \
        || "$clean_awg_dir" == *"/../"* || "$clean_awg_dir" == *"/.." \
        || "$clean_awg_dir" == *"\\.\\"* || "$clean_awg_dir" == *"\\." \
        || "$clean_awg_dir" == *"\\..\\"* || "$clean_awg_dir" == *"\\.." \
        || "$clean_awg_dir" == "." || "$clean_awg_dir" == ".." ]]; then
        die "AWG_DIR 包含非法点段路径（${AWG_DIR}），已拒绝删除目录。"
    fi
    clean_awg_dir="${clean_awg_dir//"$_bs"//}"
    while [[ "$clean_awg_dir" == *"//"* ]]; do
        clean_awg_dir="${clean_awg_dir//\/\//\/}"
    done
    while [[ "${#clean_awg_dir}" -gt 1 && "$clean_awg_dir" == */ ]]; do
        clean_awg_dir="${clean_awg_dir%/}"
    done
    if [[ -L "$clean_awg_dir" ]]; then
        die "AWG_DIR 为符号链接（${AWG_DIR}），已拒绝递归删除。"
    fi
    if [[ -z "$clean_awg_dir" \
        || "$clean_awg_dir" == *"/./"* || "$clean_awg_dir" == *"/." \
        || "$clean_awg_dir" == *"/../"* || "$clean_awg_dir" == *"/.." ]] \
        || { [[ ! "$clean_awg_dir" =~ ^/[^/]+/[^/]+ ]] && ! ( export LC_ALL=C; [[ "$clean_awg_dir" =~ ^[A-Za-z]:/[^/]+/[^/]+ ]] ); }; then
        die "AWG_DIR 路径不安全（${AWG_DIR:-<empty>}），已拒绝删除目录。"
    fi
    case "$clean_awg_dir" in
        /|/etc|/usr|/var|/root|/home|/bin|/sbin|/lib|/lib64|/tmp|/run|/opt|/srv|/boot|/dev|/proc|/sys|/mnt|/media|/usr/local|/usr/bin|/usr/sbin|/usr/lib|/var/lib|/var/log|/var/run)
            die "AWG_DIR 指向系统受保护目录（${AWG_DIR}），已拒绝删除。"
            ;;
    esac

    AWG_DIR="$clean_awg_dir"
    rm -rf -- "$AWG_DIR"
    # 再清掉可能因此变空的厂商级父目录（/etc/amnezia）。
    # 用 rmdir 而不是 rm -rf：只在它确实为空时删除，
    # 万一用户在该目录下还有别的东西（例如官方包的其他组件）不会被误删。
    rmdir -- "$(dirname -- "$AWG_DIR")" 2>/dev/null || true
    log_info "已移除配置目录 ${AWG_DIR}"

    # 自删控制工具，让「hy2-awgctl uninstall」与菜单里的卸载行为一致
    # （install.sh 的菜单路径会另外删一次，两边都删是幂等的）。
    # 两个细节：
    #   1) 延迟到本进程退出后再删 —— 直接 rm 正在被 bash 逐块读取的脚本文件
    #      有读中断风险；
    #   2) 仅当运行的确实是【已安装的那份】才删 —— 否则用户从仓库直接跑
    #      ./awgctl.sh uninstall 会把人家仓库里的文件删掉。
    local self
    self="$(readlink -f -- "$0" 2>/dev/null || echo "$0")"
    if [[ "$self" == "$AWG_CTL_INSTALLED" ]]; then
        # 关闭继承的锁描述符 fd 9，避免卸载退出后后台子进程仍占住 /run/hy2-awgctl.lock 阻塞后续操作。
        # 父进程先打开旧文件，再派生子进程。后台才打开路径会在并发重装时拿到新文件。
        { nohup bash -c 'sleep 2; [[ ! -L "$1" && "$1" -ef /proc/self/fd/8 ]] && rm -f -- "$1"' _ "$AWG_CTL_INSTALLED" >/dev/null 2>&1 9>&- & } 8<"$AWG_CTL_INSTALLED"
        log_info "控制工具 ${AWG_CTL_INSTALLED} 将在本进程退出后自动移除"
    fi

    log_info "AmneziaWG 已彻底卸载。"
    log_warn "云安全组里为该端口放行的 UDP 规则需要你自行清理。"
}

cmd_status() {
    local installed="no" active="no" line port peers_count="" go_tag="" tools_tag=""

    is_installed && installed="yes"
    service_active && active="yes"
    line="$(version_line)"
    port="$(meta_get port)"

    if [[ ! -L "$AWG_PEERS_FILE" && -f "$AWG_PEERS_FILE" ]]; then
        peers_count="$(jq -r '[(.peers // []) | if type=="array" then .[] else empty end | select(type=="object")] | length' "$AWG_PEERS_FILE" 2>/dev/null || echo "")"
    fi
    if [[ ! -L "$AWG_VERSION_FILE" && -f "$AWG_VERSION_FILE" ]]; then
        go_tag="$(awk -F= '/^amneziawg-go=/{print $2; exit}' "$AWG_VERSION_FILE" 2>/dev/null || true)"
        tools_tag="$(awk -F= '/^amneziawg-tools=/{print $2; exit}' "$AWG_VERSION_FILE" 2>/dev/null || true)"
    fi

    if [[ "$installed" != "yes" ]]; then
        echo "AmneziaWG: 未安装"
        return 0
    fi

    echo "=============== AmneziaWG 运行状态 ==============="
    printf '协议线      : AWG %s.x\n' "$line"
    printf '服务状态    : %s\n' "$([[ "$active" == "yes" ]] && echo "运行中" || echo "未运行")"
    printf '监听端口    : UDP %s\n' "${port:-未知}"
    printf '隧道网段    : %s.0/24\n' "$AWG_SUBNET"
    printf '客户端数量  : %s\n' "${peers_count:-0}"
    printf '数据面      : %s\n' "$([[ -e /sys/module/amneziawg ]] && echo "内核模块" || echo "用户态 amneziawg-go")"
    if [[ -n "$go_tag" ]]; then
        printf '二进制版本  : amneziawg-go %s / tools %s\n' "$go_tag" "${tools_tag:-未知}"
    fi
    printf '二进制来源  : %s @ %s\n' "$AWG_REPO" "$AWG_RELEASE_TAG"

    if [[ "$active" == "yes" ]] && [[ -x "$AWG_BIN" ]]; then
        echo "--------------------------------------------------"
        "$AWG_BIN" show "$AWG_LINK" 2>/dev/null || true
    fi
    echo "=================================================="
    # 装了却没在运行时退出码非零（2026-11-13 修，同 install.sh status）：旧实现一律返回 0，
    # 拿 `bash install.sh awg-status` 做健康检查的脚本把挂掉的 AWG 当成正常。未安装照旧返回 0。
    [[ "$active" == "yes" ]] || return 3
    return 0
}

# 更新二进制（保持协议线与全部参数不变，客户端无需重新导入）
cmd_update() {
    local line=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            # 🔴 2026-10-31：`line="$2"; shift 2` 在 --line 后面缺值时，$2 未定义，
            # `set -u` 直接以「$2: unbound variable」退出 —— 报错完全不指向
            # 真正的参数问题，用户只会以为是脚本坏了。与 parse_name_endpoint
            # 同一口径，先显式检查再 shift。
            --line)
                if [[ $# -lt 2 ]]; then
                    die "--line 缺少取值（应为 2 或 3）"
                fi
                [[ -n "$2" ]] || die "--line 不能为空（应为 2 或 3）"
                line="$2"; shift 2 ;;
            *) die "update 未知参数: $1" ;;
        esac
    done
    require_root
    require_jq
    is_installed || die "AmneziaWG 尚未安装，请先执行 install"

    local arch
    case "$(uname -m)" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        armv7l|armhf)  arch="armv7" ;;
        *) die "不支持的 CPU 架构: $(uname -m)" ;;
    esac

    if [[ -z "$line" ]]; then
        line="$(version_line)"
    fi
    [[ "$line" == "2" || "$line" == "3" ]] || die "协议线只能是 2 或 3"

    local old_line
    old_line="$(version_line)"

    awg_transaction_snapshot || die "无法为 AWG 更新创建回滚快照"
    trap awg_transaction_on_exit EXIT
    # 落位新二进制与新配置前，若原服务处于运行态，先在事务快照保护下用旧二进制与旧配置干净停止服务，
    # 彻底卸除旧接口与旧防火墙规则，防止覆写后再重启导致跨线 ExecStop 解析异常或规则残留。
    if service_active; then
        log_step "先使用当前二进制与配置停止 ${AWG_SERVICE_NAME} 以干净清理旧接口与防火墙规则..."
        if ! systemctl stop "$AWG_SERVICE_NAME"; then
            die "无法在更新前干净停止 ${AWG_SERVICE_NAME}，已中止更新"
        fi
    fi
    download_binaries "$line" "$arch"
    preflight_binaries
    meta_set arch "$arch"

    if [[ "$old_line" != "$line" ]]; then
        # 跨协议线切换：协议线参数体系不同（3.x 需要头部保护密钥且 S1~S4>=12，2.x 不含头部保护密钥），客户端配置必须重新导入
        log_warn "协议线由 AWG ${old_line}.x 切换为 AWG ${line}.x"
        log_warn "协议线参数体系不同（3.x 含头部保护密钥且要求 S1~S4>=12，必要时将重新生成混淆参数）—— 所有已发放的客户端配置都会失效！"
        meta_set line "$line"
        if [[ "$line" == "3" ]]; then
            # 3.x 要求 S1~S4 全部 >= 12，任一项非法或低于 12 必须重生成全部混淆参数
            local _sk _sv _need_regen=0
            for _sk in S1 S2 S3 S4; do
                _sv="$(meta_get "$_sk")"
                if [[ ! "$_sv" =~ ^[0-9]{1,5}$ ]] || (( 10#$_sv < 12 )); then
                    log_warn "旧 ${_sk}=${_sv} 不满足 3.x 头部保护的 >=12 要求，正在重新生成全部混淆参数"
                    _need_regen=1
                    break
                fi
            done
            if [[ "$_need_regen" == "1" ]]; then
                gen_obfs_params "$line"
                meta_set Jc "$AWG_JC"; meta_set Jmin "$AWG_JMIN"; meta_set Jmax "$AWG_JMAX"
                meta_set S1 "$AWG_S1"; meta_set S2 "$AWG_S2"
                meta_set S3 "$AWG_S3"; meta_set S4 "$AWG_S4"
                meta_set H1 "$AWG_H1"; meta_set H2 "$AWG_H2"
                meta_set H3 "$AWG_H3"; meta_set H4 "$AWG_H4"
            fi
        fi
        local _cur_hp=""
        if [[ "$line" == "3" ]]; then
            _cur_hp="$(meta_get HeaderProtectionKey)"
            if [[ -n "$_cur_hp" && "$_cur_hp" =~ [[:space:][:cntrl:]] ]]; then
                meta_set HeaderProtectionKey ""
            fi
        fi
        if [[ "$line" == "3" && -z "$(meta_get HeaderProtectionKey)" ]]; then
            local _hp_key
            _hp_key="$(genkey)"
            [[ -n "$_hp_key" ]] || die "生成 3.x 头部保护密钥失败"
            [[ ! "$_hp_key" =~ [[:space:][:cntrl:]] ]] || die "生成 3.x 头部保护密钥含非法字符"
            meta_set HeaderProtectionKey "$_hp_key"
        fi
        render_server_config
        log_warn "⚠️ 请立即为所有客户端重新导出配置（旧配置已全部失效）:"
        log_warn "  hy2-awgctl peer-list"
        log_warn "  hy2-awgctl client-conf <名称> --endpoint <域名或公网IP>"
    else
        log_info "协议线未变 (AWG ${line}.x)，混淆参数与客户端均不受影响。"
        # 即便如此也要重新渲染服务端配置 —— 否则【引擎侧的配置修复】永远下发不到
        # 老安装上（这里踩过：PostUp 漏了 FORWARD 回程放行，导致"连上没网"，
        # 而 update 因为"协议线未变"直接跳过了配置重建，修复根本传不下去）。
        # 混淆参数来自 meta、此处未改动，所以已发放的客户端配置依然有效。
        render_server_config
    fi

    if ! awg_restart_service; then
        log_err "更新后服务重启失败，最近日志："
        journalctl -u "$AWG_SERVICE_NAME" -n 25 --no-pager >&2 || true
        exit 1
    fi
    sleep 2
    if service_active; then
        awg_transaction_finish
        trap awg_transaction_on_exit EXIT
        log_info "更新完成，服务运行正常。"
    else
        log_err "更新后服务启动失败："
        journalctl -u "$AWG_SERVICE_NAME" -n 25 --no-pager >&2 || true
        exit 1
    fi
}

# 依 meta 重新渲染服务端配置并热重载（不中断现有连接）
cmd_resync() {
    [[ $# -eq 0 ]] || die "resync 不接受多余参数: $1"
    require_root
    require_jq
    is_installed || die "AmneziaWG 尚未安装。"
    # 与 update 同一套快照回滚（2026-11-03 修）：meta 被改坏时新配置起不来，
    # 旧实现已经覆盖了 awg0.conf，所有客户端掉线直到有人手修 meta。
    awg_transaction_snapshot || die "无法为 AWG 重新同步创建回滚快照"
    trap awg_transaction_on_exit EXIT
    render_server_config
    awg_restart_service || die "重载后服务异常，已恢复原配置"
    sleep 2
    service_active || die "重载后服务异常，已恢复原配置"
    awg_transaction_finish
    trap awg_transaction_on_exit EXIT
    log_info "配置已重新同步，服务正常。"
}

# ==============================================================================
# 输出辅助
# ==============================================================================

cmd_qr() {
    local name="${1:-}" endpoint="${2:-}"
    is_installed || die "AmneziaWG 尚未安装。"
    [[ -n "$name" ]] || die "用法: hy2-awgctl qr <名称> [--endpoint HOST]"
    ( export LC_ALL=C; [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]] ) || die "客户端名称不合法（仅允许字母/数字/点/下划线/短横，1-32 字符）: ${name}"
    if ! command -v qrencode >/dev/null 2>&1; then
        die "缺少 qrencode，请先安装：apt-get install -y qrencode"
    fi
    # 与 client-conf 同一套检查（2026-11-04 修）：旧实现不查客户端是否存在、只验显式传入
    # 的 --endpoint，存下的坏地址照样编进二维码，扫了永远握不上手。
    require_jq
    [[ -L "$AWG_PEERS_FILE" ]] && die "客户端列表不允许为符号链接：${AWG_PEERS_FILE}"
    peer_exists "$name" || die "客户端不存在: ${name}"
    if [[ -z "$endpoint" ]]; then
        endpoint="$(jq -r --arg n "$name" \
            'first((.peers // []) | if type=="array" then .[] else empty end | select(type=="object" and .name==$n) | (.endpoint | if type=="string" and length>0 then . else empty end)) // empty' "$AWG_PEERS_FILE" 2>/dev/null)" \
            || die "客户端列表无法解析：${AWG_PEERS_FILE}"
    fi
    [[ -n "$endpoint" ]] || endpoint="$(meta_get endpoint)"
    [[ -n "$endpoint" ]] || die "未指定连接地址，请加 --endpoint <域名或公网IP>"
    validate_endpoint "$endpoint" || die "连接地址非法"
    local conf
    conf="$(render_client_config "$name" "$endpoint")" || exit 1
    printf '%s\n' "$conf" | qrencode -t ANSIUTF8
}

# 解析 "名称 [--endpoint HOST]" 形式的参数。
# 之所以抽出来：直接在 case 里写 `shift 2` 时，--endpoint 后面缺值会因参数
# 越界在 set -u 下直接报错退出，报错信息也看不出真正原因。
PARSED_NAME=""
PARSED_ENDPOINT=""
parse_name_endpoint() {
    PARSED_NAME=""
    PARSED_ENDPOINT=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --endpoint)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
                    die "--endpoint 缺少取值（应形如 --endpoint vpn.example.com）"
                fi
                PARSED_ENDPOINT="$2"
                shift 2
                ;;
            -*)
                die "未知参数: $1"
                ;;
            *)
                if [[ -n "$PARSED_NAME" ]]; then
                    die "只能指定一个客户端名称，多余参数: $1"
                fi
                PARSED_NAME="$1"
                shift
                ;;
        esac
    done
}

show_help() {
    cat <<'EOF'
hy2-awgctl —— AmneziaWG (AWG) 服务端控制工具

用法:
  hy2-awgctl <命令> [参数]

安装与维护:
  install    [--line 2|3] [--port N] [--endpoint HOST] [--client NAME]
             安装或重装。--endpoint 是客户端连接地址（域名或公网 IP）。
             安装包必须通过 Release 的 SHA256SUMS 校验；取不到校验清单即失败。
  update     [--line 2|3]
             更新二进制。切换协议线会重新生成混淆参数，客户端必须重新导入。
  uninstall  [--keep-binaries]
             彻底卸载，同时清理接口与 NAT 规则。
  status     查看运行状态。
  resync     依 meta 重新渲染服务端配置并重启服务。

客户端管理:
  peer-add   <名称> [--endpoint HOST]    新建客户端并打印其 .conf
  peer-del   <名称>                      删除客户端（立即断开该客户端）
  peer-list  [--json]                    列出客户端
  client-conf <名称> [--endpoint HOST]   输出客户端 .conf 文本
  qr         <名称> [--endpoint HOST]    直接在终端显示二维码

环境变量:
  AWG_REPO          二进制来源仓库，默认 yys9253462-gif/hysteria2-installer
  AWG_RELEASE_TAG   二进制所在 Release 标签，默认 awg-binaries

退出码:
  0 成功   1 失败（含参数错误、服务启动失败）
  status 已安装但服务没在运行时返回 3（未安装返回 0），可直接用于监控
EOF
}

# ==============================================================================
# 入口
# ==============================================================================
# 会改 peers / 配置 / 二进制的命令互斥执行。门户是多线程的，命令行也可能同时在用：
# 两个 peer-add 并发时都读到同一份 peers.json，会分到同一个隧道 IP 或互相覆盖丢客户端。
acquire_lock() {
    builtin command -v flock >/dev/null 2>&1 || die "缺少 flock，无法安全串行化 AWG 修改；请安装 util-linux 后重试"
    local lock_file="${AWG_LOCK_FILE:-/run/hy2-awgctl.lock}"
    [[ ! -L "$lock_file" ]] || die "AWG 操作锁 ${lock_file} 为符号链接，拒绝执行"
    # 2>/dev/null 必须只作用于打开锁文件这一步（2026-11-03 修）：只有重定向的
    # `exec 9>f 2>/dev/null` 会把 fd 2 也永久改掉，之后所有 log_err / die 与
    # journalctl 诊断都被吞掉，门户只看到「退出码 1」。使用追加模式打开避免截断。
    { umask 077; exec 9>>"$lock_file"; } 2>/dev/null || die "无法打开 AWG 操作锁 ${lock_file}，拒绝并发修改"
    flock -w 300 9 || die "另一个 hy2-awgctl 操作仍在进行，请稍后重试"
}

main() {
    local cmd="${1:-}"
    [[ $# -gt 0 ]] && shift || true

    # 统一在申请文件锁与检查宿主依赖之前完成参数合法性预检。
    case "$cmd" in
        install)
            local pending="" option
            for option in "$@"; do
                if [[ -n "$pending" ]]; then
                    if [[ ( "$pending" == "--line" || "$pending" == "--port" ) && -z "$option" ]]; then
                        die "${pending} 不能为空"
                    fi
                    pending=""
                    continue
                fi
                case "$option" in
                    --line|--port|--endpoint|--client|--server-name) pending="$option" ;;
                    *) die "install 未知参数: $option" ;;
                esac
            done
            [[ -z "$pending" ]] || die "${pending} 缺少取值"
            ;;
        update)
            local expect_value=0 arg
            for arg in "$@"; do
                if [[ "$expect_value" == 1 ]]; then
                    [[ -n "$arg" ]] || die "--line 不能为空（应为 2 或 3）"
                    expect_value=0; continue
                fi
                case "$arg" in
                    --line) expect_value=1 ;;
                    *) die "update 未知参数: $arg" ;;
                esac
            done
            [[ "$expect_value" == 0 ]] || die "--line 缺少取值（应为 2 或 3）"
            ;;
        uninstall)
            local arg
            for arg in "$@"; do
                case "$arg" in
                    --keep-binaries) ;;
                    *) die "uninstall 未知参数: $arg" ;;
                esac
            done
            ;;
        resync)
            [[ $# -eq 0 ]] || die "resync 不接受多余参数: $1"
            ;;
        peer-add)
            parse_name_endpoint "$@"
            ;;
        peer-del)
            [[ $# -eq 1 ]] || die "用法: hy2-awgctl peer-del <名称>"
            [[ -n "${1:-}" ]] || die "用法: hy2-awgctl peer-del <名称>"
            ;;
        peer-list)
            if [[ $# -gt 1 ]] || [[ $# -eq 1 && "$1" != "--json" ]]; then
                die "用法: hy2-awgctl peer-list [--json]"
            fi
            ;;
    esac

    case "$cmd" in
        install|update|uninstall|resync|peer-add|peer-del) acquire_lock ;;
    esac

    case "$cmd" in
        install)     cmd_install "$@" ;;
        update)      cmd_update "$@" ;;
        uninstall)   cmd_uninstall "$@" ;;
        status)      cmd_status "$@" ;;
        resync)      cmd_resync "$@" ;;
        peer-add)    parse_name_endpoint "$@"; cmd_peer_add "$PARSED_NAME" "$PARSED_ENDPOINT" ;;
        peer-del)    cmd_peer_del "${1:-}" ;;
        peer-list)   cmd_peer_list "${1:-}" ;;
        client-conf) parse_name_endpoint "$@"; cmd_client_conf "$PARSED_NAME" "$PARSED_ENDPOINT" ;;
        qr)          parse_name_endpoint "$@"; cmd_qr "$PARSED_NAME" "$PARSED_ENDPOINT" ;;
        version|--version|-V) echo "hy2-awgctl ${VERSION}" ;;
        help|--help|-h|"")    show_help ;;
        *)           log_err "未知命令: ${cmd}"; echo ""; show_help; exit 1 ;;
    esac
}

main "$@"
