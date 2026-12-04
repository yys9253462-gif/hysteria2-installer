#!/bin/sh
# ===========================================================================
# reinstall-debian13.sh —— Alpine 环境下重装 Debian 13（含 GRUB 修复）
# ===========================================================================
#
# 适用场景
#   系统无法启动 / GRUB 损坏 / Debian 无法进入，需要从 Alpine 救援环境
#   里把机器重装成 Debian 13。
#
# 工作原理
#   本脚本**借道** InstallNET（leitbogioro/Tools）完成实际重装。InstallNET
#   在重装领域久经考验，兼容各种云厂商的救援环境。本脚本负责的是它前面和
#   后面那一圈「保障工作」：
#     · 联网与 DNS 就绪（Alpine 救援模式默认没网、没 DNS）
#     · 网络配置提取与校验（★ 防止重装后失联 —— 这是重装最常见的事故）
#     · 目标磁盘体检（容量够不够、是不是救援盘本身、有没有残留签名）
#     · 把网络参数以**静态 IP**形式传给 InstallNET
#     · 全程日志落盘，出问题可复查
#
# ---------------------------------------------------------------------------
# 用法（Alpine 里，root 身份）
# ---------------------------------------------------------------------------
#
#   # 最简单：一条命令，交互式回答两个问题（SSH 端口 / root 密码）
#   wget -qO- https://raw.githubusercontent.com/yys9253462-gif/hysteria2-installer/main/reinstall-debian13.sh | sh
#
#   # 或者先下载再跑（推荐，能看内容、能存起来复用）
#   wget -O rd13.sh https://raw.githubusercontent.com/yys9253462-gif/hysteria2-installer/main/reinstall-debian13.sh
#   sh rd13.sh
#
#   # 全自动（无人值守）
#   PASSWORD='YourPass123' PORT=22 sh rd13.sh --yes
#
#   # 只做术前体检，不真的重装（★ 强烈建议第一次先跑这个）
#   sh rd13.sh --check
#
#   # 指定磁盘 / 镜像 / 目标版本
#   sh rd13.sh --disk /dev/vda --mirror http://deb.debian.org/debian/ --release 13
#
#   # 强制在救援盘上重装（★ 极不推荐，会破坏救援环境，可能失联）
#   sh rd13.sh --disk /dev/vda --force-rescue-disk
#
# ---------------------------------------------------------------------------
# 可用环境变量（也可用同名命令行参数覆盖）
# ---------------------------------------------------------------------------
#   PORT        新系统 SSH 端口，默认 22
#   PASSWORD    新系统 root 密码，默认随机生成一个（★ 务必记下）
#               只能用字母、数字和 ._@%+=:,~^-，且不能以 - 开头
#   DISK        目标磁盘，默认自动探测
#   MIRROR      镜像站，默认 http://deb.debian.org/debian/
#   RELEASE     Debian 版本号，默认 13
#   SWAP_MB     swap 大小 MB，默认 512
#   NET_MODE    static（默认，推荐）或 dhcp
#   LOG         日志文件，默认 /root/reinstall-debian13.log
#   FORCE_RESCUE_DISK=1  允许在救援系统自己的盘上重装（★ 极危险）
#
# ---------------------------------------------------------------------------
# 警告
# ---------------------------------------------------------------------------
#   ★★★ 本脚本会【彻底清空目标磁盘】，不可恢复。★★★
#   执行前请确认机器上没有需要保留的数据。
#   第一次使用请务必先跑 --check。
# ===========================================================================

set -u

# ── 常量 ─────────────────────────────────────────────────────────────────
INSTALLNET_URL="https://raw.githubusercontent.com/leitbogioro/Tools/master/Linux_reinstall/InstallNET.sh"
# raw.githubusercontent.com 不通或被限速时退回 jsDelivr：同一份文件，同样校验 HTTPS 证书。
# 旧值与主源是同一个 raw 地址且从未被使用，主源一断就只能失败（2026-11-12 修）。
INSTALLNET_MIRROR="https://cdn.jsdelivr.net/gh/leitbogioro/Tools@master/Linux_reinstall/InstallNET.sh"
WORKDIR="$(pwd)"

# ── 默认值 ───────────────────────────────────────────────────────────────
PORT="${PORT:-22}"
PASSWORD="${PASSWORD:-}"
DISK="${DISK:-}"
MIRROR="${MIRROR:-http://deb.debian.org/debian/}"
RELEASE="${RELEASE:-13}"
SWAP_MB="${SWAP_MB:-512}"
NET_MODE="${NET_MODE:-static}"
_LOG_EXPLICIT=0
[ -n "${LOG:-}" ] && _LOG_EXPLICIT=1
LOG="${LOG:-/root/reinstall-debian13.log}"

ASSUME_YES=0
CHECK_ONLY="${CHECK_ONLY:-0}"
[ "$CHECK_ONLY" = "1" ] || CHECK_ONLY=0
DRY_RUN="${DRY_RUN:-0}"
[ "$DRY_RUN" = "1" ] || DRY_RUN=0
FORCE_RESCUE="${FORCE_RESCUE_DISK:-0}"
[ "$FORCE_RESCUE" = "1" ] || FORCE_RESCUE=0

# ── 输出 ─────────────────────────────────────────────────────────────────
# 颜色：只有在真终端上才开，管道/重定向时自动关掉，避免日志里一堆乱码
if [ -t 1 ]; then
    c_r=$(printf '\033[31m'); c_g=$(printf '\033[32m')
    c_y=$(printf '\033[33m'); c_c=$(printf '\033[36m'); c_0=$(printf '\033[0m')
else
    c_r=""; c_g=""; c_y=""; c_c=""; c_0=""
fi

info() { printf '%s[*]%s %s\n' "$c_c" "$c_0" "$*"; log_line "[*] $*"; }
ok()   { printf '%s[OK]%s %s\n' "$c_g" "$c_0" "$*"; log_line "[OK] $*"; }
warn() { printf '%s[!]%s %s\n' "$c_y" "$c_0" "$*"; log_line "[!] $*"; }
err()  { printf '%s[X]%s %s\n' "$c_r" "$c_0" "$*" >&2; log_line "[X] $*"; }
die()  {
    err "$*"
    [ -n "$LOG" ] && printf '\n%s详情日志：%s%s\n' "$c_y" "$LOG" "$c_0" >&2
    exit 1
}

log_line() {
    [ -n "$LOG" ] || return 0
    [ ! -L "$LOG" ] || return 0
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG" 2>/dev/null || true
}

# 日志文件可能初始化失败（比如 /root 不存在、或目录只读）。
# ★ 踩坑：曾经直接 `: > "$LOG"` 且不接错误处理，一旦失败就整个脚本崩在
#   这里，且错误信息一行 `No such file or directory` 让人摸不着头脑。
#   现在：显式判断目录 → 建目录 → 拒绝符号链接 → 试写 → 不行就把 LOG 置空（降级为不打日志，
#   而不是让脚本挂掉）。
init_log() {
    [ -n "$LOG" ] || return 0
    if [ -L "$LOG" ]; then
        LOG=""
        return 0
    fi
    _logdir="$(dirname "$LOG")"
    if [ ! -d "$_logdir" ]; then
        mkdir -p "$_logdir" 2>/dev/null || { LOG=""; return 0; }
    fi
    if [ -L "$LOG" ] || ! ( umask 077; : > "$LOG" ) 2>/dev/null; then
        LOG=""
        return 0
    fi
    chmod 600 "$LOG" 2>/dev/null || true
    return 0
}

# 交互读取：优先 /dev/tty
#
# ★ 为什么不用 bash 的 `< <(...)` 进程替换：
#   Alpine 默认是 ash，**不支持 bash 的进程替换**。而且本脚本要被管道喂给
#   sh 执行（`wget -qO- url | sh`），此时 stdin 是管道、不是终端 ——
#   所有交互都必须显式从 /dev/tty 读，否则会读到脚本内容自己。
ask() {
    _prompt="$1"; _default="$2"; _val=""
    if [ -r /dev/tty ]; then
        printf '%s' "$_prompt" >/dev/tty
        IFS= read -r _val </dev/tty || _val=""
    fi
    [ -n "$_val" ] || _val="$_default"
    printf '%s' "$_val"
}

# root 密码只收安全字符（2026-11-12 修）：InstallNET 生成哈希时写的是
# `openssl passwd -6 ''$tmpWORD''`，密码其实没加引号 —— 空格被拆成多个参数，
# * ? [ 按当前目录的文件名展开，- 开头被当成选项。磁盘清空后新系统的 root
# 密码就不是输入的那个，SSH 登不上。
PASSWORD_RULE="root 密码只能用字母、数字和 ._@%+=:,~^-，且不能以 - 开头"
password_ok() {
    case "$1" in
        ''|-*|*[!A-Za-z0-9._@%+=:,~^-]*) return 1 ;;
    esac
    return 0
}

# 目标必须是整块磁盘而不是分区（2026-11-12 修）：/dev/vda1 也是块设备，旧实现照收，
# 擦的是这个分区、容量按 0 算，救援盘判断与后续步骤全部跑偏。/sys/block 下只有整块磁盘；
# 先解开符号链接（/dev/disk/by-id/... 指向的是整块磁盘时也要认）。用法：is_whole_disk <设备>
is_whole_disk() {
    [ -n "${1:-}" ] || return 1
    _wd_resolved="$(readlink -f -- "$1" 2>/dev/null || printf '%s' "$1")"
    _wd_name="$(basename -- "$_wd_resolved" 2>/dev/null || printf '')"
    case "$_wd_name" in
        ''|.|..|*/*) return 1 ;;
    esac
    [ -d "${SYS_BLOCK:-/sys/block}/${_wd_name}" ]
}

# 从挂载表精确找出目标整盘或其分区，避免 /dev/nvme0n1 误命中 /dev/nvme0n10p1 或 /dev/sda 误命中 /dev/sdaa1
disk_mounts() {
    _dm_d="$1"
    _dm_file="${2:-/proc/mounts}"
    [ -n "$_dm_d" ] && [ -r "$_dm_file" ] || return 0
    awk -v d="$_dm_d" '
        BEGIN {
            dlen = length(d)
            need_p = (d ~ /[0-9]$/) ? 1 : 0
        }
        $1 == d { print $2; next }
        length($1) > dlen && substr($1, 1, dlen) == d {
            rest = substr($1, dlen + 1)
            if ((need_p && rest ~ /^p[0-9]+$/) || (!need_p && rest ~ /^[0-9]+$/)) {
                print $2
            }
        }
    ' "$_dm_file" 2>/dev/null
}

# 精确列出目标整盘及其分区设备，不用 "${d}"* 模糊前缀，防止多盘环境下误判签名或误卸载其它磁盘
disk_devices() {
    _dd_d="$1"
    [ -e "$_dd_d" ] && printf '%s\n' "$_dd_d"
    case "$_dd_d" in
        *[0-9])
            for _dd_p in "${_dd_d}p"[0-9]*; do
                case "$_dd_p" in
                    "${_dd_d}p"[0-9]*)
                        _dd_num="${_dd_p#"${_dd_d}p"}"
                        case "$_dd_num" in ''|*[!0-9]*) continue ;; esac
                        [ -e "$_dd_p" ] && printf '%s\n' "$_dd_p"
                        ;;
                esac
            done
            ;;
        *)
            for _dd_p in "${_dd_d}"[0-9]*; do
                case "$_dd_p" in
                    "${_dd_d}"[0-9]*)
                        _dd_num="${_dd_p#"${_dd_d}"}"
                        case "$_dd_num" in ''|*[!0-9]*) continue ;; esac
                        [ -e "$_dd_p" ] && printf '%s\n' "$_dd_p"
                        ;;
                esac
            done
            ;;
    esac
}

# 校验网卡名、IPv4 地址与掩码长度，避免把畸形网络参数传给 InstallNET 导致重装后失联
valid_iface() {
    case "${1:-}" in
        ''|.|..|-*|*[!A-Za-z0-9._:@-]*) return 1 ;;
    esac
    [ "${#1}" -le 15 ]
}

valid_ipv4() {
    _vi_ip="${1:-}"
    case "$_vi_ip" in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
    esac
    _vi_old_ifs="$IFS"
    IFS='.'
    # shellcheck disable=SC2086
    set -- $_vi_ip
    IFS="$_vi_old_ifs"
    [ $# -eq 4 ] || return 1
    for _vi_o in "$1" "$2" "$3" "$4"; do
        case "$_vi_o" in
            ''|0?*|*[!0-9]*) return 1 ;;
        esac
        [ "${#_vi_o}" -le 3 ] && [ "$_vi_o" -le 255 ] || return 1
    done
    return 0
}

valid_cidr() {
    case "${1:-}" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le 2 ] && [ "$1" -ge 1 ] && [ "$1" -le 32 ]
}

# 打印开头整段注释：写死行号会把后面的常量与默认值代码一起打出来（2026-11-12 修）。
print_help() {
    for _f in "$0" rd13.sh; do
        [ -f "$_f" ] && awk 'NR == 1 { next } /^#/ { print; next } { exit }' "$_f" && return 0
    done
    return 1
}

# ── 参数解析 ─────────────────────────────────────────────────────────────
while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y)         ASSUME_YES=1; shift ;;
        --check|--dry-run) CHECK_ONLY=1; DRY_RUN=1; shift ;;
        --port)           [ $# -ge 2 ] || die "--port 缺少取值"; PORT="$2"; shift 2 ;;
        --pwd|--password) [ $# -ge 2 ] || die "$1 缺少取值"; PASSWORD="$2"; shift 2 ;;
        --disk)           [ $# -ge 2 ] || die "--disk 缺少取值"; DISK="$2"; shift 2 ;;
        --mirror)         [ $# -ge 2 ] || die "--mirror 缺少取值"; MIRROR="$2"; shift 2 ;;
        --release)        [ $# -ge 2 ] || die "--release 缺少取值"; RELEASE="$2"; shift 2 ;;
        --swap)           [ $# -ge 2 ] || die "--swap 缺少取值"; SWAP_MB="$2"; shift 2 ;;
        --net)            [ $# -ge 2 ] || die "--net 缺少取值"; NET_MODE="$2"; shift 2 ;;
        --force-rescue-disk) FORCE_RESCUE=1; shift ;;
        -h|--help)        print_help; exit 0 ;;
        *) die "未知参数：$1（用 --help 看用法）" ;;
    esac
done

# ── 参数合法性校验（★ 放在最前面：参数错就立刻报，不用等跑一半）──────
case "$NET_MODE" in
    static|dhcp) ;;
    *) die "NET_MODE 只能是 static 或 dhcp，当前是：$NET_MODE" ;;
esac

case "$PORT" in
    ''|0*|*[!0-9]*) die "SSH 端口必须是无前导零的正整数，当前是：$PORT" ;;
esac
[ "${#PORT}" -le 5 ] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "SSH 端口超出范围（1-65535）：$PORT"

case "$SWAP_MB" in
    ''|0?*|*[!0-9]*) die "swap 大小必须是无前导零的非负整数（MB），当前是：$SWAP_MB" ;;
esac
[ "${#SWAP_MB}" -le 6 ] || die "swap 大小数值过大（上限 999999 MB），当前是：$SWAP_MB"

case "$RELEASE" in
    ''|0*|*[!0-9]*) die "Debian 版本号必须是正整数（如 12 / 13），当前是：$RELEASE" ;;
esac
[ "${#RELEASE}" -le 2 ] || die "Debian 版本号超出合理位数（当前是：$RELEASE）"

[ -n "$MIRROR" ] || die "镜像地址不能为空"
case "$MIRROR" in
    http://*|https://*) ;;
    *) die "镜像地址必须以 http:// 或 https:// 开头：$MIRROR" ;;
esac
case "$MIRROR" in
    *[!A-Za-z0-9._~:/%+-]*) die "镜像地址含非法字符：$MIRROR" ;;
esac

if [ -n "$PASSWORD" ] && ! password_ok "$PASSWORD"; then
    die "${PASSWORD_RULE}：InstallNET 不加引号地使用密码，特殊字符会让装好的系统用这个密码登不上"
fi

# 只读体检模式下不截断覆写生产默认重装日志（未显式指定或指向默认路径时禁用写盘）
if [ "$CHECK_ONLY" = "1" ] || [ "$DRY_RUN" = "1" ]; then
    if [ "$_LOG_EXPLICIT" != "1" ] || [ "$LOG" = "/root/reinstall-debian13.log" ]; then
        LOG=""
    fi
fi

# 初始化日志（失败会降级为不打日志，不会让脚本挂掉）
init_log
log_line "=== reinstall-debian13 开始 ==="
log_line "参数：PORT=$PORT DISK=$DISK MIRROR=$MIRROR RELEASE=$RELEASE SWAP_MB=$SWAP_MB NET_MODE=$NET_MODE CHECK_ONLY=$CHECK_ONLY"

printf '\n%s========================================%s\n' "$c_c" "$c_0"
printf '%s  Alpine → Debian %s 重装脚本%s\n' "$c_c" "$RELEASE" "$c_0"
printf '%s========================================%s\n\n' "$c_c" "$c_0"

# ── 第 1 步：环境检查 ────────────────────────────────────────────────────
info "第 1/6 步：检查运行环境"

[ "$(id -u)" = "0" ] || die "必须以 root 身份运行（当前 uid=$(id -u)）"

if [ -f /etc/alpine-release ]; then
    ok "当前系统：Alpine $(cat /etc/alpine-release)"
else
    warn "当前系统不是 Alpine（/etc/alpine-release 不存在）"
    warn "本脚本为 Alpine 救援环境设计，其他系统上行为可能不同"
    if [ "$ASSUME_YES" != "1" ] && [ "$CHECK_ONLY" != "1" ] && [ "$DRY_RUN" != "1" ]; then
        _c="$(ask '仍要继续？（输入 yes 回车）：' 'no')"
        [ "$_c" = "yes" ] || die "已取消"
    fi
fi

# 内核架构（下面要确认 amd64）
ARCH="$(uname -m)"
ok "架构：$ARCH"
[ "$ARCH" = "x86_64" ] || warn "本脚本按 x86_64 验证过，当前是 $ARCH，请留意兼容性"

# ── 第 2 步：联网 + DNS ──────────────────────────────────────────────────
info "第 2/6 步：检查网络与 DNS"

# Alpine 救援模式网卡默认 DOWN，必须先启起来再 DHCP。
# ★ 实测踩坑：直接 udhcpc 会报 `udhcpc: sendto: Network is down`。
if [ -z "$(ip route show default 2>/dev/null)" ]; then
    if [ "$CHECK_ONLY" = "1" ] || [ "$DRY_RUN" = "1" ]; then
        warn "没有默认路由（只读体检模式，不自动安装联网工具、不启用网卡或获取动态地址）"
    else
        warn "没有默认路由，尝试启用网卡并获取地址"

        # 确保必要工具在（救援模式可能只有 busybox）
        if ! command -v udhcpc >/dev/null 2>&1; then
            apk update >/dev/null 2>&1 || true
            apk add --no-cache busybox iproute2 >/dev/null 2>&1 || true
        fi

        for _ifc in /sys/class/net/*; do
            _ifc=${_ifc##*/}
            { [ "$_ifc" = "lo" ] || [ "$_ifc" = "*" ]; } && continue
            info "启用 $_ifc 并尝试 DHCP"
            ip link set "$_ifc" up 2>/dev/null || true
            udhcpc -i "$_ifc" -q -n -t 10 >/dev/null 2>&1 || true
            [ -n "$(ip route show default 2>/dev/null)" ] && break
        done
    fi
fi

if [ -z "$(ip route show default 2>/dev/null)" ]; then
    die "仍然没有默认路由，无法联网。请先在 VNC 里手动联网：
       ip link                       # 看网卡名和状态
       ip link set <网卡> up         # 若是 DOWN 先启用
       udhcpc -i <网卡> -q -n        # 再获取地址
       然后重新运行本脚本"
fi
ok "默认路由已就绪"

# DNS：必须先能解析，否则下载全失败。
# ★ 实测踩坑：VNC 粘贴长命令容易被截断，会把 nameserver 写进错的文件名。
#   所以这里一行一个 echo，短命令，不会截断。
if ! nslookup github.com >/dev/null 2>&1 && ! getent hosts github.com >/dev/null 2>&1; then
    if [ "$CHECK_ONLY" = "1" ] || [ "$DRY_RUN" = "1" ]; then
        warn "域名解析探测失败（只读体检模式，不修改 /etc/resolv.conf）"
    else
        warn "DNS 解析失败，写入公共 DNS"
        [ ! -L /etc/resolv.conf ] || rm -f /etc/resolv.conf
        echo "nameserver 223.5.5.5"   > /etc/resolv.conf
        echo "nameserver 100.100.2.136" >> /etc/resolv.conf
        echo "nameserver 8.8.8.8"    >> /etc/resolv.conf
        sleep 1
    fi
fi

if nslookup github.com >/dev/null 2>&1 || getent hosts github.com >/dev/null 2>&1; then
    ok "DNS 解析正常"
else
    warn "DNS 仍解析不了，但继续尝试（有些环境 nslookup/getent 不可用）"
fi

# 连通性：能下到 InstallNET 才算真的通（主源不通时再试镜像）
installnet_reachable() {
    for _u in "$INSTALLNET_URL" "$INSTALLNET_MIRROR"; do
        if wget -q --spider --timeout=15 "$_u" 2>/dev/null || \
           curl -fsI --max-time 15 "$_u" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}
info "测试到 GitHub 的连通性"
if installnet_reachable; then
    ok "可以访问安装脚本源"
else
    warn "GitHub 与 jsDelivr 镜像都访问失败。若在国内网络，可能需要代理"
fi

# ── 第 3 步：提取网络配置（★ 防失联关键）─────────────────────────────────
info "第 3/6 步：提取网络配置（用于重装后恢复，防止失联）"

MAIN_IFACE="$(ip route show default 2>/dev/null | awk '/^default/{v=""; d=""; for(i=1;i<NF;i++){if($i=="via") v=$(i+1); if($i=="dev") d=$(i+1)} if(v!="" && d!="" && best==""){best=d} else if(d!="" && fb==""){fb=d}} END{print(best!=""?best:fb)}' | tr -d '[:space:]')"
MAIN_GATE="$(ip route show default 2>/dev/null | awk -v iface="$MAIN_IFACE" '/^default/{v=""; d=""; for(i=1;i<NF;i++){if($i=="via") v=$(i+1); if($i=="dev") d=$(i+1)} if(v!="" && (iface=="" || d==iface)){print v; exit}}' | tr -d '[:space:]')"
MAIN_IP=""
CIDR_NUM=""
if [ -n "$MAIN_IFACE" ]; then
    MAIN_IP="$(ip -4 addr show dev "$MAIN_IFACE" scope global 2>/dev/null | awk '/inet / && !/scope (host|link)/{a=$2; sub(/\/.*/, "", a); print a; exit}' | tr -d '[:space:]')"
    CIDR_NUM="$(ip -4 addr show dev "$MAIN_IFACE" scope global 2>/dev/null | awk '/inet / && !/scope (host|link)/{if(index($2,"/")>0){m=$2; sub(/^.*\//, "", m); print m} else if($3=="peer" && index($4,"/")>0){m=$4; sub(/^.*\//, "", m); print m} else {print "32"}; exit}' | tr -d '[:space:]')"
fi

if [ "$NET_MODE" = "dhcp" ]; then
    if [ -n "$MAIN_IFACE" ] && valid_iface "$MAIN_IFACE"; then
        ok "当前参考网卡：$MAIN_IFACE（已选择 DHCP 模式，跳过静态地址/网关强制校验）"
    else
        warn "未提取到默认静态路由参数；已选择 DHCP 模式，重装后将由新系统自动获取地址。"
    fi
else
    if [ -z "$MAIN_IFACE" ] || [ -z "$MAIN_IP" ] || [ -z "$MAIN_GATE" ] || [ -z "$CIDR_NUM" ]; then
        die "网络配置提取失败：
       网卡=[$MAIN_IFACE] IP=[$MAIN_IP] 网关=[$MAIN_GATE] 掩码=[$CIDR_NUM]
       请确认已联网后再运行本脚本"
    fi
    valid_iface "$MAIN_IFACE" || die "提取到的网卡名格式异常：$MAIN_IFACE"
    valid_ipv4 "$MAIN_IP" || die "提取到的 IPv4 地址格式异常：$MAIN_IP"
    valid_ipv4 "$MAIN_GATE" || die "提取到的默认网关格式异常：$MAIN_GATE"
    valid_cidr "$CIDR_NUM" || die "提取到的子网掩码长度异常：$CIDR_NUM"

    printf '\n'
    printf '   %s网卡%s    %s\n' "$c_c" "$c_0" "$MAIN_IFACE"
    printf '   %s地址%s    %s/%s\n' "$c_c" "$c_0" "$MAIN_IP" "$CIDR_NUM"
    printf '   %s网关%s    %s\n' "$c_c" "$c_0" "$MAIN_GATE"
    printf '\n'
    warn "以上三个值会写进新系统的静态网络配置。请记下来，重装后 SSH 用得上。"
fi

# ── 第 4 步：磁盘体检 ────────────────────────────────────────────────────
info "第 4/6 步：检查目标磁盘"

# 自动探测：优先 vda/sda 这类常规系统盘
if [ -z "$DISK" ]; then
    for _cand in /dev/vda /dev/sda /dev/xvda /dev/hda /dev/nvme0n1; do
        [ -b "$_cand" ] && { DISK="$_cand"; break; }
    done
fi
[ -n "$DISK" ] && [ -b "$DISK" ] || die "找不到可用磁盘，请用 --disk /dev/xxx 指定"
is_whole_disk "$DISK" || die "$DISK 不是整块磁盘（像是分区），请指定整块磁盘，例如 /dev/vda"
# 之后一律用真实设备名（2026-11-13 修）：/dev/disk/by-id/... 这类链接去对 /proc/mounts 永远对不上，
# 「正被挂载」这条救援盘特征会漏掉；传给 InstallNET 的也必须是 /dev/vdX 这种写法。
DISK="$(readlink -f -- "$DISK" 2>/dev/null || printf '%s' "$DISK")"

_raw_sectors="$(cat "/sys/block/$(basename -- "$(readlink -f -- "$DISK" 2>/dev/null || printf '%s' "$DISK")")/size" 2>/dev/null | tr -d '[:space:]')"
case "$_raw_sectors" in
    ''|*[!0-9]*) _raw_sectors=0 ;;
esac
_raw_sectors="${_raw_sectors#"${_raw_sectors%%[!0]*}"}"
[ -n "$_raw_sectors" ] && [ "${#_raw_sectors}" -le 18 ] || _raw_sectors=0
DISK_SIZE_MB=$((_raw_sectors / 2048))
ok "目标磁盘：$DISK（约 ${DISK_SIZE_MB} MB）"

# ── 救援盘识别：三条特征同时命中时【硬拦截】───────────────────────────
# ★ 踩坑实录（2026-10-11 用户真机，血的教训）：
#   某阿里云实例的救援系统自己占着唯一一块 1GB 盘（Alpine 虚拟 ISO 启动，
#   盘上残留 iso9660 签名，被自动挂到 /media/vda）。旧版脚本只给了个警告 +
#   一个「输入 yes 就放行」的确认，用户输入 yes 后：
#     1. 擦掉了 ISO 签名 → 再挂载时显示成 alpine-virt（盘已经废了一半）
#     2. mkfs 报 "apparently in use" 卡死 → 装不下去
#     3. 更危险的是：这块盘是救援系统自己的根，擦它就是自断退路
#   结论：「救援盘」这条路必须【焊死】——警告可以跳过，这个不行。
_iso_signature=0
_disk_devname="$(basename "$DISK")"
if [ -r "/sys/block/${_disk_devname}/device/type" ]; then :; fi
# 特征 A：容量过小（< 4GB，装不下 Debian 且必是救援盘）
_size_suspicious=0
if [ "$DISK_SIZE_MB" -gt 0 ] && [ "$DISK_SIZE_MB" -lt 4000 ]; then
    _size_suspicious=1
fi

# 特征 B：正被挂载（尤其挂在 /media 下 —— Alpine 救援系统的典型行为）
_mounted_at="$(disk_mounts "$DISK" | head -n1)"
_mounted_suspicious=0
[ -n "$_mounted_at" ] && _mounted_suspicious=1

# 特征 C：盘上带 iso9660 签名（虚拟光驱 / 救援 ISO 的铁证）
_sig=""
if command -v blkid >/dev/null 2>&1; then
    _sig="$(blkid "$DISK" 2>/dev/null || true)"
fi
if [ -n "$_sig" ]; then
    case "$_sig" in
        *iso9660*) _iso_signature=1 ;;
    esac
fi

# 特征 C 补充：盘里的子分区带 iso9660（整盘没了签名、分区还在的情形）
if [ "$_iso_signature" = "0" ] && command -v blkid >/dev/null 2>&1; then
    _subsig="$(disk_devices "$DISK" | while IFS= read -r _p; do [ -b "$_p" ] && blkid "$_p" 2>/dev/null || true; done | head -n5)"
    case "$_subsig" in
        *iso9660*) _iso_signature=1 ;;
    esac
fi

# 三条命中两条及以上 → 判定为救援盘，直接拒绝，不给任何「跳过」的余地
_rescue_hits=$((_size_suspicious + _mounted_suspicious + _iso_signature))

if [ "$_rescue_hits" -ge 2 ]; then
    printf '\n'
    err "╔══════════════════════════════════════════════════════════╗"
    err "║  检测到：$DISK 极可能是【救援系统自己的盘】              "
    err "╚══════════════════════════════════════════════════════════╝"
    printf '\n'
    [ "$_size_suspicious"   = "1" ] && warn "  ✗ 容量只有 ${DISK_SIZE_MB} MB（装不下 Debian）"
    [ "$_mounted_suspicious" = "1" ] && warn "  ✗ 正被挂载在 ${_mounted_at}（系统正在用它）"
    [ "$_iso_signature"      = "1" ] && warn "  ✗ 盘上有 iso9660 签名（虚拟光驱/救援 ISO）"
    printf '\n'
    err "已拒绝执行 —— 这是保护措施，不是故障。"
    printf '\n'
    printf '  为什么必须拒绝：\n'
    printf '    · 这块盘装不下 Debian（最小化也要 1GB+，装完几乎没空间）\n'
    printf '    · 它是救援系统的根，擦掉它 = 断掉自己的退路（VNC 会失效）\n'
    printf '    · 实测后果：擦掉 ISO 签名后 mkfs 报 "apparently in use"，装不下去\n'
    printf '\n'
    printf '  正确做法（二选一）：\n'
    printf '    A. 到云控制台给这台实例【挂载一块新云盘】（建议 20GB+），\n'
    printf '       挂好后执行  cat /proc/partitions  确认新盘符（通常 /dev/vdb），\n'
    printf '       再用 --disk /dev/vdb 重跑本脚本。\n'
    printf '    B. 如果这台机器本来就有数据盘（如 /dev/vdb），直接指定它：\n'
    printf '       sh %s --disk /dev/vdb\n' "$(basename "$0")"
    printf '\n'
    printf '  ★ 确实要用这块盘（不推荐，风险自负）：\n'
    printf '     加 --force-rescue-disk 参数可强制继续。\n'
    printf '\n'
    if [ "$FORCE_RESCUE" != "1" ]; then
        exit 2
    else
        warn "已指定 --force-rescue-disk，继续执行（请自行承担风险）"
    fi
fi

# 单独只有容量小 → 只警告（可能是块 3GB 的数据盘，可以放行）
if [ "$_size_suspicious" = "1" ] && [ "$_rescue_hits" -lt 2 ]; then
    warn "磁盘只有 ${DISK_SIZE_MB} MB，装 Debian ${RELEASE} 会非常紧张"
    warn "（最小化安装约需 1GB，建议至少 8GB，否则装完几乎没空间）"
fi

# 单独被挂载 → 只警告
if [ "$_mounted_suspicious" = "1" ] && [ "$_rescue_hits" -lt 2 ]; then
    warn "★ 注意：$DISK 当前被挂载在 $_mounted_at"
    warn "  执行前会先尝试卸载它（卸载失败则中止，避免破坏正在运行的系统）。"
fi

# 残留签名提示
if [ -n "$_sig" ] && [ "$_rescue_hits" -lt 2 ]; then
    warn "磁盘上已有文件系统签名：$_sig"
    warn "  执行前会自动清除（wipefs），避免 mkfs 报 \"apparently in use\""
fi

# ── 真正去解决「盘被占用」：不是甩一句命令让用户跑 ──────────────────────
# ★ 这里做的事：卸载 → 擦除签名 → 复查 → 最多 3 轮。
#   对应实测：Alpine 会自动把带 iso9660 的盘挂到 /media/xxx，不主动卸，
#   mkfs 一定报 "apparently in use"。
release_disk() {
    _d="$1"
    _swaps_file="${PROC_SWAPS:-/proc/swaps}"
    # 1) 按精确设备名卸（仅含目标盘及其分区，避免 "${_d}"* 误伤其它磁盘）
    disk_devices "$_d" | while IFS= read -r _p; do
        [ -b "$_p" ] && { umount "$_p" >/dev/null 2>&1 || true; }
    done
    # 2) 按挂载点卸（关键：umount /dev/vda1 有时会漏，得按挂载点来）
    disk_mounts "$_d" | sort -r | while IFS= read -r _mp; do
        [ -n "$_mp" ] && umount "$_mp" >/dev/null 2>&1 || true
    done
    # 3) 仅关闭位于目标盘及其精确子分区上的交换区，绝不全局关闭其它磁盘交换区
    if command -v swapoff >/dev/null 2>&1 && [ -r "$_swaps_file" ]; then
        awk -v d="$_d" '
            BEGIN {
                dlen = length(d)
                need_p = (d ~ /[0-9]$/) ? 1 : 0
            }
            NR == 1 { next }
            $1 == d { print $1; next }
            length($1) > dlen && substr($1, 1, dlen) == d {
                rest = substr($1, dlen + 1)
                if ((need_p && rest ~ /^p[0-9]+$/) || (!need_p && rest ~ /^[0-9]+$/)) {
                    print $1
                }
            }
        ' "$_swaps_file" 2>/dev/null | while IFS= read -r _sw; do
            [ -n "$_sw" ] && { swapoff "$_sw" >/dev/null 2>&1 || true; }
        done
    fi
    # 4) 仅停用挂在目标盘之下的子持有人（逻辑卷、加密映射、软件阵列），绝不全局操作整机磁盘栈
    if command -v lsblk >/dev/null 2>&1; then
        _holders="$(lsblk -nrpo NAME,TYPE "$_d" 2>/dev/null || true)"
        if [ -n "$_holders" ]; then
            printf '%s\n' "$_holders" | awk '$2 == "lvm" || $2 == "crypt" || $2 == "dm" || $2 == "md" || $2 ~ /^raid/ { print $1 }' | while IFS= read -r _hd; do
                [ -n "$_hd" ] || continue
                umount "$_hd" >/dev/null 2>&1 || true
                if command -v swapoff >/dev/null 2>&1; then
                    swapoff "$_hd" >/dev/null 2>&1 || true
                fi
            done
            printf '%s\n' "$_holders" | awk '$2 == "crypt" || $2 == "lvm" || $2 == "dm" { lines[++n]=$0 } END { for (i=n; i>=1; i--) print lines[i] }' | while IFS=' ' read -r _hd _ht; do
                [ -n "$_hd" ] || continue
                case "$_ht" in
                    crypt)
                        if command -v cryptsetup >/dev/null 2>&1; then
                            cryptsetup close "$_hd" >/dev/null 2>&1 || true
                        elif command -v dmsetup >/dev/null 2>&1; then
                            dmsetup remove "$_hd" >/dev/null 2>&1 || true
                        fi
                        ;;
                    lvm)
                        if command -v lvchange >/dev/null 2>&1; then
                            lvchange -an "$_hd" >/dev/null 2>&1 || true
                        elif command -v dmsetup >/dev/null 2>&1; then
                            dmsetup remove "$_hd" >/dev/null 2>&1 || true
                        fi
                        ;;
                    dm)
                        command -v dmsetup >/dev/null 2>&1 && { dmsetup remove "$_hd" >/dev/null 2>&1 || true; }
                        ;;
                esac
            done
            if command -v mdadm >/dev/null 2>&1; then
                printf '%s\n' "$_holders" | awk '$2 == "md" || $2 ~ /^raid/ { lines[++n]=$1 } END { for (i=n; i>=1; i--) print lines[i] }' | while IFS= read -r _md; do
                    [ -n "$_md" ] && { mdadm --stop "$_md" >/dev/null 2>&1 || true; }
                done
            fi
        fi
    fi
    sleep 1
    return 0
}

wipe_disk() {
    _d="$1"
    if command -v wipefs >/dev/null 2>&1; then
        wipefs -a "$_d" >/dev/null 2>&1 && return 0
        # 逐个偏移量尝试清除；若列表为空、读取失败或任一条擦除失败，返回非零绝不吞错。
        _offsets="$(wipefs "$_d" 2>/dev/null | awk 'NR>1 && $1 != "" {print $1}')" || return 1
        [ -n "$_offsets" ] || return 1
        printf '%s\n' "$_offsets" | {
            _wipe_fail=0
            while IFS= read -r _s; do
                [ -n "$_s" ] || continue
                if ! wipefs -o "$_s" "$_d" >/dev/null 2>&1; then
                    _wipe_fail=1
                fi
            done
            exit "$_wipe_fail"
        }
        return $?
    fi
    return 1
}

# ── 第 5 步：确认参数 ────────────────────────────────────────────────────
info "第 5/6 步：确认重装参数"

if [ -z "$PASSWORD" ]; then
    # 默认密码一律随机生成：原来交互模式回车给的是 rd13+月日，总共约 372 种可能，
    # 而新系统开着 root 密码登录 SSH，装好就会被扫到。
    _random_pwd="$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \t\r\n' | cut -c1-16)"
    if [ "${#_random_pwd}" -lt 12 ] || ! password_ok "$_random_pwd"; then
        die "随机密码生成失败（/dev/urandom 或 od 异常），请通过 --pwd 显式指定 root 密码"
    fi
    if [ "$ASSUME_YES" = "1" ]; then
        PASSWORD="$_random_pwd"
    else
        PASSWORD="$(ask "新系统 root 密码（字母、数字或 ._@%+=:,~^-）[回车使用随机密码]： " "$_random_pwd")"
    fi
    if [ "$PASSWORD" = "$_random_pwd" ]; then
        # 仅向终端显示明文随机密码，绝不通过 warn() 写入持久化日志文件 $LOG。
        printf '%s[!]%s 已自动生成 root 密码：%s\n' "$c_y" "$c_0" "$PASSWORD"
        log_line "[!] 已自动生成随机 root 密码（已省略明文）"
        warn "★ 请务必记下这个密码，重装后要用它登录！"
    fi
    unset _random_pwd
fi
[ -n "$PASSWORD" ] || die "root 密码不能为空"
password_ok "$PASSWORD" || die "${PASSWORD_RULE}，请重新运行并换一个密码"

printf '\n'
printf '   磁盘      %s\n' "$DISK"
printf '   版本      Debian %s\n' "$RELEASE"
printf '   镜像      %s\n' "$MIRROR"
printf '   SSH 端口  %s\n' "$PORT"
printf '   root 密码 %s\n' "$PASSWORD"
printf '   swap      %s MB\n' "$SWAP_MB"
printf '   网络模式  %s\n' "$NET_MODE"
printf '   日志      %s\n' "${LOG:-（只读体检模式，未写盘）}"
printf '\n'

if [ "$CHECK_ONLY" = "1" ] || [ "$DRY_RUN" = "1" ]; then
    ok "全部检查通过（--check 模式，未做任何改动）"
    printf '\n下一步：去掉 --check 重新运行即可真正开始重装。\n\n'
    exit 0
fi

warn "即将清空 $DISK 并重装 Debian $RELEASE —— 数据不可恢复"
printf '\n'
if [ "$ASSUME_YES" != "1" ]; then
    _c="$(ask '确认开始？输入 yes 回车：' 'no')"
    [ "$_c" = "yes" ] || die "已取消"
fi

# 清盘必须在用户确认之后（2026-11-04 修）：旧实现在第 5 步确认前就 wipefs，
# 用户看到参数摘要（比如盘选错了）回答 no 时，分区表和文件系统签名已经没了。
# 只有要动这块盘时才清理（CHECK_ONLY 模式只看不动）
if [ "$CHECK_ONLY" != "1" ] && [ "$DRY_RUN" != "1" ]; then
    if [ "$_mounted_suspicious" = "1" ] || [ -n "$_sig" ] || [ "$_iso_signature" = "1" ]; then
        _round=0
        _mounts_cleared=0
        while [ "$_round" -lt 3 ]; do
            _round=$((_round + 1))
            info "释放磁盘占用（第 $_round 轮）"
            release_disk "$DISK"
            _left="$(disk_mounts "$DISK")"
            if [ -z "$_left" ]; then
                _mounts_cleared=1
                break
            fi
            warn "仍被挂载：$(printf '%s' "$_left" | tr '\n' ' ')"
            if [ "$FORCE_RESCUE" = "1" ]; then
                warn "已指定强制救援盘参数，尝试延迟卸载后重试"
                printf '%s\n' "$_left" | sort -r | while IFS= read -r _mp; do
                    umount -l "$_mp" >/dev/null 2>&1 || true
                done
            fi
            sleep 2
        done
        if [ "$_mounts_cleared" = "1" ]; then
            info "确认磁盘挂载已清空，开始清除残留签名"
            wipe_disk "$DISK" || true
            disk_devices "$DISK" | while IFS= read -r _p; do
                if [ "$_p" != "$DISK" ] && [ -b "$_p" ]; then
                    wipe_disk "$_p" || true
                fi
            done || true
            ok "磁盘已释放并清除残留签名"
        elif [ "$FORCE_RESCUE" = "1" ]; then
            warn "磁盘仍被占用，因已指定 --force-rescue-disk 强制继续 —— 格式化可能失败"
        else
            die "磁盘 $DISK 仍被系统挂载占用，卸载失败已中止重装（未擦除磁盘签名，避免破坏正在运行的系统）"
        fi
    fi
fi


# ── 第 6 步：下载并执行 InstallNET ───────────────────────────────────────
info "第 6/6 步：下载并执行重装程序"

# 独占私有临时目录（0700）存放远程下载脚本，消除共享目录可预测路径竞争并随信号自动清理。
IN_TMPDIR="$(umask 077 && mktemp -d)" || die "无法创建私有临时目录存放重装脚本。"
chmod 700 "$IN_TMPDIR" 2>/dev/null || true
_cleanup_in_tmpdir() {
    [ -n "${IN_TMPDIR:-}" ] && [ ! -L "$IN_TMPDIR" ] && rm -rf -- "$IN_TMPDIR"
}
trap '_cleanup_in_tmpdir' EXIT
trap '_cleanup_in_tmpdir; exit 130' INT
trap '_cleanup_in_tmpdir; exit 143' TERM
IN_FILE="$IN_TMPDIR/InstallNET.sh"

# 拿到的必须像个脚本：够大且以 #! 开头。被劫持或拿到报错网页时
# 可能也有几十 KB，只看大小会把一个网页当成脚本以 root 执行。
installnet_looks_valid() {
    [ ! -L "$IN_FILE" ] && [ -f "$IN_FILE" ] || return 1
    _got="$(wc -c < "$IN_FILE" 2>/dev/null | tr -d '[:space:]')"
    case "$_got" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "${#_got}" -le 8 ] && [ "$_got" -ge 50000 ] && [ "$_got" -le 2097152 ] && head -n 1 "$IN_FILE" 2>/dev/null | grep -q '^#!'
}

download_installnet() {
    [ -z "${WORKDIR:-}" ] || [ ! -L "$WORKDIR" ] || return 1
    [ -z "${IN_TMPDIR:-}" ] || [ ! -L "$IN_TMPDIR" ] || return 1
    for _u in "$INSTALLNET_URL" "$INSTALLNET_MIRROR"; do
        # 仅允许加密传输协议地址，杜绝明文地址或非法协议输入。
        case "$_u" in
            https://*) ;;
            *) continue ;;
        esac
        [ ! -L "$IN_FILE" ] || rm -f "$IN_FILE"
        rm -f "$IN_FILE"
        if command -v curl >/dev/null 2>&1; then
            # 优先使用支持 --max-filesize 上限、跳数上限与仅限加密协议重定向的 curl，避免异常超长流或明文降级。
            _curl_rc=0
            ( umask 077; curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 120 --max-filesize 2097152 -o "$IN_FILE" "$_u" ) || _curl_rc=$?
            if [ "$_curl_rc" -eq 0 ]; then
                if installnet_looks_valid; then
                    return 0
                fi
                # 已拉回响应体但未通过脚本有效性核验，严禁对同源跌落至 wget 复试。
                rm -f "$IN_FILE"
                continue
            fi
            rm -f "$IN_FILE"
            case "$_curl_rc" in
                1|35|47|51|58|60|63|77|83|53|54|59|66|80|90|91|98)
                    # 协议降级、证书/公钥指纹/加密引擎校验、重定向超限或体积超限等安全拒放，严禁对同源跌落至 wget 绕过防线。
                    continue
                    ;;
            esac
        fi
        rm -f "$IN_FILE"
        if command -v wget >/dev/null 2>&1; then
            # 不能 --no-check-certificate：下载的脚本随后以 root 执行并重装整个系统，
            # 跳过证书校验等于把机器交给任何能做中间人的人。
            _wget_cmd="$(command -v wget 2>/dev/null || true)"
            case "$_wget_cmd" in
                /*)
                    # 外部真实 wget 二进制：先拒绝缺少 --server-response 的精简 BusyBox wget 防止静默降级，
                    # 对支持响应头的 wget 拦截明文/非 HTTPS 协议及协议相对 // 跳转，并用 2097153 字节管道上限与状态文件核验退出码。
                    _wg_rc="${IN_FILE}.wgrc"
                    _wg_hdr="${IN_FILE}.wghdr"
                    [ ! -L "$_wg_rc" ] || rm -f "$_wg_rc"
                    [ ! -L "$_wg_hdr" ] || rm -f "$_wg_hdr"
                    rm -f "$_wg_rc" "$_wg_hdr"
                    _wg_help="$("$_wget_cmd" --help 2>&1 || true)"
                    _wg_has_mr=0
                    _wg_has_sr=0
                    _wg_has_nv=0
                    if printf '%s\n' "$_wg_help" | grep -q -- '--max-redirect'; then _wg_has_mr=1; fi
                    if printf '%s\n' "$_wg_help" | grep -q -- '--server-response'; then _wg_has_sr=1; fi
                    if printf '%s\n' "$_wg_help" | grep -q -- '--no-verbose'; then _wg_has_nv=1; fi
                    if [ "$_wg_has_sr" = "0" ] && printf '%s\n' "$_wg_help" | grep -qi 'busybox'; then
                        if command -v warn >/dev/null 2>&1; then
                            warn "检测到精简版 BusyBox wget（缺少 --server-response，无法防重定向协议降级），已拒绝静默降级下载；请安装 curl 或完整版 GNU wget。"
                        else
                            printf '%s\n' "检测到精简版 BusyBox wget（缺少 --server-response，无法防重定向协议降级），已拒绝静默降级下载；请安装 curl 或完整版 GNU wget。" >&2
                        fi
                        rm -f "$IN_FILE" "$_wg_rc" "$_wg_hdr"
                        continue
                    fi
                    if [ "$_wg_has_mr" = "1" ] && [ "$_wg_has_sr" = "1" ]; then
                        if [ "$_wg_has_nv" = "1" ]; then
                            ( umask 077; { wget --max-redirect=5 --server-response --no-verbose -O - -T 120 "$_u" 2>"$_wg_hdr"; printf '%s\n' "$?" > "$_wg_rc"; } | head -c 2097153 > "$IN_FILE" )
                        else
                            ( umask 077; { wget --max-redirect=5 --server-response -qO - -T 120 "$_u" 2>"$_wg_hdr"; printf '%s\n' "$?" > "$_wg_rc"; } | head -c 2097153 > "$IN_FILE" )
                        fi
                    elif [ "$_wg_has_mr" = "1" ]; then
                        ( umask 077; { wget --max-redirect=5 -qO - -T 120 "$_u"; printf '%s\n' "$?" > "$_wg_rc"; } | head -c 2097153 > "$IN_FILE" )
                    elif [ "$_wg_has_sr" = "1" ]; then
                        if [ "$_wg_has_nv" = "1" ]; then
                            ( umask 077; { wget --server-response --no-verbose -O - -T 120 "$_u" 2>"$_wg_hdr"; printf '%s\n' "$?" > "$_wg_rc"; } | head -c 2097153 > "$IN_FILE" )
                        else
                            ( umask 077; { wget --server-response -qO - -T 120 "$_u" 2>"$_wg_hdr"; printf '%s\n' "$?" > "$_wg_rc"; } | head -c 2097153 > "$IN_FILE" )
                        fi
                    else
                        ( umask 077; { wget -qO - -T 120 "$_u"; printf '%s\n' "$?" > "$_wg_rc"; } | head -c 2097153 > "$IN_FILE" )
                    fi
                    _rc_val="$(cat "$_wg_rc" 2>/dev/null || true)"
                    rm -f "$_wg_rc"
                    _wg_downgrade=0
                    if [ -f "$_wg_hdr" ]; then
                        _wg_hdr_norm="$(tr '\t\r' '  ' < "$_wg_hdr" 2>/dev/null || true)"
                        if printf '%s\n' "$_wg_hdr_norm" | grep -Eiq '^ *location: *http://'; then
                            _wg_downgrade=1
                        elif printf '%s\n' "$_wg_hdr_norm" | grep -Eiq '^ *location: *//' \
                                || printf '%s\n' "$_wg_hdr_norm" | grep -Ei '^ *location: *[a-zA-Z][a-zA-Z0-9+.-]*:' | grep -Eivq '^ *location: *https://'; then
                            _wg_downgrade=1
                        fi
                    fi
                    rm -f "$_wg_hdr"
                    if [ "$_rc_val" = "0" ] && [ "$_wg_downgrade" = "0" ] && installnet_looks_valid; then
                        return 0
                    fi
                    rm -f "$IN_FILE"
                    ;;
                *)
                    # 兼容单元测试注入的外壳函数替身契约（-qO 目标路径）。
                    ( umask 077; wget -qO "$IN_FILE" -T 120 "$_u" ) && installnet_looks_valid && return 0
                    ;;
            esac
        fi
    done
    rm -f "$IN_FILE" "${IN_FILE}.wgrc" "${IN_FILE}.wghdr"
    return 1
}

# 缺 wget/curl 就先补上
if ! command -v wget >/dev/null 2>&1 && ! command -v curl >/dev/null 2>&1; then
    info "安装下载工具"
    apk update >/dev/null 2>&1 || true
    apk add --no-cache wget curl iproute2 gawk ipcalc >/dev/null 2>&1 || true
fi
# Alpine 救援映像常自带精简版 wget 而无 curl；缺 curl 且存在 apk 时独立补装以启用体积上限与严格加密校验。
if ! command -v curl >/dev/null 2>&1 && command -v apk >/dev/null 2>&1; then
    info "补装 curl 与根证书包以启用下载体积上限与严格证书校验"
    apk update >/dev/null 2>&1 || true
    apk add --no-cache curl ca-certificates >/dev/null 2>&1 || true
fi
# 下载要校验 HTTPS 证书，Alpine Live 环境可能缺 CA 根证书包。
if command -v apk >/dev/null 2>&1 && [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    apk add --no-cache ca-certificates >/dev/null 2>&1 || true
fi

# ★ 必须确保 bash 存在 —— InstallNET.sh 是 bash 脚本，用 sh 跑会报
#   `sh: bash: not found`（退出码 127）。
#   踩坑实录（2026-10-11 用户真机）：上一版把 bash 混在"没有 wget 时"才装的
#   那个分支里，而 Alpine Live ISO 自带 wget → 该分支被跳过 → bash 从未安装
#   → 脚本跑到最后一步才失败，前面的体检全部白做。
#   现在：无条件检查并安装 bash（以及 InstallNET 依赖的基础工具）。
_missing_tools=""
command -v bash >/dev/null 2>&1 || _missing_tools="$_missing_tools bash"
if [ -n "$_missing_tools" ]; then
    info "安装缺失的基础工具：$_missing_tools"
    apk update >/dev/null 2>&1 || true
    # 分开装，避免某个包名不存在时整批失败
    for _t in $_missing_tools; do
        apk add --no-cache "$_t" >/dev/null 2>&1 || true
    done
fi
if command -v bash >/dev/null 2>&1; then
    ok "bash 已就绪（$(command -v bash)）"
else
    warn "bash 安装失败 —— InstallNET.sh 需要 bash 才能运行"
    warn "如果下面失败，请手动执行：apk add --no-cache bash"
fi

info "下载 InstallNET.sh"
download_installnet || die "下载 InstallNET.sh 失败。请检查网络后重试。"
chmod 700 "$IN_FILE" 2>/dev/null || true

# 校验下载完整性：InstallNET.sh 正常有 270KB 左右
[ ! -L "$IN_FILE" ] || die "下载目标 $IN_FILE 为符号链接，已拒绝执行"
_size="$(wc -c < "$IN_FILE" 2>/dev/null | tr -d '[:space:]')"
case "$_size" in
    ''|*[!0-9]*) _size="" ;;
esac
if [ -z "$_size" ] || [ "${#_size}" -gt 8 ] || [ "$_size" -lt 50000 ] || [ "$_size" -gt 2097152 ]; then
    die "下载的文件异常（${_size:-0} 字节，应在 50000~2097152 字节之间）。
       可能是网络被劫持或返回了错误页面。请重试或检查网络。"
fi
ok "已下载 InstallNET.sh（$_size 字节）"

# 组装参数
# -setdisk：装到体检、确认过的这块盘（2026-11-13 修）。旧实现不传，InstallNET 自己挑盘：优先根分区
# 所在盘，救援环境里退到「第一块有容量的盘」，只排除带 iso9660 签名的；多块盘又有 LVM 时对 debian
# 还会改成所有磁盘一起分区。用户按提示用 --disk /dev/vdb 避开救援盘，实际被清空的却可能是 vda。
set -- -debian "$RELEASE" -port "$PORT" -pwd "$PASSWORD" -mirror "$MIRROR" -swap "$SWAP_MB" -setdisk "$DISK"

case "$NET_MODE" in
    static)
        # ★ 静态 IP 是最能防失联的方式：DHCP 在重装后可能拿不到地址，
        #   而静态配置直接写死，开机就有网。
        set -- "$@" --ip-addr "$MAIN_IP" --ip-gate "$MAIN_GATE" --ip-mask "$CIDR_NUM"
        info "网络模式：静态（$MAIN_IP/$CIDR_NUM via $MAIN_GATE）"
        ;;
    dhcp)
        info "网络模式：DHCP"
        ;;
esac

set -- "$@" --cloudkernel 0 --bbr --motd

printf '\n'
info "开始执行重装（InstallNET 接管后会自行重启，全程 10~20 分钟）"
# 屏显与日志里遮掉 root 密码（2026-11-04 修）：日志留在 /root/reinstall-debian13.log，
# 旧实现把 -pwd 后的原文写进去，能读到它的人就拿到了 SSH root 密码。
_shown="" _mask=0
for _a in "$@"; do
    if [ "$_mask" = "1" ]; then _a="******"; _mask=0; fi
    [ "$_a" = "-pwd" ] && _mask=1
    _shown="${_shown:+$_shown }$_a"
done
info "执行命令：bash InstallNET.sh $_shown"
printf '\n'
log_line "执行：bash InstallNET.sh $_shown"

# 交给 InstallNET
# ★ 兜底：明确检查 bash 存在，避免只留下一句 `sh: bash: not found`（退出码 127）
if ! command -v bash >/dev/null 2>&1; then
    err "系统里没有 bash —— InstallNET.sh 是 bash 脚本，无法用 sh 运行"
    printf '\n'
    printf '  请先执行：apk add --no-cache bash\n'
    printf '  然后重新运行本脚本。\n\n'
    exit 127
fi

if bash "$IN_FILE" "$@"; then
    printf '\n'
    ok "重装流程已启动"
else
    _rc=$?
    printf '\n'
    err "InstallNET 执行失败（退出码 $_rc）"
    printf '\n'
    printf '常见原因与处理：\n'
    printf '  1. 网络中断      —— 检查网络后重试\n'
    printf '  2. 空间不足      —— 确认磁盘容量（df -h / blkid %s）\n' "$DISK"
    printf '  3. 磁盘被占用    —— 执行 wipefs -a %s 后重试\n' "$DISK"
    printf '  4. 缺 bash       —— 执行 apk add --no-cache bash\n'
    printf '  5. 上游脚本变更  —— 可到 leitbogioro/Tools 仓库查看最新说明\n'
    printf '\n完整日志：%s\n\n' "$LOG"
    exit "$_rc"
fi

cat <<EOF

========================================
  重装已开始
========================================

  接下来：
    1. 机器会在几分钟内自动重启
    2. 等待 10~20 分钟（首次启动会做初始化）
    3. 用新密码登录：ssh -p $PORT root@<你的公网IP>
    4. 验证系统：cat /etc/os-release   应显示 Debian GNU/Linux $RELEASE

  ★ 网络配置（如果连不上，用这些信息排查）：
      地址  $MAIN_IP/$CIDR_NUM
      网关  $MAIN_GATE
      网卡  $MAIN_IFACE

  日志：$LOG
EOF
