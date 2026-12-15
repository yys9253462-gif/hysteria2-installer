#!/bin/sh
# alpine2debian.sh — 在 Alpine（救援 / 内存模式）里一键把机器刷成 Debian 12 最小化
#
# ─────────────────────────────────────────────────────────────────────────
# 这个脚本解决什么问题
#
#   阿里云部分实例（尤其抢占式 / 活动机型）开机后落在 Alpine 的「救援模式」：
#   整个系统跑在内存里，重启就没了，网卡默认也没配 IP。它本身不是一个能长期
#   使用的系统。传统做法是借道第三方重装脚本（InstallNET 之类），但那是黑盒：
#   你没法审、没法改、出问题没法定位。
#
#   本脚本用 **Debian 官方 debootstrap** 在本地直接释放一个完整的 Debian 12
#   根文件系统到磁盘，然后装内核、装 GRUB、写好网络与 fstab，最后重启。
#   全流程每一步都可读、可改、可单独重跑，**不下载任何第三方安装脚本**。
#
# ─────────────────────────────────────────────────────────────────────────
# 它做了什么（9 步，每步都有回显）
#
#   1. 环境检查：确认是 Alpine、是 root、有可用的目标磁盘
#   2. 联网检查：确认能访问 Debian 镜像站（不通就给出修复提示）
#   3. 抽取当前网络配置：网卡 / IP / 网关 / 掩码 / DNS（★ 防止重启后失联）
#   4. 装工具：sfdisk / mkfs.ext4 / debootstrap 等（★ 必须在分区之前）
#   5. 分区并格式化：单分区 MBR + ext4（对齐阿里云常见形态，不建 swap）
#   6. debootstrap：从官方源释放 Debian 12 bookworm 最小根文件系统
#   7. chroot 配置：装 cloud 内核 + GRUB + ssh，设密码、开 root 登录
#   8. 写 fstab / 网络配置 / DNS / 主机名 / 时区
#   9. 装 GRUB 引导（BIOS 模式）→ 卸载 → 重启
#
# ─────────────────────────────────────────────────────────────────────────
# 用法
#
#   # 交互式（推荐首次使用，会逐项询问并让你确认）
#   sh alpine2debian.sh
#
#   # 非交互（全部走默认值或环境变量，适合自动化）
#   ROOT_PWD='yourpass' sh alpine2debian.sh --yes
#
#   # 只做检查，不动磁盘（★ 强烈建议第一次先跑这个）
#   sh alpine2debian.sh --dry-run
#
#   # 指定磁盘 / 镜像 / 网卡
#   sh alpine2debian.sh --disk /dev/vda --mirror http://mirrors.aliyun.com/debian
#
# ─────────────────────────────────────────────────────────────────────────
# 可用环境变量
#
#   ROOT_PWD     新系统 root 密码（不设则交互询问）
#   DISK         目标磁盘，默认自动探测（/dev/vda → /dev/sda 顺序找）
#   DEBIAN_SUITE Debian 版本代号，默认 bookworm（= Debian 12）
#   MIRROR       镜像站，默认阿里云（国内快）
#   SECURITY_MIRROR 安全更新源，默认跟随 MIRROR（…/debian → …/debian-security）
#   HOSTNAME     主机名，默认 debian
#   TIMEZONE     时区，默认 Asia/Shanghai
#   SWAP_MB      额外建多大 swap 文件（MB），默认 0 = 不建（对齐最小化）
#
# ─────────────────────────────────────────────────────────────────────────
# 警告
#
#   ★★★ 本脚本会【彻底清空】目标磁盘上的所有数据，不可恢复。★★★
#   执行前请确认：机器里没有任何需要保留的东西。
#   第一次使用请务必先跑 --dry-run。
# ─────────────────────────────────────────────────────────────────────────

set -eu

# ── 默认值 ────────────────────────────────────────────────────────────────
ROOT_PWD="${ROOT_PWD:-}"
DISK="${DISK:-}"
DEBIAN_SUITE="${DEBIAN_SUITE:-bookworm}"
MIRROR="${MIRROR:-http://mirrors.aliyun.com/debian}"
SECURITY_MIRROR="${SECURITY_MIRROR:-}"
HOSTNAME="${HOSTNAME:-debian}"
TIMEZONE="${TIMEZONE:-Asia/Shanghai}"
SWAP_MB="${SWAP_MB:-0}"

ASSUME_YES=0
DRY_RUN=0
MOUNT_DIR="/mnt/debian"

# ── 输出工具 ──────────────────────────────────────────────────────────────
c_red=$(printf '\033[31m'); c_grn=$(printf '\033[32m')
c_ylw=$(printf '\033[33m'); c_cyn=$(printf '\033[36m'); c_rst=$(printf '\033[0m')
info() { printf '%s[*]%s %s\n' "$c_cyn" "$c_rst" "$*"; }
ok()   { printf '%s[OK]%s %s\n' "$c_grn" "$c_rst" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_ylw" "$c_rst" "$*"; }
err()  { printf '%s[X]%s %s\n' "$c_red" "$c_rst" "$*" >&2; }
die()  { err "$*"; exit 1; }

# 统一的「执行或预演」入口：dry-run 时只打印不执行
run() {
    if [ "$DRY_RUN" = "1" ]; then
        printf '    %s[dry-run]%s %s\n' "$c_ylw" "$c_rst" "$*"
    else
        "$@"
    fi
}

# 打印开头整段注释：不写死行号，头部增减说明时不会截掉末尾「先跑 --dry-run」的警告。
usage() { awk 'NR == 1 { next } /^#/ { print; next } { exit }' "$0"; exit 0; }

# 目标必须是整块磁盘而不是分区（2026-11-12 修）：/dev/vda1 也是块设备，旧实现照收，随后
# 在分区里再建分区表、擦掉这个分区的数据，却装不成系统。/sys/block 下只有整块磁盘；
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

# 精确列出目标整盘及其分区设备，不用 "${d}"* 模糊前缀，防止多盘环境下误卸载其它磁盘分区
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

# 校验网卡名、IPv4 地址与掩码长度，避免把畸形网络配置写进新系统导致重启失联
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

# ── 参数解析 ──────────────────────────────────────────────────────────────
while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y)     ASSUME_YES=1; shift ;;
        --dry-run)    DRY_RUN=1; shift ;;
        --disk)       [ $# -ge 2 ] || die "--disk 缺少取值"; DISK="$2"; shift 2 ;;
        --mirror)     [ $# -ge 2 ] || die "--mirror 缺少取值"; MIRROR="$2"; shift 2 ;;
        --suite)      [ $# -ge 2 ] || die "--suite 缺少取值"; DEBIAN_SUITE="$2"; shift 2 ;;
        --pwd)        [ $# -ge 2 ] || die "--pwd 缺少取值"; ROOT_PWD="$2"; shift 2 ;;
        -h|--help)    usage ;;
        *) die "未知参数: $1（用 --help 看用法）" ;;
    esac
done

# 安全更新源默认跟随主镜像（2026-11-12 修）：旧实现 --mirror 只换主源，debian-security
# 仍固定阿里云。它拉取失败时 chroot 里的 apt-get update 在 set -e 下中止，磁盘已清空、
# 内核与引导却还没装上，重启即失联。
if [ -z "$SECURITY_MIRROR" ]; then
    case "$MIRROR" in
        */debian|*/debian/) SECURITY_MIRROR="${MIRROR%/}-security" ;;
        *) SECURITY_MIRROR="http://security.debian.org/debian-security" ;;
    esac
fi

# 前置参数校验：在清空磁盘与生成 chroot 脚本前拦下非法值与注入字符，
# 防止清盘后才在第 7/8 步因参数异常中止而导致机器无引导失联。
case "$SWAP_MB" in
    ''|0?*|*[!0-9]*) die "SWAP_MB 必须为无前导零的非负整数（当前：$SWAP_MB）" ;;
esac
[ "${#SWAP_MB}" -le 6 ] || die "SWAP_MB 数值过大（上限 999999 MB，当前：$SWAP_MB）"
case "$DEBIAN_SUITE" in
    ''|*[!A-Za-z0-9._-]*|-*|.*) die "DEBIAN_SUITE 含非法字符（当前：$DEBIAN_SUITE）" ;;
esac
case "$HOSTNAME" in
    ''|*[!A-Za-z0-9.-]*|-*|.*|*..*|*-|*.) die "HOSTNAME 含非法字符（当前：$HOSTNAME）" ;;
esac
[ "${#HOSTNAME}" -le 63 ] || die "HOSTNAME 长度不能超过 63 字节（当前：${#HOSTNAME}）"
case "$TIMEZONE" in
    ''|-*|/*|*..*|*[!A-Za-z0-9_/+.-]*) die "TIMEZONE 含非法字符或路径穿越（当前：$TIMEZONE）" ;;
esac
for _url_val in "$MIRROR" "$SECURITY_MIRROR"; do
    case "$_url_val" in
        http://*|https://*) ;;
        *) die "镜像地址必须以 http:// 或 https:// 开头（当前：$_url_val）" ;;
    esac
    case "$_url_val" in
        *[!A-Za-z0-9._~:/%+-]*)
            die "镜像地址含非法字符（当前：$_url_val）" ;;
    esac
done
unset _url_val

# 提示里的版本跟着 --suite 走（2026-11-13 修）：旧实现写死 Debian 12，换成 trixie 时清盘确认
# 说「安装 Debian 12（trixie）」，装完的核验说明还让人去对 bookworm，像是装错了。
case "$DEBIAN_SUITE" in
    bullseye) DEBIAN_LABEL="Debian GNU/Linux 11 (bullseye)" ;;
    bookworm) DEBIAN_LABEL="Debian GNU/Linux 12 (bookworm)" ;;
    trixie)   DEBIAN_LABEL="Debian GNU/Linux 13 (trixie)" ;;
    *)        DEBIAN_LABEL="Debian GNU/Linux（${DEBIAN_SUITE}）" ;;
esac

# ── 第 1 步：环境检查 ────────────────────────────────────────────────────
info "第 1/9 步：检查运行环境"

[ "$(id -u)" = "0" ] || die "必须以 root 运行"

# 此安装路径固定为 amd64 内核和 BIOS 引导。在探测磁盘或写入分区前核实宿主机。
check_boot_platform() {
    case "$(uname -m)" in
        x86_64|amd64) ;;
        *) die "当前脚本仅支持 x86_64 / amd64，请选择与宿主架构匹配的安装方式" ;;
    esac
    [ ! -d /sys/firmware/efi ] || die "当前环境使用 UEFI，本脚本只安装 BIOS 引导，已中止"
}
check_boot_platform

if [ -f /etc/alpine-release ]; then
    ok "当前系统：Alpine $(cat /etc/alpine-release)"
else
    warn "当前系统看起来不是 Alpine（/etc/alpine-release 不存在），继续执行"
fi

# 探测目标磁盘
if [ -z "$DISK" ]; then
    for cand in /dev/vda /dev/sda /dev/xvda /dev/hda /dev/nvme0n1; do
        if [ -b "$cand" ]; then DISK="$cand"; break; fi
    done
fi
[ -n "$DISK" ] && [ -b "$DISK" ] || die "找不到可用磁盘，请用 --disk /dev/xxx 指定"
is_whole_disk "$DISK" || die "$DISK 不是整块磁盘（像是分区），请指定整块磁盘，例如 /dev/vda"
# 之后一律用真实设备名（2026-11-13 修）：--disk 给 /dev/disk/by-id/... 链接时，分区名按「盘名 + 1 / p1」
# 推出来的是不存在的路径 —— 分区表已经写完、到格式化这步才失败，盘上数据没了、系统也没装上。
DISK="$(readlink -f -- "$DISK" 2>/dev/null || printf '%s' "$DISK")"
ok "目标磁盘：$DISK"

_raw_sectors="$(cat "/sys/block/$(basename -- "$(readlink -f -- "$DISK" 2>/dev/null || printf '%s' "$DISK")")/size" 2>/dev/null | tr -d '[:space:]')"
case "$_raw_sectors" in
    ''|*[!0-9]*) _raw_sectors=0 ;;
esac
_raw_sectors="${_raw_sectors#"${_raw_sectors%%[!0]*}"}"
[ -n "$_raw_sectors" ] && [ "${#_raw_sectors}" -le 18 ] || _raw_sectors=0
DISK_SIZE_MB=$((_raw_sectors / 2048))
if [ "$DISK_SIZE_MB" -gt 0 ]; then
    ok "磁盘容量：约 ${DISK_SIZE_MB} MB"
    if [ "$DISK_SIZE_MB" -lt 1500 ]; then
        warn "磁盘小于 1.5GB，${DEBIAN_LABEL} 最小化可能装不下（官方建议 8GB+，勉强可跑约需 1GB）"
    fi
fi

# 收集要交互询问的值
if [ -z "$ROOT_PWD" ]; then
    if [ "$ASSUME_YES" = "1" ]; then
        die "非交互模式必须通过 ROOT_PWD 环境变量或 --pwd 提供 root 密码"
    fi
    printf '%s' "请设置新系统 root 密码（不能含特殊字符以免输入出错）: "
    # set -eu 下 read 读到 EOF 返回 1，脚本会无声退出（2026-11-04 修）；交给下面的空值检查报错。
    if [ -t 0 ]; then read -r ROOT_PWD || ROOT_PWD=""; else read -r ROOT_PWD </dev/tty || ROOT_PWD=""; fi
fi
[ -n "$ROOT_PWD" ] || die "root 密码不能为空"
case "$ROOT_PWD" in
    *[[:cntrl:]]*) die "root 密码不能包含换行、回车或其他控制字符" ;;
esac

# ── 第 2 步：联网检查 ────────────────────────────────────────────────────
info "第 2/9 步：检查网络与外网连通性"

# Alpine 救援模式下网卡默认没有 IP，这里先尝试自动获取。
#
# ★ 实测踩坑：网卡默认是 DOWN 状态，直接 udhcpc 会报
#     udhcpc: sendto: Network is down
#   所以必须先 `ip link set <网卡> up` 把网卡启起来，再要 IP。
if ! ip route show default >/dev/null 2>&1 || [ -z "$(ip route show default 2>/dev/null)" ]; then
    warn "尚未获取到默认路由，先启用网卡再尝试 DHCP..."
    for ifc in /sys/class/net/*; do
        ifc=${ifc##*/}
        { [ "$ifc" = "lo" ] || [ "$ifc" = "*" ]; } && continue
        # 先启用网卡（DOWN 状态下 DHCP 一定失败）
        if [ "$DRY_RUN" = "1" ]; then
            printf '    %s[dry-run]%s ip link set %s up\n' "$c_ylw" "$c_rst" "$ifc"
            printf '    %s[dry-run]%s udhcpc -i %s -q -n -t 10\n' "$c_ylw" "$c_rst" "$ifc"
        else
            info "启用 $ifc 并尝试 DHCP"
            ip link set "$ifc" up 2>/dev/null || true
            udhcpc -i "$ifc" -q -n -t 10 2>/dev/null || true
        fi
        # ip route 没有默认路由时也返回 0，必须看输出（2026-11-04 修）
        [ -n "$(ip route show default 2>/dev/null)" ] && break
    done
fi

if [ -z "$(ip route show default 2>/dev/null)" ]; then
    die "仍然没有默认路由。请先在 VNC 里手动联网：
       ip link                    # 看网卡名，确认状态是 DOWN 还是 UP
       ip link set <网卡> up      # ★ DOWN 的话先启用
       udhcpc -i <网卡> -q -n     # 再获取地址
       然后重新运行本脚本"
fi

DNS_HOST=$(printf '%s' "$MIRROR" | awk '{ sub(/^https?:\/\//, ""); sub(/\/.*$/, ""); if ($0 ~ /^\[/) { sub(/^\[/, ""); sub(/\].*$/, ""); } else { sub(/:[0-9]+$/, ""); } print }')
case "$DNS_HOST" in
    ''|-*|*[!A-Za-z0-9._:-]*) die "无法从镜像地址提取合法主机名（当前：$DNS_HOST）" ;;
esac
info "测试镜像站连通性：$DNS_HOST"
if ping -c 2 -W 3 "$DNS_HOST" >/dev/null 2>&1; then
    ok "镜像站可达"
else
    warn "ping 不通 $DNS_HOST（可能只是禁 ping），继续尝试 DNS 解析"
fi

# 确保 DNS 可用（否则 apk / debootstrap 都会失败）
if ! nslookup "$DNS_HOST" >/dev/null 2>&1 && ! getent hosts "$DNS_HOST" >/dev/null 2>&1; then
    warn "DNS 解析失败，写入公共 DNS 后重试"
    run sh -c '[ ! -L /etc/resolv.conf ] || rm -f /etc/resolv.conf; printf "nameserver 223.5.5.5\nnameserver 8.8.8.8\n" > /etc/resolv.conf'
fi

# ── 第 3 步：抽取网络配置（★ 防失联的关键）─────────────────────────────
info "第 3/9 步：抽取当前网络配置（重装后用于恢复，防止失联）"

MAIN_IFACE="$(ip route show default 2>/dev/null | awk '/^default/{v=""; d=""; for(i=1;i<NF;i++){if($i=="via") v=$(i+1); if($i=="dev") d=$(i+1)} if(v!="" && d!="" && best==""){best=d} else if(d!="" && fb==""){fb=d}} END{print(best!=""?best:fb)}' | tr -d '[:space:]')"
MAIN_GATE="$(ip route show default 2>/dev/null | awk -v iface="$MAIN_IFACE" '/^default/{v=""; d=""; for(i=1;i<NF;i++){if($i=="via") v=$(i+1); if($i=="dev") d=$(i+1)} if(v!="" && (iface=="" || d==iface)){print v; exit}}' | tr -d '[:space:]')"
MAIN_IP=""
MAIN_CIDR=""
if [ -n "$MAIN_IFACE" ]; then
    MAIN_ADDR="$(ip -4 addr show dev "$MAIN_IFACE" scope global 2>/dev/null)" || die "无法读取网卡 $MAIN_IFACE 的地址"
    # 新系统的 ifupdown 模板只恢复普通地址和网关，不能丢弃 peer 路由后继续清盘。
    if printf '%s\n' "$MAIN_ADDR" | grep -Eq '(<|,)POINTOPOINT(,|>)|^[[:space:]]*inet[[:space:]]+[^[:space:]]+[[:space:]]+peer([[:space:]]|$)'; then
        die "网卡 $MAIN_IFACE 为点对点网络（peer），无法自动恢复对端路由，已在清盘前中止。"
    fi
    MAIN_IP="$(printf '%s\n' "$MAIN_ADDR" | awk '/inet / && !/scope (host|link)/{a=$2; sub(/\/.*/, "", a); print a; exit}')"
    MAIN_CIDR="$(printf '%s\n' "$MAIN_ADDR" | awk '/inet / && !/scope (host|link)/{if(index($2,"/")>0){m=$2; sub(/^.*\//, "", m); print m} else {print "32"}; exit}')"
fi

if [ -z "$MAIN_IFACE" ] || [ -z "$MAIN_IP" ] || [ -z "$MAIN_GATE" ] || [ -z "$MAIN_CIDR" ]; then
    die "无法抽取网络配置（网卡=$MAIN_IFACE IP=$MAIN_IP 网关=$MAIN_GATE 掩码=$MAIN_CIDR）
       请先确认已联网，或在脚本里手工指定 MAIN_IP / MAIN_GATE / MAIN_CIDR"
fi
valid_iface "$MAIN_IFACE" || die "抽取到的网卡名格式异常：$MAIN_IFACE"
valid_ipv4 "$MAIN_IP" || die "抽取到的 IPv4 地址格式异常：$MAIN_IP"
valid_ipv4 "$MAIN_GATE" || die "抽取到的默认网关格式异常：$MAIN_GATE"
valid_cidr "$MAIN_CIDR" || die "抽取到的子网掩码长度异常：$MAIN_CIDR"

ok "网卡：$MAIN_IFACE"
ok "IP：$MAIN_IP/$MAIN_CIDR"
ok "网关：$MAIN_GATE"
info "（这三个值会写进新系统的网络配置，务必记下）"

# ── 确认执行 ─────────────────────────────────────────────────────────────
printf '\n'
warn "即将清空磁盘 ${DISK} 并安装 ${DEBIAN_LABEL}"
warn "磁盘上所有数据都会丢失，且不可恢复"
printf '\n'
if [ "$ASSUME_YES" != "1" ] && [ "$DRY_RUN" != "1" ]; then
    printf '确认继续？输入 yes 回车：'
    if [ -t 0 ]; then read -r _ans || _ans=""; else read -r _ans </dev/tty || _ans=""; fi
    [ "$_ans" = "yes" ] || die "已取消"
fi

# ── 第 4 步：先装工具（★ 必须在分区之前）────────────────────────────────
#
# ★ 实测踩坑：最初把 apk add 放在第 5 步（debootstrap 之前），结果第 4 步
#   分区时就报 `sfdisk: not found` —— 因为 Alpine 救援模式是最小系统，
#   sfdisk 属于 util-linux 包，默认没装。工具必须先装再用。
info "第 4/9 步：安装所需工具"

run apk update
run apk add --no-cache debootstrap bash coreutils util-linux e2fsprogs \
    grub grub-bios sfdisk parted openssl

# 装完立刻确认关键命令都在，缺了就直接停下来（不要等到分区时才炸）
if [ "$DRY_RUN" != "1" ]; then
    _missing=""
    for _c in sfdisk fdisk mkfs.ext4 debootstrap chroot blkid; do
        command -v "$_c" >/dev/null 2>&1 || _missing="$_missing $_c"
    done
    if [ -n "$_missing" ]; then
        die "以下命令缺失：$_missing
       请检查网络后重试：apk update && apk add util-linux e2fsprogs debootstrap"
    fi
    ok "工具已就绪（sfdisk / fdisk / mkfs.ext4 / debootstrap 等）"
fi

# ── 第 5 步：分区 + 格式化 ───────────────────────────────────────────────
info "第 5/9 步：分区并格式化 $DISK"

# ── 5.0 彻底释放磁盘占用（★ 这一步不做干净，后面一定失败）───────────────
#
# ★★ 实测踩坑（2026-10-11，用户真机 + Alpine 容器双重复现）：
#   磁盘上如果残留**旧文件系统签名**（尤其 iso9660 —— 阿里云某些救援
#   镜像会把磁盘当"光盘"用），系统会**自动把它挂载起来**。于是：
#     · sfdisk 重读分区表 → `Re-reading the partition table failed: Resource busy`
#     · mkfs.ext4        → `/dev/vda1 is apparently in use by the system;
#                            will not make a filesystem here!`
#   两条路都被堵死，重装就断在这里。**清签名（wipefs）才是根治**，
#   只 umount 不擦签名的话，系统可能立刻又把它挂回去。
#
#   顺序很重要：先解占用 → 再擦签名 → 再分区。反过来 wipefs 也会被拒。
release_disk() {
    _d="$1"

    # (1) 先按精确分区设备名卸（避免 "${_d}"* 误伤其它磁盘）
    disk_devices "$_d" | while IFS= read -r _p; do
        [ -b "$_p" ] && { umount "$_p" >/dev/null 2>&1 || true; }
    done

    # (2) 再**按挂载点**卸 —— 关键补充！`umount /dev/vda1` 在设备节点
    #     和挂载源不完全一致时（比如通过 loop / udev 别名挂的）会漏掉，
    #     必须从 /proc/mounts 里把这些设备的所有挂载点全捞出来卸干净。
    disk_mounts "$_d" | sort -r | while IFS= read -r _mp; do
        [ -n "$_mp" ] && umount "$_mp" >/dev/null 2>&1 || true
    done

    # (3) 关 swap（救援模式常把磁盘当 swap 用，会让设备一直"忙"）
    swapoff -a >/dev/null 2>&1 || true

    # (4) 停 LVM / mdraid（同样造成 Resource busy）
    command -v vgchange >/dev/null 2>&1 && { vgchange -an >/dev/null 2>&1 || true; }
    command -v mdadm    >/dev/null 2>&1 && { mdadm --stop --scan >/dev/null 2>&1 || true; }
    command -v dmsetup  >/dev/null 2>&1 && { dmsetup remove_all >/dev/null 2>&1 || true; }

    # (5) 如果是 loop 设备，先 detach（省得还占着底层文件）
    case "$_d" in
        /dev/loop*)
            losetup -d "$_d" >/dev/null 2>&1 || true
            ;;
    esac

    sleep 1
}

# ── 5.1 擦掉磁盘上所有残留签名（★ 根治 Resource busy / in use）──────────
#
# wipefs -a 会把磁盘头部所有已知文件系统签名（iso9660 / ext4 / xfs / LVM /
# RAID / swap...）一次性清掉。**不清的话，系统一发现签名就可能自动挂载，
# 于是 mkfs.ext4 永远说"设备正忙"。**
#
# 注意：部分发行版的 busybox 版 wipefs 不支持 -a，所以要加兼容判断。
wipe_disk() {
    _d="$1"
    if command -v wipefs >/dev/null 2>&1; then
        if wipefs -a "$_d" >/dev/null 2>&1; then
            return 0
        fi
        # busybox 版不支持 -a，退化成逐个签名擦
        wipefs "$_d" 2>/dev/null | awk 'NR>1 {print $1}' | while IFS= read -r _sig; do
            [ -n "$_sig" ] && wipefs -o "$_sig" "$_d" >/dev/null 2>&1 || true
        done
        return 0
    fi
    return 1
}

if [ "$DRY_RUN" = "1" ]; then
    printf '    %s[dry-run]%s 释放 %s 上所有挂载 / swap / LVM\n' "$c_ylw" "$c_rst" "$DISK"
    printf '    %s[dry-run]%s wipefs -a %s   （清掉 iso9660 等残留签名）\n' "$c_ylw" "$c_rst" "$DISK"
else
    # 严格对齐先卸净挂载再擦签规范：最多 3 轮常规释放并复查挂载表，
    # 仅在确认磁盘挂载完全清空后才擦除整盘及子分区签名；
    # 若 3 轮常规卸载仍存在活跃挂载，立即中止换装，绝不懒卸载后继续清盘写分区表。
    _round=0
    _clean_ok=0
    while [ "$_round" -lt 3 ]; do
        _round=$((_round + 1))
        info "清理磁盘占用（第 $_round 轮）"

        release_disk "$DISK"

        # 复查：挂载是否已经完全清空
        _mnt_left="$(disk_mounts "$DISK")"

        if [ -z "$_mnt_left" ]; then
            _clean_ok=1
            break
        fi

        warn "磁盘仍被挂载：$(printf '%s' "$_mnt_left" | tr '\n' ' ') —— 等待后重试常规卸载"
        sleep 2
    done

    if [ "$_clean_ok" = "1" ]; then
        info "确认磁盘挂载已清空，开始擦除整盘与子分区残留签名"
        wipe_disk "$DISK" || true
        disk_devices "$DISK" | while IFS= read -r _p; do
            if [ "$_p" != "$DISK" ] && [ -b "$_p" ]; then
                wipe_disk "$_p" || true
            fi
        done || true
        ok "磁盘已释放干净（无挂载、无残留签名）"
    else
        die "磁盘 $DISK 仍存在活跃挂载残留，卸载失败已中止换装（未擦除签名，也未写入分区表，避免破坏运行中系统）"
    fi
fi

# 等设备真正闲置下来
[ "$DRY_RUN" != "1" ] && sleep 1

# 单分区 MBR：一个从 2048 扇区开始、占满整盘的 83 类型分区。
#
# ★ 为什么用 sfdisk 而不是 fdisk：
#   fdisk 的「自动分区」靠往 stdin 喂 `,` 和 `L` 走交互流程，新版 util-linux
#   对它的接受度很不稳定（有时提示序列变了就出错，有时直接静默写错表）。
#   sfdisk 支持**参数化输入**（直接描述分区表），结果确定、可预期，
#   是所有自动化脚本应该用的方式。fdisk 只作为最后的兜底。
#
# ★ 为什么从 2048 扇区开始：这是 1MiB 对齐（2048 × 512B）。
#   老式从 63 扇区开始会破坏 SSD/云盘的 4K 对齐，性能明显下降。
if [ "$DRY_RUN" = "1" ]; then
    printf '    %s[dry-run]%s sfdisk %s  <<< ",,83,*"\n' "$c_ylw" "$c_rst" "$DISK"
else
    # 先清干净旧分区表（防止旧表残留导致 sfdisk 判断成"已存在"而跳过）
    run sh -c 'dd if=/dev/zero of="$1" bs=512 count=1 conv=notrunc 2>/dev/null || true' _ "$DISK"

    _parted_ok=0
    if printf ',,83,*\n' | sfdisk --label dos --no-reread "$DISK"; then
        _parted_ok=1
    fi

    if [ "$_parted_ok" = "0" ]; then
        warn "sfdisk 分区失败，尝试 fdisk 兜底"
        # 新版 fdisk 用 `printf` 喂交互序列确实不稳，改用 --no-reread 明确告诉它别去重读
        if printf 'o\nn\np\n1\n2048\n\n\nw\n' | fdisk --no-reread "$DISK"; then
            _parted_ok=1
        fi
    fi

    [ "$_parted_ok" = "1" ] || die "分区失败。请手动执行 fdisk $DISK 分区后再重跑本脚本"
    ok "分区表已写入（MBR，单分区）"

    # ── 让分区设备节点 /dev/xxx1 出现 ────────────────────────────────────
    #
    # ★★ 这是整个脚本**最容易失败**的一步，踩坑记录（2026-10-11 用
    #    Alpine 3.24 容器 + loop 假盘真实复现，不是推演）：
    #
    #   原方案：`partprobe || blockdev --rereadpt || hdparm -z`
    #   实测：sfdisk 写完表后会提示
    #       Re-reading the partition table failed.: Invalid argument
    #       The kernel still uses the old table.
    #   也就是说 —— **内核拒绝重读分区表**，于是 /dev/loop0p1 永远不出现，
    #   脚本在第 5 步 die「分区设备未出现」→ 用户看到的「重装不了」。
    #
    #   更细的实测结论（很重要，和直觉相反）：
    #     · 即使 partprobe **命令存在且返回 0**，节点**依然不出现**。
    #       所以"把工具装全"解决不了这个问题。
    #     · 但 /proc/partitions 和 /sys/class/block/loop0p1/dev **都已经有了**
    #       （内核其实知道这个分区，只是没帮我们建 /dev 节点）。
    #     ⇒ **唯一可靠的办法：自己用 mknod 按 sysfs 里的主:次号把节点造出来。**
    #
    #   因此下面把 mknod 提为**第一优先**，其余手段只是"顺手试一下"，
    #   试完不管成不成都要 fall through 到 mknod。
    mk_partnode() {
        _node="$1"; _disk="$2"; _pnum="$3"
        _sys_block_dir="${SYS_CLASS_BLOCK:-/sys/class/block}"

        # 写新分区表时禁用了内核重读，即使旧块设备节点已存在也必须先刷新内核分区表，
        # 避免继续沿用旧分区起止扇区或容量错位格式化导致重装失败或无法引导。
        command -v partprobe >/dev/null 2>&1 && \
            { partprobe "$_disk" >/dev/null 2>&1 || true; }
        command -v blockdev >/dev/null 2>&1 && \
            { blockdev --rereadpt "$_disk" >/dev/null 2>&1 || true; }
        command -v partx >/dev/null 2>&1 && {
            partx -u "$_disk" >/dev/null 2>&1 || true
            partx -a -n "${_pnum}:${_pnum}" "$_disk" >/dev/null 2>&1 || true
        }
        # 通知设备管理器按内核虚拟文件系统内容补全设备节点
        command -v mdev >/dev/null 2>&1 && { mdev -s >/dev/null 2>&1 || true; }
        sleep 1
        [ -b "$_node" ] && return 0

        # ---- ★ 按重载后的内核设备号手工创建块设备节点 ----
        _base="$(basename -- "$_disk")"
        # 按标准设备命名规则推导唯一分区名：数字结尾整盘（nvme/mmcblk/loop/nbd/md/rbd）加 p，其余直接拼分区号。
        case "$_base" in
            *[0-9]) _part="${_base}p${_pnum}" ;;
            *)      _part="${_base}${_pnum}" ;;
        esac
        # 延后至分区表重载并等待后再探测设备号路径，优先确认归属目标父盘的唯一分区，避免前缀重叠命中其它整盘。
        if [ -n "${SYS_BLOCK:-}" ]; then
            _sys_parent="${SYS_BLOCK}/${_base}"
        elif [ -n "${SYS_CLASS_BLOCK:-}" ]; then
            _sys_parent="${SYS_CLASS_BLOCK}/${_base}"
        else
            _sys_parent="/sys/block/${_base}"
        fi
        _sysdev=""
        if [ -f "${_sys_parent}/${_part}/dev" ] && [ -f "${_sys_parent}/${_part}/partition" ]; then
            _sysdev="${_sys_parent}/${_part}/dev"
        elif [ -f "${_sys_parent}/${_part}/dev" ]; then
            _sysdev="${_sys_parent}/${_part}/dev"
        elif [ -f "${_sys_block_dir}/${_part}/dev" ] && [ -f "${_sys_block_dir}/${_part}/partition" ]; then
            _sysdev="${_sys_block_dir}/${_part}/dev"
        elif [ -f "${_sys_block_dir}/${_part}/dev" ] && [ ! -d "${_sys_parent}" ]; then
            _sysdev="${_sys_block_dir}/${_part}/dev"
        fi
        _maj=""; _min=""
        if [ -n "$_sysdev" ] && [ -f "$_sysdev" ]; then
            _majmin="$(cat "$_sysdev" 2>/dev/null || true)"
            _maj="${_majmin%%:*}"; _min="${_majmin##*:}"
        fi
        # 内核虚拟文件系统里没有就直接读取内核分区表（/proc/partitions 第 1、2 列，仅精确匹配唯一分区名）
        if [ -z "$_maj" ] || [ -z "$_min" ]; then
            # shellcheck disable=SC2046  # 有意按空白拆成主/次设备号两个参数
            set -- $(awk -v part="$_part" '$4 == part {print $1, $2; exit}' /proc/partitions 2>/dev/null || true)
            _maj="${1:-}"; _min="${2:-}"
        fi

        case "$_maj:$_min" in
            ''|*:*[!0-9]*|*[!0-9]*:*|:*|*:) _maj=""; _min="" ;;
        esac
        if [ -n "$_maj" ] && [ -n "$_min" ] && [ "${#_maj}" -le 5 ] && [ "${#_min}" -le 5 ]; then
            # 先删掉可能存在的坏节点，再重建
            [ -e "$_node" ] && rm -f "$_node" 2>/dev/null || true
            if mknod "$_node" b "$_maj" "$_min" 2>/dev/null; then
                chmod 660 "$_node" 2>/dev/null || true
                sleep 1
                [ -b "$_node" ] && return 0
            fi
            # 创建失败（如容器设备目录受限）时换用精简工具集再试一次
            busybox mknod "$_node" b "$_maj" "$_min" 2>/dev/null || true
            sleep 1
            [ -b "$_node" ] && return 0
        fi

        return 1
    }

    # 分区号固定为 1（本脚本就是单分区）：凡以数字结尾的整盘（nvme/mmcblk/loop/nbd/md/rbd）加 p1
    _nodeprefix="$DISK"
    case "$DISK" in
        *[0-9]) _node="${DISK}p1" ;;
        *)      _node="${DISK}1"  ;;
    esac

    info "通知内核加载分区表..."
    if mk_partnode "$_node" "$DISK" 1; then
        ok "分区设备已出现：$_node"
    else
        # 再等一会儿（有些云盘/慢设备需要更久）
        _w=0
        while [ ! -b "$_node" ] && [ "$_w" -lt 15 ]; do
            sleep 1; _w=$((_w + 1))
        done
        [ -b "$_node" ] || die "分区设备 $_node 未能创建。
       分区表本身已写入成功，但内核没能识别出新分区。请手动执行：
           partx -a -n 1:1 $DISK     # 若报 Resource busy 就先 umount / swapoff -a
       成功后重新运行本脚本。"
        ok "分区设备已出现：$_node"
    fi
fi

# 确定分区设备名：
#   vdX / sdX / xvdX / hdX                  →  X1   （例如 /dev/vda → /dev/vda1）
#   nvmeXnY / mmcblkX / loopX / nbdX / mdX / rbdX 等数字结尾整盘 →  Xp1（例如 /dev/nbd0 → /dev/nbd0p1）
case "$DISK" in
    *[0-9]) ROOT_PART="${DISK}p1" ;;
    *)      ROOT_PART="${DISK}1"  ;;
esac
ok "根分区：$ROOT_PART"

if [ "$DRY_RUN" != "1" ]; then
    # 分区节点的创建在上一段（第 5 步）已经做完了，这里只做最终确认。
    # 之所以再查一次，是因为极慢的云盘可能在"创建成功"之后仍需几秒才真正可用。
    if [ ! -b "$ROOT_PART" ]; then
        _w=0
        while [ ! -b "$ROOT_PART" ] && [ "$_w" -lt 10 ]; do
            sleep 1; _w=$((_w + 1))
        done
    fi
    [ -b "$ROOT_PART" ] || die "分区设备 $ROOT_PART 未就绪，无法继续格式化。
       请手动执行 partx -a -n 1:1 $DISK 后重跑本脚本。"
    ok "分区设备已就绪：$ROOT_PART"
fi

info "格式化 $ROOT_PART 为 ext4"

# ★ 双保险：即使前面已经擦过整盘签名，分区节点**自己**也可能还带着旧签名
#   （分区表是全新的，但扇区里的残留内容不会因为"重新分区"就消失）。
#   mkfs.ext4 见到就会拒绝：
#       /dev/vda1 is apparently in use by the system;
#       will not make a filesystem here!
#   所以格式化之前，先对着**分区**再擦一次签名、再卸一次挂载。
if [ "$DRY_RUN" != "1" ]; then
    umount "$ROOT_PART" >/dev/null 2>&1 || true
    command -v wipefs >/dev/null 2>&1 && { wipefs -a "$ROOT_PART" >/dev/null 2>&1 || true; }

    if ! mkfs.ext4 -F -L debian "$ROOT_PART" 2>&1; then
        warn "格式化失败，可能仍被占用 —— 再尝试一次彻底释放后重做"
        umount "$ROOT_PART" >/dev/null 2>&1 || true
        swapoff -a >/dev/null 2>&1 || true
        command -v wipefs >/dev/null 2>&1 && { wipefs -a "$ROOT_PART" >/dev/null 2>&1 || true; }
        sleep 2
        mkfs.ext4 -F -L debian "$ROOT_PART" || die "格式化 $ROOT_PART 失败。
       请手动执行以下命令后重跑本脚本：
           umount $ROOT_PART
           swapoff -a
           wipefs -a $ROOT_PART
           mkfs.ext4 -F -L debian $ROOT_PART"
    fi
    ok "格式化完成（ext4）"
else
    run mkfs.ext4 -F -L debian "$ROOT_PART"
fi

# ── 第 6 步：debootstrap ─────────────────────────────────────────────────
info "第 6/9 步：释放 Debian 根文件系统"

# 统一目标挂载清理与退出信号守护：异常退出、中断或收尾均逆序清临时密码并卸载虚拟目录与根挂载
_TARGET_MOUNTED=0
_MOUNTED_BINDS=""

cleanup_target_mounts() {
    _ctm_rc=0
    [ -n "${MOUNT_DIR:-}" ] && [ ! -L "$MOUNT_DIR" ] || return 0
    rm -f "$MOUNT_DIR/tmp/_setup.sh" "$MOUNT_DIR/tmp/_rootpw"
    if [ ! -L "$MOUNT_DIR/usr" ] && [ ! -L "$MOUNT_DIR/usr/sbin" ] && [ ! -L "$MOUNT_DIR/usr/sbin/policy-rc.d" ]; then
        rm -f "$MOUNT_DIR/usr/sbin/policy-rc.d"
    fi
    _ctm_rem=""
    for _ctm_fs in ${_MOUNTED_BINDS:-}; do
        if umount "$MOUNT_DIR/$_ctm_fs" 2>/dev/null; then
            :
        else
            _ctm_rc=1
            _ctm_rem="${_ctm_rem:+${_ctm_rem} }${_ctm_fs}"
        fi
    done
    _MOUNTED_BINDS="$_ctm_rem"
    if [ "${_TARGET_MOUNTED:-0}" = "1" ]; then
        sync 2>/dev/null || true
        if umount "$MOUNT_DIR" 2>/dev/null; then
            _TARGET_MOUNTED=0
        else
            _ctm_rc=1
        fi
    fi
    return "$_ctm_rc"
}

_on_exit_cleanup() {
    if [ -n "${MOUNT_DIR:-}" ] && [ ! -L "$MOUNT_DIR" ] \
            && [ ! -L "$MOUNT_DIR/usr" ] && [ ! -L "$MOUNT_DIR/usr/sbin" ] \
            && [ ! -L "$MOUNT_DIR/usr/sbin/policy-rc.d" ]; then
        rm -f "$MOUNT_DIR/usr/sbin/policy-rc.d" 2>/dev/null || true
    fi
    cleanup_target_mounts || true
}

[ ! -L "$MOUNT_DIR" ] || die "挂载目录 $MOUNT_DIR 为符号链接，已拒绝挂载"
run mkdir -p "$MOUNT_DIR"
[ ! -L "$MOUNT_DIR" ] || die "挂载目录 $MOUNT_DIR 为符号链接，已拒绝挂载"
if [ "$DRY_RUN" != "1" ]; then
    trap '_on_exit_cleanup' EXIT
    trap '_on_exit_cleanup; exit 130' INT
    trap '_on_exit_cleanup; exit 143' TERM
fi
run mount "$ROOT_PART" "$MOUNT_DIR"
if [ "$DRY_RUN" != "1" ]; then
    _TARGET_MOUNTED=1
fi

info "debootstrap $DEBIAN_SUITE（从 $MIRROR，这一步最慢，请耐心等）"
run debootstrap --arch amd64 --variant=minbase \
    "$DEBIAN_SUITE" "$MOUNT_DIR" "$MIRROR"

ok "根文件系统释放完成"

# ── 决定 DNS（★ chroot 里下载和最终系统都要用，所以提前算好）──────────
# 阿里云内网 DNS 不占公网额度、解析最快；但只有确认处在阿里云内网
# （能 ping 通）时才用，否则退回公共 DNS，避免装完解析不了。
if ping -c 1 -W 2 100.100.2.136 >/dev/null 2>&1; then
    RESOLV_BODY="nameserver 100.100.2.136
nameserver 100.100.2.138"
    info "检测到阿里云内网 DNS，将使用 100.100.2.136 / 100.100.2.138"
else
    RESOLV_BODY="nameserver 223.5.5.5
nameserver 8.8.8.8"
    info "非阿里云内网环境，将使用公共 DNS 223.5.5.5 / 8.8.8.8"
fi

# ── 第 7 步：chroot 配置 ─────────────────────────────────────────────────
info "第 7/9 步：chroot 进新系统做配置"

# 把必要的虚拟文件系统挂进去，容器内命令才能正常工作；记录挂入逆序以便退出陷阱按序卸除
for fs in dev proc sys; do
    run mount --bind "/$fs" "$MOUNT_DIR/$fs"
    if [ "$DRY_RUN" != "1" ]; then
        _MOUNTED_BINDS="${fs}${_MOUNTED_BINDS:+ ${_MOUNTED_BINDS}}"
    fi
done

# 写 DNS，让 chroot 里也能联网下载（用上面算好的值）
if [ "$DRY_RUN" = "1" ]; then
    printf '    %s[dry-run]%s 写入 %s/etc/resolv.conf = %s\n' \
        "$c_ylw" "$c_rst" "$MOUNT_DIR" "$(printf '%s' "$RESOLV_BODY" | tr '\n' ' ')"
else
    [ ! -L "$MOUNT_DIR/etc/resolv.conf" ] || rm -f "$MOUNT_DIR/etc/resolv.conf"
    printf '%s\n' "$RESOLV_BODY" > "$MOUNT_DIR/etc/resolv.conf"
fi

# chroot 里执行的一整套配置（写成脚本再执行，避免嵌套引号地狱）
# Debian 12 起固件才单独归入 non-free-firmware。
APT_COMPONENTS="main contrib non-free"
[ "$DEBIAN_SUITE" = bullseye ] || APT_COMPONENTS="$APT_COMPONENTS non-free-firmware"
BODY=$(cat <<CHROOT_EOF
set -eu
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# 换镜像源（与 --mirror / MIRROR、SECURITY_MIRROR 一致）
cat > /etc/apt/sources.list <<APT_EOF
deb ${MIRROR} ${DEBIAN_SUITE} ${APT_COMPONENTS}
deb ${MIRROR} ${DEBIAN_SUITE}-updates ${APT_COMPONENTS}
deb ${SECURITY_MIRROR} ${DEBIAN_SUITE}-security ${APT_COMPONENTS}
APT_EOF

apt-get update -qq

# 按发行代号显式安装动态地址客户端：禁装推荐依赖会跳过传统网卡管理器自带的动态地址包，
# 导致云主机重启后无法通过动态地址联网而失联（兼容自动回退）。
case "${DEBIAN_SUITE}" in
    trixie)
        _dhcp_pkg="dhcpcd-base"
        _dhcp_fallback="isc-dhcp-client"
        ;;
    *)
        _dhcp_pkg="isc-dhcp-client"
        _dhcp_fallback="dhcpcd-base"
        ;;
esac

# 装最小化所需：云内核 + 引导 + 远程登录 + 基础网络与动态地址客户端
if ! apt-get install -y --no-install-recommends \\
    linux-image-cloud-amd64 \\
    grub-pc \\
    openssh-server \\
    systemd-sysv \\
    ifupdown \\
    "\${_dhcp_pkg}" \\
    iproute2 \\
    ca-certificates \\
    curl \\
    wget \\
    tzdata; then
    apt-get install -y --no-install-recommends \\
        linux-image-cloud-amd64 \\
        grub-pc \\
        openssh-server \\
        systemd-sysv \\
        ifupdown \\
        "\${_dhcp_fallback}" \\
        iproute2 \\
        ca-certificates \\
        curl \\
        wget \\
        tzdata
fi

# 时区（先确认 zoneinfo 存在，避免创建悬空 /etc/localtime 符号链接）
if [ -f "/usr/share/zoneinfo/${TIMEZONE}" ]; then
    ln -snf "/usr/share/zoneinfo/${TIMEZONE}" /etc/localtime
    echo "${TIMEZONE}" > /etc/timezone
fi

# 主机名
echo "${HOSTNAME}" > /etc/hostname
printf '127.0.0.1\\tlocalhost\\n127.0.1.1\\t%s\\n' "${HOSTNAME}" > /etc/hosts

# root 密码 + 允许 root 登录
# 密码不能直接展开进这段脚本：含 \$、反引号或引号时会被当命令执行或设错密码。
# 由外层用 printf 原样写进单独文件，这里只读文件。
chpasswd < /tmp/_rootpw
rm -f /tmp/_rootpw
if [ -f /etc/ssh/sshd_config ]; then
    sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
    sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
fi
grep -qE '^[[:space:]]*PermitRootLogin[[:space:]]+yes([[:space:]]|\$)' /etc/ssh/sshd_config 2>/dev/null || printf '\\nPermitRootLogin yes\\n' >> /etc/ssh/sshd_config
grep -qE '^[[:space:]]*PasswordAuthentication[[:space:]]+yes([[:space:]]|\$)' /etc/ssh/sshd_config 2>/dev/null || printf 'PasswordAuthentication yes\\n' >> /etc/ssh/sshd_config

# 启用 ssh 开机自启（Debian 用 systemd）
systemctl enable ssh >/dev/null 2>&1 || true

# 生成 fstab（判空防写出无效 UUID= 导致重启失联）
ROOT_UUID=\$(blkid -s UUID -o value "${ROOT_PART}")
[ -n "\${ROOT_UUID}" ] || { echo "无法读取根分区 ${ROOT_PART} 的 UUID" >&2; exit 1; }
cat > /etc/fstab <<FSTAB_EOF
UUID=\${ROOT_UUID} / ext4 defaults,errors=remount-ro 0 1
FSTAB_EOF

apt-get clean
rm -rf /var/lib/apt/lists/*
CHROOT_EOF
)

# 在封闭根环境装包前屏蔽服务守护进程自动启动，防止远程登录服务等包抢占端口报错中断或占句柄致卸载失败
install_chroot_policy_rcd() {
    _prc_root="$1"
    [ -n "$_prc_root" ] && [ ! -L "$_prc_root" ] && [ -d "$_prc_root" ] \
        || die "挂载目录 ${_prc_root} 不存在或为符号链接，已拒绝写入 policy-rc.d"
    [ ! -L "$_prc_root/usr" ] \
        || die "目录 ${_prc_root}/usr 为符号链接，已拒绝写入 policy-rc.d"
    [ ! -L "$_prc_root/usr/sbin" ] \
        || die "目录 ${_prc_root}/usr/sbin 为符号链接，已拒绝写入 policy-rc.d"
    mkdir -p "$_prc_root/usr/sbin"
    [ ! -L "$_prc_root/usr/sbin" ] && [ -d "$_prc_root/usr/sbin" ] \
        || die "目录 ${_prc_root}/usr/sbin 无效或为符号链接，已拒绝写入 policy-rc.d"
    _prc_file="${_prc_root}/usr/sbin/policy-rc.d"
    [ ! -L "$_prc_file" ] \
        || die "文件 ${_prc_file} 为符号链接，已拒绝写入"
    ( umask 022; printf '#!/bin/sh\nexit 101\n' > "$_prc_file" ) \
        || die "写入 ${_prc_file} 失败"
    chmod 0755 "$_prc_file" || { rm -f "$_prc_file"; die "设置 ${_prc_file} 权限失败"; }
}

if [ "$DRY_RUN" = "1" ]; then
    printf '    %s[dry-run]%s chroot 配置脚本内容：\n' "$c_ylw" "$c_rst"
    printf '%s\n' "$BODY" | sed 's/^/        /'
else
    install_chroot_policy_rcd "$MOUNT_DIR"
    trap '_on_exit_cleanup' EXIT
    trap '_on_exit_cleanup; exit 130' INT
    trap '_on_exit_cleanup; exit 143' TERM
    rm -f "$MOUNT_DIR/tmp/_setup.sh" "$MOUNT_DIR/tmp/_rootpw"
    ( umask 077; printf '%s\n' "$BODY" > "$MOUNT_DIR/tmp/_setup.sh" )
    ( umask 077; printf 'root:%s\n' "$ROOT_PWD" > "$MOUNT_DIR/tmp/_rootpw" )
    _chroot_rc=0
    chroot "$MOUNT_DIR" /bin/sh /tmp/_setup.sh || _chroot_rc=$?
    if [ ! -L "$MOUNT_DIR/usr" ] && [ ! -L "$MOUNT_DIR/usr/sbin" ] && [ ! -L "$MOUNT_DIR/usr/sbin/policy-rc.d" ]; then
        rm -f "$MOUNT_DIR/usr/sbin/policy-rc.d"
    fi
    rm -f "$MOUNT_DIR/tmp/_setup.sh" "$MOUNT_DIR/tmp/_rootpw"
    [ "$_chroot_rc" -eq 0 ] || die "chroot 配置失败（退出码 ${_chroot_rc}），已清理临时密码文件"
    ok "chroot 配置完成"
fi

# ── 第 8 步：网络配置 + swap ─────────────────────────────────────────────
info "第 8/9 步：写网络配置"

# 当前地址不是 DHCP 拿到的（救援系统里手工 ip addr add），新系统写 DHCP 必然失联
# （2026-11-04 修）。ip addr 对 DHCP 地址标 dynamic；没有这个标记就照当前值写静态。
if ip -4 addr show "$MAIN_IFACE" 2>/dev/null | grep 'inet ' | grep -q dynamic; then
    NET_STANZA="iface ${MAIN_IFACE} inet dhcp"
else
    NET_STANZA="iface ${MAIN_IFACE} inet static
    address ${MAIN_IP}/${MAIN_CIDR}
    gateway ${MAIN_GATE}"
    warn "当前 IPv4 不是 DHCP 获得的，新系统写入静态地址 ${MAIN_IP}/${MAIN_CIDR} 网关 ${MAIN_GATE}"
fi

NET_CFG=$(cat <<NET_EOF
# 由 alpine2debian.sh 生成
# 与阿里云官方 Debian 12 镜像保持一致的开头，方便以后往里加接口
source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

auto ${MAIN_IFACE}
${NET_STANZA}
NET_EOF
)

if [ "$DRY_RUN" = "1" ]; then
    printf '    %s[dry-run]%s /etc/network/interfaces：\n%s\n' "$c_ylw" "$c_rst" "$NET_CFG"
else
    [ ! -L "$MOUNT_DIR/etc/network/interfaces" ] || rm -f "$MOUNT_DIR/etc/network/interfaces"
    printf '%s\n' "$NET_CFG" > "$MOUNT_DIR/etc/network/interfaces"
    ok "网络配置已写入：$(printf '%s' "$NET_STANZA" | head -n1)"
fi

if [ "$SWAP_MB" -gt 0 ]; then
    info "创建 ${SWAP_MB}MB swap 文件"
    if [ "$DRY_RUN" != "1" ]; then
        [ ! -L "$MOUNT_DIR/swapfile" ] || rm -f "$MOUNT_DIR/swapfile"
        if ! dd if=/dev/zero of="$MOUNT_DIR/swapfile" bs=1M count="$SWAP_MB" status=none \
                || ! chmod 600 "$MOUNT_DIR/swapfile" \
                || ! chroot "$MOUNT_DIR" mkswap /swapfile >/dev/null; then
            rm -f "$MOUNT_DIR/swapfile"
            die "创建 ${SWAP_MB}MB swap 文件失败（可能磁盘空间不足），请调小 SWAP_MB 后重试"
        fi
        [ ! -L "$MOUNT_DIR/etc/fstab" ] || die "$MOUNT_DIR/etc/fstab 为符号链接，已拒绝追加 swap 条目"
        printf '/swapfile none swap sw 0 0\n' >> "$MOUNT_DIR/etc/fstab"
        ok "swap 已创建并写入 fstab"
    fi
else
    info "SWAP_MB=0，不创建 swap（对齐最小化系统）"
fi

# 固定经典网卡命名：在刷新引导菜单前幂等写入内核参数，防止重启后网卡改名为 ens*/enp* 失联
ensure_grub_classic_ifnames() {
    _grub_cfg="$1"
    [ -n "$_grub_cfg" ] && [ ! -L "$_grub_cfg" ] && [ -f "$_grub_cfg" ] \
        || die "引导配置文件 ${_grub_cfg} 不存在或为符号链接，已拒绝修改"
    _grub_dir="$(dirname -- "$_grub_cfg")"
    [ ! -L "$_grub_dir" ] && [ -d "$_grub_dir" ] \
        || die "引导配置目录 ${_grub_dir} 不存在或为符号链接，已拒绝修改"
    _grub_tmp="$(umask 077 && mktemp "${_grub_cfg}.XXXXXX")" \
        || die "无法创建引导配置临时文件"
    if ! awk '
        function has_tok(s, tok) {
            return ((" " s " ") ~ (" " tok " "))
        }
        BEGIN {
            found = 0
            sq = sprintf("%c", 39)
        }
        /^[[:space:]]*GRUB_CMDLINE_LINUX=/ {
            found = 1
            raw = $0
            sub(/^[[:space:]]*GRUB_CMDLINE_LINUX=/, "", raw)
            sub(/^[[:space:]]+/, "", raw)
            q = ""
            val = ""
            tail = ""
            if (substr(raw, 1, 1) == "\"") {
                q = "\""
                close_pos = 0
                esc = 0
                for (i = 2; i <= length(raw); i++) {
                    ch = substr(raw, i, 1)
                    if (esc) {
                        esc = 0
                    } else if (ch == "\\") {
                        esc = 1
                    } else if (ch == "\"") {
                        close_pos = i
                        break
                    }
                }
                if (close_pos > 0) {
                    val = substr(raw, 2, close_pos - 2)
                    tail = substr(raw, close_pos + 1)
                } else {
                    val = substr(raw, 2)
                }
            } else if (substr(raw, 1, 1) == sq) {
                q = sq
                idx = index(substr(raw, 2), sq)
                if (idx > 0) {
                    val = substr(raw, 2, idx - 1)
                    tail = substr(raw, idx + 2)
                } else {
                    val = substr(raw, 2)
                }
            } else {
                if (match(raw, /(^|[[:space:]]+)#.*$/)) {
                    tail = substr(raw, RSTART)
                    val = substr(raw, 1, RSTART - 1)
                } else {
                    val = raw
                }
            }
            sub(/^[[:space:]]+/, "", val)
            sub(/[[:space:]]+$/, "", val)
            if (tail !~ /^[[:space:]]*#/) {
                tail = ""
            }
            if (!has_tok(val, "net\\.ifnames=0")) {
                val = (val == "" ? "net.ifnames=0" : val " net.ifnames=0")
            }
            if (!has_tok(val, "biosdevname=0")) {
                val = (val == "" ? "biosdevname=0" : val " biosdevname=0")
            }
            if (q != "") {
                print "GRUB_CMDLINE_LINUX=" q val q tail
            } else {
                print "GRUB_CMDLINE_LINUX=\"" val "\"" tail
            }
            next
        }
        { print }
        END {
            if (!found) {
                print "GRUB_CMDLINE_LINUX=\"net.ifnames=0 biosdevname=0\""
            }
        }
    ' "$_grub_cfg" > "$_grub_tmp"; then
        rm -f -- "$_grub_tmp"
        die "写入引导内核参数失败（${_grub_cfg}）"
    fi
    chmod 644 "$_grub_tmp" 2>/dev/null || true
    if [ -L "$_grub_cfg" ]; then
        rm -f -- "$_grub_tmp"
        die "引导配置文件 ${_grub_cfg} 变为符号链接，已中止替换"
    fi
    mv -f -- "$_grub_tmp" "$_grub_cfg" || {
        rm -f -- "$_grub_tmp"
        die "替换引导配置文件 ${_grub_cfg} 失败"
    }
}

# ── 第 9 步：装 GRUB ─────────────────────────────────────────────────────
info "第 9/9 步：安装 GRUB 引导（BIOS 模式）"

if [ "$DRY_RUN" = "1" ]; then
    case "${MAIN_IFACE:-}" in
        eth[0-9]*[!0-9]*) ;;
        eth[0-9]*)
            printf '    %s[dry-run]%s 写入 %s/etc/default/grub：GRUB_CMDLINE_LINUX 追加 net.ifnames=0 biosdevname=0\n' "$c_ylw" "$c_rst" "$MOUNT_DIR"
            ;;
    esac
    printf '    %s[dry-run]%s grub-install --target=i386-pc %s\n' "$c_ylw" "$c_rst" "$DISK"
else
    # BIOS 模式装 GRUB 到磁盘 MBR
    chroot "$MOUNT_DIR" grub-install --target=i386-pc --recheck "$DISK" || {
        err "GRUB 安装失败，请检查 $DISK 是否为有效的 BIOS 引导目标"
        die "中止，磁盘已改动但未装引导 —— 请勿重启，先排查"
    }
    # 仅当前主网卡为经典 eth* 命名时才写入经典命名参数，防止对 ens*/enp* 网卡强切导致重启失联
    case "${MAIN_IFACE:-}" in
        eth[0-9]*[!0-9]*) ;;
        eth[0-9]*)
            ensure_grub_classic_ifnames "$MOUNT_DIR/etc/default/grub"
            ;;
    esac
    chroot "$MOUNT_DIR" update-grub >/dev/null 2>&1 || chroot "$MOUNT_DIR" grub-mkconfig -o /boot/grub/grub.cfg
    [ -s "$MOUNT_DIR/boot/grub/grub.cfg" ] || die "GRUB 配置文件生成失败（/boot/grub/grub.cfg 为空），请勿重启"
    ok "GRUB 已安装到 $DISK"
fi

# ── 收尾：卸载 ───────────────────────────────────────────────────────────
info "卸载新系统文件系统"
if [ "$DRY_RUN" != "1" ]; then
    if ! cleanup_target_mounts; then
        die "卸载新系统挂载点 $MOUNT_DIR 或虚拟文件系统失败，已拒绝自动重启，请先排查残留挂载"
    fi
    trap - EXIT INT TERM
fi

printf '\n'
ok "全部完成！"
printf '\n'
info "接下来："
printf '    1. 执行 reboot 重启\n'
printf '    2. 等待 3~5 分钟\n'
printf '    3. 用新密码 SSH 登录：ssh root@<公网IP>\n'
printf '    4. 验证：cat /etc/os-release  应显示 %s\n' "$DEBIAN_LABEL"
printf '\n'

if [ "$DRY_RUN" = "1" ]; then
    warn "这是预演模式，未做任何改动。去掉 --dry-run 才会真正执行。"
else
    if [ "$ASSUME_YES" = "1" ]; then
        info "非交互模式，自动重启"
        run reboot
    else
        printf '现在重启吗？输入 reboot 回车立即重启，或直接按 Ctrl+C 稍后手动重启：'
        if [ -t 0 ]; then read -r _rb || _rb=""; else read -r _rb </dev/tty || _rb=""; fi
        if [ "$_rb" = "reboot" ]; then
            info "重启中..."
            reboot
        else
            warn "未自动重启。请手动执行 reboot 使新系统生效。"
        fi
    fi
fi
