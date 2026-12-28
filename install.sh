#!/usr/bin/env bash
# ==============================================================================
# Hysteria 2 全功能生产级一键部署与管理脚本
# GitHub: https://github.com/yys9253462-gif/hysteria2-installer
# Author: Yanshan (yys9253462-gif)
# ==============================================================================

set -eo pipefail
umask 077

# 终端色彩
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

HY2_DIR="/etc/hysteria"
HY2_CONFIG="${HY2_DIR}/config.yaml"
HY2_BIN="/usr/local/bin/hysteria"
HY2_SERVICE="/etc/systemd/system/hysteria-server.service"
HY2_CERT_DIR="${HY2_DIR}/cert"
HY2_META_FILE="${HY2_DIR}/client_meta.json"
HY2_SUB_PORT=""   # 由 select_subscription_port() 动态分配；空值表示"尚未确定"
# Hysteria 服务端日志级别（debug|info|warn|error）。默认 info（2026-11-03 由 error 改回）：
# 官方核心没有 /online/ips，计量模块要从 journal 里的 INFO 级 `client connected /
# client disconnected` 重建在线 IP；error 级下这些行全没了，在线 IP 一律「未知」，
# 设备上限退回 /auth 的 180 秒窗口（第二台设备 3 分钟后就能连）。SE 节点实测确认。
# 嫌日志多可 export HY2_LOG_LEVEL=warn/error，但那样只适合带 /online/ips 的定制核心。
# 写成 systemd drop-in（环境变量 HYSTERIA_LOG_LEVEL，hysteria 官方支持），不改主单元。
HY2_LOG_LEVEL_EXPLICIT="${HY2_LOG_LEVEL:+1}"
HY2_LOG_LEVEL="${HY2_LOG_LEVEL:-info}"
HY2_LOG_DROPIN="/etc/systemd/system/hysteria-server.service.d/loglevel.conf"

# ---- AmneziaWG (AWG) ----
# 引擎逻辑全部在 awgctl.sh 里，本脚本只做交互封装。
AWG_REPO="yys9253462-gif/hysteria2-installer"
AWG_CTL_BIN="/usr/local/bin/hy2-awgctl"
AWG_DIR="/etc/amnezia/amneziawg"
AWG_LINK="awg0"
AWG_CONFIG="${AWG_DIR}/${AWG_LINK}.conf"
AWG_META_FILE="${AWG_DIR}/awg_meta.json"
AWG_PEERS_FILE="${AWG_DIR}/awg_peers.json"
AWG_SERVICE="/etc/systemd/system/amneziawg-server.service"
# 规避 Hysteria2 端口跳跃区间(20000-40000) 与 WireGuard 默认端口(51820)
AWG_PORT_MIN=50000
AWG_PORT_MAX=59000

# ---- GitHub API token（可选）----
# 匿名 API 每 IP 每小时 60 次，同机其它程序会耗光它。存在 token 文件时，
# 只给发往 https://api.github.com/ 的 curl 加 Authorization；token 经进程替换
# 以 `-H @文件` 传入，不出现在命令行参数里（ps 看不到）。镜像与下载站不带。
HY2_GITHUB_TOKEN_FILE="${HY2_DIR}/github-token"
curl() {
    local _a _tok=""
    for _a in "$@"; do
        case "$_a" in
            https://api.github.com/*)
                if [[ -v HY2_GITHUB_TOKEN_FILE && -n "$HY2_GITHUB_TOKEN_FILE" && ! -L "$HY2_GITHUB_TOKEN_FILE" ]] && [[ -f "$HY2_GITHUB_TOKEN_FILE" && -r "$HY2_GITHUB_TOKEN_FILE" ]]; then
                    _tok="$(tr -d '[:space:]' < "$HY2_GITHUB_TOKEN_FILE")"
                fi
                break ;;
        esac
    done
    if ( export LC_ALL=C; [[ "$_tok" =~ ^[A-Za-z0-9_]{20,255}$ ]] ); then
        command curl -H @<(printf 'Authorization: Bearer %s\n' "$_tok") "$@"
    else
        command curl "$@"
    fi
}

log_info() { echo -e "${GREEN}[INFO]${PLAIN} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${PLAIN} $1"; }
log_err()  { echo -e "${RED}[ERROR]${PLAIN} $1"; }
log_step() { echo -e "${CYAN}==>${PLAIN} ${BLUE}$1${PLAIN}"; }

# ==============================================================================
# 下载完整性校验（2026-10-27）
# ------------------------------------------------------------------------------
# 下载任何上游二进制/脚本的固定顺序：
#   1) 先解析出**确定的版本**与**确定的架构**（不依赖浮动 latest 下载）；
#   2) 从该版本的**官方**发布取校验清单（hashes.txt / checksums.txt / *.dgst）；
#   3) 按**精确资产名**解析出唯一 SHA256；
#   4) 下载到私有临时目录（mktemp -d），先校验、再解包/替换/执行。
#
# 下面这些情况一律 fail-closed（返回非 0，绝不"跳过校验继续装"）：
#   * 清单取不到 / 清单为空 / 清单里没有该资产；
#   * 同一资产在清单里匹配到多条（可能被人为注入）；
#   * 摘要不是 64 位十六进制；
#   * 下载内容与摘要不一致。
#
# 第三方镜像**不能**提供可信摘要：只有先从官方取得预期摘要，才允许把镜像
# 当作传输候选，且内容必须与官方摘要逐字节一致。
# 同源摘要只能证明"与官方发布一致"，不构成独立签名，挡不住官方发布本身被替换。
# ==============================================================================

# 计算文件 SHA256（小写十六进制）；文件不可读返回 1。
hy2_sha256_file() {
    [[ -f "${1:-}" ]] || return 1
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
}

# 校验文件 SHA256 是否等于预期值；预期值格式非法即失败。
hy2_verify_sha256() {
    local got
    ( export LC_ALL=C; [[ "${2:-}" =~ ^[0-9a-f]{64}$ ]] ) || return 1
    got="$(hy2_sha256_file "$1")" || return 1
    [[ -n "$got" && "$got" == "$2" ]]
}

# 从 `<sha256>  <name>` 形式的清单里取唯一匹配资产的摘要。
# 兼容：行尾 CRLF、`*name`、`./name`、`build/name`（按 basename 兜底匹配）。
# 无匹配 / 多条匹配 / 摘要畸形 => 返回 1。
hy2_manifest_sha256() {
    local manifest="${1:-}" asset="${2:-}"
    local line digest name base count=0 found=""
    [[ -n "$asset" && -f "$manifest" && -r "$manifest" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" ]] && continue
        [[ "$line" == \#* ]] && continue
        [[ "$line" == *[[:space:]]* ]] || continue          # 畸形行：缺少分隔符
        digest="${line%%[[:space:]]*}"
        name="${line#*[[:space:]]}"
        name="${name#"${name%%[![:space:]]*}"}"             # 去掉前导空白
        name="${name%$'\r'}"
        name="${name#\*}"
        while [[ "$name" == ./* ]]; do
            name="${name#./}"
        done
        base="${name##*/}"
        [[ "$name" == "$asset" || "$base" == "$asset" ]] || continue
        digest="$(printf '%s' "$digest" | tr 'A-F' 'a-f')"
        ( export LC_ALL=C; [[ "$digest" =~ ^[0-9a-f]{64}$ ]] ) || return 1        # 匹配到但摘要畸形
        count=$((count + 1))
        found="$digest"
    done < "$manifest"
    [[ $count -eq 1 && -n "$found" ]] || return 1
    printf '%s\n' "$found"
}

# 从 Xray 的 `.dgst` 里取 SHA2-256（格式：`SHA2-256= <hex>`）。
# 只认 SHA2-256，绝不拿 MD5/SHA1 当校验依据；缺失或重复 => 返回 1。
hy2_dgst_sha256() {
    local dgst="${1:-}" line key value digest count=0 found=""
    [[ -f "$dgst" && -r "$dgst" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ "$line" == *=* ]] || continue
        key="${line%%=*}"
        value="${line#*=}"
        key="$(printf '%s' "$key" | tr -d '[:space:]' | tr 'a-z' 'A-Z')"
        [[ "$key" == "SHA2-256" || "$key" == "SHA2_256" ]] || continue
        digest="$(printf '%s' "$value" | tr -d '[:space:]' | tr 'A-F' 'a-f')"
        ( export LC_ALL=C; [[ "$digest" =~ ^[0-9a-f]{64}$ ]] ) || return 1
        count=$((count + 1))
        found="$digest"
    done < "$dgst"
    [[ $count -eq 1 && -n "$found" ]] || return 1
    printf '%s\n' "$found"
}

# 下载校验清单到 $2（仅取文本，不做任何执行）；失败时向 stderr 输出精简诊断摘要。
hy2_fetch_manifest() {
    local _errf="" _rc=0 _msg=""
    _errf="$(umask 077; mktemp 2>/dev/null)" || _errf=""
    if [[ -n "$_errf" ]]; then
        trap 'trap - RETURN; rm -f -- "${_errf:-}"' RETURN
    fi
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 15 --max-time 30 --max-filesize 2097152 --retry 2 --retry-delay 2 \
            -o "${2:-}" "${1:-}" 2>"${_errf:-/dev/null}"; then
        _rc=$?
        if [[ -n "$_errf" && -s "$_errf" ]]; then
            _msg="$(tr '\r\n' '  ' < "$_errf" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        fi
        printf '校验清单下载诊断(rc=%d%s)\n' "$_rc" "${_msg:+: $_msg}" >&2
        return "$_rc"
    fi
}

# 下载清单并解析出资产摘要：$1=清单 URL $2=精确资产名 $3=临时工作目录。
hy2_expected_sha256() {
    local out="${3:-}/.checksums"
    [[ -n "${3:-}" && -d "$3" ]] || return 1
    hy2_fetch_manifest "$1" "$out" || return 1
    hy2_manifest_sha256 "$out" "$2"
}

# 计算 git blob sha1（`sha1("blob <len>\0" + content)`）。
# GitHub contents API 返回的 sha 就是这个值 —— 注意它**不等于**文件的 sha1，
# 少写 blob 头会永远对不上。
hy2_git_blob_sha() {
    local f="${1:-}" size
    [[ -f "$f" ]] || return 1
    size="$(wc -c < "$f" | tr -d '[:space:]')"
    [[ "$size" =~ ^[0-9]+$ ]] || return 1
    { printf 'blob %s\0' "$size"; cat -- "$f"; } | sha1sum | awk '{print $1}'
}

# 拒绝含绝对路径、`..`、反斜杠、空清单或链接/特殊文件成员的 tar 包（防路径穿越与符号链接逃逸）。
hy2_tar_listing_safe() {
    local member clean listing vlisting vline
    [[ -f "${1:-}" ]] || return 1
    # 从 stdin 读包：GNU tar 会把带冒号的路径（如 Windows 盘符）当成远程主机。
    # 读不出清单或清单为空必须判为不安全（fail-closed），否则损坏或异常的包会被放行。
    listing="$(tar -tzf - <"$1" 2>/dev/null)" || return 1
    [[ -n "$listing" ]] || return 1
    while IFS= read -r member; do
        member="${member%$'\r'}"
        clean="$member"
        while [[ "$clean" == ./* ]]; do clean="${clean#./}"; done
        [[ "$member" =~ [[:cntrl:]] ]] && return 1
        case "$member" in
            /*|*\\*|*:* ) return 1 ;;
        esac
        case "$clean" in
            ""|/*|..|../*|*/../*|*/.. ) return 1 ;;
        esac
    done <<<"$listing"
    vlisting="$(tar -tvzf - <"$1" 2>/dev/null)" || return 1
    [[ -n "$vlisting" ]] || return 1
    while IFS= read -r vline; do
        case "$vline" in
            -*|d*) ;;
            *) return 1 ;;
        esac
    done <<<"$vlisting"
    return 0
}

# 在包内查找与 $2 唯一同名的成员，输出**包内实际成员名**（可能是 ./name）。
# 先捕获 tar 清单并校验退出码，拒绝截断损坏包与同名重复成员。
hy2_tar_find_member() {
    local listing member hit="" count=0
    [[ -f "${1:-}" ]] || return 1
    listing="$(tar -tzf - <"$1" 2>/dev/null)" || return 1
    while IFS= read -r member; do
        member="${member%$'\r'}"
        if [[ "${member#./}" == "$2" ]]; then
            count=$((count + 1))
            hit="$member"
        fi
    done <<<"$listing"
    [[ "$count" -eq 1 ]] || return 1
    printf '%s\n' "$hit"
}

# 把 HY2_ARCH 映射成 Hysteria 官方资产后缀。
# ⚠️ 上游**没有** hysteria-linux-armv7，armv7 机器要用 hysteria-linux-arm
#    （实测 armv7 的 URL 404，arm 存在）。旧的 armv7 映射是已证实的缺陷。
hy2_core_asset_arch() {
    case "${1:-}" in
        amd64) echo amd64 ;;
        arm64) echo arm64 ;;
        armv7) echo arm ;;
        *) return 1 ;;
    esac
}

# ==============================================================================
# acme.sh 获取与校验（2026-10-27）
# ------------------------------------------------------------------------------
# 旧实现是 `curl https://get.acme.sh | sh`：下载即执行，没有任何内容校验，
# 而 get.acme.sh 自己还会再去 raw 拉 master 分支的 acme.sh 执行 —— 整条链路
# 全是"浮动的、未校验的远程代码"。
#
# 现在的做法（信任根 = GitHub 官方 API + raw 的 TLS，且固定到 commit）：
#   1) GitHub API 解析 acmesh-official/acme.sh 的 master 为 **40 位 commit**；
#   2) 取该 commit 的 **官方 git tree**（recursive），逐路径得到预期 blob 身份；
#   3) 只下载**本次真正会执行/安装**的文件到私有临时目录：
#        acme.sh、dnsapi/dns_cf.sh、dnsapi/dns_ali.sh、dnsapi/dns_duckdns.sh
#      每个文件都必须满足 sha1("blob <len>\0"+content) == 官方 tree 里的 blob；
#   4) 全部通过后，才在临时目录里执行 `./acme.sh --install` 安装。
#
# 为什么是逐文件而不是下 tar.gz：
#   * 归档解包要额外防路径穿越/链接/危险成员，且"只验入口"会放过 dnsapi 等
#     真正会被 source 的代码；逐文件校验天然不存在解包面。
#   * 只取 4 个文件，校验范围与执行范围一致（不多验、也不少验）。
# 不提供任何镜像/无摘要 fallback；任何一步失败都直接失败并给出可读原因。
# 上游 acme.sh 没有独立签名（无 cosign/minisign），同源元数据挡不住
# GitHub 仓库/账号本身被替换 —— 这是本方案明确的边界。
# ==============================================================================

HY2_ACME_REPO="acmesh-official/acme.sh"
# 只包含本项目会执行的入口与三个 DNS 插件（dns_cf / dns_ali / dns_duckdns）。
HY2_ACME_FILES="acme.sh dnsapi/dns_cf.sh dnsapi/dns_ali.sh dnsapi/dns_duckdns.sh"
# 已有安装核验通过后记录实际比对的 commit（仅用于日志/后续提示，不参与校验）。
HY2_ACME_VERIFIED_COMMIT=""
# 本机记录"这份 acme.sh 是按哪个 commit 校验安装的"，位于 acme.sh home 内。
# 自动升级已关闭，所以安装后文件不会再变；以后核验必须对比**这个** commit，
# 而不是当时的上游 master —— master 一前进，旧安装就永远对不上了。
HY2_ACME_PIN_NAME=".hy2-pinned-commit"

# 把校验所用 commit 写进 $1/.hy2-pinned-commit（原子替换，600）。
hy2_acme_record_pin() {
    local home="${1:-}" commit="${2:-}" tmp=""
    trap 'trap - RETURN; rm -f -- "${tmp:-}"' RETURN
    [[ -n "$home" && -d "$home" ]] || return 1
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || return 1
    tmp="$(mktemp "${home}/${HY2_ACME_PIN_NAME}.XXXXXX")" || return 1
    if printf '%s\n' "$commit" > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "${home}/${HY2_ACME_PIN_NAME}"; then
        tmp=""
        return 0
    fi
    rm -f -- "$tmp"
    tmp=""
    return 1
}

# 读 $1/.hy2-pinned-commit；文件不存在返回 2（旧安装），内容非法返回 1。
hy2_acme_read_pin() {
    local f="${1:-}/${HY2_ACME_PIN_NAME}" commit
    [[ -e "$f" ]] || return 2
    [[ -f "$f" && ! -L "$f" ]] || return 1
    commit="$(head -n1 "$f" 2>/dev/null | tr -d '[:space:]')"
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || return 1
    printf '%s
' "$commit"
}

# 路径必须是仓库内相对路径：拒绝绝对路径、`..`/`.` 组件、反斜杠、空段、以 `-` 开头。
hy2_acme_path_safe() {
    local p="${1:-}"
    [[ -n "$p" ]] || return 1
    [[ "$p" != /* ]] || return 1
    [[ "$p" != *\\* ]] || return 1
    [[ "$p" != -* ]] || return 1
    [[ "$p" != *//* ]] || return 1
    [[ "/$p/" != *"/../"* ]] || return 1
    [[ "/$p/" != *"/./"* ]] || return 1
    ( export LC_ALL=C; [[ "$p" =~ ^[A-Za-z0-9._/-]+$ ]] ) || return 1
    return 0
}

# 解析 acme.sh 的 master 为固定 40 位 commit；失败返回 1（绝不回退浮动分支）。
hy2_acme_pin_commit() {
    local json sha
    command -v jq >/dev/null 2>&1 || return 1
    json="$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 15 --max-time 30 --max-filesize 4194304 --retry 2 \
        -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/${HY2_ACME_REPO}/commits/master" 2>/dev/null)" || return 1
    sha="$(printf '%s' "$json" | jq -r '.sha // empty' 2>/dev/null)" || return 1
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
    printf '%s\n' "$sha"
}

# 取固定 commit 的官方递归 tree（JSON）；truncated 视为失败（列表不完整）。
hy2_acme_tree_json() {
    local commit="${1:-}" json
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || return 1
    command -v jq >/dev/null 2>&1 || return 1
    json="$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 15 --max-time 60 --max-filesize 4194304 --retry 2 \
        -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/${HY2_ACME_REPO}/git/trees/${commit}?recursive=1" 2>/dev/null)" || return 1
    [[ "$(printf '%s' "$json" | jq -r '.truncated // false' 2>/dev/null)" == "false" ]] || return 1
    printf '%s\n' "$json"
}

# 从 tree JSON 取某个路径的预期 blob；路径必须唯一、type=blob、mode 是普通文件。
# 拒绝 submodule（type=commit）与符号链接（mode 120000）。
hy2_acme_blob_for_path() {
    local json="${1:-}" path="${2:-}" line type mode sha
    [[ -n "$json" && -n "$path" ]] || return 1
    hy2_acme_path_safe "$path" || return 1
    command -v jq >/dev/null 2>&1 || return 1
    line="$(printf '%s' "$json" | jq -r --arg p "$path" '
        [ .tree[]? | select(.path == $p) ] as $m
        | if ($m | length) == 1
          then ($m[0].type + " " + ($m[0].mode | tostring) + " " + $m[0].sha)
          else "" end' 2>/dev/null)" || return 1
    [[ -n "$line" ]] || return 1
    read -r type mode sha <<<"$line"
    [[ "$type" == "blob" ]] || return 1
    [[ "$mode" == "100644" || "$mode" == "100755" ]] || return 1
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
    printf '%s\n' "$sha"
}

# 下载固定 commit 的单个文件并比对 git blob 身份；不匹配则删除并返回 1。
hy2_acme_fetch_verified() {
    local repo="${1:-}" commit="${2:-}" path="${3:-}" expect="${4:-}" dest="${5:-}" got
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || return 1
    [[ "$expect" =~ ^[0-9a-f]{40}$ ]] || return 1
    hy2_acme_path_safe "$path" || return 1
    [[ -n "$dest" ]] || return 1
    mkdir -p "$(dirname "$dest")" || return 1
    curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --connect-timeout 15 --max-time 60 --max-filesize 4194304 --retry 2 \
        -o "$dest" "https://raw.githubusercontent.com/${repo}/${commit}/${path}" 2>/dev/null || {
        rm -f "$dest"; return 1; }
    got="$(hy2_git_blob_sha "$dest")" || { rm -f "$dest"; return 1; }
    if [[ "$got" != "$expect" ]]; then
        rm -f "$dest"
        return 1
    fi
    return 0
}

# 关闭 acme.sh 自身的在线自动升级（cron 里 AUTO_UPGRADE=1 时会先 upgrade 再续期，
# 那等于后台定期执行未校验的新代码）。只改这一个配置项，先备份 account.conf。
# ⚠️ 不关闭 cron 本身：证书续期仍由 `--cron` 完成。
hy2_acme_disable_auto_upgrade() {
    local conf="${1:-}" conf_dir tmp=""
    trap 'trap - RETURN; rm -f -- "${tmp:-}" 2>/dev/null || true' RETURN
    [[ -n "$conf" ]] || return 1
    conf_dir="$(dirname -- "$conf")"
    if [[ -L "$conf_dir" || -L "$conf" || -L "${conf}.hy2-bak" ]]; then
        return 1
    fi
    mkdir -p -- "$conf_dir" || return 1
    if [[ -L "$conf_dir" || -L "$conf" || -L "${conf}.hy2-bak" ]]; then
        return 1
    fi
    tmp="$(umask 077 && mktemp "${conf_dir}/.account.conf.XXXXXX")" || return 1
    if [[ ! -f "$conf" ]]; then
        printf "AUTO_UPGRADE='0'\n" > "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
        chmod 600 -- "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
        mv -f "$tmp" "$conf" || { rm -f -- "$tmp"; tmp=""; return 1; }
        tmp=""
        return 0
    fi
    # 严禁以 cp -a 继承原 0644 权限导致明文 DNS 凭据全局可读；先删旧备份再以私有掩码落盘并收紧 0600。
    if [[ -L "${conf}.hy2-bak" ]] || ! rm -f -- "${conf}.hy2-bak" \
            || ! (umask 077 && cat -- "$conf" > "${conf}.hy2-bak" && chmod 600 -- "${conf}.hy2-bak"); then
        rm -f -- "$tmp"
        tmp=""
        return 1
    fi
    if grep -qE '^AUTO_UPGRADE=' "$conf"; then
        sed "s|^AUTO_UPGRADE=.*|AUTO_UPGRADE='0'|" "$conf" > "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
    elif grep -qE '^#AUTO_UPGRADE=' "$conf"; then
        sed "s|^#AUTO_UPGRADE=.*|AUTO_UPGRADE='0'|" "$conf" > "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
    else
        cat -- "$conf" > "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
        printf "\nAUTO_UPGRADE='0'\n" >> "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
    fi
    chmod 600 -- "$tmp" || { rm -f -- "$tmp"; tmp=""; return 1; }
    mv -f "$tmp" "$conf" || { rm -f -- "$tmp"; tmp=""; return 1; }
    tmp=""
    grep -qE "^AUTO_UPGRADE='0'$" "$conf" || return 1
    return 0
}

# 下载 → 逐文件校验 → 安装。任何一步失败都返回 1，且不执行任何未校验内容。
# $1 = acme.sh 工作目录（默认 $HOME/.acme.sh）。
hy2_acme_install_verified() {
    local home="${1:-$HOME/.acme.sh}"
    local _bs='\'
    local clean_home="${home%/}"
    clean_home="${clean_home%"$_bs"}"
    if [[ -z "$clean_home" || "$clean_home" =~ [[:cntrl:]] \
        || "$clean_home" == *"/../"* || "$clean_home" == *"/.." \
        || "$clean_home" == *"${_bs}..${_bs}"* || "$clean_home" == *"${_bs}.." ]] \
        || { [[ "$clean_home" != /*/* ]] && ! ( export LC_ALL=C; [[ "$clean_home" =~ ^[A-Za-z]:[/\\][^/\\]+[/\\].+ ]] ); }; then
        log_err "acme.sh 目标目录路径不安全（${home:-<empty>}），已放弃安装。"
        return 1
    fi
    case "$clean_home" in
        /|/etc|/usr|/var|/root|/home|/bin|/sbin|/lib|/lib64|/tmp|/run|/opt|/srv|/boot|/dev|/proc|/sys)
            log_err "acme.sh 目标目录指向系统受保护路径不安全（${home}），已放弃安装。"
            return 1
            ;;
    esac
    local commit tree_json work path blob dest had_home=0
    local acct="${home}/acme.sh"

    if [[ -L "$home" || -L "$acct" ]]; then
        log_err "acme.sh 目标目录或主程序不允许为符号链接（${home}），已放弃安装。"
        return 1
    fi

    if ! command -v jq >/dev/null 2>&1; then
        log_err "缺少 jq，无法校验 acme.sh 的官方元数据，已放弃安装。"
        return 1
    fi
    # 已存在的安装一律不覆盖：证书/账号数据都在同一个 home 下，
    # 重装既无必要也可能破坏已有账号。调用方应走 hy2_acme_check_existing。
    if [[ -e "$acct" ]]; then
        log_err "已存在 ${acct}，本函数拒绝覆盖；请用 hy2_acme_check_existing 处理现有安装。"
        return 1
    fi
    if ! commit="$(hy2_acme_pin_commit)"; then
        log_err "无法从 GitHub 官方 API 解析 ${HY2_ACME_REPO} 的 commit（可能是网络/限流）。"
        log_err "未认证请求限额 60 次/小时/IP。为不执行未校验代码，已放弃安装 acme.sh。"
        return 1
    fi
    if ! tree_json="$(hy2_acme_tree_json "$commit")"; then
        log_err "取不到 ${HY2_ACME_REPO}@${commit} 的官方文件树（或返回被截断）。"
        log_err "为不执行未校验代码，已放弃安装 acme.sh。"
        return 1
    fi

    work="$(umask 077 && mktemp -d)" || { log_err "无法创建临时目录，已放弃安装 acme.sh。"; return 1; }
    trap 'trap - RETURN; rm -rf "${work:-}" 2>/dev/null || true' RETURN

    for path in $HY2_ACME_FILES; do
        if ! blob="$(hy2_acme_blob_for_path "$tree_json" "$path")"; then
            log_err "官方文件树里 ${path} 缺失/不唯一/类型不安全（链接或子模块），已放弃安装。"
            rm -rf "$work"
            return 1
        fi
        dest="${work}/${path}"
        if ! hy2_acme_fetch_verified "$HY2_ACME_REPO" "$commit" "$path" "$blob" "$dest"; then
            log_err "${path} 下载失败或内容与官方 tree 的 blob 身份不符，已放弃安装。"
            rm -rf "$work"
            return 1
        fi
    done

    # 全部校验通过后才允许执行安装器（安装器本身也是刚校验过的 acme.sh）。
    chmod +x "${work}/acme.sh" || { rm -rf "$work"; log_err "无法设置可执行位，已放弃安装。"; return 1; }
    had_home=0
    if [[ -d "$home" ]]; then had_home=1; fi
    # 没有 crontab 时上游安装器直接拒绝（要 --force），续期也就无人调用（2026-11-04 修）：
    # 这种机器改用 --nocron，续期由 hy2_acme_ensure_renew_timer 装的 systemd timer 负责。
    local _cron_flag=()
    command -v crontab >/dev/null 2>&1 || command -v fcrontab >/dev/null 2>&1 || _cron_flag=(--nocron)
    if ! ( cd "$work" && ./acme.sh --install --home "$home" "${_cron_flag[@]}" ); then
        log_err "acme.sh 安装器执行失败（文件已通过校验，失败发生在安装阶段）。"
        if [[ $had_home -eq 0 ]]; then
            rm -rf "$home"
            log_err "已清理本次新建的 ${home}，原有环境未改动。"
        fi
        rm -rf "$work"
        return 1
    fi

    # 安装后复核：落地的文件除首行 shebang 外必须与已校验内容逐字节一致。
    # 上游 install() 会把 shebang 改成 `#!<bash 路径>`，这是唯一允许的差异。
    for path in $HY2_ACME_FILES; do
        if ! hy2_acme_same_except_shebang "${work}/${path}" "${home}/${path}"; then
            log_err "安装后的 ${path} 与已校验内容不一致（除 shebang 外），已放弃使用。"
            rm -rf "$work"
            if [[ $had_home -eq 0 ]]; then rm -rf "$home"; fi
            return 1
        fi
    done
    rm -rf "$work"

    if ! hy2_acme_disable_auto_upgrade "${home}/account.conf"; then
        log_err "无法关闭 acme.sh 的自动升级（account.conf 写入失败），已放弃使用。"
        return 1
    fi
    if ! hy2_acme_record_pin "$home" "$commit"; then
        log_err "无法记录 acme.sh 的固定 commit（${home}/${HY2_ACME_PIN_NAME}），以后将无法核验这份安装，已放弃使用。"
        return 1
    fi
    log_info "acme.sh 已固定到 commit ${commit} 并通过逐文件 blob 校验；自动升级已关闭，续期 cron 保留。"
    return 0
}

# shebang 只允许"单个解释器路径"或 `/usr/bin/env sh|bash` 这一种带空格的形态。
# 绝不接受带参数/元字符的 shebang（例如 `#!/bin/sh -c '...'`、
# `#!/usr/bin/env -S bash -c ...`）—— 那会让"只差 shebang"变成任意代码执行口子。
hy2_acme_shebang_safe() {
    local line="${1:-}" interp base
    [[ "$line" == '#!'* ]] || return 1
    interp="${line#\#\!}"
    [[ -n "$interp" ]] || return 1
    if ( export LC_ALL=C; [[ "$interp" =~ ^[A-Za-z0-9._/-]+$ ]] ); then
        base="${interp##*/}"
        [[ "$base" == "sh" || "$base" == "bash" ]] || return 1
        # 🔴 必须是**标准系统目录**下的绝对路径。`#!/tmp/evil/bash`、
        #    `#!/opt/x/bash` 这类同 basename 的任意路径不能因为"看起来像 bash"
        #    就被信任 —— 否则"只允许 shebang 不同"等于允许执行任意程序。
        [[ "$interp" == /* ]] || return 1
        case "${interp%/*}" in
            /bin|/usr/bin|/usr/local/bin|/sbin|/usr/sbin|/usr/local/sbin) return 0 ;;
        esac
        return 1
    fi
    [[ "$interp" =~ ^/usr/bin/env\ (sh|bash)$ ]] || return 1
    return 0
}

# 比较两个文件：完全相同，或**仅首行 shebang**不同且该 shebang 是安全形态；
# 允许 shebang 差异是因为上游 install() 会把所有 .sh 的首行改成 `#!<bash 路径>`。
hy2_acme_same_except_shebang() {
    local src="${1:-}" dst="${2:-}"
    [[ -f "$src" && -f "$dst" && ! -L "$dst" ]] || return 1
    cmp -s "$src" "$dst" && return 0
    hy2_acme_shebang_safe "$(head -n1 "$src" 2>/dev/null)" || return 1
    hy2_acme_shebang_safe "$(head -n1 "$dst" 2>/dev/null)" || return 1
    cmp -s <(tail -n +2 "$src") <(tail -n +2 "$dst")
}

# 已有安装的身份核验：本项目会执行的 4 个文件（acme.sh + 三个 DNS 插件）
# 必须全部与**官方固定 commit 的内容**一致，只允许上游安装器改写的 shebang 差异。
# 预期内容取自官方 tree 的 blob 身份，绝不用待验证文件自算摘要充当预期。
# 本函数**只读**：不写配置、不执行任何脚本、不删除/移动任何文件。
hy2_acme_verify_existing() {
    local home="${1:-$HOME/.acme.sh}"
    local commit tree_json work path blob inst

    if ! command -v jq >/dev/null 2>&1; then
        log_err "缺少 jq，无法校验已有 acme.sh 的官方身份。"
        return 1
    fi
    work="$(umask 077 && mktemp -d)" || { log_err "无法创建临时目录，无法校验已有 acme.sh。"; return 1; }
    trap 'trap - RETURN; rm -rf "${work:-}" 2>/dev/null || true' RETURN
    # 优先对比本机记录的固定 commit（本项目装的 / 已核验过的安装）。
    # 记录存在时**绝不**回退到上游 master：对不上就是被改过，必须阻断。
    # 没有记录的旧安装（get.acme.sh 装的）只能对比当前 master，核验通过后再补记录。
    local pin_rc=0
    commit="$(hy2_acme_read_pin "$home")" || pin_rc=$?
    if [[ $pin_rc -eq 1 ]]; then
        log_err "${home}/${HY2_ACME_PIN_NAME} 内容非法（不是 40 位 commit），无法确认这份安装的来源。"
        rm -rf "$work"; return 1
    elif [[ $pin_rc -eq 2 ]]; then
        if ! commit="$(hy2_acme_pin_commit)"; then
            log_err "无法从 GitHub 官方 API 解析 ${HY2_ACME_REPO} 的 commit（网络/限流）。"
            rm -rf "$work"; return 1
        fi
        log_warn "这份 acme.sh 没有固定 commit 记录（旧安装），改为对比上游当前 master ${commit:0:7}。"
    fi
    if ! tree_json="$(hy2_acme_tree_json "$commit")"; then
        log_err "取不到 ${HY2_ACME_REPO}@${commit} 的官方文件树（或返回被截断）。"
        rm -rf "$work"; return 1
    fi
    for path in $HY2_ACME_FILES; do
        inst="${home}/${path}"
        if [[ ! -f "$inst" ]]; then
            log_err "已有安装缺少 ${path}，无法确认它将要执行的内容。"
            rm -rf "$work"; return 1
        fi
        if ! blob="$(hy2_acme_blob_for_path "$tree_json" "$path")"; then
            log_err "官方文件树里 ${path} 缺失/不唯一/类型不安全。"
            rm -rf "$work"; return 1
        fi
        if ! hy2_acme_fetch_verified "$HY2_ACME_REPO" "$commit" "$path" "$blob" "${work}/${path}"; then
            log_err "无法取得 ${path} 的可信预期内容（下载失败或与官方 tree 不符）。"
            rm -rf "$work"; return 1
        fi
        # 只允许首行 shebang 不同；其余任何字节差异都不放过。
        if ! hy2_acme_same_except_shebang "${work}/${path}" "$inst"; then
            log_err "已有 ${inst} 与官方 ${commit} 的内容不一致（除 shebang 外）。"
            rm -rf "$work"; return 1
        fi
    done
    rm -rf "$work"
    HY2_ACME_VERIFIED_COMMIT="$commit"
    return 0
}

# 已存在的 acme.sh：**不重装、不覆盖、不删除**。
#   1) 先做身份核验；**核验不通过就硬失败**，绝不在任何执行/签发前放行；
#   2) 只有核验通过才关闭它自身的在线自动升级（cron 会定期执行新代码）。
# 核验失败时：不执行 acme.sh、不签发、不写 account.conf、不调用禁升级命令，
# 现有证书/账号/脚本原样保留，并给出"保留数据"的修复办法。
hy2_acme_check_existing() {
    local home="${1:-$HOME/.acme.sh}"
    local acct="${home}/acme.sh"

    log_warn "检测到已安装的 acme.sh（${acct}），本次不覆盖、不重装。"
    if ! hy2_acme_verify_existing "$home"; then
        log_err "已阻止：现有 acme.sh 的身份无法确认（与官方固定 commit 不一致，或元数据取不到）。"
        log_err "本次不执行该脚本、不调用它签发证书，也没有改动它的任何配置。"
        log_err "现有证书、账号与脚本均原样保留（未删除、未覆盖、未关闭其自动升级）。"
        log_err "已有历史版本不等于恶意；但身份无法验证时不能拿它去执行或签发。"
        log_err "修复办法（保留数据）："
        log_err "  1) 整体备份：cp -a ${home} ${home}.bak.\$(date +%s)"
        log_err "  2) 把 ${acct} 与 dnsapi/ 下不一致的插件**移出**（mv，不要直接删）到备份目录；"
        log_err "  3) 重跑本脚本 —— 会重新 pin 官方 commit 并逐文件校验后安装；"
        log_err "     证书目录与 account.conf 保持不动，不影响已有证书与账号。"
        return 1
    fi
    log_info "现有 acme.sh 与官方 ${HY2_ACME_VERIFIED_COMMIT} 逐文件一致（除 shebang），来源可确认。"
    if hy2_acme_disable_auto_upgrade "${home}/account.conf"; then
        log_info "已关闭现有 acme.sh 的在线自动升级（AUTO_UPGRADE=0），续期 cron 保留。"
        # 自动升级关掉后文件不会再变，这时才补记录：以后都对比这个 commit。
        # 记录失败不影响本次使用，只是下次仍按"旧安装"对比 master。
        hy2_acme_record_pin "$home" "$HY2_ACME_VERIFIED_COMMIT" ||
            log_warn "未能写入 ${home}/${HY2_ACME_PIN_NAME}，下次仍会对比上游 master。"
    else
        log_warn "未能关闭现有 acme.sh 的自动升级，请手工在 ${home}/account.conf 设 AUTO_UPGRADE='0'。"
    fi
    return 0
}

# 端口合法性：1-65535 的纯数字。
# 抽成公共函数，保证「交互输入」和「环境变量传入」走同一套校验 ——
# 之前交互路径不校验、环境变量路径更不校验，输错会一路写进配置，
# 表现是「显示安装成功但服务起不来」，新手完全想不到是自己打错了。
is_valid_port() {
    # 不收前导零（2026-11-06 修）：bash 算术把 020000 当八进制（8192），跳跃区间检查漏判；
    # 08 / 09 直接报 value too great for base；port_owner 拿 0443 去 grep 找不到占用者。
    ( export LC_ALL=C; [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] ) && (( 10#$1 <= 65535 ))
}

# 主机名：标签 1-63 位字母数字与连字符、不以连字符开头结尾，至少两段，总长 ≤ 253。
# 调用方先转小写。只放行这些字符，值才能安全进 YAML / nginx / Caddyfile / 正则。
is_valid_domain() {
    local d="$1"
    (( ${#d} >= 1 && ${#d} <= 253 )) || return 1
    # 末段全是数字就是 IP（1.2.3.4），ACME 不给 IP 签发，提前拒绝。
    ( export LC_ALL=C; [[ "${d##*.}" =~ ^[0-9]+$ ]] ) && return 1
    # 在 C 区域执行纯 ASCII 域名正则，防止 en_US.UTF-8 / zh_CN.UTF-8 下将重音字母误纳入 [a-z]
    ( export LC_ALL=C; [[ "$d" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] )
}

# ACME 通知邮箱：本地部分只放行常见安全字符且禁止以 - 开头（防选项注入），域名部分同 is_valid_domain。
is_valid_email() {
    local e="$1" local_part domain
    [[ "$e" == *@* && "$e" != *@*@* ]] || return 1
    local_part="${e%@*}"; domain="$(printf '%s' "${e#*@}" | tr 'A-Z' 'a-z')"
    # 在 C 区域校验本地部分，避免受当前区域排序规则影响放行非 ASCII 字符
    ( export LC_ALL=C; [[ "$local_part" =~ ^[A-Za-z0-9._%+][A-Za-z0-9._%+-]{0,63}$ ]] ) && is_valid_domain "$domain"
}

# ==============================================================================
# 交互环境自愈（必须在所有交互之前）
# ------------------------------------------------------------------------------
# 必须区分两种"stdin 不是终端"的情况，处置方式完全相反：
#
#   A) 脚本本身来自 stdin —— curl … | bash、cat install.sh | bash
#      特征：BASH_SOURCE[0] 为空（bash 直接把 stdin 当脚本来读）。
#      此时脚本里每一条 read 都会去读【脚本体】，表现为「菜单一闪而过 /
#      装到一半卡住 / 选项莫名乱跳」，而且没有任何有意义的报错，新手无从自查。
#      → 把 stdin 接到终端，交互恢复正常。
#
#   B) 脚本是文件、只是"答案"来自 stdin —— printf '1\n\n' | bash install.sh
#      特征：BASH_SOURCE[0] 是脚本路径。
#      这是正常的脚本化/自动化用法，**绝不能**劫持它的 stdin。
# ==============================================================================
if [[ -z "${BASH_SOURCE[0]:-}" ]]; then
    if { true </dev/tty; } 2>/dev/null; then
        # 有可用终端：把 stdin 接到终端，交互恢复正常
        exec </dev/tty
    elif [[ $# -eq 0 ]]; then
        # 既没有终端、又没带子命令 —— 接下来必然要弹交互菜单，无法进行
        log_err "检测到脚本是从 stdin 读入的（典型的 'curl … | bash' 用法）。"
        log_err "这样运行时脚本里的交互提问会把脚本自身读掉，导致菜单乱跳或卡住。"
        echo
        echo -e "  请改用下面任一方式重新执行："
        echo -e "    ${GREEN}bash <(curl -fsSL <脚本URL>)${PLAIN}                    # 推荐"
        echo -e "    ${GREEN}curl -fsSL <脚本URL> -o install.sh && bash install.sh${PLAIN}"
        echo
        echo -e "  或改用免交互方式（不需要终端）："
        echo -e "    ${GREEN}HY2_CERT_TYPE=3 HY2_DOMAIN=hy2.example.com HY2_EMAIL=me@example.com bash install.sh install${PLAIN}"
        exit 1
    fi
    # 带子命令且确实没有终端：允许继续（子命令本身可能不需要输入）
fi

# 免交互环境变量：提前校验，别等装到一半才报错
if [[ -n "${HY2_PORT:-}" ]] && ! is_valid_port "$HY2_PORT"; then
    log_err "环境变量 HY2_PORT='${HY2_PORT}' 不是合法端口（需为 1-65535 的整数）。"
    exit 1
fi
if [[ -n "${HY2_CERT_TYPE:-}" ]] && [[ ! "${HY2_CERT_TYPE}" =~ ^[1-4]$ ]]; then
    log_err "环境变量 HY2_CERT_TYPE='${HY2_CERT_TYPE}' 无效，只能是 1 / 2 / 3 / 4。"
    exit 1
fi
# HY2_PRESERVE_PORTAL 只认 0 / 1（2026-11-04 修）：后面一律判 == "1"，写成 true / yes /
# 带空格时静默走「推倒重建」—— 门户凭据、API Key、订阅地址全部重生成，除机主外的
# 用户全部清空，而用户本意是「保留」。
if [[ -n "${HY2_PRESERVE_PORTAL:-}" ]] && [[ ! "${HY2_PRESERVE_PORTAL}" =~ ^[01]$ ]]; then
    log_err "环境变量 HY2_PRESERVE_PORTAL='${HY2_PRESERVE_PORTAL}' 无效，只能是 1（沿用现有门户）或 0（重建）。"
    exit 1
fi
# 本项目只提供商城版（Agent）节点，单机私密模式已移除。
# 旧脚本里的 HY2_NODE_MODE=1 不再静默改成商城版 —— 那会让 Teyir 节点
# 「看起来装好了但 API 没开」，所以直接报错并说明如何继续。
if [[ -n "${HY2_NODE_MODE:-}" ]] && [[ "${HY2_NODE_MODE}" != "2" ]]; then
    log_err "环境变量 HY2_NODE_MODE='${HY2_NODE_MODE}' 无效：本项目仅提供商城版（Agent）节点。"
    log_err "请留空或设置 HY2_NODE_MODE=2；单机私密模式已移除。"
    exit 1
fi
if [[ "${HY2_CERT_TYPE:-}" == "3" && -z "${HY2_DOMAIN:-}" ]]; then
    log_err "HY2_CERT_TYPE=3 需要同时提供 HY2_DOMAIN=<你的域名>。"
    exit 1
fi
# 免交互的域名 / 邮箱在动工前就校验，不能装到一半才在证书那步报错。
if [[ -n "${HY2_DOMAIN:-}" ]] && ! is_valid_domain "$(printf '%s' "$HY2_DOMAIN" | tr 'A-Z' 'a-z')"; then
    log_err "环境变量 HY2_DOMAIN='${HY2_DOMAIN}' 不是合法域名（例如 hy2.example.com）。"
    exit 1
fi
if [[ -n "${HY2_EMAIL:-}" ]] && ! is_valid_email "$HY2_EMAIL"; then
    log_err "环境变量 HY2_EMAIL='${HY2_EMAIL}' 不是合法邮箱。"
    exit 1
fi
if [[ -n "${HY2_NODE_NAME:-}" ]]; then
    if [[ "${HY2_NODE_NAME}" =~ [[:cntrl:]] ]]; then
        log_err "环境变量 HY2_NODE_NAME 不能包含换行或控制字符。"
        exit 1
    fi
    _hy2_nn_trim="$(printf '%s' "${HY2_NODE_NAME}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    _hy2_nn_len="${#_hy2_nn_trim}"
    if command -v python3 >/dev/null 2>&1; then
        _hy2_nn_len="$(HY2_NN_CHECK="$_hy2_nn_trim" python3 -I -c 'import os; print(len(os.environ.get("HY2_NN_CHECK", "")))' 2>/dev/null || printf '%s' "$_hy2_nn_len")"
    fi
    if (( _hy2_nn_len > 64 )); then
        log_err "环境变量 HY2_NODE_NAME 长度不能超过 64 个字符。"
        exit 1
    fi
    _hy2_nn_lower="$(printf '%s' "$_hy2_nn_trim" | tr 'A-Z' 'a-z')"
    case "$_hy2_nn_lower" in
        proxy|direct|reject|dns-out|block)
            log_err "环境变量 HY2_NODE_NAME='${_hy2_nn_trim}' 不能使用客户端保留词（proxy / direct / reject / dns-out / block）。"
            exit 1
            ;;
    esac
    unset _hy2_nn_trim _hy2_nn_len _hy2_nn_lower
fi

# 中断保护：Ctrl+C 时明确告知状态，别让用户对着半成品不知所措
on_interrupt() {
    echo
    log_warn "已中断（Ctrl+C）。已完成的步骤不会回滚，重新运行脚本即可从当前状态继续。"
    exit 130
}
trap on_interrupt INT

# 1. 基础环境检查
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_err "本脚本必须以 root 权限运行！请使用 sudo 或切换至 root 用户。"
        exit 1
    fi
}

check_arch() {
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64|amd64)
            HY2_ARCH="amd64"
            ;;
        aarch64|arm64)
            HY2_ARCH="arm64"
            ;;
        armv7l|armhf)
            HY2_ARCH="armv7"
            ;;
        *)
            log_err "暂不支持的 CPU 架构: ${ARCH}"
            exit 1
            ;;
    esac
}

get_public_ip() {
    # ⚠️ 原来三个源全失败时兜底 `echo "127.0.0.1"`（2026-10-09 修）：
    #   1) 函数**永远返回 0**，所以所有调用点的 `get_public_ip || exit 1` 都是死代码；
    #   2) 更糟的是它会把 127.0.0.1 当成真实公网 IP 一路写进 client_meta.json、
    #      印在信息页 URL 上、还拿去做 DNS 校验。用户的节点会「看起来装好了」，
    #      但生成的订阅/二维码指向 127.0.0.1，客户端永远连不上 —— 且毫无提示。
    # 现在：取不到就返回非 0，让调用点那条 `|| exit 1` 真正生效。
    # 每个源的回答先清洗、验形状再采用（2026-11-04 修）：旧实现只要第一个源返回
    # 非空内容就不再试下一个，ipify 回一张 502 / 运营商劫持页时安装直接报
    # 「无法获取公网 IP」，后面两个好用的源根本没机会。
    local _ip_src _ip_answer _octet _decimal _normalized _first_octet _bad_reason="" _last_rejected=""
    PUBLIC_IP=""
    for _ip_src in https://api.ipify.org https://icanhazip.com https://ipinfo.io/ip; do
        _ip_answer="$(curl -4 -s --proto '=https' --max-time 5 --max-filesize 1024 "$_ip_src" 2>/dev/null || true)"
        _ip_answer="$(printf '%s' "$_ip_answer" | tr -d '[:space:]')"
        [[ "$_ip_answer" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || continue
        # 每一段必须在 0-255 内：正则只验形状，999.999.999.999 也能通过。
        _normalized=""
        _first_octet=-1
        for _octet in ${_ip_answer//./ }; do
            # 显式十进制，避免 008 报八进制错误；规范化后再做地址范围判断。
            _decimal=$((10#${_octet}))
            if (( _decimal > 255 )); then
                _normalized=""
                _bad_reason="range"
                _last_rejected="$_ip_answer"
                break
            fi
            (( _first_octet < 0 )) && _first_octet=$_decimal
            _normalized+="${_normalized:+.}${_decimal}"
        done
        [[ -n "$_normalized" ]] || continue
        # 回环、私有、CGNAT、基准网以及多播/保留段（>=224）均不能作为公网地址；
        # 单一源返回这类地址时继续尝试下一个源，避免被局部劫持或异常源拖死。
        if (( _first_octet >= 224 )); then
            _bad_reason="private"
            _last_rejected="$_normalized"
            continue
        fi
        case "$_normalized" in
            127.*|10.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|0.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|198.1[89].*)
                _bad_reason="private"
                _last_rejected="$_normalized"
                continue
                ;;
        esac
        PUBLIC_IP="$_normalized"
        return 0
    done
    if [[ "$_bad_reason" == "private" ]]; then
        PUBLIC_IP="$_last_rejected"
        log_err "取到的「公网 IP」是回环、私有或保留地址（${PUBLIC_IP}），不能用于对外服务。"
        log_err "若这台机器确实有公网出口，请检查出口网络/代理设置；"
        log_err "若本就在 NAT 后面，请确认已配置端口转发，或改用 Cloudflare WARP 出口。"
        return 1
    fi
    if [[ "$_bad_reason" == "range" ]]; then
        PUBLIC_IP="$_last_rejected"
        log_err "取到的「公网 IP」不是合法地址（${PUBLIC_IP}）。"
        return 1
    fi
    log_err "无法获取本机公网 IP（已尝试 api.ipify.org / icanhazip.com / ipinfo.io）。"
    log_err "常见原因：服务器没有公网出口、出口被防火墙拦截、或 DNS 异常。"
    log_err "若这台机器本就在 NAT 后面，请确认已配置端口转发，或改用 Cloudflare WARP 出口。"
    return 1
}

# 解析域名 A/AAAA 记录(三重后备: getent -> dig -> nslookup + 系统解析器)
# 输出: 第一行 stdout 为 DNS 返回的 IPv4 列表(空格分隔); 失败则返回非 0 且 stdout 为空。
resolve_domain_ips() {
    local domain="${1:-}" ips=""
    if [[ -z "$domain" || "$domain" == -* || "$domain" =~ [[:space:][:cntrl:]] ]]; then
        return 1
    fi
    # 1) getent (glibc NSS, 走 /etc/resolv.conf)
    ips=$(getent ahostsv4 -- "$domain" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
    if [[ -z "$ips" ]] && command -v dig >/dev/null 2>&1; then
        ips=$(dig +short +time=3 +tries=2 A "$domain" 2>/dev/null | grep -E '^[0-9.]+$' | sort -u | tr '\n' ' ' || true)
    fi
    if [[ -z "$ips" ]] && command -v nslookup >/dev/null 2>&1; then
        ips=$(nslookup -timeout=3 "$domain" 2>/dev/null | awk '/^Address: /{print $2}' | grep -E '^[0-9.]+$' | sort -u | tr '\n' ' ' || true)
    fi
    if [[ -z "$ips" ]] && command -v host >/dev/null 2>&1; then
        ips=$(host -W 3 -- "$domain" 2>/dev/null | awk '/has address/{print $NF}' | sort -u | tr '\n' ' ' || true)
    fi
    # 4) 最后兜底: 用 python3 走系统解析器(总有一个能用)
    if [[ -z "$ips" ]] && command -v python3 >/dev/null 2>&1; then
        ips=$(python3 -I -c "import socket,sys;
try:
    addrs=sorted(set(a[4][0] for a in socket.getaddrinfo(sys.argv[1], None, socket.AF_INET)))
    print(' '.join(addrs))
except Exception:
    pass" "$domain" 2>/dev/null || true)
    fi
    [[ -n "$ips" ]] || return 1
    echo "$ips"
}

# 校验 ACME 域名是否已正确解析到本机公网 IP。
# 返回 0 = 通过(包含本机 IP); 1 = 未解析; 2 = 解析到了别的 IP。
verify_domain_resolves_to_this_host() {
    local domain="$1"
    local my_ip="${PUBLIC_IP:-}"
    local resolved_ips resolved_display

    if [[ -z "$my_ip" || "$my_ip" == "127.0.0.1" ]]; then
        log_warn "未能识别本机公网 IP，跳过 DNS 解析预校验（请手动确认 A 记录）。"
        return 0
    fi

    resolved_ips=$(resolve_domain_ips "$domain") || resolved_ips=""
    resolved_display="${resolved_ips:-<未返回任何 A 记录>}"

    if [[ -z "$resolved_ips" ]]; then
        log_err "============================================================"
        log_err " DNS 解析失败: ${domain} 没有返回任何 A 记录"
        log_err "============================================================"
        log_err " 可能原因:"
        log_err "   1) 域名还没添加到 DNS 解析，或 A 记录尚未生效"
        log_err "   2) 域名拼写错误（本脚本无法替你判断拼写正确性）"
        log_err "   3) 本机 DNS 配置异常（检查 /etc/resolv.conf）"
        log_err "   4) DNS 污染（少数地区/网络下 8.8.8.8 被劫持）"
        log_err ""
        log_err " 本机公网 IP: ${my_ip}"
        log_err " 建议先把 ${domain} 的 A 记录指向 ${my_ip}，再重新运行本脚本。"
        return 1
    fi

    if [[ " $resolved_ips " == *" $my_ip "* ]]; then
        log_info "DNS 解析校验通过: ${domain} -> ${resolved_ips}（含本机公网 IP ${my_ip}）"
        return 0
    fi

    log_err "============================================================"
    log_err " DNS 解析警告: ${domain} 当前解析到 ${resolved_display}"
    log_err " 但本机公网 IP 是 ${my_ip}"
    log_err "============================================================"
    log_err " Let's Encrypt 的 HTTP-01 验证将无法通过，证书申请必然失败。"
    log_err " 请到 DNS 服务商把 ${domain} 的 A 记录改成 ${my_ip}，等 TTL 生效后再来。"
    return 2
}

install_dependencies() {
    log_step "检查并安装基础依赖 (curl, wget, jq, openssl, iptables, tar)..."
    # 关键包与可选包分两批装，可选包逐个装（2026-11-04 修）：dnf 默认 strict，一个包名
    # 不存在（RHEL / Alma / Rocky 没开 EPEL 时的 qrencode）整批一个都不装，jq 也跟着缺，
    # 安装随即中止；apt 遇到缺包同样整批拒绝。
    local _pm=() _pkg
    local _apt_wait=() _apt_lock_busy=0 _apt_etc="${HY2_APT_ETC_DIR:-/etc/apt}" _os_release="${HY2_OS_RELEASE_FILE:-/etc/os-release}"
    local _apt_os_id="" _apt_codename="" _apt_default_mirror="" _apt_cn_mirror=""
    local _tmp_src="" _fb_list=""
    trap 'trap - RETURN; rm -f -- "${_tmp_src:-}" "${_fb_list:-}"' RETURN
    if command -v apt-get >/dev/null 2>&1; then
        # 解析发行版代号并预生成对应官方在线镜像源（供空源自动补源与第三方坏源兜底共用）。
        # 注意：标准 Debian/Ubuntu 中 /etc/os-release 本身是指向 ../usr/lib/os-release 的官方符号链接，
        # 只读场景必须允许跟随符号链接（-f -r），不能用 ! -L 误拦截。
        if [[ -f "$_os_release" && -r "$_os_release" ]]; then
            _apt_os_id=$(awk -F= '$1=="ID"{gsub(/["'\''[:space:]]/,"",$2); print tolower($2); exit}' "$_os_release" 2>/dev/null) || _apt_os_id=""
            _apt_codename=$(awk -F= '$1=="VERSION_CODENAME"{gsub(/["'\''[:space:]]/,"",$2); print tolower($2); exit}' "$_os_release" 2>/dev/null) || _apt_codename=""
            if [[ -z "$_apt_codename" ]]; then
                local _apt_ver_id=""
                _apt_ver_id=$(awk -F= '$1=="VERSION_ID"{gsub(/["'\''[:space:]]/,"",$2); print $2; exit}' "$_os_release" 2>/dev/null) || _apt_ver_id=""
                case "${_apt_os_id}:${_apt_ver_id}" in
                    debian:13|debian:13.*) _apt_codename="trixie" ;;
                    debian:12|debian:12.*) _apt_codename="bookworm" ;;
                    debian:11|debian:11.*) _apt_codename="bullseye" ;;
                    debian:10|debian:10.*) _apt_codename="buster" ;;
                    ubuntu:24.04) _apt_codename="noble" ;;
                    ubuntu:22.04) _apt_codename="jammy" ;;
                    ubuntu:20.04) _apt_codename="focal" ;;
                esac
            fi
            [[ "$_apt_codename" =~ ^[a-z0-9-]+$ ]] || _apt_codename=""
            if [[ -n "$_apt_os_id" && -n "$_apt_codename" ]]; then
                case "$_apt_os_id" in
                    debian)
                        if [[ "$_apt_codename" == "buster" ]]; then
                            _apt_default_mirror=$(printf 'deb http://archive.debian.org/debian buster main contrib non-free\ndeb http://archive.debian.org/debian-security buster/updates main contrib non-free\n')
                            _apt_cn_mirror=$(printf 'deb http://mirrors.aliyun.com/debian-archive/debian buster main contrib non-free\ndeb http://mirrors.aliyun.com/debian-archive/debian-security buster/updates main contrib non-free\n')
                        elif [[ "$_apt_codename" == "bullseye" ]]; then
                            _apt_default_mirror=$(printf 'deb http://deb.debian.org/debian bullseye main contrib non-free\ndeb http://deb.debian.org/debian bullseye-updates main contrib non-free\ndeb http://security.debian.org/debian-security bullseye-security main contrib non-free\n')
                            _apt_cn_mirror=$(printf 'deb http://mirrors.aliyun.com/debian bullseye main contrib non-free\ndeb http://mirrors.aliyun.com/debian bullseye-updates main contrib non-free\ndeb http://mirrors.aliyun.com/debian-security bullseye-security main contrib non-free\n')
                        elif [[ "$_apt_codename" == "sid" ]]; then
                            _apt_default_mirror=$(printf 'deb http://deb.debian.org/debian sid main contrib non-free non-free-firmware\n')
                            _apt_cn_mirror=$(printf 'deb http://mirrors.aliyun.com/debian sid main contrib non-free non-free-firmware\n')
                        else
                            _apt_default_mirror=$(printf 'deb http://deb.debian.org/debian %s main contrib non-free non-free-firmware\ndeb http://deb.debian.org/debian %s-updates main contrib non-free non-free-firmware\ndeb http://security.debian.org/debian-security %s-security main contrib non-free non-free-firmware\n' "$_apt_codename" "$_apt_codename" "$_apt_codename")
                            _apt_cn_mirror=$(printf 'deb http://mirrors.aliyun.com/debian %s main contrib non-free non-free-firmware\ndeb http://mirrors.aliyun.com/debian %s-updates main contrib non-free non-free-firmware\ndeb http://mirrors.aliyun.com/debian-security %s-security main contrib non-free non-free-firmware\n' "$_apt_codename" "$_apt_codename" "$_apt_codename")
                        fi
                        ;;
                    ubuntu)
                        # ARM64 / ARMv7 等非 x86 架构的 Ubuntu 软件源位于 ports.ubuntu.com/ubuntu-ports，
                        # 写入 x86 的 archive.ubuntu.com/ubuntu 会全部返回 404。
                        local _ubu_arch="" _ubu_main_url="" _ubu_sec_url="" _ubu_cn_url=""
                        _ubu_arch="$(uname -m 2>/dev/null || true)"
                        case "$_ubu_arch" in
                            ""|x86_64|amd64|i?86)
                                _ubu_main_url="http://archive.ubuntu.com/ubuntu"
                                _ubu_sec_url="http://security.ubuntu.com/ubuntu"
                                _ubu_cn_url="http://mirrors.aliyun.com/ubuntu"
                                ;;
                            *)
                                _ubu_main_url="http://ports.ubuntu.com/ubuntu-ports"
                                _ubu_sec_url="http://ports.ubuntu.com/ubuntu-ports"
                                _ubu_cn_url="http://mirrors.aliyun.com/ubuntu-ports"
                                ;;
                        esac
                        _apt_default_mirror=$(printf 'deb %s %s main restricted universe multiverse\ndeb %s %s-updates main restricted universe multiverse\ndeb %s %s-security main restricted universe multiverse\n' "$_ubu_main_url" "$_apt_codename" "$_ubu_main_url" "$_apt_codename" "$_ubu_sec_url" "$_apt_codename")
                        _apt_cn_mirror=$(printf 'deb %s %s main restricted universe multiverse\ndeb %s %s-updates main restricted universe multiverse\ndeb %s %s-security main restricted universe multiverse\n' "$_ubu_cn_url" "$_apt_codename" "$_ubu_cn_url" "$_apt_codename" "$_ubu_cn_url" "$_apt_codename")
                        ;;
                esac
            fi
        fi

        # 2026-12-24 修复：Debian/Ubuntu DVD ISO 模板机常在 sources.list 或 *.sources 残留 cdrom:// 光盘源，
        # 导致 apt-get update 直接报错（does not have a Release file）中止更新、jq 等关键依赖装不上。
        # 自动备份并禁用 cdrom:// 源；若禁用后整机缺少有效在线主发行源（含仅剩 security 源的 DVD 模板机），
        # 则按发行版自动补齐官方在线主源。
        if [[ -d "$_apt_etc" && -w "$_apt_etc" ]]; then
            local _src_file
            for _src_file in "$_apt_etc/sources.list" "$_apt_etc/sources.list.d/"*.list; do
                [[ -f "$_src_file" && ! -L "$_src_file" && -r "$_src_file" && -w "$_src_file" ]] || continue
                if grep -Eq '^[[:space:]]*deb(-src)?[[:space:]].*cdrom:' "$_src_file" 2>/dev/null; then
                    [[ -e "${_src_file}.hy2-cdrom.bak" ]] || cp -p "$_src_file" "${_src_file}.hy2-cdrom.bak" 2>/dev/null || true
                    _tmp_src=$(mktemp "${_src_file}.hy2tmp.XXXXXX" 2>/dev/null) || _tmp_src=""
                    if [[ -n "$_tmp_src" ]]; then
                        if awk '/^[[:space:]]*deb(-src)?[[:space:]].*cdrom:/ { print "# [hy2-auto-disabled cdrom] " $0; next } { print }' "$_src_file" > "$_tmp_src"; then
                            chmod 644 "$_tmp_src" 2>/dev/null || true
                            mv -f "$_tmp_src" "$_src_file"
                            _tmp_src=""
                            log_warn "检测到残留光盘源 (cdrom://)，已自动禁用：${_src_file}"
                        else
                            rm -f -- "$_tmp_src"
                            _tmp_src=""
                        fi
                    fi
                fi
            done

            for _src_file in "$_apt_etc/sources.list.d/"*.sources; do
                [[ -f "$_src_file" && ! -L "$_src_file" && -r "$_src_file" && -w "$_src_file" ]] || continue
                if awk '
                    BEGIN { RS=""; found=0 }
                    {
                        has_cdrom=0; disabled=0
                        n=split($0, lines, "\n")
                        for (i=1; i<=n; i++) {
                            if (lines[i] ~ /^[[:space:]]*#/) continue
                            if (lines[i] ~ /^[[:space:]]*URIs:[[:space:]].*cdrom:/) has_cdrom=1
                            if (tolower(lines[i]) ~ /^[[:space:]]*enabled:[[:space:]]*(no|false|0)[[:space:]]*$/) disabled=1
                        }
                        if (has_cdrom && !disabled) found=1
                    }
                    END { exit(found ? 0 : 1) }
                ' "$_src_file" 2>/dev/null; then
                    [[ -e "${_src_file}.hy2-cdrom.bak" ]] || cp -p "$_src_file" "${_src_file}.hy2-cdrom.bak" 2>/dev/null || true
                    _tmp_src=$(mktemp "${_src_file}.hy2tmp.XXXXXX" 2>/dev/null) || _tmp_src=""
                    if [[ -n "$_tmp_src" ]]; then
                        if awk '
                            BEGIN { RS=""; ORS="\n\n" }
                            {
                                has_cdrom=0; has_enabled=0
                                n=split($0, lines, "\n")
                                for (i=1; i<=n; i++) {
                                    if (lines[i] ~ /^[[:space:]]*#/) continue
                                    if (lines[i] ~ /^[[:space:]]*URIs:[[:space:]].*cdrom:/) has_cdrom=1
                                }
                                if (!has_cdrom) { print $0; next }
                                out=""
                                for (i=1; i<=n; i++) {
                                    line=lines[i]
                                    if (tolower(line) ~ /^[[:space:]]*enabled:[[:space:]]*/) {
                                        line="Enabled: no"
                                        has_enabled=1
                                    }
                                    out = (i==1 ? line : out "\n" line)
                                }
                                if (!has_enabled) out = out "\nEnabled: no"
                                print out
                            }
                        ' "$_src_file" > "$_tmp_src"; then
                            chmod 644 "$_tmp_src" 2>/dev/null || true
                            mv -f "$_tmp_src" "$_src_file"
                            _tmp_src=""
                            log_warn "检测到残留 DEB822 光盘源 (cdrom://)，已自动禁用：${_src_file}"
                        else
                            rm -f -- "$_tmp_src"
                            _tmp_src=""
                        fi
                    fi
                fi
            done

            # 检测是否还存在至少一条有效的在线主发行源（排除仅剩 debian-security / ubuntu-security 的 DVD 模板机）。
            local _has_online_repo=0
            for _src_file in "$_apt_etc/sources.list" "$_apt_etc/sources.list.d/"*.list; do
                [[ -f "$_src_file" && ! -L "$_src_file" && -r "$_src_file" ]] || continue
                if awk '
                    /^[[:space:]]*#/ { next }
                    /^[[:space:]]*deb[[:space:]].*https?:\/\// {
                        low = tolower($0)
                        if (low ~ /debian-security/ || low ~ /[[:space:]][a-z0-9-]+-security([[:space:]]|$)/ || low ~ /[[:space:]][a-z0-9-]+\/updates([[:space:]]|$)/) next
                        found = 1
                    }
                    END { exit(found ? 0 : 1) }
                ' "$_src_file" 2>/dev/null; then
                    _has_online_repo=1
                    break
                fi
            done
            if (( _has_online_repo == 0 )); then
                for _src_file in "$_apt_etc/sources.list.d/"*.sources; do
                    [[ -f "$_src_file" && ! -L "$_src_file" && -r "$_src_file" ]] || continue
                    # DEB822 同时要求 Types: 含 deb（排除仅含 deb-src 的源码仓），并兼容多行折叠字段值。
                    if LC_ALL=C awk '
                        BEGIN { RS=""; found=0 }
                        {
                            has_deb=0; has_http=0; disabled=0; only_sec=0; cur_key=""
                            n=split($0, lines, "\n")
                            for (i=1; i<=n; i++) {
                                if (lines[i] ~ /^[[:space:]]*#/) continue
                                line = lines[i]
                                if (line ~ /^[[:space:]]+/) {
                                    val = line
                                } else if (match(line, /^[A-Za-z0-9-]+:/)) {
                                    cur_key = tolower(substr(line, 1, RLENGTH - 1))
                                    val = substr(line, RLENGTH + 1)
                                } else {
                                    cur_key = ""
                                    val = ""
                                }
                                low = tolower(val)
                                if (cur_key == "types") {
                                    if (low ~ /(^|[[:space:]])deb([[:space:]]|$)/) has_deb=1
                                } else if (cur_key == "uris") {
                                    if (val ~ /https?:\/\//) {
                                        has_http=1
                                        if (low ~ /debian-security/ || low ~ /security\.ubuntu\.com/) only_sec=1
                                    }
                                } else if (cur_key == "suites") {
                                    if (low ~ /^[[:space:]]*[a-z0-9-]+-security[[:space:]]*$/) only_sec=1
                                } else if (cur_key == "enabled") {
                                    if (low ~ /^[[:space:]]*(no|false|0)[[:space:]]*$/) disabled=1
                                }
                            }
                            if (has_deb && has_http && !disabled && !only_sec) found=1
                        }
                        END { exit(found ? 0 : 1) }
                    ' "$_src_file" 2>/dev/null; then
                        _has_online_repo=1
                        break
                    fi
                done
            fi

            if (( _has_online_repo == 0 )) && [[ -n "$_apt_default_mirror" ]]; then
                local _mirror_dir="$_apt_etc/sources.list.d" _mirror_file=""
                mkdir -p "$_mirror_dir" 2>/dev/null || true
                _mirror_file="${_mirror_dir}/hy2-default-mirror.list"
                if [[ -d "$_mirror_dir" && -w "$_mirror_dir" && ! -L "$_mirror_file" ]]; then
                    printf '# 自动生成的官方在线镜像源（因原系统缺少有效在线主源）\n%s\n' "$_apt_default_mirror" > "$_mirror_file"
                    chmod 644 "$_mirror_file" 2>/dev/null || true
                    log_warn "未检测到有效在线 APT 主软件源，已自动补充 ${_apt_os_id} (${_apt_codename}) 官方镜像源：${_mirror_file}"
                fi
            fi
        fi

        # 等 dpkg 锁而不是立刻失败（2026-11-12 修）：新开的 Debian / Ubuntu 云主机开机后
        # unattended-upgrades 常占着锁，旧实现立刻报 Could not get lock，jq 装不上，
        # 随后以「关键依赖缺失」中止，看不出真正原因。apt 1.9.11 以前的版本忽略此选项。
        _apt_wait=(-o DPkg::Lock::Timeout=300 -oAcquire::Retries=3 -oAcquire::http::Timeout=15 -oAcquire::https::Timeout=15)
        local _apt_upd_err=""
        _apt_upd_err=$(DEBIAN_FRONTEND=noninteractive apt-get "${_apt_wait[@]}" update -qq 2>&1) || {
            [[ -n "$_apt_upd_err" ]] && printf '%s\n' "$_apt_upd_err" >&2
            [[ "$_apt_upd_err" == *"Could not get lock"* ]] && _apt_lock_busy=1
            true
        }
        # 直接调用 apt-get（调用处传入 DEBIAN_FRONTEND=noninteractive），保持对测试打桩的兼容。
        _pm=(apt-get "${_apt_wait[@]}" install -y -qq)
    elif command -v dnf >/dev/null 2>&1; then
        _pm=(dnf install -y)
    elif command -v yum >/dev/null 2>&1; then
        _pm=(yum install -y)
    elif command -v apk >/dev/null 2>&1; then
        _pm=(apk add --no-cache)
    fi
    if (( ${#_pm[@]} > 0 )); then
        DEBIAN_FRONTEND=noninteractive "${_pm[@]}" curl jq openssl ca-certificates python3 tar \
            || for _pkg in curl jq openssl ca-certificates python3 tar; do DEBIAN_FRONTEND=noninteractive "${_pm[@]}" "$_pkg" || true; done
        for _pkg in wget iptables qrencode $([[ "${_pm[0]}" == apk ]] && echo bash); do
            DEBIAN_FRONTEND=noninteractive "${_pm[@]}" "$_pkg" >/dev/null 2>&1 || true
        done
    else
        log_warn "未识别的包管理器，请确认已安装 curl, wget, jq, openssl, iptables"
    fi

    # 若 apt 环境仍有关键依赖缺失且并非 dpkg 锁占死（如第三方失效源拖垮、原源仅含 security、或国内线路连官方 CDN 失败），
    # 依次尝试临时纯净官方源与国内公共镜像源（不改动用户原有第三方源）无损兜底安装；同步补检 ca-certificates 与 tar。
    if [[ "${_pm[0]:-}" == apt-get && $_apt_lock_busy -eq 0 && -n "$_apt_default_mirror" ]]; then
        local _fb_idx _fb_name _fb_content
        local _ca_bundle="${_HY2_CA_BUNDLE_FILE:-/etc/ssl/certs/ca-certificates.crt}"
        for _fb_idx in 1 2; do
            local _fallback_missing=() _fbin
            for _fbin in curl jq openssl python3 tar; do
                command -v "$_fbin" >/dev/null 2>&1 || _fallback_missing+=("$_fbin")
            done
            if [[ ! -s "$_ca_bundle" ]]; then
                _fallback_missing+=("ca-certificates")
            fi
            (( ${#_fallback_missing[@]} == 0 )) && break
            if (( _fb_idx == 1 )); then
                _fb_name="官方纯净镜像源"
                _fb_content="$_apt_default_mirror"
            else
                [[ -n "$_apt_cn_mirror" ]] || break
                _fb_name="阿里云国内镜像源"
                _fb_content="$_apt_cn_mirror"
            fi
            _fb_list=""
            _fb_list=$(mktemp /tmp/hy2-apt-fallback.XXXXXX.list 2>/dev/null) || _fb_list=""
            if [[ -n "$_fb_list" ]]; then
                printf '%s\n' "$_fb_content" > "$_fb_list"
                log_warn "常规软件源未能装齐关键依赖 (${_fallback_missing[*]})，正在使用临时${_fb_name}重试..."
                local _fb_opts=("-oDir::Etc::sourcelist=${_fb_list}" "-oDir::Etc::sourceparts=-")
                DEBIAN_FRONTEND=noninteractive apt-get "${_apt_wait[@]}" "${_fb_opts[@]}" update -qq || true
                DEBIAN_FRONTEND=noninteractive apt-get "${_apt_wait[@]}" "${_fb_opts[@]}" install -y -qq "${_fallback_missing[@]}" \
                    || for _pkg in "${_fallback_missing[@]}"; do DEBIAN_FRONTEND=noninteractive apt-get "${_apt_wait[@]}" "${_fb_opts[@]}" install -y -qq "$_pkg" || true; done
                rm -f -- "$_fb_list"
                _fb_list=""
            fi
        done
    fi

    # ⚠️ 安装后必须逐个校验（2026-10-09 修）：
    #   包管理器命令失败时不立刻中断（Alpine 上 `apk add iptables` 常因
    #   iptables/nftables 分包而整体失败），但装完必须确认**关键**依赖真的在。
    #   原来完全不校验，于是「jq 没装上」这种致命问题要等到几百行之后
    #   第一次调用 jq 时才炸，用户看到的是完全看不出所以然的报错。
    #   缺 jq / openssl / python3 直接中止；qrencode 只影响二维码，降级继续。
    local missing_critical=() missing_soft=()
    local bin
    for bin in curl jq openssl python3; do
        command -v "$bin" >/dev/null 2>&1 || missing_critical+=("$bin")
    done
    for bin in iptables tar; do
        command -v "$bin" >/dev/null 2>&1 || missing_soft+=("$bin")
    done
    if (( ${#missing_critical[@]} > 0 )); then
        log_err "以下关键依赖缺失：${missing_critical[*]}"
        log_err "缺少它们门户与证书逻辑无法工作。请手动安装后重试，例如："
        log_err "  Debian/Ubuntu : apt-get update && apt-get install -y ${missing_critical[*]}"
        log_err "  CentOS/RHEL   : yum install -y ${missing_critical[*]}"
        log_err "  Alpine        : apk add ${missing_critical[*]}"
        if [[ "${_pm[0]:-}" == apt-get ]]; then
            log_err "若上方提示 Could not get lock：系统自动更新还在跑，等它结束（几分钟）后重新运行本脚本即可。"
        fi
        return 1
    fi
    if (( ${#missing_soft[@]} > 0 )); then
        log_warn "以下可选依赖缺失：${missing_soft[*]} —— 相关功能可能不可用。"
    fi
    if ! command -v qrencode >/dev/null 2>&1; then
        log_warn "未安装 qrencode：节点二维码将不可用（可改用「节点直链 (URI)」导入）。"
    fi
    if [[ "${1:-}" == --verify-core-listener ]] && ! ss -H -ulnp >/dev/null 2>&1; then
        local ss_pkg=iproute2
        case "${_pm[0]:-}" in dnf|yum) ss_pkg=iproute ;; esac
        if (( ${#_pm[@]} )); then
            "${_pm[@]}" "$ss_pkg" || true
        fi
        ss -H -ulnp >/dev/null 2>&1 || {
            log_err "无法使用 ss 核对核心 UDP 监听，请检查 ${ss_pkg}，已中止安装。"
            return 1
        }
    fi
    return 0
}

# 统一解析 Hysteria 2 最新官方发布标签（三级回退：GitHub API → 官方下载站单跳 HEAD → GitHub 发布页重定向）。
# 供 install_binary 与 _render_portal_upgrade 共用；正常路径输出单行合法 tag，仅在三路全败时向 stderr 输出精简诊断摘要。
hy2_resolve_latest_tag() {
    local ASSET="${1:-}" LATEST_TAG="" _resolved="" _web_resolved="" _web_tag=""
    local _diag_dir="" _o1="" _o2="" _o3="" _e1="" _e2="" _e3="" _r1="" _r2="" _r3=""
    local _c1="" _c2="" _c3="" _m1="" _m2="" _m3="" _rc=0
    _diag_dir="$(umask 077; mktemp -d 2>/dev/null)" || _diag_dir=""
    if [[ -n "$_diag_dir" ]]; then
        trap 'trap - RETURN; rm -rf -- "${_diag_dir:-}"' RETURN
        _o1="${_diag_dir}/o1"; _o2="${_diag_dir}/o2"; _o3="${_diag_dir}/o3"
        _e1="${_diag_dir}/e1"; _e2="${_diag_dir}/e2"; _e3="${_diag_dir}/e3"
        _r1="${_diag_dir}/r1"; _r2="${_diag_dir}/r2"; _r3="${_diag_dir}/r3"
    else
        _o1="/dev/null"; _o2="/dev/null"; _o3="/dev/null"
        _e1="/dev/null"; _e2="/dev/null"; _e3="/dev/null"
        _r1="/dev/null"; _r2="/dev/null"; _r3="/dev/null"
    fi

    # 1) GitHub Releases API（跟随上游仓库迁移 301 重定向）
    LATEST_TAG=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-time 10 --max-redirs 5 --max-filesize 2097152 https://api.github.com/repos/HyNetworks/hysteria/releases/latest 2>"$_e1" >"$_o1" && _rc=0 || _rc=$?; printf '%d' "$_rc" >"$_r1"; [[ "$_rc" -eq 0 ]] && jq -r '.tag_name // empty' <"$_o1" 2>/dev/null) || LATEST_TAG=""
    if [[ -n "$LATEST_TAG" && "$LATEST_TAG" != "null" && "$LATEST_TAG" != *".."* ]] \
            && ( export LC_ALL=C; [[ "$LATEST_TAG" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
        printf '%s\n' "$LATEST_TAG"
        return 0
    fi
    LATEST_TAG=""

    # 2) 官方下载站单跳 HEAD 探测（严禁加 -L，防止跟随至 25 MB 二进制触发 --max-filesize 退出码 63）
    if [[ -n "$ASSET" ]]; then
        local _dl_base="https://download.hysteria.network/app/latest"
        _resolved=$(curl -fsSI --proto '=https' --proto-redir '=https' --max-time 20 --max-filesize 2097152 "${_dl_base}/${ASSET}" 2>"$_e2" >"$_o2" && _rc=0 || _rc=$?; printf '%d' "$_rc" >"$_r2"; [[ "$_rc" -eq 0 ]] && awk 'tolower($1)=="location:"{print $2}' <"$_o2" | tr -d '\r' | tail -n1) || _resolved=""
        if [[ "$_resolved" =~ /app/(v[0-9][^/]*)/${ASSET}$ ]]; then
            LATEST_TAG="app/${BASH_REMATCH[1]}"
            if [[ "$LATEST_TAG" != *".."* ]] && ( export LC_ALL=C; [[ "$LATEST_TAG" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
                printf '%s\n' "$LATEST_TAG"
                return 0
            fi
            LATEST_TAG=""
        fi
    fi

    # 3) GitHub 发布页重定向兜底（不消耗匿名 API 配额）
    _web_resolved=$(curl -fsSIL --proto '=https' --proto-redir '=https' --max-time 15 --max-redirs 5 --max-filesize 2097152 "https://github.com/HyNetworks/hysteria/releases/latest" 2>"$_e3" >"$_o3" && _rc=0 || _rc=$?; printf '%d' "$_rc" >"$_r3"; [[ "$_rc" -eq 0 ]] && awk 'tolower($1)=="location:"{print $2}' <"$_o3" | tr -d '\r' | tail -n1) || _web_resolved=""
    _web_resolved="${_web_resolved//%2F//}"
    _web_resolved="${_web_resolved//%2f//}"
    if [[ "$_web_resolved" =~ /releases/tag/((app/)?v[0-9][^/?#]*)([?#].*)?$ ]]; then
        _web_tag="${BASH_REMATCH[1]}"
        if [[ "$_web_tag" != *".."* ]] && ( export LC_ALL=C; [[ "$_web_tag" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
            printf '%s\n' "$_web_tag"
            return 0
        fi
    fi

    # 三级来源均失败时输出精简诊断摘要（每源上限 200 字节），便于定位 DNS / TLS / 403 / 63 根因。
    [[ -f "$_r1" ]] && _c1="$(cat "$_r1" 2>/dev/null || true)"
    [[ -f "$_r2" ]] && _c2="$(cat "$_r2" 2>/dev/null || true)"
    [[ -f "$_r3" ]] && _c3="$(cat "$_r3" 2>/dev/null || true)"
    [[ -s "$_e1" ]] && _m1="$(tr '\r\n' '  ' < "$_e1" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -s "$_e2" ]] && _m2="$(tr '\r\n' '  ' < "$_e2" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    [[ -s "$_e3" ]] && _m3="$(tr '\r\n' '  ' < "$_e3" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    printf '版本探测三源均失败诊断: API(rc=%s%s) | 下载站(rc=%s%s) | 发布页(rc=%s%s)\n' \
        "${_c1:-?}" "${_m1:+: $_m1}" \
        "${_c2:-?}" "${_m2:+: $_m2}" \
        "${_c3:-?}" "${_m3:+: $_m3}" >&2
    return 1
}

# 2. 安装与更新官方核心二进制
#
# 顺序固定为「先定版本 → 取官方摘要 → 下载 → 校验 → 才替换」。
# 旧实现直接下 latest 再 `version` 试跑就覆盖：`version` 是被下载的二进制自己
# 执行的，植入后门完全可以正常打印版本号，等于没有完整性校验。
install_binary() {
    if [[ -L "$HY2_BIN" ]]; then
        log_err "${HY2_BIN} 不允许为符号链接，已放弃安装。"
        return 1
    fi
    log_step "获取 Hysteria 2 官方最新版本..."
    local asset_arch asset tmpdir="" staged="" expected got
    trap 'trap - RETURN; rm -rf -- "${tmpdir:-}" "${staged:-}"' RETURN
    if ! asset_arch="$(hy2_core_asset_arch "$HY2_ARCH")"; then
        log_err "Hysteria 2 不支持当前 CPU 架构: ${HY2_ARCH}"
        return 1
    fi
    asset="hysteria-linux-${asset_arch}"

    if declare -F hy2_resolve_latest_tag >/dev/null 2>&1; then
        LATEST_TAG="$(hy2_resolve_latest_tag "$asset")" || LATEST_TAG=""
        if [[ -z "$LATEST_TAG" || "$LATEST_TAG" == "null" ]]; then
            log_err "无法确定 Hysteria 2 版本，已放弃安装（不做无校验下载）。"
            return 1
        fi
    else
        # 独立抽函数单测兼容兜底（仅在未加载 hy2_resolve_latest_tag 时执行）
        LATEST_TAG=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-time 10 --max-redirs 5 --max-filesize 2097152 https://api.github.com/repos/HyNetworks/hysteria/releases/latest 2>/dev/null | jq -r '.tag_name // empty' 2>/dev/null) || LATEST_TAG=""
        if [[ -z "$LATEST_TAG" || "$LATEST_TAG" == "null" ]]; then
            log_warn "从 GitHub API 获取版本失败，尝试从官方下载站解析最新版本..."
            local resolved
            resolved="$(curl -fsSI --proto '=https' --proto-redir '=https' --max-time 20 --max-filesize 2097152 "https://download.hysteria.network/app/latest/${asset}" 2>/dev/null |
                awk 'tolower($1)=="location:"{print $2}' | tr -d '\r' | tail -n1)" || resolved=""
            if [[ "$resolved" =~ /app/(v[0-9][^/]*)/${asset}$ ]]; then
                LATEST_TAG="app/${BASH_REMATCH[1]}"
            fi
            if [[ -z "$LATEST_TAG" || "$LATEST_TAG" == "null" ]]; then
                log_warn "从官方下载站解析版本失败，尝试从 GitHub 发布页重定向获取最新版本..."
                local web_resolved web_tag
                web_resolved="$(curl -fsSIL --proto '=https' --proto-redir '=https' --max-time 15 --max-redirs 5 --max-filesize 2097152 "https://github.com/HyNetworks/hysteria/releases/latest" 2>/dev/null |
                    awk 'tolower($1)=="location:"{print $2}' | tr -d '\r' | tail -n1)" || web_resolved=""
                web_resolved="${web_resolved//%2F//}"
                web_resolved="${web_resolved//%2f//}"
                if [[ "$web_resolved" =~ /releases/tag/((app/)?v[0-9][^/?#]*)([?#].*)?$ ]]; then
                    web_tag="${BASH_REMATCH[1]}"
                    LATEST_TAG="$web_tag"
                fi
            fi
            if [[ -z "$LATEST_TAG" || "$LATEST_TAG" == "null" ]]; then
                log_err "无法确定 Hysteria 2 版本，已放弃安装（不做无校验下载）。"
                return 1
            fi
        fi
    fi
    if [[ "$LATEST_TAG" == *".."* ]] || ! ( export LC_ALL=C; [[ "$LATEST_TAG" =~ ^(app/)?v?[0-9A-Za-z][0-9A-Za-z._-]{0,63}$ ]] ); then
        log_err "获取到异常的 Hysteria 2 版本号 (${LATEST_TAG})，已放弃安装。"
        return 1
    fi

    log_info "目标版本: ${LATEST_TAG} (${asset})"
    log_step "下载二进制文件至 ${HY2_BIN}..."

    tmpdir="$(umask 077; mktemp -d)" || return 1
    # 官方同版本的 hashes.txt；hysteria 的 tag 形如 app/v2.13.0，路径要原样保留。
    if ! expected="$(hy2_expected_sha256 \
            "https://github.com/HyNetworks/hysteria/releases/download/${LATEST_TAG}/hashes.txt" \
            "$asset" "$tmpdir")"; then
        rm -rf "$tmpdir"
        log_err "取不到 Hysteria ${LATEST_TAG} 的官方校验清单（hashes.txt）或其中没有 ${asset}。"
        log_err "无法验证下载内容，已放弃安装，现有二进制未改动。"
        return 1
    fi

    if ! curl -fL --proto '=https' --proto-redir '=https' --max-redirs 5 --progress-bar --max-time 300 --max-filesize 209715200 \
            "https://github.com/HyNetworks/hysteria/releases/download/${LATEST_TAG}/${asset}" \
            -o "${tmpdir}/${asset}"; then
        rm -rf "$tmpdir"
        log_err "下载失败，请检查网络连接。现有二进制未改动。"
        return 1
    fi
    got="$(hy2_sha256_file "${tmpdir}/${asset}")" || got=""
    if [[ -z "$got" || "$got" != "$expected" ]]; then
        rm -rf "$tmpdir"
        log_err "Hysteria 二进制校验失败：SHA256 与官方 hashes.txt 不一致。"
        log_err "  期望: ${expected}"
        log_err "  实际: ${got:-<无法读取>}"
        log_err "已放弃安装，现有二进制未改动。"
        return 1
    fi
    chmod +x "${tmpdir}/${asset}"
    # 摘要通过后再跑一次 version 作为附加检查（不替代摘要）。
    if ! "${tmpdir}/${asset}" version >/dev/null 2>&1; then
        rm -rf "$tmpdir"
        log_err "校验通过但二进制无法运行（架构不匹配？），已放弃安装。"
        return 1
    fi
    staged="$(umask 077; mktemp "$(dirname "$HY2_BIN")/.hysteria.new.XXXXXX")" || {
        rm -rf "$tmpdir"
        log_err "无法在 $(dirname "$HY2_BIN") 创建临时二进制文件，现有二进制未改动。"
        return 1
    }
    if ! install -m 0755 "${tmpdir}/${asset}" "$staged"; then
        rm -rf "$tmpdir" "$staged"
        log_err "写入临时二进制文件失败，现有二进制未改动。"
        return 1
    fi
    rm -rf -- "$tmpdir"
    tmpdir=""
    if ! mv -f -- "$staged" "$HY2_BIN"; then
        rm -f -- "$staged"
        staged=""
        log_err "替换 ${HY2_BIN} 失败，现有二进制未改动。"
        return 1
    fi
    staged=""
    log_info "Hysteria 2 二进制安装成功！版本信息: $($HY2_BIN version 2>&1 | grep -E '^Version:' | head -n1 || echo '未知')"
}

# 3. 证书处理模块（自签名 / 自有证书 / ACME 域名证书）
# 已装机时从现有 config.yaml 还原证书配置，供 CLI 重装（bash install.sh install）复用。
#
# 🔴 为什么必须有（2026-10-29 修）：`install` 子命令不询问证书方式，旧实现
# 在无终端时 read 走默认 1 → 重新生成自签证书并把 SNI 改成 www.bing.com，
# 端口也重新随机。一次「升级」就把正式证书降级成自签、换掉端口，
# 已发放的客户端配置全部失效，而脚本一路显示正常完成。
reuse_existing_cert_config() {
    if [[ -L "$HY2_CONFIG" || -L "$HY2_META_FILE" ]]; then
        log_err "主配置或元数据文件不允许为符号链接，拒绝复用现有证书配置。"
        return 1
    fi
    [[ -f "$HY2_CONFIG" ]] || return 1
    local txt cert key dom email mt insecure
    local cand_dom="" cand_email="" cand_sn="" meta_dom=""
    txt="$(cat "$HY2_CONFIG" 2>/dev/null || true)"
    [[ -n "$txt" ]] || return 1
    mt="$(jq -r '.cert_type // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    insecure="$(jq -r 'if has("is_insecure") then (.is_insecure|tostring) else "" end' "$HY2_META_FILE" 2>/dev/null || true)"

    _reuse_dom_ok() {
        local _d="$1" _dl=""
        [[ -n "$_d" && ! "$_d" =~ [[:cntrl:][:space:]] ]] || return 1
        _dl="$(printf '%s' "$_d" | tr 'A-Z' 'a-z')"
        if declare -F is_valid_domain >/dev/null 2>&1; then
            is_valid_domain "$_dl"
            return $?
        fi
        (( ${#_dl} >= 1 && ${#_dl} <= 253 )) || return 1
        ( export LC_ALL=C; [[ "${_dl##*.}" =~ ^[0-9]+$ ]] ) && return 1
        ( export LC_ALL=C; [[ "$_dl" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] )
    }
    _reuse_email_ok() {
        local _e="$1" _lp="" _dm=""
        [[ -n "$_e" && ! "$_e" =~ [[:cntrl:][:space:]] ]] || return 1
        if declare -F is_valid_email >/dev/null 2>&1 && declare -F is_valid_domain >/dev/null 2>&1; then
            is_valid_email "$_e"
            return $?
        fi
        [[ "$_e" == *@* && "$_e" != *@*@* ]] || return 1
        _lp="${_e%@*}"; _dm="$(printf '%s' "${_e#*@}" | tr 'A-Z' 'a-z')"
        ( export LC_ALL=C; [[ "$_lp" =~ ^[A-Za-z0-9._%+][A-Za-z0-9._%+-]{0,63}$ ]] ) && _reuse_dom_ok "$_dm"
    }

    if grep -qE '^acme:[[:space:]]*(#.*)?$' <<<"$txt"; then
        dom="$(awk '
            /^acme:[[:space:]]*(#.*)?$/ { f=1; next }
            /^[^[:space:]#]/ { f=0 }
            f && /^[[:space:]]+domains:[[:space:]]*\[/ {
                v = $0
                sub(/^[[:space:]]+domains:[[:space:]]*\[/, "", v)
                sub(/^[[:space:]]+/, "", v)
                if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
                else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
                else {
                    sub(/\].*$/, "", v)
                    sub(/,.*$/, "", v)
                    sub(/[[:space:]]+#.*$/, "", v)
                    sub(/[[:space:]]+$/, "", v)
                }
                print v; exit
            }
            f && /^[[:space:]]*-[[:space:]]+/ {
                v = $0
                sub(/^[[:space:]]*-[[:space:]]+/, "", v)
                if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
                else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
                else { sub(/[[:space:]]+#.*$/, "", v); sub(/[[:space:]]+$/, "", v) }
                print v; exit
            }' <<<"$txt")"
        email="$(awk '
            /^acme:[[:space:]]*(#.*)?$/ { f=1; next }
            /^[^[:space:]#]/ { f=0 }
            f && /^[[:space:]]+email:[[:space:]]*/ {
                v = $0
                sub(/^[[:space:]]+email:[[:space:]]*/, "", v)
                if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
                else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
                else { sub(/[[:space:]]+#.*$/, "", v); sub(/[[:space:]]+$/, "", v) }
                print v; exit
            }' <<<"$txt")"
        cand_dom="${SERVER_NAME:-$dom}"
        if [[ -z "$cand_dom" ]]; then
            cand_dom="$(jq -r '.server_name // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        fi
        cand_email="${ACME_EMAIL:-$email}"
        if ! _reuse_dom_ok "$cand_dom"; then
            unset -f _reuse_dom_ok _reuse_email_ok
            return 1
        fi
        if [[ -n "$cand_email" ]] && ! _reuse_email_ok "$cand_email"; then
            unset -f _reuse_dom_ok _reuse_email_ok
            return 1
        fi
        unset -f _reuse_dom_ok _reuse_email_ok
        CERT_TYPE="acme"
        SERVER_NAME="$(printf '%s' "$cand_dom" | tr 'A-Z' 'a-z')"
        ACME_EMAIL="$cand_email"
        IS_INSECURE="false"
        return 0
    else
        cert="$(awk '
            /^tls:[[:space:]]*(#.*)?$/ { f=1; next }
            /^[^[:space:]#]/ { f=0 }
            f && /^[[:space:]]+cert:[[:space:]]*/ {
                v = $0
                sub(/^[[:space:]]+cert:[[:space:]]*/, "", v)
                if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
                else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
                else { sub(/[[:space:]]+#.*$/, "", v); sub(/[[:space:]]+$/, "", v) }
                print v; exit
            }' <<<"$txt")"
        key="$(awk '
            /^tls:[[:space:]]*(#.*)?$/ { f=1; next }
            /^[^[:space:]#]/ { f=0 }
            f && /^[[:space:]]+key:[[:space:]]*/ {
                v = $0
                sub(/^[[:space:]]+key:[[:space:]]*/, "", v)
                if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
                else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
                else { sub(/[[:space:]]+#.*$/, "", v); sub(/[[:space:]]+$/, "", v) }
                print v; exit
            }' <<<"$txt")"
        # 按核心工作目录解析引用，避免重装时误用启动脚本目录下的同名证书。
        local _path
        for _path in "$cert" "$key"; do
            if [[ -z "$_path" || "$_path" == -* || "$_path" =~ [[:cntrl:]] ||
                  ( "$_path" != /* && ( "/$_path/" == */../* || "$_path" == *\\* ) ) ]]; then
                unset -f _reuse_dom_ok _reuse_email_ok
                return 1
            fi
        done
        [[ "$cert" == /* ]] || cert="$HY2_DIR/$cert"
        [[ "$key" == /* ]] || key="$HY2_DIR/$key"
        if ! [[ -f "$cert" && -f "$key" ]]; then
            unset -f _reuse_dom_ok _reuse_email_ok
            return 1
        fi
        cand_sn="${SERVER_NAME:-}"
        if [[ -z "$cand_sn" ]]; then
            meta_dom="$(jq -r '.server_name // empty' "$HY2_META_FILE" 2>/dev/null || true)"
            if [[ -n "$meta_dom" && ! "$meta_dom" =~ [[:cntrl:][:space:]] ]]; then
                cand_sn="$meta_dom"
            fi
        fi
        unset -f _reuse_dom_ok _reuse_email_ok
        CERT_FILE="$cert"
        KEY_FILE="$key"
        if [[ "$mt" == "self_signed" || "$insecure" == "true" ]]; then
            CERT_TYPE="self_signed"
            IS_INSECURE="true"
        else
            CERT_TYPE="custom"
            IS_INSECURE="false"
        fi
        if [[ -n "$cand_sn" ]]; then
            SERVER_NAME="$cand_sn"
        fi
        return 0
    fi
}

setup_certificates() {
    # CLI 重装且未显式指定 HY2_CERT_TYPE 时，调用方会先 restore 现有配置并置位。
    if [[ "${HY2_CERT_REUSE:-0}" == "1" ]]; then
        log_info "沿用现有证书配置（${CERT_TYPE}${SERVER_NAME:+ · ${SERVER_NAME}}），不重新签发。"
        return 0
    fi
    mkdir -p "$HY2_CERT_DIR"
    # 迁移准备阶段复用已验证的证书，不提前切换DNS来申请新证书。
    if [[ -n "${HY2_CUSTOM_CERT_FILE:-}" || -n "${HY2_CUSTOM_KEY_FILE:-}" ]]; then
        if [[ "$HY2_CUSTOM_CERT_FILE" == -* || "$HY2_CUSTOM_KEY_FILE" == -* || "$HY2_CUSTOM_CERT_FILE" =~ [[:cntrl:]] || "$HY2_CUSTOM_KEY_FILE" =~ [[:cntrl:]] ]]; then
            log_err "迁移证书或私钥路径非法（以 - 开头或含控制字符）"
            return 1
        fi
        [[ -f "${HY2_CUSTOM_CERT_FILE:-}" && -r "${HY2_CUSTOM_CERT_FILE:-}" && -s "${HY2_CUSTOM_CERT_FILE:-}" \
            && -f "${HY2_CUSTOM_KEY_FILE:-}" && -r "${HY2_CUSTOM_KEY_FILE:-}" && -s "${HY2_CUSTOM_KEY_FILE:-}" ]] || { log_err "迁移证书文件不可读或为空"; return 1; }
        openssl x509 -in "$HY2_CUSTOM_CERT_FILE" -noout -checkend 3600 >/dev/null || { log_err "迁移证书无效或即将过期"; return 1; }
        openssl pkey -in "$HY2_CUSTOM_KEY_FILE" -noout >/dev/null 2>&1 || { log_err "迁移私钥无效"; return 1; }
        local cert_pem key_pem cert_pub key_pub
        cert_pem=$(openssl x509 -in "$HY2_CUSTOM_CERT_FILE" -pubkey -noout 2>/dev/null) || cert_pem=""
        key_pem=$(openssl pkey -in "$HY2_CUSTOM_KEY_FILE" -pubout 2>/dev/null) || key_pem=""
        [[ -n "$cert_pem" && -n "$key_pem" ]] || { log_err "迁移证书或私钥公钥提取失败"; return 1; }
        cert_pub=$(printf '%s\n' "$cert_pem" | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)
        key_pub=$(printf '%s\n' "$key_pem" | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)
        [[ -n "$cert_pub" && "$cert_pub" != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" && "$cert_pub" == "$key_pub" ]] || { log_err "迁移证书与私钥不匹配"; return 1; }
        CERT_TYPE="custom"
        CERT_FILE="$HY2_CUSTOM_CERT_FILE"
        KEY_FILE="$HY2_CUSTOM_KEY_FILE"
        SERVER_NAME="${HY2_DOMAIN:-$PUBLIC_IP}"
        # 归一成 JSON 布尔（2026-11-06 修）：它原样进 jq --argjson，yes / True 让 jq 失败、
        # client_meta.json 被截成空文件；1 写进去后自愈逻辑按字符串比较，每次都判漂移。
        case "${HY2_CUSTOM_INSECURE:-false}" in
            1|true|TRUE|True|yes|YES|Yes) IS_INSECURE="true" ;;
            *) IS_INSECURE="false" ;;
        esac
        log_info "已复用迁移证书，未改动DNS。"
        return
    fi

    
    echo -e "\n${CYAN}------------------------------------------------------------${PLAIN}"
    echo -e "${GREEN}TLS 证书配置方式：${PLAIN}"
    echo -e "  ${YELLOW}1.${PLAIN} 自签名证书 —— 最快，但客户端必须开「跳过证书校验」，个别客户端不支持"
    echo -e "  ${YELLOW}2.${PLAIN} 使用已有证书文件 (acme.sh / certbot 签发的 fullchain.pem + privkey.pem)"
    echo -e "  ${YELLOW}3.${PLAIN} 绑定域名自动申请 Let's Encrypt —— ${GREEN}已有域名的话强烈建议选这个${PLAIN}"
    echo -e "  ${YELLOW}4.${PLAIN} 自动扫描本机已装证书 (Let's Encrypt / acme.sh)"
    echo -e "${CYAN}------------------------------------------------------------${PLAIN}"
    echo -e "  ${YELLOW}怎么选：有域名 → 选 3（客户端零额外设置）；没域名 → 选 1（记得客户端开 insecure）。${PLAIN}"
    if [[ -n "${HY2_CERT_TYPE:-}" ]]; then
        cert_choice="$HY2_CERT_TYPE"
        log_info "已使用环境变量 HY2_CERT_TYPE=${cert_choice} 选择证书方式。"
    else
        read -rp "请选择证书类型 [默认: 1]: " cert_choice || true
        cert_choice=${cert_choice:-1}
    fi
    if [[ "$cert_choice" == "1" ]]; then
        log_info "已选自签名证书：客户端需开启「跳过证书校验 / insecure」。"
        log_info "本脚本生成的客户端直链已自动附带 pinSHA256 + insecure=1，按直链导入即可。"
    fi

    if [[ "$cert_choice" == "2" ]]; then
        read -rp "请输入证书公钥文件完整路径 (fullchain.pem/cert.crt): " input_cert || true
        read -rp "请输入证书私钥文件完整路径 (privkey.pem/private.key): " input_key || true
        if [[ ! -f "$input_cert" || ! -f "$input_key" ]]; then
            log_err "指定的文件不存在，将回退为自签名证书！"
            generate_self_signed_cert
        else
            # 证书链自检：文件里只有 1 张证书 = 叶证书，缺中间证书会让 Go 系客户端连不上。
            local chain_ok=1 sibling
            if [[ "$(pem_cert_count "$input_cert")" -lt 2 ]]; then
                sibling="$(dirname "$input_cert")/fullchain.cer"
                [[ -f "$sibling" ]] || sibling="$(dirname "$input_cert")/fullchain.pem"
                if [[ -f "$sibling" ]]; then
                    log_info "证书文件仅含叶证书，自动改用同目录的 $(basename "$sibling") 以携带完整证书链。"
                    input_cert="$sibling"
                else
                    log_err "警告：$(basename "$input_cert") 仅含叶证书，缺少中间证书。"
                    log_err "v2rayNG/Xray/hysteria 会报 'certificate signed by unknown authority' 而无法连接。"
                    read -rp "仍要继续使用该证书吗？(y/N): " force_leaf || true
                    [[ "$force_leaf" =~ ^[Yy]$ ]] || chain_ok=0
                fi
            fi
            # 与迁移路径同样把关（2026-11-04 修）：过期证书或别次签发的私钥照单全收时，
            # Hysteria / TLS 入站起不来或握手全失败，订阅却标成可信证书。
            if [[ "$chain_ok" == "1" ]] && ! _cert_key_usable "$input_cert" "$input_key"; then
                log_err "证书已过期 / 一天内过期，或与私钥不配对，将回退为自签名证书！"
                chain_ok=0
            fi
            if [[ "$chain_ok" == "1" ]]; then
                CERT_TYPE="custom"
                CERT_FILE="$input_cert"
                KEY_FILE="$input_key"
                read -rp "请输入证书绑定的域名 (SNI): " SERVER_NAME || true
                # 必须是合法域名（2026-11-04 修）：旧实现回车就退回公网 IP 且标成可信证书，
                # 生成的链接是 sni=<IP>、不带 insecure，客户端拿域名证书校验 IP 必然失败。
                SERVER_NAME="$(printf '%s' "${SERVER_NAME:-}" | tr 'A-Z' 'a-z')"
                if ! is_valid_domain "$SERVER_NAME"; then
                    log_err "证书绑定的域名不合法或为空（${SERVER_NAME:-<空>}），已取消，回退为自签名证书。"
                    generate_self_signed_cert
                    return 0
                fi
                IS_INSECURE="false"
            else
                log_err "已取消，回退为自签名证书。"
                generate_self_signed_cert
            fi
        fi
    elif [[ "$cert_choice" == "3" ]]; then
        setup_acme_certificate
    elif [[ "$cert_choice" == "4" ]]; then
        # ⚠️ 失败必须回退自签，不能裸调用（2026-10-09 修）：
        # select_local_certificate 会 return 1（本机没扫到完整证书链 / 选错编号 /
        # 域名留空）。原先是裸调用 + set -e，直接终止整个安装 —— 而菜单里
        # 自签本来就是一个合法选项，用户选了 4 却被迫重跑整个脚本才能退回去。
        # 现在回退到自签并说明原因。
        if ! select_local_certificate; then
            log_warn "未能使用本机已有证书（未找到完整证书链、或选择无效）。"
            log_warn "将回退为自签名证书 —— 客户端需开启「跳过证书校验 / insecure」。"
            generate_self_signed_cert
        fi
    else
        generate_self_signed_cert
    fi
}

select_local_certificate() {
    local cert_files=() key_files=() search_roots=(/etc/letsencrypt/live /root/.acme.sh)
    local cert key i choice dir base dom_prefix cand_key _home_acme
    local cur_uid="${EUID:-$(id -u)}"
    local _cp _st _uid _mode _safe
    # 仅扫描系统受控路径与属主/权限合规且最多三层深度的 /home/*/.acme.sh，绝不无限制全盘扫描 /home。
    for _home_acme in /home/*/.acme.sh; do
        if [[ -d "$_home_acme" && ! -L "$_home_acme" ]]; then
            _st="$(stat -L -c '%u %a' -- "$_home_acme" 2>/dev/null || stat -L -f '%u %Lp' -- "$_home_acme" 2>/dev/null || true)"
            _uid="${_st%% *}"
            _mode="${_st##* }"
            if [[ -n "$_st" && "$_uid" =~ ^[0-9]+$ && "$_mode" =~ ^[0-7]{3,4}$ \
                    && "$_uid" == "$cur_uid" && $(( 8#$_mode & 8#022 )) -eq 0 ]]; then
                search_roots+=("$_home_acme")
            fi
        fi
    done
    # 只接受【完整证书链】文件：fullchain.pem (certbot) / fullchain.cer (acme.sh)。
    # 废弃 `|` 字符串拼接改用平行数组与空字节分隔读取，防止路径含 `|` 或换行截断；
    # 同时严格校验证书目录、证书与私钥属主等于当前有效用户且不含组写/他人可写位（022）。
    while IFS= read -r -d '' cert; do
        dir="$(dirname -- "$cert")"
        base="$(basename -- "$cert")"
        [[ ! -L "$dir" ]] || continue
        _safe=1
        for _cp in "$dir" "$cert"; do
            if [[ -L "$_cp" ]]; then
                _uid="$(stat -c '%u' -- "$_cp" 2>/dev/null || stat -f '%u' -- "$_cp" 2>/dev/null || true)"
                if [[ ! "$_uid" =~ ^[0-9]+$ || "$_uid" != "$cur_uid" ]]; then
                    _safe=0; break
                fi
            fi
            _st="$(stat -L -c '%u %a' -- "$_cp" 2>/dev/null || stat -L -f '%u %Lp' -- "$_cp" 2>/dev/null || true)"
            _uid="${_st%% *}"
            _mode="${_st##* }"
            if [[ -z "$_st" || ! "$_uid" =~ ^[0-9]+$ || ! "$_mode" =~ ^[0-7]{3,4}$ \
                    || "$_uid" != "$cur_uid" || $(( 8#$_mode & 8#022 )) -ne 0 ]]; then
                _safe=0; break
            fi
        done
        (( _safe == 1 )) || continue
        if declare -F pem_cert_count >/dev/null 2>&1; then
            [[ "$(pem_cert_count "$cert")" -ge 2 ]] || continue
        fi
        key=""
        case "$base" in
            fullchain.pem) key="$dir/privkey.pem" ;;
            fullchain.cer)
                # 优先匹配同域名前缀私钥（如 example.com_ecc -> example.com.key），先核验安全属主与无 022 写位再交由 openssl 校验配对，
                # 不安全或不配对时安全回退扫描目录内其余受信任 .key。
                dom_prefix="$(basename -- "$dir")"
                dom_prefix="${dom_prefix%_ecc}"
                if [[ -n "$dom_prefix" && -f "$dir/${dom_prefix}.key" ]]; then
                    cand_key="$dir/${dom_prefix}.key"
                    _safe=1
                    if [[ -L "$cand_key" ]]; then
                        _uid="$(stat -c '%u' -- "$cand_key" 2>/dev/null || stat -f '%u' -- "$cand_key" 2>/dev/null || true)"
                        [[ "$_uid" =~ ^[0-9]+$ && "$_uid" == "$cur_uid" ]] || _safe=0
                    fi
                    if (( _safe == 1 )); then
                        _st="$(stat -L -c '%u %a' -- "$cand_key" 2>/dev/null || stat -L -f '%u %Lp' -- "$cand_key" 2>/dev/null || true)"
                        _uid="${_st%% *}"
                        _mode="${_st##* }"
                        if [[ -z "$_st" || ! "$_uid" =~ ^[0-9]+$ || ! "$_mode" =~ ^[0-7]{3,4}$ \
                                || "$_uid" != "$cur_uid" || $(( 8#$_mode & 8#022 )) -ne 0 ]]; then
                            _safe=0
                        fi
                    fi
                    if (( _safe == 1 )) && _cert_key_usable "$cert" "$cand_key"; then
                        key="$cand_key"
                    fi
                fi
                if [[ -z "$key" ]]; then
                    while IFS= read -r -d '' cand_key; do
                        _safe=1
                        if [[ -L "$cand_key" ]]; then
                            _uid="$(stat -c '%u' -- "$cand_key" 2>/dev/null || stat -f '%u' -- "$cand_key" 2>/dev/null || true)"
                            [[ "$_uid" =~ ^[0-9]+$ && "$_uid" == "$cur_uid" ]] || _safe=0
                        fi
                        if (( _safe == 1 )); then
                            _st="$(stat -L -c '%u %a' -- "$cand_key" 2>/dev/null || stat -L -f '%u %Lp' -- "$cand_key" 2>/dev/null || true)"
                            _uid="${_st%% *}"
                            _mode="${_st##* }"
                            if [[ -z "$_st" || ! "$_uid" =~ ^[0-9]+$ || ! "$_mode" =~ ^[0-7]{3,4}$ \
                                    || "$_uid" != "$cur_uid" || $(( 8#$_mode & 8#022 )) -ne 0 ]]; then
                                _safe=0
                            fi
                        fi
                        (( _safe == 1 )) || continue
                        if _cert_key_usable "$cert" "$cand_key"; then
                            key="$cand_key"
                            break
                        fi
                    done < <(find -L "$dir" -maxdepth 1 -type f -name '*.key' -print0 2>/dev/null)
                fi
                ;;
            *) continue ;;
        esac
        [[ -n "$key" && -f "$key" ]] || continue
        _safe=1
        if [[ -L "$key" ]]; then
            _uid="$(stat -c '%u' -- "$key" 2>/dev/null || stat -f '%u' -- "$key" 2>/dev/null || true)"
            [[ "$_uid" =~ ^[0-9]+$ && "$_uid" == "$cur_uid" ]] || _safe=0
        fi
        if (( _safe == 1 )); then
            _st="$(stat -L -c '%u %a' -- "$key" 2>/dev/null || stat -L -f '%u %Lp' -- "$key" 2>/dev/null || true)"
            _uid="${_st%% *}"
            _mode="${_st##* }"
            if [[ -z "$_st" || ! "$_uid" =~ ^[0-9]+$ || ! "$_mode" =~ ^[0-7]{3,4}$ \
                    || "$_uid" != "$cur_uid" || $(( 8#$_mode & 8#022 )) -ne 0 ]]; then
                _safe=0
            fi
        fi
        (( _safe == 1 )) || continue
        # 过期或私钥不配对的候选直接跳过（2026-11-04 修）：只有一个候选时会被
        # 无人值守自动选中，废弃域名留下的旧证书因此成了节点的「可信证书」。
        if _cert_key_usable "$cert" "$key"; then
            cert_files+=("$cert")
            key_files+=("$key")
        fi
    done < <(find -L "${search_roots[@]}" -maxdepth 3 -type f \( -name fullchain.pem -o -name fullchain.cer \) -print0 2>/dev/null)
    if [[ ${#cert_files[@]} -eq 0 ]]; then
        log_err "未发现含完整证书链的证书 (fullchain.pem / fullchain.cer)。"
        log_err "仅含叶证书的 <domain>.cer 或权限属主不受信任的证书已被跳过，请选择其他证书方式。"
        return 1
    fi
    echo -e "${GREEN}发现以下本机证书：${PLAIN}"
    for i in "${!cert_files[@]}"; do echo -e "  ${YELLOW}$((i+1)).${PLAIN} ${cert_files[$i]}"; done
    # 只有一张证书时无需询问 —— README 把 type 4 列为可用于免交互部署，
    # 但旧实现在无终端时会卡在两次 read 上（第二处还没有容错，
    # set -e 下会直接终止整个脚本）。
    if [[ ${#cert_files[@]} -eq 1 ]]; then
        choice=1
    else
        read -rp "请选择证书编号: " choice || true   # EOF 时走下面的无效选择分支
    fi
    [[ "$choice" =~ ^[1-9][0-9]{0,5}$ ]] && (( 10#$choice >= 1 && 10#$choice <= ${#cert_files[@]} )) || { log_err "无效选择。"; return 1; }
    cert="${cert_files[$((10#$choice-1))]}"; key="${key_files[$((10#$choice-1))]}"
    CERT_TYPE="custom"; CERT_FILE="$cert"; KEY_FILE="$key"; IS_INSECURE="false"
    # SNI 能直接从证书 SAN/CN 推出来时不必再问（无人值守路径的关键）。
    if [[ -z "${SERVER_NAME:-}" ]]; then
        # 跳过通配符名字（2026-11-04 修）：*.example.com 不能当 SNI，写进订阅后客户端
        # 发出非法主机名、TLS 校验失败。只有通配符时走下面的提问。
        SERVER_NAME="$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null | LC_ALL=C grep -oE 'DNS:[A-Za-z0-9*._-]+' | sed 's/^DNS://' | grep -v '^\*' | head -1 || true)"
        [[ -z "$SERVER_NAME" ]] && SERVER_NAME="$(openssl x509 -in "$cert" -noout -subject -nameopt multiline 2>/dev/null | sed -n 's/^[[:space:]]*commonName[[:space:]]*=[[:space:]]*//p' | grep -v '^\*' | head -1 || true)"
    fi
    if [[ -z "${SERVER_NAME:-}" ]]; then
        read -rp "请输入证书绑定的域名 (SNI): " SERVER_NAME || true
    fi
    [[ -n "$SERVER_NAME" ]] || { log_err "域名不能为空。"; return 1; }
    # SNI 必须是合法域名且在证书上（2026-11-04 修，与选项 2 同一判据）。
    SERVER_NAME="$(printf '%s' "$SERVER_NAME" | tr 'A-Z' 'a-z')"
    if ! is_valid_domain "$SERVER_NAME" || ! _cert_matches_domain "$cert" "$SERVER_NAME"; then
        log_err "域名 ${SERVER_NAME} 不合法或不在所选证书上。"
        CERT_TYPE=""; CERT_FILE=""; KEY_FILE=""; SERVER_NAME=""
        return 1
    fi
}

# 🔴 检查某个 TCP/UDP 端口是否已被占用，并报告占用者（供 ACME 前置检查用）
# 输出：空=空闲；否则是进程名（如 caddy）。
# ⚠️ 不用 `ss -H -tlnp --sport N`：iproute2 6.1.0 既不认 `--sport`，
#    而 `ss -t` 传错会让 ss 直接报错退出、被 2>/dev/null 吞掉，
#    结果是"明明被占却报空闲"—— 静默失败最危险，必须用 grep 兜底。
port_owner() {
    local proto="${1:-}" port="${2:-}" flag line pname
    case "$proto" in
        tcp) flag="-tlnp" ;;
        udp) flag="-ulnp" ;;
        *)   return 0 ;;
    esac
    # 内联端口合法性校验：禁止正则元字符与越界端口，避免把任意行误判为占用。
    ( export LC_ALL=C; [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] ) && (( 10#$port <= 65535 )) || return 0
    # 仅精确比对第 4 列（Local Address:Port）末尾端口号，不误命中远端地址或进程参数；
    # 精简镜像可能未装 iproute2（缺 ss），先判存并兜底管道失败，随后交由 python3 绑定探测。
    line=""
    if command -v ss >/dev/null 2>&1; then
        line="$(ss -H $flag 2>/dev/null | awk -v p="$port" '
            {
                addr = $4
                sub(/^.*[:.]/, "", addr)
                if (addr == p) { print; exit }
            }
        ' || true)"
    fi
    # 再用 python3 bind 兜底：ss 解析不出来时以实际能否绑定为准
    if [[ -z "$line" ]] && command -v python3 >/dev/null 2>&1; then
        if python3 -I -c '
import socket,sys
p=sys.argv[1];t=sys.argv[2]
s=socket.socket(socket.AF_INET, socket.SOCK_STREAM if t=="tcp" else socket.SOCK_DGRAM)
try:
    s.bind(("0.0.0.0",int(p))); sys.exit(1)
except OSError: sys.exit(0)
finally: s.close()
' "$port" "$proto" 2>/dev/null; then
            # 绑不上 = 确实被占，但 ss 没能报出是谁
            echo "unknown"
            return 0
        fi
        return 0
    fi
    [[ -z "$line" ]] && return 0
    pname="$(sed -n 's/.*users:((\"\([^\"]*\)\".*/\1/p' <<<"$line")"
    echo "${pname:-unknown}"
}

# 🔴🔴 检测本机 80/443 是否被占用，据此决定 ACME 该怎么签。
#
#背景：Let's Encrypt 只有两种验证方式，**都要求端口空闲**：
#   - HTTP-01    : 需要 TCP 80
#   - TLS-ALPN-01: 需要 TCP 443
# 在已经跑了 Caddy / Nginx 的机器上（绝大多数生产机）这两个端口都被占，
# 而 Hysteria 内置的 ACME 客户端**没有任何办法绕过**——
# 于是自动签发必然失败，用户只能退回去签证书，表现就是
# 「装好了但客户端连不上（还得开跳过证书校验）」。
#
# 结论：这时唯一干净的路是**让已在跑的反代（通常就是 Caddy）去签**，
# 它自己就是那个占着端口的程序，签完把 fullchain 交给 Hysteria复用即可。
# 两者完全可以共存：Hysteria 主监听是 **UDP** 端口，
# 与反代的 TCP/UDP 443 通常不冲突。
detect_webserver_squatting() {
    # 只看 TCP 80（2026-11-04 修）：内置 ACME 写的是 `type: http`（HTTP-01），只要 80。
    # 旧实现 443 被占也判「占用」，而本项目的 Reality 默认就在 443，于是 80 空着也
    # 走不了内置签发，被推去 Caddy / DNS API / 自签。
    local occupied=() who80
    who80="$(port_owner tcp 80)"
    [[ -n "$who80" ]]  && occupied+=("TCP 80 (${who80})")
    if [[ ${#occupied[@]} -eq 0 ]]; then
        ACRE_PORT_BLOCKER=""
        return 1   # 空闲：可以自己签
    fi
    ACRE_PORT_BLOCKER="$(printf '%s、' "${occupied[@]}")"; ACRE_PORT_BLOCKER="${ACRE_PORT_BLOCKER%、}"
    return 0       # 被占：需要复用
}

#🔴 从Caddy / Nginx 的存储里找出本机已签发的、匹配域名的【完整证书链】。
# 输出 "cert|key"（找到）或空串（没找到）。
find_cert_in_webserver() {
    local domain="$1" c k
    ( export LC_ALL=C; [[ "$domain" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] ) || return 1
    # 优先搜 Caddy 2.x：/var/lib/caddy/.local/share/caddy/certificates/<ca>/<domain>/
    # 🔴 CADDY_CERT_ROOT 可覆盖根路径：不同发行版/运行用户路径不同，
    #    同时留出测试注入点 —— 否则本函数无法被测试覆盖。
    local -a croots=()
    if [[ -n "${CADDY_CERT_ROOT:-}" ]]; then
        croots=("${CADDY_CERT_ROOT}")
    else
        croots=(/var/lib/caddy/.local/share/caddy/certificates
                /var/lib/caddy/certificates
                /root/.local/share/caddy/certificates)
    fi
    for r in "${croots[@]}"; do
        for c in "$r"/*/"$domain"/"$domain".crt; do
            k="${c%.crt}.key"
            _accept_cert_pair "$c" "$k" || continue
            echo "$c|$k"; return 0
        done
    done

    # 🔴 Nginx（certbot 签发）：布局完全不同，且路径由配置决定，不能硬编码。
    # Nginx 装机量远大于 Caddy，缺了这条会让大量用户仍退回自签。
    while IFS= read -r c; do
        [[ -n "$c" ]] || continue
        # certbot 的私钥是同目录的 privkey.pem（2026-11-04 修）：旧写法
        # ${c%.fullchain.pem} 去不掉 "/fullchain.pem" 里的斜杠，拼出
        # fullchain.pem.privkey.pem，Nginx + certbot 的证书永远复用不上。
        case "${c##*/}" in
            fullchain.pem) k="${c%/*}/privkey.pem" ;;
            *.crt)         k="${c%.crt}.key" ;;
            *.pem)         k="${c%.pem}.key"; [[ -s "$k" ]] || k="${c%.pem}-key.pem" ;;
        esac
        _accept_cert_pair "$c" "$k" || continue
        if _cert_matches_domain "$c" "$domain"; then
            echo "$c|$k"; return 0
        fi
    done < <(_nginx_cert_candidates)
    return 1
}

# 证书文件里 PEM 证书的张数，总是只输出一个数字（2026-11-03 修）。
# 旧写法 `$(grep -c … || echo 0)`：没有匹配时 grep 先打印 0 再返回 1，
# 结果是两行 0，`[[ … -lt 2 ]]` 算术报错判假 —— 不含证书的文件被当作完整链接受。
pem_cert_count() {
    local n
    [[ -f "${1:-}" && -r "$1" ]] || { echo 0; return 0; }
    n="$(tr -d '\r' < "$1" 2>/dev/null | grep -cx -- '-----BEGIN CERTIFICATE-----')" || true
    [[ "$n" =~ ^[0-9]+$ ]] || n=0
    echo "$n"
}

# 判断证书文件与其私钥是否构成一对可用组合
# 传入证书路径；私钥路径由调用方给出（不同布局命名不同：.key / privkey.pem）
_accept_cert_pair() {
    local c="$1" k="${2:-}"
    [[ -s "$c" ]] || return 1
    [[ -n "$k" ]] || return 1
    [[ -s "$k" ]] || return 1
    # 正式证书必须含完整链（>1 张）；只有 1 张说明是叶证书，
    # Go 系客户端（v2rayNG/Xray/hysteria）不会通过 AIA 补齐中间证书，
    # 会直接报 x509: certificate signed by unknown authority
    [[ "$(pem_cert_count "$c")" -ge 2 ]] || return 1
    _cert_key_usable "$c" "$k"
}

# 证书未过期（至少还有 1 天）且与私钥配对。
# 🔴 公私钥必须配对：不配对的证书装上去，握手 100% 失败。
# 过期检查（2026-11-04 补）：复用扫描、导入、本机扫描都曾收下过期证书并标成可信，
# 客户端校验全部失败，而面板显示一切正常。
_cert_key_usable() {
    local c="$1" k="$2" pub_pem prv_pem pub prv
    openssl x509 -in "$c" -noout -checkend 86400 >/dev/null 2>&1 || return 1
    pub_pem="$(openssl x509 -in "$c" -noout -pubkey 2>/dev/null)" || return 1
    prv_pem="$(openssl pkey -in "$k" -pubout 2>/dev/null)" || return 1
    [[ -n "$pub_pem" && -n "$prv_pem" ]] || return 1
    pub="$(printf '%s\n' "$pub_pem" | openssl sha256 2>/dev/null | awk '{print $NF}')"
    prv="$(printf '%s\n' "$prv_pem" | openssl sha256 2>/dev/null | awk '{print $NF}')"
    [[ -n "$pub" && "$pub" == "$prv" ]] || return 1
    return 0
}

# 列出 Nginx/certbot 可能存放的证书文件
_nginx_cert_candidates() {
    local d
    for d in /etc/letsencrypt/live/*/ /etc/nginx/certs/ /etc/nginx/ssl/ \
             /var/lib/letsencrypt/live/*/ /usr/local/nginx/conf/ssl/; do
        [[ -d "$d" ]] || continue
        # -L：certbot 的 live/<域名>/ 里全是指向 archive/ 的符号链接，-type f 一个都
        # 找不到（2026-11-04 修，SE 上实测）。
        find -L "$d" -maxdepth 1 -type f \( -name 'fullchain.pem' -o -name '*.crt' -o -name '*.pem' \) 2>/dev/null
    done
}

# 证书的 CN 或 SAN 是否命中目标域名
_cert_matches_domain() {
    local c="$1" domain="$2" names n parent
    # 只比对证书真正的名字（2026-11-06 修）：旧实现在 -subject 整行里 grep，O= / OU= / L=
    # 里出现目标域名也算命中，于是复用 / 导入了一张不覆盖该域名的证书，客户端校验失败。
    # 有 SAN 就只看 SAN 的 DNS 项（与客户端行为一致），没有 SAN 才看 CN。
    names="$(openssl x509 -in "$c" -noout -ext subjectAltName 2>/dev/null \
        | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS:[[:space:]]*//p')"
    if [[ -z "$names" ]]; then
        names="$(openssl x509 -in "$c" -noout -subject -nameopt multiline 2>/dev/null \
            | sed -n 's/^[[:space:]]*commonName[[:space:]]*=[[:space:]]*//p')"
    fi
    [[ -n "$names" ]] || return 1
    domain="${domain,,}"
    parent="${domain#*.}"
    while IFS= read -r n; do
        n="${n,,}"; n="${n%"${n##*[![:space:]]}"}"
        [[ "$n" == "$domain" ]] && return 0
        # 通配符只覆盖一级子域：hy2.example.com 匹配 *.example.com（2026-11-04 修）
        [[ "$parent" != "$domain" && "$parent" == *.* && "$n" == "*.${parent}" ]] && return 0
    done <<<"$names"
    return 1
}

# ------------------------------------------------------------------------------
# 对外占位页（防主动探测）
#
# 🔴 以前借 Caddy 签证书时追加的站点块是 `respond "hy2 cert holder" 200` ——
#    任何人打开这个域名都能看到「这是 hy2 节点」，主动探测一眼就能认出来。
#    现在只返回一个普通的「建设中」占位页：标题是域名本身，不含任何代理、
#    协议、软件名字样，看上去和无数停放中的域名一样。
# ------------------------------------------------------------------------------
caddy_decoy_directives() {
    local domain
    domain="$(printf '%s' "${1:-}" | LC_ALL=C tr -cd 'A-Za-z0-9.:_-')"
    [[ -n "$domain" ]] || domain="localhost"
    # Caddyfile 的反引号字符串可以多行、不做转义；正文里不能出现反引号。
    cat <<DEOF
	header Content-Type "text/html; charset=utf-8"
	header -Server
	respond \`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${domain}</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font:16px/1.6 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#444;background:#fafafa}main{text-align:center;padding:24px}h1{font-weight:500;font-size:22px;margin:0 0 8px}p{margin:0;color:#888}</style></head><body><main><h1>${domain}</h1><p>This site is under construction.</p></main></body></html>\` 200
DEOF
}

# 把老装机遗留的 `respond "hy2 cert holder" 200` 换成占位页。
# 拒绝符号链接 → 备份 → 同目录私有候选文件校验 → 校验通过后再原子替换 → reload；绝不先截断生产配置。
scrub_caddy_identity() {
    local cf="/etc/caddy/Caddyfile" bak="" cand="" domain="" line
    trap 'trap - RETURN; rm -f -- "${cand:-}" 2>/dev/null || true' RETURN
    if [[ -L "$cf" ]]; then
        log_err "${cf} 为符号链接，已拒绝修改。"
        return 1
    fi
    [[ ! -L "$cf" && -f "$cf" ]] || return 0
    grep -q 'respond "hy2 cert holder"' "$cf" 2>/dev/null || return 0
    command -v caddy >/dev/null 2>&1 || return 0
    bak="${cf}.bak-scrub-$(date +%Y%m%d-%H%M%S).$$"
    if [[ -L "$bak" ]] || ! (umask 077 && cat -- "$cf" > "$bak" && chmod 600 -- "$bak"); then
        log_err "备份 Caddyfile 失败，生产配置未改动。"
        return 1
    fi
    cand="$(umask 077 && mktemp "${cf}.scrub-tmp.XXXXXX")" || {
        log_err "创建 Caddyfile 候选临时文件失败，生产配置未改动。"
        return 1
    }
    # 逐行处理：遇到自报身份的 respond 行，用它所在站点块的域名生成占位页，仅写入候选临时文件。
    # 站点头兼容前导空白、协议前缀、端口后缀、多域名列表首项与行尾注释，并跳过不含点号的子块指令。
    domain=""
    local _hdr="" _first="" _clean_dom="" _re_scheme='^[Hh][Tt][Tt][Pp][Ss]?://(.*)$'
    local _re_dom='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'
    if ! {
        while IFS= read -r line || [[ -n "$line" ]]; do
            _hdr="${line%%#*}"
            _hdr="${_hdr#"${_hdr%%[![:space:]]*}"}"
            _hdr="${_hdr%"${_hdr##*[![:space:]]}"}"
            if [[ "$_hdr" == *'{' ]]; then
                _hdr="${_hdr%\{}"
                _hdr="${_hdr%"${_hdr##*[![:space:]]}"}"
                _first="${_hdr%%,*}"
                _first="${_first%%[[:space:]]*}"
                if [[ "$_first" =~ $_re_scheme ]]; then
                    _clean_dom="${BASH_REMATCH[1]}"
                else
                    _clean_dom="$_first"
                fi
                _clean_dom="${_clean_dom%%:*}"
                if [[ -n "$_clean_dom" ]] && ( export LC_ALL=C; [[ "$_clean_dom" =~ $_re_dom ]] ); then
                    domain="$_clean_dom"
                fi
            fi
            if [[ "$line" == *'respond "hy2 cert holder"'* ]]; then
                caddy_decoy_directives "${domain:-localhost}"
                continue
            fi
            if [[ "$line" == "# Hysteria 2 节点证书专用站点（由 install.sh 自动追加）" ]]; then
                line="# 证书签发站点（由 install.sh 自动追加）"
            fi
            printf '%s\n' "$line"
        done <"$cf"
    } >"$cand"; then
        rm -f -- "$cand"
        cand=""
        log_err "生成 Caddyfile 候选配置失败，生产配置未改动。"
        return 1
    fi
    # 必须先对候选文件执行 caddy validate，通过后再原子 mv -f 替换生产配置，绝不先截断生产 Caddyfile。
    if ! caddy validate --config "$cand" --adapter caddyfile >/dev/null 2>&1; then
        rm -f -- "$cand"
        cand=""
        log_warn "Caddy 占位页替换后校验不通过，生产配置未改动（备份 ${bak}）"
        return 1
    fi
    chmod --reference="$cf" "$cand" 2>/dev/null || chmod 644 -- "$cand" 2>/dev/null || true
    chown --reference="$cf" "$cand" 2>/dev/null || true
    if ! mv -f -- "$cand" "$cf"; then
        rm -f -- "$cand"
        cand=""
        log_err "原子替换 Caddyfile 失败，生产配置未改动。"
        return 1
    fi
    cand=""
    systemctl reload caddy 2>/dev/null || systemctl restart caddy 2>/dev/null || true
    log_info "已把 Caddy 上自报身份的证书站点换成普通占位页（备份 ${bak}）"
}

# 🔴 让已占端口的 Caddy 为某域名签一张证书（复用它的自动签发能力）。
# 不改动用户已有的 Caddyfile 逻辑，只**追加**一个极小的站点块，
# 签完证书由 Caddy 保管、Hysteria 只读，续期也由 Caddy 负责。
setup_cert_via_existing_caddy() {
    local domain="$1"
    local certdir="/var/lib/caddy/.local/share/caddy/certificates"
    local cf="/etc/caddy/Caddyfile" bak="" cand="" rb_tmp=""
    trap 'trap - RETURN; rm -f "${cand:-}" "${rb_tmp:-}" 2>/dev/null || true' RETURN
    command -v caddy >/dev/null 2>&1 || { log_err "未找到 caddy 命令。"; return 1; }
    local domain_lc
    domain_lc="$(printf '%s' "$domain" | tr 'A-Z' 'a-z')"
    # 零外部函数依赖的内联域名校验（独立摘出本函数测试时无需依赖 is_valid_domain）
    if [[ -z "$domain_lc" || ${#domain_lc} -gt 253 || "$domain_lc" == *..* ]] \
        || ( export LC_ALL=C; [[ "${domain_lc##*.}" =~ ^[0-9]+$ ]] ) \
        || ! ( export LC_ALL=C; [[ "$domain_lc" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] ); then
        log_err "域名格式不合法，已拒绝写入 Caddyfile: ${domain}"
        return 1
    fi
    domain="$domain_lc"

    log_step "检测到本机 Caddy，正尝试让它为 ${domain} 签发证书..."
    # 先看它手里有没有现成的（含自动续期签过的）
    if find_cert_in_webserver "$domain" >/dev/null 2>&1; then
        log_info "Caddy 已有 ${domain} 的证书，直接复用。"
        return 0
    fi

    # 备份后在同目录候选文件上构造并校验，校验通过才原子替换生产 Caddyfile
    if [[ -L "$cf" ]]; then
        log_err "/etc/caddy/Caddyfile 为符号链接，已拒绝修改。"
        return 1
    fi
    [[ -f "$cf" ]] || { log_err "找不到 /etc/caddy/Caddyfile。"; return 1; }
    bak="${cf}.bak-hy2-$(date +%Y%m%d-%H%M%S).$$"
    if [[ -L "$bak" ]] || ! (umask 077 && cat -- "$cf" > "$bak" && chmod 600 -- "$bak"); then
        rm -f -- "$bak" 2>/dev/null || true
        log_err "备份 Caddyfile 失败。"
        return 1
    fi
    log_info "已备份 Caddyfile -> ${bak}"

    # 幂等：非注释站点头精确查重，兼容协议前缀、端口后缀、多域名逗号/空白列表及大小写差异，避免重复追加。
    local appended=0
    if ! awk -v target="$domain" '
        {
            line = $0
            sub(/#.*$/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "" || line !~ /\173$/) next
            sub(/[[:space:]]*\173$/, "", line)
            n = split(line, toks, /[[:space:],]+/)
            for (i = 1; i <= n; i++) {
                t = tolower(toks[i])
                sub(/^https?:\/\//, "", t)
                sub(/:[0-9]+$/, "", t)
                if (t == target) { found = 1; exit 0 }
            }
        }
        END { exit(found ? 0 : 1) }
    ' "$cf"; then
        cand="$(umask 077 && mktemp "${cf}.hy2-tmp.XXXXXX")" || { log_err "创建 Caddyfile 候选临时文件失败。"; return 1; }
        if ! cp -p -- "$cf" "$cand" || ! cat >> "$cand" <<CEOF

# 证书签发站点（由 install.sh 自动追加）
# 用途：本机 80/443 已被 Caddy 占用，内置 ACME 无法自行签发，
# 故借 Caddy 之手签发并保管证书。对外只返回一个普通的占位页。
${domain} {
$(caddy_decoy_directives "$domain")
}
CEOF
        then
            rm -f -- "$cand"
            cand=""
            log_err "写入 Caddyfile 候选配置失败，生产配置未改动。"
            return 1
        fi
        if ! caddy validate --config "$cand" --adapter caddyfile >/dev/null 2>&1; then
            rm -f -- "$cand"
            cand=""
            log_err "追加后的 Caddyfile 校验不通过，生产配置未改动。"
            return 1
        fi
        if ! mv -f -- "$cand" "$cf"; then
            rm -f -- "$cand"
            cand=""
            log_err "原子替换 Caddyfile 失败，生产配置未改动。"
            return 1
        fi
        cand=""
        appended=1
    elif ! caddy validate --config "$cf" --adapter caddyfile >/dev/null 2>&1; then
        log_err "现有 Caddyfile 校验不通过，已中止。"
        return 1
    fi
    # reload 而非 restart：保住现有线上连接（Caddy 2 在跑生产站点）
    if ! systemctl reload caddy 2>/dev/null; then
        systemctl restart caddy 2>/dev/null || true
    fi
    sleep 3
    # 触发签发
    curl -s -o /dev/null -m 15 --max-filesize 65536 "http://${domain}/" 2>/dev/null || true

    log_info "等待 Caddy 完成 ACME 签发（通常 5~30 秒）..."
    local i
    for i in $(seq 1 12); do
        if find_cert_in_webserver "$domain" >/dev/null 2>&1; then
            log_info "Caddy 签发成功: ${certdir}"
            return 0
        fi
        sleep 5
    done
    if [[ "$appended" == 1 ]]; then
        if [[ ! -L "$cf" && ! -L "$bak" ]]; then
            rb_tmp="$(umask 077 && mktemp "${cf}.hy2-rb.XXXXXX")" 2>/dev/null || rb_tmp=""
            if [[ -n "$rb_tmp" ]] && cp -p -- "$bak" "$rb_tmp" 2>/dev/null; then
                # 备份文件本身锁定为 0600，回滚还原生产 Caddyfile 前必须恢复原文件权限与属主属组，
                # 避免把原本可读配置错改为 0600 导致非特权 Caddy 服务重载失败。
                chmod --reference="$cf" -- "$rb_tmp" 2>/dev/null || true
                chown --reference="$cf" -- "$rb_tmp" 2>/dev/null || true
                if mv -f -- "$rb_tmp" "$cf" 2>/dev/null; then
                    rb_tmp=""
                else
                    rm -f -- "${rb_tmp:-}" 2>/dev/null || true
                    rb_tmp=""
                    cat -- "$bak" > "$cf" 2>/dev/null || true
                fi
            else
                rm -f -- "${rb_tmp:-}" 2>/dev/null || true
                rb_tmp=""
                cat -- "$bak" > "$cf" 2>/dev/null || true
            fi
        fi
        if ! systemctl reload caddy 2>/dev/null; then
            systemctl restart caddy 2>/dev/null || true
        fi
        log_warn "签发超时，已从备份回滚本次自动追加到 Caddyfile 的占位站点块。"
    fi
    log_err "等待 60 秒仍未拿到证书。请查看: journalctl -u caddy -n 50"
    return 1
}

# 确保 acme.sh 可用：已有安装先做身份核验，没有就按固定 commit 校验后安装。
# DNS API 与借 Nginx 签发两条路共用（2026-10-29 从 setup_cert_via_dns_api 抽出）。
hy2_acme_ensure() {
    local acct="${HOME}/.acme.sh/acme.sh"
    if [[ -x "$acct" ]]; then
        # 已有安装：不重装、不覆盖；**身份核验不通过就硬失败**，
        # 绝不在执行该脚本 / 调用它签发之前放行。
        if ! hy2_acme_check_existing "$HOME/.acme.sh"; then
            log_err "已有 acme.sh 未通过身份核验，已停止：本次不执行它、不签发证书。"
            log_err "现有证书/账号/脚本均未被改动；按上面的修复办法处理后重跑。"
            return 1
        fi
    else
        log_step "正在安装 acme.sh ..."
        # 🔴 绝不把 get.acme.sh 的内容直接管道给 shell：那是下载即执行，
        # 而且 get.acme.sh 自己还会再去拉浮动 master 的 acme.sh。这里改成
        # pin commit + 逐文件 blob 身份校验，只有全部通过才执行安装器；
        # 任何失败都保持原环境不变。
        if ! hy2_acme_install_verified "$HOME/.acme.sh"; then
            log_err "acme.sh 安装失败或未通过校验。"
            log_err "本项目不再执行未校验的远程安装脚本；请确认本机可访问 GitHub API 后重试。"
            return 1
        fi
    fi
    [[ -x "$acct" ]] || { log_err "acme.sh 不可用。"; return 1; }
    hy2_acme_ensure_renew_timer "$HOME/.acme.sh" \
        || log_warn "未能安装 acme.sh 续期定时器，请自行安排每日执行 ${acct} --cron。"
    return 0
}

# 没有 cron 的机器上用 systemd timer 跑 acme.sh --cron（2026-11-04 加）：
# 续期与 reloadcmd 钩子只在 --cron 时触发，没人调用它证书 90 天后就过期。
# 有 crontab 且上游已写入计划任务时不重复安装。
hy2_acme_ensure_renew_timer() {
    local home="$1" unit_dir="${HY2_SYSTEMD_DIR:-/etc/systemd/system}"
    local svc_tmp="" tmr_tmp=""
    trap 'trap - RETURN; rm -f "${svc_tmp:-}" "${tmr_tmp:-}" 2>/dev/null || true' RETURN
    if [[ -z "$home" || "$home" == -* || "$home" =~ [[:space:][:cntrl:]\"\'\`\;%\$] ]]; then
        return 1
    fi
    if command -v crontab >/dev/null 2>&1 \
            && crontab -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' | grep -qF 'acme.sh --cron'; then
        return 0
    fi
    command -v systemctl >/dev/null 2>&1 || return 1
    if [[ -L "${unit_dir}" || -L "${unit_dir}/hy2-acme-renew.service" || -L "${unit_dir}/hy2-acme-renew.timer" ]]; then
        return 1
    fi
    svc_tmp="$(umask 077 && mktemp "${unit_dir}/.hy2-acme-renew.service.XXXXXX")" || return 1
    printf '%s\n' '[Unit]' 'Description=acme.sh certificate renewal (hysteria2-installer)' '' \
        '[Service]' 'Type=oneshot' "ExecStart=${home}/acme.sh --cron --home ${home}" \
        > "$svc_tmp" || return 1
    chmod 0644 "$svc_tmp" && mv -f "$svc_tmp" "${unit_dir}/hy2-acme-renew.service" || return 1
    svc_tmp=""
    tmr_tmp="$(umask 077 && mktemp "${unit_dir}/.hy2-acme-renew.timer.XXXXXX")" || return 1
    printf '%s\n' '[Unit]' 'Description=Daily acme.sh renewal (hysteria2-installer)' '' \
        '[Timer]' 'OnCalendar=daily' 'RandomizedDelaySec=3600' 'Persistent=true' '' \
        '[Install]' 'WantedBy=timers.target' \
        > "$tmr_tmp" || return 1
    chmod 0644 "$tmr_tmp" && mv -f "$tmr_tmp" "${unit_dir}/hy2-acme-renew.timer" || return 1
    tmr_tmp=""
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now hy2-acme-renew.timer >/dev/null 2>&1
}

# 安装或原子刷新证书续期托管重载脚本 /usr/local/bin/hy2-cert-reload.sh：
# 续期触发时先按故障关闭核验整机流量停用状态，再逐一确认各扩展服务归属本工具托管后才 try-restart，
# 严禁在整机停用态下复活代理服务或重启宿主机第三方 xray/gost/sing-box。
hy2_install_cert_reload_hook() {
    local hook_path="${1:-/usr/local/bin/hy2-cert-reload.sh}"
    local hook_dir="" hook_tmp=""
    trap 'trap - RETURN; rm -f -- "${hook_tmp:-}" 2>/dev/null || true' RETURN
    hook_dir="$(dirname -- "$hook_path")"
    if [[ -L "$hook_dir" || -L "$hook_path" ]]; then
        log_err "证书续期重载脚本目录或目标路径为符号链接，拒绝写入: ${hook_path}"
        return 1
    fi
    [[ -d "$hook_dir" ]] || mkdir -p -- "$hook_dir" || {
        log_err "无法创建证书续期重载脚本目录: ${hook_dir}"
        return 1
    }
    if [[ -L "$hook_dir" || -L "$hook_path" ]]; then
        log_err "证书续期重载脚本目录或目标路径为符号链接，拒绝写入: ${hook_path}"
        return 1
    fi
    hook_tmp="$(umask 077 && mktemp "${hook_path}.XXXXXX")" || {
        log_err "无法创建证书续期重载脚本临时文件: ${hook_path}"
        return 1
    }
    if ! cat > "$hook_tmp" <<'HY2CERTRELOAD'
#!/usr/bin/env bash
# managed by hysteria2-installer (hy2-cert-reload)
# 证书续期托管重载钩子：遵循整机流量停用熔断，并仅重启确认归属本工具托管的服务单元。
set -u

CFG_DIR="/etc/hysteria"
UNIT_DIR="/etc/systemd/system"

# 整机流量超额停用判定（故障关闭：文件不存在且非软链才视为未停用；软链/损坏/非法/无法解析均按停用跳过重载）。
hy2_cert_reload_is_suspended() {
    local pj="${CFG_DIR}/portal.json" val="" sz=""
    if [[ ! -e "$pj" && ! -L "$pj" ]]; then
        return 1
    fi
    [[ ! -L "$pj" && -f "$pj" && -r "$pj" ]] || return 0
    if command -v python3 >/dev/null 2>&1 && python3 -I -c 'import json' >/dev/null 2>&1; then
        if python3 -I - "$pj" 2>/dev/null <<'PYRELOADSUSP'
import json, os, stat, sys
p = sys.argv[1]
if os.path.islink(p):
    sys.exit(1)
fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 8 * 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, 'rb') as fh:
        fd = -1
        raw = fh.read(8 * 1024 * 1024 + 1)
finally:
    if fd >= 0:
        os.close(fd)
if len(raw) > 8 * 1024 * 1024:
    sys.exit(1)
data = json.loads(raw.decode('utf-8'))
if not isinstance(data, dict):
    sys.exit(1)
ts = data.get('traffic_suspend')
if ts is None:
    sys.exit(0)
if not isinstance(ts, dict):
    sys.exit(1)
if 'suspended' not in ts or ts['suspended'] is False:
    sys.exit(0)
sys.exit(1)
PYRELOADSUSP
        then
            return 1
        fi
        return 0
    elif command -v jq >/dev/null 2>&1; then
        sz="$(wc -c < "$pj" 2>/dev/null | tr -d '[:space:]')" || return 0
        [[ "$sz" =~ ^[0-9]+$ && "$sz" -le 8388608 ]] || return 0
        val="$(jq -r 'if type=="object" then if (.traffic_suspend == null) then "false" elif (.traffic_suspend|type)=="object" then if ((.traffic_suspend | has("suspended") | not) or (.traffic_suspend.suspended == false)) then "false" elif (.traffic_suspend.suspended == true) then "true" else "invalid" end else "invalid" end else "invalid" end' "$pj" 2>/dev/null)" || return 0
        [[ "$val" == "false" ]] && return 1
        return 0
    else
        return 0
    fi
}

command -v systemctl >/dev/null 2>&1 || exit 0
if hy2_cert_reload_is_suspended; then
    exit 0
fi

# 非停用态下重载主协议服务
systemctl try-restart hysteria-server >/dev/null 2>&1 || true

# 仅在确认单元为本工具托管常规文件时才执行 try-restart，严禁触碰第三方服务
if [[ ! -L "${UNIT_DIR}/xray.service" && -f "${UNIT_DIR}/xray.service" ]] \
        && grep -qF 'ExecStart=/usr/local/bin/xray run -c /etc/hysteria/xray.json' "${UNIT_DIR}/xray.service" 2>/dev/null; then
    systemctl try-restart xray >/dev/null 2>&1 || true
fi

if [[ ! -L "${UNIT_DIR}/hy2-anytls.service" && -f "${UNIT_DIR}/hy2-anytls.service" ]] \
        && grep -qF 'ExecStart=/usr/local/bin/sing-box run -c /etc/hysteria/anytls.json' "${UNIT_DIR}/hy2-anytls.service" 2>/dev/null; then
    systemctl try-restart hy2-anytls >/dev/null 2>&1 || true
fi

if [[ ! -L "${UNIT_DIR}/hy2-tuic.service" && -f "${UNIT_DIR}/hy2-tuic.service" ]] \
        && grep -qF 'ExecStart=/usr/local/bin/sing-box run -c /etc/hysteria/tuic.json' "${UNIT_DIR}/hy2-tuic.service" 2>/dev/null; then
    systemctl try-restart hy2-tuic >/dev/null 2>&1 || true
fi

if [[ ! -L "${CFG_DIR}/.hy2-gost-owned" && -f "${CFG_DIR}/.hy2-gost-owned" ]] \
        && [[ ! -L "${UNIT_DIR}/gost.service" && -f "${UNIT_DIR}/gost.service" ]] \
        && grep -qF 'ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml' "${UNIT_DIR}/gost.service" 2>/dev/null; then
    systemctl try-restart gost >/dev/null 2>&1 || true
fi

exit 0
HY2CERTRELOAD
    then
        rm -f -- "$hook_tmp"
        hook_tmp=""
        log_err "写入证书续期重载脚本内容失败: ${hook_path}"
        return 1
    fi
    if ! chmod 0755 "$hook_tmp" || ! mv -f -- "$hook_tmp" "$hook_path"; then
        rm -f -- "$hook_tmp"
        hook_tmp=""
        log_err "原子替换证书续期重载脚本失败: ${hook_path}"
        return 1
    fi
    hook_tmp=""
    return 0
}

# 借本机 Nginx 完成 HTTP-01 签发（2026-10-29）。
#
# 80 被 Nginx 占着时，Hysteria 内置 ACME 无法监听 80；但 HTTP-01 只要求
# http://<域名>/.well-known/acme-challenge/<token> 能取到文件 —— 让 Nginx 来回答即可：
#   * Nginx 里已有该域名的站点：用 acme.sh 的 --nginx 模式，它临时往那个
#     server 块里插入验证路径、签完还原，不碰站点其它配置；
#   * 没有：新增 conf.d/hy2-acme-<域名>.conf，只回答验证路径、其余一律 404。
#     这个文件要保留 —— 以后 acme.sh 自动续期还要用它。
# 任何对 Nginx 配置的改动都先 `nginx -t`，不通过立即撤销，绝不能把现有网站弄挂。
# 输出 "cert|key"；返回 1 表示这条路走不通（调用方继续走 DNS API 兜底）。
HY2_ACME_WEBROOT="/var/lib/hy2-acme-webroot"

nginx_has_server_name() {
    # nginx -T 输出全部生效配置。先按 ; { } 切成单条指令再找 server_name ——
    # 不能只认行首：`server { listen 80; server_name a.com; }` 这种写在一行里的
    # 站点会被漏掉，随后新建的同名 server 块会把原网站顶成 404（SE 实测踩到）。
    # 先去注释、并成一行：server_name 的多个域名可以跨行书写；域名匹配不区分大小写。
    nginx -T 2>/dev/null | sed 's/#.*//' | tr '\n' ' ' | tr ';{}' '\n\n\n' \
        | sed -nE 's/^[[:space:]]*server_name[[:space:]]+//p' | tr -s ' \t' '\n\n' | grep -qixF "$1"
}

nginx_name_conflict() {
    # 同名 server 块并存时 nginx 只给警告、仍能加载，但先加载的那个会接管该域名。
    nginx -t 2>&1 | grep -qiF "conflicting server name \"$1\""
}

nginx_reload_checked() {
    nginx -t >/dev/null 2>&1 || return 1
    systemctl reload nginx >/dev/null 2>&1 || nginx -s reload >/dev/null 2>&1
}

setup_cert_via_nginx() {
    local domain="$1" email="$2"
    local _nginx_tmp=""
    # 调用方用 $(...) 取 "cert|key"：日志与 acme.sh 输出全部改走 stderr，
    # 只有最后那一行结果写到 fd 3（原 stdout）。
    exec 3>&1 1>&2
    # 统一将域名转小写规范化，防止 Nginx 配置文件、证书路径与卸载正则大小写分裂。
    domain="$(printf '%s' "$domain" | tr 'A-Z' 'a-z')"
    if [[ -z "$domain" || ${#domain} -gt 253 ]] \
            || ( export LC_ALL=C; [[ "${domain##*.}" =~ ^[0-9]+$ ]] ) \
            || ! ( export LC_ALL=C; [[ "$domain" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] ); then
        log_err "借 Nginx 签发拒绝非法域名: ${domain}"
        return 1
    fi
    if [[ -n "$email" && ( "$email" == -* || "$email" =~ [[:space:][:cntrl:]] ) ]]; then
        log_err "借 Nginx 签发拒绝非法邮箱参数: ${email}"
        return 1
    fi
    command -v nginx >/dev/null 2>&1 || return 1
    [[ "$(port_owner tcp 80)" == *nginx* ]] || { log_warn "TCP 80 不是 Nginx 在监听，无法借 Nginx 签发。"; return 1; }
    if ! nginx -t >/dev/null 2>&1; then
        log_warn "Nginx 现有配置自检 (nginx -t) 未通过，为避免影响现有网站，不借 Nginx 签发。"
        return 1
    fi
    hy2_acme_ensure || return 1
    # hy2_acme_ensure 内部可能使用 RETURN 陷阱，在它返回后再挂本函数清理陷阱防止被覆盖。
    trap 'trap - RETURN; rm -f "${_nginx_tmp:-}"' RETURN
    local acct="${HOME}/.acme.sh/acme.sh" conf="" rc=0
    local created_owned_conf=0
    local -a _ng_acme_args=(--server letsencrypt --keylength ec-256)
    if [[ -n "$email" ]]; then
        _ng_acme_args+=(--accountemail "$email")
    fi
    export SKIP_ACME_SH_UPGRADE=1

    if nginx_has_server_name "$domain"; then
        log_step "Nginx 已有 ${domain} 的站点，用 acme.sh --nginx 模式临时插入验证路径..."
        (umask 077; "$acct" --issue --nginx -d "$domain" "${_ng_acme_args[@]}") || rc=$?
    else
        conf="/etc/nginx/conf.d/hy2-acme-${domain}.conf"
        if [[ -e "$conf" || -L "$conf" ]]; then
            log_warn "目标 Nginx 配置文件已存在或为符号链接，无法确认归属；保留原文件并跳过自动建站。"
            return 1
        fi
        if [[ -L "$HY2_ACME_WEBROOT" ]]; then
            log_warn "HY2_ACME_WEBROOT 不允许为符号链接，跳过自动建站。"
            return 1
        fi
        if [[ ! -d /etc/nginx/conf.d ]]; then
            log_warn "找不到 /etc/nginx/conf.d，无法为 ${domain} 新增验证配置。"
            return 1
        fi
        log_step "为 ${domain} 新增只响应 ACME 验证路径的 Nginx 配置: ${conf}"
        mkdir -p "$HY2_ACME_WEBROOT/.well-known/acme-challenge"
        chmod 755 "$HY2_ACME_WEBROOT" "$HY2_ACME_WEBROOT/.well-known" "$HY2_ACME_WEBROOT/.well-known/acme-challenge"
        local listen6="    listen [::]:80;"
        [[ -f /proc/net/if_inet6 ]] || listen6=""
        _nginx_tmp="$(umask 077; mktemp "${conf}.XXXXXX")" || {
            log_warn "无法为 ${conf} 创建临时文件，跳过自动建站。"
            return 1
        }
        if ! cat > "$_nginx_tmp" <<EOF
# 由 hysteria2-installer 生成：只用于 Let's Encrypt 签发与续期 ${domain}，请勿删除。
server {
    listen 80;
${listen6}
    server_name ${domain};
    location ^~ /.well-known/acme-challenge/ {
        root ${HY2_ACME_WEBROOT};
        default_type text/plain;
        try_files \$uri =404;
    }
    location / {
        return 404;
    }
}
EOF
        then
            rm -f "$_nginx_tmp"
            log_warn "写入 ${conf} 失败，跳过自动建站。"
            return 1
        fi
        chmod 644 "$_nginx_tmp"
        mv -f "$_nginx_tmp" "$conf"
        _nginx_tmp=""
        created_owned_conf=1
        if ! nginx_reload_checked; then
            # IPv6 监听不可用时再试一次只监听 IPv4（走同目录临时文件原子替换）。
            _nginx_tmp="$(umask 077; mktemp "${conf}.XXXXXX")" || _nginx_tmp=""
            if [[ -n "$_nginx_tmp" ]] && grep -vF 'listen [::]:80;' "$conf" > "$_nginx_tmp" \
                    && chmod 644 "$_nginx_tmp" && mv -f "$_nginx_tmp" "$conf"; then
                _nginx_tmp=""
            else
                rm -f "${_nginx_tmp:-}"
                _nginx_tmp=""
            fi
            if ! nginx_reload_checked; then
                rm -f "$conf"
                nginx_reload_checked || true
                log_warn "新增的 Nginx 配置未通过 nginx -t，已撤销，现有网站不受影响。"
                return 1
            fi
        fi
        if ! nginx -T 2>/dev/null | grep -qF "$conf"; then
            rm -f "$conf"
            nginx_reload_checked || true
            log_warn "Nginx 主配置没有包含 /etc/nginx/conf.d/*.conf，无法借 Nginx 签发。"
            return 1
        fi
        # 最后一道保险：检测漏掉了已有的同名站点时，新块会抢走这个域名，立即撤销。
        if nginx_name_conflict "$domain"; then
            rm -f "$conf"
            nginx_reload_checked || true
            log_warn "Nginx 里已有 ${domain} 的站点，新增配置会与它冲突，已撤销。"
            return 1
        fi
        (umask 077; "$acct" --issue -w "$HY2_ACME_WEBROOT" -d "$domain" "${_ng_acme_args[@]}") || rc=$?
    fi

    if [[ ! -L "${HOME}/.acme.sh/account.conf" && -f "${HOME}/.acme.sh/account.conf" ]]; then
        chmod 600 "${HOME}/.acme.sh/account.conf" 2>/dev/null || true
    fi
    local certdir="$HOME/.acme.sh/${domain}_ecc"
    # acme.sh 返回 2 表示「证书仍有效、本次跳过」，同样算成功。
    if [[ ( $rc -ne 0 && $rc -ne 2 ) || ! -s "$certdir/fullchain.cer" || ! -s "$certdir/${domain}.key" ]]; then
        # 签发失败就撤掉本次新增的验证配置，不在 Nginx 里留下无用的 server 块。
        if [[ -n "$conf" ]]; then
            rm -f "$conf"
            nginx_reload_checked || true
        fi
        log_err "借 Nginx 签发失败（acme.sh 返回 ${rc}）。常见原因：域名没解析到本机、云安全组没放行 TCP 80。"
        return 1
    fi
    # 签发成功后立即收紧账户配置与原始签发私钥权限，防止其他本地用户读取凭据或私钥。
    if [[ ! -L "${HOME}/.acme.sh/account.conf" && -f "${HOME}/.acme.sh/account.conf" ]]; then
        chmod 600 "${HOME}/.acme.sh/account.conf" || {
            if [[ "$created_owned_conf" == 1 && -n "$conf" ]]; then
                rm -f "$conf"
                nginx_reload_checked || true
            fi
            log_err "无法收紧证书账户配置权限: ${HOME}/.acme.sh/account.conf"
            return 1
        }
    fi
    if [[ ! -L "$certdir/${domain}.key" && -f "$certdir/${domain}.key" ]]; then
        chmod 600 "$certdir/${domain}.key" || {
            if [[ "$created_owned_conf" == 1 && -n "$conf" ]]; then
                rm -f "$conf"
                nginx_reload_checked || true
            fi
            log_err "无法收紧签发私钥权限: ${certdir}/${domain}.key"
            return 1
        }
    fi
    # 复制到 /etc/hysteria/cert 并登记续期后的重启命令：Hysteria / Xray / sing-box
    # 都只在启动时读证书，续期后不重启就一直用旧证书，到期即全部握手失败。
    local out_cert="${HY2_CERT_DIR}/acme-${domain}.crt" out_key="${HY2_CERT_DIR}/acme-${domain}.key"
    if [[ -L "$HY2_CERT_DIR" || -L "$out_cert" || -L "$out_key" ]]; then
        if [[ "$created_owned_conf" == 1 && -n "$conf" ]]; then
            rm -f "$conf"
            nginx_reload_checked || true
        fi
        log_err "证书目标目录或文件不允许为符号链接，拒绝写入。"
        return 1
    fi
    mkdir -p "$HY2_CERT_DIR"
    if declare -F hy2_install_cert_reload_hook >/dev/null 2>&1; then
        if ! hy2_install_cert_reload_hook; then
            if [[ "$created_owned_conf" == 1 && -n "$conf" ]]; then
                rm -f "$conf"
                nginx_reload_checked || true
            fi
            log_err "安装证书续期托管重载脚本失败。"
            return 1
        fi
    fi
    if ! (umask 077; "$acct" --install-cert -d "$domain" --ecc \
            --fullchain-file "$out_cert" --key-file "$out_key" \
            --reloadcmd "/usr/local/bin/hy2-cert-reload.sh" >/dev/null) \
            || [[ ! -s "$out_cert" || ! -s "$out_key" ]]; then
        # 与签发失败同样撤掉本次新增的验证配置（2026-11-03 修）：旧实现直接 return，
        # 留下一个没有归属标记的 server 块 —— Nginx 继续为该域名回 404，下次运行
        # 撞上「无法确认归属」永久走不通，卸载也认不出它。
        if [[ "$created_owned_conf" == 1 && -n "$conf" ]]; then
            rm -f "$conf"
            nginx_reload_checked || true
        fi
        log_err "证书已签发，但复制到 ${HY2_CERT_DIR} 失败或目标文件为空。"
        return 1
    fi
    chmod 600 "$out_key" || {
        if [[ "$created_owned_conf" == 1 && -n "$conf" ]]; then
            rm -f "$conf"
            nginx_reload_checked || true
        fi
        log_err "无法收紧私钥权限: ${out_key}"
        return 1
    }
    if [[ "$created_owned_conf" == 1 ]]; then
        mkdir -p "$HY2_DIR"
        (umask 077; : > "$HY2_DIR/.hy2-nginx-acme-${domain}.owned" && chmod 600 "$HY2_DIR/.hy2-nginx-acme-${domain}.owned")
    fi
    log_info "借 Nginx 签发成功；续期由 acme.sh 定时任务自动完成，续期后自动重启相关服务。"
    echo "$out_cert|$out_key" >&3
    return 0
}

# 🔴 兜底路线：在 80/443 被占、且无法借反代签发时，用 **acme.sh 的 DNS API**签发。
#
# 为什么这是端口冲突下唯一还走得通的路：
#   HTTP-01 要 80、TLS-ALPN-01 要 443 —— 两个都被占就彻底没辙。
#   而 DNS-01 验证走的是 **DNS 查询**（往 _acme-challenge.<域名> 写一条 TXT），
#   **完全不碰任何端口**，因此与端口占用彻底解耦。
#
# 代价：需要 DNS 服务商的 API 凭据。凭据从环境变量读，不落仓库：
#   HY2_CF_TOKEN                  （Cloudflare API Token，推荐；邮箱可不填）
#   HY2_CF_KEY + HY2_CF_EMAIL     （Cloudflare Global API Key）
#   HY2_ALICLOUD_KEY + HY2_ALICLOUD_SECRET（阿里云）
#   HY2_DP_TOKEN                  （DuckDNS，交给 acme.sh 的 DuckDNS_Token）
# 拿不到凭据就明确告诉用户怎么办，而不是静默退回自签。
setup_cert_via_dns_api() {
    local domain="$1" email="${2:-}"
    # 调用方用 $(...) 取 "cert|key"：日志与 acme.sh 输出全部改走 stderr，
    # 只有最后那一行结果写到 fd 3（原 stdout）。此前日志混进结果，CERT_FILE
    # 会变成「一大段日志 + 路径」，Hysteria 读不到证书（2026-10-29 修）。
    exec 3>&1 1>&2
    if [[ -z "$domain" || ${#domain} -gt 253 ]] \
            || ( export LC_ALL=C; [[ "${domain##*.}" =~ ^[0-9]+$ ]] ) \
            || ! ( export LC_ALL=C; [[ "$domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] ); then
        log_err "DNS API 签发拒绝非法域名: ${domain}"
        return 1
    fi
    local _cred_re='^[A-Za-z0-9._:+/@=-]+$' _em_re='^[A-Za-z0-9._%+][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
    _dns_em_ok() {
        local _e="$1"
        [[ "$_e" != -* && ! "$_e" =~ [[:space:][:cntrl:]] ]] || return 1
        if declare -F is_valid_email >/dev/null 2>&1 && declare -F is_valid_domain >/dev/null 2>&1; then is_valid_email "$_e"; return $?; fi
        [[ "$_e" != *..* ]] && ( export LC_ALL=C; [[ "$_e" =~ $_em_re ]] )
    }
    if [[ -n "$email" ]] && ! _dns_em_ok "$email"; then
        unset -f _dns_em_ok
        log_err "DNS API 签发拒绝非法通知邮箱（不得以短横线开头或含空白控制字符）。"
        return 1
    fi

    # 凭据先校验后装 acme.sh；严格白名单拦截空白、控制字符与外壳元字符，防 account.conf 注入。
    local provider="" prov_env=""
    if [[ -n "${HY2_CF_TOKEN:-}" ]]; then
        if [[ "$HY2_CF_TOKEN" =~ [[:cntrl:][:space:]] ]] || ! ( export LC_ALL=C; [[ "$HY2_CF_TOKEN" =~ $_cred_re ]] ); then
            unset -f _dns_em_ok; log_err "Cloudflare DNS API 凭据包含控制字符或非法字符，请清理后重试。"; return 1
        fi
        if [[ -n "${HY2_CF_EMAIL:-}" ]] && ! _dns_em_ok "$HY2_CF_EMAIL"; then
            unset -f _dns_em_ok; log_err "Cloudflare DNS API 邮箱包含控制字符或格式不合法，请清理后重试。"; return 1
        fi
        provider="Cloudflare"; prov_env="HY2_CF_TOKEN"
    elif [[ -n "${HY2_CF_KEY:-}" ]]; then
        if [[ -z "${HY2_CF_EMAIL:-}" ]]; then
            unset -f _dns_em_ok; log_err "Cloudflare Global API Key 需要 HY2_CF_KEY 与 HY2_CF_EMAIL 两项，缺 HY2_CF_EMAIL。"; return 1
        fi
        if [[ "$HY2_CF_KEY" =~ [[:cntrl:][:space:]] ]] || ! ( export LC_ALL=C; [[ "$HY2_CF_KEY" =~ $_cred_re ]] ); then
            unset -f _dns_em_ok; log_err "Cloudflare DNS API 凭据包含控制字符或非法字符，请清理后重试。"; return 1
        fi
        if ! _dns_em_ok "$HY2_CF_EMAIL"; then
            unset -f _dns_em_ok; log_err "Cloudflare DNS API 邮箱包含控制字符或格式不合法，请清理后重试。"; return 1
        fi
        provider="Cloudflare"; prov_env="HY2_CF_KEY + HY2_CF_EMAIL"
    elif [[ -n "${HY2_ALICLOUD_KEY:-}" ]]; then
        if [[ -z "${HY2_ALICLOUD_SECRET:-}" ]]; then
            unset -f _dns_em_ok; log_err "阿里云 DNS API 需要 HY2_ALICLOUD_KEY 与 HY2_ALICLOUD_SECRET 两项，缺 HY2_ALICLOUD_SECRET。"; return 1
        fi
        if [[ "$HY2_ALICLOUD_KEY" =~ [[:cntrl:][:space:]] || "$HY2_ALICLOUD_SECRET" =~ [[:cntrl:][:space:]] ]] \
                || ! ( export LC_ALL=C; [[ "$HY2_ALICLOUD_KEY" =~ $_cred_re && "$HY2_ALICLOUD_SECRET" =~ $_cred_re ]] ); then
            unset -f _dns_em_ok; log_err "阿里云 DNS API 凭据包含控制字符或非法字符，请清理后重试。"; return 1
        fi
        provider="阿里云";    prov_env="HY2_ALICLOUD_KEY + HY2_ALICLOUD_SECRET"
    elif [[ -n "${HY2_DP_TOKEN:-}" ]]; then
        if [[ "$HY2_DP_TOKEN" =~ [[:cntrl:][:space:]] ]] || ! ( export LC_ALL=C; [[ "$HY2_DP_TOKEN" =~ $_cred_re ]] ); then
            unset -f _dns_em_ok; log_err "DuckDNS API 凭据包含控制字符或非法字符，请清理后重试。"; return 1
        fi
        provider="DuckDNS";   prov_env="HY2_DP_TOKEN"
    else
        unset -f _dns_em_ok
        log_warn "没有可用的 DNS API 凭据，跳过 DNS API 签发。"
        return 2
    fi
    unset -f _dns_em_ok

    local acct="${HOME}/.acme.sh/acme.sh"
    hy2_acme_ensure || return 1

    log_info "使用 ${provider} DNS API 签发..."
    export SKIP_ACME_SH_UPGRADE=1
    local -a _acme_issue_args=(--server letsencrypt --keylength ec-256)
    if [[ -n "$email" ]]; then
        _acme_issue_args+=(--accountemail "$email")
    fi
    local rc=0
    case "$provider" in
        Cloudflare)
            if [[ -n "${HY2_CF_TOKEN:-}" ]]; then
                (umask 077; CF_Token="$HY2_CF_TOKEN" CF_Email="${HY2_CF_EMAIL:-}" \
                    "$acct" --issue --dns dns_cf -d "$domain" "${_acme_issue_args[@]}") || rc=$?
            else
                (umask 077; CF_Key="$HY2_CF_KEY" CF_Email="$HY2_CF_EMAIL" \
                    "$acct" --issue --dns dns_cf -d "$domain" "${_acme_issue_args[@]}") || rc=$?
            fi
            ;;
        阿里云)
            (umask 077; Ali_Key="$HY2_ALICLOUD_KEY" Ali_Secret="$HY2_ALICLOUD_SECRET" \
                "$acct" --issue --dns dns_ali -d "$domain" "${_acme_issue_args[@]}") || rc=$?
            ;;
        DuckDNS)
            (umask 077; DuckDNS_Token="$HY2_DP_TOKEN" \
                "$acct" --issue --dns dns_duckdns -d "$domain" "${_acme_issue_args[@]}") || rc=$?
            ;;
    esac

    [[ ! -L "${HOME}/.acme.sh/account.conf" && -f "${HOME}/.acme.sh/account.conf" ]] && chmod 600 "${HOME}/.acme.sh/account.conf" 2>/dev/null || true
    # acme.sh 返回 2 表示证书仍在有效期内本次跳过，同样算成功。
    if [[ $rc -ne 0 && $rc -ne 2 ]]; then
        log_err "${provider} DNS API 签发失败（凭据来源：${prov_env}，退出码：${rc}）。"
        log_err "常见原因：token 权限不足 / 域名未托管在该 DNS 服务商下。"
        return 1
    fi

    local certdir="$HOME/.acme.sh/${domain}_ecc" _sec_f=""
    if [[ ! -s "$certdir/fullchain.cer" || ! -s "$certdir/${domain}.key" ]]; then
        log_err "acme.sh 未产出完整的 fullchain.cer 与私钥，请检查上方报错。"
        return 1
    fi
    for _sec_f in "${HOME}/.acme.sh/account.conf" "$certdir/${domain}.key"; do
        if [[ ! -L "$_sec_f" && -f "$_sec_f" ]]; then
            chmod 600 "$_sec_f" || { log_err "无法收紧敏感文件权限: ${_sec_f}"; return 1; }
        fi
    done
    # 与 Nginx HTTP-01 路径一致：安装到 Hysteria 稳定读取的证书路径，
    # 并给 acme.sh 注册 deploy/reload hook；否则 --cron 只换磁盘文件，
    # Hysteria 仍会在内存里继续提供旧证书直到重启。
    local out_cert="${HY2_CERT_DIR}/acme-${domain}.crt" out_key="${HY2_CERT_DIR}/acme-${domain}.key"
    if [[ -L "$HY2_CERT_DIR" || -L "$out_cert" || -L "$out_key" ]]; then
        log_err "证书目标目录或文件不允许为符号链接，拒绝写入。"
        return 1
    fi
    mkdir -p "$HY2_CERT_DIR"
    if declare -F hy2_install_cert_reload_hook >/dev/null 2>&1; then
        if ! hy2_install_cert_reload_hook; then
            log_err "安装证书续期托管重载脚本失败。"
            return 1
        fi
    fi
    if ! (umask 077; "$acct" --install-cert -d "$domain" --ecc \
            --fullchain-file "$out_cert" --key-file "$out_key" \
            --reloadcmd "/usr/local/bin/hy2-cert-reload.sh" >/dev/null); then
        log_err "DNS API 证书已签发，但安装或续期重载钩子配置失败。"
        return 1
    fi
    # acme.sh 返回 0 不代表文件真的落地：路径不可写或参数被上游改名时，
    # 后面会把不存在的路径写进 config.yaml，Hysteria 起不来。
    if [[ ! -s "$out_cert" || ! -s "$out_key" ]]; then
        log_err "acme.sh 报告安装成功，但 ${out_cert} 或 ${out_key} 不存在或为空。"
        return 1
    fi
    chmod 644 "$out_cert" 2>/dev/null || true
    chmod 600 "$out_key" || { log_err "无法收紧私钥权限: ${out_key}"; return 1; }
    log_info "acme.sh DNS API 证书续期后会自动安装并重启相关服务。"
    echo "$out_cert|$out_key" >&3
    return 0
}

setup_acme_certificate() {
    echo -e "${YELLOW}申请 ACME 证书前，请确认域名 A/AAAA 记录已指向本机，且云安全组与本机防火墙允许 TCP 80。${PLAIN}"
    if [[ -n "${HY2_DOMAIN:-}" ]]; then
        SERVER_NAME="$HY2_DOMAIN"
        log_info "已使用环境变量 HY2_DOMAIN=${SERVER_NAME} 指定域名。"
    else
        read -rp "请输入要绑定的域名 (例如 hy2.example.com): " SERVER_NAME || true
    fi
    # 域名 / 邮箱会原样进 config.yaml、nginx server_name、Caddyfile 与 grep 正则
    # （2026-11-03 修）：旧校验只挡 / 和 :，引号、分号、花括号、空格、换行都能进去，
    # 写坏或注入配置后 Hysteria / nginx / Caddy 反复重启。
    SERVER_NAME="$(printf '%s' "$SERVER_NAME" | tr 'A-Z' 'a-z')"
    if ! is_valid_domain "$SERVER_NAME"; then
        log_err "域名格式不正确（只能是 hy2.example.com 这样的主机名，不能带协议、路径、端口或空格）。"
        return 1
    fi
    if [[ -n "${HY2_EMAIL:-}" ]]; then
        ACME_EMAIL="$HY2_EMAIL"
        log_info "已使用环境变量 HY2_EMAIL 指定通知邮箱。"
    else
        read -rp "请输入 ACME 通知邮箱: " ACME_EMAIL || true
    fi
    if ! is_valid_email "$ACME_EMAIL"; then
        log_err "请输入有效的通知邮箱。"
        return 1
    fi

    # 🔴🔴 端口占用预检：**放在 DNS 校验之前**，因为端口被占时
    # 内置 ACME 根本没有可用验证方式，再怎么校验 DNS 都是白费。
    if detect_webserver_squatting; then
        log_warn "============================================================"
        log_warn " 检测到本机 ${ACRE_PORT_BLOCKER} 已被其他服务占用"
        log_warn "============================================================"
        log_warn " 内置 ACME 用 HTTP-01 验证，要求 TCP 80 空闲。"
        log_warn " Hysteria 内置 ACME 无法在这种环境下自行签发，"
        log_warn " 强行尝试只会反复失败，然后退回自签证书（客户端必须开跳过校验）。"
        log_warn ""
        log_warn " ✅ 正确做法：让已占用这些端口的反代（通常是 Caddy）去签，"
        log_warn "    Hysteria 直接复用它的证书。"
        log_warn ""
        log_warn " 说明：这不会影响 ${ACRE_PORT_BLOCKER} 上现有的服务，"
        log_warn "    Hysteria 主监听是 UDP 端口，与反代互不冲突。"
        log_warn ""

        local existing_pair _hog
        # HTTP-01 由实际占用 TCP 80 的服务处理。
        _hog="$(port_owner tcp 80)" || _hog=""
        if existing_pair="$(find_cert_in_webserver "$SERVER_NAME")" && [[ -n "$existing_pair" ]]; then
            CERT_TYPE="custom"
            CERT_FILE="${existing_pair%%|*}"
            KEY_FILE="${existing_pair#*|}"
            IS_INSECURE="false"
            log_info "已找到 Caddy/Nginx 为 ${SERVER_NAME} 签发的证书，直接复用。"
            return 0
        elif [[ "${_hog,,}" == *caddy* ]] && command -v caddy >/dev/null 2>&1; then
            read -rp "是否让本机 Caddy 为 ${SERVER_NAME} 自动签发证书? [Y/n]: " use_caddy || true
            use_caddy="${use_caddy:-Y}"
            if [[ "$use_caddy" =~ ^[Yy]$ ]]; then
                if setup_cert_via_existing_caddy "$SERVER_NAME"; then
                    local ck
                    ck="$(find_cert_in_webserver "$SERVER_NAME")" || ck=""
                    if [[ -n "$ck" ]]; then
                        CERT_TYPE="custom"
                        CERT_FILE="${ck%%|*}"
                        KEY_FILE="${ck#*|}"
                        IS_INSECURE="false"
                        # SERVER_NAME 在 setup_acme_certificate 开头已置为真实域名；
                        # 这里不再做无意义的自赋值（旧代码的 SERVER_NAME="$SERVER_NAME"
                        # 是死代码，注释描述的「自签伪装」在当前顺序下不会发生）。
                        log_info "已改为使用 Caddy 签发的正式证书: ${CERT_FILE}"
                        log_info "SNI: ${SERVER_NAME}（客户端无需再开跳过证书校验）"
                        return 0
                    fi
                fi
                log_err "Caddy 签发失败。可手动执行：caddy reload && journalctl -u caddy -f"
            fi
        else
            # 🔴 占端口的不是 Caddy。常见是 Nginx，而 Nginx **不会自动签发**，
            # 所以不能像 Caddy 那样"借它一签"——必须说清差异，
            # 否则用户会以为脚本还能自动搞定，转而去折腾 Nginx 配置。
            log_warn "TCP 80 的监听服务为 ${_hog:-未知}。"
            if [[ "${_hog,,}" == *nginx* ]]; then
                log_step "检测到 Nginx，尝试借 Nginx 完成 HTTP-01 验证签发..."
                _ngres=0
                _ngpair="$(setup_cert_via_nginx "$SERVER_NAME" "$ACME_EMAIL")" || _ngres=$?
                if [[ $_ngres -eq 0 && "$_ngpair" == *"|"* ]]; then
                    local _ng_c="${_ngpair%%|*}" _ng_k="${_ngpair#*|}"
                    if [[ -n "$_ng_c" && -n "$_ng_k" && -s "$_ng_c" && -s "$_ng_k" ]]; then
                        CERT_TYPE="custom"
                        CERT_FILE="$_ng_c"
                        KEY_FILE="$_ng_k"
                        IS_INSECURE="false"
                        # SERVER_NAME 已是真实域名（见 setup_acme_certificate 开头）。
                        log_info "已使用借 Nginx 签发的正式证书: ${CERT_FILE}"
                        log_info "SNI: ${SERVER_NAME}（客户端无需再开跳过证书校验）"
                        return 0
                    fi
                fi
                log_warn "借 Nginx 签发未成功，继续尝试 DNS API。"
            fi
        fi

        # 🔴🔴 兜底：借反代也签不出来时，改用 DNS API 签发。
        #
        # 关键认知：**绝不能在这里滑回内置 ACME**。端口已被占，
        # 内置 ACME 的两种验证方式都用不了，回去试只是明知必然失败还浪费一轮，
        # 最后的报错还会把用户引向错误的排查方向（正是本次要消灭的问题）。
        # DNS-01 走 DNS 查询、不碰任何端口，是端口冲突下唯一还走得通的路。
        log_step "借反代签发未成功，改用 DNS API 签发（不占用任何端口）..."
        _dnsres=0
        _dnspair="$(setup_cert_via_dns_api "$SERVER_NAME" "$ACME_EMAIL")" || _dnsres=$?
        if [[ $_dnsres -eq 0 && "$_dnspair" == *"|"* ]]; then
            local _dns_c="${_dnspair%%|*}" _dns_k="${_dnspair#*|}"
            if [[ -n "$_dns_c" && -n "$_dns_k" && -s "$_dns_c" && -s "$_dns_k" ]]; then
                CERT_TYPE="custom"
                CERT_FILE="$_dns_c"
                KEY_FILE="$_dns_k"
                IS_INSECURE="false"
                # SERVER_NAME 已是真实域名（见 setup_acme_certificate 开头）。
                log_info "已使用 DNS API 签发的正式证书: ${CERT_FILE}"
                log_info "SNI: ${SERVER_NAME}（客户端无需再开跳过证书校验）"
                log_info "续期：acme.sh --cron 需常驻，建议 crontab -e 加入："
                log_info "  ${HOME}/.acme.sh/acme.sh --cron --home ${HOME}/.acme.sh > /dev/null 2>&1"
                log_info "证书将安装到 Hysteria 固定读取路径，acme.sh 续期后会自动重启相关服务。"
                return 0
            fi
        elif [[ $_dnsres -eq 2 ]]; then
            log_err "============================================================"
            log_err " 无法自动签发正式证书：缺少 DNS API 凭据"
            log_err "============================================================"
            log_err " 端口 ${ACRE_PORT_BLOCKER} 被占 → 内置 ACME 必然失败；"
            log_err " 借 Caddy 签发也未成功 → 剩下唯一自动可行的路是 DNS API。"
            log_err ""
            log_err " 三选一（按你的 DNS 服务商）："
            log_err "   Cloudflare : export HY2_CF_TOKEN=xxx                 （API Token，推荐）"
            log_err "                或 export HY2_CF_KEY=xxx HY2_CF_EMAIL=xxx@yyy.com（Global API Key）"
            log_err "   阿里云     : export HY2_ALICLOUD_KEY=xxx HY2_ALICLOUD_SECRET=xxx"
            log_err "   DuckDNS    : export HY2_DP_TOKEN=xxx"
            log_err " 然后重新运行本脚本即可。"
            log_err ""
            log_err " 或手动准备证书后：菜单第 4 项 → 证书方式 2（使用已有证书文件）"
            log_err " 或腾出端口：停掉占用 ${ACRE_PORT_BLOCKER} 的服务后重试。"
            log_err ""
            log_err " ⚠️ 若继续，将退回【自签证书】，客户端必须开启"
            log_err "「跳过证书校验 / insecure」，个别客户端干脆不支持。"
            echo ""
            read -rp "仍要继续退回自签证书吗? [y/N, 默认 N]: " fallback_selfsigned || true
            fallback_selfsigned=${fallback_selfsigned:-N}
            if [[ ! "$fallback_selfsigned" =~ ^[Yy]$ ]]; then
                log_err "已中止。请按上述方式提供 DNS API 凭据，或手动准备证书。"
                return 1
            fi
        else
            log_err "DNS API 签发也失败了。"
            log_warn "⚠️ 若继续，将退回【自签证书】，客户端必须开启「跳过证书校验」。"
            read -rp "仍要继续退回自签证书吗? [y/N, 默认 N]: " fallback_selfsigned || true
            fallback_selfsigned=${fallback_selfsigned:-N}
            if [[ ! "$fallback_selfsigned" =~ ^[Yy]$ ]]; then
                log_err "已中止。"
                return 1
            fi
        fi
        # 只有用户明确同意才落到这里 => 生成自签
        generate_self_signed_cert || return 1
        return 0
    fi

    # DNS 解析预校验：避免 Let's Encrypt HTTP-01 必然失败导致服务反复重启
    log_step "正在校验 ${SERVER_NAME} 的 DNS A 记录是否指向本机公网 IP ${PUBLIC_IP:-<未知>}..."
    # ⚠️ 必须写成 `|| dns_rc=$?`，不能是裸调用（2026-10-09 修）：
    # verify_domain_resolves_to_this_host 返回 1（无 A 记录）/ 2（指向别的 IP），
    # 而本脚本开头是 `set -eo pipefail`。裸调用在 set -e 下**当场终止整个安装**，
    # 下面那句「仍要继续申请 ACME 证书吗? [y/N]」根本执行不到 ——
    # 实测 exit=2，"captured rc" 那行永远打不出来。
    # 后果最恶劣：新手域名刚买、A 记录还没生效（本该是最常见的场景），
    # 看到红色 DNS 报错后脚本直接静默退出，除了重装没有别的出路。
    local dns_rc=0
    verify_domain_resolves_to_this_host "$SERVER_NAME" || dns_rc=$?
    if [[ $dns_rc -eq 1 ]]; then
        # 完全没解析到任何记录 — 强烈不建议继续
        echo -e "${RED}若继续，Let's Encrypt HTTP-01 验证几乎必然失败，Hysteria 服务将反复重启。${PLAIN}"
        # EOF（无人值守）按默认 N 处理并给出中止原因（2026-11-04 修）：没有 || true 时
        # set -e 让脚本在这里静默退出，只剩退出码 1。
        read -rp "仍要继续申请 ACME 证书吗? [y/N, 默认 N]: " force_continue || true
        force_continue=${force_continue:-N}
        if [[ ! "$force_continue" =~ ^[Yy]$ ]]; then
            log_err "已中止 ACME 证书申请。请先把 DNS A 记录指向本机 IP 后再重试。"
            return 1
        fi
        log_warn "已忽略 DNS 解析失败警告，将继续（你已被警告过一次）。"
    elif [[ $dns_rc -eq 2 ]]; then
        # 解析到了别的 IP — 同样不推荐继续
        echo -e "${RED}域名当前指向的不是本机，Let's Encrypt 验证必然失败。${PLAIN}"
        # EOF（无人值守）按默认 N 处理并给出中止原因（2026-11-04 修）：没有 || true 时
        # set -e 让脚本在这里静默退出，只剩退出码 1。
        read -rp "仍要继续申请 ACME 证书吗? [y/N, 默认 N]: " force_continue || true
        force_continue=${force_continue:-N}
        if [[ ! "$force_continue" =~ ^[Yy]$ ]]; then
            log_err "已中止 ACME 证书申请。请先把 DNS A 记录修正为本机 IP 后再重试。"
            return 1
        fi
        log_warn "已忽略 DNS 解析不一致警告，将继续（你已被警告过一次）。"
    fi

    CERT_TYPE="acme"
    IS_INSECURE="false"
    log_info "将为 ${SERVER_NAME} 自动申请 Let's Encrypt 证书。"
}

generate_self_signed_cert() {
    CERT_TYPE="self_signed"
    SERVER_NAME="www.bing.com"
    CERT_FILE="${HY2_CERT_DIR}/server.crt"
    KEY_FILE="${HY2_CERT_DIR}/server.key"
    IS_INSECURE="true"
    local tmp_key="" tmp_cert="" _sn_re=""
    _sn_re="$(printf '%s' "$SERVER_NAME" | sed 's/[.[\*^$()+?{}|]/\\&/g')"
    trap 'trap - RETURN; [[ -n "${tmp_key:-}" ]] && rm -f -- "$tmp_key"; [[ -n "${tmp_cert:-}" ]] && rm -f -- "$tmp_cert"' RETURN

    if [[ -L "$HY2_CERT_DIR" || -L "$CERT_FILE" || -L "$KEY_FILE" ]]; then
        log_err "自签名证书目录或目标文件路径为符号链接，已拒绝写入。"
        return 1
    fi

    # 已有一对可用的自签证书就沿用（2026-11-04 修）：「重新修改配置」默认走这里，旧实现每次
    # 重新生成，pin 跟着变，已发放的自签链接（带 pinSHA256）全部握手失败。
    # 要强制换新证书：HY2_REGEN_SELF_SIGNED=1。
    if [[ "${HY2_REGEN_SELF_SIGNED:-0}" != "1" && -s "$CERT_FILE" && -s "$KEY_FILE" ]] \
            && _cert_key_usable "$CERT_FILE" "$KEY_FILE" \
            && openssl x509 -in "$CERT_FILE" -noout -subject 2>/dev/null | grep -qE "(^|[[:space:],/=])CN[[:space:]]*=[[:space:]]*${_sn_re}([[:space:],/]|$)"; then
        log_info "沿用现有自签名证书（pin 不变，已发放的客户端无需重新导入）。"
        return 0
    fi
    log_step "正在生成高拟真自签名 ECC 证书 (伪装 SNI: ${SERVER_NAME})..."
    mkdir -p "$HY2_CERT_DIR" && chmod 700 "$HY2_CERT_DIR" || { log_err "无法准备自签名证书目录。"; return 1; }
    tmp_key="$(umask 077 && mktemp "${HY2_CERT_DIR}/.server.key.XXXXXX")" || { log_err "无法创建临时私钥文件。"; return 1; }
    tmp_cert="$(umask 077 && mktemp "${HY2_CERT_DIR}/.server.crt.XXXXXX")" || { rm -f -- "$tmp_key"; tmp_key=""; log_err "无法创建临时证书文件。"; return 1; }
    if ! (umask 077; openssl ecparam -genkey -name prime256v1 -out "$tmp_key") \
            || ! openssl req -new -x509 -days 3650 -key "$tmp_key" -out "$tmp_cert" -subj "/CN=${SERVER_NAME}" >/dev/null 2>&1; then
        rm -f -- "$tmp_key" "$tmp_cert"
        tmp_key=""; tmp_cert=""
        log_err "自签名证书生成失败，未改动现有证书。"
        return 1
    fi
    chmod 600 -- "$tmp_key" && chmod 644 -- "$tmp_cert" \
        && mv -f -- "$tmp_key" "$KEY_FILE" && { tmp_key=""; mv -f -- "$tmp_cert" "$CERT_FILE"; } || {
        rm -f -- "${tmp_key:-}" "${tmp_cert:-}"
        tmp_key=""; tmp_cert=""
        log_err "落盘自签名证书失败。"
        return 1
    }
    tmp_cert=""
    log_info "自签名证书生成成功。"
}

# 延迟端口跳跃模式的只读探测：不改写内核规则与服务单元，仅决定目标跳跃区间与校验单元归属。
_probe_deferred_hopping() {
    if ! command -v iptables >/dev/null 2>&1 || ! iptables -t nat -S PREROUTING >/dev/null 2>&1; then
        log_warn "iptables 或 nat 表不可用，跳过端口跳跃（20000-40000 -> ${LISTEN_PORT:-}）。"
        HOP_START=""; HOP_END=""; HOP_PORT_RANGE=""
        return 0
    fi
    if [[ -e /etc/systemd/system/hy2-iptables.service ]] \
            && declare -F _hy2_iptables_unit_owned >/dev/null 2>&1 \
            && ! _hy2_iptables_unit_owned; then
        log_err "发现同名但不属于本安装器的 hy2-iptables.service，拒绝覆盖。"
        return 1
    fi
    HOP_START=20000; HOP_END=40000; HOP_PORT_RANGE="${HOP_START}-${HOP_END}"
}

# 4. 端口与网络配置 (支持端口跳跃)
setup_ports_and_obfs() {
    local _defer_hopping="${_DEFER_HOPPING:-0}"
    [[ "${1:-}" == "--defer-hopping" ]] && _defer_hopping=1
    echo -e "\n${CYAN}------------------------------------------------------------${PLAIN}"
    echo -e "${GREEN}服务端口与端口跳跃配置：${PLAIN}"
    echo -e "${CYAN}------------------------------------------------------------${PLAIN}"
    
    # 默认端口避开 20000-40000：那是端口跳跃区间，主监听端口落在里面会与
    # 跳跃的 REDIRECT 规则互相干扰（本项目 AWG 选端口也是刻意避开该区间的）。
    DEFAULT_PORT=$((RANDOM % 40000 + 10000))
    while (( DEFAULT_PORT >= 20000 && DEFAULT_PORT <= 40000 )); do
        DEFAULT_PORT=$((RANDOM % 40000 + 10000))
    done
    # 已装机的节点沿用现有端口作为默认值（2026-10-29 修）：
    # 旧实现给的是随机新端口，用户只想改证书、在端口提示处直接回车，
    # 端口就被换掉，所有已发放的客户端配置当场失效。
    if [[ -z "${HY2_PORT:-}" && ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        local _cur_port
        _cur_port="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        if is_valid_port "${_cur_port:-}"; then
            DEFAULT_PORT="$_cur_port"
        fi
    fi

    # 端口合法性校验：原来不做任何校验，输错（abc / 99999 / 0）会一路写进配置，
    # 装完表现为「显示安装成功但服务起不来」，新手根本想不到是自己打错了。
    if [[ -n "${HY2_PORT:-}" ]]; then
        if ! is_valid_port "$HY2_PORT"; then
            log_err "环境变量 HY2_PORT='${HY2_PORT}' 不是合法端口（需为 1-65535 的整数）。"
            exit 1
        fi
        LISTEN_PORT="$HY2_PORT"
        log_info "已使用环境变量 HY2_PORT=${LISTEN_PORT} 指定监听端口。"
    else
        while true; do
            read -rp "请输入主监听 UDP 端口 [1-65535, 默认: ${DEFAULT_PORT}]: " LISTEN_PORT || true
            LISTEN_PORT=${LISTEN_PORT:-$DEFAULT_PORT}
            if is_valid_port "$LISTEN_PORT"; then
                break
            fi
            log_err "端口必须是 1-65535 之间的整数，请重新输入。"
        done
    fi
    if is_valid_port "$LISTEN_PORT" && (( LISTEN_PORT >= 20000 && LISTEN_PORT <= 40000 )); then
        log_warn "所选端口 ${LISTEN_PORT} 落在端口跳跃区间 20000-40000 内。"
        log_warn "该区间会被 REDIRECT 到主监听端口，两者重叠时行为容易混乱，建议换区间外的端口。"
    fi

    # 密码生成
    # ⚠️ 菜单 4「重新修改配置」会走到这里。原先无条件重新随机，等于用户只想
    # 改个端口、结果 auth 密码和 obfs 密码一起被换掉 —— 所有已发放的客户端配置
    # 立刻失效，且 portal.json 里的机主/子账号也被 prepare() 重建（见菜单 4 的告警）。
    # 正确做法：**已装机时沿用旧密码**，只有「明确要换」时才生成新的。
    if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]] && [[ -z "${HY2_PASSWORD:-}" ]]; then
        _old_pass="$(jq -r '.auth_password // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        if [[ -n "$_old_pass" ]]; then
            RANDOM_PASS="$_old_pass"
            log_info "已保留现有认证密码（菜单 4 默认不换密码，避免已发放的客户端失效）。"
        else
            RANDOM_PASS=$(openssl rand -hex 16)
            log_warn "旧密码读取失败，已生成新密码 —— 已发放的客户端配置需要重新导出。"
        fi
    else
        RANDOM_PASS=$(openssl rand -hex 16)
    fi
    unset _old_pass
    if [[ -n "${HY2_PASSWORD:-}" ]]; then
        AUTH_PASSWORD="$HY2_PASSWORD"
        log_info "已使用环境变量 HY2_PASSWORD 指定认证密码。"
    else
        read -rsp "请输入机主账号连接密码 [回车自动生成]: " AUTH_PASSWORD || true; echo
        AUTH_PASSWORD=${AUTH_PASSWORD:-$RANDOM_PASS}
    fi
    if [[ "$AUTH_PASSWORD" =~ [[:cntrl:]] ]]; then
        log_err "认证密码不能包含换行或控制字符，已中止安装。"
        return 1
    fi
    if [[ "$AUTH_PASSWORD" =~ ^[[:space:]] || "$AUTH_PASSWORD" =~ [[:space:]]$ ]]; then
        log_err "认证密码首尾不能包含空白字符，已中止安装。"
        return 1
    fi
    if (( ${#AUTH_PASSWORD} > 256 )); then
        log_err "认证密码长度不能超过 256 个字符，已中止安装。"
        return 1
    fi

    # 运行模式：本项目只提供商城版（Agent）节点。
    # 这里不再询问模式，只沿用/生成节点通信 API Key。已装机时**必须**沿用旧 Key，
    # 否则 Teyir 控制台保存的凭据立刻失效，控制台开的用户全部连不上。
    NODE_MODE="agent"
    _cur_api_key=""
    if [[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]; then
        _cur_api_key="$(jq -r '.api_key // empty' "$HY2_DIR/portal.json" 2>/dev/null || true)"
    fi
    echo -e "\n${CYAN}商城版节点（Agent 模式）${PLAIN}：开启 REST API，支持动态开户 / 续费 / 对接商城。"
    if [[ -n "${HY2_NODE_MODE:-}" ]]; then
        log_info "已确认商城版节点（HY2_NODE_MODE=2）。"
    fi
    _api_key_source="" NODE_API_KEY=""
    if [[ -n "$_cur_api_key" ]]; then
        IFS= read -rsp "请设置节点通信 API Key [回车沿用现有 Key，控制台无需改动]: " NODE_API_KEY || true; echo
        [[ -n "$NODE_API_KEY" ]] && _api_key_source="custom" || _api_key_source="reused"
        NODE_API_KEY=${NODE_API_KEY:-$_cur_api_key}
    else
        RANDOM_API_KEY="hy2_sec_$(openssl rand -hex 16)"
        IFS= read -rsp "请设置节点通信 API Key [回车自动生成]: " NODE_API_KEY || true; echo
        [[ -n "$NODE_API_KEY" ]] && _api_key_source="custom" || _api_key_source="generated"
        NODE_API_KEY=${NODE_API_KEY:-$RANDOM_API_KEY}
    fi
    # 强制 C 区域校验，避免 UTF-8 排序表使 [!-~] 拒收字母数字
    if ! ( export LC_ALL=C; [[ "$NODE_API_KEY" =~ ^[!-~]+$ ]] ); then
        unset _api_key_source
        log_err "NODE_API_KEY 必须是不含空白和控制字符的纯 ASCII 字符串，已中止安装。"
        return 1
    fi
    if (( ${#NODE_API_KEY} > 256 )); then
        unset _api_key_source
        log_err "NODE_API_KEY 长度不能超过 256 个字符，已中止安装。"
        return 1
    fi
    case "$_api_key_source" in
        reused)    log_info "已沿用现有 API Key。" ;;
        generated) log_info "已生成新的节点通信 API Key。" ;;
        custom)    log_info "已使用自定义节点通信 API Key。" ;;
    esac
    unset _api_key_source

    # ⚠️ 主监听端口占用检测：仅在沿用运行中自身端口时跳过，答 y 可重选
    _running_port=""
    if systemctl is-active --quiet hysteria-server 2>/dev/null && [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        _running_port="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    # 答 y 就地重选（2026-11-04 修）：旧实现问「换一个端口？」，答 y 也照样中止安装。
    # 环境变量指定的端口不重问（无人值守），直接中止。
    while [[ -n "${LISTEN_PORT:-}" ]] && is_valid_port "$LISTEN_PORT" \
       && [[ "$LISTEN_PORT" != "$_running_port" ]]; do
        _port_user="$(port_owner udp "$LISTEN_PORT")"
        [[ -n "$_port_user" ]] || break
        log_err "所选主监听 UDP 端口 ${LISTEN_PORT} 已被占用（占用进程: ${_port_user}）。"
        log_err "Hysteria 将无法绑定该端口，服务会反复重启。"
        _port_retry=""
        [[ -n "${HY2_PORT:-}" ]] || { read -rp "换一个端口？[y/N]: " _port_retry || true; }
        if [[ ! "$_port_retry" =~ ^[Yy]$ ]]; then
            log_err "已中止安装。请释放该端口或重跑本脚本换一个端口。"
            return 1
        fi
        read -rp "请输入新的主监听 UDP 端口 [1-65535]: " LISTEN_PORT || true
        if ! is_valid_port "${LISTEN_PORT:-}"; then
            log_err "端口必须是 1-65535 之间的整数，已中止安装。"
            return 1
        fi
    done

    # 端口跳跃 (默认全自动开启，免询问；延迟模式仅只读探测)
    if [[ "$_defer_hopping" == "1" ]]; then
        _probe_deferred_hopping || return $?
    else
        clear_all_hopping_rules
        HOP_START=20000; HOP_END=40000; HOP_PORT_RANGE="${HOP_START}-${HOP_END}"
        setup_iptables_port_hopping "$LISTEN_PORT" "$HOP_START" "$HOP_END"
        [[ -n "$HOP_PORT_RANGE" ]] && log_info "端口跳跃已默认自动启用: UDP ${HOP_PORT_RANGE} -> ${LISTEN_PORT}"
    fi

    # Salamander 混淆 (默认全自动开启并生成高熵密钥，免询问)
    # 与 auth 密码同理：菜单 4 保留旧 obfs 密钥，否则所有客户端的 obfs-password
    # 一起变错、握手直接失败（同一个混淆密码必须与服务端一致）。
    if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        _old_obfs="$(jq -r '.obfs_password // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    else
        _old_obfs=""
    fi
    if [[ -n "$_old_obfs" && ! "$_old_obfs" =~ [[:cntrl:]] ]]; then
        OBFS_PASSWORD="$_old_obfs"
        log_info "已保留现有 Salamander 混淆密钥（菜单 4 默认不换，避免客户端失效）。"
    else
        if [[ -n "$_old_obfs" ]] && [[ "$_old_obfs" =~ [[:cntrl:]] ]]; then
            log_warn "旧 Salamander 混淆密钥含控制字符，已重新生成安全密钥。"
        fi
        OBFS_PASSWORD=$(openssl rand -hex 16)
    fi
    unset _old_obfs
    log_info "Salamander 混淆已默认自动启用 (抗深度包检测 GFW 免疫)"
}

setup_system_firewall() {
    local port="$1"
    local s_port="$2"
    local e_port="$3"

    if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ || ! "${HY2_SUB_PORT:-}" =~ ^[1-9][0-9]{0,4}$ ]] \
            || (( 10#$port < 1 || 10#$port > 65535 || 10#$HY2_SUB_PORT < 1 || 10#$HY2_SUB_PORT > 65535 )); then
        log_err "防火墙放行参数非法（监听端口=${port:-空}，订阅端口=${HY2_SUB_PORT:-空}），已中止。"
        return 1
    fi
    if [[ -n "$s_port" || -n "$e_port" ]]; then
        if [[ ! "$s_port" =~ ^[1-9][0-9]{0,4}$ || ! "$e_port" =~ ^[1-9][0-9]{0,4}$ ]] \
                || (( 10#$s_port < 1 || 10#$s_port > 65535 || 10#$e_port < 1 || 10#$e_port > 65535 || 10#$s_port > 10#$e_port )); then
            log_err "防火墙端口跳跃区间非法（${s_port:-空}-${e_port:-空}），已中止。"
            return 1
        fi
    fi

    log_step "自动放行系统内部防火墙 (ufw / firewalld / nftables / iptables)..."
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
        ufw allow "${HY2_SUB_PORT}/tcp" >/dev/null 2>&1 || true
        ufw allow "${port}/udp" >/dev/null 2>&1 || true
        if [[ "$CERT_TYPE" == "acme" ]]; then
            ufw allow 80/tcp >/dev/null 2>&1 || true
        fi
        if [[ -n "$s_port" && -n "$e_port" ]]; then
            ufw allow "${s_port}:${e_port}/udp" >/dev/null 2>&1 || true
        fi
        log_info "已放行 UFW 防火墙端口。"
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
        # 不带 --zone：写进默认区（2026-11-03 修）。写死 public 在默认区是 drop / external
        # 的机器上不生效，端口照样不通、日志却说已放行。
        firewall-cmd --add-port="${HY2_SUB_PORT}/tcp" --permanent >/dev/null 2>&1 || true
        firewall-cmd --add-port="${port}/udp" --permanent >/dev/null 2>&1 || true
        if [[ "$CERT_TYPE" == "acme" ]]; then
            firewall-cmd --add-port="80/tcp" --permanent >/dev/null 2>&1 || true
        fi
        if [[ -n "$s_port" && -n "$e_port" ]]; then
            firewall-cmd --add-port="${s_port}-${e_port}/udp" --permanent >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null 2>&1 || true
        log_info "已放行 firewalld 端口。"
    fi
    # BUGFIX: nftables。只跑 nft 的机器（没有 ufw / firewalld 的
    # iptables-nft 兜底也会漏掉 INPUT 放行）此前完全不被覆盖——
    # 表现为「服务 active、本机连得上、公网连不上」。
    # 关键点：UDP 主监听端口必须放行！客户端订阅里的 `port: <listen>` 是
    # 直连主端口的，不走端口跳跃；只放行跳跃段 20000-40000 的话，
    # 直连会超时（面板测试 -1 / 客户端连不上）。
    # 只在确有一条 hook input + policy drop 的 base chain 时才动它，
    # 避免误伤默认放行的机器。
    local _nft_handled_v4=0 _nft_handled_v6=0
    if command -v nft >/dev/null 2>&1 && ! { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; } \
       && ! { command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; }; then
        # 用 list ruleset 的层级结构解析（格式在所有 nft 版本间稳定）：
        # 先记下当前所在的 table（仅收录 ip / ip6 / inet 三族，避开 bridge / arp / netdev 表），
        # 遇到 "hook input ... policy drop" 或无条件末端 drop/reject（含 counter/log/limit 修饰前缀）就输出 "<family> <table> <chain>"。
        # 收集**所有**会拦截的 input 链（2026-11-06 修）：旧实现只取第一条 policy drop 链就 exit，
        # 双栈主机上 ip6 的 INPUT 链没放行，IPv6 客户端连不上；以「policy accept + 末尾 drop」
        # 方式写的链（nftables.conf 常见写法）则完全被跳过，一个端口都没放。
        local nft_inputs="" nft_input _nft_ruleset=""
        # 受限容器或未加载 nf_tables 模块的内核下 nft list ruleset 返回非零；
        # 先捕获再解析，避免 set -eo pipefail 无声打断安装流程。
        if _nft_ruleset="$(nft list ruleset 2>/dev/null)"; then
            nft_inputs="$(awk '
                function flush() { if (cur != "" && (pdrop || tdrop)) print cur; cur=""; pdrop=0; tdrop=0 }
                function is_unconditional_drop(s,    prev) {
                    sub(/^[[:space:]]+/, "", s)
                    sub(/[[:space:]]*;?[[:space:]]*$/, "", s)
                    sub(/[[:space:]]+comment[[:space:]]+"[^"]*"$/, "", s)
                    do {
                        prev = s
                        if (s ~ /^counter([[:space:]]+packets[[:space:]]+[0-9]+[[:space:]]+bytes[[:space:]]+[0-9]+)?([[:space:]]+|$)/) {
                            sub(/^counter([[:space:]]+packets[[:space:]]+[0-9]+[[:space:]]+bytes[[:space:]]+[0-9]+)?[[:space:]]*/, "", s)
                        } else if (s ~ /^log([[:space:]]+|$)/) {
                            sub(/^log[[:space:]]*/, "", s)
                            while (s != "") {
                                if (s ~ /^prefix[[:space:]]+"[^"]*"/) {
                                    sub(/^prefix[[:space:]]+"[^"]*"[[:space:]]*/, "", s)
                                } else if (s ~ /^(group|snaplen|queue-threshold)[[:space:]]+[0-9]+/) {
                                    sub(/^(group|snaplen|queue-threshold)[[:space:]]+[0-9]+[[:space:]]*/, "", s)
                                } else if (s ~ /^level[[:space:]]+[a-z]+/) {
                                    sub(/^level[[:space:]]+[a-z]+[[:space:]]*/, "", s)
                                } else if (s ~ /^flags[[:space:]]+[a-z,]+/) {
                                    sub(/^flags[[:space:]]+[a-z,]+[[:space:]]*/, "", s)
                                } else {
                                    break
                                }
                            }
                        } else if (s ~ /^limit[[:space:]]+rate[[:space:]]+/) {
                            sub(/^limit[[:space:]]+rate[[:space:]]+(over[[:space:]]+)?[0-9]+\/(second|minute|hour|day|week)([[:space:]]+burst[[:space:]]+[0-9]+[[:space:]]+(packets|bytes|kbytes|mbytes))?[[:space:]]*/, "", s)
                        }
                    } while (s != prev)
                    return (s ~ /^(drop|reject)([[:space:]]|$)/)
                }
                /^table / {
                    flush()
                    if ($2 ~ /^(ip|ip6|inet)$/) { tbl=$2" "$3 } else { tbl="" }
                    inchain=0; hooked=0
                }
                /^[[:space:]]*chain /     { flush(); chain=$2; sub(/\{.*/,"",chain); sub(/:$/,"",chain); inchain=1; hooked=0 }
                /^[[:space:]]*\}[[:space:]]*$/ { if (inchain) { flush(); inchain=0; hooked=0 } }
                inchain && tbl != "" && /hook input/ { hooked=1; cur=tbl " " chain; if (/policy drop/) pdrop=1 }
                inchain && hooked && tbl != "" && is_unconditional_drop($0) { tdrop=1 }
                END { flush() }
            ' <<<"$_nft_ruleset" || true)"
        else
            log_warn "无法读取 nftables 规则集（权限受限或内核未启用 nf_tables），已跳过 nftables 自动放行。"
        fi
        while IFS= read -r nft_input; do
            [[ -n "$nft_input" ]] || continue
            # nft_input = "<family> <table> <chain>"，正好是 nft 命令需要的三个参数。
            # 用 read 拆分而不是 set --，避免覆盖函数自身的位置参数（$1/$2/$3）。
            local nft_fam nft_tbl nft_chain
            read -r nft_fam nft_tbl nft_chain <<<"$nft_input"
            if ! ( export LC_ALL=C; [[ "$nft_fam" =~ ^(ip|ip6|inet)$ && "$nft_tbl" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ && "$nft_chain" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ ]] ); then
                continue
            fi
            # 幂等判据必须**逐条规则**判断。旧实现只在「主 UDP 端口已放行」时
            # 整体跳过，于是 TCP 订阅端口、端口跳跃区间、ACME 的 80 都不会补 ——
            # 重装后订阅端口重新随机时面板公网打不开，日志却写着「已跳过」
            # （2026-10-29 修）。仅匹配无来源/接口限定的纯放行规则，防止将内网/回环限定规则
            # 或已有的 drop/reject 误判为公网已放行。
            local _nft_rules="" _changed=0
            if ! _nft_rules="$(nft list chain "$nft_fam" "$nft_tbl" "$nft_chain" 2>/dev/null)"; then
                log_warn "无法读取 nftables 链 ${nft_fam} ${nft_tbl}/${nft_chain}，已跳过该链。"
                continue
            fi
            _nft_has() { grep -qE "^[[:space:]]*$1[[:space:]]+dport[[:space:]]+$2[[:space:]]+(counter([[:space:]]+packets[[:space:]]+[0-9]+[[:space:]]+bytes[[:space:]]+[0-9]+)?[[:space:]]+)?accept([[:space:]]|;|$)" <<<"$3"; }
            _nft_ensure() {   # $1=proto $2=dport 表达式 $3=规则列表
                _nft_has "$1" "$2" "$3" && return 0
                # 插入在链首：位于末端拒绝规则之前，避免追加到末尾导致端口仍被拦截。
                if ! nft insert rule "$nft_fam" "$nft_tbl" "$nft_chain" "$1" dport "$2" accept >/dev/null 2>&1; then
                    log_err "无法在 nftables 链 ${nft_fam} ${nft_tbl}/${nft_chain} 插入 $1 dport $2；端口未确认放行。"
                    return 1
                fi
                _changed=1
            }
            if ! _nft_ensure udp "${port}" "$_nft_rules"; then unset -f _nft_has _nft_ensure; return 1; fi
            if [[ -n "$s_port" && -n "$e_port" ]]; then
                if ! _nft_ensure udp "${s_port}-${e_port}" "$_nft_rules"; then unset -f _nft_has _nft_ensure; return 1; fi
            fi
            if ! _nft_ensure tcp "${HY2_SUB_PORT}" "$_nft_rules"; then unset -f _nft_has _nft_ensure; return 1; fi
            if [[ "$CERT_TYPE" == "acme" ]]; then
                if ! _nft_ensure tcp 80 "$_nft_rules"; then unset -f _nft_has _nft_ensure; return 1; fi
            fi
            case "$nft_fam" in
                inet) _nft_handled_v4=1; _nft_handled_v6=1 ;;
                ip)   _nft_handled_v4=1 ;;
                ip6)  _nft_handled_v6=1 ;;
            esac
            if [[ "$_changed" == "1" ]]; then
                log_info "nftables ($nft_fam $nft_tbl/$nft_chain) 已放行 tcp ${HY2_SUB_PORT} + udp ${port}$([[ -n "$s_port" ]] && echo " + udp ${s_port}-${e_port}")。"
                log_warn "注意：nft 规则默认不持久化。若本机有 /etc/nftables.conf 或自建加载服务，请同步写入以防重启丢失。"
            else
                log_info "nftables 规则已齐备（udp ${port} / tcp ${HY2_SUB_PORT}），跳过。"
            fi
            unset -f _nft_has _nft_ensure
        done <<<"$nft_inputs"
    fi
    # 裸 iptables / ip6tables 兜底（既无 ufw/firewalld，且对应地址族未由 nft 入站拦截链覆盖的情况，
    # 按 IPv4 / IPv6 分族判定，防止仅存在 ip 表时误跳过 ip6tables 兜底）。
    # 同时覆盖 IPv4 与 IPv6，并识别「policy DROP/REJECT」以及「policy ACCEPT + 链内 DROP/REJECT 规则」。
    if { command -v iptables >/dev/null 2>&1 || command -v ip6tables >/dev/null 2>&1; } \
       && ! { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; } \
       && ! { command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; } \
       && [[ "$_nft_handled_v4" == "0" || "$_nft_handled_v6" == "0" ]]; then
        local _ipt _ipt_list _ipt_policy _ipt_saved=0
        for _ipt in iptables ip6tables; do
            [[ "$_ipt" == "iptables" && "$_nft_handled_v4" == "1" ]] && continue
            [[ "$_ipt" == "ip6tables" && "$_nft_handled_v6" == "1" ]] && continue
            command -v "$_ipt" >/dev/null 2>&1 || continue
            _ipt_list="$("$_ipt" -L INPUT -n 2>/dev/null || true)"
            [[ -n "$_ipt_list" ]] || continue
            _ipt_policy="$(awk 'NR==1 { if (match($0, /policy [A-Z]+/)) { print substr($0, RSTART+7, RLENGTH-7) } exit }' <<<"$_ipt_list" || true)"
            if [[ "$_ipt_policy" == "DROP" || "$_ipt_policy" == "REJECT" ]] \
               || printf '%s\n' "$_ipt_list" | grep -qE '^[[:space:]]*(DROP|REJECT)[[:space:]]'; then
                "$_ipt" -C INPUT -p udp --dport "${port}" -j ACCEPT >/dev/null 2>&1 \
                    || "$_ipt" -I INPUT -p udp --dport "${port}" -j ACCEPT >/dev/null 2>&1 || true
                "$_ipt" -C INPUT -p tcp --dport "${HY2_SUB_PORT}" -j ACCEPT >/dev/null 2>&1 \
                    || "$_ipt" -I INPUT -p tcp --dport "${HY2_SUB_PORT}" -j ACCEPT >/dev/null 2>&1 || true
                if [[ -n "$s_port" && -n "$e_port" ]]; then
                    "$_ipt" -C INPUT -p udp --dport "${s_port}:${e_port}" -j ACCEPT >/dev/null 2>&1 \
                        || "$_ipt" -I INPUT -p udp --dport "${s_port}:${e_port}" -j ACCEPT >/dev/null 2>&1 || true
                fi
                if [[ "$CERT_TYPE" == "acme" ]]; then
                    "$_ipt" -C INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1 \
                        || "$_ipt" -I INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1 || true
                fi
                log_info "已放行 ${_ipt} INPUT (udp ${port} + tcp ${HY2_SUB_PORT})。"
                _ipt_saved=1
            fi
        done
        if [[ "$_ipt_saved" == "1" ]] && command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
        fi
    fi
}

# 重装/改配置前的凭据快照（2026-10-09 修）。
# 🔴 为什么必须有：菜单 1 与菜单 4 都会**整体重写** client_meta.json，
#    而 prepare() 会按只剩机主的 users 表重建 portal.json。也就是说
#    「重新修改配置」这个看起来无害的操作，能把商城开的账号、已发放的凭据、
#    已记录的订阅端口一并抹掉 —— 而修复前脚本全程没有任何 .bak（实测全仓库无一处）。
#    出事后用户唯一能做的事是手工翻备份目录，而他根本不知道备份存在哪。
# 这里在动手之前把四个关键文件各留一份带时间戳的快照，并在菜单里告知位置。
backup_state_before_reconfigure() {
    local ts snapshot_id saved=0 failed=0 f digest
    local -a created=()
    _setup_snapshot_files=()
    _setup_snapshot_hashes=()
    ts="$(date +%Y%m%d-%H%M%S)" || return 1
    [[ "$ts" =~ ^[0-9]{8}-[0-9]{6}$ ]] || return 1
    snapshot_id="${ts}-$$-${RANDOM}"
    # 配置、用户数据和自签证书一起快照：menu 4 会覆盖固定证书路径，
    # 若随后失败/中断，旧 config.yaml 仍可能引用旧证书指纹。
    for f in "$HY2_META_FILE" "${HY2_DIR}/portal.json" "${HY2_DIR}/portal-access.json" \
             "$HY2_CONFIG" "${HY2_CERT_DIR}/server.crt" "${HY2_CERT_DIR}/server.key"; do
        if [[ -L "$f" ]]; then
            log_warn "跳过符号链接文件（不纳入配置快照）: ${f}"
            continue
        fi
        [[ -f "$f" ]] || continue
        # 先独占创建，失败时只删除本次确实创建的文件。
        if [[ ! -L "${f}.bak-${snapshot_id}" && ! -e "${f}.bak-${snapshot_id}" ]] \
                && (umask 077; set -C; : > "${f}.bak-${snapshot_id}"); then
            created+=("${f}.bak-${snapshot_id}")
        else
            failed=$((failed + 1))
            continue
        fi
        if digest="$(sha256sum < "$f")" && [[ "$digest" =~ ^[a-f0-9]{64}[[:space:]] ]] \
                && (umask 077 && cp -p -- "$f" "${f}.bak-${snapshot_id}" 2>/dev/null) \
                && chmod 600 -- "${f}.bak-${snapshot_id}" 2>/dev/null \
                && [[ "$(sha256sum < "${f}.bak-${snapshot_id}")" == "$digest" ]]; then
            _setup_snapshot_files+=("${f}.bak-${snapshot_id}")
            _setup_snapshot_hashes+=("$digest")
            saved=$((saved + 1))
        else
            failed=$((failed + 1))
        fi
    done
    if (( failed > 0 )); then
        # 任何已有关键文件备份失败都中止后续写入，且保留之前可用的恢复点。
        for f in "${created[@]}"; do
            rm -f -- "$f" 2>/dev/null || true
        done
        log_err "关键配置快照有 ${failed} 个文件失败；已中止重配置，原服务配置未改动。"
        return 1
    fi
    if (( saved == 0 )); then
        log_warn "没有可快照的现有配置文件（可能是首次安装）。"
        return 0
    fi
    # 本次固定保留，另留四份历史快照。仅接受旧时间戳或时间戳-PID-随机数。
    local _old suffix current
    local -a _snaps
    for current in "${_setup_snapshot_files[@]}"; do
        f="${current%.bak-*}"
        _snaps=()
        for _old in "${f}".bak-*; do
            suffix="${_old##*.bak-}"
            [[ "$_old" != "$current" && -f "$_old" && ! -L "$_old" &&
               "$suffix" =~ ^[0-9]{8}-[0-9]{6}(-[0-9]+-[0-9]+)?$ &&
               "$_old" == "${f}.bak-${suffix}" ]] && _snaps+=("$suffix")
        done
        if (( ${#_snaps[@]} > 4 )); then
            printf '%s\n' "${_snaps[@]}" | LC_ALL=C sort -r | tail -n +5 | while IFS= read -r suffix; do
                _old="${f}.bak-${suffix}"
                [[ "$_old" != "$current" && -f "$_old" && ! -L "$_old" ]] || continue
                rm -f -- "$_old" 2>/dev/null || log_warn "旧快照清理失败: ${_old}"
            done
        fi
    done
    _verify_setup_snapshot() {
        local i path sum
        for i in "${!_setup_snapshot_files[@]}"; do
            path="${_setup_snapshot_files[i]}"
            if [[ -L "$path" || ! -f "$path" ]] || ! sum="$(sha256sum < "$path")" \
                    || [[ "$sum" != "${_setup_snapshot_hashes[i]}" ]]; then
                log_err "当前配置快照缺失或校验失败，已中止重配置: $path"
                return 1
            fi
        done
    }
    _verify_setup_snapshot || return 1
    log_info "已备份 ${saved} 个关键文件（后缀 .bak-${snapshot_id}），改配置出问题可回滚。"
}

select_subscription_port() {
    # bind 实际验证 IPv4 TCP 端口；不解析 ss 标题，不进行无限循环。
    # 🔴 不要优先尝试 8443：它是常见 Web 端口，且本项目在门户的端口分配里
    # 已把它列为**黑名单**成员（生成代理/AWG 服务时主动避开）。若这里优先
    # 选中它，就会出现"订阅端口用了黑名单端口"的自相矛盾，也与
    # 门户侧 `resolve_subscription_port` 的取值意图不符。
    # 直接从高位随机端口里挑，并用 bind 验证真实可用性。
    #
    # 沿用现有门户时两个端口都不能换：订阅端口是 Teyir 保存的门户地址和
    # 每个客户订阅链接的一部分；门户本地端口写在 config.yaml 的 auth.url 里。
    # （旧端口此刻正被运行中的服务占着，bind 检测必然失败，所以直接沿用。）
    if [[ "${PRESERVE_PORTAL:-0}" == "1" ]]; then
        local _old_sub="" _old_local=""
        if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
            _old_sub="$(jq -r '.subscription_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        fi
        if [[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]; then
            _old_local="$(jq -r '.port // empty' "$HY2_DIR/portal.json" 2>/dev/null || true)"
        fi
        if is_valid_port "$_old_sub" && is_valid_port "$_old_local"; then
            HY2_SUB_PORT="$_old_sub"
            PORTAL_LOCAL_PORT="$_old_local"
            log_info "沿用现有订阅端口 ${HY2_SUB_PORT} 与门户本地端口 ${PORTAL_LOCAL_PORT}。"
            return 0
        fi
    fi
    HY2_SUB_PORT=$(python3 -I - "$HY2_DIR/portal.json" <<'PYPORT'
import json, os, socket, secrets, stat, sys
RESERVED = {8443, 19898, 19996, 19997, 22, 80, 443, 40000, 56195}
# 门户托管协议记下的端口也要避开（2026-11-04 修）：协议此刻停着时 bind 能成功，
# 订阅端口占了它的位置，之后再启用该协议就撞车。
_data = {}
try:
    _st = os.lstat(sys.argv[1])
    if stat.S_ISREG(_st.st_mode) and _st.st_size <= 8 * 1024 * 1024:
        with open(sys.argv[1], encoding='utf-8', errors='replace') as _fh:
            _data = json.load(_fh)
except (OSError, ValueError):
    _data = {}
if isinstance(_data, dict):
    for _key in ('reality_config', 'vmess_config', 'vlessenc_config', 'xhttp_config', 'anytls_config', 'tuic_config'):
        _sec = _data.get(_key)
        if isinstance(_sec, dict):
            _p = _sec.get('port')
            if isinstance(_p, int) and not isinstance(_p, bool) and 1 <= _p <= 65535:
                RESERVED.add(_p)
            elif isinstance(_p, str):
                _ps = _p.strip()
                if _ps.isascii() and _ps.isdigit() and not (len(_ps) > 1 and _ps.startswith('0')):
                    _pi = int(_ps)
                    if 1 <= _pi <= 65535:
                        RESERVED.add(_pi)
    _proxies = _data.get('proxy_services')
    if isinstance(_proxies, list):
        for _item in _proxies:
            if isinstance(_item, dict):
                _p = _item.get('port')
                if isinstance(_p, int) and not isinstance(_p, bool) and 1 <= _p <= 65535:
                    RESERVED.add(_p)
                elif isinstance(_p, str):
                    _ps = _p.strip()
                    if _ps.isascii() and _ps.isdigit() and not (len(_ps) > 1 and _ps.startswith('0')):
                        _pi = int(_ps)
                        if 1 <= _pi <= 65535:
                            RESERVED.add(_pi)
for _ in range(100):
    port = 10000 + secrets.randbelow(50000)
    if port in RESERVED or 20000 <= port <= 40000:
        continue        # 20000-40000 是 Hysteria 的端口跳跃区间，必须避开
    with socket.socket() as sock:
        try:
            sock.bind(('0.0.0.0', port))
        except OSError:
            continue
        print(port)
        break
else:
    raise SystemExit('无法找到可用 TCP 端口')
PYPORT
    ) || HY2_SUB_PORT=""
    # ⚠️ 必须显式判空（2026-10-09 修）：python3 缺失、或 100 次都撞上占用端口时
    # 会 raise SystemExit，命令替换失败在 set -e 下直接终止并把 traceback 甩给用户；
    # 而若侥幸留下空值，后面会写出 `listenHTTPS: :` 与 `ufw allow "/tcp"` 这种
    # 无效配置 —— 装完必然起不来。现在给出明确报错并中止。
    if ! is_valid_port "${HY2_SUB_PORT:-}"; then
        log_err "无法自动选出可用的私密信息页端口（100 次随机尝试均被占用，或 python3 不可用）。"
        log_err "请释放部分端口后重试，或检查 python3 是否已安装。"
        return 1
    fi
    # 本地端口必须避开刚选中的订阅端口、计量/WARP 回环端口、跳跃区间与已登记托管协议端口：
    # 内核 bind(0) 可能分到这些端口，导致门户与 masquerade/计量/托管协议互抢端口起不来。
    PORTAL_LOCAL_PORT=$(python3 -I - "${HY2_SUB_PORT}" "$HY2_DIR/portal.json" <<'PYPORT'
import json, os, socket, stat, sys
avoid = {8443, 19898, 19996, 19997, 22, 80, 443, 40000, 56195}
if len(sys.argv) > 1 and sys.argv[1].isascii() and sys.argv[1].isdigit():
    avoid.add(int(sys.argv[1]))
if len(sys.argv) > 2:
    _data = {}
    try:
        _st = os.lstat(sys.argv[2])
        if stat.S_ISREG(_st.st_mode) and _st.st_size <= 8 * 1024 * 1024:
            with open(sys.argv[2], encoding='utf-8', errors='replace') as _fh:
                _data = json.load(_fh)
    except (OSError, ValueError):
        _data = {}
    if isinstance(_data, dict):
        def _add_avoid(_p):
            if isinstance(_p, int) and not isinstance(_p, bool) and 1 <= _p <= 65535:
                avoid.add(_p)
            elif isinstance(_p, str):
                _s = _p.strip()
                if _s.isascii() and _s.isdigit() and not (len(_s) > 1 and _s.startswith('0')):
                    _pi = int(_s)
                    if 1 <= _pi <= 65535:
                        avoid.add(_pi)
        for _key in ('reality_config', 'vmess_config', 'vlessenc_config', 'xhttp_config', 'anytls_config', 'tuic_config'):
            _sec = _data.get(_key)
            if isinstance(_sec, dict):
                _add_avoid(_sec.get('port'))
        _proxies = _data.get('proxy_services')
        if isinstance(_proxies, list):
            for _item in _proxies:
                if isinstance(_item, dict):
                    _add_avoid(_item.get('port'))
for _ in range(100):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    if port not in avoid and not (20000 <= port <= 40000):
        print(port)
        break
else:
    raise SystemExit('no free loopback port')
PYPORT
    ) || PORTAL_LOCAL_PORT=""
    if ! is_valid_port "${PORTAL_LOCAL_PORT:-}"; then
        log_err "无法分配门户本地监听端口（python3 不可用或 bind 失败）。"
        return 1
    fi
}

# 删掉带本安装器所有权标记的端口跳跃规则。
# 仅靠协议/端口形状无法证明规则归属，清理必须要求 comment owner 标记。
_clear_hop_chain() {
    local bin="$1" chain="$2" rule rules
    local legacy_start="${3:-}" legacy_end="${4:-}" legacy_target="${5:-}"
    # 先把规则清单**完整**读出来再逐条删。
    # 旧实现 `grep ... | head -n 1` 在 set -o pipefail 下会让 grep 收到 SIGPIPE
    # 返回 141，while 条件第一次就为假 —— 规则多时只删掉一条、其余残留
    # （2026-10-29 修）。清单是一次性快照，边删边遍历也没有问题。
    rules=$("$bin" -t nat -S "$chain" 2>/dev/null \
        | grep -E -- '-p udp .*--dport [0-9]+:[0-9]+ .*--comment hy2-installer.*-j REDIRECT --to-ports [0-9]+$' || true)
    # Upgrade migration for pre-comment installer rules: only claim an exact match
    # for the old persisted Hysteria hopping range and listener port.
    if [[ "$legacy_start" =~ ^[0-9]+$ && "$legacy_end" =~ ^[0-9]+$ && "$legacy_target" =~ ^[0-9]+$ ]]; then
        rules+=$'\n'"$("$bin" -t nat -S "$chain" 2>/dev/null \
            | grep -F -- "--dport ${legacy_start}:${legacy_end}" \
            | grep -E -- '-p udp .*--dport [0-9]+:[0-9]+ (.* )?-j REDIRECT --to-ports [0-9]+$' \
            | grep -F -- "--dport ${legacy_start}:${legacy_end}" \
            | grep -F -- "--to-ports ${legacy_target}" || true)"
    fi
    [ -n "$rules" ] || return 0
    while IFS= read -r rule; do
        [ -n "$rule" ] || continue
        # shellcheck disable=SC2086  # -S 输出就是参数列表，按空白拆分是有意的
        "$bin" -t nat ${rule/#-A /-D } 2>/dev/null || true
    done <<< "$rules"
}

persist_hopping_rules() {
    # Mirror current in-memory rules to the same persistence backend used at setup;
    # otherwise uninstall removes the live entries but reboot can restore them.
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || return 1
    elif command -v service >/dev/null 2>&1 && service iptables status >/dev/null 2>&1; then
        service iptables save >/dev/null 2>&1 || return 1
    fi
}

_hy2_iptables_unit_owned() {
    local unit=/etc/systemd/system/hy2-iptables.service
    [[ ! -L "$unit" && -f "$unit" ]] || return 1
    grep -qF 'Description=Hysteria 2 Port Hopping iptables persistence' "$unit" || return 1
    if grep -qF -- '--comment hy2-installer' "$unit"; then
        return 0
    fi
    # 存量旧版无注释端口跳跃服务单元四重强特征核验：
    # 非链接常规文件 + 精确描述与依赖行 + 非链接常规元数据合法区间与监听端口 + 精确匹配转发规则，
    # 放行历史节点安全迁移升级，同时继续严格拒绝第三方同名单元或伪造单元。
    grep -qF 'Before=hysteria-server.service' "$unit" || return 1
    declare -p HY2_META_FILE >/dev/null 2>&1 \
        && [[ -n "$HY2_META_FILE" && ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]] || return 1
    local _saved_range _legacy_target _legacy_start _legacy_end
    if (( $# >= 2 )); then
        _legacy_target="$1"; _saved_range="$2"
    else
        _saved_range="$(jq -r '.hop_port_range // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        _legacy_target="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    [[ "$_saved_range" =~ ^([1-9][0-9]{0,4})-([1-9][0-9]{0,4})$ ]] || return 1
    _legacy_start="${BASH_REMATCH[1]}"
    _legacy_end="${BASH_REMATCH[2]}"
    [[ "$_legacy_target" =~ ^[1-9][0-9]{0,4}$ ]] || return 1
    (( 10#$_legacy_start >= 1 && 10#$_legacy_start <= 65535 \
       && 10#$_legacy_end >= 1 && 10#$_legacy_end <= 65535 \
       && 10#$_legacy_start <= 10#$_legacy_end \
       && 10#$_legacy_target >= 1 && 10#$_legacy_target <= 65535 )) || return 1
    grep -Fq -- "--dport ${_legacy_start}:${_legacy_end} -j REDIRECT --to-ports ${_legacy_target}" "$unit"
}

clear_all_hopping_rules() {
    # Commented rules prove current installer ownership. For older unmarked rules,
    # require both matching saved metadata and the legacy installer unit signature.
    local legacy_start='' legacy_end='' legacy_target='' saved_range=''
    if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]] && _hy2_iptables_unit_owned "$@"; then
        if (( $# >= 2 )); then
            legacy_target="$1"; saved_range="$2"
        else
            saved_range="$(jq -r '.hop_port_range // empty' "$HY2_META_FILE" 2>/dev/null || true)"
            legacy_target="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        fi
        if [[ "$saved_range" =~ ^([0-9]{1,5})-([0-9]{1,5})$ ]]; then
            legacy_start="${BASH_REMATCH[1]}"
            legacy_end="${BASH_REMATCH[2]}"
            if [[ ! "$legacy_target" =~ ^[0-9]{1,5}$ ]] \
                    || ! grep -Fq -- "--dport ${legacy_start}:${legacy_end} -j REDIRECT --to-ports ${legacy_target}" \
                        /etc/systemd/system/hy2-iptables.service; then
                legacy_start=''; legacy_end=''; legacy_target=''
            fi
        fi
    fi
    # BUGFIX #12: 同时清理 PREROUTING + OUTPUT 链
    _clear_hop_chain iptables PREROUTING "$legacy_start" "$legacy_end" "$legacy_target"
    _clear_hop_chain iptables OUTPUT "$legacy_start" "$legacy_end" "$legacy_target"
    if command -v ip6tables >/dev/null 2>&1; then
        _clear_hop_chain ip6tables PREROUTING "$legacy_start" "$legacy_end" "$legacy_target"
        _clear_hop_chain ip6tables OUTPUT "$legacy_start" "$legacy_end" "$legacy_target"
    fi
    persist_hopping_rules || log_warn "端口跳跃规则持久化状态未能同步，重启后请检查 netfilter-persistent 配置。"
    if _hy2_iptables_unit_owned "$@"; then
        systemctl disable --now hy2-iptables.service >/dev/null 2>&1 || true
        rm -f -- /etc/systemd/system/hy2-iptables.service >/dev/null 2>&1 || true
    fi
}

setup_iptables_port_hopping() {
    local l_port="$1"
    local s_port="$2"
    local e_port="$3"
    local hop_skip=""
    # 延迟执行时元数据已写入新端口，必须用旧快照识别并清理历史规则。
    local -a previous=()
    if (( $# >= 5 )); then previous=("$4" "$5"); fi

    if [[ ! "$l_port" =~ ^[1-9][0-9]{0,4}$ || ! "$s_port" =~ ^[1-9][0-9]{0,4}$ || ! "$e_port" =~ ^[1-9][0-9]{0,4}$ ]] \
            || (( 10#$l_port < 1 || 10#$l_port > 65535 || 10#$s_port < 1 || 10#$s_port > 65535 || 10#$e_port < 1 || 10#$e_port > 65535 || 10#$s_port > 10#$e_port )); then
        log_err "端口跳跃参数非法（监听=${l_port}，区间=${s_port}-${e_port}），拒绝配置。"
        return 1
    fi

    # 没有 iptables 命令（极简镜像 / 纯 nftables 主机）时直接跳过：
    # 旧实现会在 set -e 下以 127 退出，安装停在「二进制与证书已就位、
    # 配置与门户还没写」的半成品状态，还会留下一个开机必失败的
    # hy2-iptables.service（2026-10-29 修）。
    # 命令在、nat 表却不可用（OpenVZ / 部分 LXC 容器、内核缺 nat 模块），或加规则失败
    # （缺 comment / addrtype 模块）同理（2026-11-12 修）：旧实现照样在 set -e 下退出，
    # 停在同一个半成品状态，重跑每次都卡在这里。
    if ! command -v iptables >/dev/null 2>&1; then
        hop_skip="本机没有 iptables 命令"
    elif ! iptables -t nat -S PREROUTING >/dev/null 2>&1; then
        hop_skip="iptables 的 nat 表不可用（常见于 OpenVZ / LXC 容器）"
    else
        if [[ -e /etc/systemd/system/hy2-iptables.service ]] && ! _hy2_iptables_unit_owned "${previous[@]}"; then
            log_err "发现同名但不属于本安装器的 hy2-iptables.service，拒绝覆盖。"
            return 1
        fi

        log_step "配置 iptables 端口跳跃转发规则 (${s_port}-${e_port} -> ${l_port})..."

        clear_all_hopping_rules "${previous[@]}"

        # 注入新规则 (IPv4 + IPv6)
        # BUGFIX #12: 同时加 PREROUTING + OUTPUT 链, 这样本机 loopback 拨测也能跳到主监听端口
        # OUTPUT 只认目的为本机地址（2026-11-04 修）：不限目的时，代理替用户发往远端
        # 20000-40000 端口的 UDP（游戏、WebRTC、VoIP）也被 REDIRECT 到本机监听口，直接断流。
        if ! iptables -t nat -A PREROUTING -p udp --dport "${s_port}:${e_port}" -m comment --comment hy2-installer -j REDIRECT --to-ports "${l_port}" \
                || ! iptables -t nat -A OUTPUT -p udp -m addrtype --dst-type LOCAL --dport "${s_port}:${e_port}" -m comment --comment hy2-installer -j REDIRECT --to-ports "${l_port}"; then
            clear_all_hopping_rules "${previous[@]}"
            hop_skip="iptables 添加 nat 转发规则失败"
        fi
    fi
    if [[ -n "$hop_skip" ]]; then
        log_warn "${hop_skip}，跳过端口跳跃（${s_port}-${e_port} -> ${l_port}）。"
        log_warn "如需端口跳跃，请在 iptables（含 nat 表）可用的环境重新执行，或自行用 nftables 配置等价的 UDP 重定向。"
        log_warn "其余功能（Hy2 / Reality / VMess / AnyTLS 等）不受影响。"
        # 不把未配置转发的范围写入订阅元数据或交给防火墙放行。
        HOP_START=""
        HOP_END=""
        HOP_PORT_RANGE=""
        if _hy2_iptables_unit_owned "${previous[@]}"; then
            systemctl disable --now hy2-iptables.service >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/hy2-iptables.service >/dev/null 2>&1 || true
        fi
        return 0
    fi

    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -t nat -A PREROUTING -p udp --dport "${s_port}:${e_port}" -m comment --comment hy2-installer -j REDIRECT --to-ports "${l_port}" 2>/dev/null || true
        ip6tables -t nat -A OUTPUT     -p udp -m addrtype --dst-type LOCAL --dport "${s_port}:${e_port}" -m comment --comment hy2-installer -j REDIRECT --to-ports "${l_port}" 2>/dev/null || true
    fi

    # 保存规则持久化（兼顾 netfilter-persistent 与原生 systemd 自愈守护）
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    elif command -v service >/dev/null 2>&1 && service iptables status >/dev/null 2>&1; then
        service iptables save >/dev/null 2>&1 || true
    fi

    # 兜底部署 systemd 端口跳跃自愈守护服务（同目录临时文件原子落盘），保证开机/重启 100% 自动恢复规则
    local _ipt_unit="/etc/systemd/system/hy2-iptables.service"
    if [[ -L "$_ipt_unit" ]]; then
        log_err "${_ipt_unit} 不允许为符号链接，拒绝写入。"
        return 1
    fi
    local _ipt_unit_tmp=""
    trap 'rm -f -- "${_ipt_unit_tmp:-}"; trap - RETURN' RETURN
    _ipt_unit_tmp="$(umask 077; mktemp "${_ipt_unit}.XXXXXX")" || {
        log_err "无法为 ${_ipt_unit} 创建临时文件。"
        return 1
    }
    if ! cat > "$_ipt_unit_tmp" <<EOF
[Unit]
Description=Hysteria 2 Port Hopping iptables persistence
After=network.target
Before=hysteria-server.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash -c "iptables -t nat -C PREROUTING -p udp --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port} 2>/dev/null || iptables -t nat -A PREROUTING -p udp --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port}; iptables -t nat -C OUTPUT -p udp -m addrtype --dst-type LOCAL --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port} 2>/dev/null || iptables -t nat -A OUTPUT -p udp -m addrtype --dst-type LOCAL --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port}"
# IPv6 跳跃规则同样要在开机时恢复（2026-11-03 修）：安装时加了 ip6tables 规则，
# 这里却只恢复 IPv4，没有 netfilter-persistent 的机器重启后 IPv6 跳跃全部失效。
ExecStart=/bin/bash -c "command -v ip6tables >/dev/null 2>&1 || exit 0; ip6tables -t nat -C PREROUTING -p udp --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port} 2>/dev/null || ip6tables -t nat -A PREROUTING -p udp --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port} 2>/dev/null; ip6tables -t nat -C OUTPUT -p udp -m addrtype --dst-type LOCAL --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port} 2>/dev/null || ip6tables -t nat -A OUTPUT -p udp -m addrtype --dst-type LOCAL --dport ${s_port}:${e_port} -m comment --comment hy2-installer -j REDIRECT --to-ports ${l_port} 2>/dev/null; exit 0"

[Install]
WantedBy=multi-user.target
EOF
    then
        rm -f -- "$_ipt_unit_tmp"
        log_err "写入 ${_ipt_unit} 失败。"
        return 1
    fi
    if ! chmod 644 -- "$_ipt_unit_tmp" || ! mv -f -- "$_ipt_unit_tmp" "$_ipt_unit"; then
        rm -f -- "$_ipt_unit_tmp"
        log_err "原子落盘 ${_ipt_unit} 失败。"
        return 1
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable hy2-iptables.service >/dev/null 2>&1 || true

    log_info "端口跳跃 iptables 规则与开机持久化守护已生效 (PREROUTING + OUTPUT 双链)."
}

# 5. 生成服务端配置文件与 Systemd 服务
# 门户需要 systemd 247+ 的凭据隔离（2026-11-04 抽出）：安装流程在申请证书之前就要
# 查，旧实现只在 generate_server_config 里查，老 systemd 的机器先签完 ACME 证书
# （占 Let's Encrypt 配额）再中止。
require_systemd_247() {
    local systemd_version
    # 非 systemd 环境（容器/极简镜像）下 systemctl 不存在，直接取会让
    # set -e 终止，用户看不到下面那条「需要 systemd 247+」的说明。
    systemd_version=$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}') || systemd_version=""
    if [[ ! "$systemd_version" =~ ^[0-9]+$ ]] || (( systemd_version < 247 )); then
        log_err "私密网页需要 systemd 247+ 的凭据隔离功能（当前: ${systemd_version:-未检测到 systemd}）。"
        return 1
    fi
}

generate_server_config() {
    log_step "生成 Hysteria 2 服务端配置: ${HY2_CONFIG}..."
    if [[ -L "$HY2_DIR" || -L "$HY2_CONFIG" ]]; then
        log_err "配置目录或主配置文件不允许为符号链接，安装中止。"
        return 1
    fi
    mkdir -p "$HY2_DIR"
    # 只在缺 python3 时重装依赖（缺它门户起不来）。qrencode 缺失只影响
    # 二维码，旧写法会让每次生成配置都跑一遍 apt-get update（2026-10-29 修）。
    command -v python3 >/dev/null 2>&1 || install_dependencies
    command -v qrencode >/dev/null 2>&1 || log_warn "未安装 qrencode，二维码将不可用（其余功能正常）。"
    python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else "需要 Python 3.9+")'
    require_systemd_247 || return 1
    select_subscription_port || { log_err "订阅端口分配失败，安装中止。"; return 1; }
    local _vp
    for _vp in "${LISTEN_PORT:-}" "${PORTAL_LOCAL_PORT:-}" "${HY2_SUB_PORT:-}"; do
        if [[ ! "$_vp" =~ ^[1-9][0-9]{0,4}$ ]] || (( 10#$_vp < 1 || 10#$_vp > 65535 )); then
            log_err "服务端监听端口、门户端口或订阅端口不合法，未改动 ${HY2_CONFIG}。"
            return 1
        fi
    done

    # 先把门户整包取下来、校验通过、落地，再写 config.yaml（2026-11-03 修）。
    # 旧顺序是先重写 config.yaml（auth 指向新选的 PORTAL_LOCAL_PORT），最后才在
    # setup_portal 里取门户：三源都失败时安装中止，旧门户还在旧端口跑，config.yaml
    # 却已指向没人监听的新端口 —— 下次 Hysteria 重启（开机 / 自愈 / 门户操作）
    # 所有用户都连不上。portal_ensure_py 的计量配置那一步要读 config.yaml 的
    # trafficStats.secret，所以这里只取包（PORTAL_BUNDLE_ONLY=1），计量配置留到
    # setup_portal 里写完 config.yaml 之后再做。
    PORTAL_BUNDLE_ONLY=1 portal_ensure_py || {
        log_err "门户程序取不到，未改动 ${HY2_CONFIG}，现有服务保持原样。"
        return 1
    }
    PORTAL_BUNDLE_PLACED=1

    # 真实计量的 secret：hysteria trafficStats 与 usage-meter-config.json 必须一致。
    # 缺失则计量模块启动即 FileNotFoundError，用量永远「未开始计量」（静默降级）。
    if [[ -z "${METER_SECRET:-}" ]]; then
        METER_SECRET="$(openssl rand -hex 16)"
    fi

    local _cfg_tmp="" _meta_tmp=""
    trap 'trap - RETURN; rm -f -- "${_cfg_tmp:-}" "${_meta_tmp:-}"' RETURN
    _cfg_tmp="$(umask 077; mktemp "${HY2_CONFIG}.XXXXXX")" || {
        log_err "无法为 ${HY2_CONFIG} 创建临时文件，原配置未改动。"
        return 1
    }

    cat > "$_cfg_tmp" <<EOF
# Hysteria 2 Server Configuration
# Generated by hysteria2-installer
listen: :${LISTEN_PORT}
EOF

    if [[ "$CERT_TYPE" == "acme" ]]; then
        # ⚠️ SERVER_NAME / ACME_EMAIL 经 jq 转义输出 YAML 双引号串，防止空格、'#'、引号或反斜杠破坏语法。
        cat >> "$_cfg_tmp" <<EOF
acme:
  domains:
    - $(jq -Rn --arg value "${SERVER_NAME}" '$value')
  email: $(jq -Rn --arg value "${ACME_EMAIL}" '$value')
  type: http
EOF
    else
        cat >> "$_cfg_tmp" <<EOF
tls:
  cert: $(jq -Rn --arg value "${CERT_FILE}" '$value')
  key: $(jq -Rn --arg value "${KEY_FILE}" '$value')
EOF
    fi

    # 商城版固定走门户鉴权：门户按用户/到期/流量/IP 限制逐连接判定。
    # 单机固定密码模式已移除（HY2_NODE_MODE 只接受 2）。
    cat >> "$_cfg_tmp" <<EOF
auth:
  type: http
  http:
    url: http://127.0.0.1:${PORTAL_LOCAL_PORT}/auth
EOF

    cat >> "$_cfg_tmp" <<EOF

masquerade:
  type: proxy
  proxy:
    url: http://127.0.0.1:${PORTAL_LOCAL_PORT}/
    rewriteHost: false
    # 给经伪装代理进来的公网请求打上 X-Forwarded-For，门户据此拒绝公网直打 /auth
    # （否则任何人都能刷满 /auth 的全局失败计数，让整个节点无法登录）。v2.8.0+ 支持，旧核心忽略。
    xForwarded: true
  listenHTTPS: :${HY2_SUB_PORT}

# 真实计量：/traffic 只读端点，供 usage-meter 采集。必须回环监听，
# 且 secret 与 usage-meter-config.json 的 hysteria.secret 逐字符一致。
trafficStats:
  listen: 127.0.0.1:19996
  secret: $(jq -Rn --arg value "$METER_SECRET" '$value')

ignoreClientBandwidth: false
disableUDP: false

bandwidth:
  up: 1 gbps
  down: 1 gbps

# Some IPv4-only VPS instances still receive IPv6 DNS answers but have no IPv6
# default route. Use the default direct outbound over IPv4 so those answers do
# not break requests to dual-stack sites such as YouTube.
outbounds:
  - name: direct_ipv4
    type: direct
    direct:
      mode: "4"
  - name: warp_socks
    type: socks5
    socks5:
      addr: 127.0.0.1:19898

# 安全：禁止代理用户访问节点本机/内网/云元数据（与 portal.py 的 PRIVATE_REJECT_RULES 保持 22 条全量一致）
acl:
  inline:
    - reject(127.0.0.0/8)
    - reject(10.0.0.0/8)
    - reject(172.16.0.0/12)
    - reject(192.168.0.0/16)
    - reject(169.254.0.0/16)
    - reject(100.64.0.0/10)
    - reject(0.0.0.0/8)
    - reject(::1/128)
    - reject(fc00::/7)
    - reject(fe80::/10)
    - reject(198.18.0.0/15)
    - reject(::/128)
    - reject(64:ff9b::/96)
    - reject(64:ff9b:1::/48)
    - reject(::ffff:127.0.0.0/104)
    - reject(::ffff:10.0.0.0/104)
    - reject(::ffff:172.16.0.0/108)
    - reject(::ffff:192.168.0.0/112)
    - reject(::ffff:169.254.0.0/112)
    - reject(::ffff:100.64.0.0/106)
    - reject(::ffff:0.0.0.0/104)
    - reject(::ffff:198.18.0.0/111)
    - direct_ipv4(all)
EOF

    # 写入混淆（如果有），在原子替换前拼齐，避免半截配置落盘
    if [[ -n "$OBFS_PASSWORD" ]]; then
        cat >> "$_cfg_tmp" <<EOF

obfs:
  type: salamander
  salamander:
    password: $(jq -Rn --arg value "$OBFS_PASSWORD" '$value')
EOF
    fi
    if ! chmod 600 "$_cfg_tmp" || ! mv -f "$_cfg_tmp" "$HY2_CONFIG"; then
        rm -f "$_cfg_tmp"
        _cfg_tmp=""
        log_err "原子写入 ${HY2_CONFIG} 失败。"
        return 1
    fi
    _cfg_tmp=""

    _write_toggle_warp_script || { log_err "写入 toggle_warp.sh 失败。"; return 1; }
    _write_portal_upgrade_script || { log_err "写入 do_upgrade.sh 失败。"; return 1; }

    # 提取证书 SHA-256 指纹：必须是【纯 HEX 64 位】—— 客户端(v2rayNG/v2rayN)会把它直接填进
    # Xray 的 pinnedPeerCertSha256，写 base64 会触发 `encoding/hex: invalid byte`。
    PIN_SHA256=""
    if [[ -f "$CERT_FILE" ]]; then
        PIN_SHA256=$(openssl x509 -in "$CERT_FILE" -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}' | tr 'A-F' 'a-f' || true)
        ( export LC_ALL=C; [[ "$PIN_SHA256" =~ ^[0-9a-f]{64}$ ]] ) || PIN_SHA256=""
    fi

    local _meta_node_name=""
    if [[ -n "${HY2_NODE_NAME+x}" ]]; then
        _meta_node_name="$(printf '%s' "${HY2_NODE_NAME}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    elif [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        _meta_node_name="$(jq -r '.node_name // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    _meta_tmp="$(umask 077; mktemp "${HY2_META_FILE}.XXXXXX")" || {
        log_err "无法为 ${HY2_META_FILE} 创建临时文件。"
        return 1
    }
    if ! jq -n --arg public_ip "$PUBLIC_IP" --arg server_name "$SERVER_NAME" \
        --arg auth_password "$AUTH_PASSWORD" --arg obfs_password "$OBFS_PASSWORD" \
        --arg hop_port_range "$HOP_PORT_RANGE" --arg cert_type "$CERT_TYPE" \
        --arg pin_sha256 "$PIN_SHA256" --arg node_name "$_meta_node_name" \
        --argjson listen_port "$LISTEN_PORT" --argjson is_insecure "$IS_INSECURE" \
        --argjson subscription_port "$HY2_SUB_PORT" \
        '($ARGS.named | del(.node_name)) + (if $node_name != "" then {node_name: $node_name} else {} end)' > "$_meta_tmp" \
        || ! chmod 600 "$_meta_tmp" \
        || ! mv -f "$_meta_tmp" "$HY2_META_FILE"; then
        rm -f -- "$_meta_tmp"
        _meta_tmp=""
        log_err "原子写入 ${HY2_META_FILE} 失败。"
        return 1
    fi
    _meta_tmp=""
    # PORTAL_BUNDLE_PLACED 只给这一次 setup_portal 用；菜单循环里下一次操作要重新取包。
    local _portal_rc=0
    setup_portal || _portal_rc=$?
    unset PORTAL_BUNDLE_PLACED
    (( _portal_rc == 0 )) || return "$_portal_rc"
    log_info "配置文件写入完成。"
}

# 两个脚本均需脱离 install.sh 独立运行。完整写入并通过语法检查后再替换，
# 保持旧文件在写入期间可用。重命名替换链接本身，绝不跟随目标链接写入。
_publish_portal_helper() {
    (
        umask 077
        local name="${1:-}" writer="${2:-cat}" tmp
        case "$name:$writer" in
            toggle_warp.sh:cat|do_upgrade.sh:cat|do_upgrade.sh:_render_portal_upgrade) ;;
            *) exit 1 ;;
        esac
        [[ -d "$HY2_DIR" && ! -L "$HY2_DIR" ]] || exit 1
        tmp="$(mktemp "$HY2_DIR/.${name}.XXXXXX")" || exit 1
        trap 'rm -f -- "$tmp"' EXIT
        "$writer" > "$tmp" || exit 1
        [[ -s "$tmp" ]] && bash -n "$tmp" || exit 1
        chmod 700 "$tmp" || exit 1
        mv -fT -- "$tmp" "$HY2_DIR/$name" || exit 1
        trap - EXIT
    )
}

_write_toggle_warp_script() {
    _publish_portal_helper toggle_warp.sh <<'EOTW'
#!/usr/bin/env bash
set -euo pipefail
umask 077
ACTION="${1:-0}" # 1: enable, 0: disable
CONFIG="/etc/hysteria/config.yaml"
[[ ! -L "$CONFIG" && -f "$CONFIG" ]] || exit 1

# 仅提取顶格 acl 块本身（不含排在后面的 obfs 等段落），供收尾判断是否需要重启
extract_acl() { awk 'BEGIN{f=0} /^acl:/{f=1;print;next} f && /^[^ \t#]/{f=0} f' "$1"; }
BEFORE_ACL=$(extract_acl "$CONFIG")

TMP_CFG=$(mktemp "${CONFIG}.XXXXXX")
trap 'rm -f "${TMP_CFG:-}"' EXIT

# 在独立 0600 临时文件中先剥除旧 acl 段，再整体拼装新 acl 后原子替换
awk 'BEGIN{d=0} /^acl:/{d=1;next} d && /^[^ \t#]/{d=0} !d' "$CONFIG" > "$TMP_CFG"

if [[ "$ACTION" == "1" ]]; then
    # 统一走 wgcf + wireproxy 出口（不再依赖官方 warp-cli）：探活失败则拉起 wireproxy
    if ! curl --proto '=https' --proto-redir '=https' --proxy "socks5h://127.0.0.1:19898" --silent --fail --max-time 6 --max-filesize 65536 https://api4.ipify.org >/dev/null 2>&1; then
        systemctl reset-failed wireproxy >/dev/null 2>&1 || true
        systemctl restart wireproxy >/dev/null 2>&1 || true
        sleep 2
    fi
    cat >> "$TMP_CFG" <<'EOF'
acl:
  inline:
    - reject(127.0.0.0/8)
    - reject(10.0.0.0/8)
    - reject(172.16.0.0/12)
    - reject(192.168.0.0/16)
    - reject(169.254.0.0/16)
    - reject(100.64.0.0/10)
    - reject(0.0.0.0/8)
    - reject(::1/128)
    - reject(fc00::/7)
    - reject(fe80::/10)
    - reject(198.18.0.0/15)
    - reject(::/128)
    - reject(64:ff9b::/96)
    - reject(64:ff9b:1::/48)
    - reject(::ffff:127.0.0.0/104)
    - reject(::ffff:10.0.0.0/104)
    - reject(::ffff:172.16.0.0/108)
    - reject(::ffff:192.168.0.0/112)
    - reject(::ffff:169.254.0.0/112)
    - reject(::ffff:100.64.0.0/106)
    - reject(::ffff:0.0.0.0/104)
    - reject(::ffff:198.18.0.0/111)
    - warp_socks(suffix:ipify.org)
    - warp_socks(suffix:cloudflare.com)
    - warp_socks(suffix:openai.com)
    - warp_socks(suffix:chatgpt.com)
    - warp_socks(suffix:oaistatic.com)
    - warp_socks(suffix:oaiusercontent.com)
    - warp_socks(suffix:ai.com)
    - warp_socks(suffix:anthropic.com)
    - warp_socks(suffix:claude.ai)
    - warp_socks(suffix:gemini.google.com)
    - warp_socks(suffix:aistudio.google.com)
    - warp_socks(suffix:generativelanguage.googleapis.com)
    - warp_socks(suffix:alkalimakersuite-pa.clients6.google.com)
    - direct_ipv4(all)
EOF
fi

if ! grep -q '^acl:' "$TMP_CFG"; then
    # 关闭 WARP 时也保留完整 22 条内网与映射私网拦截
    cat >> "$TMP_CFG" <<'EOF'
acl:
  inline:
    - reject(127.0.0.0/8)
    - reject(10.0.0.0/8)
    - reject(172.16.0.0/12)
    - reject(192.168.0.0/16)
    - reject(169.254.0.0/16)
    - reject(100.64.0.0/10)
    - reject(0.0.0.0/8)
    - reject(::1/128)
    - reject(fc00::/7)
    - reject(fe80::/10)
    - reject(198.18.0.0/15)
    - reject(::/128)
    - reject(64:ff9b::/96)
    - reject(64:ff9b:1::/48)
    - reject(::ffff:127.0.0.0/104)
    - reject(::ffff:10.0.0.0/104)
    - reject(::ffff:172.16.0.0/108)
    - reject(::ffff:192.168.0.0/112)
    - reject(::ffff:169.254.0.0/112)
    - reject(::ffff:100.64.0.0/106)
    - reject(::ffff:0.0.0.0/104)
    - reject(::ffff:198.18.0.0/111)
    - direct_ipv4(all)
EOF
fi

chmod 600 "$TMP_CFG"
mv -f "$TMP_CFG" "$CONFIG"
trap - EXIT

# acl 段无实际变化时不重启，避免无谓掐断所有在线用户
if [[ "${BEFORE_ACL:-}" != "$(extract_acl "$CONFIG")" ]]; then
    # 流量超额停用期间只改配置不拉起服务（2026-11-04 修），否则手动跑一次本脚本就绕过限额；
    # 采用故障拒绝策略：portal.json 为符号链接、不可读或非合法结构时一律不主动重启核心。
    # 重启前清失败计数，连续切换几次不会撞上 StartLimitBurst 把服务锁死。
    _tw_susp="invalid"
    if [[ ! -L /etc/hysteria/portal.json ]] && [[ -f /etc/hysteria/portal.json && -r /etc/hysteria/portal.json ]]; then
        _tw_susp="$(jq -r 'if type=="object" then if (.traffic_suspend == null) then "false" elif (.traffic_suspend|type)=="object" then if ((.traffic_suspend | has("suspended") | not) or (.traffic_suspend.suspended == false)) then "false" elif (.traffic_suspend.suspended == true) then "true" else "invalid" end else "invalid" end else "invalid" end' /etc/hysteria/portal.json 2>/dev/null)" || _tw_susp="invalid"
    fi
    if [[ "$_tw_susp" == "false" ]]; then
        systemctl stop hysteria-server 2>/dev/null || true
        systemctl reset-failed hysteria-server 2>/dev/null || true
        systemctl start hysteria-server 2>/dev/null || true
    elif [[ "$_tw_susp" != "true" ]]; then
        echo "portal.json 不存在、为符号链接或结构异常，出于安全原因暂不重启 hysteria-server" >&2
    fi
fi
EOTW
}

# 安装、重装和独立终端升级共用这份整包事务。安装器直接执行，
# 生成 do_upgrade.sh 时嵌入相同的 Python 源码，升级时无需保留 install.sh。
_portal_bundle_program() {
    cat <<'PYPORTALBUNDLE'
import contextlib, fcntl, filecmp, json, os, pathlib, shutil, stat, subprocess, sys, tempfile, time, urllib.error, urllib.request

NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)


@contextlib.contextmanager
def publication_lock(dest, name='.portal-update.lock'):
    # 与 Web 门户共用一个长期存在的 inode。锁保持至新版验证或旧版恢复完毕。
    path = dest / name
    if dest.is_symlink() or path.is_symlink():
        sys.exit('门户目录和更新锁不得为符号链接')
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            sys.exit('门户更新锁必须为常规文件')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit('另一个门户更新正在发布或验证，请稍后重试')
        if not os.path.samestat(info, path.lstat()):
            sys.exit('更新锁已被替换，请稍后重试')
        yield
    finally:
        os.close(fd)


def sync_path(path):
    if os.name == 'posix':
        fd = os.open(str(path), os.O_RDONLY | NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('门户文件必须为常规文件且不得为符号链接: ' + path.name)
    return info


class BundlePublication:
    def __init__(self, dest, stage, files):
        self.dest, self.stage = dest, stage
        self.written = []
        self.pending = []
        self.backup = None
        self.existing = set()
        for name in files:
            source, target = stage / name, dest / name
            expected = regular(source)
            try:
                current = regular(target)
            except FileNotFoundError:
                pass
            else:
                self.existing.add(name)
                # 文件模式或归属有变也需重新发布；同内容不能掩盖硬链接。
                if (current.st_nlink == 1 and stat.S_IMODE(current.st_mode) == 0o644
                        and (current.st_uid, current.st_gid) == (expected.st_uid, expected.st_gid)
                        and filecmp.cmp(source, target, shallow=False)):
                    continue
            self.pending.append(name)

        # 任何文件需要替换时仍为整包留存备份。所有备份和候选同步成功后才开始发布。
        if not self.pending:
            return
        backup_root = dest / 'backups'
        if backup_root.is_symlink():
            sys.exit('门户备份目录不允许为符号链接')
        backup_root.mkdir(mode=0o700, exist_ok=True)
        if not stat.S_ISDIR(backup_root.lstat().st_mode):
            sys.exit('门户备份路径不是常规目录')
        self.backup = pathlib.Path(tempfile.mkdtemp(prefix='portal-bundle-', dir=backup_root))
        for name in files:
            if name in self.existing:
                shutil.copy2(dest / name, self.backup / name)
                sync_path(self.backup / name)
        sync_path(self.backup)
        sync_path(backup_root)
        sync_path(dest)
        for name in self.pending:
            sync_path(stage / name)
        print('门户整包备份: ' + str(self.backup), flush=True)

    def publish(self):
        for name in self.pending:
            os.replace(self.stage / name, self.dest / name)
            self.written.append(name)
        if self.written:
            sync_path(self.dest)

    def rollback(self):
        failures = []
        for name in reversed(self.written):
            try:
                if name in self.existing:
                    restore = self.stage / name
                    shutil.copy2(self.backup / name, restore)
                    sync_path(restore)
                    os.replace(restore, self.dest / name)
                else:
                    (self.dest / name).unlink(missing_ok=True)
            except OSError as exc:
                failures.append(name)
                print('恢复失败 %s: %s' % (name, exc), file=sys.stderr)
        if self.written:
            try:
                sync_path(self.dest)
            except OSError as exc:
                failures.append('门户目录同步')
                print('恢复后同步目录失败: %s' % exc, file=sys.stderr)
        return failures


def read_port(dest):
    # O_NONBLOCK 必须在打开时指定，否则只检查 fstat 会在 FIFO 上一直等待。
    path = dest / 'portal.json'
    regular(path)
    limit = 8 * 1024 * 1024
    fd = os.open(str(path), os.O_RDONLY | NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            sys.exit('portal.json 非常规文件或超过 8 MiB 上限，保留全部旧文件')
        with os.fdopen(fd, 'rb', closefd=False) as handle:
            raw = handle.read(limit + 1)
    finally:
        os.close(fd)
    if len(raw) > limit:
        sys.exit('portal.json 超过 8 MiB 上限，保留全部旧文件')
    port = json.loads(raw.decode('utf-8'))['port']
    # 与门户 _strict_port 对齐，兼容旧版保存的规范数字字符串。
    if isinstance(port, str):
        s = port.strip()
        if s.isascii() and s.isdigit() and 1 <= len(s) <= 5 and not s.startswith('0'):
            port = int(s)
    elif isinstance(port, float) and port.is_integer():
        port = int(port)
    if type(port) is not int or not 1 <= port <= 65535:
        sys.exit('门户端口无效，保留全部旧文件')
    return port


_ORIG_URLOPEN = urllib.request.urlopen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, '禁止环回健康探针重定向', headers, fp)


_LOOPBACK_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)

def restart_and_verify(port, settle=False):
    try:
        subprocess.run(['systemctl', 'reset-failed', 'hysteria-portal'], timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        result = subprocess.run(['systemctl', 'restart', 'hysteria-portal'], timeout=30)
        if result.returncode:
            return False
        if settle:
            # 刷新入口保留延迟复查，防止 Type=simple 已返回但新进程随即崩溃。
            time.sleep(3)
            active = subprocess.run(['systemctl', 'is-active', '--quiet', 'hysteria-portal'], timeout=15)
            if active.returncode:
                return False
    except (OSError, subprocess.TimeoutExpired):
        return False
    url = 'http://127.0.0.1:%d/api/health' % port
    for _ in range(20):
        try:
            if (urllib.request.urlopen is not _ORIG_URLOPEN
                    or getattr(urllib.request.urlopen, '__module__', '') != 'urllib.request'):
                resp_ctx = urllib.request.urlopen(url, timeout=2)
            else:
                resp_ctx = _LOOPBACK_OPENER.open(url, timeout=2)
            with resp_ctx as response:
                if json.loads(response.read(65536)).get('ok') is True:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False


def stop_before_restore():
    # Restart=always 的服务若仍在启动，不允许逐件还原正在加载的程序。
    try:
        stopped = subprocess.run(['systemctl', 'stop', 'hysteria-portal'], timeout=30)
        if stopped.returncode:
            return '停止门户失败（退出码 %d）' % stopped.returncode
    except subprocess.TimeoutExpired:
        return '停止门户超时（30 秒）'
    except OSError as err:
        return '无法执行门户停服命令：%s' % err


def apply_bundle(dest, stage, files, download=None, refresh=False):
    if download is not None or refresh:
        port = read_port(dest)
    if download is not None:
        for name in files:
            regular(download / name)
            shutil.copyfile(download / name, stage / name)
            (stage / name).chmod(0o644)
    tx = BundlePublication(dest, stage, files)
    new_start_attempted = False
    try:
        tx.publish()
        if download is None and not refresh:
            return
        # 即便整包无变化也可能需要修复旧配置并验证服务。
        repair = stage / 'refresh-config.sh' if refresh else download / 'repair-config.sh'
        result = subprocess.run(['bash', str(repair)], timeout=120)
        if result.returncode:
            raise RuntimeError('门户刷新失败' if refresh else '门户配置自愈失败')
        # 刷新可能重新写入状态。在触碰运行中的门户前复核实际文件和端口。
        port = read_port(dest)
        new_start_attempted = True
        if not (restart_and_verify(port, settle=True) if refresh else restart_and_verify(port)):
            raise RuntimeError('新门户启动或健康检查失败')
    except (Exception, SystemExit) as exc:
        if not tx.written:
            if new_start_attempted:
                # 无程序文件需要还原。沿用一次补救重启和探活，不停服、不复制旧文件。
                if restart_and_verify(port):
                    sys.exit('更新失败，门户程序文件未改动。首次启动或健康检查失败，补救重启后已通过健康检查。')
                sys.exit('更新失败，门户程序文件未改动。补救重启后服务仍未通过健康检查，请检查门户服务日志。')
            sys.exit('%s，门户文件未改动' % exc)
        if new_start_attempted:
            stop_error = stop_before_restore()
            if stop_error:
                sys.exit('%s；%s，未执行回滚或再次重启，保留完整新版文件。请检查服务状态，旧版备份位于 %s'
                         % (exc, stop_error, tx.backup))
        failures = tx.rollback()
        if failures:
            sys.exit('%s，回滚不完整（%s），未重启混装版本，备份保留在 %s' % (exc, '、'.join(failures), tx.backup))
        if not new_start_attempted:
            sys.exit('%s，未重启门户服务，旧门户文件已恢复' % exc)
        if not restart_and_verify(port):
            sys.exit('旧门户已恢复但启动验证失败；备份保留在 ' + str(tx.backup))
        sys.exit('更新失败；旧门户已恢复并通过健康检查')
    print('面板、前端与计量模块已整包更新并通过健康检查')


def main(mode, destination, source, *files):
    dest, source = pathlib.Path(destination), pathlib.Path(source)
    if (mode not in ('install', 'upgrade', 'refresh') or len(files) != 6 or len(set(files)) != 6
            or any(pathlib.Path(name).name != name or not name.endswith('.py') for name in files)):
        sys.exit('门户发布参数不完整，保留全部旧文件')
    # 刷新由外层安装器持核心锁。独立升级也按核心、门户顺序持锁至验证或恢复结束。
    core = publication_lock(dest, '.core-operation.lock') if mode == 'upgrade' else contextlib.nullcontext()
    with core, publication_lock(dest):
        if mode in ('install', 'refresh'):
            apply_bundle(dest, source, files, refresh=mode == 'refresh')
        else:
            # 下载目录不一定与门户同一文件系统，必须先完整复制到该目录下的私有暂存区。
            with tempfile.TemporaryDirectory(prefix='.portal-bundle-', dir=dest) as stage:
                apply_bundle(dest, pathlib.Path(stage), files, source)


if __name__ == '__main__':
    main(*sys.argv[1:])
PYPORTALBUNDLE
}

_write_portal_upgrade_script() {
    _publish_portal_helper do_upgrade.sh _render_portal_upgrade
}

# 仅在安装时把本脚本已定义的配置、自愈函数写入独立工具，不序列化变量或凭据。
# 写入任一段失败时让发布器丢弃临时文件，保留旧工具。
_render_portal_upgrade() {
    cat <<'EOUG_HEAD' || return 1
#!/usr/bin/env bash
# 与 install.sh 相同的 umask（2026-11-03 修）：本脚本由门户服务或手工 shell 调用，
# 继承的 umask 通常是 022，自愈重写 client_meta.json（含 auth_password /
# obfs_password）时新文件会变成 0644，任何本地用户都能读到主密码。
umask 077
TARGET="${1:-}" # 'core' or 'portal'
HY2_DIR="/etc/hysteria"
HY2_BIN="/usr/local/bin/hysteria"
HY2_GITHUB_TOKEN_FILE="${HY2_DIR}/github-token"
if ! declare -F curl >/dev/null 2>&1; then
EOUG_HEAD
    if declare -F curl >/dev/null 2>&1; then
        declare -f curl | sed 's/^/    /' || return 1
    else
        cat <<'EOUG_CURL' || return 1
    curl() {
        local _a _tok=""
        for _a in "$@"; do
            case "$_a" in
                https://api.github.com/*)
                    if [[ -v HY2_GITHUB_TOKEN_FILE && -n "$HY2_GITHUB_TOKEN_FILE" && ! -L "$HY2_GITHUB_TOKEN_FILE" ]] && [[ -f "$HY2_GITHUB_TOKEN_FILE" && -r "$HY2_GITHUB_TOKEN_FILE" ]]; then
                        _tok="$(tr -d '[:space:]' < "$HY2_GITHUB_TOKEN_FILE")"
                    fi
                    break ;;
            esac
        done
        if ( export LC_ALL=C; [[ "$_tok" =~ ^[A-Za-z0-9_]{20,255}$ ]] ); then
            command curl -H @<(printf 'Authorization: Bearer %s\n' "$_tok") "$@"
        else
            command curl "$@"
        fi
    }
EOUG_CURL
    fi
    printf 'fi\nif ! declare -F hy2_resolve_latest_tag >/dev/null 2>&1; then\n' || return 1
    if declare -F hy2_resolve_latest_tag >/dev/null 2>&1; then
        declare -f hy2_resolve_latest_tag | sed 's/^/    /' || return 1
    else
        cat <<'EOUG_RESOLVE' || return 1
    hy2_resolve_latest_tag() {
        local ASSET="${1:-}" LATEST_TAG="" _resolved="" _web_resolved="" _web_tag=""
        local _diag_dir="" _o1="" _o2="" _o3="" _e1="" _e2="" _e3="" _r1="" _r2="" _r3=""
        local _c1="" _c2="" _c3="" _m1="" _m2="" _m3="" _rc=0
        _diag_dir="$(umask 077; mktemp -d 2>/dev/null)" || _diag_dir=""
        if [[ -n "$_diag_dir" ]]; then
            trap 'trap - RETURN; rm -rf -- "${_diag_dir:-}"' RETURN
            _o1="${_diag_dir}/o1"; _o2="${_diag_dir}/o2"; _o3="${_diag_dir}/o3"
            _e1="${_diag_dir}/e1"; _e2="${_diag_dir}/e2"; _e3="${_diag_dir}/e3"
            _r1="${_diag_dir}/r1"; _r2="${_diag_dir}/r2"; _r3="${_diag_dir}/r3"
        else
            _o1="/dev/null"; _o2="/dev/null"; _o3="/dev/null"
            _e1="/dev/null"; _e2="/dev/null"; _e3="/dev/null"
            _r1="/dev/null"; _r2="/dev/null"; _r3="/dev/null"
        fi
        LATEST_TAG=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-time 10 --max-redirs 5 --max-filesize 2097152 https://api.github.com/repos/HyNetworks/hysteria/releases/latest 2>"$_e1" >"$_o1" && _rc=0 || _rc=$?; printf '%d' "$_rc" >"$_r1"; [[ "$_rc" -eq 0 ]] && jq -r '.tag_name // empty' <"$_o1" 2>/dev/null) || LATEST_TAG=""
        if [[ -n "$LATEST_TAG" && "$LATEST_TAG" != "null" && "$LATEST_TAG" != *".."* ]] \
                && ( export LC_ALL=C; [[ "$LATEST_TAG" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
            printf '%s\n' "$LATEST_TAG"
            return 0
        fi
        LATEST_TAG=""
        if [[ -n "$ASSET" ]]; then
            _resolved=$(curl -fsSI --proto '=https' --proto-redir '=https' --max-time 20 --max-filesize 2097152 "https://download.hysteria.network/app/latest/${ASSET}" 2>"$_e2" >"$_o2" && _rc=0 || _rc=$?; printf '%d' "$_rc" >"$_r2"; [[ "$_rc" -eq 0 ]] && awk 'tolower($1)=="location:"{print $2}' <"$_o2" | tr -d '\r' | tail -n1) || _resolved=""
            if [[ "$_resolved" =~ /app/(v[0-9][^/]*)/${ASSET}$ ]]; then
                LATEST_TAG="app/${BASH_REMATCH[1]}"
                if [[ "$LATEST_TAG" != *".."* ]] && ( export LC_ALL=C; [[ "$LATEST_TAG" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
                    printf '%s\n' "$LATEST_TAG"
                    return 0
                fi
                LATEST_TAG=""
            fi
        fi
        _web_resolved=$(curl -fsSIL --proto '=https' --proto-redir '=https' --max-time 15 --max-redirs 5 --max-filesize 2097152 "https://github.com/HyNetworks/hysteria/releases/latest" 2>"$_e3" >"$_o3" && _rc=0 || _rc=$?; printf '%d' "$_rc" >"$_r3"; [[ "$_rc" -eq 0 ]] && awk 'tolower($1)=="location:"{print $2}' <"$_o3" | tr -d '\r' | tail -n1) || _web_resolved=""
        _web_resolved="${_web_resolved//%2F//}"
        _web_resolved="${_web_resolved//%2f//}"
        if [[ "$_web_resolved" =~ /releases/tag/((app/)?v[0-9][^/?#]*)([?#].*)?$ ]]; then
            _web_tag="${BASH_REMATCH[1]}"
            if [[ "$_web_tag" != *".."* ]] && ( export LC_ALL=C; [[ "$_web_tag" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
                printf '%s\n' "$_web_tag"
                return 0
            fi
        fi
        [[ -f "$_r1" ]] && _c1="$(cat "$_r1" 2>/dev/null || true)"
        [[ -f "$_r2" ]] && _c2="$(cat "$_r2" 2>/dev/null || true)"
        [[ -f "$_r3" ]] && _c3="$(cat "$_r3" 2>/dev/null || true)"
        [[ -s "$_e1" ]] && _m1="$(tr '\r\n' '  ' < "$_e1" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        [[ -s "$_e2" ]] && _m2="$(tr '\r\n' '  ' < "$_e2" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        [[ -s "$_e3" ]] && _m3="$(tr '\r\n' '  ' < "$_e3" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        printf '版本探测三源均失败诊断: API(rc=%s%s) | 下载站(rc=%s%s) | 发布页(rc=%s%s)\n' \
            "${_c1:-?}" "${_m1:+: $_m1}" \
            "${_c2:-?}" "${_m2:+: $_m2}" \
            "${_c3:-?}" "${_m3:+: $_m3}" >&2
        return 1
    }
EOUG_RESOLVE
    fi
    printf 'fi\n' || return 1
    cat <<'EOUG' || return 1

if [[ "$TARGET" == "core" ]]; then
    if [[ -L "$HY2_BIN" ]]; then
        echo "核心二进制路径不允许为符号链接，已放弃更新" >&2
        exit 1
    fi
    # 菜单升级与门户终端升级共用锁，避免失败回滚覆盖另一入口成功的新核心；拒绝符号链接防截断劫持。
    if [[ ! -L "${HY2_DIR}/.core-operation.lock" ]]; then
        exec 9>>"${HY2_DIR}/.core-operation.lock"
    else
        echo "锁文件不能是符号链接，已放弃更新" >&2
        exit 1
    fi
    if ! flock -n 9; then
        echo "另一个核心升级正在运行，请稍后重试" >&2
        exit 1
    fi
    # 与 flow_update_core() 对齐：定制核心（版本号含 +，如 …+teyir）默认禁止被官方核心静默覆盖。
    _current_version="$("$HY2_BIN" version 2>/dev/null | awk -F': *' '/^Version:/{print $2; exit}')" || _current_version=""
    if [[ "$_current_version" == *+* && "${HY2_ALLOW_CUSTOM_CORE_REPLACE:-0}" != "1" ]]; then
        echo "当前核心是定制版本（${_current_version}），官方核心会覆盖它的补丁，已放弃更新。" >&2
        echo "确需换成官方核心，请先 export HY2_ALLOW_CUSTOM_CORE_REPLACE=1 再执行。" >&2
        exit 1
    fi
    # 自动识别架构下载官方最新发布版
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64) HY_ARCH="amd64" ;;
        aarch64|arm64) HY_ARCH="arm64" ;;
        armv7l) HY_ARCH="arm" ;;   # 上游没有 armv7 资产，armv7 用 arm（旧映射是 404）
        *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
    esac
    ASSET="hysteria-linux-${HY_ARCH}"

    # 先定版本，再取该版本的官方 hashes.txt —— 统一调用 hy2_resolve_latest_tag 三级解析。
    TAG="$(hy2_resolve_latest_tag "$ASSET")" || TAG=""
    if [[ -z "$TAG" || "$TAG" == "null" || "$TAG" == *".."* ]] || ! ( export LC_ALL=C; [[ "$TAG" =~ ^(app/)?v[0-9A-Za-z._-]+$ ]] ); then
        echo "无法确定合法的 Hysteria 版本，已放弃更新（不做无校验下载）" >&2
        exit 1
    fi

    SUMDIR="$(mktemp -d)" || { echo "创建临时校验目录失败，已放弃更新" >&2; exit 1; }
    [[ -n "$SUMDIR" && -d "$SUMDIR" ]] || { echo "临时校验目录无效，已放弃更新" >&2; exit 1; }
    TMP_FILE=""
    trap 'rm -rf "${SUMDIR:-}"; rm -f "${TMP_FILE:-}"' EXIT
    _hash_err="${SUMDIR}/hashes.err"
    _hash_rc=0
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --max-filesize 2097152 --retry 2 \
            "https://github.com/HyNetworks/hysteria/releases/download/${TAG}/hashes.txt" \
            -o "${SUMDIR}/hashes.txt" 2>"$_hash_err"; then
        _hash_rc=$?
        _hash_msg=""
        [[ -s "$_hash_err" ]] && _hash_msg="$(tr '\r\n' '  ' < "$_hash_err" | head -c 200 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        echo "取不到 ${TAG} 的官方 hashes.txt（rc=${_hash_rc}${_hash_msg:+: $_hash_msg}），已放弃更新，现有核心未改动" >&2
        exit 1
    fi
    # 精确资产名解析唯一 SHA256；忽略注释行、要求严格双列且循环剥离多层 ./，空/重复/畸形一律失败。
    WANT="$(awk -v a="$ASSET" '
        /^[[:space:]]*(#|$)/ { next }
        NF==2 {
            n=$2; sub(/^\*/,"",n);
            while (sub(/^\.\//,"",n)) {}
            if (n==a || n ~ ("/" a "$")) print $1
        }' "${SUMDIR}/hashes.txt" | tr 'A-F' 'a-f' | sort -u)"
    if [[ ! "$WANT" =~ ^[0-9a-f]{64}$ ]]; then
        echo "hashes.txt 中 ${ASSET} 的摘要缺失或不唯一（实际: [${WANT}]），已放弃更新" >&2
        exit 1
    fi

    # mktemp 而不是固定的 /tmp/hy2_update_*：root 写可预测路径会被符号链接劫持。
    TMP_FILE="$(mktemp "${HY2_BIN}.update.XXXXXX")" || { echo "创建核心更新临时文件失败，已放弃更新" >&2; exit 1; }
    [[ -n "$TMP_FILE" ]] || { echo "核心更新临时文件路径为空，已放弃更新" >&2; exit 1; }
    curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 300 --max-filesize 104857600 "https://github.com/HyNetworks/hysteria/releases/download/${TAG}/${ASSET}" -o "$TMP_FILE" || {
        echo "下载失败，现有核心未改动" >&2; exit 1; }
    GOT="$(sha256sum "$TMP_FILE" | awk '{print $1}')"
    if [[ "$GOT" != "$WANT" ]]; then
        echo "校验失败：SHA256 与官方 hashes.txt 不一致，已放弃更新" >&2
        echo "  期望: $WANT" >&2
        echo "  实际: $GOT" >&2
        exit 1
    fi
    chmod 755 "$TMP_FILE"
    # 摘要之后再跑一次作为附加检查；坏包直接覆盖会让服务起不来、所有客户端断线。
    if ! "$TMP_FILE" version >/dev/null 2>&1; then
        echo "下载的 Hysteria 二进制无法运行，已放弃更新" >&2
        exit 1
    fi
    # 本次快照独占路径，绝不覆盖或消费用户已有的 .bak。
    ROLLBACK_FILE="$(mktemp "${HY2_BIN}.rollback.XXXXXX")" || {
        echo "创建核心备份失败，现有核心未改动" >&2; exit 1; }
    if ! cp -p "$HY2_BIN" "$ROLLBACK_FILE"; then
        rm -f "$ROLLBACK_FILE"
        echo "备份核心失败，已放弃更新，现有核心未改动" >&2
        exit 1
    fi
    if ! mv -f "$TMP_FILE" "$HY2_BIN"; then
        rm -f "$ROLLBACK_FILE"
        echo "替换核心失败，现有核心未改动" >&2
        exit 1
    fi
    # 老装机补上 masquerade.proxy.xForwarded（见安装模板的注释）。放在核心升级里做，
    # 是因为这里本来就要重启 Hy2，不会为改配置额外断一次所有用户；同目录临时文件原子写入。
    if [[ ! -L "$HY2_DIR/config.yaml" && -f "$HY2_DIR/config.yaml" ]] && ! grep -qE '^[[:space:]]+xForwarded:' "$HY2_DIR/config.yaml"; then
        _xfwd_tmp="$(umask 077 && mktemp "${HY2_DIR}/.config.yaml.xfwd.XXXXXX" 2>/dev/null)" || _xfwd_tmp=""
        if [[ -n "$_xfwd_tmp" ]]; then
            if cp -p "$HY2_DIR/config.yaml" "$_xfwd_tmp" 2>/dev/null && sed -i -E 's/^([[:space:]]+)rewriteHost:(.*)$/&\n\1xForwarded: true/' "$_xfwd_tmp" 2>/dev/null && [[ -s "$_xfwd_tmp" ]]; then
                chmod 600 "$_xfwd_tmp" 2>/dev/null || true
                mv -f "$_xfwd_tmp" "$HY2_DIR/config.yaml" || rm -f "$_xfwd_tmp"
            else
                rm -f "$_xfwd_tmp"
            fi
        fi
    fi
    # 故障拒绝判定：仅当 portal.json 为非符号链接常规可读文件、顶层为对象、traffic_suspend 为空或对象
    # 且 suspended 缺省或严格等于布尔 false 时才允许重启核心（拦截 null、字符串 "false"、坏 JSON 等）。
    _core_portal_unsuspended() {
        local _pj="$HY2_DIR/portal.json" _val=""
        [[ ! -L "$_pj" && -f "$_pj" && -r "$_pj" ]] || return 1
        if command -v python3 >/dev/null 2>&1; then
            python3 -I - "$_pj" 2>/dev/null <<'PYCORESUSP' || return 1
import json, os, stat, sys
p = sys.argv[1]
if os.path.islink(p):
    sys.exit(1)
fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 8 * 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, 'rb') as fh:
        fd = -1
        raw = fh.read(8 * 1024 * 1024 + 1)
finally:
    if fd >= 0:
        os.close(fd)
if len(raw) > 8 * 1024 * 1024:
    sys.exit(1)
data = json.loads(raw.decode('utf-8'))
if not isinstance(data, dict):
    sys.exit(1)
ts = data.get('traffic_suspend')
if ts is None:
    sys.exit(0)
if not isinstance(ts, dict):
    sys.exit(1)
if 'suspended' not in ts or ts['suspended'] is False:
    sys.exit(0)
sys.exit(1)
PYCORESUSP
            return 0
        else
            _val="$(jq -r 'if type=="object" then if (.traffic_suspend == null) then "false" elif (.traffic_suspend|type)=="object" then if ((.traffic_suspend | has("suspended") | not) or (.traffic_suspend.suspended == false)) then "false" elif (.traffic_suspend.suspended == true) then "true" else "invalid" end else "invalid" end else "invalid" end' "$_pj" 2>/dev/null)" || return 1
            [[ "$_val" == "false" ]]
        fi
    }
    if ! _core_portal_unsuspended; then
        rm -f "$ROLLBACK_FILE"
        echo "核心已更新；节点处于停用状态或 portal.json 不可读/异常，暂不重启"
        exit 0
    fi
    # Type=simple：restart 返回 0 只说明进程起来了，要等几秒确认没有立刻退出（2026-11-03 修）。
    hy2_restarted_ok() {
        # 先清失败计数（2026-11-06 修）：新版本起不来时会立刻回滚并再重启一次，连同之前的
        # 重启很容易撞上 StartLimitBurst，旧核心也被拒绝启动，回滚等于没回滚。
        systemctl reset-failed hysteria-server 2>/dev/null || true
        systemctl restart hysteria-server 2>/dev/null || return 1
        sleep 3
        systemctl is-active --quiet hysteria-server
    }
    if ! hy2_restarted_ok; then
        if [[ -L "$HY2_BIN" ]] || ! mv -f "$ROLLBACK_FILE" "$HY2_BIN"; then
            echo "新版本启动失败，回滚失败；本次旧核心保留在 ${ROLLBACK_FILE}" >&2
            exit 1
        fi
        if ! _core_portal_unsuspended; then
            echo "新版本启动失败，已恢复本次旧核心；节点已停用或状态不可读，暂不重启" >&2
            exit 1
        fi
        if ! hy2_restarted_ok; then
            echo "已恢复本次旧核心，但旧版本重启仍失败，请检查服务日志" >&2
            exit 1
        fi
        echo "新版本启动失败，已回滚到本次旧版本" >&2
        exit 1
    fi
    rm -f "$ROLLBACK_FILE"
elif [[ "$TARGET" == "portal" ]]; then
    # 从主仓库拉取最新 portal.py 并重启 portal 服务。
    # ⚠️ 不能只用 raw.githubusercontent.com：它有 CDN 缓存，push 后数分钟仍返回旧内容，
    # 而且不把查询串算进缓存键（加 ?cb=<时间戳> 无效）。按 API → jsDelivr → raw 回退。
    # 说明：Web 控制台的面板自更新已不走本脚本（它在 portal.py 内部用同一套回退
    # 取文件并原子替换），这里保留是为了手工调用 do_upgrade.sh portal 的场景。
EOUG
    # 生成时写入同一份文件清单和身份校验函数。旧节点可独立运行，不需要保留安装器。
    [[ -n "${AWG_REPO:-}" && -n "${PORTAL_FILES:-}" && -n "${METER_FILES:-}" ]] || return 1
    printf '    AWG_REPO=%q\n    PORTAL_FILES=%q\n    METER_FILES=%q\n' \
        "$AWG_REPO" "$PORTAL_FILES" "$METER_FILES" || return 1
    declare -f portal_resolve_main portal_remote_blob_shas hy2_git_blob_sha portal_files_ok || return 1
    cat <<'EOUGFETCH' || return 1
    PORTAL_FETCH_BRANCH=""
    _bundle_ref="$(portal_resolve_main)" || _bundle_ref=""
    [[ "$_bundle_ref" =~ ^[0-9a-f]{40}$ ]] || { echo "无法固定门户版本，保留全部旧文件" >&2; exit 1; }
    _bundle_dir="$(mktemp -d)" || { echo "创建门户暂存目录失败，保留全部旧文件" >&2; exit 1; }
    [[ -n "$_bundle_dir" && -d "$_bundle_dir" ]] || { echo "门户暂存目录无效，保留全部旧文件" >&2; exit 1; }
    _bundle_map=""
    trap '_rc=$?; rm -f "${_bundle_map:-}"; [[ $_rc -ne 0 ]] && rm -rf "${_bundle_dir:-}"' EXIT
    _bundle_files="$PORTAL_FILES $METER_FILES"
    _bundle_map="$(mktemp)" || { rm -rf "$_bundle_dir"; echo "创建文件身份临时文件失败，保留全部旧文件" >&2; exit 1; }
    [[ -n "$_bundle_map" ]] || { rm -rf "$_bundle_dir"; echo "文件身份临时文件路径为空，保留全部旧文件" >&2; exit 1; }
    # 只有官方目录请求不可用时才允许使用同一提交的官方归档。
    if ! portal_remote_blob_shas "$_bundle_ref" --terminal $_bundle_files > "$_bundle_map"; then
        rm -rf "$_bundle_dir" "$_bundle_map"
        echo "无法取得 ${_bundle_ref:0:7} 的文件身份，保留全部旧文件" >&2
        exit 1
    fi
    # 全部先下载并检查；旧缓存、缺文件或语法错误不允许半更新。
    for _m in $_bundle_files; do
        case "$_m" in
            portal.py) _marker='def page_html' ;;
            portal_assets.py) _marker='SCRIPT = r' ;;
            usage-meter-core-*|usage-meter-runtime-*) _marker='ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"' ;;
            *) _marker='def ' ;;
        esac
        _want_sha="$(awk -v n="$_m" '$1==n{print $2}' "$_bundle_map")" || _want_sha=""
        if [[ ! "$_want_sha" =~ ^[0-9a-f]{40}$ ]]; then
            rm -rf "$_bundle_dir" "$_bundle_map"
            echo "无法取得 ${_m}@${_bundle_ref:0:7} 的预期身份，保留全部旧文件" >&2
            exit 1
        fi
        _tmp_m="$_bundle_dir/$_m"
        _file_ok=0
        for _url in "https://api.github.com/repos/${AWG_REPO}/contents/${_m}?ref=${_bundle_ref}" \
                    "https://cdn.jsdelivr.net/gh/${AWG_REPO}@${_bundle_ref}/${_m}" \
                    "https://raw.githubusercontent.com/${AWG_REPO}/${_bundle_ref}/${_m}"; do
            if curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --max-filesize 10485760 -H "Accept: application/vnd.github.raw" "$_url" -o "$_tmp_m" 2>/dev/null &&
               grep -Fq "$_marker" "$_tmp_m" &&
               python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1],encoding="utf-8").read())' "$_tmp_m" 2>/dev/null &&
               [[ "$(hy2_git_blob_sha "$_tmp_m")" == "$_want_sha" ]]; then
                _file_ok=1; break
            fi
        done
        if [[ "$_file_ok" != "1" ]]; then
            rm -rf "$_bundle_dir" "$_bundle_map"
            echo "门户整包校验失败: ${_m}（内容与 ${_bundle_ref:0:7} 不符或语法不通），保留全部旧文件" >&2
            exit 1
        fi
    done
    rm -f "$_bundle_map"
    if ! portal_files_ok "$_bundle_dir"; then
        echo "门户整包兼容性校验失败，保留全部旧文件" >&2
        exit 1
    fi
    if [[ "$_file_ok" == "1" ]]; then
        # 配置自愈在持有跨进程锁的事务内执行，与发布/验证/回滚串行。
        if ! cat > "$_bundle_dir/repair-config.sh" <<'PORTALREPAIR'
        set -euo pipefail
        HY2_CONFIG="$HY2_DIR/config.yaml"
        HY2_META_FILE="$HY2_DIR/client_meta.json"
        HY2_CERT_DIR="$HY2_DIR/cert"
        log_info() { printf '%s\n' "$1"; }
        log_warn() { printf '%s\n' "$1" >&2; }
        log_err()  { printf '%s\n' "$1" >&2; }
EOUGFETCH
    declare -f traffic_stats_secret portal_write_meter_config config_tls_cert sync_cert_meta \
        _publish_selfheal_file _write_selfheal_files _enable_cert_selfheal || return 1
    cat <<'EOUGTAIL'
        # 已有计量文件也要与当前配置核对，并处理上次未生效的修复。
        if [[ -f "$HY2_DIR/config.yaml" ]]; then
            if [[ -L "$HY2_DIR" || -L "$HY2_DIR/config.yaml" || -L "$HY2_DIR/usage-meter-config.json" ]]; then
                echo "配置目录或目标文件不允许为符号链接，拒绝计量配置自愈" >&2
                exit 1
            fi
            traffic_suspended() {
                # 停用节点只补配置；恢复节点时由正常启动流程加载。
                if python3 -I - "$HY2_DIR/portal.json" 2>/dev/null <<'PYSUSPEND'
import json, os, stat, sys
p = sys.argv[1]
if os.path.islink(p):
    sys.exit(1)
fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 8 * 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, 'rb') as handle:
        fd = -1
        raw = handle.read(8 * 1024 * 1024 + 1)
finally:
    if fd >= 0:
        os.close(fd)
if len(raw) > 8 * 1024 * 1024:
    sys.exit(1)
data = json.loads(raw.decode('utf-8'))
if not isinstance(data, dict):
    sys.exit(1)
ts = data.get('traffic_suspend')
if ts is None:
    sys.exit(0)
if not isinstance(ts, dict):
    sys.exit(1)
if 'suspended' not in ts or ts['suspended'] is False:
    sys.exit(0)
sys.exit(1)
PYSUSPEND
                then
                    return 1
                fi
                return 0
            }
            portal_write_meter_config "$HY2_DIR" upgrade || exit 1
        fi
        # 文件写入失败中止整包升级。监控单元无法启用时保留已修复的配置并提示手工检查。
        sync_cert_meta upgrade
        if [[ -f "$HY2_META_FILE" ]]; then
            _write_selfheal_files
            _enable_cert_selfheal || log_warn "证书自愈单元未能启用，门户升级继续，请检查 systemd。"
        fi
PORTALREPAIR
        then
            echo "无法写入门户配置自愈脚本，保留全部旧文件" >&2
            exit 1
        fi
        bash -n "$_bundle_dir/repair-config.sh" || exit 1
        export HY2_DIR
        python3 -I - upgrade "$HY2_DIR" "$_bundle_dir" $_bundle_files <<'PYBUNDLE'
EOUGTAIL
    _portal_bundle_program || return 1
    cat <<'EOUGEND'
PYBUNDLE
        _write_rc=$?
        rm -rf "$_bundle_dir"
        [[ "$_write_rc" == "0" ]] || exit 1
    fi
else
    echo "无效的升级目标：只能使用 core 或 portal" >&2
    exit 2
fi
EOUGEND
}


setup_systemd() {
    log_step "配置 systemd 系统守护服务: ${HY2_SERVICE}..."
    local _unit_v
    for _unit_v in "$HY2_DIR" "$HY2_BIN" "$HY2_CONFIG" "$HY2_SERVICE" "$HY2_LOG_DROPIN"; do
        case "$_unit_v" in
            *$'\n'*|*$'\r'*) log_err "systemd 服务路径含非法换行字符，已中止。"; return 1 ;;
        esac
        if [[ "$_unit_v" =~ [[:cntrl:]] || "$_unit_v" =~ [%$] ]]; then
            log_err "systemd 服务路径含非法控制字符或说明符（%/$），已中止。"
            return 1
        fi
    done
    if [[ -L "$HY2_DIR" ]]; then
        log_err "${HY2_DIR} 是符号链接，拒绝写入。"
        return 1
    fi
    mkdir -p "$HY2_DIR"
    if [[ -L "$HY2_DIR/.hy2-installer-owned" ]]; then
        log_err "${HY2_DIR}/.hy2-installer-owned 是符号链接，拒绝写入。"
        return 1
    fi
    if [[ ! -e "$HY2_DIR/.hy2-installer-owned" ]]; then
        (umask 077; : > "$HY2_DIR/.hy2-installer-owned" && chmod 600 "$HY2_DIR/.hy2-installer-owned") || return 1
    fi
    if [[ -L "$HY2_SERVICE" ]]; then
        log_err "${HY2_SERVICE} 是符号链接，拒绝写入。"
        return 1
    fi
    
    # 系统内核网络与 UDP 缓冲优化 (BUGFIX #13: 同时持久化到 /etc/sysctl.d/)
    # 共享路径已有非本安装器文件或符号链接时禁止覆盖；卸载也只会移除 marker 所属文件。
    if [[ -L /etc/sysctl.d/99-hysteria2.conf ]]; then
        log_err "/etc/sysctl.d/99-hysteria2.conf 是符号链接，拒绝写入。"
        return 1
    fi
    if [[ -e /etc/sysctl.d/99-hysteria2.conf ]] \
            && ! grep -qF '(由 hysteria2-installer 自动生成)' /etc/sysctl.d/99-hysteria2.conf; then
        log_err "/etc/sysctl.d/99-hysteria2.conf 已存在且不属于本安装器，拒绝覆盖。"
        return 1
    fi
    local _sysctl_tmp="" _svc_tmp="" _dropin_tmp=""
    trap 'trap - RETURN; rm -f "${_sysctl_tmp:-}" "${_svc_tmp:-}" "${_dropin_tmp:-}"' RETURN
    _sysctl_tmp="$(umask 077; mktemp /etc/sysctl.d/99-hysteria2.conf.XXXXXX)" || return 1
    if ! cat > "$_sysctl_tmp" <<EOF
# Hysteria 2 内核网络与 UDP 缓冲调优 (由 hysteria2-installer 自动生成)
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.core.netdev_max_backlog = 5000
net.ipv4.udp_mem = 102400 873800 16777216
net.ipv4.udp_rmem_min = 8192
net.ipv4.udp_wmem_min = 8192
EOF
    then
        rm -f "$_sysctl_tmp"
        return 1
    fi
    if ! chmod 644 "$_sysctl_tmp" || ! mv -f "$_sysctl_tmp" /etc/sysctl.d/99-hysteria2.conf; then
        rm -f "$_sysctl_tmp"
        return 1
    fi
    sysctl -p /etc/sysctl.d/99-hysteria2.conf >/dev/null 2>&1 || true
    
    _svc_tmp="$(umask 077; mktemp "${HY2_SERVICE}.XXXXXX")" || return 1
    if ! cat > "$_svc_tmp" <<EOF
[Unit]
Description=Hysteria 2 Server Service
Documentation=https://v2.hysteria.network/
After=network.target network-online.target
Wants=network-online.target
After=hysteria-portal.service
Wants=hysteria-portal.service
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=root
WorkingDirectory=${HY2_DIR}
ExecStart=${HY2_BIN} server -c ${HY2_CONFIG}
Restart=on-failure
RestartSec=10
LimitNOFILE=65535
LimitNPROC=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF
    then
        rm -f "$_svc_tmp"
        return 1
    fi
    if ! chmod 644 "$_svc_tmp" || ! mv -f "$_svc_tmp" "$HY2_SERVICE"; then
        rm -f "$_svc_tmp"
        return 1
    fi

    # 日志级别 drop-in：显式指定 HY2_LOG_LEVEL 时覆盖；未指定且已存在时保留用户的修改。
    case "$HY2_LOG_LEVEL" in
        debug|info|warn|error) ;;
        *) log_warn "HY2_LOG_LEVEL=${HY2_LOG_LEVEL} 不受支持，改用 info"; HY2_LOG_LEVEL=info ;;
    esac
    if [[ -n "$HY2_LOG_LEVEL_EXPLICIT" || ! -f "$HY2_LOG_DROPIN" ]]; then
        if [[ -L "${HY2_LOG_DROPIN%/*}" || -L "$HY2_LOG_DROPIN" ]]; then
            log_err "${HY2_LOG_DROPIN} 或其父目录是符号链接，拒绝写入。"
            return 1
        fi
        mkdir -p "${HY2_LOG_DROPIN%/*}"
        _dropin_tmp="$(umask 077; mktemp "${HY2_LOG_DROPIN}.XXXXXX")" || return 1
        {
            cat > "$_dropin_tmp" <<EOF
# 由 hysteria2-installer 生成：Hysteria 服务端日志级别（debug|info|warn|error）
[Service]
Environment=HYSTERIA_LOG_LEVEL=${HY2_LOG_LEVEL}
EOF
        } && chmod 644 "$_dropin_tmp" && mv -f "$_dropin_tmp" "$HY2_LOG_DROPIN" || { rm -f "$_dropin_tmp"; return 1; }
    fi

    systemctl daemon-reload || return 1
    # 重启核心前再次复核流量停用态，防止安装/重配窗口期内触发停用或熔断被绕过拉起。
    if declare -F traffic_suspended >/dev/null 2>&1 && traffic_suspended; then
        _core_start_deferred=1
        if declare -F log_warn >/dev/null 2>&1; then
            log_warn "检测到节点处于流量超额停用状态，已完成服务单元写盘与重载，已跳过重启 hysteria-server。"
        fi
        return 0
    fi
    local old_pid new_pid sockets attempt
    old_pid="$(systemctl show -p MainPID --value hysteria-server)" &&
        [[ "$old_pid" =~ ^(0|[1-9][0-9]*)$ ]] || { log_err "无法确认原核心进程。"; return 1; }
    systemctl enable hysteria-server >/dev/null 2>&1 || return 1
    systemctl reset-failed hysteria-server >/dev/null 2>&1 || true
    if ! systemctl restart hysteria-server; then
        log_err "核心重启失败，请运行 'journalctl -u hysteria-server -e' 查看日志！"
        return 1
    fi
    sleep 2
    # Type=simple 的 active 早于 UDP 就绪。端口和进程必须在同一条监听记录上匹配。
    for attempt in 1 2 3 4 5; do
        if systemctl is-active --quiet hysteria-server &&
                new_pid="$(systemctl show -p MainPID --value hysteria-server)" &&
                [[ "$new_pid" =~ ^[1-9][0-9]*$ && "$new_pid" != "$old_pid" ]] &&
                sockets="$(ss -H -ulnp)" &&
                awk -v p="$LISTEN_PORT" -v pid="$new_pid" '
                    $4 ~ (":" p "$") && index($0, ",pid=" pid ",") {found=1}
                    END {exit !found}' <<< "$sockets" &&
                [[ "$(systemctl show -p MainPID --value hysteria-server)" == "$new_pid" ]]; then
            log_info "Hysteria 2 服务启动成功！"
            return 0
        fi
        (( attempt == 5 )) || sleep 1
    done
    log_err "未确认新核心监听 UDP ${LISTEN_PORT}，请运行 'journalctl -u hysteria-server -e' 查看日志！"
    return 1
}

# 6. 显示私密信息页的访问凭据，节点数据只在认证后提供。
# 门户里已启用的其它协议 / 代理端口，每行「协议 端口 说明」（2026-11-12 加）：安全组提示
# 此前只列 Hy2 自己的端口，在门户里开了 Reality / TUIC 等的用户照着放行仍然连不上。
# 口径与门户一致：Xray 系看 xray.json 里的托管入站，sing-box 系看已启用且配置文件在。
enabled_protocol_ports() {
    local xray="$HY2_DIR/xray.json" portal="$HY2_DIR/portal.json" awg_port
    if [[ ! -L "$xray" && -f "$xray" ]]; then
        jq -r '{"vless-reality-in": "TCP", "vmess-ws-in": "TCP", "vless-enc-in": "TCP", "vless-xhttp-in": "TCP", "vless-xhttp-h3-in": "UDP"} as $proto
            | {"vless-reality-in": "VLESS-Reality", "vmess-ws-in": "VMess", "vless-enc-in": "VLESS-Enc", "vless-xhttp-in": "VLESS-XHTTP (HTTP/2)", "vless-xhttp-h3-in": "VLESS-XHTTP (HTTP/3)"} as $n
            | .inbounds[]? | select(type == "object" and (.tag | type) == "string" and $n[.tag] != null)
            | select((.port | type) == "number" and (.port | floor) == .port and .port >= 1 and .port <= 65535) | "\($proto[.tag]) \(.port) \($n[.tag])"' "$xray" 2>/dev/null || true
    fi
    if [[ ! -L "$portal" && -f "$portal" ]]; then
        if [[ ! -L "$HY2_DIR/anytls.json" && -f "$HY2_DIR/anytls.json" ]]; then
            jq -r '.anytls_config | select(type == "object" and .enabled == true) | .port | numbers | select(floor == . and . >= 1 and . <= 65535) | "TCP \(.) AnyTLS"' \
                "$portal" 2>/dev/null || true
        fi
        if [[ ! -L "$HY2_DIR/tuic.json" && -f "$HY2_DIR/tuic.json" ]]; then
            jq -r '.tuic_config | select(type == "object" and .enabled == true) | .port | numbers | select(floor == . and . >= 1 and . <= 65535) | "UDP \(.) TUIC"' \
                "$portal" 2>/dev/null || true
        fi
        jq -r '(.proxy_services // []) | if type == "array" then .[] else empty end | select(type == "object")
            | (.port | numbers | select(floor == . and . >= 1 and . <= 65535)) as $p | "TCP \($p) 入站代理（\(.type // "proxy")）"' "$portal" 2>/dev/null || true
    fi
    if [[ ! -L "$AWG_CONFIG" && -f "$AWG_CONFIG" ]]; then
        awg_port="$(sed -n 's/^[[:space:]]*ListenPort[[:space:]]*=[[:space:]]*\([0-9]\{1,5\}\)[[:space:]]*$/\1/p' "$AWG_CONFIG" | head -n 1 || true)"
        if [[ "$awg_port" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$awg_port <= 65535 )); then echo "UDP ${awg_port} AmneziaWG"; fi
    fi
}

show_client_configs() {
    if [[ ! -f "$HY2_DIR/portal-access.json" ]]; then
        log_err "尚未生成信息页，请重新配置。"
        return 1
    fi

    local url user pass
    # 凭据文件损坏时给出可操作的提示（2026-11-04 修）：旧实现 jq 在 set -e 下直接退出，
    # 用户只看到一句 jq 解析错误；字段缺失时则把字面量 null 当成网址 / 密码打印出来。
    if ! jq -e 'type == "object"' "$HY2_DIR/portal-access.json" >/dev/null 2>&1; then
        log_err "门户凭据文件 ${HY2_DIR}/portal-access.json 已损坏。"
        log_err "执行 bash install.sh refresh-page 可重建凭据（token / API Key / 用户保留，登录密码会换新）。"
        return 1
    fi
    url=$(jq -r '.url // empty' "$HY2_DIR/portal-access.json")
    user=$(jq -r '.username // empty' "$HY2_DIR/portal-access.json")
    pass=$(jq -r '.password // empty' "$HY2_DIR/portal-access.json")
    if [[ -z "$url" || -z "$user" || -z "$pass" ]]; then
        log_err "门户凭据文件缺少 url / username / password，执行 bash install.sh refresh-page 重建。"
        return 1
    fi

    # 原来这里只吐一串凭据就结束了，新手装完完全不知道下一步该做什么。
    # 实际上「装完」只是完成了一半 —— 真正要用起来还需要：打开信息页 → 导入客户端
    # → 确认云安全组放行。这三步是新手卡住最多的地方，所以直接在收尾时讲清楚。
    echo
    echo -e "${CYAN}================================================================${PLAIN}"
    echo -e "${GREEN}                       接下来怎么用？${PLAIN}"
    echo -e "${CYAN}================================================================${PLAIN}"
    echo
    echo -e "${YELLOW}第 1 步 · 打开你的私密信息页${PLAIN}（浏览器访问，会要求输入下面的账号密码）"
    echo -e "    ${GREEN}${url}${PLAIN}"
    echo -e "    用户名: ${GREEN}${user}${PLAIN}"
    echo -e "    密  码: ${GREEN}${pass}${PLAIN}"
    echo
    echo -e "${YELLOW}第 2 步 · 在信息页里把节点导入客户端${PLAIN}"
    echo -e "    「节点导入」标签页里有二维码和节点直链，手机直接扫码、电脑复制直链即可。"
    echo -e "    支持 v2rayN / Nekobox / Shadowrocket / Clash.Meta / Sing-box 等。"
    echo
    echo -e "${YELLOW}第 3 步 · 确认云服务商安全组已放行端口${PLAIN}"
    echo -e "    ${RED}装好了却连不上，十有八九是这里没放行。${PLAIN}"
    local _hop_range_display="${HOP_PORT_RANGE:-}"
    # info 子命令没有经过端口配置，从落盘元数据读取实际启用的范围。
    if [[ ! -v HOP_PORT_RANGE ]]; then
        _hop_range_display="$(jq -r '.hop_port_range // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    # 主监听端口必须单独列出（2026-11-06 修）：订阅里的 `port:` 直连它、不走跳跃区间，
    # 而它通常在 20000-40000 之外。旧提示只列跳跃区间，照着放行的用户直连全部超时；
    # 没有 iptables（跳跃关闭）时更是一个 UDP 端口都没列。
    local _listen_display="${LISTEN_PORT:-}"
    if [[ -z "$_listen_display" && -f "$HY2_META_FILE" ]]; then
        _listen_display="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    if [[ -n "$_listen_display" ]]; then
        echo -e "    ${GREEN}UDP ${_listen_display}${PLAIN}        Hysteria 2 主监听端口（客户端直连它）"
    fi
    if [[ -n "$_hop_range_display" ]]; then
        echo -e "    ${GREEN}UDP ${_hop_range_display}${PLAIN}   节点连接用的端口跳跃区间（要放行整个区间，不是单个端口）"
    fi
    # ⚠️ 端口为空时不能光打印一个 "TCP"（2026-10-09 修）：菜单 3 / `info` 不会
    # 调 select_subscription_port，此时 HY2_SUB_PORT 就是空的。裸 `${HY2_SUB_PORT}`
    # 会印出「TCP        私密信息页…」—— 新手以为安装漏了东西，其实上面 URL
    # 里就有正确端口。从 URL 里取，取不到才给提示。
    local _sub_port_display="${HY2_SUB_PORT:-}"
    if [[ -z "$_sub_port_display" ]]; then
        _sub_port_display="$(printf '%s' "$url" | sed -n 's#.*:\([0-9]\{1,5\}\)/.*#\1#p')"
    fi
    if [[ -n "$_sub_port_display" ]]; then
        echo -e "    ${GREEN}TCP ${_sub_port_display}${PLAIN}        私密信息页（就是上面那个 URL 的端口）"
    else
        echo -e "    ${YELLOW}私密信息页端口见上方 URL${PLAIN}"
    fi
    # 菜单 3 / `info` 在子 shell 里跑，CERT_TYPE 只在安装流程里赋值（2026-11-04 修）：
    # 旧实现在这里永远读到空值，ACME 节点从不提示要放行 TCP 80，安全组一关续期就失败。
    local _cert_type_display="${CERT_TYPE:-}"
    if [[ -z "$_cert_type_display" && -f "$HY2_META_FILE" ]]; then
        _cert_type_display="$(jq -r '.cert_type // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    if [[ "$_cert_type_display" == "acme" ]]; then
        echo -e "    ${GREEN}TCP 80${PLAIN}        申请 / 续期 Let's Encrypt 证书用"
    fi
    local _proto _port _label
    while read -r _proto _port _label; do
        [[ -n "$_port" ]] || continue
        echo -e "    ${GREEN}${_proto} ${_port}${PLAIN}        ${_label}"
    done < <(enabled_protocol_ports)

    local key
    key=$(jq -r '.api_key // empty' "$HY2_DIR/portal-access.json" 2>/dev/null) || true
    if [[ -n "$key" ]]; then
        echo
        echo -e "${YELLOW}节点通信 API Key${PLAIN}（商城版 / Teyir 控制台接入使用）"
        echo -e "    ${GREEN}${key}${PLAIN}"
    fi

    local pin
    pin=$(jq -r '.pin_sha256 // empty' "$HY2_META_FILE" 2>/dev/null) || true
    if [[ -n "$pin" ]]; then
        echo
        echo -e "${YELLOW}自签证书 SHA-256 指纹${PLAIN}（已自动写进客户端直链，一般不用手动处理）"
        echo -e "    ${GREEN}${pin}${PLAIN}"
        log_warn "自签证书靠指纹校验客户端；若能给域名签一张正式证书，可彻底免去指纹维护。"
    fi

    echo
    echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
    echo -e "  以后想再看本节内容，直接执行：  ${GREEN}bash install.sh info${PLAIN}"
    echo -e "  查看服务状态：                  ${GREEN}bash install.sh status${PLAIN}"
    echo -e "${CYAN}================================================================${PLAIN}"
}

# ==============================================================================
# 门户程序 portal.py 的获取
# ------------------------------------------------------------------------------
# 🔴 这里**不再内嵌** portal.py 的源码。它曾经以 heredoc 形式内嵌在本脚本里，
#    占了整个 install.sh 七成行数；每次改 portal.py 都要手动同步一次，
#    漏一次就是"仓库里的门户"和"装到你机器上的门户"不一致。
#
# 改成运行时获取是安全的：本脚本本来就必须联网才能装起来
# （install_binary 要从 GitHub Releases 下载 Hysteria 二进制），
# 所以拉 portal.py 没有引入任何新的前提。
#
# 拿到之后**必须做语法编译校验**再落地 —— 门户同时承担 Hysteria 的 auth 后端
# （config.yaml 里 auth.http.url 指向它），门户写坏 = 所有客户端都连不上。
# ==============================================================================

# 拉取 portal.py：三级回退，理由同 awg_fetch_ctl（GitHub API 权威但限速、
# jsDelivr 无速率限制、raw 最后兜底且可能滞后）
# 门户由【两个文件】组成，必须成对处理：
#   portal.py          后端逻辑（HTTP 服务与各功能端点）
#   portal_assets.py   前端资源（CSS / 内嵌 JS 常量）
# portal.py 通过 `from portal_assets import ...` 引入后者。
#
# 🔴 为什么反复强调"成对"：门户同时是 Hysteria 的鉴权后端，缺任何一个文件都会让
#    **所有客户端连不上**。所以两个文件一起拉、一起校验；任一步失败就整体中止，
#    绝不出现"只更新了 portal.py、前端资源还是旧版"的中间状态。
#
# 三级回退理由同 awg_fetch_ctl：GitHub API 权威但限速 60/h、jsDelivr 无速率限制、
# raw 最后兜底且可能滞后。
PORTAL_FILES="portal.py portal_assets.py"

# 真实计量模块（2026-10-07 上线，portal.py 通过 spec_from_file_location 加载）。
# ⚠️ 必须和 portal.py 一起部署：缺任何一个，portal 都会在启动时
# 打印「真实计量未初始化」并**永久降级**，但安装照样成功——
# 表现为装完一切正常、界面用量永远「未开始计量」，极难察觉。
# 计量文件的版本号写进文件名（-20261007-v1）是有意的：
# 改内容时换文件名，让 portal 的 spec_from_file_location 换模块而不是复用旧实例。
METER_FILES="usage-meter-core-20261007-v1.py usage-meter-readers-20261007-v1.py usage-meter-runtime-20261007-v1.py usage-meter-xray-config-20261007-v1.py"

# 校验一组门户文件是否完整可用（关键标记 + Python 语法编译）
portal_files_ok() {
    local dir="$1"
    [[ -s "${dir}/portal.py" ]] && grep -q 'def page_html' "${dir}/portal.py" 2>/dev/null || return 1
    [[ -s "${dir}/portal_assets.py" ]] && grep -q 'SCRIPT = r' "${dir}/portal_assets.py" 2>/dev/null || return 1
    # 计量模块：缺任何一个都不算通过（理由见 METER_FILES 处的注释）
    local m f
    for m in $METER_FILES; do
        [[ -s "${dir}/${m}" ]] || return 1
    done
    # 语法正确不代表兼容：CDN 旧缓存可能把新面板与旧计量模块混装。
    for m in usage-meter-core-20261007-v1.py usage-meter-runtime-20261007-v1.py; do
        grep -q '^ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"$' "${dir}/${m}" || return 1
    done
    # ast.parse 而不是 py_compile —— 后者会在源文件旁边生成 __pycache__
    # 🔴 每个文件都必须带 "${dir}/" 前缀：这里传的是【文件名】而不是【路径】。
    #    校验发生在 mktemp -d / 脚本同目录上，两者几乎永远不等于当前工作目录，
    #    裸文件名会解析成 $PWD/xxx 而 FileNotFoundError => 校验恒失败 =>
    #    三个源全被误判为失败 => 安装报"无法获取门户程序"（网络其实完全正常）。
    #    这是 2026-10-08 计量模块并入时引入的真实故障。
    local -a _pylist=()
    for f in $PORTAL_FILES $METER_FILES; do
        _pylist+=("${dir}/${f}")
    done
    # 本地副本可能来自不同版本，每份文件都合法却缺少新版门户要导入的资源。
    # 只读语法树，不导入或执行候选代码。别名取原名，局部定义不算模块导出。
    python3 -I -c '
import ast, os, sys
required, provided = set(), set()
for p in sys.argv[1:]:
    with open(p, encoding="utf-8") as src:
        tree = ast.parse(src.read(), filename=p)
    if os.path.basename(p) == "portal.py":
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "portal_assets":
                required.update(alias.name for alias in node.names)
    elif os.path.basename(p) == "portal_assets.py":
        for node in tree.body:
            if isinstance(node, ast.Assign):
                provided.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
                provided.add(node.target.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                provided.add(node.name)
if not required.issubset(provided):
    sys.exit(1)
' "${_pylist[@]}" 2>/dev/null || return 1
    return 0
}

# 把门户文件拉到指定目录；任一文件失败即整体失败。
# 🔴 失败详情写进 _fetch_files_err（局部变量）而不是共享的 PORTAL_FETCH_ERR ——
#    两个函数复用同一个变量会互相覆盖，外层已累积的逐源原因会被内层清空，
#    最终报错只剩最后一个源，正是本项目反复踩的"错误被覆盖"坑。
portal_fetch_files() {
    local dir="$1" base="$2" mode="$3" f
    # 失败时要把是哪个文件带给调用方（2026-11-04 修）：旧实现只在成功分支写全局变量，
    # 调用方在失败分支读到的永远是空串，报错只剩「下载失败」看不出缺的是谁。
    PORTAL_FETCH_FILES_ERR=""
    # 计量文件与门户文件同源同生命周期，一起拉、一起失败
    for f in $PORTAL_FILES $METER_FILES; do
        if [[ "$mode" == "api" ]]; then
            if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --max-filesize 16777216 -H "Accept: application/vnd.github.raw" \
                 "${base}/${f}?ref=${PORTAL_FETCH_REF}" -o "${dir}/${f}" 2>/dev/null; then
                PORTAL_FETCH_FILES_ERR="下载 ${f} 失败"
                return 1
            fi
        else
            if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --max-filesize 16777216 "${base}/${f}" -o "${dir}/${f}" 2>/dev/null; then
                PORTAL_FETCH_FILES_ERR="下载 ${f} 失败"
                return 1
            fi
        fi
    done
    return 0
}

# 只向官方主站回退。必须拿到完整提交，正文不能从浮动分支拉取。
# 默认解析 main；CI 测试可通过 PORTAL_FETCH_BRANCH 指定受控分支名（严格白名单校验）。
portal_resolve_main() {
    local ref="" repo="$AWG_REPO" branch="${PORTAL_FETCH_BRANCH:-main}"
    if ! ( export LC_ALL=C; [[ "$branch" =~ ^[A-Za-z0-9._/-]{1,128}$ ]] ) \
            || [[ "$branch" == *..* || "$branch" == /* || "$branch" == */ || "$branch" == *//* ]]; then
        return 1
    fi
    ref="$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 15 --max-filesize 2097152 "https://api.github.com/repos/${repo}/commits/${branch}" 2>/dev/null |
        python3 -I -c 'import json, sys
obj = json.load(sys.stdin)
sha = obj.get("sha") if isinstance(obj, dict) else None
if isinstance(sha, str):
    print(sha)' 2>/dev/null)" || ref=""
    if [[ ! "$ref" =~ ^[0-9a-f]{40}$ ]]; then
        ref="$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 15 --max-filesize 2097152 "https://github.com/${repo}/commits/${branch}.atom" 2>/dev/null |
            python3 -I -c 'import re, sys
m = re.search(r"/commit/([0-9a-f]{40})(?![0-9a-fA-F])", sys.stdin.read())
if m:
    print(m.group(1))' 2>/dev/null)" || return 1
    fi
    [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || return 1
    printf '%s\n' "$ref"
}

# 取某个提交下仓库根目录各文件的对象哈希身份，输出 "文件名 哈希" 每行一条。
# 优先走目录列表接口一次取回全部哈希；若匿名接口被限流或不可用，则自动回退至同源官方
# 固定提交源码归档包（不计匿名接口额度），在内存中安全计算同等对象哈希。
# 两个官方源都取不到时返回 1 —— 调用方必须闭环拒放。
portal_remote_blob_shas() {
    local ref="${1:-}" json="" tarball="" out="" max_listing=4194304
    trap 'trap - RETURN; rm -f "${json:-}" "${tarball:-}"' RETURN
    [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || return 1
    shift
    if [[ "${1:-}" == --terminal ]]; then
        max_listing=2097152
        shift
    fi
    json="$(umask 077; mktemp)" || return 1
    if curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 20 --max-filesize "$max_listing" -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/${AWG_REPO}/contents/?ref=${ref}" -o "$json" 2>/dev/null; then
        # 服务器已返回清单时，缺件、重复或错误不能由另一个来源悄悄覆盖。
        python3 -I -c '
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as source:
    items = json.load(source)
if not isinstance(items, list):
    sys.exit(1)
required = set(sys.argv[2:])
rows = {}
seen = set()
for item in items:
    if not isinstance(item, dict):
        continue
    name, sha = item.get("name"), item.get("sha")
    if not isinstance(name, str) or not name or any(c.isspace() for c in name):
        continue
    if required and name not in required:
        continue
    if name in seen:
        sys.exit(1)
    seen.add(name)
    if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha):
        rows[name] = sha
if not rows or not required.issubset(rows):
    sys.exit(1)
for name, sha in rows.items():
    print(name, sha)
' "$json" "$@" 2>/dev/null || return 1
        return 0
    fi
    rm -f "$json"
    json=""

    # 匿名接口触发限流（每出口地址每小时 60 次）时的官方同源回退：
    # 拉取固定提交源码归档包并在内存中计算对象哈希，不落盘解压、不信任第三方镜像。
    tarball="$(umask 077; mktemp)" || return 1
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --max-filesize 16777216 \
            "https://github.com/${AWG_REPO}/archive/${ref}.tar.gz" -o "$tarball" 2>/dev/null; then
        rm -f "$tarball"
        return 1
    fi
    out="$(python3 -I -c '
import hashlib, re, sys, tarfile
max_member = 8 * 1024 * 1024
ref, required = sys.argv[2], set(sys.argv[3:])
rows = {}
seen = set()
top_dirs = set()
try:
    with tarfile.open(sys.argv[1], "r:gz") as tf:
        for m in tf.getmembers():
            rel = m.name[2:] if m.name.startswith("./") else m.name
            parts = rel.split("/")
            if len(parts) != 2:
                continue
            top, name = parts[0], parts[1]
            if not top or top in (".", "..") or not name or name in (".", "..") or any(c.isspace() for c in name):
                continue
            if not top.endswith("-" + ref):
                sys.exit(1)
            if not m.isfile() or m.size < 0 or m.size > max_member:
                if name in required:
                    sys.exit(1)
                continue
            top_dirs.add(top)
            if len(top_dirs) > 1 or name in seen:
                sys.exit(1)
            seen.add(name)
            if required and name not in required:
                continue
            fh = tf.extractfile(m)
            if fh is None:
                continue
            raw = fh.read(max_member + 1)
            if len(raw) > max_member:
                continue
            sha = hashlib.sha1(("blob %d\0" % len(raw)).encode("ascii") + raw).hexdigest()
            if re.fullmatch(r"[0-9a-f]{40}", sha):
                rows[name] = sha
except Exception:
    sys.exit(1)
if not rows or not required.issubset(rows):
    sys.exit(1)
for name, sha in rows.items():
    print(name, sha)
' "$tarball" "$ref" "$@" 2>/dev/null)" || { rm -f "$tarball"; return 1; }
    rm -f "$tarball"
    [[ -n "$out" ]] || return 1
    printf '%s\n' "$out"
    return 0
}

# 核对目录里每个文件的内容与预期 blob 身份一致；$2 为 "name sha" 行。
# 任何缺失/不一致都返回 1（不做"部分一致也算过"）。
portal_verify_blobs() {
    local dir="$1" map="$2" name sha got
    [[ -n "$map" ]] || return 1
    for f in $PORTAL_FILES $METER_FILES; do
        sha="$(printf '%s\n' "$map" | awk -v n="$f" '$1==n{print $2; exit}')"
        [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
        got="$(hy2_git_blob_sha "${dir}/${f}")" || return 1
        [[ "$got" == "$sha" ]] || return 1
    done
    return 0
}

# 每一源的真实失败原因累积在这里，供最终报错逐条展示。
# 🔴 旧实现把「网络拉不到」与「拉到了但本地校验不过」都压成同一个 return 1，
#    最终只报「三个源均失败」+「请确认能访问 GitHub」，于是本地校验 bug
#    被误判成网络故障（2026-10-08 真实发生过，排查方向完全被带偏）。必须分类。
PORTAL_FETCH_ERR=""
PORTAL_FETCH_FILES_ERR=""
PORTAL_FETCH_ALL_VERIFY_FAILED=0

portal_fetch_py() {
    local dir="$1"
    local repo="${AWG_REPO}"
    local name base mode why m
    PORTAL_FETCH_ERR=""
    PORTAL_FETCH_FILES_ERR=""
    PORTAL_FETCH_ALL_VERIFY_FAILED=0
    # 整包固定一次提交，三源都只取该版本。
    local PORTAL_FETCH_REF
    if ! PORTAL_FETCH_REF="$(portal_resolve_main)"; then
        PORTAL_FETCH_ERR="  [GitHub API] 无法取得 main 的 commit（通常是匿名 API 被限流）"$'
'
        PORTAL_FETCH_ERR+="  [commits.atom] 无法解析 main 的最新提交"$'
'
        PORTAL_FETCH_ERR+="  [jsDelivr / raw] 缺少可锁定的 commit，未下载"$'
'
        PORTAL_FETCH_ERR+="（提示：把只读 token 放到 /etc/hysteria/github-token 可解除 API 限流）"
        return 1
    fi
    # 该 commit 下每个文件的 git blob 身份：下载后逐文件比对。
    # 🔴 只校验 marker + 语法挡不住"CDN 返回与所 pin commit 不符的内容"：
    #    只要内容里含 marker 且语法合法，就会被写成 root 运行的面板代码。
    local PORTAL_BLOBS
    if ! PORTAL_BLOBS="$(portal_remote_blob_shas "$PORTAL_FETCH_REF" $PORTAL_FILES $METER_FILES)" || [[ -z "$PORTAL_BLOBS" ]]; then
        # 拿不到预期身份就无从核对，三个源一律不采信（闭环拒放）。
        # 归为「网络与身份获取类」而不是「校验类」：本地校验逻辑并没有跑过。
        PORTAL_FETCH_ERR="  [GitHub API] 无法取得 ${PORTAL_FETCH_REF:0:7} 的完整文件身份（目录清单无效或官方来源不可用）"$'\n'
        PORTAL_FETCH_ERR+="  [jsDelivr] 缺少可核对的预期文件身份，未下载"$'\n'
        PORTAL_FETCH_ERR+="  [raw.githubusercontent] 缺少可核对的预期文件身份，未下载"$'\n'
        PORTAL_FETCH_ERR+="（提示：把只读令牌放到 /etc/hysteria/github-token 可解除接口限流）"
        return 1
    fi
    # spec 格式：名称|base|模式
    while IFS='|' read -r name base mode; do
        [[ -z "$name" ]] && continue
        # 每轮从干净目录开始，避免上一源的残留被当成本源的成功
        rm -f "${dir}"/portal.py "${dir}"/portal_assets.py 2>/dev/null || true
        for m in $METER_FILES; do
            rm -f "${dir}/${m}" 2>/dev/null || true
        done

        if portal_fetch_files "$dir" "$base" "$mode"; then
            if ! portal_files_ok "$dir"; then
                why="文件已取回，但未通过校验（关键标记缺失或 Python 语法不通）"
                PORTAL_FETCH_ALL_VERIFY_FAILED=1
            elif ! portal_verify_blobs "$dir" "$PORTAL_BLOBS"; then
                why="文件已取回，但内容与所 pin commit ${PORTAL_FETCH_REF:0:7} 的文件身份不符"
                PORTAL_FETCH_ALL_VERIFY_FAILED=1
            else
                return 0
            fi
        else
            why="网络拉取失败（${PORTAL_FETCH_FILES_ERR:-下载失败}）"
        fi
        PORTAL_FETCH_ERR="${PORTAL_FETCH_ERR}  [${name}] ${why}"$'\n'
    done <<EOF
GitHub API|https://api.github.com/repos/${repo}/contents|api
jsDelivr|https://cdn.jsdelivr.net/gh/${repo}@${PORTAL_FETCH_REF}|plain
raw.githubusercontent|https://raw.githubusercontent.com/${repo}/${PORTAL_FETCH_REF}|plain
EOF
    return 1
}

# 本地代码共用同一套属主与写权限检查。前两个参数是目录和入口文件；
# 后两个参数分别是同目录的普通文件清单、必须非空的文件清单（均由安装器定义）。
_hy2_local_files_safe() {
    python3 -I -c '
import os, stat, sys
from functools import lru_cache
try:
    import grp, pwd
except ImportError:
    grp = pwd = None

directory, entry, names, nonempty = sys.argv[1:]
euid = os.geteuid() if hasattr(os, "geteuid") else None
egid = os.getegid() if hasattr(os, "getegid") else None


@lru_cache(maxsize=1)
def private_group():
    # 同一批文件仅查询一次当前主组。除显式组成员外，还要排除将该组设为主组的其他账户。
    if grp is None or pwd is None or egid is None:
        return False
    try:
        me = pwd.getpwuid(euid).pw_name
        group = grp.getgrgid(egid)
        return (all(name == me for name in group.gr_mem)
                and all(user.pw_gid != egid or user.pw_uid == euid for user in pwd.getpwall()))
    except (KeyError, OSError):
        return False


def check(path, expected_type, required=False):
    info = os.lstat(path)
    if not expected_type(info.st_mode) or (required and info.st_size <= 0):
        sys.exit(1)
    if euid is None:
        return
    if info.st_uid not in (0, euid) or info.st_mode & 0o002:
        sys.exit(1)
    if info.st_mode & 0o020 and (euid == 0 or info.st_gid != egid or not private_group()):
        sys.exit(1)


check(directory, stat.S_ISDIR)
check(entry, stat.S_ISREG)
for name in names.split():
    check(os.path.join(directory, name), stat.S_ISREG)
for name in nonempty.split():
    check(os.path.join(directory, name), stat.S_ISREG, required=True)
' "$1" "$2" "${3:-}" "${4:-}" 2>/dev/null
}

# 仅信任真实脚本所在的物理目录。禁止 CDPATH 将相对路径引向另一份代码。
_hy2_local_source_dir() {
    local entry="$1" directory
    [[ -n "$entry" && ! -L "$entry" && -f "$entry" ]] || return 1
    directory="$(CDPATH= cd -P -- "$(dirname -- "$entry")" 2>/dev/null && pwd -P)" || return 1
    [[ -n "$directory" && ! -L "$directory" && -d "$directory" ]] || return 1
    _hy2_local_files_safe "$directory" "$entry" "$2" "${3:-}" || return 1
    printf '%s\n' "$directory"
}

# 确保 $HY2_DIR 下门户和四个计量模块整组就位。
# 优先用与 install.sh 同目录的本地文件（本地克隆 / 开发调试场景），否则从仓库拉取。
# 注意本脚本常以 `bash <(curl ...)` 运行，此时 BASH_SOURCE 指向 /dev/fd/NN
# 而非真实文件，所以必须做存在性判断。
portal_ensure_py() {
    local dest_dir="$HY2_DIR"
    local srcdir="" tmpdir="" stage="" m
    local _ensure_trap='trap - RETURN; [[ -n "${stage:-}" ]] && rm -rf "$stage"; [[ -n "${tmpdir:-}" ]] && rm -rf "$tmpdir"'
    trap "$_ensure_trap" RETURN

    # 任一文件缺失或不可用都回退到完整的固定版本下载。
    srcdir="$(_hy2_local_source_dir "${BASH_SOURCE[0]:-}" "$PORTAL_FILES" "$METER_FILES")" || srcdir=""
    if [[ -z "$srcdir" ]]; then
        tmpdir="$(umask 077; mktemp -d)"
        local _fetch_rc=0
        portal_fetch_py "$tmpdir" || _fetch_rc=$?
        # portal_fetch_py 会经 portal_remote_blob_shas 覆盖全局 RETURN 陷阱，返回后须立即重挂。
        trap "$_ensure_trap" RETURN
        if [[ "$_fetch_rc" -eq 0 ]]; then
            srcdir="$tmpdir"
        else
            rm -rf "$tmpdir"
            log_err "无法获取门户程序（portal.py + portal_assets.py + 计量模块，三个源均失败）"
            # 🔴 逐源打印真实原因：网络不通与本地校验逻辑坏掉是两回事，
            #    只报一句「请检查网络」会把排查带偏（2026-10-08 真的发生过）。
            while IFS= read -r _line; do
                [[ -n "$_line" ]] && log_err "  ${_line}"
            done <<< "$PORTAL_FETCH_ERR"
            if [[ "$PORTAL_FETCH_ALL_VERIFY_FAILED" == "1" ]]; then
                log_err "三个源都成功取回了文件却都校验不通过 —— 这不是网络问题，"
                log_err "而是本地校验逻辑有 bug，或仓库 main 分支内容已损坏。"
                log_err "请到仓库提 issue，并附上以上逐源原因。"
            else
                log_err "门户同时是 Hysteria 的鉴权后端，缺了它所有客户端都连不上，因此中止安装。"
                log_err "请确认本机能访问 GitHub 或 jsDelivr；也可手动把门户文件"
                log_err "（portal.py / portal_assets.py / 计量模块）放到脚本同目录后重试。"
            fi
            return 1
        fi
    fi

    # 落地前统一校验（本地快路径没走过拉取时的校验）
    if ! portal_files_ok "$srcdir"; then
        [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
        log_err "门户文件未通过校验（关键标记缺失或 Python 语法不通），已中止 —— 避免把门户写坏。"
        return 1
    fi

    # 先在目标文件系统暂存整包；srcdir == dest_dir 时也不会覆盖输入。
    if ! stage="$(umask 077; mktemp -d "${dest_dir}/.portal-bundle-XXXXXX")"; then
        return 1
    fi
    for m in $PORTAL_FILES $METER_FILES; do
        if ! install -m 0644 "${srcdir}/${m}" "${stage}/${m}"; then
            log_err "暂存门户文件 ${m} 失败，原文件未改动"
            rm -rf "$stage"
            [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
            return 1
        fi
    done
    if ! portal_files_ok "$stage"; then
        log_err "暂存门户整包校验失败，原文件未改动"
        rm -rf "$stage"
        [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
        return 1
    fi
    local bundle_program mode=install
    if [[ "${1:-}" == refresh ]]; then
        mode=refresh
        # 在私有暂存目录生成受控回调，由整包事务在发布锁内执行。
        # 仅传入已验证的路径与域名，排除调用者的凭据和其它环境变量。
        {
            printf 'set -eo pipefail\nHY2_DIR=%q\nHY2_CONFIG=%q\nHY2_META_FILE=%q\nHY2_CERT_DIR=%q\nSERVER_NAME=%q\n' \
                "$HY2_DIR" "$HY2_CONFIG" "$HY2_META_FILE" "$HY2_CERT_DIR" "${SERVER_NAME:-${HY2_DOMAIN:-}}" &&
            declare -f log_err log_info log_warn traffic_suspended traffic_stats_secret portal_write_meter_config \
                config_tls_cert sync_cert_meta _refresh_live_config &&
            printf '_refresh_live_config\n'
        } > "$stage/refresh-config.sh" || return 1
    fi
    if ! bundle_program="$(_portal_bundle_program)" || [[ -z "$bundle_program" ]] ||
       ! python3 -I - "$mode" "$dest_dir" "$stage" $PORTAL_FILES $METER_FILES <<< "$bundle_program"; then
        log_err "写入门户整包失败，请查看上方具体原因及备份位置。"
        rm -rf "$stage"
        [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
        return 1
    fi
    rm -rf "$stage"
    [[ -n "$tmpdir" ]] && rm -rf "$tmpdir"
    [[ "$mode" != refresh ]] || return 0
    # 安装流程先只取包（见 generate_server_config），计量配置等 config.yaml 写完再做。
    if [[ "${PORTAL_BUNDLE_ONLY:-0}" == "1" ]]; then
        log_info "门户程序已就位: ${dest_dir}/portal.py + portal_assets.py + 计量模块"
        return 0
    fi
    portal_write_meter_config "$dest_dir"
}

# 计量配置 usage-meter-config.json：secret 取自本机 config.yaml 的 trafficStats。
# 终端升级和刷新用 declare -f 嵌入同一函数，均核验已有计量文件。
portal_write_meter_config() {
    local dest_dir="${1:-$HY2_DIR}" mode="${2:-install}" _meter_secret=""
    local _listen="" _pending="$dest_dir/.meter-restart-pending" _meter_file="$dest_dir/usage-meter-config.json"
    if [[ -L "$dest_dir" || -L "$_pending" || -L "$_meter_file" ||
          ( -e "$_pending" && ! -f "$_pending" ) || ( -e "$_meter_file" && ! -f "$_meter_file" ) ]]; then
        log_err "计量配置或待生效标记路径异常，已中止。"
        return 1
    fi
    # 安装可以复用先前生成的密钥。独立升级工具不能继承调用者指定的密钥。
    local _meter_repaired=0
    if [[ "$mode" == upgrade || "$mode" == refresh ]]; then
        local METER_SECRET=""
    fi
    # 计量配置：secret 取自本机 config.yaml 的 trafficStats，
    # 绝不写死进仓库 —— 仓库里只放 usage-meter-config.json.example。
    #
    # 🔴 硬约束：这里如果读不到 trafficStats.secret，说明 config.yaml 缺该段
    # （老装机 / 手工改过）。此前的做法是 log_warn 后继续 —— 结果 portal 启动即
    # `[portal] 真实计量未初始化: FileNotFoundError`，usage_meter=None，
    # /traffic-speed 恒 0、users/list 的 measurement_ok 恒 false，
    # 而安装**看起来完全成功**。这是本项目最忌的静默降级。
    # 现在改为：先尝试幂等补写 trafficStats 段；补不上就硬失败返回 1。
    _meter_secret="$(traffic_stats_secret "$HY2_CONFIG")" || return 1
    # 合法密钥也可能缺少本地监听地址，不能将其误判为需要轮换密钥。
    _listen="$(traffic_stats_secret "$HY2_CONFIG" listen)" || return 1
    if [[ -z "$_meter_secret" || -z "$_listen" ]]; then
        log_warn "config.yaml 的 trafficStats 不完整，正在补齐真实计量配置..."
        local _meter_secret_cand="${_meter_secret:-${METER_SECRET:-}}"
        if [[ -z "$_meter_secret_cand" ]]; then
            _meter_secret_cand="$(openssl rand -hex 16)" || return 1
        fi
        if [[ -z "$_meter_secret" ]] && ( export LC_ALL=C; [[ ! "$_meter_secret_cand" =~ ^[A-Za-z0-9._-]{8,128}$ ]] ); then
            log_err "METER_SECRET 包含非法字符或长度不合法，已中止写入 config.yaml。"
            return 1
        fi
        METER_SECRET="$_meter_secret_cand"
        # 不追加到文件末尾：其他段的位置不影响 hysteria 解析，但保持可读性插入到
        # masquerade 之前；若找不到锚点则追加到末尾（hysteria 对顶层键顺序不敏感）。
        # 独立工具通过 declare -f 生成，避免把含 heredoc 的命令直接写在 if 条件里。
        {
            HY2_METER_MODE="$mode" HY2_KEEP_METER_KEY="${_meter_secret:+1}" HY2_METER_LISTEN="$_listen" python3 -I - "$HY2_CONFIG" "$METER_SECRET" <<'PYEOF'
import os, re, stat, sys, tempfile
path, secret = sys.argv[1], sys.argv[2]
parent = os.path.dirname(os.path.abspath(path))
if os.path.islink(parent) or os.path.islink(path):
    sys.exit('配置目录或 config.yaml 不允许为符号链接')
upgrade = os.environ.get('HY2_METER_MODE') in ('refresh', 'upgrade')
keep_secret = os.environ.get('HY2_KEEP_METER_KEY') == '1'
pattern = r'[A-Za-z0-9._~+/=-]{8,128}' if keep_secret else r'[A-Za-z0-9._-]{8,128}'
if not re.fullmatch(pattern, secret):
    sys.exit('计量密钥格式非法')
rflags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
rfd = os.open(path, rflags)
try:
    st = os.fstat(rfd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
        sys.exit('config.yaml 非常规文件或超过 4 MiB 上限')
    with os.fdopen(rfd, 'rb') as rf:
        rfd = -1
        raw = rf.read(4 * 1024 * 1024 + 1)
finally:
    if rfd >= 0:
        os.close(rfd)
if len(raw) > 4 * 1024 * 1024:
    sys.exit('config.yaml 超过 4 MiB 上限')
s = raw.decode('utf-8', errors='strict' if upgrade else 'replace').replace('\r\n', '\n')
block = ("\n# 真实计量：/traffic 只读端点，供 usage-meter 采集。必须回环监听，\n"
         "# 且 secret 与 usage-meter-config.json 的 hysteria.secret 逐字符一致。\n"
         "trafficStats:\n  listen: 127.0.0.1:19996\n  secret: %s\n" % secret)
if not re.search(r'^trafficStats:\s*(?:#.*)?$', s, re.M):
    m = re.search(r'(?m)^masquerade:[ \t]*(?:#.*)?$', s)
    if m:
        s = s[:m.start()] + block.lstrip('\n') + '\n' + s[m.start():]
    else:
        s = s.rstrip('\n') + '\n' + block
else:
    # 只改原段内的密钥。沿用同级字段缩进，顶格注释不结束配置段。
    lines = s.splitlines(True)
    starts = [i for i, line in enumerate(lines) if re.match(r'^trafficStats:\s*(?:#.*)?$', line)]
    if len(starts) != 1:
        sys.exit('无法唯一定位 trafficStats 配置段')
    begin = starts[0] + 1
    end = next((i for i in range(begin, len(lines)) if re.match(r'^[^\s#]', lines[i])), len(lines))
    section = lines[begin:end]
    indent = next((line[:len(line) - len(line.lstrip())] for line in section
                   if line.strip() and not line.lstrip().startswith('#')), '  ')
    listen = [i for i in range(begin, end) if re.match(r'^\s+listen\s*:', lines[i])]
    if len(listen) > 1:
        sys.exit('trafficStats.listen 重复，拒绝自动修改')
    missing = []
    if not listen:
        missing.append(indent + 'listen: 127.0.0.1:19996\n')
    elif not os.environ.get('HY2_METER_LISTEN'):
        lines[listen[0]] = indent + 'listen: 127.0.0.1:19996\n'
    entry = indent + 'secret: %s\n' % secret
    keys = [i for i in range(begin, end) if re.match(r'^\s+secret\s*:', lines[i])]
    if not keys:
        missing.append(entry)
    if missing:
        if not lines[end - 1].endswith('\n'):
            lines[end - 1] += '\n'
        lines[end:end] = missing
    if keys and not keep_secret:
        lines[keys[0]] = entry
        for i in reversed(keys[1:]):
            del lines[i]
    s = ''.join(lines)
fd, tmp_path = tempfile.mkstemp(prefix='.config.yaml.repair.', dir=parent)
try:
    with os.fdopen(fd, 'wb') as wf:
        fd = -1
        wf.write(s.encode('utf-8'))
        wf.flush()
        os.fsync(wf.fileno())
    # 安装保留已有模式，升级自愈沿用私有配置权限。
    os.chmod(tmp_path, 0o600 if upgrade else stat.S_IMODE(st.st_mode))
    if upgrade:
        # 先登记，再发布 YAML。后续回读、JSON 写入或服务重启中断均可重试。
        pending = os.path.join(parent, '.meter-restart-pending')
        if not os.path.exists(pending):
            with open(pending, 'xb') as marker:
                os.fsync(marker.fileno())
    os.replace(tmp_path, path)
except BaseException:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
        } || return 1
        local _verified_secret
        _verified_secret="$(traffic_stats_secret "$HY2_CONFIG")" || return 1
        _listen="$(traffic_stats_secret "$HY2_CONFIG" listen)" || return 1
        if [[ "$_verified_secret" != "$_meter_secret_cand" ]]; then
            log_err "回读 config.yaml 的 trafficStats.secret 与预期不一致，拒绝写入失配的 usage-meter-config.json"
            return 1
        fi
        _meter_secret="$_verified_secret"
        _meter_repaired=1
    fi
    if [[ -z "$_meter_secret" || -z "$_listen" ]]; then
        log_err "无法在 ${HY2_CONFIG} 中建立 trafficStats.secret —— 真实计量无法启用。"
        log_err "拒绝以静默降级的方式继续安装（界面会永远显示「未开始计量」）。"
        return 1
    fi
    local _meter_tmp=""
    trap 'trap - RETURN; rm -f "${_meter_tmp:-}"' RETURN
    _meter_tmp="$(umask 077; mktemp "${dest_dir}/usage-meter-config.json.tmp.XXXXXX")" || return 1
    if ! printf '%s' "$_meter_secret" | python3 -I -c 'import json, os, sys, stat
secret = sys.stdin.read()
payload = {}
old = sys.argv[3]
if sys.argv[4] in ("refresh", "upgrade") and os.path.lexists(old):
    fd = os.open(old, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            sys.exit("计量配置必须为常规文件")
        raw = src.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        sys.exit("计量配置超过 1 MiB 上限")
    try:
        current = json.loads(raw)
        if isinstance(current, dict):
            payload = current
    except ValueError:
        pass
if not isinstance(payload.get("hysteria"), dict):
    payload["hysteria"] = {}
payload["hysteria"].update(url="http://" + sys.argv[2], secret=secret)
payload.setdefault("reality", {"binary": "/usr/local/bin/xray", "address": "127.0.0.1:19997"})
data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
if len(data) > 1024 * 1024:
    sys.exit("生成的计量配置超过 1 MiB 上限")
with open(sys.argv[1], "wb") as fh:
    fh.write(data)
    fh.flush()
    os.fsync(fh.fileno())
' "$_meter_tmp" "$_listen" "$_meter_file" "$mode"; then
        rm -f "$_meter_tmp"
        unset _meter_secret
        return 1
    fi
    if [[ -f "$_meter_file" ]] && cmp -s "$_meter_tmp" "$_meter_file"; then
        chmod 600 "$_meter_file" || return 1
    else
        if ! chmod 600 "$_meter_tmp" || ! mv -f "$_meter_tmp" "${dest_dir}/usage-meter-config.json"; then
            rm -f "$_meter_tmp"
            unset _meter_secret
            return 1
        fi
    fi
    if [[ "$mode" == upgrade || "$mode" == refresh ]]; then
        if [[ ! -f "$HY2_DIR/portal.json" ]] || traffic_suspended; then
            log_warn "计量配置已写入；节点停用或状态不可读，暂不重启和验证核心。"
            return 0
        fi
        # 不跟随重定向，不读取 curlrc，不经代理，密钥仅经标准输入传递给 curl。
        _meter_ready() {
            printf 'header = "Authorization: %s"\n' "$_meter_secret" |
                curl -qfsS --noproxy '*' --max-time 2 --max-filesize 4194304 --config - \
                     --write-out '\n%{http_code}' "http://${_listen}/traffic" 2>/dev/null |
                python3 -I -c 'import json, sys
raw, _, status = sys.stdin.buffer.read(4194304 + 5).rpartition(b"\n")
if status != b"200" or len(raw) > 4194304:
    sys.exit(1)
try:
    rows = json.loads(raw)
except (ValueError, RecursionError):
    sys.exit(1)
if not isinstance(rows, dict):
    sys.exit(1)
for uid, row in rows.items():
    if not uid or not isinstance(row, dict) or not any(k in row for k in ("tx", "rx")):
        sys.exit(1)
    if any(type(row[k]) is not int or row[k] < 0 for k in ("tx", "rx") if k in row):
        sys.exit(1)'
        }
        local _active=0 _attempt
        if systemctl is-active --quiet hysteria-server; then
            _active=1
        elif [[ ! -s "$_pending" ]] || ! systemctl is-failed --quiet hysteria-server; then
            log_warn "核心未运行，未主动拉起，计量尚未验证。"
            [[ ! -s "$_pending" ]] || return 1
            return 0
        fi
        # 若恢复节点或其他操作已使配置生效，验证后消除待办，避免再次中断业务。
        if (( _active && ! _meter_repaired )) && _meter_ready; then
            rm -f "$_pending" || return 1
        elif [[ -f "$_pending" ]]; then
            if [[ ! -f "$HY2_DIR/portal.json" ]] || traffic_suspended; then
                log_warn "节点已停用或状态不可读，计量修复留待下次验证。"
                return 0
            fi
            printf 'retry\n' > "$_pending" || return 1
            systemctl reset-failed hysteria-server 2>/dev/null || true
            if ! systemctl restart hysteria-server; then
                log_err "计量修复后核心重启失败，已保留待生效标记。"
                return 1
            fi
            for _attempt in 1 2 3 4 5; do
                if systemctl is-active --quiet hysteria-server && _meter_ready; then
                    rm -f "$_pending" || return 1
                    break
                fi
                sleep 1
            done
            if [[ -e "$_pending" ]]; then
                log_err "核心重启后真实计量未就绪，已保留待生效标记。"
                return 1
            fi
        else
            log_err "核心运行中，但本机计量 /traffic 校验失败，请检查监听地址与密钥。"
            return 1
        fi
        log_info "本机真实计量已通过验证。"
    else
        log_info "门户程序已就位: ${dest_dir}/portal.py + portal_assets.py + 计量模块"
    fi
}

# config.yaml 里 trafficStats.secret 的原值（2026-11-04 修）。
# 旧实现 `awk ... gsub(/[^0-9a-f]/,"")` 把非小写十六进制字符全部删掉：手工改成
# `AbCd-Efgh_123456` 的 secret 被截成 `bdf123456`，写进 usage-meter-config.json 后
# 与 Hysteria 实际用的 secret 对不上，计量每次都 401（SE 上实测）。现在按 YAML 读出
# 原值；只接受常见安全字符，含引号 / 反斜杠等会破坏后面 JSON 的值时返回空，
# 让调用方走「补写新 secret」或硬失败。
traffic_stats_secret() {
    python3 -I - "$1" "${2:-secret}" <<'PYSECRET'
import os, re, stat, sys
p = sys.argv[1]
if os.path.islink(p):
    sys.exit(1)
fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, 'rb') as fh:
        fd = -1
        raw = fh.read(4 * 1024 * 1024 + 1)
finally:
    if fd >= 0:
        os.close(fd)
if len(raw) > 4 * 1024 * 1024:
    sys.exit(1)
in_block = seen = False
value, found = '', False
for line in raw.decode('utf-8').splitlines():
    if re.match(r'^trafficStats\s*:', line) and (seen or not re.fullmatch(r'trafficStats:\s*(#.*)?', line)):
        sys.exit('trafficStats 配置重复或格式不支持，拒绝自动修改')
    if re.match(r'^trafficStats:\s*(#.*)?$', line):
        in_block = seen = True
        continue
    if not in_block or not line.strip() or line.lstrip().startswith('#'):
        continue
    if not line[:1].isspace():
        in_block = False
        continue
    if sys.argv[2] == 'listen' and re.match(r'^\s+listen\s*:', line):
        if found:
            sys.exit('trafficStats.listen 重复，拒绝自动修改')
        found = True
        if re.fullmatch(r"""\s+listen\s*:\s*(?:' *'|" *")?\s*(?:#.*)?""", line):
            continue
        m = re.fullmatch(r"""\s+listen\s*:\s*(["']?)((?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4}))\1(?:\s+#.*)?\s*""", line)
        if not m or int(m.group(3)) > 65535:
            sys.exit('trafficStats.listen 必须为有效的 127.0.0.1 或 [::1] 回环地址和端口')
        value = m.group(2)
    elif sys.argv[2] == 'secret' and re.match(r'^\s+secret\s*:', line):
        # 只接受无引号或成对引号包裹的值，行尾注释须以空白分隔。
        m = re.fullmatch(r"""\s+secret\s*:\s*(["']?)([A-Za-z0-9._~+/=-]{8,128})\1(?:\s+#.*)?\s*""", line)
        value = m.group(2) if m and not found else ''
        found = True
if value:
    print(value)
PYSECRET
}

# 证书信任模型自愈（2026-10-08）。
# 🔴 真实 bug：client_meta.json 的 cert_type/server_name/is_insecure/pin_sha256
#    是安装那一刻写死的。证书文件在安装后被带外替换（Caddy 抢证、手工 cp、
#    menu-4 只换证书没重跑 generate_server_config）时，四个字段会同时漂移：
#      config.yaml 用 CN=se.zy3a.com 的正式证书，meta 却还写着
#      cert_type=self_signed / server_name=www.bing.com / is_insecure=true，
#    于是面板把 sni=www.bing.com 发给客户端 → CRYPTO_ERROR 0x150。
#    portal.py 的 sync_cert_trust() 已能以证书为唯一事实来源自愈；这里做同样
#    的事，保证「不通过 portal 初始化」的路径（refresh / 在线升级）也修得到。
# config.yaml 里 tls.cert 的值，与门户 _config_tls_cert_path 同一规则（2026-11-12 抽出）：
# cert / key 顺序任意，去掉引号与行尾注释，段内顶格注释不算段落结束。旧实现四处各抄
# 一份 awk，`cert: /a.crt  # 注释` 读成带注释的路径，meta 自愈找不到证书、path 单元盯错目录。
# 用法：config_tls_cert <config.yaml>
config_tls_cert() {
    [[ -f "$1" && ! -L "$1" ]] || return 0
    awk '/^tls:/{f=1;next} f&&/^[ \t]+cert:/{sub(/^[ \t]*cert:[ \t]*/,"");sub(/[ \t]+#.*$/,"");gsub(/["\x27]/,"");print;exit} f&&/^[^ \t#]/{f=0}' "$1" 2>/dev/null || true
}

sync_cert_meta() {
    local context="${1:-refresh}"
    if [[ -L "$HY2_DIR" || -L "$HY2_META_FILE" || -L "$HY2_CONFIG" ]]; then
        log_err "配置目录、client_meta.json 或 config.yaml 不允许为符号链接，拒绝证书信任模型自愈。"
        return 1
    fi
    [[ -f "$HY2_META_FILE" ]] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    [[ -f "$HY2_CONFIG" ]] || return 0

    # 权威证书路径：config.yaml 的 tls.cert；仅在未显式配置 tls.cert 且非内置 acme 模式时才退回 server.crt。
    # ⚠️ config.yaml 里写的是 hysteria 的工作目录相对路径（`cert/xxx.pem`），
    #    而 install.sh 可能从任意 CWD 被调起 —— 必须无条件按 $HY2_DIR 解析并拦截 .. 穿越，
    #    防止当前工作目录中的同名伪造文件劫持信任模型。
    local raw_cert_file="" cert_file=""
    raw_cert_file="$(config_tls_cert "$HY2_CONFIG")"
    cert_file="$raw_cert_file"
    if [[ -n "$cert_file" && ( "$cert_file" == -* || "$cert_file" =~ [[:cntrl:]] ) ]]; then
        log_err "tls.cert 路径非法（以 - 开头或含控制字符），已拒绝解析。"
        [[ "$context" == upgrade ]] && return 0
        return 1
    fi
    if [[ -n "$cert_file" && "$cert_file" != /* ]] && ! ( export LC_ALL=C; [[ "$cert_file" =~ ^[A-Za-z]:[/\\] ]] ); then
        case "/${cert_file}/" in
            */../*|*\\*)
                log_err "tls.cert 相对路径包含非法上级穿越段或反斜杠，已拒绝解析: ${cert_file}"
                [[ "$context" == upgrade ]] && return 0
                return 1
                ;;
        esac
        cert_file="${HY2_DIR}/${cert_file}"
    fi
    if [[ -n "$raw_cert_file" ]]; then
        if [[ ! -f "$cert_file" ]]; then
            log_warn "配置已显式声明 tls.cert (${raw_cert_file})，但目标证书文件暂缺，跳过自愈（绝不回退旧自签证书）。"
            return 0
        fi
    elif [[ -z "$cert_file" || ! -f "$cert_file" ]]; then
        # 内置 ACME（没有 tls.cert）不能退回 server.crt（2026-11-06 修）：自签改 ACME 后那张
        # 旧自签证书还在，拿它「自愈」会把 meta 改回 self_signed / www.bing.com / insecure。
        # ACME 证书在 hysteria 的缓存里，交给 portal.py 的 sync_cert_trust 处理。
        grep -q '^acme:' "$HY2_CONFIG" && return 0
        cert_file="${HY2_CERT_DIR}/server.crt"
    fi
    if [[ "$cert_file" == -* || "$cert_file" =~ [[:cntrl:]] ]]; then
        log_err "证书路径非法（以 - 开头或含控制字符），已拒绝解析。"
        return 1
    fi
    [[ -f "$cert_file" ]] || return 0
    if ! openssl x509 -in "$cert_file" -noout >/dev/null 2>&1; then
        log_warn "证书文件损坏或非有效 X.509（${cert_file}），跳过自愈以保护现有元数据。"
        return 0
    fi

    local cn subject issuer self_signed="false" acme_block="false"
    cn="$(openssl x509 -in "$cert_file" -noout -subject -nameopt multiline 2>/dev/null | sed -n 's/^[[:space:]]*commonName[[:space:]]*=[[:space:]]*//p' | head -1 | sed 's/[[:space:]]*$//' || true)"
    subject="$(openssl x509 -in "$cert_file" -noout -subject 2>/dev/null | sed 's/^subject=//' | sed 's/ *$//' || true)"
    issuer="$(openssl x509 -in "$cert_file" -noout -issuer 2>/dev/null | sed 's/^issuer=//' | sed 's/ *$//' || true)"
    [[ -n "$subject" && "$subject" == "$issuer" ]] && self_signed="true"
    grep -q '^acme:' "$HY2_CONFIG" 2>/dev/null && acme_block="true"

    # server_name：SAN 优先（现代客户端只认 SAN），CN 兜底；过滤 wildcard。
    # 逐行读取并保持双引号，彻底消除未加引号循环对通配符 SAN 触发工作目录文件名展开的污染风险。
    local new_sn="" _san _has_san=0
    # 终端升级沿用仍有效的旧 SNI，不受调用者环境变量影响。菜单刷新保留显式域名偏好。
    local _wanted="${SERVER_NAME:-${HY2_DOMAIN:-}}"
    if [[ "$context" == upgrade ]]; then
        _wanted="$(jq -r '.server_name // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    while IFS= read -r _san; do
        _san="${_san#"${_san%%[![:space:]]*}"}"
        _san="${_san%"${_san##*[![:space:]]}"}"
        [[ -z "$_san" ]] && continue
        _has_san=1
        [[ "$_san" == \** ]] && continue
        if [[ -n "$_wanted" && "$_san" == "$_wanted" ]]; then new_sn="$_san"; break; fi
        [[ -z "$new_sn" ]] && new_sn="$_san"
    done < <(openssl x509 -in "$cert_file" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/^[[:space:]]*DNS://p' | tr -d '\r')
    if [[ -z "$cn" && "$_has_san" == "0" && -z "$subject" ]]; then
        log_warn "证书解析结果为空（CN/SAN/Subject 均缺失），拒绝改写 client_meta.json。"
        return 0
    fi
    if [[ -z "$new_sn" && -n "$cn" && "$cn" != \** ]]; then
        new_sn="$cn"
    fi
    # 升级时只有通配名称或无法确认具体域名时保留原模型。
    [[ "$context" != upgrade || -n "$new_sn" ]] || return 0
    [[ -n "$new_sn" ]] || new_sn="$(jq -r '.server_name // .public_ip // "localhost"' "$HY2_META_FILE" 2>/dev/null || echo localhost)"

    local new_type new_insecure new_pin=""
    if [[ "$self_signed" == "true" ]]; then
        new_type="self_signed"; new_insecure="true"
        new_pin="$(openssl x509 -in "$cert_file" -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null | awk '{print $NF}' | tr 'A-F' 'a-f' || true)"
        if ! ( export LC_ALL=C; [[ "$new_pin" =~ ^[0-9a-f]{64}$ ]] ) || [[ "$new_pin" == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ]]; then
            new_pin=""
        fi
    else
        [[ "$acme_block" == "true" ]] && new_type="acme" || new_type="custom"
        new_insecure="false"
    fi

    local cur_type cur_insec cur_sn cur_pin
    cur_type="$(jq -r '.cert_type // empty'   "$HY2_META_FILE" 2>/dev/null || true)"
    # ⚠️ 不能用 `.is_insecure // empty`：jq 的 `//` 把 **false 当成 null**，
    #    于是布尔 false 会被替换成 empty，导致「明明已一致」却每轮都判成漂移、
    #    反复写盘。用 tostring 显式取字符串值（缺失时才回退空串）。
    cur_insec="$(jq -r 'if has("is_insecure") then (.is_insecure|tostring) else "" end' "$HY2_META_FILE" 2>/dev/null || true)"
    cur_sn="$(jq -r '.server_name // empty'   "$HY2_META_FILE" 2>/dev/null || true)"
    cur_pin="$(jq -r '.pin_sha256 // empty'   "$HY2_META_FILE" 2>/dev/null || true)"

    if [[ "$cur_type" == "$new_type" && "$cur_insec" == "$new_insecure" \
          && "$cur_sn" == "$new_sn" && "$cur_pin" == "$new_pin" ]]; then
        return 0
    fi

    log_warn "检测到证书信任模型漂移，正在自愈（证书=${cert_file}）:"
    log_warn "  cert_type: ${cur_type:-<空>} -> ${new_type}"
    log_warn "  is_insecure: ${cur_insec:-<空>} -> ${new_insecure}"
    log_warn "  server_name: ${cur_sn:-<空>} -> ${new_sn}"
    if [[ "$new_pin" != "$cur_pin" ]]; then
        log_warn "  pin_sha256: ${cur_pin:-<空>} -> ${new_pin:-<清空>}"
    fi
    local tmp_meta=""
    trap 'rm -f "${tmp_meta:-}"; trap - RETURN' RETURN
    tmp_meta="$(umask 077 && mktemp "${HY2_META_FILE}.XXXXXX")" || {
        log_err "无法创建临时元数据文件，client_meta.json 保持不变。"
        return 1
    }
    if jq --arg t "$new_type" --argjson i "$new_insecure" --arg s "$new_sn" --arg p "$new_pin" \
          'if type=="object" then .cert_type=$t | .is_insecure=$i | .server_name=$s | .pin_sha256=$p else error("meta not object") end' \
          "$HY2_META_FILE" > "$tmp_meta" 2>/dev/null && [[ -s "$tmp_meta" ]] \
          && chmod 600 "$tmp_meta" && mv -f "$tmp_meta" "$HY2_META_FILE"; then
        tmp_meta=""
        log_info "证书信任模型已自愈。"
    else
        rm -f "$tmp_meta"
        tmp_meta=""
        log_err "证书信任模型自愈写盘失败，client_meta.json 保持不变。"
        [[ "$context" == upgrade ]] && return 0
        return 1
    fi
    return 0
}

# 仅在整包刷新事务中调用，回调失败时由持锁的发布程序恢复原版程序。
_refresh_live_config() {
    portal_write_meter_config "$HY2_DIR" refresh || return 1
    if ! sync_cert_meta; then
        log_err "证书元数据同步失败，未刷新门户。"
        return 1
    fi
    if ! python3 -E -s "$HY2_DIR/portal.py" refresh "$HY2_META_FILE"; then
        log_err "portal.py refresh 失败，未报告刷新成功。"
        return 1
    fi
}

refresh_portal() {
    # 只要求 portal.json：portal-access.json 丢失时 refresh 会重建一份凭据
    # （保留 token / API Key / 用户），不该让「刷新页面」直接失败（2026-10-30 修）。
    if [[ -L "$HY2_DIR" || -L "$HY2_DIR/portal.json" || -L "$HY2_DIR/portal.py" ]]; then
        log_err "门户目录或核心文件不允许为符号链接，已拒绝刷新。"
        return 1
    fi
    local _rp_meta="$HY2_DIR/client_meta.json" _rp_cfg="$HY2_DIR/config.yaml"
    [[ -n "${HY2_META_FILE+x}" && -n "$HY2_META_FILE" ]] && _rp_meta="$HY2_META_FILE"
    [[ -n "${HY2_CONFIG+x}" && -n "$HY2_CONFIG" ]] && _rp_cfg="$HY2_CONFIG"
    if [[ -L "$HY2_DIR/portal-access.json" || -L "$_rp_meta" || -L "$_rp_cfg" ]]; then
        log_err "门户凭据、元数据或主配置文件不允许为符号链接，已拒绝刷新。"
        return 1
    fi
    [[ -f "$HY2_DIR/portal.json" ]] || { log_err "未找到已有网页配置，请先安装。"; return 1; }
    # 重配已持核心操作锁，独立刷新则在子 shell 内取得同一锁。返回时由内核释放。
    if ! (
        if [[ -z "${_INSTALLER_CORE_LOCK_FD:-}" ]]; then
            acquire_installer_core_lock || exit 1
        fi
        portal_ensure_py refresh || exit 1
    ); then
        log_err "门户刷新或完整性验证失败，请检查上方错误及备份位置。"
        return 1
    fi
    setup_cert_selfheal >/dev/null 2>&1 || log_warn "证书自愈单元未能补齐，门户刷新继续；请稍后检查 systemd。"
    log_info "网页已更新，节点参数和登录凭据保持不变。"
}

setup_portal() {
    if [[ -L "$HY2_DIR" || "$HY2_DIR" =~ [[:cntrl:]%\$] ]]; then
        log_err "HY2_DIR 路径不安全（符号链接或含非法控制/占位字符），拒绝初始化门户。"
        return 1
    fi
    local _pf _sp_meta="$HY2_DIR/client_meta.json" _sp_cfg="$HY2_DIR/config.yaml"
    [[ -n "${HY2_META_FILE+x}" && -n "$HY2_META_FILE" ]] && _sp_meta="$HY2_META_FILE"
    [[ -n "${HY2_CONFIG+x}" && -n "$HY2_CONFIG" ]] && _sp_cfg="$HY2_CONFIG"
    # 前置校验全部 5 个关键路径非符号链接，杜绝在调用 portal.py 前或 adopt 分支遇链接静默跌入 prepare 清空全量用户。
    for _pf in "$HY2_DIR/portal.py" "$HY2_DIR/portal.json" "$HY2_DIR/portal-access.json" "$_sp_meta" "$_sp_cfg"; do
        if [[ -L "$_pf" ]]; then
            log_err "关键门户配置文件不允许为符号链接: ${_pf}"
            return 1
        fi
    done
    # generate_server_config 已在写 config.yaml 之前取好整包；这里只补计量配置
    # （它要读刚写好的 trafficStats.secret），不再取第二次 —— 两次取包可能落到不同提交。
    if [[ "${PORTAL_BUNDLE_PLACED:-0}" == "1" ]]; then
        portal_write_meter_config "$HY2_DIR" || return 1
    else
        portal_ensure_py || return 1
    fi
    if [[ -L /etc/systemd/system/hysteria-portal.service ]]; then
        log_err "/etc/systemd/system/hysteria-portal.service 不允许为符号链接，拒绝写入。"
        return 1
    fi
    local _portal_svc_tmp="" _saved_portal="" _portal_state="" _was_running=0 _prepared=0 _starting=0
    _finish_portal_setup() {
        rm -f -- "${_portal_svc_tmp:-}"
        [[ -n "$_saved_portal" ]] || return 0
        if (( _prepared )); then
            # 失败的新进程也可能在退出时存盘，先让它彻底退出再恢复旧数据。
            if (( _starting )) && ! systemctl stop hysteria-portal; then
                log_err "无法停止新门户，退出时的原数据保留在 $_saved_portal"
                return 1
            fi
            local name
            for name in portal.json portal-access.json; do
                if [[ -f "$_saved_portal/$name" ]]; then
                    mv -fT -- "$_saved_portal/$name" "$HY2_DIR/$name" || {
                        log_err "门户恢复未完成，请检查 $_saved_portal"
                        return 1
                    }
                else
                    rm -f -- "$HY2_DIR/$name" || return 1
                fi
            done
        fi
        if (( _was_running )); then
            systemctl reset-failed hysteria-portal >/dev/null 2>&1 || true
            systemctl start hysteria-portal && systemctl is-active --quiet hysteria-portal ||
                log_err "原门户未能恢复运行，请检查 hysteria-portal。"
        fi
        rm -f -- "$_saved_portal/portal.json" "$_saved_portal/portal-access.json"
        rmdir -- "$_saved_portal"
    }
    trap 'trap - RETURN; _finish_portal_setup' RETURN
    # 只要求 portal.json：凭据文件缺失时 adopt 会重建一份（保留用户与
    # API Key），不能因为一个文件丢了就把整个用户表推倒重建（2026-10-30 修）。
    if [[ "${PRESERVE_PORTAL:-0}" == "1" && ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]; then
        # 沿用现有门户：token、门户账号密码、API Key、全部用户与代理服务都保留，
        # Teyir 控制台保存的凭据继续有效（见 portal.py adopt）。
        # 检查返回码：prepare/adopt 失败时若被 set -e 打断，脚本会停在
        # 「portal.py 已就位、systemd 单元还没写」的半成品状态，而门户
        # 就是 Hy2 的鉴权后端（2026-10-29 修）。
        if ! python3 -E -s "$HY2_DIR/portal.py" adopt "$HY2_META_FILE" "$PORTAL_LOCAL_PORT" "$NODE_API_KEY"; then
            log_err "沿用现有门户失败（portal.py adopt 返回非零），安装中止。"
            log_err "请检查 ${HY2_DIR}/portal.json 是否完整；必要时从备份恢复后重试。"
            return 1
        fi
        log_info "已沿用现有门户的登录凭据、API Key 与全部用户。"
    else
        if [[ -f "$HY2_DIR/portal.json" ]]; then
            [[ "${PRESERVE_PORTAL:-}" == 0 ]] || { log_err "未明确选择重建，拒绝覆盖已有门户。"; return 1; }
            _saved_portal="$(umask 077; mktemp -d "$HY2_DIR/.portal-rebuild.XXXXXX")" || return 1
            _portal_state="$(systemctl show -p ActiveState --value hysteria-portal)" || return 1
            case "$_portal_state" in
                active|activating|reloading|deactivating)
                    systemctl stop hysteria-portal || { log_err "旧门户停止失败，重建已中止。"; return 1; }
                    [[ "$_portal_state" == deactivating ]] || _was_running=1
                    [[ "$(systemctl show -p ActiveState --value hysteria-portal)" == inactive ]] ||
                        { log_err "未确认旧门户已经退出，重建已中止。"; return 1; }
                    ;;
                inactive|failed) ;;
                *) log_err "原门户状态不明，重建已中止。"; return 1 ;;
            esac
            # stop 会触发最后一次保存。保留这份更新后的用户和凭据以补偿 prepare 部分写入。
            [[ -f "$HY2_DIR/portal.json" ]] || return 1
            for _pf in "$HY2_DIR/portal.json" "$HY2_DIR/portal-access.json"; do
                [[ ! -L "$_pf" ]] || return 1
                [[ -f "$_pf" ]] || continue
                cp -p -- "$_pf" "$_saved_portal/" || return 1
            done
            if declare -F traffic_suspended >/dev/null && traffic_suspended; then
                log_err "节点已停用或状态不可读，已取消门户重建。"
                return 1
            fi
            _prepared=1
        elif [[ "${PRESERVE_PORTAL:-}" == 1 ]]; then
            log_err "待沿用的门户数据已丢失，拒绝自动重建。"
            return 1
        fi
        if ! python3 -E -s "$HY2_DIR/portal.py" prepare "$HY2_META_FILE" "$PORTAL_LOCAL_PORT" "$NODE_API_KEY"; then
            log_err "初始化门户失败（portal.py prepare 返回非零），安装中止。"
            return 1
        fi
    fi
    for _pf in "$HY2_DIR/portal.py" "$HY2_DIR/portal.json" "$HY2_DIR/portal-access.json" "$HY2_META_FILE" "$HY2_CONFIG"; do
        if [[ ! -L "$_pf" ]]; then
            :
        else
            log_err "关键门户配置文件不允许为符号链接: ${_pf}"
            return 1
        fi
    done
    _portal_svc_tmp="$(umask 077; mktemp /etc/systemd/system/hysteria-portal.service.XXXXXX)" || return 1
    {
        cat > "$_portal_svc_tmp" <<EOF
[Unit]
Description=Private HY2 information page (loopback only)
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${HY2_DIR}
ExecStart=/usr/bin/python3 -E -s ${HY2_DIR}/portal.py serve ${HY2_DIR}/portal.json
Restart=always
RestartSec=3
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
    } && chmod 644 -- "$_portal_svc_tmp" && mv -f -- "$_portal_svc_tmp" /etc/systemd/system/hysteria-portal.service || {
        rm -f -- "$_portal_svc_tmp"
        return 1
    }
    # 目录 700：门户与所有配置只允许 root 访问。portal.py 本身是 644，
    # 但目录不可遍历时本机其他用户既列不出也读不到（2026-10-30 修）。
    chmod 700 "$HY2_DIR" || return 1
    chmod 644 "$HY2_DIR/portal.py" || return 1
    chmod 600 "$HY2_DIR/portal.json" "$HY2_DIR/portal-access.json" "$HY2_META_FILE" "$HY2_CONFIG" || return 1
    systemctl daemon-reload || return 1
    systemctl enable hysteria-portal >/dev/null || return 1
    systemctl reset-failed hysteria-portal >/dev/null 2>&1 || true
    _starting=1
    systemctl restart hysteria-portal || { log_err "信息页服务重启失败"; return 1; }
    sleep 1
    systemctl is-active --quiet hysteria-portal || { log_err "信息页服务启动失败"; return 1; }
    _prepared=0 _was_running=0
    # 门户已经起来了，自愈单元只是兜底：启用失败给提示，不让整个安装判失败。
    setup_cert_selfheal || log_warn "证书一致性自愈单元未能启用（不影响节点使用）；证书被带外替换后请在菜单里执行「刷新信息页」。"
}

# 证书一致性定时/事件自愈（2026-10-08）。
# 🔴 为什么需要（真实 bug 的下游）：client_meta.json 的信任模型只在安装 / 手动
#    refresh 时对齐。若证书由**外部**程序续期（Caddy 抢证、acme.sh --cron 等），
#    换证当下没有任何本项目的代码被触发 —— 用户不点「刷新」就永远带着旧 sni，
#    表现为换了正式证书后仍 CRYPTO_ERROR 0x150。
# 双保险：
#   1) hy2-cert-selfheal.timer  —— 每 30 分钟兜底扫一次（覆盖任何换证方式）；
#   2) hy2-cert-selfheal.path   —— 监听证书目录，覆盖 Caddy 续期的 rename 替换。
# 执行体是一个只调 `portal.py selfheal` 的脚本：幂等，无漂移时零写入。
setup_cert_selfheal() {
    _write_selfheal_files || return 1
    _enable_cert_selfheal
}

_publish_selfheal_file() {
    (
        umask 077
        local target="$1" mode="$2" tmp
        [[ ! -L "$target" && ! -L "${target%/*}" ]] || exit 1
        tmp="$(mktemp "${target}.XXXXXX")" || exit 1
        trap 'rm -f -- "$tmp"' EXIT
        cat > "$tmp" && [[ -s "$tmp" ]] || exit 1
        if [[ "$mode" == 755 ]]; then
            bash -n "$tmp" || exit 1
        fi
        chmod "$mode" "$tmp" && mv -fT -- "$tmp" "$target" || exit 1
        trap - EXIT
    )
}

_write_selfheal_files() {
    # 先检查全部目标，防止写完前几个才发现后面的单元被替换成链接。
    local target
    for target in /usr/local/bin /etc/systemd/system \
        /usr/local/bin/hy2-cert-selfheal.sh \
        /etc/systemd/system/hy2-cert-selfheal.service \
        /etc/systemd/system/hy2-cert-selfheal.timer \
        /etc/systemd/system/hy2-cert-selfheal.path; do
        if [[ -L "$target" ]]; then
            log_err "${target} 不允许为符号链接，拒绝写入证书自愈文件。"
            return 1
        fi
    done
    _publish_selfheal_file /usr/local/bin/hy2-cert-selfheal.sh 755 <<'EOCS' || return 1
#!/usr/bin/env bash
# 证书信任模型自愈：以 config.yaml 实际使用的证书为唯一事实来源，
# 幂等修正 client_meta.json 的 cert_type/server_name/is_insecure/pin_sha256。
# 无漂移时零写入、不发无谓重启。记录日志并向 systemd 传递自愈退出码。
#
# ⚠️ 输出必须进 journal（不能用 >/dev/null 2>&1 全吞）：旧版 portal.py 没有
#    selfheal 子命令时会把参数当成 serve 启动第二个门户进程，这类失败必须留痕，
#    否则「服务显示成功、其实啥也没修」又是本项目最忌的静默降级。
set -u
HY2_DIR="/etc/hysteria"
if [[ ! -f "$HY2_DIR/portal.py" || ! -f "$HY2_DIR/client_meta.json" ]]; then
    logger -t hy2-cert-selfheal "缺少 portal.py 或 client_meta.json，跳过"
    exit 0
fi
if ! grep -q 'def selfheal(' "$HY2_DIR/portal.py" 2>/dev/null; then
    logger -t hy2-cert-selfheal "当前 portal.py 不支持 selfheal 子命令（版本过旧），请升级门户"
    exit 0
fi
_rc=0
_out="$(python3 -E -s "$HY2_DIR/portal.py" selfheal "$HY2_DIR/client_meta.json" 2>&1)" || _rc=$?
if [[ -n "$_out" ]]; then
    printf '%s\n' "$_out" | logger -t hy2-cert-selfheal || printf '%s\n' "$_out" >&2
fi
unset _out
exit "$_rc"
EOCS

    _publish_selfheal_file /etc/systemd/system/hy2-cert-selfheal.service 644 <<'EOCU' || return 1
[Unit]
Description=Hysteria 2 certificate trust-model self-heal
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/hy2-cert-selfheal.sh
EOCU

    _publish_selfheal_file /etc/systemd/system/hy2-cert-selfheal.timer 644 <<'EOCT' || return 1
[Unit]
Description=Run certificate self-heal every 30 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=30min
Unit=hy2-cert-selfheal.service

[Install]
WantedBy=timers.target
EOCT

    # 监听目录而非文件，避免续期 rename 替换后仍盯着旧 inode。
    local cert_watch_dir="$HY2_CERT_DIR" cert
    cert="$(config_tls_cert "$HY2_CONFIG")"
    if [[ -n "$cert" && "$cert" != -* && ! "$cert" =~ [[:cntrl:]%\$] ]]; then
        case "$cert" in
            /*) cert_watch_dir="$(dirname "$cert")" ;;
            *)  case "/$cert/" in
                    */../*|*\\*) ;;
                    *) cert_watch_dir="$(dirname "$HY2_DIR/$cert")" ;;
                esac ;;
        esac
    fi
    [[ -d "$cert_watch_dir" && ! -L "$cert_watch_dir" ]] || cert_watch_dir="$HY2_CERT_DIR"
    [[ ! "$cert_watch_dir" =~ [[:cntrl:]%\$] ]] || return 1
    _publish_selfheal_file /etc/systemd/system/hy2-cert-selfheal.path 644 <<EOCP || return 1
[Unit]
Description=Watch certificate dir and self-heal trust model on change

[Path]
PathChanged=${cert_watch_dir}
Unit=hy2-cert-selfheal.service

[Install]
WantedBy=paths.target
EOCP
}

_enable_cert_selfheal() {
    local rc=0
    systemctl daemon-reload || return 1
    systemctl enable --now hy2-cert-selfheal.timer >/dev/null 2>&1 || rc=1
    systemctl enable --now hy2-cert-selfheal.path  >/dev/null 2>&1 || rc=1
    (( rc == 0 )) || return 1
    log_info "证书一致性自愈已启用（每 30 分钟 + 证书目录变更即时触发）。"
}

# 7. 服务状态与管理命令
# 旧版 WARP 出站（官方客户端代理模式的 127.0.0.1:40000）改指 wireproxy。只在确实有旧地址时
# 才改并重启 Hysteria（2026-11-13 修）：旧实现装 WARP 时无条件重启，新装机根本没有这一行，
# 装一次 WARP 就把所有在线用户断开一次。
warp_migrate_legacy_outbound() {
    local new_addr="${1:-}"
    if [[ -z "$new_addr" || "$new_addr" =~ [[:space:][:cntrl:]] ]]; then
        log_err "WARP 目标代理地址不合法，拒绝迁移旧出站配置。"
        return 1
    fi
    if [[ -L "$HY2_CONFIG" ]]; then
        log_err "${HY2_CONFIG} 不允许为符号链接，拒绝迁移旧 WARP 出站。"
        return 1
    fi
    [[ -f "$HY2_CONFIG" ]] && grep -qF 'addr: 127.0.0.1:40000' "$HY2_CONFIG" || return 0
    local _wm_tmp=""
    trap 'trap - RETURN; rm -f -- "${_wm_tmp:-}"' RETURN
    _wm_tmp="$(umask 077; mktemp "${HY2_CONFIG}.migrate.XXXXXX")" || return 1
    NEW_ADDR="$new_addr" awk '
        {
            idx = index($0, "addr: 127.0.0.1:40000")
            while (idx > 0) {
                $0 = substr($0, 1, idx - 1) "addr: " ENVIRON["NEW_ADDR"] substr($0, idx + 21)
                idx = index($0, "addr: 127.0.0.1:40000")
            }
            print
        }
    ' "$HY2_CONFIG" > "$_wm_tmp" && chmod 600 -- "$_wm_tmp" && mv -f -- "$_wm_tmp" "$HY2_CONFIG" || {
        rm -f -- "$_wm_tmp"
        return 1
    }
    if declare -F traffic_suspended >/dev/null 2>&1 && traffic_suspended; then
        if declare -F log_warn >/dev/null 2>&1; then
            log_warn "检测到节点处于流量超额停用状态，已完成旧 WARP 出站迁移写盘，已跳过重启 hysteria-server。"
        fi
        return 0
    fi
    systemctl reset-failed hysteria-server 2>/dev/null || true
    systemctl restart hysteria-server 2>/dev/null || true
}

install_warp_local_proxy() {
    # BUGFIX #7/#8: Cloudflare 官方 cloudflare-warp 包在 Debian 12 / bookworm 因 signed-by
    # apt keyring 解析 bug 永远装不上，且失败会残留无效 apt 源。改为直接从 GitHub release
    # 拉 wgcf + wireproxy 二进制，匿名注册 Warp 设备，wireproxy 起 socks5 监听，配置
    # hysteria outbound 复用。整个流程无需 apt / 任何用户交互，失败时清理临时文件。
    local TMP_DIR="" TMP_EXTRACT="" _wgcf_stage="" _wp_stage="" _wgcf_log=""
    local _wp_unit_tmp="" _wd_sh_tmp="" _wd_svc_tmp="" _wd_tmr_tmp=""
    trap 'trap - RETURN; rm -f -- "${_wgcf_stage:-}" "${_wp_stage:-}" "${_wgcf_log:-}" "${_wp_unit_tmp:-}" "${_wd_sh_tmp:-}" "${_wd_svc_tmp:-}" "${_wd_tmr_tmp:-}" 2>/dev/null || true; [[ -n "${TMP_DIR:-}" ]] && rm -rf -- "$TMP_DIR" 2>/dev/null || true; [[ -n "${TMP_EXTRACT:-}" ]] && rm -rf -- "$TMP_EXTRACT" 2>/dev/null || true' RETURN
    log_step "准备安装 Cloudflare WARP Local Proxy (wgcf + wireproxy · socks5 端口 19898)..."

    if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
        install_dependencies
    fi

    case "$HY2_ARCH" in
        # 注意 wireproxy 的 armv7 asset 实际叫 wireproxy_linux_arm.tar.gz（不是 armv7）
        amd64)  WGCF_ARCH="amd64";  WP_ARCH="amd64"  ;;
        arm64)  WGCF_ARCH="arm64";  WP_ARCH="arm64"  ;;
        armv7)  WGCF_ARCH="armv7";  WP_ARCH="arm"    ;;
        *) log_err "WARP 不支持当前 CPU 架构: ${HY2_ARCH}"; return 1 ;;
    esac

    WGCF_BIN="/usr/local/bin/wgcf"
    WGCF_DIR="/etc/wireguard"
    WGCF_CONF="${WGCF_DIR}/wgcf.conf"
    WGCF_ACCT="${WGCF_DIR}/wgcf-account.toml"
    WP_BIN="/usr/local/bin/wireproxy"
    HY2_WARP_OWNED_MARKER="${HY2_DIR}/.hy2-warp-owned"
    HY2_WGCF_OWNED_MARKER="${HY2_DIR}/.hy2-wgcf-owned"
    if [[ -L "$HY2_DIR" || ( -e "$HY2_DIR" && ! -d "$HY2_DIR" ) ]]; then
        log_err "WARP 配置目录不得为符号链接或普通文件。"
        return 1
    fi
    (umask 077; mkdir -p -- "$HY2_DIR") && chmod 700 -- "$HY2_DIR" || return 1
    local _wpath
    for _wpath in "$WGCF_BIN" "$WP_BIN" "$HY2_WARP_OWNED_MARKER" "$WGCF_DIR" "$WGCF_ACCT" "$WGCF_CONF" /etc/wireguard/wp.conf /etc/systemd/system/wireproxy.service /usr/local/bin/hy2-warp-watchdog.sh /etc/systemd/system/hy2-warp-watchdog.service /etc/systemd/system/hy2-warp-watchdog.timer; do
        if [[ -L "$_wpath" ]]; then
            log_err "检测到 WARP 相关路径为符号链接，已拒绝安装以防覆写宿主文件: ${_wpath}"
            return 1
        fi
    done
    for _wpath in /root/wgcf-profile.conf "${WGCF_DIR}/wgcf-profile.conf" "$HY2_WGCF_OWNED_MARKER"; do
        if [[ -L "$_wpath" ]]; then
            log_err "检测到 WARP 相关路径为符号链接，已拒绝安装以防覆写宿主文件: ${_wpath}"
            return 1
        fi
    done
    if [[ ! -f "$HY2_WARP_OWNED_MARKER" ]]; then
        if [[ -f /etc/systemd/system/wireproxy.service && -f /etc/wireguard/wp.conf ]] \
                && grep -qF '# wireproxy config (managed by hysteria2-installer, do not edit)' \
                    /etc/wireguard/wp.conf \
                && grep -qF 'ExecStart=/usr/local/bin/wireproxy -c /etc/wireguard/wp.conf' \
                    /etc/systemd/system/wireproxy.service; then
            # 仅认领可明确识别为本安装器旧版部署的 WARP 资产。
            (umask 077; : > "$HY2_WARP_OWNED_MARKER" && chmod 600 "$HY2_WARP_OWNED_MARKER")
            if [[ -e "$WGCF_BIN" && ! -e "$HY2_WGCF_OWNED_MARKER" ]]; then
                (umask 077; : > "$HY2_WGCF_OWNED_MARKER" && chmod 600 "$HY2_WGCF_OWNED_MARKER")
            fi
        elif [[ ( -e "$WGCF_BIN" && ! -f "$HY2_WGCF_OWNED_MARKER" ) || -e "$WP_BIN" || -e /etc/systemd/system/wireproxy.service || -e /etc/wireguard/wp.conf ]]; then
            log_err "wireproxy 或 wgcf 资产已存在但归属无法确认；为避免覆盖宿主文件或服务，已停止 WARP 安装。"
            return 1
        fi
    fi
    if [[ -e "$WGCF_BIN" && ! -f "$HY2_WGCF_OWNED_MARKER" && ! -f "$HY2_WARP_OWNED_MARKER" ]]; then
        log_err "检测到现有 ${WGCF_BIN} 但归属无法确认；为避免覆盖或误删宿主资产，已停止 WARP 安装。"
        return 1
    fi
    WARP_SOCKS_PORT=19898
    WARP_SOCKS_ADDR="127.0.0.1:${WARP_SOCKS_PORT}"

    # 1. 下载 wgcf (匿名注册 WARP 设备)
    # 顺序：先解析确定版本 → 取该版本官方 checksums.txt → 下载 → 校验 → 才安装。
    if [[ ! -x "$WGCF_BIN" ]]; then
        log_step "下载 wgcf 二进制..."
        # 动态探测最新 release + asset 名 (避免硬编码版本号失效)
        RAW=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 20 --max-filesize 2097152 https://api.github.com/repos/ViRb3/wgcf/releases/latest 2>/dev/null || true)
        if command -v jq >/dev/null 2>&1; then
            WGCF_TAG=$(printf '%s' "$RAW" | jq -r '.tag_name // empty' 2>/dev/null || true)
        else
            WGCF_TAG=$(printf '%s' "$RAW" | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4)
        fi
        WGCF_VER="${WGCF_TAG#v}"
        if [[ -z "$WGCF_VER" || "$WGCF_VER" == "null" || "$WGCF_VER" == *..* ]] || ! ( export LC_ALL=C; [[ "$WGCF_VER" =~ ^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$ ]] ); then
            WGCF_VER="2.3.0"
        fi
        WGCF_DL="wgcf_${WGCF_VER}_linux_${WGCF_ARCH}"
        WGCF_URL="https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VER}/${WGCF_DL}"
        log_info "目标 wgcf 版本: v${WGCF_VER}"
        TMP_DIR="$(umask 077; mktemp -d)"
        if ! WGCF_SUM="$(hy2_expected_sha256 \
                "https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VER}/checksums.txt" \
                "$WGCF_DL" "$TMP_DIR")"; then
            rm -rf "$TMP_DIR"
            log_err "取不到 wgcf v${WGCF_VER} 的官方 checksums.txt（或其中没有 ${WGCF_DL}），已放弃安装。"
            return 1
        fi
        if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 120 --max-filesize 167772160 -o "${TMP_DIR}/${WGCF_DL}" "$WGCF_URL"; then
            rm -rf "$TMP_DIR"
            log_err "wgcf 下载失败 ($WGCF_URL), 请检查网络或版本号"
            return 1
        fi
        if ! hy2_verify_sha256 "${TMP_DIR}/${WGCF_DL}" "$WGCF_SUM"; then
            rm -rf "$TMP_DIR"
            log_err "wgcf 校验失败：SHA256 与官方 checksums.txt 不一致，已放弃安装。"
            return 1
        fi
        _wgcf_stage="$(umask 022; mktemp "${WGCF_BIN}.new.XXXXXX")" || {
            rm -rf "$TMP_DIR"; TMP_DIR=""
            log_err "创建 wgcf 暂存文件失败，现有文件未改动。"
            return 1
        }
        if ! install -m 755 "${TMP_DIR}/${WGCF_DL}" "$_wgcf_stage"; then
            rm -rf "$TMP_DIR" "$_wgcf_stage"; TMP_DIR=""; _wgcf_stage=""
            log_err "安装 wgcf 失败，现有文件未改动。"
            return 1
        fi
        rm -rf "$TMP_DIR"; TMP_DIR=""
        if ! mv -f "$_wgcf_stage" "$WGCF_BIN"; then
            rm -f "$_wgcf_stage"; _wgcf_stage=""
            log_err "替换 wgcf 失败，现有文件未改动。"
            return 1
        fi
        _wgcf_stage=""
        if [[ ! -e "$HY2_WGCF_OWNED_MARKER" ]]; then
            (umask 077; : > "$HY2_WGCF_OWNED_MARKER" && chmod 600 "$HY2_WGCF_OWNED_MARKER")
        fi
    fi

    # 2. 下载 wireproxy (把 WireGuard 配置转成 socks5 代理)
    if [[ ! -x "$WP_BIN" ]]; then
        # 存在一个损坏但不可执行的共享文件时不能覆盖/认领它。
        if [[ -e "$WP_BIN" || -e /etc/systemd/system/wireproxy.service ]]; then
            log_err "检测到现有 wireproxy 文件或服务，安装器不会覆盖它。请先确认其归属后再试。"
            return 1
        fi
        log_step "下载 wireproxy 二进制..."
        RAW=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 20 --max-filesize 2097152 https://api.github.com/repos/whyvl/wireproxy/releases/latest 2>/dev/null || true)
        if command -v jq >/dev/null 2>&1; then
            WP_TAG=$(printf '%s' "$RAW" | jq -r '.tag_name // empty' 2>/dev/null || true)
        else
            WP_TAG=$(printf '%s' "$RAW" | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4)
        fi
        # ⚠️ 旧实现回退只改了 WP_VER，拼 URL 却仍用空的 WP_TAG，于是回退分支拼出
        #    `.../download//wireproxy_...`（404），回退形同虚设。现在统一用 WP_TAG。
        if [[ -z "$WP_TAG" || "$WP_TAG" == "null" ]]; then
            WP_TAG="v1.1.3"
        fi
        if [[ "$WP_TAG" == *..* ]] || ! ( export LC_ALL=C; [[ "$WP_TAG" =~ ^v?[0-9A-Za-z][0-9A-Za-z._-]{0,63}$ ]] ); then
            WP_TAG="v1.1.3"
        fi
        WP_ASSET="wireproxy_linux_${WP_ARCH}.tar.gz"
        WP_URL="https://github.com/whyvl/wireproxy/releases/download/${WP_TAG}/${WP_ASSET}"
        log_info "目标 wireproxy 版本: ${WP_TAG}"
        TMP_DIR="$(umask 077; mktemp -d)"
        if ! WP_SUM="$(hy2_expected_sha256 \
                "https://github.com/whyvl/wireproxy/releases/download/${WP_TAG}/checksums.txt" \
                "$WP_ASSET" "$TMP_DIR")"; then
            rm -rf "$TMP_DIR"
            log_err "取不到 wireproxy ${WP_TAG} 的官方 checksums.txt（或其中没有 ${WP_ASSET}），已放弃安装。"
            return 1
        fi
        if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 120 --max-filesize 167772160 -o "${TMP_DIR}/${WP_ASSET}" "$WP_URL"; then
            rm -rf "$TMP_DIR"
            log_err "wireproxy 下载失败 ($WP_URL)"
            return 1
        fi
        if ! hy2_verify_sha256 "${TMP_DIR}/${WP_ASSET}" "$WP_SUM"; then
            rm -rf "$TMP_DIR"
            log_err "wireproxy 校验失败：SHA256 与官方 checksums.txt 不一致，已放弃安装。"
            return 1
        fi
        if ! hy2_tar_listing_safe "${TMP_DIR}/${WP_ASSET}"; then
            rm -rf "$TMP_DIR"
            log_err "wireproxy 包内含不安全路径成员，已放弃安装。"
            return 1
        fi
        WP_MEMBER="$(hy2_tar_find_member "${TMP_DIR}/${WP_ASSET}" wireproxy)" || WP_MEMBER=""
        if [[ -z "$WP_MEMBER" ]]; then
            rm -rf "$TMP_DIR"
            log_err "wireproxy 包内没有 wireproxy 成员，已放弃安装。"
            return 1
        fi
        TMP_EXTRACT="$(umask 077; mktemp -d)"
        # 只解出那一个确定成员，不再"取包内第一个可执行文件"当 root 二进制。
        if ! tar -xzf "${TMP_DIR}/${WP_ASSET}" -C "$TMP_EXTRACT" "$WP_MEMBER" 2>/dev/null; then
            rm -rf "$TMP_DIR" "$TMP_EXTRACT"
            log_err "wireproxy 解压失败"
            return 1
        fi
        if [[ ! -f "${TMP_EXTRACT}/${WP_MEMBER}" || -L "${TMP_EXTRACT}/${WP_MEMBER}" ]]; then
            rm -rf "$TMP_DIR" "$TMP_EXTRACT"
            log_err "wireproxy 解压成员不是常规文件或为符号链接，已放弃安装。"
            return 1
        fi
        _wp_stage="$(umask 077; mktemp "${WP_BIN}.new.XXXXXX")" || {
            rm -rf "$TMP_DIR" "$TMP_EXTRACT"; TMP_DIR=""; TMP_EXTRACT=""
            log_err "创建 wireproxy 暂存文件失败，现有文件未改动。"
            return 1
        }
        if ! install -m 755 "${TMP_EXTRACT}/${WP_MEMBER}" "$_wp_stage"; then
            rm -rf "$TMP_DIR" "$TMP_EXTRACT" "$_wp_stage"; TMP_DIR=""; TMP_EXTRACT=""; _wp_stage=""
            log_err "安装 wireproxy 失败，现有文件未改动。"
            return 1
        fi
        rm -rf "$TMP_DIR" "$TMP_EXTRACT"; TMP_DIR=""; TMP_EXTRACT=""
        if ! mv -f "$_wp_stage" "$WP_BIN"; then
            rm -f "$_wp_stage"; _wp_stage=""
            log_err "替换 wireproxy 失败，现有文件未改动。"
            return 1
        fi
        _wp_stage=""
    fi
    # 只有可信 wireproxy 二进制已成功安装，才登记本项目所有权。
    if [[ ! -e "$HY2_WARP_OWNED_MARKER" ]]; then
        (umask 077; : > "$HY2_WARP_OWNED_MARKER" && chmod 600 "$HY2_WARP_OWNED_MARKER")
    fi

    # 3. 匿名注册 WARP 设备 (一次性)
    mkdir -p "$WGCF_DIR"
    chmod 700 "$WGCF_DIR" 2>/dev/null || true
    # BUGFIX: wgcf generate 输出的 wgcf-profile.conf 总是写到 $HOME 不受 --config 控制,
    # 必须先 cd 到目标目录再用相对路径生成
    if [[ ! -f "$WGCF_ACCT" ]]; then
        log_step "匿名注册 Cloudflare WARP 设备 (无邮件/验证码)..."
        _wgcf_log=$(umask 077; mktemp)
        if ! (umask 077; "$WGCF_BIN" --config "$WGCF_ACCT" register --accept-tos >"$_wgcf_log" 2>&1); then
            tail -n 20 "$_wgcf_log" >&2 || true
            rm -f "$_wgcf_log"; _wgcf_log=""
            log_err "WARP 匿名注册失败"
            return 1
        fi
        rm -f "$_wgcf_log"; _wgcf_log=""
    fi
    chmod 600 "$WGCF_ACCT" 2>/dev/null || true
    if [[ ! -f "$WGCF_CONF" ]]; then
        # cd 到 /etc/wireguard/ 后, generate 输出的 wgcf-profile.conf 也会在这里
        _wgcf_log=$(umask 077; mktemp)
        if ! (umask 077; cd "$WGCF_DIR" && "$WGCF_BIN" --config "$WGCF_ACCT" generate >"$_wgcf_log" 2>&1); then
            tail -n 20 "$_wgcf_log" >&2 || true
            rm -f "$_wgcf_log"; _wgcf_log=""
            log_err "WARP 配置生成失败"
            return 1
        fi
        rm -f "$_wgcf_log"; _wgcf_log=""
    fi
    # 移动与改权前复检非符号链接，彻底阻断通过 wgcf-profile.conf 软链篡改宿主文件权限为 0600。
    if [[ -L "/root/wgcf-profile.conf" || -L "${WGCF_DIR}/wgcf-profile.conf" || -L "$WGCF_CONF" ]]; then
        log_err "检测到 wgcf 配置文件路径为符号链接，已中止以防篡改宿主文件权限。"
        return 1
    fi
    # 把 $HOME 残留的 wgcf-profile.conf 移过来 (兼容老版本 wgcf 行为)
    if [[ ! -f "$WGCF_CONF" && ! -L "/root/wgcf-profile.conf" && -f "/root/wgcf-profile.conf" ]]; then
        mv -- /root/wgcf-profile.conf "$WGCF_CONF" || return 1
    fi
    # 兜底: generate 输出文件名是 wgcf-profile.conf, 重命名为 wgcf.conf 便于脚本后续解析
    if [[ ! -L "${WGCF_DIR}/wgcf-profile.conf" && -f "${WGCF_DIR}/wgcf-profile.conf" && ! -f "$WGCF_CONF" ]]; then
        mv -- "${WGCF_DIR}/wgcf-profile.conf" "$WGCF_CONF" || return 1
    fi
    if [[ -L "$WGCF_CONF" || ! -f "$WGCF_CONF" ]]; then
        log_err "WARP 配置文件缺失或为符号链接，已中止。"
        return 1
    fi
    chmod 600 "$WGCF_CONF" 2>/dev/null || true

    # 4. 生成 wireproxy 配置 (只暴露 socks5 在 127.0.0.1)
    WP_CFG="/etc/wireguard/wp.conf"
    WG_PRIV=$(awk '/^PrivateKey/{print $3; exit}' "$WGCF_CONF" | tr -d '\r')
    WG_PUB=$(awk -F'= ' '/^PublicKey/{print $2; exit}' "$WGCF_CONF" | tr -d '\r')
    WG_EP=$(awk -F'= ' '/^Endpoint/{print $2; exit}' "$WGCF_CONF" | tr -d '\r')
    if [[ -z "$WG_PRIV" || -z "$WG_PUB" || -z "$WG_EP" ]]; then
        log_err "WireGuard 配置解析失败（PrivateKey / PublicKey / Endpoint 缺失），已中止。"
        return 1
    fi
    # 用 wgcf 下发的地址（含 IPv6），AllowedIPs 同时放行 ::/0（2026-11-03 修）：
    # 旧配置只写 IPv4，走 WARP 的域名一旦解析到 IPv6 就连不上（SE 上实测）。
    WG_ADDR=$(awk -F'= ' '/^Address/{print $2; exit}' "$WGCF_CONF" | tr -d '\r')
    [[ -n "$WG_ADDR" ]] || WG_ADDR="172.16.0.2/32"
    if [[ "$WG_PRIV" =~ [[:cntrl:]] || "$WG_PUB" =~ [[:cntrl:]] || "$WG_EP" =~ [[:cntrl:]] || "$WG_ADDR" =~ [[:cntrl:]] ]]; then
        log_err "WireGuard 配置字段含非法控制字符，已中止写入。"
        return 1
    fi
    WG_ALLOWED="0.0.0.0/0"
    [[ "$WG_ADDR" == *:* ]] && WG_ALLOWED="0.0.0.0/0, ::/0"
    (
        umask 077
        WP_TMP=$(mktemp "${WP_CFG}.XXXXXX")
        trap 'rm -f "${WP_TMP:-}"' EXIT
        cat > "$WP_TMP" <<EOF
# wireproxy config (managed by hysteria2-installer, do not edit)
[Interface]
Address = ${WG_ADDR}
PrivateKey = ${WG_PRIV}
DNS = 1.1.1.1

[Peer]
PublicKey = ${WG_PUB}
Endpoint = ${WG_EP}
AllowedIPs = ${WG_ALLOWED}
PersistentKeepalive = 25

[Socks5]
BindAddress = 127.0.0.1:${WARP_SOCKS_PORT}
EOF
        chmod 600 "$WP_TMP"
        mv -f "$WP_TMP" "$WP_CFG"
        trap - EXIT
    )

    # 5. wireproxy systemd 守护（同目录临时文件原子替换）
    _wp_unit_tmp="$(umask 077; mktemp "/etc/systemd/system/wireproxy.service.XXXXXX")" || {
        log_err "无法创建 wireproxy.service 临时文件。"
        return 1
    }
    if ! cat > "$_wp_unit_tmp" <<EOF
[Unit]
Description=WireProxy (Cloudflare WARP SOCKS5)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${WP_BIN} -c ${WP_CFG}
Restart=on-failure
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    then
        rm -f "$_wp_unit_tmp"; _wp_unit_tmp=""
        log_err "写入 wireproxy.service 失败。"
        return 1
    fi
    if ! chmod 644 "$_wp_unit_tmp" || ! mv -f "$_wp_unit_tmp" /etc/systemd/system/wireproxy.service; then
        rm -f "$_wp_unit_tmp"; _wp_unit_tmp=""
        log_err "落盘 wireproxy.service 失败。"
        return 1
    fi
    _wp_unit_tmp=""
    if ! systemctl daemon-reload; then
        log_err "重载 systemd 守护配置失败。"
        return 1
    fi
    systemctl reset-failed wireproxy >/dev/null 2>&1 || true
    # 重装时必须执行 enable + restart 才能加载新 wp.conf，并核验 is-active 绝不吞错谎报成功。
    if ! systemctl enable wireproxy >/dev/null 2>&1; then
        log_err "启用 wireproxy 开机自启失败。"
        return 1
    fi
    if ! systemctl restart wireproxy >/dev/null 2>&1; then
        log_err "启动或重启 wireproxy 服务失败，最近日志："
        journalctl -u wireproxy -n 15 --no-pager >&2 2>/dev/null || true
        return 1
    fi
    sleep 2
    if ! systemctl is-active --quiet wireproxy; then
        log_err "wireproxy 服务未能保持运行状态（非 active），最近日志："
        journalctl -u wireproxy -n 15 --no-pager >&2 2>/dev/null || true
        return 1
    fi

    # 6. 探活 wireproxy socks5
    if curl --proto '=https' --proto-redir '=https' --proxy socks5h://"$WARP_SOCKS_ADDR" --silent --fail --max-time 8 --max-filesize 65536 https://api4.ipify.org >/dev/null 2>&1; then
        log_info "WARP socks5 探活成功 (上游出口 IP 已切换)"
    else
        log_warn "WARP socks5 探活失败 (可能上游封禁或 NAT 类型受限), 服务已启动但需手动验证"
    fi

    # 7. 把 hysteria config.yaml 的 outbound warp_socks 端口同步到 19898
    warp_migrate_legacy_outbound "$WARP_SOCKS_ADDR"

    # 8. Watchdog (走 WARP socks5 探活, 失败则重启 wireproxy，原子落盘)
    _wd_sh_tmp="$(umask 022; mktemp "/usr/local/bin/hy2-warp-watchdog.sh.XXXXXX")" || {
        log_err "无法创建 hy2-warp-watchdog.sh 临时文件。"
        return 1
    }
    if ! cat > "$_wd_sh_tmp" <<EOWD
#!/usr/bin/env bash
set -u
# 两个探测点都不通才重启：只看 ipify 的话，ipify 自己故障会让 wireproxy 每 3 分钟被白白重启一次。
probe() { curl --proto '=https' --proto-redir '=https' --proxy socks5h://${WARP_SOCKS_ADDR} --silent --fail --max-time 6 --max-filesize 65536 "\$1" >/dev/null 2>&1; }
if ! probe https://api4.ipify.org && ! probe https://www.cloudflare.com/cdn-cgi/trace; then
    logger -t hy2-warp-watchdog "WARP local proxy failed. Restarting wireproxy..."
    systemctl reset-failed wireproxy >/dev/null 2>&1 || true
    systemctl restart wireproxy >/dev/null 2>&1 || true
fi
EOWD
    then
        rm -f "$_wd_sh_tmp"; _wd_sh_tmp=""
        log_err "写入 hy2-warp-watchdog.sh 失败。"
        return 1
    fi
    if ! chmod 755 "$_wd_sh_tmp" || ! mv -f "$_wd_sh_tmp" /usr/local/bin/hy2-warp-watchdog.sh; then
        rm -f "$_wd_sh_tmp"; _wd_sh_tmp=""
        log_err "落盘 hy2-warp-watchdog.sh 失败。"
        return 1
    fi
    _wd_sh_tmp=""

    _wd_svc_tmp="$(umask 077; mktemp "/etc/systemd/system/hy2-warp-watchdog.service.XXXXXX")" || {
        log_err "无法创建 hy2-warp-watchdog.service 临时文件。"
        return 1
    }
    if ! cat > "$_wd_svc_tmp" <<EOF
[Unit]
Description=Cloudflare WARP Watchdog for Hysteria 2
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/hy2-warp-watchdog.sh
EOF
    then
        rm -f "$_wd_svc_tmp"; _wd_svc_tmp=""
        log_err "写入 hy2-warp-watchdog.service 失败。"
        return 1
    fi
    if ! chmod 644 "$_wd_svc_tmp" || ! mv -f "$_wd_svc_tmp" /etc/systemd/system/hy2-warp-watchdog.service; then
        rm -f "$_wd_svc_tmp"; _wd_svc_tmp=""
        log_err "落盘 hy2-warp-watchdog.service 失败。"
        return 1
    fi
    _wd_svc_tmp=""

    _wd_tmr_tmp="$(umask 077; mktemp "/etc/systemd/system/hy2-warp-watchdog.timer.XXXXXX")" || {
        log_err "无法创建 hy2-warp-watchdog.timer 临时文件。"
        return 1
    }
    if ! cat > "$_wd_tmr_tmp" <<EOF
[Unit]
Description=Run WARP Watchdog every 3 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=3min
Unit=hy2-warp-watchdog.service

[Install]
WantedBy=timers.target
EOF
    then
        rm -f "$_wd_tmr_tmp"; _wd_tmr_tmp=""
        log_err "写入 hy2-warp-watchdog.timer 失败。"
        return 1
    fi
    if ! chmod 644 "$_wd_tmr_tmp" || ! mv -f "$_wd_tmr_tmp" /etc/systemd/system/hy2-warp-watchdog.timer; then
        rm -f "$_wd_tmr_tmp"; _wd_tmr_tmp=""
        log_err "落盘 hy2-warp-watchdog.timer 失败。"
        return 1
    fi
    _wd_tmr_tmp=""
    systemctl daemon-reload
    systemctl enable --now hy2-warp-watchdog.timer >/dev/null 2>&1 || true

    # 统一出口：机器上若还残留官方 cloudflare-warp 客户端，停用避免两套 WARP 并存打架
    if systemctl list-unit-files 2>/dev/null | grep -q '^warp-svc'; then
        log_info "检测到旧的 cloudflare-warp (warp-svc)，已停用并禁用（统一走 wireproxy 19898）"
        systemctl disable --now warp-svc >/dev/null 2>&1 || true
    fi

    log_info "Cloudflare WARP Local Proxy (wgcf+wireproxy) 与 3 分钟探活 Watchdog 安装完成！"
    log_info "你现在可以在 Web 控制台一键启闭 AI 专线分流。"
}

# 安装 gost 入站代理引擎 (SOCKS5 / HTTP / HTTPS 三种协议)
install_gost() {
    log_step "准备安装 gost 入站代理引擎 (SOCKS5/HTTP/HTTPS)..."
    local had_gost=0 old_gost="" old_unit="" old_check="" old_owner="" had_unit=0 had_check=0 had_owner=0
    local old_config="" old_cert="" old_key="" had_config=0 had_cert=0 had_key=0
    local old_active=0 old_enabled=0 active_state
    local TMP_DIR="" _gost_bak_dir="" _gost_new="" _gost_key_tmp="" _gost_cert_tmp="" _gost_cfg_tmp="" _selfcheck_tmp="" _gost_unit_tmp=""
    local _gost_cleanup_trap='trap - RETURN; rm -f -- "${old_gost:-}" "${old_unit:-}" "${old_check:-}" "${old_owner:-}" "${old_config:-}" "${old_cert:-}" "${old_key:-}" "${_gost_new:-}" "${_gost_key_tmp:-}" "${_gost_cert_tmp:-}" "${_gost_cfg_tmp:-}" "${_selfcheck_tmp:-}" "${_gost_unit_tmp:-}"; [[ -n "${_gost_bak_dir:-}" ]] && rm -rf -- "$_gost_bak_dir"; [[ -n "${TMP_DIR:-}" ]] && rm -rf -- "$TMP_DIR"'
    trap "$_gost_cleanup_trap" RETURN
    GOST_BIN="/usr/local/bin/gost"
    GOST_CONFIG="${HY2_DIR}/gost.yml"
    GOST_UNIT="/etc/systemd/system/gost.service"
    if [[ -L "$HY2_DIR" || -L "$GOST_BIN" || -L "$GOST_CONFIG" || -L "$GOST_UNIT" || -L /usr/local/lib/hy2-gost-selfcheck || -L "$HY2_DIR/.hy2-gost-owned" ]]; then
        log_err "检测到 GOST 目标路径或配置目录为符号链接，已拒绝安装。"
        return 1
    fi
    if [[ -L "$HY2_DIR/gost-cert" || -L "$HY2_DIR/gost-cert/cert.pem" || -L "$HY2_DIR/gost-cert/key.pem" ]]; then
        log_err "检测到 GOST 证书目录或证书/私钥路径为符号链接，已拒绝安装。"
        return 1
    fi
    if [[ -e "$GOST_BIN" || -e "$GOST_UNIT" ]]; then
        if [[ ! -L "$HY2_DIR/.hy2-gost-owned" && -f "$HY2_DIR/.hy2-gost-owned" && ! -L "$GOST_UNIT" && -f "$GOST_UNIT" ]] \
                && grep -qF 'ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s' "$GOST_UNIT"; then
            : # Recognized as an existing installer-managed GOST deployment; allow update.
        else
            log_err "检测到已有 GOST 二进制或服务但无法确认归属；为避免覆盖宿主服务，已停止安装。"
            return 1
        fi
    fi

    # 获取最新版本
    # ⚠️ 同样要 `|| GOST_LATEST=""`：api.github.com 不可达时 curl 失败会让
    # set -e 直接终止，下面的兜底版本号永远用不上（与 install_binary 同一个坑）。
    # 带 `-fsSL --max-redirs 5` 防止上游仓库迁移 301 时静默回落旧版。
    GOST_LATEST=$(curl -fsSL --proto '=https' --proto-redir '=https' --max-time 15 --max-redirs 5 --max-filesize 2097152 https://api.github.com/repos/go-gost/gost/releases/latest 2>/dev/null | jq -r '.tag_name // empty' 2>/dev/null) || GOST_LATEST=""
    if [[ -z "$GOST_LATEST" || "$GOST_LATEST" == "null" || "$GOST_LATEST" == *..* ]] || ! ( export LC_ALL=C; [[ "$GOST_LATEST" =~ ^v?[0-9A-Za-z][0-9A-Za-z._-]{0,63}$ ]] ); then
        GOST_LATEST="v3.3.0"
    fi
    GOST_VER="${GOST_LATEST#v}"

    # gost 资产命名固定为 gost_<版本号>_linux_<架构>.tar.gz
    case "$HY2_ARCH" in
        amd64) GOST_ASSET="linux_amd64" ;;
        arm64) GOST_ASSET="linux_arm64" ;;
        armv7) GOST_ASSET="linux_armv7" ;;
        *) log_err "gost 暂不支持当前 CPU 架构: ${HY2_ARCH}"; return 1 ;;
    esac

    DOWNLOAD_URL="https://github.com/go-gost/gost/releases/download/${GOST_LATEST}/gost_${GOST_VER}_${GOST_ASSET}.tar.gz"
    GOST_ASSET_NAME="gost_${GOST_VER}_${GOST_ASSET}.tar.gz"
    # 全部旧资产（含 gost.yml 明文密码与私钥）必须落盘于独占 0700 私密临时目录，
    # 彻底防止 cp -p 绕过 umask 077 而在全局 /tmp 暴露原文件宽松权限。
    _gost_bak_dir="$(umask 077; mktemp -d)" || {
        log_err "创建 gost 私密备份目录失败，已放弃安装。"
        return 1
    }
    chmod 700 -- "$_gost_bak_dir" || {
        rm -rf -- "$_gost_bak_dir"
        _gost_bak_dir=""
        log_err "设置 gost 私密备份目录权限失败，已放弃安装。"
        return 1
    }
    _backup_gost_asset() {
        local _src="$1" _out_var="$2" _tmp=""
        _tmp="$(umask 077; mktemp "$_gost_bak_dir/asset.XXXXXX")" || {
            rm -rf -- "$_gost_bak_dir"
            _gost_bak_dir=""
            return 1
        }
        if ! cp -p -- "$_src" "$_tmp"; then
            rm -rf -- "$_gost_bak_dir"
            _gost_bak_dir=""
            return 1
        fi
        printf -v "$_out_var" '%s' "$_tmp"
    }
    [[ -f "$GOST_BIN" ]] && { had_gost=1; _backup_gost_asset "$GOST_BIN" old_gost || return 1; }
    [[ -f "$GOST_UNIT" ]] && { had_unit=1; _backup_gost_asset "$GOST_UNIT" old_unit || return 1; }
    [[ -f /usr/local/lib/hy2-gost-selfcheck ]] && { had_check=1; _backup_gost_asset /usr/local/lib/hy2-gost-selfcheck old_check || return 1; }
    [[ -f "$HY2_DIR/.hy2-gost-owned" ]] && { had_owner=1; _backup_gost_asset "$HY2_DIR/.hy2-gost-owned" old_owner || return 1; }
    active_state="$(systemctl is-active gost 2>/dev/null || true)"
    [[ "$active_state" == active ]] && old_active=1
    active_state="$(systemctl is-enabled gost 2>/dev/null || true)"
    [[ "$active_state" == enabled ]] && old_enabled=1
    [[ -f "$GOST_CONFIG" ]] && { had_config=1; _backup_gost_asset "$GOST_CONFIG" old_config || return 1; }
    [[ -f "$HY2_DIR/gost-cert/cert.pem" ]] && { had_cert=1; _backup_gost_asset "$HY2_DIR/gost-cert/cert.pem" old_cert || return 1; }
    [[ -f "$HY2_DIR/gost-cert/key.pem" ]] && { had_key=1; _backup_gost_asset "$HY2_DIR/gost-cert/key.pem" old_key || return 1; }
    log_info "目标版本: ${GOST_LATEST} (${GOST_ASSET})"
    log_step "下载并解压 gost 二进制..."
    TMP_DIR=$(umask 077; mktemp -d) || {
        rm -f -- "$old_gost" "$old_unit" "$old_check" "$old_owner" "$old_config" "$old_cert" "$old_key"
        [[ -n "${_gost_bak_dir:-}" ]] && rm -rf -- "$_gost_bak_dir"
        _gost_bak_dir=""
        log_err "创建 gost 临时目录失败，已放弃安装。"
        return 1
    }
    _restore_gost_install() {
        # 同目录临时文件原子替换：避免覆写运行中 gost 二进制报 ETXTBSY，并校验父目录与叶路径均非符号链接防穿越篡改。
        _restore_gost_asset() {
            local _bak="$1" _dst="$2" _rb_tmp=""
            [[ ! -L "$_dst" ]] || return 1
            [[ ! -L "$(dirname -- "$_dst")" ]] || return 1
            _rb_tmp="$(umask 077; mktemp "${_dst}.rb.XXXXXX")" || return 1
            if ! cp -p -- "$_bak" "$_rb_tmp" || ! mv -f -- "$_rb_tmp" "$_dst"; then
                rm -f -- "$_rb_tmp"
                return 1
            fi
        }
        _safe_rm_gost_asset() {
            local _dst="$1"
            [[ ! -L "$(dirname -- "$_dst")" && ! -L "$_dst" ]] || return 0
            rm -f -- "$_dst"
        }
        if [[ "$had_gost" == 1 ]]; then _restore_gost_asset "$old_gost" "$GOST_BIN" || true; else _safe_rm_gost_asset "$GOST_BIN"; fi
        if [[ "$had_unit" == 1 ]]; then _restore_gost_asset "$old_unit" "$GOST_UNIT" || true; else _safe_rm_gost_asset "$GOST_UNIT"; fi
        if [[ "$had_check" == 1 ]]; then _restore_gost_asset "$old_check" /usr/local/lib/hy2-gost-selfcheck || true; else _safe_rm_gost_asset /usr/local/lib/hy2-gost-selfcheck; fi
        if [[ "$had_owner" == 1 ]]; then _restore_gost_asset "$old_owner" "$HY2_DIR/.hy2-gost-owned" || true; else _safe_rm_gost_asset "$HY2_DIR/.hy2-gost-owned"; fi
        if [[ "$had_config" == 1 ]]; then _restore_gost_asset "$old_config" "$GOST_CONFIG" || true; else _safe_rm_gost_asset "$GOST_CONFIG"; fi
        if [[ "$had_cert" == 1 ]]; then _restore_gost_asset "$old_cert" "$HY2_DIR/gost-cert/cert.pem" || true; else _safe_rm_gost_asset "$HY2_DIR/gost-cert/cert.pem"; fi
        if [[ "$had_key" == 1 ]]; then _restore_gost_asset "$old_key" "$HY2_DIR/gost-cert/key.pem" || true; else _safe_rm_gost_asset "$HY2_DIR/gost-cert/key.pem"; fi
        systemctl daemon-reload >/dev/null 2>&1 || true
        if [[ "$old_enabled" == 1 ]]; then
            systemctl enable gost >/dev/null 2>&1 || true
        else
            systemctl disable gost >/dev/null 2>&1 || true
        fi
        if [[ "$had_gost" == 1 && "$old_active" == 1 ]]; then
            systemctl reset-failed gost >/dev/null 2>&1 || true
            systemctl restart gost >/dev/null 2>&1 || true
        else
            systemctl stop gost >/dev/null 2>&1 || true
        fi
        rm -f -- "$old_gost" "$old_unit" "$old_check" "$old_owner" "$old_config" "$old_cert" "$old_key"
        [[ -n "${_gost_bak_dir:-}" ]] && rm -rf -- "$_gost_bak_dir"
        _gost_bak_dir=""
    }
    _finish_gost_install() {
        rm -f -- "$old_gost" "$old_unit" "$old_check" "$old_owner" "$old_config" "$old_cert" "$old_key"
        [[ -n "${_gost_bak_dir:-}" ]] && rm -rf -- "$_gost_bak_dir"
        _gost_bak_dir=""
    }
    # 先从该版本的官方 checksums.txt 取摘要，再下载校验；取不到就不装。
    local _sum_rc=0
    GOST_SUM="$(hy2_expected_sha256 \
            "https://github.com/go-gost/gost/releases/download/${GOST_LATEST}/checksums.txt" \
            "$GOST_ASSET_NAME" "$TMP_DIR")" || _sum_rc=$?
    trap "$_gost_cleanup_trap" RETURN
    if [[ "$_sum_rc" -ne 0 ]]; then
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "取不到 gost ${GOST_LATEST} 的官方 checksums.txt（或其中没有 ${GOST_ASSET_NAME}），已放弃安装。"
        return 1
    fi
    if ! curl -fL --proto '=https' --proto-redir '=https' --max-redirs 5 --progress-bar --max-time 300 --max-filesize 167772160 -o "$TMP_DIR/$GOST_ASSET_NAME" "$DOWNLOAD_URL"; then
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "gost 下载失败，请检查网络连接。"
        return 1
    fi
    if ! hy2_verify_sha256 "$TMP_DIR/$GOST_ASSET_NAME" "$GOST_SUM"; then
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "gost 校验失败：SHA256 与官方 checksums.txt 不一致，已放弃安装。"
        return 1
    fi
    if ! hy2_tar_listing_safe "$TMP_DIR/$GOST_ASSET_NAME"; then
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "gost 包内含不安全路径成员，已放弃安装。"
        return 1
    fi
    GOST_MEMBER="$(hy2_tar_find_member "$TMP_DIR/$GOST_ASSET_NAME" gost)" || GOST_MEMBER=""
    if [[ -z "$GOST_MEMBER" ]]; then
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "gost 包内没有 gost 成员，已放弃安装。"
        return 1
    fi
    if ! tar -xzf "$TMP_DIR/$GOST_ASSET_NAME" -C "$TMP_DIR" "$GOST_MEMBER" 2>/dev/null; then
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "gost 解压失败。"
        return 1
    fi
    _gost_new="$(umask 022; mktemp "${GOST_BIN}.new.XXXXXX")" || {
        rm -rf "$TMP_DIR"
        _finish_gost_install
        log_err "创建 gost 暂存文件失败，现有文件未改动。"
        return 1
    }
    if ! install -m 755 "$TMP_DIR/$GOST_MEMBER" "$_gost_new"; then
        rm -rf "$TMP_DIR" "$_gost_new"
        _finish_gost_install
        log_err "安装 gost 失败，现有文件未改动。"
        return 1
    fi
    rm -rf "$TMP_DIR"
    # 替换现役二进制前先验证新文件能在当前主机执行，避免架构错配打坏现有服务。
    if ! "$_gost_new" -V >/dev/null 2>&1; then
        rm -f "$_gost_new"
        _finish_gost_install
        log_err "下载的 gost 二进制无法在本机执行，已放弃替换，现有文件未改动。"
        return 1
    fi
    if ! mv -f "$_gost_new" "$GOST_BIN"; then
        rm -f "$_gost_new"
        _restore_gost_install
        log_err "gost 二进制替换失败，已恢复原部署。"
        return 1
    fi
    if [[ ! -f "$GOST_BIN" ]]; then
        _restore_gost_install
        log_err "gost 二进制解压失败。"
        return 1
    fi

    # 生成 HTTPS 代理专用自签证书 (若任一文件缺失则补生成配对证书，拒绝符号链接)
    GOST_CERT_DIR="${HY2_DIR}/gost-cert"
    if [[ -L "$GOST_CERT_DIR" ]]; then
        _restore_gost_install
        log_err "${GOST_CERT_DIR} 是符号链接，拒绝写入 GOST 证书。"
        return 1
    fi
    if ! mkdir -p "$GOST_CERT_DIR" || ! chmod 700 "$GOST_CERT_DIR"; then
        _restore_gost_install
        return 1
    fi
    if [[ -L "$GOST_CERT_DIR/cert.pem" || -L "$GOST_CERT_DIR/key.pem" ]]; then
        _restore_gost_install
        log_err "GOST 证书或私钥路径为符号链接，已中止并恢复原部署。"
        return 1
    fi
    if [[ ! -f "$GOST_CERT_DIR/cert.pem" || ! -f "$GOST_CERT_DIR/key.pem" ]]; then
        _gost_key_tmp="$(umask 077; mktemp "$GOST_CERT_DIR/.key.pem.XXXXXX")" || {
            _restore_gost_install
            log_err "创建 GOST 私钥临时文件失败，已恢复原部署。"
            return 1
        }
        _gost_cert_tmp="$(umask 077; mktemp "$GOST_CERT_DIR/.cert.pem.XXXXXX")" || {
            rm -f -- "$_gost_key_tmp"
            _gost_key_tmp=""
            _restore_gost_install
            log_err "创建 GOST 证书临时文件失败，已恢复原部署。"
            return 1
        }
        if ! (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
                -keyout "$_gost_key_tmp" -out "$_gost_cert_tmp" \
                -days 3650 -subj "/CN=gost-proxy" >/dev/null 2>&1); then
            rm -f -- "$_gost_key_tmp" "$_gost_cert_tmp"
            _gost_key_tmp=""; _gost_cert_tmp=""
            _restore_gost_install
            log_err "GOST HTTPS 证书生成失败，已恢复原部署。"
            return 1
        fi
        if ! chmod 600 -- "$_gost_key_tmp" || ! chmod 644 -- "$_gost_cert_tmp" \
                || ! mv -f -- "$_gost_key_tmp" "$GOST_CERT_DIR/key.pem" \
                || ! mv -f -- "$_gost_cert_tmp" "$GOST_CERT_DIR/cert.pem"; then
            rm -f -- "$_gost_key_tmp" "$_gost_cert_tmp"
            _gost_key_tmp=""; _gost_cert_tmp=""
            _restore_gost_install
            log_err "GOST HTTPS 证书原子落盘失败，已恢复原部署。"
            return 1
        fi
        _gost_key_tmp=""; _gost_cert_tmp=""
        chmod 600 "$GOST_CERT_DIR/key.pem" || { _restore_gost_install; return 1; }
    fi

    # 生成初始配置（services 由 Web 控制台动态管理）
    if [[ ! -f "$GOST_CONFIG" ]]; then
        _gost_cfg_tmp="$(umask 077; mktemp "${GOST_CONFIG}.XXXXXX")" || {
            _restore_gost_install
            log_err "GOST 初始配置临时文件创建失败，已恢复原部署。"
            return 1
        }
        if ! cat > "$_gost_cfg_tmp" <<'EOF'
# gost 入站代理配置（由 Web 控制台动态管理，勿手动编辑）
services: []
EOF
        then
            rm -f "$_gost_cfg_tmp"
            _restore_gost_install
            log_err "GOST 初始配置写入失败，已恢复原部署。"
            return 1
        fi
        if ! chmod 600 "$_gost_cfg_tmp" || ! mv -f "$_gost_cfg_tmp" "$GOST_CONFIG"; then
            rm -f "$_gost_cfg_tmp"
            _restore_gost_install
            log_err "GOST 初始配置落盘失败，已恢复原部署。"
            return 1
        fi
    fi

    # 落盘启动自检脚本 (unit 的 ExecStartPost 会调用它)
    # ⚠️ 内容必须与 portal.py 的 GOST_SELFCHECK_SCRIPT 常量一致
    # (tests/test_portal_gost_reload.py 有断言钉死).
    mkdir -p /usr/local/lib || { _restore_gost_install; return 1; }
    _selfcheck_tmp="$(umask 077; mktemp "/usr/local/lib/hy2-gost-selfcheck.XXXXXX")" || {
        _restore_gost_install
        log_err "GOST 自检脚本临时文件创建失败，已恢复原部署。"
        return 1
    }
    if ! cat > "$_selfcheck_tmp" <<'PYSELFCHECK'
#!/usr/bin/env python3
"""确认 /etc/hysteria/gost.yml 里声明监听的服务端口都真的在监听.

由 gost.service 的 ExecStartPost 调用. 无代理配置时返回 0 (合法状态).
任何端口 5 秒内未监听 -> 返回 1, 使 systemd 判定本次启动失败并重试,
而不是留下一个 "active 但无监听" 的假健康状态.
"""
import json
import os
import socket
import sys
import time

CFG = '/etc/hysteria/gost.yml'


def listening(port):
    for fam, addr in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
        s = None
        try:
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.settimeout(1)
            if s.connect_ex((addr, port)) == 0:
                return True
        except OSError:
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    return False


def main():
    try:
        if os.path.islink(CFG):
            raise OSError('配置文件不允许为符号链接')
        try:
            if os.lstat(CFG).st_size > 4 * 1024 * 1024:
                raise ValueError('配置文件超过 4 MiB 上限')
        except FileNotFoundError:
            pass
        with open(CFG, encoding='utf-8', errors='replace') as fh:
            data = json.load(fh)
        svc = data.get('services') if isinstance(data, dict) else []
        if not isinstance(svc, list):
            svc = []
    except Exception as exc:                     # 配置读不了 -> 交给 gost 自己报错
        print('selfcheck: 无法读取配置: %s' % exc, file=sys.stderr)
        return 0

    ports = []
    for s in svc:
        if not isinstance(s, dict):
            continue
        addr = str(s.get('addr') or '')
        tail = addr.rsplit(':', 1)[-1]
        if tail.isascii() and tail.isdigit() and len(tail) <= 5:
            port = int(tail)
            if 1 <= port <= 65535:
                ports.append(port)
    ports = sorted(set(ports))
    if not ports:
        return 0                                  # 尚无代理, 合法

    deadline = time.monotonic() + 5
    missing = list(ports)
    while time.monotonic() < deadline:
        missing = [p for p in ports if not listening(p)]
        if not missing:
            return 0
        time.sleep(0.5)
    print('selfcheck: 端口未监听: %s' % missing, file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
PYSELFCHECK
    then
        rm -f "$_selfcheck_tmp"
        _restore_gost_install
        log_err "GOST 自检脚本写入失败，已恢复原部署。"
        return 1
    fi
    if ! chmod 755 "$_selfcheck_tmp" || ! mv -f "$_selfcheck_tmp" /usr/local/lib/hy2-gost-selfcheck; then
        rm -f "$_selfcheck_tmp"
        _restore_gost_install
        log_err "GOST 自检脚本落盘失败，已恢复原部署。"
        return 1
    fi

    # 创建 systemd 守护服务
    # ⚠️ 这份内容必须与 portal.py 的 GOST_UNIT_CONTENT 常量**完全一致**
    # （门户"一键安装 gost"会覆写同一个 unit）。曾经两处不一致 —— install.sh 有
    # ExecReload 而 portal.py 没有 —— 导致门户创建的 gost 无法被 reload，
    # 新加代理的端口一直不监听。tests/test_portal_gost_reload.py 有断言钉死一致性。
    #
    # 三个要点：
    #   ExecReload  —— gost v3 收到 SIGHUP 会重读配置（实测有效）
    #   -R 30s      —— gost 官方周期自动重载，作为兜底（实测 v3.3.0 有效）
    #   ExecStartPost —— 跑自检脚本确认端口真的监听了，把"active 但无监听"
    #                    的静默故障变成启动失败，交给 systemd 重试
    _gost_unit_tmp="$(umask 022; mktemp "/etc/systemd/system/gost.service.XXXXXX")" || {
        _restore_gost_install
        log_err "GOST systemd unit 临时文件创建失败，已恢复原部署。"
        return 1
    }
    if ! cat > "$_gost_unit_tmp" <<EOF
[Unit]
Description=GOST Proxy Service (SOCKS5/HTTP/HTTPS inbound)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${GOST_BIN} -C ${GOST_CONFIG} -R 30s
# 平滑重载: gost v3 收到 SIGHUP 会重新读取 -C 指定的配置文件
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3
LimitNOFILE=65535
# 启动自检: 确认 gost.yml 里声明的端口都真的监听了, 否则视为启动失败
ExecStartPost=/usr/local/lib/hy2-gost-selfcheck

[Install]
WantedBy=multi-user.target
EOF
    then
        rm -f "$_gost_unit_tmp"
        _restore_gost_install
        log_err "GOST systemd unit 写入失败，已恢复原部署。"
        return 1
    fi
    if ! chmod 644 "$_gost_unit_tmp" || ! mv -f "$_gost_unit_tmp" /etc/systemd/system/gost.service; then
        rm -f "$_gost_unit_tmp"
        _restore_gost_install
        log_err "GOST systemd unit 落盘失败，已恢复原部署。"
        return 1
    fi
    if ! (umask 077; : > "$HY2_DIR/.hy2-gost-owned" && chmod 600 "$HY2_DIR/.hy2-gost-owned"); then
        _restore_gost_install
        log_err "GOST 所有权标记写入失败，已恢复原部署。"
        return 1
    fi
    systemctl reset-failed gost >/dev/null 2>&1 || true
    if ! systemctl daemon-reload || ! systemctl enable gost >/dev/null 2>&1 \
            || ! systemctl restart gost; then
        _restore_gost_install
        log_err "GOST 更新或启动失败，已恢复原部署。"
        return 1
    fi
    # 核实服务真的在跑（不谎报成功）
    sleep 1
    if systemctl is-active --quiet gost; then
        _finish_gost_install
        log_info "gost 入站代理引擎安装成功！现在可在 Web 控制台添加 SOCKS5/HTTP/HTTPS 代理账号。"
    else
        _restore_gost_install
        log_err "GOST 更新后服务未能启动，已恢复原部署。"
        return 1
    fi
}

# ==============================================================================
# AmneziaWG (AWG) —— 抗 DPI 的 WireGuard 分支
# ------------------------------------------------------------------------------
# 本项目坚持"下载静态二进制 + systemd"的部署模型，因此 AmneziaWG 走【用户态】路线：
# 不编译内核模块、不引入 Docker。数据面用上游 amneziawg-go，工具用 amneziawg-tools，
# 二者由本仓库的 GitHub Actions 交叉编译后发布到 Release（见
# .github/workflows/build-awg.yml），amd64 / arm64 / armv7 全架构静态链接。
#
# 为什么不用内核模块：
#   1. 官方 PPA 只发布 Ubuntu 包，Debian 上要强塞 Ubuntu 源，脏且易碎；
#   2. 手工编译模块要求 5.6+ 内核提供【完整内核源码树】（不是 headers）；
#   3. 内核模块在宿主内核升级后需要 DKMS 重建，失败会影响系统启动。
#
# ⚠️ 端口必须避开 Hysteria2 的端口跳跃区间 20000-40000 —— 那段 UDP 已被
#    iptables REDIRECT 到 Hysteria 主端口，落在里面的 AWG 端口收不到握手包。
#    同时避开 51820（WireGuard 默认端口本身就是个弱指纹）。
#
# 具体逻辑全部收敛在 awgctl.sh（安装为 /usr/local/bin/hy2-awgctl），
# 这样命令行菜单与 Web 门户共用同一套实现，不会出现两份配置生成逻辑漂移。
# ==============================================================================

# 依次尝试多个源获取 awgctl.sh 到指定文件；全部失败返回 1。
#
# ⚠️ 为什么不能只用 raw.githubusercontent.com：
#   实测它 push 之后数分钟仍返回旧内容，而且【不把查询串算进缓存键】——
#   加 ?cb=<时间戳> 也没用（用三个不同的 cb 值请求，返回的是同一份旧文件）。
#   实测（同一时刻、同一台机器）：
#     api.github.com + Accept: application/vnd.github.raw  → 最新内容
#     cdn.jsdelivr.net/gh/<repo>@main/...                  → 最新内容
#     raw.githubusercontent.com/...                        → 旧内容（滞后）
#   所以顺序是：API（权威、始终最新，未认证限 60 次/小时/IP）
#   → jsDelivr（无速率限制）→ raw（最后兜底，接受可能滞后）。
#
# 🔴 2026-10-27：先把 main 解析成 40 位 commit，再取三源，并把内容与
#    GitHub API 给出的 git blob 身份（sha1("blob <len>\0"+content)）比对。
#    旧实现直接用 `?ref=main` / `@main` 且只 grep 一个字符串标记，
#    main 一旦被推入恶意提交就会把 hy2-awgctl 刷成攻击者版本并以 root 执行。
#    注意 blob sha 与「文件 sha1」不同，必须带 blob 头才算得对。
awg_fetch_ctl() {
    local out="$1"
    local ref expected blob tmp="" staged=""
    if [[ -z "$out" || -L "$out" || -L "$(dirname "$out")" ]]; then
        log_err "awgctl.sh 目标路径无效或为符号链接，已拒绝写入: ${out}"
        return 1
    fi
    trap 'trap - RETURN; [[ -n "${tmp:-}" ]] && rm -f -- "$tmp"; [[ -n "${staged:-}" ]] && rm -f -- "$staged"' RETURN

    # 只解析一次，三个源都读同一快照；解析失败就放弃，绝不回退到浮动 main。
    ref="$(portal_resolve_main)" || ref=""
    if [[ ! "$ref" =~ ^[0-9a-f]{40}$ ]]; then
        log_err "无法把 main 固定到具体 commit，已放弃获取 awgctl.sh（不回退到浮动 main）"
        return 1
    fi
    # 与门户共用官方清单及固定提交归档，拒绝不完整或冲突的身份。
    expected="$(portal_remote_blob_shas "$ref" awgctl.sh)" || expected=""
    expected="${expected#awgctl.sh }"
    if [[ ! "$expected" =~ ^[0-9a-f]{40}$ ]]; then
        log_err "无法取得 awgctl.sh@${ref} 的预期 blob 身份，已放弃获取（不做无身份比对的下载）"
        return 1
    fi

    tmp="$(umask 077; mktemp)" || return 1
    local -a sources=(
        "https://api.github.com/repos/${AWG_REPO}/contents/awgctl.sh?ref=${ref}"
        "https://cdn.jsdelivr.net/gh/${AWG_REPO}@${ref}/awgctl.sh"
        "https://raw.githubusercontent.com/${AWG_REPO}/${ref}/awgctl.sh"
    )
    local url got
    for url in "${sources[@]}"; do
        : > "$tmp"
        if ! curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --max-filesize 4194304 -H "Accept: application/vnd.github.raw" "$url" -o "$tmp" 2>/dev/null; then
            continue
        fi
        [[ -s "$tmp" ]] && grep -q 'hy2-awgctl' "$tmp" 2>/dev/null || continue
        got="$(hy2_git_blob_sha "$tmp")" || got=""
        if [[ "$got" != "$expected" ]]; then
            log_warn "awgctl.sh 来源 ${url%%\?*} 的内容与 ${ref} 的 blob 身份不一致，换下一个源"
            continue
        fi
        staged="$(umask 077; mktemp "$(dirname "$out")/.awgctl.new.XXXXXX")" || continue
        if ! install -m 0755 "$tmp" "$staged" || ! mv -f "$staged" "$out"; then
            rm -f "$staged"
            staged=""
            continue
        fi
        staged=""
        rm -f "$tmp"
        return 0
    done
    rm -f "$tmp"
    log_err "awgctl.sh 三个源均未取得与 ${ref} 一致的受信内容"
    return 1
}

# 确保 hy2-awgctl 就位。优先用与 install.sh 同目录的 awgctl.sh（本地克隆场景），
# 否则从仓库拉取。注意本脚本常以 `bash <(curl ...)` 方式运行，此时 BASH_SOURCE
# 指向 /dev/fd/NN，不是真实文件，所以必须做存在性判断。
#
# 传 --refresh 时即使已存在也重新获取，且仅在内容确实变化时才替换。
# 存在的意义：hy2-awgctl 本身也需要能更新，否则已经装过 AWG 的机器会把引擎
# 永久冻结在首次安装的版本上（awg_ensure_ctl 原本一看到文件存在就直接返回）。
#
# 拉取走 awg_fetch_ctl 的多源回退，原因见该函数的注释。
awg_ensure_ctl() {
    local force="no"
    if [[ "${1:-}" == "--refresh" ]]; then
        force="yes"
    fi

    if [[ -z "${AWG_CTL_BIN:-}" || -L "$AWG_CTL_BIN" || -L "$(dirname "$AWG_CTL_BIN")" ]]; then
        log_err "AmneziaWG 控制工具路径无效或为符号链接: ${AWG_CTL_BIN:-}"
        return 1
    fi

    if [[ "$force" != "yes" && -x "$AWG_CTL_BIN" ]]; then
        return 0
    fi

    local src="" dir="" tmp="" staged=""
    local _awg_trap='trap - RETURN; [[ -n "${tmp:-}" ]] && rm -f -- "$tmp"; [[ -n "${staged:-}" ]] && rm -f -- "$staged"'
    trap "$_awg_trap" RETURN
    if dir="$(_hy2_local_source_dir "${BASH_SOURCE[0]:-}" awgctl.sh)"; then
        src="$dir/awgctl.sh"
    fi

    if [[ -z "$src" ]]; then
        tmp="$(umask 077; mktemp)" || return 1
        local _fetch_rc=0
        awg_fetch_ctl "$tmp" || _fetch_rc=$?
        trap "$_awg_trap" RETURN
        if [[ "$_fetch_rc" -eq 0 ]]; then
            src="$tmp"
        else
            rm -f -- "$tmp"
            tmp=""
            if [[ "$force" == "yes" && -x "$AWG_CTL_BIN" ]]; then
                log_warn "刷新 awgctl.sh 失败（网络问题？），继续沿用现有版本。"
                return 0
            fi
            log_err "无法获取 awgctl.sh（三个源均失败：GitHub API / jsDelivr / raw）"
            return 1
        fi
    fi

    # 内容一致就不动它，避免无意义地改写文件与刷新时间戳
    if [[ "$force" == "yes" && -x "$AWG_CTL_BIN" ]]; then
        local new_sum old_sum
        new_sum="$(sha256sum < "$src" 2>/dev/null | awk '{print $1}')"
        old_sum="$(sha256sum < "$AWG_CTL_BIN" 2>/dev/null | awk '{print $1}')"
        if [[ -n "$new_sum" && "$new_sum" == "$old_sum" ]]; then
            log_info "AmneziaWG 控制工具已是最新，无需更新。"
            if [[ -n "$tmp" ]]; then
                rm -f -- "$tmp"
                tmp=""
            fi
            return 0
        fi
    fi

    staged="$(umask 077; mktemp "${AWG_CTL_BIN}.new.XXXXXX")" || {
        [[ -n "$tmp" ]] && rm -f -- "$tmp"
        tmp=""
        log_err "安装 ${AWG_CTL_BIN} 失败"
        return 1
    }
    if ! install -m 0755 "$src" "$staged" || ! mv -f "$staged" "$AWG_CTL_BIN"; then
        rm -f -- "$staged"
        staged=""
        if [[ -n "$tmp" ]]; then
            rm -f -- "$tmp"
            tmp=""
        fi
        log_err "安装 ${AWG_CTL_BIN} 失败"
        return 1
    fi
    staged=""
    if [[ -n "$tmp" ]]; then
        rm -f -- "$tmp"
        tmp=""
    fi

    if [[ "$force" == "yes" ]]; then
        log_info "已更新 AmneziaWG 控制工具: ${AWG_CTL_BIN}"
    else
        log_info "已安装 AmneziaWG 控制工具: ${AWG_CTL_BIN}"
    fi
    return 0
}

# 推断客户端连接地址。
# 自签证书模式下的 server_name 是伪装用的 SNI（如 www.bing.com），
# 绝不能拿来当连接地址，必须回退到公网 IP。
awg_suggest_endpoint() {
    local sn="" ip="" insecure=""
    if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        sn="$(jq -r '.server_name // empty'  "$HY2_META_FILE" 2>/dev/null || true)"
        ip="$(jq -r '.public_ip // empty'    "$HY2_META_FILE" 2>/dev/null || true)"
        insecure="$(jq -r '.is_insecure // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    if [[ -z "$ip" ]]; then
        ip="${PUBLIC_IP:-}"
    fi
    if [[ "$insecure" == "true" ]]; then
        echo "$ip"
        return 0
    fi
    if [[ -n "$sn" && "$sn" != "$ip" && "$sn" != "www.bing.com" ]]; then
        echo "$sn"
    else
        echo "$ip"
    fi
}

# 读取当前已安装的协议线
awg_current_line() {
    local v="3"
    if [[ ! -L "$AWG_META_FILE" && -f "$AWG_META_FILE" ]]; then
        v="$(jq -r '.line // "3"' "$AWG_META_FILE" 2>/dev/null || echo 3)"
    fi
    if [[ "$v" != "2" && "$v" != "3" ]]; then
        v="3"
    fi
    echo "$v"
}

awg_is_installed() {
    [[ -f "$AWG_CONFIG" && -x /usr/local/bin/amneziawg-go ]]
}

# ------------------------------------------------ 交互式安装
install_amneziawg() {
    check_root
    # 流量超额停用期间不能拉起 AWG（2026-11-12 修，与门户 / WARP / gost 菜单一致）：安装、更新、
    # 切协议线、resync 结尾都会 systemctl restart，终端里点一下停用就形同虚设。
    refuse_if_suspended || return 1
    check_arch
    echo -e "\n${CYAN}------------------------------------------------------------${PLAIN}"
    echo -e "${GREEN}AmneziaWG (AWG) 安装配置：${PLAIN}"
    echo -e "${CYAN}------------------------------------------------------------${PLAIN}"
    echo -e "AmneziaWG 是 WireGuard 的抗 DPI 分支：密码学内核不变，"
    echo -e "只把数据包的头部、长度、时序特征随机化，让审查设备无法指纹识别。"
    echo ""

    if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
        install_dependencies
    fi
    # 用 --refresh：安装/重装时本就该用当前版本的引擎，而不是机器上可能残留的旧版
    if ! awg_ensure_ctl --refresh; then
        return 1
    fi

    local already="no"
    if awg_is_installed; then
        already="yes"
        local cur
        cur="$(awg_current_line)"
        log_warn "检测到本机已安装 AmneziaWG（当前协议线 AWG ${cur}.x）。"
        log_warn "重装会保留现有密钥与客户端列表；但如果更换协议线，"
        log_warn "所有已发放的客户端配置都会失效，必须重新导出。"
        echo ""
    fi

    # --- 协议线 ---
    local def_line cur_line line_choice line
    cur_line="$(awg_current_line)"
    if [[ "$already" == "yes" ]]; then
        def_line="$cur_line"
    else
        def_line="3"
    fi
    echo -e "请选择 AmneziaWG 协议线："
    echo -e "  ${GREEN}1.${PLAIN} AWG 3.x  (最新：头部保护 + 时序随机化，抗连接行为分析)"
    echo -e "  ${GREEN}2.${PLAIN} AWG 2.x  (生态验证更充分，参数体系稳定)"
    if [[ "$def_line" == "2" ]]; then
        read -rp "请输入选项 [1-2, 默认 2]: " line_choice || true
        line_choice="${line_choice:-2}"
    else
        read -rp "请输入选项 [1-2, 默认 1]: " line_choice || true
        line_choice="${line_choice:-1}"
    fi
    case "$line_choice" in
        1|3) line="3" ;;
        2)   line="2" ;;
        *)   log_err "无效选项，已中止。"; return 1 ;;
    esac

    # --- 端口 ---
    local port=""
    echo ""
    echo -e "${YELLOW}端口说明：${PLAIN}必须避开 Hysteria2 的端口跳跃区间 20000-40000，"
    echo -e "          否则入站 UDP 会被 REDIRECT 到 Hysteria，AWG 收不到握手包。"
    read -rp "请输入监听 UDP 端口 [回车自动选择 ${AWG_PORT_MIN}-${AWG_PORT_MAX} 内的空闲端口]: " port || true
    port="${port// /}"
    if [[ -n "$port" ]]; then
        if ! is_valid_port "$port"; then
            log_err "端口必须是 1-65535 的十进制整数（不含前导零）。"
            return 1
        fi
        if (( 10#$port >= 20000 && 10#$port <= 40000 )); then
            log_err "端口 ${port} 落在 Hysteria2 端口跳跃区间 20000-40000 内，会导致 AWG 无法收到握手包。"
            log_err "请改用区间外的端口，推荐 ${AWG_PORT_MIN}-${AWG_PORT_MAX}。"
            return 1
        fi
    fi

    # --- 连接地址 ---
    local endpoint suggestion
    suggestion="$(awg_suggest_endpoint)"
    if [[ -z "$suggestion" ]]; then
        get_public_ip
        suggestion="${PUBLIC_IP:-}"
    fi
    echo ""
    echo -e "${YELLOW}连接地址用于生成客户端的 Endpoint，填域名或公网 IP 均可。${PLAIN}"
    if [[ -n "$suggestion" ]]; then
        read -rp "请输入客户端连接地址 [默认: ${suggestion}]: " endpoint || true
        endpoint="${endpoint:-$suggestion}"
    else
        read -rp "请输入客户端连接地址（域名或公网 IP）: " endpoint || true
    fi
    if [[ -z "$endpoint" ]]; then
        log_warn "未提供连接地址，将跳过首个客户端创建，之后可手动补。"
    elif [[ "$endpoint" == -* || "$endpoint" =~ [[:space:][:cntrl:]] ]]; then
        log_err "连接地址不合法（不能以 - 开头或含空白/控制字符）。"
        return 1
    fi

    # --- 首个客户端 ---
    local client="client1"
    if [[ -n "$endpoint" ]]; then
        local has_peers="0"
        if [[ ! -L "$AWG_PEERS_FILE" && -f "$AWG_PEERS_FILE" ]]; then
            has_peers="$(jq -r 'if (.peers | type) == "array" then (.peers | map(select(type=="object")) | length) else 0 end' "$AWG_PEERS_FILE" 2>/dev/null || echo 0)"
        fi
        if [[ "$has_peers" == "0" ]]; then
            echo ""
            read -rp "请为首个客户端命名 [默认: client1]: " client || true
            client="${client// /}"
            client="${client:-client1}"
            if [[ "$client" == "." || "$client" == ".." || "$client" == -* || "$client" == .* || "$client" == _* ]] || ! ( export LC_ALL=C; [[ "$client" =~ ^[A-Za-z0-9_.-]{1,32}$ ]] ); then
                log_err "客户端名称不合法（须以字母/数字开头，仅允许 1-32 位字母/数字/._-）。"
                return 1
            fi
        fi
    fi

    # --- 执行 ---
    echo ""
    local args=(install --line "$line")
    if [[ -n "$port" ]]; then
        args+=(--port "$port")
    fi
    if [[ -n "$endpoint" ]]; then
        args+=(--endpoint "$endpoint")
    fi

    # 已有客户端或未提供连接地址时不创建首个客户端，避免报"客户端已存在"或与上方提示矛盾
    local peer_count="0"
    if [[ ! -L "$AWG_PEERS_FILE" && -f "$AWG_PEERS_FILE" ]]; then
        peer_count="$(jq -r 'if (.peers | type) == "array" then (.peers | map(select(type=="object")) | length) else 0 end' "$AWG_PEERS_FILE" 2>/dev/null || echo 0)"
    fi
    if [[ -n "$endpoint" && "$peer_count" == "0" ]]; then
        args+=(--client "$client")
    fi

    if ! "$AWG_CTL_BIN" "${args[@]}"; then
        log_err "AmneziaWG 安装失败，请查看上方日志。"
        return 1
    fi

    echo ""
    log_info "云厂商安全组记得放行对应的 UDP 端口。"
    log_info "客户端配置请用 'AmneziaWG 管理' 菜单导出（含二维码）。"
    return 0
}

awg_menu_add_peer() {
    check_root
    if ! awg_ensure_ctl; then return 1; fi

    local name endpoint suggestion
    read -rp "请输入新客户端名称（字母/数字/._-）: " name || true
    name="${name// /}"
    if [[ -z "$name" ]]; then
        log_err "名称不能为空。"
        return 1
    fi
    if [[ "$name" == -* || "$name" =~ [[:cntrl:]] ]]; then
        log_err "客户端名称不合法（不能以 - 开头或含控制字符）。"
        return 1
    fi
    if ! ( export LC_ALL=C; [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$ ]] ); then
        log_err "名称须以字母或数字开头，仅允许字母、数字、点、下划线、连字符，且不超过 32 字符。"
        return 1
    fi

    suggestion="$(awg_suggest_endpoint)"
    read -rp "客户端连接地址 [默认: ${suggestion:-需手动输入}]: " endpoint || true
    endpoint="${endpoint:-$suggestion}"
    if [[ -z "$endpoint" ]]; then
        log_err "必须提供连接地址才能生成客户端配置。"
        return 1
    fi
    if [[ "$endpoint" == -* || "$endpoint" =~ [[:space:][:cntrl:]] ]]; then
        log_err "连接地址不合法（不能以 - 开头或含空白/控制字符）。"
        return 1
    fi

    echo ""
    if ! "$AWG_CTL_BIN" peer-add "$name" --endpoint "$endpoint"; then
        return 1
    fi

    echo ""
    log_info "以下二维码可直接用 AmneziaWG 官方客户端扫描导入："
    if command -v qrencode >/dev/null 2>&1; then
        "$AWG_CTL_BIN" client-conf "$name" --endpoint "$endpoint" 2>/dev/null | qrencode -t ANSIUTF8 || true
    else
        log_warn "未安装 qrencode，跳过二维码。安装后可执行:"
        log_warn "  hy2-awgctl qr ${name} --endpoint ${endpoint}"
    fi
    return 0
}

awg_menu_del_peer() {
    check_root
    if ! awg_ensure_ctl; then return 1; fi

    echo ""
    "$AWG_CTL_BIN" peer-list || true
    echo ""
    local name
    read -rp "请输入要删除的客户端名称: " name || true
    if [[ -z "$name" ]]; then
        log_err "名称不能为空。"
        return 1
    fi
    if [[ "$name" == -* || "$name" =~ [[:cntrl:]] ]]; then
        log_err "客户端名称不合法（不能以 - 开头或含控制字符）。"
        return 1
    fi

    local confirm
    read -rp "确认删除客户端 '${name}'？该客户端将立即断线 [y/N]: " confirm || true
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        log_info "已取消。"
        return 0
    fi
    "$AWG_CTL_BIN" peer-del "$name"
}

awg_menu_switch_line() {
    check_root
    refuse_if_suspended || return 1   # 同 install_amneziawg
    if ! awg_ensure_ctl; then return 1; fi
    if ! awg_is_installed; then
        log_err "AmneziaWG 尚未安装。"
        return 1
    fi

    local cur target
    cur="$(awg_current_line)"
    if [[ "$cur" == "3" ]]; then
        target="2"
    else
        target="3"
    fi

    echo ""
    log_warn "当前协议线: AWG ${cur}.x  →  目标协议线: AWG ${target}.x"
    log_warn "两个协议线的参数体系不同，切换会重新生成混淆参数，"
    log_warn "所有已发放的客户端配置都会立刻失效，必须全部重新导出！"
    echo ""
    local confirm
    read -rp "确认切换协议线？[y/N]: " confirm || true
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        log_info "已取消。"
        return 0
    fi

    if ! "$AWG_CTL_BIN" update --line "$target"; then
        return 1
    fi
    echo ""
    log_warn "请立即为所有客户端重新导出配置："
    "$AWG_CTL_BIN" peer-list || true
}

uninstall_amneziawg() {
    check_root
    if ! awg_ensure_ctl; then return 1; fi

    echo ""
    log_warn "即将彻底卸载 AmneziaWG：停止服务、删除网卡与 NAT 规则、"
    log_warn "删除全部密钥与客户端配置（不可恢复）。"
    local confirm
    read -rp "确认卸载？[y/N]: " confirm || true
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        log_info "已取消。"
        return 0
    fi

    # 保留打开的旧文件直到检查结束，避免重装时复用同名路径或索引节点。
    {
        if ! "$AWG_CTL_BIN" uninstall; then
            log_err "AmneziaWG 卸载失败，已保留控制工具；请修复服务问题后重试。"
            return 1
        fi
        if [[ ! -L "$AWG_CTL_BIN" && "$AWG_CTL_BIN" -ef /proc/self/fd/8 ]]; then
            rm -f -- "$AWG_CTL_BIN" || return 1
        fi
    } 8<"$AWG_CTL_BIN" || return 1
    log_info "AmneziaWG 已卸载。"
    return 0
}

status_amneziawg() {
    if ! awg_ensure_ctl; then
        return 1
    fi
    "$AWG_CTL_BIN" status
}

update_amneziawg() {
    check_root
    refuse_if_suspended || return 1   # 同 install_amneziawg
    check_arch
    # 先把控制工具自身刷新到最新，否则引擎会被永久冻结在首次安装的版本上
    # （awg_ensure_ctl 默认看到文件已存在就直接返回）
    awg_ensure_ctl --refresh || return 1
    "$AWG_CTL_BIN" update
}

# ------------------------------------------------ AmneziaWG 子菜单
menu_amneziawg() {
    check_root
    if awg_is_installed && ! awg_ensure_ctl; then
        log_err "AmneziaWG 控制工具不可用，请检查网络后重试。"
        return 1
    fi

    local sub
    while true; do
        clear 2>/dev/null || true
        echo -e "${CYAN}================================================================${PLAIN}"
        echo -e "${GREEN}                    AmneziaWG 管理控制台                          ${PLAIN}"
        echo -e "${BLUE}       GitHub: https://github.com/${AWG_REPO}    ${PLAIN}"
        echo -e "${CYAN}================================================================${PLAIN}"
        if awg_is_installed; then
            "$AWG_CTL_BIN" status 2>/dev/null | sed 's/^/  /' || true
        else
            echo "  AmneziaWG 尚未安装。"
        fi
        echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
        echo -e "  ${GREEN}1.${PLAIN} 安装 / 重装 AmneziaWG"
        echo -e "  ${GREEN}2.${PLAIN} 新增客户端并导出配置"
        echo -e "  ${GREEN}3.${PLAIN} 查看所有客户端"
        echo -e "  ${GREEN}4.${PLAIN} 删除客户端"
        echo -e "  ${GREEN}5.${PLAIN} 更新二进制到最新版"
        echo -e "  ${GREEN}6.${PLAIN} 切换协议线 (AWG 2.x <-> 3.x)"
        echo -e "  ${GREEN}7.${PLAIN} 重新同步配置并重启服务"
        echo -e "  ${GREEN}8.${PLAIN} 卸载 AmneziaWG"
        echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
        echo -e "  ${GREEN}0.${PLAIN} 返回主菜单"
        echo -e "${CYAN}================================================================${PLAIN}"
        # EOF（无人值守 / 管道输入耗尽）时返回，而不是在循环里空转（2026-11-04 修）。
        read -rp "请输入选项 [0-8]: " sub || return 0

        case "$sub" in
            1) install_amneziawg || true ;;
            2|3|4)
                if ! awg_is_installed; then
                    log_err "AmneziaWG 尚未安装，请先选择 1 安装。"
                else
                    case "$sub" in
                        2) awg_menu_add_peer || true ;;
                        3) echo ""; "$AWG_CTL_BIN" peer-list || true ;;
                        4) awg_menu_del_peer || true ;;
                    esac
                fi
                ;;
            5)
                if awg_is_installed; then
                    update_amneziawg || true
                else
                    log_err "AmneziaWG 尚未安装。"
                fi
                ;;
            6) awg_menu_switch_line || true ;;
            7)
                if ! awg_is_installed; then
                    log_err "AmneziaWG 尚未安装。"
                elif refuse_if_suspended; then   # 同 install_amneziawg：resync 结尾会重启服务
                    "$AWG_CTL_BIN" resync || true
                fi
                ;;
            8)
                if awg_is_installed; then
                    uninstall_amneziawg || true
                else
                    log_err "AmneziaWG 尚未安装。"
                fi
                ;;
            0) return 0 ;;
            *) log_err "无效选项，请重新选择！" ;;
        esac

        echo ""
        read -rp "按回车返回 AmneziaWG 菜单..." _ || return 0
    done
}

status_service() {
    if [[ ! -f "$HY2_BIN" ]]; then
        log_err "Hysteria 2 未安装！"
        return 1   # 监控脚本靠退出码判断（2026-11-06 修：旧实现未安装也返回 0）
    fi
    # 服务停着 / 失败时也返回非零，并一起看门户（2026-11-13 修）：旧实现照样返回 0，拿 status
    # 做健康检查的脚本把挂掉的节点当成正常；门户是 Hy2 的鉴权后端，它挂了所有用户都连不上。
    local rc=0
    echo -e "\n${CYAN}--- Hysteria 2 运行状态 ---${PLAIN}"
    systemctl status hysteria-server --no-pager || rc=1
    echo -e "\n${CYAN}--- 门户（Hy2 鉴权后端）运行状态 ---${PLAIN}"
    systemctl status hysteria-portal --no-pager || rc=1
    return "$rc"
}

require_installed() {
    if [[ ! -f "$HY2_BIN" || ! -f "$HY2_CONFIG" ]]; then
        log_err "Hysteria 2 尚未安装，请先选择「1. 全新安装 Hysteria 2」。"
        return 1
    fi
}

# Teyir 控制台的整机流量超额停用是否生效中（门户在 portal.json 里记录）。
# 故障关闭：仅在首装完全不存在文件时判未停用；路径存在但为符号链接、非常规/不可读、
# 格式损坏、类型非法或缺少解析工具时，一律返回 0（判定停用并拦截拉起）。
traffic_suspended() {
    local _pj="$HY2_DIR/portal.json" _val="" _sz=""
    if [[ ! -e "$_pj" && ! -L "$_pj" ]]; then
        return 1
    fi
    [[ ! -L "$_pj" && -f "$_pj" && -r "$_pj" ]] || return 0
    if command -v python3 >/dev/null 2>&1 && python3 -I -c 'import json' >/dev/null 2>&1; then
        # declare -f 生成刷新回调时，条件里的 here-document 须使用命令组保留边界。
        if { python3 -I - "$_pj" 2>/dev/null <<'PYTRAFFICSUSP'
import json, os, stat, sys
p = sys.argv[1]
if os.path.islink(p):
    sys.exit(1)
fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 8 * 1024 * 1024:
        sys.exit(1)
    with os.fdopen(fd, 'rb') as fh:
        fd = -1
        raw = fh.read(8 * 1024 * 1024 + 1)
finally:
    if fd >= 0:
        os.close(fd)
if len(raw) > 8 * 1024 * 1024:
    sys.exit(1)
data = json.loads(raw.decode('utf-8'))
if not isinstance(data, dict):
    sys.exit(1)
ts = data.get('traffic_suspend')
if ts is None:
    sys.exit(0)
if not isinstance(ts, dict):
    sys.exit(1)
if 'suspended' not in ts or ts['suspended'] is False:
    sys.exit(0)
sys.exit(1)
PYTRAFFICSUSP
        }; then
            return 1
        fi
        return 0
    elif command -v jq >/dev/null 2>&1; then
        _sz="$(wc -c < "$_pj" 2>/dev/null | tr -d '[:space:]')" || return 0
        [[ "$_sz" =~ ^[0-9]+$ && "$_sz" -le 8388608 ]] || return 0
        _val="$(jq -r 'if type=="object" then if (.traffic_suspend == null) then "false" elif (.traffic_suspend|type)=="object" then if ((.traffic_suspend | has("suspended") | not) or (.traffic_suspend.suspended == false)) then "false" elif (.traffic_suspend.suspended == true) then "true" else "invalid" end else "invalid" end else "invalid" end' "$_pj" 2>/dev/null)" || return 0
        [[ "$_val" == "false" ]] && return 1
        return 0
    else
        return 0
    fi
}

refuse_if_suspended() {
    if traffic_suspended; then
        log_warn "本节点正因流量超额被 Teyir 控制台停用，手动拉起服务会绕过流量限额。"
        log_warn "请在控制台调整限额或等新计费周期，节点会自动恢复。"
        return 1
    fi
}

start_service() {
    require_installed || return 1
    refuse_if_suspended || return 1
    log_step "启动 Hysteria 2 服务..."
    # 先清失败计数（2026-11-12 修）：单元是 StartLimitBurst=5 / 300 秒，配置写坏时崩溃重启约
    # 50 秒就撞上限，修好配置后在菜单里启动 / 重启会被直接拒绝长达 5 分钟。
    systemctl reset-failed hysteria-server 2>/dev/null || true
    systemctl start hysteria-server || return 1
    # 与 restart_service 同理（2026-11-06 修）：Type=simple 下 start 一 fork 就返回 0，
    # 配置坏 / 端口被占时核心 0.1 秒后就退出，旧实现照报「已启动」。
    sleep 3
    if ! systemctl is-active --quiet hysteria-server; then
        log_err "Hysteria 2 启动后立即退出，最近日志："
        journalctl -u hysteria-server -n 15 --no-pager >&2 || true
        return 1
    fi
    log_info "已启动。"
    warn_if_portal_down
}

stop_service() {
    require_installed || return 1
    log_step "停止 Hysteria 2 服务..."
    # 看结果再报（2026-11-06 修）：stop 超时 / 失败时旧实现照报「已停止」，服务其实还在跑。
    if ! systemctl stop hysteria-server || systemctl is-active --quiet hysteria-server; then
        log_err "Hysteria 2 未能停止，请运行 'systemctl status hysteria-server' 查看原因。"
        return 1
    fi
    log_info "已停止。"
}

# 核心起来了但门户停着时提醒（2026-11-13 修）：门户是 Hy2 的鉴权后端，它停着用户照样连不上，
# 旧实现只报「已启动 / 已重启」，像是问题已经解决。只提醒、恒返回 0：它是 start / restart_service
# 的最后一句，非零会被核心升级当成重启失败而回滚。
warn_if_portal_down() {
    systemctl is-active --quiet hysteria-portal 2>/dev/null && return 0
    log_warn "门户（Hy2 鉴权后端）没有在运行，用户仍然连不上：请用菜单 15「重启门户」，"
    log_warn "或执行 systemctl restart hysteria-portal；原因看 journalctl -u hysteria-portal -e。"
    return 0
}

restart_service() {
    require_installed || return 1
    refuse_if_suspended || return 1
    log_step "重启 Hysteria 2 服务..."
    systemctl reset-failed hysteria-server 2>/dev/null || true   # 同 start_service
    systemctl restart hysteria-server || return 1
    # 单元是 Type=simple：restart 在进程 fork 出来时就返回 0（2026-11-03 修）。
    # 新核心不认配置、绑不上端口时约 0.1 秒后就退出，旧实现照样报「已重启」，
    # 核心升级随即删掉回滚副本。等几秒再确认它还活着。
    sleep 3
    if ! systemctl is-active --quiet hysteria-server; then
        log_err "Hysteria 2 启动后立即退出，最近日志："
        journalctl -u hysteria-server -n 15 --no-pager >&2 || true
        return 1
    fi
    log_info "已重启。"
    warn_if_portal_down
}

restart_portal() {
    require_installed || return 1
    log_step "重启门户（私密信息页 / Hy2 鉴权后端 / 控制台 API）..."
    systemctl reset-failed hysteria-portal 2>/dev/null || true   # 同 start_service
    systemctl restart hysteria-portal || return 1
    # 与 restart_service 同理确认还活着（2026-11-04 修）：Type=simple 下 restart 一 fork
    # 就返回成功，门户包半更新导致 import 失败时照报「已重启」—— 而门户是 Hy2 的
    # 鉴权后端，它起不来所有用户都连不上。
    sleep 3
    if ! systemctl is-active --quiet hysteria-portal; then
        log_err "门户启动后立即退出（Hy2 用户此时无法鉴权），最近日志："
        journalctl -u hysteria-portal -n 15 --no-pager >&2 || true
        return 1
    fi
    log_info "已重启。"
}

# 接入 Teyir 控制台要填的四项，和网页上「接入 TEYIR 控制台」卡片里的一致。
show_teyir_access() {
    require_installed || return 1
    local access="$HY2_DIR/portal-access.json"
    if [[ -L "$access" ]]; then
        log_err "门户凭据文件 ${access} 不允许为符号链接。"
        return 1
    fi
    [[ -f "$access" ]] || { log_err "未找到门户凭据文件 ${access}。"; return 1; }
    # 与 info 同一处理（2026-11-06 修）：文件损坏时给出可操作的提示，而不是一句 jq 解析错误。
    if ! jq -e 'type == "object"' "$access" >/dev/null 2>&1; then
        log_err "门户凭据文件 ${access} 已损坏，执行 bash install.sh refresh-page 可重建。"
        return 1
    fi
    local url uname upwd key
    url="$(jq -r '.url // ""' "$access")"
    uname="$(jq -r '.username // ""' "$access")"
    upwd="$(jq -r '.password // ""' "$access")"
    key="$(jq -r '.api_key // ""' "$access")"
    printf '\n%b------------ 接入 Teyir 控制台 ------------%b\n' "$CYAN" "$PLAIN"
    printf '门户地址 url     : %b%s%b\n' "$GREEN" "$url" "$PLAIN"
    printf '门户用户名       : %b%s%b\n' "$GREEN" "$uname" "$PLAIN"
    printf '门户密码         : %b%s%b\n' "$GREEN" "$upwd" "$PLAIN"
    if [[ -n "$key" ]]; then
        printf 'API Key (Bearer) : %b%s%b\n' "$GREEN" "$key" "$PLAIN"
    else
        printf 'API Key (Bearer) : %b（未找到 API Key，请重新执行第 1 项或第 4 项安装）%b\n' "$YELLOW" "$PLAIN"
    fi
    printf '%b--------------------------------------------%b\n' "$CYAN" "$PLAIN"
    printf '%b以上是节点的管理凭据，请勿外传。%b\n' "$YELLOW" "$PLAIN"
}

view_logs() {
    require_installed || return 1
    # 门户日志一起看（2026-11-13 修）：门户是 Hy2 的鉴权后端，用户连不上时原因常在它那边
    # （鉴权失败、收回失败、计量异常），旧实现只跟核心的日志，还得另外手敲命令。
    echo -e "${CYAN}正在查看 Hysteria 2 与门户（鉴权后端）的实时日志 (Ctrl+C 退出日志并返回菜单)...${PLAIN}"
    journalctl -u hysteria-server -u hysteria-portal -f -n 50
}

uninstall_all() {
    # ⚠️ 先问主确认，再问 AWG（2026-10-09 修）：
    #   原顺序是先问「是否一并卸载 AmneziaWG」。于是用户对第一个破坏性问题
    #   回答 n、第二个也回答 n，退出 —— 却已经对一个他根本不想动的组件
    #   做了表态；而且两个 read 都没有 || true，EOF 会中断在提问中间。
    #   现在：主确认在前，只有确实要卸载时才追问 AWG。
    local awg_confirm="N"
    local confirm="N"
    read -rp "确定要彻底卸载 Hysteria 2 服务及所有配置文件吗？[y/N]: " confirm || true
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        log_info "已取消卸载。"
        return 0
    fi
    if [[ -f "$AWG_SERVICE" || -f "$AWG_CONFIG" ]]; then
        echo ""
        log_warn "检测到本机还安装了 AmneziaWG。"
        log_warn "回答 y 会一并删除 AmneziaWG 引擎与**全部客户端配置**（不可恢复）。"
        read -rp "是否也要一并卸载 AmneziaWG？[y/N]: " awg_confirm || true
    fi

    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        acquire_installer_core_lock || return 1
        trap 'if declare -F release_installer_core_lock >/dev/null 2>&1; then release_installer_core_lock; fi; trap - RETURN' RETURN
        log_step "正在停止并删除系统服务..."
        systemctl stop hysteria-server 2>/dev/null || true
        systemctl disable hysteria-server 2>/dev/null || true
        systemctl disable --now hysteria-portal 2>/dev/null || true
        local preserve_gost_config=0
        if [[ -f /etc/systemd/system/gost.service ]] \
                && { [[ ! -f "$HY2_DIR/.hy2-gost-owned" ]] ||
                     ! grep -qF 'ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s' \
                         /etc/systemd/system/gost.service; }; then
            preserve_gost_config=1
        fi
        if [[ -f "$HY2_DIR/.hy2-gost-owned" && -f /etc/systemd/system/gost.service ]] \
                && grep -qF 'ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s' \
                    /etc/systemd/system/gost.service; then
            systemctl disable --now gost 2>/dev/null || true
            rm -f /etc/systemd/system/gost.service /usr/local/bin/gost /usr/local/lib/hy2-gost-selfcheck
        fi
        # 只卸载门户安装的 Xray：独立部署的服务/二进制属于宿主机，
        # 以该门户专属 ExecStart 识别所有权，即使 xray.json 已损坏/丢失也需清理单元。
        local managed_xray=0 managed_anytls=0 managed_tuic=0
        if [[ -f /etc/systemd/system/xray.service ]] \
                && [[ ! -L /etc/systemd/system/xray.service ]] \
                && grep -qF 'ExecStart=/usr/local/bin/xray run -c /etc/hysteria/xray.json' \
                    /etc/systemd/system/xray.service; then
            managed_xray=1
            systemctl disable --now xray 2>/dev/null || true
            rm -f /etc/systemd/system/xray.service
            if [[ ! -L /usr/local/bin/xray ]]; then
                rm -f /usr/local/bin/xray
            fi
        fi
        # AnyTLS / TUIC 的 sing-box 同样由门户安装，配置在 /etc/hysteria/{anytls,tuic}.json。
        # 仅当本项目的 systemd 单元存在且非符号链接时才清理单元；删除共享二进制前额外排查宿主机
        # 第三方 sing-box.service 或其他引用 /usr/local/bin/sing-box 的单元，存在即保留二进制。
        local sb_unit sb_config managed_singbox=0
        for sb_unit in hy2-anytls hy2-tuic; do
            sb_config="/etc/hysteria/${sb_unit#hy2-}.json"
            if [[ ! -L "/etc/systemd/system/${sb_unit}.service" && -f "/etc/systemd/system/${sb_unit}.service" ]] \
                    && grep -qF "ExecStart=/usr/local/bin/sing-box run -c ${sb_config}" \
                        "/etc/systemd/system/${sb_unit}.service"; then
                managed_singbox=1
                [[ "$sb_unit" == "hy2-anytls" ]] && managed_anytls=1
                [[ "$sb_unit" == "hy2-tuic" ]] && managed_tuic=1
                systemctl disable --now "$sb_unit" 2>/dev/null || true
                rm -f "/etc/systemd/system/${sb_unit}.service"
            fi
        done
        if [[ "$managed_singbox" == 1 ]]; then
            local _sb_in_use_by_third_party=0 _sb_dir="" _sb_svc="" _sb_base=""
            for _sb_dir in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
                [[ -d "$_sb_dir" ]] || continue
                for _sb_svc in "$_sb_dir"/*.service; do
                    [[ -e "$_sb_svc" || -L "$_sb_svc" ]] || continue
                    _sb_base="${_sb_svc##*/}"
                    if [[ "$_sb_base" == "hy2-anytls.service" || "$_sb_base" == "hy2-tuic.service" ]]; then
                        continue
                    fi
                    if [[ "$_sb_base" == "sing-box.service" ]]; then
                        _sb_in_use_by_third_party=1
                        break 2
                    fi
                    if [[ -f "$_sb_svc" ]] && grep -qF '/usr/local/bin/sing-box' "$_sb_svc" 2>/dev/null; then
                        _sb_in_use_by_third_party=1
                        break 2
                    fi
                done
            done
            if [[ "$_sb_in_use_by_third_party" == 1 ]]; then
                if declare -F log_warn >/dev/null 2>&1; then
                    log_warn "检测到宿主机存在其他 sing-box 服务单元或引用 /usr/local/bin/sing-box，已保留共享二进制。"
                else
                    echo "警告: 检测到宿主机存在其他 sing-box 服务单元或引用 /usr/local/bin/sing-box，已保留共享二进制。" >&2
                fi
            elif [[ ! -L /usr/local/bin/sing-box ]]; then
                rm -f /usr/local/bin/sing-box
            fi
        fi
        # 只有 systemd unit 确认为本安装器生成，才停用/删除 WARP 资产。
        # wireproxy 是共享二进制路径；不能把管理员原有服务误当成 Hy2 资产。
        local managed_wireproxy=0
        if [[ -f "$HY2_DIR/.hy2-warp-owned" && ! -L /etc/systemd/system/wireproxy.service && -f /etc/systemd/system/wireproxy.service ]] \
                && grep -qF 'ExecStart=/usr/local/bin/wireproxy -c /etc/wireguard/wp.conf' \
                    /etc/systemd/system/wireproxy.service; then
            managed_wireproxy=1
            systemctl disable --now wireproxy 2>/dev/null || true
            rm -f -- /etc/systemd/system/wireproxy.service /etc/wireguard/wp.conf
            rm -f -- /usr/local/bin/wireproxy /usr/local/bin/hy2-warp-watchdog.sh
            if [[ ! -L /usr/local/bin/wgcf && ( -f "$HY2_DIR/.hy2-wgcf-owned" || -f "$HY2_DIR/.hy2-warp-owned" ) ]]; then
                rm -f -- /usr/local/bin/wgcf
            fi
        elif [[ -f "$HY2_DIR/.hy2-warp-owned" && ! -e /etc/systemd/system/wireproxy.service ]]; then
            # WARP 安装中途失败（wgcf 注册被限流等）：所有权标记已写、服务单元还没写。
            # 二进制是本工具下载的（标记只在装好可信 wireproxy 后才写），一并清掉，
            # 否则卸载后永久残留（2026-11-04 修）。
            rm -f -- /usr/local/bin/wireproxy
            if [[ ! -L /usr/local/bin/wgcf ]]; then
                rm -f -- /usr/local/bin/wgcf
            fi
            managed_wireproxy=1
        elif [[ -f "$HY2_DIR/.hy2-wgcf-owned" && ! -L /usr/local/bin/wgcf ]]; then
            rm -f -- /usr/local/bin/wgcf
        fi
        if [[ "$managed_wireproxy" == 1 ]]; then
            systemctl disable --now hy2-warp-watchdog.timer 2>/dev/null || true
            systemctl disable --now hy2-warp-watchdog.service 2>/dev/null || true
        fi
        # 证书自愈单元必须匹配本安装器模板，不能因同名删除管理员服务；逐一核验非符号链接并独立清理，杜绝缺任一单元时定时任务与脚本永久残留。
        local selfheal_unit selfheal_removed=0 _sh_unit_path="" _sh_owned=0
        for selfheal_unit in timer path service; do
            _sh_unit_path="/etc/systemd/system/hy2-cert-selfheal.${selfheal_unit}"
            _sh_owned=0
            if [[ ! -L "$_sh_unit_path" && -f "$_sh_unit_path" ]]; then
                case "$selfheal_unit" in
                    timer)
                        grep -qF 'Unit=hy2-cert-selfheal.service' "$_sh_unit_path" \
                            && grep -qF 'OnUnitActiveSec=30min' "$_sh_unit_path" && _sh_owned=1
                        ;;
                    path)
                        grep -qF 'Unit=hy2-cert-selfheal.service' "$_sh_unit_path" \
                            && grep -qF 'PathChanged=' "$_sh_unit_path" && _sh_owned=1
                        ;;
                    service)
                        grep -qF 'ExecStart=/usr/local/bin/hy2-cert-selfheal.sh' "$_sh_unit_path" && _sh_owned=1
                        ;;
                esac
            fi
            if [[ "$_sh_owned" == 1 ]]; then
                systemctl disable --now "hy2-cert-selfheal.${selfheal_unit}" 2>/dev/null || true
                rm -f "/etc/systemd/system/hy2-cert-selfheal.${selfheal_unit}"
                selfheal_removed=1
            fi
        done
        if [[ ! -L /usr/local/bin/hy2-cert-selfheal.sh && -f /usr/local/bin/hy2-cert-selfheal.sh ]] \
                && { [[ "$selfheal_removed" == 1 ]] \
                     || grep -qF 'portal.py" selfheal ' /usr/local/bin/hy2-cert-selfheal.sh; }; then
            rm -f -- /usr/local/bin/hy2-cert-selfheal.sh
        fi
        rm -f /etc/systemd/system/hysteria-portal.service
        if [[ "$managed_wireproxy" == 1 ]]; then
            rm -f /etc/systemd/system/hy2-warp-watchdog.service
            rm -f /etc/systemd/system/hy2-warp-watchdog.timer
        fi
        # 只移除可识别为安装器生成的 Nginx ACME challenge site；兼容旧版本
        # 尚未写 owner marker 的配置，同时检查模板特征，绝不按文件名前缀盲删。
        local nginx_conf nginx_domain nginx_removed=0
        for nginx_conf in /etc/nginx/conf.d/hy2-acme-*.conf; do
            [[ -f "$nginx_conf" && ! -L "$nginx_conf" ]] || continue
            nginx_domain="${nginx_conf##*/hy2-acme-}"
            nginx_domain="${nginx_domain%.conf}"
            ( export LC_ALL=C; [[ "$nginx_domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] ) || continue
            if grep -qF "由 hysteria2-installer 生成：只用于 Let's Encrypt 签发与续期 ${nginx_domain}" "$nginx_conf" \
                    && grep -qF "server_name ${nginx_domain};" "$nginx_conf" \
                    && grep -qF 'root /var/lib/hy2-acme-webroot;' "$nginx_conf" \
                    && grep -qF 'return 404;' "$nginx_conf"; then
                rm -f "$nginx_conf"
                rm -f "$HY2_DIR/.hy2-nginx-acme-${nginx_domain}.owned"
                nginx_removed=1
            fi
        done
        # 验证站点删了，它们共用的 webroot 也一并删掉（2026-11-04 修）；
        # 还有别的配置引用它（机主留下的非本工具站点）就保留。
        if [[ "$nginx_removed" == 1 ]]                 && ! grep -rqsF '/var/lib/hy2-acme-webroot' /etc/nginx 2>/dev/null; then
            rm -rf /var/lib/hy2-acme-webroot
        fi
        if [[ "$nginx_removed" == 1 ]] && command -v nginx >/dev/null 2>&1; then
            nginx -t >/dev/null 2>&1 && { systemctl reload nginx >/dev/null 2>&1 || nginx -s reload >/dev/null 2>&1; } || true
        fi
        # 撤掉安装器登记的 acme.sh 续期（2026-11-03 修）：签发时 --install-cert 把证书
        # 写进 ${HY2_CERT_DIR}/acme-<域名>.crt，并登记 reloadcmd。不撤的话 acme.sh 的 cron
        # 卸载后照样续期：Nginx 验证站点已删就每次报错，DNS API 方式则续期成功、又把
        # /etc/hysteria/cert 建回来。只处理 HY2_CERT_DIR 里有对应证书的域名；
        # acme.sh 自己的证书与账户不动（--remove 只是不再续期）。
        local acme_cert acme_domain acme_home="$HOME/.acme.sh" acme_bin="$HOME/.acme.sh/acme.sh"
        if [[ ! -L "$acme_home" && -d "$acme_home" && ! -L "$acme_bin" && -f "$acme_bin" && -x "$acme_bin" ]]; then
            local -a _acme_domains=()
            for acme_cert in "$HY2_CERT_DIR"/acme-*.crt; do
                [[ -f "$acme_cert" && ! -L "$acme_cert" ]] || continue
                acme_domain="${acme_cert##*/acme-}"
                acme_domain="${acme_domain%.crt}"
                is_valid_domain "$acme_domain" || continue
                _acme_domains+=("$acme_domain")
            done
            if [[ "${#_acme_domains[@]}" -gt 0 ]]; then
                local _acme_safe=1
                # 闸门一：离线属主与写位硬核验（拒绝非属主、全局可写 0o002 及超级用户同组可写 0o020）。
                if command -v python3 >/dev/null 2>&1 && python3 -I -c 'import os, stat' >/dev/null 2>&1; then
                    if ! _hy2_local_files_safe "$acme_home" "$acme_bin"; then
                        _acme_safe=0
                        if declare -F log_warn >/dev/null 2>&1; then
                            log_warn "检测到 ${acme_bin} 或其目录属主/权限不安全，已跳过 acme.sh 续期注销以防提权执行。"
                        else
                            echo "警告: 检测到 ${acme_bin} 或其目录属主/权限不安全，已跳过 acme.sh 续期注销。" >&2
                        fi
                    fi
                elif command -v id >/dev/null 2>&1 && command -v stat >/dev/null 2>&1; then
                    local _my_uid="" _st_p _st_u="" _st_m="" _st_oct=0
                    _my_uid="$(id -u 2>/dev/null || true)"
                    for _st_p in "$acme_home" "$acme_bin"; do
                        read -r _st_u _st_m < <(stat -c '%u %a' -- "$_st_p" 2>/dev/null || stat -f '%u %Lp' -- "$_st_p" 2>/dev/null || echo "")
                        if [[ -z "$_my_uid" || -z "$_st_u" || ! "$_st_m" =~ ^[0-7]{3,4}$ ]]; then
                            _acme_safe=0
                            break
                        fi
                        _st_oct=$(( 8#$_st_m ))
                        if (( (_st_oct & 8#002) != 0 )); then
                            _acme_safe=0
                            break
                        fi
                        if [[ "$_my_uid" == "0" ]]; then
                            if [[ "$_st_u" != "0" ]] || (( (_st_oct & 8#020) != 0 )); then
                                _acme_safe=0
                                break
                            fi
                        elif [[ "$_st_u" != "0" && "$_st_u" != "$_my_uid" ]]; then
                            _acme_safe=0
                            break
                        fi
                    done
                    if [[ "$_acme_safe" != 1 ]]; then
                        if declare -F log_warn >/dev/null 2>&1; then
                            log_warn "检测到 ${acme_bin} 或其目录属主/权限不安全，已跳过 acme.sh 续期注销以防提权执行。"
                        else
                            echo "警告: 检测到 ${acme_bin} 或其目录属主/权限不安全，已跳过 acme.sh 续期注销。" >&2
                        fi
                    fi
                else
                    _acme_safe=0
                    if declare -F log_warn >/dev/null 2>&1; then
                        log_warn "缺少权限核验工具，出于安全原因已跳过 acme.sh 续期注销。"
                    else
                        echo "警告: 缺少权限核验工具，出于安全原因已跳过 acme.sh 续期注销。" >&2
                    fi
                fi
                # 闸门二：存在官方固定提交哈希校验函数时，在子壳中核验通过才执行 acme.sh（避免破坏外层 RETURN 锁释放陷阱）。
                if [[ "$_acme_safe" == 1 ]] && declare -F hy2_acme_verify_existing >/dev/null 2>&1; then
                    if ! ( hy2_acme_verify_existing "$acme_home" ); then
                        _acme_safe=0
                        if declare -F log_warn >/dev/null 2>&1; then
                            log_warn "检测到现有 acme.sh 未通过官方固定哈希核验，已跳过续期注销（不阻断后续卸载清理）。"
                        else
                            echo "警告: 检测到现有 acme.sh 未通过官方固定哈希核验，已跳过续期注销。" >&2
                        fi
                    fi
                fi
                if [[ "$_acme_safe" == 1 ]]; then
                    for acme_domain in "${_acme_domains[@]}"; do
                        "$acme_bin" --remove -d "$acme_domain" --ecc >/dev/null 2>&1 || true
                    done
                fi
            fi
        fi
        # 本工具装的 acme.sh 续期定时器（无 cron 的机器）：对 .timer 与 .service 分别独立核验
        # 非符号链接、常规文件及 (hysteria2-installer) 归属标记，杜绝 .service 独立残留或软链误删。
        if [[ ! -L /etc/systemd/system/hy2-acme-renew.timer ]] \
                && [[ -f /etc/systemd/system/hy2-acme-renew.timer ]] \
                && grep -qF '(hysteria2-installer)' /etc/systemd/system/hy2-acme-renew.timer 2>/dev/null; then
            systemctl disable --now hy2-acme-renew.timer >/dev/null 2>&1 || true
            rm -f -- /etc/systemd/system/hy2-acme-renew.timer
        fi
        if [[ ! -L /etc/systemd/system/hy2-acme-renew.service ]] \
                && [[ -f /etc/systemd/system/hy2-acme-renew.service ]] \
                && grep -qF '(hysteria2-installer)' /etc/systemd/system/hy2-acme-renew.service 2>/dev/null; then
            systemctl disable --now hy2-acme-renew.service >/dev/null 2>&1 || true
            rm -f -- /etc/systemd/system/hy2-acme-renew.service
        fi
        # 证书续期托管重载脚本：仅在非符号链接常规文件且含本工具唯一归属标记时清理。
        if [[ ! -L /usr/local/bin/hy2-cert-reload.sh ]] \
                && [[ -f /usr/local/bin/hy2-cert-reload.sh ]] \
                && grep -qF '# managed by hysteria2-installer (hy2-cert-reload)' /usr/local/bin/hy2-cert-reload.sh 2>/dev/null; then
            rm -f -- /usr/local/bin/hy2-cert-reload.sh
        fi
        # 仅删除首次安装时存在 marker 的安装器资产；旧版没有 marker 时保留，避免误删用户文件。
        if [[ -f "$HY2_DIR/.hy2-installer-owned" \
                && -f /etc/sysctl.d/99-hysteria2.conf && ! -L /etc/sysctl.d/99-hysteria2.conf ]] \
                && grep -qF '(由 hysteria2-installer 自动生成)' /etc/sysctl.d/99-hysteria2.conf; then
            rm -f /etc/sysctl.d/99-hysteria2.conf
        fi
        # 门户「BBR 加速」写的两个文件：首行有归属标记才删（2026-11-03 修，标记见
        # portal.py BBR_FILE_MARKER）。没有标记的是旧版门户或用户自己写的，保留。
        local bbr_file
        for bbr_file in /etc/modules-load.d/bbr.conf /etc/sysctl.d/99-bbr.conf; do
            if [[ -f "$bbr_file" && ! -L "$bbr_file" ]] && [[ "$(head -n 1 "$bbr_file" 2>/dev/null || true)" == '# 由 hysteria2-installer 门户生成（BBR）' ]]; then
                rm -f "$bbr_file"
            fi
        done
        clear_all_hopping_rules
        # 机主自己的 gost / 独立协议服务 / 保留中的 AWG 端口均不得误删。
        local keep_awg_port=""
        if [[ ! "$awg_confirm" =~ ^[Yy]$ && ! -L "${AWG_META_FILE:-}" && -f "${AWG_META_FILE:-}" ]]; then
            keep_awg_port="$(jq -r 'if type=="object" then (.port // empty | tostring) else empty end' "$AWG_META_FILE" 2>/dev/null || true)"
            is_valid_port "$keep_awg_port" || keep_awg_port=""
        fi
        if [[ "$preserve_gost_config" == 1 ]]; then
            close_installer_ports 0 "$managed_xray" "$managed_anytls" "$managed_tuic" "$keep_awg_port"
        else
            close_installer_ports 1 "$managed_xray" "$managed_anytls" "$managed_tuic" "$keep_awg_port"
        fi
        rm -f "$HY2_SERVICE"
        if [[ ! -L "$HY2_LOG_DROPIN" && -f "$HY2_LOG_DROPIN" ]] && grep -qF '由 hysteria2-installer 生成' "$HY2_LOG_DROPIN"; then
            rm -f -- "$HY2_LOG_DROPIN"
            rmdir -- "${HY2_LOG_DROPIN%/*}" 2>/dev/null || true
        fi
        systemctl daemon-reload

        log_step "清理二进制与配置目录..."
        rm -f -- "$HY2_BIN"
        # 保留持锁 inode：删除它后并发安装器可能新建另一个锁文件并越过当前卸载。
        # 防误删守卫：拒绝符号链接、空串、根目录、顶层系统目录与含 .. 的路径。
        if [[ -L "$HY2_DIR" ]]; then
            log_err "拒绝清理符号链接目录 HY2_DIR='$HY2_DIR'。"
            return 1
        fi
        local _bs='\'
        local _hy2_clean="$HY2_DIR"
        while [[ "$_hy2_clean" == */ && "$_hy2_clean" != "/" ]]; do _hy2_clean="${_hy2_clean%/}"; done
        if [[ -z "$_hy2_clean" || "$_hy2_clean" == "/" || "$_hy2_clean" == */.. || "$_hy2_clean" == */../* \
                || "$_hy2_clean" == *"${_bs}..${_bs}"* || "$_hy2_clean" == *"${_bs}.." ]] \
                || ! ( export LC_ALL=C; [[ "$_hy2_clean" =~ ^/[^/]+/[^/]+ || "$_hy2_clean" =~ ^[A-Za-z]:[/\\][^/\\]+[/\\].+ ]] ); then
            log_err "拒绝清理非法目录 HY2_DIR='$HY2_DIR'。"
            return 1
        fi
        local hy2_path
        for hy2_path in "$HY2_DIR"/* "$HY2_DIR"/.[!.]* "$HY2_DIR"/..?*; do
            [[ -e "$hy2_path" || -L "$hy2_path" ]] || continue
            [[ "$hy2_path" == "$HY2_DIR/.core-operation.lock" ]] && continue
            if [[ "$preserve_gost_config" == 1 \
                    && ( "$hy2_path" == "$HY2_DIR/gost.yml" || "$hy2_path" == "$HY2_DIR/gost-cert" ) ]]; then
                continue
            fi
            rm -rf -- "$hy2_path"
        done
        # 只删 wgcf / wireproxy 自己的文件：/etc/wireguard 是系统 WireGuard 的公共目录，
        # 机主自己的 wg0.conf 之类不能被一并删掉。目录空了才移除。
        if [[ "$managed_wireproxy" == 1 ]]; then
            rm -f /etc/wireguard/wgcf-account.toml /etc/wireguard/wgcf.conf \
                  /etc/wireguard/wgcf-profile.conf /etc/wireguard/wp.conf
            rmdir /etc/wireguard 2>/dev/null || true
        fi

        # AmneziaWG 清理（按上面的确认结果决定）
        if [[ "$awg_confirm" =~ ^[Yy]$ ]]; then
            log_step "正在卸载 AmneziaWG..."
            awg_ensure_ctl 2>/dev/null || true
            trap 'if declare -F release_installer_core_lock >/dev/null 2>&1; then release_installer_core_lock; fi; trap - RETURN' RETURN
            # 控制工具卸载失败时（停不下来 / 禁用失败）它会刻意保留全部资产并退出非零。
            # 旧实现吞掉退出码、删掉控制工具、照报「已卸载」：AWG 实际还在跑，
            # 却没了管理它的工具（2026-11-03 修）。
            local awg_uninstall_failed=0 awg_uninstall_log=""
            if [[ -x "$AWG_CTL_BIN" ]]; then
                if ! awg_uninstall_log="$("$AWG_CTL_BIN" uninstall 2>&1)"; then
                    awg_uninstall_failed=1
                else
                    rm -f "$AWG_CTL_BIN"
                fi
            else
                # 控制工具不可用时的兜底清理：停服或禁自启失败时保留服务单元与配置资产，路径守卫拦截反斜杠穿越并加 --。
                local _awg_was_active=0 _awg_enabled_state="" _awg_unit_absent=0
                systemctl is-active --quiet amneziawg-server 2>/dev/null && _awg_was_active=1 || true
                _awg_enabled_state="$(systemctl is-enabled amneziawg-server 2>/dev/null || true)"
                if [[ "$_awg_was_active" == 0 && ! -e "$AWG_SERVICE" && ( "$_awg_enabled_state" == "not-found" || -z "$_awg_enabled_state" ) ]]; then
                    _awg_unit_absent=1
                fi
                if [[ "$_awg_unit_absent" == 0 ]]; then
                    if ! awg_uninstall_log="$(systemctl disable --now amneziawg-server 2>&1)"; then
                        awg_uninstall_failed=1
                    fi
                fi
                if [[ "$awg_uninstall_failed" != 1 ]]; then
                    [[ ! -L "$AWG_SERVICE" ]] && rm -f -- "$AWG_SERVICE"
                    local _awg_bs='\'
                    local _awg_clean="${AWG_DIR:-}"
                    while [[ "$_awg_clean" == */ && "$_awg_clean" != "/" ]]; do _awg_clean="${_awg_clean%/}"; done
                    while [[ "$_awg_clean" == *"$_awg_bs" && ${#_awg_clean} -gt 1 ]]; do _awg_clean="${_awg_clean%"$_awg_bs"}"; done
                    local _awg_norm="${_awg_clean//"$_awg_bs"//}"
                    if [[ ! -L "$AWG_DIR" && -n "$_awg_clean" && "$_awg_clean" != "/" \
                            && "$_awg_norm" != ".." && "$_awg_norm" != ../* \
                            && "$_awg_norm" != */.. && "$_awg_norm" != */../* ]] \
                            && ( export LC_ALL=C; [[ "$_awg_clean" =~ ^/[^/]+/[^/]+ || "$_awg_clean" =~ ^[A-Za-z]:[/\\][^/\\]+[/\\].+ ]] ); then
                        rm -rf -- "$AWG_DIR"
                    else
                        log_err "拒绝清理非法目录 AWG_DIR='${AWG_DIR:-}'。"
                    fi
                    systemctl daemon-reload 2>/dev/null || true
                fi
            fi
            if [[ "$awg_uninstall_failed" == 1 ]]; then
                log_err "AmneziaWG 卸载失败，服务与客户端配置已保留，控制工具 ${AWG_CTL_BIN} 未删除："
                printf '%s\n' "$awg_uninstall_log" | tail -n 5 >&2
            else
                log_info "AmneziaWG 已卸载。"
            fi
        elif [[ -f "$AWG_CONFIG" ]]; then
            log_info "已保留 AmneziaWG（如需卸载：主菜单选 8，或执行 hy2-awgctl uninstall）。"
        fi

        log_info "Hysteria 2 已彻底卸载完成！"
        if declare -F release_installer_core_lock >/dev/null 2>&1; then
            release_installer_core_lock
        fi
    else
        log_info "已取消卸载。"
    fi
}

# 主控制台菜单
# 菜单里每个动作都放进子 shell 里跑（子 shell 内重新打开 set -e，出错照样立刻停）。
# 原来动作直接跑在菜单所在的 shell 里，set -e 让任何一步失败都把整个脚本带走
# （没装时选 3、服务启动失败、WARP/GOST 下载失败、拿不到公网 IP……），
# 用户直接被甩回 shell。现在失败只结束这一次操作，提示后回到菜单。
run_action() {
    local rc=0
    set +e
    ( set -e; "$@" )
    rc=$?
    set -e
    if (( rc == 130 )); then
        log_warn "操作已中断，已返回主菜单。已完成的步骤不会回滚。"
    elif (( rc != 0 )); then
        log_err "操作未完成（退出码 ${rc}），请查看上面的报错。已返回主菜单。"
    fi
    return 0
}

# 已装机时重装 / 改配置：默认沿用现有门户（登录凭据、API Key、订阅地址、全部用户），
# 否则 Teyir 控制台保存的凭据全部失效、控制台开的用户与代理服务全部丢失。
ask_preserve_portal() {
    PRESERVE_PORTAL=0
    # 只看 portal.json（2026-11-04 修）：portal-access.json 缺失时 adopt 会重建它；旧条件
    # 要求两个都在，凭据文件一丢就连问都不问、直接走 prepare，token / API Key 全换、子账号清空。
    [[ -f "$HY2_DIR/portal.json" ]] || return 0
    echo
    echo -e "${YELLOW}是否沿用现有门户？${PLAIN}（登录凭据、API Key、订阅地址、全部用户与代理服务保持不变）"
    echo -e "  已接入 Teyir 控制台或已给客户发过订阅的节点，请务必选 Y。"
    local keep=""
    read -rp "沿用现有门户？[Y/n]: " keep || true
    if [[ "$keep" =~ ^[Nn]$ ]]; then
        log_warn "将重建门户：门户凭据、API Key、订阅地址都会换新，除机主外的用户会被清空。"
    else
        PRESERVE_PORTAL=1
    fi
}

_INSTALLER_CORE_LOCK_FD=""

release_installer_core_lock() {
    if [[ -n "${_INSTALLER_CORE_LOCK_FD:-}" ]]; then
        { exec {_INSTALLER_CORE_LOCK_FD}>&-; } 2>/dev/null || true
        _INSTALLER_CORE_LOCK_FD=""
    fi
}

acquire_installer_core_lock() {
    if [[ -L "$HY2_DIR" ]]; then
        log_err "配置目录不得为符号链接: ${HY2_DIR}"
        return 1
    fi
    mkdir -p "$HY2_DIR" || return 1
    if [[ -n "${_INSTALLER_CORE_LOCK_FD:-}" ]]; then
        release_installer_core_lock
    fi
    local lock_fd _lock_file="${HY2_DIR}/.core-operation.lock" _old_umask=""
    if [[ -L "$_lock_file" ]]; then
        log_err "核心操作锁路径不得为符号链接: ${_lock_file}"
        return 1
    fi
    _old_umask="$(umask)"
    umask 077
    exec {lock_fd}>>"$_lock_file" || {
        umask "$_old_umask"
        log_err "无法创建核心操作锁。"; return 1; }
    umask "$_old_umask"
    if ! flock -n "$lock_fd"; then
        { exec {lock_fd}>&-; } 2>/dev/null || true
        log_err "门户正在修改节点核心，等待完成后重试。"
        return 1
    fi
    _INSTALLER_CORE_LOCK_FD="$lock_fd"
}

# 启动失败时回滚端口跳跃规则与持久化单元：存在有效旧端口与旧跳跃区间则恢复旧规则，否则清理本次新规则。
_rollback_port_hopping() {
    local old_listen="${1:-}" old_hop="${2:-}" old_s="" old_e=""
    if [[ "$old_hop" =~ ^([1-9][0-9]{0,4})-([1-9][0-9]{0,4})$ ]]; then
        old_s="${BASH_REMATCH[1]}"
        old_e="${BASH_REMATCH[2]}"
    fi
    if is_valid_port "$old_listen" && is_valid_port "$old_s" && is_valid_port "$old_e" && (( 10#$old_s <= 10#$old_e )); then
        log_warn "服务启动失败，正在回滚端口跳跃规则至旧配置 (${old_s}-${old_e} -> ${old_listen})..."
        setup_iptables_port_hopping "$old_listen" "$old_s" "$old_e" || log_warn "回滚旧端口跳跃规则失败，请手工核查 iptables 与 hy2-iptables.service。"
    else
        clear_all_hopping_rules || true
    fi
}

# 延迟端口跳跃降级补偿：当延迟调用的 setup_iptables_port_hopping 因内核或工具限制跳过跳跃时，
# 立即原子清空元数据中的 hop_port_range、刷新门户移除订阅中的 mport，并仅回收刚放行的跳跃端口区间防火墙规则。
_reconcile_skipped_port_hopping() {
    local planned_hop="${1:-}" _lo="" _hi="" _meta_tmp=""
    local _ufw_on=0 _fwd_on=0 _ipt_deleted=0 _ipt="" _del_try=0
    local _nft_rs="" _nft_hits="" _nft_hit="" _nft_fam="" _nft_tbl="" _nft_chain="" _nft_hdl=""

    if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        trap 'rm -f -- "${_meta_tmp:-}"; trap - RETURN' RETURN
        _meta_tmp="$(umask 077; mktemp "${HY2_META_FILE}.XXXXXX")" || _meta_tmp=""
        if [[ -n "$_meta_tmp" ]] && jq '.hop_port_range = ""' "$HY2_META_FILE" > "$_meta_tmp" 2>/dev/null \
                && [[ -s "$_meta_tmp" ]] && chmod 600 "$_meta_tmp" && mv -f "$_meta_tmp" "$HY2_META_FILE"; then
            _meta_tmp=""
            log_info "已清空客户端元数据中的端口跳跃区间，防止下发不可达的跳跃配置。"
        else
            rm -f -- "${_meta_tmp:-}"
            _meta_tmp=""
            log_warn "清理客户端元数据中的端口跳跃区间失败，请检查 ${HY2_META_FILE}。"
        fi
        trap - RETURN
    fi

    if [[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]] && declare -F refresh_portal >/dev/null 2>&1; then
        refresh_portal || log_warn "端口跳跃降级后刷新门户失败，请稍后手动执行刷新信息页同步移除 mport。"
    fi

    if [[ "$planned_hop" =~ ^([1-9][0-9]{0,4})-([1-9][0-9]{0,4})$ ]]; then
        _lo="${BASH_REMATCH[1]}"
        _hi="${BASH_REMATCH[2]}"
    fi
    if ! is_valid_port "$_lo" || ! is_valid_port "$_hi" || (( 10#$_lo > 10#$_hi )); then
        return 0
    fi

    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
        _ufw_on=1
        ufw delete allow "${_lo}:${_hi}/udp" >/dev/null 2>&1 || true
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
        _fwd_on=1
        if firewall-cmd --remove-port="${_lo}-${_hi}/udp" --permanent >/dev/null 2>&1; then
            firewall-cmd --reload >/dev/null 2>&1 || true
        fi
    fi
    if [[ "$_ufw_on" == "0" && "$_fwd_on" == "0" ]]; then
        if command -v nft >/dev/null 2>&1 && _nft_rs="$(nft -a list ruleset 2>/dev/null)"; then
            _nft_hits="$(awk -v rng="${_lo}-${_hi}" '
                /^table / { tbl=$2" "$3; inchain=0; hooked=0 }
                /^[[:space:]]*chain / { chain=$2; sub(/\{.*/,"",chain); sub(/:$/,"",chain); inchain=1; hooked=0 }
                /^[[:space:]]*\}[[:space:]]*$/ { if (inchain) { inchain=0; hooked=0 } }
                inchain && /hook input/ { hooked=1 }
                inchain && hooked && $0 ~ ("(^|[[:space:]])udp[[:space:]]+dport[[:space:]]+" rng "[[:space:]]+accept([[:space:]]|;|$)") {
                    if (match($0, /#[[:space:]]*handle[[:space:]]+[0-9]+/)) {
                        h = substr($0, RSTART, RLENGTH)
                        sub(/^#[[:space:]]*handle[[:space:]]+/, "", h)
                        print tbl " " chain " " h
                    }
                }
            ' <<<"$_nft_rs" || true)"
            while IFS= read -r _nft_hit; do
                [[ -n "$_nft_hit" ]] || continue
                read -r _nft_fam _nft_tbl _nft_chain _nft_hdl <<<"$_nft_hit"
                if ( export LC_ALL=C; [[ "$_nft_fam" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ && "$_nft_tbl" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ && "$_nft_chain" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ && "$_nft_hdl" =~ ^[0-9]+$ ]] ); then
                    nft delete rule "$_nft_fam" "$_nft_tbl" "$_nft_chain" handle "$_nft_hdl" >/dev/null 2>&1 || true
                fi
            done <<<"$_nft_hits"
        fi
        for _ipt in iptables ip6tables; do
            command -v "$_ipt" >/dev/null 2>&1 || continue
            _del_try=0
            while (( _del_try < 8 )) && "$_ipt" -D INPUT -p udp --dport "${_lo}:${_hi}" -j ACCEPT >/dev/null 2>&1; do
                _ipt_deleted=1
                _del_try=$(( _del_try + 1 ))
            done
        done
        if [[ "$_ipt_deleted" == "1" ]] && command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
        fi
    fi
    log_info "已回收降级取消的端口跳跃防火墙区间: UDP ${_lo}-${_hi}。"
}

# 菜单安装、重新配置和免交互安装共用一次持锁事务。子 shell 独占锁描述符，
# 内部步骤即使重置 RETURN 陷阱，也不会影响 EXIT 时的释放，更不会污染菜单。
_run_server_setup() {
    (
        set -e
        local _setup_mode="$1" _old_listen="" _old_sub="" _old_hop=""
        local -a _setup_snapshot_files=() _setup_snapshot_hashes=()
        local _hop_applied=0 _planned_hop="" _step_rc=0
        local _core_start_deferred=0
        case "$_setup_mode" in install|reconfigure|cli) ;; *) exit 2 ;; esac
        # 当调用者把整个流程放进 if 或 || 时，Bash 会抑制 errexit。
        # 保留普通调用下的 set -e，并在这种上下文也传播每个步骤的返回值。
        _setup_step() {
            "$@"
            local rc=$?
            (( rc == 0 )) || exit "$rc"
        }

        acquire_installer_core_lock || exit 1
        trap 'release_installer_core_lock' EXIT

        # 即使只保留门户数据，重装也必须保留恢复点。
        if [[ -L "$HY2_DIR/portal.json" ]]; then
            log_err "${HY2_DIR}/portal.json 不允许为符号链接，已拒绝重装以保护现有门户数据。"
            exit 1
        fi
        if [[ "$_setup_mode" == reconfigure || -f "$HY2_CONFIG" || -f "$HY2_META_FILE" ||
              -f "$HY2_DIR/portal.json" || -f "$HY2_DIR/portal-access.json" ]]; then
            backup_state_before_reconfigure || exit 1
        fi
        if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
            _old_listen="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
            _old_sub="$(jq -r '.subscription_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
            _old_hop="$(jq -r '.hop_port_range // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        fi

        if [[ "$_setup_mode" == cli ]]; then
            # 沿用现有登录、密钥、订阅与用户。显式 HY2_PRESERVE_PORTAL=0 才重建。
            if [[ -f "$HY2_DIR/portal.json" ]]; then
                PRESERVE_PORTAL="${HY2_PRESERVE_PORTAL:-1}"
            fi
        fi

        require_systemd_247 || exit 1
        _setup_step install_dependencies --verify-core-listener
        get_public_ip || exit 1
        if (( ${#_setup_snapshot_files[@]} )); then
            _verify_setup_snapshot || exit 1
        fi
        if [[ "$_setup_mode" != reconfigure ]]; then
            _setup_step install_binary
        fi
        if [[ "$_setup_mode" == cli && -z "${HY2_CERT_TYPE:-}" ]] && reuse_existing_cert_config; then
            HY2_CERT_REUSE=1
        fi

        _setup_step setup_certificates
        _setup_step setup_ports_and_obfs --defer-hopping
        _setup_step generate_server_config
        _setup_step setup_system_firewall "$LISTEN_PORT" "$HOP_START" "$HOP_END"
        _planned_hop="${HOP_PORT_RANGE:-}"
        if [[ -n "$_planned_hop" && -n "${HOP_START:-}" && -n "${HOP_END:-}" ]]; then
            _setup_step setup_iptables_port_hopping "$LISTEN_PORT" "$HOP_START" "$HOP_END" "$_old_listen" "$_old_hop"
            if [[ -n "${HOP_PORT_RANGE:-}" ]]; then
                _hop_applied=1
                log_info "端口跳跃已默认自动启用: UDP ${HOP_PORT_RANGE} -> ${LISTEN_PORT}"
            else
                _setup_step _reconcile_skipped_port_hopping "$_planned_hop"
            fi
        fi

        setup_systemd || _step_rc=$?
        if (( _core_start_deferred )); then
            log_warn "核心尚未启用，保留原端口。"
            _step_rc=1
        fi
        if (( _step_rc != 0 )); then
            if (( _hop_applied )); then
                _rollback_port_hopping "$_old_listen" "$_old_hop" || true
            fi
            exit "$_step_rc"
        fi
        _setup_step close_replaced_ports "$_old_listen" "$_old_sub" "$_old_hop"
        release_installer_core_lock
        trap - EXIT
        show_client_configs
    )
}

flow_install() {
    check_root
    check_arch
    # 与 4 / 5 / 6 号菜单同理（2026-11-04 修）：重装会 restart hysteria-server，超额停用期间拒绝。
    refuse_if_suspended || return 1
    # 已装机再按「1」会重生成配置、可能换掉端口/密码/证书，
    # 已发放的客户端配置随之失效 —— 必须让用户确认一次。
    if [[ -L "$HY2_DIR/portal.json" ]]; then
        log_err "portal.json 不允许为符号链接，已拒绝重装。"
        return 1
    fi
    if [[ -f "$HY2_CONFIG" || -f "$HY2_DIR/portal.json" || -f "$HY2_META_FILE" ]]; then
        echo
        log_warn "检测到本机已安装 Hysteria 2。"
        log_warn "继续将重新生成服务端配置；若中途更换了端口/密码/证书，"
        log_warn "已发放的客户端配置会失效，需要重新导出。"
        local _reinstall_hint=""
        read -rp "确定要重新安装吗？[y/N]: " _reinstall_hint || true
        if [[ ! "$_reinstall_hint" =~ ^[Yy]$ ]]; then
            log_info "已取消。如需修改端口/密码/证书，请用菜单第 4 项「重新修改配置」。"
            return 0
        fi
        ask_preserve_portal
    fi
    _run_server_setup install
}

flow_update_core() {
    check_root || return 1
    check_arch || return 1
    require_installed || return 1
    # 与门户终端升级共享同一锁，串行保护备份、替换、重启和回滚整个事务。
    local update_lock_fd="" rollback_file="" _lock_file="${HY2_DIR}/.core-operation.lock" _old_umask=""
    local _core_trap='trap - RETURN; [[ -n "${rollback_file:-}" ]] && rm -f "$rollback_file"; [[ -n "${update_lock_fd:-}" ]] && { exec {update_lock_fd}>&-; } 2>/dev/null || true'
    trap "$_core_trap" RETURN
    if [[ -L "$_lock_file" ]]; then
        log_err "核心升级锁路径不得为符号链接: ${_lock_file}"
        return 1
    fi
    if [[ -L "$HY2_BIN" ]]; then
        log_err "核心二进制路径不得为符号链接: ${HY2_BIN}"
        return 1
    fi
    _old_umask="$(umask)"
    umask 077
    exec {update_lock_fd}>>"$_lock_file" || {
        umask "$_old_umask"
        update_lock_fd=""
        log_err "无法创建核心升级锁。"; return 1; }
    umask "$_old_umask"
    if ! flock -n "$update_lock_fd"; then
        log_err "另一个核心升级正在运行，请稍后重试。"
        return 1
    fi
    # 定制核心（版本号带 +，例如提供 /online/ips 的 …+teyir）不能被静默换成官方版
    # （2026-11-03 修，与门户 upgrade_core_binary 的 allow_custom 一致）：换掉后
    # 在线 IP 退回 journal 重建，设备上限随之变弱；而且官方版可能比它还旧，等于降级。
    local _current_version
    _current_version="$("$HY2_BIN" version 2>/dev/null | awk -F': *' '/^Version:/{print $2; exit}')" || _current_version=""
    if [[ "$_current_version" == *+* && "${HY2_ALLOW_CUSTOM_CORE_REPLACE:-0}" != "1" ]]; then
        log_err "当前核心是定制版本（${_current_version}），官方核心会覆盖它的补丁，已放弃更新。"
        log_err "确需换成官方核心，请先 export HY2_ALLOW_CUSTOM_CORE_REPLACE=1 再执行。"
        return 1
    fi
    rollback_file="$(umask 077; mktemp "${HY2_BIN}.rollback.XXXXXX")" || {
        rollback_file=""
        log_err "创建核心备份失败，现有二进制未改动。"; return 1; }
    if ! cp -p -- "$HY2_BIN" "$rollback_file"; then
        log_err "备份核心失败，已放弃更新，现有二进制未改动。"
        return 1
    fi
    # install_binary 内部会覆盖并清空全局 RETURN 陷阱，调用结束后必须立刻重挂本函数清理陷阱。
    local _install_rc=0
    install_binary || _install_rc=$?
    trap "$_core_trap" RETURN
    if [[ "$_install_rc" -ne 0 ]]; then
        return 1
    fi
    if traffic_suspended; then
        log_warn "核心已更新；节点正因流量超额被 Teyir 停用，暂不重启，恢复时会自动用上新核心。"
        return 0
    fi
    if ! restart_service; then
        if [[ -L "$HY2_BIN" ]] || ! mv -f "$rollback_file" "$HY2_BIN"; then
            local keep_rollback="$rollback_file"
            rollback_file=""
            log_err "新版本启动失败，回滚失败；本次旧核心保留在 ${keep_rollback}。"
            return 1
        fi
        rollback_file=""
        # 再次检查 suspended，避免恢复旧核心时绕过刚生效的停用状态。
        if traffic_suspended; then
            log_err "新版本启动失败，已恢复本次旧核心；节点已停用，暂不重启。"
        elif ! restart_service; then
            log_err "已恢复本次旧核心，但旧版本重启仍失败，请检查服务日志。"
        else
            log_err "新版本启动失败，已回滚到本次旧版本。"
        fi
        return 1
    fi
    rm -f -- "$rollback_file"
    rollback_file=""
}

flow_reconfigure() {
    check_root
    require_installed
    refuse_if_suspended || return 1
    # 🔴 改配置前必须警告 + 备份（2026-10-09 修）：
    # 这条路径会整体重写 client_meta.json 并重建门户，原先一个字都没提示。
    echo
    log_warn "「重新修改配置」会重新生成服务端配置，请注意："
    log_warn "  · 已发放的客户端配置若端口/证书/域名变化，将需要重新导出"
    log_warn "  · 认证密码与混淆密钥默认保留，不会被随机换掉"
    log_warn "  · 节点通信 API Key 默认保持当前设置（商城版固定启用 Agent 模式）"
    local _reconf_hint=""
    read -rp "确定继续吗？[y/N]: " _reconf_hint || true
    if [[ ! "$_reconf_hint" =~ ^[Yy]$ ]]; then
        log_info "已取消。"
        return 0
    fi
    ask_preserve_portal
    _run_server_setup reconfigure
}

# 统一在 ufw / firewalld / nftables / iptables / ip6tables 中收回指定端口或端口区间的放行规则。
# 用法：_fw_close_port_backends <端口或起-止> <tcp|udp> [noreload]
# 执行结果写入 _FW_LAST_CLOSED / _FW_LAST_FAILED / _FW_LAST_IPT_CHANGED，供 close_replaced_ports 与 close_installer_ports 共用。
_fw_close_port_backends() {
    local _spec="${1:-}" _proto="${2:-}" _mode="${3:-}"
    local _ufw_on=0 _fwd_on=0 _nft_rs="" _nft_hits="" _nft_hit=""
    local _nft_fam="" _nft_tbl="" _nft_chain="" _nft_hdl="" _ipt="" _del_try=0
    _FW_LAST_CLOSED=0
    _FW_LAST_FAILED=0
    _FW_LAST_IPT_CHANGED=0
    [[ "$_proto" == "tcp" || "$_proto" == "udp" ]] || return 0
    [[ -n "$_spec" ]] || return 0
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
        _ufw_on=1
        if ufw delete allow "${_spec/-/:}/${_proto}" >/dev/null 2>&1; then
            _FW_LAST_CLOSED=$(( _FW_LAST_CLOSED + 1 ))
        else
            _FW_LAST_FAILED=$(( _FW_LAST_FAILED + 1 ))
        fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
        _fwd_on=1
        if [[ "$_mode" == "noreload" ]]; then
            if firewall-cmd --remove-port="${_spec}/${_proto}" --permanent >/dev/null 2>&1; then
                _FW_LAST_CLOSED=$(( _FW_LAST_CLOSED + 1 ))
            else
                _FW_LAST_FAILED=$(( _FW_LAST_FAILED + 1 ))
            fi
        else
            if firewall-cmd --remove-port="${_spec}/${_proto}" --permanent >/dev/null 2>&1 \
                    && firewall-cmd --reload >/dev/null 2>&1; then
                _FW_LAST_CLOSED=$(( _FW_LAST_CLOSED + 1 ))
            else
                _FW_LAST_FAILED=$(( _FW_LAST_FAILED + 1 ))
            fi
        fi
    fi
    if [[ "$_ufw_on" == "0" && "$_fwd_on" == "0" ]]; then
        if command -v nft >/dev/null 2>&1 && _nft_rs="$(nft -a list ruleset 2>/dev/null)"; then
            _nft_hits="$(awk -v proto="$_proto" -v spec="$_spec" '
                /^table / {
                    inchain=0; hooked=0
                    if ($2 ~ /^(ip|ip6|inet)$/) { tbl=$2" "$3 } else { tbl="" }
                }
                /^[[:space:]]*chain / { chain=$2; sub(/\{.*/,"",chain); sub(/:$/,"",chain); inchain=1; hooked=0 }
                /^[[:space:]]*\}[[:space:]]*$/ { if (inchain) { inchain=0; hooked=0 } }
                inchain && tbl != "" && /hook input/ { hooked=1 }
                inchain && hooked && tbl != "" {
                    line = $0
                    sub(/^[[:space:]]+/, "", line)
                    if (line ~ ("^" proto "[[:space:]]+dport[[:space:]]+" spec "[[:space:]]+(counter([[:space:]]+packets[[:space:]]+[0-9]+[[:space:]]+bytes[[:space:]]+[0-9]+)?[[:space:]]+)?accept([[:space:]]|;|$)")) {
                        if (match($0, /#[[:space:]]*handle[[:space:]]+[0-9]+/)) {
                            h = substr($0, RSTART, RLENGTH)
                            sub(/^#[[:space:]]*handle[[:space:]]+/, "", h)
                            print tbl " " chain " " h
                        }
                    }
                }
            ' <<<"$_nft_rs" || true)"
            while IFS= read -r _nft_hit; do
                [[ -n "$_nft_hit" ]] || continue
                read -r _nft_fam _nft_tbl _nft_chain _nft_hdl <<<"$_nft_hit"
                if ( export LC_ALL=C; [[ "$_nft_fam" =~ ^(ip|ip6|inet)$ && "$_nft_tbl" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ && "$_nft_chain" =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*$ && "$_nft_hdl" =~ ^[0-9]+$ ]] ); then
                    if nft delete rule "$_nft_fam" "$_nft_tbl" "$_nft_chain" handle "$_nft_hdl" >/dev/null 2>&1; then
                        _FW_LAST_CLOSED=$(( _FW_LAST_CLOSED + 1 ))
                    else
                        _FW_LAST_FAILED=$(( _FW_LAST_FAILED + 1 ))
                    fi
                fi
            done <<<"$_nft_hits"
        fi
        for _ipt in iptables ip6tables; do
            command -v "$_ipt" >/dev/null 2>&1 || continue
            _del_try=0
            while (( _del_try < 8 )) && "$_ipt" -D INPUT -p "$_proto" --dport "${_spec/-/:}" -j ACCEPT >/dev/null 2>&1; do
                _FW_LAST_CLOSED=$(( _FW_LAST_CLOSED + 1 ))
                _FW_LAST_IPT_CHANGED=1
                _del_try=$(( _del_try + 1 ))
            done
        done
        if [[ "$_FW_LAST_IPT_CHANGED" == "1" && "$_mode" != "noreload" ]] && command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || true
        fi
    fi
}

# 改端口后收回旧端口的放行（2026-11-04 修）：setup_system_firewall 只加不删，
# 旧的 UDP 主端口 / TCP 订阅端口永久留在防火墙里，之后谁绑上去谁就暴露。
# 只收回本次确实被换掉、且没有托管协议仍在用的端口；统一经 _fw_close_port_backends 覆盖四大后端。
close_replaced_ports() {
    local old_udp="${1:-}" old_tcp="${2:-}" old_hop="${3:-}" in_use awg_meta _awg_p
    # gost 代理服务、其余托管协议及 AmneziaWG 的端口均按 proto:port 计入在用表，避免跨协议误判或误删。
    in_use=""
    if [[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]; then
        in_use="$(jq -r 'def pnum: if type=="number" and floor == . and . >= 1 and . <= 65535 then . elif type=="string" and test("^[1-9][0-9]{0,4}$") then (tonumber | select(. >= 1 and . <= 65535)) else empty end;
            ([.reality_config, .vmess_config, .vlessenc_config, .anytls_config]
            | map(select(type == "object" and (.enabled != false)) | "tcp:\(.port | pnum)"))
            + ([.xhttp_config] | map(select(type == "object" and (.enabled != false) and ((.security // "tls") == "reality" or (.http_version // "both") != "h3")) | "tcp:\(.port | pnum)"))
            + ((.proxy_services // []) | if type == "array" then map(select(type == "object") | "tcp:\(.port | pnum)") else [] end)
            + ([.tuic_config] | map(select(type == "object" and (.enabled != false)) | "udp:\(.port | pnum)"))
            + ([.xhttp_config] | map(select(type == "object" and (.enabled != false) and (.security // "tls") == "tls" and ((.http_version // "both") == "both" or (.http_version // "") == "h3")) | "udp:\(.port | pnum)"))
            | .[]' "$HY2_DIR/portal.json" 2>/dev/null || true)"
    fi
    awg_meta="${AWG_META_FILE:-/etc/amnezia/amneziawg/awg_meta.json}"
    if [[ ! -L "$awg_meta" && -f "$awg_meta" ]]; then
        _awg_p="$(jq -r 'if type=="object" then (.port // empty | tostring) else empty end' "$awg_meta" 2>/dev/null || true)"
        if is_valid_port "$_awg_p"; then
            in_use+=$'\n'"udp:${_awg_p}"
        fi
    fi
    _in_use_port() {   # $1=proto:port
        grep -qxF "$1" <<<"$in_use"
    }
    _close_one() {   # $1=port $2=proto
        is_valid_port "$1" || return 0
        # 绝不收回远程登录与宿主站点保留端口 TCP 22 / 80 / 443。
        [[ "$2" == "tcp" && ( "$1" == 22 || "$1" == 80 || "$1" == 443 ) ]] && return 0
        _in_use_port "$2:$1" && return 0
        local _closed=0 _failed=0
        if declare -F _fw_close_port_backends >/dev/null 2>&1; then
            _fw_close_port_backends "$1" "$2"
            _closed="${_FW_LAST_CLOSED:-0}"
            _failed="${_FW_LAST_FAILED:-0}"
        else
            if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
                if ufw delete allow "$1/$2" >/dev/null 2>&1; then _closed=1; else _failed=1; fi
            fi
            if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
                if firewall-cmd --remove-port="$1/$2" --permanent >/dev/null 2>&1 \
                        && firewall-cmd --reload >/dev/null 2>&1; then _closed=1; else _failed=1; fi
            fi
        fi
        if (( _failed > 0 )); then
            if declare -F log_warn >/dev/null 2>&1; then
                log_warn "收回旧端口 $1/$2 的防火墙放行时存在失败项，请手工核查防火墙规则。"
            else
                log_info "收回旧端口 $1/$2 的防火墙放行时存在失败项，请手工核查防火墙规则。"
            fi
        elif (( _closed > 0 )); then
            log_info "已收回旧端口 $1/$2 的防火墙放行。"
        fi
    }
    _close_hop_range() {   # $1=lo-hi
        local _rng="$1" _lo="" _hi="" _closed=0 _failed=0
        [[ "$_rng" =~ ^([0-9]+)-([0-9]+)$ ]] || return 0
        _lo="${BASH_REMATCH[1]}"; _hi="${BASH_REMATCH[2]}"
        is_valid_port "$_lo" && is_valid_port "$_hi" && (( 10#$_lo <= 10#$_hi )) || return 0
        if declare -F _fw_close_port_backends >/dev/null 2>&1; then
            _fw_close_port_backends "${_lo}-${_hi}" udp
            _closed="${_FW_LAST_CLOSED:-0}"
            _failed="${_FW_LAST_FAILED:-0}"
        else
            if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
                if ufw delete allow "${_lo}:${_hi}/udp" >/dev/null 2>&1; then _closed=1; else _failed=1; fi
            fi
            if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
                if firewall-cmd --remove-port="${_lo}-${_hi}/udp" --permanent >/dev/null 2>&1 \
                        && firewall-cmd --reload >/dev/null 2>&1; then _closed=1; else _failed=1; fi
            fi
        fi
        if (( _failed > 0 )); then
            if declare -F log_warn >/dev/null 2>&1; then
                log_warn "收回旧跳跃区间 ${_lo}-${_hi}/udp 的防火墙放行时存在失败项，请手工核查防火墙规则。"
            else
                log_info "收回旧跳跃区间 ${_lo}-${_hi}/udp 的防火墙放行时存在失败项，请手工核查防火墙规则。"
            fi
        elif (( _closed > 0 )); then
            log_info "已收回旧跳跃区间 ${_lo}-${_hi}/udp 的防火墙放行。"
        fi
    }
    [[ -n "$old_udp" && "$old_udp" != "${LISTEN_PORT:-}" ]] && _close_one "$old_udp" udp
    [[ -n "$old_tcp" && "$old_tcp" != "${HY2_SUB_PORT:-}" ]] && _close_one "$old_tcp" tcp
    [[ -n "$old_hop" && "$old_hop" != "${HOP_PORT_RANGE:-}" ]] && _close_hop_range "$old_hop"
    unset -f _in_use_port _close_one _close_hop_range
    return 0
}

# 卸载时收回本工具放行过的防火墙端口（2026-11-12 修）：此前只有「改端口」会收回旧端口，
# 卸载后 UDP 主端口、跳跃区间、TCP 订阅端口与各协议 / 代理端口一直开着，之后谁绑上去谁就暴露。
# TCP 22 / 80 / 443 不收：远程登录与宿主网站端口绝不可误关；统一经 _fw_close_port_backends 覆盖 ufw / firewalld / nft / iptables。
# 用法：close_installer_ports <收代理端口 1/0> [收Xray 1/0] [收AnyTLS 1/0] [收TUIC 1/0] [保留AWG端口]；
# 读 meta 与 portal.json，须在删除配置目录前调用。
close_installer_ports() {
    local with_proxies="${1:-1}" managed_xray="${2:-1}" managed_anytls="${3:-1}" managed_tuic="${4:-1}" keep_awg_port="${5:-}"
    local ufw_on=0 fwd_on=0 raw_fw_on=0 listen="" range="" lo="" hi="" p="" tcp_ports="" udp_ports="" _portal_entries="" _entry=""
    local _fw_failed=0 _fw_closed=0 _fw_ipt_changed=0
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then ufw_on=1; fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then fwd_on=1; fi
    if [[ "$ufw_on" == 0 && "$fwd_on" == 0 ]] && declare -F _fw_close_port_backends >/dev/null 2>&1; then
        if command -v nft >/dev/null 2>&1 || command -v iptables >/dev/null 2>&1 || command -v ip6tables >/dev/null 2>&1; then
            raw_fw_on=1
        fi
    fi
    [[ "$ufw_on" == 1 || "$fwd_on" == 1 || "$raw_fw_on" == 1 ]] || return 0
    _fw_close() {   # $1=端口或「起-止」 $2=协议
        if declare -F _fw_close_port_backends >/dev/null 2>&1; then
            _fw_close_port_backends "$1" "$2" noreload
            _fw_closed=$(( _fw_closed + ${_FW_LAST_CLOSED:-0} ))
            _fw_failed=$(( _fw_failed + ${_FW_LAST_FAILED:-0} ))
            [[ "${_FW_LAST_IPT_CHANGED:-0}" == "1" ]] && _fw_ipt_changed=1
            return 0
        fi
        if [[ "$ufw_on" == 1 ]]; then
            if ufw delete allow "${1/-/:}/$2" >/dev/null 2>&1; then
                _fw_closed=$(( _fw_closed + 1 ))
            else
                _fw_failed=$(( _fw_failed + 1 ))
            fi
        fi
        if [[ "$fwd_on" == 1 ]]; then
            if firewall-cmd --remove-port="$1/$2" --permanent >/dev/null 2>&1; then
                _fw_closed=$(( _fw_closed + 1 ))
            else
                _fw_failed=$(( _fw_failed + 1 ))
            fi
        fi
    }
    if [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
        listen="$(jq -r '.listen_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        range="$(jq -r '.hop_port_range // empty' "$HY2_META_FILE" 2>/dev/null || true)"
        tcp_ports="$(jq -r '.subscription_port // empty' "$HY2_META_FILE" 2>/dev/null || true)"
    fi
    if is_valid_port "$listen"; then
        udp_ports="$listen"
    fi
    # 先存下捕获组：is_valid_port 自己也用 =~，会覆盖 BASH_REMATCH。
    if [[ "$range" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        lo="${BASH_REMATCH[1]}"; hi="${BASH_REMATCH[2]}"
        if is_valid_port "$lo" && is_valid_port "$hi" && (( 10#$lo <= 10#$hi )); then _fw_close "$range" udp; fi
    fi
    if [[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]; then
        # 单次 jq 一次提取全部待回收的 TCP/UDP 端口（按 tcp:<port> / udp:<port> 行输出），避免 3 次启动 jq。
        _portal_entries="$(jq -r --argjson px "$with_proxies" --argjson mx "$managed_xray" --argjson ma "$managed_anytls" --argjson mt "$managed_tuic" '
            def pnum: if type=="number" and floor == . and . >= 1 and . <= 65535 then . elif type=="string" and test("^[1-9][0-9]{0,4}$") then (tonumber | select(. >= 1 and . <= 65535)) else empty end;
            (if $mx == 1 then
                ([.reality_config, .vmess_config, .vlessenc_config] | map(select(type == "object" and (.enabled != false)) | "tcp:\(.port | pnum)"))
                + ([.xhttp_config] | map(select(type == "object" and (.enabled != false) and ((.security // "tls") == "reality" or (.http_version // "both") != "h3")) | "tcp:\(.port | pnum)"))
                + ([.xhttp_config] | map(select(type == "object" and (.enabled != false) and (.security // "tls") == "tls" and ((.http_version // "both") == "both" or (.http_version // "") == "h3")) | "udp:\(.port | pnum)"))
            else [] end)
            + (if $ma == 1 then ([.anytls_config] | map(select(type == "object" and (.enabled != false)) | "tcp:\(.port | pnum)")) else [] end)
            + (if $mt == 1 then ([.tuic_config] | map(select(type == "object" and (.enabled != false)) | "udp:\(.port | pnum)")) else [] end)
            + (if $px == 1 then ((.proxy_services // []) | if type == "array" then map(select(type == "object") | "tcp:\(.port | pnum)") else [] end) else [] end)
            | .[]' "$HY2_DIR/portal.json" 2>/dev/null || true)"
        while IFS= read -r _entry; do
            case "$_entry" in
                tcp:*) tcp_ports+=$'\n'"${_entry#tcp:}" ;;
                udp:*) udp_ports+=$'\n'"${_entry#udp:}" ;;
            esac
        done <<<"$_portal_entries"
    fi
    while IFS= read -r p; do
        is_valid_port "$p" || continue
        [[ "$p" == 22 || "$p" == 80 || "$p" == 443 ]] && continue
        _fw_close "$p" tcp
    done < <(printf '%s\n' "$tcp_ports" | sort -u)
    while IFS= read -r p; do
        is_valid_port "$p" || continue
        [[ "$p" == "$keep_awg_port" ]] && continue
        _fw_close "$p" udp
    done < <(printf '%s\n' "$udp_ports" | sort -u)
    if [[ "$fwd_on" == 1 ]]; then
        if ! firewall-cmd --reload >/dev/null 2>&1; then
            _fw_failed=$(( _fw_failed + 1 ))
        fi
    fi
    if [[ "$_fw_ipt_changed" == 1 ]] && command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
    unset -f _fw_close
    if (( _fw_failed > 0 )); then
        if declare -F log_warn >/dev/null 2>&1; then
            log_warn "收回防火墙端口时存在 ${_fw_failed} 项失败，请手工核查防火墙规则（TCP 22 / 80 / 443 保留）。"
        else
            log_info "收回防火墙端口时存在 ${_fw_failed} 项失败，请手工核查防火墙规则（TCP 22 / 80 / 443 保留）。"
        fi
    elif (( _fw_closed > 0 )); then
        log_info "已收回本工具放行的防火墙端口（TCP 22 / 80 / 443 保留）。"
    fi
}

# 流量超额停用期间不能走这些菜单（2026-11-04 修）：它们会 restart hysteria-server /
# gost，与 9 / 11 号菜单一样绕过控制台的流量限额。
flow_warp() { check_root; refuse_if_suspended || return 1; install_warp_local_proxy; }
flow_gost() { check_root; refuse_if_suspended || return 1; install_gost; }
flow_uninstall() { check_root; uninstall_all; }

flow_refresh_portal() {
    check_root
    require_installed
    refresh_portal
}

unit_state_text() {
    # 按实际状态说（2026-11-13 修）：旧实现不是「运行中」就是「已停止」，配置写坏后服务失败、
    # 或正在崩溃自动重启，也显示「已停止」—— 像是有人把它停了，管理员去点启动而不是看日志。
    local state
    state="$(systemctl is-active "$1" 2>/dev/null)" || true
    if [[ "$state" == active ]]; then
        echo -e "${GREEN}运行中${PLAIN}"
    elif [[ "$state" == failed ]]; then
        echo -e "${RED}运行失败${PLAIN}（菜单 12 查看日志）"
    elif [[ "$state" == activating ]]; then
        echo -e "${YELLOW}启动中 / 自动重启中${PLAIN}"
    elif systemctl list-unit-files "$1.service" 2>/dev/null | grep -q "^$1.service"; then
        echo -e "${RED}已停止${PLAIN}"
    else
        echo -e "${YELLOW}未安装${PLAIN}"
    fi
}

show_menu_status() {
    local ver
    if [[ -f "$HY2_BIN" ]]; then
        ver="$($HY2_BIN version 2>/dev/null | awk '/^Version:/{print $2; exit}' || true)"
        echo -e "核心状态: $(unit_state_text hysteria-server) | 版本: ${ver:-未知}"
    else
        echo -e "核心状态: ${YELLOW}未安装${PLAIN}"
        return 0
    fi
    # 门户同时是 Hy2 的鉴权后端：它停了，所有用户都连不上，必须一眼看到。
    # 本项目只有商城版；这里仍检测实际 auth 类型 —— 从旧单机版升级上来的机器
    # 在重新安装前仍是固定密码，状态栏要如实提示，而不是一律写「商城版」。
    local mode="商城版（Agent 模式）"
    if ! awk '/^auth:/{f=1;next} /^[^ ]/{f=0} f&&/type: *http/{found=1} END{exit !found}' "$HY2_CONFIG" 2>/dev/null; then
        mode="旧单机模式${YELLOW}（请用第 1 项重装为商城版）${PLAIN}"
    fi
    echo -e "门户状态: $(unit_state_text hysteria-portal) | 运行模式: ${mode}"
    if traffic_suspended; then
        echo -e "流量限额: ${RED}已因流量超额被 Teyir 停用${PLAIN}（控制台恢复前不要手动启动服务）"
    fi
    local extra=""
    # Xray 现在承载四种协议（Reality / VMess / VLESS Encryption / XHTTP），
    # 状态行不能遗漏 XHTTP，否则用户会误以为 XHTTP 未由 Xray 托管。
    [[ -f /etc/systemd/system/xray.service ]] && extra+="Xray(Reality/VMess/VLESS-Enc/XHTTP): $(unit_state_text xray)  "
    [[ -f /etc/systemd/system/hy2-anytls.service ]] && extra+="AnyTLS: $(unit_state_text hy2-anytls)  "
    [[ -f /etc/systemd/system/hy2-tuic.service ]] && extra+="TUIC: $(unit_state_text hy2-tuic)  "
    [[ -f /usr/local/bin/gost ]] && extra+="GOST: $(unit_state_text gost)  "
    [[ -f /etc/systemd/system/wireproxy.service ]] && extra+="WARP: $(unit_state_text wireproxy)"
    [[ -n "$extra" ]] && echo -e "扩展服务: ${extra}"
    # AmneziaWG 状态：仅在本机装了 AWG 时显示；与上面各服务同一套状态文字（失败不再显示成「未运行」）
    if [[ -f "$AWG_CONFIG" ]]; then
        local _awg_port
        _awg_port="$(jq -r '.port // "?"' "$AWG_META_FILE" 2>/dev/null || echo '?')"
        echo -e "AWG 状态 : $(unit_state_text amneziawg-server) | 协议线: AWG $(awg_current_line).x | UDP ${_awg_port}"
    fi
}

menu() {
  while true; do
    clear 2>/dev/null || true
    echo -e "${CYAN}================================================================${PLAIN}"
    echo -e "${GREEN}       Hysteria 2 全功能生产级管理脚本 (${HY2_ARCH:-$(uname -m)})         ${PLAIN}"
    echo -e "${BLUE}       GitHub: https://github.com/yys9253462-gif/hysteria2-installer    ${PLAIN}"
    echo -e "${CYAN}================================================================${PLAIN}"
    show_menu_status
    echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
    if [[ -f "$HY2_CONFIG" ]]; then
        echo -e "  ${GREEN}1.${PLAIN} 重新安装 Hysteria 2 ${YELLOW}(会覆盖现有配置)${PLAIN}"
    else
        echo -e "  ${GREEN}1.${PLAIN} 全新安装 Hysteria 2"
    fi
    echo -e "  ${GREEN}2.${PLAIN} 更新 Hysteria 2 核心至最新版"
    echo -e "  ${GREEN}3.${PLAIN} 查看私密信息页地址和登录凭据"
    echo -e "  ${GREEN}4.${PLAIN} 重新修改配置 (端口/密码/证书/域名/混淆/API Key)"
    echo -e "  ${GREEN}5.${PLAIN} 一键安装并配置 Cloudflare WARP 出口 (AI解锁)"
    echo -e "  ${GREEN}6.${PLAIN} 一键安装 gost 入站代理引擎 (SOCKS5/HTTP/HTTPS)"
    echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
    echo -e "  ${GREEN}7.${PLAIN} 一键安装 AmneziaWG (抗 DPI · 用户态 WireGuard)"
    echo -e "  ${GREEN}8.${PLAIN} AmneziaWG 管理 (客户端 / 版本切换 / 更新 / 卸载)"
    echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
    echo -e "  ${GREEN}9.${PLAIN} 启动服务"
    echo -e "  ${GREEN}10.${PLAIN} 停止服务"
    echo -e "  ${GREEN}11.${PLAIN} 重启服务"
    echo -e "  ${GREEN}12.${PLAIN} 查看实时运行日志"
    echo -e "  ${GREEN}13.${PLAIN} 彻底卸载 Hysteria 2"
    echo -e "${CYAN}----------------------------------------------------------------${PLAIN}"
    echo -e "  ${GREEN}14.${PLAIN} 刷新信息页与订阅 (不改任何配置)"
    echo -e "  ${GREEN}15.${PLAIN} 重启门户 (信息页 / 鉴权后端 / 控制台 API)"
    echo -e "  ${GREEN}16.${PLAIN} 显示接入 Teyir 控制台的信息"
    echo -e "  ${GREEN}0.${PLAIN} 退出脚本"
    echo -e "${CYAN}================================================================${PLAIN}"
    # read 失败 = stdin 到 EOF（管道输入用尽，或用户按了 Ctrl+D）。
    # 不显式处理的话会由 set -e 直接以退出码 1 静默结束，用户看不懂发生了什么。
    if ! read -rp "请输入选项 [0-16]: " choice; then
        echo
        log_info "输入已结束（EOF），退出脚本。"
        exit 0
    fi
    choice="$(echo "$choice" | tr -d '[:space:]')"

    case "$choice" in
        1)  run_action flow_install ;;
        2)  run_action flow_update_core ;;
        3)  run_action show_client_configs ;;
        4)  run_action flow_reconfigure ;;
        5)  run_action flow_warp ;;
        6)  run_action flow_gost ;;
        7)  run_action install_amneziawg ;;
        8)  run_action menu_amneziawg ;;
        9)  run_action start_service ;;
        10) run_action stop_service ;;
        11) run_action restart_service ;;
        12)
            # 菜单这一层先忽略 Ctrl+C（子进程恢复默认，所以 journalctl 照样能被 Ctrl+C 结束），
            # 否则全局中断处理会把整个脚本一起退出，回不到菜单。
            trap ':' INT
            run_action view_logs
            trap on_interrupt INT
            ;;
        13) run_action flow_uninstall ;;
        14) run_action flow_refresh_portal ;;
        15) run_action restart_portal ;;
        16) run_action show_teyir_access ;;
        0)  exit 0 ;;
        *)
            log_err "无效选项，请输入 0-16 之间的数字。"
            sleep 1
            continue
            ;;
    esac

    # 操作完成后回到主菜单，而不是把用户直接丢回 shell。
    echo
    # 同上：EOF 时给个明确交代，而不是静默退出码 1
    if ! read -rp "按回车返回主菜单（输入 q 退出脚本）: " _back; then
        echo
        log_info "输入已结束（EOF），退出脚本。"
        exit 0
    fi
    if [[ "$_back" =~ ^[Qq]$ ]]; then
        echo -e "${GREEN}已退出。${PLAIN}"
        exit 0
    fi
  done
}

# 命令行直通参数 (如: ./install.sh install / update / status / info)
check_root
check_arch

if [[ $# -gt 0 ]]; then
    case "$1" in
        install|update|info|refresh-page|status|restart|uninstall|awg-menu|awg-status|awg-update|awg-uninstall)
            if [[ $# -ne 1 ]]; then
                log_err "命令 $1 不接受额外参数。"
                exit 2
            fi
            ;;
    esac
    case "$1" in
        install)
            refuse_if_suspended || exit 1
            _run_server_setup cli
            ;;
        update)
            flow_update_core
            ;;
        info)
            show_client_configs
            ;;
        refresh-page)
            scrub_caddy_identity || true
            refresh_portal
            ;;
        status)
            status_service
            ;;
        restart)
            restart_service
            ;;
        uninstall)
            uninstall_all
            ;;
        # ---- AmneziaWG (AWG) ----
        # 带参数时直接透传给底层工具，可完全非交互：
        #   ./install.sh awg-install --line 3 --endpoint vpn.example.com --client phone
        awg-install)
            check_root
            refuse_if_suspended || exit 1   # 同 install_amneziawg：带参数时直接透传，也会拉起服务
            check_arch
            awg_ensure_ctl --refresh || exit 1
            shift
            if [[ $# -gt 0 ]]; then
                exec "$AWG_CTL_BIN" install "$@"
            fi
            install_amneziawg
            ;;
        awg-menu)
            menu_amneziawg
            ;;
        awg-status)
            status_amneziawg
            ;;
        awg-update)
            update_amneziawg
            ;;
        awg-uninstall)
            uninstall_amneziawg
            ;;
        awg)
            # 任意底层命令透传，例如: ./install.sh awg peer-list --json
            awg_ensure_ctl || exit 1
            shift
            # 会重启服务的底层命令同样受停用约束（同 install_amneziawg）；只读命令照常放行。
            case "${1:-}" in
                install|update|resync) refuse_if_suspended || exit 1 ;;
            esac
            exec "$AWG_CTL_BIN" "$@"
            ;;
        *)
            # 未知 / 拼错的命令报错退出（2026-11-06 修）：旧实现进交互菜单，无终端时读到 EOF
            # 以 0 退出，cron / 自动化里打错命令也报成功。
            log_err "未知命令: $1"
            log_err "可用: install update info refresh-page status restart uninstall awg-install awg-menu awg-status awg-update awg-uninstall awg"
            exit 2
            ;;
    esac
else
    menu
fi
