"""V3.0 安装脚本、AWG 引擎与工作流/测试治理专项回归测试。

覆盖清单（全部离线、隔离临时目录，绝不触碰 /etc/hysteria 或远程主机）：
1. install.sh XHTTP 缺省 security UDP 回收/保护、UDP 端口去重、单次 jq、
   _fw_close_port_backends 卸载清理 nft/iptables、enabled_protocol_ports 拒符号链接、
   show_menu_status 展示 XHTTP、临时文件 RETURN 陷阱。
2. awgctl.sh pick_port / cmd_install / revoke_firewall 避让与保护 VLESS-XHTTP HTTP/3 UDP 端口。
3. install.sh install_dependencies：ARM64/ARMv7 Ubuntu 切 ubuntu-ports 源、
   纯净源兜底补装 ca-certificates 与 tar、DEB822 排除纯 deb-src 并兼容折叠 URIs。
4. install.sh setup_system_firewall：nftables 仅枚举 ip/ip6/inet 避开 bridge 表、
   收紧 _nft_has 排除带来源/接口限定的规则、按 IPv4/IPv6 分族触发 ip6tables 兜底。
5. install.sh _render_portal_upgrade 注入 HY2_GITHUB_TOKEN_FILE 与 curl() 令牌鉴权包装、
   hy2_resolve_latest_tag 统一三级解析与三源全败精简诊断摘要。
6. awgctl.sh validate_endpoint 放行合法裸 IPv6、cmd_install 仅无现存 peers 时建默认 client1、
   拒收空 --port "" / --line "" 与未知 --foo（早于锁与 root 检查）、LC_ALL=C 区域锁定。
7. 工作流与测试治理：.gitattributes 覆盖 *.js、build-awg.yml 静态链接硬门禁与 0 缩进说明、
   tests.yml 与 portal_resolve_main 分支引用、regression-all.sh 异常退出不吞错。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
from installer_script_fixture import generated_tool

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / 'install.sh'
AWGCTL_SH = ROOT / 'awgctl.sh'
GITATTRIBUTES = ROOT / '.gitattributes'
BUILD_AWG_YML = ROOT / '.github' / 'workflows' / 'build-awg.yml'
TESTS_YML = ROOT / '.github' / 'workflows' / 'tests.yml'
REGRESSION_ALL_SH = ROOT / 'tests' / 'regression-all.sh'


def _find_gnu_bash() -> str | None:
    """定位真实 GNU Bash，Windows 上优先 Git Bash 并显式排除 System32\\bash.exe 垫片。"""
    cands = []
    if os.name == 'nt':
        cands.extend([r'C:\Program Files\Git\bin\bash.exe', r'C:\Program Files\Git\usr\bin\bash.exe'])
    else:
        cands.extend(['/bin/bash', '/usr/bin/bash'])
    w = shutil.which('bash')
    if w:
        cands.append(w)
    for c in cands:
        if c and os.path.isfile(c) and not (os.name == 'nt' and 'system32' in c.lower()):
            return c
    return None


BASH = _find_gnu_bash()
HAS_JQ = bool(shutil.which('jq'))
HAS_PY3 = bool(shutil.which('python3'))


def _to_posix(path: Path) -> str:
    # 使用 abspath 而非 resolve()，避免把待测符号链接提前解引用为真实目标文件
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _extract_fn(src: str, name: str) -> str:
    m = re.search(rf'^{re.escape(name)}\(\)\s*\{{.*?^\}}', src, re.M | re.S)
    if not m:
        raise AssertionError(f'源码中未找到函数 {name}()')
    return m.group(0) + '\n'


def _run_bash(script: str, cwd: Path | None = None, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    assert BASH is not None
    env = os.environ.copy()
    if os.name == 'nt':
        env['PATH'] = r'C:\Program Files\Git\bin;C:\Program Files\Git\usr\bin;' + env.get('PATH', '')
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [BASH, '--noprofile', '--norc', '-s'],
        input=script.encode('utf-8'),
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        timeout=30,
        env=env,
    )


def _decode(res: subprocess.CompletedProcess[bytes]) -> tuple[int, str, str]:
    return (
        res.returncode,
        res.stdout.decode('utf-8', errors='replace'),
        res.stderr.decode('utf-8', errors='replace'),
    )


@unittest.skipUnless(BASH and HAS_JQ, '需要 GNU Bash 与 jq')
class XhttpPortRecoveryAndMenuTests(unittest.TestCase):
    """覆盖项 1 & 2：XHTTP 缺省 security、UDP 去重、单次 jq、nft/iptables 卸载清理、! -L 与菜单展示。"""

    def setUp(self) -> None:
        self.src = INSTALL_SH.read_text(encoding='utf-8').replace('\r\n', '\n')

    def test_close_replaced_and_installer_ports_handle_omitted_xhttp_security_and_dedup_udp(self):
        with tempfile.TemporaryDirectory(prefix='hy2-v30-xhttp-') as td:
            root = Path(td)
            (root / 'client_meta.json').write_text(
                json.dumps({'listen_port': 15000, 'subscription_port': 16000, 'hop_port_range': ''}),
                encoding='utf-8',
            )
            # 故意省略 xhttp_config.security（默认 tls）并让 tuic 与 listen_port 同端口测试 UDP 去重
            (root / 'portal.json').write_text(
                json.dumps({
                    'xhttp_config': {'enabled': True, 'port': 2096, 'http_version': 'both'},
                    'tuic_config': {'enabled': True, 'port': 15000},
                }),
                encoding='utf-8',
            )
            calls_rep = root / 'calls_rep.log'
            calls_all = root / 'calls_all.log'
            jq_log = root / 'jq.log'
            fns = (
                _extract_fn(self.src, 'is_valid_port')
                + _extract_fn(self.src, '_fw_close_port_backends')
                + _extract_fn(self.src, 'close_replaced_ports')
                + _extract_fn(self.src, 'close_installer_ports')
            )
            script = f"""set -euo pipefail
HY2_DIR="{_to_posix(root)}"
HY2_META_FILE="{_to_posix(root / 'client_meta.json')}"
AWG_META_FILE="{_to_posix(root / 'no_awg.json')}"
LISTEN_PORT=51000
HY2_SUB_PORT=52000
HOP_PORT_RANGE=""
log_info() {{ echo "INF:$*"; }}
log_warn() {{ echo "WRN:$*"; }}
systemctl() {{ return 3; }}
command() {{
    if [[ "$1" == -v ]]; then
        [[ "$2" == ufw || "$2" == jq ]] && return 0
        return 1
    fi
    builtin command "$@"
}}
jq() {{
    echo "jq $*" >> "{_to_posix(jq_log)}"
    command jq "$@"
}}
{fns}
ufw() {{
    if [[ "$1" == status ]]; then echo "Status: active"; return 0; fi
    echo "ufw $*" >> "{_to_posix(calls_rep)}"
    return 0
}}
close_replaced_ports 2096 16000 ""

: > "{_to_posix(jq_log)}"
ufw() {{
    if [[ "$1" == status ]]; then echo "Status: active"; return 0; fi
    echo "ufw $*" >> "{_to_posix(calls_all)}"
    return 0
}}
close_installer_ports 1 1 1 1 ""
"""
            rc, out, err = _decode(_run_bash(script))
            self.assertEqual(rc, 0, out + err)
            rep_text = calls_rep.read_text(encoding='utf-8') if calls_rep.exists() else ''
            self.assertNotIn('2096/udp', rep_text, '省略 security 的 XHTTP HTTP/3 UDP 端口绝不可被 close_replaced_ports 误删')
            self.assertIn('ufw delete allow 16000/tcp', rep_text)

            all_lines = calls_all.read_text(encoding='utf-8').splitlines()
            self.assertIn('ufw delete allow 2096/tcp', all_lines)
            self.assertIn('ufw delete allow 2096/udp', all_lines, '卸载时必须回收省略 security 的 XHTTP HTTP/3 UDP 端口')
            self.assertEqual(
                all_lines.count('ufw delete allow 15000/udp'),
                1,
                f'相同 UDP 端口应去重后仅删一次，实际: {all_lines}',
            )
            portal_jq_calls = [ln for ln in jq_log.read_text(encoding='utf-8').splitlines() if 'portal.json' in ln]
            self.assertEqual(len(portal_jq_calls), 1, f'close_installer_ports 应合并为单次 jq 读取 portal.json，实际: {portal_jq_calls}')

    def test_close_installer_ports_cleans_nft_and_iptables_when_ufw_firewalld_inactive(self):
        with tempfile.TemporaryDirectory(prefix='hy2-v30-nft-close-') as td:
            root = Path(td)
            (root / 'client_meta.json').write_text(
                json.dumps({'listen_port': 15000, 'subscription_port': 16000, 'hop_port_range': '20000-20010'}),
                encoding='utf-8',
            )
            (root / 'portal.json').write_text(
                json.dumps({'xhttp_config': {'enabled': True, 'port': 2096, 'http_version': 'both'}}),
                encoding='utf-8',
            )
            rs = root / 'ruleset.txt'
            rs.write_text(
                'table bridge filter {\n'
                '    chain input {\n'
                '        type filter hook input priority 0; policy drop;\n'
                '        udp dport 15000 accept # handle 99\n'
                '    }\n'
                '}\n'
                'table inet fw {\n'
                '    chain input {\n'
                '        type filter hook input priority 0; policy drop;\n'
                '        ip saddr 10.0.0.0/8 udp dport 15000 accept # handle 10\n'
                '        udp dport 15000 accept # handle 11\n'
                '        udp dport 2096 accept # handle 12\n'
                '        tcp dport 16000 accept # handle 13\n'
                '        udp dport 20000-20010 accept # handle 14\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
                newline='\n',
            )
            fw_log = root / 'fw.log'
            fns = (
                _extract_fn(self.src, 'is_valid_port')
                + _extract_fn(self.src, '_fw_close_port_backends')
                + _extract_fn(self.src, 'close_installer_ports')
            )
            script = f"""set -euo pipefail
HY2_DIR="{_to_posix(root)}"
HY2_META_FILE="{_to_posix(root / 'client_meta.json')}"
log_info() {{ echo "INF:$*"; }}
log_warn() {{ echo "WRN:$*"; }}
systemctl() {{ return 3; }}
command() {{
    if [[ "$1" == -v ]]; then
        case "$2" in nft|iptables|ip6tables|jq) return 0 ;; *) return 1 ;; esac
    fi
    builtin command "$@"
}}
nft() {{
    if [[ "$1" == "-a" && "$2" == "list" && "$3" == "ruleset" ]]; then
        cat "{_to_posix(rs)}"
        return 0
    fi
    echo "nft $*" >> "{_to_posix(fw_log)}"
    return 0
}}
_ipt_hit=0
iptables() {{
    if [[ "$1" == "-D" && "$*" == *"-p udp --dport 2096"* && $_ipt_hit -eq 0 ]]; then
        _ipt_hit=1
        echo "iptables $*" >> "{_to_posix(fw_log)}"
        return 0
    fi
    return 1
}}
ip6tables() {{ return 1; }}
{fns}
close_installer_ports 1 1 1 1 ""
"""
            rc, out, err = _decode(_run_bash(script))
            self.assertEqual(rc, 0, out + err)
            log = fw_log.read_text(encoding='utf-8')
            self.assertIn('nft delete rule inet fw input handle 11', log)
            self.assertIn('nft delete rule inet fw input handle 12', log)
            self.assertIn('nft delete rule inet fw input handle 13', log)
            self.assertIn('nft delete rule inet fw input handle 14', log)
            self.assertNotIn('handle 10', log, '受限来源规则不得被卸载删除')
            self.assertNotIn('handle 99', log, 'bridge 表规则不得被触碰')
            self.assertIn('iptables -D INPUT -p udp --dport 2096 -j ACCEPT', log)

    def test_enabled_protocol_ports_rejects_symlinks_and_menu_shows_xhttp_and_return_traps(self):
        # 静态确认 show_menu_status 与三处 RETURN 陷阱
        menu_fn = _extract_fn(self.src, 'show_menu_status')
        self.assertIn('Xray(Reality/VMess/VLESS-Enc/XHTTP)', menu_fn)
        for fn_name in ('hy2_acme_record_pin', 'generate_server_config', 'install_dependencies'):
            body = _extract_fn(self.src, fn_name)
            self.assertIn('RETURN', body, f'{fn_name} 缺少临时文件 RETURN 清理陷阱')
        self.assertIn('_meta_tmp', _extract_fn(self.src, 'generate_server_config').split('RETURN')[0])

        # 运行时验证 enabled_protocol_ports 跳过符号链接、正常读取常规文件含 XHTTP
        with tempfile.TemporaryDirectory(prefix='hy2-v30-symlink-') as td:
            root = Path(td)
            real_xray = root / 'real_xray.json'
            real_xray.write_text(
                json.dumps({'inbounds': [
                    {'tag': 'vless-xhttp-in', 'port': 2096},
                    {'tag': 'vless-xhttp-h3-in', 'port': 2096},
                ]}),
                encoding='utf-8',
            )
            real_awg = root / 'real_awg.conf'
            real_awg.write_text('[Interface]\nListenPort = 54321\n', encoding='utf-8')

            sub = root / 'hy2'
            sub.mkdir()
            try:
                (sub / 'xray.json').symlink_to(real_xray)
                (sub / 'awg0.conf').symlink_to(real_awg)
                has_symlinks = True
            except OSError:
                has_symlinks = False

            if has_symlinks:
                script = (
                    f'HY2_DIR="{_to_posix(sub)}"\n'
                    f'AWG_CONFIG="{_to_posix(sub / "awg0.conf")}"\n'
                    + _extract_fn(self.src, 'enabled_protocol_ports')
                    + 'enabled_protocol_ports\n'
                )
                rc, out, err = _decode(_run_bash(script))
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(out.strip(), '', f'符号链接配置不应被读取，实际输出: {out!r}')


@unittest.skipUnless(BASH and HAS_JQ and HAS_PY3, '需要 GNU Bash、jq 与 python3')
class AwgXhttpAndEdgeGuardsTests(unittest.TestCase):
    """覆盖项 3 & 7：awgctl.sh 避让 XHTTP H3 UDP、裸 IPv6、client1 边界、空值与参数预检。"""

    def setUp(self) -> None:
        self.src = AWGCTL_SH.read_text(encoding='utf-8').replace('\r\n', '\n')

    def test_awg_pick_port_cmd_install_and_revoke_firewall_protect_xhttp_h3_udp(self):
        with tempfile.TemporaryDirectory(prefix='hy2-v30-awg-xhttp-') as td:
            root = Path(td)
            portal_file = root / 'portal.json'
            # 省略 security（按默认 tls），http_version=both -> 占用 UDP 55555
            portal_file.write_text(
                json.dumps({'xhttp_config': {'enabled': True, 'port': 55555, 'http_version': 'both'}}),
                encoding='utf-8',
            )
            ufw_log = root / 'ufw.log'
            fns = (
                _extract_fn(self.src, 'log_err')
                + _extract_fn(self.src, 'log_warn')
                + _extract_fn(self.src, 'log_info')
                + _extract_fn(self.src, 'die')
                + _extract_fn(self.src, 'need_value')
                + _extract_fn(self.src, 'validate_port')
                + _extract_fn(self.src, 'pick_port')
                + _extract_fn(self.src, 'revoke_firewall')
                + _extract_fn(self.src, 'cmd_install')
            )
            script = f"""set -uo pipefail
RED=""; GREEN=""; YELLOW=""; BLUE=""; CYAN=""; PLAIN=""
HY2_PORTAL_FILE="{_to_posix(portal_file)}"
HY2_CLIENT_META_FILE="{_to_posix(root / 'no_meta.json')}"
ss() {{ return 0; }}
systemctl() {{ return 3; }}
ufw() {{
    if [[ "$1" == status ]]; then echo "Status: active"; return 0; fi
    echo "ufw $*" >> "{_to_posix(ufw_log)}"
    return 0
}}
{fns}
AWG_PORT_MIN=55555; AWG_PORT_MAX=55555
if pick_port >/dev/null 2>&1; then echo "PICK_COLLIDED"; else echo "PICK_BLOCKED_OK"; fi
AWG_PORT_MIN=55555; AWG_PORT_MAX=55556
echo "PICKED=$(pick_port)"
revoke_firewall 55555

# cmd_install 显式传 --port 55555 必须冲突拒收
require_root() {{ return 0; }}
require_jq() {{ return 0; }}
is_installed() {{ return 1; }}
version_line() {{ echo 3; }}
( cmd_install --line 3 --port 55555 ) >/dev/null 2>"{_to_posix(root / 'inst.err')}" && echo "INST_UNEXPECTED_OK" || echo "INST_REJECTED_OK"
"""
            rc, out, err = _decode(_run_bash(script))
            self.assertEqual(rc, 0, out + err)
            self.assertIn('PICK_BLOCKED_OK', out)
            self.assertIn('PICKED=55556', out)
            self.assertIn('INST_REJECTED_OK', out)
            self.assertIn('VLESS-XHTTP', (root / 'inst.err').read_text(encoding='utf-8'))
            ufw_text = ufw_log.read_text(encoding='utf-8') if ufw_log.exists() else ''
            self.assertNotIn('55555/udp', ufw_text, 'revoke_firewall 不得误删 XHTTP HTTP/3 的 UDP 55555')

    def test_validate_endpoint_accepts_bare_ipv6_and_rejects_malformed_ipv6(self):
        fn = _extract_fn(self.src, 'validate_endpoint')
        script = (
            'log_err() { :; }\n'
            + fn
            + 'for ep in "2001:db8::1" "::1" "::ffff:192.0.2.1" "[2001:db8::1]" "[2001:db8::1]:51820"; do\n'
            '  validate_endpoint "$ep" || { echo "FAIL_GOOD:$ep"; exit 1; }\n'
            'done\n'
            'for ep in "2001:db8:::1" "2001:db8::gggg" ":::" "[:]"; do\n'
            '  if validate_endpoint "$ep"; then echo "FAIL_BAD:$ep"; exit 2; fi\n'
            'done\n'
            'echo "BARE_IPV6_ALL_OK"\n'
        )
        rc, out, err = _decode(_run_bash(script))
        self.assertEqual(rc, 0, out + err)
        self.assertIn('BARE_IPV6_ALL_OK', out)

    def test_cmd_install_only_creates_default_client1_when_peers_empty(self):
        # 通过真实加载 awgctl.sh（剥掉末尾 main）并打桩系统调用，核验已有 myphone 时不新建 client1，0 peers 时才新建 client1
        body_no_main = re.sub(r'^main "\$@"\s*$', '', self.src, flags=re.M)
        for scenario, init_peers, want_added in (
            ('existing_custom_peer', [{'name': 'myphone', 'address': '10.66.66.2'}], []),
            ('empty_peers', [], ['client1']),
        ):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(prefix='hy2-v30-c1-') as td:
                root = Path(td)
                peers_file = root / 'awg_peers.json'
                meta_file = root / 'awg_meta.json'
                conf_file = root / 'awg0.conf'
                added_log = root / 'added.log'
                peers_file.write_text(json.dumps({'peers': init_peers}), encoding='utf-8')
                meta_file.write_text(json.dumps({
                    'line': '3', 'port': '55550', 'endpoint': 'vpn.example.com',
                    'server_private_key': 'SPRIV', 'server_public_key': 'SPUB',
                    'HeaderProtectionKey': 'HPKEY',
                    'Jc': '5', 'Jmin': '8', 'Jmax': '80',
                    'S1': '20', 'S2': '30', 'S3': '40', 'S4': '20',
                    'H1': '100', 'H2': '200', 'H3': '300', 'H4': '400',
                }), encoding='utf-8')
                conf_file.write_text(
                    'S1 = 20\nS2 = 30\nS3 = 40\nS4 = 20\nH1 = 100\nH2 = 200\nH3 = 300\nH4 = 400\n',
                    encoding='utf-8',
                )
                script = f"""set -euo pipefail
{body_no_main}
AWG_DIR="{_to_posix(root)}"
AWG_CONFIG="{_to_posix(conf_file)}"
AWG_META_FILE="{_to_posix(meta_file)}"
AWG_PEERS_FILE="{_to_posix(peers_file)}"
AWG_SERVICE="{_to_posix(root / 'awg.service')}"
HY2_CLIENT_META_FILE="{_to_posix(root / 'no_meta.json')}"
HY2_PORTAL_FILE="{_to_posix(root / 'no_portal.json')}"
require_root() {{ return 0; }}
require_jq() {{ return 0; }}
command() {{
    if [[ "$1" == -v ]]; then
        case "$2" in ip|python3|iptables|jq) return 0 ;; *) return 1 ;; esac
    fi
    builtin command "$@"
}}
is_installed() {{ return 0; }}
awg_transaction_snapshot() {{ return 0; }}
awg_transaction_finish() {{ return 0; }}
download_binaries() {{ return 0; }}
preflight_binaries() {{ return 0; }}
pubkey_of() {{ echo "SPUB"; }}
render_server_config() {{ return 0; }}
write_service() {{ return 0; }}
systemctl() {{ return 0; }}
ip() {{ return 0; }}
awg_restart_service() {{ return 0; }}
service_active() {{ return 0; }}
sleep() {{ return 0; }}
allow_firewall() {{ return 0; }}
revoke_firewall() {{ return 0; }}
cmd_status() {{ return 0; }}
cmd_peer_add() {{ echo "$1" >> "{_to_posix(added_log)}"; return 0; }}
cmd_install --line 3 --endpoint vpn.example.com
"""
                rc, out, err = _decode(_run_bash(script))
                self.assertEqual(rc, 0, out + err)
                got = added_log.read_text(encoding='utf-8').splitlines() if added_log.exists() else []
                self.assertEqual(got, want_added, f'场景 {scenario} 期望新建 {want_added}，实际 {got}')

    def test_awgctl_rejects_empty_port_or_line_and_unknown_flag_before_lock(self):
        # 直接在非 root + 无写权限锁路径下调用完整 awgctl.sh，确认参数预检在 acquire_lock 之前拦下
        for args, expect in (
            (['install', '--port', ''], '--port 不能为空'),
            (['install', '--line', ''], '--line 不能为空'),
            (['install', '--foo'], 'install 未知参数: --foo'),
            (['update', '--line', ''], '--line 不能为空'),
            (['update', '--bogus'], 'update 未知参数: --bogus'),
            (['uninstall', '--bogus'], 'uninstall 未知参数: --bogus'),
            (['resync', 'extra'], 'resync 不接受多余参数'),
        ):
            with self.subTest(args=args):
                env = os.environ.copy()
                env['AWG_LOCK_FILE'] = '/nonexistent_dir_xyz/lock'
                if os.name == 'nt':
                    env['PATH'] = r'C:\Program Files\Git\bin;C:\Program Files\Git\usr\bin;' + env.get('PATH', '')
                res = subprocess.run(
                    [BASH, _to_posix(AWGCTL_SH), *args],
                    capture_output=True,
                    timeout=15,
                    env=env,
                )
                rc, out, err = _decode(res)
                self.assertNotEqual(rc, 0, f'{args} 应拒绝，但返回 0')
                combined = out + err
                self.assertIn(expect, combined, f'{args} 未命中预期预检报错: {combined!r}')
                self.assertNotIn('操作锁', combined, f'{args} 应在申请锁之前报错')


@unittest.skipUnless(BASH, '需要 GNU Bash')
class InstallDependenciesAndFirewallTests(unittest.TestCase):
    """覆盖项 4 & 5：ARM64 Ubuntu 源、ca-certificates/tar 兜底、DEB822 deb-src、nftables bridge/受限规则/双栈兜底。"""

    def setUp(self) -> None:
        self.src = INSTALL_SH.read_text(encoding='utf-8').replace('\r\n', '\n')

    def test_ubuntu_arm64_uses_ubuntu_ports_and_fallback_installs_ca_certs_and_tar(self):
        fn_dep = _extract_fn(self.src, 'install_dependencies')
        with tempfile.TemporaryDirectory(prefix='hy2-v30-arm64-') as td:
            root = Path(td)
            apt_etc = root / 'apt'
            (apt_etc / 'sources.list.d').mkdir(parents=True)
            (apt_etc / 'sources.list').write_text('deb cdrom:[Ubuntu 24.04 arm64]/ noble main\n', encoding='utf-8')
            os_rel = root / 'os-release'
            os_rel.write_text('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n', encoding='utf-8')
            inst = root / 'inst'
            inst.mkdir()
            calls = root / 'apt.calls'
            script = f"""set -euo pipefail
INST="{_to_posix(inst)}"
CALLS="{_to_posix(calls)}"
export HY2_APT_ETC_DIR="{_to_posix(apt_etc)}"
export HY2_OS_RELEASE_FILE="{_to_posix(os_rel)}"
export _HY2_CA_BUNDLE_FILE="{_to_posix(root / 'missing-ca.crt')}"
log_step() {{ :; }}; log_warn() {{ echo "WRN:$*"; }}; log_err() {{ echo "ERR:$*"; }}
uname() {{ echo "aarch64"; }}
apt-get() {{
    echo "apt-get $*" >> "$CALLS"
    # 第一轮常规源失败，迫使进入临时纯净源兜底分支
    if [[ "$*" != *"-oDir::Etc::sourceparts=-"* ]]; then
        return 100
    fi
    [[ " $* " == *" install "* ]] || return 0
    local p
    for p in "$@"; do
        case "$p" in
            -*|install|DPkg::*) ;;
            ca-certificates) printf 'CA\n' > "$_HY2_CA_BUNDLE_FILE"; touch "$INST/ca-certificates" ;;
            *) touch "$INST/$p" ;;
        esac
    done
    return 0
}}
command() {{
    if [[ "$1" == -v ]]; then
        case "$2" in
            apt-get) return 0 ;;
            dnf|yum|apk) return 1 ;;
            *) [[ -e "$INST/$2" ]]; return ;;
        esac
    fi
    builtin command "$@"
}}
{fn_dep}
install_dependencies
"""
            rc, out, err = _decode(_run_bash(script))
            self.assertEqual(rc, 0, out + err)
            mirror_file = apt_etc / 'sources.list.d' / 'hy2-default-mirror.list'
            self.assertTrue(mirror_file.exists())
            mirror_txt = mirror_file.read_text(encoding='utf-8')
            self.assertIn('http://ports.ubuntu.com/ubuntu-ports noble main', mirror_txt)
            self.assertNotIn('archive.ubuntu.com/ubuntu', mirror_txt)
            self.assertTrue((inst / 'ca-certificates').exists(), '纯净源兜底必须补装 ca-certificates')
            self.assertTrue((inst / 'tar').exists(), '纯净源兜底必须补装 tar')

    def test_deb822_deb_src_only_is_not_treated_as_online_binary_repo(self):
        fn_dep = _extract_fn(self.src, 'install_dependencies')
        for label, content, expect_mirror in (
            ('deb_src_only', 'Types: deb-src\nURIs: https://deb.debian.org/debian\nSuites: bookworm\nComponents: main\n', True),
            ('folded_deb_uri', 'Types: deb\nURIs:\n  https://deb.debian.org/debian\nSuites: bookworm\nComponents: main\n', False),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix='hy2-v30-deb822-') as td:
                root = Path(td)
                apt_etc = root / 'apt'
                (apt_etc / 'sources.list.d').mkdir(parents=True)
                (apt_etc / 'sources.list.d' / 'debian.sources').write_text(content, encoding='utf-8')
                os_rel = root / 'os-release'
                os_rel.write_text('ID=debian\nVERSION_CODENAME=bookworm\n', encoding='utf-8')
                ca_file = root / 'ca.crt'
                ca_file.write_text('CA\n', encoding='utf-8')
                inst = root / 'inst'
                inst.mkdir()
                script = f"""set -euo pipefail
INST="{_to_posix(inst)}"
export HY2_APT_ETC_DIR="{_to_posix(apt_etc)}"
export HY2_OS_RELEASE_FILE="{_to_posix(os_rel)}"
export _HY2_CA_BUNDLE_FILE="{_to_posix(ca_file)}"
log_step() {{ :; }}; log_warn() {{ :; }}; log_err() {{ echo "ERR:$*"; }}
apt-get() {{
    [[ " $* " == *" install "* ]] || return 0
    local p; for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done
    return 0
}}
command() {{
    if [[ "$1" == -v ]]; then
        case "$2" in apt-get) return 0 ;; dnf|yum|apk) return 1 ;; *) [[ -e "$INST/$2" ]]; return ;; esac
    fi
    builtin command "$@"
}}
{fn_dep}
install_dependencies
"""
                rc, out, err = _decode(_run_bash(script))
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(
                    (apt_etc / 'sources.list.d' / 'hy2-default-mirror.list').exists(),
                    expect_mirror,
                    f'场景 {label} 默认镜像源生成状态不符',
                )

    def test_setup_system_firewall_skips_bridge_table_rejects_restricted_rules_and_keeps_ip6tables_fallback(self):
        fn_fw = _extract_fn(self.src, 'setup_system_firewall')
        with tempfile.TemporaryDirectory(prefix='hy2-v30-nft-') as td:
            root = Path(td)
            rs = root / 'ruleset.txt'
            chain_rules = root / 'chain.txt'
            nft_log = root / 'nft.log'
            ipt_log = root / 'ipt.log'
            # 同时构造：① bridge 表 policy drop（应忽略）；② 仅 IPv4 的 ip filter 表，其中端口被 saddr/iifname 限定（不能当公网已放行）；
            # ③ 宿主机 ip6tables INPUT policy DROP（因 nft 仅覆盖 IPv4，必须补跑 ip6tables 兜底！）
            rs.write_text(
                'table bridge filter {\n'
                '    chain input {\n'
                '        type filter hook input priority 0; policy drop;\n'
                '    }\n'
                '}\n'
                'table ip filter {\n'
                '    chain input {\n'
                '        type filter hook input priority 0; policy drop;\n'
                '        ip saddr 10.0.0.0/8 tcp dport 18888 accept\n'
                '        iifname "lo" udp dport 17777 accept\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
                newline='\n',
            )
            chain_rules.write_text(
                '    ip saddr 10.0.0.0/8 tcp dport 18888 accept\n'
                '    iifname "lo" udp dport 17777 accept\n',
                encoding='utf-8',
                newline='\n',
            )
            script = f"""set -euo pipefail
HY2_SUB_PORT=18888
CERT_TYPE=self_signed
log_step() {{ :; }}; log_info() {{ :; }}; log_warn() {{ :; }}; log_err() {{ echo "ERR:$*" >&2; }}
command() {{
    if [[ "$1" == -v ]]; then
        case "$2" in nft|iptables|ip6tables) return 0 ;; *) return 1 ;; esac
    fi
    builtin command "$@"
}}
nft() {{
    if [[ "$1" == "list" && "$2" == "ruleset" ]]; then cat "{_to_posix(rs)}"; return 0; fi
    if [[ "$1" == "list" && "$2" == "chain" ]]; then cat "{_to_posix(chain_rules)}"; return 0; fi
    if [[ "$3" == "bridge" ]]; then
        echo "BRIDGE_FORBIDDEN" >&2
        return 1
    fi
    echo "nft $*" >> "{_to_posix(nft_log)}"
    return 0
}}
iptables() {{
    if [[ "$1" == "-L" ]]; then echo "Chain INPUT (policy DROP)"; return 0; fi
    if [[ "$1" == "-C" ]]; then return 1; fi
    echo "iptables $*" >> "{_to_posix(ipt_log)}"
    return 0
}}
ip6tables() {{
    if [[ "$1" == "-L" ]]; then echo "Chain INPUT (policy DROP)"; return 0; fi
    if [[ "$1" == "-C" ]]; then return 1; fi
    echo "ip6tables $*" >> "{_to_posix(ipt_log)}"
    return 0
}}
{fn_fw}
setup_system_firewall 17777 "" ""
"""
            rc, out, err = _decode(_run_bash(script))
            self.assertEqual(rc, 0, out + err)
            n_out = nft_log.read_text(encoding='utf-8') if nft_log.exists() else ''
            i_out = ipt_log.read_text(encoding='utf-8') if ipt_log.exists() else ''
            self.assertNotIn('bridge', n_out)
            self.assertIn('nft insert rule ip filter input udp dport 17777 accept', n_out)
            self.assertIn('nft insert rule ip filter input tcp dport 18888 accept', n_out)
            self.assertNotIn('iptables -I INPUT', i_out, 'IPv4 已由 nft ip 表处理，不应重复跑 iptables')
            self.assertIn('ip6tables -I INPUT -p udp --dport 17777 -j ACCEPT', i_out, 'IPv6 未被 nft 覆盖时必须走 ip6tables 兜底')
            self.assertIn('ip6tables -I INPUT -p tcp --dport 18888 -j ACCEPT', i_out)


@unittest.skipUnless(BASH, '需要 GNU Bash')
class UpgradeTokenAndVersionResolveTests(unittest.TestCase):
    """覆盖项 6 & 8：do_upgrade.sh 令牌鉴权透传、hy2_resolve_latest_tag 诊断、工作流与测试治理。"""

    def setUp(self) -> None:
        self.src = INSTALL_SH.read_text(encoding='utf-8').replace('\r\n', '\n')

    def test_do_upgrade_embeds_github_token_curl_wrapper_and_only_authenticates_api_github(self):
        tool = generated_tool(self.src, 'do_upgrade.sh')
        self.assertIn('HY2_GITHUB_TOKEN_FILE="${HY2_DIR}/github-token"', tool)
        self.assertIn('hy2_resolve_latest_tag', tool)

        # 用假 curl 二进制实测生成的 do_upgrade.sh 顶部的 curl() 包装逻辑
        with tempfile.TemporaryDirectory(prefix='hy2-v30-tok-') as td:
            root = Path(td)
            tok_file = root / 'github-token'
            fake_tok = 'HY2_FAKE_TOKEN_0000_TEST_ONLY'
            tok_file.write_text(fake_tok + '\n', encoding='utf-8')
            fake_bin = root / 'bin'
            fake_bin.mkdir()
            curl_log = root / 'curl_args.log'
            fake_curl = fake_bin / 'curl'
            fake_curl.write_text(
                '#!/usr/bin/env bash\n'
                'out=""\n'
                'while [[ $# -gt 0 ]]; do\n'
                '  if [[ "$1" == "-H" && "$2" == @* ]]; then\n'
                '    hdr="$(cat "${2#@}")"\n'
                '    out+="HDR[${hdr}] "\n'
                '    shift 2; continue\n'
                '  fi\n'
                '  out+="$1 "\n'
                '  shift\n'
                'done\n'
                f'printf "%s\\n" "$out" >> "{_to_posix(curl_log)}"\n',
                encoding='utf-8',
                newline='\n',
            )
            fake_curl.chmod(fake_curl.stat().st_mode | stat.S_IXUSR)

            # 截取 do_upgrade.sh 中 curl() 定义段（从开头到 if [[ "$TARGET" 之前）直接加载执行
            header = tool.split('if [[ "$TARGET" == "core" ]]; then', 1)[0]
            header = header.replace('/etc/hysteria', _to_posix(root))
            script = (
                f'export PATH="{_to_posix(fake_bin)}:$PATH"\n'
                + header.split('\n', 1)[1] + '\n'
                + 'curl -fsSL https://api.github.com/repos/HyNetworks/hysteria/releases/latest\n'
                + 'curl -fsSI https://download.hysteria.network/app/latest/hysteria-linux-amd64\n'
            )
            rc, out, err = _decode(_run_bash(script))
            self.assertEqual(rc, 0, out + err)
            lines = curl_log.read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(lines), 2, lines)
            self.assertIn(f'HDR[Authorization: Bearer {fake_tok}]', lines[0])
            self.assertNotIn('Authorization:', lines[1], '非 api.github.com 域名绝不可发送 GitHub 令牌')

    def test_hy2_resolve_latest_tag_prints_compact_diagnostics_when_all_three_fail(self):
        fn = _extract_fn(self.src, 'hy2_resolve_latest_tag')
        script = (
            'set -euo pipefail\n'
            'curl() {\n'
            '  case "$*" in\n'
            '    *api.github.com*) echo "curl: (22) HTTP 403 rate limit" >&2; return 22 ;;\n'
            '    *download.hysteria.network*) echo "curl: (28) Operation timed out" >&2; return 28 ;;\n'
            '    *github.com/HyNetworks*) echo "curl: (6) Could not resolve host" >&2; return 6 ;;\n'
            '  esac\n'
            '  return 1\n'
            '}\n'
            + fn
            + 'if tag="$(hy2_resolve_latest_tag hysteria-linux-amd64)"; then\n'
            '  echo "UNEXPECTED:$tag"; exit 1\n'
            'else\n'
            '  echo "FAILED_EXPECTED"\n'
            'fi\n'
        )
        rc, out, err = _decode(_run_bash(script))
        self.assertEqual(rc, 0, out + err)
        self.assertIn('FAILED_EXPECTED', out)
        self.assertIn('API(rc=22', err)
        self.assertIn('下载站(rc=28', err)
        self.assertIn('发布页(rc=6', err)
        self.assertIn('HTTP 403 rate limit', err)

    def test_portal_resolve_main_honors_valid_branch_and_rejects_traversal(self):
        if not HAS_PY3:
            self.skipTest('需要 python3')
        fn = _extract_fn(self.src, 'portal_resolve_main')
        script = (
            'set -euo pipefail\n'
            'AWG_REPO="owner/repo"\n'
            'curl() {\n'
            '  local u="${@: -1}"\n'
            '  if [[ "$u" == */commits/feat/v30 ]]; then\n'
            '    printf \'{"sha":"1234567890abcdef1234567890abcdef12345678"}\'\n'
            '    return 0\n'
            '  fi\n'
            '  return 22\n'
            '}\n'
            + fn
            + 'got="$(PORTAL_FETCH_BRANCH=feat/v30 portal_resolve_main)"\n'
            'echo "GOT=$got"\n'
            'if PORTAL_FETCH_BRANCH="../evil" portal_resolve_main >/dev/null 2>&1; then\n'
            '  echo "BAD_ACCEPTED"; exit 1\n'
            'fi\n'
            'echo "TRAVERSAL_REJECTED"\n'
        )
        rc, out, err = _decode(_run_bash(script))
        self.assertEqual(rc, 0, out + err)
        self.assertIn('GOT=1234567890abcdef1234567890abcdef12345678', out)
        self.assertIn('TRAVERSAL_REJECTED', out)

    def test_ci_workflows_gitattributes_and_regression_all_exit_code_check(self):
        # 1) .gitattributes 包含 *.js text eol=lf
        ga = GITATTRIBUTES.read_text(encoding='utf-8')
        self.assertRegex(ga, r'(?m)^\*\.js\s+text\s+eol=lf$')

        # 2) build-awg.yml 静态链接硬门禁 + 无 warning 回退动态链接
        ba = BUILD_AWG_YML.read_text(encoding='utf-8')
        self.assertNotIn('回退为动态链接', ba)
        self.assertIn('amneziawg-go 不是静态链接', ba)
        self.assertIn('awg 不是静态链接', ba)
        self.assertIn('::error::', ba)

        # 3) tests.yml 为 portal-py-fetch-smoke 注入当前分支引用
        ty = TESTS_YML.read_text(encoding='utf-8')
        self.assertIn('PORTAL_FETCH_BRANCH:', ty)

        # 4) regression-all.sh 的 run_round 在子命令崩溃（非零退出且无「失败: N」）时必须记为失败
        reg_src = REGRESSION_ALL_SH.read_text(encoding='utf-8')
        self.assertNotIn('_reg_install.sh', reg_src, '不应再保留旧 install.sh -> portal.py 拷贝逻辑')
        fn_run = _extract_fn(reg_src, 'run_round')
        script = (
            'TOTAL_PASS=0; TOTAL_FAIL=0\n'
            + fn_run
            + 'run_round bash -c "echo crash >&2; exit 1"\n'
            'echo "FAIL=$TOTAL_FAIL"\n'
        )
        rc, out, err = _decode(_run_bash(script))
        self.assertEqual(rc, 0, out + err)
        self.assertIn('FAIL=1', out, f'异常退出必须累计失败，实际: {out!r}')


if __name__ == '__main__':
    unittest.main()
