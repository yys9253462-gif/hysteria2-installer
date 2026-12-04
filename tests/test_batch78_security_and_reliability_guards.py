"""第七十八批十项高危安全与重磅中危修复回归测试（门户 2.91）。"""

import ast
import copy
import email.message
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402
import portal_assets  # noqa: E402

XCFG_PATH = ROOT / 'usage-meter-xray-config-20261007-v1.py'
_XCFG_SPEC = importlib.util.spec_from_file_location('usage_meter_xray_config_b78', XCFG_PATH)
XCFG = importlib.util.module_from_spec(_XCFG_SPEC)
_XCFG_SPEC.loader.exec_module(XCFG)

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
INSTALL_SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
README_SRC = (ROOT / 'README.md').read_text(encoding='utf-8').replace('\r\n', '\n')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8').replace('\r\n', '\n')


def _find_posix_bash():
    """查找可用 GNU Bash 解释器，在 Windows 下跳过系统子系统入口。"""
    cands = []
    if os.name == 'nt':
        cands.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
    found = shutil.which('bash')
    if found:
        cands.append(found)
    for cand in cands:
        if not cand or not Path(cand).is_file():
            continue
        if os.name == 'nt' and 'system32' in cand.lower():
            continue
        return cand
    return None


BASH_BIN = _find_posix_bash()
NODE_BIN = shutil.which('node')


def _to_posix(path: Path) -> str:
    """将本机路径转换为可移植正斜杠路径，兼容 Git Bash 盘符映射。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_bash(script: str, env=None, timeout=30):
    """通过纯 LF 临时脚本执行 Bash 行为验证。"""
    assert BASH_BIN is not None
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    with tempfile.TemporaryDirectory(prefix='hy2-b78-sh-') as td:
        sp = Path(td) / 'case.sh'
        sp.write_bytes(script.replace('\r\n', '\n').encode('utf-8'))
        return subprocess.run(
            [BASH_BIN, _to_posix(sp)],
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            env=run_env,
            timeout=timeout,
        )


def _extract_shell_fn(src: str, name: str) -> str:
    """按顶格定义与内嵌文档状态提取 install.sh 中的外壳函数体。"""
    start = src.index(f'{name}() {{\n')
    lines = src[start:].splitlines(keepends=True)
    in_heredoc = None
    out = []
    for idx, line in enumerate(lines):
        out.append(line)
        if in_heredoc is not None:
            if line.strip() == in_heredoc:
                in_heredoc = None
            continue
        m_hd = re.search(r"<<-?\s*'?([A-Za-z0-9_]+)'?", line)
        if m_hd:
            in_heredoc = m_hd.group(1)
            continue
        if idx > 0 and line == '}\n':
            break
    return ''.join(out)


def _load_serve_nested(name: str, extra_ns: dict, base_ns: dict = None):
    """提取 portal.py serve() 中的嵌套函数或 Handler 方法并在受控命名空间中编译。"""
    serve_node = next(
        n for n in PORTAL_TREE.body
        if isinstance(n, ast.FunctionDef) and n.name == 'serve'
    )
    target = next(
        n for n in ast.walk(serve_node)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    fn_copy = copy.deepcopy(target)
    ns = dict(portal.__dict__ if base_ns is None else base_ns)
    ns.update(extra_ns)
    mod = ast.Module(body=[fn_copy], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
    return ns[name], ns


class Batch78SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十八批全部 10 项修复及版本号、变更日志与文件卫生守卫。"""

    # ------------------------------------------------------------------ #78-1
    @unittest.skipUnless(BASH_BIN, '需要 GNU Bash 环境')
    def test_78_01_dns_api_credentials_whitelist_email_and_issue_umask_chmod600(self):
        """#78-1：DNS 凭据严格白名单防 account.conf 注入；Nginx 与 DNS 签发包裹 umask 077 并对非软链私钥与账户配置 chmod 600。"""
        fn_dns = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_dns_api')
        fn_ng = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_nginx')
        fn_dom = _extract_shell_fn(INSTALL_SRC, 'is_valid_domain')
        fn_em = _extract_shell_fn(INSTALL_SRC, 'is_valid_email')

        # 1) 静态与活体：5 类 DNS 凭据元字符/空白注入载荷均在调用 hy2_acme_ensure 前直接拒绝
        bad_payloads = [
            "a';id;'",
            'tok"evil',
            'tok$(id)',
            'tok`id`',
            'tok;touch /tmp/pwn',
            'tok|cat /etc/passwd',
            'tok&id',
            'tok<in',
            'tok>out',
            'tok(sub)',
            'tok\\esc',
            'tok with space',
        ]
        cred_vars = [
            ('HY2_CF_TOKEN', []),
            ('HY2_CF_KEY', ['HY2_CF_EMAIL="ok@example.com"']),
            ('HY2_ALICLOUD_KEY', ['HY2_ALICLOUD_SECRET="GoodSecret+1/2="']),
            ('HY2_ALICLOUD_SECRET', ['HY2_ALICLOUD_KEY="GoodKey_123"']),
            ('HY2_DP_TOKEN', []),
        ]
        for var_name, extras in cred_vars:
            for payload in bad_payloads[:4] if var_name != 'HY2_CF_TOKEN' else bad_payloads:
                with self.subTest(var=var_name, payload=payload):
                    script = '\n'.join([
                        'set -uo pipefail',
                        'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                        'hy2_acme_ensure() { echo "SHOULD_NOT_CALL_ACME" >&2; return 0; }',
                        fn_dom,
                        fn_em,
                        fn_dns,
                        *extras,
                        'setup_cert_via_dns_api "node.example.com" "admin@example.com" 3>/dev/null',
                    ]) + '\n'
                    res = _run_bash(script, env={var_name: payload})
                    self.assertNotEqual(res.returncode, 0, f'{var_name}={payload!r} 竟未被拦截')
                    self.assertNotIn('SHOULD_NOT_CALL_ACME', res.stderr)

        # 2) 非法 HY2_CF_EMAIL 复用 is_valid_email 校验拒绝注入与畸形邮箱
        for bad_email in ("bad'email@example.com", '-opt@example.com', 'a b@example.com', 'not-email', 'me@localhost'):
            with self.subTest(bad_email=bad_email):
                script = '\n'.join([
                    'set -uo pipefail',
                    'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                    'hy2_acme_ensure() { echo "SHOULD_NOT_CALL_ACME" >&2; return 0; }',
                    fn_dom,
                    fn_em,
                    fn_dns,
                    'HY2_CF_KEY="GoodKey123"',
                    'setup_cert_via_dns_api "node.example.com" "" 3>/dev/null',
                ]) + '\n'
                res = _run_bash(script, env={'HY2_CF_EMAIL': bad_email})
                self.assertNotEqual(res.returncode, 0, f'非法 HY2_CF_EMAIL={bad_email!r} 竟未被拦截')
                self.assertNotIn('SHOULD_NOT_CALL_ACME', res.stderr)

        # 3) DNS API 签发（返回 0 与 2）须在 umask 077 下运行 --issue 并对非软链 account.conf 与私钥 chmod 600
        for issue_rc in (0, 2):
            with self.subTest(dns_issue_rc=issue_rc):
                with tempfile.TemporaryDirectory(prefix='hy2-b78-dns-') as td:
                    root = Path(td)
                    home = root / 'home'
                    acme_dir = home / '.acme.sh'
                    cert_out = root / 'cert'
                    acme_dir.mkdir(parents=True)
                    cert_out.mkdir(parents=True)
                    acct_conf = acme_dir / 'account.conf'
                    acct_conf.write_text("SAVED_CF_Token='orig'\n", encoding='utf-8')
                    acct_conf.chmod(0o644)
                    umask_log = root / 'umask.log'
                    chmod_log = root / 'chmod.log'
                    stub = acme_dir / 'acme.sh'
                    stub.write_bytes((
                        '#!/bin/bash\n'
                        'if [[ "$1" == "--issue" ]]; then\n'
                        f'  umask >> "{_to_posix(umask_log)}"\n'
                        '  mkdir -p "$HOME/.acme.sh/node.example.com_ecc"\n'
                        '  printf "CERT" > "$HOME/.acme.sh/node.example.com_ecc/fullchain.cer"\n'
                        '  printf "KEY" > "$HOME/.acme.sh/node.example.com_ecc/node.example.com.key"\n'
                        '  chmod 644 "$HOME/.acme.sh/node.example.com_ecc/node.example.com.key" 2>/dev/null || true\n'
                        f'  exit {issue_rc}\n'
                        'fi\n'
                        'if [[ "$1" == "--install-cert" ]]; then\n'
                        '  while [[ $# -gt 0 ]]; do\n'
                        '    case "$1" in\n'
                        '      --fullchain-file) shift; printf "CERT" > "$1" ;;\n'
                        '      --key-file) shift; printf "KEY" > "$1" ;;\n'
                        '    esac\n'
                        '    shift || true\n'
                        '  done\n'
                        '  exit 0\n'
                        'fi\n'
                        'exit 0\n'
                    ).encode('utf-8'))
                    stub.chmod(0o755)
                    script = '\n'.join([
                        'set -uo pipefail',
                        'umask 022',
                        f'HOME="{_to_posix(home)}"',
                        f'HY2_CERT_DIR="{_to_posix(cert_out)}"',
                        'HY2_CF_TOKEN="Valid_Token-01+a/b=c:d@e.f"',
                        'HY2_CF_EMAIL="admin@example.com"',
                        'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                        'hy2_acme_ensure() { return 0; }',
                        f'chmod() {{ printf "%s\\n" "$*" >> "{_to_posix(chmod_log)}"; command chmod "$@"; }}',
                        fn_dom,
                        fn_em,
                        fn_dns,
                        'out="$(setup_cert_via_dns_api "node.example.com" "admin@example.com")"',
                        'echo "OUT=$out"',
                    ]) + '\n'
                    res = _run_bash(script)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertEqual(umask_log.read_text(encoding='utf-8').strip(), '0077', 'DNS --issue 必须在 umask 077 下执行')
                    ch_lines = chmod_log.read_text(encoding='utf-8')
                    self.assertIn(f'600 {_to_posix(acct_conf)}', ch_lines, '必须对 account.conf 强制 chmod 600')
                    key_path = acme_dir / 'node.example.com_ecc' / 'node.example.com.key'
                    self.assertIn(f'600 {_to_posix(key_path)}', ch_lines, '必须对签发私钥强制 chmod 600')
                    if os.name != 'nt':
                        self.assertEqual(stat.S_IMODE(acct_conf.stat().st_mode), 0o600)
                        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

        # 4) setup_cert_via_nginx 两条 --issue 路径均包 umask 077 并收紧 account.conf 与签发私钥权限
        self.assertIn('(umask 077; "$acct" --issue --nginx -d "$domain" "${_ng_acme_args[@]}")', fn_ng)
        self.assertIn('(umask 077; "$acct" --issue -w "$HY2_ACME_WEBROOT" -d "$domain" "${_ng_acme_args[@]}")', fn_ng)
        with tempfile.TemporaryDirectory(prefix='hy2-b78-ng-') as td:
            root = Path(td)
            home = root / 'home'
            acme_dir = home / '.acme.sh'
            cert_out = root / 'cert'
            acme_dir.mkdir(parents=True)
            cert_out.mkdir(parents=True)
            acct_conf = acme_dir / 'account.conf'
            acct_conf.write_text("ACCOUNT_EMAIL='a@example.com'\n", encoding='utf-8')
            acct_conf.chmod(0o644)
            umask_log = root / 'umask.log'
            chmod_log = root / 'chmod.log'
            stub = acme_dir / 'acme.sh'
            stub.write_bytes((
                '#!/bin/bash\n'
                'if [[ "$1" == "--issue" ]]; then\n'
                f'  umask >> "{_to_posix(umask_log)}"\n'
                '  mkdir -p "$HOME/.acme.sh/ng.example.com_ecc"\n'
                '  printf "CERT" > "$HOME/.acme.sh/ng.example.com_ecc/fullchain.cer"\n'
                '  printf "KEY" > "$HOME/.acme.sh/ng.example.com_ecc/ng.example.com.key"\n'
                '  exit 2\n'
                'fi\n'
                'if [[ "$1" == "--install-cert" ]]; then\n'
                '  while [[ $# -gt 0 ]]; do\n'
                '    case "$1" in\n'
                '      --fullchain-file) shift; printf "CERT" > "$1" ;;\n'
                '      --key-file) shift; printf "KEY" > "$1" ;;\n'
                '    esac\n'
                '    shift || true\n'
                '  done\n'
                '  exit 0\n'
                'fi\n'
                'exit 0\n'
            ).encode('utf-8'))
            stub.chmod(0o755)
            script = '\n'.join([
                'set -uo pipefail',
                'umask 022',
                f'HOME="{_to_posix(home)}"',
                f'HY2_CERT_DIR="{_to_posix(cert_out)}"',
                f'HY2_DIR="{_to_posix(root)}"',
                'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }; log_step() { :; }',
                'command() { if [[ "$1" == "-v" && "$2" == "nginx" ]]; then return 0; fi; builtin command "$@"; }',
                'nginx() { return 0; }',
                'port_owner() { echo "nginx"; }',
                'nginx_has_server_name() { return 0; }',
                'hy2_acme_ensure() { return 0; }',
                f'chmod() {{ printf "%s\\n" "$*" >> "{_to_posix(chmod_log)}"; command chmod "$@"; }}',
                fn_ng,
                'out="$(setup_cert_via_nginx "ng.example.com" "admin@example.com")"',
                'echo "OUT=$out"',
            ]) + '\n'
            res = _run_bash(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(umask_log.read_text(encoding='utf-8').strip(), '0077', 'Nginx --issue 必须在 umask 077 下执行')
            ch_lines = chmod_log.read_text(encoding='utf-8')
            self.assertIn(f'600 {_to_posix(acct_conf)}', ch_lines)
            key_path = acme_dir / 'ng.example.com_ecc' / 'ng.example.com.key'
            self.assertIn(f'600 {_to_posix(key_path)}', ch_lines)
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(acct_conf.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

    # ------------------------------------------------------------------ #78-2
    @unittest.skipUnless(BASH_BIN, '需要 GNU Bash 环境')
    def test_78_02_deferred_port_hopping_skip_reconciles_meta_portal_and_firewall_preserving_order(self):
        """#78-2：延迟端口跳跃因 hop_skip 降级清空时必须清理元数据、刷新门户并仅回收跳跃区间防火墙，正常顺序不变。"""
        fn_probe = _extract_shell_fn(INSTALL_SRC, '_probe_deferred_hopping')
        fn_ports = _extract_shell_fn(INSTALL_SRC, 'setup_ports_and_obfs')
        fn_rb = _extract_shell_fn(INSTALL_SRC, '_rollback_port_hopping')
        fn_rec_skip = _extract_shell_fn(INSTALL_SRC, '_reconcile_skipped_port_hopping')
        fn_rec = _extract_shell_fn(INSTALL_SRC, 'flow_reconfigure')
        fn_ins = _extract_shell_fn(INSTALL_SRC, 'flow_install')

        # 确认三处主流程均记录计划跳跃区间并接入 _reconcile_skipped_port_hopping
        self.assertIn('_planned_hop="${HOP_PORT_RANGE:-}"', fn_ins)
        self.assertIn('_reconcile_skipped_port_hopping "$_planned_hop"', fn_ins)
        self.assertIn('_planned_hop="${HOP_PORT_RANGE:-}"', fn_rec)
        self.assertIn('_reconcile_skipped_port_hopping "$_planned_hop"', fn_rec)
        cli_start = INSTALL_SRC.index('setup_ports_and_obfs --defer-hopping\n            generate_server_config')
        cli_slice = INSTALL_SRC[cli_start:cli_start + 1200]
        self.assertIn('_cli_planned_hop="${HOP_PORT_RANGE:-}"', cli_slice)
        self.assertIn('_reconcile_skipped_port_hopping "$_cli_planned_hop"', cli_slice)

        # 活体验证：flow_reconfigure 中 setup_iptables_port_hopping 模拟 hop_skip 清空 HOP_PORT_RANGE 返回 0
        with tempfile.TemporaryDirectory(prefix='hy2-b78-hop-') as td:
            t = Path(td)
            meta_f = t / 'client_meta.json'
            portal_f = t / 'portal.json'
            ev_log = t / 'events.log'
            meta_f.write_text(json.dumps({
                'listen_port': 24444,
                'subscription_port': 11690,
                'hop_port_range': '20000-40000',
                'server_name': 'node.example.com',
            }), encoding='utf-8')
            portal_f.write_text('{"token":"tok"}\n', encoding='utf-8')

            # 用纯 Python 替代 jq 以确保 Windows/Linux 均无需外部 jq 也能测真实原子写盘
            jq_stub = (
                'jq() {\n'
                '  if [[ "$1" == ".hop_port_range = \\"\\"" ]]; then\n'
                '    python3 -c "import json,sys; d=json.load(open(sys.argv[1],encoding=\'utf-8\')); d[\'hop_port_range\']=\'\'; print(json.dumps(d))" "$2"\n'
                '    return $?\n'
                '  fi\n'
                '  case "$2" in\n'
                '    *listen_port*) echo "24444" ;;\n'
                '    *subscription_port*) echo "11690" ;;\n'
                '    *hop_port_range*) echo "20000-40000" ;;\n'
                '    *) echo "" ;;\n'
                '  esac\n'
                '}\n'
            )
            py_cmd = _to_posix(Path(sys.executable))
            script = '\n'.join([
                'set -euo pipefail',
                'CYAN=""; GREEN=""; PLAIN=""',
                f'python3() {{ "{py_cmd}" "$@"; }}',
                'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }; log_step() { :; }',
                'is_valid_port() { [[ "${1:-}" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }',
                'check_root() { :; }; check_arch() { :; }; require_installed() { :; }; refuse_if_suspended() { return 0; }',
                'ask_preserve_portal() { :; }; acquire_installer_core_lock() { return 0; }; release_installer_core_lock() { :; }',
                'backup_state_before_reconfigure() { return 0; }; require_systemd_247() { return 0; }',
                'install_dependencies() { :; }; get_public_ip() { :; }; install_binary() { return 0; }',
                'setup_certificates() { return 0; }; show_client_configs() { :; }; port_owner() { :; }',
                'openssl() { printf "fake-secret-78"; }',
                f'HY2_DIR="{_to_posix(t)}"',
                f'HY2_META_FILE="{_to_posix(meta_f)}"',
                f'HY2_CONFIG="{_to_posix(t / "config.yaml")}"',
                'HY2_PORT=24444',
                'HY2_SUB_PORT=11690',
                'HY2_PASSWORD="fake-password-78"',
                'HY2_NODE_MODE=2',
                f'EV="{_to_posix(ev_log)}"',
                jq_stub,
                'command() {',
                '  if [[ "$1" == "-v" ]]; then',
                '    case "$2" in iptables|ufw) return 0 ;; *) return 1 ;; esac',
                '  fi',
                '  builtin command "$@"',
                '}',
                'ufw() {',
                '  if [[ "$1" == "status" ]]; then echo "Status: active"; return 0; fi',
                '  echo "ufw:$*" >> "$EV"; return 0',
                '}',
                'systemctl() { return 1; }',
                'iptables() { return 0; }',
                'generate_server_config() { echo "gen" >> "$EV"; return 0; }',
                'setup_system_firewall() { echo "fw:$1:$2:$3" >> "$EV"; return 0; }',
                'setup_iptables_port_hopping() { echo "hop_skip:$1:$2:$3" >> "$EV"; HOP_START=""; HOP_END=""; HOP_PORT_RANGE=""; return 0; }',
                'refresh_portal() { echo "refresh_portal" >> "$EV"; return 0; }',
                'setup_systemd() { echo "sysd" >> "$EV"; return 0; }',
                'close_replaced_ports() { echo "close:$1:$2:$3" >> "$EV"; return 0; }',
                fn_probe,
                fn_ports,
                fn_rb,
                fn_rec_skip,
                fn_rec,
                'flow_reconfigure <<< "y\n\n"',
            ]) + '\n'
            res = _run_bash(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            events = ev_log.read_text(encoding='utf-8').splitlines()
            # 确认触发了 refresh_portal 且仅回收了 20000:40000/udp，未动主端口 24444 与订阅口 11690
            self.assertIn('refresh_portal', events)
            self.assertIn('ufw:delete allow 20000:40000/udp', events)
            self.assertFalse(any('24444' in e and 'delete' in e for e in events), f'绝不能回收主监听口: {events}')
            self.assertFalse(any('11690' in e and 'delete' in e for e in events), f'绝不能回收订阅口: {events}')
            # 校验事件顺序：gen -> fw -> hop_skip -> refresh_portal -> ufw delete -> sysd -> close
            self.assertLess(events.index('hop_skip:24444:20000:40000'), events.index('refresh_portal'))
            self.assertLess(events.index('refresh_portal'), events.index('ufw:delete allow 20000:40000/udp'))
            self.assertLess(events.index('ufw:delete allow 20000:40000/udp'), events.index('sysd'))
            # 校验 client_meta.json 中的 hop_port_range 已被清空而其余字段完好
            updated_meta = json.loads(meta_f.read_text(encoding='utf-8'))
            self.assertEqual(updated_meta['hop_port_range'], '')
            self.assertEqual(updated_meta['listen_port'], 24444)
            self.assertEqual(updated_meta['subscription_port'], 11690)

    # ------------------------------------------------------------------ #78-3
    def test_78_03_reality_apply_in_lock_key_regen_early_publish_rollback_and_fresh_clients(self):
        """#78-3：Reality 锁内选口与损坏密钥/short_id 重生成、写盘前提前发布与失败回滚、返回最新客户端列表。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b78-rel-') as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            meta_path = root / 'client_meta.json'
            portal_path = root / 'portal.json'
            meta_path.write_text(json.dumps({'public_ip': '203.0.113.78', 'server_name': 'node.example.com'}),
                                 encoding='utf-8')
            xray_path.write_text(json.dumps({'inbounds': [], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}]}),
                                 encoding='utf-8')

            real_path = Path

            def fake_path(p):
                if str(p) == '/etc/hysteria/xray.json':
                    return xray_path
                if str(p) == '/usr/local/bin/xray':
                    return SimpleNamespace(exists=lambda: True)
                return real_path(p)

            # 1) 验证：损坏密钥与 short_id 触发重生成；_pick_reality_port 在锁内执行；
            #    apply_xray_config_transaction 期间已提前发布 enabled=True；等锁期间变更用户反映在返回值中。
            reality_lock = threading.Lock()
            data_lock = threading.RLock()
            data = {
                'users': {'u1': {'password': 'pw1', 'status': 'active', 'expires_at': 4102444800}},
                'reality_config': {
                    'private_key': 'bad\nkey',
                    'public_key': 12345,
                    'short_id': 'xyz_bad',
                    'dest_sni': 'www.apple.com',
                    'port': 8443,
                    'enabled': False,
                },
            }
            observed = {'pick_locked': False, 'early_enabled': None, 'early_port': None, 'x25519_calls': 0}

            def fake_subproc_run(cmd, **kw):
                if cmd[:2] == ['/usr/local/bin/xray', 'x25519']:
                    observed['x25519_calls'] += 1
                    return SimpleNamespace(returncode=0, stdout='PrivateKey: ValidPrivKey_78\nPassword (PublicKey): ValidPubKey_78\n')
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            def fake_pick_port(**kw):
                observed['pick_locked'] = reality_lock.locked()
                # 模拟选口阶段有并发新增用户 u2
                data['users']['u2'] = {'password': 'pw2', 'status': 'active', 'expires_at': 4102444800}
                return 8445, 'picked'

            def fake_apply_ok(cfg, config_path=None, **kw):
                with data_lock:
                    observed['early_enabled'] = data.get('reality_config', {}).get('enabled')
                    observed['early_port'] = data.get('reality_config', {}).get('port')
                Path(config_path).write_text(json.dumps(cfg), encoding='utf-8')

            ns = {
                'Path': fake_path,
                'subprocess': SimpleNamespace(run=fake_subproc_run),
                'data': data,
                'data_lock': data_lock,
                'reality_apply_lock': reality_lock,
                'meta_path': meta_path,
                'portal_path': portal_path,
                'MASTER_USER_ID': 'admin_master',
                'managed_reserved_ports': lambda *a, **kw: set(),
                '_pick_reality_port': fake_pick_port,
                'add_private_network_guard': lambda cfg: cfg,
                'unit_suspended': lambda _: False,
                '_systemd_service_snapshot': lambda _: {'active': 'active', 'enabled': 'enabled'},
                '_restore_systemd_service_state': lambda u, s: True,
                'apply_xray_config_transaction': fake_apply_ok,
                'save_data': lambda: None,
                'firewall_port': mock.Mock(return_value=True),
                'close_protocol_port': mock.Mock(return_value=True),
            }
            gen_fn, _ = _load_serve_nested('_generate_and_apply_reality', ns)
            returned_clients = gen_fn(SimpleNamespace(), restart=True)

            self.assertTrue(observed['pick_locked'], '_pick_reality_port 必须在 reality_apply_lock 内执行')
            self.assertEqual(observed['x25519_calls'], 1, '损坏的私钥/公钥必须触发重生成')
            self.assertTrue(observed['early_enabled'], '写入 xray.json 前必须提前发布 reality_config.enabled=True')
            self.assertEqual(observed['early_port'], 8445)
            self.assertEqual(data['reality_config']['private_key'], 'ValidPrivKey_78')
            self.assertEqual(data['reality_config']['public_key'], 'ValidPubKey_78')
            self.assertRegex(data['reality_config']['short_id'], r'^[0-9a-f]{8}$')
            ret_emails = sorted(c.get('email') for c in returned_clients)
            self.assertEqual(ret_emails, ['u1', 'u2'], '返回值必须反映锁内最新客户端列表而非锁外过期快照')

            # 2) apply_xray_config_transaction 失败时必须回滚提前发布的 data['reality_config']
            data2 = {'users': {'u1': {'password': 'pw1', 'status': 'active', 'expires_at': 4102444800}}}
            ns2 = dict(
                ns,
                data=data2,
                reality_apply_lock=threading.Lock(),
                _pick_reality_port=lambda **kw: (8446, 'picked'),
                apply_xray_config_transaction=mock.Mock(side_effect=RuntimeError('xray check failed')),
            )
            gen_fn2, _ = _load_serve_nested('_generate_and_apply_reality', ns2)
            with self.assertRaisesRegex(RuntimeError, 'xray check failed'):
                gen_fn2(SimpleNamespace(), restart=True)
            self.assertNotIn('reality_config', data2, 'apply 失败必须回滚提前发布的 reality_config')

            # 3) 等锁期间并发删用户，返回值同样不含已删用户
            blocker = threading.Lock()
            blocker.acquire()
            data3 = {
                'users': {
                    'keep_u': {'password': 'p1', 'status': 'active', 'expires_at': 4102444800},
                    'del_u': {'password': 'p2', 'status': 'active', 'expires_at': 4102444800},
                },
                'reality_config': {'private_key': 'ValidPrivKey_78', 'public_key': 'ValidPubKey_78', 'short_id': 'aabbccdd', 'port': 8445},
            }
            ns3 = dict(ns, data=data3, reality_apply_lock=blocker, _pick_reality_port=lambda **kw: (8445, 'keep'))
            gen_fn3, _ = _load_serve_nested('_generate_and_apply_reality', ns3)
            box = {}

            def worker():
                box['clients'] = gen_fn3(SimpleNamespace(), restart=True)

            th = threading.Thread(target=worker)
            th.start()
            # 等锁期间删除 del_u 后释放锁
            data3['users'].pop('del_u', None)
            blocker.release()
            th.join(timeout=5)
            self.assertFalse(th.is_alive())
            self.assertEqual([c.get('email') for c in box['clients']], ['keep_u'])

    # ------------------------------------------------------------------ #78-4
    def test_78_04_traffic_suspend_protects_foreign_units_and_resume_retires_uninstalled_singbox(self):
        """#78-4：整机停服护住第三方 xray/gost/sing-box 单元，且恢复阶段识别已卸载的 hy2-anytls/hy2-tuic。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b78-susp-') as td:
            vroot = Path(td)

            def vpath(p):
                s = str(p)
                if s.startswith(('/etc/', '/usr/')):
                    return vroot / s.lstrip('/')
                return Path(s)

            # 布置第三方 xray.service（无 /etc/hysteria/xray.json）、第三方 gost.service（无标记无 gost.yml）、
            # 篡改的 hy2-anytls.service（命中 singbox_unit_foreign）以及本工具的 hysteria-server
            (vroot / 'etc/systemd/system').mkdir(parents=True)
            (vroot / 'etc/systemd/system/xray.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/config.json\n', encoding='utf-8')
            (vroot / 'etc/systemd/system/gost.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/gost -L :1080\n', encoding='utf-8')
            (vroot / 'etc/systemd/system/hy2-anytls.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/sing-box run -c /opt/custom/anytls.json\n', encoding='utf-8')

            self.assertFalse(portal._unit_owned_for_suspend('xray', vpath))
            self.assertFalse(portal._unit_owned_for_suspend('gost', vpath))
            self.assertFalse(portal._unit_owned_for_suspend(portal.ANYTLS_SERVICE, vpath))
            self.assertTrue(portal._unit_owned_for_suspend('hysteria-server', vpath))

            # 1) _set_traffic_suspension(True) 绝不误停第三方 xray / gost / hy2-anytls
            stop_calls = []
            data_s = {'traffic_suspend': {'suspended': False}}
            fn_susp, _ = _load_serve_nested('_set_traffic_suspension', {
                'Path': vpath,
                'data': data_s,
                'data_lock': threading.RLock(),
                'save_data': lambda: None,
                '_unit_active': lambda u: u in ('hysteria-server', 'xray', 'gost', portal.ANYTLS_SERVICE),
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server',
                                          portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
                'subprocess': SimpleNamespace(
                    run=lambda cmd, **kw: (stop_calls.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, '', '')),
                    SubprocessError=subprocess.SubprocessError,
                ),
            })
            st, _ = fn_susp(True)
            self.assertEqual(st['units'], ['hysteria-server'])
            self.assertEqual(stop_calls, [['systemctl', 'stop', 'hysteria-server']])

            # 2) step_node_traffic_quota 防复活复核同样跳过第三方 xray/gost，不触发误停
            recheck_susp_calls = []
            data_q = {
                'traffic_suspend': {'suspended': True, 'units': ['hysteria-server'], 'reasons': ['local_quota'], 'since': 100},
                'node_traffic_quota': {
                    'enabled': True, 'mode': 'iface_tx', 'limit_bytes': 1000, 'used_bytes': 2000,
                    'iface_tx_accum': 2000, 'iface_baseline_ready': True, 'last_raw_tx': 1000,
                    'last_boot_id': 'b1', 'last_interfaces': ['eth0'],
                    'tripped': True, 'tripped_at': 100, 'reset_mode': 'monthly', 'reset_day': 1,
                    'reset_tz': 'UTC', 'cycle_key': '2026-12',
                },
            }
            fn_step, _ = _load_serve_nested('step_node_traffic_quota', {
                'Path': vpath,
                'data': data_q,
                'data_lock': threading.RLock(),
                'node_quota_lock': threading.Lock(),
                '_node_quota_last_save': [0.0],
                'NODE_QUOTA_SAVE_INTERVAL': 60,
                'save_data': lambda: None,
                'node_traffic_counters': lambda: {'rx_bytes': 1000, 'tx_bytes': 1000, 'interfaces': ['eth0'], 'boot_id': 'b1'},
                '_unit_active': lambda u: u in ('xray', 'gost'),
                'set_traffic_suspension': lambda s, reason='controller': recheck_susp_calls.append((s, reason)),
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server',
                                          portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
            })
            fn_step(now_ts=1796400000)
            self.assertEqual(recheck_susp_calls, [], '防复活复核不得因第三方 xray/gost 运行而触发停服')

            # 3) 换为本工具自有单元后均正常归属放行
            (vroot / 'etc/systemd/system/xray.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/xray run -c /etc/hysteria/xray.json\n', encoding='utf-8')
            (vroot / 'etc/systemd/system/gost.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s\n', encoding='utf-8')
            (vroot / 'etc/systemd/system/hy2-anytls.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/sing-box run -c /etc/hysteria/anytls.json\n', encoding='utf-8')
            self.assertTrue(portal._unit_owned_for_suspend('xray', vpath))
            self.assertTrue(portal._unit_owned_for_suspend('gost', vpath))
            self.assertTrue(portal._unit_owned_for_suspend(portal.ANYTLS_SERVICE, vpath))

            # 4) 恢复侧：停用期已卸载 /usr/local/bin/sing-box，即使配置仍 enabled=True 也能顺利解除停服
            start_calls = []
            data_res = {
                'traffic_suspend': {
                    'suspended': True,
                    'units': ['hysteria-server', portal.ANYTLS_SERVICE, portal.TUIC_SERVICE],
                    'since': 100,
                },
                'anytls_config': {'enabled': True},
                'tuic_config': {'enabled': True},
            }
            fn_res, _ = _load_serve_nested('_set_traffic_suspension', {
                'Path': vpath,
                'data': data_res,
                'data_lock': threading.RLock(),
                'save_data': lambda: None,
                '_unit_active': lambda u: False,
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server',
                                          portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
                'subprocess': SimpleNamespace(
                    run=lambda cmd, **kw: (
                        start_calls.append(list(cmd))
                        or subprocess.CompletedProcess(cmd, 0 if cmd[2] == 'hysteria-server' else 5, '', 'Unit not found')
                    ),
                    SubprocessError=subprocess.SubprocessError,
                ),
            })
            res_state, res_map = fn_res(False)
            self.assertEqual(res_state, {'suspended': False}, '卸载 sing-box 后解除停用不得永久卡死')
            self.assertTrue(all(res_map.values()))
            self.assertNotIn(['systemctl', 'start', portal.ANYTLS_SERVICE], start_calls)
            self.assertNotIn(['systemctl', 'start', portal.TUIC_SERVICE], start_calls)

            # 5) 在役单盒服务资产齐全但启动报端口占用（rc=1）绝不可误豁免
            (vroot / 'usr/local/bin').mkdir(parents=True)
            (vroot / 'usr/local/bin/sing-box').write_bytes(b'bin')
            (vroot / 'etc/systemd/system/hy2-tuic.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/sing-box run -c /etc/hysteria/tuic.json\n', encoding='utf-8')
            data_fail = {
                'traffic_suspend': {'suspended': True, 'units': ['hysteria-server', portal.ANYTLS_SERVICE], 'since': 100},
                'anytls_config': {'enabled': True},
            }
            fn_res_fail, _ = _load_serve_nested('_set_traffic_suspension', {
                'Path': vpath,
                'data': data_fail,
                'data_lock': threading.RLock(),
                'save_data': lambda: None,
                '_unit_active': lambda u: False,
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
                'subprocess': SimpleNamespace(
                    run=lambda cmd, **kw: subprocess.CompletedProcess(
                        cmd, 0 if cmd[2] == 'hysteria-server' else 1, '', 'bind failed'
                    ),
                    SubprocessError=subprocess.SubprocessError,
                ),
            })
            fail_state, _ = fn_res_fail(False)
            self.assertTrue(fail_state['suspended'])
            self.assertEqual(fail_state['units'], [portal.ANYTLS_SERVICE])

        # 6) serve() 启动重放实际行为验证：面对第三方 xray/gost 绝不误杀，托管服务正常停服
        with tempfile.TemporaryDirectory(prefix='hy2-b78-replay-') as rtd:
            rv = Path(rtd)
            (rv / 'etc/systemd/system').mkdir(parents=True)
            (rv / 'etc/systemd/system/xray.service').write_text('[Service]\nExecStart=/usr/local/bin/xray run -c /opt/third.json\n', encoding='utf-8')
            (rv / 'etc/systemd/system/gost.service').write_text('[Service]\nExecStart=/usr/local/bin/gost -L :1080\n', encoding='utf-8')
            r_start = PORTAL_SRC.index('    # 超额停用要扛住重启：')
            r_end = PORTAL_SRC.index('    if usage_meter is not None:', r_start)
            r_lines = [ln[4:] if ln.startswith('    ') else ln for ln in PORTAL_SRC[r_start:r_end].splitlines()]
            r_fn = (
                'def _replay(data, data_lock, suspend_state, subprocess, sys, TRAFFIC_SUSPEND_UNITS, _unit_active):\n'
                + '\n'.join(('    ' + ln) if ln else '' for ln in r_lines)
            )
            r_ns = {
                'Path': lambda p: (rv / str(p).lstrip('/')) if str(p).startswith(('/etc/', '/usr/')) else Path(p),
                '_unit_owned_for_suspend': portal._unit_owned_for_suspend,
            }
            exec(r_fn, r_ns)
            stopped_replay = []
            r_ns['_replay'](
                {},
                threading.RLock(),
                lambda _: {'suspended': True, 'units': ['hysteria-server', 'xray', 'gost'], 'reasons': ['controller']},
                SimpleNamespace(run=lambda cmd, **kw: (stopped_replay.append(cmd[-1]) or SimpleNamespace(returncode=0))),
                SimpleNamespace(stderr=io.StringIO()),
                ('hysteria-server', 'xray', 'gost', 'amneziawg-server', portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
                lambda u: u in ('hysteria-server', 'xray', 'gost'),
            )
            self.assertEqual(stopped_replay, ['hysteria-server'], '启动重放绝不得停掉宿主机第三方 xray/gost')

    # ------------------------------------------------------------------ #78-5
    @unittest.skipUnless(BASH_BIN, '需要 GNU Bash 环境')
    def test_78_05_setup_system_firewall_nft_handled_fallback_and_decorated_terminal_drop(self):
        """#78-5：装有 nft 但无有效拦截链时回落 iptables 兜底；识别带 counter/log/limit 前缀末端拒绝且不误判条件拒绝。"""
        fn_fw = _extract_shell_fn(INSTALL_SRC, 'setup_system_firewall')

        def run_fw(nft_ruleset: str, nft_rc: int = 0, ipt_v4: str = ''):
            with tempfile.TemporaryDirectory(prefix='hy2-b78-fw-') as td:
                root = Path(td)
                nft_log = root / 'nft.log'
                ipt_log = root / 'ipt.log'
                rs_file = root / 'ruleset.txt'
                rs_file.write_text(nft_ruleset, encoding='utf-8', newline='\n')
                v4_file = root / 'ipt_v4.txt'
                v4_file.write_text(ipt_v4, encoding='utf-8', newline='\n')
                script = '\n'.join([
                    'set -euo pipefail',
                    'HY2_SUB_PORT=11690',
                    'CERT_TYPE=self_signed',
                    'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                    'command() {',
                    '  if [[ "$1" == "-v" ]]; then',
                    '    case "$2" in nft|iptables|ip6tables) return 0 ;; *) return 1 ;; esac',
                    '  fi',
                    '  builtin command "$@"',
                    '}',
                    'nft() {',
                    f'  if [[ "$1" == "list" && "$2" == "ruleset" ]]; then cat "{_to_posix(rs_file)}"; return {nft_rc}; fi',
                    '  if [[ "$1" == "list" && "$2" == "chain" ]]; then echo "chain input {}"; return 0; fi',
                    f'  echo "nft $*" >> "{_to_posix(nft_log)}"; return 0',
                    '}',
                    'iptables() {',
                    f'  if [[ "$1" == "-L" ]]; then cat "{_to_posix(v4_file)}"; return 0; fi',
                    '  if [[ "$1" == "-C" ]]; then return 1; fi',
                    f'  echo "iptables $*" >> "{_to_posix(ipt_log)}"; return 0',
                    '}',
                    'ip6tables() { return 1; }',
                    fn_fw,
                    'setup_system_firewall 24444 20000 40000',
                ]) + '\n'
                res = _run_bash(script)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                return (
                    nft_log.read_text(encoding='utf-8') if nft_log.exists() else '',
                    ipt_log.read_text(encoding='utf-8') if ipt_log.exists() else '',
                )

        # 场景 A：装有 nft 但空 ruleset + iptables INPUT 默认 DROP -> 必须落入 iptables 兜底
        nft_out, ipt_out = run_fw('', nft_rc=0, ipt_v4='Chain INPUT (policy DROP)\ntarget prot opt source destination\n')
        self.assertEqual(nft_out, '')
        self.assertIn('iptables -I INPUT -p udp --dport 24444 -j ACCEPT', ipt_out)
        self.assertIn('iptables -I INPUT -p tcp --dport 11690 -j ACCEPT', ipt_out)
        self.assertIn('iptables -I INPUT -p udp --dport 20000:40000 -j ACCEPT', ipt_out)

        # 场景 B：带 counter / log / limit 修饰前缀的无条件末端拒绝必须命中 nft insert 且置 _nft_handled=1 不重复走 iptables
        for rule_line in (
            'counter packets 0 bytes 0 drop',
            'counter packets 12 bytes 960 reject with icmp type host-prohibited',
            'log prefix "fw-drop: " level warn counter packets 5 bytes 300 drop',
            'limit rate 5/minute burst 5 packets counter packets 0 bytes 0 reject',
        ):
            with self.subTest(terminal_rule=rule_line):
                rs = (
                    'table inet filter {\n'
                    '    chain input {\n'
                    '        type filter hook input priority 0; policy accept;\n'
                    f'        {rule_line}\n'
                    '    }\n'
                    '}\n'
                )
                n_out, i_out = run_fw(rs, nft_rc=0, ipt_v4='Chain INPUT (policy DROP)\n')
                self.assertIn('nft insert rule inet filter input udp dport 24444 accept', n_out)
                self.assertIn('nft insert rule inet filter input tcp dport 11690 accept', n_out)
                self.assertEqual(i_out, '', 'nft 已处理有效入站拦截链后不应重复走 iptables 兜底')

        # 场景 C：带条件的拒绝规则绝不可误判为全链末端拒绝
        cond_rs = (
            'table inet filter {\n'
            '    chain input {\n'
            '        type filter hook input priority 0; policy accept;\n'
            '        tcp dport 23 drop\n'
            '        udp dport 53 counter packets 0 bytes 0 drop\n'
            '        ip saddr 192.0.2.1 counter reject\n'
            '        ct state invalid counter packets 1 bytes 60 drop\n'
            '    }\n'
            '}\n'
        )
        n_cond, _ = run_fw(cond_rs, nft_rc=0, ipt_v4='Chain INPUT (policy ACCEPT)\n')
        self.assertEqual(n_cond, '', f'条件拒绝规则绝不得误判为全链末端拒绝: {n_cond!r}')

    # ------------------------------------------------------------------ #78-6
    def test_78_06_outbounds_list_masks_passwords_edit_preserves_and_form_no_plaintext(self):
        """#78-6：/outbounds/list 服务端脱敏绝不下发明文密码、编辑保留原密码且前端 obFillForm 绝不回填明文。"""
        data = {
            'outbound_mode': 'rules',
            'custom_outbounds': [
                {'name': 's_auth', 'type': 'socks5', 'addr': '1.2.3.4:1080', 'username': 'u1', 'password': 'SocksSecret!99'},
                {'name': 's_open', 'type': 'socks5', 'addr': '1.2.3.4:1081'},
                {'name': 'h_auth', 'type': 'http', 'url': 'http://alice:HttpSecret!88@proxy.example:8080', 'insecure': False},
                {'name': 'h_hashpw', 'type': 'http', 'url': 'http://bob:Hash#Pass99@proxy.example:8080', 'insecure': False},
            ],
            'warp_rules': [],
        }
        data_lock = threading.RLock()
        ob_list, _ = _load_serve_nested('_ob_list', {
            'data': data,
            'data_lock': data_lock,
            '_existing_outbound_names': lambda: ['direct_ipv4'],
            '_hy2_config_loaded': lambda p: False,
        })
        resp_box = []
        h_list = SimpleNamespace(
            is_authenticated=lambda: True,
            reply_json=lambda code, payload: (resp_box.append((code, payload)) or (code, payload)),
        )
        ob_list(h_list)
        code, body = resp_box[0]
        self.assertEqual(code, 200)
        dumped = json.dumps(body, ensure_ascii=False)
        self.assertNotIn('SocksSecret!99', dumped, '/outbounds/list 响应绝不得含 SOCKS5 明文密码')
        self.assertNotIn('HttpSecret!88', dumped, '/outbounds/list 响应绝不得含 HTTP 明文密码')
        self.assertNotIn('Hash#Pass99', dumped, '/outbounds/list 响应绝不得含带 # 号的 HTTP 明文密码')
        by_name = {o['name']: o for o in body['outbounds']}
        self.assertEqual(by_name['s_auth']['password'], '')
        self.assertTrue(by_name['s_auth']['has_password'])
        self.assertEqual(by_name['s_open']['password'], '')
        self.assertFalse(by_name['s_open']['has_password'])
        self.assertEqual(by_name['h_auth']['url'], 'http://alice:******@proxy.example:8080')
        self.assertTrue(by_name['h_auth']['has_password'])
        self.assertEqual(by_name['h_hashpw']['url'], 'http://bob:******@proxy.example:8080')
        self.assertTrue(by_name['h_hashpw']['has_password'])
        # 内存中原始密码绝不可被列表脱敏原地破坏
        self.assertEqual(data['custom_outbounds'][0]['password'], 'SocksSecret!99')
        self.assertIn('HttpSecret!88', data['custom_outbounds'][2]['url'])

        # 2) _ob_manage save 编辑同名出站：SOCKS5 留空保留原密 / clear_password 清除；HTTP 掩码保留原密 / 换主机不套旧密
        ob_manage, _ = _load_serve_nested('_ob_manage', {
            'data': data,
            'data_lock': data_lock,
            'egress_mutate_lock': threading.Lock(),
            'save_data': lambda: None,
        })

        def post_manage(params):
            raw = urlencode(params).encode('utf-8')
            box = []
            h = SimpleNamespace(
                is_authenticated=lambda: True,
                headers={'Content-Length': str(len(raw))},
                rfile=io.BytesIO(raw),
                reply_json=lambda c, p: (box.append((c, p)) or (c, p)),
                _reply_with_egress_apply=lambda p, kind='outbound': (box.append((200, dict(p, ok=True))) or (200, p)),
            )
            ob_manage(h)
            return box[0]

        # 2a) SOCKS5 改端口、留空密码 -> 自动保留 SocksSecret!99
        c1, _ = post_manage({'action': 'save', 'name': 's_auth', 'type': 'socks5',
                             'addr': '1.2.3.4:2080', 'username': 'u1', 'password': ''})
        self.assertEqual(c1, 200)
        self.assertEqual(data['custom_outbounds'][0]['password'], 'SocksSecret!99')
        self.assertEqual(data['custom_outbounds'][0]['addr'], '1.2.3.4:2080')

        # 2b) HTTP 提交脱敏 ****** 且用户名/主机/端口不变（改 insecure=true）-> 保留 HttpSecret!88
        c2, _ = post_manage({'action': 'save', 'name': 'h_auth', 'type': 'http',
                             'url': 'http://alice:******@proxy.example:8080', 'insecure': 'true'})
        self.assertEqual(c2, 200)
        self.assertEqual(data['custom_outbounds'][2]['url'], 'http://alice:HttpSecret!88@proxy.example:8080')
        self.assertTrue(data['custom_outbounds'][2]['insecure'])

        # 2c) HTTP 换新主机但带 ****** -> 绝不把旧密码套给新主机
        c3, _ = post_manage({'action': 'save', 'name': 'h_auth', 'type': 'http',
                             'url': 'http://alice:******@other.example:8080', 'insecure': 'false'})
        self.assertEqual(c3, 200)
        self.assertNotIn('HttpSecret!88', data['custom_outbounds'][2]['url'])

        # 2d) SOCKS5 显式 clear_password=1 -> 清除密码
        c4, _ = post_manage({'action': 'save', 'name': 's_auth', 'type': 'socks5',
                             'addr': '1.2.3.4:2080', 'username': 'u1', 'password': '', 'clear_password': '1'})
        self.assertEqual(c4, 200)
        self.assertNotIn('password', data['custom_outbounds'][0])

        # 3) 前端 obFillForm 真 Node 验证：绝不回填明文密码并设置「留空保持原密码不变」提示
        if NODE_BIN:
            script = portal_assets.SCRIPT
            mask_fn = script[script.index('function obMaskProxyUrl('):script.index('\n}\n', script.index('function obMaskProxyUrl(')) + 3]
            fill_fn = script[script.index('function obFillForm(o) {'):script.index('\n}\n', script.index('function obFillForm(o) {')) + 3]
            js = f'''
const assert = require('assert');
const el = () => ({{ value: '', placeholder: '', checked: false, hidden: false, textContent: '' }});
const obEls = {{
  name: el(), type: el(), socksAddr: el(), socksUser: el(), socksPass: el(),
  httpUrl: el(), httpInsecure: el(), directMode: el(), formTitle: el(), quickBox: el()
}};
let obNameAuto = true;
const obNameLock = () => {{}};
const obTypeSwitch = () => {{}};
const obOpenForm = () => {{}};
{mask_fn}
{fill_fn}
obFillForm({{ name: 's1', type: 'socks5', addr: '1.2.3.4:1080', username: 'u', password: 'LEAK_ME_NOT', has_password: true }});
assert.strictEqual(obEls.socksPass.value, '', 'obFillForm 绝不得回填明文密码');
assert(obEls.socksPass.placeholder.includes('留空保持原密码不变'), obEls.socksPass.placeholder);
obFillForm({{ name: 's2', type: 'socks5', addr: '1.2.3.4:1080', username: '', password: '', has_password: false }});
assert.strictEqual(obEls.socksPass.value, '');
assert.strictEqual(obEls.socksPass.placeholder, '选填');
obFillForm({{ name: 'h1', type: 'http', url: 'http://bob:HTTP_PLAIN@1.2.3.4:8080', has_password: true }});
assert(!obEls.httpUrl.value.includes('HTTP_PLAIN'), 'httpUrl 不得回填明文密码');
assert(obEls.httpUrl.value.includes('bob:******@1.2.3.4:8080'), obEls.httpUrl.value);
console.log('OB_FILL_OK');
'''
            proc = subprocess.run([NODE_BIN, '-'], input=js, capture_output=True, text=True, encoding='utf-8', timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn('OB_FILL_OK', proc.stdout)

    # ------------------------------------------------------------------ #78-7
    def test_78_07_post_transfer_encoding_rejected_501_and_te_cl_rejected_400(self):
        """#78-7：do_POST 与公共长度解析器拦截 TE+CL 返回 400、纯 Transfer-Encoding 返回 501，并经真实套接字验证。"""
        # 1) 单元级验证（同时覆盖 dict 大小写变体与 email.message.Message.get_all）
        do_post, _ = _load_serve_nested('do_POST', {})
        read_len, _ = _load_serve_nested('_read_request_body_length', {})

        class _StubHandler:
            def __init__(self, headers):
                self.headers = headers
                self.path = '/auth'
                self.client_address = ('127.0.0.1', 12345)
                self.rfile = io.BytesIO(b'')
                self.close_connection = False
                self.resp = None

            def _read_request_body_length(self, *a, **kw):
                return read_len(self, *a, **kw)

            def reply_json(self, code, payload):
                self.resp = (code, payload)
                return self.resp

        # 仅 Transfer-Encoding -> 501
        for hdr in (
            {'Transfer-Encoding': 'chunked'},
            {'transfer-encoding': 'gzip'},
            {'TRANSFER-ENCODING': 'chunked'},
        ):
            h = _StubHandler(hdr)
            do_post(h)
            self.assertEqual(h.resp[0], 501, f'{hdr!r} 应返回 501')
            self.assertTrue(h.close_connection)

        # 同时存在 TE + CL -> 400
        msg_te_cl = email.message.Message()
        msg_te_cl.add_header('Transfer-Encoding', 'chunked')
        msg_te_cl.add_header('Content-Length', '12')
        for hdr in (
            msg_te_cl,
            {'Transfer-Encoding': 'chunked', 'Content-Length': '5'},
            {'transfer-encoding': 'chunked', 'content-length': '0'},
        ):
            h = _StubHandler(hdr)
            do_post(h)
            self.assertEqual(h.resp[0], 400, f'{hdr!r} 应返回 400')
            self.assertTrue(h.close_connection)

        # 正常仅带 CL 或无两者 -> 正常放行长度解析
        self.assertEqual(portal._parse_request_body_length({'Content-Length': '42'}), (42, None, None))
        self.assertEqual(portal._parse_request_body_length({}), (0, None, None))

        # 2) 真实 TCP 套接字端到端验证：通过真实 BaseHTTPRequestHandler 接收原始 TE 与 TE+CL 报文
        class _LiveHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply_json(self, code, payload):
                raw = json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(raw)

            def _read_request_body_length(self, *a, **kw):
                return read_len(self, *a, **kw)

            def do_POST(self):
                length, code, msg = self._read_request_body_length()
                if code is not None:
                    self.close_connection = True
                    return self.reply_json(code, {'ok': False, 'error': msg})
                self.rfile.read(length)
                return self.reply_json(200, {'ok': True, 'length': length})

        srv = http.server.HTTPServer(('127.0.0.1', 0), _LiveHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        th.start()
        try:
            def send_raw(req_bytes: bytes) -> str:
                with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
                    sock.sendall(req_bytes)
                    chunks = []
                    while True:
                        buf = sock.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                return b''.join(chunks).decode('utf-8', errors='replace')

            r501 = send_raw(b'POST /tok/manage-outbounds HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')
            self.assertTrue(r501.startswith('HTTP/1.0 501') or r501.startswith('HTTP/1.1 501'), r501)

            r400 = send_raw(b'POST /tok/manage-outbounds HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n')
            self.assertTrue(r400.startswith('HTTP/1.0 400') or r400.startswith('HTTP/1.1 400'), r400)

            r200 = send_raw(b'POST /tok/manage-outbounds HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\nabcd')
            self.assertTrue(r200.startswith('HTTP/1.0 200') or r200.startswith('HTTP/1.1 200'), r200)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)

    # ------------------------------------------------------------------ #78-8
    def test_78_08_egress_mutate_lock_prevents_rollback_wiping_concurrent_commit(self):
        """#78-8：共享 egress_mutate_lock 互斥保护 _ob_manage 与 _h_post_manage_warp，冲突返 409 且失败回滚零抹除并发提交。"""
        shared_lock = threading.Lock()
        data_lock = threading.RLock()
        data = {
            'warp_enabled': True,
            'warp_rules': [{'domain': 'initial.example', 'outbound': 'warp_socks'}],
            'custom_outbounds': [{'name': 'ob1', 'type': 'direct', 'mode': 'auto'}],
            'outbound_mode': 'rules',
        }
        entered_save = threading.Event()
        release_save = threading.Event()
        fail_first = {'flag': True}

        def guarded_save():
            # 确认写盘绝不在 data_lock 内执行
            if fail_first['flag']:
                entered_save.set()
                release_save.wait(timeout=5)
                raise OSError('simulated disk error')

        common_ns = {
            'data': data,
            'data_lock': data_lock,
            'egress_mutate_lock': shared_lock,
            'save_data': guarded_save,
            'warp_backend_installed': lambda: True,
        }
        ob_manage, _ = _load_serve_nested('_ob_manage', common_ns)
        warp_manage, _ = _load_serve_nested('_h_post_manage_warp', common_ns)

        def call_ob(params):
            raw = urlencode(params).encode('utf-8')
            box = []
            h = SimpleNamespace(
                is_authenticated=lambda: True,
                headers={'Content-Length': str(len(raw))},
                rfile=io.BytesIO(raw),
                reply_json=lambda c, p: (box.append((c, p)) or (c, p)),
                _reply_with_egress_apply=lambda p, kind='outbound': (box.append((200, dict(p, ok=True))) or (200, p)),
            )
            ob_manage(h)
            return box[0]

        def call_warp(params):
            raw = urlencode(params).encode('utf-8')
            box = []
            h = SimpleNamespace(
                is_authenticated=lambda: True,
                headers={'Content-Length': str(len(raw))},
                rfile=io.BytesIO(raw),
                reply_json=lambda c, p: (box.append((c, p)) or (c, p)),
                _reply_with_warp_apply=lambda p: (box.append((200, dict(p, ok=True))) or (200, p)),
            )
            warp_manage(h, '/tok/')
            return box[0]

        res_a = {}

        def thread_a():
            res_a['out'] = call_ob({'action': 'rule-add', 'domain': 'req-a.example', 'outbound': 'ob1'})

        ta = threading.Thread(target=thread_a)
        ta.start()
        self.assertTrue(entered_save.wait(timeout=5), '线程甲未进入 save_data')

        # 线程甲持锁写盘期间，并发调用 _h_post_manage_warp 与 _ob_manage 均须立即返回 409
        code_w, body_w = call_warp({'action': 'add_rule', 'domain': 'req-b.example'})
        self.assertEqual(code_w, 409, f'并发 WARP 修改应返 409，实际: {(code_w, body_w)}')
        code_o, body_o = call_ob({'action': 'rule-add', 'domain': 'req-c.example', 'outbound': 'ob1'})
        self.assertEqual(code_o, 409, f'并发出站修改应返 409，实际: {(code_o, body_o)}')

        # 放行线程甲触发失败回滚
        release_save.set()
        ta.join(timeout=5)
        self.assertFalse(ta.is_alive())
        self.assertEqual(res_a['out'][0], 500)
        self.assertEqual([r['domain'] for r in data['warp_rules']], ['initial.example'])
        self.assertFalse(shared_lock.locked(), '失败回滚后必须释放 egress_mutate_lock')

        # 锁释放后后续提交恢复正常且持久保留
        fail_first['flag'] = False
        code_ok, _ = call_warp({'action': 'add_rule', 'domain': 'after-ok.example'})
        self.assertEqual(code_ok, 200)
        self.assertIn('after-ok.example', [r['domain'] for r in data['warp_rules']])

        # 兼容孤立单测未注入 egress_mutate_lock 的无锁回退
        ob_nolock, _ = _load_serve_nested('_ob_manage', {
            'data': copy.deepcopy(data),
            'data_lock': threading.RLock(),
            'save_data': lambda: None,
        })
        raw_nl = urlencode({'action': 'rule-add', 'domain': 'nolock.example', 'outbound': 'ob1'}).encode('utf-8')
        nl_box = []
        ob_nolock(SimpleNamespace(
            is_authenticated=lambda: True,
            headers={'Content-Length': str(len(raw_nl))},
            rfile=io.BytesIO(raw_nl),
            reply_json=lambda c, p: nl_box.append((c, p)),
            _reply_with_egress_apply=lambda p, kind='outbound': nl_box.append((200, p)),
        ))
        self.assertEqual(nl_box[0][0], 200)

    # ------------------------------------------------------------------ #78-9
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 环境')
    def test_78_09_frontend_outbound_dropdown_fallback_shared_mutex_and_confirm_reentry(self):
        """#78-9：删除选中出站下拉框回退首选项、5 项出站操作跨按钮共享互斥且删除确认防重入。"""
        script = portal_assets.SCRIPT
        render_rules_fn = script[
            script.index('function renderOutboundRules(rules, outs, builtin) {'):
            script.index('\n}\n', script.index('function renderOutboundRules(rules, outs, builtin) {')) + 3
        ]
        ob_esc_fn = script[
            script.index('function obEsc(s) {'):
            script.index('\n}\n', script.index('function obEsc(s) {')) + 3
        ]
        mut_start = script.index('let obModeBusy = false;')
        mut_block = script[mut_start:script.index('if (obEls.btnRules)', mut_start)]

        js = f'''
const assert = require('assert');
{ob_esc_fn}
const OB_TYPE_LABEL = {{ direct: {{ label: '直连' }}, socks5: {{ label: 'SOCKS5' }}, http: {{ label: 'HTTP' }} }};
const makeEl = (extra) => Object.assign({{
  value: '', innerHTML: '', textContent: '', disabled: false, dataset: {{}},
  classList: {{ _s: new Set(), contains(c) {{ return this._s.has(c); }}, toggle(c, v) {{ v ? this._s.add(c) : this._s.delete(c); }} }},
  _handlers: {{}},
  addEventListener(ev, fn) {{ this._handlers[ev] = fn; }}
}}, extra || {{}});

const obEls = {{
  rulesList: makeEl(),
  rulesCount: makeEl(),
  ruleOutbound: makeEl({{ value: 'custom_a' }}),
  ruleDomain: makeEl({{ value: 'example.com' }}),
  btnGlobal: makeEl(),
  btnRules: makeEl(),
  btnSave: makeEl(),
  btnRuleAdd: makeEl(),
  list: makeEl(),
  type: makeEl({{ value: 'direct' }}),
  name: makeEl({{ value: 'ob_new' }}),
  socksAddr: makeEl(),
  socksUser: makeEl(),
  socksPass: makeEl(),
  httpUrl: makeEl(),
  httpInsecure: {{ checked: false }},
  directMode: makeEl({{ value: 'auto' }}),
  btnCancel: null
}};
let OB_STATE = {{ outbounds: [] }};
const msgs = [];
const obMsg = (m, k) => msgs.push([m, k]);
const obSetModeUI = () => {{}};
const obTypeSwitch = () => {{}};
const obResetForm = () => {{}};
const obFillForm = () => {{}};
const loadOutbounds = async () => {{}};

let apiCalls = [];
let pendingResolve = null;
const obApi = (action, params) => new Promise(resolve => {{
  apiCalls.push([action, params]);
  pendingResolve = () => resolve({{ ok: true, mode: params.mode || 'rules' }});
}});

let confirmCalls = 0;
let confirmResolve = null;
const showConfirm = () => new Promise(resolve => {{
  confirmCalls += 1;
  confirmResolve = resolve;
}});

{render_rules_fn}
{mut_block}

(async () => {{
  // 1) renderOutboundRules：选中 custom_a 被删后必须回退至首选项，绝不置空
  obEls.ruleOutbound.value = 'custom_a';
  renderOutboundRules([], [{{ name: 'custom_b', type: 'socks5' }}], ['warp_socks']);
  assert.strictEqual(obEls.ruleOutbound.value, 'warp_socks', '删除选中出站后应回退首选项 warp_socks');
  // 选中项仍存在时应精准保留
  obEls.ruleOutbound.value = 'custom_b';
  renderOutboundRules([], [{{ name: 'custom_b', type: 'socks5' }}], ['warp_socks']);
  assert.strictEqual(obEls.ruleOutbound.value, 'custom_b', '仍在列表中的选中项应保留');

  // 2) data-ob-del 确认弹窗防重入：确认框未关闭前再点同一按钮不得二次弹窗
  const delBtn = makeEl({{ getAttribute: () => 'custom_b' }});
  const delEvent = {{ preventDefault() {{}}, target: {{ closest: sel => sel === '[data-ob-del]' ? delBtn : null }} }};
  const pDel1 = obEls.list._handlers.click(delEvent);
  const pDel2 = obEls.list._handlers.click(delEvent);
  await Promise.resolve();
  assert.strictEqual(confirmCalls, 1, '删除确认弹窗期间重复点击必须被 confirming 守卫拦截');
  confirmResolve(false);
  await Promise.all([pDel1, pDel2]);
  assert.strictEqual(delBtn.dataset.confirming, undefined, '取消确认后必须清理 confirming 标记');

  // 3) 跨操作共享互斥：btnSave 进行中时，其余 4 操作（删出站/删规则/加规则/切模式）均不得并发发请求
  apiCalls = [];
  const pSave = obEls.btnSave._handlers.click();
  await Promise.resolve();
  assert.strictEqual(apiCalls.length, 1);
  assert.strictEqual(apiCalls[0][0], 'save');

  // 尝试并发触发其余 4 项操作
  const pTryDelOb = obEls.list._handlers.click(delEvent);
  const ruleDelBtn = makeEl({{ getAttribute: () => 'a.example' }});
  const pTryDelRule = obEls.rulesList._handlers.click({{
    preventDefault() {{}}, target: {{ closest: sel => sel === '[data-rule-del]' ? ruleDelBtn : null }}
  }});
  const pTryAddRule = obEls.btnRuleAdd._handlers.click();
  const pTryMode = setOutboundMode('rules');
  await Promise.all([pTryDelOb, pTryDelRule, pTryAddRule, pTryMode]);
  assert.strictEqual(apiCalls.length, 1, 'btnSave 进行中时其余 4 项操作不得发出任何请求');
  assert.strictEqual(confirmCalls, 1, 'btnSave 进行中点删出站也不应弹出确认框');

  // 释放 btnSave 后，互斥复位，可正常执行添加规则
  pendingResolve();
  await pSave;
  const pAddOk = obEls.btnRuleAdd._handlers.click();
  await Promise.resolve();
  assert.strictEqual(apiCalls.length, 2);
  assert.strictEqual(apiCalls[1][0], 'rule-add');
  pendingResolve();
  await pAddOk;
  console.log('FRONTEND_OB_MUTEX_OK');
}})().catch(err => {{ console.error(err); process.exit(1); }});
'''
        proc = subprocess.run([NODE_BIN, '-'], input=js, capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('FRONTEND_OB_MUTEX_OK', proc.stdout)

    # ------------------------------------------------------------------ #78-10
    def test_78_10_xray_iplimit_routing_no_duplicate_direct_tag_and_ready_check(self):
        """#78-10：add_iplimit_routing 面对后置 tag='direct' 绝不产出重复标签，iplimit_routing_ready 严检无重复标签。"""
        # 场景 A：首位托管黑洞 + 后置 freedom direct -> 将已有 direct 提升至首位且无重复标签
        cfg_a = {
            'api': {'tag': 'usage-meter-api', 'services': ['StatsService']},
            'routing': {'rules': [dict(XCFG.API_RULE)]},
            'outbounds': [
                {'protocol': 'blackhole', 'tag': XCFG.IPLIMIT_OUTBOUND_TAG},
                {'protocol': 'freedom', 'tag': 'direct', 'settings': {'domainStrategy': 'UseIPv4'}},
            ],
        }
        XCFG.add_iplimit_routing(cfg_a)
        tags_a = [o.get('tag') for o in cfg_a['outbounds']]
        self.assertEqual(tags_a, ['direct', XCFG.IPLIMIT_OUTBOUND_TAG])
        self.assertEqual(cfg_a['outbounds'][0].get('settings'), {'domainStrategy': 'UseIPv4'})
        self.assertTrue(XCFG.iplimit_routing_ready(cfg_a))
        snap_a = copy.deepcopy(cfg_a)
        XCFG.add_iplimit_routing(cfg_a)
        self.assertEqual(cfg_a, snap_a, '重复调用 add_iplimit_routing 必须保持幂等')

        # 场景 B：首位托管黑洞 + 后置非 freedom 的 tag='direct' -> 首位插无 tag 自由出站，零重复标签
        cfg_b = {
            'api': {'tag': 'usage-meter-api', 'services': ['StatsService']},
            'routing': {'rules': [dict(XCFG.API_RULE)]},
            'outbounds': [
                {'protocol': 'blackhole', 'tag': XCFG.IPLIMIT_OUTBOUND_TAG},
                {'protocol': 'socks', 'tag': 'direct', 'settings': {'servers': []}},
            ],
        }
        XCFG.add_iplimit_routing(cfg_b)
        self.assertEqual(cfg_b['outbounds'][0], {'protocol': 'freedom'})
        direct_count = sum(1 for o in cfg_b['outbounds'] if o.get('tag') == 'direct')
        self.assertEqual(direct_count, 1)
        self.assertTrue(XCFG.iplimit_routing_ready(cfg_b))

        # 场景 C：存在重复非空 tag 时 iplimit_routing_ready 必须返回 False
        cfg_dup = {
            'api': {'tag': 'usage-meter-api', 'services': ['StatsService', 'RoutingService']},
            'routing': {'rules': [dict(XCFG.API_RULE)]},
            'outbounds': [
                {'protocol': 'freedom', 'tag': 'direct'},
                {'protocol': 'freedom', 'tag': 'direct'},
                {'protocol': 'blackhole', 'tag': XCFG.IPLIMIT_OUTBOUND_TAG},
            ],
        }
        self.assertFalse(XCFG.iplimit_routing_ready(cfg_dup), '含重复 tag="direct" 时不得判定就绪')
        XCFG.add_iplimit_routing(cfg_dup)
        self.assertTrue(XCFG.iplimit_routing_ready(cfg_dup))
        self.assertEqual(sum(1 for o in cfg_dup['outbounds'] if o.get('tag') == 'direct'), 1)

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_78_11_portal_version_changelog_and_code_hygiene(self):
        """校验门户版本号 >= 2.91、变更日志第七十八批精确 10 条及全部改动文件卫生与零未文档化环境变量。"""
        ver_tuple = tuple(int(part) for part in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 91), f'PORTAL_VERSION 须不低于 2.91，实际: {portal.PORTAL_VERSION}')

        m_sec = re.search(
            r'^(## [^\n]*(?:第78批|第七十八批)[^\n]*)\n(.*?)(?=\n## |\Z)',
            CHANGELOG_SRC,
            re.M | re.S,
        )
        self.assertIsNotNone(m_sec, 'CHANGELOG.md 缺少第78批/第七十八批章节标题')
        self.assertIn('2.91', m_sec.group(1))
        bullets = [ln for ln in m_sec.group(2).splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十八批章节应精确含 10 条记录，实际: {len(bullets)}')

        # 严禁新增未在 README.md 文档化的 ${HY2_...} 环境变量
        internal_vars = {'HY2_ARCH', 'HY2_SUB_PORT', 'HY2_SYSTEMD_DIR', 'HY2_CERT_REUSE', 'HY2_LOG_LEVEL_EXPLICIT'}
        used_vars = set(re.findall(r'\$\{(HY2_[A-Z0-9_]+):?-', INSTALL_SRC)) - internal_vars
        missing_doc = sorted(v for v in used_vars if f'`{v}`' not in README_SRC)
        self.assertEqual(missing_doc, [], f'install.sh 含未在 README.md 文档化的环境变量: {missing_doc}')

        # portal.py 零函数内 import、零裸 str(e)
        for node in ast.walk(PORTAL_TREE):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for sub in ast.walk(node):
                    self.assertNotIsInstance(sub, (ast.Import, ast.ImportFrom), f'函数 {node.name} 内禁止局部 import')
        self.assertNotIn("'error': str(e)}", PORTAL_SRC)

        code_files = {'install.sh', 'portal.py', 'portal_assets.py', 'usage-meter-xray-config-20261007-v1.py'}
        for rel in (
            'install.sh',
            'portal.py',
            'portal_assets.py',
            'usage-meter-xray-config-20261007-v1.py',
            'CHANGELOG.md',
            'tests/test_batch78_security_and_reliability_guards.py',
        ):
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 不得含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 必须为纯 LF 换行')
            text = raw.decode('utf-8')
            if rel in code_files:
                self.assertNotIn('--max-filesize=', text, f'{rel} 禁止使用 --max-filesize= 等号写法')
            bad = [c for c in text if (ord(c) < 32 and c not in '\n\t') or (0xD800 <= ord(c) <= 0xDFFF)]
            self.assertEqual(bad, [], f'{rel} 存在异常控制字符或孤立代理项')


if __name__ == '__main__':
    unittest.main()
