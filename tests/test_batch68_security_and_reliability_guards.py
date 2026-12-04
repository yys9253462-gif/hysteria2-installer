"""第六十八批十项安全与可靠性修复回归测试（门户 2.81）。"""

import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402


def _find_bash():
    for cand in (
        r'C:\Program Files\Git\bin\bash.exe',
        r'C:\Program Files\Git\usr\bin\bash.exe',
        shutil.which('bash'),
        '/bin/bash',
    ):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


def _find_sh():
    for cand in (
        '/bin/sh',
        r'C:\Program Files\Git\bin\sh.exe',
        r'C:\Program Files\Git\usr\bin\sh.exe',
        shutil.which('sh'),
    ):
        if cand and Path(cand).is_file():
            return str(cand)
    return _find_bash()


BASH_BIN = _find_bash()
SH_BIN = _find_sh()
OPENSSL_BIN = shutil.which('openssl')
JQ_BIN = shutil.which('jq')


def _to_posix_path(path: Path) -> str:
    """将路径转为 Bash/POSIX 可用的绝对路径；绝不对路径调用 resolve() 以免解开符号链接。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _extract_fn(src: str, name: str) -> str:
    """按顶格定义与顶格右花括号抽取外壳函数体。"""
    m = re.search(rf'^{re.escape(name)}\s*\(\)\s*\{{.*?^\}}', src, re.M | re.S)
    if not m:
        raise AssertionError(f'源码中未找到函数定义: {name}')
    return m.group(0) + '\n'


def _run_bash_file(script: str, cwd=None, extra_env=None, timeout=30):
    assert BASH_BIN, '需要可用的 bash 解释器'
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    with tempfile.TemporaryDirectory(prefix='hy2-b68-bash-') as td:
        p = Path(td) / '_run_b68.sh'
        p.write_bytes(script.encode('utf-8'))
        return subprocess.run(
            [BASH_BIN, _to_posix_path(p)],
            cwd=str(cwd) if cwd else td,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _run_sh_file(script: str, cwd=None, extra_env=None, timeout=30):
    assert SH_BIN, '需要可用的 POSIX sh 解释器'
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    with tempfile.TemporaryDirectory(prefix='hy2-b68-sh-') as td:
        p = Path(td) / '_run_b68.sh'
        p.write_bytes(script.encode('utf-8'))
        return subprocess.run(
            [SH_BIN, _to_posix_path(p)],
            cwd=str(cwd) if cwd else td,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _load_module(mod_name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_self_signed_pair(cert_path: Path, key_path: Path, cn: str = 'b68.example.com', san: str = 'DNS:b68.example.com'):
    """用真实 openssl 生成测试叶证书与私钥。"""
    cmd = [
        OPENSSL_BIN, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', str(key_path), '-out', str(cert_path), '-days', '30',
        '-subj', f'/CN={cn}', '-addext', f'subjectAltName={san}',
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=25)
    if r.returncode != 0:
        raise AssertionError(f'生成测试证书失败: {r.stderr}')


class Batch68SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第六十八批全部 10 项真实安全漏洞与缺陷修复及门户 2.81 版本号核验。"""

    def _read_repo(self, rel: str) -> str:
        return (ROOT / rel).read_text(encoding='utf-8').replace('\r\n', '\n')

    # ------------------------------------------------------------------ #68-1
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh 解释器')
    def test_68_1_reinstall_check_only_isolates_writes_and_getent_dns(self):
        """#68-1：reinstall-debian13.sh 在 CHECK_ONLY/DRY_RUN 模式下隔离第 2 步写操作与默认日志，并补齐 getent 探测。"""
        src = self._read_repo('reinstall-debian13.sh')
        self.assertIn('getent hosts github.com', src)
        self.assertIn('只读体检模式，不修改 /etc/resolv.conf', src)
        self.assertIn('只读体检模式，不自动安装联网工具', src)

        # 抽取日志初始化与第 2 步网络与解析段（将固定路径重定位至临时目录，纯 POSIX 写法）
        log_start = src.index('# 只读体检模式下不截断覆写生产默认重装日志')
        log_end = src.index('log_line "=== reinstall-debian13 开始 ==="', log_start)
        log_block = src[log_start:log_end]

        step2_start = src.index('# ── 第 2 步：联网 + DNS')
        step2_end = src.index('# 连通性：能下到 InstallNET', step2_start)
        step2_block = src[step2_start:step2_end]

        with tempfile.TemporaryDirectory(prefix='hy2-b68-rd13-') as td:
            root = Path(td)
            fake_resolv = root / 'resolv.conf'
            fake_resolv.write_text('nameserver 10.0.0.53\n', encoding='utf-8', newline='\n')
            fake_log = root / 'reinstall-debian13.log'
            fake_log.write_text('ORIGINAL-PROD-LOG\n', encoding='utf-8', newline='\n')
            mut_log = root / 'mutated.log'
            resolv_posix = _to_posix_path(fake_resolv)
            log_posix = _to_posix_path(fake_log)
            mut_posix = _to_posix_path(mut_log)

            reloc_log = log_block.replace('/root/reinstall-debian13.log', log_posix)
            reloc_step2 = step2_block.replace('/etc/resolv.conf', resolv_posix)

            # 场景 A：无默认路由 + CHECK_ONLY=1，不得调用 apk/ip link set/udhcpc，且不截断默认日志
            script_a = (
                'set -u\n'
                'CHECK_ONLY=1; DRY_RUN=1; _LOG_EXPLICIT=0\n'
                f'LOG="{log_posix}"\n'
                'info() { :; }; ok() { :; }; warn() { printf "WARN:%s\\n" "$*"; }\n'
                'die() { printf "DIE:%s\\n" "$*"; exit 9; }\n'
                'init_log() { [ -n "$LOG" ] || return 0; : > "$LOG"; }\n'
                f'apk() {{ echo "APK:$*" >> "{mut_posix}"; return 0; }}\n'
                f'udhcpc() {{ echo "UDHCPC:$*" >> "{mut_posix}"; return 0; }}\n'
                'ip() {\n'
                '  if [ "$1" = "route" ]; then return 0; fi\n'
                f'  echo "IP:$*" >> "{mut_posix}"; return 0\n'
                '}\n'
                'nslookup() { return 127; }\n'
                'getent() { return 1; }\n'
                + reloc_log
                + reloc_step2
            )
            r_a = _run_sh_file(script_a, cwd=root)
            self.assertEqual(r_a.returncode, 9, r_a.stdout + r_a.stderr)
            self.assertFalse(mut_log.exists(), f'只读体检模式竟执行了写操作: {mut_log.read_text() if mut_log.exists() else ""}')
            self.assertEqual(fake_log.read_text(encoding='utf-8'), 'ORIGINAL-PROD-LOG\n', '只读体检模式不得截断生产默认日志')

            # 场景 B：有默认路由、缺 nslookup 与 getent + CHECK_ONLY=1，不得删改 resolv.conf
            script_b = (
                'set -u\n'
                'CHECK_ONLY=1; DRY_RUN=1\n'
                'info() { :; }; ok() { printf "OK:%s\\n" "$*"; }; warn() { printf "WARN:%s\\n" "$*"; }\n'
                'die() { printf "DIE:%s\\n" "$*"; exit 9; }\n'
                'ip() { echo "default via 10.0.0.1 dev eth0"; }\n'
                'nslookup() { return 127; }\n'
                'getent() { return 1; }\n'
                + reloc_step2
            )
            r_b = _run_sh_file(script_b, cwd=root)
            self.assertEqual(r_b.returncode, 0, r_b.stdout + r_b.stderr)
            self.assertEqual(fake_resolv.read_text(encoding='utf-8'), 'nameserver 10.0.0.53\n', '只读体检模式不得覆写 resolv.conf')
            self.assertIn('只读体检模式，不修改', r_b.stdout)

            # 场景 C：无 nslookup（返回 127）但 getent hosts 正常 + 非体检模式，不得误覆写 resolv.conf
            script_c = (
                'set -u\n'
                'CHECK_ONLY=0; DRY_RUN=0\n'
                'info() { :; }; ok() { printf "OK:%s\\n" "$*"; }; warn() { printf "WARN:%s\\n" "$*"; }\n'
                'die() { printf "DIE:%s\\n" "$*"; exit 9; }\n'
                'ip() { echo "default via 10.0.0.1 dev eth0"; }\n'
                'nslookup() { return 127; }\n'
                'getent() { [ "$1" = "hosts" ] && [ "$2" = "github.com" ]; }\n'
                + reloc_step2
            )
            r_c = _run_sh_file(script_c, cwd=root)
            self.assertEqual(r_c.returncode, 0, r_c.stdout + r_c.stderr)
            self.assertEqual(fake_resolv.read_text(encoding='utf-8'), 'nameserver 10.0.0.53\n', 'getent 解析正常时不得覆写 resolv.conf')
            self.assertIn('OK:DNS 解析正常', r_c.stdout)

    # ------------------------------------------------------------------ #68-2
    @unittest.skipUnless(BASH_BIN and OPENSSL_BIN, '需要 bash 与 openssl')
    def test_68_2_fix_cert_chain_hash_comment_and_relpath_preserves_symlink(self):
        """#68-2：fix_cert_chain.sh 顶格 # 注释不截断段落；相对 --config 输出绝对路径且不解开 fullchain 软链。"""
        src = self._read_repo('fix_cert_chain.sh')
        self.assertIn('/^[^[:space:]#]/{f=0}', _extract_fn(src, 'cert_of'))
        self.assertIn('/^[^[:space:]#]/ {f=0}', _extract_fn(src, 'set_tls_cert'))
        self.assertIn('/^[^[:space:]#]/ { f=0 }', _extract_fn(src, 'masq_https_port'))
        self.assertIn('CERT_FILE="$(dirname "$CONFIG")/${CERT_FILE}"', src)

        with tempfile.TemporaryDirectory(prefix='hy2-b68-fcc-') as td:
            root = Path(td)
            # 1) 顶格 # 注释在 tls: 与 masquerade: 段落内不得截断读取与替换
            cfg_comment = root / 'comment.yaml'
            cfg_comment.write_text(
                'listen: :443\n'
                'tls:\n'
                '# cert: /old/commented.cer\n'
                '  cert: "/etc/hysteria/leaf.cer"\n'
                '  key: "/etc/hysteria/leaf.key"\n'
                'masquerade:\n'
                '# listenHTTPS: :1111\n'
                '  listenHTTPS: :18443\n',
                encoding='utf-8',
                newline='\n',
            )
            script_c = (
                'set -euo pipefail\n'
                + _extract_fn(src, 'cert_of')
                + _extract_fn(src, 'set_tls_cert')
                + _extract_fn(src, 'masq_https_port')
                + f'CFG="{_to_posix_path(cfg_comment)}"\n'
                + 'printf "BEFORE=%s\\n" "$(cert_of "$CFG")"\n'
                + 'printf "PORT=%s\\n" "$(masq_https_port "$CFG")"\n'
                + 'set_tls_cert "$CFG" "/etc/hysteria/fullchain.cer"\n'
                + 'printf "AFTER=%s\\n" "$(cert_of "$CFG")"\n'
            )
            rc = _run_bash_file(script_c, cwd=root)
            self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)
            self.assertIn('BEFORE=/etc/hysteria/leaf.cer', rc.stdout)
            self.assertIn('PORT=18443', rc.stdout)
            self.assertIn('AFTER=/etc/hysteria/fullchain.cer', rc.stdout)

            # 2) 从父目录用相对 --config hysteria/config.yaml 运行 --dry-run，必须产出绝对路径且保留软链名
            hyst = root / 'hysteria'
            cert_dir = hyst / 'cert'
            arch_dir = root / 'archive'
            cert_dir.mkdir(parents=True)
            arch_dir.mkdir(parents=True)
            leaf_path = cert_dir / 'leaf.cer'
            key_path = cert_dir / 'leaf.key'
            _make_self_signed_pair(leaf_path, key_path)
            leaf_pem = leaf_path.read_text(encoding='utf-8')
            full_target = arch_dir / 'fullchain1.pem'
            full_target.write_text(leaf_pem + '\n' + leaf_pem, encoding='utf-8', newline='\n')
            full_link = cert_dir / 'fullchain.pem'
            used_symlink = False
            if os.name != 'nt':
                os.symlink('../../archive/fullchain1.pem', full_link)
                used_symlink = True
            else:
                full_link.write_text(leaf_pem + '\n' + leaf_pem, encoding='utf-8', newline='\n')

            rel_cfg = hyst / 'config.yaml'
            rel_cfg.write_text(
                'tls:\n'
                '# 历史备份注释\n'
                '  cert: "cert/leaf.cer"\n'
                '  key: "cert/leaf.key"\n',
                encoding='utf-8',
                newline='\n',
            )
            r_dry = subprocess.run(
                [BASH_BIN, _to_posix_path(ROOT / 'fix_cert_chain.sh'), '--dry-run', '--config', 'hysteria/config.yaml'],
                cwd=str(root),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=30,
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stdout + r_dry.stderr)
            m_new = re.search(r'改为：(\S+)', r_dry.stdout)
            self.assertIsNotNone(m_new, f'输出未找到目标证书路径: {r_dry.stdout}')
            chosen = m_new.group(1)
            self.assertTrue(chosen.startswith('/'), f'拟写入的 FULL 必须为绝对路径，实际: {chosen}')
            self.assertNotIn('..', chosen.split('/'), f'拟写入的 FULL 不得残留 .. 段: {chosen}')
            self.assertTrue(chosen.endswith('/hysteria/cert/fullchain.pem'), f'路径错位或展开了软链名: {chosen}')
            if used_symlink:
                self.assertNotIn('fullchain1.pem', chosen, '不得解开自动续签软链接')

            # 3) 上级目录 $DIR/../fullchain.cer 命中时也不得保留未规范化的 ..
            full_link.unlink()
            (hyst / 'fullchain.cer').write_text(leaf_pem + '\n' + leaf_pem, encoding='utf-8', newline='\n')
            r_parent = subprocess.run(
                [BASH_BIN, _to_posix_path(ROOT / 'fix_cert_chain.sh'), '--dry-run', '--config', 'hysteria/config.yaml'],
                cwd=str(root),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=30,
            )
            self.assertEqual(r_parent.returncode, 0, r_parent.stdout + r_parent.stderr)
            m_up = re.search(r'改为：(\S+)', r_parent.stdout)
            self.assertIsNotNone(m_up, r_parent.stdout)
            self.assertTrue(m_up.group(1).endswith('/hysteria/fullchain.cer'), m_up.group(1))
            self.assertNotIn('..', m_up.group(1).split('/'))

    # ------------------------------------------------------------------ #68-3
    def test_68_3_ipv6_scope_id_and_ctrl_chars_rejected(self):
        """#68-3：readers._norm_ip/_addr_ip 与 panel-join._safe_host 拒绝 IPv6 scope_id 与控制字符，保留合法 IPv6/IPv4 映射。"""
        readers = _load_module('b68_readers_scope', 'usage-meter-readers-20261007-v1.py')
        pj = _load_module('b68_panel_join_scope', 'panel-join.py')

        for bad_ip in ('fe80::1%eth0', 'fe80::1%a\r\nb', '2001:db8::1\n', '198.51.100.1\r'):
            with self.subTest(norm_bad=bad_ip):
                with self.assertRaises(ValueError):
                    readers._norm_ip(bad_ip)

        for bad_addr in ('fe80::1%eth0', '[fe80::1%<script>]:443', '[fe80::1%eth0]:8443', '198.51.100.1:443\n'):
            with self.subTest(addr_bad=bad_addr):
                with self.assertRaises(ValueError):
                    readers._addr_ip(bad_addr)

        self.assertEqual(readers._norm_ip('2001:db8::1'), '2001:db8::1')
        self.assertEqual(readers._norm_ip('::1'), '::1')
        self.assertEqual(readers._norm_ip('::ffff:198.51.100.7'), '198.51.100.7')
        self.assertEqual(readers._addr_ip('[2001:db8::1]:443'), '2001:db8::1')
        self.assertEqual(readers._addr_ip('[::ffff:198.51.100.7]:443'), '198.51.100.7')

        for bad_host in ('fe80::1%evil;id', '[fe80::1%eth0]', 'fe80::1%a\nb', 'node.example.com\n'):
            with self.subTest(host_bad=bad_host):
                self.assertEqual(pj._safe_host(bad_host), '')

        self.assertEqual(pj._safe_host('2001:db8::1'), '2001:db8::1')
        self.assertEqual(pj._safe_host('[::1]'), '::1')

        with tempfile.TemporaryDirectory(prefix='hy2-b68-pj3-') as td:
            root = Path(td)
            cfg = root / 'config.yaml'
            ptl = root / 'portal.json'
            meta = root / 'client_meta.json'
            cfg.write_text('listen: :443\nmasquerade:\n  listenHTTPS: :8443\n', encoding='utf-8')
            ptl.write_text(json.dumps({'api_key': 'FAKE-KEY-TEST-ONLY-1234', 'port': 18080}), encoding='utf-8')
            meta.write_text(json.dumps({'server_name': 'node.example.com', 'is_insecure': False}), encoding='utf-8')
            r = subprocess.run(
                [sys.executable, str(ROOT / 'panel-join.py'), '--config', str(cfg), '--portal', str(ptl),
                 '--meta', str(meta), '--format', 'curl', '--panel', 'https://[fe80::1%eth0]:443'],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=15,
            )
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    # ------------------------------------------------------------------ #68-4
    def test_68_4_url_boundaries_encoded_traversal_and_nested_listen_https(self):
        """#68-4：双端拦 ?/#/;\\/非ASCII/空端口；panel-join 拦编码目录穿越与深层嵌套 listenHTTPS。"""
        readers = _load_module('b68_readers_url', 'usage-meter-readers-20261007-v1.py')

        for bad_base in (
            'http://127.0.0.1:9999?',
            'http://127.0.0.1:9999#',
            'http://127.0.0.1:9999/;',
            'http://127.0.0.1:',
            'http://[::1]:',
            'http://127.0.0.1\\x',
            'http://127.0.0.1:9999/中文',
        ):
            with self.subTest(bad_base=bad_base):
                with self.assertRaises(ValueError):
                    readers._validate_loopback_http_base(bad_base, 'FAKE-SECRET-TEST-ONLY')

        self.assertEqual(readers._validate_loopback_http_base('http://127.0.0.1:9999/', 'FAKE-SECRET-TEST-ONLY'), 'http://127.0.0.1:9999')
        self.assertEqual(readers._validate_loopback_http_base('http://[::1]:9999', 'FAKE-SECRET-TEST-ONLY'), 'http://[::1]:9999')

        with tempfile.TemporaryDirectory(prefix='hy2-b68-pj4-') as td:
            root = Path(td)
            cfg = root / 'config.yaml'
            ptl = root / 'portal.json'
            meta = root / 'client_meta.json'
            cfg.write_text('listen: :443\nmasquerade:\n  listenHTTPS: :8443\n', encoding='utf-8')
            ptl.write_text(json.dumps({'api_key': 'FAKE-KEY-TEST-ONLY-5678', 'port': 18080}), encoding='utf-8')
            meta.write_text(json.dumps({'server_name': 'node.example.com', 'is_insecure': False}), encoding='utf-8')

            bad_panels = (
                'https://mb.teyir.com?',
                'https://mb.teyir.com#',
                'https://mb.teyir.com/;',
                'https://mb.teyir.com:',
                'https://[2001:db8::1]:',
                'https://mb.teyir.com\\admin',
                'https://mb.teyir.com/中文',
                'https://mb.teyir.com/sub/%2e%2e/admin',
                'https://mb.teyir.com/sub/%252e%252e/admin',
                'https://mb.teyir.com/sub/..%2fadmin',
                'https://mb.teyir.com/sub/a%5cb',
                'https://mb.teyir.com/sub/a%00b',
            )
            for bad_url in bad_panels:
                with self.subTest(bad_panel=bad_url):
                    r = subprocess.run(
                        [sys.executable, str(ROOT / 'panel-join.py'), '--config', str(cfg), '--portal', str(ptl),
                         '--meta', str(meta), '--format', 'curl', '--panel', bad_url],
                        capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, f'{bad_url} 应返回 2: {r.stdout}{r.stderr}')

            # 合法带前缀路径应放行
            r_ok = subprocess.run(
                [sys.executable, str(ROOT / 'panel-join.py'), '--config', str(cfg), '--portal', str(ptl),
                 '--meta', str(meta), '--format', 'curl', '--panel', 'https://mb.teyir.com/sub/panel'],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=15,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn('https://mb.teyir.com/sub/panel/api/nodes', r_ok.stdout)

            # 深层嵌套 masquerade.proxy.listenHTTPS 不得在回退扫描中泄漏
            cfg_nested = root / 'nested.yaml'
            cfg_nested.write_text(
                'listen: :443\n'
                'masquerade:\n'
                '  type: proxy\n'
                '  proxy:\n'
                '    url: https://example.com\n'
                '    listenHTTPS: :9999\n',
                encoding='utf-8',
            )
            r_nested = subprocess.run(
                [sys.executable, str(ROOT / 'panel-join.py'), '--config', str(cfg_nested), '--portal', str(ptl),
                 '--meta', str(meta)],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=15,
            )
            self.assertEqual(r_nested.returncode, 3, r_nested.stdout + r_nested.stderr)
            self.assertNotIn(':9999', r_nested.stdout)

    # ------------------------------------------------------------------ #68-5
    @unittest.skipUnless(BASH_BIN, '需要 bash 解释器')
    def test_68_5_awgctl_global_temp_cleanup_on_failure_and_signal(self):
        """#68-5：awgctl.sh 统一临时文件登记、EXIT/INT/TERM 清理钩子与显式失败清理分支，绝不遗留明文密钥备份。"""
        src = self._read_repo('awgctl.sh')
        self.assertIn('AWG_TEMP_PATHS=()', src)
        self.assertIn('awg_cleanup_temp_paths', src)
        self.assertIn('trap awg_transaction_on_exit EXIT', src)
        self.assertIn('trap awg_on_signal_int INT', src)
        self.assertIn('trap awg_on_signal_term TERM', src)
        # 完整保留原有 RETURN 陷阱声明
        self.assertIn("trap 'trap - RETURN; rm -f \"${tmp:-}\"' RETURN", _extract_fn(src, 'awg_atomic_copy_file'))
        self.assertIn("trap 'trap - RETURN; rm -f \"${tmp:-}\"' RETURN", _extract_fn(src, 'awg_atomic_install_bin'))

        lib_src = src[:src.rfind('\nmain "$@"')]
        with tempfile.TemporaryDirectory(prefix='hy2-b68-awg-') as td:
            root = Path(td)
            lib_file = root / 'awgctl-lib.sh'
            lib_file.write_bytes(lib_src.encode('utf-8'))
            awg_dir = root / 'awg'
            awg_dir.mkdir()
            tmp_dir = root / 'tmp'
            tmp_dir.mkdir()

            # 1) peer_apply_live_add 中 chmod 失败时，/tmp 下明文 PSK 文件必须被彻底清零
            script_psk = (
                'set -euo pipefail\n'
                f'export TMPDIR="{_to_posix_path(tmp_dir)}"\n'
                f'source "{_to_posix_path(lib_file)}"\n'
                'service_active() { return 0; }\n'
                'chmod() { return 1; }\n'
                'peer_apply_live_add "FAKEPUBKEY123" "FAKE-PSK-TEST-ONLY" "10.66.66.2"\n'
            )
            r_psk = _run_bash_file(script_psk, cwd=root)
            self.assertNotEqual(r_psk.returncode, 0)
            self.assertEqual(list(tmp_dir.iterdir()), [], f'peer_apply_live_add 失败后残留 PSK 临时文件: {list(tmp_dir.iterdir())}')

            # 2) cmd_peer_add 中第 3 次 mktemp 失败及 chmod 失败时，均不得残留明文私钥备份文件
            peers_file = awg_dir / 'awg_peers.json'
            conf_file = awg_dir / 'awg0.conf'
            for mode in ('mktemp3_fail', 'chmod_fail'):
                with self.subTest(peer_add_mode=mode):
                    peers_file.write_text('{"peers": []}\n', encoding='utf-8', newline='\n')
                    conf_file.write_text('[Interface]\nPrivateKey = FAKE-SERVER-KEY-TEST-ONLY\n', encoding='utf-8', newline='\n')
                    extra_stub = (
                        'mktemp() { case "$*" in *".peers."* ) return 1 ;; *) command mktemp "$@" ;; esac; }\n'
                        if mode == 'mktemp3_fail' else
                        'chmod() { case "$*" in *".peers."* ) return 1 ;; *) command chmod "$@" ;; esac; }\n'
                    )
                    jq_stub = (
                        'jq() {\n'
                        '  case "$*" in\n'
                        '    *"length"*) echo "0"; return 0 ;;\n'
                        '    *"split"*) echo ""; return 0 ;;\n'
                        '    *) echo \'{"peers":[{"name":"alice"}]}\'; return 0 ;;\n'
                        '  esac\n'
                        '}\n'
                    )
                    script_add = (
                        'set -euo pipefail\n'
                        f'source "{_to_posix_path(lib_file)}"\n'
                        f'AWG_DIR="{_to_posix_path(awg_dir)}"\n'
                        f'AWG_PEERS_FILE="{_to_posix_path(peers_file)}"\n'
                        f'AWG_CONFIG="{_to_posix_path(conf_file)}"\n'
                        'require_root() { :; }; require_jq() { :; }; is_installed() { return 0; }\n'
                        'meta_get() { echo "1.2.3.4"; }; genkey() { echo "FAKE-PRIV-TEST-ONLY"; }\n'
                        'pubkey_of() { echo "FAKE-PUB-TEST-ONLY"; }; genpsk() { echo "FAKE-PSK-TEST-ONLY"; }\n'
                        + jq_stub + extra_stub
                        + 'cmd_peer_add alice 1.2.3.4\n'
                    )
                    r_add = _run_bash_file(script_add, cwd=root)
                    self.assertNotEqual(r_add.returncode, 0)
                    expected_msg = '无法创建客户端列表临时文件' if mode == 'mktemp3_fail' else '设置客户端列表临时文件权限失败'
                    self.assertIn(expected_msg, r_add.stderr, f'未命中预期失败护栏 ({mode}): {r_add.stderr}')
                    leftovers = [p.name for p in awg_dir.iterdir() if p.name.startswith('.')]
                    self.assertEqual(leftovers, [], f'cmd_peer_add ({mode}) 失败后残留明文私钥备份: {leftovers}')

            # 3) cmd_peer_del 中 chmod 失败时，不得残留明文私钥备份
            peers_file.write_text('{"peers":[{"name":"alice","public_key":"FAKEPUB"}]}\n', encoding='utf-8', newline='\n')
            script_del = (
                'set -euo pipefail\n'
                f'source "{_to_posix_path(lib_file)}"\n'
                f'AWG_DIR="{_to_posix_path(awg_dir)}"\n'
                f'AWG_PEERS_FILE="{_to_posix_path(peers_file)}"\n'
                f'AWG_CONFIG="{_to_posix_path(conf_file)}"\n'
                'require_root() { :; }; require_jq() { :; }\n'
                'peer_exists() { return 0; }\n'
                'jq() { case "$*" in *"first("* ) echo "FAKEPUB" ;; *) echo \'{"peers":[]}\' ;; esac; }\n'
                'chmod() { case "$*" in *".peers."* ) return 1 ;; *) command chmod "$@" ;; esac; }\n'
                'cmd_peer_del alice\n'
            )
            r_del = _run_bash_file(script_del, cwd=root)
            self.assertNotEqual(r_del.returncode, 0)
            self.assertIn('设置客户端列表临时文件权限失败', r_del.stderr, r_del.stderr)
            leftovers_del = [p.name for p in awg_dir.iterdir() if p.name.startswith('.')]
            self.assertEqual(leftovers_del, [], f'cmd_peer_del 失败后残留明文私钥备份: {leftovers_del}')

            # 4) 全局 EXIT 钩子：在未触发显式 || 护栏的异常退出下仍自动清零已登记明文备份
            leaked = awg_dir / '.peers-backup.leaked'
            leaked.write_text('FAKE-KEY-TEST-ONLY\n', encoding='utf-8')
            script_exit = (
                'set -euo pipefail\n'
                f'source "{_to_posix_path(lib_file)}"\n'
                f'awg_register_temp "{_to_posix_path(leaked)}"\n'
                'false\n'
            )
            r_exit = _run_bash_file(script_exit, cwd=root)
            self.assertNotEqual(r_exit.returncode, 0)
            self.assertFalse(leaked.exists(), '全局 EXIT 清理钩子未清理已登记临时文件')

    # ------------------------------------------------------------------ #68-6
    def test_68_6_nonblock_fifo_guard_and_strict_typed_gap_cache(self):
        """#68-6：from_file 与 _read_regular_config_bytes 并入 O_NONBLOCK 防 FIFO 阻塞；_recent_gaps 杜绝 1==True 缓存污染。"""
        rt = _load_module('b68_meter_runtime', 'usage-meter-runtime-20261007-v1.py')
        xc = _load_module('b68_meter_xray', 'usage-meter-xray-config-20261007-v1.py')

        # 1) 跨平台断言：POSIX 分支向 os.open 传入 O_NONBLOCK 标志
        with tempfile.TemporaryDirectory(prefix='hy2-b68-nb-') as td:
            cfg = Path(td) / 'cfg.json'
            cfg.write_text(json.dumps({'hysteria': {'url': 'http://127.0.0.1:9999', 'secret': 'FAKE-SEC-TEST-ONLY'}}), encoding='utf-8')
            seen_flags = []
            real_open = os.open

            def spy_open(path, flags, *a, **kw):
                seen_flags.append(flags)
                raise OSError(os.errno.EPERM if hasattr(os, 'errno') else 1, 'spy_stop')

            with mock.patch.object(rt.os, 'O_NOFOLLOW', 0x20000, create=True), \
                 mock.patch.object(rt.os, 'O_NONBLOCK', 0x800, create=True), \
                 mock.patch.object(rt.os, 'open', side_effect=spy_open):
                with self.assertRaises(OSError):
                    rt.from_file({}, threading.RLock(), lambda: None, cfg)
            self.assertTrue(seen_flags and (seen_flags[-1] & 0x800), f'from_file 未传入 O_NONBLOCK: {seen_flags}')

            seen_flags.clear()
            with mock.patch.object(xc.os, 'O_NOFOLLOW', 0x20000, create=True), \
                 mock.patch.object(xc.os, 'O_NONBLOCK', 0x800, create=True), \
                 mock.patch.object(xc.os, 'open', side_effect=spy_open):
                with self.assertRaises(OSError):
                    xc._read_regular_config_bytes(cfg)
            self.assertTrue(seen_flags and (seen_flags[-1] & 0x800), f'_read_regular_config_bytes 未传入 O_NONBLOCK: {seen_flags}')
            _ = real_open

        # 2) 真 POSIX 环境实测命名管道（FIFO），必须在 1 秒内秒拒且绝不阻塞
        if hasattr(os, 'mkfifo'):
            with tempfile.TemporaryDirectory(prefix='hy2-b68-fifo-') as td:
                fifo = Path(td) / 'trap.fifo'
                os.mkfifo(fifo)
                for label, fn in (
                    ('from_file', lambda: rt.from_file({}, threading.RLock(), lambda: None, fifo)),
                    ('_read_regular_config_bytes', lambda: xc._read_regular_config_bytes(fifo)),
                ):
                    result = {'err': None, 'done': False}

                    def _worker(func=fn, box=result):
                        try:
                            func()
                        except BaseException as exc:  # noqa: BLE001
                            box['err'] = exc
                        finally:
                            box['done'] = True

                    t = threading.Thread(target=_worker, daemon=True)
                    t0 = time.monotonic()
                    t.start()
                    t.join(timeout=1.5)
                    elapsed = time.monotonic() - t0
                    self.assertTrue(result['done'], f'{label} 遇命名管道阻塞超过 1.5 秒！')
                    self.assertIsInstance(result['err'], ValueError, f'{label} 应抛 ValueError，实际: {result["err"]!r}')
                    self.assertLess(elapsed, 1.0, f'{label} 拒收命名管道耗时过长: {elapsed:.2f}s')

        # 3) _recent_gaps 与 _has_recent_gaps 严格区分 bool 与 int，杜绝 1 == True / 0 == False 缓存污染
        fixed_now = 1_800_000_000.0
        with mock.patch.object(rt.time, 'time', return_value=fixed_now):
            self.assertEqual(rt._recent_gaps({'gaps': [{'at': 1}]}), [])
            res_true = rt._recent_gaps({'gaps': [{'at': True}]})
            self.assertEqual(res_true, [{'at': True}], '1 == True 污染了 _recent_gaps 缓存！')
            self.assertTrue(rt._has_recent_gaps({'gaps': [{'at': True}]}), '1 == True 污染了 _has_recent_gaps 缓存！')
            self.assertFalse(rt._has_recent_gaps({'gaps': [{'at': 1}]}))

            self.assertEqual(rt._recent_gaps({'gaps': [{'at': 0}]}), [])
            self.assertEqual(rt._recent_gaps({'gaps': [{'at': False}]}), [{'at': False}])
            self.assertTrue(rt._has_recent_gaps({'gaps': [{'at': False}]}))

    # ------------------------------------------------------------------ #68-7
    @unittest.skipUnless(BASH_BIN, '需要 bash 解释器')
    def test_68_7_select_local_certificate_narrow_scope_perms_and_parallel_arrays(self):
        """#68-7：select_local_certificate 收窄路径与深度、校属主与 022 权限、弃 | 拼接、优先匹配同域名 .key。"""
        src = self._read_repo('install.sh')
        fn = _extract_fn(src, 'select_local_certificate')
        self.assertIn('cert_files=()', fn)
        self.assertIn('key_files=()', fn)
        self.assertIn('-print0', fn)
        self.assertIn('-maxdepth 3', fn)
        self.assertNotIn('certs+=("$cert|$key")', fn)
        self.assertNotIn('/root/.acme.sh /home -type', fn)

        with tempfile.TemporaryDirectory(prefix='hy2-b68-cert-') as td:
            root = Path(td)
            live = root / 'live'
            acme = root / 'acme'
            live.mkdir()
            acme.mkdir()

            # 1) acme.sh 目录含多把 .key 时优先匹配同域名前缀 .key（显式收紧目录/文件权限以兼容 umask 0002）
            dom_dir = acme / 'app.example.com_ecc'
            dom_dir.mkdir(mode=0o700)
            (dom_dir / 'fullchain.cer').write_text(
                '-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n'
                '-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n',
                encoding='utf-8',
                newline='\n',
            )
            (dom_dir / 'aaa-other.key').write_text('OTHER-KEY\n', encoding='utf-8', newline='\n')
            (dom_dir / 'app.example.com.key').write_text('RIGHT-KEY\n', encoding='utf-8', newline='\n')
            if os.name != 'nt':
                dom_dir.chmod(0o700)
                (dom_dir / 'fullchain.cer').chmod(0o600)
                (dom_dir / 'aaa-other.key').chmod(0o600)
                (dom_dir / 'app.example.com.key').chmod(0o600)

            find_stub = (
                'find() {\n'
                '  local arg args=()\n'
                '  for arg in "$@"; do\n'
                '    case "$arg" in\n'
                f'      /etc/letsencrypt/live) arg="{_to_posix_path(live)}" ;;\n'
                f'      /root/.acme.sh) arg="{_to_posix_path(acme)}" ;;\n'
                '    esac\n'
                '    args+=("$arg")\n'
                '  done\n'
                '  command find "${args[@]}"\n'
                '}\n'
            )
            script_multi = (
                'set -euo pipefail\n'
                'GREEN="" YELLOW="" PLAIN=""\n'
                'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'SERVER_NAME="app.example.com"\n'
                '_cert_key_usable() { return 0; }\n'
                'is_valid_domain() { return 0; }\n'
                '_cert_matches_domain() { return 0; }\n'
                + find_stub
                + _extract_fn(src, 'pem_cert_count')
                + fn
                + 'select_local_certificate </dev/null\n'
                + 'printf "CERT=%s\\nKEY=%s\\n" "$CERT_FILE" "$KEY_FILE"\n'
            )
            r_m = _run_bash_file(script_multi, cwd=root)
            self.assertEqual(r_m.returncode, 0, r_m.stdout + r_m.stderr)
            self.assertIn('app.example.com.key', r_m.stdout, f'未优先匹配同域名前缀私钥: {r_m.stdout}')

            # 1b) 同域名前缀私钥不安全（如 0666 全局可写）时，不得先喂给 _cert_key_usable，须回退匹配目录内其余安全私钥
            script_unsafe_pri = (
                'set -euo pipefail\n'
                'GREEN="" YELLOW="" PLAIN=""\n'
                'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'SERVER_NAME="app.example.com"\n'
                '_cert_key_usable() { if [[ "$2" == *"app.example.com.key" ]]; then echo "UNSAFE_KEY_PROBED" >&2; exit 97; fi; return 0; }\n'
                'is_valid_domain() { return 0; }\n'
                '_cert_matches_domain() { return 0; }\n'
                'stat() { case "$*" in *"app.example.com.key"*) printf "%s 666\\n" "${EUID:-$(id -u)}" ;; *) printf "%s 700\\n" "${EUID:-$(id -u)}" ;; esac; }\n'
                + find_stub
                + _extract_fn(src, 'pem_cert_count')
                + fn
                + 'select_local_certificate </dev/null\n'
                + 'printf "FALLBACK_KEY=%s\\n" "$KEY_FILE"\n'
            )
            r_up = _run_bash_file(script_unsafe_pri, cwd=root)
            self.assertEqual(r_up.returncode, 0, r_up.stdout + r_up.stderr)
            self.assertNotIn('UNSAFE_KEY_PROBED', r_up.stderr, '不安全的同名前缀私钥不得被先传给 openssl/_cert_key_usable')
            self.assertIn('FALLBACK_KEY=', r_up.stdout)
            self.assertIn('aaa-other.key', r_up.stdout)

            # 2) 属主不符或存在 022 组/他人可写位（分别仅目录、仅私钥触发）必须被跳过拒绝
            perm_cases = (
                ('wrong_owner_dir', 'case "$*" in *fullchain.cer*|*.key*) printf "%s 600\\n" "${EUID:-$(id -u)}" ;; *) printf "65534 700\\n" ;; esac'),
                ('world_writable_dir', 'case "$*" in *fullchain.cer*|*.key*) printf "%s 600\\n" "${EUID:-$(id -u)}" ;; *) printf "%s 777\\n" "${EUID:-$(id -u)}" ;; esac'),
                ('group_writable_dir', 'case "$*" in *fullchain.cer*|*.key*) printf "%s 600\\n" "${EUID:-$(id -u)}" ;; *) printf "%s 775\\n" "${EUID:-$(id -u)}" ;; esac'),
                ('world_writable_key', 'case "$*" in *.key*) printf "%s 666\\n" "${EUID:-$(id -u)}" ;; *) printf "%s 700\\n" "${EUID:-$(id -u)}" ;; esac'),
            )
            for mode_label, stat_body in perm_cases:
                with self.subTest(perm_case=mode_label):
                    script_bad = (
                        'set -euo pipefail\n'
                        'GREEN="" YELLOW="" PLAIN=""\n'
                        'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                        'SERVER_NAME="app.example.com"\n'
                        '_cert_key_usable() { return 0; }\n'
                        'is_valid_domain() { return 0; }\n'
                        '_cert_matches_domain() { return 0; }\n'
                        f'stat() {{ {stat_body}; }}\n'
                        + find_stub
                        + _extract_fn(src, 'pem_cert_count')
                        + fn
                        + 'if select_local_certificate </dev/null; then echo "UNEXPECTED_ACCEPT"; exit 11; fi\n'
                        + 'echo "REJECTED_UNSAFE_CERT"\n'
                    )
                    r_b = _run_bash_file(script_bad, cwd=root)
                    self.assertEqual(r_b.returncode, 0, r_b.stdout + r_b.stderr)
                    self.assertIn('REJECTED_UNSAFE_CERT', r_b.stdout)

            # 3) POSIX 下验证路径含 `|` 的目录不发生截断错配
            if os.name != 'nt':
                shutil.rmtree(dom_dir)
                pipe_dir = acme / 'a|b.example.com_ecc'
                pipe_dir.mkdir(mode=0o700)
                (pipe_dir / 'fullchain.cer').write_text(
                    '-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n'
                    '-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n',
                    encoding='utf-8',
                    newline='\n',
                )
                (pipe_dir / 'a|b.example.com.key').write_text('PIPE-KEY\n', encoding='utf-8', newline='\n')
                (pipe_dir / 'fullchain.cer').chmod(0o600)
                (pipe_dir / 'a|b.example.com.key').chmod(0o600)
                r_p = _run_bash_file(script_multi, cwd=root)
                self.assertEqual(r_p.returncode, 0, r_p.stdout + r_p.stderr)
                self.assertIn('a|b.example.com_ecc/fullchain.cer', r_p.stdout)
                self.assertIn('a|b.example.com_ecc/a|b.example.com.key', r_p.stdout)

    # ------------------------------------------------------------------ #68-8
    @unittest.skipUnless(BASH_BIN, '需要 bash 解释器')
    def test_68_8_scrub_caddy_validate_first_and_acme_backup_0600_and_symlinks(self):
        """#68-8：scrub_caddy_identity 先校验后原子替换且拒符号链接；hy2_acme_disable_auto_upgrade 备份 0600 且拒链接；hy2_acme_install_verified 检 -L。"""
        src = self._read_repo('install.sh')
        fn_scrub = _extract_fn(src, 'scrub_caddy_identity')
        fn_decoy = _extract_fn(src, 'caddy_decoy_directives')
        fn_dis = _extract_fn(src, 'hy2_acme_disable_auto_upgrade')
        fn_inst = _extract_fn(src, 'hy2_acme_install_verified')

        self.assertNotIn('cat "$tmp" >"$cf"', fn_scrub)
        self.assertIn('caddy validate --config "$cand"', fn_scrub)
        self.assertIn('mv -f -- "$cand" "$cf"', fn_scrub)
        self.assertNotIn('cp -a "$conf" "${conf}.hy2-bak"', fn_dis)
        self.assertIn('(umask 077 && cat -- "$conf" > "${conf}.hy2-bak" && chmod 600 -- "${conf}.hy2-bak")', fn_dis)
        self.assertIn('[[ -L "$home" || -L "$acct" ]]', fn_inst)

        with tempfile.TemporaryDirectory(prefix='hy2-b68-s8-') as td:
            root = Path(td)
            # 1) scrub_caddy_identity：caddy validate 失败时生产 Caddyfile 内容与 inode 零变动，且无临时文件残留
            caddy_dir = root / 'caddy'
            caddy_dir.mkdir()
            cf = caddy_dir / 'Caddyfile'
            orig_cf = 'demo.example.com {\n\trespond "hy2 cert holder" 200\n}\n'
            cf.write_text(orig_cf, encoding='utf-8', newline='\n')
            orig_ino = cf.stat().st_ino
            fn_scrub_reloc = fn_scrub.replace('/etc/caddy/Caddyfile', _to_posix_path(cf))

            script_fail = (
                'set -euo pipefail\n'
                'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'log_warn() { printf "WARN:%s\\n" "$*"; }\n'
                'log_info() { printf "INFO:%s\\n" "$*"; }\n'
                'caddy() { return 1; }\n'
                'systemctl() { return 0; }\n'
                + fn_decoy + fn_scrub_reloc
                + 'if scrub_caddy_identity; then exit 11; fi\n'
                + 'echo VALIDATE_FAILED_SAFELY\n'
            )
            r_f = _run_bash_file(script_fail, cwd=root)
            self.assertEqual(r_f.returncode, 0, r_f.stdout + r_f.stderr)
            self.assertIn('VALIDATE_FAILED_SAFELY', r_f.stdout)
            self.assertEqual(cf.read_text(encoding='utf-8'), orig_cf, '校验失败时生产 Caddyfile 不得被修改')
            self.assertEqual(cf.stat().st_ino, orig_ino, '校验失败时生产 Caddyfile inode 不得变动')
            self.assertEqual([p.name for p in caddy_dir.iterdir() if '.scrub-tmp.' in p.name], [])

            # 2) hy2_acme_disable_auto_upgrade：0644 明文 DNS 凭据文件备份也必须严格为 0600，且拒绝 .hy2-bak 符号链接
            acme_dir = root / 'acme_acct'
            acme_dir.mkdir()
            conf = acme_dir / 'account.conf'
            conf.write_text("SAVED_CF_Token='FAKE-CF-TOKEN-TEST-ONLY'\nAUTO_UPGRADE='1'\n", encoding='utf-8', newline='\n')
            if os.name != 'nt':
                conf.chmod(0o644)
            script_dis = (
                'set -euo pipefail\n'
                + fn_dis
                + f'hy2_acme_disable_auto_upgrade "{_to_posix_path(conf)}"\n'
            )
            r_d = _run_bash_file(script_dis, cwd=root)
            self.assertEqual(r_d.returncode, 0, r_d.stdout + r_d.stderr)
            self.assertIn("AUTO_UPGRADE='0'", conf.read_text(encoding='utf-8'))
            bak_file = acme_dir / 'account.conf.hy2-bak'
            self.assertTrue(bak_file.is_file())
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(bak_file.stat().st_mode), 0o600, '明文 DNS 凭据备份文件不得保留 0644 权限！')

                # .hy2-bak 为符号链接时必须拒绝且不触碰哨兵文件
                sentinel = root / 'sentinel.txt'
                sentinel.write_text('UNTOUCHED-SENTINEL\n', encoding='utf-8', newline='\n')
                bak_file.unlink()
                os.symlink(sentinel, bak_file)
                r_link = _run_bash_file(
                    'set -euo pipefail\n' + fn_dis
                    + f'if hy2_acme_disable_auto_upgrade "{_to_posix_path(acme_dir)}/account.conf"; then exit 11; fi\n'
                    + 'echo BAK_LINK_REJECTED\n',
                    cwd=root,
                )
                self.assertEqual(r_link.returncode, 0, r_link.stdout + r_link.stderr)
                self.assertIn('BAK_LINK_REJECTED', r_link.stdout)
                self.assertEqual(sentinel.read_text(encoding='utf-8'), 'UNTOUCHED-SENTINEL\n')

                # 3) hy2_acme_install_verified 拒绝悬空符号链接 $acct 与符号链接 $home
                h_dangling = root / 'acme_home_dangling'
                h_dangling.mkdir()
                os.symlink(root / 'nonexistent_target', h_dangling / 'acme.sh')
                r_v = _run_bash_file(
                    'set -euo pipefail\n'
                    'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                    'hy2_acme_pin_commit() { echo "UNEXPECTED_NET" >&2; exit 99; }\n'
                    + fn_inst
                    + f'if hy2_acme_install_verified "{_to_posix_path(h_dangling)}"; then exit 11; fi\n'
                    + 'echo DANGLING_ACCT_REJECTED\n',
                    cwd=root,
                )
                self.assertEqual(r_v.returncode, 0, r_v.stdout + r_v.stderr)
                self.assertIn('DANGLING_ACCT_REJECTED', r_v.stdout)
                self.assertIn('不允许为符号链接', r_v.stderr)
                self.assertNotIn('UNEXPECTED_NET', r_v.stderr)

    # ------------------------------------------------------------------ #68-9
    @unittest.skipUnless(BASH_BIN, '需要 bash 解释器')
    def test_68_9_setup_portal_refresh_symlinks_and_suspended_restart_guards(self):
        """#68-9：setup_portal 前置检 5 路径防 adopt 跌入 prepare；refresh_portal 补检 3 文件；setup_systemd/warp_migrate 停用不重启核心。"""
        src = self._read_repo('install.sh')
        fn_sp = _extract_fn(src, 'setup_portal')
        fn_rp = _extract_fn(src, 'refresh_portal')
        fn_sd = _extract_fn(src, 'setup_systemd')
        fn_wm = _extract_fn(src, 'warp_migrate_legacy_outbound')

        # 确认 setup_portal 在调用 portal.py 之前即检查全部 5 个关键路径符号链接
        self.assertLess(
            fn_sp.index('for _pf in "$HY2_DIR/portal.py" "$HY2_DIR/portal.json" "$HY2_DIR/portal-access.json"'),
            fn_sp.index('portal.py" adopt'),
            'setup_portal 必须在调用 portal.py 之前检查 5 个关键路径非符号链接',
        )
        self.assertIn('if [[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]; then', src)

        with tempfile.TemporaryDirectory(prefix='hy2-b68-s9-') as td:
            root = Path(td)
            hy2 = root / 'hy2'
            hy2.mkdir()
            (hy2 / 'portal.py').write_text('# portal\n', encoding='utf-8')
            (hy2 / 'config.yaml').write_text('listen: :443\n', encoding='utf-8')
            (hy2 / 'client_meta.json').write_text('{}\n', encoding='utf-8')

            if os.name != 'nt':
                # 1) setup_portal: PRESERVE_PORTAL=1 且 portal.json 为符号链接 -> 直接返回非零，绝不调用 prepare
                real_pj = root / 'real_portal.json'
                real_pj.write_text('{"users":{"alice":{}}}\n', encoding='utf-8')
                os.symlink(real_pj, hy2 / 'portal.json')
                script_sp = (
                    'set -euo pipefail\n'
                    f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                    f'HY2_META_FILE="{_to_posix_path(hy2)}/client_meta.json"\n'
                    f'HY2_CONFIG="{_to_posix_path(hy2)}/config.yaml"\n'
                    'PRESERVE_PORTAL=1; PORTAL_BUNDLE_PLACED=1; PORTAL_LOCAL_PORT=18080; NODE_API_KEY=k\n'
                    'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                    'portal_write_meter_config() { echo "UNEXPECTED_METER" >&2; exit 98; }\n'
                    'python3() { echo "UNEXPECTED_PYTHON:$*" >&2; exit 99; }\n'
                    + fn_sp
                    + 'if setup_portal; then exit 11; fi\n'
                    + 'echo SETUP_PORTAL_SYMLINK_BLOCKED\n'
                )
                r_sp = _run_bash_file(script_sp, cwd=root)
                self.assertEqual(r_sp.returncode, 0, r_sp.stdout + r_sp.stderr)
                self.assertIn('SETUP_PORTAL_SYMLINK_BLOCKED', r_sp.stdout)
                self.assertNotIn('UNEXPECTED_PYTHON', r_sp.stderr)
                self.assertNotIn('UNEXPECTED_METER', r_sp.stderr)

                # 2) refresh_portal: portal-access.json / client_meta.json / config.yaml 为符号链接均被前置拒绝
                (hy2 / 'portal.json').unlink()
                (hy2 / 'portal.json').write_text('{}\n', encoding='utf-8')
                target = root / 'victim.json'
                target.write_text('{}\n', encoding='utf-8')
                for bad_name in ('portal-access.json', 'client_meta.json', 'config.yaml'):
                    with self.subTest(refresh_link=bad_name):
                        p_bad = hy2 / bad_name
                        if p_bad.exists() or p_bad.is_symlink():
                            p_bad.unlink()
                        os.symlink(target, p_bad)
                        script_rp = (
                            'set -euo pipefail\n'
                            f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                            f'HY2_META_FILE="{_to_posix_path(hy2)}/client_meta.json"\n'
                            f'HY2_CONFIG="{_to_posix_path(hy2)}/config.yaml"\n'
                            'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                            'portal_ensure_py() { echo "UNEXPECTED_ENSURE" >&2; exit 99; }\n'
                            + fn_rp
                            + 'if refresh_portal; then exit 11; fi\n'
                            + 'echo REFRESH_LINK_BLOCKED\n'
                        )
                        r_rp = _run_bash_file(script_rp, cwd=root)
                        self.assertEqual(r_rp.returncode, 0, r_rp.stdout + r_rp.stderr)
                        self.assertIn('REFRESH_LINK_BLOCKED', r_rp.stdout)
                        self.assertNotIn('UNEXPECTED_ENSURE', r_rp.stderr)
                        p_bad.unlink()
                        p_bad.write_text('{}\n', encoding='utf-8')

            # 3) setup_systemd 在 traffic_suspended 返回 0 时完成写盘与 daemon-reload，绝不重启 hysteria-server
            sysctl_dir = root / 'sysctl.d'
            sysd_dir = root / 'systemd'
            dropin_dir = sysd_dir / 'hysteria-server.service.d'
            sysctl_dir.mkdir()
            sysd_dir.mkdir()
            calls_log = root / 'sd_calls.log'
            fn_sd_reloc = fn_sd.replace('/etc/sysctl.d/99-hysteria2.conf', f'{_to_posix_path(sysctl_dir)}/99-hysteria2.conf')
            script_sd = (
                'set -euo pipefail\n'
                f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                f'HY2_BIN="{_to_posix_path(root)}/hysteria"\n'
                f'HY2_CONFIG="{_to_posix_path(hy2)}/config.yaml"\n'
                f'HY2_SERVICE="{_to_posix_path(sysd_dir)}/hysteria-server.service"\n'
                f'HY2_LOG_DROPIN="{_to_posix_path(dropin_dir)}/10-log-level.conf"\n'
                'HY2_LOG_LEVEL=info; HY2_LOG_LEVEL_EXPLICIT=""\n'
                'log_step() { :; }; log_info() { :; }; log_warn() { printf "WARN:%s\\n" "$*"; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'sysctl() { return 0; }\n'
                'traffic_suspended() { return 0; }\n'
                f'systemctl() {{ echo "SYSTEMCTL:$*" >> "{_to_posix_path(calls_log)}"; return 0; }}\n'
                + fn_sd_reloc
                + 'setup_systemd\n'
            )
            r_sd = _run_bash_file(script_sd, cwd=root)
            self.assertEqual(r_sd.returncode, 0, r_sd.stdout + r_sd.stderr)
            self.assertTrue((sysd_dir / 'hysteria-server.service').is_file())
            sd_calls = calls_log.read_text(encoding='utf-8')
            self.assertIn('SYSTEMCTL:daemon-reload', sd_calls)
            self.assertNotIn('restart hysteria-server', sd_calls, '停用态下 setup_systemd 绝不得重启 hysteria-server！')

            # 4) warp_migrate_legacy_outbound 在 traffic_suspended 返回 0 时写盘但绝不重启 hysteria-server
            wcfg = root / 'warp_cfg.yaml'
            wcfg.write_text('outbounds:\n  - name: warp\n    socks5:\n      addr: 127.0.0.1:40000\n', encoding='utf-8', newline='\n')
            wm_calls = root / 'wm_calls.log'
            script_wm = (
                'set -euo pipefail\n'
                f'HY2_CONFIG="{_to_posix_path(wcfg)}"\n'
                'log_warn() { printf "WARN:%s\\n" "$*"; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'traffic_suspended() { return 0; }\n'
                f'systemctl() {{ echo "SYSTEMCTL:$*" >> "{_to_posix_path(wm_calls)}"; return 0; }}\n'
                + fn_wm
                + 'warp_migrate_legacy_outbound "127.0.0.1:19898"\n'
            )
            r_wm = _run_bash_file(script_wm, cwd=root)
            self.assertEqual(r_wm.returncode, 0, r_wm.stdout + r_wm.stderr)
            self.assertIn('addr: 127.0.0.1:19898', wcfg.read_text(encoding='utf-8'))
            self.assertFalse(wm_calls.exists(), '停用态下 warp_migrate_legacy_outbound 绝不得重启 hysteria-server！')

    # ------------------------------------------------------------------ #68-10
    @unittest.skipUnless(BASH_BIN, '需要 bash 解释器')
    def test_68_10_warp_wgcf_owner_active_check_and_uninstall_selfheal_awg_guards(self):
        """#68-10：WARP 检 wgcf 归属、wgcf-profile 软链、RETURN 陷阱与 wireproxy 真实运行校验；卸载独立清自愈、检 acme 软链及 AWG 兜底保资产。"""
        src = self._read_repo('install.sh')
        fn_warp = _extract_fn(src, 'install_warp_local_proxy')
        fn_uninst = _extract_fn(src, 'uninstall_all')

        self.assertIn('/root/wgcf-profile.conf "${WGCF_DIR}/wgcf-profile.conf"', fn_warp)
        self.assertIn('systemctl enable wireproxy', fn_warp)
        self.assertIn('systemctl restart wireproxy', fn_warp)
        self.assertIn('systemctl is-active --quiet wireproxy', fn_warp)
        self.assertNotIn('systemctl enable --now wireproxy', fn_warp)
        self.assertIn('trap ', fn_warp)
        self.assertIn('! -L "$acme_home" && -d "$acme_home" && ! -L "$acme_bin" && -f "$acme_bin" && -x "$acme_bin"', fn_uninst)
        self.assertIn('rm -rf -- "$AWG_DIR"', fn_uninst)

        with tempfile.TemporaryDirectory(prefix='hy2-b68-s10-') as td:
            root = Path(td)
            hy2 = root / 'hy2'
            ub = root / 'usr_local_bin'
            wg = root / 'wireguard'
            sysd = root / 'systemd'
            rhome = root / 'roothome'
            for d in (hy2, ub, wg, sysd, rhome):
                d.mkdir()

            fn_warp_reloc = (
                fn_warp
                .replace('/usr/local/bin/', f'{_to_posix_path(ub)}/')
                .replace('/etc/wireguard', _to_posix_path(wg))
                .replace('/etc/systemd/system/', f'{_to_posix_path(sysd)}/')
                .replace('/root/wgcf-profile.conf', f'{_to_posix_path(rhome)}/wgcf-profile.conf')
            )

            # 1) 预置无归属标记的 wgcf，install_warp_local_proxy 必须直接拒绝且不覆写
            host_wgcf = ub / 'wgcf'
            host_wgcf.write_text('#!/bin/sh\n# HOST-OWNED-WGCF\n', encoding='utf-8', newline='\n')
            script_owner = (
                'set -euo pipefail\n'
                f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                'HY2_ARCH=amd64\n'
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'install_dependencies() { :; }\n'
                'curl() { echo "UNEXPECTED_CURL" >&2; exit 99; }\n'
                'jq() { return 0; }\n'
                + fn_warp_reloc
                + 'if install_warp_local_proxy; then exit 11; fi\n'
                + 'echo UNOWNED_WGCF_REJECTED\n'
            )
            r_own = _run_bash_file(script_owner, cwd=root)
            self.assertEqual(r_own.returncode, 0, r_own.stdout + r_own.stderr)
            self.assertIn('UNOWNED_WGCF_REJECTED', r_own.stdout)
            self.assertIn('归属无法确认', r_own.stderr)
            self.assertEqual(host_wgcf.read_text(encoding='utf-8'), '#!/bin/sh\n# HOST-OWNED-WGCF\n')

            # 1b) 仅带 .hy2-wgcf-owned（上次装好 wgcf 后在 wireproxy 阶段超时未写 .hy2-warp-owned）时，重试必须放行进入 wireproxy 阶段
            host_wgcf.chmod(0o755)
            (hy2 / '.hy2-wgcf-owned').write_text('', encoding='utf-8')
            script_retry = (
                'set -euo pipefail\n'
                f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                'HY2_ARCH=amd64\n'
                'log_step() { printf "STEP:%s\\n" "$*"; }; log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'install_dependencies() { :; }\n'
                'curl() { return 1; }\n'
                'hy2_expected_sha256() { echo "REACHED_WIREPROXY_RETRY"; return 1; }\n'
                'jq() { return 0; }\n'
                + fn_warp_reloc
                + 'if install_warp_local_proxy; then exit 11; fi\n'
            )
            r_retry = _run_bash_file(script_retry, cwd=root)
            self.assertEqual(r_retry.returncode, 0, r_retry.stdout + r_retry.stderr)
            self.assertIn('STEP:下载 wireproxy 二进制...', r_retry.stdout, f'持 .hy2-wgcf-owned 重试被错误卡死: {r_retry.stdout}{r_retry.stderr}')
            self.assertNotIn('归属无法确认', r_retry.stderr)
            (hy2 / '.hy2-wgcf-owned').unlink()

            # 2) wgcf-profile.conf 为指向 0644 哨兵文件的符号链接时必须中止且不改哨兵权限
            host_wgcf.unlink()
            if os.name != 'nt':
                sentinel = root / 'profile_sentinel'
                sentinel.write_text('SENTINEL\n', encoding='utf-8', newline='\n')
                sentinel.chmod(0o644)
                os.symlink(sentinel, wg / 'wgcf-profile.conf')
                r_prof = _run_bash_file(script_owner.replace('UNOWNED_WGCF_REJECTED', 'PROFILE_LINK_REJECTED'), cwd=root)
                self.assertEqual(r_prof.returncode, 0, r_prof.stdout + r_prof.stderr)
                self.assertIn('PROFILE_LINK_REJECTED', r_prof.stdout)
                self.assertEqual(stat.S_IMODE(sentinel.stat().st_mode), 0o644)
                (wg / 'wgcf-profile.conf').unlink()

            # 3) wireproxy 启动后 is-active 返回非零时必须返回非零，绝不谎报安装完成
            (hy2 / '.hy2-warp-owned').write_text('', encoding='utf-8')
            (hy2 / '.hy2-wgcf-owned').write_text('', encoding='utf-8')
            fake_wgcf = ub / 'wgcf'
            fake_wgcf.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8', newline='\n')
            fake_wgcf.chmod(0o755)
            fake_wp = ub / 'wireproxy'
            fake_wp.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8', newline='\n')
            fake_wp.chmod(0o755)
            (wg / 'wgcf-account.toml').write_text('acc=1\n', encoding='utf-8', newline='\n')
            (wg / 'wgcf.conf').write_text(
                '[Interface]\nPrivateKey = FAKE-PRIV-TEST-ONLY\nAddress = 172.16.0.2/32\n'
                '[Peer]\nPublicKey = FAKE-PUB-TEST-ONLY\nEndpoint = 162.159.192.1:2408\n',
                encoding='utf-8',
                newline='\n',
            )
            wp_sc_log = root / 'wp_sc.log'
            script_inactive = (
                'set -euo pipefail\n'
                f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                'HY2_ARCH=amd64\n'
                'log_step() { :; }; log_info() { printf "INFO:%s\\n" "$*"; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'install_dependencies() { :; }; sleep() { :; }; journalctl() { echo "WP_FAIL_LOG"; }\n'
                'curl() { return 0; }; jq() { return 0; }; warp_migrate_legacy_outbound() { return 0; }\n'
                f'systemctl() {{ echo "SC:$*" >> "{_to_posix_path(wp_sc_log)}"; if [[ "$1" == "is-active" ]]; then return 3; fi; return 0; }}\n'
                + fn_warp_reloc
                + 'if install_warp_local_proxy; then exit 11; fi\n'
                + 'echo WIREPROXY_INACTIVE_DETECTED\n'
            )
            r_inact = _run_bash_file(script_inactive, cwd=root)
            self.assertEqual(r_inact.returncode, 0, r_inact.stdout + r_inact.stderr)
            self.assertIn('WIREPROXY_INACTIVE_DETECTED', r_inact.stdout)
            self.assertIn('非 active', r_inact.stderr)
            self.assertNotIn('安装完成', r_inact.stdout)
            sc_text = wp_sc_log.read_text(encoding='utf-8')
            self.assertIn('SC:enable wireproxy', sc_text)
            self.assertIn('SC:restart wireproxy', sc_text)
            self.assertIn('SC:is-active --quiet wireproxy', sc_text)

            # 4) uninstall_all 证书自愈段：刻意缺少 .path 文件时仍彻底清掉 .timer/.service/.sh
            sh_start = fn_uninst.index('# 证书自愈单元必须匹配本安装器模板')
            sh_end = fn_uninst.index('rm -f /etc/systemd/system/hysteria-portal.service', sh_start)
            sh_seg = (
                fn_uninst[sh_start:sh_end]
                .replace('/etc/systemd/system/', f'{_to_posix_path(sysd)}/')
                .replace('/usr/local/bin/', f'{_to_posix_path(ub)}/')
            )
            (sysd / 'hy2-cert-selfheal.service').write_text(
                f'[Service]\nExecStart={_to_posix_path(ub)}/hy2-cert-selfheal.sh\n', encoding='utf-8', newline='\n'
            )
            (sysd / 'hy2-cert-selfheal.timer').write_text(
                '[Timer]\nOnUnitActiveSec=30min\nUnit=hy2-cert-selfheal.service\n', encoding='utf-8', newline='\n'
            )
            (ub / 'hy2-cert-selfheal.sh').write_text(
                '#!/usr/bin/env bash\npython3 -E -s "$HY2_DIR/portal.py" selfheal "$HY2_DIR/client_meta.json"\n',
                encoding='utf-8',
                newline='\n',
            )
            r_sh = _run_bash_file(
                'set -euo pipefail\n'
                'systemctl() { return 0; }\n'
                '_run_seg() {\n' + sh_seg + '\n}\n_run_seg\n',
                cwd=root,
            )
            self.assertEqual(r_sh.returncode, 0, r_sh.stdout + r_sh.stderr)
            self.assertFalse((sysd / 'hy2-cert-selfheal.timer').exists(), '缺 .path 时 .timer 不得残留')
            self.assertFalse((sysd / 'hy2-cert-selfheal.service').exists(), '缺 .path 时 .service 不得残留')
            self.assertFalse((ub / 'hy2-cert-selfheal.sh').exists(), '缺 .path 时自愈脚本不得残留')

            # 5) uninstall_all AWG 兜底清理：停服失败时保留单元与配置目录，反斜杠 .. 路径被拒绝
            awg_fb_start = fn_uninst.index('# 控制工具不可用时的兜底清理')
            awg_fb_end = fn_uninst.index('if [[ "$awg_uninstall_failed" == 1 ]]; then', awg_fb_start)
            awg_fb_seg = fn_uninst[awg_fb_start:awg_fb_end]
            # 去掉末尾多余的 fi（它属于外层 if [[ -x "$AWG_CTL_BIN" ]] ... else ... fi）
            awg_fb_seg = re.sub(r'\n\s*fi\s*$', '\n', awg_fb_seg)

            awg_unit = sysd / 'amneziawg-server.service'
            awg_dir = root / 'awg_keep'
            awg_dir.mkdir()
            awg_unit.write_text('[Unit]\n', encoding='utf-8')
            (awg_dir / 'awg0.conf').write_text('KEEP\n', encoding='utf-8')
            r_awg_fail = _run_bash_file(
                'set -euo pipefail\n'
                'awg_uninstall_failed=0; awg_uninstall_log=""\n'
                f'AWG_SERVICE="{_to_posix_path(awg_unit)}"\n'
                f'AWG_DIR="{_to_posix_path(awg_dir)}"\n'
                'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'systemctl() { if [[ "$1" == "disable" ]]; then echo "STOP_FAIL"; return 1; fi; return 0; }\n'
                '_run_fb() {\n' + awg_fb_seg + '\n}\n_run_fb\n'
                'printf "FAILED=%s\\n" "$awg_uninstall_failed"\n',
                cwd=root,
            )
            self.assertEqual(r_awg_fail.returncode, 0, r_awg_fail.stdout + r_awg_fail.stderr)
            self.assertIn('FAILED=1', r_awg_fail.stdout)
            self.assertTrue(awg_unit.exists(), 'AWG 停服失败时必须保留服务单元')
            self.assertTrue((awg_dir / 'awg0.conf').exists(), 'AWG 停服失败时必须保留配置目录')

            # 正反斜杠及混合斜杠 .. 目录穿越必须全部被拒绝清理
            for bad_awg_dir in (r'/tmp/a\..\b', r'/tmp/a\../b', r'/tmp/a/..\b'):
                with self.subTest(bad_awg_dir=bad_awg_dir):
                    r_awg_bs = _run_bash_file(
                        'set -euo pipefail\n'
                        'awg_uninstall_failed=0; awg_uninstall_log=""\n'
                        f'AWG_SERVICE="{_to_posix_path(root)}/absent.service"\n'
                        f"AWG_DIR='{bad_awg_dir}'\n"
                        'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                        'systemctl() { return 1; }\n'
                        '_run_fb() {\n' + awg_fb_seg + '\n}\n_run_fb\n',
                        cwd=root,
                    )
                    self.assertEqual(r_awg_bs.returncode, 0, r_awg_bs.stdout + r_awg_bs.stderr)
                    self.assertIn('拒绝清理非法目录', r_awg_bs.stderr, f'{bad_awg_dir} 未被拒绝清理！')

    # ------------------------------------------------------------------ 版本与日志
    def test_68_11_portal_version_2_81_and_changelog_entry(self):
        """版本与日志核验：PORTAL_VERSION 不低于 2.81 且 CHANGELOG.md 已记录第六十八批十项修复。"""
        self.assertGreaterEqual(tuple(int(x) for x in portal.PORTAL_VERSION.split('.')), (2, 81))
        changelog = self._read_repo('CHANGELOG.md')
        m = re.search(r'(?m)^## [^\n]*第六十八批十项安全与缺陷修复，门户 2\.81\b.*?(?=\n## |\Z)', changelog, re.S)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第六十八批（门户 2.81）章节')
        bullets = [line for line in m.group(0).splitlines() if line.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第六十八批变更日志应精确记录 10 条，实际 {len(bullets)} 条')


if __name__ == '__main__':
    unittest.main()
