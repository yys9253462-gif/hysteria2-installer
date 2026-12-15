"""第七十五批十项全栈高危与重磅中危修复回归测试（门户 2.88）。"""

import ast
import base64
import contextlib
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlencode

from installer_script_fixture import generated_tool

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

from portal_handler_fixture import bind_account_views, with_routes  # noqa: E402
import portal  # noqa: E402
import portal_assets  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
INSTALL_SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8').replace('\r\n', '\n')
NODE = shutil.which('node')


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
    for c in cands:
        if not c or not Path(c).is_file():
            continue
        if os.name == 'nt' and 'system32' in c.lower():
            continue
        return c
    return None


BASH_BIN = _find_posix_bash()


def _to_posix(path: Path) -> str:
    """将路径转为可移植正斜杠形式。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_bash(script: str, cwd=None, timeout=30):
    """通过纯 LF 二进制临时脚本执行 Bash 用例，防止 Windows 回车符污染。"""
    assert BASH_BIN is not None
    with tempfile.TemporaryDirectory(prefix='hy2-b75-sh-') as td:
        p = Path(td) / 'case.sh'
        p.write_bytes(script.replace('\r\n', '\n').encode('utf-8'))
        return subprocess.run(
            [BASH_BIN, _to_posix(p)],
            cwd=str(cwd) if cwd else td,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _extract_portal_func(name: str, extra_ns=None, base_ns=None):
    """从 portal.py 语法树抽取指定函数并在指定命名空间编译。"""
    node = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    ns = dict(portal.__dict__) if base_ns is None else dict(base_ns)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=[copy.deepcopy(node)], type_ignores=[])
    bind_account_views(ns)
    exec(compile(ast.fix_missing_locations(mod), f'<b75-{name}>', 'exec'), ns)
    if name in ('do_GET', 'do_POST'):
        return with_routes(ns[name], ns)
    return ns[name]


def _slice_script(start_marker: str, end_marker: str) -> str:
    """从门户前端脚本常量截取片段。"""
    s = portal_assets.SCRIPT
    i = s.index(start_marker)
    j = s.index(end_marker, i)
    return s[i:j]


class _TrackingLock:
    """记录嵌套持锁深度并在获取时可选触发回调的可重入锁测试桩。"""

    def __init__(self, on_enter=None):
        self._lock = threading.RLock()
        self.depth = 0
        self._on_enter = on_enter

    def __enter__(self):
        self._lock.acquire()
        self.depth += 1
        if callable(self._on_enter):
            self._on_enter()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.depth -= 1
        self._lock.release()
        return False


class Batch75SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十五批全部十项修复的行为级回归测试与版本卫生断言。"""

    # ------------------------------------------------------------------ #75-1
    def test_75_01_install_and_toggle_warp_acl_sync_all_20_private_reject_rules(self):
        """#75-1：generate_server_config 与 toggle_warp.sh 开/关三处内联 ACL 须全量同步 20 条私网拒访规则且保持顺序兼容。"""
        legacy_10 = [
            '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
            '169.254.0.0/16', '100.64.0.0/10', '0.0.0.0/8',
            '::1/128', 'fc00::/7', 'fe80::/10',
        ]
        added_12 = [
            '198.18.0.0/15', '::/128', '64:ff9b::/96', '64:ff9b:1::/48',
            '::ffff:127.0.0.0/104', '::ffff:10.0.0.0/104', '::ffff:172.16.0.0/108',
            '::ffff:192.168.0.0/112', '::ffff:169.254.0.0/112',
            '::ffff:100.64.0.0/106', '::ffff:0.0.0.0/104', '::ffff:198.18.0.0/111',
        ]
        expected_22 = legacy_10 + added_12
        self.assertEqual(set(expected_22), set(portal.PRIVATE_REJECT_RULES))
        self.assertEqual(len(portal.PRIVATE_REJECT_RULES), 22)

        # 定位 generate_server_config 与 toggle_warp.sh 中的三段内联 ACL
        gen_start = INSTALL_SRC.index('generate_server_config() {')
        gen_block = INSTALL_SRC[gen_start:INSTALL_SRC.index('\n}', gen_start)]
        tw_script = generated_tool(INSTALL_SRC, 'toggle_warp.sh')

        acl_blocks = [
            ('generate_server_config', re.search(r'acl:\n  inline:\n(.*?)\nEOF', gen_block, re.S)),
        ]
        tw_matches = list(re.finditer(r'acl:\n  inline:\n(.*?)\nEOF', tw_script, re.S))
        self.assertEqual(len(tw_matches), 2, 'toggle_warp.sh 必须包含开启与关闭两段内联 ACL')
        acl_blocks.append(('toggle_warp_enable', tw_matches[0]))
        acl_blocks.append(('toggle_warp_disable', tw_matches[1]))

        for label, m in acl_blocks:
            with self.subTest(block=label):
                self.assertIsNotNone(m, f'未找到 {label} 内联 ACL 段')
                body = m.group(1)
                rejects = re.findall(r'^\s*-\s*reject\(([^)]+)\)\s*$', body, re.M)
                self.assertEqual(
                    rejects, expected_22,
                    f'{label} 的内联 reject 规则必须精确包含全部 20 条且前 10 后 10 顺序不变',
                )
                self.assertIn('- direct_ipv4(all)', body)
                catch_pos = body.index('- direct_ipv4(all)')
                for cidr in expected_22:
                    self.assertLess(body.index(f'reject({cidr})'), catch_pos, f'{label} 中 {cidr} 落在 direct_ipv4(all) 之后')
                if label == 'toggle_warp_enable':
                    first_warp = body.index('warp_socks(')
                    for cidr in expected_22:
                        self.assertLess(body.index(f'reject({cidr})'), first_warp, f'{label} 中 {cidr} 必须排在 warp_socks 规则之前')

        # 真 Bash 运行 toggle_warp.sh 1 与 0，验证旧 10 条配置会被无损升级到完整 20 条且不丢 obfs
        if BASH_BIN:
            raw_tw = generated_tool(INSTALL_SRC, 'toggle_warp.sh')
            for action in ('1', '0'):
                with self.subTest(exec_action=action), tempfile.TemporaryDirectory(prefix='hy2-b75-tw-') as td:
                    t = Path(td)
                    cfg = t / 'config.yaml'
                    cfg.write_text(
                        'listen: :443\nacl:\n  inline:\n    - reject(127.0.0.0/8)\n    - direct_ipv4(all)\nobfs:\n  type: salamander\n',
                        encoding='utf-8',
                    )
                    (t / 'portal.json').write_text('{"traffic_suspend": {"suspended": false}}', encoding='utf-8')
                    script = (
                        'systemctl() { :; }\n'
                        'curl() { return 0; }\n'
                        'jq() { echo false; }\n'
                        + raw_tw.replace('#!/usr/bin/env bash\n', '', 1)
                                .replace('/etc/hysteria/config.yaml', _to_posix(cfg))
                                .replace('/etc/hysteria/portal.json', _to_posix(t / 'portal.json'))
                    )
                    res = _run_bash(f'set -- {action}\n' + script)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    updated = cfg.read_text(encoding='utf-8')
                    for cidr in expected_22:
                        self.assertIn(f'reject({cidr})', updated, f'toggle_warp.sh {action} 漏写规则 {cidr}')
                    self.assertIn('obfs:\n  type: salamander', updated)

    # ------------------------------------------------------------------ #75-2
    def test_75_02_detect_outbound_ip_enforces_https_and_max_filesize_and_handles_rc63(self):
        """#75-2：detect_outbound_ip 必须传空格分隔 --proto =https / --proto-redir =https / --max-filesize 65536，超限码 63 安全返回空串。"""
        cases = [
            ('auto', '', False),
            ('warp', '', False),
            ('socks5', '93.184.216.34:1080', False),
            ('socks5', 'alice:SecretPass@93.184.216.34:1080', True),
            ('http', 'http://bob:Pass123@93.184.216.35:8080', False),
        ]
        for kind, addr, allow_saved_cred in cases:
            with self.subTest(kind=kind, addr=addr):
                seen = {}

                def fake_run(args, **kwargs):
                    seen['args'] = list(args)
                    seen['kwargs'] = dict(kwargs)
                    return SimpleNamespace(returncode=0, stdout='{"ip":"203.0.113.75"}', stderr='')

                with mock.patch.object(portal.subprocess, 'run', side_effect=fake_run):
                    ip = portal.detect_outbound_ip(kind, addr, timeout=5, _allow_loopback_warp=allow_saved_cred)
                self.assertEqual(ip, '203.0.113.75')
                argv = seen['args']
                self.assertIn('--disable', argv)
                self.assertNotIn('--max-filesize=65536', argv, '禁止使用 --max-filesize= 等号写法')
                self.assertTrue(any(argv[i:i + 2] == ['--proto', '=https'] for i in range(len(argv) - 1)), argv)
                self.assertTrue(any(argv[i:i + 2] == ['--proto-redir', '=https'] for i in range(len(argv) - 1)), argv)
                self.assertTrue(any(argv[i:i + 2] == ['--max-filesize', '65536'] for i in range(len(argv) - 1)), argv)
                self.assertIn('--noproxy', argv)
                if '@' in addr:
                    self.assertIn('--config', argv)
                    self.assertNotIn('SecretPass', ' '.join(argv))
                    self.assertNotIn('Pass123', ' '.join(argv))

        # 模拟恶意代理返回超大响应体触发 curl 退出码 63
        with mock.patch.object(
            portal.subprocess,
            'run',
            return_value=SimpleNamespace(returncode=63, stdout='{"ip":"203.0.113.99"}' + 'A' * 1024, stderr='Maximum file size exceeded'),
        ):
            self.assertEqual(portal.detect_outbound_ip('socks5', '93.184.216.34:1080'), '')

    # ------------------------------------------------------------------ #75-3
    def test_75_03_vmess_and_vlessenc_enable_select_port_and_secrets_inside_three_locks(self):
        """#75-3：_apply_vmess_enable 与 _apply_vlessenc_enable 须在三锁内读旧配置/xray.json、选口并生成或复用路径/密钥对。"""
        # 1) 验证三锁实时持锁深度与 data_lock 不包磁盘/子进程，以及并发启用不互相覆写
        for method_name, cfg_key, default_port in (
            ('_apply_vmess_enable', 'vmess_config', 2087),
            ('_apply_vlessenc_enable', 'vlessenc_config', 2088),
        ):
            with self.subTest(method=method_name), tempfile.TemporaryDirectory(prefix='hy2-b75-lock-') as td:
                root = Path(td)
                xray_path = root / 'xray.json'
                xray_bin = root / 'xray'
                xray_bin.write_bytes(b'bin')
                real_path = Path

                def fake_path(p, xp=xray_path, xb=xray_bin):
                    if str(p) == '/etc/hysteria/xray.json':
                        return xp
                    if str(p) == '/usr/local/bin/xray':
                        return xb
                    return real_path(p)

                core_lock = _TrackingLock()
                file_lock = _TrackingLock()
                proto_lock = _TrackingLock()
                d_lock = _TrackingLock()
                data = {'users': {}}
                snapshots = []
                gen_pair_calls = []
                ws_calls = []
                picked_ports = []

                def snap_locks(stage):
                    snapshots.append((stage, core_lock.depth, file_lock.depth, proto_lock.depth, d_lock.depth))

                def fake_reserved(m, d_now, cfg_now, exclude_key=None, keep_disabled=True):
                    snap_locks('reserved')
                    return set()

                def fake_pick(**kw):
                    snap_locks('pick')
                    p = kw.get('preferred') or default_port
                    picked_ports.append((p, kw.get('own_active')))
                    return p, 'ok'

                def fake_gen_pair():
                    snap_locks('gen_pair')
                    idx = len(gen_pair_calls) + 1
                    gen_pair_calls.append(idx)
                    return f'dec-secret-{idx}', f'enc-pub-{idx}'

                def fake_apply(cfg, target, *a):
                    snap_locks('apply')
                    target.write_text(json.dumps(cfg), encoding='utf-8')

                def fake_save():
                    snap_locks('save')

                ns = {
                    'Path': fake_path,
                    'data': data,
                    'data_lock': d_lock,
                    'core_operation_lock': core_lock,
                    'core_operation_file_lock': lambda fl=file_lock: fl,
                    'reality_apply_lock': proto_lock,
                    'portal_path': root / 'portal.json',
                    'meta_path': root / 'client_meta.json',
                    'read_meta_file': lambda _: {'server_name': 'node75.example.com', 'public_ip': '203.0.113.75'},
                    '_is_dns_name': lambda _: True,
                    'managed_reserved_ports': fake_reserved,
                    '_pick_reality_port': fake_pick,
                    'generate_vless_encryption_pair': fake_gen_pair,
                    '_systemd_state': lambda _: 'inactive',
                    '_systemd_service_snapshot': lambda _: {'active': 'inactive', 'enabled': 'disabled'},
                    'apply_xray_config_with_meter': fake_apply,
                    'save_data': fake_save,
                    'regenerate_page': mock.Mock(),
                    'firewall_port': mock.Mock(return_value=True),
                    'close_protocol_port': mock.Mock(return_value=True),
                    'unit_suspended': lambda _: False,
                }
                apply_fn = _extract_portal_func(method_name, ns)
                ws_fn = _extract_portal_func('_vmess_ws_path', ns)

                def tracked_ws_path():
                    snap_locks('ws_path')
                    res = ws_fn(None)
                    ws_calls.append(res)
                    return res

                handler = SimpleNamespace(
                    _vmess_certificate=lambda *a: ('cert.pem', 'key.pem', 'node75.example.com'),
                    _vmess_ws_path=tracked_ws_path,
                )

                # 并发双线程调用：第一个持三锁完成写入，第二个进锁后必须看到新状态并复用同一路径/密钥对与端口
                entered_first = threading.Event()
                allow_finish = threading.Event()
                orig_apply = ns['apply_xray_config_with_meter']

                def gated_apply(cfg, target, *a):
                    if not entered_first.is_set():
                        entered_first.set()
                        allow_finish.wait(timeout=5)
                    return orig_apply(cfg, target, *a)

                # 重编以挂接门控 apply
                ns['apply_xray_config_with_meter'] = gated_apply
                apply_fn = _extract_portal_func(method_name, ns)

                results = []
                errors = []

                def worker():
                    try:
                        results.append(apply_fn(handler))
                    except Exception as exc:
                        errors.append(exc)

                t1 = threading.Thread(target=worker)
                t1.start()
                self.assertTrue(entered_first.wait(timeout=5), '首个线程未进入三锁应用阶段')
                t2 = threading.Thread(target=worker)
                t2.start()
                allow_finish.set()
                t1.join(timeout=10)
                t2.join(timeout=10)
                self.assertEqual(errors, [], f'{method_name} 并发异常: {errors}')
                self.assertEqual(len(results), 2)

                # 全部关键阶段（reserved / pick / ws_path 或 gen_pair / apply / save）必须全部在三锁内且不在 data_lock 内
                for stage, cd, fd, pd, dd in snapshots:
                    self.assertEqual((cd, fd, pd, dd), (1, 1, 1, 0), f'{method_name} 阶段 {stage} 锁状态异常: {(cd, fd, pd, dd)}')

                if method_name == '_apply_vmess_enable':
                    self.assertEqual(results[0]['ws_path'], results[1]['ws_path'], '并发启用 VMess 互相覆写了 ws_path')
                    self.assertEqual(results[0]['port'], results[1]['port'])
                else:
                    self.assertEqual(len(gen_pair_calls), 1, '并发启用 VLESS-Enc 不得重复生成覆盖已下发后量子密钥对')
                    self.assertEqual(results[0]['decryption'], results[1]['decryption'])
                    self.assertEqual(results[0]['encryption'], results[1]['encryption'])
                    self.assertEqual(results[0]['port'], results[1]['port'])

        # 2) 验证 AST 形态兼容 tests/test_protocol_section_reads.py
        fn_node = next(n for n in ast.walk(PORTAL_TREE) if isinstance(n, ast.FunctionDef) and n.name == '_apply_vlessenc_enable')
        assign = next(
            n for n in ast.walk(fn_node)
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'blocked_ports' for t in n.targets)
        )
        env = dict(portal.__dict__, data={'reality_config': 'bad', 'vmess_config': [1]}, m={'listen_port': 443, 'subscription_port': 8443})
        exec(compile(ast.Module(body=[copy.deepcopy(assign)], type_ignores=[]), '<b75-blocked>', 'exec'), env)
        self.assertEqual(env['blocked_ports'], {443, 8443, None})

    # ------------------------------------------------------------------ #75-4
    def test_75_04_singbox_unit_foreign_guard_blocks_install_and_uninstall_with_409(self):
        """#75-4：singbox_unit_foreign 须精准识别第三方与被篡改单元，并令 install-core/uninstall-core 返回 409 且零操作服务或二进制。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b75-sb-') as td:
            root = Path(td)
            anytls_u = root / 'hy2-anytls.service'
            tuic_u = root / 'hy2-tuic.service'
            up_u = root / 'sing-box.service'

            # 全都不存在 -> False（兼容空目录卸载单测）
            self.assertFalse(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))

            # 自有合规单元 -> False
            anytls_u.write_text(portal.ANYTLS_UNIT_CONTENT, encoding='utf-8')
            tuic_u.write_text(portal.TUIC_UNIT_CONTENT, encoding='utf-8')
            self.assertFalse(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))

            # 第三方 sing-box.service 引用不同路径 /usr/bin/sing-box -> False
            up_u.write_text('[Service]\nExecStart=/usr/bin/sing-box run -c /etc/sing-box/config.json\n', encoding='utf-8')
            self.assertFalse(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))

            # 第三方 sing-box.service 引用 /usr/local/bin/sing-box -> True
            up_u.write_text('[Service]\nExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json\n', encoding='utf-8')
            self.assertTrue(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))
            up_u.unlink()

            # hy2-anytls.service 缺少自有 ExecStart -> True
            anytls_u.write_text('[Service]\nExecStart=/usr/local/bin/sing-box run -c /etc/custom/a.json\n', encoding='utf-8')
            self.assertTrue(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))
            anytls_u.write_text(portal.ANYTLS_UNIT_CONTENT, encoding='utf-8')

            # hy2-tuic.service 超 1 MiB -> True
            tuic_u.write_bytes(b'x' * (1024 * 1024 + 10))
            self.assertTrue(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))
            tuic_u.write_text(portal.TUIC_UNIT_CONTENT, encoding='utf-8')

            # 符号链接（以假 Path 桩模拟，兼容 Windows 无软链特权环境）-> True
            class _SymPath:
                def __init__(self, p):
                    self.p = str(p)
                def is_symlink(self):
                    return self.p == str(up_u)
                def lstat(self):
                    raise FileNotFoundError(self.p)

            with mock.patch.object(portal, 'Path', _SymPath):
                self.assertTrue(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))

            # 不可读（PermissionError）-> True
            class _UnreadablePath:
                def __init__(self, p):
                    self.p = str(p)
                def is_symlink(self):
                    return False
                def lstat(self):
                    if self.p == str(anytls_u):
                        return SimpleNamespace(st_size=64, st_mode=0o100644)
                    raise FileNotFoundError(self.p)
                def read_bytes(self):
                    raise PermissionError('denied')

            with mock.patch.object(portal, 'Path', _UnreadablePath):
                self.assertTrue(portal.singbox_unit_foreign(anytls_u, tuic_u, up_u))

            # install-core 与 uninstall-core 在 singbox_unit_foreign() 为 True 时均返回 409 且零操作
            sb_bin = root / 'sing-box'
            sb_bin.write_bytes(b'third-party-sing-box')
            sys_calls = []
            install_mock = mock.Mock(return_value=(True, 'installed'))
            real_path = Path

            def fake_path(val):
                if str(val) == '/usr/local/bin/sing-box':
                    return sb_bin
                if str(val).startswith('/'):
                    return root / str(val).lstrip('/')
                return real_path(val)

            common_ns = {
                'Path': fake_path,
                'core_operation_lock': threading.RLock(),
                'acquire_core_operation_lock': mock.Mock(return_value=77),
                'os': SimpleNamespace(close=mock.Mock()),
                'xray_unit_foreign': mock.Mock(return_value=False),
                'singbox_unit_foreign': mock.Mock(return_value=True),
                'install_singbox': install_mock,
                '_systemd_state': lambda _: 'active',
                'subprocess': SimpleNamespace(run=lambda args, **kw: sys_calls.append(list(args))),
            }

            body = urlencode({'name': 'sing-box'}).encode('utf-8')
            for fn_name in ('_h_post_install_core', '_h_post_uninstall_core'):
                with self.subTest(handler=fn_name):
                    replies = []
                    h = SimpleNamespace(
                        is_authenticated=lambda: True,
                        _extend_deadline=mock.Mock(return_value=True),
                        _core_users=lambda _: [],
                        headers={'Content-Length': str(len(body))},
                        rfile=io.BytesIO(body),
                        reply_json=lambda code, payload: replies.append((code, payload)),
                    )
                    fn = _extract_portal_func(fn_name, common_ns)
                    fn(h, '/tok/')
                    code, payload = replies[-1]
                    self.assertEqual(code, 409, payload)
                    self.assertFalse(payload['ok'])
                    self.assertEqual(payload['error'], portal.SINGBOX_FOREIGN_ERROR)
                    install_mock.assert_not_called()
                    self.assertEqual(sys_calls, [], f'{fn_name} 拒绝第三方 sing-box 时不得调用 systemctl')
                    self.assertEqual(sb_bin.read_bytes(), b'third-party-sing-box', '不得删除或覆写宿主机二进制')

            # 放行与拒绝都必须实际经过归属检测，不能因沙箱缺少依赖绕过检查。
            owned_ns = dict(common_ns, singbox_unit_foreign=mock.Mock(return_value=False))
            replies = []
            handler = SimpleNamespace(
                is_authenticated=lambda: True,
                _extend_deadline=mock.Mock(return_value=True),
                headers={'Content-Length': str(len(body))},
                rfile=io.BytesIO(body),
                reply_json=lambda code, payload: replies.append((code, payload)),
            )
            _extract_portal_func('_h_post_install_core', owned_ns)(handler, '/tok/')
            self.assertEqual(replies[-1][0], 200, replies[-1])
            owned_ns['singbox_unit_foreign'].assert_called_once_with()
            install_mock.assert_called_once()

    # ------------------------------------------------------------------ #75-5
    def test_75_05_awg_name_regex_and_three_entry_guards_reject_dash_and_dots(self):
        """#75-5：VALID_AWG_NAME_RE 须收紧为字母/数字开头，且三处入口即使注入旧正则仍拦截 - 开头与 ./. 返 400 且零调 awg_run。"""
        # 1) 源码正则必须已收紧
        m = re.search(r"VALID_AWG_NAME_RE\s*=\s*re\.compile\(r'([^']+)'\)", PORTAL_SRC)
        self.assertIsNotNone(m, '未找到 VALID_AWG_NAME_RE 定义')
        self.assertEqual(m.group(1), r'^[A-Za-z0-9][A-Za-z0-9_.\-]{0,31}$')
        strict_re = re.compile(m.group(1))
        for bad in ('--endpoint', '-h', '-a', '.', '..', '.dot', '_under', ''):
            self.assertIsNone(strict_re.match(bad), f'严格正则不应放行 {bad!r}')
        for good in ('client1', 'a', 'A_b.c-9', '0phone'):
            self.assertIsNotNone(strict_re.match(good), f'严格正则误拒合法名 {good!r}')

        # 2) 刻意注入旧版宽松正则，验证三处入口显式守卫全部独立生效
        legacy_re = re.compile(r'^[A-Za-z0-9_.\-]{1,32}$')
        awg_run_mock = mock.Mock(return_value=(0, '[Interface]\n', ''))
        post_fn = _extract_portal_func('_h_post_manage_amneziawg', {
            'VALID_AWG_NAME_RE': legacy_re,
            'awg_installed': lambda: True,
            'unit_suspended': lambda _: False,
            'ensure_awgctl': lambda **kw: True,
            'awg_run': awg_run_mock,
            'awg_endpoint_error': lambda _: '',
            'awg_operation_lock': threading.RLock(),
            'AWG_SVC_NAME': 'amneziawg-server',
        })

        for action in ('peer_add', 'peer_del'):
            for bad_name in ('--endpoint', '-h', '.', '..'):
                with self.subTest(entry=action, name=bad_name):
                    form = {'action': action, 'name': bad_name}
                    if action == 'peer_add':
                        form['endpoint'] = 'vpn.example.com:51820'
                    raw = urlencode(form).encode('utf-8')
                    extended = []
                    replies = []
                    h = SimpleNamespace(
                        is_authenticated=lambda: True,
                        _extend_deadline=lambda s, heavy=False: (extended.append((s, heavy)) or True),
                        headers={'Content-Length': str(len(raw))},
                        rfile=io.BytesIO(raw),
                        reply_json=lambda code, payload: replies.append((code, payload)),
                    )
                    post_fn(h, '/tok/')
                    self.assertEqual(replies[-1][0], 400, replies[-1])
                    self.assertEqual(extended, [], f'{action} 非法名称 {bad_name!r} 不应申领重型槽')
                    awg_run_mock.assert_not_called()

        # 3) 携带查询串经过真实 GET 分发，下载和二维码入口都必须独立拒绝非法名称。
        get_fn = _extract_portal_func('do_GET', dict(
            data={'token': 'tok'},
            data_lock=threading.RLock(),
            parse_qs=parse_qs,
            VALID_AWG_NAME_RE=legacy_re,
            awg_installed=lambda: True,
            ensure_awgctl=lambda: True,
            awg_peers=lambda: [{'name': '--endpoint', 'endpoint': 'vpn.example.com'}],
            awg_state=lambda: {'endpoint': 'vpn.example.com'},
            awg_endpoint_error=lambda _: '',
            awg_err_tail=lambda *a: 'err',
            awg_run=awg_run_mock,
        ))
        for route in ('awg-conf', 'awg-qr.svg'):
            for bad_name in ('--endpoint', '-h', '.', '..'):
                with self.subTest(entry=route, name=bad_name):
                    sent = {}
                    h = SimpleNamespace(
                        path=f'/tok/{route}?' + urlencode({'name': bad_name}),
                        headers={},
                        check_rate_limit=lambda bucket: True,
                        _has_valid_web_credential=lambda *a, **kw: True,
                        is_authenticated=lambda: True,
                        _extend_deadline=lambda *a, **k: True,
                        reply=lambda status, body, *a, **kw: sent.update(status=status, body=body),
                    )
                    get_fn(h)
                    self.assertEqual(sent.get('status'), 400, sent)
                    self.assertIn('客户端名称不合法', sent['body'].decode('utf-8'))
                    awg_run_mock.assert_not_called()

    # ------------------------------------------------------------------ #75-6
    def test_75_06_reality_reset_rechecks_under_lock_and_disable_computes_port_under_lock(self):
        """#75-6：Reality reset 入锁须严格复核防并发停用复活且锁外发响应；disable 入锁基于最新入站与配置算真实待关端口。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b75-rel-') as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            real_path = Path

            def fake_path(p):
                if str(p) == '/etc/hysteria/xray.json':
                    return xray_path
                return real_path(p)

            # 场景 A：reset 锁外看到已开启，入锁瞬间已被并发 disable 移除入站 -> 退锁返回 409，绝不调用 _generate_and_apply_reality
            xray_path.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 8443, 'protocol': 'vless'}],
            }), encoding='utf-8')

            def concurrent_disable():
                xray_path.write_text(json.dumps({'inbounds': []}), encoding='utf-8')

            core_lock = _TrackingLock(on_enter=concurrent_disable)
            file_lock = _TrackingLock()
            reply_depths = []
            gen_mock = mock.Mock()
            regen_mock = mock.Mock()

            fn_reset = _extract_portal_func('_h_post_manage_reality', {
                'Path': fake_path,
                'core_operation_lock': core_lock,
                'core_operation_file_lock': lambda: file_lock,
                'unit_suspended': lambda _: False,
                'regenerate_page': regen_mock,
                'data': {'reality_config': {'port': 8443, 'enabled': True}},
                'data_lock': threading.RLock(),
            })

            def spy_reply(code, payload):
                reply_depths.append((code, core_lock.depth, file_lock.depth))
                return code, payload

            raw_reset = b'action=reset'
            h_reset = SimpleNamespace(
                is_authenticated=lambda: True,
                headers={'Content-Length': str(len(raw_reset))},
                rfile=io.BytesIO(raw_reset),
                _generate_and_apply_reality=gen_mock,
                reply_json=spy_reply,
            )
            st, body = fn_reset(h_reset, '/tok/')
            self.assertEqual(st, 409, body)
            self.assertEqual(reply_depths, [(409, 0, 0)], 'reset 返回 409 时必须已释放全部核心锁')
            gen_mock.assert_not_called()
            regen_mock.assert_not_called()

            # 场景 B：reset 入锁瞬间 xray.json 被改坏 -> 严格模式返回 500 且在锁外发响应
            xray_path.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 8443, 'protocol': 'vless'}],
            }), encoding='utf-8')
            corrupt_lock = _TrackingLock(on_enter=lambda: xray_path.write_text('{bad json', encoding='utf-8'))
            corrupt_file_lock = _TrackingLock()
            reply_depths_b = []
            fn_reset_bad = _extract_portal_func('_h_post_manage_reality', {
                'Path': fake_path,
                'core_operation_lock': corrupt_lock,
                'core_operation_file_lock': lambda: corrupt_file_lock,
                'unit_suspended': lambda _: False,
                'regenerate_page': mock.Mock(),
                'data': {'reality_config': {'port': 8443, 'enabled': True}},
                'data_lock': threading.RLock(),
            })
            h_reset_bad = SimpleNamespace(
                is_authenticated=lambda: True,
                headers={'Content-Length': str(len(raw_reset))},
                rfile=io.BytesIO(raw_reset),
                _generate_and_apply_reality=mock.Mock(),
                reply_json=lambda code, payload: (reply_depths_b.append((code, corrupt_lock.depth, corrupt_file_lock.depth)) or (code, payload)),
            )
            st_b, _ = fn_reset_bad(h_reset_bad, '/tok/')
            self.assertEqual(st_b, 500)
            self.assertEqual(reply_depths_b, [(500, 0, 0)], 'reset 报错返回 500 时不得持有核心锁')

            # 场景 C：disable 锁外看到旧端口 443，入锁瞬间入站与配置已切换为 9443 -> 必须回收 9443 而非误关 443
            xray_path.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 443, 'protocol': 'vless'}],
            }), encoding='utf-8')
            data_c = {'reality_config': {'port': 443, 'enabled': True}}
            closed_ports = []

            def concurrent_port_change():
                xray_path.write_text(json.dumps({
                    'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 9443, 'protocol': 'vless'}],
                }), encoding='utf-8')
                data_c['reality_config']['port'] = 9443

            fn_dis = _extract_portal_func('_h_post_manage_reality', {
                'Path': fake_path,
                'core_operation_lock': _TrackingLock(on_enter=concurrent_port_change),
                'core_operation_file_lock': lambda: contextlib.nullcontext(),
                'reality_apply_lock': threading.RLock(),
                'data': data_c,
                'data_lock': threading.RLock(),
                'apply_xray_config_transaction': lambda *a, **k: None,
                'unit_suspended': lambda _: False,
                'save_data': lambda: None,
                'regenerate_page': lambda: None,
                'close_protocol_port': lambda port, proto, key: (closed_ports.append((port, proto, key)) or True),
            })
            raw_dis = b'action=disable'
            h_dis = SimpleNamespace(
                is_authenticated=lambda: True,
                headers={'Content-Length': str(len(raw_dis))},
                rfile=io.BytesIO(raw_dis),
                reply_json=lambda code, payload: (code, payload),
            )
            st_c, body_c = fn_dis(h_dis, '/tok/')
            self.assertEqual(st_c, 200, body_c)
            self.assertEqual(closed_ports, [(9443, 'tcp', 'reality_config')], f'disable 误关过期端口: {closed_ports}')

    # ------------------------------------------------------------------ #75-7
    def test_75_07_missing_public_ip_falls_back_to_server_name_across_all_five_paths(self):
        """#75-7：缺失 public_ip 时五条直链/弹窗路径须回落 server_name 而非 127.0.0.1 死链，空 meta 仍兜底 127.0.0.1。"""
        # 0) 辅助函数单测
        self.assertEqual(portal._resolve_node_public_host({'server_name': 'vpn.example.com'}), 'vpn.example.com')
        self.assertEqual(portal._resolve_node_public_host({'public_ip': '', 'server_name': 'vpn.example.com'}), 'vpn.example.com')
        self.assertEqual(portal._resolve_node_public_host({'public_ip': '203.0.113.10', 'server_name': 'vpn.example.com'}), '203.0.113.10')
        self.assertEqual(portal._resolve_node_public_host({}), '127.0.0.1')

        meta_no_ip = {'server_name': 'vpn75.example.com', 'listen_port': 443, 'subscription_port': 8443, 'auth_password': 'pw'}

        with tempfile.TemporaryDirectory(prefix='hy2-b75-host-') as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            xray_bin = root / 'xray'
            xray_bin.write_bytes(b'bin')
            real_path = Path

            def fake_path(p):
                if str(p) == '/etc/hysteria/xray.json':
                    return xray_path
                if str(p) == '/usr/local/bin/xray':
                    return xray_bin
                return real_path(p)

            base_ns = {
                'Path': fake_path,
                'portal_path': root / 'portal.json',
                'meta_path': root / 'client_meta.json',
                'read_meta_file': lambda _: dict(meta_no_ip),
                'core_operation_lock': threading.RLock(),
                'core_operation_file_lock': lambda: contextlib.nullcontext(),
                'reality_apply_lock': threading.RLock(),
                'data_lock': threading.RLock(),
                '_is_dns_name': lambda _: True,
                'managed_reserved_ports': lambda *a, **k: set(),
                '_pick_reality_port': lambda **k: (k.get('default', 2086), 'ok'),
                'generate_vless_encryption_pair': lambda: ('dec75', 'enc75'),
                '_systemd_state': lambda _: 'inactive',
                '_systemd_service_snapshot': lambda _: {'active': 'inactive', 'enabled': 'disabled'},
                'apply_xray_config_with_meter': lambda cfg, target, *a: target.write_text(json.dumps(cfg), encoding='utf-8'),
                'apply_xray_config_transaction': lambda cfg, config_path='', **k: fake_path(config_path).write_text(json.dumps(cfg), encoding='utf-8'),
                'save_data': lambda: None,
                'regenerate_page': lambda: None,
                'firewall_port': lambda *a, **k: True,
                'close_protocol_port': lambda *a, **k: True,
                'unit_suspended': lambda _: False,
                'write_xray_unit': lambda: None,
                'subprocess': SimpleNamespace(run=lambda *a, **k: SimpleNamespace(
                    returncode=0, stdout='PrivateKey: priv75\nPassword (PublicKey): pub75\n', stderr='')),
            }

            # 1) _generate_and_apply_reality
            data_r = {'users': {}}
            fn_r = _extract_portal_func('_generate_and_apply_reality', dict(base_ns, data=data_r))
            fn_r(SimpleNamespace(), restart=False)
            self.assertIn('@vpn75.example.com:', data_r['reality_config']['uri'])
            self.assertNotIn('127.0.0.1', data_r['reality_config']['uri'])

            # 空 meta 仍保持 127.0.0.1 兜底
            data_r_empty = {'users': {}}
            fn_r_empty = _extract_portal_func('_generate_and_apply_reality', dict(base_ns, data=data_r_empty, read_meta_file=lambda _: {}))
            fn_r_empty(SimpleNamespace(), restart=False)
            self.assertIn('@127.0.0.1:', data_r_empty['reality_config']['uri'])

            # 2) _apply_vmess_enable
            data_v = {'users': {}}
            fn_v = _extract_portal_func('_apply_vmess_enable', dict(base_ns, data=data_v))
            hv = SimpleNamespace(_vmess_certificate=lambda *a: ('c.pem', 'k.pem', 'vpn75.example.com'), _vmess_ws_path=lambda: '/ws75path00')
            cfg_v = fn_v(hv)
            vmess_payload = json.loads(base64.b64decode(cfg_v['uri'].split('vmess://', 1)[1]).decode('utf-8'))
            self.assertEqual(vmess_payload['add'], 'vpn75.example.com')

            # 3) _apply_vlessenc_enable
            data_e = {'users': {}}
            fn_e = _extract_portal_func('_apply_vlessenc_enable', dict(base_ns, data=data_e))
            he = SimpleNamespace(_vmess_certificate=lambda *a: ('c.pem', 'k.pem', 'vpn75.example.com'))
            cfg_e = fn_e(he)
            self.assertIn('@vpn75.example.com:', cfg_e['uri'])
            self.assertNotIn('127.0.0.1', cfg_e['uri'])

            # 4) /api/v1/users/create（从 do_POST 提取）
            data_u = {
                'token': 'tok75',
                'api_key': 'k75',
                'users': {},
                'reality_config': dict(data_r['reality_config']),
                'vmess_config': dict(cfg_v),
                'vlessenc_config': dict(cfg_e),
            }
            post_fn = _extract_portal_func('do_POST', {
                'Path': fake_path,
                'data': data_u,
                'data_lock': threading.RLock(),
                'meta_path': root / 'client_meta.json',
                'read_meta_file': lambda _: dict(meta_no_ip),
                'save_data': lambda: None,
                'regenerate_page': lambda: None,
                '_kick_old_password_sessions': lambda *a, **k: True,
                '_active_reality_config': lambda: data_u['reality_config'],
                '_active_vmess_config': lambda: data_u['vmess_config'],
                '_active_vlessenc_config': lambda: data_u['vlessenc_config'],
                '_active_anytls_config': lambda: None,
                '_active_tuic_config': lambda: None,
                '_served_singbox_config': lambda c, s: None,
                'current_portal_token': lambda: 'tok75',
                'current_api_key': lambda: 'k75',
                'VALID_USER_ID_RE': portal.USER_ID_RE,
            })
            req_body = json.dumps({'user_id': 'buyer75', 'password': 'BuyerPass75'}).encode('utf-8')
            api_replies = []
            h_api = SimpleNamespace(
                path='/api/v1/users/create',
                headers={'Content-Length': str(len(req_body)), 'Authorization': 'Bearer k75'},
                rfile=io.BytesIO(req_body),
                check_rate_limit=lambda bucket='api': True,
                _is_api_auth_rate_limited=lambda: False,
                _record_api_auth_failure=lambda: None,
                is_api_authorized=lambda: True,
                verify_api_key=lambda: True,
                _sync_reality_clients=lambda: True,
                _extend_deadline=lambda *a, **k: True,
                reply_json=lambda code, payload: api_replies.append((code, payload)),
            )
            post_fn(h_api)
            code_u, res_u = api_replies[-1]
            self.assertEqual(code_u, 200, res_u)
            self.assertIn('@vpn75.example.com:', res_u['reality_uri'])
            self.assertNotIn('127.0.0.1', res_u['reality_uri'])
            vm_u = json.loads(base64.b64decode(res_u['vmess_uri'].split('vmess://', 1)[1]).decode('utf-8'))
            self.assertEqual(vm_u['add'], 'vpn75.example.com')
            self.assertIn('@vpn75.example.com:', res_u['vlessenc_uri'])
            self.assertNotIn('127.0.0.1', res_u['vlessenc_uri'])

            # 5) GET /<token>/user-config 须传 _raw_ip or _raw_sn 给 _user_extra_links
            seen_extra_host = []
            get_fn = _extract_portal_func('do_GET', {
                'data': {'token': 'tok75', 'users': {'buyer75': {'password': 'pw1', 'status': 'active'}}},
                'data_lock': threading.RLock(),
                'meta_path': root / 'client_meta.json',
                'read_meta_file': lambda _: dict(meta_no_ip),
                'VALID_USER_ID_RE': portal.USER_ID_RE,
                '_active_reality_config': lambda: data_u['reality_config'],
                '_active_vmess_config': lambda: None,
                '_active_vlessenc_config': lambda: None,
                '_active_anytls_config': lambda: None,
                '_active_tuic_config': lambda: None,
                '_served_singbox_config': lambda c, s: None,
                '_render_qr_svg_cached': lambda *a, **k: ('', 'ok'),
                'current_portal_token': lambda: 'tok75',
            })
            get_replies = []
            h_get = SimpleNamespace(
                path='/tok75/user-config?user_id=buyer75',
                headers={},
                is_authenticated=lambda: True,
                check_rate_limit=lambda bucket='web': True,
                _has_valid_web_credential=lambda *a, **k: True,
                _extend_deadline=lambda *a, **k: True,
                _user_extra_links=lambda uid, pub, with_qr=False, *, protocols=None: (seen_extra_host.append(pub) or [('Reality', f'vless://u@{pub}:2086')]),
                reply_json=lambda code, payload: get_replies.append((code, payload)),
            )
            get_fn(h_get)
            st_g, res_g = get_replies[-1]
            self.assertEqual(st_g, 200, res_g)
            self.assertEqual(seen_extra_host, ['vpn75.example.com'])
            self.assertEqual(res_g['extra_links'], [{'label': 'Reality', 'uri': 'vless://u@vpn75.example.com:2086'}])

    # ------------------------------------------------------------------ #75-8
    @unittest.skipUnless(NODE, 'requires node')
    def test_75_08_frontend_warp_disabled_three_states_and_toggle_waits_for_apply(self):
        """#75-8：checkWarpStatus 停用分支须区分三态（应用在途/失败回滚/正常停用），btnToggleWarp 遇 applying 须等 waitForEgressApply。"""
        blk = _slice_script('let warpStatusSeq = 0;', "\nif (btnInstallWarp) {\n  btnInstallWarp.addEventListener")
        js = f"""
const assert = require('assert');
let portalSessionExpired = false;
const location = {{ pathname: '/tok/' }};
const warpBadge = {{ textContent: '', title: 'stale-err', style: {{ background: '', color: '' }} }};
const warpRulesCount = {{ textContent: '' }};
const warpTagsCloud = {{ innerHTML: '' }};
const btnInstallWarp = {{ style: {{ display: '' }} }};
let toggleClick = null;
const btnToggleWarp = {{
  disabled: false, textContent: '', className: 'toggle-btn on', style: {{ display: '' }},
  classList: {{ contains(c) {{ return this._cls ? this._cls.includes(c) : btnToggleWarp.className.split(/\\s+/).includes(c); }} }},
  addEventListener(ev, fn) {{ if (ev === 'click') toggleClick = fn; }},
}};
function markStatusUnknown() {{}}
function markLoadFailed() {{}}
function renderWarpRules() {{}}
const alerts = [];
globalThis.alert = (msg) => alerts.push(String(msg));
const events = [];
let waitMode = 'ok';
async function waitForEgressApply() {{
  events.push('wait_start');
  if (waitMode === 'fail') throw new Error('重载失败已回滚');
  events.push('wait_done');
  return {{ applied: true }};
}}
let nextWarpStatus = null;
let nextManageResp = null;
globalThis.fetch = async (url) => {{
  events.push('fetch:' + url);
  if (url.endsWith('warp-status')) {{
    return {{ ok: true, status: 200, json: async () => nextWarpStatus }};
  }}
  if (url.endsWith('manage-warp')) {{
    return {{ ok: true, status: 200, json: async () => nextManageResp }};
  }}
  throw new Error('unexpected url: ' + url);
}};
{blk}

(async () => {{
  // 1) enabled=false, applying=true -> 正在应用直连配置（提示色）
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, applying: true, applied: false, rules: [] }};
  await checkWarpStatus();
  assert.strictEqual(warpBadge.textContent, '● 正在应用直连配置...');
  assert.strictEqual(warpBadge.title, '');
  assert.notStrictEqual(warpBadge.style.background, '#f1efe8');

  // 2) enabled=false, applying=false, applied=false -> 告警红底 + apply_error
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, applying: false, applied: false, apply_error: 'Hysteria 重载失败', rules: [] }};
  await checkWarpStatus();
  assert.strictEqual(warpBadge.textContent, '● 停用尚未生效，请检查配置');
  assert.strictEqual(warpBadge.style.background, '#fff1f0');
  assert.strictEqual(warpBadge.style.color, '#cf3c3c');
  assert.strictEqual(warpBadge.title, 'Hysteria 重载失败');

  // 3) enabled=false, applied=true -> 灰底直连且清空旧 title
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, applying: false, applied: true, rules: [] }};
  await checkWarpStatus();
  assert.strictEqual(warpBadge.textContent, '○ 已停用 (直连模式)');
  assert.strictEqual(warpBadge.style.background, '#f1efe8');
  assert.strictEqual(warpBadge.title, '');

  // 4) 兼容缺失 applied 字段的旧桩 -> 同样正常显示灰底直连
  warpBadge.title = 'old';
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, rules: [] }};
  await checkWarpStatus();
  assert.strictEqual(warpBadge.textContent, '○ 已停用 (直连模式)');
  assert.strictEqual(warpBadge.title, '');

  // 停机期间已保存配置，不应误报回滚；若实际应用失败，错误仍要展示。
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, applying: false, applied: true, suspended: true, rules: [] }};
  await checkWarpStatus();
  assert.strictEqual(warpBadge.textContent, '● 已保存，节点恢复后应用');
  assert.strictEqual(warpBadge.title, '');
  nextWarpStatus.applied = false;
  nextWarpStatus.apply_error = '直连规则有误';
  await checkWarpStatus();
  assert.strictEqual(warpBadge.textContent, '● 停用尚未生效，请检查配置');
  assert.strictEqual(warpBadge.title, '直连规则有误');

  // 5) btnToggleWarp 返回 applying=true 时先 await waitForEgressApply 再 checkWarpStatus
  events.length = 0;
  alerts.length = 0;
  btnToggleWarp.className = 'toggle-btn on';
  waitMode = 'ok';
  nextManageResp = {{ ok: true, applying: true }};
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, applying: false, applied: true, rules: [] }};
  await toggleClick();
  assert.deepStrictEqual(events, ['fetch:/tok/manage-warp', 'wait_start', 'wait_done', 'fetch:/tok/warp-status']);
  assert.strictEqual(alerts.length, 0);

  // 6) waitForEgressApply 失败时弹窗告警并仍刷新 checkWarpStatus 展示回滚红标
  events.length = 0;
  alerts.length = 0;
  btnToggleWarp.className = 'toggle-btn on';
  waitMode = 'fail';
  nextManageResp = {{ ok: true, applying: true }};
  nextWarpStatus = {{ ok: true, installed: true, enabled: false, applying: false, applied: false, apply_error: '重载失败已回滚', rules: [] }};
  await toggleClick();
  assert.deepStrictEqual(events, ['fetch:/tok/manage-warp', 'wait_start', 'fetch:/tok/warp-status']);
  assert(alerts.length === 1 && alerts[0].includes('重载失败已回滚'), '应弹窗提示回滚错误: ' + JSON.stringify(alerts));
  assert.strictEqual(warpBadge.textContent, '● 停用尚未生效，请检查配置');
  console.log('WARP_UI_OK');
}})().catch(e => {{ console.error(e); process.exitCode = 1; }});
"""
        r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        self.assertIn('WARP_UI_OK', r.stdout)

    # ------------------------------------------------------------------ #75-9
    @unittest.skipUnless(NODE, 'requires node')
    def test_75_09_frontend_probe_toolbar_bound_outbound_and_mask_placeholder_block(self):
        """#75-9：列表回填脱敏地址须绑定出站名供工具栏二次探测，编辑/切类型解绑并拦截 ****** 占位符误提交。"""
        probe_blk = _slice_script('async function probeOutbound(', 'function obResetForm(')
        list_click_blk = _slice_script('if (obEls.list) {', 'if (obEls.rulesList) {')
        toolbar_blk = _slice_script('if (obEls.btnProbe) {', '\nobTypeSwitch();')
        js = f"""
const assert = require('assert');
const location = {{ pathname: '/tok/' }};
const window = {{ scrollTo() {{}} }};
const handlers = {{}};
const obEls = {{
  list: {{ offsetTop: 100, addEventListener(ev, fn) {{ handlers['list:' + ev] = fn; }} }},
  ip: {{ textContent: '', offsetTop: 200 }},
  ipNote: {{ textContent: '' }},
  probeKind: {{ value: 'direct', addEventListener(ev, fn) {{ handlers['kind:' + ev] = fn; }} }},
  probeAddr: {{ value: '', hidden: false, placeholder: '', dataset: {{}}, focused: false, focus() {{ this.focused = true; }}, addEventListener(ev, fn) {{ handlers['addr:' + ev] = fn; }} }},
  btnProbe: {{ addEventListener(ev, fn) {{ handlers['btnProbe:' + ev] = fn; }} }},
}};
const fetched = [];
globalThis.fetch = async (url, opts) => {{
  fetched.push(new URLSearchParams(opts.body));
  return {{ ok: true, status: 200, json: async () => ({{ ok: true, ip: '203.0.113.55' }}) }};
}};
{probe_blk}
{list_click_blk}
{toolbar_blk}

(async () => {{
  // 1) 点击列表「测出口」回填脱敏串并绑定三项状态
  const fakeBtn = {{
    disabled: false,
    getAttribute: k => ({{
      'data-ob-test': 'corp_http',
      'data-ob-kind': 'http',
      'data-ob-display': 'http://alice:******@5.6.7.8:8080',
      'data-ob-insecure': 'true',
    }}[k] || ''),
  }};
  await handlers['list:click']({{ preventDefault() {{}}, target: {{ closest: sel => sel === '[data-ob-test]' ? fakeBtn : null }} }});
  assert.strictEqual(obEls.probeAddr.value, 'http://alice:******@5.6.7.8:8080');
  assert.strictEqual(obEls.probeAddr.dataset.boundOutboundName, 'corp_http');
  assert.strictEqual(obEls.probeAddr.dataset.boundKind, 'http');
  assert.strictEqual(obEls.probeAddr.dataset.boundInsecure, 'true');
  assert.strictEqual(fetched.length, 1);

  // 2) 直接再次点击工具栏「探测」按钮 -> 按 outbound_name 探测且绝不外发 ******
  handlers['btnProbe:click']();
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(fetched.length, 2);
  assert.strictEqual(fetched[1].get('outbound_name'), 'corp_http');
  assert.strictEqual(fetched[1].get('insecure'), 'true');
  assert.strictEqual(fetched[1].get('addr'), null, '按出站名二次探测不得外发脱敏 addr');

  // 3) 手工修改地址触发 input 立即解绑；若仍残留 :******@，工具栏必须拦截不发请求
  obEls.probeAddr.value = 'http://alice:******@9.9.9.9:8080';
  handlers['addr:input']();
  assert.strictEqual(obEls.probeAddr.dataset.boundOutboundName, undefined);
  handlers['btnProbe:click']();
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(fetched.length, 2, '残留 :******@ 占位符绝不得发起探测请求');
  assert(obEls.ipNote.textContent.includes('脱敏'), '应给出明确中文脱敏提示: ' + obEls.ipNote.textContent);

  // 4) 同样拦截裸 ******@ 占位符
  obEls.probeKind.value = 'socks5';
  obEls.probeAddr.value = '******@1.2.3.4:1080';
  handlers['btnProbe:click']();
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(fetched.length, 2, '残留 ******@ 占位符绝不得发起探测请求');

  // 5) 改填真实密码后可正常按手工地址探测
  obEls.probeAddr.value = 'alice:RealPass@1.2.3.4:1080';
  handlers['btnProbe:click']();
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(fetched.length, 3);
  assert.strictEqual(fetched[2].get('addr'), 'alice:RealPass@1.2.3.4:1080');
  assert.strictEqual(fetched[2].get('outbound_name'), null);

  // 6) 重新点击列表后切换 probeKind（change 事件）必须清除绑定
  await handlers['list:click']({{ preventDefault() {{}}, target: {{ closest: sel => sel === '[data-ob-test]' ? fakeBtn : null }} }});
  assert.strictEqual(obEls.probeAddr.dataset.boundOutboundName, 'corp_http');
  obEls.probeKind.value = 'socks5';
  handlers['kind:change']();
  assert.strictEqual(obEls.probeAddr.dataset.boundOutboundName, undefined);
  console.log('PROBE_BIND_OK');
}})().catch(e => {{ console.error(e); process.exitCode = 1; }});
"""
        r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        self.assertIn('PROBE_BIND_OK', r.stdout)

    # ------------------------------------------------------------------ #75-10
    def test_75_10_install_sh_five_probes_and_version_fetches_enforce_https_proto(self):
        """#75-10：install.sh 全部五处版本探测与代理探活须锁定 --proto '=https' --proto-redir '=https' 且兼容空格体积上限。"""
        # 1) 两处 download.hysteria.network 单跳 HEAD 版本探测
        dl_lines = [ln for ln in INSTALL_SRC.splitlines() if 'download.hysteria.network/app/latest/' in ln]
        self.assertEqual(len(dl_lines), 2, f'预期 2 处官方下载站探测，实际 {len(dl_lines)}')
        for ln in dl_lines:
            self.assertIn("-fsSI --proto '=https' --proto-redir '=https'", ln, ln)
            self.assertIn('--max-filesize 2097152', ln, ln)
            self.assertNotIn('--max-filesize=', ln, ln)

        # 2) 三处 WARP / Watchdog 探活
        tw = generated_tool(INSTALL_SRC, 'toggle_warp.sh')
        tw_probe = next(ln for ln in tw.splitlines() if 'api4.ipify.org' in ln)
        self.assertIn("--proto '=https' --proto-redir '=https'", tw_probe)
        self.assertLess(tw_probe.index("--proto '=https'"), tw_probe.index('--proxy'))
        self.assertIn('--max-filesize 65536 https://api4.ipify.org', tw_probe)

        warp_fn = re.search(r'^install_warp_local_proxy\(\)\s*\{.*?^\}', INSTALL_SRC, re.M | re.S).group(0)
        warp_probe = next(ln for ln in warp_fn.splitlines() if 'if curl ' in ln and 'api4.ipify.org' in ln)
        self.assertIn("--proto '=https' --proto-redir '=https'", warp_probe)
        self.assertLess(warp_probe.index("--proto '=https'"), warp_probe.index('--proxy'))
        self.assertIn('--max-filesize 65536 https://api4.ipify.org', warp_probe)

        wd_body = re.search(r'cat > "\$_wd_sh_tmp" <<EOWD\n(.*?)\nEOWD\n', warp_fn, re.S).group(1)
        wd_probe = next(ln for ln in wd_body.splitlines() if ln.strip().startswith('probe()'))
        self.assertIn("--proto '=https' --proto-redir '=https'", wd_probe)
        self.assertLess(wd_probe.index("--proto '=https'"), wd_probe.index('--proxy'))
        self.assertIn('--max-filesize 65536', wd_probe)

        # 3) 真 Bash 展开并执行 watchdog 探活函数，验证 curl 实际收到的命令行参数列表
        if BASH_BIN:
            rendered_wd = wd_body.replace('${WARP_SOCKS_ADDR}', '127.0.0.1:19898').replace(r'\$1', '$1')
            with tempfile.TemporaryDirectory(prefix='hy2-b75-wd-') as wd_td:
                log_p = Path(wd_td) / 'curl.log'
                script = (
                    f'CURL_LOG="{_to_posix(log_p)}"\n'
                    'WARP_SOCKS_ADDR=127.0.0.1:19898\n'
                    'curl() { printf "%s|" "$@" >> "$CURL_LOG"; printf "\\n" >> "$CURL_LOG"; return 0; }\n'
                    'logger() { :; }\n'
                    'systemctl() { :; }\n'
                    + rendered_wd.replace('#!/usr/bin/env bash\n', '', 1)
                )
                res = _run_bash(script)
                self.assertEqual(res.returncode, 0, res.stderr)
                logged = log_p.read_text(encoding='utf-8')
                self.assertIn('--proto|=https|--proto-redir|=https|--proxy|socks5h://127.0.0.1:19898|', logged)
                self.assertIn('--max-filesize|65536|https://api4.ipify.org|', logged)

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_75_11_portal_version_changelog_and_code_hygiene(self):
        """校验门户版本号 >= 2.88、变更日志第七十五批精确 10 条简体中文及本批改动文件纯 LF 无异常字符。"""
        ver_tuple = tuple(int(x) for x in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 88), f'PORTAL_VERSION 须不低于 2.88，实际: {portal.PORTAL_VERSION}')

        m = re.search(r'(?m)^## [^\n]*(?:第75批|第七十五批)[^\n]*$', CHANGELOG_SRC)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第75批/第七十五批章节标题')
        self.assertIn('2.88', m.group(0))
        after = CHANGELOG_SRC[m.end():]
        nxt = re.search(r'(?m)^## ', after)
        section = after[:nxt.start()] if nxt else after
        bullets = [ln for ln in section.splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十五批章节应精确含 10 条记录，实际: {len(bullets)}')

        for rel in (
            'install.sh',
            'portal.py',
            'portal_assets.py',
            'CHANGELOG.md',
            'tests/test_toggle_warp_script.py',
            'tests/test_issue76_version_fetch_regressions.py',
            'tests/test_batch75_security_and_reliability_guards.py',
        ):
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 不得含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 必须为纯 LF 换行')
            text = raw.decode('utf-8')
            bad = [c for c in text if (ord(c) < 32 and c not in '\n\t') or (0xD800 <= ord(c) <= 0xDFFF)]
            self.assertEqual(bad, [], f'{rel} 存在异常控制字符或孤立代理项')


if __name__ == '__main__':
    unittest.main()
