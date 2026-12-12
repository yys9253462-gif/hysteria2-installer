"""第七十六批十项高危安全与重磅可靠性修复回归测试（门户 2.89）。"""

import ast
import base64
import copy
import io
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
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

from portal_handler_fixture import with_routes  # noqa: E402
import portal  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
AWGCTL_SRC = (ROOT / 'awgctl.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
REINSTALL_SRC = (ROOT / 'reinstall-debian13.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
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
    for c in cands:
        if not c or not Path(c).is_file():
            continue
        if os.name == 'nt' and 'system32' in c.lower():
            continue
        return c
    return None


def _find_posix_sh():
    """查找纯 POSIX 外壳（Linux 优先 dash，Windows 使用 Git sh）。"""
    cands = []
    if os.name != 'nt':
        for name in ('dash', 'sh'):
            found = shutil.which(name)
            if found:
                cands.append(found)
    else:
        cands.extend([
            r'C:\Program Files\Git\bin\sh.exe',
            r'C:\Program Files\Git\usr\bin\sh.exe',
        ])
        found = shutil.which('sh')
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
SH_BIN = _find_posix_sh()


def _to_posix(path: Path) -> str:
    """将路径转为可移植正斜杠形式。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_shell(exe: str, script: str, cwd=None, env=None, timeout=30):
    """通过纯 LF 二进制临时脚本执行外壳用例，避免 Windows 回车符与参数转义污染。"""
    assert exe is not None
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    with tempfile.TemporaryDirectory(prefix='hy2-b76-sh-') as td:
        p = Path(td) / 'case.sh'
        p.write_bytes(script.replace('\r\n', '\n').encode('utf-8'))
        return subprocess.run(
            [exe, _to_posix(p)],
            cwd=str(cwd) if cwd else td,
            env=run_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _extract_portal_func(name: str, extra_ns=None, base_ns=None):
    """从 portal.py 语法树抽取指定函数并在给定命名空间编译执行。"""
    node = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    ns = dict(portal.__dict__) if base_ns is None else dict(base_ns)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=[copy.deepcopy(node)], type_ignores=[])
    exec(compile(ast.fix_missing_locations(mod), f'<b76-{name}>', 'exec'), ns)
    if name in ('do_GET', 'do_POST'):
        return with_routes(ns[name], ns)
    return ns[name]


def _extract_sh_func(src: str, name: str) -> str:
    """按顶格定义抽取外壳函数体。"""
    m = re.search(rf'^{re.escape(name)}\(\)\s*\{{.*?^\}}', src, re.M | re.S)
    if not m:
        raise AssertionError(f'未找到顶格函数 {name}()')
    return m.group(0) + '\n'


class _TrackingLock:
    """记录持锁深度的可重入锁测试桩。"""

    def __init__(self):
        self._lock = threading.RLock()
        self.depth = 0

    def __enter__(self):
        self._lock.acquire()
        self.depth += 1
        return self

    def __exit__(self, exc_type, exc, tb):
        self.depth -= 1
        self._lock.release()
        return False


class _FakeApiHandler:
    """用于验证 /api/v1/users/update 行为的极简请求处理器桩。"""

    def __init__(self, path, payload, kick_return=True, sync_return=True):
        raw = json.dumps(payload).encode('utf-8')
        self.path = path
        self.headers = {'Content-Length': str(len(raw)), 'Authorization': 'Bearer test-key'}
        self.rfile = io.BytesIO(raw)
        self.kicked = []
        self.kick_return = kick_return
        self.sync_return = sync_return
        self.replies = []

    def check_rate_limit(self, bucket='web'):
        return True

    def verify_api_key(self):
        return True

    def _extend_deadline(self, seconds, heavy=False):
        return True

    def _kick_old_password_sessions(self, user_id):
        self.kicked.append(user_id)
        return self.kick_return

    def _sync_reality_clients(self, core_lock_fd=None):
        return self.sync_return

    def reply_json(self, code, payload):
        self.replies.append((code, payload))
        return code, payload


class Batch76SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十六批全部十项修复的行为级回归测试与代码卫生断言。"""

    # ------------------------------------------------------------------ #76-1
    def test_76_01_anytls_enable_publishes_early_inside_lock_and_closes_locked_old_port(self):
        """#76-1：_apply_anytls_enable 须在协议锁内读旧配置/选口并提前发布启用态，阻断并发撤权逃逸且按锁内旧口回收。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b76-01-') as td:
            root = Path(td)
            (root / 'etc/hysteria').mkdir(parents=True)
            (root / 'etc/systemd/system').mkdir(parents=True)
            real_path = Path

            def fake_path(val):
                s = str(val)
                if s.startswith('/etc/'):
                    return real_path(root / s.lstrip('/'))
                return real_path(val)

            proto_lock = _TrackingLock()
            d_lock = _TrackingLock()
            data = {
                'users': {
                    'keep_u': {'password': 'p1', 'status': 'active', 'expires_at': None, 'limit_bytes': 0, 'used_bytes': 0},
                    'victim': {'password': 'p2', 'status': 'active', 'expires_at': None, 'limit_bytes': 0, 'used_bytes': 0},
                },
                'anytls_config': {'enabled': False, 'port': 2096, 'secret': 'stable-secret-76'},
            }
            lock_trace = []
            closed_ports = []
            entered_apply = threading.Event()
            release_apply = threading.Event()
            revoke_saw_enabled = {}
            revoke_done = threading.Event()

            def fake_reserved(m, d_now, cfg_now, exclude_key=None, keep_disabled=True):
                lock_trace.append(('reserved', proto_lock.depth, d_lock.depth))
                return set()

            def fake_pick(**kw):
                lock_trace.append(('pick', proto_lock.depth, d_lock.depth, kw.get('preferred')))
                return 2443, ''

            def fake_apply_anytls(cfg, cfg_path, restart=True, **kw):
                lock_trace.append(('apply', proto_lock.depth, d_lock.depth))
                cfg_path.write_text(json.dumps(cfg), encoding='utf-8')
                # 首次启用窗口暂停，让并发撤权线程执行删号并尝试同步
                if not entered_apply.is_set():
                    entered_apply.set()
                    release_apply.wait(timeout=5)

            ns = {
                'Path': fake_path,
                'data': data,
                'data_lock': d_lock,
                'anytls_apply_lock': proto_lock,
                'portal_path': root / 'etc/hysteria/portal.json',
                'meta_path': root / 'etc/hysteria/client_meta.json',
                'read_meta_file': lambda _: {'server_name': 'node76.example.com'},
                '_is_dns_name': lambda _: True,
                '_singbox_version': lambda: portal.ANYTLS_MIN_SINGBOX,
                'managed_reserved_ports': fake_reserved,
                '_pick_reality_port': fake_pick,
                '_systemd_state': lambda _: 'inactive',
                '_systemd_service_snapshot': lambda _: {'active': 'inactive', 'enabled': 'disabled'},
                '_restore_systemd_service_state': lambda *a: True,
                'apply_anytls_config': fake_apply_anytls,
                'save_data': mock.Mock(),
                'regenerate_page': mock.Mock(),
                'firewall_port': mock.Mock(return_value=True),
                'close_protocol_port': lambda p, proto, key: closed_ports.append((p, proto, key)),
                'unit_suspended': lambda _: False,
                'subprocess': SimpleNamespace(
                    run=lambda *a, **kw: SimpleNamespace(returncode=0, stdout='', stderr=''),
                    SubprocessError=subprocess.SubprocessError,
                ),
            }
            enable_fn = _extract_portal_func('_apply_anytls_enable', ns)
            handler = SimpleNamespace(_vmess_certificate=lambda *a: ('cert.pem', 'key.pem', 'node76.example.com'))

            # 线程 2：在启用窗口内删掉 victim 并执行 sync_anytls_users
            def revoker():
                assert entered_apply.wait(timeout=5)
                with d_lock:
                    data['users'].pop('victim', None)
                    snap = copy.deepcopy(data)
                revoke_saw_enabled['value'] = bool(snap.get('anytls_config', {}).get('enabled'))
                # 释放启用线程前，先拉起同步（会在 anytls_apply_lock 上阻塞排队）
                def _unblock_soon():
                    time.sleep(0.05)
                    release_apply.set()
                threading.Thread(target=_unblock_soon, daemon=True).start()
                with mock.patch.object(portal, 'anytls_apply_lock', proto_lock):
                    portal.sync_anytls_users(
                        root / 'etc/hysteria', snap,
                        apply=lambda cfg, p, restart=True: p.write_text(json.dumps(cfg), encoding='utf-8'),
                        service_active=lambda: True,
                    )
                revoke_done.set()

            t2 = threading.Thread(target=revoker, daemon=True)
            t2.start()
            with mock.patch.object(portal.subprocess, 'run',
                                   return_value=SimpleNamespace(returncode=0, stdout='', stderr='')):
                res_cfg = enable_fn(handler)
            t2.join(timeout=5)
            self.assertTrue(revoke_done.is_set(), '并发撤权线程应完成同步')
            self.assertTrue(revoke_saw_enabled.get('value'), '启用阶段写配置前必须已提前发布 anytls_config.enabled=True')
            self.assertEqual(res_cfg['port'], 2443)
            # 确认选口与保留端口汇总均在 anytls_apply_lock 内且 data_lock 未跨越磁盘/子进程
            for stage, p_depth, d_depth, *_ in lock_trace:
                self.assertEqual(p_depth, 1, f'{stage} 阶段必须持有 anytls_apply_lock')
                self.assertEqual(d_depth, 0, f'{stage} 阶段不得持有 data_lock')
            # 最终落盘的 anytls.json 中绝不能残留已删除的 victim
            final_doc = json.loads((root / 'etc/hysteria/anytls.json').read_text(encoding='utf-8'))
            names = [u['name'] for u in final_doc['inbounds'][0]['users']]
            self.assertEqual(names, ['keep_u'], f'并发删除用户 victim 不得残留在 anytls.json: {names}')
            # 回收旧端口必须使用锁内快照的旧端口 2096
            self.assertEqual(closed_ports, [(2096, 'tcp', 'anytls_config')])

            # 验证：原无 anytls_config 时后续校验失败必须弹出脏键不留残留
            data_empty = {'users': {}}
            ns_fail = dict(ns, data=data_empty, save_data=mock.Mock(side_effect=OSError('disk full')))
            enable_fail = _extract_portal_func('_apply_anytls_enable', ns_fail)
            with mock.patch.object(portal.subprocess, 'run',
                                   return_value=SimpleNamespace(returncode=0, stdout='', stderr='')):
                with self.assertRaises(OSError):
                    enable_fail(handler)
            self.assertNotIn('anytls_config', data_empty, '原无配置失败回滚后必须弹出 anytls_config 脏键')

    # ------------------------------------------------------------------ #76-2
    def test_76_02_users_update_kicks_on_immediate_expiry_and_over_quota_with_sandbox_fallback(self):
        """#76-2：/api/v1/users/update 立即到期或超额停权须前置踢断并失败入队，正常续期不误踢，兼容极简沙箱。"""
        now_ts = int(time.time())
        for use_minimal_sandbox in (False, True):
            with self.subTest(minimal_sandbox=use_minimal_sandbox):
                data = {
                    'users': {
                        'alice': {
                            'password': 'pw-a', 'status': 'active',
                            'expires_at': now_ts + 7200, 'limit_bytes': 1000, 'used_bytes': 100, 'ip_limit': 2,
                        },
                        'bob': {
                            'password': 'pw-b', 'status': 'active',
                            'expires_at': now_ts + 7200, 'limit_bytes': 100, 'used_bytes': 250, 'ip_limit': 2,
                        },
                    }
                }
                extra = {
                    'data': data,
                    'data_lock': threading.RLock(),
                    'save_data': mock.Mock(),
                    'regenerate_page': mock.Mock(),
                    'rotate_user_view_key_on_change': lambda a, b: None,
                    'password_taken': lambda m, p, uid: False,
                    'pending_revocations': portal.pending_revocations,
                    'VALID_USER_ID_RE': portal.USER_ID_RE,
                    'RESERVED_USER_IDS': portal.RESERVED_USER_IDS,
                    'MASTER_USER_ID': portal.MASTER_USER_ID,
                    'AtomicWriteDurabilityError': portal.AtomicWriteDurabilityError,
                    '_log_ignored': lambda *a, **kw: None,
                    'copy': copy,
                    'json': json,
                    'time': time,
                }
                base = None
                if use_minimal_sandbox:
                    # 极简沙箱故意移除 user_access_allowed，验证同源内联判定生效
                    base = dict(portal.__dict__)
                    base.pop('user_access_allowed', None)
                    base.update(extra)
                    extra = None
                fn_post = _extract_portal_func('do_POST', extra_ns=extra, base_ns=base)

                # 1) 正常续期（仍有效未超额）绝不误踢
                h_ok = _FakeApiHandler('/api/v1/users/update', {'user_id': 'alice', 'expires_at': now_ts + 86400})
                st_ok, _ = fn_post(h_ok)
                self.assertEqual(st_ok, 200)
                self.assertEqual(h_ok.kicked, [], '正常续期绝不得误踢在线会话')

                # 2) 下调 expires_at 至立即到期：即便同步返 503 也须先踢人，且踢断失败入队 _pending_revocations
                h_exp = _FakeApiHandler(
                    '/api/v1/users/update',
                    {'user_id': 'alice', 'expires_at': now_ts - 5},
                    kick_return=False,
                    sync_return=False,
                )
                st_exp, _ = fn_post(h_exp)
                self.assertEqual(st_exp, 503)
                self.assertEqual(h_exp.kicked, ['alice'], '立即到期必须前置踢断既有会话')
                self.assertIn('alice', data.get('_pending_revocations', []), '踢断失败必须写入 _pending_revocations')

                # 3) 已超额用户（used_bytes >= limit_bytes）更新属性同样立即触发前置踢断与入队
                h_quota = _FakeApiHandler(
                    '/api/v1/users/update',
                    {'user_id': 'bob', 'ip_limit': 1},
                    kick_return=False,
                    sync_return=True,
                )
                st_q, _ = fn_post(h_quota)
                self.assertEqual(st_q, 200)
                self.assertEqual(h_quota.kicked, ['bob'], '超额停权用户更新时必须前置踢断既有会话')
                self.assertIn('bob', data.get('_pending_revocations', []))

    # ------------------------------------------------------------------ #76-3
    def test_76_03_reserved_ports_overflow_full_coverage_and_tuic_proxy_custom_hop_avoidance(self):
        """#76-3：managed_reserved_ports 防溢出并覆盖全协议/AWG，TUIC 与入站代理避让自定义跳跃区间且锁内深拷贝。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b76-03-') as td:
            root = Path(td)
            awg_meta = root / 'awg_meta.json'
            awg_meta.write_text(json.dumps({'port': 52345}), encoding='utf-8')
            missing_awg = root / 'missing_awg_meta.json'

            # 1) 空 meta/data 且无 AWG 文件仍返回空集兼容 test_reserved_ports_proxy.py
            self.assertEqual(portal.managed_reserved_ports({}, {}, awg_meta_path=missing_awg), set())

            # 2) 非有限浮点 / 布尔 / 超界值绝不抛 OverflowError，并补纳门户/TUIC/WARP/AWG 端口
            meta = {'listen_port': float('inf'), 'subscription_port': 11690, 'hop_port_range': '41000-49990'}
            data = {
                'port': 18080,
                'tuic_config': {'enabled': True, 'port': 49991},
                'warp_config': {'enabled': True, 'socks_port': 40001, 'addr': '127.0.0.1:40002'},
                'proxy_services': [{'port': float('nan')}, {'port': True}, {'port': 31280}],
            }
            reserved = portal.managed_reserved_ports(meta, data, awg_meta_path=awg_meta)
            for expected in (11690, 18080, 49991, 40001, 40002, 31280, 52345):
                self.assertIn(expected, reserved, f'遗漏保留端口 {expected}: {reserved}')
            # exclude_key='tuic_config' 应排除自身端口
            self.assertNotIn(
                49991,
                portal.managed_reserved_ports(meta, data, exclude_key='tuic_config', awg_meta_path=awg_meta),
            )

            # 3) _port_in_hop_range 常数时间精确判定
            self.assertTrue(portal._port_in_hop_range(45000, meta))
            self.assertFalse(portal._port_in_hop_range(49995, meta))
            self.assertFalse(portal._port_in_hop_range(45000, {'hop_port_range': 'bad'}))

            # 4) pick_tuic_port 兼容旧签名且避让自定义跳跃区间 41000-49990
            picked = portal.pick_tuic_port(45000, set(), listening=set(), hop_range=(41000, 49990))
            self.assertTrue(49991 <= picked <= 49999, f'TUIC 选口未避开自定义跳跃区间 41000-49990: {picked}')
            picked_str = portal.pick_tuic_port(45000, set(), listening=set(), hop_range='41000-49990')
            self.assertTrue(49991 <= picked_str <= 49999, f'字符串 hop_range 未生效: {picked_str}')
            self.assertEqual(portal.pick_tuic_port(45000, set(), listening=set(), hop_range=(41000, 49999)), 0)

            # 5) _apply_tuic_enable 在锁内深拷贝 previous_cfg、传自定义跳跃区间并在失败时弹出脏键
            (root / 'etc/hysteria').mkdir(parents=True)
            (root / 'etc/systemd/system').mkdir(parents=True)
            real_path = Path

            def fake_path(v):
                s = str(v)
                if s.startswith('/etc/'):
                    return real_path(root / s.lstrip('/'))
                return real_path(v)

            t_lock = _TrackingLock()
            d_lock = _TrackingLock()
            t_data = {'users': {}, 'port': 18080}
            seen_hop = {}

            def wrapped_pick(pref, blk, listening=None, own_port_active=False, hop_range=None):
                self.assertEqual(t_lock.depth, 1, 'pick_tuic_port 必须在 tuic_apply_lock 内调用')
                self.assertIn(18080, blk, '_apply_tuic_enable 须纳入 managed_reserved_ports')
                seen_hop['range'] = hop_range
                return portal.pick_tuic_port(pref, blk, listening=set(), own_port_active=own_port_active, hop_range=hop_range)

            t_ns = {
                'Path': fake_path,
                'data': t_data,
                'data_lock': d_lock,
                'tuic_apply_lock': t_lock,
                'portal_path': root / 'etc/hysteria/portal.json',
                'meta_path': root / 'etc/hysteria/client_meta.json',
                'read_meta_file': lambda _: {
                    'server_name': 'node76.example.com', 'listen_port': 14444, 'hop_port_range': '41000-49990',
                },
                '_is_dns_name': lambda _: True,
                '_singbox_version': lambda: portal.ANYTLS_MIN_SINGBOX,
                'managed_reserved_ports': lambda m, d, *a, **kw: portal.managed_reserved_ports(m, d, *a, awg_meta_path=missing_awg, **kw),
                'pick_tuic_port': wrapped_pick,
                '_systemd_state': lambda _: 'inactive',
                '_systemd_service_snapshot': lambda _: {'active': 'inactive', 'enabled': 'disabled'},
                '_restore_systemd_service_state': lambda *a: True,
                'apply_anytls_config': mock.Mock(),
                'save_data': mock.Mock(),
                'regenerate_page': mock.Mock(),
                'firewall_port': mock.Mock(return_value=True),
                'close_protocol_port': mock.Mock(return_value=True),
                'unit_suspended': lambda _: False,
                'subprocess': SimpleNamespace(
                    run=lambda *a, **kw: SimpleNamespace(returncode=0, stdout='', stderr=''),
                    SubprocessError=subprocess.SubprocessError,
                ),
            }
            tuic_enable = _extract_portal_func('_apply_tuic_enable', t_ns)
            h_tuic = SimpleNamespace(_vmess_certificate=lambda *a: ('cert.pem', 'key.pem', 'node76.example.com'))
            cfg = tuic_enable(h_tuic)
            self.assertEqual(seen_hop.get('range'), (41000, 49990))
            self.assertTrue(49991 <= cfg['port'] <= 49999)

            # 6) _manage_proxy_operation 拒绝手动指定落入自定义跳跃区间的端口
            gost_bin = root / 'gost'
            gost_bin.write_bytes(b'x')

            def fake_path_proxy(v):
                if str(v) == '/usr/local/bin/gost':
                    return gost_bin
                return fake_path(v)

            p_ns = {
                'Path': fake_path_proxy,
                'gost_operation_lock': threading.RLock(),
                'gost_owned': lambda: True,
                'data': {'proxy_services': [], 'port': 18080},
                'data_lock': threading.RLock(),
                'portal_path': root / 'etc/hysteria/portal.json',
                'meta_path': root / 'etc/hysteria/client_meta.json',
                'read_meta_file': lambda _: {'listen_port': 14444, 'hop_port_range': '41000-49990'},
                'managed_reserved_ports': lambda m, d, *a, **kw: portal.managed_reserved_ports(m, d, *a, awg_meta_path=missing_awg, **kw),
                '_listening_ports': lambda: set(),
                '_read_xray_json': lambda *a: None,
                'save_data': mock.Mock(),
                'reload_gost': mock.Mock(),
                'firewall_port': mock.Mock(return_value=True),
                'regenerate_page': mock.Mock(),
            }
            proxy_op = _extract_portal_func('_manage_proxy_operation', p_ns)
            code, body = proxy_op(SimpleNamespace(), 'create', {'protocol': 'socks5', 'port': 45000})
            self.assertEqual(code, 400, body)
            self.assertIn('跳跃区间', body['error'])

    # ------------------------------------------------------------------ #76-4
    def test_76_04_cert_san_strict_wildcard_and_vmess_cert_nonblock_fifo_and_256k_limit(self):
        """#76-4：certificate_covers_domain 有 SAN 禁回落 CN 且拒过宽通配符；_vmess_certificate 非阻塞防 FIFO 且限 256 KiB。"""
        # 1) 有 SAN 时严格仅匹配 SAN，禁回落 CommonName
        self.assertFalse(portal.certificate_covers_domain('evil.example.com', ['other.example.com'], 'evil.example.com'))
        self.assertTrue(portal.certificate_covers_domain('other.example.com', ['other.example.com'], 'evil.example.com'))
        # 无 SAN（空列表或仅空白）才回落 CommonName
        self.assertTrue(portal.certificate_covers_domain('cn-only.example.com', [], 'cn-only.example.com'))
        self.assertTrue(portal.certificate_covers_domain('cn-only.example.com', ['   ', 123], 'cn-only.example.com'))

        # 2) 拒绝 *.com / *. / *..example.com / 多级子域匹配
        for domain, pat in (
            ('victim.com', '*.com'),
            ('a.b', '*.'),
            ('a.example.com', '*..example.com'),
            ('a.example.com', '*.example..com'),
            ('a.example.com', '*.-bad.com'),
            ('a.b.example.com', '*.example.com'),
            ('example.com', '*.example.com'),
        ):
            self.assertFalse(
                portal.certificate_covers_domain(domain, [pat]),
                f'不应放行 domain={domain!r} 匹配 pattern={pat!r}',
            )
        self.assertTrue(portal.certificate_covers_domain('node1.example.com', ['*.example.com']))

        # 3) _vmess_certificate 读证书链：O_NONBLOCK + S_ISREG + 256 KiB 上限 + finally 关 fd
        with tempfile.TemporaryDirectory(prefix='hy2-b76-04-') as td:
            root = Path(td)
            valid_cert = root / 'fullchain.pem'
            valid_cert.write_text(
                '-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n'
                '-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n',
                encoding='utf-8',
            )
            big_cert = root / 'big.pem'
            big_cert.write_text(
                '-----BEGIN CERTIFICATE-----\n' + ('A' * (257 * 1024)) + '\n-----END CERTIFICATE-----\n'
                '-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n',
                encoding='utf-8',
            )
            key_file = root / 'privkey.pem'
            key_file.write_text('key', encoding='utf-8')

            def fake_openssl(cmd, **kw):
                if '-checkend' in cmd:
                    return SimpleNamespace(returncode=0, stdout='', stderr='')
                if '-startdate' in cmd:
                    return SimpleNamespace(returncode=0, stdout='notBefore=Jan  1 00:00:00 2020 GMT\n', stderr='')
                raise AssertionError(cmd)

            def prepare_vmess_cert(cert_path, extra_ns=None):
                ns = {
                    '_resolve_live_cert': lambda *a: (cert_path, 'node.example.com', ['node.example.com'], False),
                    '_find_cert_key': lambda *a: key_file,
                    'subprocess': SimpleNamespace(run=fake_openssl),
                }
                if extra_ns:
                    ns.update(extra_ns)
                return _extract_portal_func('_vmess_certificate', ns)

            def call_vmess_cert(cert_path, extra_ns=None):
                return prepare_vmess_cert(cert_path, extra_ns)(SimpleNamespace(), 'node.example.com', 'VMess')

            # 3a) 正常 2 链常规文件通过
            got_c, got_k, got_sni = call_vmess_cert(valid_cert)
            self.assertEqual((got_c, got_k, got_sni), (str(valid_cert), str(key_file), 'node.example.com'))

            # 3b) 超过 256 KiB 必须被拒绝
            with self.assertRaisesRegex(RuntimeError, '256 KiB'):
                call_vmess_cert(big_cert)

            # 3c) 跨平台模拟 FIFO（S_IFIFO）：核验 O_NONBLOCK 传参、立即拒绝且 os.close 必被调用
            closed_fds = []
            open_flags_seen = []

            class _FakeOs:
                O_RDONLY = os.O_RDONLY
                O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0x800)

                @staticmethod
                def open(path, flags):
                    open_flags_seen.append(flags)
                    return 777

                @staticmethod
                def fstat(fd):
                    return SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=0)

                @staticmethod
                def read(fd, n):
                    raise AssertionError('对 FIFO 绝不得调用 os.read')

                @staticmethod
                def close(fd):
                    closed_fds.append(fd)

            with self.assertRaisesRegex(RuntimeError, '不是常规文件'):
                call_vmess_cert(valid_cert, extra_ns={'os': _FakeOs})
            self.assertEqual(closed_fds, [777], '拒绝 FIFO 后必须在 finally 关闭文件描述符')
            self.assertTrue(open_flags_seen and (open_flags_seen[0] & _FakeOs.O_NONBLOCK), '必须传 O_NONBLOCK')

            # 3d) Linux 真机真实 os.mkfifo 毫秒级拒读验证（含 TOCTOU 放行 is_file 绕过场景）
            if hasattr(os, 'mkfifo'):
                fifo = root / 'trap.fifo'
                os.mkfifo(fifo)
                # 计时只覆盖真实证书读取，排除遍历、复制和编译门户语法树的耗时。
                read_cert = prepare_vmess_cert(fifo)
                fd_dir = Path('/proc/self/fd')
                before_fds = len(list(fd_dir.iterdir())) if fd_dir.is_dir() else 0
                with mock.patch.object(Path, 'is_file', return_value=True):
                    t0 = time.monotonic()
                    with self.assertRaisesRegex(RuntimeError, '不是常规文件'):
                        read_cert(SimpleNamespace(), 'node.example.com', 'VMess')
                    elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0, f'真实 FIFO 读盘疑似阻塞耗时 {elapsed:.2f}s')
                if fd_dir.is_dir():
                    after_fds = len(list(fd_dir.iterdir()))
                    self.assertLessEqual(after_fds, before_fds, '拒绝真实 FIFO 后发生文件描述符泄漏')

    # ------------------------------------------------------------------ #76-5
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_76_05_awgctl_rejects_non_array_peers_and_empty_obfs_without_overwriting_conf(self):
        """#76-5：awgctl render_server_config 遇非数组 .peers 或空混淆参数必报错且不覆写 awg0.conf，自检收紧为纯数字。"""
        fn_render = _extract_sh_func(AWGCTL_SRC, 'render_server_config')
        fn_install = _extract_sh_func(AWGCTL_SRC, 'cmd_install')
        self.assertIn(
            'if (.peers == null) then empty elif (.peers | type) == "array" then .peers[] else error("peers not array") end',
            fn_render,
            'render_server_config 必须对非数组 .peers 显式报错，绝不可静默清空现役客户端',
        )
        self.assertIn('select(type=="object"', fn_render)
        self.assertIn("grep -cE '^(S[1-4]|H[1-4]) = [0-9]+$'", fn_install)

        with tempfile.TemporaryDirectory(prefix='hy2-b76-05-') as td:
            t = Path(td)
            lib = t / 'awgctl-lib.sh'
            lib.write_bytes(AWGCTL_SRC[:AWGCTL_SRC.rfind('\nmain "$@"')].encode('utf-8'))
            awg_dir = t / 'awg'
            awg_dir.mkdir()
            meta = awg_dir / 'awg_meta.json'
            peers = awg_dir / 'awg_peers.json'
            conf = awg_dir / 'awg0.conf'
            orig_conf = '[Interface]\nPrivateKey = KEEP_ORIG\n[Peer]\nPublicKey = KEEP_PEER\n'
            conf.write_text(orig_conf, encoding='utf-8')

            # 1) 跨平台真 Bash：空混淆参数（缺 S1）必报错且不覆写原 awg0.conf（不依赖 jq）
            r_empty_obfs = _run_shell(BASH_BIN, f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_META_FILE="{_to_posix(meta)}"
AWG_PEERS_FILE="{_to_posix(peers)}"
AWG_CONFIG="{_to_posix(conf)}"
require_jq() {{ :; }}
detect_wan_iface() {{ echo eth0; }}
meta_get() {{
    case "$1" in
        line) echo "3" ;; port) echo "52341" ;;
        server_private_key) echo "FAKE-PRIV" ;; HeaderProtectionKey) echo "FAKE-HP" ;;
        Jc) echo "5" ;; Jmin) echo "8" ;; Jmax) echo "80" ;;
        S1) echo "" ;; S2) echo "41" ;; S3) echo "37" ;; S4) echo "20" ;;
        H1) echo "100000" ;; H2) echo "200000" ;; H3) echo "300000" ;; H4) echo "400000" ;;
        *) echo "" ;;
    esac
}}
render_server_config
''')
            self.assertNotEqual(r_empty_obfs.returncode, 0, '缺失 S1 混淆参数竟未报错！')
            self.assertEqual(conf.read_text(encoding='utf-8'), orig_conf, '缺混淆参数时绝不得覆写原 awg0.conf')

            # 2) 真 jq 端到端行为验证（Linux / CI / 瑞典测试机全量执行）
            if shutil.which('jq'):
                good_meta = {
                    'line': '3', 'port': '52341', 'server_private_key': 'FAKE-PRIV',
                    'HeaderProtectionKey': 'FAKE-HP',
                    'Jc': '5', 'Jmin': '8', 'Jmax': '80',
                    'S1': '23', 'S2': '41', 'S3': '37', 'S4': '20',
                    'H1': '100000', 'H2': '200000', 'H3': '300000', 'H4': '400000',
                }
                meta.write_text(json.dumps(good_meta), encoding='utf-8')
                for bad_peers in ('{"peers":"bad"}', '{"peers":{}}', '{"peers":123}'):
                    with self.subTest(bad_peers=bad_peers):
                        peers.write_text(bad_peers, encoding='utf-8')
                        conf.write_text(orig_conf, encoding='utf-8')
                        r = _run_shell(BASH_BIN, f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_META_FILE="{_to_posix(meta)}"
AWG_PEERS_FILE="{_to_posix(peers)}"
AWG_CONFIG="{_to_posix(conf)}"
detect_wan_iface() {{ echo eth0; }}
render_server_config
''')
                        self.assertNotEqual(r.returncode, 0, f'非数组 peers={bad_peers} 竟未报错！')
                        self.assertEqual(conf.read_text(encoding='utf-8'), orig_conf, '报错时绝不得覆写原 awg0.conf')

                meta.write_text(json.dumps(good_meta), encoding='utf-8')
                peers.write_text('{"peers":null}', encoding='utf-8')
                r_ok = _run_shell(BASH_BIN, f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_META_FILE="{_to_posix(meta)}"
AWG_PEERS_FILE="{_to_posix(peers)}"
AWG_CONFIG="{_to_posix(conf)}"
detect_wan_iface() {{ echo eth0; }}
render_server_config
''')
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
                self.assertIn('S1 = 23', conf.read_text(encoding='utf-8'))

    # ------------------------------------------------------------------ #76-6
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_76_06_awg_transaction_restore_cleans_link_and_rules_and_install_client_tuic_hop_guards(self):
        """#76-6：awg_transaction_restore 清残留接口与 11 条规则防 File exists，cmd_install 校验 --client 并避让 TUIC/跳跃区间。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b76-06-') as td:
            t = Path(td)
            lib = t / 'awgctl-lib.sh'
            lib.write_bytes(AWGCTL_SRC[:AWGCTL_SRC.rfind('\nmain "$@"')].encode('utf-8'))
            awg_dir = t / 'awg'
            awg_dir.mkdir()
            svc = t / 'amneziawg-server.service'
            svc.write_text('[Unit]\n', encoding='utf-8')
            conf = awg_dir / 'awg0.conf'
            conf.write_text('old-working\n', encoding='utf-8')
            meta = awg_dir / 'awg_meta.json'
            meta.write_text('{}\n', encoding='utf-8')
            peers = awg_dir / 'awg_peers.json'
            peers.write_text('{"peers":[]}\n', encoding='utf-8')
            quick_bin = t / 'awg-quick'
            quick_bin.write_text('#!/bin/sh\nexit 1\n', encoding='utf-8')
            quick_bin.chmod(0o755)

            # 1) 已有安装回滚：模拟残留 awg0 接口与 11 条防火墙规则，restart 在接口未删时模拟 File exists 报错
            r_tx = _run_shell(BASH_BIN, f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_LINK="awg0"
AWG_SUBNET="10.66.66"
AWG_CONFIG="{_to_posix(conf)}"
AWG_META_FILE="{_to_posix(meta)}"
AWG_PEERS_FILE="{_to_posix(peers)}"
AWG_SERVICE="{_to_posix(svc)}"
AWG_VERSION_FILE="$AWG_DIR/binaries.VERSION"
AWG_GO_BIN="{_to_posix(t / 'bin-go')}"
AWG_BIN="{_to_posix(t / 'bin-awg')}"
AWG_QUICK_BIN="{_to_posix(quick_bin)}"
touch "$AWG_VERSION_FILE" "$AWG_GO_BIN" "$AWG_BIN"
LINK_EXISTS=1
declare -a FWD_RULES=(
    "-i awg0 -j ACCEPT"
    "-i awg0 ! -o awg0 -d 10.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 172.16.0.0/12 -j DROP"
    "-i awg0 ! -o awg0 -d 192.168.0.0/16 -j DROP"
    "-i awg0 ! -o awg0 -d 169.254.0.0/16 -j DROP"
    "-i awg0 ! -o awg0 -d 100.64.0.0/10 -j DROP"
    "-i awg0 ! -o awg0 -d 127.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 0.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 198.18.0.0/15 -j DROP"
    "-o awg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
)
declare -a IN_RULES=("-i awg0 -m conntrack --ctstate NEW -j DROP")
declare -a NAT_RULES=("-s 10.66.66.0/24 ! -o awg0 -j MASQUERADE")
ip() {{
    if [[ "$1" == "link" && "$2" == "show" ]]; then [[ "$LINK_EXISTS" == "1" ]]; return $?; fi
    if [[ "$1" == "link" && "$2" == "delete" ]]; then LINK_EXISTS=0; return 0; fi
    return 0
}}
iptables() {{
    local tbl="filter" op="" chain="" rule="" i
    if [[ "${{1:-}}" == "-t" ]]; then tbl="$2"; shift 2; fi
    op="$1"; chain="$2"; shift 2; rule="$*"
    if [[ "$op" != "-D" ]]; then return 1; fi
    if [[ "$tbl" == "filter" && "$chain" == "FORWARD" ]]; then
        for i in "${{!FWD_RULES[@]}}"; do
            if [[ "${{FWD_RULES[$i]}}" == "$rule" ]]; then unset 'FWD_RULES[i]'; FWD_RULES=("${{FWD_RULES[@]}}"); return 0; fi
        done; return 1
    elif [[ "$tbl" == "filter" && "$chain" == "INPUT" ]]; then
        for i in "${{!IN_RULES[@]}}"; do
            if [[ "${{IN_RULES[$i]}}" == "$rule" ]]; then unset 'IN_RULES[i]'; IN_RULES=("${{IN_RULES[@]}}"); return 0; fi
        done; return 1
    elif [[ "$tbl" == "nat" && "$chain" == "POSTROUTING" ]]; then
        for i in "${{!NAT_RULES[@]}}"; do
            if [[ "${{NAT_RULES[$i]}}" == "$rule" ]]; then unset 'NAT_RULES[i]'; NAT_RULES=("${{NAT_RULES[@]}}"); return 0; fi
        done; return 1
    fi
    return 1
}}
command() {{
    if [[ "$1" == "-v" ]]; then case "$2" in ip|iptables) return 0 ;; esac; fi
    builtin command "$@"
}}
STATE_ACTIVE=active
STATE_ENABLED=enabled
systemctl() {{
    case "$*" in
        'is-active amneziawg-server') printf '%s' "$STATE_ACTIVE" ;;
        'is-enabled amneziawg-server') printf '%s' "$STATE_ENABLED" ;;
        'restart amneziawg-server')
            if [[ "$LINK_EXISTS" == "1" ]]; then echo "RTNETLINK answers: File exists" >&2; return 1; fi
            if [[ "${{#FWD_RULES[@]}}" -ne 0 || "${{#IN_RULES[@]}}" -ne 0 || "${{#NAT_RULES[@]}}" -ne 0 ]]; then echo "RULES_LEAKED" >&2; return 1; fi
            STATE_ACTIVE=active; return 0 ;;
        *) return 0 ;;
    esac
}}
awg_transaction_snapshot
printf 'broken\n' > "$AWG_CONFIG"
awg_transaction_restore
[[ "$LINK_EXISTS" == "0" && "${{#FWD_RULES[@]}}" -eq 0 && "${{#IN_RULES[@]}}" -eq 0 && "${{#NAT_RULES[@]}}" -eq 0 ]]
echo "TX_CLEAN_RESTORE_OK"
''')
            self.assertEqual(r_tx.returncode, 0, r_tx.stdout + '\n' + r_tx.stderr)
            self.assertIn('TX_CLEAN_RESTORE_OK', r_tx.stdout)

            # 1b) 首次安装失败回滚（unit_absent=1）：同样必须清理残留 awg0 接口与全部 11 条防火墙规则
            r_fresh = _run_shell(BASH_BIN, f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(t / 'fresh_awg')}"
AWG_LINK="awg0"
AWG_SUBNET="10.66.66"
AWG_CONFIG="$AWG_DIR/awg0.conf"
AWG_META_FILE="$AWG_DIR/awg_meta.json"
AWG_PEERS_FILE="$AWG_DIR/awg_peers.json"
AWG_SERVICE="{_to_posix(t / 'fresh.service')}"
AWG_VERSION_FILE="$AWG_DIR/binaries.VERSION"
AWG_GO_BIN="{_to_posix(t / 'f-go')}"
AWG_BIN="{_to_posix(t / 'f-awg')}"
AWG_QUICK_BIN="{_to_posix(t / 'f-quick-missing')}"
LINK_EXISTS=1
declare -a FWD_RULES=(
    "-i awg0 -j ACCEPT"
    "-i awg0 ! -o awg0 -d 10.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 172.16.0.0/12 -j DROP"
    "-i awg0 ! -o awg0 -d 192.168.0.0/16 -j DROP"
    "-i awg0 ! -o awg0 -d 169.254.0.0/16 -j DROP"
    "-i awg0 ! -o awg0 -d 100.64.0.0/10 -j DROP"
    "-i awg0 ! -o awg0 -d 127.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 0.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 198.18.0.0/15 -j DROP"
    "-o awg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
)
declare -a IN_RULES=("-i awg0 -m conntrack --ctstate NEW -j DROP")
declare -a NAT_RULES=("-s 10.66.66.0/24 ! -o awg0 -j MASQUERADE")
ip() {{
    if [[ "$1" == "link" && "$2" == "show" ]]; then [[ "$LINK_EXISTS" == "1" ]]; return $?; fi
    if [[ "$1" == "link" && "$2" == "delete" ]]; then LINK_EXISTS=0; return 0; fi
    return 0
}}
iptables() {{
    local tbl="filter" op="" chain="" rule="" i
    if [[ "${{1:-}}" == "-t" ]]; then tbl="$2"; shift 2; fi
    op="$1"; chain="$2"; shift 2; rule="$*"
    if [[ "$op" != "-D" ]]; then return 1; fi
    if [[ "$tbl" == "filter" && "$chain" == "FORWARD" ]]; then
        for i in "${{!FWD_RULES[@]}}"; do
            if [[ "${{FWD_RULES[$i]}}" == "$rule" ]]; then unset 'FWD_RULES[i]'; FWD_RULES=("${{FWD_RULES[@]}}"); return 0; fi
        done; return 1
    elif [[ "$tbl" == "filter" && "$chain" == "INPUT" ]]; then
        for i in "${{!IN_RULES[@]}}"; do
            if [[ "${{IN_RULES[$i]}}" == "$rule" ]]; then unset 'IN_RULES[i]'; IN_RULES=("${{IN_RULES[@]}}"); return 0; fi
        done; return 1
    elif [[ "$tbl" == "nat" && "$chain" == "POSTROUTING" ]]; then
        for i in "${{!NAT_RULES[@]}}"; do
            if [[ "${{NAT_RULES[$i]}}" == "$rule" ]]; then unset 'NAT_RULES[i]'; NAT_RULES=("${{NAT_RULES[@]}}"); return 0; fi
        done; return 1
    fi
    return 1
}}
command() {{
    if [[ "$1" == "-v" ]]; then case "$2" in ip|iptables) return 0 ;; esac; fi
    builtin command "$@"
}}
systemctl() {{
    case "$*" in
        'is-active amneziawg-server') printf 'inactive' ;;
        'is-enabled amneziawg-server') printf 'not-found' ;;
        *) return 0 ;;
    esac
}}
awg_transaction_snapshot
mkdir -p "$AWG_DIR"
printf 'new\n' > "$AWG_CONFIG"
printf '[Unit]\n' > "$AWG_SERVICE"
awg_transaction_restore
[[ "$LINK_EXISTS" == "0" && "${{#FWD_RULES[@]}}" -eq 0 && "${{#IN_RULES[@]}}" -eq 0 && "${{#NAT_RULES[@]}}" -eq 0 && ! -e "$AWG_SERVICE" ]]
echo "TX_FRESH_CLEAN_OK"
''')
            self.assertEqual(r_fresh.returncode, 0, r_fresh.stdout + '\n' + r_fresh.stderr)
            self.assertIn('TX_FRESH_CLEAN_OK', r_fresh.stdout)

            # 2) --client 名称拒绝前导 - 与 . / ..；pick_port 与 cmd_install 避开 TUIC 与自定义跳跃区间
            hy2_meta = t / 'client_meta.json'
            hy2_portal = t / 'portal.json'
            hy2_meta.write_text(json.dumps({'listen_port': 55001, 'hop_port_range': '55002-55008'}), encoding='utf-8')
            hy2_portal.write_text(json.dumps({'tuic_config': {'enabled': True, 'port': 55009}}), encoding='utf-8')
            py_exe = _to_posix(Path(sys.executable))
            jq_fallback = '' if shutil.which('jq') else f'''
jq() {{
    local expr="$2" file="$3"
    "{py_exe}" -c '
import json, sys
expr, path = sys.argv[1], sys.argv[2]
obj = json.loads(open(path, "r", encoding="utf-8").read())
if "listen_port" in expr:
    print(obj.get("listen_port", ""))
elif "hop_port_range" in expr:
    print(obj.get("hop_port_range", ""))
elif "tuic_config" in expr:
    print((obj.get("tuic_config") or {{}}).get("port", ""))
' "$expr" "$file"
}}
'''
            py3_shim = '' if shutil.which('python3') else f'python3() {{ "{py_exe}" "$@"; }}\n'

            r_guard = _run_shell(BASH_BIN, f'''set -euo pipefail
source "{_to_posix(lib)}"
{py3_shim}{jq_fallback}
HY2_CLIENT_META_FILE="{_to_posix(hy2_meta)}"
HY2_PORTAL_FILE="{_to_posix(hy2_portal)}"
require_root() {{ :; }}
command() {{
    if [[ "$1" == "-v" ]]; then case "$2" in ip|iptables|jq|python3) return 0 ;; esac; fi
    builtin command "$@"
}}
# a) --client -evil 与 .hidden 必须被拒
if ( cmd_install --client -evil --port 55010 2>/dev/null ); then echo "BAD_CLIENT_DASH"; exit 11; fi
if ( cmd_install --client .hidden --port 55010 2>/dev/null ); then echo "BAD_CLIENT_DOT"; exit 12; fi
# b) pick_port 在 55001-55010 仅剩 55010（55001 Hy2, 55002-55008 hop, 55009 TUIC）
ss() {{ echo ""; }}
AWG_PORT_MIN=55001
AWG_PORT_MAX=55010
GOT_PORT="$(pick_port 55001)"
[[ "$GOT_PORT" == "55010" ]] || {{ echo "BAD_PICK=$GOT_PORT"; exit 13; }}
# c) cmd_install 显式 --port 撞 TUIC 或自定义跳跃区间必拒
if ( cmd_install --port 55009 2>/dev/null ); then echo "TUIC_PORT_ALLOWED"; exit 14; fi
if ( cmd_install --port 55005 2>/dev/null ); then echo "HOP_PORT_ALLOWED"; exit 15; fi
echo "AWG_INSTALL_GUARDS_OK"
''')
            self.assertEqual(r_guard.returncode, 0, r_guard.stdout + '\n' + r_guard.stderr)
            self.assertIn('AWG_INSTALL_GUARDS_OK', r_guard.stdout)

    # ------------------------------------------------------------------ #76-7
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh')
    def test_76_07_reinstall_same_source_route_peer_cidr_scope_global_and_dhcp_mode(self):
        """#76-7：reinstall-debian13.sh 同源提取主路由与网关、兼容 peer 点对点掩码与 scope global，且 --net dhcp 不误阻断。"""
        # 1) 验证保留单行契约
        iface_line = next(ln for ln in REINSTALL_SRC.splitlines() if ln.startswith('MAIN_IFACE='))
        gate_line = next(ln for ln in REINSTALL_SRC.splitlines() if ln.startswith('MAIN_GATE='))
        self.assertIn('$i=="dev"', iface_line.replace(' ', ''))
        self.assertIn('$i=="via"', gate_line.replace(' ', ''))

        # 提取第 3 步网络提取代码段
        step3_start = REINSTALL_SRC.index('MAIN_IFACE=')
        step3_end = REINSTALL_SRC.index('# ── 第 4 步：磁盘体检', step3_start)
        step3_block = REINSTALL_SRC[step3_start:step3_end]
        helpers = (
            _extract_sh_func(REINSTALL_SRC, 'valid_iface')
            + _extract_sh_func(REINSTALL_SRC, 'valid_ipv4')
            + _extract_sh_func(REINSTALL_SRC, 'valid_cidr')
        )

        # 2) 双默认路由（无 via 的 tun0 在前，带 via 的 ens3 在后）+ peer 点对点掩码 + scope link 干扰行
        r_peer = _run_shell(SH_BIN, f'''set -eu
c_c=""; c_0=""
ok() {{ printf 'OK:%s\\n' "$*"; }}
warn() {{ printf 'WARN:%s\\n' "$*"; }}
die() {{ printf 'DIE:%s\\n' "$*" >&2; exit 42; }}
{helpers}
ip() {{
    if [ "$1" = "route" ]; then
        printf 'default dev tun0 scope link\\n'
        printf 'default via 10.0.0.1 dev ens3 proto static metric 100\\n'
        printf 'default via 10.99.0.1 dev eth1 metric 200\\n'
        return 0
    fi
    if [ "$1" = "-4" ] && [ "$2" = "addr" ]; then
        printf '    inet 169.254.1.2/16 scope link ens3\\n'
        printf '    inet 203.0.113.10 peer 10.0.0.1/32 scope global ens3\\n'
        return 0
    fi
    return 1
}}
NET_MODE="static"
{step3_block}
printf 'RES=%s|%s|%s|%s\\n' "$MAIN_IFACE" "$MAIN_IP" "$MAIN_GATE" "$CIDR_NUM"
''')
        self.assertEqual(r_peer.returncode, 0, r_peer.stdout + '\n' + r_peer.stderr)
        self.assertIn('RES=ens3|203.0.113.10|10.0.0.1|32', r_peer.stdout)

        # 3) peer 无掩码时默认回落 32
        r_p32 = _run_shell(SH_BIN, f'''set -eu
c_c=""; c_0=""
ok() {{ :; }}; warn() {{ :; }}; die() {{ printf 'DIE:%s\\n' "$*" >&2; exit 42; }}
{helpers}
ip() {{
    if [ "$1" = "route" ]; then printf 'default via 10.0.0.1 dev ens3\\n'; return 0; fi
    printf '    inet 203.0.113.20 peer 10.0.0.1 scope global ens3\\n'
}}
NET_MODE="static"
{step3_block}
printf 'RES=%s|%s\\n' "$MAIN_IP" "$CIDR_NUM"
''')
        self.assertEqual(r_p32.returncode, 0, r_p32.stdout + '\n' + r_p32.stderr)
        self.assertIn('RES=203.0.113.20|32', r_p32.stdout)

        # 4) --net dhcp 无默认路由时不得 die 阻断
        r_dhcp = _run_shell(SH_BIN, f'''set -eu
c_c=""; c_0=""
ok() {{ printf 'OK:%s\\n' "$*"; }}; warn() {{ printf 'WARN:%s\\n' "$*"; }}; die() {{ printf 'DIE:%s\\n' "$*" >&2; exit 42; }}
{helpers}
ip() {{ return 0; }}
NET_MODE="dhcp"
{step3_block}
echo "DHCP_PASSED"
''')
        self.assertEqual(r_dhcp.returncode, 0, r_dhcp.stdout + '\n' + r_dhcp.stderr)
        self.assertIn('DHCP_PASSED', r_dhcp.stdout)

    # ------------------------------------------------------------------ #76-8
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh')
    def test_76_08_reinstall_download_curl_codes_busybox_wget_schemes_and_scoped_disk_release_wipe(self):
        """#76-8：扩展 curl 安全码、拒 BusyBox wget 降级、GNU wget 拦 ftp:// 与 //、限定目标盘 release_disk 与 wipe_disk 不吞错。"""
        fn_valid = _extract_sh_func(REINSTALL_SRC, 'installnet_looks_valid')
        fn_dl = _extract_sh_func(REINSTALL_SRC, 'download_installnet')
        fn_rel = _extract_sh_func(REINSTALL_SRC, 'release_disk')
        fn_wipe = _extract_sh_func(REINSTALL_SRC, 'wipe_disk')
        fn_dd = _extract_sh_func(REINSTALL_SRC, 'disk_devices')
        fn_dm = _extract_sh_func(REINSTALL_SRC, 'disk_mounts')

        # 1) 源码严禁全局拆毁整机磁盘栈命令
        for forbidden in ('swapoff -a', 'vgchange -an', 'mdadm --stop --scan', 'dmsetup remove_all'):
            self.assertNotIn(forbidden, fn_rel, f'release_disk 不得再包含全局破坏命令 {forbidden}')
        self.assertIn('1|35|47|51|58|60|63|77|83|53|54|59|66|80|90|91|98', fn_dl)

        # 2) curl 退码 53/54/59/66/80/90/91/98 严禁对同源跌落至 wget
        for sec_rc in (53, 54, 59, 66, 80, 90, 91, 98):
            with self.subTest(curl_rc=sec_rc), tempfile.TemporaryDirectory(prefix='hy2-b76-08c-') as td:
                t = Path(td)
                wlog = t / 'wget.log'
                r = _run_shell(SH_BIN, f'''set -u
IN_FILE="{_to_posix(t / 'InstallNET.sh')}"
INSTALLNET_URL="https://primary.example.com/InstallNET.sh"
INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"
curl() {{
    case "$*" in
        *primary.example.com*) return {sec_rc} ;;
        *) return 7 ;;
    esac
}}
wget() {{
    for _a; do _last="$_a"; done
    printf '%s\\n' "$_last" >> "{_to_posix(wlog)}"
    return 4
}}
{fn_valid}{fn_dl}
download_installnet || true
''')
                self.assertEqual(r.returncode, 0, r.stderr)
                logged = wlog.read_text(encoding='utf-8') if wlog.exists() else ''
                self.assertNotIn('primary.example.com', logged, f'curl 安全码 {sec_rc} 竟跌落至同源 wget')
                self.assertIn('mirror.example.com', logged, '主源安全拒绝后仍应允许尝试镜像源')

        # 3) 外部 BusyBox wget 拒绝静默降级 + 外部 GNU wget 拦截 ftp:// / file:// / //
        if os.name != 'nt':
            with tempfile.TemporaryDirectory(prefix='hy2-b76-08w-') as td:
                t = Path(td)
                bb_dir = t / 'bb'
                bb_dir.mkdir()
                bb_wget = bb_dir / 'wget'
                bb_wget.write_text(
                    '#!/bin/sh\n'
                    'if [ "$1" = "--help" ]; then echo "BusyBox v1.36.1 multi-call binary"; exit 0; fi\n'
                    'echo "BUSYBOX_RAN" >&2\n'
                    'exit 0\n',
                    encoding='utf-8',
                )
                bb_wget.chmod(0o755)
                r_bb = _run_shell(SH_BIN, f'''set -u
PATH="{_to_posix(bb_dir)}:$PATH"
IN_FILE="{_to_posix(t / 'InstallNET.sh')}"
INSTALLNET_URL="https://primary.example.com/InstallNET.sh"
INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"
curl() {{ return 7; }}
{fn_valid}{fn_dl}
if download_installnet; then echo "BB_ALLOWED"; exit 1; fi
echo "BB_REJECTED"
''')
                self.assertEqual(r_bb.returncode, 0, r_bb.stdout + r_bb.stderr)
                self.assertIn('BB_REJECTED', r_bb.stdout)
                self.assertNotIn('BUSYBOX_RAN', r_bb.stderr, 'BusyBox wget 必须被拒执行')

                gnu_dir = t / 'gnu'
                gnu_dir.mkdir()
                gnu_wget = gnu_dir / 'wget'
                py_exe = str(Path(sys.executable))
                gnu_wget.write_text(
                    '#!/bin/sh\n'
                    'if [ "$1" = "--help" ]; then echo "  --max-redirect=N  --server-response  --no-verbose"; exit 0; fi\n'
                    'printf "  Location: %s\\r\\n" "$TEST_LOC" >&2\n'
                    f'"{py_exe}" -c "import sys; sys.stdout.buffer.write(b\'#!/bin/bash\\n\' + b\'#\' * 60000)"\n'
                    'exit 0\n',
                    encoding='utf-8',
                )
                gnu_wget.chmod(0o755)
                for loc, should_pass in (
                    ('ftp://evil.example.com/p.sh', False),
                    ('ftps://evil.example.com/p.sh', False),
                    ('file:///etc/passwd', False),
                    ('//evil.example.com/p.sh', False),
                    ('https://cdn.jsdelivr.net/gh/ok.sh', True),
                    ('/relative/ok.sh', True),
                ):
                    with self.subTest(location=loc):
                        r_loc = _run_shell(SH_BIN, f'''set -u
PATH="{_to_posix(gnu_dir)}:$PATH"
IN_FILE="{_to_posix(t / 'InstallNET.sh')}"
INSTALLNET_URL="https://primary.example.com/InstallNET.sh"
INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"
curl() {{ return 7; }}
{fn_valid}{fn_dl}
download_installnet; echo "RC=$?"
''', env={'TEST_LOC': loc})
                        self.assertIn('RC=0' if should_pass else 'RC=1', r_loc.stdout, r_loc.stdout + r_loc.stderr)

        # 4) release_disk 仅动 /dev/vdb，绝不动 /dev/vda；wipe_disk 失败返回非零
        with tempfile.TemporaryDirectory(prefix='hy2-b76-08d-') as td:
            t = Path(td)
            swaps = t / 'swaps'
            swaps.write_text(
                'Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n'
                '/dev/vda2                               partition\t1048572\t0\t-2\n'
                '/dev/vdb1                               partition\t1048572\t0\t-3\n',
                encoding='utf-8',
            )
            ops_log = t / 'ops.log'
            r_rel = _run_shell(SH_BIN, f'''set -eu
PROC_SWAPS="{_to_posix(swaps)}"
LOG="{_to_posix(ops_log)}"
sleep() {{ :; }}
umount() {{ printf 'umount:%s\\n' "$*" >> "$LOG"; return 0; }}
swapoff() {{ printf 'swapoff:%s\\n' "$*" >> "$LOG"; return 0; }}
lvchange() {{ printf 'lvchange:%s\\n' "$*" >> "$LOG"; return 0; }}
cryptsetup() {{ printf 'cryptsetup:%s\\n' "$*" >> "$LOG"; return 0; }}
mdadm() {{ printf 'mdadm:%s\\n' "$*" >> "$LOG"; return 0; }}
dmsetup() {{ printf 'dmsetup:%s\\n' "$*" >> "$LOG"; return 0; }}
lsblk() {{
    # 仅返回目标盘 /dev/vdb 下的子持有人
    if [ "$3" = "/dev/vdb" ]; then
        printf '/dev/vdb disk\\n/dev/vdb2 part\\n/dev/md0 raid1\\n/dev/mapper/vgdata-lv0 lvm\\n/dev/mapper/crypt_b crypt\\n'
    fi
    return 0
}}
command() {{
    if [ "$1" = "-v" ]; then return 0; fi
    return 0
}}
{fn_dd}{fn_dm}{fn_rel}{fn_wipe}
release_disk /dev/vdb
# 验证 wipe_disk 全部失败必须返回非零（绝不吞错返 0）
wipefs() {{
    if [ "$1" = "-a" ]; then return 1; fi
    if [ "$1" = "-o" ]; then return 1; fi
    printf 'OFFSET TYPE\\n0x1fe dos\\n'
    return 0
}}
if wipe_disk /dev/vdb; then echo "WIPE_SWALLOWED"; exit 21; fi
echo "DISK_GUARDS_OK"
''')
            self.assertEqual(r_rel.returncode, 0, r_rel.stdout + '\n' + r_rel.stderr)
            self.assertIn('DISK_GUARDS_OK', r_rel.stdout)
            ops = ops_log.read_text(encoding='utf-8')
            self.assertIn('swapoff:/dev/vdb1', ops)
            self.assertNotIn('/dev/vda', ops, f'release_disk /dev/vdb 误触他盘 /dev/vda:\n{ops}')
            self.assertIn('lvchange:-an /dev/mapper/vgdata-lv0', ops)
            self.assertIn('cryptsetup:close /dev/mapper/crypt_b', ops)
            self.assertIn('mdadm:--stop /dev/md0', ops)

    # ------------------------------------------------------------------ #76-9
    def test_76_09_subscription_host_ipv6_ws_path_and_reserved_group_name_self_loop_guards(self):
        """#76-9：_clean_host_scalar 规范化 IPv6 并拒 host:port 与非法字符；ws_path 统一 _clean_ws_path；保留组名加 -node 防自环。"""
        # 1) _clean_host_scalar
        self.assertEqual(portal._clean_host_scalar('[2001:db8::1]'), '2001:db8::1')
        self.assertEqual(portal._clean_host_scalar('2001:db8::1'), '2001:db8::1')
        self.assertEqual(portal._clean_host_scalar('node.example.com'), 'node.example.com')
        for bad_host in (
            'host.example.com:8443', '1.2.3.4:443', '[example.com]', '[1.2.3.4]',
            '[2001:db8::1]:443', '[[2001:db8::1]]', '[2001:db8::1', 'a,b', 'a;b', 'a!b',
        ):
            self.assertEqual(portal._clean_host_scalar(bad_host), '', f'脏主机标量未被拒收: {bad_host!r}')

        # 2) artifacts 面对 [2001:db8::1]、host:port 与保留名 PROXY/DIRECT/REJECT/dns-out/block
        meta_v6 = {'server_name': '[2001:db8::1]', 'public_ip': 'host:8443', 'listen_port': 443, 'auth_password': 'pw'}
        uri_v6, clash_v6, sing_v6 = portal.artifacts(meta_v6)
        self.assertIn('@[2001:db8::1]:443?', uri_v6)
        c_obj = json.loads(clash_v6)
        s_obj = json.loads(sing_v6)
        self.assertEqual(c_obj['proxies'][0]['server'], '2001:db8::1')
        self.assertEqual(s_obj['outbounds'][0]['server'], '2001:db8::1')

        # 仅坏 host:port 时安全回落 localhost
        _, clash_fb, sing_fb = portal.artifacts({'server_name': 'evil:443', 'public_ip': '1.2.3.4:443', 'listen_port': 443, 'auth_password': 'pw'})
        self.assertEqual(json.loads(clash_fb)['proxies'][0]['server'], 'localhost')
        self.assertEqual(json.loads(sing_fb)['outbounds'][0]['server'], 'localhost')

        # 保留组名大小写无关一律追加 -node 打破自环
        base_meta = {'server_name': 'node.example.com', 'public_ip': '203.0.113.9', 'listen_port': 443, 'auth_password': 'pw'}
        vmess_ok = {'domain': 'node.example.com', 'port': 2087, 'ws_path': '/ws_ok'}
        for reserved_name in ('PROXY', 'proxy', 'Direct', 'REJECT', 'dns-out', 'BLOCK'):
            with self.subTest(name=reserved_name):
                _, clash_r, sing_r = portal.artifacts(base_meta, name_override=reserved_name, user_id='u1', vmess=vmess_ok)
                cd = json.loads(clash_r)
                sd = json.loads(sing_r)
                self.assertEqual(cd['proxies'][0]['name'], reserved_name + '-node')
                self.assertNotIn('PROXY', cd['proxy-groups'][0]['proxies'], 'Clash PROXY 组绝不得引用自身导致自环')
                tags = [o['tag'] for o in sd['outbounds']]
                self.assertEqual(len(tags), len(set(tags)), f'Sing-box outbounds 存在重复保留 tag: {tags}')

        # 3) artifacts 与 vmess_uri_for_user 统一复用 _clean_ws_path
        for bad_path in ('no-leading-slash', '/ws?a=1', '/ws#frag', '/ws"x', "/ws'x", '/ws\\x', '/' + 'a' * 129):
            with self.subTest(bad_path=bad_path):
                v_bad = {'domain': 'node.example.com', 'port': 2087, 'ws_path': bad_path}
                self.assertEqual(portal.vmess_uri_for_user(v_bad, 'u1', '203.0.113.9'), '')
                _, c_bad, s_bad = portal.artifacts(base_meta, user_id='u1', vmess=v_bad)
                self.assertEqual([p['type'] for p in json.loads(c_bad)['proxies']], ['hysteria2'])
                self.assertEqual([o['type'] for o in json.loads(s_bad)['outbounds']], ['hysteria2'])
        # 缺省 / 空串回落 '/'
        v_def = portal.vmess_uri_for_user({'domain': 'node.example.com', 'port': 2087, 'ws_path': ''}, 'u1', '203.0.113.9')
        self.assertEqual(json.loads(base64.b64decode(v_def[len('vmess://'):]))['path'], '/')

    # ------------------------------------------------------------------ #76-10
    @unittest.skipUnless(BASH_BIN, '需要可用 GNU Bash')
    def test_76_10_install_deferred_hopping_order_rollback_and_no_undocumented_hy2_env(self):
        """#76-10：延迟端口跳跃、仅在 setup_systemd 成功后回收旧口、启动失败自动回滚且零新增未文档化 HY2_ 环境变量。"""
        # 1) 静态检查未新增未文档化 HY2_* 环境变量
        internal = {'HY2_ARCH', 'HY2_SUB_PORT', 'HY2_SYSTEMD_DIR', 'HY2_CERT_REUSE', 'HY2_LOG_LEVEL_EXPLICIT'}
        used_vars = set(re.findall(r'\$\{(HY2_[A-Z0-9_]+):?-', INSTALL_SRC)) - internal
        missing_doc = sorted(v for v in used_vars if f'`{v}`' not in README_SRC)
        self.assertEqual(missing_doc, [], f'install.sh 引入了未在 README.md 文档化的 HY2_* 变量: {missing_doc}')

        fn_probe = _extract_sh_func(INSTALL_SRC, '_probe_deferred_hopping')
        fn_ports = _extract_sh_func(INSTALL_SRC, 'setup_ports_and_obfs')
        fn_rb = _extract_sh_func(INSTALL_SRC, '_rollback_port_hopping')
        fn_rec = _extract_sh_func(INSTALL_SRC, 'flow_reconfigure')
        fn_setup = _extract_sh_func(INSTALL_SRC, '_run_server_setup')

        common_preamble = '''set -euo pipefail
CYAN=""; GREEN=""; PLAIN=""
log_info() { :; }; log_warn() { :; }; log_err() { :; }; log_step() { :; }
is_valid_port() { [[ "${1:-}" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
check_root() { :; }; check_arch() { :; }; require_installed() { :; }; refuse_if_suspended() { return 0; }
ask_preserve_portal() { :; }; acquire_installer_core_lock() { return 0; }; release_installer_core_lock() { :; }
backup_state_before_reconfigure() { return 0; }; require_systemd_247() { return 0; }
install_dependencies() { :; }; get_public_ip() { :; }; install_binary() { return 0; }
setup_certificates() { return 0; }; show_client_configs() { :; }
port_owner() { :; }
systemctl() { return 1; }
openssl() { printf 'fake-secret-76'; }
iptables() { return 0; }
command() {
    if [[ "$1" == "-v" && "$2" == "iptables" ]]; then return 0; fi
    builtin command "$@"
}
'''

        # 2) flow_reconfigure 中段 generate_server_config（如 portal_ensure_py）失败：零调用跳跃/防火墙/关旧口/启动
        with tempfile.TemporaryDirectory(prefix='hy2-b76-10-') as td:
            t = Path(td)
            meta_f = t / 'client_meta.json'
            meta_f.write_text(json.dumps({'listen_port': 14444, 'subscription_port': 11690, 'hop_port_range': '20000-40000'}), encoding='utf-8')
            ev_log = t / 'events.log'

            def run_reconf(gen_rc: int, sysd_rc: int):
                if ev_log.exists():
                    ev_log.unlink()
                script = (
                    common_preamble
                    + f'''
HY2_DIR="{_to_posix(t)}"
HY2_META_FILE="{_to_posix(meta_f)}"
HY2_CONFIG="{_to_posix(t / 'config.yaml')}"
HY2_PORT=24444
HY2_PASSWORD="fake-password-76"
HY2_NODE_MODE=2
EV="{_to_posix(ev_log)}"
jq() {{
    case "$2" in
        *listen_port*) echo "14444" ;;
        *subscription_port*) echo "11690" ;;
        *hop_port_range*) echo "20000-40000" ;;
        *) echo "" ;;
    esac
}}
clear_all_hopping_rules() {{ echo "clear_hop" >> "$EV"; }}
setup_iptables_port_hopping() {{ echo "hop:$1:$2:$3" >> "$EV"; }}
setup_system_firewall() {{ echo "fw:$1:$2:$3" >> "$EV"; }}
close_replaced_ports() {{ echo "close:$1:$2:$3" >> "$EV"; }}
generate_server_config() {{ echo "gen" >> "$EV"; return {gen_rc}; }}
setup_systemd() {{ echo "sysd" >> "$EV"; return {sysd_rc}; }}
'''
                    + fn_probe + fn_ports + fn_rb + fn_setup + fn_rec
                    + 'flow_reconfigure <<< "y\n\n"\n'
                )
                r = _run_shell(BASH_BIN, script)
                lines = ev_log.read_text(encoding='utf-8').splitlines() if ev_log.exists() else []
                return r, lines

            # 2a) generate_server_config 失败：绝不改跳跃、不动防火墙、不关旧口、不启服务
            r_gen_fail, ev_gen = run_reconf(gen_rc=1, sysd_rc=0)
            self.assertNotEqual(r_gen_fail.returncode, 0)
            self.assertEqual(ev_gen, ['gen'], f'中段失败竟改写了跳跃或防火墙: {ev_gen}')

            # 2b) setup_systemd 失败：不关旧口，且按旧参数 14444 / 20000-40000 自动回滚跳跃规则
            r_sysd_fail, ev_sysd = run_reconf(gen_rc=0, sysd_rc=1)
            self.assertNotEqual(r_sysd_fail.returncode, 0)
            self.assertEqual(
                ev_sysd,
                ['gen', 'fw:24444:20000:40000', 'hop:24444:20000:40000', 'sysd', 'hop:14444:20000:40000'],
                f'setup_systemd 失败时回滚顺序或旧口保护错误: {ev_sysd}',
            )
            self.assertFalse(any(x.startswith('close:') for x in ev_sysd), '启动失败绝不得回收旧端口')

            # 2c) 全部成功：严格先 gen -> fw -> hop -> sysd -> close
            r_ok, ev_ok = run_reconf(gen_rc=0, sysd_rc=0)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(
                ev_ok,
                ['gen', 'fw:24444:20000:40000', 'hop:24444:20000:40000', 'sysd', 'close:14444:11690:20000-40000'],
                f'成功路径顺序错误: {ev_ok}',
            )

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_76_11_portal_version_changelog_and_code_hygiene(self):
        """校验门户版本号 >= 2.89、变更日志第七十六批精确 10 条简体中文及全部改动文件编码与代码卫生。"""
        ver_tuple = tuple(int(x) for x in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 89), f'PORTAL_VERSION 须不低于 2.89，实际: {portal.PORTAL_VERSION}')

        m = re.search(r'(?m)^## [^\n]*(?:第76批|第七十六批)[^\n]*$', CHANGELOG_SRC)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第76批/第七十六批章节标题')
        self.assertIn('2.89', m.group(0))
        after = CHANGELOG_SRC[m.end():]
        nxt = re.search(r'(?m)^## ', after)
        section = after[:nxt.start()] if nxt else after
        bullets = [ln for ln in section.splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十六批章节应精确含 10 条记录，实际: {len(bullets)}')

        # reinstall-debian13.sh 非注释行零 [[
        non_comment = [ln for ln in REINSTALL_SRC.splitlines() if not ln.lstrip().startswith('#')]
        self.assertFalse(any('[[' in ln for ln in non_comment), 'reinstall-debian13.sh 非注释行不得包含 [[')

        # portal.py 零函数内 import、零裸 str(e)、零 --max-filesize=
        for node in ast.walk(PORTAL_TREE):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for sub in ast.walk(node):
                    self.assertNotIsInstance(sub, (ast.Import, ast.ImportFrom), f'函数 {node.name} 内禁止局部 import')
        self.assertNotIn("'error': str(e)}", PORTAL_SRC)

        code_files = {'portal.py', 'awgctl.sh', 'reinstall-debian13.sh', 'install.sh'}
        for rel in (
            'portal.py',
            'awgctl.sh',
            'reinstall-debian13.sh',
            'install.sh',
            'CHANGELOG.md',
            'tests/test_batch70_security_and_reliability_guards.py',
            'tests/test_batch76_security_and_reliability_guards.py',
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
