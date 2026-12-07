"""第七十七批十项高危安全与重磅可靠性修复回归测试（门户 2.90）。"""

import ast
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
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402
import portal_assets  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
INSTALL_SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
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


BASH_BIN = _find_posix_bash()
NODE_BIN = shutil.which('node')


def _to_posix(path: Path) -> str:
    """将路径转为可移植正斜杠形式，兼容 Git Bash 盘符路径。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_bash(script: str, env=None, timeout=30):
    """通过纯 LF 临时脚本在 Bash 中运行外壳用例。"""
    assert BASH_BIN is not None
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    with tempfile.TemporaryDirectory(prefix='hy2-b77-sh-') as td:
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
    """按顶格定义与内嵌文档状态精确提取 install.sh 中的外壳函数。"""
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


def _load_serve_nested(name: str, extra_ns: dict, nonlocal_to_global: bool = False):
    """提取 portal.py serve() 内的嵌套函数并在受控命名空间中编译。"""
    serve_node = next(
        n for n in PORTAL_TREE.body
        if isinstance(n, ast.FunctionDef) and n.name == 'serve'
    )
    target = next(
        n for n in ast.walk(serve_node)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    fn_copy = copy.deepcopy(target)
    if nonlocal_to_global:
        fn_copy.body = [
            ast.Global(names=stmt.names) if isinstance(stmt, ast.Nonlocal) else stmt
            for stmt in fn_copy.body
        ]
    ns = dict(portal.__dict__)
    ns.update(extra_ns)
    mod = ast.Module(body=[fn_copy], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
    return ns[name], ns


def _extract_api_delete_fn(extra_ns: dict):
    """提取 POST /api/v1/users/delete 分支并封装为可调用方法。"""
    branch = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.Compare)
        and any(isinstance(v, ast.Constant) and v.value == 'users/delete' for v in n.test.comparators)
    )
    fn = ast.parse('def api_delete(self, params):\n    pass').body[0]
    fn.body = copy.deepcopy(branch.body)
    ns = dict(portal.__dict__)
    ns.update(extra_ns)
    mod = ast.Module(body=[fn], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, '<portal:users/delete>', 'exec'), ns)
    return ns['api_delete']


def _extract_iplimit_enable_branch():
    """提取 reality_iplimit_worker() 中的 `if not ready:` 分支供行为级测试。"""
    worker = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == 'reality_iplimit_worker'
    )
    branch = next(
        n for n in ast.walk(worker)
        if isinstance(n, ast.If) and ast.unparse(n.test) == 'not ready'
    )
    loop = ast.parse('for _once in (0,):\n    pass\nelse:\n    _fell_through = True').body[0]
    loop.body = [copy.deepcopy(branch)]
    fn = ast.parse('def run():\n    pass').body[0]
    fn.body = [ast.parse('global enable_retry_at, ready, _fell_through').body[0], loop]
    return fn


def _slice_js(src: str, start_marker: str, end_marker: str) -> str:
    """按起止标记截取前端脚本片段。"""
    i = src.index(start_marker)
    j = src.index(end_marker, i)
    return src[i:j]


class Batch77SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """第七十七批十项高危与重磅中危修复行为级回归守卫。"""

    # ------------------------------------------------------------------ #77-1
    def test_77_01_write_gost_config_rejects_corrupt_creds_colon_and_unknown_type(self):
        """#77-1：write_gost_config 必须拒写损坏/空凭据、HTTP/HTTPS 含冒号用户名与非白名单协议类型。"""
        written = {}
        err_buf = io.StringIO()
        gost_ports = []

        def fake_atomic_write(path, payload):
            written['path'] = path
            written['cfg'] = json.loads(payload.decode('utf-8'))

        with tempfile.TemporaryDirectory() as td:
            data = {
                'proxy_services': [
                    # 非白名单协议类型：绝不能静默落入明文 HTTP 或 SOCKS5
                    {'type': 'ftp', 'port': 18001, 'username': 'u1', 'password': 'fake-pass-1'},
                    {'type': None, 'port': 18002, 'username': 'u2', 'password': 'fake-pass-2'},
                    {'type': 'tls', 'port': 18003, 'username': 'u3', 'password': 'fake-pass-3'},
                    # 损坏/空/纯空白/纯控制字符凭据：绝不能生成空认证开放代理
                    {'type': 'socks5', 'port': 18004, 'username': 123, 'password': None},
                    {'type': 'http', 'port': 18005, 'username': '   ', 'password': 'fake-pass-5'},
                    {'type': 'https', 'port': 18006, 'username': 'u6', 'password': '\r\n\x00 '},
                    {'type': 'socks5', 'port': 18007},
                    # HTTP / HTTPS 用户名含冒号必须拒绝；SOCKS5 用户名含冒号允许
                    {'type': 'http', 'port': 18008, 'username': 'bad:user', 'password': 'fake-pass-8'},
                    {'type': 'https', 'port': 18009, 'username': 'bad:https', 'password': 'fake-pass-9'},
                    {'type': 'socks5', 'port': 18010, 'username': 'ok:sock', 'password': 'fake-pass-10'},
                    # 同端口坏条目不得抢占后续合法条目名额
                    {'type': 'http', 'port': 18011, 'username': '', 'password': ''},
                    {'type': 'http', 'port': 18011, 'username': 'good_http', 'password': 'fake-pass-11'},
                    # 正常 HTTPS 条目
                    {'type': 'https', 'port': 18012, 'username': 'good_https', 'password': 'fake-pass-12'},
                ],
            }
            fake_sys = SimpleNamespace(stderr=err_buf)
            fn, _ = _load_serve_nested('write_gost_config', {
                'portal_path': Path(td) / 'portal.json',
                'data_lock': threading.RLock(),
                'data': data,
                'gost_written_ports': gost_ports,
                'atomic_write_private': fake_atomic_write,
                'gost_tls_paths': lambda _root: ('/tmp/fake-cert.pem', '/tmp/fake-key.pem'),
                'sys': fake_sys,
            })
            fn()

        self.assertEqual(gost_ports, [18010, 18011, 18012], '仅三条凭据与协议完整的合法代理应写入')
        svcs = written['cfg']['services']
        self.assertEqual([s['addr'] for s in svcs], [':18010', ':18011', ':18012'])
        self.assertEqual(svcs[0]['handler'], {
            'type': 'socks5',
            'auth': {'username': 'ok:sock', 'password': 'fake-pass-10'},
        })
        self.assertEqual(svcs[1]['handler'], {
            'type': 'http',
            'auth': {'username': 'good_http', 'password': 'fake-pass-11'},
        })
        self.assertEqual(svcs[2]['handler'], {
            'type': 'http',
            'auth': {'username': 'good_https', 'password': 'fake-pass-12'},
        })
        self.assertEqual(svcs[2]['listener']['type'], 'tls')
        stderr_text = err_buf.getvalue()
        self.assertIn('协议类型非法', stderr_text, '非白名单协议类型跳过时应向 stderr 输出告警')
        self.assertIn('凭据缺失或非法', stderr_text, '损坏或非法凭据跳过时应向 stderr 输出告警')

    # ------------------------------------------------------------------ #77-2
    def test_77_02_reality_iplimit_worker_rechecks_suspension_inside_locks_without_backoff(self):
        """#77-2：reality_iplimit_worker 在锁内二次复核整机停服/非活跃，命中即退出本轮且不误锁 600 秒。"""
        branch_fn = _extract_iplimit_enable_branch()

        def run_case(suspended_val, state_val, enable_side_effect=None):
            enabled_calls = []
            sleep_states = []
            core_lock = threading.Lock()
            access_lock = threading.Lock()
            reality_lock = threading.Lock()
            closed_fds = []

            def fake_sleep(sec):
                # 睡眠时必须已经释放所有进程内锁与核心文件锁，严禁持锁睡眠
                sleep_states.append((sec, core_lock.locked(), access_lock.locked(), reality_lock.locked(), list(closed_fds)))

            def fake_enable(*args):
                if enable_side_effect is not None:
                    raise enable_side_effect
                enabled_calls.append(args)
                return {'changed': True, 'backup': '/tmp/fake.bak'}

            mod = SimpleNamespace(enable_iplimit_routing=fake_enable)
            spec = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda m: None))
            env = {
                'time': SimpleNamespace(monotonic=lambda: 1000.0, sleep=fake_sleep),
                'os': SimpleNamespace(close=lambda fd: closed_fds.append(fd)),
                'importlib': SimpleNamespace(util=SimpleNamespace(
                    spec_from_file_location=lambda *a: spec,
                    module_from_spec=lambda s: mod,
                )),
                'core_operation_lock': core_lock,
                'access_apply_lock': access_lock,
                'reality_apply_lock': reality_lock,
                'acquire_core_operation_lock': lambda: 77,
                '_unit_suspended': lambda u: suspended_val,
                '_systemd_state': lambda u: state_val,
                'stats_path': 'stats.py',
                'xray_path': 'xray.json',
                'binary': '/usr/local/bin/xray',
                'address': '127.0.0.1:10085',
                'sys': sys,
                'print': lambda *a, **k: None,
                'enable_retry_at': 0.0,
                'ready': False,
                '_fell_through': False,
            }
            exec(compile(ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(branch_fn)], type_ignores=[])),
                         '<iplimit-b77>', 'exec'), env)
            env['run']()
            return env, enabled_calls, sleep_states, closed_fds, (core_lock, access_lock, reality_lock)

        # 场景 1：锁内发现整机停服（_unit_suspended('xray') == True）
        env1, calls1, sleeps1, fds1, locks1 = run_case(True, 'active')
        self.assertEqual(calls1, [], '锁内复核命中停服时绝不得调用 enable_iplimit_routing')
        self.assertFalse(env1['ready'])
        self.assertEqual(env1['enable_retry_at'], 0.0, '跳过本轮不得误锁 600 秒退避')
        self.assertEqual(fds1, [77])
        self.assertTrue(all(not lk.locked() for lk in locks1))
        self.assertEqual(sleeps1, [(10, False, False, False, [77])], '必须在释放全部锁后才执行退让等待')

        # 场景 2：锁内发现 xray 非 active（如已被并发停服）
        env2, calls2, sleeps2, fds2, locks2 = run_case(False, 'inactive')
        self.assertEqual(calls2, [], '锁内复核发现 xray 非 active 时绝不得重启服务')
        self.assertFalse(env2['ready'])
        self.assertEqual(env2['enable_retry_at'], 0.0, '跳过本轮不得误锁 600 秒退避')
        self.assertEqual(fds2, [77])
        self.assertTrue(all(not lk.locked() for lk in locks2))
        self.assertEqual(sleeps2, [(10, False, False, False, [77])])

        # 场景 3：正常未停服且 active，放行开启路由接口并置 ready=True
        env3, calls3, sleeps3, fds3, locks3 = run_case(False, 'active')
        self.assertEqual(len(calls3), 1)
        self.assertTrue(env3['ready'])
        self.assertEqual(env3['enable_retry_at'], 0.0)
        self.assertEqual(fds3, [77])
        self.assertTrue(all(not lk.locked() for lk in locks3))
        self.assertEqual(sleeps3, [])

        # 场景 4：复核通过后实际启用失败时，600 秒退避仍生效
        with self.assertRaises(RuntimeError):
            run_case(False, 'active', enable_side_effect=RuntimeError('boom'))

    # ------------------------------------------------------------------ #77-3
    def test_77_03_delete_paths_kick_hy2_before_sync_even_when_apply_access_or_durability_fails(self):
        """#77-3：API 与网页端销户落盘后必须先踢主协议在线会话，再刷页与同步备用协议，且维持 503 契约。"""
        # 1) /api/v1/users/delete：普通落盘 + apply_access 返回 False
        events_api = []
        state_api = {'users': {'u1': {'password': 'fake-pw', 'status': 'active'}}}
        api_fn = _extract_api_delete_fn({
            'data': state_api,
            'data_lock': threading.RLock(),
            'ip_tracker': {'u1': {'1.1.1.1': 1.0}},
            'speed_tracker': {'u1': [1]},
            'global_ip_deny': {'u1': {'1.1.1.1': 9999999999.0}},
            'VALID_USER_ID_RE': portal.USER_ID_RE,
            'save_data': lambda: events_api.append('save'),
            'regenerate_page': lambda: events_api.append('regen'),
            'apply_access': lambda ids: (events_api.append(('apply', list(ids))) or False),
        })

        class _ApiHandler:
            def _kick_old_password_sessions(self, uid):
                events_api.append(('kick', uid))
                return True

            def reply_json(self, code, body):
                return code, body

        st1, body1 = api_fn(_ApiHandler(), {'user_id': 'u1'})
        self.assertEqual(st1, 503, body1)
        self.assertEqual(state_api.get('_pending_revocations'), ['u1'])
        self.assertEqual(events_api, ['save', ('kick', 'u1'), 'regen', ('apply', ['u1'])],
                         '落盘后必须先踢断主协议会话再刷新页面与调用 apply_access')

        # 2) /api/v1/users/delete：AtomicWriteDurabilityError 分支同样先踢再同步且跳过 regen
        events_dur = []
        state_dur = {'users': {'u2': {'password': 'fake-pw2', 'status': 'active'}}}

        def raise_dur():
            events_dur.append('save_dur_err')
            raise portal.AtomicWriteDurabilityError('dir fsync failed')

        api_fn_dur = _extract_api_delete_fn({
            'data': state_dur,
            'data_lock': threading.RLock(),
            'ip_tracker': {},
            'speed_tracker': {},
            'global_ip_deny': {},
            'VALID_USER_ID_RE': portal.USER_ID_RE,
            'save_data': raise_dur,
            'regenerate_page': lambda: events_dur.append('regen'),
            'apply_access': lambda ids: (events_dur.append(('apply', list(ids))) or True),
        })

        class _ApiHandlerDur:
            def _kick_old_password_sessions(self, uid):
                events_dur.append(('kick', uid))
                return True

            def reply_json(self, code, body):
                return code, body

        st2, body2 = api_fn_dur(_ApiHandlerDur(), {'user_id': 'u2'})
        self.assertEqual(st2, 503, body2)
        self.assertEqual(events_dur, ['save_dur_err', ('kick', 'u2'), ('apply', ['u2'])],
                         '目录同步不确定分支必须先踢主协议会话、跳过 regen 并调用 apply_access 后返 503')

        # 3) 网页端 _h_post_manage_user(action='delete')：同步失败与持久性不确定均先踢主协议会话
        for dur_err in (False, True):
            with self.subTest(web_delete_durability_err=dur_err):
                events_web = []
                state_web = {'users': {'u3': {'password': 'fake-pw3', 'status': 'active'}}}

                def web_save():
                    events_web.append('save')
                    if dur_err:
                        raise portal.AtomicWriteDurabilityError('dir fsync failed')

                web_fn, _ = _load_serve_nested('_h_post_manage_user', {
                    'data': state_web,
                    'data_lock': threading.RLock(),
                    'ip_tracker': {'u3': {'1.1.1.1': 1.0}},
                    'speed_tracker': {'u3': [1]},
                    'global_ip_deny': {},
                    'VALID_USER_ID_RE': portal.USER_ID_RE,
                    'save_data': web_save,
                    'regenerate_page': lambda: events_web.append('regen'),
                })
                raw = urlencode({'action': 'delete', 'user_id': 'u3'}).encode('utf-8')

                class _WebHandler:
                    headers = {'Content-Length': str(len(raw))}
                    rfile = io.BytesIO(raw)

                    def is_authenticated(self):
                        return True

                    def _kick_old_password_sessions(self, uid):
                        events_web.append(('kick', uid))
                        return True

                    def _sync_reality_clients(self):
                        events_web.append('sync')
                        return False

                    def reply(self, code, payload):
                        return code, payload

                st_w, _ = web_fn(_WebHandler(), '/tok/')
                self.assertEqual(st_w, 503)
                self.assertEqual(state_web.get('_pending_revocations'), ['u3'])
                expected_prefix = ['save', ('kick', 'u3'), 'sync']
                self.assertEqual(events_web[:3], expected_prefix,
                                 f'网页端删户必须先踢主协议会话再同步备用协议: {events_web}')
                if dur_err:
                    self.assertNotIn('regen', events_web)
                else:
                    self.assertIn('regen', events_web)

        # 4) 网页端 action='create' 不得误踢
        events_create = []
        state_create = {'users': {}}
        web_fn_c, _ = _load_serve_nested('_h_post_manage_user', {
            'data': state_create,
            'data_lock': threading.RLock(),
            'ip_tracker': {},
            'speed_tracker': {},
            'global_ip_deny': {},
            'VALID_USER_ID_RE': portal.USER_ID_RE,
            'save_data': lambda: events_create.append('save'),
            'regenerate_page': lambda: events_create.append('regen'),
        })
        raw_c = urlencode({'action': 'create', 'user_id': 'u4', 'password': 'fake-password-4'}).encode('utf-8')

        class _WebCreateHandler:
            headers = {'Content-Length': str(len(raw_c))}
            rfile = io.BytesIO(raw_c)
            status = None

            def is_authenticated(self):
                return True

            def _kick_old_password_sessions(self, uid):
                events_create.append(('kick', uid))
                return True

            def _sync_reality_clients(self):
                events_create.append('sync')
                return True

            def reply(self, code, payload):
                self.status = code
                return code, payload

            def send_response(self, code):
                self.status = code

            def send_header(self, *args):
                pass

            def _send_transport_security_headers(self):
                pass

            def end_headers(self):
                pass

        hc = _WebCreateHandler()
        web_fn_c(hc, '/tok/')
        self.assertEqual(hc.status, 302)
        self.assertFalse(any(isinstance(ev, tuple) and ev[0] == 'kick' for ev in events_create),
                         '新建用户不得触发删户踢断逻辑')

    # ------------------------------------------------------------------ #77-4
    def test_77_04_apply_access_skips_noop_save_and_handles_durability_error_cleanly(self):
        """#77-4：apply_access 无待撤权变更跳过写盘；目录同步不确定不抛 500、更新 last_enforced_blocked 并返 False。"""
        def build(data, save_fn, blocked_set):
            logged = []
            fn, ns = _load_serve_nested('apply_access', {
                'data': data,
                'data_lock': threading.RLock(),
                'access_apply_lock': threading.RLock(),
                'reality_apply_lock': threading.RLock(),
                'portal_path': Path('/tmp/portal.json'),
                'blocked_user_ids': lambda: frozenset(blocked_set),
                'acquire_core_operation_lock': lambda: 55,
                'os': SimpleNamespace(close=lambda fd: None),
                'enforce_node_access': lambda *a, **kw: True,
                'save_data': save_fn,
                '_log_ignored': lambda tag, exc: logged.append((tag, type(exc).__name__)),
                'last_enforced_blocked': None,
                'last_enforce_error': ('', 0.0),
            }, nonlocal_to_global=True)
            return fn, ns, logged

        # 场景 A：无 _pending_revocations 键 → 跳过冗余 save_data
        saves_a = []
        fn_a, ns_a, _ = build({'users': {}}, lambda: saves_a.append(1), {'expired_1'})
        self.assertTrue(fn_a())
        self.assertEqual(saves_a, [], '无待撤权变更时不得触发全盘落盘')
        self.assertEqual(ns_a['last_enforced_blocked'], frozenset({'expired_1'}))

        # 场景 B：存在空 _pending_revocations 键 → 仅此时执行一次落盘移除空键
        saves_b = []
        data_b = {'users': {}, '_pending_revocations': []}
        fn_b, _, _ = build(data_b, lambda: saves_b.append(1), set())
        self.assertTrue(fn_b())
        self.assertEqual(len(saves_b), 1)
        self.assertNotIn('_pending_revocations', data_b)

        # 场景 C：清理待撤权时遭遇 AtomicWriteDurabilityError → 不向外抛 500、更新 last_enforced_blocked、记日志、返 False
        data_c = {'users': {}, '_pending_revocations': ['gone_u']}

        def dur_fail():
            raise portal.AtomicWriteDurabilityError('parent dir fsync EIO')

        fn_c, ns_c, logged_c = build(data_c, dur_fail, {'blocked_u'})
        ok_c = fn_c(force_ids=['gone_u'])
        self.assertFalse(ok_c, '遭遇 AtomicWriteDurabilityError 必须返回 False 使接口落入可重试 503')
        self.assertNotIn('_pending_revocations', data_c, '文件已原子替换，不应恢复待撤权队列')
        self.assertEqual(ns_c['last_enforced_blocked'], frozenset({'blocked_u'}),
                         '必须同步更新 last_enforced_blocked 防止后台每 5 秒重复触发收回')
        self.assertTrue(any(tag == 'apply_access.save_clear_durability' for tag, _ in logged_c), logged_c)

        # 场景 D：联动 /api/v1/users/delete 验证返回 503 而非抛穿 500
        state_d = {'users': {'gone_u': {'password': 'fake-pw', 'status': 'active'}}}
        fn_d, _, _ = build(state_d, dur_fail, set())
        api_del = _extract_api_delete_fn({
            'data': state_d,
            'data_lock': threading.RLock(),
            'ip_tracker': {},
            'speed_tracker': {},
            'global_ip_deny': {},
            'VALID_USER_ID_RE': portal.USER_ID_RE,
            'save_data': lambda: None,
            'regenerate_page': lambda: None,
            'apply_access': fn_d,
        })

        class _H:
            def _kick_old_password_sessions(self, uid):
                return True

            def reply_json(self, code, body):
                return code, body

        st_d, body_d = api_del(_H(), {'user_id': 'gone_u'})
        self.assertEqual(st_d, 503, body_d)

    # ------------------------------------------------------------------ #77-5
    def test_77_05_nft_input_chains_captures_terminal_deny_and_firewall_port_uses_insert(self):
        """#77-5：_nft_input_chains 须捕获末端 drop/reject 链，且 firewall_port 必须使用 nft insert rule 插链首。"""
        ruleset = (
            'table inet filter {\n'
            '  chain input {\n'
            '    type filter hook input priority 0; policy accept;\n'
            '    ct state established,related accept\n'
            '    reject with icmpx type admin-prohibited\n'
            '  }\n'
            '  chain forward {\n'
            '    type filter hook forward priority 0; policy drop;\n'
            '  }\n'
            '}\n'
            'table ip hostfw {\n'
            '  chain INPUT {\n'
            '    type filter hook input priority 0; policy accept;\n'
            '    counter packets 12 bytes 720 drop\n'
            '  }\n'
            '}\n'
            'table ip6 filter {\n'
            '  chain input {\n'
            '    type filter hook input priority 0; policy drop;\n'
            '  }\n'
            '}\n'
            'table inet permissive {\n'
            '  chain input {\n'
            '    type filter hook input priority 0; policy accept;\n'
            '    ct state invalid drop\n'
            '  }\n'
            '}\n'
        )
        nft_cmds = []

        def fake_run(cmd, **kw):
            nft_cmds.append(list(cmd))
            if cmd == ['nft', 'list', 'ruleset']:
                return SimpleNamespace(returncode=0, stdout=ruleset, stderr='')
            if cmd[:3] == ['nft', '-a', 'list']:
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        with mock.patch.object(portal.shutil, 'which', side_effect=lambda n: '/usr/sbin/nft' if n == 'nft' else None), \
                mock.patch.object(portal.subprocess, 'run', side_effect=fake_run):
            chains = portal._nft_input_chains()
            self.assertEqual(chains, [
                ('inet', 'filter', 'input'),
                ('ip', 'hostfw', 'INPUT'),
                ('ip6', 'filter', 'input'),
            ], f'应精准捕获全部 policy drop 与末端 drop/reject 输入链，且排除 forward 与仅丢 invalid 的放行链: {chains}')

            self.assertTrue(portal.firewall_port(24443, 'tcp', open_=True))
            for fam, tbl, ch in chains:
                self.assertIn(['nft', 'insert', 'rule', fam, tbl, ch, 'tcp', 'dport', '24443', 'accept'], nft_cmds)
            self.assertFalse(any(c[:3] == ['nft', 'add', 'rule'] for c in nft_cmds),
                             f'放行规则不得再使用 nft add rule 尾部追加: {nft_cmds}')

    # ------------------------------------------------------------------ #77-6
    @unittest.skipUnless(BASH_BIN, '需要 Bash 环境')
    def test_77_06_uninstall_protects_third_party_singbox_and_guards_five_symlinks(self):
        """#77-6：卸载时存在第三方 sing-box 引用必须保留共享二进制，且五处路径全部具备 ! -L 守卫。"""
        uninst = _extract_shell_fn(INSTALL_SRC, 'uninstall_all')
        start = uninst.index('        local managed_xray=0 managed_anytls=0 managed_tuic=0')
        end = uninst.index('        # 只有 systemd unit 确认为本安装器生成', start)
        frag = uninst[start:end]

        # 静态核对五处 ! -L 守卫
        self.assertIn('[[ ! -L /etc/systemd/system/xray.service ]]', frag)
        self.assertIn('[[ ! -L /usr/local/bin/xray ]]', frag)
        self.assertIn('[[ ! -L "/etc/systemd/system/${sb_unit}.service"', frag)
        self.assertIn('[[ ! -L /usr/local/bin/sing-box ]]', frag)

        def run_uninstall_frag(setup_fn):
            with tempfile.TemporaryDirectory(prefix='hy2-b77-sb-') as td:
                root = Path(td)
                etc_sys = root / 'etc/systemd/system'
                usr_lib_sys = root / 'usr/lib/systemd/system'
                lib_sys = root / 'lib/systemd/system'
                bin_dir = root / 'usr/local/bin'
                for d in (etc_sys, usr_lib_sys, lib_sys, bin_dir):
                    d.mkdir(parents=True, exist_ok=True)
                setup_fn(root, etc_sys, usr_lib_sys, lib_sys, bin_dir)
                patched = frag
                patched = re.sub(r'(?<![A-Za-z0-9_/])/etc/systemd/system', lambda _: _to_posix(etc_sys), patched)
                patched = re.sub(r'(?<![A-Za-z0-9_/])/usr/lib/systemd/system', lambda _: _to_posix(usr_lib_sys), patched)
                patched = re.sub(r'(?<![A-Za-z0-9_/])/lib/systemd/system', lambda _: _to_posix(lib_sys), patched)
                patched = patched.replace('/usr/local/bin/xray', _to_posix(bin_dir / 'xray'))
                patched = patched.replace('/usr/local/bin/sing-box', _to_posix(bin_dir / 'sing-box'))
                script = (
                    'set -euo pipefail\n'
                    'log_warn() { printf "WARN:%s\\n" "$*" >&2; }\n'
                    'systemctl() { :; }\n'
                    'run_frag() {\n' + patched + '\n}\n'
                    'run_frag\n'
                )
                res = _run_bash(script)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                return res, {
                    'etc_sys': sorted(p.name for p in etc_sys.iterdir()),
                    'singbox_exists': (bin_dir / 'sing-box').exists() or (bin_dir / 'sing-box').is_symlink(),
                    'xray_exists': (bin_dir / 'xray').exists() or (bin_dir / 'xray').is_symlink(),
                    'victim_exists': (root / 'victim').exists(),
                }

        # 场景 1：宿主机存在第三方 sing-box.service → 删除 hy2-anytls.service，保留共享 /usr/local/bin/sing-box
        def setup_third_party_unit(root, etc_sys, usr_lib_sys, lib_sys, bin_dir):
            (bin_dir / 'sing-box').write_text('sb-bin', encoding='utf-8')
            (etc_sys / 'hy2-anytls.service').write_text(
                f'[Service]\nExecStart={_to_posix(bin_dir / "sing-box")} run -c /etc/hysteria/anytls.json\n',
                encoding='utf-8',
            )
            (etc_sys / 'sing-box.service').write_text(
                '[Service]\nExecStart=/usr/bin/sing-box run -c /etc/sing-box/config.json\n',
                encoding='utf-8',
            )

        res1, st1 = run_uninstall_frag(setup_third_party_unit)
        self.assertNotIn('hy2-anytls.service', st1['etc_sys'])
        self.assertIn('sing-box.service', st1['etc_sys'])
        self.assertTrue(st1['singbox_exists'], '存在第三方 sing-box.service 时不得删除共享二进制')
        self.assertIn('已保留共享二进制', res1.stderr)

        # 场景 2：/usr/lib/systemd/system 下第三方自定义单元引用 /usr/local/bin/sing-box → 保留二进制
        def setup_custom_ref(root, etc_sys, usr_lib_sys, lib_sys, bin_dir):
            (bin_dir / 'sing-box').write_text('sb-bin', encoding='utf-8')
            (etc_sys / 'hy2-tuic.service').write_text(
                f'[Service]\nExecStart={_to_posix(bin_dir / "sing-box")} run -c /etc/hysteria/tuic.json\n',
                encoding='utf-8',
            )
            (usr_lib_sys / 'my-proxy.service').write_text(
                f'[Service]\nExecStart={_to_posix(bin_dir / "sing-box")} run -c /opt/my/cfg.json\n',
                encoding='utf-8',
            )

        res2, st2 = run_uninstall_frag(setup_custom_ref)
        self.assertNotIn('hy2-tuic.service', st2['etc_sys'])
        self.assertTrue(st2['singbox_exists'], '其他单元引用 /usr/local/bin/sing-box 时不得删除共享二进制')
        self.assertIn('已保留共享二进制', res2.stderr)

        # 场景 3：无任何第三方占用 → 正常删除本工具单元与共享二进制
        def setup_clean_owned(root, etc_sys, usr_lib_sys, lib_sys, bin_dir):
            (bin_dir / 'sing-box').write_text('sb-bin', encoding='utf-8')
            (etc_sys / 'hy2-anytls.service').write_text(
                f'[Service]\nExecStart={_to_posix(bin_dir / "sing-box")} run -c /etc/hysteria/anytls.json\n',
                encoding='utf-8',
            )

        _, st3 = run_uninstall_frag(setup_clean_owned)
        self.assertNotIn('hy2-anytls.service', st3['etc_sys'])
        self.assertFalse(st3['singbox_exists'], '无第三方占用时应正常删除本工具 sing-box 二进制')

        # 场景 4（POSIX）：真符号链接保护测试，五处软链均不得被删
        if os.name != 'nt':
            def setup_symlinks(root, etc_sys, usr_lib_sys, lib_sys, bin_dir):
                victim = root / 'victim'
                victim.write_text(
                    f'ExecStart={_to_posix(bin_dir / "xray")} run -c /etc/hysteria/xray.json\n'
                    f'ExecStart={_to_posix(bin_dir / "sing-box")} run -c /etc/hysteria/anytls.json\n',
                    encoding='utf-8',
                )
                os.symlink(victim, etc_sys / 'xray.service')
                os.symlink(victim, etc_sys / 'hy2-anytls.service')
                os.symlink(victim, bin_dir / 'xray')
                os.symlink(victim, bin_dir / 'sing-box')
                # 额外放一个真实普通 hy2-tuic.service 触发 managed_singbox=1，以验证 /usr/local/bin/sing-box 的 ! -L 守卫
                (etc_sys / 'hy2-tuic.service').write_text(
                    f'[Service]\nExecStart={_to_posix(bin_dir / "sing-box")} run -c /etc/hysteria/tuic.json\n',
                    encoding='utf-8',
                )

            _, st4 = run_uninstall_frag(setup_symlinks)
            self.assertIn('xray.service', st4['etc_sys'], '符号链接 xray.service 不得删除')
            self.assertIn('hy2-anytls.service', st4['etc_sys'], '符号链接 hy2-anytls.service 不得删除')
            self.assertNotIn('hy2-tuic.service', st4['etc_sys'], '正常常规 hy2-tuic.service 应被删除')
            self.assertTrue(st4['xray_exists'], '符号链接 /usr/local/bin/xray 不得删除')
            self.assertTrue(st4['singbox_exists'], '符号链接 /usr/local/bin/sing-box 不得删除')
            self.assertTrue(st4['victim_exists'], '软链指向目标文件绝不得受损')

    # ------------------------------------------------------------------ #77-7
    @unittest.skipUnless(BASH_BIN, '需要 Bash 环境')
    def test_77_07_nginx_empty_email_and_case_normalization_across_nginx_caddy_uninstall(self):
        """#77-7：Nginx 空邮箱不传 --accountemail，Nginx/Caddy 统一小写域名且卸载兼容清理历史大写配置。"""
        fn_ng = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_nginx')
        fn_ng_has = _extract_shell_fn(INSTALL_SRC, 'nginx_has_server_name')
        fn_ng_conf = _extract_shell_fn(INSTALL_SRC, 'nginx_name_conflict')
        fn_ng_rel = _extract_shell_fn(INSTALL_SRC, 'nginx_reload_checked')
        fn_caddy = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_existing_caddy')
        fn_decoy = _extract_shell_fn(INSTALL_SRC, 'caddy_decoy_directives')

        # 1) setup_cert_via_nginx：空邮箱 + 大写域名（新建验证站点分支）
        with tempfile.TemporaryDirectory(prefix='hy2-b77-ng-') as td:
            root = Path(td)
            bin_dir = root / 'bin'
            confd = root / 'conf.d'
            home = root / 'home'
            acme_dir = home / '.acme.sh'
            for d in (bin_dir, confd, acme_dir):
                d.mkdir(parents=True, exist_ok=True)
            args_log = root / 'acme_args.log'
            (bin_dir / 'nginx').write_bytes((
                '#!/usr/bin/env bash\n'
                f'if [[ "$1" == -T ]]; then for f in "{_to_posix(confd)}"/*.conf; do [ -f "$f" ] && {{ echo "# configuration file $f:"; cat "$f"; }}; done; fi\n'
                'exit 0\n'
            ).encode('utf-8'))
            (bin_dir / 'systemctl').write_bytes(b'#!/bin/sh\nexit 0\n')
            (acme_dir / 'acme.sh').write_bytes((
                '#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{_to_posix(args_log)}"\n'
                'd=""; fc=""; kf=""\n'
                'while [ $# -gt 0 ]; do case "$1" in -d) d="$2"; shift;; --fullchain-file) fc="$2"; shift;; --key-file) kf="$2"; shift;; esac; shift; done\n'
                'if [ -n "$fc" ]; then cp "$HOME/.acme.sh/${d}_ecc/fullchain.cer" "$fc"; cp "$HOME/.acme.sh/${d}_ecc/${d}.key" "$kf"; exit 0; fi\n'
                'mkdir -p "$HOME/.acme.sh/${d}_ecc"\n'
                'echo CERT > "$HOME/.acme.sh/${d}_ecc/fullchain.cer"\n'
                'echo KEY > "$HOME/.acme.sh/${d}_ecc/${d}.key"\n'
            ).encode('utf-8'))
            for p in (bin_dir / 'nginx', bin_dir / 'systemctl', acme_dir / 'acme.sh'):
                p.chmod(0o755)
            patched_ng = fn_ng.replace('/etc/nginx/conf.d', _to_posix(confd))
            script = '\n'.join([
                f'PATH="{_to_posix(bin_dir)}:$PATH"',
                f'HOME="{_to_posix(home)}"',
                f'HY2_DIR="{_to_posix(root / "hy2")}"',
                f'HY2_CERT_DIR="{_to_posix(root / "cert")}"',
                f'HY2_ACME_WEBROOT="{_to_posix(root / "webroot")}"',
                'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }; log_step() { :; }',
                'port_owner() { echo nginx; }',
                'hy2_acme_ensure() { return 0; }',
                fn_ng_has, fn_ng_conf, fn_ng_rel, patched_ng,
                'pair="$(setup_cert_via_nginx "Node.Example.COM" "")"',
                'echo "PAIR=$pair"',
                # 第二次已有站点（模拟原配置为大写 server_name）且带非空邮箱
                f'printf "server {{ server_name Existing.Example.COM; }}\\n" > "{_to_posix(confd / "site.conf")}"',
                'pair2="$(setup_cert_via_nginx "Existing.Example.COM" "admin@example.com")"',
                'echo "PAIR2=$pair2"',
            ]) + '\n'
            r = _run_bash(script)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('acme-node.example.com.crt|', r.stdout)
            self.assertTrue((confd / 'hy2-acme-node.example.com.conf').is_file(), 'Nginx 验证配置应规范为小写文件名')
            self.assertFalse((confd / 'hy2-acme-existing.example.com.conf').exists(), '已有大写 server_name 站点应被识别且不新建冲突块')
            log_lines = args_log.read_text(encoding='utf-8').splitlines()
            issue_lines = [ln for ln in log_lines if '--issue' in ln]
            self.assertEqual(len(issue_lines), 2, log_lines)
            self.assertNotIn('--accountemail', issue_lines[0], f'空邮箱绝不得传递 --accountemail: {issue_lines[0]}')
            self.assertIn('-d node.example.com', issue_lines[0])
            self.assertIn('--accountemail admin@example.com', issue_lines[1])
            self.assertIn('--nginx -d existing.example.com', issue_lines[1])

        # 2) setup_cert_via_existing_caddy：大小写规范化与不区分大小写查重
        with tempfile.TemporaryDirectory(prefix='hy2-b77-caddy-') as td:
            root = Path(td)
            cf = root / 'Caddyfile'
            cf.write_text('Existing.Example.COM {\n    respond "ok"\n}\n', encoding='utf-8')
            seen_find = root / 'find.log'
            patched_caddy = fn_caddy.replace('/etc/caddy/Caddyfile', _to_posix(cf))
            script = '\n'.join([
                'set -uo pipefail',
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { :; }',
                'caddy() { return 0; }',
                'systemctl() { return 0; }',
                'curl() { return 0; }',
                'sleep() { return 0; }',
                f'n_call=0; find_cert_in_webserver() {{ echo "$1" >> "{_to_posix(seen_find)}"; n_call=$((n_call+1)); [ "$n_call" -ge 2 ]; }}',
                fn_decoy, patched_caddy,
                # 已有大写站点：不得重复追加
                'n_call=0; setup_cert_via_existing_caddy "existing.example.com"',
                # 新大写域名：应追加小写站点块并全链路传小写
                'n_call=0; setup_cert_via_existing_caddy "Upper.Node.COM"',
            ]) + '\n'
            r2 = _run_bash(script)
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            cf_text = cf.read_text(encoding='utf-8')
            self.assertEqual(cf_text.lower().count('existing.example.com {'), 1, f'不应重复追加已有大写域名块:\n{cf_text}')
            self.assertIn('upper.node.com {', cf_text, f'新追加块必须为规范小写域名:\n{cf_text}')
            self.assertNotIn('Upper.Node.COM {', cf_text)
            finds = seen_find.read_text(encoding='utf-8').splitlines()
            self.assertIn('upper.node.com', finds)
            self.assertNotIn('Upper.Node.COM', finds)

        # 3) uninstall_all 兼容清理历史大写 hy2-acme-Legacy.Example.COM.conf
        uninst = _extract_shell_fn(INSTALL_SRC, 'uninstall_all')
        block = re.search(
            r'        local nginx_conf nginx_domain nginx_removed=0\n.*?\n        fi\n        if \[\[ "\$nginx_removed" == 1 \]\] && command -v nginx.*?\n        fi\n',
            uninst,
            re.S,
        ).group(0)
        with tempfile.TemporaryDirectory(prefix='hy2-b77-unng-') as td:
            root = Path(td)
            confd = root / 'etc/nginx/conf.d'
            confd.mkdir(parents=True)
            legacy = confd / 'hy2-acme-Legacy.Example.COM.conf'
            legacy.write_text(
                "# 由 hysteria2-installer 生成：只用于 Let's Encrypt 签发与续期 Legacy.Example.COM\n"
                "server_name Legacy.Example.COM;\nroot /var/lib/hy2-acme-webroot;\nreturn 404;\n",
                encoding='utf-8',
            )
            patched_b = (
                block
                .replace('/etc/nginx', _to_posix(root / 'etc/nginx'))
                .replace('rm -rf /var/lib/hy2-acme-webroot', f'rm -rf "{_to_posix(root / "webroot")}"')
            )
            r3 = _run_bash(f'HY2_DIR="{_to_posix(root)}"\nnginx() {{ :; }}\nrun_u() {{\n{patched_b}\n}}\nrun_u\n')
            self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
            self.assertFalse(legacy.exists(), '卸载清理正则应兼容清理历史大写 hy2-acme-*.conf 验证站点')

    # ------------------------------------------------------------------ #77-8
    def test_77_08_core_users_singbox_fail_closed_and_clean_uninstall_compat(self):
        """#77-8：_core_users('sing-box') 必须按故障关闭口径阻断卸载，同时兼容空目录正常卸载。"""
        def run_core_users(td, data, active_anytls=None, active_tuic=None, states=None):
            states = dict(states or {})
            fn, _ = _load_serve_nested('_core_users', {
                'portal_path': Path(td) / 'portal.json',
                'data': data,
                'data_lock': threading.RLock(),
                '_active_anytls_config': lambda: active_anytls,
                '_active_tuic_config': lambda: active_tuic,
                '_systemd_state': lambda svc: states.get(svc, 'inactive'),
            })
            return fn(SimpleNamespace(), 'sing-box')

        # 1) 空目录且无启用、无运行服务 → 返回空列表允许卸载
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(run_core_users(td, {}), [])

        # 2) data 中 anytls_config.enabled is True（即使磁盘配置文件缺失、服务未运行）→ 阻断卸载
        with tempfile.TemporaryDirectory() as td:
            res = run_core_users(td, {'anytls_config': {'enabled': True}})
            self.assertIn('AnyTLS', res)

        # 3) data 中 tuic_config.enabled is True（即使磁盘配置文件缺失）→ 阻断卸载
        with tempfile.TemporaryDirectory() as td:
            res = run_core_users(td, {'tuic_config': {'enabled': True}})
            self.assertIn('TUIC', res)

        # 4) systemctl 检测到 hy2-anytls 或 hy2-tuic 运行中 → 阻断卸载
        with tempfile.TemporaryDirectory() as td:
            self.assertIn('AnyTLS', run_core_users(td, {}, states={portal.ANYTLS_SERVICE: 'active'}))
            self.assertIn('TUIC', run_core_users(td, {}, states={portal.TUIC_SERVICE: 'active'}))

        # 5) 磁盘存在损坏 JSON 或顶层非对象的配置文件 → 故障关闭阻断卸载
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / portal.ANYTLS_CONFIG_NAME).write_text('{corrupt-json', encoding='utf-8')
            res_bad = run_core_users(td, {})
            self.assertTrue(res_bad, '损坏的 anytls.json 必须触发故障关闭阻断卸载')
            (Path(td) / portal.ANYTLS_CONFIG_NAME).unlink()
            (Path(td) / portal.TUIC_CONFIG_NAME).write_text('[]', encoding='utf-8')
            res_arr = run_core_users(td, {})
            self.assertTrue(res_arr, '顶层非对象的 tuic.json 必须触发故障关闭阻断卸载')

        # 6) 磁盘配置文件表现为符号链接或超 4 MiB → 故障关闭阻断卸载
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / portal.ANYTLS_CONFIG_NAME
            ap.write_text('{}', encoding='utf-8')
            with mock.patch.object(Path, 'is_symlink', autospec=True, side_effect=lambda p: p == ap):
                res_sym = run_core_users(td, {})
            self.assertTrue(res_sym, '符号链接 anytls.json 必须触发故障关闭阻断卸载')
            ap.write_bytes(b'{' + b' ' * (4 * 1024 * 1024 + 16) + b'}')
            res_big = run_core_users(td, {})
            self.assertTrue(res_big, '超 4 MiB 的 anytls.json 必须触发故障关闭阻断卸载')

    # ------------------------------------------------------------------ #77-9
    def test_77_09_portal_assets_warp_async_wait_and_toggle_401_text_restore(self):
        """#77-9：WARP 域名增删重置须等待异步应用并提示报错，btnToggleWarp 遇 401 须恢复原按钮文案。"""
        script = portal_assets.SCRIPT
        add_blk = _slice_js(script, 'async function addWarpRule(domain)', 'async function delWarpRule(domain)')
        del_blk = _slice_js(script, 'async function delWarpRule(domain)', 'function markStatusUnknown(')
        tog_blk = _slice_js(script, "\nif (btnToggleWarp) {\n  btnToggleWarp.addEventListener(", '\nif (btnInstallWarp) {')
        rst_blk = _slice_js(script, 'if (btnResetWarpRules) {', '\ncheckWarpStatus();\n')

        for name, blk in (('addWarpRule', add_blk), ('delWarpRule', del_blk), ('btnResetWarpRules', rst_blk)):
            self.assertIn('waitForEgressApply', blk, f'{name} 必须等待异步应用完成')
        self.assertIn('const prevText = btnToggleWarp.textContent;', tog_blk)
        self.assertIn("if (btnToggleWarp.textContent === '切换中...') btnToggleWarp.textContent = prevText;", tog_blk)

        if not NODE_BIN:
            return

        # 真 Node 运行时沙盒验证全部 4 条路径
        js_harness = f'''
let portalSessionExpired = false;
let warpRuleBusy = false;
const alerts = [];
let statusCalls = 0;
let waitCalls = 0;
let toggleStatusUpdatesText = false;
let fetchMode = 'applying';
const inputWarpDomain = {{ value: 'openai.com' }};
function alert(msg) {{ alerts.push(String(msg)); }}
function renderWarpRules() {{}}
async function showConfirm() {{ return true; }}
async function checkWarpStatus() {{
  statusCalls += 1;
  if (portalSessionExpired) return;
  if (toggleStatusUpdatesText) btnToggleWarp.textContent = '已开启 (点击关闭)';
}}
async function waitForEgressApply() {{
  waitCalls += 1;
  throw new Error('ACL 应用失败并已回滚');
}}
const location = {{ pathname: '/tok/' }};
const btnToggleWarp = {{
  disabled: false,
  textContent: '已关闭 (点击开启)',
  classList: {{ contains() {{ return false; }} }},
  _fn: null,
  addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }}
}};
const btnResetWarpRules = {{
  disabled: false,
  _fn: null,
  addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }}
}};
async function fetch(url, opts) {{
  if (fetchMode === '401') {{
    return {{ status: 401, ok: false, async json() {{ return {{ ok: false }}; }} }};
  }}
  return {{
    status: 200,
    ok: true,
    async json() {{ return {{ ok: true, applying: true, rules: ['openai.com'] }}; }}
  }};
}}

{add_blk}
{del_blk}
{tog_blk}
{rst_blk}

(async () => {{
  await addWarpRule('openai.com');
  if (waitCalls !== 1 || statusCalls !== 1 || !alerts[0].includes('ACL 应用失败并已回滚')) {{
    console.error('ADD_FAIL', waitCalls, statusCalls, alerts);
    process.exit(1);
  }}
  await delWarpRule('openai.com');
  if (waitCalls !== 2 || statusCalls !== 2 || !alerts[1].includes('ACL 应用失败并已回滚')) {{
    console.error('DEL_FAIL', waitCalls, statusCalls, alerts);
    process.exit(2);
  }}
  await btnResetWarpRules._fn();
  if (waitCalls !== 3 || statusCalls !== 3 || !alerts[2].includes('ACL 应用失败并已回滚')) {{
    console.error('RST_FAIL', waitCalls, statusCalls, alerts);
    process.exit(3);
  }}

  // btnToggleWarp 遇 401 必须恢复 prevText，不得残留「切换中...」
  fetchMode = '401';
  btnToggleWarp.textContent = '已关闭 (点击开启)';
  await btnToggleWarp._fn();
  if (btnToggleWarp.disabled !== false || btnToggleWarp.textContent !== '已关闭 (点击开启)' || !portalSessionExpired) {{
    console.error('TOGGLE_401_FAIL', btnToggleWarp.disabled, btnToggleWarp.textContent, portalSessionExpired);
    process.exit(4);
  }}

  // btnToggleWarp 正常成功刷新文案时不得被 prevText 覆盖
  portalSessionExpired = false;
  fetchMode = 'applying';
  toggleStatusUpdatesText = true;
  btnToggleWarp.textContent = '已关闭 (点击开启)';
  await btnToggleWarp._fn();
  if (btnToggleWarp.textContent !== '已开启 (点击关闭)') {{
    console.error('TOGGLE_OK_FAIL', btnToggleWarp.textContent);
    process.exit(5);
  }}
  console.log('NODE_WARP_OK');
}})().catch(err => {{ console.error(err); process.exit(9); }});
'''
        proc = subprocess.run([NODE_BIN, '-'], input=js_harness, capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('NODE_WARP_OK', proc.stdout)

    # ------------------------------------------------------------------ #77-10
    @unittest.skipUnless(BASH_BIN, '需要 Bash 环境')
    def test_77_10_acme_renew_timer_ignores_commented_cron_and_uninstall_cleans_service_independently(self):
        """#77-10：注释 cron 行不得跳过安装续期定时器；卸载须分别独立核验并清理 .timer 与 .service。"""
        fn_timer = _extract_shell_fn(INSTALL_SRC, 'hy2_acme_ensure_renew_timer')

        # 1) 仅有注释的 acme.sh --cron 行 → 必须继续安装 systemd 续期定时器
        with tempfile.TemporaryDirectory(prefix='hy2-b77-tmr-') as td:
            root = Path(td)
            bin_dir = root / 'bin'
            unit_dir = root / 'units'
            bin_dir.mkdir()
            unit_dir.mkdir()
            sys_log = root / 'systemctl.log'
            (bin_dir / 'crontab').write_bytes(
                b'#!/bin/sh\n'
                b'echo "   # 0 0 * * * /root/.acme.sh/acme.sh --cron --home /root/.acme.sh"\n'
                b'echo ""\n'
                b'echo "# commented out acme.sh --cron"\n'
            )
            (bin_dir / 'systemctl').write_bytes(f'#!/bin/sh\necho "$@" >> "{_to_posix(sys_log)}"\n'.encode('utf-8'))
            (bin_dir / 'crontab').chmod(0o755)
            (bin_dir / 'systemctl').chmod(0o755)
            script = '\n'.join([
                f'PATH="{_to_posix(bin_dir)}:$PATH"',
                f'HY2_SYSTEMD_DIR="{_to_posix(unit_dir)}"',
                fn_timer,
                'hy2_acme_ensure_renew_timer "/root/.acme.sh"',
            ]) + '\n'
            r1 = _run_bash(script)
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            self.assertTrue((unit_dir / 'hy2-acme-renew.timer').is_file(), '被注释的 cron 行绝不能跳过安装 .timer')
            self.assertTrue((unit_dir / 'hy2-acme-renew.service').is_file(), '被注释的 cron 行绝不能跳过安装 .service')
            self.assertIn('enable --now hy2-acme-renew.timer', sys_log.read_text(encoding='utf-8'))

        # 2) 含真实未注释 cron 行 → 仍跳过重复安装
        with tempfile.TemporaryDirectory(prefix='hy2-b77-tmr2-') as td:
            root = Path(td)
            bin_dir = root / 'bin'
            unit_dir = root / 'units'
            bin_dir.mkdir()
            unit_dir.mkdir()
            (bin_dir / 'crontab').write_bytes(b'#!/bin/sh\necho "15 3 * * * /root/.acme.sh/acme.sh --cron"\n')
            (bin_dir / 'systemctl').write_bytes(b'#!/bin/sh\nexit 0\n')
            (bin_dir / 'crontab').chmod(0o755)
            (bin_dir / 'systemctl').chmod(0o755)
            script = '\n'.join([
                f'PATH="{_to_posix(bin_dir)}:$PATH"',
                f'HY2_SYSTEMD_DIR="{_to_posix(unit_dir)}"',
                fn_timer,
                'hy2_acme_ensure_renew_timer "/root/.acme.sh"',
            ]) + '\n'
            r2 = _run_bash(script)
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            self.assertEqual(list(unit_dir.iterdir()), [], '存在有效未注释 cron 时不应重复安装定时器')

        # 3) uninstall_all 对 .timer 与 .service 独立核验清理
        uninst = _extract_shell_fn(INSTALL_SRC, 'uninstall_all')
        s_idx = uninst.index('        # 本工具装的 acme.sh 续期定时器')
        e_idx = uninst.index('        # 仅删除首次安装时存在 marker 的安装器资产', s_idx)
        u_frag = uninst[s_idx:e_idx]
        self.assertIn('[[ ! -L /etc/systemd/system/hy2-acme-renew.timer ]]', u_frag)
        self.assertIn('[[ ! -L /etc/systemd/system/hy2-acme-renew.service ]]', u_frag)

        with tempfile.TemporaryDirectory(prefix='hy2-b77-unac-') as td:
            root = Path(td)
            etc_sys = root / 'etc/systemd/system'
            etc_sys.mkdir(parents=True)
            patched_u = u_frag.replace('/etc/systemd/system', _to_posix(etc_sys))

            # 场景 A：无 .timer，仅残留本工具 .service → 独立清理
            svc = etc_sys / 'hy2-acme-renew.service'
            svc.write_text('[Unit]\nDescription=acme.sh certificate renewal (hysteria2-installer)\n', encoding='utf-8')
            r3 = _run_bash(f'systemctl() {{ :; }}\nrun_u() {{\n{patched_u}\n}}\nrun_u\n')
            self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
            self.assertFalse(svc.exists(), '缺失 .timer 时残留的归属 .service 也必须被独立清理')

            # 场景 B：.timer 归属本工具，但 .service 为第三方服务（无归属标记）→ 只删 .timer，保留 .service
            tmr = etc_sys / 'hy2-acme-renew.timer'
            tmr.write_text('[Unit]\nDescription=Daily acme.sh renewal (hysteria2-installer)\n', encoding='utf-8')
            svc.write_text('[Unit]\nDescription=Custom admin renewal service\n', encoding='utf-8')
            r4 = _run_bash(f'systemctl() {{ :; }}\nrun_u() {{\n{patched_u}\n}}\nrun_u\n')
            self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)
            self.assertFalse(tmr.exists())
            self.assertTrue(svc.exists(), '缺少归属标记的 .service 不得被顺带误删')

            # 场景 C（POSIX）：.service 为符号链接指向敏感文件 → 拒删
            if os.name != 'nt':
                svc.unlink()
                victim = root / 'keep_me'
                victim.write_text('Description=(hysteria2-installer)\n', encoding='utf-8')
                tmr.write_text('[Unit]\nDescription=Daily acme.sh renewal (hysteria2-installer)\n', encoding='utf-8')
                os.symlink(victim, svc)
                r5 = _run_bash(f'systemctl() {{ :; }}\nrun_u() {{\n{patched_u}\n}}\nrun_u\n')
                self.assertEqual(r5.returncode, 0, r5.stdout + r5.stderr)
                self.assertFalse(tmr.exists())
                self.assertTrue(svc.is_symlink(), '符号链接 .service 不得删除')
                self.assertTrue(victim.exists())

    # ------------------------------------------------------------------ 元数据与卫生
    def test_77_meta_version_changelog_and_hygiene(self):
        """验证门户版本号下界、变更日志第七十七批精确十条及文件卫生。"""
        ver_tuple = tuple(int(part) for part in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 90), f'PORTAL_VERSION 须不低于 2.90，实际: {portal.PORTAL_VERSION}')

        m_sec = re.search(
            r'^(## [^\n]*(?:第77批|第七十七批)[^\n]*)\n(.*?)(?=\n## |\Z)',
            CHANGELOG_SRC,
            re.M | re.S,
        )
        self.assertIsNotNone(m_sec, 'CHANGELOG.md 缺少第七十七批章节')
        items = [ln for ln in m_sec.group(2).splitlines() if ln.startswith('- ')]
        self.assertEqual(len(items), 10, f'第七十七批变更日志应精确包含 10 条，实际 {len(items)} 条')

        for rel in ('portal.py', 'portal_assets.py', 'install.sh', 'CHANGELOG.md',
                    'tests/test_batch77_security_and_reliability_guards.py'):
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 含 CR 回车符')


if __name__ == '__main__':
    unittest.main()
