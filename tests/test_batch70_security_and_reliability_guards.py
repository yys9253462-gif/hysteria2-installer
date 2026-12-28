"""第七十批十项高/中危安全与可靠性修复回归测试（门户 2.83）。"""

import ast
import base64
import collections
import contextlib
import copy
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402
sys.path.insert(0, str(ROOT / 'tests'))
from portal_handler_fixture import handler_methods, with_routes  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')
PORTAL_TREE = ast.parse(PORTAL_SRC)
INSTALL_SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
ALPINE_SRC = (ROOT / 'alpine2debian.sh').read_text(encoding='utf-8').replace('\r\n', '\n')


def _find_bash():
    for cand in (
        '/bin/bash',
        r'C:\Program Files\Git\bin\bash.exe',
        r'C:\Program Files\Git\usr\bin\bash.exe',
        shutil.which('bash'),
    ):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


def _find_sh():
    for cand in (
        '/bin/sh',
        '/bin/dash',
        r'C:\Program Files\Git\usr\bin\sh.exe',
        r'C:\Program Files\Git\bin\sh.exe',
        shutil.which('sh'),
        _find_bash(),
    ):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


BASH_BIN = _find_bash()
SH_BIN = _find_sh()


def _to_posix(p: Path) -> str:
    s = p.resolve().as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_shell(shell_bin, script, cwd=None, env=None, timeout=25):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    with tempfile.TemporaryDirectory() as td:
        sf = Path(td) / 'run.sh'
        sf.write_bytes(script.encode('utf-8'))
        return subprocess.run(
            [shell_bin, _to_posix(sf)],
            cwd=str(cwd) if cwd else None,
            env=full_env,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _extract_portal_func(name, extra_ns=None):
    node = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    ns = dict(portal.__dict__)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=[copy.deepcopy(node)], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, f'<{name}>', 'exec'), ns)
    return ns[name]


def _extract_sh_func(src: str, name: str) -> str:
    marker = f'{name}() {{'
    start = src.index(marker)
    lines = src[start:].splitlines()
    out = []
    for idx, line in enumerate(lines):
        out.append(line)
        if idx > 0 and line == '}':
            break
    return '\n'.join(out) + '\n'


class Batch70SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十批十项高/中危安全修复及版本号与变更日志核验。"""

    # ------------------------------------------------------------------ #70-1
    def test_70_1_basic_auth_bruteforce_lock_and_api_v1_failure_window(self):
        """#70-1：管理端点基础认证接入登录锁与失败计数，匿名不误锁且 /api/v1/ 具独立按来源失败滑窗。"""
        # 1) 静态全量核查全部 is_authenticated() 调用点均带 429 锁定返回与失败计数
        # 对委托给共享处理器的入口执行未认证请求，验证状态码与失败计数。
        methods = handler_methods(PORTAL_TREE)
        protected = {
            name for name, method in methods.items()
            if any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                   and call.func.attr == 'is_authenticated' for call in ast.walk(method))
        }
        for entry in ('_h_post_manage_vmess', '_h_post_manage_vlessenc',
                      '_h_post_manage_anytls', '_h_post_manage_tuic', '_h_get_anytls_status', '_h_get_tuic_status'):
            fn = _extract_portal_func(entry)
            invoke = with_routes(fn, fn.__globals__)
            for limited, counted, status, failures in ((False, False, 401, 1), (False, True, 401, 0),
                                                       (True, False, 429, 0)):
                with self.subTest(entry=entry, limited=limited, counted=counted):
                    request = SimpleNamespace(
                        is_authenticated=lambda: False, record_failure=mock.Mock(),
                        _auth_rate_limited=limited, _auth_failed_counted=counted,
                        reply_json=lambda code, payload: (code, payload), rfile=mock.Mock())
                    self.assertEqual(invoke(request, '/tok/')[0], status)
                    self.assertEqual(request.record_failure.call_count, failures)
                    request.rfile.read.assert_not_called()
            protected.add(entry)
        self.assertTrue(set("""
            _h_post_do_upgrade _h_post_do_upgrade_impl _h_post_manage_proxy _h_post_install_gost
            _h_post_install_amneziawg _h_post_manage_amneziawg _h_post_manage_warp _h_post_install_xray
            _h_post_manage_reality _h_post_manage_vmess _h_get_vmess_status _h_get_cores_status
            _h_post_install_core _h_post_uninstall_core _h_post_manage_anytls _h_get_anytls_status
            _h_post_manage_tuic _h_get_tuic_status _h_post_manage_vlessenc _h_get_vlessenc_status
            _h_post_set_bbr _h_post_reboot_server _h_post_manage_user _h_post_install_warp do_GET
            _route_share _route_user_config _route_awg_file _h_get_traffic_speed _h_get_node_traffic_quota
            _h_post_node_traffic_quota _h_get_proxy_services _h_get_check_version _h_get_reality_status
            _h_get_bbr_status _ob_list _ob_probe _ob_manage _h_get_warp_status _h_get_cert_status _h_get_awg_state
        """.split()).issubset(protected))
        # 请求分支可以委托统一的拒绝响应，也可以为 HTML 和分享链接提供专用处理。
        for name, method in methods.items():
            if not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                       and n.func.attr == 'is_authenticated' for n in ast.walk(method)):
                continue
            if any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                   and n.func.id == '_reject_admin_request' for n in ast.walk(method)):
                continue
            snippet = ast.unparse(method)
            self.assertIn('_auth_rate_limited', snippet, name)
            self.assertIn('record_failure', snippet, name)

        # 2) 启动真实门户子进程做端到端行为验证
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            meta = {
                'public_ip': '192.0.2.10', 'server_name': 'node70.example.com',
                'listen_port': 27490, 'auth_password': 'FAKE-HY2-PASS-TEST-ONLY',
                'obfs_password': 'FAKE-OBFS-PASS-TEST-ONLY', 'is_insecure': False,
                'hop_port_range': '20000-40000', 'subscription_port': 11690,
            }
            (root / 'client_meta.json').write_text(json.dumps(meta), encoding='utf-8')
            portal.prepare(root / 'client_meta.json', port)
            pdata = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            access = json.loads((root / 'portal-access.json').read_text(encoding='utf-8'))
            prefix = '/' + pdata['token'] + '/'
            good_basic = 'Basic ' + base64.b64encode(
                f"{access['username']}:{access['password']}".encode('utf-8')
            ).decode('ascii')
            bad_basic = 'Basic ' + base64.b64encode(b'admin:wrong-guess-70').decode('ascii')
            good_api = 'Bearer ' + pdata['api_key']

            proc = subprocess.Popen(
                [sys.executable, str(ROOT / 'portal.py'), 'serve', str(root / 'portal.json')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(('127.0.0.1', port), 0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('临时门户服务未能在超时内启动')

                def req(method, path, headers=None, body=None):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                    try:
                        conn.request(method, path, body=body, headers=headers or {})
                        resp = conn.getresponse()
                        return resp.status, resp.read()
                    finally:
                        conn.close()

                # 2a) 匿名连续访问 21 次管理端点均返 401，且绝不误触 10 次登录锁
                anon_src = '198.51.100.11'
                for _ in range(21):
                    st, _ = req('GET', prefix + 'upgrade-status', {'X-Forwarded-For': anon_src})
                    self.assertEqual(st, 401)
                    time.sleep(0.025)
                st_ok, _ = req('GET', prefix + 'upgrade-status',
                               {'X-Forwarded-For': anon_src, 'Authorization': good_basic})
                self.assertEqual(st_ok, 200, '匿名 401 不得误触 10 次登录锁')

                # 2b) 来源 A 借管理端点 Basic 爆破 10 次后第 11 次返 429，且换正确凭据仍被锁
                atk_a = '198.51.100.21'
                for i in range(10):
                    st, _ = req('GET', prefix + 'bbr-status',
                                {'X-Forwarded-For': atk_a, 'Authorization': bad_basic})
                    self.assertEqual(st, 401, f'第 {i + 1} 次错 Basic 应返 401')
                    time.sleep(0.025)
                st_11, _ = req('POST', prefix + 'set-bbr',
                               {'X-Forwarded-For': atk_a, 'Authorization': bad_basic,
                                'Content-Type': 'application/json'}, '{}')
                self.assertEqual(st_11, 429, '管理端点错 Basic 达 10 次后应触发登录锁返回 429')
                st_good_locked, _ = req('GET', prefix + 'upgrade-status',
                                        {'X-Forwarded-For': atk_a, 'Authorization': good_basic})
                self.assertEqual(st_good_locked, 429, '已锁定来源换正确 Basic 凭据仍必须被拒绝')

                # 其他合法来源 B 完全不受影响
                st_other, _ = req('GET', prefix + 'upgrade-status',
                                  {'X-Forwarded-For': '203.0.113.22', 'Authorization': good_basic})
                self.assertEqual(st_other, 200)

                # 2c) 来源 C 在 /login 失败 10 次被锁后，改用正确 Basic 访问管理端点亦须返 429
                atk_c = '198.51.100.23'
                bad_login_body = urllib.parse.urlencode({'username': access['username'], 'password': 'bad'})
                for _ in range(10):
                    req('POST', prefix + 'login',
                        {'X-Forwarded-For': atk_c, 'Origin': f'http://127.0.0.1:{port}',
                         'Content-Type': 'application/x-www-form-urlencoded'},
                        bad_login_body)
                    time.sleep(0.025)
                st_bypass, _ = req('GET', prefix + 'upgrade-status',
                                   {'X-Forwarded-For': atk_c, 'Authorization': good_basic})
                self.assertEqual(st_bypass, 429, '登录页已锁定来源不得借 Basic 头绕过访问管理端点')

                # 2d) /api/v1/ 独立按来源鉴权失败滑窗：30 次错密钥后第 31 次返 429，不波及其他合法来源
                atk_api = '198.51.100.31'
                for i in range(30):
                    st, _ = req('GET', '/api/v1/node/meta',
                                {'X-Forwarded-For': atk_api, 'Authorization': 'Bearer FAKE-WRONG-API-KEY'})
                    self.assertEqual(st, 401, f'/api/v1/ 第 {i + 1} 次错密钥应返 401')
                    time.sleep(0.025)
                st_api_lock, _ = req('GET', '/api/v1/node/meta',
                                     {'X-Forwarded-For': atk_api, 'Authorization': 'Bearer FAKE-WRONG-API-KEY'})
                self.assertEqual(st_api_lock, 429, '/api/v1/ 连续 30 次错密钥后应返 429')
                st_api_same_good, _ = req('GET', '/api/v1/node/meta',
                                          {'X-Forwarded-For': atk_api, 'Authorization': good_api})
                self.assertEqual(st_api_same_good, 429, '已因枚举被锁来源在冷却期内换正确密钥亦须返 429')
                st_api_other, _ = req('GET', '/api/v1/node/meta',
                                      {'X-Forwarded-For': '203.0.113.32', 'Authorization': good_api})
                self.assertEqual(st_api_other, 200, '其他合法来源访问 /api/v1/ 不得受攻击来源限流波及')
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()

    # ------------------------------------------------------------------ #70-2
    def test_70_2_merge_cli_state_monotonic_epoch_token_pw_and_dynamic_secret(self):
        """#70-2：session_epoch 单调不减防登出会话复活、合并 token、收紧机主密码、动态读取 session_secret。"""
        self.assertIn('token', portal.CLI_OWNED_PORTAL_KEYS)

        # 1) merge_cli_owned_state 单调 session_epoch、token 与机主密码校验
        mem = {
            'port': 18080, 'token': 'tok_old_valid', 'api_key': 'ak_ok',
            'auth_hash': 'h_ok', 'session_secret': 'sec_v1', 'session_epoch': 3,
            'users': {portal.MASTER_USER_ID: {'password': 'master_pw_ok', 'expires_at': 0}},
        }
        # 磁盘旧 epoch=1 与脏 token/空机主密码不得覆盖内存
        portal.merge_cli_owned_state(mem, {
            'session_epoch': 1,
            'token': 'bad/tok',
            'users': {portal.MASTER_USER_ID: {'password': '   '}},
        })
        self.assertEqual(mem['session_epoch'], 3, '磁盘旧 session_epoch 不得回退内存已递增的登出纪元')
        self.assertEqual(mem['token'], 'tok_old_valid')
        self.assertEqual(mem['users'][portal.MASTER_USER_ID]['password'], 'master_pw_ok')

        for bad_tok in ('', '   ', 'a/b', 'a\\b', 'tok\n1', '中文tok'):
            portal.merge_cli_owned_state(mem, {'token': bad_tok})
            self.assertEqual(mem['token'], 'tok_old_valid', f'非法 token {bad_tok!r} 不得写入')
        for bad_pw in ('', '   ', 'pw\r\n1', 'pw\x001', 12345):
            portal.merge_cli_owned_state(mem, {'users': {portal.MASTER_USER_ID: {'password': bad_pw}}})
            self.assertEqual(mem['users'][portal.MASTER_USER_ID]['password'], 'master_pw_ok',
                             f'非法机主密码 {bad_pw!r} 不得覆写')

        # 合法更大 epoch、合法 token、合法 session_secret 与机主密码应正常并入
        portal.merge_cli_owned_state(mem, {
            'session_epoch': 5,
            'token': 'tok_new_valid_70',
            'session_secret': 'sec_v2',
            'users': {portal.MASTER_USER_ID: {'password': 'master_pw_new'}},
        })
        self.assertEqual(mem['session_epoch'], 5)
        self.assertEqual(mem['token'], 'tok_new_valid_70')
        self.assertEqual(mem['session_secret'], 'sec_v2')
        self.assertEqual(mem['users'][portal.MASTER_USER_ID]['password'], 'master_pw_new')

        # 2) save_data 遇到带外旧盘写回时，内存新登出纪元同样不得回退
        nodes = [n for n in ast.walk(PORTAL_TREE)
                 if isinstance(n, ast.FunctionDef) and n.name in ('save_data', '_prepare_save_payload')]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'portal.json'
            disk_old = {'token': 'tok1', 'session_epoch': 0, 'session_secret': 'sec_disk_new', 'users': {}}
            p.write_text(json.dumps(disk_old), encoding='utf-8')
            mem2 = {'token': 'tok1', 'session_epoch': 1, 'session_secret': 'sec_old', 'users': {}}
            env = {
                'data': mem2, 'data_lock': threading.RLock(), 'json': json, 'hashlib': hashlib,
                'portal_path': p, 'atomic_write_private': portal.atomic_write_private,
                'state_write_lock': threading.RLock(), 'portal_state_file_lock': lambda *_: contextlib.nullcontext(),
                'contextlib': contextlib, 'disk_state': {'digest': b'stale-digest'},
                'merge_cli_owned_state': portal.merge_cli_owned_state,
            }
            exec(compile(ast.Module(body=copy.deepcopy(nodes), type_ignores=[]), '<save70>', 'exec'), env)
            env['save_data']()
            saved = json.loads(p.read_text(encoding='utf-8'))
            self.assertEqual(saved['session_epoch'], 1, 'save_data 合并旧盘不得复活已登出纪元')
            self.assertEqual(saved['session_secret'], 'sec_disk_new')

        # 3) AST 确认 serve() 移除静态局部 session_secret，且动态 current_session_secret() 即时生效
        serve_fn = next(n for n in PORTAL_TREE.body if isinstance(n, ast.FunctionDef) and n.name == 'serve')
        for stmt in serve_fn.body:
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    self.assertFalse(isinstance(tgt, ast.Name) and tgt.id == 'session_secret',
                                     'serve() 不得保留静态闭包局部变量 session_secret')

        s_idx = PORTAL_SRC.index('    SESSION_MAX_AGE = ')
        e_idx = PORTAL_SRC.index('    # SPEEDTEST_TARGETS', s_idx)
        block = '\n'.join(ln[4:] if ln.startswith('    ') else ln
                          for ln in PORTAL_SRC[s_idx:e_idx].splitlines())
        live_data = {'token': 'tok_dyn', 'session_epoch': 0, 'session_secret': 'sec_v1', 'auth_hash': 'hash_fb'}
        sess_ns = {'data': live_data, 'data_lock': threading.RLock(), 'hmac': hmac, 'hashlib': hashlib, 'time': time}
        exec(compile(block, '<sess70>', 'exec'), sess_ns)
        c1 = sess_ns['sign_session']('tok_dyn')
        self.assertTrue(sess_ns['verify_session'](f'hy2_session={c1}'))
        self.assertEqual(sess_ns['current_session_secret'](), 'sec_v1')
        # 运行期带外刷新替换 session_secret 后立即生效、旧签发失效
        live_data['session_secret'] = 'sec_v2'
        self.assertEqual(sess_ns['current_session_secret'](), 'sec_v2')
        self.assertFalse(sess_ns['verify_session'](f'hy2_session={c1}'),
                         'session_secret 运行期更新后旧密钥签发会话必须失效')
        c2 = sess_ns['sign_session']('tok_dyn')
        self.assertTrue(sess_ns['verify_session'](f'hy2_session={c2}'))
        # 缺失/损坏回落 auth_hash
        live_data['session_secret'] = '   '
        self.assertEqual(sess_ns['current_session_secret'](), 'hash_fb')

    # ------------------------------------------------------------------ #70-3
    def test_70_3_private_reject_rules_ipv6_unspecified_mapped_nat64_and_engines(self):
        """#70-3：PRIVATE_REJECT_RULES 覆盖未指定、七段 IPv4 映射 IPv6 私网、NAT64 与 198.18/15 且四引擎继承。"""
        expected_new = (
            '::/128',
            '::ffff:127.0.0.0/104',
            '::ffff:10.0.0.0/104',
            '::ffff:172.16.0.0/108',
            '::ffff:192.168.0.0/112',
            '::ffff:169.254.0.0/112',
            '::ffff:100.64.0.0/106',
            '::ffff:0.0.0.0/104',
            '64:ff9b::/96',
            '198.18.0.0/15',
        )
        for cidr in expected_new:
            self.assertIn(cidr, portal.PRIVATE_REJECT_RULES, f'缺少私网拒访段: {cidr}')

        nets = [ipaddress.ip_network(c, strict=True) for c in portal.PRIVATE_REJECT_RULES]

        def blocked(addr_str):
            ip = ipaddress.ip_address(addr_str)
            return any(ip.version == n.version and ip in n for n in nets)

        for target in (
            '::', '::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:172.16.0.1',
            '::ffff:192.168.1.1', '::ffff:169.254.169.254', '::ffff:100.64.0.1',
            '::ffff:0.0.0.0', '64:ff9b::7f00:1', '198.18.0.1',
        ):
            self.assertTrue(blocked(target), f'高危内网/回环目标未被拦截: {target}')

        for public in ('::ffff:1.1.1.1', '2606:4700:4700::1111', '1.1.1.1', '8.8.8.8'):
            self.assertFalse(blocked(public), f'合法公网地址被误拦截: {public}')

        # 四大代理引擎均自动继承全部网段
        hy2_acl = '\n'.join(portal._acl_head())
        xray_cfg = portal.add_private_network_guard({})
        xray_ips = set(xray_cfg['routing']['rules'][0]['ip'])
        anytls_cfg = portal.build_anytls_config(
            {'port': 2083, 'domain': 'at.example.com', 'secret': 'sec'},
            {'users': {}}, '/tmp/c.pem', '/tmp/k.pem',
        )
        anytls_cidrs = set(next(
            r['ip_cidr'] for r in anytls_cfg['route']['rules']
            if isinstance(r, dict) and r.get('action') == 'reject' and 'ip_cidr' in r
        ))
        tuic_cfg = portal.build_tuic_config(
            {'port': 2096, 'domain': 'tu.example.com', 'secret': 'sec'},
            {'users': {}}, '/tmp/c.pem', '/tmp/k.pem',
        )
        tuic_cidrs = set(next(
            r['ip_cidr'] for r in tuic_cfg['route']['rules']
            if isinstance(r, dict) and r.get('action') == 'reject' and 'ip_cidr' in r
        ))
        for cidr in expected_new:
            self.assertIn(f'reject({cidr})', hy2_acl)
            if cidr.lower().startswith('::ffff:'):
                # Xray 路由解析器会将 ::ffff:a.b.c.d 规约为 4 字节 IPv4 地址（合法掩码上限 32），
                # 传入 /104~/112 会触发退出码 23 拒载，须剔除并依赖 IPv4 网段与内核自动规约拦截。
                self.assertNotIn(cidr, xray_ips)
            else:
                self.assertIn(cidr, xray_ips)
            self.assertIn(cidr, anytls_cidrs)
            self.assertIn(cidr, tuic_cidrs)
        self.assertEqual(len(xray_ips), 14)
        self.assertEqual(xray_ips, set(portal.XRAY_PRIVATE_REJECT_IPS))
        self.assertIn("list(PRIVATE_REJECT_RULES) + ['localhost', '*.localhost']", PORTAL_SRC)

    # ------------------------------------------------------------------ #70-4
    def test_70_4_forwarded_headers_loopback_multiheader_and_scoped_login_clear(self):
        """#70-4：回环对端校验 + 多同名头合并取最后非空项；clear_login_failures 仅清除当前来源。"""
        ns = dict(portal.__dict__, data_lock=threading.RLock())
        methods = {
            name: _extract_portal_func(name, ns)
            for name in ('_web_source_key', '_is_https_request', 'login_rate_limited',
                         'record_login_failure', 'clear_login_failures')
        }

        # 1) 真实 HTTPMessage 多同名 X-Forwarded-For / X-Forwarded-Proto
        msg = http.client.HTTPMessage()
        msg.add_header('X-Forwarded-For', '10.0.0.1')
        msg.add_header('X-Forwarded-For', '198.51.100.8,  ')
        msg.add_header('X-Forwarded-Proto', 'http')
        msg.add_header('X-Forwarded-Proto', 'https')

        h_loop = SimpleNamespace(headers=msg, client_address=('127.0.0.1', 50001), connection=None)
        self.assertEqual(methods['_web_source_key'](h_loop), portal.auth_rate_key('198.51.100.8'))
        self.assertTrue(methods['_is_https_request'](h_loop))

        h_loop6 = SimpleNamespace(headers=msg, client_address=('::1', 50002), connection=None)
        self.assertEqual(methods['_web_source_key'](h_loop6), portal.auth_rate_key('198.51.100.8'))
        self.assertTrue(methods['_is_https_request'](h_loop6))

        # 逗号拼接末项为准：http, https -> True；https, http -> False
        self.assertTrue(methods['_is_https_request'](
            SimpleNamespace(headers={'X-Forwarded-Proto': 'http, https'}, client_address=('127.0.0.1', 1), connection=None)))
        self.assertFalse(methods['_is_https_request'](
            SimpleNamespace(headers={'X-Forwarded-Proto': 'https, http'}, client_address=('127.0.0.1', 1), connection=None)))

        # 非回环对端直连伪造转发头必须被忽略
        h_remote = SimpleNamespace(headers=msg, client_address=('203.0.113.77', 44321), connection=None)
        self.assertEqual(methods['_web_source_key'](h_remote), portal.auth_rate_key('203.0.113.77'))
        self.assertFalse(methods['_is_https_request'](h_remote))

        # 兼容无 client_address 的测试桩
        h_stub = SimpleNamespace(headers={'X-Forwarded-For': '198.51.100.9', 'X-Forwarded-Proto': 'https'}, connection=None)
        self.assertEqual(methods['_web_source_key'](h_stub), portal.auth_rate_key('198.51.100.9'))
        self.assertTrue(methods['_is_https_request'](h_stub))

        # 2) clear_login_failures 仅清除当前来源并按数量剔除全局条目，保留其他攻击者锁定态
        server = SimpleNamespace(login_failures=[], login_source_failures=collections.OrderedDict())
        clock = [5000.0]

        def make_h(ip):
            h = SimpleNamespace(server=server, headers={'X-Forwarded-For': ip}, client_address=('127.0.0.1', 1))
            h._web_source_key = lambda: methods['_web_source_key'](h)
            return h

        with mock.patch.object(portal.time, 'monotonic', lambda: clock[0]):
            for _ in range(10):
                clock[0] += 0.1
                methods['record_login_failure'](make_h('198.51.100.51'))
            for _ in range(3):
                clock[0] += 0.1
                methods['record_login_failure'](make_h('203.0.113.52'))
            self.assertEqual(len(server.login_failures), 13)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertTrue(methods['login_rate_limited'](make_h('198.51.100.51')))

            # 管理员在来源 B 成功登录清桶
            methods['clear_login_failures'](make_h('203.0.113.52'))
            self.assertEqual(len(server.login_failures), 10, '全局防分布式爆破计数不应被连带清空')
            self.assertNotIn(portal.auth_rate_key('203.0.113.52'), server.login_source_failures)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertTrue(methods['login_rate_limited'](make_h('198.51.100.51')),
                                '其他已锁定攻击者不得因管理员成功登录而被解封')

    # ------------------------------------------------------------------ #70-5
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh')
    def test_70_5_alpine2debian_dhcp_client_and_grub_classic_ifnames(self):
        """#70-5：alpine2debian.sh 按发行代号显式装动态地址客户端，并在 update-grub 前幂等写经典网卡名参数。"""
        # 1) 静态验证装包段覆盖 bookworm 与 trixie，且引导修补位于 update-grub 之前
        self.assertIn('dhcpcd-base', ALPINE_SRC)
        self.assertIn('isc-dhcp-client', ALPINE_SRC)
        pos_grub_fix = ALPINE_SRC.index('ensure_grub_classic_ifnames "$MOUNT_DIR/etc/default/grub"')
        pos_update_grub = ALPINE_SRC.index('chroot "$MOUNT_DIR" update-grub')
        self.assertLess(pos_grub_fix, pos_update_grub, '引导参数写入必须位于 update-grub 之前')

        # 2) 运行时验证不同 DEBIAN_SUITE 下的 chroot 脚本均选择对应动态地址客户端
        body_start = ALPINE_SRC.index('BODY=$(cat <<CHROOT_EOF')
        body_end = ALPINE_SRC.index('\nCHROOT_EOF\n)', body_start) + len('\nCHROOT_EOF\n)')
        body_snippet = ALPINE_SRC[body_start:body_end]
        for suite, expected_pkg in (('trixie', 'dhcpcd-base'), ('bookworm', 'isc-dhcp-client')):
            script = (
                f'DEBIAN_SUITE="{suite}" MIRROR="http://deb.debian.org/debian" '
                'SECURITY_MIRROR="http://security.debian.org/debian-security" '
                'TIMEZONE="Asia/Shanghai" HOSTNAME="debian" ROOT_PART="/dev/vda1"\n'
                + body_snippet + '\nprintf "%s\n" "$BODY"\n'
            )
            res = _run_shell(SH_BIN, script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f'_dhcp_pkg="{expected_pkg}"', res.stdout)

        # 3) 运行时验证 ensure_grub_classic_ifnames：正常追加、二次幂等、缺行补齐、拒绝符号链接
        fn_grub = _extract_sh_func(ALPINE_SRC, 'ensure_grub_classic_ifnames')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            g1 = root / 'grub_normal'
            g1.write_text('GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="console=ttyS0,115200"\n',
                          encoding='utf-8', newline='\n')
            g2 = root / 'grub_missing'
            g2.write_text('GRUB_TIMEOUT=5\n', encoding='utf-8', newline='\n')
            g3 = root / 'grub_trailing_space'
            g3.write_text('GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="console=ttyS0 quiet"   \n',
                          encoding='utf-8', newline='\n')
            g4 = root / 'grub_inline_comment'
            g4.write_text('GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="quiet" # keep classic\n',
                          encoding='utf-8', newline='\n')
            g5 = root / 'grub_single_comment'
            g5.write_text("GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX='quiet' # single quote\n",
                          encoding='utf-8', newline='\n')
            g6 = root / 'grub_unquoted_comment'
            g6.write_text('GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX=quiet # bare value\n',
                          encoding='utf-8', newline='\n')
            g_target = root / 'grub_real_target'
            g_target.write_text('UNCHANGED=1\n', encoding='utf-8', newline='\n')
            g_link = root / 'grub_symlink'

            run_ok = (
                'set -eu\ndie() { echo "DIE:$*" >&2; exit 1; }\n' + fn_grub
                + f'ensure_grub_classic_ifnames "{_to_posix(g1)}"\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(g1)}"\n'  # 二次幂等
                + f'ensure_grub_classic_ifnames "{_to_posix(g2)}"\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(g3)}"\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(g3)}"\n'  # 尾空白二次幂等
                + f'ensure_grub_classic_ifnames "{_to_posix(g4)}"\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(g4)}"\n'  # 行尾注释二次幂等
                + f'ensure_grub_classic_ifnames "{_to_posix(g5)}"\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(g6)}"\n'
            )
            res_ok = _run_shell(SH_BIN, run_ok)
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
            txt1 = g1.read_text(encoding='utf-8')
            self.assertIn('GRUB_CMDLINE_LINUX="console=ttyS0,115200 net.ifnames=0 biosdevname=0"', txt1)
            self.assertEqual(txt1.count('net.ifnames=0'), 1, '二次调用不得重复追加 net.ifnames=0')
            self.assertEqual(txt1.count('biosdevname=0'), 1, '二次调用不得重复追加 biosdevname=0')
            txt2 = g2.read_text(encoding='utf-8')
            self.assertIn('GRUB_CMDLINE_LINUX="net.ifnames=0 biosdevname=0"', txt2)
            # 全部形态产物均须经真实 sh 点号加载（模拟 update-grub）退出码 0 且变量值精确匹配
            expected_values = [
                (g1, 'console=ttyS0,115200 net.ifnames=0 biosdevname=0'),
                (g2, 'net.ifnames=0 biosdevname=0'),
                (g3, 'console=ttyS0 quiet net.ifnames=0 biosdevname=0'),
                (g4, 'quiet net.ifnames=0 biosdevname=0'),
                (g5, 'quiet net.ifnames=0 biosdevname=0'),
                (g6, 'quiet net.ifnames=0 biosdevname=0'),
            ]
            for gfile, exp_val in expected_values:
                chk = _run_shell(
                    SH_BIN,
                    f'set -eu\nGRUB_CMDLINE_LINUX=""\n. "{_to_posix(gfile)}"\nprintf "%s" "$GRUB_CMDLINE_LINUX"\n',
                )
                self.assertEqual(chk.returncode, 0, f'{gfile.name} 无法被 sh 点号加载: {chk.stderr}\n{gfile.read_text(encoding="utf-8")}')
                self.assertEqual(chk.stdout, exp_val, f'{gfile.name} 加载后参数不符: {chk.stdout!r}')
            self.assertIn('# keep classic', g4.read_text(encoding='utf-8'))
            self.assertIn('# single quote', g5.read_text(encoding='utf-8'))
            self.assertIn('# bare value', g6.read_text(encoding='utf-8'))

            # 符号链接必须被拒绝且不改写目标文件（校验函数含 [ ! -L "$_grub_cfg" ]，支持真软链的系统实跑验拒）
            self.assertIn('[ ! -L "$_grub_cfg" ]', fn_grub)
            run_sym = (
                'set -eu\ndie() { echo "DIE:$*" >&2; exit 44; }\n' + fn_grub
                + f'ln -s "{_to_posix(g_target)}" "{_to_posix(g_link)}" 2>/dev/null || exit 86\n'
                + f'[ -L "{_to_posix(g_link)}" ] || exit 86\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(g_link)}"\n'
            )
            res_sym = _run_shell(SH_BIN, run_sym)
            if res_sym.returncode != 86:
                self.assertEqual(res_sym.returncode, 44, f'符号链接 /etc/default/grub 必须被拒绝: {res_sym.stderr}')
                self.assertEqual(g_target.read_text(encoding='utf-8'), 'UNCHANGED=1\n')

    # ------------------------------------------------------------------ #70-6
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh')
    def test_70_6_alpine2debian_unmount_before_wipe_abort_and_exit_cleanup(self):
        """#70-6：先卸净挂载再擦签、3 轮卸载失败立即中止、挂载前拒软链及统一退出逆序卸载防误重启。"""
        # 1) 提取第 5 步清理循环：活跃盘 3 轮未清空必须 die 且 0 次 wipe_disk / 0 次 umount -l
        step5_start = ALPINE_SRC.index('    _round=0\n    _clean_ok=0')
        step5_end = ALPINE_SRC.index('\nfi\n\n# 等设备真正闲置下来', step5_start)
        step5_body = ALPINE_SRC[step5_start:step5_end]
        self.assertNotIn('umount -l', step5_body, '默认清盘流程严禁懒卸载后继续清盘')

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_busy = root / 'busy.log'
            script_busy = (
                'set -eu\nDISK=/dev/vda\n'
                f'LOG="{_to_posix(log_busy)}"\n'
                'info() { :; }; warn() { :; }; ok() { :; }; sleep() { :; }\n'
                'die() { echo "DIE:$*" >> "$LOG"; exit 42; }\n'
                'release_disk() { echo "RELEASE:$1" >> "$LOG"; }\n'
                'disk_mounts() { echo "MOUNTS:$1" >> "$LOG"; echo "/mnt/busy"; }\n'
                'disk_devices() { echo "$1"; }\n'
                'wipe_disk() { echo "WIPE:$1" >> "$LOG"; }\n'
                'umount() { echo "UMOUNT:$*" >> "$LOG"; }\n'
                + step5_body + '\necho "REACHED_DD" >> "$LOG"\n'
            )
            r_busy = _run_shell(SH_BIN, script_busy)
            self.assertEqual(r_busy.returncode, 42, r_busy.stdout + r_busy.stderr)
            events_busy = log_busy.read_text(encoding='utf-8').splitlines()
            self.assertFalse(any(e.startswith('WIPE:') for e in events_busy), f'活跃挂载未卸净竟先擦签: {events_busy}')
            self.assertFalse(any('UMOUNT:-l' in e for e in events_busy), f'不得执行懒卸载: {events_busy}')
            self.assertNotIn('REACHED_DD', events_busy)
            self.assertTrue(any(e.startswith('DIE:') for e in events_busy))

            # 2) 第 2 轮卸载清空后才执行 wipe_disk，严格先卸净后擦签
            log_r2 = root / 'r2.log'
            cnt_f = root / 'cnt'
            script_r2 = (
                'set -eu\nDISK=/dev/vda\n'
                f'LOG="{_to_posix(log_r2)}"\nCNT="{_to_posix(cnt_f)}"\n'
                'echo 0 > "$CNT"\n'
                'info() { :; }; warn() { :; }; ok() { :; }; sleep() { :; }\n'
                'die() { echo "DIE:$*" >> "$LOG"; exit 42; }\n'
                'release_disk() { echo "RELEASE:$1" >> "$LOG"; }\n'
                'disk_mounts() {\n'
                '  c=$(cat "$CNT"); c=$((c + 1)); echo "$c" > "$CNT"\n'
                '  echo "MOUNTS:$c" >> "$LOG"\n'
                '  [ "$c" -lt 2 ] && echo "/mnt/busy" || true\n'
                '}\n'
                'disk_devices() { echo "$1"; }\n'
                'wipe_disk() { echo "WIPE:$1" >> "$LOG"; }\n'
                + step5_body + '\n'
            )
            r_r2 = _run_shell(SH_BIN, script_r2)
            self.assertEqual(r_r2.returncode, 0, r_r2.stdout + r_r2.stderr)
            ev2 = log_r2.read_text(encoding='utf-8').splitlines()
            self.assertEqual(ev2, ['RELEASE:/dev/vda', 'MOUNTS:1', 'RELEASE:/dev/vda', 'MOUNTS:2', 'WIPE:/dev/vda'])

            # 3) 挂载前拒软链 & cleanup_target_mounts 异常退出逆序卸 sys/proc/dev 再卸 MOUNT_DIR，收尾失败拒重启
            self.assertIn('[ ! -L "$MOUNT_DIR" ]', ALPINE_SRC)
            fn_clean = _extract_sh_func(ALPINE_SRC, 'cleanup_target_mounts')
            fn_on_exit = _extract_sh_func(ALPINE_SRC, '_on_exit_cleanup')
            mnt = root / 'mnt_debian'
            (mnt / 'tmp').mkdir(parents=True)
            (mnt / 'tmp' / '_setup.sh').write_text('x', encoding='utf-8')
            (mnt / 'tmp' / '_rootpw').write_text('root:FAKE-PW-TEST-ONLY\n', encoding='utf-8')
            um_log = root / 'um.log'
            script_exit = (
                'set -eu\n'
                f'MOUNT_DIR="{_to_posix(mnt)}"\n'
                f'UMLOG="{_to_posix(um_log)}"\n'
                '_TARGET_MOUNTED=1\n_MOUNTED_BINDS="sys proc dev"\n'
                'sync() { echo "SYNC" >> "$UMLOG"; }\n'
                'umount() { echo "UMOUNT:$1" >> "$UMLOG"; return 0; }\n'
                + fn_clean + fn_on_exit
                + "trap '_on_exit_cleanup' EXIT\n"
                + 'exit 9\n'
            )
            r_ex = _run_shell(SH_BIN, script_exit)
            self.assertEqual(r_ex.returncode, 9)
            self.assertFalse((mnt / 'tmp' / '_rootpw').exists(), '异常退出必须清理 _rootpw')
            self.assertFalse((mnt / 'tmp' / '_setup.sh').exists(), '异常退出必须清理 _setup.sh')
            um_lines = um_log.read_text(encoding='utf-8').splitlines()
            self.assertEqual(
                um_lines,
                [f'UMOUNT:{_to_posix(mnt)}/sys', f'UMOUNT:{_to_posix(mnt)}/proc',
                 f'UMOUNT:{_to_posix(mnt)}/dev', 'SYNC', f'UMOUNT:{_to_posix(mnt)}'],
            )

            # 收尾卸载失败必须返回非零并阻止自动重启
            tail_start = ALPINE_SRC.index('# ── 收尾：卸载')
            tail_block = ALPINE_SRC[tail_start:]
            rb_flag = root / 'rebooted'
            script_fail_um = (
                'set -eu\nDRY_RUN=0\nASSUME_YES=1\nDEBIAN_LABEL=Debian\n'
                f'MOUNT_DIR="{_to_posix(mnt)}"\n'
                '_TARGET_MOUNTED=1\n_MOUNTED_BINDS="sys"\n'
                'info() { :; }; ok() { :; }; warn() { :; }; err() { :; }\n'
                'die() { echo "DIE:$*"; exit 55; }\n'
                f'run() {{ echo "$*" > "{_to_posix(rb_flag)}"; }}\n'
                'sync() { :; }\n'
                'umount() { return 1; }\n'
                + fn_clean + tail_block + '\n'
            )
            r_fu = _run_shell(SH_BIN, script_fail_um)
            self.assertEqual(r_fu.returncode, 55, r_fu.stdout + r_fu.stderr)
            self.assertFalse(rb_flag.exists(), '收尾卸载失败绝不得触发自动重启')

    # ------------------------------------------------------------------ #70-7
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_70_7_install_sh_all_python3_isolated_and_portal_unit_es(self):
        """#70-7：install.sh 与内嵌 do_upgrade.sh 零残留裸 python3 内联调用且门户单元用 -E -s，工作目录投毒零触发。"""
        # 1) 全量静态扫描 install.sh 确认无任何裸 python3 -c / python3 -
        bare = []
        for idx, line in enumerate(INSTALL_SRC.splitlines(), 1):
            s = line.strip()
            if s.startswith('#'):
                continue
            if re.search(r'\bpython3\s+(-c(?=\s)|-(?=\s))', line):
                bare.append((idx, s))
        self.assertEqual(bare, [], f'install.sh 仍残留未隔离裸 python3 内联调用: {bare}')
        self.assertIn('ExecStart=/usr/bin/python3 -E -s ${HY2_DIR}/portal.py serve ${HY2_DIR}/portal.json', INSTALL_SRC)
        self.assertNotIn('ExecStart=/usr/bin/python3 ${HY2_DIR}/portal.py serve ${HY2_DIR}/portal.json', INSTALL_SRC)

        # 2) 在投毒工作目录（放置伪造 socket.py / json.py / ast.py）真跑提取出的内联调用，哨兵零触发
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sentinel = root / 'pwned.flag'
            poison_code = f'open({str(sentinel)!r}, "w", encoding="utf-8").write("PWNED")\n'
            for mod_name in ('socket.py', 'json.py', 'ast.py'):
                (root / mod_name).write_text(poison_code, encoding='utf-8')
            sample_py = root / 'sample.py'
            sample_py.write_text('x = 1\n', encoding='utf-8')

            fn_resolve = _extract_sh_func(INSTALL_SRC, 'resolve_domain_ips')
            fn_owner = _extract_sh_func(INSTALL_SRC, 'port_owner')
            ast_line = next(
                ln.strip() for ln in INSTALL_SRC.splitlines()
                if 'ast.parse(open(sys.argv[1],encoding="utf-8").read())' in ln
            ).rstrip('&').strip()

            py_cmd = _to_posix(Path(sys.executable))
            bash_script = (
                'set -u\n'
                f'python3() {{ "{py_cmd}" "$@"; }}\n'
                'getent() { return 1; }; dig() { return 1; }; nslookup() { return 1; }; host() { return 1; }; ss() { return 1; }\n'
                'command() { if [[ "$1" == "-v" && "$2" == "python3" ]]; then return 0; fi; builtin command "$@"; }\n'
                + fn_resolve + fn_owner
                + 'resolve_domain_ips "localhost" >/dev/null 2>&1 || true\n'
                + 'port_owner 65432 tcp >/dev/null 2>&1 || true\n'
                + f'_tmp_m="{_to_posix(sample_py)}"\n'
                + f'{ast_line}\n'
            )
            res = _run_shell(BASH_BIN, bash_script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(sentinel.exists(), '工作目录同名标准库模块被非隔离 python3 劫持执行！')

    # ------------------------------------------------------------------ #70-8
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_70_8_install_sh_curl_https_proto_redir_and_max_redirs(self):
        """#70-8：install.sh 及 do_upgrade.sh 全部远端加密 curl -L 强制加密重定向与跳数上限，且保留纯 http 触发。"""
        curl_l_lines = []
        for idx, line in enumerate(INSTALL_SRC.splitlines(), 1):
            s = line.strip()
            if s.startswith('#') or s.startswith('echo '):
                continue
            if re.search(r'\bcurl\s+-[A-Za-z]*L[A-Za-z]*\b', line):
                curl_l_lines.append((idx, s))

        # 安装器和生成工具共享提交与清单读取，加上独立抽出的 hy2_resolve_latest_tag 两处远端请求，共 27 处。
        self.assertEqual(len(curl_l_lines), 27, f'远端加密 curl -L 应为 27 处，实际 {len(curl_l_lines)} 处')
        for idx, s in curl_l_lines:
            self.assertIn("--proto '=https'", s, f'第 {idx} 行缺少 --proto \'=https\': {s}')
            self.assertIn("--proto-redir '=https'", s, f'第 {idx} 行缺少 --proto-redir \'=https\': {s}')
            self.assertIn('--max-redirs', s, f'第 {idx} 行缺少 --max-redirs: {s}')

        self.assertNotIn('--max-filesize=', INSTALL_SRC, '严禁使用 --max-filesize= 等号写法')
        # 公网 IP 探测行带 --proto '=https' 与 --max-filesize 1024
        ip_line = next(ln.strip() for ln in INSTALL_SRC.splitlines() if '"$_ip_src"' in ln and 'curl' in ln)
        self.assertIn("--proto '=https'", ip_line)
        self.assertIn('--max-filesize 1024', ip_line)
        # 保留纯 http://${domain}/ 签发触发行不变
        http_line = next(ln.strip() for ln in INSTALL_SRC.splitlines()
                         if 'http://${domain}/' in ln and not ln.strip().startswith('#'))
        self.assertNotIn('--proto-redir', http_line)
        self.assertNotIn('-L', http_line)

        # 运行时桩化 curl() 验证真实透传参数
        fn_pf = _extract_sh_func(INSTALL_SRC, 'portal_fetch_files')
        fn_ip = _extract_sh_func(INSTALL_SRC, 'get_public_ip')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            args_log = root / 'curl_args.log'
            script = (
                'set -u\nPORTAL_FILES="portal.py"\nMETER_FILES=""\n'
                'log_err() { :; }; log_warn() { :; }; log_info() { :; }\n'
                f'curl() {{ printf "%s\\n" "$*" >> "{_to_posix(args_log)}"; return 7; }}\n'
                + fn_pf + fn_ip
                + f'portal_fetch_files "{_to_posix(root)}" "https://cdn.example" raw || true\n'
                + 'get_public_ip || true\n'
            )
            _run_shell(BASH_BIN, script)
            logged = args_log.read_text(encoding='utf-8').splitlines()
            self.assertGreaterEqual(len(logged), 2)
            self.assertIn('--proto =https --proto-redir =https --max-redirs 5', logged[0])
            self.assertIn('--proto =https --max-time 5 --max-filesize 1024', logged[1])

    # ------------------------------------------------------------------ #70-9
    def test_70_9_uri_delimiters_reality_urlencode_admin_sub_quote_and_vmess_host(self):
        """#70-9：主机标量拦截 URI 定界符、Reality 用 urlencode、管理员订阅凭据编码一致且 VMess host 对齐 sni。"""
        # 1) _clean_host_scalar 拒绝全部 URI 定界符，保留合法主机名与 IPv4/IPv6
        for bad in (
            'a@evil.com', 'evil.com/path', 'evil.com?x=1', 'evil.com#frag',
            'a.com&security=none', 'a.com=1', 'a.com%2f', 'a.com\\x',
            'a.com"x', "a.com'x", 'a.com<x>', 'a.com>x',
        ):
            self.assertEqual(portal._clean_host_scalar(bad), '', f'脏主机标量未被拦截: {bad!r}')
        for good in ('node-1.example.com', '203.0.113.9', '2001:db8::1'):
            self.assertEqual(portal._clean_host_scalar(good), good)
        # 带合法外层方括号的 IPv6 地址应剥离方括号规范为纯 IPv6 字面量（第 76 批订阅规范化）
        self.assertEqual(portal._clean_host_scalar('[2001:db8::1]'), '2001:db8::1')

        # 2) reality_uri_for_user 使用 urlencode 且保持键序、防止参数注入
        rcfg = {
            'port': 8443, 'dest_sni': 'www.apple.com',
            'public_key': 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde', 'short_id': 'a1b2c3d4',
        }
        uri_ok = portal.reality_uri_for_user(rcfg, 'alice', '203.0.113.9')
        pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(uri_ok).query)
        self.assertEqual([k for k, _ in pairs],
                         ['security', 'encryption', 'pbk', 'headerType', 'fp', 'type', 'flow', 'sni', 'sid'])
        # 即使上游解析器放行了含 &security=none#x 的 sni，urlencode 仍须严格百分号编码阻止参数覆盖
        with mock.patch.object(portal, 'reality_client_params',
                               return_value=(8443, 'a.com&security=none#x', rcfg['public_key'], 'a1b2c3d4')):
            uri_enc = portal.reality_uri_for_user(rcfg, 'alice', '203.0.113.9')
        qs_map = urllib.parse.parse_qs(urllib.parse.urlsplit(uri_enc).query)
        self.assertEqual(qs_map['security'], ['reality'], 'dest_sni 中的 &security=none 不得注入覆盖参数')
        self.assertEqual(qs_map['sni'], ['a.com&security=none#x'])
        self.assertEqual(portal.reality_uri_for_user(rcfg, 'alice', '1.1.1.1@evil.com'), '')

        # 3) prepare 与 _refresh_portal_state 统一对管理员订阅凭据编码，page_digest 与 regenerate_page 逐字节一致
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta_p = root / 'client_meta.json'
            meta_obj = {
                'server_name': 'node.example.com', 'public_ip': '203.0.113.9',
                'listen_port': 443, 'subscription_port': 11690,
                'auth_password': 'FAKE-HY2-PASS-TEST-ONLY', 'is_insecure': False,
            }
            meta_p.write_text(json.dumps(meta_obj), encoding='utf-8')
            with mock.patch.object(portal, 'sync_cert_trust'), \
                 mock.patch.object(portal, 'sync_pin'), \
                 mock.patch.object(portal, 'qr_svg_for', return_value=None), \
                 mock.patch.object(portal.secrets, 'token_hex', side_effect=['u@1', 'tok70', 'sec70', 'ak70']), \
                 mock.patch.object(portal.secrets, 'token_urlsafe', return_value='p?#@%/1'):
                portal.prepare(str(meta_p), 18080)
            pdata = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            self.assertIn('https://u%401:p%3F%23%40%25%2F1@node.example.com:11690/tok70/clash.yaml', pdata['page'])

            # refresh 产出的 page_digest 须与 regenerate_page 完全一致
            with mock.patch.object(portal, 'sync_cert_trust'), \
                 mock.patch.object(portal, 'sync_pin'), \
                 mock.patch.object(portal, 'qr_svg_for', return_value=None):
                portal._refresh_portal_state(str(meta_p), config_path=str(root / 'config.yaml'), precomputed_qr=None)
            refreshed = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            access = json.loads((root / 'portal-access.json').read_text(encoding='utf-8'))
            uri_a, clash_a, sing_a = portal.artifacts(meta_obj)
            expected_sub = (
                f"https://{urllib.parse.quote(access['username'], safe='')}:"
                f"{urllib.parse.quote(access['password'], safe='')}@"
                f"{portal._host_for_url(portal.meta_display_host(meta_obj))}:11690/{refreshed['token']}/clash.yaml"
            )
            expected_page = portal.page_html(
                meta_obj, uri_a, expected_sub, clash_a, sing_a,
                users=refreshed['users'], api_key=refreshed['api_key'], token=refreshed['token'],
                session_secret=refreshed['session_secret'],
                username=access['username'], password=access['password'],
            )
            self.assertEqual(refreshed['page_digest'],
                             hashlib.sha256(expected_page.encode('utf-8')).hexdigest(),
                             '_refresh_portal_state 与运行期已编码订阅链接的 page_digest 必须逐字节一致')

        # 4) vmess_uri_for_user 分离 domain 与 sni 时 host 必须对齐 sni
        vcfg = {'domain': 'cdn.example.com', 'sni': 'origin.example.com', 'port': 2053, 'ws_path': '/ws'}
        vuri = portal.vmess_uri_for_user(vcfg, 'alice', '203.0.113.9')
        self.assertTrue(vuri.startswith('vmess://'))
        vobj = json.loads(base64.b64decode(vuri[len('vmess://'):]).decode('utf-8'))
        self.assertEqual(vobj['add'], 'cdn.example.com')
        self.assertEqual(vobj['sni'], 'origin.example.com')
        self.assertEqual(vobj['host'], 'origin.example.com', 'VMess 直链 host 必须对齐 sni')

    # ------------------------------------------------------------------ #70-10
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_70_10_legacy_uncommented_iptables_unit_four_factor_migration(self):
        """#70-10：_hy2_iptables_unit_owned 支持存量旧版无注释单元四重强特征迁移，并继续拒绝伪造与软链单元。"""
        fn_owned = _extract_sh_func(INSTALL_SRC, '_hy2_iptables_unit_owned')
        fn_clear_chain = _extract_sh_func(INSTALL_SRC, '_clear_hop_chain')
        fn_persist = _extract_sh_func(INSTALL_SRC, 'persist_hopping_rules')
        fn_clear = _extract_sh_func(INSTALL_SRC, 'clear_all_hopping_rules')
        fn_setup = _extract_sh_func(INSTALL_SRC, 'setup_iptables_port_hopping')
        self.assertIn('[[ ! -L "$unit" && -f "$unit" ]]', fn_owned)
        self.assertNotIn('${HY2_META_FILE:-', fn_owned)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            unit = root / 'hy2-iptables.service'
            meta = root / 'client_meta.json'
            calls_log = root / 'ipt.log'
            unit_p = _to_posix(unit)
            meta_p = _to_posix(meta)
            log_p = _to_posix(calls_log)

            meta.write_text(json.dumps({'hop_port_range': '20000-40000', 'listen_port': 27490}),
                            encoding='utf-8', newline='\n')
            legacy_unit_text = (
                '[Unit]\n'
                'Description=Hysteria 2 Port Hopping iptables persistence\n'
                'After=network.target\n'
                'Before=hysteria-server.service\n\n'
                '[Service]\n'
                'Type=oneshot\n'
                'ExecStart=/bin/bash -c "iptables -t nat -A PREROUTING -p udp --dport 20000:40000 -j REDIRECT --to-ports 27490"\n'
            )
            unit.write_text(legacy_unit_text, encoding='utf-8', newline='\n')

            def build_script(extra_cmd):
                patched = '\n'.join([fn_owned, fn_clear_chain, fn_persist, fn_clear, fn_setup]).replace(
                    '/etc/systemd/system/hy2-iptables.service', unit_p
                )
                return (
                    'set -euo pipefail\n'
                    f'HY2_META_FILE="{meta_p}"\n'
                    'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { echo "ERR:$*" >&2; }\n'
                    'systemctl() { echo "SYS:$*" >> "' + log_p + '"; return 0; }\n'
                    'ip6tables() { return 0; }\n'
                    'iptables() {\n'
                    '  echo "IPT:$*" >> "' + log_p + '"\n'
                    '  if [[ "$1 $2 $3" == "-t nat -S" ]]; then\n'
                    '    echo "-A $4 -p udp -m udp --dport 20000:40000 -j REDIRECT --to-ports 27490"\n'
                    '  fi\n'
                    '  return 0\n'
                    '}\n'
                    'jq() {\n'
                    f'  "{_to_posix(Path(sys.executable))}" -c "import json,sys; d=json.load(open(sys.argv[2],encoding=\'utf-8\')); '
                    'k=sys.argv[1].split()[0].lstrip(\'.\'); v=d.get(k); print(\'\' if v is None else v)" "$2" "$3"\n'
                    '}\n'
                    'command() { if [[ "$1" == "-v" ]]; then case "$2" in iptables) return 0;; *) return 1;; esac; fi; builtin command "$@"; }\n'
                    + patched + '\n' + extra_cmd + '\n'
                )

            # 1) 合法存量旧版无注释单元应通过归属判定、清理旧无注释规则并升级覆写为带 --comment hy2-installer 新版
            r_mig = _run_shell(BASH_BIN, build_script(
                '_hy2_iptables_unit_owned\nsetup_iptables_port_hopping 28490 21000 39000\n'
            ))
            self.assertEqual(r_mig.returncode, 0, r_mig.stdout + r_mig.stderr)
            ipt_calls = calls_log.read_text(encoding='utf-8')
            self.assertIn('-D PREROUTING -p udp -m udp --dport 20000:40000 -j REDIRECT --to-ports 27490', ipt_calls,
                          '存量旧版无注释端口跳跃规则未被精确清理')
            upgraded = unit.read_text(encoding='utf-8')
            self.assertIn('--comment hy2-installer', upgraded)
            self.assertIn('--dport 21000:39000', upgraded)

            # 2) 缺 Before=hysteria-server.service、端口不匹配元数据或第三方同名单元均必须拒绝覆盖
            for label, bad_text in (
                ('缺 Before 依赖行', legacy_unit_text.replace('Before=hysteria-server.service\n', '')),
                ('规则端口不匹配元数据', legacy_unit_text.replace('27490', '9999')),
                ('第三方无关单元', '[Unit]\nDescription=Third party firewall\n[Service]\nExecStart=/bin/true\n'),
            ):
                unit.write_text(bad_text, encoding='utf-8', newline='\n')
                r_bad = _run_shell(BASH_BIN, build_script('setup_iptables_port_hopping 28490 21000 39000'))
                self.assertNotEqual(r_bad.returncode, 0, f'{label} 应被拒绝覆盖')
                self.assertEqual(unit.read_text(encoding='utf-8'), bad_text, f'{label} 不得被修改')

    # ------------------------------------------------------------------ 版本与日志
    def test_70_11_portal_version_2_83_and_changelog_entry(self):
        """版本与日志核验：PORTAL_VERSION 不低于 2.83 且 CHANGELOG.md 顶部精确记录第七十批 10 项修复。"""
        self.assertGreaterEqual(tuple(int(x) for x in portal.PORTAL_VERSION.split('.')), (2, 83))
        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        m = re.search(r'(?m)^## [^\n]*第七十批[^\n]*门户 2\.83\b.*?(?=\n## |\Z)', changelog, re.S)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第七十批（门户 2.83）章节')
        bullets = [ln for ln in m.group(0).splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十批变更日志应精确记录 10 条，实际 {len(bullets)} 条')


if __name__ == '__main__':
    unittest.main()
