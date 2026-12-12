"""第六十九批十项门户核心安全与可靠性修复回归测试（门户 2.82）。"""

import ast
import copy
import hashlib
import http.server
import io
import json
import os
import re
import shlex
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import unittest
import urllib.error
import urllib.request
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
import portal_assets  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')
PORTAL_TREE = ast.parse(PORTAL_SRC)
NODE_BIN = shutil.which('node')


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


BASH_BIN = _find_bash()


def _extract_func(name, extra_ns=None):
    """按函数名从 portal.py AST 提取函数并注入命名空间返回可执行对象。"""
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
    if name in ('do_GET', 'do_POST') or name.startswith('_h_post_manage_'):
        return with_routes(ns[name], ns)
    return ns[name]


class _TrackingLock:
    """可重入追踪锁，记录每次进入/退出的嵌套深度以便断言临界区归属。"""

    def __init__(self):
        self._lock = threading.RLock()
        self.depth = 0
        self.enter_count = 0

    def acquire(self, *args, **kwargs):
        ok = self._lock.acquire(*args, **kwargs)
        if ok:
            self.depth += 1
            self.enter_count += 1
        return ok

    def release(self):
        self.depth -= 1
        self._lock.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release()


class _FakeApiHandler:
    """用于实跑 do_POST / 协议管理处理器的轻量句柄桩。"""

    def __init__(self, path, payload=None, form_body=None):
        if form_body is not None:
            raw = form_body.encode('utf-8') if isinstance(form_body, str) else form_body
        elif payload is not None:
            raw = json.dumps(payload).encode('utf-8')
        else:
            raw = b''
        self.path = path
        self.headers = {'Content-Length': str(len(raw)), 'Authorization': 'Bearer test-key'}
        self.rfile = io.BytesIO(raw)
        self.kicked = []
        self.replies = []
        self.sync_results = [True]
        self.kick_return = True

    def check_rate_limit(self, bucket='web'):
        return True

    def verify_api_key(self):
        return True

    def is_authenticated(self):
        return True

    def _extend_deadline(self, seconds, heavy=False):
        return True

    def _sync_reality_clients(self, core_lock_fd=None):
        if len(self.sync_results) > 1:
            return self.sync_results.pop(0)
        return self.sync_results[0]

    def _kick_old_password_sessions(self, user_id):
        self.kicked.append(user_id)
        return self.kick_return

    def reply_json(self, code, payload):
        self.replies.append((code, payload))
        return code, payload

    def reply(self, code, body, **kw):
        self.replies.append((code, body))
        return code, body


class Batch69PortalSecurityAndReliabilityGuardsTests(unittest.TestCase):
    # ------------------------------------------------------------------ #69-1
    def test_69_01_open_loopback_stats_bypasses_env_proxy_and_keeps_urlopen_hook(self):
        """#69-1：回环统计请求必须禁用环境代理防明文密钥泄露，且保留 urlopen 测试桩兼容。"""
        stats_hits = []
        proxy_hits = []
        online_users = {'alice': 1}

        class _StatsHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                stats_hits.append((self.command, self.path, self.headers.get('Authorization')))
                body = json.dumps(online_users).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0') or '0')
                raw = self.rfile.read(length) if length else b''
                stats_hits.append((self.command, self.path, self.headers.get('Authorization'), raw))
                if self.path == '/kick':
                    for uid in json.loads(raw.decode('utf-8') or '[]'):
                        online_users.pop(uid, None)
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

            def log_message(self, fmt, *args):
                return

        class _ProxyTrapHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                proxy_hits.append((self.command, self.path, self.headers.get('Authorization')))
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

            def do_POST(self):
                proxy_hits.append((self.command, self.path, self.headers.get('Authorization')))
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

            def log_message(self, fmt, *args):
                return

        with socketserver.TCPServer(('127.0.0.1', 0), _StatsHandler) as stats_srv, \
                socketserver.TCPServer(('127.0.0.1', 0), _ProxyTrapHandler) as proxy_srv:
            stats_port = stats_srv.server_address[1]
            proxy_port = proxy_srv.server_address[1]
            t1 = threading.Thread(target=stats_srv.serve_forever, daemon=True)
            t2 = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
            t1.start()
            t2.start()
            try:
                proxy_url = f'http://127.0.0.1:{proxy_port}'
                with tempfile.TemporaryDirectory() as td, mock.patch.dict(
                    os.environ,
                    {'HTTP_PROXY': proxy_url, 'http_proxy': proxy_url, 'ALL_PROXY': proxy_url},
                ):
                    root = Path(td)
                    (root / 'usage-meter-config.json').write_text(
                        json.dumps({'hysteria': {'url': f'http://127.0.0.1:{stats_port}', 'secret': 'stats-secret-69'}}),
                        encoding='utf-8',
                    )
                    # 1) kick_hy2_users 直连环回统计接口，绝不走环境代理
                    self.assertTrue(portal.kick_hy2_users(root, ['alice']))
                    # 2) 重新置为在线后，_open_loopback_stats 查询 /online 同样直连环回，绝不走环境代理
                    online_users['alice'] = 1
                    req = urllib.request.Request(
                        f'http://127.0.0.1:{stats_port}/online',
                        headers={'Authorization': 'stats-secret-69'},
                    )
                    with portal._open_loopback_stats(req, timeout=4) as resp:
                        self.assertEqual(json.loads(resp.read().decode('utf-8')), {'alice': 1})
                    # 3) _enforce_node_access_xray_hy2 撤权链路中发出的 /online 与 /kick 均直达统计服务
                    #    隔离宿主机可能正在运行的真实 xray 服务，确保在已装 xray 的真 Linux 主机上同样稳定通过。
                    with mock.patch.object(portal, '_systemd_state', return_value='inactive'):
                        portal._enforce_node_access_xray_hy2(
                            root,
                            {'users': {'alice': {'status': 'disabled', 'password': 'p1'}}},
                            force_ids=['alice'],
                        )
                    self.assertEqual(online_users, {}, '撤权后模拟统计服务中的 alice 应已被踢下线')
                    self.assertEqual(proxy_hits, [], f'环回统计密钥意外外泄到环境代理陷阱: {proxy_hits}')
                    self.assertTrue(any(h[1] == '/kick' and h[2] == 'stats-secret-69' for h in stats_hits))
                    self.assertTrue(any(h[1] == '/online' and h[2] == 'stats-secret-69' for h in stats_hits))

                # 4) 测试打桩 urllib.request.urlopen 时仍保留兼容分支
                stub_resp = mock.MagicMock()
                with mock.patch.object(urllib.request, 'urlopen', return_value=stub_resp) as m_open:
                    got = portal._open_loopback_stats(urllib.request.Request('http://127.0.0.1:9/online'), timeout=2)
                    self.assertIs(got, stub_resp)
                    m_open.assert_called_once()
            finally:
                stats_srv.shutdown()
                proxy_srv.shutdown()

    # ------------------------------------------------------------------ #69-2
    def test_69_02_portal_update_restart_script_probe_and_atomic_symlink_guards(self):
        """#69-2：自更新探针禁代理/重定向/限读 64KiB 并启用 -I，回滚与失败标记防符号链接并原子落盘。"""
        script = portal.portal_update_restart_script(
            18080,
            [(Path('/tmp/p.py'), Path('/tmp/p.py.bak'))],
            [Path('/tmp/new.py')],
            wait_seconds=3,
            marker_path='/tmp/rb.marker',
        )
        # 保留既有锚点且升级为隔离模式 -I、原子临时替换与防符号链接检查
        self.assertIn('127.0.0.1:18080/api/health', script)
        self.assertIn('&& { rm -f', script)
        self.assertIn('python3 -I -c ', script)
        self.assertEqual(script.count('systemctl reset-failed hysteria-portal'), 2)
        self.assertEqual(script.count('systemctl restart hysteria-portal'), 2)
        self.assertIn('ProxyHandler({})', script)
        self.assertIn('[ ! -L ', script)
        self.assertIn('mktemp ', script)
        self.assertNotIn('> /tmp/rb.marker', script)

        # 提取真实 probe 脚本并用隔离 python -I -c 针对 4 组本地环回桩实测
        m_probe = re.search(r"python3 -I -c ('(?:[^']|'\"'\"')*')", script)
        self.assertIsNotNone(m_probe, '未能从自更新脚本中解析出 python3 -I -c 探针载荷')
        probe_code_template = shlex.split(m_probe.group(1))[0]

        proxy_hits = []
        mode_box = {'mode': 'ok'}

        class _HealthStub(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                m = mode_box['mode']
                if m == 'ok':
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif m == 'redirect':
                    self.send_response(302)
                    self.send_header('Location', 'http://127.0.0.1:1/other')
                    self.end_headers()
                elif m == 'huge':
                    body = b'A' * 70000
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif m == 'non200':
                    self.send_response(204)
                    self.send_header('Content-Length', '0')
                    self.end_headers()

            def log_message(self, fmt, *args):
                return

        class _ProxyStub(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                proxy_hits.append(self.path)
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

            def log_message(self, fmt, *args):
                return

        with socketserver.TCPServer(('127.0.0.1', 0), _HealthStub) as h_srv, \
                socketserver.TCPServer(('127.0.0.1', 0), _ProxyStub) as p_srv:
            h_port = h_srv.server_address[1]
            p_port = p_srv.server_address[1]
            t1 = threading.Thread(target=h_srv.serve_forever, daemon=True)
            t2 = threading.Thread(target=p_srv.serve_forever, daemon=True)
            t1.start()
            t2.start()
            try:
                probe_code = probe_code_template.replace('127.0.0.1:18080', f'127.0.0.1:{h_port}')
                env = dict(os.environ, HTTP_PROXY=f'http://127.0.0.1:{p_port}', http_proxy=f'http://127.0.0.1:{p_port}')

                mode_box['mode'] = 'ok'
                r_ok = subprocess.run([sys.executable, '-I', '-c', probe_code], env=env, capture_output=True, timeout=10)
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
                self.assertEqual(proxy_hits, [], '探针在配置 HTTP_PROXY 时误命中代理陷阱')

                for bad_mode in ('redirect', 'huge', 'non200'):
                    mode_box['mode'] = bad_mode
                    r_bad = subprocess.run([sys.executable, '-I', '-c', probe_code], env=env, capture_output=True, timeout=10)
                    self.assertNotEqual(r_bad.returncode, 0, f'探针未拦截异常场景: {bad_mode}')
            finally:
                h_srv.shutdown()
                p_srv.shutdown()

        # POSIX 环境实跑回滚符号链接拒写与 0600 原子恢复
        if os.name == 'posix' and BASH_BIN:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                bindir = root / 'bin'
                bindir.mkdir()
                for name in ('systemctl', 'logger'):
                    p = bindir / name
                    p.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
                    p.chmod(0o755)
                py_stub = bindir / 'python3'
                py_stub.write_text('#!/bin/sh\nexit 1\n', encoding='utf-8')
                py_stub.chmod(0o755)

                # 靶文件不应被符号链接覆写
                victim_dest = root / 'victim_dest.txt'
                victim_dest.write_text('KEEP_DEST', encoding='utf-8')
                sym_dest = root / 'portal.py'
                os.symlink(str(victim_dest), str(sym_dest))

                bak_ok = root / 'portal.py.bak'
                bak_ok.write_text('OLD_BAK', encoding='utf-8')
                bak_ok.chmod(0o600)

                normal_dest = root / 'portal_assets.py'
                normal_dest.write_text('NEW_BROKEN', encoding='utf-8')
                normal_dest.chmod(0o644)
                normal_bak = root / 'portal_assets.py.bak'
                normal_bak.write_text('OLD_ASSETS', encoding='utf-8')
                normal_bak.chmod(0o600)

                victim_marker = root / 'victim_marker.txt'
                victim_marker.write_text('KEEP_MARKER', encoding='utf-8')
                sym_marker = root / 'portal-rollback-failed'
                os.symlink(str(victim_marker), str(sym_marker))

                sh_script = portal.portal_update_restart_script(
                    18080,
                    [(sym_dest, bak_ok), (normal_dest, normal_bak)],
                    [],
                    wait_seconds=1,
                    marker_path=sym_marker,
                ).replace('sleep 1', 'sleep 0')
                env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ['PATH'])
                subprocess.run([BASH_BIN, '-c', sh_script], env=env, timeout=30, check=False)

                self.assertEqual(victim_dest.read_text(encoding='utf-8'), 'KEEP_DEST', '回滚跟随符号链接覆写了靶文件')
                self.assertEqual(victim_marker.read_text(encoding='utf-8'), 'KEEP_MARKER', '失败标记跟随符号链接截断了靶文件')
                self.assertEqual(normal_dest.read_text(encoding='utf-8'), 'OLD_ASSETS')
                self.assertEqual(normal_dest.stat().st_mode & 0o777, 0o600)

    # ------------------------------------------------------------------ #69-3
    def test_69_03_node_traffic_quota_ignores_empty_ifaces_even_with_boot_id(self):
        """#69-3：瞬时无默认路由（interfaces=[] 且 boot_id 非空）绝不得清零网卡基线或提前建 0 基线。"""
        gib = 1024 ** 3
        now = 1764806400  # 2025-12-04 00:00:00 UTC

        # 场景 1：稳态基线 500 GiB、已用 10 GiB、上限 200 GiB → 路由瞬断 → 5 秒后恢复
        q0 = {
            'enabled': True,
            'mode': 'iface_tx',
            'limit_bytes': 200 * gib,
            'reset_mode': 'monthly',
            'reset_day': 1,
            'reset_tz': 'UTC',
            'cycle_key': '2025-12',
            'cycle_start_ts': 1764547200,
            'iface_tx_accum': 10 * gib,
            'iface_rx_accum': 0,
            'used_bytes': 10 * gib,
            'last_boot_id': 'boot-1',
            'last_raw_tx': 500 * gib,
            'last_raw_rx': 100 * gib,
            'last_interfaces': ['eth0'],
            'iface_baseline_ready': True,
            'users_baseline_ready': True,
        }
        q1, ev1 = portal.advance_node_traffic_quota(
            q0,
            {'interfaces': [], 'tx_bytes': 0, 'rx_bytes': 0, 'boot_id': 'boot-1'},
            {},
            now + 5,
        )
        self.assertEqual(q1['last_raw_tx'], 500 * gib, '路由瞬断时不得将 last_raw_tx 清零')
        self.assertEqual(q1['last_raw_rx'], 100 * gib, '路由瞬断时不得将 last_raw_rx 清零')
        self.assertEqual(q1['used_bytes'], 10 * gib)
        self.assertFalse(ev1['over_limit'])

        q2, ev2 = portal.advance_node_traffic_quota(
            q1,
            {'interfaces': ['eth0'], 'tx_bytes': 501 * gib, 'rx_bytes': 100 * gib, 'boot_id': 'boot-1'},
            {},
            now + 10,
        )
        self.assertEqual(q2['used_bytes'], 11 * gib, '路由恢复后应只累加真实 1 GiB 增量，绝不能叠加 500 GiB 历史流量')
        self.assertFalse(ev2['over_limit'])

        # 场景 2：首次启用遇空网卡但有 boot_id → 绝不可误标 iface_baseline_ready=True
        q_init = {
            'enabled': True,
            'mode': 'iface_tx',
            'limit_bytes': 200 * gib,
            'reset_mode': 'cumulative',
            'iface_baseline_ready': False,
        }
        q_i1, ev_i1 = portal.advance_node_traffic_quota(
            q_init,
            {'interfaces': [], 'tx_bytes': 0, 'rx_bytes': 0, 'boot_id': 'boot-1'},
            {},
            now,
        )
        self.assertFalse(q_i1['iface_baseline_ready'], '空网卡采样不得仅凭 boot_id 标为基线就绪')
        self.assertFalse(ev_i1['over_limit'])
        q_i2, ev_i2 = portal.advance_node_traffic_quota(
            q_i1,
            {'interfaces': ['eth0'], 'tx_bytes': 500 * gib, 'rx_bytes': 0, 'boot_id': 'boot-1'},
            {},
            now + 5,
        )
        self.assertTrue(q_i2['iface_baseline_ready'])
        self.assertEqual(q_i2['used_bytes'], 0, '首次真正采到网卡时建基线增量必须恒为 0')
        self.assertFalse(ev_i2['over_limit'])

        # 场景 3：跨月重置瞬间遇空网卡有 boot_id → 新周期基线等待真正网卡采样
        q_rst, ev_rst = portal.advance_node_traffic_quota(
            q0,
            {'interfaces': [], 'tx_bytes': 0, 'rx_bytes': 0, 'boot_id': 'boot-1'},
            {},
            1767225600 + 5,  # 2026-01-01 00:00:05 UTC
        )
        self.assertTrue(ev_rst['did_reset'])
        self.assertFalse(q_rst['iface_baseline_ready'])
        q_rst2, ev_rst2 = portal.advance_node_traffic_quota(
            q_rst,
            {'interfaces': ['eth0'], 'tx_bytes': 500 * gib, 'rx_bytes': 0, 'boot_id': 'boot-1'},
            {},
            1767225600 + 10,
        )
        self.assertEqual(q_rst2['used_bytes'], 0)
        self.assertFalse(ev_rst2['over_limit'])

        # 场景 4：_h_post_node_traffic_quota（save 与 reset）在空网卡但 boot_id 非空时不得标记 iface_baseline_ready=True
        data = {'users': {}, 'traffic_suspend': {'suspended': False}}
        fn_post_nq = _extract_func('_h_post_node_traffic_quota', {
            'data': data,
            'data_lock': threading.RLock(),
            'node_quota_lock': threading.RLock(),
            'node_traffic_counters': lambda: {'interfaces': [], 'tx_bytes': 0, 'rx_bytes': 0, 'boot_id': 'boot-1'},
            'set_traffic_suspension': mock.Mock(return_value=({'suspended': False}, {})),
            'save_data': mock.Mock(),
            '_node_quota_last_save': [0.0],
        })
        for payload in (
            {'action': 'save', 'enabled': True, 'mode': 'iface_tx', 'limit_gb': 200, 'reset_mode': 'cumulative'},
            {'action': 'reset'},
        ):
            h = _FakeApiHandler('/tok/node-traffic-quota', payload=payload)
            h.headers['Content-Type'] = 'application/json'
            code, resp = fn_post_nq(h, '/tok/')
            self.assertEqual(code, 200, resp)
            self.assertFalse(data['node_traffic_quota']['iface_baseline_ready'],
                             f'action={payload["action"]} 在空网卡有 boot_id 时误置 iface_baseline_ready=True')

    # ------------------------------------------------------------------ #69-4
    def test_69_04_firewall_core_port_protection_close_snapshot_and_nft_all_chains(self):
        """#69-4：硬拒收回 22/80/443、close_protocol_port 锁内快照并护核心/门户/AWG 端口、nft 双栈全链操作。"""
        # 1) firewall_port 硬保护 22/80/443 收回，允许放行，非保护端口正常收回
        fw_calls = []

        def fake_ufw_run(cmd, **kw):
            fw_calls.append(list(cmd))
            out = 'Status: active\n' if cmd[:2] == ['ufw', 'status'] else ''
            return SimpleNamespace(returncode=0, stdout=out, stderr='')

        with mock.patch.object(portal.shutil, 'which', side_effect=lambda name: '/usr/sbin/ufw' if name == 'ufw' else None), \
                mock.patch.object(portal.subprocess, 'run', side_effect=fake_ufw_run):
            for p in (22, 80, 443):
                for proto in ('tcp', 'udp'):
                    self.assertTrue(portal.firewall_port(p, proto, open_=False))
            self.assertEqual(fw_calls, [], f'收回 22/80/443 不得触发任何防火墙删除命令: {fw_calls}')

            self.assertTrue(portal.firewall_port(443, 'tcp', open_=True))
            self.assertIn(['ufw', 'allow', '443/tcp'], fw_calls)
            self.assertTrue(portal.firewall_port(2087, 'tcp', open_=False))
            self.assertIn(['ufw', 'delete', 'allow', '2087/tcp'], fw_calls)

        # 2) close_protocol_port：锁内快照 data 并保护门户端口、client_meta 端口与 awg_meta 端口
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            awg_meta = root / 'awg_meta.json'
            awg_meta.write_text(json.dumps({'port': 54321}), encoding='utf-8')
            lock = _TrackingLock()
            data = {'port': 18080, 'reality_config': {'enabled': False, 'port': 2087}}
            seen_data_obj = []
            fw_mock = mock.Mock(return_value=True)

            def spy_in_use(port, proto, snap, xcfg, excl):
                seen_data_obj.append(snap)
                return False

            fn_close = _extract_func('close_protocol_port', {
                'data': data,
                'data_lock': lock,
                'portal_path': root / 'portal.json',
                'meta_path': root / 'client_meta.json',
                'AWG_META_PATH': awg_meta,
                'read_meta_file': lambda p: {'listen_port': 19984, 'subscription_port': 8443},
                '_read_xray_json': lambda p: None,
                'protocol_port_in_use': spy_in_use,
                'firewall_port': fw_mock,
            })
            # 22/80/443、门户端口 18080、Hy2 监听 19984、订阅端口 8443、AWG 端口 54321 均不得调用 firewall_port
            for protected_port, proto in ((22, 'tcp'), (443, 'tcp'), (18080, 'tcp'), (19984, 'udp'), (8443, 'tcp'), (54321, 'udp')):
                self.assertTrue(fn_close(protected_port, proto, 'reality_config'))
            fw_mock.assert_not_called()

            # 普通已释放端口：放行删除，且传入 protocol_port_in_use 的快照独立于原可变 data
            self.assertTrue(fn_close(2087, 'tcp', 'reality_config'))
            fw_mock.assert_called_once_with(2087, 'tcp', open_=False)
            self.assertGreater(lock.enter_count, 0)
            self.assertIsNot(seen_data_obj[-1], data)

        # 3) _nft_input_chains 与双栈 ip + ip6 同步放行与删除
        ruleset = (
            'table ip filter {\n'
            '  chain input {\n'
            '    type filter hook input priority 0; policy drop;\n'
            '  }\n'
            '}\n'
            'table ip6 filter {\n'
            '  chain input {\n'
            '    type filter hook input priority 0; policy drop;\n'
            '  }\n'
            '}\n'
        )
        nft_cmds = []

        def fake_nft_run(cmd, **kw):
            nft_cmds.append(list(cmd))
            if cmd == ['nft', 'list', 'ruleset']:
                return SimpleNamespace(returncode=0, stdout=ruleset, stderr='')
            if cmd[:3] == ['nft', '-a', 'list']:
                if getattr(fake_nft_run, 'closing', False):
                    return SimpleNamespace(returncode=0, stdout='  tcp dport 2087 accept # handle 42\n', stderr='')
                return SimpleNamespace(returncode=0, stdout='', stderr='')
            return SimpleNamespace(returncode=0, stdout='', stderr='')

        with mock.patch.object(portal.shutil, 'which', side_effect=lambda name: '/usr/sbin/nft' if name == 'nft' else None), \
                mock.patch.object(portal.subprocess, 'run', side_effect=fake_nft_run):
            chains = portal._nft_input_chains()
            self.assertEqual(chains, [('ip', 'filter', 'input'), ('ip6', 'filter', 'input')])
            self.assertEqual(portal._nft_input_chain(), ('ip', 'filter', 'input'))

            fake_nft_run.closing = False
            self.assertTrue(portal.firewall_port(2087, 'tcp', open_=True))
            self.assertIn(['nft', 'insert', 'rule', 'ip', 'filter', 'input', 'tcp', 'dport', '2087', 'accept'], nft_cmds)
            self.assertIn(['nft', 'insert', 'rule', 'ip6', 'filter', 'input', 'tcp', 'dport', '2087', 'accept'], nft_cmds)

            nft_cmds.clear()
            fake_nft_run.closing = True
            self.assertTrue(portal.firewall_port(2087, 'tcp', open_=False))
            self.assertIn(['nft', 'delete', 'rule', 'ip', 'filter', 'input', 'handle', '42'], nft_cmds)
            self.assertIn(['nft', 'delete', 'rule', 'ip6', 'filter', 'input', 'handle', '42'], nft_cmds)

    # ------------------------------------------------------------------ #69-5
    def test_69_05_unit_suspended_all_managed_units_lock_recheck_and_startup_replay(self):
        """#69-5：整机停用态拦截全部托管单元、AnyTLS/TUIC 锁内复查拒启、启动重放全原因补扫误活服务。"""
        # 1) unit_suspended 拦截不在 units 中的其他托管服务，但非法名仍返回 False
        data = {'traffic_suspend': {'suspended': True, 'units': ['hysteria-server'], 'reasons': ['controller']}}
        fn_susp = _extract_func('unit_suspended', {
            'data': data,
            'data_lock': threading.RLock(),
            'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server', 'hy2-anytls', 'hy2-tuic'),
        })
        for u in ('hysteria-server', 'xray', 'gost', 'amneziawg-server', 'hy2-anytls', 'hy2-tuic'):
            self.assertTrue(fn_susp(u), f'整机停用态必须拦截托管单元: {u}')
        self.assertFalse(fn_susp('x'))
        self.assertFalse(fn_susp('sshd'))

        # 2) _apply_anytls_enable 与 _apply_tuic_enable 在进入协议锁后复查 unit_suspended 立即拒启
        for method_name, lock_name, svc in (
            ('_apply_anytls_enable', 'anytls_apply_lock', portal.ANYTLS_SERVICE),
            ('_apply_tuic_enable', 'tuic_apply_lock', portal.TUIC_SERVICE),
        ):
            with self.subTest(method=method_name):
                apply_mock = mock.Mock()
                sub_run = mock.Mock()
                ns = {
                    'data': {},
                    'data_lock': threading.RLock(),
                    lock_name: threading.RLock(),
                    'portal_path': Path('/tmp/portal.json'),
                    'meta_path': Path('/tmp/client_meta.json'),
                    'read_meta_file': lambda _: {'server_name': 'node.example.com', 'listen_port': 443},
                    '_is_dns_name': lambda _: True,
                    '_singbox_version': lambda: portal.ANYTLS_MIN_SINGBOX,
                    'managed_reserved_ports': lambda *a, **kw: set(),
                    '_pick_reality_port': lambda **kw: (2096, ''),
                    'pick_tuic_port': lambda *a, **kw: 41001,
                    '_systemd_state': lambda _: 'inactive',
                    'unit_suspended': lambda u, target=svc: u == target,
                    'apply_anytls_config': apply_mock,
                    'subprocess': SimpleNamespace(run=sub_run, SubprocessError=subprocess.SubprocessError),
                }
                fn = _extract_func(method_name, ns)
                handler = SimpleNamespace(_vmess_certificate=lambda *a: ('cert.pem', 'key.pem', 'node.example.com'))
                with self.assertRaisesRegex(RuntimeError, '流量超额停用中'):
                    fn(handler)
                apply_mock.assert_not_called()
                sub_run.assert_not_called()

        # 3) 启动重放停服：无论 reasons 为 controller 还是无 reasons，均补扫 TRAFFIC_SUSPEND_UNITS 中误活服务
        start = PORTAL_SRC.index('    # 超额停用要扛住重启：')
        end = PORTAL_SRC.index('    if usage_meter is not None:', start)
        block = PORTAL_SRC[start:end]
        dedented = [ln[4:] if ln.startswith('    ') else ln for ln in block.splitlines()]
        fn_src = (
            'def _replay(data, data_lock, suspend_state, subprocess, sys, TRAFFIC_SUSPEND_UNITS, _unit_active):\n'
            + '\n'.join(('    ' + ln) if ln else '' for ln in dedented)
        )
        ns = {}
        exec(fn_src, ns)
        stopped = []
        fake_sp = SimpleNamespace(run=lambda cmd, **kw: stopped.append(cmd[-1]) or SimpleNamespace(returncode=0))
        ns['_replay'](
            {},
            threading.RLock(),
            lambda _: {'suspended': True, 'units': ['hysteria-server'], 'reasons': ['controller']},
            fake_sp,
            SimpleNamespace(stderr=io.StringIO()),
            ('hysteria-server', 'xray', 'gost', 'amneziawg-server', 'hy2-anytls', 'hy2-tuic'),
            lambda u: u in ('xray', 'gost'),
        )
        self.assertEqual(stopped, ['hysteria-server', 'xray', 'gost'],
                         'controller 停用态重启时也必须补停被绕过拉起的 xray/gost 等托管单元')

    # ------------------------------------------------------------------ #69-6
    def test_69_06_user_create_update_set_status_kick_hy2_before_sync_503_and_retry(self):
        """#69-6：users/create(改密)、users/update(改密/停用)、users/set_status(停用) 在同步 503 前即刻踢断 Hy2。"""
        data = {
            'users': {
                'alice': {'password': 'old-pw', 'status': 'active', 'expires_at': 0, 'limit_bytes': 0, 'ip_limit': 0},
                'bob': {'password': 'bob-pw', 'status': 'active', 'expires_at': 0, 'limit_bytes': 0, 'ip_limit': 0},
                'carol': {'password': 'carol-pw', 'status': 'active', 'expires_at': 0, 'limit_bytes': 0, 'ip_limit': 0},
            }
        }
        fn_post = _extract_func('do_POST', {
            'data': data,
            'data_lock': threading.RLock(),
            'save_data': mock.Mock(),
            'regenerate_page': mock.Mock(),
            'rotate_user_view_key_on_change': lambda a, b: None,
            'password_taken': lambda m, p, uid: False,
            'reality_registry': lambda d: None,
            'restore_meter_user': lambda d, uid: None,
            'pending_revocations': portal.pending_revocations,
            'VALID_USER_ID_RE': portal.USER_ID_RE,
            'RESERVED_USER_IDS': portal.RESERVED_USER_IDS,
            'meta_path': Path('/nonexistent/meta.json'),
            'read_meta_file': lambda p: {'public_ip': '1.2.3.4', 'server_name': 'n.example.com', 'listen_port': 443},
            '_active_reality_config': lambda: None,
            '_active_vmess_config': lambda: None,
            '_active_vlessenc_config': lambda: None,
            '_active_anytls_config': lambda: None,
            '_active_tuic_config': lambda: None,
            '_served_singbox_config': lambda c, s: None,
            'artifacts': lambda *a, **kw: ('hy2://u', 'clash', '{}'),
        })

        # 1) users/update 改密：首轮同步返回 False (503) 仍必须当场踢人；次轮重试返回 200 不漏踢
        h_u1 = _FakeApiHandler('/api/v1/users/update', {'user_id': 'alice', 'password': 'new-pw-1'})
        h_u1.sync_results = [False]
        st1, _ = fn_post(h_u1)
        self.assertEqual(st1, 503)
        self.assertEqual(h_u1.kicked, ['alice'], 'users/update 同步失败返回 503 前必须已立即踢断 Hy2 旧会话')

        h_u2 = _FakeApiHandler('/api/v1/users/update', {'user_id': 'alice', 'password': 'new-pw-1'})
        h_u2.sync_results = [True]
        st2, _ = fn_post(h_u2)
        self.assertEqual(st2, 200)

        # 2) users/create 同名改密：首轮同步返回 False (503) 当场踢人
        h_c1 = _FakeApiHandler('/api/v1/users/create', {'user_id': 'bob', 'password': 'bob-new-pw'})
        h_c1.sync_results = [False]
        st_c1, _ = fn_post(h_c1)
        self.assertEqual(st_c1, 503)
        self.assertEqual(h_c1.kicked, ['bob'], 'users/create 同名改密在同步 503 前必须已立即踢断 Hy2 旧会话')

        # 3) users/set_status 停用：首轮同步返回 False (503) 当场踢人；显式踢人失败则记入待撤权队列
        h_s1 = _FakeApiHandler('/api/v1/users/set_status', {'user_id': 'carol', 'active': False})
        h_s1.sync_results = [False]
        h_s1.kick_return = False
        st_s1, _ = fn_post(h_s1)
        self.assertEqual(st_s1, 503)
        self.assertEqual(h_s1.kicked, ['carol'])
        self.assertIn('carol', data.get('_pending_revocations', []))

    # ------------------------------------------------------------------ #69-7
    def test_69_07_protocol_lock_scope_vmess_vless_stop_and_incremental_xray_rollback(self):
        """#69-7：协议启停 save_data 与回滚全程持三锁（不含 data_lock）、无原配置回滚停服、Xray 增量合并防复活用户。"""
        # 1) Reality / VMess / VLESS-Enc 停用：save_data 与回滚均持三锁，且并发新入站保留、已删用户绝不复活
        for method_name, cfg_key, tag in (
            ('_h_post_manage_reality', 'reality_config', portal.REALITY_INBOUND_TAG),
            ('_h_post_manage_vmess', 'vmess_config', portal.VMESS_INBOUND_TAG),
            ('_h_post_manage_vlessenc', 'vlessenc_config', portal.VLESSENC_INBOUND_TAG),
        ):
            with self.subTest(disable_method=method_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                xray_path = root / 'xray.json'
                initial_cfg = {
                    'inbounds': [
                        {
                            'tag': tag,
                            'port': 2087,
                            'protocol': 'vless' if tag != portal.VMESS_INBOUND_TAG else 'vmess',
                            'settings': {'clients': [{'id': 'old-u1', 'email': 'keep_u'}, {'id': 'old-u2', 'email': 'revoked_u'}]},
                        }
                    ],
                    'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
                }
                xray_path.write_text(json.dumps(initial_cfg), encoding='utf-8')
                real_path = Path

                def fake_path(p, target=xray_path):
                    return target if str(p) == '/etc/hysteria/xray.json' else real_path(p)

                core_lock = _TrackingLock()
                file_lock = _TrackingLock()
                proto_lock = _TrackingLock()
                d_lock = _TrackingLock()
                data = {
                    cfg_key: {'enabled': True, 'port': 2087},
                    'users': {
                        'keep_u': {'password': 'p1', 'status': 'active', 'expires_at': None},
                        'revoked_u': {'password': 'p2', 'status': 'active', 'expires_at': None},
                    },
                }
                observed = {'save_locks': None, 'rb_locks': None, 'rb_cfg': None}

                def spy_apply(cfg, **kw):
                    if observed['save_locks'] is not None:
                        observed['rb_locks'] = (core_lock.depth, file_lock.depth, proto_lock.depth, d_lock.depth)
                        observed['rb_cfg'] = copy.deepcopy(cfg)
                    Path(kw['config_path']).write_text(json.dumps(cfg), encoding='utf-8')

                def spy_save():
                    observed['save_locks'] = (core_lock.depth, file_lock.depth, proto_lock.depth, d_lock.depth)
                    # 模拟落盘失败前磁盘已被其他协议写入额外入站，且 revoked_u 已被删除
                    cur = json.loads(xray_path.read_text(encoding='utf-8'))
                    cur['inbounds'].append({'tag': 'concurrent-other-in', 'port': 2099, 'protocol': 'vmess'})
                    xray_path.write_text(json.dumps(cur), encoding='utf-8')
                    data['users'].pop('revoked_u', None)
                    raise OSError('disk full')

                fn = _extract_func(method_name, {
                    'Path': fake_path,
                    'data': data,
                    'data_lock': d_lock,
                    'core_operation_lock': core_lock,
                    'core_operation_file_lock': lambda fl=file_lock: fl,
                    'reality_apply_lock': proto_lock,
                    'apply_xray_config_transaction': spy_apply, '_require_owned_xray_unit': lambda: None,
                    'unit_suspended': lambda _: False,
                    'save_data': spy_save,
                    'regenerate_page': mock.Mock(),
                    'close_protocol_port': mock.Mock(return_value=True),
                })
                h = _FakeApiHandler('/tok/manage', form_body='action=disable')
                code, _ = fn(h, '/tok/')
                self.assertEqual(code, 500)
                self.assertEqual(observed['save_locks'], (1, 1, 1, 0), f'{method_name} save_data 必须持三锁且不持 data_lock')
                self.assertEqual(observed['rb_locks'], (1, 1, 1, 0), f'{method_name} 回滚必须全程持三锁')
                rb_inbounds = observed['rb_cfg']['inbounds']
                self.assertTrue(any(ib.get('tag') == 'concurrent-other-in' for ib in rb_inbounds),
                                f'{method_name} 停用回滚不得覆写其他协议并发写入的入站')
                restored_ib = next(ib for ib in rb_inbounds if ib.get('tag') == tag)
                emails = [c.get('email') for c in restored_ib['settings']['clients']]
                self.assertIn('keep_u', emails)
                self.assertNotIn('revoked_u', emails, f'{method_name} 停用回滚绝不得复活已删除用户')

        # 2) AnyTLS / TUIC 停用：save_data 期间全程持三锁（且不持 data_lock）
        for method_name, lock_name, cfg_key, cfg_file, active_fn in (
            ('_h_post_manage_anytls', 'anytls_apply_lock', 'anytls_config', portal.ANYTLS_CONFIG_NAME, '_active_anytls_config'),
            ('_h_post_manage_tuic', 'tuic_apply_lock', 'tuic_config', portal.TUIC_CONFIG_NAME, '_active_tuic_config'),
        ):
            with self.subTest(singbox_disable=method_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / cfg_file).write_bytes(b'{"inbounds":[]}')
                core_lock = _TrackingLock()
                file_lock = _TrackingLock()
                proto_lock = _TrackingLock()
                d_lock = _TrackingLock()
                seen = {}

                def spy_save():
                    seen['locks'] = (core_lock.depth, file_lock.depth, proto_lock.depth, d_lock.depth)
                    raise OSError('disk full')

                data = {cfg_key: {'enabled': True, 'port': 44555, 'domain': 'd.example.com', 'secret': 's'}}
                ns = {
                    'data': data,
                    'data_lock': d_lock,
                    'core_operation_lock': core_lock,
                    'core_operation_file_lock': lambda fl=file_lock: fl,
                    lock_name: proto_lock,
                    active_fn: lambda d=data, k=cfg_key: d[k],
                    'portal_path': root / 'portal.json',
                    'save_data': spy_save,
                    'regenerate_page': mock.Mock(),
                    'close_protocol_port': mock.Mock(return_value=True),
                    '_restore_config_atomically': mock.Mock(),
                    '_restore_systemd_service_state': mock.Mock(return_value=True),
                    '_systemd_service_snapshot': mock.Mock(return_value={'active': 'active', 'enabled': 'enabled'}),
                    '_systemd_state': mock.Mock(return_value='inactive'),
                    '_service_stop_confirmed': mock.Mock(return_value=True),
                    'subprocess': SimpleNamespace(run=mock.Mock(return_value=SimpleNamespace(returncode=0, stdout='', stderr='')),
                                                  SubprocessError=subprocess.SubprocessError),
                }
                fn = _extract_func(method_name, ns)
                code, _ = fn(_FakeApiHandler('/tok/m', form_body='action=disable'), '/tok/')
                self.assertEqual(code, 500)
                self.assertEqual(seen['locks'], (1, 1, 1, 0), f'{method_name} 停用 save_data 必须持三锁且不持 data_lock')

        # 3) _apply_vmess_enable 与 _apply_vlessenc_enable 在无初始 xray.json 回滚时必须调用 _restore_systemd_service_state 停服
        for method_name, cfg_key in (('_apply_vmess_enable', 'vmess_config'), ('_apply_vlessenc_enable', 'vlessenc_config')):
            with self.subTest(enable_first=method_name), tempfile.TemporaryDirectory() as td:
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
                restore_svc = mock.Mock(return_value=True)
                snap = {'active': 'inactive', 'enabled': 'disabled'}
                seen_save_locks = []

                def spy_save():
                    seen_save_locks.append((core_lock.depth, file_lock.depth, proto_lock.depth, d_lock.depth))
                    raise OSError('disk full')

                ns = {
                    'Path': fake_path,
                    'data': {'users': {}},
                    'data_lock': d_lock,
                    'core_operation_lock': core_lock,
                    'core_operation_file_lock': lambda fl=file_lock: fl,
                    'reality_apply_lock': proto_lock,
                    'portal_path': root / 'portal.json',
                    'meta_path': root / 'client_meta.json',
                    'read_meta_file': lambda _: {'server_name': 'node.example.com', 'public_ip': '203.0.113.10'},
                    '_is_dns_name': lambda _: True,
                    'managed_reserved_ports': lambda *a, **kw: set(),
                    '_pick_reality_port': lambda **kw: (2087, ''),
                    'generate_vless_encryption_pair': lambda: ('dec', 'enc'),
                    '_systemd_state': lambda _: 'inactive',
                    '_systemd_service_snapshot': lambda _: snap,
                    '_restore_systemd_service_state': restore_svc,
                    'apply_xray_config_with_meter': lambda cfg, target, *_: target.write_text(json.dumps(cfg), encoding='utf-8'),
                    'save_data': spy_save,
                    'regenerate_page': mock.Mock(),
                    'firewall_port': mock.Mock(return_value=True),
                    'close_protocol_port': mock.Mock(return_value=True),
                }
                fn = _extract_func(method_name, ns)
                handler = SimpleNamespace(
                    _vmess_certificate=lambda *a: ('cert.pem', 'key.pem', 'node.example.com'),
                    _vmess_ws_path=lambda: '/ws-fixture',
                )
                with self.assertRaisesRegex(OSError, 'disk full'):
                    fn(handler)
                self.assertEqual(seen_save_locks, [(1, 1, 1, 0)], f'{method_name} save_data 必须持三锁且不持 data_lock')
                self.assertFalse(xray_path.exists(), f'{method_name} 首次启用回滚必须清理新建 xray.json')
                restore_svc.assert_called_once_with('xray', snap)

    # ------------------------------------------------------------------ #69-8
    def test_gost_unit_write_preserves_old_unit_on_io_failure(self):
        with tempfile.TemporaryDirectory() as td:
            unit = Path(td) / 'gost.service'
            unit.write_bytes(b'original')
            for step in ('fsync', 'replace'):
                with self.subTest(step=step), mock.patch.object(portal.os, step, side_effect=OSError):
                    with self.assertRaises(OSError):
                        portal._atomic_write_text(unit, 'new', mode=0o644)
                    self.assertEqual(unit.read_bytes(), b'original')
                    self.assertEqual(list(unit.parent.iterdir()), [unit])
            portal._atomic_write_text(unit, '[Unit]\nDescription=测试\n', mode=0o644)
            self.assertEqual(unit.read_bytes(), '[Unit]\nDescription=测试\n'.encode('utf-8'))
            if os.name == 'posix':
                self.assertEqual(unit.stat().st_mode & 0o777, 0o644)
                link = unit.with_suffix('.link')
                link.symlink_to(unit)
                with self.assertRaises(OSError):
                    portal._atomic_write_text(link, 'new', mode=0o644)
                self.assertTrue(link.is_symlink())

    def test_69_08_install_gost_suspend_409_lock_serialized_and_preserves_concurrent_proxies(self):
        """#69-8：_h_post_install_gost 停用态 409 拒绝，替换/重载/回滚持 gost_operation_lock，且回滚不覆写并发 proxy_services。"""
        # 1) 停用态明确 409 拒绝（即使已有资产也不走修复返回 200）
        reload_mock = mock.Mock(return_value=True)
        fn_susp = _extract_func('_h_post_install_gost', {
            'unit_suspended': lambda u: u == 'gost',
            'gost_operation_lock': _TrackingLock(),
            'reload_gost': reload_mock,
        })
        code, payload = fn_susp(_FakeApiHandler('/tok/install-gost'), '/tok/')
        self.assertEqual(code, 409, payload)
        self.assertFalse(payload['ok'])
        reload_mock.assert_not_called()

        # 2) 下载留在锁外、期间并发新增 proxy_services，进入替换/重载/回滚均持 gost_operation_lock，回滚后新代理不被抹除
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / 'usr/local/bin'
            sysd_dir = root / 'etc/systemd/system'
            hy2_dir = root / 'etc/hysteria'
            lib_dir = root / 'usr/local/lib'
            for d in (bin_dir, sysd_dir, hy2_dir, lib_dir):
                d.mkdir(parents=True)

            # 构造一个合法 tar.gz 包及对应 sha256
            tar_buf = io.BytesIO()
            gost_payload = b'#!/bin/sh\necho gost 3.3.0\n'
            with tarfile.open(fileobj=tar_buf, mode='w:gz') as tf:
                info = tarfile.TarInfo(name='gost')
                info.size = len(gost_payload)
                tf.addfile(info, io.BytesIO(gost_payload))
            tar_bytes = tar_buf.getvalue()
            tar_sha = hashlib.sha256(tar_bytes).hexdigest()

            real_path = Path

            def fake_path(p):
                s = str(p)
                if s.startswith('/usr/local/bin/'):
                    return bin_dir / s[len('/usr/local/bin/'):]
                if s.startswith('/etc/systemd/system/'):
                    return sysd_dir / s[len('/etc/systemd/system/'):]
                if s.startswith('/etc/hysteria/'):
                    return hy2_dir / s[len('/etc/hysteria/'):]
                if s.startswith('/usr/local/lib/'):
                    return lib_dir / s[len('/usr/local/lib/'):]
                return real_path(p)

            gost_lock = _TrackingLock()
            data = {'proxy_services': [{'id': 'orig', 'port': 25000}]}
            observed = {'download_locked': None, 'reload_locked': None, 'replace_locked': None}
            real_replace = os.replace

            def fake_urlopen(req, timeout=10):
                url = req.full_url if hasattr(req, 'full_url') else str(req)
                if 'api.github.com' in url:
                    return io.BytesIO(b'{"tag_name":"v3.3.0"}')
                observed['download_locked'] = gost_lock.depth > 0
                # 模拟下载窗口内外部并发新增了一条代理记录
                data['proxy_services'].append({'id': 'concurrent-new', 'port': 25001})
                return io.BytesIO(tar_bytes)

            def fake_reload():
                observed['reload_locked'] = gost_lock.depth > 0
                return False  # 故意触发安装回滚

            def fake_replace(src, dst):
                if str(dst) == '/usr/local/bin/gost':
                    observed['replace_locked'] = gost_lock.depth > 0
                    dst = str(bin_dir / 'gost')
                return real_replace(src, dst)

            def fake_subproc_run(cmd, **kw):
                if len(cmd) >= 2 and cmd[1] == '-V':
                    return SimpleNamespace(returncode=0, stdout='gost 3.3.0\n', stderr='')
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            fake_os = SimpleNamespace(**{k: getattr(os, k) for k in dir(os) if not k.startswith('__')})
            fake_os.replace = fake_replace

            fn_inst = _extract_func('_h_post_install_gost', {
                'Path': fake_path,
                'os': fake_os,
                'data': data,
                'data_lock': threading.RLock(),
                'gost_operation_lock': gost_lock,
                'unit_suspended': lambda _: False,
                'platform': SimpleNamespace(machine=lambda: 'x86_64'),
                'urllib': SimpleNamespace(request=SimpleNamespace(Request=urllib.request.Request, urlopen=fake_urlopen)),
                'fetch_expected_sha256': lambda *a, **kw: tar_sha,
                'write_gost_selfcheck': lambda: True,
                '_atomic_write_text': portal._atomic_write_text,
                'GOST_SELFCHECK_PATH': lib_dir / 'hy2-gost-selfcheck',
                'GOST_UNIT_CONTENT': '[Unit]\nDescription=gost\n',
                'reload_gost': fake_reload,
                'gost_status': lambda: False,
                '_systemd_state': lambda _: 'inactive',
                'subprocess': SimpleNamespace(run=fake_subproc_run, SubprocessError=subprocess.SubprocessError),
            })
            code, payload = fn_inst(_FakeApiHandler('/tok/install-gost'), '/tok/')
            self.assertEqual(code, 500, payload)
            self.assertFalse(observed['download_locked'], f'网络下载阶段不得占用 gost_operation_lock; payload={payload}')
            self.assertTrue(observed['replace_locked'], f'原子替换二进制必须持有 gost_operation_lock; payload={payload}')
            self.assertTrue(observed['reload_locked'], f'重载校验必须持有 gost_operation_lock; payload={payload}')
            self.assertEqual(gost_lock.depth, 0, '退出 _h_post_install_gost 后必须释放 gost_operation_lock')
            self.assertEqual(
                [item['id'] for item in data['proxy_services']],
                ['orig', 'concurrent-new'],
                '安装失败回滚绝不得用下载前陈旧快照覆写并发新增的 proxy_services',
            )

        # 3) 已有 GOST 资产修复路径：入口时尚未停用，但进入 gost_operation_lock 复查停用态为真必须 409 拒绝且不调用 reload_gost
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / 'usr/local/bin'
            sysd_dir = root / 'etc/systemd/system'
            hy2_dir = root / 'etc/hysteria'
            for d in (bin_dir, sysd_dir, hy2_dir):
                d.mkdir(parents=True)
            (bin_dir / 'gost').write_bytes(b'gost-bin')
            (sysd_dir / 'gost.service').write_text(
                '[Service]\nExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s\n',
                encoding='utf-8',
            )
            (hy2_dir / '.hy2-gost-owned').write_text('owned\n', encoding='utf-8')
            real_path = Path

            def fake_repair_path(p):
                s = str(p)
                if s.startswith('/usr/local/bin/'):
                    return bin_dir / s[len('/usr/local/bin/'):]
                if s.startswith('/etc/systemd/system/'):
                    return sysd_dir / s[len('/etc/systemd/system/'):]
                if s.startswith('/etc/hysteria/'):
                    return hy2_dir / s[len('/etc/hysteria/'):]
                return real_path(p)

            gost_lock_repair = _TrackingLock()
            susp_calls = []

            def flip_suspended(u):
                susp_calls.append((u, gost_lock_repair.depth))
                # 首次入口检查返回未停用，进入 gost_operation_lock 后复查返回已停用
                return len(susp_calls) >= 2 and u == 'gost'

            reload_repair = mock.Mock(return_value=True)
            fn_repair = _extract_func('_h_post_install_gost', {
                'Path': fake_repair_path,
                'gost_operation_lock': gost_lock_repair,
                'unit_suspended': flip_suspended,
                'reload_gost': reload_repair,
                'subprocess': SimpleNamespace(
                    run=lambda *a, **kw: SimpleNamespace(returncode=0, stdout='gost 3.3.0\n', stderr=''),
                    SubprocessError=subprocess.SubprocessError,
                ),
            })
            code_r, payload_r = fn_repair(_FakeApiHandler('/tok/install-gost'), '/tok/')
            self.assertEqual(code_r, 409, payload_r)
            self.assertEqual(susp_calls, [('gost', 0), ('gost', 1)], '已有 GOST 修复路径必须在 gost_operation_lock 内二次复查停用态')
            self.assertEqual(gost_lock_repair.depth, 0)
            reload_repair.assert_not_called()

        # 4) 兼容 test_gost_install_verify.py 孤立正则提取（确保暂存校验与原子替换段独立可编译）
        m_stage = re.search(
            r"\n( +)if src_bin\.exists\(\):\n.*?\n\1 +staged\.unlink\(missing_ok=True\)\n",
            PORTAL_SRC, re.S,
        )
        self.assertIsNotNone(m_stage, 'test_gost_install_verify 暂存替换锚点缺失')
        stage_body = 'for _ in [0]:\n' + textwrap.indent(textwrap.dedent(m_stage.group(0).lstrip('\n')), '    ')
        compile(stage_body, '<gost-stage-check>', 'exec')

    # ------------------------------------------------------------------ #69-9
    def test_69_09_svg_strict_xml_whitelist_sandbox_csp_and_frontend_qr_isolation(self):
        """#69-9：后端白名单 XML 校验、独立严格 SVG CSP、前端统一安全清洗与 <img> data URI 沙箱隔离。"""
        # 1) 后端 _is_safe_svg_payload：放行真实 qrencode SVG，拦截全部闭合逃逸与矢量绕过
        qrencode_svg = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<!-- Created with qrencode -->\n'
            '<svg width="8.82cm" height="8.82cm" viewBox="0 0 25 25" preserveAspectRatio="none" '
            'version="1.1" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">\n'
            '<g id="QRcode"><rect x="0" y="0" width="25" height="25" fill="#ffffff" cx="0" cy="0"/>'
            '<defs><rect id="p" width="1" height="1"/></defs>'
            '<g fill="#000000"><use x="4" y="4" xlink:href="#p"/></g></g></svg>'
        )
        self.assertTrue(portal._is_safe_svg_payload(qrencode_svg))

        evil_svgs = [
            '<svg></svg><form method="POST" action="reboot-server"><button>click</button></form>',
            '<svg></svg><iframe src="/"></iframe>',
            '<svg><style>body{display:none}</style></svg>',
            '<svg><a href="data:text/html,1">x</a></svg>',
            '<svg><a xlink:href="data:text/html,1">x</a></svg>',
            '<svg><set attributeName="href" to="java&#x73;cript:alert(1)"/></svg>',
            '<svg><animate attributeName="x" from="0" to="1"/></svg>',
            '<svg><use href="data:image/svg+xml;base64,PHN2Zz4="/></svg>',
            '<svg><use xlink:href="https://evil.example/a.svg#x"/></svg>',
            '<svg><rect style="fill:url(javascript:alert(1))"/></svg>',
            '<!DOCTYPE svg [<!ENTITY x "1">]><svg/>',
            '<svg><![CDATA[<script>alert(1)</script>]]></svg>',
            '<?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?><svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>',
            '<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?><svg/>',
            '<svg xmlns="http://www.w3.org/2000/svg"><?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?><rect width="1" height="1"/></svg>',
        ]
        for bad in evil_svgs:
            with self.subTest(backend_evil=bad[:50]):
                self.assertFalse(portal._is_safe_svg_payload(bad), f'后端未拦截恶意 SVG: {bad}')

        # 2) 后端 reply() 对 image/svg+xml 下发独立严格沙箱 CSP，对 text/html 仍用 content_policy()
        fn_reply = _extract_func('reply', {'content_policy': lambda: "default-src 'none'; style-src-attr 'unsafe-inline'"})
        headers_svg = {}
        h_svg = SimpleNamespace(
            send_response=lambda code: None,
            send_header=lambda k, v: headers_svg.__setitem__(k, v),
            _send_transport_security_headers=lambda: None,
            end_headers=lambda: None,
            wfile=io.BytesIO(),
            connection=SimpleNamespace(shutdown=lambda _: None),
        )
        fn_reply(h_svg, 200, b'<svg/>', 'image/svg+xml')
        csp_svg = headers_svg.get('Content-Security-Policy', '')
        self.assertIn("default-src 'none'", csp_svg)
        self.assertIn('sandbox', csp_svg)
        self.assertIn("form-action 'none'", csp_svg)
        self.assertNotIn('unsafe-inline', csp_svg)

        headers_html = {}
        h_html = SimpleNamespace(
            send_response=lambda code: None,
            send_header=lambda k, v: headers_html.__setitem__(k, v),
            _send_transport_security_headers=lambda: None,
            end_headers=lambda: None,
            wfile=io.BytesIO(),
            connection=SimpleNamespace(shutdown=lambda _: None),
        )
        fn_reply(h_html, 200, b'<html/>', 'text/html; charset=utf-8')
        self.assertIn("style-src-attr 'unsafe-inline'", headers_html.get('Content-Security-Policy', ''))

        # 3) 前端 sanitizeQrSvg 与 renderSafeQrHtml 在 Node 沙箱（含无 DOMParser 与模拟 DOMParser 双模式）全量验证
        if NODE_BIN:
            s = portal_assets.SCRIPT
            start = s.index('const _QR_SVG_ALLOWED_TAGS =')
            end = s.index('// 所有二次确认都走这里', start)
            helper_src = s[start:end]
            js = f"""
const assert = require('assert');
{helper_src}
const good = {json.dumps(qrencode_svg)};
const bads = {json.dumps(evil_svgs)};

// A. 无 DOMParser（词法栈回退）：拦截全部绕过向量，放行合法 qrencode SVG
assert(sanitizeQrSvg(good).startsWith('<svg'), '合法 qrencode SVG 应通过');
for (const bad of bads) {{
  assert.strictEqual(sanitizeQrSvg(bad), '', '前端未拦截恶意 SVG: ' + bad);
  assert.strictEqual(renderSafeQrHtml(bad, 'FB'), 'FB');
}}

// B. 模拟真实浏览器 DOMParser：合法 SVG 输出 <img src="data:image/svg+xml;charset=utf-8,..."> 隔离渲染
globalThis.DOMParser = class {{
  parseFromString(str) {{
    const makeNode = (name, attrs, children = []) => ({{
      localName: name, namespaceURI: 'http://www.w3.org/2000/svg', attributes: attrs, children
    }});
    if (str.includes('<style')) {{
      return {{ getElementsByTagName: () => [], documentElement: makeNode('svg', [], [makeNode('style', [])]) }};
    }}
    return {{
      getElementsByTagName: () => [],
      documentElement: makeNode('svg', [{{ name: 'viewBox', value: '0 0 25 25' }}], [
        makeNode('use', [{{ name: 'xlink:href', value: '#p' }}])
      ])
    }};
  }}
}};
const imgOut = renderSafeQrHtml(good, 'FB');
assert(imgOut.startsWith('<img ') && imgOut.includes('src="data:image/svg+xml;charset=utf-8,'), '浏览器态应走 data:image/svg+xml <img> 隔离渲染: ' + imgOut);
assert.strictEqual(renderSafeQrHtml('<svg><style>x</style></svg>', 'FB'), 'FB');
console.log('FRONTEND_SVG_OK');
"""
            proc = subprocess.run([NODE_BIN, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn('FRONTEND_SVG_OK', proc.stdout)

    # ------------------------------------------------------------------ #69-10
    def test_69_10_preserve_head_redirect_blocks_downgrade_ssrf_and_core_upgrade_https_only(self):
        """#69-10：全局重定向拦截 https->http、ftp/file、控制字符、回环/私网/元数据/localhost 及 >5 跳，核心升级仅认 https。"""
        handler = portal._PreserveHeadRedirectHandler()
        self.assertEqual(handler.max_redirections, 5)
        orig_head = urllib.request.Request('https://github.com/HyNetworks/hysteria/releases/latest', method='HEAD')

        # 合法公网 https -> https 正常放行且保留 HEAD
        ok_req = handler.redirect_request(
            orig_head, None, 302, 'Found', {},
            'https://objects.githubusercontent.com/release/hysteria-linux-amd64',
        )
        self.assertEqual(ok_req.get_method(), 'HEAD')

        # 各类非法重定向必须全部抛出 HTTPError
        bad_targets = [
            'http://github.com/HyNetworks/hysteria/releases/tag/v2.6.0',
            'ftp://github.com/file.bin',
            'file:///etc/passwd',
            'https://127.0.0.1/admin',
            'https://[::1]/admin',
            'https://[::ffff:127.0.0.1]/admin',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.0.1/internal',
            'https://172.16.0.1/internal',
            'https://192.168.1.1/internal',
            'https://100.64.0.1/cgnat',
            'https://[::ffff:100.64.0.1]/cgnat',
            'https://2852039166/latest/meta-data/',
            'https://127.1/admin',
            'https://2130706433/admin',
            'https://0x7f000001/admin',
            'https://0177.0.0.1/admin',
            'https://0/admin',
            'https://localhost/secret',
            'https://sub.localhost./secret',
            'https:///no-host',
            'https://github.com/a\r\nX-Injected: 1',
        ]
        for url in bad_targets:
            with self.subTest(bad_redirect=url):
                with self.assertRaises(urllib.error.HTTPError, msg=f'未拦截危险重定向目标: {url}') as ctx:
                    handler.redirect_request(orig_head, None, 302, 'Found', {}, url)
                ctx.exception.close()

        # 超过 5 次重定向必须拦截
        orig_head.redirect_dict = {'https://a.example/1': 5}
        with self.assertRaises(urllib.error.HTTPError) as ctx_many:
            handler.redirect_request(orig_head, None, 302, 'Found', {}, 'https://github.com/next')
        ctx_many.exception.close()

        # _upgrade_core_binary_locked 仅放行 https，不再接受 http
        fn_node = next(
            n for n in ast.walk(PORTAL_TREE)
            if isinstance(n, ast.FunctionDef) and n.name == '_upgrade_core_binary_locked'
        )
        fn_src = ast.get_source_segment(PORTAL_SRC, fn_node) or ''
        self.assertNotIn("not in ('https', 'http')", fn_src)
        self.assertGreaterEqual(fn_src.count("urlsplit(final).scheme != 'https'"), 2)

    # ------------------------------------------------------------------ 版本与日志
    def test_69_11_portal_version_2_82_and_changelog_entry(self):
        """版本与日志核验：PORTAL_VERSION 不低于 2.82 且 CHANGELOG.md 顶部精确记录第六十九批 10 项修复。"""
        self.assertGreaterEqual(tuple(int(x) for x in portal.PORTAL_VERSION.split('.')), (2, 82))
        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        m = re.search(r'(?m)^## [^\n]*第六十九批[^\n]*门户 2\.82\b.*?(?=\n## |\Z)', changelog, re.S)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第六十九批（门户 2.82）章节')
        bullets = [ln for ln in m.group(0).splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第六十九批变更日志应精确记录 10 条，实际 {len(bullets)} 条')


if __name__ == '__main__':
    unittest.main()
