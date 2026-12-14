"""第七十二批十项控制中心核心稳定性与前端安全修复回归测试（门户 2.85）。"""

import ast
import copy
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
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
from urllib.parse import parse_qs, urlencode

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402
import portal_assets  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')
PORTAL_TREE = ast.parse(PORTAL_SRC)
NODE = shutil.which('node')


def _extract_portal_func(name: str, extra_ns=None):
    node = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    ns = dict(portal.__dict__)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=[copy.deepcopy(node)], type_ignores=[])
    ast.fix_missing_locations(mod)
    if name == '_set_traffic_suspension':
        ns.setdefault('state_write_lock', threading.RLock())
    exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
    return ns[name]


def _extract_portal_funcs(names, extra_ns=None):
    want = set(names)
    nodes = [
        copy.deepcopy(n)
        for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name in want
    ]
    missing = want - {n.name for n in nodes}
    assert not missing, f'未在 portal.py 找到函数: {sorted(missing)}'
    ns = dict(portal.__dict__)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=nodes, type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, '<portal:multi>', 'exec'), ns)
    return {name: ns[name] for name in names}


def _slice_script(start_marker: str, end_marker: str) -> str:
    s = portal_assets.SCRIPT
    i = s.index(start_marker)
    j = s.index(end_marker, i)
    return s[i:j]


def _extract_js_fn(header: str) -> str:
    s = portal_assets.SCRIPT
    i = s.index(header)
    j = s.index('\n}\n', i) + 3
    return s[i:j]


class Batch72SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十二批全部 10 项修复及版本号、变更日志与文件卫生校验。"""

    # ------------------------------------------------------------------ #72-1
    def test_72_1_reality_iplimit_loopback_symlink_and_denied_ips_exclusion(self):
        """#72-1：回环校验覆盖读写与守护循环、拒绝软链二进制，且跨节点封禁地址不挤占合法设备名额。"""
        for good in ('127.0.0.1:1', '127.0.0.1:10085', '127.0.0.1:65535'):
            self.assertTrue(portal._valid_loopback_xray_addr(good), good)
        for bad in (
            '', None, 12345, '0.0.0.0:10085', '192.168.1.1:10085', '127.0.0.2:10085',
            'localhost:10085', '127.0.0.1:0', '127.0.0.1:65536', '127.0.0.1:01085',
            '127.0.0.1:10085 --inject', '127.0.0.1:10085\n', '127.0.0.1:abc',
        ):
            self.assertFalse(portal._valid_loopback_xray_addr(bad), repr(bad))

        # read_reality_online_ips 与 apply_reality_iplimit 拒非回环且绝不发起子进程
        calls = []

        def forbid_run(cmd, **kw):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, '{}', '')

        for bad_addr in ('10.0.0.1:10085', '127.0.0.1:0', '127.0.0.1:10085 -x'):
            with self.assertRaises(ValueError):
                portal.read_reality_online_ips('/usr/local/bin/xray', bad_addr, {'u1': 1}, run=forbid_run)
            with self.assertRaises(ValueError):
                portal.apply_reality_iplimit('/usr/local/bin/xray', bad_addr, {}, run=forbid_run)
        self.assertEqual(calls, [], '非回环地址绝不得触发外部 xray api 调用')

        # reality_iplimit_worker 拒绝软链 binary 与非回环 address
        fn_node = next(
            n for n in ast.walk(PORTAL_TREE)
            if isinstance(n, ast.FunctionDef) and n.name == 'reality_iplimit_worker'
        )
        worker_src = ast.get_source_segment(PORTAL_SRC, fn_node)
        one_shot = worker_src.replace('while True:', 'for _once in (1,):', 1).replace('time.sleep(5)', 'return')
        indent = len(one_shot.splitlines()[0]) - len(one_shot.splitlines()[0].lstrip())
        dedented = '\n'.join(ln[indent:] if len(ln) >= indent else ln for ln in one_shot.splitlines())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_xray = root / 'xray'
            fake_xray.write_bytes(b'bin')
            (root / 'xray.json').write_text('{}', encoding='utf-8')

            # 1) 非回环地址必须跳过
            (root / 'usage-meter-config.json').write_text(
                json.dumps({'reality': {'binary': str(fake_xray), 'address': '192.0.2.9:10085'}}),
                encoding='utf-8',
            )
            api_called = []
            ns_nonloop = dict(
                portal.__dict__,
                portal_path=root / 'portal.json',
                data={'users': {'u1': {'status': 'active', 'ip_limit': 1}}},
                data_lock=threading.RLock(),
                _unit_suspended=lambda u: False,
                _systemd_state=lambda u: 'active',
                read_reality_online_ips=lambda *a: (api_called.append(a) or {}),
                apply_reality_iplimit=lambda *a: (api_called.append(a) or (0, 0)),
                time=SimpleNamespace(time=lambda: 1000.0, monotonic=lambda: 100.0, sleep=lambda s: None),
            )
            exec(dedented, ns_nonloop)
            ns_nonloop['reality_iplimit_worker']()
            self.assertEqual(api_called, [], '守护线程遇非回环地址必须跳过不得发外部调用')

            # 2) 符号链接二进制必须跳过
            (root / 'usage-meter-config.json').write_text(
                json.dumps({'reality': {'binary': str(fake_xray), 'address': '127.0.0.1:10085'}}),
                encoding='utf-8',
            )
            with mock.patch.object(Path, 'is_symlink', autospec=True, side_effect=lambda p: p == fake_xray):
                exec(dedented, ns_nonloop)
                ns_nonloop['reality_iplimit_worker']()
            self.assertEqual(api_called, [], '守护线程遇符号链接 xray 二进制必须跳过')

        # 3) plan_reality_iplimit 剔除跨节点封禁地址，确保合法设备不被反噬挤占名额
        state = {}
        # 第 1 轮：1.1.1.1 占满上限 1
        b1 = portal.plan_reality_iplimit({'u1': 1}, {'u1': {'1.1.1.1'}}, {}, state, 100)
        self.assertEqual(b1, {})
        self.assertIn('1.1.1.1', state['u1']['admitted'])
        # 第 2 轮：1.1.1.1 被跨节点封禁，新合法设备 2.2.2.2 上线
        b2 = portal.plan_reality_iplimit(
            {'u1': 1},
            {'u1': {'1.1.1.1', '2.2.2.2'}},
            {'u1': {'1.1.1.1'}},
            state,
            105,
            denied_ips={'u1': {'1.1.1.1'}},
        )
        self.assertEqual(b2, {'u1': {'1.1.1.1'}}, '被封禁地址应被拦且合法设备 2.2.2.2 必须获准放行')
        self.assertNotIn('1.1.1.1', state['u1']['admitted'])
        self.assertIn('2.2.2.2', state['u1']['admitted'])

        # 4) reality_live_ips 同步过滤跨节点封禁地址
        live_fn = _extract_portal_func('reality_live_ips', {
            'data_lock': threading.RLock(),
            'reality_ip_snapshot': {'ips': {}, 'at': 1000.0},
            'reality_iplimit_state': {'u1': {'admitted': {'1.1.1.1': 1000.0, '2.2.2.2': 1000.0}, 'blocked': {}}},
            'global_ip_deny': {'u1': {'1.1.1.1': 1200.0}},
            'time': SimpleNamespace(time=lambda: 1005.0, monotonic=lambda: 1005.0),
        })
        self.assertEqual(live_fn('u1'), {'2.2.2.2'})

    # ------------------------------------------------------------------ #72-2
    def test_72_2_traffic_resume_exempts_retired_xray_gost_awg_without_hiding_active_failures(self):
        """#72-2：停用期已停用或卸载的 xray/gost/amneziawg-server 豁免启动与补偿回滚，在役失败服务绝不误豁免。"""
        # 场景 A：配置层面 xray 全部子协议关闭 + gost 无启用代理服务 -> 豁免启动与补偿回滚
        calls_cfg = []

        def fake_run_cfg(cmd, **kw):
            calls_cfg.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, '', '')

        data_cfg = {
            'traffic_suspend': {
                'suspended': True,
                'units': ['hysteria-server', 'xray', 'gost', portal.ANYTLS_SERVICE],
                'since': 100,
            },
            'reality_config': {'enabled': False},
            'vmess_config': {'enabled': False},
            'vlessenc_config': {'enabled': False},
            'proxy_services': [],
            'anytls_config': {'enabled': False},
        }
        fn_cfg = _extract_portal_func('_set_traffic_suspension', {
            'data': data_cfg,
            'data_lock': threading.RLock(),
            'save_data': lambda: None,
            '_unit_active': lambda u: False,
            'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server',
                                      portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
            'subprocess': SimpleNamespace(run=fake_run_cfg, SubprocessError=subprocess.SubprocessError),
        })
        new_st, res_cfg = fn_cfg(False)
        self.assertEqual(new_st, {'suspended': False})
        self.assertTrue(all(res_cfg.values()))
        self.assertIn(['systemctl', 'start', 'hysteria-server'], calls_cfg)
        self.assertNotIn(['systemctl', 'start', 'xray'], calls_cfg)
        self.assertNotIn(['systemctl', 'start', 'gost'], calls_cfg)

        # 落盘失败补偿回滚也必须跳过已退役单元，不对 xray/gost 发多余 stop
        calls_rb = []
        data_rb = copy.deepcopy(data_cfg)
        data_rb['traffic_suspend'] = {
            'suspended': True,
            'units': ['hysteria-server', 'xray', 'gost'],
            'since': 100,
        }
        fn_rb = _extract_portal_func('_set_traffic_suspension', {
            'data': data_rb,
            'data_lock': threading.RLock(),
            'save_data': mock.Mock(side_effect=OSError('disk full')),
            '_unit_active': lambda u: False,
            'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server'),
            'subprocess': SimpleNamespace(
                run=lambda cmd, **kw: (calls_rb.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, '', '')),
                SubprocessError=subprocess.SubprocessError,
            ),
        })
        with self.assertRaises(OSError):
            fn_rb(False)
        self.assertIn(['systemctl', 'stop', 'hysteria-server'], calls_rb)
        self.assertNotIn(['systemctl', 'stop', 'xray'], calls_rb)
        self.assertNotIn(['systemctl', 'stop', 'gost'], calls_rb)

        # 场景 B：虚拟文件系统桩模拟停用期卸载 xray/gost/amneziawg-server，同时校验在役服务启动失败仍留 remaining
        with tempfile.TemporaryDirectory() as td:
            vroot = Path(td)

            def vpath(p):
                s = str(p)
                if s.startswith(('/etc/', '/usr/')):
                    return vroot / s.lstrip('/')
                return Path(s)

            (vroot / 'etc/systemd/system').mkdir(parents=True)
            # 仅保留 hysteria-server，xray/gost/amneziawg-server 二进制与单元均不存在（已卸载）
            calls_un = []
            data_un = {
                'traffic_suspend': {
                    'suspended': True,
                    'units': ['hysteria-server', 'xray', 'gost', 'amneziawg-server'],
                    'since': 200,
                },
                'reality_config': {'enabled': True},
                'proxy_services': [{'port': 1080, 'enabled': True}],
            }
            fn_un = _extract_portal_func('_set_traffic_suspension', {
                'Path': vpath,
                'data': data_un,
                'data_lock': threading.RLock(),
                'save_data': lambda: None,
                '_unit_active': lambda u: False,
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server'),
                'subprocess': SimpleNamespace(
                    run=lambda cmd, **kw: (
                        calls_un.append(list(cmd))
                        or subprocess.CompletedProcess(cmd, 0 if cmd[2] == 'hysteria-server' else 5, '', 'Unit not found')
                    ),
                    SubprocessError=subprocess.SubprocessError,
                ),
            })
            st_un, res_un = fn_un(False)
            self.assertEqual(st_un, {'suspended': False}, '已卸载单元绝不得永久卡死熔断态')
            self.assertTrue(all(res_un.values()))
            self.assertNotIn(['systemctl', 'start', 'amneziawg-server'], calls_un)
            self.assertNotIn(['systemctl', 'start', 'gost'], calls_un)
            self.assertNotIn(['systemctl', 'start', 'xray'], calls_un)

            # 场景 C：部署完整在役资产（单元 + 二进制都在），但 systemctl start 返回 1 -> 必须保留在 remaining 中
            for rel in (
                'etc/systemd/system/xray.service',
                'usr/local/bin/xray',
                'etc/systemd/system/gost.service',
                'usr/local/bin/gost',
                'etc/systemd/system/amneziawg-server.service',
                'usr/local/bin/amneziawg-go',
            ):
                fp = vroot / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text('installed', encoding='utf-8')

            # 使用实际托管路径，以便归属核验通过后再注入启动失败。
            (vroot / 'etc/systemd/system/xray.service').write_text(
                'ExecStart=/usr/local/bin/xray run -config /etc/hysteria/xray.json')
            (vroot / 'etc/systemd/system/gost.service').write_text(
                'ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml')
            data_act = {
                'traffic_suspend': {
                    'suspended': True,
                    'units': ['hysteria-server', 'xray', 'gost', 'amneziawg-server'],
                    'since': 300,
                },
                'reality_config': {'enabled': True},
                'proxy_services': [{'port': 1080, 'enabled': True}],
            }
            fn_act = _extract_portal_func('_set_traffic_suspension', {
                'Path': vpath,
                'data': data_act,
                'data_lock': threading.RLock(),
                'save_data': lambda: None,
                '_unit_active': lambda u: False,
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server'),
                'subprocess': SimpleNamespace(
                    run=lambda cmd, **kw: subprocess.CompletedProcess(
                        cmd, 0 if cmd[2] == 'hysteria-server' else 1, '', 'port already in use'
                    ),
                    SubprocessError=subprocess.SubprocessError,
                ),
            })
            st_act, res_act = fn_act(False)
            self.assertTrue(st_act['suspended'], '在役服务启动失败绝不得误判退役')
            self.assertEqual(st_act['units'], ['xray', 'gost', 'amneziawg-server'])
            self.assertFalse(res_act['xray'])
            self.assertFalse(res_act['gost'])
            self.assertFalse(res_act['amneziawg-server'])

    # ------------------------------------------------------------------ #72-3
    def test_72_3_regular_file_read_guards_api_key_lock_nan_scrub_and_serve_digest_refresh(self):
        """#72-3：四处读盘拒软链与命名管道、密钥修复持跨进程锁并清洗 NaN、启动写盘刷新磁盘摘要。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / 'config.yaml'
            cfg.write_text(
                'masquerade:\n  listenHTTPS: :14433\ntls:\n  cert: /etc/hysteria/c.crt\n  key: /etc/hysteria/c.key\n',
                encoding='utf-8',
            )
            meta = root / 'client_meta.json'
            meta.write_text(json.dumps({'server_name': 'a.example.com'}), encoding='utf-8')
            self.assertEqual(portal.read_masquerade_port(str(cfg)), 14433)
            self.assertEqual(portal._config_tls_cert_path(str(cfg)), '/etc/hysteria/c.crt')

            # 1) 符号链接拒读
            with mock.patch.object(Path, 'is_symlink', autospec=True, side_effect=lambda p: p in (cfg, meta)):
                self.assertIsNone(portal.read_masquerade_port(str(cfg)))
                self.assertEqual(portal._config_tls_cert_path(str(cfg)), '')
                self.assertIsNone(portal._find_cert_key(root / 'c.crt', root))
                self.assertFalse(portal.selfheal(str(meta), config_path=str(cfg)))

            # 2) 命名管道（FIFO）非阻塞立即拒读（POSIX 用真 os.mkfifo，Windows 用 lstat 模拟 S_IFIFO）
            if hasattr(os, 'mkfifo'):
                fifo_cfg = root / 'fifo_config.yaml'
                fifo_meta = root / 'fifo_meta.json'
                os.mkfifo(fifo_cfg)
                os.mkfifo(fifo_meta)
                t0 = time.monotonic()
                self.assertIsNone(portal.read_masquerade_port(str(fifo_cfg)))
                self.assertEqual(portal._config_tls_cert_path(str(fifo_cfg)), '')
                self.assertFalse(portal.selfheal(str(fifo_meta), config_path=str(fifo_cfg)))
                sub_dir = root / 'fk'
                sub_dir.mkdir()
                os.mkfifo(sub_dir / 'config.yaml')
                self.assertIsNone(portal._find_cert_key(sub_dir / 'server.crt', sub_dir))
                self.assertLess(time.monotonic() - t0, 1.0, '真命名管道读盘必须 1 秒内无阻塞拒绝')
            else:
                fifo_st = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=0)
                with mock.patch.object(Path, 'lstat', autospec=True, return_value=fifo_st):
                    self.assertIsNone(portal.read_masquerade_port(str(cfg)))
                    self.assertEqual(portal._config_tls_cert_path(str(cfg)), '')
                    self.assertIsNone(portal._find_cert_key(root / 'c.crt', root))
                    self.assertFalse(portal.selfheal(str(meta), config_path=str(cfg)))

            # 3) repair_missing_api_key 必须获取 portal_state_file_lock 并清洗 NaN/Inf
            pjson = root / 'portal.json'
            ajson = root / 'portal-access.json'
            pjson.write_text(json.dumps({'port': 18080, 'token': 'tok', 'auth_hash': 'h', 'users': {}}), encoding='utf-8')
            ajson.write_text('{"username":"admin","password":"pw","bad":NaN}', encoding='utf-8')
            lock_events = []

            class _TrackLock:
                def __init__(self, d):
                    self.d = Path(d)

                def __enter__(self):
                    lock_events.append(('enter', self.d))
                    return self

                def __exit__(self, *a):
                    lock_events.append(('exit', self.d))
                    return False

            dirty_data = {
                'port': 18080, 'token': 'tok', 'auth_hash': 'h', 'users': {},
                'legacy_metric': float('nan'), 'inf_metric': float('inf'),
            }
            with mock.patch.object(portal, 'portal_state_file_lock', side_effect=_TrackLock):
                portal.repair_missing_api_key(pjson, dirty_data)
            self.assertEqual(lock_events, [('enter', root), ('exit', root)])
            saved_p = json.loads(pjson.read_text(encoding='utf-8'))
            saved_a = json.loads(ajson.read_text(encoding='utf-8'))
            self.assertEqual(saved_p['api_key'], saved_a['api_key'])
            self.assertIsNone(saved_p['legacy_metric'])
            self.assertIsNone(saved_p['inf_metric'])
            self.assertIsNone(saved_a['bad'])

            # 4) 通过真实加载入口核验两条恢复路径写回后的摘要。
            for repair, interrupted in ((True, False), (False, True), (True, True)):
                with self.subTest(repair=repair, interrupted=interrupted):
                    original = dict(port=443, token='t', auth_hash='h', users={},
                                    api_key='' if repair else 'known-healthy-key',
                                    warp_applying=True, egress_applying=True, _egress_pending=1)
                    if interrupted:
                        original['core_upgrade'] = {'state': 'running'}
                    pjson.write_text(json.dumps(original), encoding='utf-8')
                    state, disk_state = portal._load_portal_state(pjson)
                    self.assertEqual(disk_state['digest'], hashlib.sha256(pjson.read_bytes()).digest())
                    self.assertTrue(state['api_key'])
                    if interrupted:
                        self.assertEqual(state['core_upgrade']['state'], 'interrupted')
                    for name in ('warp_applying', 'egress_applying', '_egress_pending'):
                        self.assertNotIn(name, state)

    # ------------------------------------------------------------------ #72-4
    def test_72_4_core_upgrade_claims_heavy_slot_and_blocks_concurrent_reboot_or_hot_upgrade(self):
        """#72-4：核心升级运行时拦截并发重启与面板/AWG 热更返 409，并严格申领与归还 heavy_slots。"""
        data = {'core_upgrade': {'state': 'running', 'started_at': 100}}
        lock = threading.RLock()

        class _H:
            def __init__(self, body=b'', heavy_slots=None):
                self.headers = {'Content-Length': str(len(body))}
                self.rfile = io.BytesIO(body)
                self.server = SimpleNamespace(heavy_slots=heavy_slots) if heavy_slots is not None else SimpleNamespace()
                self.replies = []

            def is_authenticated(self):
                return True

            def _extend_deadline(self, seconds, heavy=False):
                return True

            def reply_json(self, code, payload):
                self.replies.append((code, payload))
                return code, payload

        # 1) core_upgrade=running 时拦截 reboot-server 与 do-upgrade(portal/awg) 返回 409
        reboot_fn = _extract_portal_func('_h_post_reboot_server', {
            'data': data, 'data_lock': lock,
        })
        st_r, body_r = reboot_fn(_H(), '/tok/')
        self.assertEqual(st_r, 409, body_r)
        self.assertFalse(body_r['ok'])

        upg_fn = _extract_portal_func('_h_post_do_upgrade_impl', {
            'data': data, 'data_lock': lock,
            'awg_installed': lambda: True, 'unit_suspended': lambda u: False,
            'AWG_SVC_NAME': 'amneziawg-server',
        })
        for tgt in (b'target=portal', b'target=awg'):
            st_u, body_u = upg_fn(_H(tgt), '/tok/')
            self.assertEqual(st_u, 409, (tgt, body_u))
            self.assertFalse(body_u['ok'])

        # 2) target=core 满重型槽时立即返回 409 且不修改 core_upgrade
        sem_full = threading.BoundedSemaphore(1)
        sem_full.acquire()
        data2 = {}
        upg_fn2 = _extract_portal_func('_h_post_do_upgrade_impl', {
            'data': data2, 'data_lock': lock, 'save_data': lambda: None,
            'upgrade_core_binary': lambda allow_custom=False: {'version': 'v2'},
            'core_versions': portal._VersionCache(lambda: '2.0', 30),
        })
        st_full, body_full = upg_fn2(_H(b'target=core', heavy_slots=sem_full), '/tok/')
        self.assertEqual(st_full, 409, body_full)
        self.assertNotIn('core_upgrade', data2)

        # 3) target=core 线程启动失败必须立即归还重型槽并返回 503
        sem_boom = threading.BoundedSemaphore(1)

        class _BoomThread:
            def __init__(self, *a, **k):
                pass

            def start(self):
                raise RuntimeError('thread exhausted')

        upg_boom = _extract_portal_func('_h_post_do_upgrade_impl', {
            'data': data2, 'data_lock': lock, 'save_data': lambda: None,
            'upgrade_core_binary': lambda allow_custom=False: {'version': 'v2'},
            'core_versions': portal._VersionCache(lambda: '2.0', 30),
            'threading': SimpleNamespace(Thread=_BoomThread),
        })
        st_b, body_b = upg_boom(_H(b'target=core', heavy_slots=sem_boom), '/tok/')
        self.assertEqual(st_b, 503, body_b)
        self.assertEqual(data2['core_upgrade']['state'], 'failed')
        self.assertTrue(sem_boom.acquire(blocking=False), 'Thread.start() 失败后必须立即归还 heavy_slots')
        sem_boom.release()

        # 4) target=core 正常运行期间占用槽位，完成后（含异常）finally 必须归还槽位
        sem_ok = threading.BoundedSemaphore(1)
        entered = threading.Event()
        release_worker = threading.Event()
        done_worker = threading.Event()
        data3 = {}

        def slow_upgrade(allow_custom=False):
            entered.set()
            release_worker.wait(timeout=3)
            raise RuntimeError('network boom')

        def track_save():
            if data3.get('core_upgrade', {}).get('state') == 'failed':
                done_worker.set()

        upg_ok = _extract_portal_func('_h_post_do_upgrade_impl', {
            'data': data3, 'data_lock': lock, 'save_data': track_save,
            'upgrade_core_binary': slow_upgrade,
            'core_versions': portal._VersionCache(lambda: '2.0', 30),
        })
        h_ok = _H(b'target=core', heavy_slots=sem_ok)
        upg_ok(h_ok, '/tok/')
        self.assertTrue(h_ok.replies, 'target=core 成功时必须发送 HTTP 200 响应')
        st_ok, body_ok = h_ok.replies[-1]
        self.assertEqual(st_ok, 200, body_ok)
        self.assertTrue(entered.wait(timeout=2), '后台升级线程应已启动')
        self.assertFalse(sem_ok.acquire(blocking=False), '后台核心升级运行期间必须持续占用 heavy_slots')
        release_worker.set()
        self.assertTrue(done_worker.wait(timeout=2), '后台线程应写入失败结果')
        # 等待 finally 释放槽位
        reclaimed = False
        for _ in range(40):
            if sem_ok.acquire(blocking=False):
                reclaimed = True
                sem_ok.release()
                break
            time.sleep(0.02)
        self.assertTrue(reclaimed, 'upgrade_worker 异常退出后必须在 finally 归还 heavy_slots')

    # ------------------------------------------------------------------ #72-5
    def test_72_5_signal_handler_async_safe_graceful_shutdown_and_flush(self):
        """#72-5：信号处理器内绝不持锁、写盘或抛 SystemExit，平稳退出 serve_forever 后在正常上下文落盘。"""
        # 1) AST 静态审查 _flush_and_exit 本体
        sig_node = next(
            n for n in ast.walk(PORTAL_TREE)
            if isinstance(n, ast.FunctionDef) and n.name == '_flush_and_exit'
        )
        for sub in ast.walk(sig_node):
            self.assertNotIsInstance(sub, ast.Raise, '_flush_and_exit 信号帧内严禁抛 SystemExit')
            if isinstance(sub, ast.Name):
                self.assertNotIn(sub.id, ('save_data', 'data_lock'),
                                 f'_flush_and_exit 信号帧内严禁引用 {sub.id}')

        # 2) 真并发模拟：工作线程持 data_lock 更新流量时到达 SIGTERM，验证零死锁且最新流量完整落盘
        start = PORTAL_SRC.index("    _exiting = {'flag': False}")
        end = PORTAL_SRC.index("if __name__ == '__main__':", start)
        block = PORTAL_SRC[start:end]
        dedented = '\n'.join(ln[4:] if ln.startswith('    ') else ln for ln in block.splitlines())

        data = {'users': {'u1': {'used_bytes': 100}}}
        data_lock = threading.RLock()
        saved_snapshots = []
        serving_ready = threading.Event()
        shutdown_called = threading.Event()
        registered = {}

        class _FakeServer:
            def serve_forever(self, poll_interval=0.5):
                serving_ready.set()
                shutdown_called.wait(timeout=3)

            def shutdown(self):
                shutdown_called.set()

            def server_close(self):
                pass

        def fake_save():
            with data_lock:
                saved_snapshots.append(copy.deepcopy(data))

        ns = {
            'os': os, 'sys': sys, 'time': time, 'threading': threading,
            'signal': SimpleNamespace(
                SIGTERM=signal.SIGTERM, SIGINT=signal.SIGINT,
                signal=lambda sig, fn: registered.__setitem__(sig, fn),
            ),
            'server': _FakeServer(),
            'save_data': fake_save,
        }

        # 以主线程路径运行（打桩 current_thread == main_thread）
        cur_t = threading.current_thread()
        ns['threading'] = SimpleNamespace(
            Thread=threading.Thread,
            current_thread=lambda: cur_t,
            main_thread=lambda: cur_t,
        )

        # 启动前先让一个后台线程在 serve_forever 开始后持 data_lock，再触发 SIGTERM，随后释放锁写入新流量
        def driver():
            self.assertTrue(serving_ready.wait(timeout=2))
            with data_lock:
                # 持锁瞬间收到 SIGTERM（重复触发检验防重入）
                registered[signal.SIGTERM](signal.SIGTERM, None)
                registered[signal.SIGTERM](signal.SIGTERM, None)
                time.sleep(0.08)
                data['users']['u1']['used_bytes'] = 987654
        drv = threading.Thread(target=driver)
        drv.start()
        exec(compile(dedented, '<signal-shutdown>', 'exec'), ns)
        drv.join(timeout=3)

        self.assertTrue(shutdown_called.is_set(), 'SIGTERM 必须触发 server.shutdown()')
        self.assertEqual(len(saved_snapshots), 1, '主线程退出 serve_forever 后必须精确落盘一次')
        self.assertEqual(saved_snapshots[0]['users']['u1']['used_bytes'], 987654,
                         '必须等待在途持锁更新完成后把最新流量落盘')

    # ------------------------------------------------------------------ #72-6
    def test_72_6_egress_apply_thread_start_failure_and_queue_save_oserror_refcount(self):
        """#72-6：队列保存 OSError 不回滚并发引用计数；工作线程启动失败返 503 并清理 egress_applying。"""
        # 场景 A：队列标记 save_data() 抛 OSError 时保留内存计数，并发两请求各减 1 精确归零
        data = {}
        lock = threading.RLock()
        workers = []

        class _DeferredThread:
            def __init__(self, target, daemon=None):
                self.target = target

            def start(self):
                workers.append(self.target)

        save_calls = {'n': 0}

        def flaky_save():
            save_calls['n'] += 1
            if save_calls['n'] == 2:
                raise OSError('transient disk error')

        replies = []

        class _H:
            def reply_json(self, code, payload):
                replies.append((code, payload))
                return code, payload

        fn = _extract_portal_func('_reply_with_egress_apply', {
            'data': data, 'data_lock': lock, 'save_data': flaky_save,
            'warp_apply_lock': threading.Lock(),
            'apply_egress_config': lambda d, l: (True, ''),
            'threading': SimpleNamespace(Thread=_DeferredThread),
        })
        st1, _ = fn(_H(), {'msg': 'first'})
        st2, _ = fn(_H(), {'msg': 'second'})
        self.assertEqual((st1, st2), (200, 200))
        self.assertEqual(data.get('_egress_pending'), 2, '队列标记写盘 OSError 不得回滚破坏并发计数')
        self.assertTrue(data.get('egress_applying'))
        workers[0]()
        self.assertEqual(data.get('_egress_pending'), 1, '首个 worker 完成后另一 worker 仍在途，计数应为 1')
        self.assertTrue(data.get('egress_applying'))
        workers[1]()
        self.assertNotIn('_egress_pending', data)
        self.assertNotIn('egress_applying', data)

        # 场景 B：Thread.start() 抛 RuntimeError -> 返 503、计数归零清标记、写截断错误并落盘
        data_b = {}
        saved_b = []

        class _BoomThread:
            def __init__(self, target, daemon=None):
                pass

            def start(self):
                raise RuntimeError('can not spawn worker ' + ('x' * 300))

        fn_b = _extract_portal_func('_reply_with_egress_apply', {
            'data': data_b, 'data_lock': threading.RLock(),
            'save_data': lambda: saved_b.append(copy.deepcopy(data_b)),
            'warp_apply_lock': threading.Lock(),
            'apply_egress_config': lambda d, l: (True, ''),
            'threading': SimpleNamespace(Thread=_BoomThread),
        })
        st_err, body_err = fn_b(_H(), {'msg': 'x'}, kind='warp')
        self.assertEqual(st_err, 503, body_err)
        self.assertFalse(body_err['ok'])
        self.assertLessEqual(len(body_err['error']), 160)
        self.assertNotIn('egress_applying', data_b, '线程启动失败绝不得永久卡死 egress_applying')
        self.assertNotIn('warp_applying', data_b)
        self.assertNotIn('_egress_pending', data_b)
        self.assertIn('egress_apply_error', data_b)
        self.assertIn('warp_apply_error', data_b)
        self.assertGreaterEqual(len(saved_b), 2)

    # ------------------------------------------------------------------ #72-7
    @unittest.skipUnless(NODE, 'requires node')
    def test_72_7_load_outbounds_preserves_string_builtin_names_into_rule_select(self):
        """#72-7：loadOutbounds 须完整保留字符串型内建出站名并渲染至分流目标下拉框。"""
        snippet = _slice_script('const OB_TYPE_LABEL = {', 'async function probeOutbound(')
        js = f"""
const assert = require('assert');
const obEls = {{
  list: {{ innerHTML: '' }},
  count: {{ textContent: '' }},
  rulesList: {{ innerHTML: '' }},
  rulesCount: {{ textContent: '' }},
  ruleOutbound: {{ innerHTML: '', value: '' }},
  modeNote: {{ classList: {{ toggle() {{}} }}, textContent: '' }},
  rulesCard: {{ classList: {{ toggle() {{}} }} }},
  btnGlobal: {{ classList: {{ toggle() {{}} }} }},
  btnRules: {{ classList: {{ toggle() {{}} }} }},
  formCard: {{ hidden: true }},
  msg: {{ textContent: '', className: '' }},
  status: {{ textContent: '', className: '' }},
}};
const location = {{ pathname: '/tok/' }};
let portalSessionExpired = false;
function markLoadFailed() {{}}
globalThis.fetch = async () => ({{
  ok: true,
  status: 200,
  json: async () => ({{
    ok: true,
    mode: 'rules',
    outbounds: [{{ name: 'my_socks', type: 'socks5', addr: '1.2.3.4:1080' }}],
    rules: [{{ domain: 'openai.com', outbound: 'warp_socks' }}],
    builtin: ['warp_socks', ' direct_ipv4 ', '', null, 42, {{ name: 'warp' }}, {{ name: '  ' }}],
  }}),
}});
{snippet}
(async () => {{
  await loadOutbounds();
  assert.deepStrictEqual(OB_STATE.builtin, ['warp_socks', 'direct_ipv4', 'warp']);
  const opts = obEls.ruleOutbound.innerHTML;
  assert(opts.includes('value="warp_socks"'), '缺少 warp_socks: ' + opts);
  assert(opts.includes('value="direct_ipv4"'), '缺少 direct_ipv4: ' + opts);
  assert(opts.includes('value="warp"'), '缺少 warp: ' + opts);
  assert(opts.includes('value="my_socks"'), '缺少自定义出站: ' + opts);
  console.log('BUILTIN_OK');
}})().catch(e => {{ console.error(e); process.exitCode = 1; }});
"""
        r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        self.assertIn('BUILTIN_OK', r.stdout)

    # ------------------------------------------------------------------ #72-8
    @unittest.skipUnless(NODE, 'requires node')
    def test_72_8_session_expired_guards_tab_storm_and_wait_portal_back_401_isolation(self):
        """#72-8：8 个状态加载与切页分发均受 portalSessionExpired 守卫；waitPortalBack 收 401 不污染全局过期态。"""
        s = portal_assets.SCRIPT
        # 1) 确认状态加载入口有过期守卫。AnyTLS 与 TUIC 分别实例化同一套卡片逻辑。
        for fn_name in (
            'checkWarpStatus', 'loadOutbounds', 'checkRealityStatus', 'checkVmessStatus',
            'checkVlessencStatus', 'loadCores',
        ):
            idx = s.index(f'async function {fn_name}()')
            head = s[idx:idx + 220]
            self.assertIn('portalSessionExpired', head, f'{fn_name} 入口缺少 portalSessionExpired 守卫')

        # 2) Node 实测全局 fetch 拦截器 + waitPortalBack 隔离 401 + 过期后 8 函数与切页均零发包
        prelude = _slice_script('let portalSessionExpired = false;', '// 全局高颜值 Promise 确认框与 Toast 机制')
        wait_fn = _extract_js_fn('async function waitPortalBack(')
        tab_blk = _slice_script("document.querySelectorAll('[data-tab]').forEach", '// 这里只切页、不拉状态')
        goto_fn = _extract_js_fn('function gotoTarget(')
        warp_fn = _extract_js_fn('async function checkWarpStatus()')
        ob_fn = _extract_js_fn('async function loadOutbounds()')
        real_fn = _extract_js_fn('async function checkRealityStatus()')
        vmess_fn = _extract_js_fn('async function checkVmessStatus()')
        vless_fn = _extract_js_fn('async function checkVlessencStatus()')
        sing_cards = _slice_script('function createSingBoxCard(', '\ncheckAnytlsStatus();')
        cores_fn = _extract_js_fn('async function loadCores()')

        js = f"""
const assert = require('assert');
const realCalls = [];
const toasts = [];
function showToast(msg, type) {{ toasts.push([msg, type]); }}
const location = {{ pathname: '/tok/' }};
const history = {{ replaceState() {{}} }};
const window = {{ scrollTo() {{}} }};
let nextStatus = 401;
globalThis.fetch = async (url, init) => {{
  realCalls.push({{ url, hasSuppressKey: !!(init && Object.prototype.hasOwnProperty.call(init, '_suppressSessionExpired')) }});
  return {{ ok: nextStatus >= 200 && nextStatus < 300, status: nextStatus, json: async () => ({{ ok: true }}) }};
}};
{prelude}
{wait_fn}
const tabClicks = {{}};
const subClicks = {{}};
const mkBtn = (key, map, extra) => Object.assign({{
  dataset: extra,
  addEventListener(ev, fn) {{ map[key] = fn; }},
  closest() {{ return {{ id: 'pane-reality' }}; }},
}}, extra);
const document = {{
  getElementById(id) {{ return id.endsWith('-badge') ? mkEl() : null; }},
  querySelectorAll(sel) {{
    if (sel === '[data-tab]') return [mkBtn('reality', tabClicks, {{ tab: 'reality' }}), mkBtn('cores', tabClicks, {{ tab: 'cores' }})];
    if (sel === '.subtab-btn') return [mkBtn('vmess', subClicks, {{ subtab: 'vmess' }}), mkBtn('warp', subClicks, {{ subtab: 'warp' }})];
    return [];
  }},
}};
function switchTab() {{}}
function switchSubtab() {{}}
function panelVisible() {{ return true; }}
function markStatusUnknown() {{}}
function markWarpRulesFailed() {{}}
function markLoadFailed() {{}}
function pollTrafficSpeed() {{}}
const mkEl = () => ({{ textContent: '', style: {{}}, innerHTML: '', value: '', className: '', replaceChildren() {{}} }});
const warpBadge = mkEl(), realityBadge = mkEl(), vmessBadge = mkEl(), vlessencBadge = mkEl(), coreGrid = mkEl();
const obEls = {{ list: mkEl(), modeNote: mkEl(), rulesList: mkEl() }};
let warpStatusSeq = 0, realityStatusSeq = 0, vmessStatusSeq = 0, vlessencStatusSeq = 0, coresSeq = 0;
{warp_fn}
{ob_fn}
{real_fn}
{vmess_fn}
{vless_fn}
{sing_cards}
{cores_fn}
{tab_blk}
{goto_fn}
(async () => {{
  // A) waitPortalBack 收到预期 401 必须返回 true 且不污染 portalSessionExpired、不弹 toast、不泄露私有字段
  nextStatus = 401;
  const okBack = await waitPortalBack(2000, 200);
  assert.strictEqual(okBack, true);
  assert.strictEqual(portalSessionExpired, false, 'waitPortalBack 401 不得误置 portalSessionExpired');
  assert.strictEqual(toasts.length, 0, 'waitPortalBack 401 不得误弹登录过期提示');
  assert.strictEqual(realCalls[0].hasSuppressKey, false, '传给底层 fetch 的 init 不得残留 _suppressSessionExpired');

  // B) 普通请求收到 401 才触发过期置位与 toast
  await fetch('/tok/any-api', {{ credentials: 'same-origin' }});
  assert.strictEqual(portalSessionExpired, true);
  assert.strictEqual(toasts.length, 1);

  // C) 过期后切页、子页、gotoTarget 与全部 8 个状态加载函数均零发包
  const beforeCount = realCalls.length;
  tabClicks.reality();
  tabClicks.cores();
  subClicks.vmess();
  subClicks.warp();
  gotoTarget('reality/vmess');
  gotoTarget('cores');
  await checkWarpStatus();
  await loadOutbounds();
  await checkRealityStatus();
  await checkVmessStatus();
  await checkVlessencStatus();
  await checkAnytlsStatus();
  await checkTuicStatus();
  await loadCores();
  assert.strictEqual(realCalls.length, beforeCount, '会话过期后切页与 8 处状态加载函数均不得再调 fetch');
  console.log('SESSION_GUARD_OK');
}})().catch(e => {{ console.error(e); process.exitCode = 1; }});
"""
        r = subprocess.run([NODE, '-'], input=js, capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        self.assertIn('SESSION_GUARD_OK', r.stdout)

    # ------------------------------------------------------------------ #72-9
    @unittest.skipUnless(NODE, 'requires node')
    def test_72_9_node_quota_state_gen_dirty_and_mutating_guards(self):
        """#72-9：慢回包不回滚熔断横幅、编辑态不抹用户输入、保存清零互斥锁生效。"""
        poll_blk = _slice_script('let nqStateGen = 0;', 'setInterval(() => { if (!document.hidden')
        nq_blk = _slice_script('// 节点总流量限额与自动硬熔断交互与实时渲染', '\nloadNodeQuota(true);')

        js = f"""
const assert = require('assert');
function mkEl(id) {{
  const listeners = {{}};
  const cls = new Set();
  return {{
    id, value: '', checked: false, hidden: false, disabled: false, textContent: '', className: '',
    style: {{}}, options: [], dataset: {{}},
    classList: {{
      add(c) {{ cls.add(c); }}, remove(c) {{ cls.delete(c); }},
      toggle(c, on) {{ if (on === undefined) {{ if (cls.has(c)) cls.delete(c); else cls.add(c); }} else if (on) cls.add(c); else cls.delete(c); }},
      contains(c) {{ return cls.has(c); }},
    }},
    setAttribute() {{}}, appendChild() {{}}, scrollIntoView() {{}},
    addEventListener(ev, fn) {{ (listeners[ev] ||= []).push(fn); }},
    async fire(ev) {{ for (const fn of (listeners[ev] || [])) await fn(); }},
  }};
}}
const els = {{}};
const document = {{
  hidden: false,
  getElementById(id) {{ return els[id] ||= mkEl(id); }},
  querySelectorAll() {{ return []; }},
  createElement(tag) {{ return mkEl(tag); }},
  createTextNode(t) {{ return {{ textContent: t }}; }},
}};
const location = {{ pathname: '/tok/' }};
let portalSessionExpired = false;
const speedRxEl = null, speedTxEl = null, rxTagEl = null, txTagEl = null;
function fmtSpeed(v) {{ return v + ' B/s'; }}
function fmtUnits(v) {{ return Math.round(Number(v || 0)) + ' B'; }}
function showToast() {{}}
async function showConfirm() {{ return true; }}

const queue = [];
globalThis.fetch = (url, init) => new Promise(resolve => {{
  queue.push({{ url, method: (init && init.method) || 'GET', body: init && init.body || '', resolve }});
}});
const mkResp = (obj) => ({{ ok: true, status: 200, json: async () => obj }});
const qTripped = {{
  enabled: true, mode: 'iface_tx', limit_gb: 100, limit_bytes: 100 * 1073741824,
  used_bytes: 100 * 1073741824, remaining_bytes: 0, percent: 100,
  reset_mode: 'monthly', reset_day: 1, reset_hour: 0, reset_minute: 0, reset_tz: 'Asia/Shanghai',
  tripped: true, tripped_at: 1700000000, interfaces: ['eth0'], controller_suspended: false,
}};
const qClear = Object.assign({{}}, qTripped, {{ used_bytes: 0, remaining_bytes: 100 * 1073741824, percent: 0, tripped: false }});

{poll_blk}
{nq_blk}

(async () => {{
  // 1) 初次加载：熔断横幅显示，表单同步为 100
  const initP = loadNodeQuota(true);
  assert.strictEqual(queue.length, 1);
  queue.shift().resolve(mkResp({{ ok: true, quota: qTripped }}));
  await initP;
  assert.strictEqual(els['node-quota-alert-banner'].style.display, 'flex');
  assert.strictEqual(els['nq-limit-gb'].value, '100');

  // 2) 竞态一：pollTrafficSpeed 先发出（拿到旧 tripped=true），期间用户点击「清零」完成（tripped=false），
  //    之后旧 poll 回包晚到 -> 绝不得把红色横幅回滚显示！
  const slowPoll = pollTrafficSpeed();
  assert.strictEqual(queue.length, 1);
  const slowPollReq = queue.shift();

  const resetClick = els['btn-nq-reset'].fire('click');
  await new Promise(r => setTimeout(r, 0));
  assert.strictEqual(nqMutating, true, '清零在途期间必须置位 nqMutating');
  // 互斥验证：在途期间点击保存与 loadNodeQuota 均不发新请求
  await els['btn-nq-save'].fire('click');
  const blockedLoad = await loadNodeQuota(true);
  assert.strictEqual(blockedLoad.ok, false);
  assert.strictEqual(queue.length, 1, '变更互斥锁必须阻断并发保存/加载');

  queue.shift().resolve(mkResp({{ ok: true, message: '已清零', quota: qClear }}));
  await resetClick;
  assert.strictEqual(nqMutating, false);
  assert.strictEqual(els['node-quota-alert-banner'].style.display, 'none');

  // 现在让旧的慢回包到达
  slowPollReq.resolve(mkResp({{ ok: true, node_rx: 0, node_tx: 0, users: {{}}, total_used_bytes: 0, node_traffic_quota: qTripped }}));
  await slowPoll;
  assert.strictEqual(els['node-quota-alert-banner'].style.display, 'none', '旧慢回包绝不得回滚已消除的熔断横幅');

  // 直接调用 renderNodeQuotaSummary 携带过期代次，内层守卫同样必须拦截
  renderNodeQuotaSummary(qTripped, false, {{ gen: nqStateGen - 1 }});
  assert.strictEqual(els['node-quota-alert-banner'].style.display, 'none', 'renderNodeQuotaSummary 内层代次守卫必须拒绝过期渲染');

  // 3) 竞态二：用户正在编辑输入框（nqFormDirty=true），期间 loadNodeQuota(true) 到达 -> 刷新摘要但不覆写表单！
  els['nq-limit-gb'].value = '250';
  await els['nq-limit-gb'].fire('input');
  assert.strictEqual(nqFormDirty, true);
  const bgLoad = loadNodeQuota(true);
  queue.shift().resolve(mkResp({{ ok: true, quota: Object.assign({{}}, qClear, {{ limit_gb: 100, used_bytes: 5 * 1073741824, percent: 5 }}) }}));
  await bgLoad;
  assert.strictEqual(els['nq-limit-gb'].value, '250', '编辑脏态下慢回包绝不得抹除用户输入');
  assert.strictEqual(els['nq-percent-text'].textContent, '5.0%', '编辑脏态下上方摘要仍应正常更新');

  // 4) 用户点保存成功 -> 强制同步新表单并复位 nqFormDirty=false
  const saveClick = els['btn-nq-save'].fire('click');
  await new Promise(r => setTimeout(r, 0));
  const saveReq = queue.shift();
  assert(saveReq.body.includes('limit_gb=250'), saveReq.body);
  saveReq.resolve(mkResp({{ ok: true, message: '已保存', quota: Object.assign({{}}, qClear, {{ limit_gb: 250, limit_bytes: 250 * 1073741824 }}) }}));
  await saveClick;
  assert.strictEqual(nqFormDirty, false);
  assert.strictEqual(els['nq-limit-gb'].value, '250');
  console.log('QUOTA_RACE_OK');
}})().catch(e => {{ console.error(e); process.exitCode = 1; }});
"""
        # 轮询和限额两个脚本片段合并后可能超过 Windows 单条命令行长度上限。
        r = subprocess.run([NODE, '-'], input=js, capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        self.assertIn('QUOTA_RACE_OK', r.stdout)

    # ------------------------------------------------------------------ #72-10
    @unittest.skipUnless(NODE, 'requires node')
    def test_72_10_outbound_list_and_probe_never_expose_passwords_and_support_outbound_name(self):
        """#72-10：列表与测出口页面节点和输入框零明文密码；后端 /outbounds/probe 支持 outbound_name 探测且不回显密码。"""
        # 1) 前端 Node 实测 obMetaOf / renderOutboundList / 点击测出口 / probeOutbound
        list_blk = _slice_script('const OB_TYPE_LABEL = {', 'function renderOutboundRules(')
        probe_blk = _slice_script('async function probeOutbound(', 'function obResetForm(')
        click_blk = _slice_script('if (obEls.list) {', 'if (obEls.rulesList) {')
        js = f"""
const assert = require('assert');
let clickHandler = null;
const obEls = {{
  list: {{ innerHTML: '', offsetTop: 100, addEventListener(ev, fn) {{ if (ev === 'click') clickHandler = fn; }} }},
  count: {{ textContent: '' }},
  ip: {{ textContent: '', offsetTop: 200 }},
  ipNote: {{ textContent: '' }},
  probeKind: {{ value: '' }},
  probeAddr: {{ value: '', hidden: false }},
}};
const location = {{ pathname: '/tok/' }};
const window = {{ scrollTo() {{}} }};
const captured = [];
globalThis.fetch = async (url, opts) => {{
  captured.push({{ url, body: opts.body }});
  return {{ ok: true, status: 200, json: async () => ({{ ok: true, ip: '203.0.113.88', kind: 'socks5' }}) }};
}};
{list_blk}
{probe_blk}
{click_blk}

(async () => {{
  const secretSocks = 'SocksPass!@#99';
  const secretHttp = 'HttpPass@Secret88';
  const outs = [
    {{ name: 'my_socks', type: 'socks5', addr: '1.2.3.4:1080', username: 'u1', password: secretSocks }},
    {{ name: 'my_http', type: 'http', url: 'http://alice:' + secretHttp + '@5.6.7.8:8080', insecure: true }},
  ];
  const httpMeta = obMetaOf(outs[1]);
  assert(!httpMeta.includes(secretHttp), 'HTTP 元数据泄露明文密码: ' + httpMeta);
  assert(httpMeta.includes('http://alice:******@5.6.7.8:8080') && httpMeta.includes('跳过证书校验'), httpMeta);

  renderOutboundList(outs);
  const html = obEls.list.innerHTML;
  assert(!html.includes('data-ob-addr='), '列表不得输出 data-ob-addr 属性: ' + html);
  assert(!html.includes(secretSocks) && !html.includes(encodeURIComponent(secretSocks)), '列表 DOM 泄露 SOCKS5 密码');
  assert(!html.includes(secretHttp) && !html.includes(encodeURIComponent(secretHttp)), '列表 DOM 泄露 HTTP 密码');

  // 模拟点击 my_socks 与 my_http 的「测出口」按钮
  const fakeSocksBtn = {{
    disabled: false,
    getAttribute: k => ({{ 'data-ob-test': 'my_socks', 'data-ob-kind': 'socks5', 'data-ob-display': '1.2.3.4:1080', 'data-ob-insecure': 'false' }}[k] || ''),
  }};
  await clickHandler({{ preventDefault() {{}}, target: {{ closest: sel => sel === '[data-ob-test]' ? fakeSocksBtn : null }} }});
  assert.strictEqual(obEls.probeAddr.value, '1.2.3.4:1080', '可见输入框不得写入明文密码');
  assert(!obEls.probeAddr.value.includes(secretSocks));
  assert.strictEqual(captured.length, 1);
  const body1 = new URLSearchParams(captured[0].body);
  assert.strictEqual(body1.get('outbound_name'), 'my_socks');
  assert(!captured[0].body.includes(secretSocks), '请求体不得由前端携带明文密码');

  const fakeHttpBtn = {{
    disabled: false,
    getAttribute: k => ({{ 'data-ob-test': 'my_http', 'data-ob-kind': 'http', 'data-ob-display': 'http://alice:******@5.6.7.8:8080', 'data-ob-insecure': 'true' }}[k] || ''),
  }};
  await clickHandler({{ preventDefault() {{}}, target: {{ closest: sel => sel === '[data-ob-test]' ? fakeHttpBtn : null }} }});
  assert.strictEqual(obEls.probeAddr.value, 'http://alice:******@5.6.7.8:8080');
  assert(!obEls.probeAddr.value.includes(secretHttp));
  const body2 = new URLSearchParams(captured[1].body);
  assert.strictEqual(body2.get('outbound_name'), 'my_http');
  console.log('MASK_AND_PROBE_OK');
}})().catch(e => {{ console.error(e); process.exitCode = 1; }});
"""
        r = subprocess.run([NODE, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        self.assertIn('MASK_AND_PROBE_OK', r.stdout)

        # 2) 后端 _ob_probe 支持 outbound_name 读取已保存带密码 SOCKS5/HTTP 出站探测且响应零明文密码
        probed = []
        data = {
            'custom_outbounds': [
                {'name': 'my_socks', 'type': 'socks5', 'addr': '1.2.3.4:1080', 'username': 'u1', 'password': 'Sec:Pass'},
                {'name': 'my_http', 'type': 'http', 'url': 'https://alice:HttpSec@5.6.7.8:8443', 'insecure': True},
            ]
        }

        def fake_detect(kind, addr, proxy_insecure=False, _allow_loopback_warp=False):
            probed.append((kind, addr, proxy_insecure))
            return '198.51.100.77'

        shared_lock = threading.RLock()
        probe_fn = _extract_portal_func('_ob_probe', {
            'data': data,
            'data_lock': shared_lock,
            'detect_outbound_ip': fake_detect,
        })
        read_params_fn = _extract_portal_func('_read_ob_probe_params', {
            'data': data,
            'data_lock': shared_lock,
        })

        def call_probe(params):
            raw = urlencode(params).encode('utf-8')
            h = SimpleNamespace(
                headers={'Content-Length': str(len(raw))},
                rfile=io.BytesIO(raw),
                is_authenticated=lambda: True,
                _extend_deadline=lambda s: True,
                reply_json=lambda code, payload: (code, payload),
            )
            h._read_ob_probe_params = lambda: read_params_fn(h)
            return probe_fn(h)

        st1, res1 = call_probe({'outbound_name': 'my_socks'})
        self.assertEqual(st1, 200, res1)
        self.assertEqual(res1, {'ok': True, 'ip': '198.51.100.77', 'kind': 'socks5'})
        self.assertNotIn('Sec:Pass', json.dumps(res1))
        self.assertEqual(probed[0], ('socks5', 'u1:Sec%3APass@1.2.3.4:1080', False))

        st2, res2 = call_probe({'outbound_name': 'my_http'})
        self.assertEqual(st2, 200, res2)
        self.assertEqual(res2, {'ok': True, 'ip': '198.51.100.77', 'kind': 'http'})
        self.assertNotIn('HttpSec', json.dumps(res2))
        self.assertEqual(probed[1], ('http', 'https://alice:HttpSec@5.6.7.8:8443', True))

        st_miss, _ = call_probe({'outbound_name': 'nonexistent'})
        self.assertEqual(st_miss, 404)
        st_bad, _ = call_probe({'outbound_name': '../evil'})
        self.assertEqual(st_bad, 400)

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_72_11_portal_version_2_85_changelog_and_file_hygiene(self):
        """门户版本号须不低于 2.85，变更日志第七十二批精确 10 条简体中文，改动文件纯 LF 无异常字符。"""
        ver_tuple = tuple(int(x) for x in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 85), f'PORTAL_VERSION 须不低于 2.85，实际: {portal.PORTAL_VERSION}')

        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        m = re.search(r'(?m)^## [^\n]*(?:第72批|第七十二批)[^\n]*$', changelog)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第72批/第七十二批章节标题')
        self.assertIn('2.85', m.group(0))
        after = changelog[m.end():]
        nxt = re.search(r'(?m)^## ', after)
        section = after[:nxt.start()] if nxt else after
        bullets = [ln for ln in section.splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十二批章节应精确含 10 条记录，实际: {len(bullets)}')

        for rel in ('portal.py', 'portal_assets.py', 'CHANGELOG.md',
                    'tests/test_batch72_security_and_reliability_guards.py'):
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 不得含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 必须为纯 LF 换行')
            text = raw.decode('utf-8')
            bad = [c for c in text if (ord(c) < 32 and c not in '\n\t') or (0xD800 <= ord(c) <= 0xDFFF)]
            self.assertEqual(bad, [], f'{rel} 存在异常控制字符或孤立代理项')


if __name__ == '__main__':
    unittest.main()
