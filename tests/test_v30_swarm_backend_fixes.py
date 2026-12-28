"""门户 3.0 后端全量缺陷修复与高收益优化回归测试。

覆盖范围：
1. [P0] XRAY_PRIVATE_REJECT_IPS 拆分（保留 PRIVATE_REJECT_RULES 22 条，Xray 剔除 8 条 ::ffff: 为 14 条）。
2. [P0] xhttp_clients 空用户随机 UUIDv4 占位及 _stable_xray_clients 保稳。
3. [P1] 报错可诊断性（Xray 预检去横幅取尾因、sing-box/撤权 CalledProcessError 附真实 stderr 与日志、
        _unit_failure_hint 首尾保留、_h_post_manage_reality 放宽至 400、api_error_text 首尾保留）。
4. [P1] _h_post_manage_xhttp 保留空表单清空 cdn_host / 复位 dest_sni、apply/reset 锁外与三锁内双检 409。
5. [P1] 全局自定义节点名动态覆盖 6 个备用协议管理卡片与启用回包直链；/api/v1/users/create XHTTP 命名对齐。
6. [P1] _listening_ports_by_proto 分层探测、managed_inbound_active 协议层核验与快照透传去重、
        _pick_xhttp_port 独立核验新增层占用并移除 8443 死候选、protocol_port_in_use 全协议分层。
7. [P1] Xray 停用与换口锁内关口、AWG/TUIC 避让 XHTTP H3 UDP、node-name 跨进程文件锁、
        do_POST 补齐 claim_write、set_traffic_suspension 与 apply_access/reality_iplimit_worker 锁序统一。
8. [P2] cores-status 补 VLESS-XHTTP、Reality 公钥三处走 _REALITY_KEY_RE、保留词扩充、
        users/update 仅改 node_name 跳过核心同步、_extract_web_source_ip 默认不信任硬编码网关。
9. [优化] cert_key_matches 去 openssl sha256、_xhttp_tls_probe 30 秒 mtime 缓存、首页单渲染与下载轻刷新、
        reality_iplimit_worker 空载免轮询与配置缓存、_render_qr_svg_cached 单次 XML 解析、
        usage-meter-xray-config 模块加载缓存与 _read_portal_disk_version 磁盘版本缓存。
"""

import ast
import base64
import collections
import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

import portal  # noqa: E402
from portal_handler_fixture import bind_account_views, handler_node, service_node  # noqa: E402

ACTIVE_USER = {
    'password': 'synthetic-user-pass-only',
    'expires_at': 4102444800,
    'status': 'active',
    'limit_bytes': 0,
    'used_bytes': 0,
}

SAMPLE_META = {
    'public_ip': '198.51.100.20',
    'server_name': 'edge.example.com',
    'listen_port': 27490,
    'auth_password': 'synthetic-master-pass-only',
    'obfs_password': 'synthetic-obfs-pass-only',
    'is_insecure': False,
    'hop_port_range': '20000-40000',
    'subscription_port': 11690,
}


def _compile_service_func(name, extra_ns, *, nonlocal_inits=None):
    node = service_node(name)
    ns = dict(portal.__dict__)
    ns.update(extra_ns)
    bind_account_views(ns)
    if nonlocal_inits:
        body = [ast.parse(f'{k} = {v!r}').body[0] for k, v in nonlocal_inits.items()]
        body.append(node)
        body.append(ast.parse(f'return {name}').body[0])
        wrapper = ast.FunctionDef(
            name='_compile_wrapper',
            args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=body,
            decorator_list=[],
        )
        mod = ast.Module(body=[wrapper], type_ignores=[])
        ast.fix_missing_locations(mod)
        exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
        return ns['_compile_wrapper'](), ns
    mod = ast.Module(body=[node], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
    return ns[name], ns


class V30SwarmBackendFixesTests(unittest.TestCase):
    # ------------------------------------------------------------------ 1. P0 私网规则拆分
    def test_01_xray_private_reject_ips_split_without_ipv4_mapped_prefixes(self):
        self.assertEqual(len(portal.PRIVATE_REJECT_RULES), 22)
        self.assertEqual(len(portal.XRAY_PRIVATE_REJECT_IPS), 14)
        self.assertFalse(any(c.lower().startswith('::ffff:') for c in portal.XRAY_PRIVATE_REJECT_IPS))
        self.assertEqual(
            portal.XRAY_PRIVATE_REJECT_IPS,
            [c for c in portal.PRIVATE_REJECT_RULES if not c.lower().startswith('::ffff:')],
        )
        xcfg = portal.add_private_network_guard({})
        guard_ips = xcfg['routing']['rules'][0]['ip']
        self.assertEqual(guard_ips, portal.XRAY_PRIVATE_REJECT_IPS)
        self.assertEqual(len(guard_ips), 14)
        # Hysteria2 / sing-box 仍完整保留 22 条
        self.assertIn('reject(::ffff:127.0.0.0/104)', '\n'.join(portal._acl_head()))
        anytls_cfg = portal.build_anytls_config(
            {'port': 2096, 'domain': 'a.example.com', 'secret': 'sec'},
            {'users': {}}, '/tmp/c.pem', '/tmp/k.pem',
        )
        reject_rule = next(r for r in anytls_cfg['route']['rules'] if isinstance(r, dict) and r.get('action') == 'reject')
        self.assertEqual(len(reject_rule['ip_cidr']), 22)

    # ------------------------------------------------------------------ 2. P0 XHTTP 空用户随机 v4 占位
    def test_02_xhttp_clients_random_v4_placeholder_and_stable_reuse(self):
        c1 = portal.xhttp_clients({'users': {}})
        c2 = portal.xhttp_clients({'users': {'off': dict(ACTIVE_USER, status='disabled')}})
        self.assertEqual(len(c1), 1)
        self.assertEqual(c1[0]['email'], 'placeholder')
        self.assertNotIn('flow', c1[0])
        self.assertNotEqual(c1[0]['id'], '58e286ea-dad2-537a-b541-41d68099ab28')
        self.assertNotEqual(c1[0]['id'], c2[0]['id'])
        self.assertRegex(c1[0]['id'], r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
        self.assertEqual(portal._stable_xray_clients(c1, c2), c1)

    # ------------------------------------------------------------------ 3. P1 报错可诊断性全套
    def test_03_error_diagnostics_banners_tail_preservation_and_called_process_error(self):
        long_err = (
            'Xray 26.3.27 (Xray, Penetrates Everything.) d2758a0 (go1.26.1 linux/amd64)\n'
            'A unified platform for anti-censorship.\n'
            '2026/12/29 02:43:09 [Info] infra/conf/serial: Reading config: &{Name:/etc/hysteria/xray.json.portal-candidate.json}\n'
            'Failed to start: main: failed to load config files: [/etc/hysteria/xray.json.portal-candidate.json] '
            '> infra/conf: failed to build routing configuration > infra/conf: invalid field rule '
            '> infra/conf: invalid IP: ::ffff:127.0.0.0/104 > infra/conf: invalid network mask for router: 104\n'
        )
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / 'xray.json'
            cfg_p.write_text('{}', encoding='utf-8')
            fake_fail = subprocess.CompletedProcess(['xray', 'run', '-test'], 23, stdout='', stderr=long_err)
            with mock.patch.object(portal, '_require_owned_xray_unit'), \
                 mock.patch.object(portal.subprocess, 'run', return_value=fake_fail):
                with self.assertRaises(RuntimeError) as ctx:
                    portal.apply_xray_config_transaction({'inbounds': []}, config_path=str(cfg_p), restart=False)
            msg = str(ctx.exception)
            self.assertNotIn('A unified platform for anti-censorship', msg)
            self.assertNotIn('Penetrates Everything', msg)
            self.assertIn('invalid network mask for router: 104', msg)
            self.assertIn('::ffff:127.0.0.0/104', msg)

        # apply_anytls_config 捕获 CalledProcessError 仍抛 CalledProcessError 且带真实 stderr
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / 'anytls.json'
            sb_err = b'FATAL[0000] decode config: invalid outbound tag: broken-outbound-tail-marker'

            def fake_sb_run(cmd, **kw):
                if 'check' in cmd:
                    raise subprocess.CalledProcessError(1, cmd, output=b'', stderr=sb_err)
                return subprocess.CompletedProcess(cmd, 0, b'', b'')

            with self.assertRaises(subprocess.CalledProcessError) as ctx:
                portal.apply_anytls_config({'inbounds': []}, cfg_p, restart=False, run=fake_sb_run)
            self.assertIn('broken-outbound-tail-marker', str(ctx.exception))

        # _apply_xray_access_snapshot_locked 捕获 CalledProcessError 带去横幅后 stderr 尾因并保持回滚
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xj = root / 'xray.json'
            xj.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'settings': {'clients': []}}],
            }), encoding='utf-8')

            def fake_acc_run(args, **kw):
                if args[:2] == ['systemctl', 'show']:
                    return SimpleNamespace(returncode=0, stdout='ep1\n', stderr='')
                if '-test' in args:
                    raise subprocess.CalledProcessError(23, args, output=b'', stderr=long_err.encode('utf-8'))
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            wanted = {portal.REALITY_INBOUND_TAG: [{'id': 'u1', 'email': 'u1'}]}
            with mock.patch.object(portal.subprocess, 'run', side_effect=fake_acc_run):
                with self.assertRaises(subprocess.CalledProcessError) as ctx:
                    portal._apply_xray_access_snapshot_locked(
                        root, xj, {}, {'u1'}, root / 'meter.json', {'reality': {'binary': '/usr/local/bin/xray'}}, (), wanted,
                    )
            err_s = str(ctx.exception)
            self.assertIn('invalid network mask for router: 104', err_s)
            self.assertNotIn('A unified platform for anti-censorship', err_s)

        # _unit_failure_hint 首 40 + '...' + 尾 140
        long_log = 'HEAD_' + ('A' * 60) + '_MIDDLE_' + ('B' * 120) + '_TAIL_MARKER_140'
        with mock.patch.object(portal.subprocess, 'run',
                               return_value=subprocess.CompletedProcess(['journalctl'], 0, stdout=long_log + '\n', stderr='')):
            hint = portal._unit_failure_hint('xray')
        self.assertTrue(hint.startswith('：HEAD_'))
        self.assertIn('...', hint)
        self.assertTrue(hint.endswith('_TAIL_MARKER_140'))
        self.assertEqual(len(hint.lstrip('：')), 40 + 3 + 140)

        # api_error_text 超 300 保留首 100 + ' ... ' + 尾 195
        rt_msg = 'START_' + ('X' * 150) + '_MID_' + ('Y' * 200) + '_END_REASON'
        out_rt = portal.api_error_text(RuntimeError(rt_msg))
        self.assertEqual(len(out_rt), 300)
        self.assertEqual(out_rt, rt_msg[:100] + ' ... ' + rt_msg[-195:])
        self.assertTrue(out_rt.endswith('_END_REASON'))
        self.assertEqual(portal.api_error_text(PermissionError('secret /etc/hysteria')), 'PermissionError')

        # _h_post_manage_reality 异常放宽至 400 字符
        fn_rel = handler_node('_h_post_manage_reality')
        ns_rel = dict(portal.__dict__)
        bind_account_views(ns_rel)
        exec(compile(ast.Module(body=[fn_rel], type_ignores=[]), '<rel>', 'exec'), ns_rel)
        long_reason = 'P' * 220 + 'REAL_TAIL_CAUSE_XYZ'
        h_rel = SimpleNamespace(
            is_authenticated=lambda: True,
            _extend_deadline=lambda *a, **k: True,
            headers={'Content-Length': '13'},
            rfile=io.BytesIO(b'action=enable'),
            reply_json=lambda code, body: (code, body),
            _generate_and_apply_reality=mock.Mock(side_effect=RuntimeError(long_reason)),
        )
        ns_rel.update(
            _read_xray_json=lambda *a, **k: {'inbounds': []},
            unit_suspended=lambda *a: False,
            core_operation_lock=threading.RLock(),
            core_operation_file_lock=lambda: contextlib.nullcontext(),
            _require_owned_xray_unit=lambda: None,
        )
        exec(compile(ast.Module(body=[fn_rel], type_ignores=[]), '<rel>', 'exec'), ns_rel)
        code_r, body_r = ns_rel['_h_post_manage_reality'](h_rel, '/tok/')
        self.assertEqual(code_r, 500)
        self.assertIn('REAL_TAIL_CAUSE_XYZ', body_r['error'])
        self.assertLessEqual(len(body_r['error']), 400)

    # ------------------------------------------------------------------ 4. P1 XHTTP 清空表单与 reset/apply 守卫
    def test_04_manage_xhttp_blank_clear_and_reset_apply_409_guards(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            meta_path = root / 'client_meta.json'
            meta_path.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            xray_path.write_text(json.dumps({'inbounds': [], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}]}), encoding='utf-8')
            data = {
                'users': {'alice': dict(ACTIVE_USER)},
                'xhttp_config': {
                    'enabled': False, 'security': 'tls', 'http_version': 'both', 'mode': 'auto',
                    'port': 2096, 'cdn_host': 'cf.old.example.net', 'dest_sni': 'custom.sni.example.com',
                },
            }
            lock = threading.RLock()
            routes = portal._make_xray_routes(
                accounts=portal.AccountViews(data, lock, threading.RLock()),
                data=data, data_lock=lock, save_data=mock.Mock(),
                portal_path=root / 'portal.json', meta_path=meta_path,
                regenerate_page=mock.Mock(), unit_suspended=lambda _: False,
                close_protocol_port=mock.Mock(return_value=True), reality_apply_lock=threading.RLock(),
            )
            h = routes()
            h.is_authenticated = lambda: True
            h.reply_json = lambda code, body: (code, body)
            h._extend_deadline = lambda *a, **k: True

            def _post(body_str):
                raw = body_str.encode('utf-8')
                h.headers = {'Content-Length': str(len(raw))}
                h.rfile = io.BytesIO(raw)
                return h._h_post_manage_xhttp('/tok/')

            def fake_path(p):
                sp = str(p)
                if sp == '/etc/hysteria/xray.json':
                    return xray_path
                if sp == '/usr/local/bin/xray':
                    f = root / 'xray_bin'
                    f.touch()
                    return f
                return Path(p)

            x25519_out = SimpleNamespace(returncode=0, stdout='PrivateKey: PRIV_KEY_OK\nPassword (PublicKey): PUB_KEY_OK\n')

            with mock.patch.object(portal, 'Path', side_effect=fake_path), \
                 mock.patch.object(portal, '_require_owned_xray_unit'), \
                 mock.patch.object(portal, 'core_operation_lock', threading.RLock()), \
                 mock.patch.object(portal, 'core_operation_file_lock', lambda: contextlib.nullcontext()), \
                 mock.patch.object(portal, '_listening_ports', return_value=set()), \
                 mock.patch.object(portal, '_systemd_service_snapshot', return_value={'active': 'active', 'enabled': 'enabled'}), \
                 mock.patch.object(portal, 'apply_xray_config_with_meter',
                                   side_effect=lambda cfg, p, *_: Path(p).write_text(json.dumps(cfg), encoding='utf-8')), \
                 mock.patch.object(portal, 'firewall_port', return_value=True), \
                 mock.patch.object(h, '_vmess_certificate', return_value=('/c.pem', '/k.pem', 'edge.example.com')), \
                 mock.patch.object(portal.subprocess, 'run', return_value=x25519_out):

                # 1) 停用态 apply 与 reset 均必须 409，绝不复活
                c_app, _ = _post('action=apply&security=tls&http_version=both')
                self.assertEqual(c_app, 409)
                c_rst, _ = _post('action=reset')
                self.assertEqual(c_rst, 409)
                self.assertEqual(json.loads(xray_path.read_text(encoding='utf-8'))['inbounds'], [])

                # 2) 启用 TLS 双开态，再提交 reset 必须 409 且绝不摧毁 TLS 双开入站
                c_en, _ = _post('action=enable&security=tls&http_version=both&cdn_host=cf.old.example.net')
                self.assertEqual(c_en, 200)
                self.assertEqual(data['xhttp_config']['cdn_host'], 'cf.old.example.net')
                c_rst_tls, _ = _post('action=reset')
                self.assertEqual(c_rst_tls, 409)
                tags_after = {ib['tag'] for ib in json.loads(xray_path.read_text(encoding='utf-8'))['inbounds']}
                self.assertEqual(tags_after, {portal.XHTTP_INBOUND_TAG, portal.XHTTP_H3_INBOUND_TAG})

                # 3) 空 cdn_host= 必须清空旧值；切到 Reality 传空 dest_sni= 必须复位为 www.apple.com
                c_clr, _ = _post('action=apply&security=tls&http_version=both&cdn_host=')
                self.assertEqual(c_clr, 200)
                self.assertEqual(data['xhttp_config']['cdn_host'], '')

                c_rel, _ = _post('action=apply&security=reality&http_version=h2&dest_sni=')
                self.assertEqual(c_rel, 200)
                self.assertEqual(data['xhttp_config']['dest_sni'], 'www.apple.com')

                # 4) Reality 活跃态允许 reset 换新密钥
                c_rst_ok, _ = _post('action=reset')
                self.assertEqual(c_rst_ok, 200)

                # 5) 锁内双检拦截并发 TOCTOU（模拟锁外看似 reality，进锁时磁盘已被切回 tls）
                with self.assertRaises(portal._RouteConflictError):
                    xray_path.write_text(json.dumps({
                        'inbounds': [{'tag': portal.XHTTP_INBOUND_TAG, 'port': 2096, 'streamSettings': {'security': 'tls'}}],
                    }), encoding='utf-8')
                    h._apply_xhttp_enable(security='reality', http_version='h2', force_keys=True, require_reality=True)

    # ------------------------------------------------------------------ 5. P1 六协议动态节点名 + /api/v1/users/create XHTTP 命名
    def test_05_dynamic_custom_node_name_across_six_protocols_and_users_create_xhttp(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta_path = root / 'client_meta.json'
            xray_path = root / 'xray.json'
            meta_path.write_text(json.dumps(dict(SAMPLE_META, node_name='HK\\香港')), encoding='utf-8')
            xray_path.write_text(json.dumps({
                'inbounds': [
                    {'tag': portal.REALITY_INBOUND_TAG, 'port': 443},
                    {'tag': portal.VMESS_INBOUND_TAG, 'port': 2087},
                    {'tag': portal.VLESSENC_INBOUND_TAG, 'port': 2088},
                    {'tag': portal.XHTTP_INBOUND_TAG, 'port': 2096},
                    {'tag': portal.XHTTP_H3_INBOUND_TAG, 'port': 2096},
                ],
            }), encoding='utf-8')
            data = {
                'users': {'admin_master': dict(ACTIVE_USER), 'alice': dict(ACTIVE_USER)},
                # 故意写入陈旧静态 uri，验证状态卡片绝不返回旧静态缓存
                'reality_config': {
                    'enabled': True, 'port': 443, 'dest_sni': 'www.apple.com',
                    'public_key': 'PUBKEY_REALITY_123', 'short_id': 'a1b2c3d4',
                    'uri': 'vless://stale@1.1.1.1:443#Teyir-VLESS-Reality',
                },
                'vmess_config': {
                    'enabled': True, 'port': 2087, 'domain': 'edge.example.com', 'sni': 'edge.example.com',
                    'ws_path': '/ws-demo', 'uuid': portal.vmess_uuid_for_user(portal.MASTER_USER_ID),
                    'uri': 'vmess://stale',
                },
                'vlessenc_config': {
                    'enabled': True, 'port': 2088, 'domain': 'edge.example.com', 'sni': 'edge.example.com',
                    'encryption': 'mlkem768x25519plus.native.0rtt.key',
                    'uri': 'vless://stale@1.1.1.1:2088#VLESS-Enc-edge.example.com',
                },
                'xhttp_config': {
                    'enabled': True, 'security': 'tls', 'http_version': 'both', 'mode': 'auto',
                    'port': 2096, 'domain': 'edge.example.com', 'sni': 'edge.example.com',
                    'xhttp_path': '/xhttp-demo',
                    'uri': 'vless://stale#XHTTP-old', 'h2_uri': 'vless://stale#XHTTP-old-H2', 'h3_uri': 'vless://stale#XHTTP-old-H3',
                },
                'anytls_config': {'enabled': True, 'port': 2053, 'domain': 'edge.example.com', 'sni': 'edge.example.com', 'secret': 'sec-a'},
                'tuic_config': {'enabled': True, 'port': 41001, 'domain': 'edge.example.com', 'sni': 'edge.example.com', 'secret': 'sec-t'},
            }
            lock = threading.RLock()
            x_routes = portal._make_xray_status_routes(data=data, data_lock=lock, meta_path=meta_path)
            s_routes = portal._make_singbox_routes(
                accounts=portal.AccountViews(data, lock, threading.RLock()),
                data=data, data_lock=lock, save_data=mock.Mock(), portal_path=root / 'portal.json',
                meta_path=meta_path, regenerate_page=mock.Mock(), unit_suspended=lambda _: False,
                close_protocol_port=mock.Mock(return_value=True),
                _active_anytls_config=lambda: data['anytls_config'],
                _active_tuic_config=lambda: data['tuic_config'],
            )
            xh, sh = x_routes(), s_routes()
            for obj in (xh, sh):
                obj.is_authenticated = lambda: True
                obj._extend_deadline = lambda *a, **k: True
                obj.reply_json = lambda code, body: (code, body)
            xh._xhttp_tls_probe = lambda *a: (True, 'edge.example.com', '')

            def fake_path(p):
                sp = str(p)
                if sp == '/etc/hysteria/xray.json':
                    return xray_path
                if sp == '/usr/local/bin/xray':
                    f = root / 'xray_bin'
                    f.touch()
                    return f
                return Path(p)

            with mock.patch.object(portal, 'Path', side_effect=fake_path), \
                 mock.patch.object(portal, 'managed_inbound_active', return_value=True), \
                 mock.patch.object(portal, '_systemd_state', return_value='active'), \
                 mock.patch.object(portal, '_singbox_version', return_value=(1, 14, 4)), \
                 mock.patch.object(portal, '_render_qr_svg_cached', return_value=('<svg></svg>', 'ok')):
                # 首次以 HK\香港 查询全部 6 个协议管理卡片
                _, rs = xh._h_get_reality_status('reality-status')
                _, vs = xh._h_get_vmess_status('vmess-status')
                _, es = xh._h_get_vlessenc_status('vlessenc-status')
                _, xs = xh._h_get_xhttp_status('xhttp-status')
                _, as_ = sh._h_get_anytls_status('anytls-status')
                _, ts = sh._h_get_tuic_status('tuic-status')

                self.assertEqual(unquote(rs['config']['uri'].split('#', 1)[1]), 'HK\\香港-Reality')
                vm_obj = json.loads(base64.b64decode(vs['config']['uri'][len('vmess://'):]).decode('utf-8'))
                self.assertEqual(vm_obj['ps'], 'HK\\香港-VMess')
                self.assertEqual(unquote(es['config']['uri'].split('#', 1)[1]), 'HK\\香港-VLESS-Enc')
                self.assertEqual(unquote(xs['config']['h2_uri'].split('#', 1)[1]), 'HK\\香港-XHTTP-H2')
                self.assertEqual(unquote(xs['config']['h3_uri'].split('#', 1)[1]), 'HK\\香港-XHTTP-H3')
                self.assertEqual(unquote(as_['config']['uri'].split('#', 1)[1]), 'HK\\香港-AnyTLS')
                self.assertEqual(unquote(ts['config']['uri'].split('#', 1)[1]), 'HK\\香港-TUIC')

                # 动态改 client_meta.json 为 JP\日本，不改 portal.json 缓存，二次查询立即生效
                meta_path.write_text(json.dumps(dict(SAMPLE_META, node_name='JP\\日本')), encoding='utf-8')
                _, rs2 = xh._h_get_reality_status('reality-status')
                _, xs2 = xh._h_get_xhttp_status('xhttp-status')
                self.assertEqual(unquote(rs2['config']['uri'].split('#', 1)[1]), 'JP\\日本-Reality')
                self.assertEqual(unquote(xs2['config']['h2_uri'].split('#', 1)[1]), 'JP\\日本-XHTTP-H2')

            # /api/v1/users/create 按 _xhttp_effective_versions 对齐命名且仅 H3 不重复下发
            meta_path.write_text(json.dumps(dict(SAMPLE_META, node_name='HK\\香港')), encoding='utf-8')
            for mode_case, xcfg_case, expect_h2_tag, expect_h3_tag in (
                ('both', {'security': 'tls', 'http_version': 'both', 'mode': 'auto', 'port': 2096,
                          'domain': 'edge.example.com', 'sni': 'edge.example.com', 'xhttp_path': '/xh',
                          'h2_active': True, 'h3_active': True}, 'HK\\香港-XHTTP-H2', 'HK\\香港-XHTTP-H3'),
                ('h3_only', {'security': 'tls', 'http_version': 'h3', 'mode': 'auto', 'port': 2096,
                             'domain': 'edge.example.com', 'sni': 'edge.example.com', 'xhttp_path': '/xh',
                             'h2_active': False, 'h3_active': True}, '', 'HK\\香港-XHTTP-H3'),
                ('h2_only', {'security': 'tls', 'http_version': 'h2', 'mode': 'auto', 'port': 2096,
                             'domain': 'edge.example.com', 'sni': 'edge.example.com', 'xhttp_path': '/xh',
                             'h2_active': True, 'h3_active': False}, 'HK\\香港-XHTTP', ''),
            ):
                with self.subTest(mode_case=mode_case):
                    udata = {'users': {'admin_master': dict(ACTIVE_USER)}}
                    ulock = threading.RLock()
                    uc_cls = portal._make_user_create_routes(
                        accounts=portal.AccountViews(udata, ulock, threading.RLock()),
                        data=udata, data_lock=ulock, save_data=mock.Mock(), meta_path=meta_path,
                        regenerate_page=mock.Mock(), VALID_USER_ID_RE=portal.USER_ID_RE,
                        _active_anytls_config=lambda: None, _active_reality_config=lambda: None,
                        _active_tuic_config=lambda: None, _active_vlessenc_config=lambda: None,
                        _active_vmess_config=lambda: None, _active_xhttp_config=lambda: dict(xcfg_case),
                        _served_singbox_config=lambda c, s: None,
                    )
                    uh = uc_cls()
                    uh._sync_reality_clients = lambda: True
                    uh.reply_json = lambda code, body: (code, body)
                    code_c, body_c = uh._route_users_create({'user_id': 'bob', 'duration_days': 7}, 1700000000)
                    self.assertEqual(code_c, 200, body_c)
                    if expect_h2_tag:
                        self.assertEqual(unquote(body_c['xhttp_uri'].split('#', 1)[1]), expect_h2_tag)
                    else:
                        self.assertEqual(body_c['xhttp_uri'], '')
                    if expect_h3_tag:
                        self.assertEqual(unquote(body_c['xhttp_h3_uri'].split('#', 1)[1]), expect_h3_tag)
                    else:
                        self.assertEqual(body_c['xhttp_h3_uri'], '')

    # ------------------------------------------------------------------ 6. P1 端口分层与子进程去重
    def test_06_port_layering_and_subprocess_deduplication(self):
        # 1) _listening_ports_by_proto 区分 TCP 与 UDP
        def fake_ss(cmd, **kw):
            if '-lntH' in cmd:
                return subprocess.CompletedProcess(cmd, 0, 'LISTEN 0 128 0.0.0.0:43699 0.0.0.0:*\n', '')
            if '-lunH' in cmd:
                return subprocess.CompletedProcess(cmd, 0, 'UNCONN 0 0 0.0.0.0:51234 0.0.0.0:*\n', '')
            return subprocess.CompletedProcess(cmd, 1, '', '')

        with mock.patch.object(portal.subprocess, 'run', side_effect=fake_ss):
            tcp_p, udp_p = portal._listening_ports_by_proto()
        self.assertEqual(tcp_p, {43699})
        self.assertEqual(udp_p, {51234})

        # 2) managed_inbound_active：仅监听 TCP 43699 时，XHTTP_H3_INBOUND_TAG 必须返回 False，XHTTP_INBOUND_TAG 返回 True
        cfg_dual = {'inbounds': [
            {'tag': portal.XHTTP_INBOUND_TAG, 'port': 43699, 'protocol': 'vless'},
            {'tag': portal.XHTTP_H3_INBOUND_TAG, 'port': 43699, 'protocol': 'vless'},
        ]}
        with mock.patch.object(portal.Path, 'is_file', return_value=True), \
             mock.patch.object(portal, '_systemd_state', return_value='active'), \
             mock.patch.object(portal.subprocess, 'run', side_effect=fake_ss):
            self.assertTrue(portal.managed_inbound_active(cfg_dual, portal.XHTTP_INBOUND_TAG))
            self.assertFalse(portal.managed_inbound_active(cfg_dual, portal.XHTTP_H3_INBOUND_TAG))

        # 透传监听快照时零子进程调用
        with mock.patch.object(portal.Path, 'is_file', return_value=True), \
             mock.patch.object(portal.subprocess, 'run', side_effect=AssertionError('不应派生子进程')):
            self.assertTrue(portal.managed_inbound_active(
                cfg_dual, portal.XHTTP_INBOUND_TAG,
                xray_state='active', tcp_ports={43699}, udp_ports=set(), listen_probe_ok=True,
            ))
            self.assertFalse(portal.managed_inbound_active(
                cfg_dual, portal.XHTTP_H3_INBOUND_TAG,
                xray_state='active', tcp_ports={43699}, udp_ports=set(), listen_probe_ok=True,
            ))

        # 3) _XHTTP_PORT_CANDIDATES 移除死候选 8443；_pick_xhttp_port 独立校验新增 UDP 占用
        self.assertNotIn(8443, portal._XHTTP_PORT_CANDIDATES)
        with mock.patch.object(portal, '_listening_ports_by_proto', return_value=({2096}, {2096})):
            # 仅 H2 活跃在 2096（own_tcp_active=True, own_udp_active=False），外部已占 UDP 2096，切双开必须换口
            picked, _ = portal._pick_xhttp_port(
                preferred=2096, need_udp=True, own_active=True,
                need_tcp=True, own_tcp_active=True, own_udp_active=False,
            )
            self.assertNotEqual(picked, 2096)
            self.assertGreater(picked, 0)
            # 若 H2+H3 都原本在 2096 活跃（own_tcp_active=True, own_udp_active=True），则沿用 2096
            kept, _ = portal._pick_xhttp_port(
                preferred=2096, need_udp=True, own_active=True,
                need_tcp=True, own_tcp_active=True, own_udp_active=True,
            )
            self.assertEqual(kept, 2096)

        # 4) protocol_port_in_use 全协议 TCP/UDP 分层
        data_layers = {
            'reality_config': {'enabled': True, 'port': 443},
            'vmess_config': {'enabled': True, 'port': 2087},
            'vlessenc_config': {'enabled': True, 'port': 2088},
            'anytls_config': {'enabled': True, 'port': 2053},
            'tuic_config': {'enabled': True, 'port': 41001},
        }
        with mock.patch.object(portal, '_systemd_state', return_value='inactive'):
            for p_tcp in (443, 2087, 2088, 2053):
                self.assertTrue(portal.protocol_port_in_use(p_tcp, 'tcp', data_layers))
                self.assertFalse(portal.protocol_port_in_use(p_tcp, 'udp', data_layers))
            self.assertFalse(portal.protocol_port_in_use(41001, 'tcp', data_layers))
            self.assertTrue(portal.protocol_port_in_use(41001, 'udp', data_layers))

        # 5) _route_capabilities 仅单次探测 xray_state 与 ss（不重复 5 次）
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta_p = root / 'client_meta.json'
            meta_p.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            xj = root / 'xray.json'
            xj.write_text(json.dumps(cfg_dual), encoding='utf-8')
            ss_calls = []
            xray_state_calls = []

            def spy_subproc(cmd, **kw):
                if cmd[0] == 'ss':
                    ss_calls.append(cmd)
                    return fake_ss(cmd, **kw)
                if cmd[:3] == ['systemctl', 'is-active', 'xray']:
                    xray_state_calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, 'active\n', '')
                return subprocess.CompletedProcess(cmd, 0, 'inactive\n', '')

            lock = threading.RLock()
            data_cap = {'users': {}}
            cap_cls = portal._make_node_info_routes(
                accounts=portal.AccountViews(data_cap, lock, threading.RLock()),
                data=data_cap, data_lock=lock, meta_path=meta_p,
                _active_anytls_config=lambda: None, _active_tuic_config=lambda: None,
            )
            ch = cap_cls()
            ch.reply_json = lambda code, body: (code, body)
            ch._extend_deadline = lambda *a, **k: True

            def fake_path(p):
                if str(p) == '/etc/hysteria/xray.json':
                    return xj
                if str(p) == '/usr/local/bin/xray':
                    f = root / 'xray_bin'
                    f.touch()
                    return f
                return Path(p)

            with mock.patch.object(portal, 'Path', side_effect=fake_path), \
                 mock.patch.object(portal, '_singbox_version', return_value=None), \
                 mock.patch.object(portal.subprocess, 'run', side_effect=spy_subproc):
                code_cap, body_cap = ch._route_capabilities()
            self.assertEqual(code_cap, 200)
            self.assertEqual(len(xray_state_calls), 1, f'xray is-active 应仅调用 1 次，实际 {len(xray_state_calls)}')
            self.assertEqual(len(ss_calls), 2, f'ss 应仅调用 1 轮（tcp+udp=2 次），实际 {len(ss_calls)}')
            self.assertTrue(body_cap['protocols']['xhttp']['h2_active'])
            self.assertFalse(body_cap['protocols']['xhttp']['h3_active'])

    # ------------------------------------------------------------------ 7. P1 并发、关口在锁内、AWG/TUIC 避让、claim_write、锁序
    def test_07_concurrency_locked_port_close_udp_avoidance_claim_write_and_lock_order(self):
        # 1) XHTTP 停用关口必须在 reality_apply_lock 锁内执行
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xj = root / 'xray.json'
            xj.write_text(json.dumps({
                'inbounds': [{'tag': portal.XHTTP_INBOUND_TAG, 'port': 2096, 'protocol': 'vless'}],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }), encoding='utf-8')
            data = {'users': {}, 'xhttp_config': {'enabled': True, 'port': 2096}}
            rel_lock = threading.Lock()
            lock_held_on_close = []

            def spy_close(port, proto, key):
                lock_held_on_close.append((port, proto, key, rel_lock.locked()))
                return True

            dlock = threading.RLock()
            routes = portal._make_xray_routes(
                accounts=portal.AccountViews(data, dlock, threading.RLock()),
                data=data, data_lock=dlock, save_data=mock.Mock(),
                portal_path=root / 'portal.json', meta_path=root / 'meta.json',
                regenerate_page=mock.Mock(), unit_suspended=lambda _: False,
                close_protocol_port=spy_close, reality_apply_lock=rel_lock,
            )
            h = routes()
            h.is_authenticated = lambda: True
            h.reply_json = lambda c, b: (c, b)
            h._extend_deadline = lambda *a, **k: True
            raw = b'action=disable'
            h.headers = {'Content-Length': str(len(raw))}
            h.rfile = io.BytesIO(raw)
            with mock.patch.object(portal, 'Path', side_effect=lambda p: xj if str(p) == '/etc/hysteria/xray.json' else Path(p)), \
                 mock.patch.object(portal, '_require_owned_xray_unit'), \
                 mock.patch.object(portal, 'core_operation_lock', threading.RLock()), \
                 mock.patch.object(portal, 'core_operation_file_lock', lambda: contextlib.nullcontext()), \
                 mock.patch.object(portal, 'apply_xray_config_transaction'):
                code, _ = h._h_post_manage_xhttp('/tok/')
            self.assertEqual(code, 200)
            self.assertEqual(lock_held_on_close, [(2096, 'tcp', 'xhttp_config', True)])

        # 2) _h_post_install_amneziawg 避让 XHTTP H3 UDP 端口
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xj = root / 'xray.json'
            xj.write_text(json.dumps({
                'inbounds': [{'tag': portal.XHTTP_H3_INBOUND_TAG, 'port': 45123, 'protocol': 'vless'}],
            }), encoding='utf-8')
            awg_cls = portal._make_amnezia_routes(
                data={'xhttp_config': {'enabled': True, 'security': 'tls', 'http_version': 'both', 'port': 45123}},
                data_lock=threading.RLock(), meta_path=root / 'meta.json',
                unit_suspended=lambda _: False, awg_run=mock.Mock(),
            )
            ah = awg_cls()
            ah.is_authenticated = lambda: True
            ah.reply_json = lambda c, b: (c, b)
            raw_awg = b'line=3&endpoint=vpn.example.com&port=45123'
            ah.headers = {'Content-Length': str(len(raw_awg))}
            ah.rfile = io.BytesIO(raw_awg)
            with mock.patch.object(portal, 'Path', side_effect=lambda p: xj if str(p) == '/etc/hysteria/xray.json' else Path(p)):
                c_awg, b_awg = ah._h_post_install_amneziawg('/tok/')
            self.assertEqual(c_awg, 400)
            self.assertIn('45123', b_awg['error'])

        # 3) _apply_tuic_enable 传入 xray.json 给 managed_reserved_ports 以避让 XHTTP H3 UDP 端口
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xj = root / 'xray.json'
            xj.write_text(json.dumps({
                'inbounds': [{'tag': portal.XHTTP_H3_INBOUND_TAG, 'port': 45222, 'protocol': 'vless'}],
            }), encoding='utf-8')
            meta_p = root / 'client_meta.json'
            meta_p.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            seen_blocked = []

            def stop_pick(old_port, blocked, **kw):
                seen_blocked.append(set(blocked))
                raise RuntimeError('stop-here')

            sdata = {'users': {}}
            slock = threading.RLock()
            sb_cls = portal._make_singbox_routes(
                accounts=portal.AccountViews(sdata, slock, threading.RLock()),
                data=sdata, data_lock=slock, save_data=mock.Mock(),
                portal_path=root / 'portal.json', meta_path=meta_p,
                regenerate_page=mock.Mock(), unit_suspended=lambda _: False,
                close_protocol_port=mock.Mock(return_value=True),
                _active_anytls_config=lambda: None, _active_tuic_config=lambda: None,
            )
            sh = sb_cls()
            sh._vmess_certificate = lambda *a: ('/c.pem', '/k.pem', 'edge.example.com')
            with mock.patch.object(portal, 'Path', side_effect=lambda p: xj if str(p) == '/etc/hysteria/xray.json' else Path(p)), \
                 mock.patch.object(portal, '_singbox_version', return_value=(1, 14, 4)), \
                 mock.patch.object(portal, '_require_owned_singbox_units'), \
                 mock.patch.object(portal, 'pick_tuic_port', side_effect=stop_pick):
                with self.assertRaisesRegex(RuntimeError, 'stop-here'):
                    sh._apply_tuic_enable()
            self.assertIn(45222, seen_blocked[0])

        # 4) _h_post_node_name 叠加跨进程 portal_state_file_lock
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta_p = root / 'client_meta.json'
            meta_p.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            fl_calls = []

            @contextlib.contextmanager
            def spy_fl(directory):
                fl_calls.append(Path(directory))
                yield

            nd = {'users': {}}
            nlock = threading.RLock()
            ncls = portal._make_node_info_routes(
                accounts=portal.AccountViews(nd, nlock, threading.RLock()),
                data=nd, data_lock=nlock, meta_path=meta_p,
                _active_anytls_config=lambda: None, _active_tuic_config=lambda: None,
                regenerate_page=mock.Mock(),
            )
            nh = ncls()
            nh.is_authenticated = lambda: True
            nh.reply_json = lambda c, b: (c, b)
            raw_nn = json.dumps({'node_name': 'SG\\狮城'}).encode('utf-8')
            nh.headers = {'Content-Type': 'application/json', 'Content-Length': str(len(raw_nn))}
            nh.rfile = io.BytesIO(raw_nn)
            with mock.patch.object(portal, 'portal_state_file_lock', side_effect=spy_fl):
                c_nn, b_nn = nh._h_post_node_name('/tok/')
            self.assertEqual(c_nn, 200, b_nn)
            self.assertEqual(fl_calls, [root])

        # 5) do_POST 5 条写路由在维护期（claim_write=False）均返回 409
        d_post = {'token': 'tok30', 'users': {}, 'api_key': 'secret-api-key'}
        plock = threading.RLock()
        disp_cls = portal._make_http_dispatch(
            accounts=portal.AccountViews(d_post, plock, threading.RLock()),
            data=d_post, data_lock=plock, save_data=mock.Mock(), regenerate_page=mock.Mock(),
            session_epoch=lambda: 0, verify_session=lambda _: True,
            global_ip_deny={}, ip_tracker={}, live_online_ips=lambda u: set(), reality_live_ips=lambda u: set(),
        )
        for path_str, is_api in (
            ('/api/v1/proxy-services/add', True),
            ('/api/v1/proxy-services/delete', True),
            ('/api/v1/node/suspend', True),
            ('/tok30/manage-proxy', False),
            ('/tok30/set-bbr', False),
            ('/tok30/node-traffic-quota', False),
        ):
            with self.subTest(path=path_str):
                dh = disp_cls()
                dh.path = path_str
                dh.connection = object()
                dh.server = SimpleNamespace(claim_write=lambda conn: False)
                dh.headers = {'Content-Length': '2', 'Authorization': 'Bearer secret-api-key'} if is_api else {'Content-Length': '0'}
                dh.rfile = io.BytesIO(b'{}' if is_api else b'')
                dh.verify_api_key = lambda: True
                dh.check_rate_limit = lambda **kw: True
                dh._verify_web_same_origin = lambda: True
                dh.reply_json = lambda code, body: (code, body)
                dh.reply = lambda code, body, *a, **k: (code, body)
                code_m, _ = dh.do_POST()
                self.assertEqual(code_m, 409)

        # 6) apply_access 锁序统一为 core_lock -> access_apply_lock（与 reality_iplimit_worker 一致），
        #    set_traffic_suspension 同步持 reality_apply_lock / gost_operation_lock / awg_operation_lock
        events = []

        class _TrackedLock:
            def __init__(self, label):
                self.label = label
            def __enter__(self):
                events.append('+' + self.label)
                return self
            def __exit__(self, *a):
                events.append('-' + self.label)
                return False

        def fake_acq():
            events.append('+core_file')
            return 99

        def fake_close_fd(fd):
            events.append('-core_file')

        app_fn, _ = _compile_service_func('apply_access', {
            'access_apply_lock': _TrackedLock('access'),
            'state_write_lock': _TrackedLock('state'),
            'data_lock': threading.RLock(),
            'data': {'users': {}},
            'portal_path': Path('/tmp/portal.json'),
            'reality_apply_lock': threading.RLock(),
            'blocked_user_ids': lambda: frozenset(),
            'acquire_core_operation_lock': fake_acq,
            'os': SimpleNamespace(close=fake_close_fd),
            'enforce_node_access': lambda *a, **k: (events.append('enforce') or True),
            'save_data': mock.Mock(),
        }, nonlocal_inits={'last_enforced_blocked': None, 'last_enforce_error': ('', 0.0)})
        self.assertTrue(app_fn())
        self.assertEqual(events[:2], ['+core_file', '+access'], f'apply_access 必须先持文件锁再持 access_apply_lock: {events}')

        susp_events = []
        class _SLock:
            def __init__(self, label):
                self.label = label
            def __enter__(self):
                susp_events.append('+' + self.label)
                return self
            def __exit__(self, *a):
                susp_events.append('-' + self.label)
                return False

        susp_fn, _ = _compile_service_func('set_traffic_suspension', {
            'traffic_suspend_lock': _SLock('ts'),
            'anytls_apply_lock': _SLock('anytls'),
            'tuic_apply_lock': _SLock('tuic'),
            'reality_apply_lock': _SLock('reality'),
            'gost_operation_lock': _SLock('gost'),
            'awg_operation_lock': _SLock('awg'),
            '_set_traffic_suspension': lambda *a, **k: (susp_events.append('body') or ({}, {})),
        })
        susp_fn(True)
        self.assertEqual(
            susp_events,
            ['+ts', '+anytls', '+tuic', '+reality', '+gost', '+awg', 'body',
             '-awg', '-gost', '-reality', '-tuic', '-anytls', '-ts'],
        )

    # ------------------------------------------------------------------ 8. P2 五项细节
    def test_08_p2_cores_status_reality_key_reserved_names_node_name_update_and_trusted_proxy(self):
        # 1) _h_get_cores_status 包含 VLESS-XHTTP
        m_cls = portal._make_maintenance_routes(
            data={}, data_lock=threading.RLock(), save_data=mock.Mock(),
            portal_path=Path('/tmp/portal.json'), meta_path=Path('/tmp/meta.json'),
            unit_suspended=lambda _: False, PORTAL_SELF=Path(portal.__file__),
            _active_anytls_config=lambda: None, _active_tuic_config=lambda: None,
            _usage_runtime=None, awg_run=mock.Mock(), portal_upgrade_lock=threading.RLock(),
            reality_apply_lock=threading.RLock(), usage_meter=None, usage_summary=lambda u: {},
        )
        mh = m_cls()
        mh.is_authenticated = lambda: True
        mh._extend_deadline = lambda *a, **k: True
        mh.reply_json = lambda c, b: (c, b)
        with mock.patch.object(portal, '_singbox_version', return_value=None), \
             mock.patch.object(portal, 'awg_installed', return_value=False), \
             mock.patch.object(portal, '_systemd_state', return_value='inactive'):
            c_cs, b_cs = mh._h_get_cores_status('cores-status')
        self.assertEqual(c_cs, 200)
        xray_core = next(c for c in b_cs['cores'] if c['id'] == 'xray')
        self.assertIn('VLESS-XHTTP', xray_core['used_by'])

        # 2) XHTTP Reality 公钥含 / 和 = 在三处均被放行不丢弃
        pbk_b64 = 'AbCd+1234/5678=='
        rcfg_xh = {
            'security': 'reality', 'http_version': 'h2', 'mode': 'auto',
            'port': 2096, 'dest_sni': 'www.apple.com',
            'public_key': pbk_b64, 'short_id': 'a1b2c3d4', 'xhttp_path': '/x1',
        }
        pub = portal._xhttp_public_params(rcfg_xh)
        self.assertEqual(pub.get('public_key'), pbk_b64)
        uri = portal.xhttp_uri_for_user(rcfg_xh, 'alice', '198.51.100.20')
        self.assertEqual(parse_qs(urlsplit(uri).query).get('pbk'), [pbk_b64])
        _, clash_text, _ = portal.artifacts(SAMPLE_META, user_id='alice', xhttp=rcfg_xh)
        clash_obj = json.loads(clash_text)
        xnode = next(p for p in clash_obj['proxies'] if p.get('network') == 'xhttp')
        self.assertEqual(xnode['reality-opts']['public-key'], pbk_b64)

        # 3) _RESERVED_SUB_NODE_NAMES 拦截新增 4 个 Clash/Mihomo 保留词
        for word in ('global', 'GLOBAL', 'compatible', 'pass', 'reject-drop'):
            ok, _, _ = portal.validate_custom_node_name(word)
            self.assertFalse(ok, f'保留策略名 {word} 必须被拦截')
            self.assertEqual(portal.clean_custom_node_name(word), '')

        # 4) /api/v1/users/update 仅改 node_name 跳过 _sync_reality_clients
        udata = {'users': {'alice': dict(ACTIVE_USER)}}
        ulock = threading.RLock()
        uc_cls = portal._make_user_change_routes(
            accounts=portal.AccountViews(udata, ulock, threading.RLock()),
            data=udata, data_lock=ulock, save_data=mock.Mock(),
            regenerate_page=mock.Mock(), VALID_USER_ID_RE=portal.USER_ID_RE,
        )
        uh = uc_cls()
        uh.reply_json = lambda c, b: (c, b)
        uh._sync_reality_clients = mock.Mock(return_value=True)
        c1, _ = uh._route_users_update({'user_id': 'alice', 'node_name': 'HK\\香港'})
        self.assertEqual(c1, 200)
        uh._sync_reality_clients.assert_not_called()
        c2, _ = uh._route_users_update({'user_id': 'alice', 'ip_limit': 3})
        self.assertEqual(c2, 200)
        uh._sync_reality_clients.assert_called_once()

        # 5) _extract_web_source_ip 默认不信任硬编码 172.19.0.7
        hdrs = {'X-Forwarded-For': '172.19.0.7', 'X-Caddy-Client-IP': '203.0.113.77'}
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('PORTAL_TRUSTED_CADDY_IP', None)
            self.assertEqual(portal._extract_web_source_ip(hdrs, '127.0.0.1'), '172.19.0.7')
        with mock.patch.dict(os.environ, {'PORTAL_TRUSTED_CADDY_IP': '172.19.0.7'}):
            self.assertEqual(portal._extract_web_source_ip(hdrs, '127.0.0.1'), '203.0.113.77')

    # ------------------------------------------------------------------ 9. 高收益低风险后端优化
    def test_09_perf_optimizations_cert_probe_render_iplimit_qr_and_module_cache(self):
        # 1) cert_key_matches 仅 2 次 openssl 子进程（零 openssl sha256）
        cmds = []

        def fake_openssl(cmd, **kw):
            cmds.append(list(cmd))
            if 'x509' in cmd:
                return SimpleNamespace(returncode=0, stdout=b'-----BEGIN PUBLIC KEY-----\nSAME\n-----END PUBLIC KEY-----\n')
            if 'pkey' in cmd:
                return SimpleNamespace(returncode=0, stdout=b'-----BEGIN PUBLIC KEY-----\nSAME\n-----END PUBLIC KEY-----\n')
            raise AssertionError(f'不应调用多余 openssl 命令: {cmd}')

        with mock.patch.object(portal.subprocess, 'run', side_effect=fake_openssl):
            self.assertTrue(portal.cert_key_matches('/tmp/a.crt', '/tmp/a.key'))
        self.assertEqual(len(cmds), 2)
        self.assertFalse(any('sha256' in c for c in cmds))

        # 2) _xhttp_tls_probe 30 秒 mtime 缓存（文件未变零重调，文件变更即失效）
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert_f = root / 'fullchain.pem'
            key_f = root / 'privkey.pem'
            cert_f.write_text('cert-v1', encoding='utf-8')
            key_f.write_text('key-v1', encoding='utf-8')
            meta_f = root / 'client_meta.json'
            meta_f.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            cfg_routes = portal._make_xray_tls_config_routes(
                accounts=portal.AccountViews({}, threading.RLock(), threading.RLock()),
                data={}, data_lock=threading.RLock(), save_data=mock.Mock(),
                portal_path=root / 'portal.json', meta_path=meta_f,
                regenerate_page=mock.Mock(), unit_suspended=lambda _: False,
                close_protocol_port=mock.Mock(return_value=True), reality_apply_lock=threading.RLock(),
            )
            ch = cfg_routes()
            calls = []
            ch._vmess_certificate = lambda dom, proto='XHTTP': (calls.append(dom) or (str(cert_f), str(key_f), dom))
            portal._xhttp_tls_probe_cache.clear()
            self.assertEqual(ch._xhttp_tls_probe(), (True, 'edge.example.com', ''))
            self.assertEqual(ch._xhttp_tls_probe(), (True, 'edge.example.com', ''))
            self.assertEqual(len(calls), 1, '30 秒内且证书未变应命中缓存')
            cert_f.write_text('cert-v2-changed-size', encoding='utf-8')
            self.assertEqual(ch._xhttp_tls_probe(), (True, 'edge.example.com', ''))
            self.assertEqual(len(calls), 2, '证书变更后应立即失效重验')

        # 3) 首页单渲染 + 机主订阅下载轻刷新不触发整页 page_html 重建
        d_get = {'token': 'tok9', 'clash': 'old-clash', 'sing': '{}', 'qr': '<svg></svg>', 'users': {}}
        glock = threading.RLock()
        regen_mock = mock.Mock(return_value='<html>ONCE_RENDERED</html>')
        dl_mock = mock.Mock(side_effect=lambda include_qr=True: d_get.update(clash='fresh-clash'))
        disp_cls = portal._make_http_dispatch(
            accounts=portal.AccountViews(d_get, glock, threading.RLock()),
            data=d_get, data_lock=glock, save_data=mock.Mock(), regenerate_page=regen_mock,
            session_epoch=lambda: 0, verify_session=lambda _: True,
            global_ip_deny={}, ip_tracker={}, live_online_ips=lambda u: set(), reality_live_ips=lambda u: set(),
            refresh_download_artifacts=dl_mock,
        )
        replies = []
        gh = disp_cls()
        gh.headers = {}
        gh.check_rate_limit = lambda **kw: True
        gh.is_authenticated = lambda: True
        gh._render_index_page = mock.Mock(side_effect=AssertionError('首页复用 regenerate_page 返回值，不应二次渲染'))
        gh.reply = lambda code, body, mime='text/plain', **kw: (replies.append((code, body, mime)) or (code, body, mime))
        gh.path = '/tok9/'
        gh.do_GET()
        self.assertEqual(replies[-1][:2], (200, b'<html>ONCE_RENDERED</html>'))
        regen_mock.assert_called_once()
        gh._render_index_page.assert_not_called()

        regen_mock.reset_mock()
        gh.path = '/tok9/clash.yaml'
        gh.do_GET()
        self.assertEqual(replies[-1][:2], (200, b'fresh-clash'))
        dl_mock.assert_called_once_with(include_qr=False)
        regen_mock.assert_not_called()

        # 4) reality_iplimit_worker 空载且规则清零后免轮询 xray api 并缓存 usage-meter-config.json
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_xray = root / 'xray'
            fake_xray.write_bytes(b'bin')
            (root / 'xray.json').write_text('{}', encoding='utf-8')
            meter_f = root / 'usage-meter-config.json'
            meter_f.write_text(json.dumps({'reality': {'binary': str(fake_xray), 'address': '127.0.0.1:10085'}}), encoding='utf-8')
            fn_node = service_node('reality_iplimit_worker')
            src = ast.get_source_segment((ROOT / 'portal.py').read_text(encoding='utf-8'), fn_node)
            two_rounds = src.replace('while True:', 'for _round in range(2):', 1)
            lines = two_rounds.splitlines()
            indent = len(lines[0]) - len(lines[0].lstrip())
            dedented = '\n'.join(ln[indent:] if len(ln) >= indent else ln for ln in lines)

            read_calls = []
            apply_calls = []
            sleep_calls = []

            class _FakeMod:
                @staticmethod
                def enable_iplimit_routing(*a):
                    return {'changed': False}

            ns_w = dict(
                portal.__dict__,
                portal_path=root / 'portal.json',
                data={'users': {'alice': dict(ACTIVE_USER, ip_limit=0)}},
                data_lock=threading.RLock(),
                core_operation_lock=threading.RLock(),
                access_apply_lock=threading.RLock(),
                reality_apply_lock=threading.RLock(),
                acquire_core_operation_lock=lambda: 77,
                os=SimpleNamespace(close=lambda fd: None),
                _unit_suspended=lambda u: False,
                _systemd_state=lambda u: 'active',
                importlib=SimpleNamespace(util=SimpleNamespace(
                    spec_from_file_location=lambda *a: SimpleNamespace(loader=SimpleNamespace(exec_module=lambda m: None)),
                    module_from_spec=lambda s: _FakeMod(),
                )),
                ip_tracker={},
                live_online_ips=lambda u: set(),
                read_reality_online_ips=lambda *a: (read_calls.append(a) or {}),
                reality_iplimit_state={},
                global_ip_deny={},
                reality_ip_snapshot={'ips': {}, 'at': 0.0},
                apply_reality_iplimit=lambda b, a, r: (apply_calls.append(r) or (0, 0)),
                time=SimpleNamespace(time=lambda: 1000.0, monotonic=lambda: 100.0, sleep=lambda s: sleep_calls.append(s)),
            )
            bind_account_views(ns_w)
            exec(dedented, ns_w)
            ns_w['reality_iplimit_worker']()
            self.assertEqual(len(read_calls), 0, '空载（limits 为空）不应调 read_reality_online_ips')
            self.assertEqual(len(apply_calls), 1, '首轮清零后，第二轮空载应跳过 apply_reality_iplimit')
            self.assertIn(15, sleep_calls, '第二轮空载应进入 15 秒低频休眠')

        # 5) _render_qr_svg_cached 仅执行单次 ET.fromstring（去双重 XML 解析）
        xml_svg = b'<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>'
        orig_fromstring = portal.ET.fromstring
        parse_count = [0]

        def spy_fromstring(text):
            parse_count[0] += 1
            return orig_fromstring(text)

        with mock.patch.object(portal, '_qr_svg_cache', collections.OrderedDict()), \
             mock.patch.object(portal.ET, 'fromstring', side_effect=spy_fromstring):
            svg_out, st_out = portal._render_qr_svg_cached(
                'hysteria2://single-xml-parse-test',
                run_fn=lambda *a, **k: SimpleNamespace(returncode=0, stdout=xml_svg, stderr=b''),
            )
        self.assertEqual(st_out, 'ok')
        self.assertTrue(svg_out.startswith('<svg'))
        self.assertEqual(parse_count[0], 1, f'_render_qr_svg_cached 应仅做 1 次 XML 解析，实际 {parse_count[0]} 次')

        # 6) _load_meter_xray_module 与 _read_portal_disk_version 缓存命中
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_f = root / 'dummy_meter.py'
            mod_f.write_text('COUNTER = 1\n', encoding='utf-8')
            portal._meter_xray_mod_cache.clear()
            m1 = portal._load_meter_xray_module(mod_f, 'dummy_m')
            m2 = portal._load_meter_xray_module(mod_f, 'dummy_m')
            self.assertIs(m1, m2, '未变动模块文件应命中缓存返回同一模块对象')
            mod_f.write_text('COUNTER = 222\n', encoding='utf-8')
            m3 = portal._load_meter_xray_module(mod_f, 'dummy_m')
            self.assertIsNot(m1, m3)
            self.assertEqual(m3.COUNTER, 222)

            ver_f = root / 'fake_portal.py'
            ver_f.write_text('PORTAL_VERSION = "3.0.0"\n', encoding='utf-8')
            portal._portal_disk_ver_cache['sig'] = None
            self.assertEqual(portal._read_portal_disk_version(ver_f), '3.0.0')
            with mock.patch.object(Path, 'open', side_effect=AssertionError('命中磁盘版本缓存不应重读文件')):
                self.assertEqual(portal._read_portal_disk_version(ver_f), '3.0.0')
            ver_f.write_text('PORTAL_VERSION = "3.0.1-next"\n', encoding='utf-8')
            self.assertEqual(portal._read_portal_disk_version(ver_f), '3.0.1-next')


if __name__ == '__main__':
    unittest.main(verbosity=2)
