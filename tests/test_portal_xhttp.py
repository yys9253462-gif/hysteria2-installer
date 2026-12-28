"""VLESS-XHTTP（支持 HTTP/2 与 HTTP/3，TLS/Reality 双模）核心不变量测试。"""
import copy
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402
import portal_assets  # noqa: E402


ACTIVE = {'expires_at': 4102444800, 'status': 'active', 'limit_bytes': 0, 'used_bytes': 0}


class XhttpCoreLogicTests(unittest.TestCase):
    def test_options_normalization_and_incompatibility_guard(self):
        self.assertEqual(portal._normalize_xhttp_options('tls'), ('tls', 'both', 'auto'))
        self.assertEqual(portal._normalize_xhttp_options('reality'), ('reality', 'h2', 'auto'))
        self.assertEqual(portal._normalize_xhttp_options('tls', 'h3', 'packet-up'), ('tls', 'h3', 'packet-up'))
        with self.assertRaises(ValueError):
            portal._normalize_xhttp_options('reality', 'h3')
        with self.assertRaises(ValueError):
            portal._normalize_xhttp_options('reality', 'both')
        with self.assertRaises(ValueError):
            portal._normalize_xhttp_options('unknown', 'h2')
        with self.assertRaises(ValueError):
            portal._normalize_xhttp_options('tls', 'h2', 'invalid-mode')

    def test_clients_no_flow_and_deterministic_placeholder(self):
        data = {'users': {'alice': dict(ACTIVE), 'off': dict(ACTIVE, status='disabled')}}
        clients = portal.xhttp_clients(data)
        self.assertEqual([c['email'] for c in clients], ['alice'])
        self.assertEqual(clients[0]['id'], portal.reality_uuid_for_user('alice'))
        self.assertNotIn('flow', clients[0])
        # 空用户表必须生成随机版本 4 占位 UUID（杜绝全球公开固定凭据），并由 _stable_xray_clients 原位复用保稳
        empty = {'users': {'off': dict(ACTIVE, status='disabled')}}
        ph1 = portal.xhttp_clients(empty)
        ph2 = portal.xhttp_clients(empty)
        self.assertEqual(len(ph1), 1)
        self.assertEqual(ph1[0]['email'], 'placeholder')
        self.assertNotIn('flow', ph1[0])
        self.assertNotEqual(ph1[0]['id'], ph2[0]['id'])
        self.assertRegex(ph1[0]['id'], r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
        self.assertEqual(portal._stable_xray_clients(ph1, ph2), ph1)

    def test_uri_generation_tls_dual_cdn_and_reality(self):
        tls_cfg = {
            'security': 'tls', 'http_version': 'both', 'mode': 'packet-up',
            'port': 2096, 'domain': 'node.example.com', 'sni': 'node.example.com',
            'cdn_host': 'cf.cdn.example.net', 'xhttp_path': '/xhttp-secret-01',
        }
        h2 = portal.xhttp_uri_for_user(tls_cfg, 'alice', '203.0.113.9', variant='h2')
        h3 = portal.xhttp_uri_for_user(tls_cfg, 'alice', '203.0.113.9', variant='h3')
        u2 = urlsplit(h2)
        q2 = parse_qs(u2.query)
        self.assertEqual(u2.scheme, 'vless')
        self.assertEqual(u2.hostname, 'cf.cdn.example.net')
        self.assertEqual(u2.port, 2096)
        self.assertEqual(q2['type'], ['xhttp'])
        self.assertEqual(q2['security'], ['tls'])
        self.assertEqual(q2['sni'], ['node.example.com'])
        self.assertEqual(q2['host'], ['node.example.com'])
        self.assertEqual(q2['path'], ['/xhttp-secret-01'])
        self.assertEqual(q2['mode'], ['packet-up'])
        self.assertEqual(q2['alpn'], ['h2,http/1.1'])
        self.assertNotIn('flow', q2)

        u3 = urlsplit(h3)
        q3 = parse_qs(u3.query)
        self.assertEqual(u3.hostname, 'cf.cdn.example.net')
        self.assertEqual(q3['alpn'], ['h3'])
        self.assertEqual(q3['type'], ['xhttp'])
        self.assertNotIn('flow', q3)

        uris = portal.xhttp_uris_for_user(tls_cfg, 'alice', '203.0.113.9')
        self.assertEqual([lbl for lbl, _ in uris], ['XHTTP (H2)', 'XHTTP (H3)'])

        rcfg = {
            'security': 'reality', 'http_version': 'h2', 'mode': 'auto',
            'port': 2096, 'dest_sni': 'www.apple.com',
            'public_key': 'PUBKEY123456', 'short_id': 'a1b2c3d4',
            'xhttp_path': '/xhttp-real-01',
        }
        ru = portal.xhttp_uri_for_user(rcfg, 'alice', '203.0.113.9')
        pr = urlsplit(ru)
        qr = parse_qs(pr.query)
        self.assertEqual(pr.hostname, '203.0.113.9')
        self.assertEqual(qr['security'], ['reality'])
        self.assertEqual(qr['pbk'], ['PUBKEY123456'])
        self.assertEqual(qr['sid'], ['a1b2c3d4'])
        self.assertEqual(qr['type'], ['xhttp'])
        self.assertNotIn('flow', qr)
        self.assertEqual(portal.xhttp_uri_for_user(rcfg, 'alice', '203.0.113.9', variant='h3'), '')

    def test_artifacts_emits_clash_h2_h3_and_skips_singbox(self):
        meta = {'server_name': 'node.example.com', 'public_ip': '203.0.113.9',
                'listen_port': 19984, 'auth_password': 'pw'}
        xcfg = {
            'security': 'tls', 'http_version': 'both', 'mode': 'auto',
            'port': 2096, 'domain': 'node.example.com', 'sni': 'node.example.com',
            'xhttp_path': '/xhttp-sub-01',
        }
        uri, clash, sing = portal.artifacts(meta, user_id='alice', xhttp=xcfg)
        self.assertTrue(uri.startswith('hysteria2://'))
        clash_doc = json.loads(clash)
        sing_doc = json.loads(sing)
        x_nodes = [p for p in clash_doc['proxies'] if p.get('network') == 'xhttp']
        self.assertEqual(len(x_nodes), 2, 'TLS 双开应在 Clash 产出 H2 与 H3 两条节点')
        by_name = {p['name']: p for p in x_nodes}
        h2_node = next(v for k, v in by_name.items() if k.endswith('-XHTTP-H2'))
        h3_node = next(v for k, v in by_name.items() if k.endswith('-XHTTP-H3'))
        self.assertEqual(h2_node['alpn'], ['h2', 'http/1.1'])
        self.assertEqual(h3_node['alpn'], ['h3'])
        self.assertEqual(h2_node['xhttp-opts']['path'], '/xhttp-sub-01')
        self.assertNotIn('flow', h2_node)
        self.assertNotIn('smux', h2_node)
        self.assertEqual(clash_doc['proxy-groups'][0]['type'], 'url-test')
        # 原版 sing-box 不原生支持 xhttp，不下发且不生成单节点空转 urltest
        self.assertEqual(len(sing_doc['outbounds']), 1)
        self.assertEqual(sing_doc['outbounds'][0]['type'], 'hysteria2')
        self.assertNotIn('route', sing_doc)

    def test_pick_xhttp_port_avoids_hop_range_when_udp_needed(self):
        with patch.object(portal, '_listening_ports', return_value={2096}):
            # preferred 落入 20000-40000 跳跃区间，启用 H3(UDP) 必须强制换口
            p, _ = portal._pick_xhttp_port(preferred=25000, extra_blocked=set(),
                                           need_udp=True, hop_range='20000-40000', own_active=True)
            self.assertNotEqual(p, 25000)
            self.assertFalse(20000 <= p <= 40000)
            # 自定义跳跃区间也必须避开
            p2, _ = portal._pick_xhttp_port(preferred=45000, extra_blocked=set(portal._XHTTP_PORT_CANDIDATES),
                                            need_udp=True, hop_range='45000-45500', own_active=True)
            self.assertGreater(p2, 0)
            self.assertFalse(45000 <= p2 <= 45500)

    def test_protocol_port_in_use_distinguishes_tcp_and_udp(self):
        data_h3_only = {'xhttp_config': {'enabled': True, 'security': 'tls', 'http_version': 'h3', 'port': 2096}}
        xcfg = {'inbounds': [{'tag': portal.XHTTP_H3_INBOUND_TAG, 'port': 2096}]}
        self.assertFalse(portal.protocol_port_in_use(2096, 'tcp', data_h3_only, xcfg))
        self.assertTrue(portal.protocol_port_in_use(2096, 'udp', data_h3_only, xcfg))

        data_h2_only = {'xhttp_config': {'enabled': True, 'security': 'reality', 'http_version': 'h2', 'port': 2096}}
        xcfg2 = {'inbounds': [{'tag': portal.XHTTP_INBOUND_TAG, 'port': 2096}]}
        self.assertTrue(portal.protocol_port_in_use(2096, 'tcp', data_h2_only, xcfg2))
        self.assertFalse(portal.protocol_port_in_use(2096, 'udp', data_h2_only, xcfg2))

    def test_disabled_traffic_units_tracks_xhttp_config(self):
        self.assertNotIn('xray', portal.disabled_traffic_units({'xhttp_config': {'enabled': True}}))
        self.assertIn('xray', portal.disabled_traffic_units({'xhttp_config': {'enabled': False}}))


class XhttpRouteLifecycleTests(unittest.TestCase):
    def _build_handler(self, data, xray_path, meta_path):
        lock = threading.RLock()
        save = Mock()
        refresh = Mock()
        close = Mock(return_value=True)
        suspended = Mock(return_value=False)

        routes = portal._make_xray_routes(
            accounts=portal.AccountViews(data, lock, threading.RLock()),
            data=data, data_lock=lock, save_data=save,
            portal_path=xray_path.parent / 'portal.json', meta_path=meta_path,
            regenerate_page=refresh, unit_suspended=suspended,
            close_protocol_port=close, reality_apply_lock=threading.RLock())
        h = routes()
        h.is_authenticated = Mock(return_value=True)
        h.reply_json = lambda status, body: (status, body)
        h._extend_deadline = Mock(return_value=True)
        return h, save, refresh, close

    def _post(self, h, body_text):
        raw = body_text.encode('utf-8')
        h.headers = {'Content-Length': str(len(raw))}
        h.rfile = io.BytesIO(raw)
        return h._h_post_manage_xhttp('/tok/')

    def test_tls_dual_enable_switch_to_reality_and_disable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            meta_path = root / 'client_meta.json'
            meta_path.write_text(json.dumps({
                'server_name': 'node.example.com', 'public_ip': '203.0.113.9',
                'listen_port': 19984, 'hop_port_range': '20000-40000',
            }), encoding='utf-8')
            # 预先放一条既有 Reality 入站，确认 XHTTP 启停绝不覆盖它
            xray_path.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 443, 'protocol': 'vless'}],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }), encoding='utf-8')
            data = {'users': {'alice': dict(ACTIVE)}, 'reality_config': {'enabled': True, 'port': 443}}
            h, save, refresh, close = self._build_handler(data, xray_path, meta_path)

            @contextmanager
            def dummy_lock():
                yield

            def fake_apply_with_meter(cfg, cfg_path, meter_cfg_path, portal_dir):
                Path(cfg_path).write_text(json.dumps(cfg), encoding='utf-8')

            def fake_apply_tx(cfg, config_path=None, **kw):
                Path(config_path).write_text(json.dumps(cfg), encoding='utf-8')

            fw_calls = []

            def fake_fw(port, proto='tcp', open_=True):
                fw_calls.append((port, proto, open_))
                return True

            def fake_path(p):
                sp = str(p)
                if sp == '/etc/hysteria/xray.json':
                    return xray_path
                if sp == '/usr/local/bin/xray':
                    f = root / 'xray_bin'
                    f.touch()
                    return f
                return Path(p)

            x25519_out = Mock(returncode=0, stdout='PrivateKey: PRIV_XHTTP_KEY\nPassword (PublicKey): PUB_XHTTP_KEY\n')

            with patch.object(portal, 'Path', side_effect=fake_path), \
                    patch.object(portal, '_require_owned_xray_unit'), \
                    patch.object(portal, 'core_operation_lock', threading.RLock()), \
                    patch.object(portal, 'core_operation_file_lock', lambda: dummy_lock()), \
                    patch.object(portal, '_listening_ports', return_value={443}), \
                    patch.object(portal, '_systemd_service_snapshot', return_value={'active': 'active', 'enabled': 'enabled'}), \
                    patch.object(portal, '_systemd_state', return_value='active'), \
                    patch.object(portal, 'apply_xray_config_with_meter', side_effect=fake_apply_with_meter), \
                    patch.object(portal, 'apply_xray_config_transaction', side_effect=fake_apply_tx), \
                    patch.object(portal, 'firewall_port', side_effect=fake_fw), \
                    patch.object(portal, '_render_qr_svg_cached', return_value=('<svg></svg>', None)), \
                    patch.object(h, '_vmess_certificate', return_value=('/c.pem', '/k.pem', 'node.example.com')), \
                    patch.object(portal.subprocess, 'run', return_value=x25519_out):

                # 1) 启用 TLS H2+H3 双栈
                code, body = self._post(h, 'action=enable&security=tls&http_version=both&mode=auto')
                self.assertEqual(code, 200, body)
                self.assertTrue(body['active'])
                self.assertEqual(body['security'], 'tls')
                self.assertEqual(body['http_version'], 'both')
                self.assertTrue(body['h2_uri'])
                self.assertTrue(body['h3_uri'])
                disk_cfg = json.loads(xray_path.read_text(encoding='utf-8'))
                tags = {ib['tag']: ib for ib in disk_cfg['inbounds']}
                self.assertIn(portal.REALITY_INBOUND_TAG, tags)
                self.assertIn(portal.XHTTP_INBOUND_TAG, tags)
                self.assertIn(portal.XHTTP_H3_INBOUND_TAG, tags)
                self.assertEqual(tags[portal.XHTTP_INBOUND_TAG]['port'], tags[portal.XHTTP_H3_INBOUND_TAG]['port'])
                self.assertEqual(tags[portal.XHTTP_INBOUND_TAG]['streamSettings']['tlsSettings']['alpn'], ['h2', 'http/1.1'])
                self.assertEqual(tags[portal.XHTTP_H3_INBOUND_TAG]['streamSettings']['tlsSettings']['alpn'], ['h3'])
                self.assertIn((body['port'], 'tcp', True), fw_calls)
                self.assertIn((body['port'], 'udp', True), fw_calls)

                # 2) 热切换到 Reality（仅 H2）：必须移除 H3 入站并收回 UDP 端口
                close.reset_mock()
                code2, body2 = self._post(h, 'action=apply&security=reality&http_version=h2&mode=stream-one')
                self.assertEqual(code2, 200, body2)
                self.assertEqual(body2['security'], 'reality')
                self.assertTrue(body2['h2_uri'])
                self.assertEqual(body2['h3_uri'], '')
                disk_cfg2 = json.loads(xray_path.read_text(encoding='utf-8'))
                tags2 = {ib['tag']: ib for ib in disk_cfg2['inbounds']}
                self.assertIn(portal.XHTTP_INBOUND_TAG, tags2)
                self.assertNotIn(portal.XHTTP_H3_INBOUND_TAG, tags2)
                self.assertEqual(tags2[portal.XHTTP_INBOUND_TAG]['streamSettings']['security'], 'reality')
                close.assert_called_once_with(body['port'], 'udp', None)

                # 3) 状态查询绝不泄露 private_key
                with patch.object(portal, '_listening_ports', return_value={443, body2['port']}):
                    st_code, st_body = h._h_get_xhttp_status('xhttp-status')
                self.assertEqual(st_code, 200)
                self.assertTrue(st_body['active'])
                self.assertTrue(st_body['h2_active'])
                self.assertFalse(st_body['h3_active'])
                self.assertNotIn('private_key', json.dumps(st_body))
                self.assertNotIn('PRIV_XHTTP_KEY', json.dumps(st_body))

                # 4) 停用并回收端口，保留原 Reality 入站
                close.reset_mock()
                code3, body3 = self._post(h, 'action=disable')
                self.assertEqual(code3, 200, body3)
                self.assertFalse(body3['active'])
                disk_cfg3 = json.loads(xray_path.read_text(encoding='utf-8'))
                self.assertEqual([ib['tag'] for ib in disk_cfg3['inbounds']], [portal.REALITY_INBOUND_TAG])
                self.assertFalse(data['xhttp_config']['enabled'])
                close.assert_called_once_with(body2['port'], 'tcp', 'xhttp_config')

    def test_save_failure_rolls_back_both_xhttp_inbounds(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            meta_path = root / 'client_meta.json'
            meta_path.write_text(json.dumps({
                'server_name': 'node.example.com', 'public_ip': '203.0.113.9',
                'listen_port': 19984, 'hop_port_range': '20000-40000',
            }), encoding='utf-8')
            xray_path.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 443, 'protocol': 'vless'}],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }), encoding='utf-8')
            data = {'users': {'alice': dict(ACTIVE)}}
            h, save, _, _ = self._build_handler(data, xray_path, meta_path)
            save.side_effect = OSError('disk full')

            @contextmanager
            def dummy_lock():
                yield

            def fake_path(p):
                sp = str(p)
                if sp == '/etc/hysteria/xray.json':
                    return xray_path
                if sp == '/usr/local/bin/xray':
                    f = root / 'xray_bin'
                    f.touch()
                    return f
                return Path(p)

            with patch.object(portal, 'Path', side_effect=fake_path), \
                    patch.object(portal, '_require_owned_xray_unit'), \
                    patch.object(portal, 'core_operation_lock', threading.RLock()), \
                    patch.object(portal, 'core_operation_file_lock', lambda: dummy_lock()), \
                    patch.object(portal, '_listening_ports', return_value={443}), \
                    patch.object(portal, '_systemd_service_snapshot', return_value={'active': 'active', 'enabled': 'enabled'}), \
                    patch.object(portal, '_restore_systemd_service_state', return_value=True), \
                    patch.object(portal, 'apply_xray_config_with_meter',
                                 side_effect=lambda cfg, p, *_: Path(p).write_text(json.dumps(cfg), encoding='utf-8')), \
                    patch.object(portal, 'apply_xray_config_transaction',
                                 side_effect=lambda cfg, config_path=None, **kw: Path(config_path).write_text(json.dumps(cfg), encoding='utf-8')), \
                    patch.object(h, '_vmess_certificate', return_value=('/c.pem', '/k.pem', 'node.example.com')):
                code, _ = self._post(h, 'action=enable&security=tls&http_version=both')
                self.assertEqual(code, 500)
                # 落盘失败后，两个 XHTTP 入站都必须被回滚清理且仅保留原 Reality 入站
                disk_cfg = json.loads(xray_path.read_text(encoding='utf-8'))
                self.assertEqual([ib['tag'] for ib in disk_cfg['inbounds']], [portal.REALITY_INBOUND_TAG])
                self.assertNotIn('xhttp_config', data)

    def test_status_requires_authentication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            h, _, _, _ = self._build_handler({}, root / 'xray.json', root / 'meta.json')
            h.is_authenticated.return_value = False
            h.record_failure = Mock()
            code, _ = h._h_get_xhttp_status('xhttp-status')
            self.assertEqual(code, 401)


class XhttpFrontendAndCspTests(unittest.TestCase):
    def test_admin_page_contains_xhttp_subtab_and_valid_csp(self):
        meta = {
            'public_ip': '1.2.3.4', 'server_name': 'h.example.com',
            'subscription_port': 8443, 'listen_port': 443, 'hop_port_range': '20000-40000',
            'auth_password': 'p', 'obfs_password': '', 'cert_type': 'acme',
            'is_insecure': False, 'pin_sha256': '',
        }
        page = portal.page_html(
            meta, 'hysteria2://x@h:1/', '#s', '{}', '{}',
            users={}, api_key='k', token='t', session_secret='s')
        self.assertIn('data-subtab="xhttp"', page)
        self.assertIn('id="sub-xhttp"', page)
        self.assertIn('id="xhttp-security"', page)
        self.assertIn('id="xhttp-http-version"', page)
        self.assertIn('id="btn-copy-xhttp-h2"', page)
        self.assertIn('id="btn-copy-xhttp-h3"', page)
        # 确认无未转义裸花括号且无内联 on*= 事件
        html_part = page.split('<script', 1)[0]
        self.assertEqual(re.findall(r'\{[A-Za-z_][A-Za-z0-9_]*\}', html_part), [])
        self.assertEqual(re.findall(r'\son[a-z]+\s*=', html_part, re.I), [])

    @unittest.skipUnless(shutil.which('node'), 'requires node')
    def test_portal_script_js_syntax_valid(self):
        r = subprocess.run(['node', '--check'], input=portal_assets.SCRIPT,
                           text=True, encoding='utf-8', capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
