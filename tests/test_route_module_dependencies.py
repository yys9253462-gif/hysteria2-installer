"""通过路由工厂验证地址、账号准入、端口和配额。测试不连接外部服务。"""
import base64
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


def account_routes(data):
    lock = threading.RLock()
    routes = portal._make_user_routes(
        accounts=portal.AccountViews(data, lock, threading.RLock()), data=data, data_lock=lock,
        save_data=Mock(), portal_path=Path('/fixture/portal.json'), meta_path=Path('/fixture/meta.json'),
        regenerate_page=Mock(), apply_access=Mock(return_value=True), VALID_USER_ID_RE=portal.USER_ID_RE,
        _active_reality_config=lambda: {'port': 443, 'dest_sni': 'sni.example', 'public_key': 'fixture', 'short_id': 'ab'},
        _active_vmess_config=lambda: {'port': 2087, 'domain': 17, 'ws_path': '/ws'},
        _active_vlessenc_config=lambda: {'port': 2088, 'encryption': 'fixture', 'domain': 'bad\nname'},
        _active_anytls_config=lambda: None, _active_tuic_config=lambda: None,
        _served_singbox_config=lambda *_: None, ip_tracker={}, speed_tracker={}, global_ip_deny={},
        live_online_ips=lambda _: set(), usage_list_summaries=Mock())
    h = routes()
    h.reply_json = lambda code, payload: (code, payload)
    h._kick_old_password_sessions = Mock(return_value=False)
    return h


class RouteModuleDependencyTests(unittest.TestCase):
    def test_account_links_use_the_same_clean_address(self):
        cases = (
            ({'public_ip': '[2001:db8::1]', 'server_name': 'node.example'}, '2001:db8::1'),
            ({'public_ip': 'bad/host', 'server_name': 'node.example'}, 'node.example'),
            ({'public_ip': 42, 'server_name': ['broken']}, '127.0.0.1'),
        )
        for meta, expected in cases:
            with self.subTest(meta=meta), patch.object(portal, 'read_meta_file', return_value=meta), \
                    patch.object(portal, 'artifacts', return_value=('uri', 'clash', 'sing')):
                h = account_routes({'users': {}})
                code, body = h._route_users_create({'user_id': 'fixture'}, 1_900_000_000)
                self.assertEqual(code, 200)
                self.assertEqual(urlsplit(body['reality_uri']).hostname, expected)
                self.assertEqual(urlsplit(body['vlessenc_uri']).hostname, expected)
                vmess = json.loads(base64.b64decode(body['vmess_uri'].split('://', 1)[1]))
                self.assertEqual(vmess['add'], expected)

    def test_zero_expiry_revokes_and_renewal_preserves_password_kick(self):
        data = {'users': {'demo': {'password': 'fixture-a', 'status': 'active'}},
                '_pending_password_kicks': ['other']}
        h = account_routes(data)
        h._sync_reality_clients = Mock(return_value=False)
        code, _ = h._route_users_create({'user_id': 'demo', 'expires_at': 0}, 1_900_000_000)
        self.assertEqual(code, 503)
        h._kick_old_password_sessions.assert_called_once_with('demo')
        self.assertEqual(portal.pending_revocations(data), {'demo'})
        h._sync_reality_clients.return_value = True
        self.assertEqual(h._route_users_renew({'user_id': 'demo'}, 1_900_000_000)[0], 200)
        self.assertFalse(portal.pending_revocations(data))
        self.assertEqual(h._route_users_update({'user_id': 'demo', 'password': 'fixture-b'})[0], 200)
        self.assertEqual(h._route_users_set_status({'user_id': 'demo', 'active': True})[0], 200)
        self.assertEqual(portal.pending_password_kicks(data), {'demo', 'other'})
        self.assertEqual(portal.pending_revocations(data), {'demo'})

    def test_proxy_creation_respects_xray_awg_and_custom_hop_ports(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'gost').touch()
            (root / 'xray.json').write_text('{"inbounds":[{"port":40810}]}')
            awg = root / 'awg.json'
            awg.write_text('{"port":40811}')
            save = Mock()
            reload_gost = Mock()
            h = portal._make_proxy_routes(
                data={'proxy_services': []}, data_lock=threading.RLock(), save_data=save,
                portal_path=root / 'portal.json', meta_path=root / 'meta.json', unit_suspended=lambda _: False,
                close_protocol_port=Mock(), gost_operation_lock=threading.Lock(), reload_gost=reload_gost)()
            with patch.object(portal, 'Path', side_effect=lambda path: root / Path(path).name), \
                    patch.object(portal, 'AWG_META_PATH', awg), patch.object(portal, 'gost_owned', return_value=True), \
                    patch.object(portal, 'read_meta_file', return_value={'hop_port_range': '46000-46099'}), \
                    patch.object(portal, '_listening_ports', return_value=set()):
                for port, reason in ((40810, '占用'), (40811, '占用'), (46000, '跳跃'), (46099, '跳跃')):
                    with self.subTest(port=port):
                        status, body = h._manage_proxy_operation('create', {'port': port})
                        self.assertEqual(status, 400)
                        self.assertIn(reason, body['error'])
            save.assert_not_called()
            reload_gost.assert_not_called()

    def test_speed_includes_quota_and_reads_interfaces_outside_data_lock(self):
        lock = threading.Lock()
        writer = threading.RLock()
        data = {'users': {'demo': {'used_bytes': 25}},
                'node_traffic_quota': {'mode': 'users_total', 'enabled': False}}
        h = portal._make_node_routes(
            accounts=portal.AccountViews(data, lock, writer), state_write_lock=writer,
            data=data, data_lock=lock, save_data=Mock(), meta_path=None, SPEED_WINDOW_SECONDS=15,
            _active_anytls_config=lambda: None, _active_tuic_config=lambda: None, quota_saves=portal.QuotaSaveSchedule(),
            node_quota_lock=threading.Lock(), set_traffic_suspension=Mock(), speed_tracker={},
            usage_hot_summary=lambda _: {}, usage_meter=None)()
        h.is_authenticated = lambda: True
        h.reply_json = lambda status, body: (status, body)
        observed = []

        def counters():
            observed.append(lock.locked())
            return {'tx_bytes': 8, 'rx_bytes': 2, 'interfaces': ['test0']}

        with patch.object(portal, 'node_traffic_counters', side_effect=counters):
            code, body = h._h_get_traffic_speed('traffic-speed')
            self.assertEqual(code, 200)
            self.assertEqual(body['node_traffic_quota']['used_bytes'], 25)
            self.assertEqual(observed, [])
            data['node_traffic_quota'].update(mode='iface_both', enabled=True)
            code, body = h._h_get_traffic_speed('traffic-speed')
            self.assertEqual(code, 200)
            self.assertEqual(body['node_traffic_quota']['mode'], 'iface_both')
            self.assertEqual(observed, [False])


if __name__ == '__main__':
    unittest.main()
