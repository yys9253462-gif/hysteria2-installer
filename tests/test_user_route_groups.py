"""通过同一组门户路由模拟 Teyir 开户、对账、续期和撤销。"""
import copy
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


UID = 'sub_fixture'
NOW = 1_900_000_000
GIB = 1024 ** 3


class UserRouteGroupTests(unittest.TestCase):
    def setUp(self):
        self.data = {'users': {}}
        self.ips, self.speed, self.deny = {}, {}, {}
        self.saved = []
        self.save = Mock(side_effect=lambda: self.saved.append(copy.deepcopy(self.data)))
        self.sync = Mock(return_value=True)
        self.page = Mock()
        self.config = self.replace('artifacts', ('fixture-uri', 'fixture-yaml', 'fixture-json'))
        self.replace('read_meta_file', {'public_ip': 'node.example'})
        self.kick = self.replace('kick_hy2_users', True)
        clock = patch.object(portal.time, 'time', return_value=NOW)
        self.addCleanup(clock.stop)
        clock.start()
        lock = threading.RLock()
        self.summary = Mock(side_effect=lambda ids: (
            [{'measured_bytes': 37} for _ in ids], [], {'hysteria': {'ok': True}}))
        self.routes = portal._make_user_routes(
            accounts=portal.AccountViews(self.data, lock, threading.RLock()),
            data=self.data, data_lock=lock, save_data=self.save,
            portal_path=Path('/fixture/portal.json'), meta_path=Path('/fixture/client_meta.json'),
            regenerate_page=self.page, apply_access=self.sync, VALID_USER_ID_RE=portal.USER_ID_RE,
            _active_reality_config=lambda: None, _active_vmess_config=lambda: None,
            _active_vlessenc_config=lambda: None, _active_anytls_config=lambda: None,
            _active_tuic_config=lambda: None, _served_singbox_config=lambda *_: None,
            global_ip_deny=self.deny, ip_tracker=self.ips, speed_tracker=self.speed,
            live_online_ips=lambda _: set(), usage_list_summaries=self.summary)

    def replace(self, name, value):
        target = patch.object(portal, name, return_value=value)
        self.addCleanup(target.stop)
        return target.start()

    def request(self):
        handler = self.routes()
        handler.reply_json = lambda status, body: (status, body)
        return handler

    def create(self, **overrides):
        params = dict(user_id=UID, create_only=True, password='test-only-value',
                      expires_at=NOW + 86400, used_bytes=22, limit_bytes=GIB)
        params.update(overrides)
        return self.request()._route_users_create(params, NOW)

    def test_create_only_conflict_cannot_replace_an_account_or_publish_another_config(self):
        code, body = self.create()
        self.assertEqual(code, 200)
        self.assertEqual((body['uri'], body['clash'], body['sing_box']),
                         ('fixture-uri', 'fixture-yaml', 'fixture-json'))
        self.assertEqual(self.config.call_args.kwargs['auth_override'], body['password'])
        original = copy.deepcopy(self.data)
        self.assertEqual(self.create(password='different', used_bytes=0)[0], 409)
        self.assertEqual(self.data, original)
        self.assertEqual(self.saved, [original])
        self.sync.assert_called_once_with(core_lock_fd=None)
        self.config.assert_called_once()
        self.kick.assert_not_called()

    def test_renewal_during_disable_preserves_usage_and_requires_explicit_reactivation(self):
        self.assertEqual(self.create()[0], 200)
        code, update = self.request()._route_users_update({'user_id': UID, 'ip_limit': 3})
        self.assertEqual(code, 200)
        self.assertEqual(update['user']['ip_limit'], 3)
        for changed in (True, False):
            code, result = self.request()._route_users_set_status({'user_id': UID, 'active': False})
            self.assertEqual(code, 200)
            self.assertEqual(result['changed'], changed)
            self.assertTrue(result['access_revoked'])
        code, renewal = self.request()._route_users_renew(
            {'user_id': UID, 'extend_days': 2, 'add_traffic_gb': 1}, NOW)
        self.assertEqual(code, 200)
        self.assertEqual(renewal['status'], 'disabled')
        self.assertEqual(renewal['expires_at'], NOW + 3 * 86400)
        self.assertFalse(self.request()._route_users_list()[1]['users'][0]['active'])
        self.assertEqual(self.request()._route_users_set_status({'user_id': UID, 'active': True})[0], 200)
        code, listed = self.request()._route_users_list()
        self.assertEqual(code, 200)
        self.assertEqual(self.summary.call_args_list, [call([UID]), call([UID])])
        row, = listed['users']
        self.assertTrue(row['active'])
        self.assertEqual(row['measured_bytes'], 37)
        code, detail = self.request()._route_user_get('users/get/' + UID)
        self.assertEqual(code, 200)
        for user in (row, detail['user'], update['user']):
            self.assertNotIn('password', user)
            self.assertNotIn('view_nonce', user)
            self.assertEqual(user['ip_limit'], 3)
            self.assertEqual(user['used_bytes'], 22)
        for user in (row, detail['user']):
            self.assertEqual(user['traffic_limit_bytes'], 2 * GIB)
            self.assertEqual(user['traffic_used_bytes'], 22)
        self.kick.assert_called_with(Path('/fixture'), [UID])

    def test_delete_pending_revocation_blocks_recreation_and_keeps_other_meter_records(self):
        self.assertEqual(self.create()[0], 200)
        meter = self.data['usage_meter'] = {
            'totals': {UID: 22, 'other': 7}, 'adjustments': {UID: 1, 'other': 2},
            'cursors': {'hysteria': {UID: 31}}}
        for tracker in (self.ips, self.speed, self.deny):
            tracker.update({UID: {}, 'other': {}})
        self.sync.return_value = False
        self.assertEqual(self.request()._route_users_delete({'user_id': UID})[0], 503)
        self.sync.assert_called_with([UID])
        self.assertEqual(self.request()._route_user_get('users/get/' + UID)[0], 404)
        self.assertEqual(meter['totals'], {'other': 7})
        self.assertEqual(meter['adjustments'], {'other': 2})
        self.assertEqual(meter['cursors']['hysteria'][UID], 31)
        self.assertIn(UID, meter['retired_users'])
        for tracker in (self.ips, self.speed, self.deny):
            self.assertEqual(tracker, {'other': {}})
        self.assertIn(UID, portal.pending_revocations(self.saved[-1]))
        self.assertEqual(self.create()[0], 409)
        self.config.assert_called_once()
        self.sync.return_value = True
        code, retry = self.request()._route_users_delete({'user_id': UID})
        self.assertEqual(code, 200)
        self.assertTrue(retry['access_revoked'])
        self.sync.assert_called_with([UID])
        self.assertEqual(self.request()._route_users_list()[1]['count'], 0)


if __name__ == '__main__':
    unittest.main()
