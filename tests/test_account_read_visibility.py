"""Coordinate real account routes, authentication and meter reads across a paused save."""
import copy
import importlib.util
import inspect
import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402


class AccountVisibilityTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('test_usage', ROOT / 'usage-meter-runtime-20261007-v1.py')
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        self.data = {'users': {'demo': {'password': 'original', 'ip_limit': 1, 'status': 'active'}}}
        self.lock = threading.RLock()
        self.accounts = portal.AccountViews(self.data, self.lock, threading.RLock())
        self.save = Mock()
        self.ips, self.deny, self.speed = {}, {}, {}
        self.meter = runtime.PortalMeter(self.data, self.lock, lambda: None, {'hysteria': {'test': True}},
                                         read=lambda *_: {'demo': {'tx': 0, 'rx': 0}}, epoch=lambda _: 'one')
        self.meter.read_state = self.accounts.read
        self.meter.poll()
        self.meter.read = lambda *_: {'demo': {'tx': 120, 'rx': 30}}
        self.meter.poll()
        deps = dict(data=self.data, accounts=self.accounts, data_lock=self.lock, save_data=self.save,
                    VALID_USER_ID_RE=portal.USER_ID_RE, ip_tracker=self.ips, global_ip_deny=self.deny,
                    speed_tracker=self.speed, live_online_ips=lambda _: set(), reality_live_ips=lambda _: set(),
                    usage_list_summaries=self.meter.list_summaries, apply_access=Mock(return_value=True),
                    regenerate_page=Mock(), _active_reality_config=lambda: None)

        def group(factory):
            return factory(**{name: deps.get(name, Mock()) for name in inspect.signature(factory).parameters})

        class Handler(group(portal._make_user_routes), group(portal._make_http_dispatch)):
            def reply_json(self, status, payload):
                return status, payload

        self.handler = Handler
        self.service = Handler()
        self.service._kick_old_password_sessions = Mock(return_value=True)

    def auth(self, password, address=''):
        h = self.handler()
        h.path, h.client_address = '/auth', ('127.0.0.1', 10000)
        body = json.dumps(dict(auth=password, addr=address)).encode()
        h.headers, h.rfile = {'Content-Length': str(len(body))}, io.BytesIO(body)
        h.auth_rate_limited, h.record_auth_failure = Mock(return_value=False), Mock()
        return h.do_POST()[1]['ok']

    def observe(self, operation, error, check):
        saving, release = threading.Event(), threading.Event()

        def pause():
            saving.set()
            if not release.wait(5):
                raise AssertionError('read blocked by write')
            if error is not None:
                raise error

        self.save.side_effect = pause
        with ThreadPoolExecutor(max_workers=2) as pool:
            writer = pool.submit(operation)
            try:
                self.assertTrue(saving.wait(3))
                pool.submit(check).result(timeout=2)
            finally:
                release.set()
            reply = writer.result(timeout=4)
        self.assertIs(self.accounts.read(), self.data)
        return reply[0]

    def test_first_account_does_not_appear_before_save(self):
        self.data['users'].clear()

        def read():
            self.assertFalse(self.auth('first-secret'))
            self.assertEqual(self.handler()._route_users_list()[1]['users'], [])
            self.assertEqual(self.handler()._route_user_get('users/get/new')[0], 404)

        def create():
            return self.service._route_users_create({'user_id': 'new', 'password': 'first-secret'}, int(time.time()))

        self.assertEqual(self.observe(create, OSError('no space'), read), 503)
        read()

    def test_password_visible_only_after_file_replacement(self):
        def change():
            return self.service._route_users_update({'user_id': 'demo', 'password': 'changed-secret'})

        def read():
            self.assertTrue(self.auth('original'))
            self.assertFalse(self.auth('changed-secret'))

        for failure in (OSError('full'), ValueError('encode'), TypeError('bad state'),
                        RuntimeError('storage error'), MemoryError('allocation failed')):
            self.assertEqual(self.observe(change, failure, read), 503)
            read()
        self.assertEqual(self.observe(change, portal.AtomicWriteDurabilityError('directory'), read), 503)
        self.assertFalse(self.auth('original'))
        self.assertTrue(self.auth('changed-secret'))

    def test_delete_preserves_meter_and_device_limits_until_commit(self):
        uuid = '11111111-2222-4333-8444-555555555555'
        self.data['reality_users'] = {'demo': uuid}
        self.deny['demo'] = {'192.0.2.7': time.time() + 1000}
        self.speed['demo'] = {'fixture': (1, 2, 3)}

        def read():
            self.assertFalse(self.auth('original', '192.0.2.7:1234'))
            self.assertTrue(self.auth('original', '192.0.2.8:1234'))
            self.assertFalse(self.auth('original', '192.0.2.9:1234'))
            self.assertEqual(self.handler()._route_user_get('users/get/demo')[1]['user']['used_bytes'], 150)
            self.assertEqual(self.handler()._route_users_list()[1]['users'][0]['measured_bytes'], 150)
            self.assertEqual(self.meter.hot_summary('demo')['measured_bytes'], 150)
            self.assertIn('demo', self.speed)
            with self.lock:
                old = self.accounts.protocol_state()
                self.assertEqual(portal.reality_clients(old)[0]['id'], uuid)
                self.assertEqual(portal.vmess_clients(old)[0]['email'], 'demo')
                self.assertEqual(portal.vlessenc_clients(old)[0]['email'], 'demo')
                for proto, build in [('tuic', portal.tuic_users), ('anytls', portal.anytls_users)]:
                    self.data[proto + '_config'] = {'enabled': True, 'secret': 'sample-only'}
                    self.assertEqual(build(self.accounts.protocol_state())[0]['name'], 'demo')

        def delete():
            return self.service._route_users_delete({'user_id': 'demo'})

        self.assertEqual(self.observe(delete, OSError('full'), read), 503)
        self.assertIn('192.0.2.8', self.ips['demo'])
        self.assertEqual(self.observe(delete, None, read), 200)
        self.assertFalse(self.auth('original'))
        for tracker in (self.ips, self.deny, self.speed):
            self.assertNotIn('demo', tracker)

    def test_preparation_failure_restores_account_meter_pending_and_order(self):
        # 从旧文件读取的孤立代理码点不能编码为协议 UUID，故障发生在调用保存之前。
        self.data['users']['bad\ud800name'] = {'status': 'active'}
        self.data['reality_users'] = {'demo': '11111111-2222-4333-8444-555555555555'}
        old = copy.deepcopy(self.data)
        with self.assertRaises(UnicodeEncodeError):
            self.service._route_users_delete({'user_id': 'demo'})
        self.assertEqual(self.data, old)
        self.assertEqual(list(self.data['users']), list(old['users']))
        self.assertTrue(self.auth('original'))
        self.save.assert_not_called()
        self.assertIs(self.accounts.read(), self.data)

    def test_web_compensation_save_failure_still_attempts_cleanup(self):
        h = self.service
        h.is_authenticated = lambda: True
        body = b'action=create&user_id=second&password=fixture-only-new'
        h.headers = {'Content-Length': str(len(body))}
        h.rfile = io.BytesIO(body)
        h.reply = h.reply_json
        h._sync_reality_clients = Mock(side_effect=[False, True])
        self.save.side_effect = [None, ValueError('serialization')]
        code, _ = h._h_post_manage_user('/fixture/')
        self.assertEqual(code, 503)
        self.assertEqual(h._sync_reality_clients.call_count, 2)
        self.assertNotIn('second', self.accounts.users())
        self.assertIn('second', portal.pending_revocations(self.data))
