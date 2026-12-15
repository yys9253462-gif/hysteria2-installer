"""H13/H14 通过同一份内存状态验证续发名单、断开回执与真实 /auth 判定。"""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal


OLD, NEW, OTHER = '192.0.2.1', '192.0.2.2', '192.0.2.3'


class DeviceDenyTests(unittest.TestCase):
    def setUp(self):
        self.live, self.reality = set(), set()
        self.tracker, self.denied = {}, {}
        data = {'users': {'alice': {'password': 'test', 'status': 'active', 'ip_limit': 1}}}
        lock = threading.RLock()
        shared = dict(data_lock=lock, ip_tracker=self.tracker, global_ip_deny=self.denied,
                      live_online_ips=lambda _: self.live.copy())
        self.routes = portal._make_user_access_routes(
            portal_path=Path('/fixture/portal.json'), apply_access=None, **shared)
        self.http = portal._make_http_dispatch(
            accounts=portal.AccountViews(data, lock, threading.RLock()), data=data,
            save_data=None, regenerate_page=None, session_epoch=None, verify_session=None,
            reality_live_ips=lambda _: self.reality.copy(), **shared)
        clock = patch.object(portal.time, 'time', return_value=1000)
        kick = patch.object(portal, 'kick_hy2_users', return_value=True)
        self.now, self.kick = clock.start(), kick.start()
        self.addCleanup(clock.stop)
        self.addCleanup(kick.stop)

    def deny(self, *ips):
        h = self.routes()
        h.reply_json = lambda status, body: (status, body)
        status, body = h._route_users_ip_deny({'user_id': 'alice', 'ips': list(ips), 'ttl': 600})
        self.assertEqual((status, body['ok'], body['denied']), (200, True, sorted(ips)))
        return body['kicked']

    def auth(self, ip):
        h = self.http()
        h.path, h.client_address = '/auth', ('127.0.0.1', 1234)
        h.auth_rate_limited = lambda: False
        h.reply_json = lambda status, body: (status, body)
        raw = json.dumps({'auth': 'test', 'addr': ip + ':1234'}).encode()
        h.headers, h.rfile = {'Content-Length': str(len(raw))}, BytesIO(raw)
        status, body = h.do_POST()
        self.assertEqual(status, 200)
        return body['ok']

    def test_failed_kick_retries_on_refresh_and_success_is_idempotent(self):
        self.live.add(OLD)
        self.kick.side_effect = [False, True]
        self.assertFalse(self.deny(OLD))
        self.now.return_value += 1
        self.assertFalse(self.deny(OLD))
        self.assertEqual(self.kick.call_count, 1)
        self.now.return_value = 1240
        self.assertTrue(self.deny(OLD))
        self.now.return_value = 1480
        self.assertFalse(self.deny(OLD))
        self.assertEqual(self.kick.call_count, 2)

    def test_exception_keeps_recent_slot_until_success(self):
        self.assertTrue(self.auth(OLD))
        self.kick.side_effect = [OSError('synthetic'), True]
        with patch.object(portal, '_log_ignored'):
            self.assertFalse(self.deny(OLD))
        self.assertFalse(self.auth(OLD))
        self.assertFalse(self.auth(NEW))
        self.now.return_value += 15
        self.assertTrue(self.deny(OLD))
        self.assertTrue(self.auth(NEW))

    def test_only_disconnected_address_releases_slot(self):
        self.assertTrue(self.auth(OLD))
        self.assertTrue(self.deny(OLD))
        self.now.return_value += 1
        self.assertFalse(self.auth(OLD))
        self.assertTrue(self.auth(NEW))
        self.assertFalse(self.auth(OTHER))
        self.assertFalse(self.deny(OLD))
        self.assertFalse(self.auth(OTHER))

    def test_live_hy2_and_reality_still_occupy_slots(self):
        self.assertTrue(self.auth(OLD))
        self.live.add(OLD)
        self.assertTrue(self.deny(OLD))
        self.assertFalse(self.auth(NEW))
        self.live.clear()
        self.reality.add(OTHER)
        self.assertFalse(self.auth(NEW))
        self.reality.clear()
        self.assertTrue(self.auth(NEW))

    def test_refresh_during_kick_retains_result_and_unrelated_recent_address(self):
        self.assertTrue(self.auth(OTHER))
        self.live.add(OLD)

        def refresh(*_):
            self.now.return_value += 1
            self.assertFalse(self.deny(OLD))
            return True

        self.kick.side_effect = refresh
        self.assertTrue(self.deny(OLD))
        self.kick.side_effect = None
        self.assertFalse(self.deny(OLD))
        self.assertEqual(self.kick.call_count, 1)
        self.live.clear()
        self.assertFalse(self.auth(NEW))
        self.assertTrue(self.auth(OTHER))

    def test_offline_retry_skipped_and_removed_ips_no_longer_targeted(self):
        self.live.add(OLD)
        self.kick.return_value = False
        self.assertFalse(self.deny(OLD))
        self.now.return_value += 240
        self.live.clear()
        self.assertFalse(self.deny(OLD))
        self.live.add(OLD)
        self.assertFalse(self.deny(OTHER))
        self.assertEqual(self.kick.call_count, 1)
        self.kick.return_value = True
        self.assertTrue(self.deny(OTHER, OLD))
        self.assertFalse(self.deny(OLD))
        self.now.return_value += 601
        self.assertTrue(self.deny(OLD))

    def test_concurrent_refresh_shares_attempt_and_clear_invalidates_late_success(self):
        self.assertTrue(self.auth(OLD))
        entered, release = threading.Event(), threading.Event()

        def slow_kick(*_):
            entered.set()
            return release.wait(3)

        self.kick.side_effect = slow_kick
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(self.deny, OLD)
            try:
                self.assertTrue(entered.wait(2))
                self.assertFalse(self.deny(OLD))
                self.assertFalse(self.auth(NEW))
                self.assertFalse(self.deny())
                self.now.return_value += 1
                self.assertTrue(self.auth(OLD))
            finally:
                release.set()
            self.assertTrue(task.result(timeout=3))
        self.assertEqual(self.kick.call_count, 1)
        self.assertFalse(self.auth(NEW))
        self.assertTrue(self.deny(OLD))
        self.assertTrue(self.auth(NEW))


if __name__ == '__main__':
    unittest.main()
