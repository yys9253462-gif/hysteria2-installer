"""增量续期走实际路由和账户锁，使用 JSON 快照模拟重启，不连接外部服务。"""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


NOW = 2_000_000_000
GIB = 1024 ** 3
DAY = 86400


class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.data = {'users': {'alice': {'limit_bytes': GIB, 'expires_at': NOW + DAY,
                                         'status': 'disabled', 'used_bytes': 123}}}
        self.saved = []
        self.save = Mock(side_effect=lambda: self.saved.append(json.dumps(self.data)))
        self.page = Mock()
        self.sync = Mock(return_value=True)
        self.bind()

    def bind(self):
        lock = threading.RLock()
        self.routes = portal._make_user_change_routes(
            accounts=portal.AccountViews(self.data, lock, threading.RLock()), data=self.data,
            data_lock=lock, save_data=self.save, regenerate_page=self.page,
            VALID_USER_ID_RE=portal.USER_ID_RE)

    @property
    def user(self):
        return self.data['users']['alice']

    def restart(self):
        self.data = json.loads(self.saved[-1])
        self.bind()

    def renew(self, now=NOW, **kwargs):
        handler = self.routes()
        handler.reply_json = lambda status, body: (status, body)
        handler._sync_reality_clients = self.sync
        return handler._route_users_renew(dict(user_id='alice', **kwargs), now)

    def test_traffic_only_preserves_all_expirations_and_unlimited_quota(self):
        for expiry in (NOW + DAY, NOW - DAY, 0, None, 'missing'):
            for days in ({}, {'extend_days': 0}):
                for limit in (0, GIB):
                    with self.subTest(expiry=expiry, days=days, limit=limit):
                        self.user['limit_bytes'] = limit
                        self.user['expires_at'] = expiry
                        if expiry == 'missing':
                            self.user.pop('expires_at')
                        code, result = self.renew(add_traffic_gb=1, **days)
                        self.assertEqual(code, 200)
                        self.assertEqual(result['expires_at'], None if expiry == 'missing' else expiry)
                        self.assertEqual(self.user.get('expires_at', 'missing'), expiry)
                        self.assertEqual(result['limit_bytes'], 2 * limit)
                        self.assertEqual((self.user['used_bytes'], self.user['status']), (123, 'disabled'))

    def test_legacy_defaults_and_positive_days(self):
        self.assertEqual(self.renew()[1]['expires_at'], NOW + 31 * DAY)
        self.user['expires_at'] = 0
        self.assertEqual(self.renew(extend_days=3)[1]['expires_at'], NOW + 3 * DAY)
        self.assertEqual(self.renew(extend_days=0)[0], 400)
        self.assertEqual(self.renew(add_traffic_gb=1e-12)[0], 400)

    def test_pending_replay_after_restart_and_conflicting_id(self):
        self.sync.return_value = False
        change = dict(request_id='op.a:b-1_', extend_days=2, add_traffic_gb=1)
        code, first = self.renew(**change)
        self.assertEqual(code, 200)
        self.assertTrue(first['committed'] and first['sync_pending'] and first['warning'])
        self.assertFalse(first['replayed'])
        self.assertEqual(first['request_id'], change['request_id'])
        self.restart()
        self.assertIn('_renew_sync_pending', self.user)
        self.assertEqual(self.renew(request_id=change['request_id'], extend_days=2)[0], 409)
        self.sync.return_value = True
        code, replay = self.renew(**change)
        self.assertEqual(code, 200)
        self.assertTrue(replay['replayed'] and replay['committed'])
        self.assertFalse(replay['sync_pending'])
        self.restart()
        self.assertNotIn('_renew_sync_pending', self.user)
        self.assertTrue(self.renew(**change)[1]['replayed'])
        self.assertEqual(self.sync.call_count, 2)
        self.assertEqual((self.user['limit_bytes'], self.user['expires_at']), (2 * GIB, NOW + 3 * DAY))

    def test_concurrent_duplicate_only_credits_once(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            replies = list(pool.map(lambda _: self.renew(request_id='same', add_traffic_gb=1), range(16)))
        self.assertTrue(all(code == 200 for code, _ in replies))
        self.assertEqual(sum(not body['replayed'] for _, body in replies), 1)
        self.assertEqual(self.user['limit_bytes'], 2 * GIB)
        self.assertTrue(self.renew(request_id='same', extend_days=0, add_traffic_gb='1')[1]['replayed'])

    def test_legacy_failed_sync_one_replay_and_then_regular_repeat(self):
        self.sync.side_effect = [OSError('mock sync failure'), True, True]
        code, result = self.renew(add_traffic_gb=1)
        self.assertEqual(code, 503)
        self.assertTrue(result['committed'] and result['sync_pending'])
        self.restart()
        self.assertTrue(self.renew(add_traffic_gb=1)[1]['replayed'])
        self.assertEqual(self.user['limit_bytes'], 2 * GIB)
        self.assertFalse(self.renew(add_traffic_gb=1)[1]['replayed'])
        self.assertEqual(self.user['limit_bytes'], 3 * GIB)

    def test_legacy_concurrent_same_delta_credits_every_request(self):
        # 每轮两个请求均进入同步才放行，确保重叠，避免仅靠线程调度概率复现。
        barrier = threading.Barrier(2, timeout=5)
        def sync():
            barrier.wait()
            return True
        self.sync.side_effect = sync
        def renew_four(_):
            return [self.renew(extend_days=1, add_traffic_gb=1) for _ in range(4)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = [r for batch in pool.map(renew_four, range(2)) for r in batch]
        self.assertTrue(all(code == 200 and not body['replayed'] for code, body in replies))
        self.restart()
        self.assertEqual((self.user['limit_bytes'], self.user['expires_at']), (9 * GIB, NOW + 9 * DAY))
        self.assertNotIn('_renew_retry', self.user)
        self.assertNotIn('_renew_sync_pending', self.user)

    def test_legacy_retry_expires_even_if_page_build_failed(self):
        self.page.side_effect = OSError('mock page failure')
        self.assertTrue(self.renew(extend_days=1)[1]['sync_pending'])
        self.page.side_effect = None
        self.assertFalse(self.renew(now=NOW + 301, extend_days=1)[1]['replayed'])
        self.assertEqual(self.user['expires_at'], NOW + 3 * DAY)

    def test_failed_save_does_not_consume_id_or_drop_revocation(self):
        self.user.update(status='active', expires_at=0)
        self.data['_pending_revocations'] = ['alice']
        self.save.side_effect = OSError('mock full disk')
        original = json.loads(json.dumps(self.data))
        self.assertEqual(self.renew(request_id='test', extend_days=1)[0], 503)
        self.assertEqual(self.data, original)
        self.sync.assert_not_called()
        self.save.side_effect = None
        self.assertFalse(self.renew(request_id='test', extend_days=1)[1]['replayed'])
        self.assertNotIn('_pending_revocations', self.data)

    def test_older_completion_cannot_clear_new_pending_generation(self):
        def next_renewal():
            self.sync.side_effect = None
            self.sync.return_value = False
            self.assertTrue(self.renew(request_id='new', extend_days=2)[1]['sync_pending'])
            return True
        self.sync.side_effect = next_renewal
        self.assertEqual(self.renew(request_id='original', extend_days=1)[0], 200)
        self.assertIn('_renew_sync_pending', self.user)
        self.assertEqual(self.user['expires_at'], NOW + 4 * DAY)

    def test_bounded_ids_and_input_validation(self):
        for invalid in ('', 'bad id', 'x' * 129, 'ok\n', None, 1, ['id']):
            self.assertEqual(self.renew(request_id=invalid)[0], 400)
        self.save.assert_not_called()
        for index in range(36):
            self.assertEqual(self.renew(request_id=str(index), extend_days=1)[0], 200)
        self.restart()
        self.assertEqual(len(self.user['_renew_receipts']), 32)
        self.assertTrue(self.renew(request_id='4', extend_days=1)[1]['replayed'])
        self.assertEqual(self.user['expires_at'], NOW + 37 * DAY)


if __name__ == '__main__':
    unittest.main()
