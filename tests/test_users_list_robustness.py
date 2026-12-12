"""users/list 遇到损坏的用户记录或 ip_tracker 残留格式不能整表 500。"""
import ast
import io
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
from portal_handler_fixture import handler_node, with_routes  # noqa: E402


class UsersListRobustnessTests(unittest.TestCase):
    def run_listing(self, users, tracker, *, method='GET', now=None):
        lock = threading.Lock()

        def clock():
            if now is None:
                return time.time()
            # 模拟等待 data_lock 跨过到期时刻。锁外读取将得到过时的快照。
            return now if lock.locked() else now - 0.375

        def reply(status, payload):
            self.assertFalse(lock.locked(), '慢客户端不得在持有 data_lock 时写响应')
            return status, payload

        env = dict(portal.__dict__, time=SimpleNamespace(time=clock), data_lock=lock,
                   ip_tracker=tracker, data={'users': users},
                   usage_list_summaries=lambda uids: (
                       [{'measured_bytes': None, 'measurement_ok': False, 'legacy_auth_value': 0} for _ in uids], [], {}))
        handler = SimpleNamespace(
            path='/api/v1/users/list?refresh=1',
            headers={'Content-Length': '2', 'Authorization': 'Bearer example'},
            rfile=io.BytesIO(b'{}'), verify_api_key=lambda: True,
            check_rate_limit=lambda **kw: True, reply_json=reply)
        fn = handler_node('do_' + method)
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<users-list>', 'exec'), env)
        return with_routes(env[fn.name], env)(handler)

    def test_get_and_post_use_precise_locked_time_before_formatting(self):
        now = 1000.5
        users = {'u': {'status': 'active', 'expires_at': 1000.25},
                 'v': {'status': 'active', 'expires_at': 1000.75}}
        tracker = {'u': {
            '192.0.2.4': now, '192.0.2.3': 1000.25, '192.0.2.2': '999',
            '192.0.2.1': 820.625,  # 179.875 秒前，不能按截断后的 180 秒剔除
            'cutoff': 820.5, 'old': 820.375, 'future': 1000.75, 'future_text': '1001',
            'bad': 'nan', 'nan': float('nan'), 'inf': float('inf'), 'bool': True,
        }}
        for method in ('GET', 'POST'):
            with self.subTest(method=method):
                status, body = self.run_listing(users, tracker, method=method, now=now)
                self.assertEqual(status, 200)
                rows = {u['user_id']: u for u in body['users']}
                self.assertIs(rows['u']['active'], False)
                self.assertIs(rows['v']['active'], True)
                self.assertEqual(rows['u']['online_ips'], [
                    {'ip': '192.0.2.1', 'last_seen': 820},
                    {'ip': '192.0.2.2', 'last_seen': 999},
                    {'ip': '192.0.2.3', 'last_seen': 1000},
                    {'ip': '192.0.2.4', 'last_seen': 1000},
                ])
                self.assertTrue(all(type(item['last_seen']) is int for item in rows['u']['online_ips']))
        self.assertEqual(tracker['u']['192.0.2.1'], 820.625)
        self.assertEqual(tracker['u']['192.0.2.2'], '999')

    def test_only_list_accepts_legacy_integer_strings(self):
        row = {'a': '1', 'b': 1.25, 'c': True, 'd': None, 'e': {}, 'f': 'invalid'}
        self.assertEqual(portal.recent_ip_entries(row, 1.5, 180), {'b': 1.25})
        self.assertEqual(portal.active_online_ips({'u': row}, 'u', 1.5, 180),
                         [{'ip': 'a', 'last_seen': 1}, {'ip': 'b', 'last_seen': 1}])

    def test_list_fields_are_stable_and_match_authentication(self):
        """缺 created_at 时每次都报 0，不是「此刻」；ip_limit=true 报 0（2026-11-04 修）。"""
        first = self.run_listing({'u': {'used_bytes': 0, 'ip_limit': True}}, {}, now=1000.5)[1]['users'][0]
        second = self.run_listing({'u': {'used_bytes': 0, 'ip_limit': True}}, {}, now=1002.5)[1]['users'][0]
        self.assertEqual(first['created_at'], second['created_at'])
        self.assertEqual(first['created_at'], 0)
        self.assertEqual(first['ip_limit'], 0)

    def test_corrupt_user_record_is_skipped_not_fatal(self):
        status, body = self.run_listing(
            {'good': {'used_bytes': 5}, 'bad': 'oops', 'none': None}, {})
        self.assertEqual(status, 200)
        self.assertEqual([u['user_id'] for u in body['users']], ['good'])

    def test_corrupt_tracker_does_not_break_listing(self):
        for tracker in ({'u': ['1.1.1.1']}, {'u': '1.1.1.1'}, {'u': None}, {'u': 5}, ['broken']):
            with self.subTest(tracker=tracker):
                status, body = self.run_listing({'u': {'used_bytes': 0}}, tracker)
                self.assertEqual(status, 200)
                self.assertEqual(body['users'][0]['online_ips'], [])

    def test_corrupt_tracker_values_are_skipped(self):
        now = int(time.time())
        status, body = self.run_listing(
            {'u': {'used_bytes': 0}},
            {'u': {'1.1.1.1': now, '2.2.2.2': True, '3.3.3.3': 'x', '4.4.4.4': now - 10**6}})
        self.assertEqual(status, 200)
        self.assertEqual([row['ip'] for row in body['users'][0]['online_ips']], ['1.1.1.1'])

    def test_whole_user_table_corrupt_returns_empty_list(self):
        for users in (['broken'], None, 'oops', 7):
            with self.subTest(users=users):
                status, body = self.run_listing(users, {})
                self.assertEqual(status, 200)
                self.assertEqual(body['users'], [])

    def test_healthy_rows_keep_both_field_names(self):
        now = int(time.time())
        status, body = self.run_listing(
            {'u': {'used_bytes': 7, 'limit_bytes': 9, 'status': 'active', 'ip_limit': 2}},
            {'u': {'1.1.1.1': now}})
        self.assertEqual(status, 200)
        row = body['users'][0]
        self.assertEqual((row['used_bytes'], row['traffic_used_bytes']), (7, 7))
        self.assertEqual((row['limit_bytes'], row['traffic_limit_bytes']), (9, 9))
        self.assertEqual(row['ip_limit'], 2)
        self.assertEqual(row['online_ips'][0]['ip'], '1.1.1.1')
        self.assertTrue(row['active'])


if __name__ == '__main__':
    unittest.main()
