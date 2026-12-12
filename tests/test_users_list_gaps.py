"""users/list 不再给每个用户复制节点级 measurement_gaps（2026-10-28）。

gaps 是整台节点共用的计量缺口（最多 100 条）。原来每个用户各带一份，
53 个用户的节点 users/list 达 628 KB，被控制台 256 KiB 读取上限截断。
现在每个用户只带 measurement_gap_count，完整列表在信封里出现一次。
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_round2_fixes import PortalServer  # noqa: E402


class UsersListGapsTest(PortalServer):
    def api(self, path, payload=None):
        status, body = self.request('/api/v1/' + path, payload,
                                    {'Authorization': 'Bearer ' + self.data['api_key']})
        return status, json.loads(body)

    def test_gaps_once_in_envelope_not_per_user(self):
        for uid in ('gaps_a', 'gaps_b'):
            status, body = self.api('users/create', {'user_id': uid, 'duration_days': 30})
            self.assertEqual(status, 200, body)
        status, body = self.api('users/list')
        self.assertEqual(status, 200, body)
        self.assertIsInstance(body.get('measurement_gaps'), list, '信封里必须有节点级 measurement_gaps')
        users = {u['user_id']: u for u in body['users']}
        for uid in ('gaps_a', 'gaps_b'):
            self.assertNotIn('measurement_gaps', users[uid], '用户里不能再复制整份 gaps')
            self.assertEqual(users[uid]['measurement_gap_count'], len(body['measurement_gaps']))


    def test_both_users_list_handlers_use_list_summary(self):
        # 真实 GET/POST 均应返回同一份信封字段，不能重复到每个账号上。
        for payload in (None, {}):
            with self.subTest(payload=payload):
                status, body = self.api('users/list', payload)
                self.assertEqual(status, 200, body)
                self.assertIn('measurement_gaps', body)
                self.assertIn('measurement_sources', body)
                self.assertEqual(body['count'], len(body['users']))
                self.assertGreater(body['count'], 0)
                for user in body['users']:
                    self.assertNotIn('measurement_gaps', user)
                    self.assertNotIn('measurement_sources', user)
                    self.assertEqual(user['measurement_gap_count'], len(body['measurement_gaps']))


if __name__ == '__main__':
    unittest.main()
