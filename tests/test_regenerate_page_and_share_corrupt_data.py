"""回归测试：regenerate_page 容忍损坏 ip_tracker 时间戳且锁内读 token；/u/<uid> 与 /user-config 容忍损坏 users 与非字符串节点身份。"""

import hashlib
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402
from portal_handler_fixture import bind_account_views  # noqa: E402


def _extract_regenerate_page(ns):
    src = (ROOT / 'portal.py').read_text(encoding='utf-8')
    start = src.index('    def regenerate_page():')
    end = src.index('    # 会话在服务端过期', start)
    lines = src[start:end].splitlines()
    dedented = '\n'.join(ln[4:] if ln.startswith('    ') else ln for ln in lines)
    bind_account_views(ns)
    exec(compile(dedented, '<regenerate_page>', 'exec'), ns)
    return ns['regenerate_page']


class RegeneratePageAndShareCorruptDataTests(unittest.TestCase):
    def test_regenerate_page_survives_corrupt_ip_tracker_timestamps_and_filters_future_clock(self):
        """ip_tracker 含非数字或未来时间戳时，regenerate_page 不得抛 TypeError，且过滤非法/未来项。"""
        now_ts = 1797000000.5
        data = {
            'token': 'tok_regen_1',
            'users': {'u1': {'password': 'p1', 'status': 'active'}},
        }
        ip_tracker = {
            'u1': {'1.1.1.1': 'bad-ts', '2.2.2.2': None, '3.3.3.3': now_ts + 3600, '4.4.4.4': now_ts - 0.125},
            'u_dead': {'5.5.5.5': 'bad-only'},
        }
        captured = {}

        def fake_page_html(m, uri, subscription, clash, sing, users=None, **kw):
            captured['subscription'] = subscription
            captured['users'] = users
            return '<html>ok</html>'

        ns = dict(
            portal.__dict__,
            data=data,
            data_lock=threading.RLock(),
            ip_tracker=ip_tracker,
            IP_TIMEOUT_SECONDS=120,
            meta_path=Path('/tmp/meta.json'),
            portal_path=Path('/tmp/portal.json'),
            session_secret='sec',
            read_meta_file=lambda _: {'public_ip': '198.51.100.1', 'listen_port': 443},
            artifacts=lambda m: ('hysteria2://u@h:443', 'clash', '{}'),
            read_access_file=lambda _: {'username': 'admin', 'password': 'pw'},
            resolve_subscription_port=lambda m: (8443, 'meta'),
            page_html=fake_page_html,
            qr_svg_for=lambda u: '<svg/>',
            save_data=mock.Mock(),
            hashlib=hashlib,
            time=mock.Mock(time=mock.Mock(return_value=now_ts)),
        )
        regen = _extract_regenerate_page(ns)
        regen()
        self.assertIn('/tok_regen_1/clash.yaml', captured['subscription'])
        self.assertEqual(list(captured['users']['u1']['online_ips'].keys()), ['4.4.4.4'])
        self.assertNotIn('u_dead', ip_tracker)
        self.assertEqual(ip_tracker['u1']['4.4.4.4'], now_ts - 0.125)
        # 对控制台的输出仍是整数秒，不能改成浮点时间戳。
        self.assertEqual(portal.active_online_ips({'u1': {'4.4.4.4': now_ts - 0.125}}, 'u1', now_ts, 120),
                         [{'ip': '4.4.4.4', 'last_seen': int(now_ts)}])

    def test_share_and_user_config_reject_bad_users_and_invalid_meta(self):
        import inspect
        lock = threading.RLock()
        data = {'users': None}
        factory = portal._make_subscription_routes
        args = {k: mock.Mock() for k in inspect.signature(factory).parameters}
        args.update(data=data, data_lock=lock, accounts=portal.AccountViews(data, lock, threading.RLock()),
                    VALID_USER_ID_RE=portal.USER_ID_RE, current_session_secret=lambda: 'fixture')
        handler = factory(**args)()
        handler.path = '/sample/user-config?user_id=sample'
        handler.is_authenticated = lambda: True
        handler.reply = handler.reply_json = lambda status, *_: status
        with mock.patch.object(portal, 'read_meta_file', return_value={'server_name': 7, 'public_ip': None}):
            for users, expected in ((None, 404), (['sample'], 404),
                                    ({'sample': {'password': 'test-credential', 'status': 'active'}}, 503)):
                data['users'] = users
                self.assertEqual(handler._route_share('u/sample/clash.yaml', 'sample'), expected)
                self.assertEqual(handler._route_user_config('user-config'), expected)


if __name__ == '__main__':
    unittest.main()
