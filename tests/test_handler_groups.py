"""使用实际处理组验证请求组装、同一进程下的实例隔离和锁作用域。"""
import inspect
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402
from portal_handler_fixture import handler_node  # noqa: E402


class HandlerGroupTests(unittest.TestCase):
    def bind(self, factory, **values):
        parameters = inspect.signature(factory).parameters
        self.assertFalse(values.keys() - parameters.keys())
        deps = {key: Mock(side_effect=AssertionError(f'unexpected call to {key}')) for key in parameters}
        deps.update(values)
        return factory(**deps)

    def test_user_groups_only_read_their_own_users_and_usage(self):
        def build(name, amount):
            data = {'users': {name: {'status': 'active', 'password': 'hidden'}}}
            lock = threading.Lock()

            def summary(uids):
                self.assertTrue(lock.locked())
                self.assertEqual(uids, [name])
                return [{'measured_bytes': amount}], [], {}

            routes = self.bind(portal._make_user_routes, data=data, data_lock=lock,
                               accounts=portal.AccountViews(data, lock, threading.RLock()),
                               usage_list_summaries=summary, ip_tracker={})
            view = routes()

            def reply(code, payload):
                self.assertFalse(lock.locked())
                self.assertEqual(code, 200)
                return payload

            view.reply_json = reply
            return data, view

        first, a = build('first', 123)
        _, b = build('second', 456)
        first['users']['first']['used_bytes'] = 100
        for view, name, measured, used in [(a, 'first', 123, 100), (b, 'second', 456, 0), (a, 'first', 123, 100)]:
            reply = view._route_users_list()
            self.assertEqual(reply['count'], 1)
            row = reply['users'][0]
            self.assertEqual((row['user_id'], row['measured_bytes'], row['used_bytes']), (name, measured, used))
            self.assertNotIn('password', row)

    def test_auth_groups_observe_rotation_without_leaking_between_instances(self):
        first = {'api_key': 'first'}
        a = self.bind(portal._make_session_routes, data=first, data_lock=threading.Lock())()
        b = self.bind(portal._make_session_routes, data={'api_key': 'second'}, data_lock=threading.Lock())()
        a.headers = b.headers = {'Authorization': 'Bearer first'}
        self.assertTrue(a.verify_api_key())
        self.assertFalse(b.verify_api_key())
        first['api_key'] = 'rotated'
        self.assertFalse(a.verify_api_key())
        a.headers = b.headers = {'Authorization': 'Bearer rotated'}
        self.assertTrue(a.verify_api_key())
        self.assertFalse(b.verify_api_key())

    def test_method_lookup_checks_real_composition(self):
        # 共享夹具沿实际基类加载；任何重名方法都必须失败而不能由继承顺序静默决定。
        for method in ('do_POST', 'do_GET', '_h_post_login', '_route_users_list', '_route_node_suspend',
                       '_h_post_do_upgrade', '_route_manage_xray_tls', '_route_manage_singbox',
                       '_route_share', '_ob_manage', '_h_get_proxy_services', '_h_get_awg_state', '_h_api_speedtest'):
            with self.subTest(method=method):
                self.assertEqual(handler_node(method).name, method)
