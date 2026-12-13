"""Behavior at the boundaries between node, maintenance and proxy route groups."""
import inspect
import io
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


def bind(factory, data, **overrides):
    lock = threading.RLock()
    deps = {key: Mock(side_effect=AssertionError('unexpected call: ' + key))
            for key in inspect.signature(factory).parameters}
    deps.update(data=data, data_lock=lock)
    if 'accounts' in deps:
        deps['accounts'] = portal.AccountViews(data, lock, threading.RLock())
    deps.update(overrides)
    h = factory(**deps)()
    h.path = '/fixture/check-version'
    h.reply_json = Mock(side_effect=lambda status, body: (status, body))
    h.is_authenticated = Mock(return_value=True)
    h._extend_deadline = Mock(return_value=True)
    return h


class OperationalRouteTests(unittest.TestCase):
    def test_upgrade_invalidates_only_its_own_core_cache(self):
        """A real upgrade worker and version reader must refer to the same cache."""
        def instance(state):
            return bind(portal._make_maintenance_routes, state, save_data=Mock(),
                        portal_upgrade_lock=threading.Lock(), PORTAL_SELF=Path('/fixture/portal.py'),
                        usage_meter=None, usage_summary=lambda _: {})

        def read(h):
            result = h._h_get_check_version('check-version')
            self.assertEqual(result[0], 200)
            return result[1]['core_latest']

        state = {}
        with patch.object(portal, '_latest_core_version', side_effect=['2.0.1', '2.0.2', '2.0.3']), \
                patch.object(portal, '_remote_root_shas', return_value={}) as listing, \
                patch.object(portal, '_local_blob_sha', return_value='a' * 40), \
                patch.object(portal.subprocess, 'run', return_value=SimpleNamespace(stdout='Version: v2.0.0')), \
                patch.object(portal, 'upgrade_core_binary', return_value={'version': '2.0.1'}), \
                patch.object(portal.threading, 'Thread',
                             side_effect=lambda target, daemon: SimpleNamespace(start=target)):
            first, second = instance(state), instance({})
            self.assertEqual((read(first), read(second)), ('2.0.1', '2.0.2'))
            body = b'target=core'
            first.rfile = io.BytesIO(body)
            first.headers = {'Content-Length': str(len(body))}
            first._h_post_do_upgrade('/fixture/')
            self.assertEqual(state['core_upgrade']['state'], 'completed')
            self.assertEqual((read(first), read(second)), ('2.0.3', '2.0.2'))
            self.assertEqual(listing.call_count, 2)

    def test_suspension_and_read_only_quota_see_the_same_node(self):
        state = {'users': {}}

        def update(suspended, *, reason):
            state['traffic_suspend'] = dict(suspended=suspended, reasons=[reason], units=[])
            return state['traffic_suspend'], {}

        change = Mock(side_effect=update)
        current = bind(portal._make_node_routes, state, set_traffic_suspension=change)
        independent = bind(portal._make_node_routes, {'users': {}})
        self.assertEqual(current._route_node_suspend({'suspended': 1})[0], 400)
        change.assert_not_called()
        self.assertEqual(current._route_node_suspend({'suspended': True})[0], 200)
        change.assert_called_once_with(True, reason='controller')
        with patch.object(portal, 'node_traffic_counters', return_value={}):
            for handler, suspended in [(current, True), (independent, False)]:
                code, result = handler._h_get_node_traffic_quota('node-traffic-quota')
                self.assertEqual(code, 200)
                self.assertIs(result['quota']['suspended'], suspended)

    def test_proxy_views_keep_separate_ipv6_formats_and_snapshots(self):
        state = {'proxy_services': [{'name': 'first', 'port': 4001}]}
        handler = bind(portal._make_proxy_routes, state, meta_path=Path('/fixture/meta.json'))
        with patch.object(portal, 'read_meta_file', return_value={'public_ip': '2001:db8::1'}), \
                patch.object(portal, 'gost_status', return_value=False), \
                patch.object(portal, 'Path') as path:
            path.return_value.exists.return_value = False
            handler.is_authenticated.return_value = False
            handler.record_failure = Mock()
            self.assertEqual(handler._h_get_proxy_services('proxy-services')[0], 401)
            path.assert_not_called()
            handler.is_authenticated.return_value = True
            status, api = handler._route_proxy_list()
            self.assertEqual((status, api['count'], api['host']), (200, 1, '2001:db8::1'))
            code, web = handler._h_get_proxy_services('proxy-services')
            self.assertEqual((code, web['host']), (200, '[2001:db8::1]'))
            self.assertNotIn('count', web)
        state['proxy_services'][0]['port'] = 4002
        self.assertEqual(api['services'][0]['port'], 4001)
        self.assertEqual(web['services'][0]['port'], 4001)


if __name__ == '__main__':
    unittest.main()
