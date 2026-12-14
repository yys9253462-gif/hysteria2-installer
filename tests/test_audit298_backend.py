"""本地账户、计量及请求兼容性回归。所有请求均使用合成数据。"""
import ast
import copy
from email.message import Message
import importlib.util
import io
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
import unittest
import urllib.error
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
import portal  # noqa: E402
from portal_handler_fixture import service_node  # noqa: E402
import test_user_route_groups as users  # noqa: E402


def closure(name, **env):
    ns = dict(vars(portal), **env)
    exec(compile(ast.Module(body=[service_node(name)], type_ignores=[]), '<serve>', 'exec'), ns)
    return ns[name]


class Accounting(unittest.TestCase):
    def test_reality_cannot_claim_hy2_slot(self):
        ips = [{'protocol': 'Hy2', 'ip': '192.0.2.1'},
               {'protocol': 'Reality', 'ip': '192.0.2.2'},
               {'protocol': 'VMess', 'ip': '192.0.2.3'}]
        row = {'ips': ips, 'hysteria_ok': True}
        meter = SimpleNamespace(current_live_snapshot=lambda: {'users': {'u': row}})
        live = closure('live_online_ips', usage_meter=meter)
        self.assertEqual(live('u'), {'192.0.2.1'})
        state = {}
        for turn in (5, 10, 15, 20):
            self.assertEqual(portal.plan_reality_iplimit(
                {'u': 1}, {'u': {'192.0.2.2'}}, {'u': live('u')}, state, turn),
                {'u': {'192.0.2.2'}})
        ips[:] = [{'ip': '192.0.2.4'}]  # 旧计量模块缺协议列
        self.assertEqual(live('u'), {'192.0.2.4'})
        row['hysteria_ok'] = False
        self.assertEqual(live('u'), set())

    def test_reality_snapshot_expiry_and_global_deny_use_separate_clocks(self):
        clock = SimpleNamespace(time=Mock(return_value=1000), monotonic=Mock(return_value=129))
        live = closure('reality_live_ips', time=clock, data_lock=threading.Lock(),
                       reality_ip_snapshot={'at': 100}, global_ip_deny={'u': {'blocked': 2000}},
                       reality_iplimit_state={'u': {'admitted': {'allowed': 1, 'blocked': 2}}})
        self.assertEqual(live('u'), {'allowed'})
        clock.time.return_value = 3000
        self.assertEqual(live('u'), {'allowed', 'blocked'})
        clock.monotonic.return_value = 130
        self.assertEqual(live('u'), set())

    def test_recreate_before_next_sample_resets_both_sources(self):
        spec = importlib.util.spec_from_file_location('core298', ROOT / 'usage-meter-core-20261007-v1.py')
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        state = {}
        data = {'usage_meter': state}

        def poll(n, tx):
            for name in ('hysteria', 'reality'):
                core.apply_sample(state, name, 'epoch', {'u': {'tx': tx, 'rx': 0}}, n, active_users={'u'})

        poll(1, 15)
        poll(2, 20)
        self.assertTrue(portal.drop_meter_totals(data, 'u'))
        previous = state['sources']
        original = copy.deepcopy(previous)
        portal.restore_meter_user(data, 'u')
        self.assertEqual(previous, original)
        portal.reconcile_meter_usage(data, 'u', 31)
        adjustment = copy.deepcopy(state['adjustments'])
        poll(3, 10**10)
        self.assertEqual(core.total_bytes(state, 'u'), 0)
        self.assertEqual(state['adjustments'], adjustment)
        poll(4, 10**10 + 128)
        self.assertEqual(core.total_bytes(state, 'u'), 256)

    def test_restore_clears_stale_kick_but_never_password_kick(self):
        f = users.UserRouteGroupTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.assertEqual(f.create(active=False)[0], 200)
        f.data['_pending_revocations'] = [users.UID, 'other']
        self.assertEqual(f.create(create_only=False, active=True)[0], 200)
        self.assertEqual(f.saved[-1]['_pending_revocations'], ['other'])
        f.data['_pending_revocations'].append(users.UID)
        f.data['_pending_password_kicks'] = [users.UID]
        self.assertEqual(f.create(create_only=False, active=True)[0], 200)
        self.assertIn(users.UID, f.saved[-1]['_pending_revocations'])

    def test_speed_read_takes_clock_after_lock(self):
        lock = threading.Lock()
        speeds = {'u': {'hysteria': (150, 4, 5)}}
        req = portal._make_traffic_query_routes(
            accounts=SimpleNamespace(users=lambda: {'u': {}}), data={}, data_lock=lock,
            SPEED_WINDOW_SECONDS=10, speed_tracker=speeds,
            usage_hot_summary=lambda uid: {}, usage_meter=None)()
        req.is_authenticated = lambda: True
        req.reply_json = lambda status, body: body
        with patch.object(portal.time, 'monotonic', side_effect=lambda: 151 if lock.locked() else 149):
            result = req._h_get_traffic_speed('traffic-speed')
        self.assertEqual((result['node_tx'], result['node_rx']), (4, 5))
        self.assertIn('u', speeds)


class Transport(unittest.TestCase):
    def test_heavy_claim_error_fails_closed_but_deadline_extension_is_optional(self):
        method = closure('_extend_deadline')
        server = Mock()
        req = SimpleNamespace(server=server, connection=object())
        server.claim_heavy.side_effect = RuntimeError()
        self.assertFalse(method(req, 10, heavy=True))
        server.extend_deadline.assert_not_called()
        server.claim_heavy.side_effect = None
        server.claim_heavy.return_value = True
        server.extend_deadline.side_effect = OSError()
        self.assertTrue(method(req, 10, heavy=True))

    def parse(self, body, extra=(), path='/test/login'):
        headers = Message()
        headers['Transfer-Encoding'] = 'Chunked'
        for key, value in extra:
            headers[key] = value
        self.request = SimpleNamespace(headers=headers, path=path, rfile=io.BytesIO(body))
        return portal._parse_request_body_length(headers, handler=self.request)

    def test_chunked_preserves_payload_and_discards_trailers(self):
        self.assertEqual(self.parse(b'2;x=1\r\nab\r\n1\r\nc\r\n0\r\nExtra: 1\r\n\r\n'),
                         (3, None, None))
        self.assertTrue(self.request.close_connection)
        self.assertEqual(self.request.rfile.read(), b'abc')
        self.assertEqual(self.request.headers.items(), [('Content-Length', '3')])

    def test_invalid_chunked_is_not_an_empty_write(self):
        for data in (b'', b'1\r\nx', b'2\nxy\r\n0\r\n\r\n', b'0\r\nHost: ignored\r\n\r\n',
                     b'+1\r\nx\r\n0\r\n\r\n', b'1\r\nxX\n0\r\n\r\n'):
            self.assertEqual(self.parse(data)[1], 400, data)
        self.assertEqual(self.parse(b'', [('Content-Length', '0')])[1], 400)
        self.assertEqual(self.parse(b'', [('Transfer-Encoding', 'chunked')])[1], 501)
        self.assertEqual(portal._parse_request_body_length({'Transfer-Encoding': ' '})[1], 400)
        self.assertEqual(self.parse(b'1001\r\n')[1], 413)
        self.assertEqual(self.parse(b'0;' + b'x'*4096 + b'\r\n\r\n')[1], 413)
        self.assertEqual(self.parse(b'100001\r\n', path='/api/v1/users/create')[1], 413)

    def test_malformed_host_or_origin_has_no_authority(self):
        self.assertIsNone(portal._parse_origin_tuple('https://[broken'))
        self.assertFalse(portal._host_is_ip_literal({'Host': '[broken'}))

    def test_inconclusive_probes_close_response(self):
        url = 'https://example.org/'
        for status in (302, 429, 503):
            stream = io.BytesIO(b'ignored')
            err = urllib.error.HTTPError(url, status, 'test', {}, stream)
            with patch.object(portal.urllib.request, 'urlopen', side_effect=err):
                with self.assertRaises(urllib.error.URLError) as caught:
                    portal._unlock_fetch(url)
            self.assertNotIsInstance(caught.exception, urllib.error.HTTPError)
            self.assertTrue(stream.closed)
