"""回归测试：分享页脏身份防回落 localhost、提前 404、user-config 有限到期与备注清洗、extra_links SVG/标签防护与非字典 uinfo 容错。"""

import ast
from collections import OrderedDict
import json
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
from portal_handler_fixture import handler_node, with_routes  # noqa: E402


def _extract_do_get(extra_ns):
    ns = dict(portal.__dict__, VALID_USER_ID_RE=portal.USER_ID_RE,
              _log_ignored=lambda *a, **kw: None)
    ns.update(extra_ns)
    method = handler_node('do_GET')
    exec(compile(ast.Module(body=[method], type_ignores=[]), '<do_GET>', 'exec'), ns)
    return with_routes(ns['do_GET'], ns)


class _FakeGetHandler:
    def __init__(self, path, authed=True):
        self.path = path
        self.headers = {}
        self._authed = authed
        self.resp = None

    def is_authenticated(self):
        return self._authed

    def check_rate_limit(self, bucket='web'):
        return True

    def record_failure(self):
        pass

    def _extend_deadline(self, seconds, heavy=False):
        return True

    def _user_extra_links(self, uid, pub, with_qr=False, *, protocols=None):
        return []

    def reply(self, code, body, ctype='text/plain', extra_headers=()):
        self.resp = (code, body, ctype, extra_headers)
        return self.resp

    def reply_json(self, code, payload):
        self.resp = (code, payload)
        return self.resp


class SharePageUserConfigIdentitySvgAndFiniteExpiryGuardsTests(unittest.TestCase):
    def test_corrupt_user_table_stops_both_routes_before_meta_or_artifacts(self):
        for users in (['broken'], {'u1': 7}):
            for path in ('/tok1/u/u1', '/tok1/user-config?user_id=u1'):
                with self.subTest(users=users, path=path):
                    read = Mock(side_effect=AssertionError('损坏用户不应构造连接配置'))
                    get = _extract_do_get({
                        'data': {'token': 'tok1', 'users': users},
                        'data_lock': threading.Lock(), 'session_secret': 'sec',
                        'read_meta_file': read, 'artifacts': read, 'meta_path': Path('unused'),
                    })
                    handler = _FakeGetHandler(path)
                    get(handler)
                    self.assertEqual(handler.resp[0], 404)
                    read.assert_not_called()

    def test_share_failure_counted_once_for_missing_user_and_invalid_key(self):
        get = _extract_do_get({
            'data': {'token': 'tok1', 'users': {'u1': {'status': 'active', 'password': 'pw1'}}},
            'data_lock': threading.Lock(), 'session_secret': 'sec',
        })
        for path in ('/tok1/u/u1?k=invalid', '/tok1/u/missing?k=invalid', '/tok1/u/u1?k=%E6%B5%8B'):
            with self.subTest(path=path):
                handler = _FakeGetHandler(path, authed=False)
                handler.record_failure = Mock()
                get(handler)
                self.assertEqual(handler.resp[:2], (403, b'Access denied: invalid key'))
                handler.record_failure.assert_called_once_with()

    def test_share_route_rejects_control_char_meta_identity_instead_of_localhost(self):
        """u/<uid> 面对仅含控制字符/空白的损坏 server_name/public_ip 必须返回 503，不得回落 localhost。"""
        data = {'token': 'tok1', 'users': {'u1': {'password': 'pw1', 'status': 'active', 'view_nonce': 'n1'}}}
        fn = _extract_do_get({
            'data': data,
            'data_lock': threading.Lock(),
            'session_secret': 'sec',
            'meta_path': Path('/tmp/meta.json'),
            'read_meta_file': lambda p: {'server_name': 'bad\nhost', 'public_ip': '1.2.3.4\r\nevil', 'listen_port': 443},
            '_active_reality_config': lambda: None,
            '_active_vmess_config': lambda: None,
            '_active_vlessenc_config': lambda: None,
            '_active_anytls_config': lambda: None,
            '_active_tuic_config': lambda: None,
            '_served_singbox_config': lambda cfg, svc: None,
            'subprocess': SimpleNamespace(run=lambda *a, **kw: SimpleNamespace(stdout=b'<svg></svg>', returncode=0)),
        })
        h = _FakeGetHandler('/tok1/u/u1', authed=True)
        fn(h)
        self.assertEqual(h.resp[0], 503, f'脏身份应被拒返回 503，实际: {h.resp[0]}')

    def test_share_route_unknown_subfile_returns_404_before_artifacts(self):
        """u/<uid>/unknown 必须在调用 artifacts 之前直接返回 404。"""
        called = []
        data = {'token': 'tok1', 'users': {'u1': {'password': 'pw1', 'status': 'active', 'view_nonce': 'n1'}}}
        fn = _extract_do_get({
            'data': data,
            'data_lock': threading.Lock(),
            'session_secret': 'sec',
            'meta_path': Path('/tmp/meta.json'),
            'read_meta_file': lambda p: (called.append('meta') or {'server_name': 'vpn.example.com'}),
        })
        h = _FakeGetHandler('/tok1/u/u1/not-a-file', authed=True)
        fn(h)
        self.assertEqual(h.resp[0], 404)
        self.assertEqual(called, [], '非法子路径不应浪费读取 meta 与构建 artifacts')

    def test_user_config_sanitizes_non_finite_expiry_corrupt_note_and_script_svg(self):
        """user-config 必须拦截 NaN/Inf expires_at 防写出非法 JSON，清洗非字符串 note，并拦截含 <script 的 SVG。"""
        data = {
            'token': 'tok1',
            'users': {
                'u1': {
                    'password': 'pw1',
                    'status': 'active',
                    'expires_at': float('inf'),
                    'note': ['bad', 123],
                }
            },
        }
        qrencode = Mock(return_value=SimpleNamespace(
            returncode=0, stdout=b'<svg><script>alert(1)</script></svg>'))
        fn = _extract_do_get({
            'data': data,
            'data_lock': threading.Lock(),
            'session_secret': 'sec',
            'meta_path': Path('/tmp/meta.json'),
            'read_meta_file': lambda p: {'server_name': 'vpn.example.com', 'public_ip': '1.2.3.4', 'listen_port': 443},
            '_active_reality_config': lambda: None,
            '_active_vmess_config': lambda: None,
            '_active_vlessenc_config': lambda: None,
            '_active_anytls_config': lambda: None,
            '_active_tuic_config': lambda: None,
            '_served_singbox_config': lambda cfg, svc: None,
            'subprocess': SimpleNamespace(run=qrencode),
        })
        h = _FakeGetHandler('/tok1/user-config?user_id=u1', authed=True)
        # 使用真实统一缓存入口，隔离其他用例的缓存命中。
        with patch.object(portal, '_qr_svg_cache', OrderedDict()) as cache:
            fn(h)
            self.assertFalse(cache)
        qrencode.assert_called_once()
        status, payload = h.resp
        self.assertEqual(status, 200)
        # 严格 allow_nan=False 必须能正常序列化
        json.dumps(payload, allow_nan=False)
        self.assertIsNone(payload['expires_at'])
        self.assertEqual(payload['note'], '')
        self.assertEqual(payload['qr_svg'], '')

    def test_extra_link_boxes_and_user_page_html_tolerate_corrupt_inputs_and_block_script_svg(self):
        """_extra_link_boxes 须过滤非字符串标签与含 <script 的 SVG；user_page_html 须容错非字典 uinfo。"""
        out = portal._extra_link_boxes([
            (123, 'vless://bad-label', '<svg></svg>'),
            ('Reality', 'vless://ok', '<svg><script>x</script></svg>'),
        ])
        self.assertNotIn('<script>', out)
        self.assertIn('vless://ok', out)

        page = portal.user_page_html(
            'vpn.example.com', 'vpn.example.com', 443, 'QUIC', 'u1', None,
            'hysteria2://pw@vpn.example.com:443', '{}', '{}', '', 'tok1', 'k1'
        )
        self.assertIn('vpn.example.com', page)


if __name__ == '__main__':
    unittest.main()
