"""用真实请求处理方法核对鉴权、正文长度和不同客户端的响应契约。"""
import ast
import hashlib
import io
import sys
import threading
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
from portal_handler_fixture import handler_node  # noqa: E402


class PortalRequestContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        names = (
            'is_authenticated', 'verify_api_key', 'do_POST',
            '_h_post_manage_proxy', '_h_get_cores_status', '_h_post_manage_user',
            '_h_post_node_traffic_quota', '_h_post_manage_warp',
            '_parse_login_form_body', '_h_post_login',
        )
        namespace = dict(vars(portal))
        namespace.update(data_lock=threading.RLock(), verify_session=lambda cookie: False,
                         data={'auth_hash': hashlib.sha256(b'fixture').hexdigest(), 'api_key': 'test-api'})
        methods = {}
        module = ast.Module(body=[handler_node(n) for n in names], type_ignores=[])
        exec(compile(module, '<portal-request>', 'exec'), namespace, methods)
        cls.handler = type('Request', (), methods)

    def request(self, length, body=b'', auth='Basic fixture'):
        h = self.handler()
        h.headers = Message()
        h.headers['Content-Length'] = str(length)
        if auth:
            h.headers['Authorization'] = auth
        h.client_address = ('127.0.0.1', 12345)
        h.path = '/api/v1/unknown'
        h.rfile = Mock(wraps=io.BytesIO(body))
        # 真正的响应方法返回 None。拒绝后必须立即返回，不能再读正文或执行业务。
        h.reply = Mock(return_value=None)
        h.reply_json = Mock(return_value=None)
        h.record_failure = Mock()
        h.record_login_failure = Mock()
        h.record_api_auth_failure = Mock()
        h.record_auth_failure = Mock()
        h.login_rate_limited = Mock(return_value=False)
        h.auth_rate_limited = Mock(return_value=False)
        h.check_rate_limit = Mock(return_value=True)
        h._manage_proxy_operation = Mock(return_value=(200, {'ok': True}))
        return h

    def assert_rejected(self, h, code, message, *, plain=False):
        if plain:
            h.reply.assert_called_once_with(code, message.encode())
            h.reply_json.assert_not_called()
        else:
            h.reply_json.assert_called_once_with(code, {'ok': False, 'error': message})
            h.reply.assert_not_called()
        h.rfile.read.assert_not_called()
        h._manage_proxy_operation.assert_not_called()

    def test_web_auth_denial_counts_basic_failure_once_and_respects_lockout(self):
        for method in ('_h_post_manage_proxy', '_h_get_cores_status', '_h_post_manage_user'):
            plain = method == '_h_post_manage_user'
            for auth, limited in ((None, False), ('Basic wrong', False), ('Basic wrong', True)):
                with self.subTest(method=method, auth=auth, limited=limited):
                    h = self.request(1, auth=auth)
                    h.login_rate_limited.return_value = limited
                    getattr(h, method)('/test/')
                    if limited:
                        self.assert_rejected(h, 429, '尝试次数过多，请 10 分钟后再试', plain=plain)
                    else:
                        msg = '登录已失效，请刷新页面重新登录' if plain else 'Unauthorized'
                        self.assert_rejected(h, 401, msg, plain=plain)
                    self.assertEqual(h.record_failure.call_count, int(not limited))
                    self.assertEqual(h.record_login_failure.call_count, int(bool(auth) and not limited))

    def test_form_size_errors_preserve_status_and_response_format(self):
        for method, code, message in (
            ('_h_post_manage_proxy', 400, '请求体长度不合法'),
            ('_h_post_manage_user', 400, '请求体长度不合法'),
            ('_h_post_node_traffic_quota', 413, '请求体过大'),
            ('_h_post_manage_warp', 400, '请求体过大'),
        ):
            for length, status, msg in ((65537, code, message), ('00000000001', 413, '请求体过大')):
                with self.subTest(method=method, length=length):
                    h = self.request(length)
                    getattr(h, method)('/test/')
                    self.assert_rejected(h, status, msg, plain=method == '_h_post_manage_user')

    def test_valid_form_at_limit_runs_operation_once(self):
        h = self.request(65536, b'action=edit&name=x&'.ljust(65536, b'&'))
        h._h_post_manage_proxy('/test/')
        h.rfile.read.assert_called_once_with(65536)
        h._manage_proxy_operation.assert_called_once_with('edit', {'name': 'x'})
        h.reply_json.assert_called_once_with(200, {'ok': True})

    def test_login_rejects_invalid_length_with_gateway_header(self):
        for length, code, body in ((4097, 400, b'Bad request'), ('00000000001', 413, b'Payload too large')):
            with self.subTest(length=length):
                h = self.request(length)
                h._h_post_login('/test/')
                h.reply.assert_called_once_with(code, body, extra_headers=(('X-Login-Result', 'invalid_payload'),))
                h.reply_json.assert_not_called()
                h.rfile.read.assert_not_called()
                h.record_login_failure.assert_not_called()
        h = self.request(4096, b'username=demo&remember=1&'.ljust(4096, b'&'))
        self.assertEqual(h._parse_login_form_body(), (None, None, ('demo', '', True)))
        h.rfile.read.assert_called_once_with(4096)

    def test_rest_uses_api_auth_and_one_mib_dispatch_limit(self):
        h = self.request(1, auth=None)
        h.do_POST()
        self.assert_rejected(h, 401, 'Unauthorized API key')
        h.record_api_auth_failure.assert_called_once_with(False)
        h.record_failure.assert_not_called()
        limit = 1024 * 1024
        h = self.request(limit + 1, auth='Bearer test-api')
        h.do_POST()
        self.assert_rejected(h, 413, 'Request body exceeds 1 MiB')
        self.assertTrue(h.close_connection)
        h = self.request(limit, b'{}'.ljust(limit), auth='Bearer test-api')
        h.do_POST()
        h.rfile.read.assert_called_once_with(limit)
        h.reply_json.assert_called_once_with(404, {'ok': False, 'error': 'API endpoint not found'})

    def test_local_auth_oversize_is_an_application_denial(self):
        h = self.request(65537, auth=None)
        h.path = '/auth'
        h.do_POST()
        h.reply_json.assert_called_once_with(200, {'ok': False, 'msg': 'Bad auth request'})
        h.rfile.read.assert_not_called()
        h.record_auth_failure.assert_called_once_with()
        h.record_login_failure.assert_not_called()
