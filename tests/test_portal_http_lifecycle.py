"""在回环接口运行真实连接和分发逻辑，不加载节点配置或启动协议。"""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import inspect
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


def bind(self_signed):
    def unexpected(*args, **kwargs):
        raise AssertionError('健康检查不应调用业务处理器')

    factory = portal._make_http_dispatch
    dispatch = factory(**{k: unexpected for k in inspect.signature(factory).parameters})
    transport = portal._make_http_transport(_is_self_signed_cert=lambda: self_signed)

    class Handler(dispatch, transport, BaseHTTPRequestHandler):
        pass

    return portal._bind_portal_server(0, Handler)


class PortalLifecycleTests(unittest.TestCase):
    def test_server_instances_isolate_headers_and_limits_and_close_watchdogs(self):
        servers = []
        jobs = []
        try:
            for self_signed in (True, False):
                server = bind(self_signed)
                servers.append(server)
                worker = threading.Thread(target=portal._run_portal_server,
                                          args=(server, mock.Mock()), daemon=True)
                worker.start()
                jobs.append(worker)
            first, second = servers
            for key in ('auth_limiter', 'login_failures', 'api_failure_limiter', 'web_failure_limiter'):
                self.assertIsNot(getattr(first, key), getattr(second, key))
            for instance in (first, second, first):
                for method in ('GET', 'HEAD'):
                    client = HTTPConnection(*instance.server_address, timeout=3)
                    try:
                        client.request(method, '/api/health', headers={
                            'Host': 'fixture.example.org', 'X-Forwarded-Proto': 'https'})
                        response = client.getresponse()
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.getheader('Connection'), 'close')
                        self.assertEqual(response.getheader('Strict-Transport-Security'),
                                         'max-age=31536000' if instance is second else None)
                        self.assertTrue(response.getheader('Permissions-Policy'))
                        body = response.read()
                        if method == 'GET':
                            self.assertEqual(json.loads(body), {'ok': True})
                            length = response.getheader('Content-Length')
                        else:
                            self.assertEqual(body, b'')
                            self.assertEqual(response.getheader('Content-Length'), length)
                    finally:
                        client.close()
        finally:
            for server in servers:
                server.shutdown()
            for job in jobs:
                job.join(3)
            for server in servers:
                server.server_close()
        self.assertFalse(any(job.is_alive() for job in jobs))
        self.assertFalse(any(server._watchdog.is_alive() for server in servers))

    def test_failed_bind_keeps_the_original_error(self):
        with mock.patch.object(portal.ThreadingHTTPServer, 'server_bind', side_effect=OSError('busy')):
            with self.assertRaisesRegex(OSError, 'busy'):
                bind(True)

    def test_startup_isolates_sync_failures_and_snapshots(self):
        data = {'users': {'example': {'used_bytes': 42}}}
        lock = threading.Lock()

        def fail(root, snapshot):
            self.assertFalse(lock.locked())
            snapshot['users'].clear()
            raise OSError('unavailable')

        with mock.patch.object(portal, 'recover_xray_service_on_start', side_effect=OSError('offline')), \
             mock.patch.object(portal, 'sync_anytls_users', side_effect=fail) as first, \
             mock.patch.object(portal, 'sync_tuic_users', return_value=False) as second:
            path = Path('/fixture/portal.json')
            portal._sync_startup_protocols(data, lock, path, mock.Mock(), mock.Mock())
            first.assert_called_once()
            second.assert_called_once_with(path.parent, data)
            self.assertIn('example', data['users'])
