"""真实路由与缓存的边界。仅替换服务状态、文件、命令与页面外壳。"""
import ast
from collections import OrderedDict
from pathlib import Path
import re
import subprocess
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal
from portal_handler_fixture import bind_account_views, handler_node


GOOD = '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>'
BAD = b'<svg><script>unsafe</script></svg>'
CASES = (
    ('share', '_route_share', ('u/demo/qr.svg', 'tok'), 10, 'share_qr_svg'),
    ('page', '_route_share', ('u/demo', 'tok'), 10, 'share_page_qr'),
    ('user', '_route_user_config', ('user-config',), 10, 'qr_svg'),
    ('awg', '_route_awg_file', ('awg-qr.svg',), 20, 'awg_qr'),
    ('proxy', '_manage_proxy_operation', ('create', {'port': 12456, 'username': 'demo', 'password': 'fixture'}), 3, 'qr_svg'),
    ('vmess', '_h_get_vmess_status', ('vmess-status',), 3, 'vmess_qr'),
    ('vlessenc', '_h_get_vlessenc_status', ('vlessenc-status',), 3, 'vlessenc_qr'),
    ('reality', '_h_get_reality_status', ('reality-status',), 3, 'reality_qr'),
    ('anytls', '_route_singbox_status', ('anytls',), 3, 'anytls_qr'),
    ('tuic', '_route_singbox_status', ('tuic',), 3, 'tuic_qr'),
)


class QrRouteContractTests(unittest.TestCase):
    def route(self, kind, method, args, runner, render):
        handler = SimpleNamespace(path='/fixture?name=client&user_id=demo',
            is_authenticated=lambda: True, _extend_deadline=lambda *_: True, _user_extra_links=lambda *a, **kw: [],
            reply=lambda status, body, *a, **kw: (status, (body.decode(), kw.get('extra_headers'))),
            reply_json=lambda status, payload: (status, payload))
        data = {'users': {'demo': {'password': 'fixture-only'}}, kind + '_config': {'uri': 'test://qr'}}
        ns = dict(vars(portal), data=data, data_lock=threading.RLock(),
            subprocess=SimpleNamespace(run=runner), _render_qr_svg_cached=render,
            Path=lambda *_: SimpleNamespace(exists=lambda: True), _read_xray_json=lambda *_: {},
            _systemd_state=lambda _: 'active', _singbox_version=lambda: (1, 12),
            managed_inbound_active=lambda *_: True, _active_reality_config=lambda: None,
            _active_vmess_config=lambda: None, _active_vlessenc_config=lambda: None,
            _active_anytls_config=lambda: {'port': 443}, _active_tuic_config=lambda: {'port': 443},
            _served_singbox_config=lambda *_: None, anytls_uri_for_user=lambda *a, **kw: 'test://anytls',
            tuic_uri_for_user=lambda *a, **kw: 'test://tuic', VALID_USER_ID_RE=portal.USER_ID_RE,
            VALID_AWG_NAME_RE=re.compile(r'^[a-z]+$'), awg_installed=lambda: True,
            ensure_awgctl=lambda: True, awg_peers=lambda: [{'name': 'client', 'endpoint': 'node.example'}],
            awg_endpoint_error=lambda _: '', awg_run=lambda *a, **kw: (0, 'test-only-config', ''),
            current_session_secret=lambda: 'test', meta_path=None, read_meta_file=lambda _: {'server_name': 'node.example'},
            artifacts=lambda *a, **kw: ('test://qr', '', ''), user_page_html=lambda *a, **kw: 'busy' if kw['qr_busy'] else a[9],
            gost_operation_lock=threading.Lock(), gost_owned=lambda: True, managed_reserved_ports=lambda *a, **kw: set(),
            _listening_ports=set, reload_gost=lambda: True, save_data=lambda: None, firewall_port=lambda *a, **kw: True)
        bind_account_views(ns)
        exec(compile(ast.Module(body=[handler_node(method)], type_ignores=[]), '<qr-route>', 'exec'), ns)

        def invoke():
            data['proxy_services'] = []
            status, value = ns[method](handler, *args)
            if kind in ('share', 'page', 'awg'):
                return status, *value
            if kind == 'proxy':
                return status, value['qr'], None
            return status, value.get('config', value)['qr_svg'], None
        return invoke

    def test_busy_filter_timeout_and_cached_retry(self):
        for kind, method, args, seconds, log_tag in CASES:
            with self.subTest(kind=kind), patch.object(portal, '_qr_svg_cache', OrderedDict()) as cache, \
                 patch.object(portal, '_share_qr_sem') as sem:
                runner = Mock(side_effect=[subprocess.TimeoutExpired('qrencode', seconds),
                                           SimpleNamespace(returncode=0, stdout=BAD),
                                           SimpleNamespace(returncode=0, stdout=GOOD.encode())])
                render = Mock(wraps=portal._render_qr_svg_cached)
                invoke = self.route(kind, method, args, runner, render)
                sem.acquire.return_value = False
                status, body, headers = invoke()
                if kind in ('share', 'awg'):
                    self.assertEqual(status, 429)
                    self.assertEqual(dict(headers)['Retry-After'], '2')
                else:
                    self.assertEqual((status, body), (200, 'busy' if kind == 'page' else ''))
                runner.assert_not_called()
                sem.acquire.assert_called_once_with(timeout=0.2)
                sem.acquire.return_value = True
                for _ in range(2):
                    status, body, _ = invoke()
                    self.assertEqual(status, 500 if kind == 'awg' else 200)
                    if kind == 'awg':
                        self.assertIn('下载配置', body)
                    else:
                        self.assertEqual(body, portal.QR_UNAVAILABLE_SVG if kind == 'share' else '')
                    self.assertFalse(cache)
                self.assertEqual(invoke()[:2], (200, GOOD))
                sem.acquire.return_value = False
                self.assertEqual(invoke()[:2], (200, GOOD))
                self.assertEqual(runner.call_count, 3)
                self.assertEqual(sem.release.call_count, 3)
                self.assertEqual(len(cache), 1)
                payload = render.call_args.args[0]
                render.assert_called_with(payload, timeout=seconds, acquire_timeout=0.2, log_tag=log_tag, run_fn=runner)
                runner.assert_called_with(['qrencode', '-t', 'SVG', '-o', '-'],
                                          input=payload.encode(), capture_output=True, timeout=seconds)
