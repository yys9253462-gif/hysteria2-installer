"""渲染、安装与探测路径的协议契约。无系统服务或外部请求。"""
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class Egress(unittest.TestCase):
    def test_custom_acl_without_warp_and_orphaned_target(self):
        original = 'listen: :8443\noutbounds: # custom\n  - name: local1\n    type: direct\n'
        rules = [{'outbound': 'local1', 'domain': 'test.example'},
                 {'outbound': 'removed', 'domain': 'old.example'}, 'ignored.example']
        cfg = portal.build_warp_acl_config(original, False, rules)
        self.assertIn('sniff:\n  enable: true', cfg)
        self.assertIn('local1(suffix:test.example)', cfg)
        self.assertNotIn('warp_socks', cfg)
        self.assertNotIn('ignored.example', cfg)
        self.assertIn('direct(suffix:old.example)', cfg)
        self.assertEqual(portal.build_warp_acl_config(cfg, False, rules), cfg)
        self.assertEqual(portal.sanitize_outbound_name('x'*31+'-test'), 'x'*31)

    def test_empty_or_annotated_outbounds_header_preserves_single_list(self):
        for header in ('outbounds: []', 'outbounds: # existing', 'outbounds: [ ] # existing'):
            with self.subTest(header=header):
                cfg = portal.build_warp_acl_config(header + '\n', True, ['test.example'])
                self.assertEqual(cfg.count('outbounds:'), 1)
                self.assertEqual(cfg.count('name: warp_socks'), 1)
                self.assertEqual('# existing' in cfg, '#' in header)
                self.assertEqual(portal.build_warp_acl_config(cfg, True, ['test.example']), cfg)

    def test_reuse_only_on_same_account_and_endpoint(self):
        http = dict(type='http', url='http://u:fixture@example.org:80')
        socks = dict(type='socks5', addr='example.org:80', username='u', password='fixture')
        for entry, saved in [(dict(http, url='http://u:******@example.org:80'), http),
                             (dict(socks, password=''), socks)]:
            self.assertFalse(portal._outbound_credentials(entry, saved))
            self.assertEqual(entry, saved)
        for part in ('v:******@example.org:80', 'u:******@example.org:81', 'u:******@other.example:80'):
            entry = dict(http, url='http://' + part)
            self.assertTrue(portal._outbound_credentials(entry, http))
            self.assertNotIn('fixture', entry['url'])
        for part in ({'addr': 'example.org:81'}, {'addr': 'other.example:80'}, {'username': 'v'}):
            entry = dict(socks, password='', **part)
            self.assertTrue(portal._outbound_credentials(entry, socks))
            self.assertFalse(portal._outbound_credentials(entry, socks, clear=True))
            self.assertEqual(entry['password'], '')

    def test_suspended_reports_only_verified_saved_config(self):
        data = {'traffic_suspend': {'suspended': True, 'units': ['hysteria-server']}}
        req = portal._make_outbound_query_routes(
            data=data, data_lock=threading.Lock(), _ob_probe_sem=None)()
        req.is_authenticated = lambda: True
        req.reply_json = lambda status, body: body
        with tempfile.TemporaryDirectory() as d:
            conf = Path(d) / 'config.yaml'
            conf.write_text(portal.render_egress_config('listen: :8443\n', portal.routing_state(data)),
                            encoding='utf8')
            with patch.object(portal, 'Path', return_value=conf), patch.object(portal, '_hy2_config_loaded') as loaded:
                result = req._ob_list()
                self.assertTrue(result['suspended'])
                self.assertTrue(result['applied'])
                loaded.assert_not_called()
                data['egress_apply_error'] = 'failed'
                self.assertFalse(req._ob_list()['applied'])
                data.pop('egress_apply_error')
                conf.write_text('listen: :8443\n', encoding='utf8')
                self.assertFalse(req._ob_list()['applied'])

    def test_first_install_preserves_custom_rules_and_reinstall_respects_removal(self):
        custom = {'outbound': 'existing', 'domain': portal.DEFAULT_WARP_DOMAINS[0]}
        lock = threading.Lock()
        for installed in (False, True):
            data = {'warp_enabled': False, 'warp_rules': [custom]}

            def install(*args, **kwargs):
                self.assertFalse(lock.locked())
                return SimpleNamespace(returncode=0, stderr='WARP_EGRESS_PENDING')

            save = Mock(side_effect=lambda: self.assertTrue(lock.locked()))
            req = portal._make_warp_install_routes(
                data=data, data_lock=threading.Lock(), save_data=save,
                unit_suspended=lambda _: False, warp_apply_lock=threading.Lock(), egress_mutate_lock=lock)()
            req._extend_deadline = lambda *a, **kw: True
            req.is_authenticated = lambda: True
            req.reply_json = lambda status, body: self.fail(str(body))
            req._reply_with_warp_apply = lambda body: body
            with patch.object(portal, 'warp_backend_installed', return_value=installed), \
                    patch.object(portal.subprocess, 'run', side_effect=install), \
                    patch.object(portal, 'Path') as paths:
                paths.return_value.is_symlink.return_value = True
                self.assertIn('探测暂未通过', req._h_post_install_warp('/')['message'])
            save.assert_called_once()
            self.assertEqual(data['warp_rules'][0], custom)
            self.assertEqual(data['warp_rules'][1:], [] if installed else list(portal.DEFAULT_WARP_DOMAINS[1:]))

    def test_gost_legacy_command_still_requires_owner(self):
        with tempfile.TemporaryDirectory() as d:
            unit, marker = Path(d) / 'gost.service', Path(d) / '.hy2-gost-owned'
            unit.write_text('ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml\n', encoding='utf8')
            with patch.object(portal, 'Path', side_effect=lambda s: Path(d) / Path(s).name):
                self.assertFalse(portal.gost_owned())
                marker.touch()
                self.assertTrue(portal.gost_owned())
                unit.write_text('ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml.other\n', encoding='utf8')
                self.assertFalse(portal.gost_owned())


class Subscription(unittest.TestCase):
    def test_empty_secret_rejected_and_share_page_reads_each_config_once(self):
        readers = {f'_active_{name}_config': Mock(return_value=None)
                   for name in ('vmess', 'reality', 'vlessenc', 'anytls', 'tuic')}
        req = portal._make_subscription_routes(
            accounts=SimpleNamespace(users=lambda: {'u': {'password': 'sample'}}),
            data={}, data_lock=threading.Lock(), portal_path=Path('portal.json'), meta_path=Path('meta.json'),
            VALID_USER_ID_RE=portal.USER_ID_RE, _served_singbox_config=lambda *a: None,
            current_session_secret=lambda: '', ip_tracker={}, **readers)()
        req.reply = lambda status, *a, **kw: status
        req.path = '/u/u/?k=key'
        req.is_authenticated = lambda: False
        with patch.object(portal, 'user_view_key', return_value='key') as generate:
            self.assertEqual(req._route_share('u/u/', 't'), 403)
            generate.assert_not_called()
        req.is_authenticated = lambda: True
        with patch.object(portal, 'read_meta_file', return_value={'public_ip': '192.0.2.1'}), \
                patch.object(portal, 'artifacts', return_value=('uri', 'cfg', 'json')), \
                patch.object(portal, '_render_qr_svg_cached', return_value=('svg', 'ok')), \
                patch.object(portal, 'user_page_html', return_value='html'):
            self.assertEqual(req._route_share('u/u/', 't'), 200)
        for reader in readers.values():
            reader.assert_called_once()
