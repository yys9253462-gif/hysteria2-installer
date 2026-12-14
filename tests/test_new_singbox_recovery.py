"""Check the actual AnyTLS/TUIC routes with isolated files and mocked service control."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class SingboxRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.ctx = contextlib.ExitStack()
        self.addCleanup(self.ctx.close)
        self.root = Path(self.ctx.enter_context(tempfile.TemporaryDirectory()))
        self.data = {'users': {}}
        self.save, self.refresh = Mock(), Mock()
        lock = threading.RLock()
        self.suspended = Mock(return_value=False)
        self.firewall = Mock(return_value=True)
        self.routes = portal._make_singbox_routes(
            accounts=portal.AccountViews(self.data, lock, threading.RLock()),
            data=self.data, data_lock=lock, save_data=self.save,
            portal_path=self.root / 'portal.json', meta_path=self.root / 'client_meta.json',
            regenerate_page=self.refresh, unit_suspended=self.suspended,
            close_protocol_port=self.firewall,
            _active_anytls_config=lambda: self.data.get('anytls_config'),
            _active_tuic_config=lambda: self.data.get('tuic_config'))
        self.commands = []
        self.events = []
        self.units = {}
        self.snap = {'active': 'inactive', 'enabled': 'not-found'}
        self.restore = Mock(return_value=True)
        self.ctx.enter_context(patch.multiple(
            portal, core_operation_lock=threading.Lock(), core_operation_file_lock=contextlib.nullcontext,
            read_meta_file=Mock(return_value={'server_name': 'synthetic.example'}),
            _singbox_version=Mock(return_value=portal.ANYTLS_MIN_SINGBOX),
            _systemd_state=Mock(return_value='inactive'), _systemd_service_snapshot=Mock(return_value=self.snap),
            _restore_systemd_service_state=self.restore, _singbox_pending_restart=set(),
            managed_reserved_ports=Mock(return_value=set()), _pick_reality_port=Mock(return_value=(2096, '')),
            pick_tuic_port=Mock(return_value=41001), build_anytls_config=Mock(return_value={}),
            build_tuic_config=Mock(return_value={}), apply_anytls_config=self.apply,
            _restore_systemd_unit_file=self.write_unit,
            Path=Mock(side_effect=lambda name: self.root / Path(name).name)))
        self.ctx.enter_context(patch.object(portal.subprocess, 'run', side_effect=self.run_service))

    def write_unit(self, path, body, mode):
        self.events.append(('write', body is not None))
        if body is not None:
            path.write_bytes(body)
        else:
            path.unlink()

    def apply(self, cfg, path, **kwargs):
        path.write_bytes(b'{}')

    def run_service(self, args, **kwargs):
        self.commands.append(args)
        if args[1:3] == ['disable', '--now']:
            self.events.append(('stop', (self.root / (args[3] + '.service')).is_file()))
        return Mock(returncode=0)

    def change(self, proto, action):
        h = self.routes()
        h._vmess_certificate = lambda *a: ('cert', 'key', 'synthetic.example')
        h.is_authenticated = lambda: True
        body = ('action=' + action).encode()
        h.headers = {'Content-Length': str(len(body))}
        h.rfile = io.BytesIO(body)
        h.reply_json = lambda status, payload: (status, payload)
        return getattr(h, '_h_post_manage_' + proto)('/test/')

    def test_first_activation_stops_new_unit_before_removing_its_file(self):
        self.save.side_effect = OSError('save failed')
        for name in ('anytls', 'tuic'):
            with self.subTest(name=name):
                self.events.clear()
                code, body = self.change(name, 'enable')
                self.assertEqual(code, 500)
                self.assertIn('save failed', body['error'])
                self.assertEqual(self.events, [('write', True), ('stop', True), ('write', False)])
                self.assertFalse((self.root / (name + '.json')).exists())
                self.assertNotIn(name + '_config', self.data)
                self.restore.assert_called_with('hy2-' + name, self.snap)

    def test_suspended_under_lock_rejects_both_protocols_without_writes(self):
        self.suspended.return_value = True
        for name in ('anytls', 'tuic'):
            with self.subTest(name=name):
                status, result = self.change(name, 'enable')
                self.assertEqual(status, 409, result)
                self.assertFalse(result['ok'])
        self.assertEqual(self.commands, [])
        self.assertEqual(self.events, [])
        self.save.assert_not_called()

    def test_port_cleanup_finishes_under_lock_before_refresh_and_pending_is_retired(self):
        for name in ('anytls', 'tuic'):
            with self.subTest(name=name):
                self.data[name + '_config'] = {'port': 2030, 'enabled': True}
                cfg = self.root / (name + '.json')
                cfg.write_bytes(b'{}')
                key = portal._singbox_pending_restart_key('hy2-' + name, cfg)
                portal._singbox_pending_restart.add(key)
                order = []
                protocol_lock = getattr(portal, name + '_apply_lock')
                self.firewall.side_effect = lambda *_: order.append(('close', protocol_lock.locked())) or True
                self.refresh.side_effect = lambda: order.append(('refresh', protocol_lock.locked()))
                code, result = self.change(name, 'disable')
                self.assertEqual(code, 200, result)
                self.assertEqual(order, [('close', True), ('refresh', False)])
                self.assertNotIn(key, portal._singbox_pending_restart)
                self.assertFalse(self.data[name + '_config']['enabled'])


if __name__ == '__main__':
    unittest.main()
