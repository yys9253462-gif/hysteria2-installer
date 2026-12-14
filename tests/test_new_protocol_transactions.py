"""Protocol ownership, snapshots and service transactions. No real systemd or network."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import portal  # noqa: E402
from test_managed_inbound_runtime import load_functions  # noqa: E402


class ManagedServiceTests(unittest.TestCase):
    def test_service_and_shared_binary_ownership_are_distinct(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            def unit(name):
                return root / Path(name).name
            a, t, upstream = (unit(k) for k in (portal.SINGBOX_ANYTLS_UNIT_PATH, portal.SINGBOX_TUIC_UNIT_PATH,
                                               portal.SINGBOX_UNIT_PATH))
            a.write_text(portal.ANYTLS_UNIT_CONTENT)
            t.write_text('[Service]\nExecStart=/usr/bin/foreign\n')
            upstream.write_text('[Service]\nExecStart=/usr/local/bin/sing-box run -c /tmp/other\n')
            self.assertTrue(portal.singbox_unit_foreign(a, t, upstream))
            self.assertTrue(portal._unit_owned_for_suspend(portal.ANYTLS_SERVICE, unit))
            self.assertFalse(portal._unit_owned_for_suspend(portal.TUIC_SERVICE, unit))
            with patch.object(portal, 'Path', side_effect=unit):
                portal._require_owned_singbox_units(portal.ANYTLS_SERVICE)
                with self.assertRaises(portal._ForeignUnitError):
                    portal._require_owned_singbox_units(portal.TUIC_SERVICE)
            t.write_text(portal.TUIC_UNIT_CONTENT)
            upstream.unlink()
            try:
                upstream.symlink_to('/dev/null')
            except OSError:
                return
            self.assertFalse(portal.singbox_unit_foreign(a, t, upstream))
            self.assertTrue(portal._unit_owned_for_suspend(portal.TUIC_SERVICE, unit))

    def test_pending_user_sync_only_consumes_after_the_service_recovers(self):
        with tempfile.TemporaryDirectory() as d, patch.object(portal, '_singbox_pending_restart', set()), \
                patch.object(portal, '_systemd_state', return_value='activating') as state:
            root = Path(d)
            path = root / portal.ANYTLS_CONFIG_NAME
            path.write_text(json.dumps({'inbounds': [{'tag': portal.ANYTLS_INBOUND_TAG, 'users': []}]}))
            data = {'anytls_config': {'enabled': True, 'secret': 'example'}, 'users': {'alice': {}}}
            applied = []
            def apply(cfg, file, restart):
                applied.append(restart)
                file.write_text(json.dumps(cfg))
            portal.sync_anytls_users(root, data, apply)
            self.assertEqual(applied, [False])
            self.assertFalse(portal._singbox_restart_due(root))
            state.return_value = 'active'
            self.assertFalse(portal._singbox_restart_due(root / 'unrelated'))
            self.assertTrue(portal._singbox_restart_due(root))
            portal.sync_anytls_users(root, data, apply)
            self.assertFalse(portal._singbox_restart_due(root))
            portal.sync_anytls_users(root, data, apply)
            self.assertEqual(applied, [False, True])

    def test_absent_unit_is_distinguished_from_failed_state_query(self):
        for load, expected in [('not-found', 'not-found'), ('loaded', ''), ('', '')]:
            with self.subTest(load=load), patch.object(portal.subprocess, 'run', side_effect=[
                    Mock(stdout='inactive'), Mock(stdout=''), Mock(stdout=load)]):
                snap = portal._systemd_service_snapshot(portal.ANYTLS_SERVICE)
                self.assertEqual(snap, {'active': 'inactive', 'enabled': expected})

    def test_suspended_xray_still_subscribes_only_existing_managed_inbounds(self):
        env, config = load_functions(state='inactive')
        env['unit_suspended'] = lambda service: service == 'xray'
        for label in ('reality', 'vmess', 'vlessenc'):
            self.assertEqual(env['_active_' + label + '_config']()['port'], 8443)
        config['inbounds'].pop()
        self.assertIsNone(env['_active_vlessenc_config']())
        env['data']['vmess_config']['enabled'] = False
        self.assertIsNone(env['_active_vmess_config']())
        self.assertFalse(env['managed_inbound_active'](config, env['REALITY_INBOUND_TAG']))

    def test_empty_inbound_reuses_only_its_own_random_placeholder(self):
        for builder in (portal.vmess_clients, portal.vlessenc_clients, portal.reality_clients):
            with self.subTest(builder=builder.__name__):
                first = builder({'users': {}})
                desired = builder({'users': {}})
                self.assertEqual(portal._stable_xray_clients(first, desired), first)
                for invalid in ([dict(first[0], email='former')], [dict(first[0], id='garbage')], []):
                    self.assertEqual(portal._stable_xray_clients(invalid, desired), desired)
                self.assertNotIn('flow', first[0]) if builder != portal.reality_clients else self.assertIn('flow', first[0])


class SharedXrayTests(unittest.TestCase):
    def setUp(self):
        self.data = {'users': {}}
        self.lock = threading.RLock()
        self.save, self.close, self.regen = Mock(), Mock(return_value=True), Mock()
        self.protocol_lock = threading.Lock()
        self.routes = portal._make_xray_routes(
            accounts=portal.AccountViews(self.data, self.lock, threading.RLock()),
            data=self.data, data_lock=self.lock, save_data=self.save, portal_path=Path('/unused/portal.json'),
            meta_path=Path('/unused/meta.json'), regenerate_page=self.regen, unit_suspended=lambda _: False,
            close_protocol_port=self.close, reality_apply_lock=self.protocol_lock)
        self.read = Mock()
        self.apply = Mock()
        self.svc = Mock(return_value='inactive')
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.multiple(
            portal, core_operation_file_lock=contextlib.nullcontext, core_operation_lock=threading.Lock(),
            _require_owned_xray_unit=Mock(), _read_xray_json=self.read, _systemd_state=self.svc,
            apply_xray_config_transaction=self.apply))

    def disable(self, name):
        h = self.routes()
        h.reply_json = lambda status, out: (status, out)
        h.rfile = io.BytesIO(b'action=disable')
        h.headers = {'Content-Length': '14'}
        h.is_authenticated = lambda: True
        return getattr(h, '_h_post_manage_' + name)('/test/')

    def test_strict_lock_reread_and_absent_inbound_do_not_publish_stale_content(self):
        for name, tag in [('vmess', portal.VMESS_INBOUND_TAG), ('vlessenc', portal.VLESSENC_INBOUND_TAG),
                          ('reality', portal.REALITY_INBOUND_TAG)]:
            for second, want in ((None, 500), ({'inbounds': []}, 200)):
                with self.subTest(name=name, second=second):
                    self.data[name + '_config'] = {'enabled': True, 'port': 1234}
                    self.read.side_effect = [{'inbounds': [{'port': 1234, 'tag': tag}]}, second]
                    status, body = self.disable(name)
                    self.assertEqual(status, want, body)
                    self.assertTrue(self.read.call_args.kwargs['strict'])
                    self.assertEqual(self.data[name + '_config']['enabled'], want != 200)
                    self.apply.assert_not_called()
                    self.close.assert_not_called()

    def test_disable_respects_live_port_and_does_not_activate_disabled_service(self):
        for name, tag in [('vmess', portal.VMESS_INBOUND_TAG), ('vlessenc', portal.VLESSENC_INBOUND_TAG),
                          ('reality', portal.REALITY_INBOUND_TAG)]:
            with self.subTest(name=name):
                self.data[name + '_config'] = {'enabled': True, 'port': 1234}
                self.read.side_effect = [{'inbounds': [{'port': port, 'tag': tag}]} for port in (1234, 5678)]
                status, body = self.disable(name)
                self.assertEqual(status, 200, body)
                self.assertFalse(self.apply.call_args.kwargs['restart'])
                self.assertFalse(self.apply.call_args.kwargs['enable'])
                self.close.assert_called_with(5678, 'tcp', name + '_config')

    def test_xray_service_restore_is_not_skipped_on_rollback_io_failure(self):
        before = dict(active='inactive', enabled='disabled')
        restore = Mock(return_value=True)
        with self.assertRaisesRegex(OSError, 'write failure'):
            with portal._restore_xray_after_rollback('Reality', before, restore):
                raise OSError('write failure')
        restore.assert_called_once_with('xray', before)

    def test_install_refreshes_page_after_successful_sync_and_service_check(self):
        h = self.routes()
        h.is_authenticated = lambda: True
        h._extend_deadline = Mock(return_value=True)
        h.reply_json = lambda status, out: (status, out)
        h._generate_and_apply_reality = Mock()
        h._sync_reality_clients = Mock(return_value=True)
        with patch.multiple(portal, acquire_core_operation_lock=Mock(return_value=90),
                            xray_unit_foreign=Mock(return_value=False), write_xray_unit=Mock(),
                            install_xray_binary=Mock(return_value=(True, ''))), \
                patch.object(portal.subprocess, 'run', return_value=Mock(returncode=0, stdout='active')), \
                patch.object(portal.time, 'sleep'), patch.object(portal.os, 'close'):
            status, payload = h._h_post_install_xray('/test/')
            self.assertEqual(status, 200, payload)
            self.regen.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
