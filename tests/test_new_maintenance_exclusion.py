"""Nonblocking maintenance concurrency and release behavior without external programs."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, {
            'HY2_CORE_OPERATION_LOCK': str(self.root / '.core-operation.lock')}))
        self.slots = threading.BoundedSemaphore(4)
        self.server = SimpleNamespace(heavy_slots=self.slots, portal_directory=self.root)
        self.lock = threading.Lock()
        self.core = threading.Lock()
        self.run = Mock(return_value=(0, '', ''))
        self.data = {}
        stack.enter_context(patch.object(portal, 'core_operation_lock', self.core))
        self.listing = stack.enter_context(patch.object(portal, '_remote_root_shas', return_value={}))
        stack.enter_context(patch.object(portal, '_latest_core_version', return_value='2.0.1'))
        self.routes = portal._make_maintenance_routes(
            data=self.data, data_lock=threading.RLock(), save_data=Mock(),
            portal_path=self.root / 'portal.json', meta_path=self.root / 'meta.json',
            unit_suspended=lambda _: False, PORTAL_SELF=self.root / 'portal.py',
            _active_anytls_config=lambda: None, _active_tuic_config=lambda: None, _usage_runtime=None,
            awg_run=self.run, portal_upgrade_lock=self.lock, reality_apply_lock=threading.Lock(),
            usage_meter=None, usage_summary=lambda _: {})

    def request(self, target='portal'):
        h = self.routes()
        h.is_authenticated = lambda: True
        h.server = self.server
        h.reply_json = lambda status, payload: (status, payload)
        body = ('target=' + target).encode()
        h.headers = {'Content-Length': str(len(body))}
        h.rfile = io.BytesIO(body)
        h._extend_deadline = lambda seconds, heavy=False: True
        h.path = '/test/check-version'
        return h

    def test_concurrent_heavy_write_prevents_reboot_and_update_without_leaking_slots(self):
        with self.slots, self.slots, patch.object(portal.shutil, 'which', return_value='systemctl'), \
                patch.object(portal, 'verified_portal_update') as verify, \
                patch.object(portal.subprocess, 'Popen') as start:
            self.assertEqual(self.request()._h_post_reboot_server('/')[0], 409)
            self.assertEqual(self.request()._h_post_do_upgrade('/')[0], 409)
            verify.assert_not_called()
            start.assert_not_called()
            self.assertFalse(self.lock.locked())
            self.assertTrue(self.slots.acquire(False))
            self.assertTrue(self.slots.acquire(False))
            self.assertFalse(self.slots.acquire(False))
            self.slots.release()
            self.slots.release()

    @unittest.skipIf(portal.fcntl is None, 'needs POSIX file locks')
    def test_handoff_excludes_other_writers_until_child_closes_its_copy(self):
        inherited = []
        def handoff(*args, **kwargs):
            inherited.extend(os.dup(fd) for fd in kwargs['pass_fds'])
            self.assertFalse(self.slots.acquire(False))
        try:
            with self.slots, patch.object(portal.shutil, 'which', return_value='systemctl'), \
                    patch.object(portal.subprocess, 'Popen', side_effect=handoff):
                status, payload = self.request()._h_post_reboot_server('/')
                self.assertEqual(status, 200, payload)
            self.assertEqual(len(inherited), 2)
            self.assertFalse(portal._claim_heavy_slot(self.server))
            with self.assertRaisesRegex(RuntimeError, 'another core operation'):
                with portal.core_operation_file_lock(self.root):
                    self.fail('core lock was not handed off')
        finally:
            for fd in inherited:
                os.close(fd)
        self.assertTrue(portal._claim_heavy_slot(self.server))
        self.slots.release()

    def test_reality_online_try_lock_and_file_contention_return_conflict(self):
        (self.root / 'usage-meter-config.json').write_text(json.dumps(
            {'reality': {'address': '127.0.0.1:19997', 'binary': '/test/xray'}}))
        lock = Mock()
        lock.acquire.return_value = False
        with patch.object(portal, 'core_operation_lock', lock), self.lock, \
                patch.object(portal, 'core_operation_file_lock') as get_file:
            status, body = self.request('reality-online')._h_post_do_upgrade('/')
            self.assertEqual(status, 409, body)
            lock.acquire.assert_called_once_with(blocking=False)
            get_file.assert_not_called()
        with patch.object(portal, 'core_operation_file_lock',
                          side_effect=RuntimeError('another core operation is running')):
            status, body = self.request('reality-online')._h_post_do_upgrade('/')
            self.assertEqual(status, 409, body)
            self.assertFalse(self.core.locked())

    def test_awg_refresh_expires_repository_cache_and_leaves_core_cache_in_place(self):
        h = self.request('awg')
        with patch.object(portal, 'awg_installed', return_value=True), \
                patch.object(portal, 'ensure_awgctl', return_value=True), \
                patch.object(portal.subprocess, 'run', return_value=Mock(stdout='Version: v2.0.0')):
            for _ in range(2):
                self.assertEqual(h._h_get_check_version('')[0], 200)
            self.assertEqual(self.listing.call_count, 1)
            self.assertEqual(h._h_post_do_upgrade('/')[0], 200)
            self.assertEqual(h._h_get_check_version('')[0], 200)
            self.assertEqual(self.listing.call_count, 2)
            portal._latest_core_version.assert_called_once_with()

    def test_xray_removal_uses_the_portal_directory_state_and_runtime(self):
        h = self.request()
        with patch.object(portal, '_systemd_state', return_value='inactive') as state:
            self.assertEqual(h._core_users('xray'), [])
            self.data['reality_config'] = {'enabled': True}
            self.assertIn('VLESS-Reality', h._core_users('xray'))
            self.data.clear()
            state.return_value = 'active'
            self.assertTrue(h._core_users('xray'))
            state.return_value = 'inactive'
            (self.root / 'xray.json').write_text(json.dumps({'inbounds': [{'tag': portal.VMESS_INBOUND_TAG}]}))
            self.assertEqual(h._core_users('xray'), ['VMess'])


if __name__ == '__main__':
    unittest.main()
