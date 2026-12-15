"""维护期间的账户准入与同步代际，不接触真实服务。"""
import contextlib
import os
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import portal  # noqa: E402
import test_user_route_groups as users  # noqa: E402
import test_new_maintenance_exclusion as operations  # noqa: E402


class MaintenanceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.op = operations.MaintenanceTests()
        self.op.setUp()
        self.addCleanup(self.op.doCleanups)
        self.root = self.op.root
        server = self.server = portal.ThreadingHTTPServer.__new__(portal.ThreadingHTTPServer)
        server.portal_directory = self.root
        server.heavy_slots = self.op.slots
        server.deadline_lock = threading.Lock()
        server._writes = set()
        server._publishing = server._handoff = False
        self.req = self.op.request()
        self.req.server = server

    @unittest.skipIf(portal.fcntl is None, 'requires POSIX file locks')
    def test_validation_allows_renewal_but_release_gate_rejects_inflight_writes(self):
        f = users.UserRouteGroupTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.assertEqual(f.create()[0], 200)

        def sync(**kwargs):
            with portal.core_operation_file_lock(self.root):
                return True

        f.sync.side_effect = sync

        @contextlib.contextmanager
        def checking(*args):
            self.assertTrue(self.server.claim_write('concurrent'))
            code, r = f.request()._route_users_renew(
                {'user_id': users.UID, 'extend_days': 2, 'add_traffic_gb': 1}, users.NOW)
            self.assertEqual(code, 200)
            self.assertEqual(r['expires_at'], users.NOW + 3*86400)
            yield 'a'*40, iter([('portal.py', b'new')])

        with self.op.slots, patch.object(portal, 'verified_portal_update', checking), \
                patch.object(portal, 'portal_update_restart_prefix', return_value=[]), \
                patch.object(portal, 'portal_start_update') as handoff:
            code, _ = self.req._h_post_do_upgrade('/')
            self.assertEqual(code, 409)
            handoff.assert_not_called()
            self.assertFalse((self.root / 'portal.py').exists())
        self.assertEqual(f.data['users'][users.UID]['limit_bytes'], users.GIB*2)

    @unittest.skipIf(portal.fcntl is None, 'requires POSIX file locks')
    def test_handoff_blocks_writes_until_last_descriptor_closes(self):
        fds = []
        try:
            with self.op.slots, portal._exclusive_maintenance(
                    self.req, self.root, portal.portal_update_process_lock, self.op.lock) as (fd, reserve):
                reserve()
                self.assertFalse(self.server.claim_write('late'))
                fds.append(os.dup(fd))
            self.assertFalse(self.server.claim_write('later'))
        finally:
            for fd in fds:
                os.close(fd)
        self.assertTrue(self.server.claim_write('after'))

    def test_retry_ack_preserves_newer_request_and_restores_on_storage_error(self):
        data = {'users': {'one': {'_renew_sync_pending': 'a'}, 'two': {'_renew_sync_pending': 'c'}}}
        ack = lambda save: portal._acknowledge_renewals(  # noqa: E731
            data, threading.RLock(), threading.RLock(), save, {'one': 'a', 'two': 'b'})
        with self.assertRaises(OSError):
            ack(Mock(side_effect=OSError('storage')))
        self.assertEqual(data['users']['one']['_renew_sync_pending'], 'a')
        ack(Mock())
        self.assertNotIn('_renew_sync_pending', data['users']['one'])
        self.assertEqual(data['users']['two']['_renew_sync_pending'], 'c')

    def test_merged_account_retains_private_receipt_and_list_capabilities(self):
        f = users.UserRouteGroupTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.assertEqual(f.create()[0], 200)
        profile = f.data['users'][users.UID]
        profile['_renew_receipts'] = {'private-receipt': [1, 0]}
        profile.pop('expires_at')
        view = f.request()._route_users_list()[1]
        self.assertIsNone(view['users'][0]['expires_at'])
        self.assertTrue(view['capabilities']['renew_traffic_only'])
        self.assertTrue(view['capabilities']['renew_request_id'])
        self.assertNotIn('private-receipt', str(view))
        self.assertEqual(f.create(create_only=False)[0], 200)
        self.assertIn('private-receipt', f.data['users'][users.UID]['_renew_receipts'])
        self.assertNotIn('private-receipt', str(f.request()._route_user_get('users/get/'+users.UID)))
