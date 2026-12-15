"""Exercise the production egress composition with local substitutes for external work."""
import ast
import io
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402
from portal_handler_fixture import handler_methods  # noqa: E402


class EgressRouteTests(unittest.TestCase):
    def setUp(self):
        self.state = {}
        self.write = threading.Lock()
        self.apply = threading.Lock()
        self.probes = threading.BoundedSemaphore(1)
        self.save = Mock()
        self.suspended = Mock(return_value=False)
        self.handler = portal._make_egress_routes(
            data=self.state, data_lock=threading.RLock(), save_data=self.save,
            unit_suspended=self.suspended, _ob_probe_sem=self.probes,
            egress_mutate_lock=self.write, warp_apply_lock=self.apply)()
        self.handler.is_authenticated = lambda: True
        self.handler.reply_json = lambda code, payload: (code, payload)
        self.handler._extend_deadline = Mock(return_value=True)

    def post(self, body):
        self.handler.rfile = io.BytesIO(body)
        self.handler.headers = {'Content-Length': str(len(body))}

    def test_warp_and_outbound_writes_share_lock_and_reject_before_editing(self):
        with self.write:
            self.post(b'action=disable')
            self.assertEqual(self.handler._h_post_manage_warp('/test/')[0], 409)
            self.post(b'action=rule-add&domain=one.example&outbound=direct')
            self.assertEqual(self.handler._ob_manage()[0], 409)
        self.assertEqual(self.state, {})
        self.save.assert_not_called()

    def test_failed_thread_start_keeps_another_application_pending(self):
        pending = []

        def queue(*, target, daemon):
            worker = Mock()
            if pending:
                worker.start.side_effect = RuntimeError('cannot start')
            else:
                worker.start.side_effect = lambda: pending.append(target)
            return worker

        with patch.object(portal.threading, 'Thread', side_effect=queue):
            self.post(b'action=rule-add&domain=one.example&outbound=direct')
            code, reply = self.handler._ob_manage()
            self.assertEqual(code, 200)
            self.assertTrue(reply['applying'])
            self.assertFalse(self.write.locked())
            self.post(b'action=disable')
            self.assertEqual(self.handler._h_post_manage_warp('/test/')[0], 503)
        self.assertTrue(self.state['egress_applying'])
        self.assertEqual(self.state['_egress_pending'], 1)
        self.assertIn('warp_apply_error', self.state)
        seen = []
        with patch.object(portal, 'apply_egress_config',
                          side_effect=lambda *_: (seen.append(self.apply.locked()) or (True, ''))):
            pending[0]()
        self.assertEqual(seen, [True])
        self.assertNotIn('egress_applying', self.state)
        self.assertNotIn('_egress_pending', self.state)
        self.assertNotIn('outbound_apply_error', self.state)
        # 之前排队的线程此时加载了最新整表，已覆盖启动失败的那轮配置。
        self.assertNotIn('warp_apply_error', self.state)
        self.assertNotIn('egress_apply_error', self.state)
        self.assertNotIn('_egress_revision', self.state)

    def test_probe_limit_is_independent_of_the_write_lock(self):
        h = self.handler
        with patch.object(portal, 'validate_outbound_probe_target', return_value=(True, '', '')), \
             patch.object(portal, 'detect_outbound_ip', return_value='192.0.2.1') as probe:
            with self.probes:
                self.post(b'kind=direct')
                self.assertEqual(h._ob_probe()[0], 429)
                probe.assert_not_called()
            with self.write:
                self.post(b'kind=direct')
                self.assertEqual(h._ob_probe()[0], 200)
            self.assertEqual(probe.call_count, 1)
        self.assertTrue(self.probes.acquire(blocking=False))
        self.probes.release()
        self.save.assert_not_called()

    def test_warp_installer_rechecks_suspension_after_script_and_does_not_publish(self):
        self.suspended.side_effect = [False, True]
        with patch.object(portal.subprocess, 'run', return_value=Mock(returncode=0)) as run:
            code, _ = self.handler._h_post_install_warp('/test/')
        self.assertEqual(code, 409)
        self.assertEqual(run.call_args_list[0].args[0], ['bash', '-c', portal._WARP_INSTALL_SCRIPT])
        self.assertEqual([c.args[0][1] for c in run.call_args_list[1:]], ['stop', 'stop'])
        self.assertEqual(self.state, {})
        self.save.assert_not_called()
        self.assertFalse(portal._warp_install_lock.locked())


class HandlerCompositionTests(unittest.TestCase):
    def test_duplicate_method_in_composed_groups_cannot_hide_behind_mro(self):
        tree = ast.parse("""
def first():
    class First:
        def same(self): pass
    return First
def second():
    class Second:
        def same(self): pass
    return Second
def family():
    First = first()
    Second = second()
    class Family(First, Second): pass
    return Family
def serve():
    Family = family()
    class Handler(Family, BaseHTTPRequestHandler): pass
""")
        with self.assertRaisesRegex(AssertionError, 'same'):
            handler_methods(tree)
