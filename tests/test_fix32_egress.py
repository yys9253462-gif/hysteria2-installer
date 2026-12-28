"""两类出口写入共享同一份结果，覆盖延迟完成与早先版本的遗留错误。"""
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class EgressResultTests(unittest.TestCase):
    def setUp(self):
        self.data = {}
        self.lock = threading.Lock()
        self.jobs = []
        self.busy = threading.Lock()
        self.h = portal._make_egress_routes(
            data=self.data, data_lock=self.lock, save_data=Mock(), unit_suspended=lambda _: False,
            _ob_probe_sem=threading.BoundedSemaphore(2), egress_mutate_lock=threading.Lock(),
            warp_apply_lock=self.busy)()
        self.h.is_authenticated = lambda: True
        self.h.reply_json = lambda status, payload: (status, payload)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cfg = Path(folder.name) / 'config.yaml'
        self.cfg.write_text(portal.render_egress_config('listen: :8443\n', portal.routing_state({})),
                            encoding='utf8', newline='\n')

    def queue(self, kind, fail=False):
        def create(target, **kw):
            def start():
                if fail:
                    raise RuntimeError('new job failed')
                self.jobs.append(target)
            return SimpleNamespace(start=start)

        with patch.object(portal.threading, 'Thread', side_effect=create):
            self.assertEqual(self.h._reply_with_egress_apply({}, kind)[0], 503 if fail else 200)

    def expect(self, applied, error):
        with patch.object(portal, 'Path', return_value=self.cfg), \
                patch.object(portal, '_hy2_config_loaded', return_value=True), \
                patch.object(portal, 'warp_backend_installed', return_value=False):
            for reply in (self.h._h_get_warp_status(''), self.h._ob_list()):
                self.assertEqual(reply[0], 200)
                self.assertFalse(reply[1]['applying'])
                self.assertEqual((reply[1]['applied'], reply[1]['apply_error']), (applied, error))

    def test_both_views_recover_after_full_apply_in_either_order(self):
        for first, second in (('warp', 'outbound'), ('outbound', 'warp')):
            self.queue(first)
            with patch.object(portal, 'apply_egress_config', return_value=(False, 'old error')):
                self.jobs.pop()()
            self.expect(False, 'old error')
            self.queue(second)
            with patch.object(portal, 'apply_egress_config', return_value=(True, '')):
                self.jobs.pop()()
            self.expect(True, '')
            self.assertFalse(set(self.data) & {'_egress_revision', '_egress_pending',
                                               'warp_apply_error', 'outbound_apply_error', 'egress_apply_error'})

    def test_outdated_completion_does_not_erase_new_failure(self):
        def apply(*_):
            self.assertTrue(self.busy.locked())
            self.queue('warp', fail=True)
            return True, ''
        self.queue('outbound')
        with patch.object(portal, 'apply_egress_config', side_effect=apply):
            self.jobs.pop()()
        self.assertIn('new job failed', self.data['egress_apply_error'])
        self.expect(False, self.data['egress_apply_error'])

    def test_old_single_view_error_is_ignored_only_for_verified_current_config(self):
        self.data['warp_apply_error'] = 'legacy'
        self.expect(True, '')
        self.cfg.write_text('listen: :8443\n', encoding='utf8', newline='\n')
        self.expect(False, 'legacy')
