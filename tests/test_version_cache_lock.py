"""并发版本查询用真实缓存和路由，网络与本机核心由测试替代。"""
import sys
import threading
import unittest
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402


class VersionCacheLockTests(unittest.TestCase):
    def test_concurrent_checks_share_one_request_and_return_detached_values(self):
        entered, joined = threading.Event(), threading.Event()

        class ObservedFuture(Future):
            def result(self, timeout=None):
                joined.set()
                return super().result(timeout)

        def fetch():
            entered.set()
            if not joined.wait(3):
                raise TimeoutError()
            return {'a': '1'}

        with mock.patch.object(portal, 'Future', ObservedFuture), ThreadPoolExecutor(2) as pool:
            loader = mock.Mock(side_effect=fetch)
            cache = portal._VersionCache(loader, 60)
            first = pool.submit(cache.get)
            self.assertTrue(entered.wait(3))
            second = pool.submit(cache.get, force=True)
            self.assertEqual(first.result(5), {'a': '1'})
            second.result(5)['a'] = 'modified'
            self.assertEqual(cache.get(), {'a': '1'})
            loader.assert_called_once_with()

    def test_invalidation_during_request_does_not_publish_old_version(self):
        entered, resume = threading.Event(), threading.Event()

        def fetch():
            if entered.is_set():
                return 'new'
            entered.set()
            resume.wait(4)
            return 'old'

        with ThreadPoolExecutor(1) as pool:
            cache = portal._VersionCache(fetch, 30)
            earlier = pool.submit(cache.get)
            try:
                self.assertTrue(entered.wait(3))
                cache.invalidate()
                self.assertEqual(cache.get(), 'new')
            finally:
                resume.set()
            self.assertEqual(earlier.result(5), 'old')
            self.assertEqual(cache.get(), 'new')

    def test_success_and_failure_expire_at_their_own_deadlines(self):
        loader = mock.Mock(side_effect=['', '2', '3'])
        cache = portal._VersionCache(loader, 30)
        with mock.patch.object(portal.time, 'monotonic', return_value=0) as clock:
            self.assertEqual(cache.get(), '')
            clock.return_value = 29
            self.assertEqual(cache.get(), '')
            clock.return_value = 30
            self.assertEqual(cache.get(), '2')
            clock.return_value = 329
            self.assertEqual(cache.get(), '2')
            clock.return_value = 330
            self.assertEqual(cache.get(), '3')
        self.assertEqual(loader.call_count, 3)

    def test_force_refresh_reads_one_listing_for_portal_and_awg(self):
        def listing(digit):
            return {name: digit * 40 for name in (*portal.PORTAL_BUNDLE_FILES, 'awgctl.sh')}

        with mock.patch.object(portal, '_latest_core_version', side_effect=['2.0.0', '2.0.1']) as core, \
             mock.patch.object(portal, '_remote_root_shas', side_effect=[listing('a'), listing('b')]) as repo, \
             mock.patch.object(portal.subprocess, 'run', return_value=SimpleNamespace(stdout='Version: v2.0.0')), \
             mock.patch.object(portal, '_local_blob_sha', return_value='a' * 40):
            routes = portal._make_maintenance_routes(
                data={}, data_lock=threading.RLock(), save_data=None, portal_path=ROOT / 'portal.json',
                meta_path=None, unit_suspended=None, PORTAL_SELF=ROOT / 'portal.py',
                _active_anytls_config=None, _active_tuic_config=None, _usage_runtime=None,
                awg_run=None, portal_upgrade_lock=None, reality_apply_lock=None,
                usage_meter=None, usage_summary=lambda _: {})
            handler = SimpleNamespace(path='/check-version', is_authenticated=lambda: True,
                                      reply_json=lambda status, body: (status, body))

            def check():
                status, body = routes._h_get_check_version(handler, 'check-version')
                self.assertEqual(status, 200)
                return body

            initial = check()
            self.assertEqual(initial, check())
            self.assertEqual(initial['portal_bundle']['status'], 'up_to_date')
            self.assertFalse(initial['awg_has_update'])
            self.assertFalse(initial['core_has_update'])
            handler.path += '?force=1'
            fresh = check()
            self.assertEqual(fresh['portal_bundle']['status'], 'update_available')
            self.assertEqual(fresh['awg_latest'], 'bbbbbbb')
            self.assertTrue(fresh['core_has_update'])
            self.assertEqual(core.call_count, 2)
            self.assertEqual(repo.call_count, 2)


if __name__ == '__main__':
    unittest.main()
