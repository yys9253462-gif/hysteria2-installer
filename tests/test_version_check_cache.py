"""GitHub 版本检查失败也要短暂缓存（2026-11-06 修）。

旧实现失败不写缓存，check-version 每次调用两遍：限流后每次页面加载都再打两次 GitHub。
模拟 HTTP 403，确认短缓存到期后才重试。
"""
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class VersionCheckCacheTests(unittest.TestCase):
    def test_failures_are_cached_briefly(self):
        calls = []

        def urlopen(*a, **k):
            calls.append(1)
            raise urllib.error.HTTPError('u', 403, 'rate limited', {}, None)
        clock = {'t': 1000.0}
        cache = portal._VersionCache(portal._remote_root_shas, 60)
        with mock.patch.object(portal.urllib.request, 'urlopen', urlopen), \
             mock.patch.object(portal.time, 'monotonic', lambda: clock['t']):
            for _ in range(5):
                self.assertIsNone(cache.get())
            self.assertEqual(len(calls), 1, '失败后没有缓存，每次都重新请求 GitHub')
            clock['t'] += 61
            cache.get()
            self.assertEqual(len(calls), 2, '失败缓存过期后应重试')


if __name__ == '__main__':
    unittest.main()
