"""GitHub 返回非列表（限流对象）时，版本检查必须当成「未知」而不是每轮重跑。

`/contents/?ref=main` 在限流或出错时返回 `{"message": "API rate limit exceeded"}`。
旧写法直接 `for it in items` 抛 TypeError，虽然被 except 兜住不至于 500，
但缓存永远写不进去 —— 面板每次打开都再打一次已限流的接口。
"""
import json
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402


class Response:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self._payload).encode()


class VersionListingPayloadTests(unittest.TestCase):
    def call(self, payload):
        cache = portal._VersionCache(portal._remote_root_shas, 60)
        with patch.object(portal.urllib.request, 'urlopen', return_value=Response(payload)) as fetch:
            first, second = cache.get(), cache.get()
        self.assertEqual(fetch.call_count, 1)
        return first, second

    def test_rate_limit_object_is_not_a_valid_listing(self):
        for payload in ({'message': 'API rate limit exceeded'}, 'oops', 7, None):
            with self.subTest(payload=payload):
                shas, cached = self.call(payload)
                self.assertIsNone(shas)
                self.assertIsNone(cached)

    def test_valid_listing_is_cached(self):
        payload = [{'name': 'portal.py', 'sha': 'a' * 40}, {'name': 'x', 'sha': 'b' * 40}]
        shas, cached = self.call(payload)
        self.assertEqual(shas, {'portal.py': 'a' * 40, 'x': 'b' * 40})
        self.assertEqual(cached, shas)

    def test_entries_without_name_are_ignored(self):
        payload = [None, {'sha': 'a' * 40}, {'name': 'portal.py', 'sha': 'b' * 40}]
        shas, _ = self.call(payload)
        self.assertEqual(shas, {'portal.py': 'b' * 40})


class BundleVersionInputTests(unittest.TestCase):
    """portal_bundle_version 的入参可能不是 dict：本机文件读失败、API 限流。

    旧写法直接 .get，/check-version 整条 500 —— 面板连「有没有更新」都看不到。
    """

    def test_non_dict_inputs_report_unknown(self):
        for bad in (None, 7, 'x', ['a'], True):
            with self.subTest(bad=bad):
                self.assertEqual(portal.portal_bundle_version(bad, {}).get('status'), 'unknown')
                self.assertEqual(portal.portal_bundle_version({}, bad).get('status'), 'unknown')

    def test_healthy_inputs_still_compare(self):
        shas = {name: 'a' * 40 for name in portal.PORTAL_BUNDLE_FILES}
        self.assertEqual(portal.portal_bundle_version(shas, shas)['status'], 'up_to_date')
        changed = dict(shas, **{portal.PORTAL_BUNDLE_FILES[0]: 'b' * 40})
        self.assertEqual(portal.portal_bundle_version(shas, changed)['status'], 'update_available')


if __name__ == '__main__':
    unittest.main()
