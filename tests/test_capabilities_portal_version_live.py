"""回归测试：/api/v1/capabilities 必须真实解析出非空 PORTAL_VERSION（不被前 80 行截断），且文件不可读时回落模块常量。"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
from test_portal_capabilities import probe_capabilities  # noqa: E402


class CapabilitiesPortalVersionLiveTests(unittest.TestCase):
    def test_capabilities_actually_extracts_nonempty_portal_version(self):
        """以不同的回退值确认返回的是文件中的版本号，不能只碰巧与常量一致。"""
        status, response = probe_capabilities(__file__=str(ROOT / 'portal.py'), PORTAL_VERSION='fallback')
        self.assertEqual(status, 200)
        self.assertEqual(response['portal_version'], portal.PORTAL_VERSION,
                         'capabilities 版本解析逻辑被行号截断，未读出 PORTAL_VERSION')
        self.assertRegex(response['portal_version'], r'^\d+\.\d+$')

    def test_capabilities_falls_back_to_constant_when_file_unreadable(self):
        """当 __file__ 指向不可读文件时，仍应回落到模块常量 PORTAL_VERSION 而非空串。"""
        status, response = probe_capabilities(__file__=str(ROOT / '__nonexistent_portal_file__.py'))
        self.assertEqual(status, 200)
        self.assertEqual(response['portal_version'], portal.PORTAL_VERSION)


if __name__ == '__main__':
    unittest.main()
