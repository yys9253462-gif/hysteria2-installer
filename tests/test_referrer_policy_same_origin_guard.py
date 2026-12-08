"""回归测试：修复页面与表单重定向响应的 Referrer-Policy 为 same-origin，防止同源表单触发 Origin: null 403，同时保持只读分享页与配置下载为 no-referrer。"""

import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402
from test_portal_web_workflows import extract_method  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')


class _DummyConn:
    def shutdown(self, _how):
        pass


class _RecordingHandler:
    """轻量响应桩：完整记录状态码与原始响应头列表（含重复头检测）。"""

    def __init__(self):
        self.status = None
        self.headers_sent = []
        self._responded = False
        self.wfile = io.BytesIO()
        self.connection = _DummyConn()

    def send_response(self, code):
        self.status = code

    def send_header(self, name, value):
        self.headers_sent.append((name, value))

    def _send_transport_security_headers(self):
        pass

    def end_headers(self):
        pass


class ReferrerPolicySameOriginGuardTests(unittest.TestCase):
    """验证门户 2.95 来源策略治本修复及只读路由隔离约束。"""

    def test_version_and_changelog_recorded(self):
        """门户版本号不低于 2.95 且变更日志记录本次修复。"""
        ver_tuple = tuple(int(p) for p in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 95), f'门户版本必须不低于 2.95，实际：{portal.PORTAL_VERSION}')
        self.assertRegex(CHANGELOG_SRC, r'(?m)^## [^\n]*门户 2\.95')

    def test_reply_defaults_to_same_origin_and_allows_single_override(self):
        """reply() 默认下发 same-origin，且 extra_headers 覆写时不得产生重复 Referrer-Policy 头。"""
        ns = dict(portal.__dict__, content_policy=lambda: "default-src 'self'")
        reply_fn = extract_method('reply', ns)

        # 1) 默认网页/登录页下发 same-origin
        h_default = _RecordingHandler()
        reply_fn(h_default, 200, b'<html>login</html>', 'text/html; charset=utf-8')
        refs = [v for k, v in h_default.headers_sent if k.lower() == 'referrer-policy']
        self.assertEqual(refs, ['same-origin'])

        # 2) 只读分享页显式覆写为 no-referrer 时仅输出 1 条，绝不重复
        h_share = _RecordingHandler()
        reply_fn(
            h_share,
            200,
            b'<html>share</html>',
            'text/html; charset=utf-8',
            extra_headers=(('Referrer-Policy', 'no-referrer'),),
        )
        share_refs = [v for k, v in h_share.headers_sent if k.lower() == 'referrer-policy']
        self.assertEqual(share_refs, ['no-referrer'])

        # 3) 空值或纯控制字符覆写必须被忽略并回退默认 same-origin
        h_empty = _RecordingHandler()
        reply_fn(
            h_empty,
            200,
            b'ok',
            extra_headers=(('Referrer-Policy', '\r\n'),),
        )
        empty_refs = [v for k, v in h_empty.headers_sent if k.lower() == 'referrer-policy']
        self.assertEqual(empty_refs, ['same-origin'])

    def test_reply_json_sends_same_origin(self):
        """reply_json() 下发 same-origin，避免接口响应降级页面来源策略。"""
        ns = dict(portal.__dict__)
        reply_json_fn = extract_method('reply_json', ns)
        h = _RecordingHandler()
        reply_json_fn(h, 200, {'ok': True})
        refs = [v for k, v in h.headers_sent if k.lower() == 'referrer-policy']
        self.assertEqual(refs, ['same-origin'])

    def test_redirect_and_readonly_routes_referrer_policy_split(self):
        """全部表单重定向路由使用 same-origin；客户只读分享页与配置下载维持 no-referrer。"""
        # 1) 全文件不再把 no-referrer 发给网页/登录/登出/用户表单跳转
        # 允许出现 no-referrer 的位置仅限两处只读路径：awg-conf 下载与 /u/<uid> 只读分享页
        no_ref_lines = [
            (i, line.strip())
            for i, line in enumerate(PORTAL_SRC.splitlines(), 1)
            if "'no-referrer'" in line and not line.lstrip().startswith('#')
        ]
        self.assertEqual(
            len(no_ref_lines),
            2,
            f'除 awg-conf 下载与 /u/ 分享页外不得残留 no-referrer 响应头，实际命中：{no_ref_lines}',
        )

        # 2) 验证三处 302 跳转（logout / manage-user / login）均为 same-origin
        logout_idx = PORTAL_SRC.index("if self.path == prefix + 'logout':")
        self.assertIn(
            "self.send_header('Referrer-Policy', 'same-origin')",
            PORTAL_SRC[logout_idx:logout_idx + 1800],
        )

        manage_idx = PORTAL_SRC.index("self.send_header('Location', (safe_loc or '/') + '#users')")
        self.assertIn(
            "self.send_header('Referrer-Policy', 'same-origin')",
            PORTAL_SRC[manage_idx:manage_idx + 600],
        )

        login_idx = PORTAL_SRC.index("self.send_header('X-Login-Success', 'admin')")
        self.assertIn(
            "self.send_header('Referrer-Policy', 'same-origin')",
            PORTAL_SRC[login_idx:login_idx + 600],
        )

        # 3) 验证客户只读分享页与配置下载保留 no-referrer
        share_idx = PORTAL_SRC.index('page = user_page_html(')
        self.assertIn(
            "('Referrer-Policy', 'no-referrer')",
            PORTAL_SRC[share_idx:share_idx + 900],
        )

        awg_idx = PORTAL_SRC.index("attachment; filename=\"' + safe_name + '.conf\"'")
        self.assertIn(
            "self.send_header('Referrer-Policy', 'no-referrer')",
            PORTAL_SRC[awg_idx:awg_idx + 600],
        )

    def test_same_origin_check_allows_real_origin_and_blocks_null_origin(self):
        """在 same-origin 策略下浏览器提交真实同源头可通过校验，跨站与空来源仍被严格拒绝。"""
        check = portal._check_web_same_origin
        self.assertTrue(
            check(
                {
                    'Host': 'node.example.com',
                    'Origin': 'https://node.example.com',
                    'Referer': 'https://node.example.com/tok/login',
                },
                True,
            )
        )
        # 确保安全红线未放松：Origin: null 仍会被同源校验拦截
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'null'}, True))
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'https://evil.example'}, True))


if __name__ == '__main__':
    unittest.main()
