"""回归测试：_warp_probe_cache 并发加锁保护；awg-conf 补齐安全响应头；user-config 续期并校验节点元信息。"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from portal_handler_fixture import handler_source  # noqa: E402

PORTAL = ROOT / 'portal.py'


class AwgConfHeadersAndWarpCacheLockTests(unittest.TestCase):
    def test_warp_probe_cache_is_protected_by_lock(self):
        """_h_get_warp_status 读写 _warp_probe_cache 必须使用专用锁保护，防止并发读到撕裂的 (value, at)。"""
        src = PORTAL.read_text(encoding='utf-8')
        self.assertIn('_warp_probe_lock = threading.Lock()', src)
        block = handler_source('_h_get_warp_status')
        self.assertIn('with _warp_probe_lock:', block)

    def test_awg_conf_sets_frame_and_referrer_headers_and_user_config_validates_meta(self):
        """awg-conf 下载响应必须补齐 X-Frame-Options 与 Referrer-Policy；user-config 须续期并拒绝空元信息。"""
        awg_block = handler_source('_route_awg_file')
        self.assertIn("self.send_header('X-Frame-Options', 'DENY')", awg_block)
        self.assertIn("self.send_header('Referrer-Policy', 'no-referrer')", awg_block)

        uc_block = handler_source('_route_user_config')
        self.assertIn('self._extend_deadline(30)', uc_block, 'user-config 调 10 秒 qrencode 前未续期')
        self.assertIn('节点元信息缺失或损坏', uc_block, 'user-config 未校验 client_meta.json 节点身份非空')

        dispatch = handler_source('do_GET')
        login_start = dispatch.index("if not self.is_authenticated():", dispatch.index("self._route_awg_file("))
        login_end = dispatch.index("if subpath == '':", login_start)
        login_block = dispatch[login_start:login_end]
        self.assertIn('with data_lock:', login_block, '未认证登录页读取 data[token] 未加 data_lock')


if __name__ == '__main__':
    unittest.main()
