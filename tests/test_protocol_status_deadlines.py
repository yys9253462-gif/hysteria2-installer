"""回归测试：vmess / anytls / tuic / vlessenc 四个协议状态端点在调用 qrencode 前均须续期死线。"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from portal_handler_fixture import handler_source  # noqa: E402


class ProtocolStatusEndpointsDeadlineTests(unittest.TestCase):
    def test_all_four_protocol_status_handlers_extend_deadline(self):
        for protocol in ('vmess', 'anytls', 'tuic', 'vlessenc'):
            with self.subTest(protocol=protocol):
                block = handler_source(f'_h_get_{protocol}_status')
                if protocol in ('anytls', 'tuic'):
                    self.assertIn(f"self._route_singbox_status('{protocol}')", block)
                    block = handler_source('_route_singbox_status')
                self.assertIn('self._extend_deadline(30)', block, f'{protocol} 调 qrencode 前未续期死线')


if __name__ == '__main__':
    unittest.main()
