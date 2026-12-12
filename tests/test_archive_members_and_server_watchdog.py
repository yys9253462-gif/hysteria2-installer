"""回归测试：归档成员反斜杠/NUL 拦截、HTTP 服务器死线看门狗锁外关闭与防退出、claim_heavy 幂等不漏槽及启动校验类型安全。"""

import socket
import threading
from unittest import mock
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402

SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')


class ArchiveMembersAndServerWatchdogTests(unittest.TestCase):
    def test_safe_tar_and_zip_members_reject_backslash_and_nul(self):
        for fn in (portal.safe_tar_members, portal.safe_zip_members):
            for bad in (r'..\xray', r'dir\xray', 'xray\x00.txt', 'dir/sub\\file'):
                with self.assertRaises(ValueError, msg=f'{fn.__name__} 必须拒绝 {bad!r}'):
                    fn([bad, 'xray'], 'xray')

    def test_watch_deadlines_shuts_down_outside_lock_and_guards_exceptions(self):
        server = object.__new__(portal.ThreadingHTTPServer)
        server.deadline_lock = threading.Lock()
        connection, live = mock.Mock(), mock.Mock()
        server.deadlines = {connection: 5, live: 20}
        locked = []
        connection.shutdown.side_effect = lambda how: locked.append(server.deadline_lock.locked())
        # 第一轮时钟异常，第二轮仍要处理过期连接，第三轮在循环外结束测试。
        with mock.patch.object(portal.time, 'sleep', side_effect=[None, None, StopIteration]), \
             mock.patch.object(portal.time, 'monotonic', side_effect=[RuntimeError('clock'), 10]):
            with self.assertRaises(StopIteration):
                server.watch_deadlines()
        self.assertEqual(locked, [False])
        connection.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        live.shutdown.assert_not_called()
        self.assertEqual(server.deadlines, {live: 20})

    def test_claim_heavy_releases_duplicate_acquire_under_lock(self):
        server = object.__new__(portal.ThreadingHTTPServer)
        server.deadline_lock = threading.Lock()
        server._heavy = {}
        server.heavy_slots = mock.Mock()
        request = object()

        def concurrent_claim(blocking):
            # 在两次检查之间模拟另一个线程已经成功登记同一连接。
            with server.deadline_lock:
                server._heavy[request] = True
            return True

        server.heavy_slots.acquire.side_effect = concurrent_claim
        self.assertTrue(server.claim_heavy(request))
        self.assertTrue(server.claim_heavy(request))
        server.heavy_slots.acquire.assert_called_once_with(blocking=False)
        server.heavy_slots.release.assert_called_once_with()

    def test_startup_missing_config_check_handles_corrupt_non_dict_section(self):
        start = SRC.index('    # 已启用但配置文件不在：')
        end = SRC.index('        _missing = []', start)
        block = SRC[start:end]
        self.assertNotIn('(data.get(k) or {}).get(', block,
                         '启动检查不得假设协议配置必为 dict，否则坏值会触发 AttributeError')
        self.assertIn('config_section(data, k)', block)


if __name__ == '__main__':
    unittest.main()
