"""回归测试：portal.py 面板自更新备份/回滚常规文件及目录刷盘与 AnyTLS/TUIC 启用防线。"""

import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
import portal  # noqa: E402

SOURCE = (REPO / 'portal.py').read_text(encoding='utf-8')


class PortalSelfupdateRollbackAndSingboxEnableGuardsTests(unittest.TestCase):
    def test_backup_sync_failure_does_not_leave_unused_copies_on_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = portal.PORTAL_BUNDLE_FILES
            for name in names:
                (root / name).write_bytes(b'old')
            saved = root / 'portal.py.bak-previous'
            saved.write_bytes(b'keep')
            for _ in range(3):
                tx = portal.PortalBundleTransaction(root)
                with patch.object(portal, '_sync_portal_directory', side_effect=OSError('sync failed')):
                    with self.assertRaisesRegex(OSError, 'sync failed'):
                        tx.publish([(name, b'new') for name in names])
                    self.assertEqual(tx.rollback(), [])
                self.assertEqual(list(root.glob('*.bak-*')), [saved])
                self.assertEqual(saved.read_bytes(), b'keep')
                for name in names:
                    self.assertEqual((root / name).read_bytes(), b'old')

    def test_interrupted_publish_retains_only_backups_for_replaced_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = portal.PORTAL_BUNDLE_FILES
            for name in names:
                (root / name).write_bytes(b'old')
            tx = portal.PortalBundleTransaction(root)
            replace = portal._replace_portal_file

            def fail_second(dest, payload, mode):
                if dest == root / names[1]:
                    raise OSError('write interrupted')
                replace(dest, payload, mode)

            with patch.object(portal, '_replace_portal_file', side_effect=fail_second):
                with self.assertRaisesRegex(OSError, 'write interrupted'):
                    tx.publish([(name, b'new') for name in names])
            self.assertEqual((root / names[0]).read_bytes(), b'new')
            self.assertEqual(tx.rollback(), [])
            self.assertEqual(list(root.glob('*.bak-*')), [root / (names[0] + '.bak-' + tx.stamp)])
            for name in names:
                self.assertEqual((root / name).read_bytes(), b'old')

    def test_portal_self_update_checks_regular_files_and_fsyncs_dir_on_rollback(self):
        """面板自更新备份与回滚读盘须校验常规文件与大小上限，且回滚结束后须刷盘 base_dir。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / 'portal.py'
            tx = portal.PortalBundleTransaction(root)
            with dest.open('wb') as f:
                f.truncate(16 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                tx.publish([(dest.name, b'new')])
            dest.write_bytes(b'old')
            with patch.object(portal, '_sync_portal_directory',
                              wraps=portal._sync_portal_directory) as sync:
                tx.publish([(dest.name, b'new')])
                self.assertTrue(sync.called)
                sync.reset_mock()
                backup = tx.backups[0][1]
                backup.unlink()
                if os.name == 'posix':
                    backup.symlink_to(dest)
                else:
                    backup.mkdir()
                self.assertEqual(tx.rollback(), [dest.name])
                sync.assert_called_once_with(root)
                self.assertEqual(dest.read_bytes(), b'new')

    def test_anytls_and_tuic_enable_deep_snapshot_isreg_and_sanitize_secret(self):
        """_apply_anytls_enable 须深拷贝端口快照并校常规文件；_apply_tuic_enable 须清洗含空白/控制字符的旧 secret。"""
        a_start = SOURCE.index('def _apply_anytls_enable(self):')
        a_end = SOURCE.index('def _h_post_manage_anytls(self, prefix):', a_start)
        a_block = SOURCE[a_start:a_end]
        self.assertIn('copy.deepcopy(data.get(k))', a_block)
        self.assertNotIn('_data_now = dict(data)', a_block)
        self.assertIn('S_ISREG(', a_block)

        t_start = SOURCE.index('def _apply_tuic_enable(self):')
        t_end = SOURCE.index('def _h_post_manage_tuic(self, prefix):', t_start)
        t_block = SOURCE[t_start:t_end]
        self.assertIn('ord(c) < 32 or ord(c) == 127', t_block)
        self.assertIn('S_ISREG(', t_block)


if __name__ == '__main__':
    unittest.main()
