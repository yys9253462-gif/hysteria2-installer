"""回归测试：_apply_anytls_enable 须在 data_lock 内深拷贝 previous_cfg；_apply_tuic_enable 失败回滚原无配置须移除脏键。"""

import unittest
import sys
import threading
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
PORTAL = ROOT / 'portal.py'
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402


class AnytlsTuicEnableLockAndRollbackTests(unittest.TestCase):
    def test_anytls_enable_copies_previous_cfg_inside_data_lock(self):
        src = PORTAL.read_text(encoding='utf-8')
        start = src.index('def _apply_anytls_enable(self):')
        end = src.index('def _h_post_manage_anytls(self, prefix):', start)
        block = src[start:end]
        lock_start = block.index('with data_lock:', block.index('with anytls_apply_lock:'))
        lock_end = block.index('previous_unit =', lock_start)
        lock_block = block[lock_start:lock_end]
        self.assertIn("previous_cfg = copy.deepcopy(config_section(data, 'anytls_config'))", lock_block,
                      '_apply_anytls_enable 在 data_lock 外读取并 deepcopy 全局 data')

    def test_tuic_enable_rollback_pops_key_when_previously_absent(self):
        data = {'users': {}}
        accounts = portal.AccountViews(data, threading.RLock(), threading.RLock())
        save = Mock(side_effect=OSError('disk full'))
        with self.assertRaises(OSError):
            accounts.commit_protocol('tuic_config', {'enabled': True}, save)
        self.assertNotIn('tuic_config', data)


if __name__ == '__main__':
    unittest.main()
