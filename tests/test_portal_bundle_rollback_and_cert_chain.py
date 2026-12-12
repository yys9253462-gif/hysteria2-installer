"""回归测试：portal_ensure_py 事务回滚单文件失败不得中断其余文件恢复；install.sh curl() 跳过目录令牌；fix_cert_chain.sh 备份防撞名并清理残片。"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from installer_script_fixture import bundle_files, bundle_program

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / 'install.sh'
FIX_CERT = ROOT / 'fix_cert_chain.sh'
BASH = shutil.which('bash')


class PortalBundleRollbackAndCertChainTests(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', '需要 flock')
    def test_portal_ensure_py_rollback_continues_remaining_files_on_single_error(self):
        """发布事务回滚时，即使某个文件恢复抛 OSError，也必须继续恢复其余已替换文件。"""
        src = INSTALL.read_text(encoding='utf-8').replace('\r\n', '\n')
        # 首次安装中途失败，恢复时一个新文件被占用，其余新增文件仍应清掉。
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage, dest = root / 'staged', root / 'installed'
            stage.mkdir()
            dest.mkdir()
            names = bundle_files(src)
            for name in names:
                (stage / name).write_bytes(b'fixture')
            code = r"""
import os, pathlib, sys
original = os.replace
def replace(src, dst):
    if dst.name == sys.argv[-1]:
        raise OSError('publication failed')
    return original(src, dst)
unlink = pathlib.Path.unlink
def remove(path, **kwargs):
    if path.name == sys.argv[-2]:
        raise OSError('cannot remove')
    return unlink(path, **kwargs)
os.replace = replace
pathlib.Path.unlink = remove
""" + bundle_program(src)
            result = subprocess.run([sys.executable, '-I', '-', 'install', str(dest), str(stage), *names],
                                    input=code, capture_output=True, text=True, encoding='utf-8', timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('回滚不完整', result.stderr)
            self.assertIn(names[-2], result.stderr)
            self.assertEqual([p.name for p in dest.glob('*.py')], [names[-2]])

    def test_install_sh_curl_checks_regular_file_before_reading_token(self):
        """install.sh 的 curl() 必须检查 -f 常规文件，防止目录或特殊文件导致读取报错或阻塞。"""
        src = INSTALL.read_text(encoding='utf-8').replace('\r\n', '\n')
        fn = re.search(r'^curl\(\) \{.*?^\}', src, re.S | re.M).group(0)
        self.assertIn('[[ -f "$HY2_GITHUB_TOKEN_FILE" && -r "$HY2_GITHUB_TOKEN_FILE" ]]', fn)

    def test_fix_cert_chain_backup_is_private_unique_and_cleans_on_failure(self):
        """fix_cert_chain.sh 备份路径应含进程号防同秒撞名，且在私有掩码下创建并失败清理半成品。"""
        src = FIX_CERT.read_text(encoding='utf-8').replace('\r\n', '\n')
        self.assertNotIn('BK="${CONFIG}.bak.$(date +%Y%m%d%H%M%S)"\n    cp -a "$CONFIG" "$BK" || { err', src)
        self.assertIn('$$', src[src.index('BK='):src.index('已备份原配置')])
        self.assertIn('rm -f "$BK"', src[src.index('BK='):src.index('已备份原配置')])


if __name__ == '__main__':
    unittest.main()
