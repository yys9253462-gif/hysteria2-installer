"""隔离执行安装器的脚本发布函数，核验替换、失败清理与链接边界。"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


from installer_script_fixture import UPGRADE_FUNCTIONS, installer_functions, installer_manifest

BASH = shutil.which('bash')
NAMES = ('do_upgrade.sh', 'toggle_warp.sh')
# 故意包含变量、引号和无换行的末行。只做语法检查时不会执行脚本。
SCRIPT = b'#!/usr/bin/env bash\nprintf "%s" "$HY2_DIR" > executed'
OLD = b'#!/bin/bash\necho old\n'


@unittest.skipUnless(os.name == 'posix' and BASH, '需要 POSIX 文件系统和 Bash')
class InstallerHelperPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
        helper = re.search(r'^_publish_portal_helper\(\) \{\n.*?^\}', source, re.M | re.S)
        if not helper:
            raise AssertionError('找不到 _publish_portal_helper')
        cls.script = helper.group() + r"""
set -eo pipefail
umask 022
log_err() { :; }
log_warn() { :; }
case "$FAIL" in
    write)
        # 子进程文件大小上限让真正的正文写入在中途失败，即使测试以 root 身份运行。
        ulimit -c 0
        ulimit -f 1
        trap '' XFSZ
        ;;
    chmod)
        chmod() { printf 'chmod' > failed-step; return 71; }
        ;;
    rename)
        mv() {
            local staged="${@: -2:1}"
            printf 'rename' > failed-step
            printf '%s\n' "$staged" > staged-path
            stat -c '%a' -- "$staged" > staged-mode
            return 72
        }
        ;;
esac
_publish_portal_helper "$1"
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / 'node files'
        self.directory.mkdir()

    def publish(self, name, body=SCRIPT, *, fail='', directory=None, success=True):
        env = dict(PATH=os.environ['PATH'], HOME=str(self.root), TMPDIR=str(self.root),
                   HY2_DIR=str(directory or self.directory), FAIL=fail, LANG='C')
        result = subprocess.run([BASH, '-c', self.script, 'test', name], input=body,
                                cwd=self.root, env=env, capture_output=True, timeout=8)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertFalse((self.root / 'executed').exists())

    def assert_published(self, dest):
        self.assertTrue(stat.S_ISREG(dest.lstat().st_mode))
        self.assertEqual(dest.read_bytes(), SCRIPT)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)

    def test_first_publish_and_replacement_are_private_and_atomic(self):
        for name in NAMES:
            with self.subTest(name=name):
                dest = self.directory / name
                self.publish(name)
                self.assert_published(dest)
                dest.write_bytes(OLD)
                dest.chmod(0o644)
                with dest.open('rb') as previous:
                    self.publish(name)
                    self.assertEqual(previous.read(), OLD)
                self.assert_published(dest)
        self.assertEqual({p.name for p in self.directory.iterdir()}, set(NAMES))

    def test_missing_embedded_helper_preserves_working_upgrade_tool(self):
        source = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
        dest = self.directory / 'do_upgrade.sh'
        dest.write_bytes(OLD)
        script = (installer_manifest(source)
                  + installer_functions(source, '_publish_portal_helper', *UPGRADE_FUNCTIONS)
                  + 'HY2_DIR="$PWD"\nunset -f config_tls_cert\n_write_portal_upgrade_script\n')
        result = subprocess.run([BASH, '-s'], cwd=self.directory, input=script.encode('utf-8'),
                                capture_output=True, timeout=8)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(dest.read_bytes(), OLD)
        self.assertEqual(list(self.directory.iterdir()), [dest])

    def test_failure_leaves_original_file_and_cleans_staging(self):
        dest = self.directory / NAMES[0]
        dest.write_bytes(OLD)
        dest.chmod(0o640)
        original = dest.stat()
        for failure, body in (('empty', b''), ('syntax', b'if true; then\n'),
                              ('write', SCRIPT + b'\n#' + b'x' * 8192),
                              ('chmod', SCRIPT), ('rename', SCRIPT)):
            with self.subTest(failure=failure):
                self.publish(dest.name, body, fail=failure, success=False)
                if failure in ('chmod', 'rename'):
                    self.assertEqual((self.root / 'failed-step').read_text(), failure)
                if failure == 'rename':
                    staged = self.root / (self.root / 'staged-path').read_text().strip()
                    self.assertEqual(staged.parent.resolve(), self.directory.resolve())
                    self.assertNotEqual(staged, dest)
                    self.assertEqual((self.root / 'staged-mode').read_text().strip(), '700')
                self.assertEqual(dest.read_bytes(), OLD)
                self.assertEqual(dest.stat().st_ino, original.st_ino)
                self.assertEqual(dest.stat().st_mode, original.st_mode)
                self.assertEqual(list(self.directory.iterdir()), [dest])

    def test_existing_directory_is_never_a_move_destination(self):
        dest = self.directory / NAMES[0]
        dest.mkdir()
        keep = dest / 'keep'
        keep.write_bytes(OLD)
        self.publish(dest.name, success=False)
        self.assertEqual(list(self.directory.iterdir()), [dest])
        self.assertEqual(list(dest.iterdir()), [keep])
        self.assertEqual(keep.read_bytes(), OLD)
        linked = self.directory / NAMES[1]
        linked.symlink_to(dest, target_is_directory=True)
        self.publish(linked.name)
        self.assert_published(linked)
        self.assertEqual(list(dest.iterdir()), [keep])

    def test_file_links_are_replaced_without_following_the_target(self):
        external = self.root / 'external'
        external.write_bytes(OLD)
        external.chmod(0o640)
        dangling = self.root / 'missing'
        for name, target in zip(NAMES, (external, dangling)):
            with self.subTest(name=name):
                dest = self.directory / name
                dest.symlink_to(target)
                self.publish(name)
                self.assert_published(dest)
        self.assertEqual(external.read_bytes(), OLD)
        self.assertEqual(stat.S_IMODE(external.stat().st_mode), 0o640)
        self.assertFalse(dangling.exists())
        self.assertEqual({p.name for p in self.directory.iterdir()}, set(NAMES))

    def test_rejects_linked_parent_and_unrelated_names(self):
        linked = self.root / 'linked'
        linked.symlink_to(self.directory, target_is_directory=True)
        self.publish(NAMES[0], directory=linked, success=False)
        outside = self.root / NAMES[1]
        outside.write_bytes(OLD)
        for name in ('', 'unrelated.sh', './do_upgrade.sh', '../toggle_warp.sh', str(outside)):
            with self.subTest(name=name):
                self.publish(name, success=False)
                self.assertEqual(outside.read_bytes(), OLD)
                self.assertEqual(list(self.directory.iterdir()), [])
