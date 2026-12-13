"""在独立目录中验证本地来源选择。下载一律打桩，禁止执行候选控制工具。"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from installer_script_fixture import BASH, bundle_files, installer_functions, local_source_helpers


SOURCE = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
FILES = bundle_files(SOURCE)


@unittest.skipUnless(BASH and os.name == 'posix', '需要 Bash、POSIX 写权限和符号链接')
class LocalSourceSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / 'local files'
        self.dest = self.root / 'target'
        self.src.mkdir(mode=0o700)
        self.dest.mkdir(mode=0o700)
        self.control = self.src / 'awgctl.sh'
        self.installed = self.dest / 'hy2-awgctl'
        self.control.write_text('#!/bin/bash\nexit 99\n')
        self.control.chmod(0o644)
        for name in FILES:
            path = self.src / name
            path.write_text('ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"\n'
                            'def page_html(): pass\nSCRIPT = r"fixture"\n')
            path.chmod(0o644)
        declarations = '\n'.join(re.findall(r'^(?:PORTAL_FILES|METER_FILES)=".*"$', SOURCE, re.M))
        script = r"""
set -eu
exec 3>&1
HY2_DIR="$PWD/target"
AWG_CTL_BIN="$HY2_DIR/hy2-awgctl"
PORTAL_BUNDLE_ONLY=1
PORTAL_FETCH_ERR=""
PORTAL_FETCH_ALL_VERIFY_FAILED=0
log_info() { :; }; log_warn() { :; }; log_err() { :; }
portal_fetch_py() { echo portal-fallback >&3; return 1; }
awg_fetch_ctl() { echo awg-fallback; return 1; }
""" + declarations + '\n' + local_source_helpers(SOURCE) + installer_functions(
            SOURCE, 'portal_files_ok', '_portal_bundle_program', 'portal_ensure_py', 'awg_ensure_ctl') + r"""
if portal_ensure_py >/dev/null; then echo portal-local; fi
if awg_ensure_ctl --refresh; then echo awg-ready; fi
"""
        self.entry = self.src / 'install.sh'
        self.entry.write_bytes(script.encode())
        self.entry.chmod(0o644)

    def probe(self, entry=None):
        env = dict(os.environ, CDPATH=str(self.root / 'other'))
        result = subprocess.run([BASH, str((entry or self.entry).relative_to(self.root))], cwd=self.root,
                                env=env, text=True, capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('command not found', result.stderr)
        return result.stdout.splitlines()

    def test_relative_path_ignores_cdpath_and_keeps_the_installed_tool_on_failed_refresh(self):
        (self.root / 'other' / self.src.name).mkdir(parents=True)
        self.assertEqual(self.probe(), ['portal-local', 'awg-ready'])
        for name in FILES:
            self.assertEqual((self.dest / name).read_bytes(), (self.src / name).read_bytes())
        previous = self.installed.stat().st_ino, self.installed.read_bytes()
        self.assertEqual(previous[1], self.control.read_bytes())
        self.control.write_text('# unsafe replacement\n')
        self.control.chmod(0o666)
        self.assertEqual(self.probe(), ['portal-local', 'awg-fallback', 'awg-ready'])
        self.assertEqual(previous, (self.installed.stat().st_ino, self.installed.read_bytes()))

    def test_missing_or_empty_meter_rejects_the_portal_source_only(self):
        meter = self.src / next(name for name in FILES if name.startswith('usage-meter-'))
        meter.write_bytes(b'')
        self.assertEqual(self.probe(), ['portal-fallback', 'awg-ready'])
        meter.unlink()
        self.assertEqual(self.probe(), ['portal-fallback', 'awg-ready'])
        self.assertEqual(list(self.dest.iterdir()), [self.installed])

    def test_linked_or_world_writable_installer_blocks_both_local_inputs(self):
        link = self.src / 'alias.sh'
        link.symlink_to(self.entry)
        self.assertEqual(self.probe(link), ['portal-fallback', 'awg-fallback'])
        self.entry.chmod(0o666)
        self.assertEqual(self.probe(), ['portal-fallback', 'awg-fallback'])
        self.assertEqual(list(self.dest.iterdir()), [])
