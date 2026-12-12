"""脱离安装器运行真实的 repair-config.sh，检验证书路径、旧凭据与 systemd 失败策略。"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from installer_script_fixture import BASH, isolated_repair

INSTALL_SRC = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')


@unittest.skipUnless(BASH and os.name == 'posix', '需要 Bash 及 POSIX 文件系统')
class DoUpgradeRepairCertHelperTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for folder in ('bin', 'units', 'cert', 'custom certs'):
            (self.root / folder).mkdir()
        (self.root / 'usage-meter-config.json').write_text('{}')
        self.meta = self.root / 'client_meta.json'
        self.meta.write_text('{"cert_type":"custom","server_name":"demo.example","auth_password":"keep"}')
        self.path_unit = self.root / 'units/hy2-cert-selfheal.path'
        self.script = r"""
HY2_DIR="$PWD"
systemctl() {
    printf '%s\n' "$*" >> calls
    [[ "$*" != "$FAIL" ]]
}
""" + isolated_repair(INSTALL_SRC)

    def run_repair(self, cert, fail=''):
        old = self.meta.read_bytes()
        stamp = self.meta.stat().st_ino
        (self.root / 'config.yaml').write_text(
            'listen: :443\ntls: # 自定义证书\n  key: private/key.pem\n# 注释\n'
            f'  cert: "{cert}" # 外部证书暂缺也应监控原目录\n', encoding='utf-8')
        result = subprocess.run([BASH, '--noprofile', '--norc', '-s'], input=self.script,
                                cwd=self.root, env=dict(PATH=os.environ['PATH'], FAIL=fail),
                                capture_output=True, text=True, encoding='utf-8', timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.meta.read_bytes(), old)
        self.assertEqual(self.meta.stat().st_ino, stamp)
        return result

    def test_repair_config_defines_and_runs_config_tls_cert_standalone(self):
        custom = self.root / 'custom certs'
        for cert in ('custom certs/fullchain.pem', str(custom / 'fullchain.pem')):
            with self.subTest(cert=cert):
                result = self.run_repair(cert)
                self.assertIn('证书一致性自愈已启用', result.stdout)
                self.assertIn(f'PathChanged={custom}\n', self.path_unit.read_text())
                self.assertIn('OnUnitActiveSec=30min', (self.root / 'units/hy2-cert-selfheal.timer').read_text())

    def test_unsafe_watch_paths_use_default_certificate_directory(self):
        (self.root / 'linked').symlink_to(self.root / 'custom certs', target_is_directory=True)
        for folder in ('%n', '$HOME', 'tab\tname', 'cr\rname', 'linked', '..', 'missing'):
            with self.subTest(folder=folder):
                if folder not in ('linked', '..', 'missing'):
                    (self.root / folder).mkdir()
                self.run_repair(folder + '/full.pem')
                self.assertIn(f'PathChanged={self.root}/cert\n', self.path_unit.read_text())

    def test_enable_failure_warns_without_aborting_bundle_upgrade(self):
        for fail in ('daemon-reload', 'enable --now hy2-cert-selfheal.timer', 'enable --now hy2-cert-selfheal.path'):
            with self.subTest(fail=fail):
                result = self.run_repair('cert/full.pem', fail)
                self.assertIn('证书自愈单元未能启用', result.stderr)
                self.assertNotIn('已启用', result.stdout)
