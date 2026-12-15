"""第五轮排查修复的回归测试（2026-10-15）。

- sing-box server_ports 每项都是「起:止」区间（单写 "443" 会让 sing-box 拒绝整份配置）
- 新增无鉴权的 /api/health 存活探针
- 面板自更新后起不来会自动回滚
- reality-online 在流量超额停用期间不重启 xray
- Reality / GOST 端口在 ufw / firewalld 上放行与收回
"""
import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import portal  # noqa: E402
from test_round2_fixes import PortalServer  # noqa: E402

TREE = ast.parse((ROOT / 'portal.py').read_text(encoding='utf-8'))
META = {'public_ip': '203.0.113.10', 'server_name': 'node.example.com', 'listen_port': 443,
        'auth_password': 'pw', 'obfs_password': 'o', 'is_insecure': False,
        'hop_port_range': '20000-40000'}


def parse_sing_box_ports(items):
    """与 sing-quic hysteria.ParsePorts 同一规则：每项必须含冒号。"""
    ports = []
    for item in items:
        if ':' not in item:
            raise ValueError('bad port range: ' + item)
        start, end = item.split(':', 1)
        ports.extend(range(int(start or 0), int(end or 65535) + 1))
    return ports


class SingBoxPortsTest(unittest.TestCase):
    def sing(self, meta):
        sing = portal.artifacts(meta)[-1]
        return json.loads(sing) if isinstance(sing, str) else sing

    def find_hy2(self, sing):
        if isinstance(sing, dict) and sing.get('type') == 'hysteria2':
            return sing
        for value in (sing.values() if isinstance(sing, dict) else sing if isinstance(sing, list) else []):
            found = self.find_hy2(value)
            if found:
                return found
        return None

    def test_every_entry_is_a_range_sing_box_accepts(self):
        outbound = self.find_hy2(self.sing(META))
        self.assertEqual(outbound['server_ports'], ['443:443', '20000:40000'])
        ports = parse_sing_box_ports(outbound['server_ports'])
        self.assertIn(443, ports)
        self.assertIn(20000, ports)
        self.assertIn(40000, ports)

    def test_without_hopping_uses_plain_server_port(self):
        outbound = self.find_hy2(self.sing(dict(META, hop_port_range='')))
        self.assertEqual(outbound['server_port'], 443)
        self.assertNotIn('server_ports', outbound)


class HealthEndpointTest(PortalServer):
    def test_health_needs_no_auth_and_leaks_nothing(self):
        status, body = self.request('/api/health')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {'ok': True})

    def test_other_api_routes_still_require_auth(self):
        self.assertEqual(self.request('/api/v1/users/list')[0], 401)


@unittest.skipIf(os.name != 'posix', '需要 POSIX shell 与可执行桩')
class SelfUpdateRollbackTest(unittest.TestCase):
    def run_script(self, healthy, *, recovered=False, fail_restore=False, fail_stop=False):
        temp = tempfile.TemporaryDirectory(prefix='hy2-self-update-')
        self.addCleanup(temp.cleanup)
        td = Path(temp.name)
        bindir = td / 'bin'
        bindir.mkdir()
        log = td / 'calls.log'
        for name in ('systemctl', 'logger'):
            stub = bindir / name
            stub.write_text('#!/bin/sh\necho "%s $*" >> "$TEST_LOG"\n' % name +
                            'if [ "$1" = stop ]; then exit "$STOP_RC"; fi\n')
            stub.chmod(0o755)
        py = bindir / 'python3'
        # A probe against a mixed bundle could still appear healthy. In that
        # case the updater must never restart or trust the probe at all.
        py.write_text('''#!/bin/sh
version=$(cat "$TEST_DIR/portal.py")
echo "probe $version" >> "$TEST_LOG"
if [ -f "$TEST_DIR/blocked" ]; then exit 0; fi
if [ "$version" = old ]; then exit "$OLD_PROBE_RC"; fi
exit "$NEW_PROBE_RC"
''')
        py.chmod(0o755)
        if fail_restore:
            move = bindir / 'mv'
            move.write_text('''#!/bin/sh
for dst in "$@"; do :; done
case "$dst" in
  "$TEST_DIR"/*.py)
    if [ ! -f "$TEST_DIR/blocked" ]; then
      echo "$dst" > "$TEST_DIR/blocked"
      exit 1
    fi ;;
esac
exec /bin/mv "$@"
''')
            move.chmod(0o755)
        self.backups = []
        for filename in portal.PORTAL_BUNDLE_FILES:
            dest = td / filename
            dest.write_text('new')
            dest.chmod(0o644)
            bak = td / (filename + '.bak')
            bak.write_text('old')
            bak.chmod(0o600)
            self.backups.append((dest, bak))
        dest = td / 'portal.py'
        added = td / 'added.py'
        added.write_text('new file')
        self.marker = td / 'portal-rollback-failed'
        if getattr(self, 'stale_marker', False):
            self.marker.write_text('portal rollback failed at 2026-10-01\n')
        script = portal.portal_update_restart_script(1, self.backups, [added], wait_seconds=2,
                                                     marker_path=self.marker)
        script = script.replace('sleep 1', 'sleep 0')
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ['PATH'],
                   TEST_DIR=str(td), TEST_LOG=str(log), NEW_PROBE_RC='0' if healthy else '1',
                   OLD_PROBE_RC='0' if recovered else '1', STOP_RC='1' if fail_stop else '0')
        self.result = subprocess.run(['bash', '-c', script], env=env, cwd=td, timeout=30,
                                     capture_output=True, text=True, encoding='utf-8')
        return dest.read_text(), added.exists(), log.read_text(), dest.stat().st_mode & 0o777

    def test_unhealthy_update_rolls_back_and_restarts(self):
        content, added_exists, calls, mode = self.run_script(healthy=False)
        self.assertEqual(content, 'old')
        self.assertEqual(mode, 0o600)
        self.assertFalse(added_exists)
        self.assertEqual(calls.count('systemctl restart hysteria-portal'), 2)
        self.assertEqual(calls.count('systemctl reset-failed hysteria-portal'), 2)
        lines = [line.strip() for line in calls.splitlines() if line.strip().startswith('systemctl ')]
        self.assertEqual(lines, [
            'systemctl reset-failed hysteria-portal',
            'systemctl restart hysteria-portal',
            'systemctl stop hysteria-portal',
            'systemctl reset-failed hysteria-portal',
            'systemctl restart hysteria-portal',
        ])
        self.assertIn('logger', calls)

    def test_healthy_update_is_kept(self):
        content, added_exists, calls, mode = self.run_script(healthy=True)
        self.assertEqual(content, 'new')
        self.assertEqual(mode, 0o644)
        self.assertTrue(added_exists)
        self.assertEqual(calls.count('systemctl restart hysteria-portal'), 1)
        self.assertEqual(calls.count('systemctl reset-failed hysteria-portal'), 1)
        self.assertNotIn('systemctl stop', calls)


@unittest.skipIf(os.name != 'posix', '需要 POSIX shell 与可执行桩')
class RollbackMarkerTest(SelfUpdateRollbackTest):
    """成功更新后清掉上一次的回滚失败标记，双重失败时才写（2026-11-04 修）。"""
    stale_marker = True

    def test_healthy_update_clears_stale_marker(self):
        self.run_script(healthy=True)
        self.assertFalse(self.marker.exists(), '旧的回滚失败标记在成功更新后仍然留着')

    def test_double_failure_writes_marker(self):
        self.run_script(healthy=False)
        self.assertIn('portal rollback failed', self.marker.read_text())

    def test_verified_recovery_clears_stale_marker(self):
        _, added_exists, calls, _ = self.run_script(healthy=False, recovered=True)
        self.assertEqual(self.result.returncode, 0, self.result.stderr)
        self.assertFalse(added_exists)
        for dest, _ in self.backups:
            self.assertEqual(dest.read_text(), 'old', dest.name)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600, dest.name)
        restart = 'systemctl restart hysteria-portal'
        self.assertEqual(calls.count(restart), 2, calls)
        self.assertIn('probe new', calls)
        self.assertIn('probe old', calls)
        self.assertLess(calls.rindex(restart), calls.index('probe old'))
        self.assertFalse(self.marker.exists(), '旧门户通过健康检查后应清除上次失败标记')

    def test_failed_restore_leaves_marker_and_never_restarts_mixed_bundle(self):
        self.stale_marker = False
        _, added_exists, calls, _ = self.run_script(healthy=False, fail_restore=True)
        report = calls + self.result.stdout + self.result.stderr
        blocked = self.marker.parent / 'blocked'
        self.assertTrue(blocked.is_file(), report)
        self.assertIn('systemctl stop hysteria-portal', calls)
        failed = Path(blocked.read_text().strip())
        self.assertIn(failed, [dest for dest, _ in self.backups])
        for dest, bak in self.backups:
            self.assertEqual(dest.read_text(), 'new' if dest == failed else 'old', dest.name)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o644 if dest == failed else 0o600, dest.name)
            self.assertEqual(bak.read_text(), 'old', dest.name)
        self.assertFalse(added_exists)
        self.assertNotEqual(self.result.returncode, 0, report)
        self.assertEqual(calls.count('systemctl restart hysteria-portal'), 1, calls)
        self.assertNotIn('回滚后已恢复', report)
        self.assertTrue(self.marker.is_file(), report)
        marker = self.marker.read_text(encoding='utf-8')
        self.assertIn('portal rollback failed', marker)
        self.assertRegex(report + marker, '回滚不完整|恢复失败')
        self.assertIn(failed.name, report + marker)

    def test_failed_stop_prevents_any_restore_or_second_restart(self):
        self.stale_marker = False
        _, added_exists, calls, _ = self.run_script(healthy=False, fail_stop=True)
        self.assertNotEqual(self.result.returncode, 0)
        self.assertEqual(calls.count('systemctl stop hysteria-portal'), 1)
        self.assertEqual(calls.count('systemctl restart hysteria-portal'), 1)
        self.assertTrue(added_exists)
        self.assertTrue(self.marker.exists())
        for dest, backup in self.backups:
            self.assertEqual(dest.read_text(), 'new')
            self.assertEqual(backup.read_text(), 'old')

    test_unhealthy_update_rolls_back_and_restarts = None
    test_healthy_update_is_kept = None


class SelfUpdateScriptShapeTest(unittest.TestCase):
    def test_script_probes_health_and_restores_backups(self):
        script = portal.portal_update_restart_script(
            18080, [(Path('/etc/hysteria/portal.py'), Path('/etc/hysteria/portal.py.bak'))],
            [Path('/etc/hysteria/new.py')])
        self.assertIn('127.0.0.1:18080/api/health', script)
        self.assertIn('portal.py.bak', script)
        self.assertIn('new.py', script)
        self.assertIn('&& { rm -f', script)  # 健康后清掉旧的回滚失败标记再退出
        # 升级重启与自动回滚重启前都必须先清理失败计数，避免撞上 StartLimitBurst 导致回滚也被拒。
        self.assertEqual(script.count('systemctl reset-failed hysteria-portal'), 2)
        parts = script.split('systemctl restart hysteria-portal')
        self.assertEqual(len(parts), 3)
        self.assertIn('systemctl reset-failed hysteria-portal', parts[0])
        self.assertIn('systemctl reset-failed hysteria-portal', parts[1])

    def test_update_handler_uses_rollback_script(self):
        src = (ROOT / 'portal.py').read_text(encoding='utf-8')
        target = next(n for n in ast.walk(TREE) if isinstance(n, ast.Call)
                      and isinstance(n.func, ast.Name) and n.func.id == 'portal_update_restart_script')
        self.assertEqual([ast.unparse(a) for a in target.args], ["data['port']", 'backups', 'created'])
        self.assertIn('meter_check', [kw.arg for kw in target.keywords])
        self.assertNotIn("['bash', '-c', 'sleep 1; systemctl restart hysteria-portal']", src)


class RealityOnlineSuspensionTest(unittest.TestCase):
    def test_reality_online_checks_suspension_before_restarting_xray(self):
        branch = next(n for n in ast.walk(TREE) if isinstance(n, ast.If)
                      and ast.unparse(n.test) == "target == 'reality-online'")
        first = ast.unparse(branch.body[0])
        self.assertIn("unit_suspended('xray')", first)
        self.assertIn('409', first)


class FirewallPortTest(unittest.TestCase):
    def call(self, port, open_=True, ufw=True, firewalld=False):
        calls = []

        def run(cmd, **kwargs):
            calls.append(cmd)
            out = 'Status: active\n' if cmd[:2] == ['ufw', 'status'] else ''
            return SimpleNamespace(returncode=0, stdout=out)

        which = {'ufw': '/usr/sbin/ufw' if ufw else None,
                 'firewall-cmd': '/usr/bin/firewall-cmd' if firewalld else None}
        with mock.patch.object(portal.shutil, 'which', side_effect=which.get), \
                mock.patch.object(portal.subprocess, 'run', side_effect=run), \
                mock.patch.object(portal, '_systemd_state', return_value='active' if firewalld else 'inactive'):
            portal.firewall_port(port, 'tcp', open_=open_)
        return calls

    def test_ufw_open_and_close(self):
        self.assertIn(['ufw', 'allow', '8443/tcp'], self.call(8443))
        self.assertIn(['ufw', 'delete', 'allow', '8443/tcp'], self.call(8443, open_=False))

    def test_firewalld_open(self):
        calls = self.call(8443, ufw=False, firewalld=True)
        self.assertIn(['firewall-cmd', '--add-port=8443/tcp', '--permanent'], calls)

    def test_firewalld_uses_the_default_zone(self):
        """不写死 public（2026-11-03 修）：默认区是 drop / external 的机器上规则不生效。

        firewall-cmd 省略 --zone 时作用于默认区（firewall-cmd(1)）。
        """
        for open_ in (True, False):
            calls = self.call(8443, ufw=False, firewalld=True, open_=open_)
            fw = [c for c in calls if c and c[0] == 'firewall-cmd' and '--reload' not in c]
            self.assertTrue(fw)
            self.assertFalse(any(arg.startswith('--zone') for c in fw for arg in c), fw)

    def test_shell_installers_use_the_default_zone(self):
        root = Path(portal.__file__).resolve().parent
        for name in ('install.sh', 'awgctl.sh'):
            text = (root / name).read_text(encoding='utf-8')
            calls = [l for l in text.splitlines() if l.strip().startswith('firewall-cmd ')]
            self.assertTrue(calls, name)
            self.assertFalse([l for l in calls if '--zone=' in l], name)

    def test_no_firewall_means_no_calls(self):
        self.assertEqual(self.call(8443, ufw=False, firewalld=False), [])

    def test_invalid_port_is_ignored(self):
        self.assertEqual(self.call('abc'), [])
        self.assertEqual(self.call(0), [])

    def test_firewall_errors_never_propagate(self):
        with mock.patch.object(portal.shutil, 'which', return_value='/usr/sbin/ufw'), \
                mock.patch.object(portal.subprocess, 'run', side_effect=OSError('boom')):
            portal.firewall_port(8443)

    def test_reality_and_proxy_paths_open_ports(self):
        src = (ROOT / 'portal.py').read_text(encoding='utf-8')
        self.assertIn("firewall_port(new_rcfg.get('port'), 'tcp', open_=True)", src)
        self.assertIn("firewall_port(port, 'tcp', open_=True)", src)
        self.assertIn("firewall_port(item.get('port'), 'tcp', open_=False)", src)


if __name__ == '__main__':
    unittest.main()
