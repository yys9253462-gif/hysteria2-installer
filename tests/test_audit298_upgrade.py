"""独立门户校验进程的资源边界、故障分类及写盘补偿。"""
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class Upgrade(unittest.TestCase):
    def test_legacy_controller_and_missing_swap_counter(self):
        unit = '/system.slice/hysteria-portal-verify-' + 'a'*32 + '.service'

        def read(path):
            if path.name == 'cgroup':
                return group
            if path.name == 'memory.max':
                return str(224 * 1024**2)
            raise FileNotFoundError()

        with patch.object(Path, 'read_text', autospec=True, side_effect=read), \
                patch.object(portal, '_portable_verifier_budget') as cap:
            group = '0::' + unit
            portal.portal_check_budget()
            cap.assert_not_called()
            group = '1:name=systemd:' + unit + '\n0::/user.slice'
            portal.portal_check_budget()
            cap.assert_called_once()
            group = '1:memory:/system.slice/hysteria-portal.service'
            with self.assertRaises(RuntimeError):
                portal.portal_check_budget()

    def test_unlimited_swap_only_on_confirmed_no_swap_host(self):
        unit = '/system.slice/hysteria-portal-verify-' + 'a'*32 + '.service'
        fake = {'cgroup': '0::' + unit, 'memory.max': str(224*1024**2),
                'memory.swap.max': 'max', 'meminfo': 'SwapFree: 0 kB\nSwapTotal: 512 kB\n'}
        with patch.object(Path, 'read_text', autospec=True, side_effect=lambda p, **kw: fake[p.name]), \
                patch.object(portal, '_portable_verifier_budget') as cap:
            with self.assertRaises(RuntimeError):
                portal.portal_check_budget()
            fake['meminfo'] = 'SwapTotal: 0 kB\n'
            portal.portal_check_budget()
            cap.assert_called_once()

    def test_isolated_host_swap_does_not_raise_worker_or_ancestor_limit(self):
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            (proc / 'self').mkdir()
            (proc / 'self/cgroup').write_text('0::/worker')
            (proc / 'meminfo').write_text('MemTotal: 524288 kB\nMemAvailable: 49152 kB\nSwapFree: 1048576 kB\nAnonPages: 262144 kB\n')
            base = proc / 'cg'
            worker = base / 'worker'
            worker.mkdir(parents=True)
            mib = 1024**2
            for name, value in [('memory.max', 224), ('memory.current', 48),
                                ('memory.swap.max', 0), ('memory.swap.current', 0)]:
                (worker / name).write_text(str(value*mib))
            self.assertEqual(portal._portal_update_headroom(proc, base), 48*mib)
            self.assertEqual(portal._portal_update_headroom(proc, base, isolated=True), 176*mib)
            (base / 'memory.max').write_text(str(500*mib))
            (base / 'memory.current').write_text(str(420*mib))
            self.assertEqual(portal._portal_update_headroom(proc, base, isolated=True), 80*mib)

    @unittest.skipIf(portal.resource is None, 'POSIX address space limit')
    def test_portable_cap_applied_before_loading_worker(self):
        with tempfile.TemporaryDirectory() as d:
            program = Path(d) / 'check.py'
            program.write_text('import resource, sys\nprint(resource.getrlimit(resource.RLIMIT_AS), sys.argv[1:])\n')
            cap = 224*1024**2
            result = subprocess.run([sys.executable, '-I', '-B', '-c', portal._PORTABLE_VERIFY_BOOTSTRAP,
                                     str(cap), str(program), 'verify-portal-update', '--portable'],
                                    capture_output=True, text=True, timeout=10, check=True)
            self.assertEqual(result.stdout.strip(), f"{cap, cap} ['verify-portal-update', '--portable']")

    def test_rate_limit_and_timeout_details_safe_for_display(self):
        url = 'https://example.invalid/private'
        for exc, kind in [(urllib.error.HTTPError(url, 429, 'sample', {}, io.BytesIO()), 'rate'),
                          (TimeoutError(url), 'network')]:
            with tempfile.TemporaryDirectory() as d, patch.object(
                    portal.urllib.request, 'urlopen', side_effect=exc):
                with self.assertRaises(OSError):
                    portal.stage_portal_update('d'*40, d)
                error = json.loads((Path(d) / 'error.json').read_text())
                self.assertEqual(error, {'kind': kind, 'file': portal.PORTAL_BUNDLE_FILES[0]})
                self.assertNotIn('private', str(error))
                self.assertFalse((Path(d) / 'verified.json').exists())

    def test_fallback_only_for_unsupported_environment_and_empty_stage(self):
        for mode, attempts, message in [('option', 2, '内存'), ('receipt', 1, '摘要'),
                                        ('timeout', 1, '超时'), ('kill', 1, '内存')]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as d:
                def run(command, **kwargs):
                    if command[-1] == '--portable':
                        portal._record_verification_error(command[-2], 'memory')
                        return subprocess.CompletedProcess(command, 1)
                    if mode == 'timeout':
                        raise subprocess.TimeoutExpired(command, 575)
                    if mode == 'kill':
                        return subprocess.CompletedProcess(command, 137)
                    kwargs['stderr'].write(b"unrecognized option '--collect'")
                    if mode == 'receipt':
                        portal._record_verification_error(command[-1], 'digest', 'portal.py')
                    return subprocess.CompletedProcess(command, 1)

                runner = Mock(side_effect=run)
                temp = tempfile.TemporaryDirectory
                with patch.object(portal.shutil, 'which', return_value='/test/systemd-run'), \
                        patch.object(portal, 'Path', side_effect=lambda x: Path(d) if str(x) == '/run/systemd/system' else Path(x)), \
                        patch.object(portal.tempfile, 'TemporaryDirectory', side_effect=lambda **kw: temp(dir=d)), \
                        patch.object(portal.subprocess, 'run', runner), \
                        self.assertRaisesRegex(RuntimeError, message) as caught:
                    with portal.verified_portal_update(Path(d) / 'portal.py', 'd'*40):
                        self.fail('invalid receipt accepted')
                self.assertNotIn(d, str(caught.exception))
                self.assertEqual(runner.call_count, attempts)

    def test_out_of_memory_while_registering_rollback_keeps_original_intact(self):
        class FullLedger(list):
            def append(self, item):
                raise MemoryError()

        for exists in (True, False):
            with tempfile.TemporaryDirectory() as d:
                dest = Path(d) / 'portal.py'
                if exists:
                    dest.write_bytes(b'old')
                txn = portal.PortalBundleTransaction(Path(d))
                txn.created, txn.backups = FullLedger(), FullLedger()
                with self.assertRaises(MemoryError):
                    txn.publish([('portal.py', b'new')])
                self.assertEqual(txn.rollback(), [])
                self.assertEqual(dest.read_bytes() if dest.exists() else None, b'old' if exists else None)
