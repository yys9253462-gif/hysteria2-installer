"""Behavior tests for the Web/CLI portal update lock; no service commands run."""
import ast
import contextlib
import io
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

try:
    import fcntl
except ImportError:
    fcntl = None

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402

TREE = ast.parse((ROOT / 'portal.py').read_text(encoding='utf-8'))
NAMES = {'portal_update_process_lock', 'portal_update_restart_prefix', 'portal_start_update',
         '_h_post_do_upgrade', '_h_post_do_upgrade_impl',
         # 2026-10-31：do-upgrade 落盘后会清理旧的 `.bak-<stamp>`，
         # 避免小盘 VPS 被多轮更新写满（写满后 portal.json 的原子写会失败）。
         '_prune_portal_backups'}
FUNCTIONS = [node for node in ast.walk(TREE)
             if isinstance(node, ast.FunctionDef) and node.name in NAMES]
BUNDLE = ('portal.py', 'portal_assets.py', 'usage-meter-core-20261007-v1.py',
          'usage-meter-readers-20261007-v1.py', 'usage-meter-runtime-20261007-v1.py',
          'usage-meter-xray-config-20261007-v1.py')
# Independent process uses the same flock protocol as install.sh, without importing portal.
PROBE = '''import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(9)
os.close(fd)
'''
HOLDER = '''import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
print('ready', flush=True)
sys.stdin.buffer.read(1)
os.close(fd)
'''
CHILD = '''import os, sys
os.fstat(int(sys.argv[1]))
os.write(int(sys.argv[2]), b'R')
os.close(int(sys.argv[2]))
assert os.read(int(sys.argv[3]), 3) == b'go\\n'
os.close(int(sys.argv[3]))
sys.stdin.buffer.read(1)
'''


class UpdateHeadroomTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.proc = Path(temp.name) / 'proc'
        self.root = Path(temp.name) / 'cgroup'
        (self.proc / 'self').mkdir(parents=True)
        (self.proc / 'self/cgroup').write_text('0::/system.slice/portal.service\n')
        self.group = self.root / 'system.slice' / 'portal.service'
        self.group.mkdir(parents=True)

    def limits(self, group, ram, used, swap, swapped):
        for field, value in [('memory.max', ram), ('memory.current', used),
                             ('memory.swap.max', swap), ('memory.swap.current', swapped)]:
            (group / field).write_text('max' if value is None else str(value * 1024**2))

    def test_tightest_remaining_limits_win_across_parent_and_service(self):
        (self.proc / 'meminfo').write_text('MemAvailable: 4000000 kB\nSwapFree: 2500000 kB\n')
        self.limits(self.group, 96, 75, 48, 5)
        self.limits(self.group.parent, 256, 240, None, 10)
        self.assertEqual(portal._portal_update_headroom(self.proc, self.root), (16 + 43) * 1024**2)

    def test_no_free_swap_and_namespace_root(self):
        (self.proc / 'self/cgroup').write_text('0::/\n')
        (self.proc / 'meminfo').write_text('MemAvailable: 131072 kB\nSwapFree: 0 kB\n')
        self.limits(self.root, 96, 75, 48, 0)
        self.assertEqual(portal._portal_update_headroom(self.proc, self.root), 21 * 1024**2)
        self.limits(self.root, None, 20, None, 0)
        self.assertEqual(portal._portal_update_headroom(self.proc, self.root), 128 * 1024**2)

    def test_unreadable_limits_do_not_disable_syntax_validation(self):
        self.assertIsNone(portal._portal_update_headroom(self.proc, self.root))
        with patch.object(portal, '_portal_update_headroom', return_value=None):
            with self.assertRaises(SyntaxError):
                portal.PortalBundleTransaction.validate_source('portal.py', b'return 1')


class PortalUpdateFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        for name in BUNDLE:
            (self.base / name).write_bytes(b'# old\n')
        self.lock_path = self.base / '.portal-update.lock'
        self.lock = threading.Lock()
        self.popen = Mock()
        self.fetch = Mock(return_value=b'# new\n')
        @contextlib.contextmanager
        def verification(program, ref):
            # Only replace systemd and the remote transport. Retain the production worker,
            # differential validation, parent receipt validation and transaction.
            seen = {}
            def fetch(name, **kwargs):
                return seen[name]
            def expected(name, **kwargs):
                seen[name] = self.fetch(name, **kwargs)
                return portal.git_blob_sha(seen[name])
            def execute(command, **kwargs):
                self.assertIn('--property=MemoryMax=%dM' % portal.PORTAL_CHECK_MEMORY_MIB, command)
                self.assertIn('--property=MemorySwapMax=0', command)
                self.assertIn('--property=ProtectSystem=strict', command)
                self.assertIn('--property=ReadWritePaths=' + command[-1], command)
                self.assertEqual(command[-4:-2], [str(program), 'verify-portal-update'])
                self.assertLess(kwargs['timeout'], 600)
                try:
                    portal.stage_portal_update(command[-2], command[-1], program.parent)
                    return SimpleNamespace(returncode=0)
                except (ValueError, OSError, SyntaxError, MemoryError):
                    return SimpleNamespace(returncode=1)
            temporary = tempfile.TemporaryDirectory
            with patch.object(portal, '_remote_blob_sha', side_effect=expected), \
                 patch.object(portal, '_fetch_repo_file', side_effect=fetch), \
                 patch.object(portal, 'resolve_update_ref', return_value='a' * 40), \
                 patch.object(portal.shutil, 'which', return_value='/fixture/systemd-run'), \
                 patch.object(portal, 'Path', wraps=Path) as paths, \
                 patch.object(portal.tempfile, 'TemporaryDirectory', side_effect=lambda **kw: temporary(dir=self.base)), \
                 patch.object(portal, 'subprocess', SimpleNamespace(run=execute, DEVNULL=subprocess.DEVNULL)):
                paths.side_effect = lambda path: self.base if str(path) == '/run/systemd/system' else Path(path)
                with portal.verified_portal_update(program, ref) as bundle:
                    yield bundle

        self.env = {
            'verified_portal_update': verification,
            'ast': ast, 'os': os, 'Path': Path, 'fcntl': fcntl, 'uuid': uuid, 'select': select,
            # 2026-10-31：备份/临时文件名现在带时间戳（固定名 .bak/.new 会跨轮次
            # 互相覆盖，导致回滚到也是坏的那一版），需要 time 与 shlex。
            'time': time, 'shlex': shlex,
            'parse_qs': parse_qs, 're': re, 'shutil': shutil,
            'PORTAL_SELF': self.base / 'portal.py',
            'data_lock': threading.RLock(),
            '_read_admin_body': portal._read_admin_body,
            '_reject_admin_request': portal._reject_admin_request,
            '_UnitSuspendedError': portal._UnitSuspendedError,
            '_ForeignUnitError': portal._ForeignUnitError,
            'PortalBundleTransaction': portal.PortalBundleTransaction,
            'PORTAL_BUNDLE_FILES': BUNDLE,
            '_MaintenanceBusy': portal._MaintenanceBusy,
            '_exclusive_maintenance': portal._exclusive_maintenance,
            'portal_upgrade_lock': self.lock, 'data': {'port': 18080},
            '_log_ignored': lambda *args: None,
            'portal_update_restart_script': Mock(return_value='exit 0'),
            'subprocess': SimpleNamespace(Popen=self.popen, DEVNULL=subprocess.DEVNULL),
        }
        exec(compile(ast.Module(body=FUNCTIONS, type_ignores=[]), str(ROOT / 'portal.py'), 'exec'), self.env)
        class Handler:
            def is_authenticated(self): return True
            def reply_json(self, code, payload): return code, payload
            # 2026-10-31：重型端点会传 heavy=True 申领独立并发槽
            # （见 portal.ThreadingHTTPServer.__init__）。桩要跟上真实签名，
            # 否则测的根本不是生产路径。
            def _extend_deadline(self, seconds, heavy=False): return True
        Handler._h_post_do_upgrade = self.env['_h_post_do_upgrade']
        Handler._h_post_do_upgrade_impl = self.env['_h_post_do_upgrade_impl']
        self.Handler = Handler
        # Most tests isolate lock behavior from the host's service manager.
        self.restart_prefix = self.env['portal_update_restart_prefix']
        self.env['portal_update_restart_prefix'] = lambda: ['bash', '-c']
        self.popen.side_effect = self.ready_process

    def ready_process(self, command, **kwargs):
        if kwargs.get('pass_fds'):
            child = subprocess.Popen(command, **kwargs)
            self.addCleanup(lambda: child.wait(timeout=10))
            return child
        return SimpleNamespace(poll=lambda: None)

    def handler(self, body=b'target=portal'):
        handler = self.Handler()
        handler.headers = {'Content-Length': str(len(body))}
        handler.rfile = io.BytesIO(body)
        return handler

    def update(self):
        return self.handler()._h_post_do_upgrade('')

    def probe(self):
        result = subprocess.run([sys.executable, '-I', '-c', PROBE, str(self.lock_path)],
                                capture_output=True, timeout=10)
        self.assertIn(result.returncode, (0, 9), result.stderr.decode())
        return result.returncode

    def spawn(self, code, *args, wait_ready=True, **kwargs):
        child = subprocess.Popen([sys.executable, '-I', '-c', code, *map(str, args)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, **kwargs)
        def finish():
            if child.returncode is not None:
                return
            try:
                child.communicate(b'x', timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate(timeout=10)
        self.addCleanup(finish)
        if wait_ready:
            self.assertEqual(child.stdout.readline(), b'ready\n')
        return child


@unittest.skipIf(fcntl is None, 'requires POSIX flock; run on Linux')
class PortalUpdateProcessLockTests(PortalUpdateFixture):
    def test_missing_service_manager_rejects_before_download_or_publish(self):
        self.env['verified_portal_update'] = portal.verified_portal_update
        self.env['portal_update_restart_prefix'] = self.restart_prefix
        with patch.object(Path, 'is_dir', return_value=False), \
             patch.object(portal.shutil, 'which', return_value='/fixture/systemd-run'), \
             patch.object(portal.subprocess, 'run') as run, \
             patch.object(portal, 'resolve_update_ref') as resolve:
            status, payload = self.update()
        self.assertEqual(status, 500)
        self.assertIn('终端安装器', payload['error'])
        self.assert_original_bundle()
        self.assertFalse(list(self.base.glob('*.bak-*')))
        self.popen.assert_not_called()
        run.assert_not_called()
        resolve.assert_not_called()
        self.assertEqual(self.probe(), 0)

    def test_low_memory_rejects_before_publication_and_releases_lock(self):
        with patch.object(portal, '_portal_update_headroom', return_value=12 * 1024**2):
            status, payload = self.update()
        self.assertEqual(status, 500)
        self.assertIs(payload['ok'], False)
        self.assertIn('内存', payload['error'])
        self.assertIn('%d MiB' % portal.PORTAL_CHECK_MEMORY_MIB, payload['error'])
        self.assert_original_bundle()
        self.assertFalse(list(self.base.glob('*.bak-*')))
        self.popen.assert_not_called()
        self.assertEqual(self.probe(), 0)
        self.assertFalse(self.lock.locked())

    def test_compile_rejects_invalid_module_and_never_runs_download(self):
        self.fetch.side_effect = [b'raise RuntimeError("never execute")', b'return 1']
        status, payload = self.update()
        self.assertEqual(status, 500)
        self.assertIn('portal_assets.py', payload['error'])
        self.assertEqual(self.fetch.call_count, 2)
        self.assert_original_bundle()
        self.popen.assert_not_called()

    def test_external_lock_rejects_handler_before_backup_or_write(self):
        self.spawn(HOLDER, self.lock_path)
        inode = self.lock_path.stat().st_ino
        status, payload = self.update()
        self.assertEqual(status, 409, payload)
        self.popen.assert_not_called()
        self.assertFalse(list(self.base.glob('*.bak')))
        self.assertFalse(list(self.base.glob('*.new')))
        for name in BUNDLE:
            self.assertEqual((self.base / name).read_bytes(), b'# old\n')
        self.assertEqual(self.lock_path.stat().st_ino, inode)

    def test_real_handler_hands_lock_to_child_until_child_exits(self):
        child = None
        passed_fd = None
        def launch(command, **kwargs):
            nonlocal child, passed_fd
            self.assertEqual(command[:2], ['bash', '-c'])
            self.assertTrue(kwargs['start_new_session'])
            self.assertEqual(len(kwargs['pass_fds']), 3)
            passed_fd = kwargs['pass_fds'][0]
            self.assertEqual(self.probe(), 9)
            child = self.spawn(CHILD, *kwargs['pass_fds'], pass_fds=kwargs['pass_fds'],
                               wait_ready=False, start_new_session=kwargs['start_new_session'])
            return child
        self.popen.side_effect = launch
        status, payload = self.update()
        self.assertEqual(status, 200, payload)
        self.assertIsNotNone(child)
        self.assertFalse(self.lock.locked())
        with self.assertRaises(OSError):
            os.fstat(passed_fd)  # parent closed its copy, without LOCK_UN
        inode = self.lock_path.stat().st_ino
        self.assertEqual(self.probe(), 9)
        self.assertEqual(self.update()[0], 409)  # fresh handler/thread lock is free
        child.communicate(b'x', timeout=10)
        self.assertEqual(child.returncode, 0)
        self.assertEqual(self.probe(), 0)
        self.assertEqual(self.lock_path.stat().st_ino, inode)

    def test_lock_covers_download_backup_write_and_script_generation(self):
        self.fetch.side_effect = lambda *args, **kwargs: (self.assertEqual(self.probe(), 9) or b'# new\n')
        original_copy = shutil.copy2
        def copy(*args, **kwargs):
            self.assertEqual(self.probe(), 9)
            return original_copy(*args, **kwargs)
        original_replace = os.replace
        def replace(*args, **kwargs):
            self.assertEqual(self.probe(), 9)
            return original_replace(*args, **kwargs)
        self.env['portal_update_restart_script'].side_effect = lambda *args, **kwargs: (self.assertEqual(self.probe(), 9) or 'exit 0')
        with patch.object(shutil, 'copy2', side_effect=copy), patch.object(os, 'replace', side_effect=replace):
            self.assertEqual(self.update()[0], 200)
        self.assertEqual(self.probe(), 0)

    def test_systemd_handler_passes_fd_to_independent_scope_command(self):
        self.env['portal_update_restart_prefix'] = self.restart_prefix
        child = None
        def launch(command, **kwargs):
            nonlocal child
            self.assertEqual(command[:3], ['/stub/systemd-run', '--scope', '--quiet'])
            self.assertTrue(command[3].startswith('--unit=hysteria-portal-update-'))
            self.assertEqual(command[4:6], ['bash', '-c'])
            child = self.spawn(CHILD, *kwargs['pass_fds'], pass_fds=kwargs['pass_fds'], wait_ready=False)
            return child
        self.popen.side_effect = launch
        with patch.object(Path, 'is_dir', return_value=True), \
             patch.object(shutil, 'which', return_value='/stub/systemd-run'):
            self.assertEqual(self.update()[0], 200)
        self.assertEqual(self.probe(), 9)
        child.communicate(b'x', timeout=10)
        self.assertEqual(self.probe(), 0)

    def test_systemd_without_runner_fails_before_download_or_write(self):
        self.env['portal_update_restart_prefix'] = self.restart_prefix
        with patch.object(Path, 'is_dir', return_value=True), \
             patch.object(shutil, 'which', return_value=None):
            status, payload = self.update()
        self.assertEqual(status, 500, payload)
        self.fetch.assert_not_called()
        self.popen.assert_not_called()
        self.assertFalse(list(self.base.glob('*.bak')))
        self.assertEqual(self.probe(), 0)

    def test_download_failure_releases_lock(self):
        self.fetch.side_effect = OSError('download failed')
        self.assertEqual(self.update()[0], 500)
        self.assertEqual(self.probe(), 0)
        self.assertFalse(self.lock.locked())

    def test_write_failure_rolls_back_under_lock_then_releases(self):
        original_copy = shutil.copy2
        def copy(*args, **kwargs):
            self.assertEqual(self.probe(), 9)
            return original_copy(*args, **kwargs)
        with patch.object(os, 'replace', side_effect=OSError('replace failed')), \
             patch.object(shutil, 'copy2', side_effect=copy):
            self.assertEqual(self.update()[0], 500)
        self.assertEqual((self.base / 'portal.py').read_bytes(), b'# old\n')
        self.assertEqual(self.probe(), 0)
        self.popen.assert_not_called()

    def assert_original_bundle(self):
        for name in BUNDLE:
            self.assertEqual((self.base / name).read_bytes(), b'# old\n')

    def test_spawn_failure_releases_lock_and_restores_bundle(self):
        self.popen.side_effect = OSError('spawn failed')
        self.assertEqual(self.update()[0], 500)
        self.assert_original_bundle()
        self.assertEqual(self.probe(), 0)
        self.assertFalse(self.lock.locked())

    def test_unreadable_backup_is_reported_and_other_files_are_restored(self):
        def fail_handoff(*_):
            next(self.base.glob("portal_assets.py.bak-*")).unlink()
            raise OSError('handoff failed')

        self.env['portal_start_update'] = fail_handoff
        status, payload = self.update()
        self.assertEqual(status, 500)
        self.assertFalse(payload['ok'])
        self.assertIn('回滚不完整', payload['error'])
        self.assertIn('portal_assets.py', payload['error'])
        self.assertNotIn('已回滚到原版本', payload['error'])
        for name in BUNDLE:
            expected = b'# new\n' if name == 'portal_assets.py' else b'# old\n'
            self.assertEqual((self.base / name).read_bytes(), expected)
        self.assertEqual(self.probe(), 0)
        self.assertFalse(self.lock.locked())

    def test_scope_early_exit_restores_bundle_and_removes_created_files(self):
        (self.base / BUNDLE[-1]).unlink()
        def launch(command, **kwargs):
            child = subprocess.Popen([sys.executable, '-I', '-c', 'raise SystemExit(3)'],
                                     pass_fds=kwargs['pass_fds'])
            self.addCleanup(lambda: child.wait(timeout=10))
            return child
        self.popen.side_effect = launch
        self.assertEqual(self.update()[0], 500)
        for name in BUNDLE[:-1]:
            self.assertEqual((self.base / name).read_bytes(), b'# old\n')
        self.assertFalse((self.base / BUNDLE[-1]).exists())
        self.assertEqual(self.probe(), 0)

    def test_handshake_timeout_restores_bundle_and_closes_gate(self):
        inherited = []
        def launch(command, **kwargs):
            inherited.extend(kwargs['pass_fds'])
            return SimpleNamespace(terminate=lambda: None, wait=lambda **kw: 0)
        self.popen.side_effect = launch
        with patch.object(select, 'select', return_value=([], [], [])):
            self.assertEqual(self.update()[0], 500)
        self.assert_original_bundle()
        for fd in inherited:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(self.probe(), 0)

    def test_real_bash_handshake_executes_only_after_go_with_high_fds(self):
        # Threaded HTTP servers may have dozens of connections open already.
        reserved = [os.open(os.devnull, os.O_RDONLY) for _ in range(24)]
        self.addCleanup(lambda: [os.close(fd) for fd in reserved])
        marker = self.base / 'script-ran'
        script = 'printf done > ' + shlex.quote(str(marker))
        self.env['portal_update_restart_script'].return_value = script
        children = []
        def launch(command, **kwargs):
            child = subprocess.Popen(command, **kwargs)
            children.append(child)
            self.addCleanup(lambda: child.wait(timeout=10))
            return child
        self.popen.side_effect = launch
        self.assertEqual(self.update()[0], 200)
        children[0].wait(timeout=10)
        self.assertEqual(children[0].returncode, 0)
        self.assertEqual(marker.read_text(), 'done')
        self.assertEqual(self.probe(), 0)

    def test_missing_go_never_executes_script(self):
        marker = self.base / 'must-not-run'
        def launch(command, **kwargs):
            child = subprocess.Popen(command, **kwargs)
            self.addCleanup(lambda: child.wait(timeout=10))
            return child
        self.popen.side_effect = launch
        self.env['portal_update_restart_script'].return_value = 'touch ' + shlex.quote(str(marker))
        # Child really reaches ready, but parent fails before sending go.
        with patch.object(os, 'write', side_effect=OSError('go delivery failed')):
            self.assertEqual(self.update()[0], 500)
        self.assertFalse(marker.exists())
        self.assert_original_bundle()
        self.assertEqual(self.probe(), 0)

    def test_unchanged_bundle_releases_without_spawning(self):
        self.fetch.return_value = b'# old\n'
        self.assertEqual(self.update()[0], 200)
        self.popen.assert_not_called()
        self.assertTrue(self.lock_path.exists())
        self.assertEqual(self.probe(), 0)

    def test_low_memory_second_round_still_verifies_every_unchanged_file(self):
        self.fetch.return_value = b'# old\n'
        with patch.object(portal, '_portal_update_headroom', return_value=0), \
             patch.object(portal.PortalBundleTransaction, 'validate_source',
                          side_effect=AssertionError('unchanged file recompiled')) as validate:
            status, payload = self.update()
        self.assertEqual(status, 200, payload)
        self.assertIs(payload['ok'], True)
        self.assertEqual([call.args[0] for call in self.fetch.call_args_list], list(BUNDLE))
        validate.assert_not_called()
        self.popen.assert_not_called()
        self.assertFalse(list(self.base.glob('*.bak-*')))
        self.assertEqual(self.probe(), 0)

    def test_recheck_rejects_files_changed_since_worker_skipped_compilation(self):
        self.fetch.return_value = b'# old\n'
        real_read = portal.read_staged_portal_file
        def changed_after_worker(directory, name, blob):
            if name == BUNDLE[0]:
                (self.base / name).write_bytes(b'# another installed generation\n')
            return real_read(directory, name, blob)
        with patch.object(portal, 'read_staged_portal_file', side_effect=changed_after_worker):
            status, payload = self.update()
        self.assertEqual(status, 500)
        self.assertIn('在校验期间变化', payload['error'])
        self.assertEqual((self.base / BUNDLE[0]).read_bytes(), b'# another installed generation\n')
        self.assertFalse(list(self.base.glob('*.bak-*')))
        self.popen.assert_not_called()
        self.assertEqual(self.probe(), 0)

    def test_unchanged_entrypoint_does_not_hide_corrupt_last_module(self):
        self.fetch.side_effect = [b'# old\n'] * (len(BUNDLE) - 1) + [b'return 1']
        with patch.object(portal, '_portal_update_headroom', return_value=0):
            status, payload = self.update()
        self.assertEqual(status, 500)
        self.assertIn(BUNDLE[-1], payload['error'])
        self.assert_original_bundle()
        self.assertFalse(list(self.base.glob('*.bak-*')))
        self.popen.assert_not_called()

    def test_failed_acquisition_closes_its_fd(self):
        acquire = self.env['portal_update_process_lock']
        original_open = os.open
        opened = []
        def open_(*args, **kwargs):
            fd = original_open(*args, **kwargs)
            opened.append(fd)
            return fd
        for error in (BlockingIOError('busy'), OSError('flock failed')):
            with self.subTest(error=type(error).__name__), \
                 patch.object(os, 'open', side_effect=open_), \
                 patch.object(fcntl, 'flock', side_effect=error):
                with self.assertRaises(type(error)):
                    acquire(self.base)
            with self.assertRaises(OSError):
                os.fstat(opened[-1])


class PortalUpdateCompatibilityTests(PortalUpdateFixture):
    def test_no_fcntl_keeps_development_handler_usable(self):
        self.env['fcntl'] = None
        self.assertEqual(self.update()[0], 200)
        self.assertEqual(self.popen.call_args.kwargs.get('pass_fds', ()), ())
        self.assertFalse(self.lock.locked())

    def test_unauthenticated_request_has_no_lock_or_writes(self):
        handler = self.handler()
        handler.is_authenticated = lambda: False
        self.assertEqual(handler._h_post_do_upgrade('')[0], 401)
        self.assertFalse(self.lock_path.exists())
        self.fetch.assert_not_called()

    def test_existing_thread_contention_still_returns_conflict(self):
        self.lock.acquire()
        try:
            self.assertEqual(self.update()[0], 409)
        finally:
            self.lock.release()
        self.assertFalse(self.lock_path.exists())

    def test_invalid_target_does_not_open_lock(self):
        self.assertEqual(self.handler(b'target=invalid')._h_post_do_upgrade('')[0], 400)
        self.assertFalse(self.lock_path.exists())


if __name__ == '__main__':
    unittest.main()
