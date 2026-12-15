"""AnyTLS/TUIC real route and persistence checks using only temporary files and fake units."""
import ast
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import portal
from portal_handler_fixture import load_suspension, service_node


class SingTransactions(unittest.TestCase):
    @contextlib.contextmanager
    def node(self, name):
        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            self.key = name + '_config'
            self.service = 'hy2-' + name
            self.cfg = root / (name + '.json')
            self.state = root / 'portal.json'
            (root / (self.service + '.service')).write_text(
                getattr(portal, name.upper() + '_UNIT_CONTENT'), encoding='utf-8')
            self.data = {'users': {'keep': {'status': 'active'}, 'drop': {'status': 'active'}}}
            self.active = self.enabled = False
            self.check = Mock()
            lock, writer, suspend = threading.RLock(), threading.RLock(), threading.RLock()
            self.suspend_lock = suspend
            real_apply = portal.apply_anytls_config
            stack.enter_context(patch.object(subprocess, 'run', side_effect=self.command))
            stack.enter_context(patch.multiple(
                portal, Path=lambda p: root / Path(p).name,
                core_operation_lock=threading.Lock(), core_operation_file_lock=contextlib.nullcontext,
                _require_owned_singbox_units=Mock(), _unit_owned_for_suspend=lambda u, p: u == self.service,
                read_meta_file=lambda _: {'server_name': 'node.example'},
                _singbox_version=lambda: portal.ANYTLS_MIN_SINGBOX, managed_reserved_ports=Mock(return_value=set()),
                _pick_reality_port=Mock(return_value=(2096, '')), pick_tuic_port=Mock(return_value=41001),
                firewall_port=Mock(return_value=True),
                apply_anytls_config=lambda *a, **kw: real_apply(*a, **kw, run=self.command)))
            env = load_suspension(
                subprocess=subprocess, data=self.data, data_lock=lock, state_write_lock=writer,
                traffic_suspend_lock=suspend, _unit_active=lambda u: self.active and u == self.service,
                portal_path=self.state, disk_state={'digest': None}, portal_state_file_lock=contextlib.nullcontext)
            funcs = [service_node(f) for f in ('save_data', '_prepare_save_payload')]
            exec(compile(ast.Module(body=funcs, type_ignores=[]), '<test-save>', 'exec'), env)
            self.env = env
            self.save = env['save_data']
            self.save()
            routes = portal._make_singbox_routes(
                accounts=portal.AccountViews(self.data, lock, writer), traffic_suspend_lock=suspend,
                data=self.data, data_lock=lock, save_data=self.save, portal_path=self.state,
                meta_path=root / 'client_meta.json', regenerate_page=Mock(), unit_suspended=env['unit_suspended'],
                close_protocol_port=Mock(return_value=True), _active_anytls_config=lambda: self.data.get('anytls_config'),
                _active_tuic_config=lambda: self.data.get('tuic_config'))

            def request(action):
                h = routes()
                body = ('action=' + action).encode()
                h.headers = {'Content-Length': str(len(body))}
                h.rfile = io.BytesIO(body)
                h.is_authenticated = lambda: True
                h._vmess_certificate = lambda *_: ('cert', 'key', 'node.example')
                h.reply_json = lambda status, payload: (status, payload)
                return getattr(h, '_h_post_manage_' + name)('/test/')
            yield request

    def command(self, args, **kwargs):
        action = args[1]
        out = ''
        if action == 'check':
            self.check()
        elif action == 'is-enabled':
            out = 'enabled' if self.enabled else 'disabled'
        elif action == 'is-active':
            out = 'active' if self.active else 'inactive'
        elif action in ('start', 'restart', 'stop'):
            self.active = action != 'stop'
        elif action == 'disable':
            self.enabled = False
            if '--now' in args:
                self.active = False
        elif action == 'enable':
            self.enabled = True
        elif action not in ('daemon-reload', 'reset-failed'):
            raise AssertionError(action)
        return subprocess.CompletedProcess(args, 0, out, '')

    def test_suspend_during_check_cannot_be_overtaken_by_restart(self):
        for name in ('anytls', 'tuic'):
            with self.subTest(name=name), self.node(name) as request:
                started = threading.Event()
                results = []

                def suspend():
                    acquired = self.suspend_lock.acquire(blocking=False)
                    if acquired:
                        self.suspend_lock.release()
                    results.append(acquired)
                    started.set()
                    results.append(self.env['set_traffic_suspension'](True)[1])

                worker = threading.Thread(target=suspend, daemon=True)
                def interleave():
                    worker.start()
                    self.assertTrue(started.wait(3))
                self.check.side_effect = interleave
                code, body = request('enable')
                self.assertEqual(code, 200, body)
                worker.join(3)
                self.assertFalse(worker.is_alive())
                self.assertEqual(results, [False, {self.service: True}])
                self.assertFalse(self.active)
                self.assertTrue(json.loads(self.state.read_bytes())['traffic_suspend']['suspended'])
                self.assertEqual(request('enable')[0], 409)

    def test_failed_save_never_exposes_candidate_to_other_writers_or_readers(self):
        for name in ('anytls', 'tuic'):
            with self.subTest(name=name), self.node(name) as request:
                seen = []
                def interleave():
                    worker = threading.Thread(target=self.save, daemon=True)
                    worker.start()
                    worker.join(3)
                    self.assertFalse(worker.is_alive())
                    seen.append(self.key in json.loads(self.state.read_bytes()))
                    self.env['atomic_write_private'] = fail_write

                def fail_write(path, payload):
                    seen.append(self.key in self.data)
                    self.assertTrue(json.loads(payload)[self.key]['enabled'])
                    raise OSError('disk full')
                self.check.side_effect = interleave
                self.assertEqual(request('enable')[0], 500)
                self.assertEqual(seen, [False, False])
                self.assertFalse(self.active or self.enabled or self.cfg.exists())
                self.assertNotIn(self.key, self.data)
                self.assertNotIn(self.key, json.loads(self.state.read_bytes()))

    def test_revocation_between_check_and_commit_refreshes_both_protocols(self):
        for name in ('anytls', 'tuic'):
            with self.subTest(name=name), self.node(name) as request:
                self.check.side_effect = lambda: self.data['users'].pop('drop', None)
                code, body = request('enable')
                self.assertEqual(code, 200, body)
                self.assertEqual(self.check.call_count, 2)
                users = json.loads(self.cfg.read_bytes())['inbounds'][0]['users']
                self.assertEqual([u['name'] for u in users], ['keep'])
                self.assertEqual(json.loads(self.state.read_bytes())[self.key], self.data[self.key])

    def test_disable_unlink_failure_restores_service_and_boot_state(self):
        for name in ('anytls', 'tuic'):
            for enabled in (True, False):
                with self.subTest(name=name, enabled=enabled), self.node(name) as request:
                    self.assertEqual(request('enable')[0], 200)
                    previous = self.cfg.read_bytes()
                    self.enabled = enabled
                    with patch.object(Path, 'unlink', side_effect=PermissionError('read only')):
                        code, body = request('disable')
                    self.assertEqual(code, 500, body)
                    self.assertIn('read only', body['error'])
                    self.assertTrue(self.active)
                    self.assertEqual(self.enabled, enabled)
                    self.assertEqual(self.cfg.read_bytes(), previous)
                    self.assertTrue(self.data[self.key]['enabled'])
                    self.assertEqual(json.loads(self.state.read_bytes())[self.key], self.data[self.key])
