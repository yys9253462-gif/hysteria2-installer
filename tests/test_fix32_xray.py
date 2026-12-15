"""Exercise Xray handlers with a temporary disk and an in-memory service manager."""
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
import portal  # noqa: E402


class XrayTransactions(unittest.TestCase):
    protocols = ('reality', 'vmess', 'vlessenc')

    def exercise(self, protocol, first, live, *, enable=False, suspended=False, fail_save=False):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / 'xray.json'
            (root / 'xray').touch()
            key = protocol + '_config'
            tag = getattr(portal, protocol.upper() + '_INBOUND_TAG')
            data = {'users': {}}
            if not enable:
                data[key] = {'enabled': True, 'port': 8443}
                cfg.write_text(json.dumps({'inbounds': [{'tag': tag, 'port': 8443}, {'tag': 'other'}]}))
            self.initial = cfg.read_bytes() if cfg.exists() else None
            self.calls, self.loaded = [], []
            self.state = live
            self.saved = Mock(side_effect=OSError('disk failure') if fail_save else None)
            self.close = Mock(return_value=True)

            def run(cmd, **kwargs):
                op = cmd[1]
                self.calls.append(op)
                out = ''
                if op == 'is-active':
                    out = first if self.calls.count(op) == 1 else self.state
                elif op == 'is-enabled':
                    if enable:
                        raise subprocess.TimeoutExpired(cmd, 5)
                    out = 'disabled'
                elif op == 'restart':
                    self.loaded.append(json.loads(cfg.read_bytes())['inbounds'])
                    self.state = 'active'
                elif op == 'stop':
                    self.state = 'inactive'
                elif op not in ('enable', 'run', 'reset-failed'):
                    raise AssertionError(cmd)
                return subprocess.CompletedProcess(cmd, 0, out, '')

            lock = threading.RLock()
            h = portal._make_xray_routes(
                accounts=portal.AccountViews(data, lock, threading.RLock()), data=data,
                data_lock=lock, save_data=self.saved, portal_path=root / 'portal.json',
                meta_path=root / 'meta.json', regenerate_page=Mock(), unit_suspended=lambda _: suspended,
                close_protocol_port=self.close, reality_apply_lock=threading.Lock())()
            h.is_authenticated = lambda: True
            h._extend_deadline = lambda *a, **kw: True
            h.reply_json = lambda code, payload: (code, payload)
            h._vmess_certificate = lambda *_: ('cert', 'key', 'test.example')
            raw = b'action=enable' if enable else b'action=disable'
            h.rfile = io.BytesIO(raw)
            h.headers = {'Content-Length': str(len(raw))}
            with patch.multiple(
                    portal, Path=lambda p: root / Path(p).name, _require_owned_xray_unit=Mock(),
                    core_operation_file_lock=contextlib.nullcontext, _unit_suspended=lambda _: suspended,
                    read_meta_file=Mock(return_value={'server_name': 'test.example', 'public_ip': '192.0.2.1'}),
                    generate_vless_encryption_pair=Mock(return_value=('dummy', 'dummy')),
                    managed_reserved_ports=Mock(return_value=set()), _pick_reality_port=Mock(return_value=(8443, '')),
                    firewall_port=Mock(return_value=True)), patch.object(subprocess, 'run', side_effect=run):
                code, body = getattr(h, '_h_post_manage_' + protocol)('/test/')
            self.disk = cfg.read_bytes() if cfg.exists() else None
            self.section = data.get(key)
            self.assertFalse(list(root.glob('*.portal-candidate.json')))
            return code, body

    def test_disable_reloads_the_live_instance_after_state_transition(self):
        for name in self.protocols:
            for first in ('', 'activating', 'inactive', 'active'):
                with self.subTest(protocol=name, first=first):
                    code, body = self.exercise(name, first, 'active')
                    self.assertEqual(code, 200, body)
                    self.assertFalse(body['active'])
                    self.assertFalse(self.section['enabled'])
                    self.assertEqual(self.loaded, [[{'tag': 'other'}]])
                    self.assertEqual(json.loads(self.disk)['inbounds'], self.loaded[-1])
                    self.assertNotIn('enable', self.calls)
                    self.assertNotIn('stop', self.calls)

    def test_disable_rejects_unresolved_state_before_replacing_config(self):
        for name in self.protocols:
            for state in ('', 'activating', 'deactivating', 'reloading'):
                with self.subTest(protocol=name, state=state):
                    code, body = self.exercise(name, state, state)
                    self.assertEqual(code, 500, body)
                    self.assertEqual(self.disk, self.initial)
                    self.assertTrue(self.section['enabled'])
                    self.saved.assert_not_called()
                    self.close.assert_not_called()
                    self.assertFalse(self.loaded)

    def test_disable_never_revives_stopped_or_suspended_xray(self):
        for name in self.protocols:
            for state, suspended in [('inactive', False), ('failed', False), ('active', True)]:
                with self.subTest(protocol=name, state=state, suspended=suspended):
                    code, body = self.exercise(name, 'active', state, suspended=suspended)
                    self.assertEqual(code, 200, body)
                    self.assertEqual(json.loads(self.disk)['inbounds'], [{'tag': 'other'}])
                    self.assertFalse(self.loaded)
                    self.assertNotIn('enable', self.calls)

    def test_failed_first_enable_stops_process_despite_unknown_boot_state(self):
        for name in ('vmess', 'vlessenc'):
            with self.subTest(protocol=name):
                code, body = self.exercise(name, 'inactive', 'inactive', enable=True, fail_save=True)
                self.assertEqual(code, 500, body)
                self.saved.assert_called_once()
                self.assertEqual(len(self.loaded), 1)
                self.assertEqual(self.calls.count('stop'), 1)
                self.assertEqual(self.state, 'inactive')
                self.assertIsNone(self.disk)
                self.assertIsNone(self.section)
                self.assertNotIn('disable', self.calls)
                self.assertIn('未能完整恢复', body['error'])

    def test_boot_restore_timeout_does_not_skip_stop(self):
        def run(cmd, **kw):
            if cmd[1] == 'disable':
                raise subprocess.TimeoutExpired(cmd, 30)
            return subprocess.CompletedProcess(cmd, 0, 'inactive', '')

        with patch.object(subprocess, 'run', side_effect=run) as calls:
            self.assertFalse(portal._restore_systemd_service_state(
                'xray', {'active': 'inactive', 'enabled': 'disabled'}))
        self.assertIn(['systemctl', 'stop', 'xray'], [c.args[0] for c in calls.call_args_list])


class GostOwnership(unittest.TestCase):
    def test_suspend_and_install_agree_on_marker_and_exact_command(self):
        valid = 'ExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml'
        cases = [(True, None, False), (True, 'ExecStart=/usr/bin/other', False),
                 (False, valid, False), (True, valid + '.other', False),
                 (False, valid + '.other', False), (True, valid + ' -R 30s', True)]
        for marker, command, owned in cases:
            with self.subTest(marker=marker, command=command), tempfile.TemporaryDirectory() as td:
                def local(path):
                    return Path(td) / Path(path).name

                if marker:
                    local('.hy2-gost-owned').touch()
                if command:
                    local('gost.service').write_text('[Service]\n' + command + '\n')
                run = Mock(return_value=Mock(returncode=0))
                with patch.object(portal, 'Path', local):
                    self.assertEqual(portal.gost_owned(), owned)
                self.assertEqual(portal.TrafficServices(local, run).stop('gost.service'), owned)
                if owned:
                    run.assert_called_once_with(['systemctl', 'stop', 'gost'], capture_output=True, timeout=20)
                else:
                    run.assert_not_called()
