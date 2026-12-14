"""证书重载、门户接管与流量事务回归，只使用临时目录与模拟服务。"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_quota_persistence import GIB, blocked_state, portal, runtime  # noqa: E402


class CertificateAndAdoptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        locks = mock.patch.dict(os.environ, HY2_CORE_OPERATION_LOCK=str(self.root / 'core.lock'))
        locks.start()
        self.addCleanup(locks.stop)

    def test_one_timeout_does_not_block_other_services_and_retry_skips_acknowledged(self):
        cert = self.root / 'cert.pem'
        cert.write_bytes(b'new certificate')
        state = self.root / 'cert-selfheal.json'
        state.write_text('{"history":"kept"}', encoding='utf-8')
        digest = hashlib.sha256(cert.read_bytes()).hexdigest()
        units = ['hysteria-server', 'xray', portal.ANYTLS_SERVICE, portal.TUIC_SERVICE, 'gost']
        generation = dict.fromkeys(units, 1)
        restarts = []

        def restart(cmd, **kwargs):
            name = cmd[-1]
            self.assertEqual(cmd[:2], ['systemctl', 'try-restart'])
            restarts.append(name)
            if name == 'xray' and restarts.count(name) == 1:
                raise subprocess.TimeoutExpired(cmd, timeout=20)
            generation[name] += 1
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(portal, '_unit_owned_for_suspend', return_value=True), \
                mock.patch.object(portal, '_systemd_state', return_value='active'), \
                mock.patch.object(portal, '_cert_invocation', side_effect=lambda n: str(generation[n]) * 32), \
                mock.patch.object(portal.subprocess, 'run', side_effect=restart):
            self.assertIsNone(portal.sync_cert_runtime(self.root, cert))
            self.assertEqual(restarts, units)
            partial = json.loads(state.read_bytes())
            self.assertNotIn('loaded_cert_sha256', partial)
            self.assertEqual(partial['cert_runtime_progress']['digest'], digest)
            self.assertEqual(set(partial['cert_runtime_progress']['units']), set(units) - {'xray'})
            self.assertTrue(portal.sync_cert_runtime(self.root, cert))
            self.assertFalse(portal.sync_cert_runtime(self.root, cert))
        self.assertEqual(restarts, units + ['xray'])
        self.assertEqual(json.loads(state.read_bytes()), {'history': 'kept', 'loaded_cert_sha256': digest})

    def test_missing_explicit_certificate_is_not_masked_by_old_self_signed_file(self):
        config = self.root / 'config.yaml'
        fallback = self.root / 'cert' / 'server.crt'
        fallback.parent.mkdir()
        fallback.write_bytes(b'obsolete')
        config.write_text('tls:\n  cert: "live/chain.pem"  # missing\n', encoding='utf-8')
        expected = self.root / 'live' / 'chain.pem'
        with mock.patch.object(portal, '_parse_cert_subject', return_value=('', [], False)) as parse, \
                mock.patch.object(portal, '_config_acme_cert_path', return_value=fallback) as acme:
            self.assertEqual(portal._resolve_live_cert(self.root, config)[0], expected)
            parse.assert_called_once_with(expected)
            acme.assert_not_called()

    def exercise_adopt_failure(self, *, previous_access, failing_file, after_replace):
        meta = self.root / 'client_meta.json'
        meta.write_bytes(b'{"public_ip":"192.0.2.1","subscription_port":8443,"auth_password":"renewed"}')
        main = self.root / 'portal.json'
        access = self.root / 'portal-access.json'
        before = dict(port=8000, token='preserved', api_key='old', session_secret='s' * 64,
                      session_epoch=7, users={'buyer': {'password': 'unchanged'}})
        main.write_bytes(json.dumps(before).encode())
        if previous_access is None:
            access.unlink(missing_ok=True)
        else:
            access.write_bytes(previous_access)
        original = portal.atomic_write_private
        seen = []

        def simulate(path, payload):
            if path.name != failing_file or seen:
                return original(path, payload)
            seen.append(path.name)
            if after_replace:
                original(path, payload)
                raise portal.AtomicWriteDurabilityError('simulated directory sync failure')
            raise OSError('simulated write failure before replace')

        failure = portal.AtomicWriteDurabilityError if after_replace else OSError
        with mock.patch.object(portal, 'atomic_write_private', side_effect=simulate), \
                mock.patch.object(portal, 'refresh') as refresh, \
                mock.patch.object(portal, 'restore_egress_into_config') as egress:
            with self.assertRaises(failure):
                portal.adopt(meta, 9000, node_api_key='candidate')
        refresh.assert_not_called()
        egress.assert_not_called()
        self.assertEqual(seen, [failing_file])
        current = json.loads(main.read_bytes())
        if after_replace and failing_file == 'portal.json':
            self.assertEqual(current['api_key'], 'candidate')
            self.assertEqual(json.loads(access.read_bytes())['api_key'], current['api_key'])
            self.assertEqual(current['users']['buyer'], before['users']['buyer'])
            self.assertEqual(current['users'][portal.MASTER_USER_ID]['password'], 'renewed')
        else:
            self.assertEqual(current, before)
            self.assertEqual(access.read_bytes() if access.exists() else None, previous_access)

    def test_adopt_handles_first_and_second_file_failure_before_and_after_replace(self):
        existing = b'{"username":"owner","password":"fixture","api_key":"old"}\n'
        for previous in (None, existing, b'invalid-json'):
            for name in ('portal-access.json', 'portal.json'):
                for replaced in (False, True):
                    with self.subTest(previous=previous, name=name, replaced=replaced):
                        self.exercise_adopt_failure(previous_access=previous, failing_file=name,
                                                   after_replace=replaced)


class TrafficAndPersistenceTests(unittest.TestCase):
    def test_legacy_reality_resumes_once_but_explicitly_retired_unit_stays_off(self):
        for config, expected in [({'port': 8443}, ['xray']), ({'enabled': False}, [])]:
            with self.subTest(config=config):
                data = dict(users={}, reality_config=config, traffic_suspend=dict(
                    suspended=True, units=['xray.service', 'xray', 'xray.service', portal.TUIC_SERVICE + '.service'],
                    reasons=['controller']))
                run = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
                ns, disk = runtime(data, run)
                state, _ = ns['set_traffic_suspension'](False)
                self.assertEqual(state, {'suspended': False})
                self.assertEqual(json.loads(disk[-1])['traffic_suspend'], state)
                self.assertEqual([c.args[0][2] for c in run.call_args_list if c.args[0][1] == 'start'], expected)

    def test_unknown_historical_units_do_not_hold_resume_or_hide_known_start_failure(self):
        for fail in (True, False):
            with self.subTest(fail=fail):
                data = dict(users={}, traffic_suspend=dict(
                    suspended=True, reasons=['controller'],
                    units=['unrelated.service', 'xray.service', 'xray', 'removed-unit']))
                calls = []

                def run(cmd, **kwargs):
                    calls.append(cmd)
                    return subprocess.CompletedProcess(cmd, int(fail and cmd[1] == 'start'))

                ns, disk = runtime(data, run)
                state, _ = ns['set_traffic_suspension'](False)
                self.assertEqual(calls, [['systemctl', 'reset-failed', 'xray'], ['systemctl', 'start', 'xray']])
                self.assertEqual(state['suspended'], fail)
                self.assertEqual(state.get('units', []), ['xray'] if fail else [])
                self.assertEqual(json.loads(disk[-1])['traffic_suspend'], state)

    def test_service_suffix_never_bypasses_ownership_or_missing_assets_check(self):
        with tempfile.TemporaryDirectory() as root:
            def path(p):
                return Path(root) / p.lstrip('/')

            unit = path(portal.XRAY_UNIT_PATH)
            unit.parent.mkdir(parents=True)
            unit.write_bytes(b'ExecStart=/other/bin/xray -config /third-party/config.json\n')
            run = mock.Mock()
            services = portal.TrafficServices(path, run)
            for name in ('xray', 'xray.service', 'unrelated.service'):
                self.assertFalse(services.owned(name))
                self.assertFalse(services.stop(name))
                self.assertEqual(services.start(name), (False, False))
            run.assert_not_called()
            self.assertFalse(services.assets_missing('xray.service'))
            unit.unlink()
            self.assertTrue(services.assets_missing('xray.service'))

    @staticmethod
    def active_state():
        data = blocked_state('local_quota')
        data['node_traffic_quota'].update(used_bytes=190 * GIB - 10, iface_tx_accum=190 * GIB - 10,
                                          tripped=False, tripped_at=0)
        data['traffic_suspend'] = {'suspended': False}
        return data

    def test_idle_quota_does_not_rewrite_missing_or_disabled_configuration(self):
        for original in ({}, {'node_traffic_quota': {'enabled': False, 'limit_bytes': 190 * GIB}}):
            data = dict(users={}, **original)
            expected = json.loads(json.dumps(data))
            runner = mock.Mock()
            ns, disk = runtime(data, runner)
            ns['step_node_traffic_quota'](now_ts=700)
            ns['save_data']()  # 其它写操作不得将标准化的默认限额带入磁盘
            self.assertEqual(data, expected)
            self.assertEqual(json.loads(disk[-1]), expected)
            runner.assert_not_called()

    def test_quota_worker_cannot_leak_a_trip_to_a_meter_save_while_services_stop(self):
        data = self.active_state()
        paused, resume = threading.Event(), threading.Event()

        def run(cmd, **kwargs):
            if cmd[1] == 'stop':
                paused.set()
                if not resume.wait(5):
                    raise TimeoutError('fixture timeout')
            return subprocess.CompletedProcess(cmd, 0)

        ns, disk = runtime(data, run)
        ns['_unit_active'] = lambda n: n == 'hysteria-server'
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(ns['step_node_traffic_quota'], now_ts=700)
            try:
                self.assertTrue(paused.wait(3))
                with ns['data_lock']:
                    ns['save_meter_data']()
                saved = json.loads(disk[-1])
                self.assertFalse(saved['traffic_suspend']['suspended'])
                self.assertFalse(saved['node_traffic_quota']['tripped'])
                self.assertEqual(saved['node_traffic_quota']['tripped_at'], 0)
            finally:
                resume.set()
            result.result(timeout=5)
        self.assertEqual(json.loads(disk[-1]), data)
        self.assertEqual(data['traffic_suspend']['reasons'], ['local_quota'])
        self.assertTrue(data['node_traffic_quota']['tripped'])
        self.assertEqual(data['node_traffic_quota']['tripped_at'], 700)

    def test_failed_quota_commit_keeps_usage_baseline_and_retries_without_double_counting(self):
        data = self.active_state()
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
        ns, disk = runtime(data, run)
        ns['_unit_active'] = lambda n: n == 'hysteria-server'
        write = ns['atomic_write_private']
        written = []

        def fail_once(path, payload):
            if not written:
                written.append(payload)
                raise OSError('disk full')
            write(path, payload)

        ns['atomic_write_private'] = fail_once
        ns['step_node_traffic_quota'](now_ts=700)
        self.assertEqual([c.args[0][1] for c in run.call_args_list], ['stop', 'reset-failed', 'start'])
        self.assertEqual(json.loads(disk[-1]), data)
        self.assertFalse(data['traffic_suspend']['suspended'])
        self.assertFalse(data['node_traffic_quota']['tripped'])
        self.assertEqual(data['node_traffic_quota']['used_bytes'], 190 * GIB + 15)
        self.assertEqual(data['node_traffic_quota']['last_raw_tx'], 225)
        ns['step_node_traffic_quota'](now_ts=705)
        self.assertEqual(json.loads(disk[-1]), data)
        self.assertTrue(data['node_traffic_quota']['tripped'])
        self.assertEqual(data['node_traffic_quota']['used_bytes'], 190 * GIB + 15)
        self.assertEqual(data['traffic_suspend']['reasons'], ['local_quota'])

    def test_quota_directory_sync_failure_never_undoes_a_committed_stop(self):
        data = self.active_state()
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
        ns, disk = runtime(data, run)
        ns['_unit_active'] = lambda n: n == 'hysteria-server'
        write = ns['atomic_write_private']

        def replace_before_error(path, payload):
            write(path, payload)
            if len(disk) == 2:
                raise portal.AtomicWriteDurabilityError('uncertain directory sync')

        ns['atomic_write_private'] = replace_before_error
        ns['step_node_traffic_quota'](now_ts=701)
        self.assertEqual(len(disk), 3)
        self.assertEqual([c.args[0] for c in run.call_args_list], [['systemctl', 'stop', 'hysteria-server']])
        for payload in disk[1:]:
            saved = json.loads(payload)
            self.assertEqual(saved, data)
            self.assertEqual(saved['traffic_suspend']['reasons'], ['local_quota'])
            self.assertTrue(saved['traffic_suspend']['suspended'])
            self.assertTrue(saved['node_traffic_quota']['tripped'])
            self.assertEqual(saved['node_traffic_quota']['tripped_at'], 701)

    def test_directory_sync_failure_advances_digest_but_real_cli_changes_still_merge(self):
        key = portal.MASTER_USER_ID
        data = dict(users={key: {'password': 'initial'}}, clash='initial', sing='initial')
        ns, disk = runtime(data, mock.Mock())
        write = ns['atomic_write_private']

        def replaced(path, payload):
            write(path, payload)
            raise portal.AtomicWriteDurabilityError('directory sync')

        ns['atomic_write_private'] = replaced
        data['users'][key]['password'] = 'first'
        data.update(clash='first', sing='first')
        with self.assertRaises(portal.AtomicWriteDurabilityError):
            ns['save_data']()
        self.assertEqual(ns['disk_state']['digest'], hashlib.sha256(disk[-1]).digest())
        ns['atomic_write_private'] = write
        data['users'][key]['password'] = 'second'
        data.update(clash='second', sing='second')
        ns['save_data']()
        saved = json.loads(disk[-1])
        self.assertEqual(saved['users'][key]['password'], 'second')
        self.assertEqual([saved['clash'], saved['sing']], ['second', 'second'])
        saved['users'][key]['password'] = 'externally-set'
        disk.append(json.dumps(saved).encode())
        ns['save_data']()
        self.assertEqual(data['users'][key]['password'], 'externally-set')
