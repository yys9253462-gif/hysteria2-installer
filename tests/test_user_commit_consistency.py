"""用户变更的隔离回归。通过真实路由工厂调用，磁盘、会话和协议服务均为替身。"""
import ast
import copy
import hashlib
import importlib.util
import json
import tempfile
from portal_handler_fixture import service_node
import io
from pathlib import Path
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class UserCommitConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.data = {'users': {'alice': {'password': 'test-only-alice', 'status': 'active',
                                        'expires_at': 2_000_000_000, 'limit_bytes': 1000, 'used_bytes': 5}}}
        self.lock = threading.RLock()
        self.writer = threading.RLock()
        self.saved = []
        self.save = Mock(side_effect=lambda: self.saved.append(copy.deepcopy(self.data)))
        self.page = Mock()
        self.apply = Mock(return_value=True)
        self.kick = Mock(return_value=True)
        self.accounts = portal.AccountViews(self.data, self.lock, self.writer)
        routes = portal._make_user_routes(
            accounts=self.accounts, data=self.data, data_lock=self.lock, save_data=self.save,
            portal_path=Path('/fixture/portal.json'), meta_path=Path('/fixture/client_meta.json'),
            regenerate_page=self.page, apply_access=self.apply, VALID_USER_ID_RE=portal.USER_ID_RE,
            _active_anytls_config=lambda: None, _active_reality_config=lambda: None,
            _active_tuic_config=lambda: None, _active_vlessenc_config=lambda: None, _active_vmess_config=lambda: None,
            _served_singbox_config=lambda *_: None, global_ip_deny={}, ip_tracker={}, speed_tracker={},
            live_online_ips=lambda _: set(), usage_list_summaries=Mock())
        self.routes = routes

    def request(self):
        h = self.routes()
        h.is_authenticated = lambda: True
        h.reply_json = h.reply = lambda status, payload: (status, payload)
        h._kick_old_password_sessions = self.kick
        return h

    def test_meter_waits_for_failed_disable_before_advancing_the_cursor(self):
        source = Path(portal.__file__).with_name('usage-meter-runtime-20261007-v1.py')
        spec = importlib.util.spec_from_file_location('meter_write_test', source)
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        writing, read_done = threading.Event(), threading.Event()

        def read(*_):
            if writing.is_set():
                read_done.set()
                return {'alice': {'tx': 27, 'rx': 0}}
            return {'alice': {'tx': 0, 'rx': 0}}

        meter = runtime.PortalMeter(self.data, self.lock, lambda: None, {'hysteria': {'test': True}},
                                    read=read, epoch=lambda _: 'one')
        meter.user_allowed = portal.user_metered
        meter.state_write_lock = self.writer
        meter.poll()

        def fail():
            writing.set()
            self.assertTrue(read_done.wait(3))
            raise OSError('disk full')

        self.save.side_effect = fail
        with ThreadPoolExecutor(max_workers=2) as pool:
            change = pool.submit(self.request()._route_users_set_status, {'user_id': 'alice', 'active': False})
            self.assertTrue(writing.wait(3))
            sample = pool.submit(meter.poll)
            self.assertEqual(change.result(5)[0], 503)
            sample.result(5)
        meter.poll()
        self.assertEqual(self.data['users']['alice']['status'], 'active')
        self.assertEqual(self.data['users']['alice']['used_bytes'], 27)
        self.assertEqual(meter.summary('alice')['measured_bytes'], 27)

    def test_failed_status_cannot_leak_to_another_snapshot(self):
        # 用真实 save_data 和独立临时文件交错账户、计量和普通保存者。
        started, sampled = threading.Event(), threading.Event()

        def write(path, payload):
            if not started.is_set():
                started.set()
                self.assertTrue(sampled.wait(3))
                raise OSError('only the account save fails')
            self.assertEqual(json.loads(payload)['users']['alice']['status'], 'active')
            portal.atomic_write_private(path, payload)

        with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor(max_workers=3) as pool:
            path = Path(directory) / 'portal.json'
            path.write_bytes(json.dumps(self.data).encode())
            env = dict(vars(portal), data=self.data, data_lock=self.lock, state_write_lock=self.writer,
                       portal_path=path, atomic_write_private=write, _meter_last_save=[None],
                       METER_SAVE_INTERVAL=60, disk_state={'digest': hashlib.sha256(path.read_bytes()).digest()})
            nodes = [service_node(name) for name in ('save_data', '_prepare_save_payload', 'save_meter_data')]
            exec(compile(ast.Module(body=nodes, type_ignores=[]), '<portal-writes>', 'exec'), env)
            self.save.side_effect = env['save_data']

            def poll():
                with self.lock:
                    self.data['users']['alice']['used_bytes'] = 27
                    try:
                        env['save_meter_data']()
                    finally:
                        sampled.set()

            change = pool.submit(self.request()._route_users_set_status, {'user_id': 'alice', 'active': False})
            self.assertTrue(started.wait(3))
            save = pool.submit(env['save_data'])
            pool.submit(poll).result(5)
            self.assertEqual(change.result(5)[0], 503)
            save.result(5)
            self.assertIsNone(env['_meter_last_save'][0])
            with self.lock:
                env['save_meter_data']()
            self.assertIsNotNone(env['_meter_last_save'][0])
            self.assertEqual(json.loads(path.read_bytes()), self.data)
            self.assertEqual(self.data['users']['alice']['used_bytes'], 27)
            self.apply.assert_not_called()

    def test_failed_renew_does_not_undo_concurrent_successful_disable(self):
        saving, second_save, rolled_back = threading.Event(), threading.Event(), threading.Event()

        def save():
            if not saving.is_set():
                saving.set()
                # 若另一个写请求能穿过未完成的续费，就让它先修改内存再等待落盘。
                second_save.wait(.35)
                raise OSError('disk full')
            second_save.set()
            self.assertTrue(rolled_back.wait(3))
            self.saved.append(copy.deepcopy(self.data))

        def renew():
            try:
                return self.request()._route_users_renew({'user_id': 'alice', 'extend_days': 1}, 1_900_000_000)
            finally:
                rolled_back.set()

        self.save.side_effect = save
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(renew)
            self.assertTrue(saving.wait(3))
            self.assertTrue(self.lock.acquire(timeout=.2), '慢盘期间不能阻塞鉴权')
            self.lock.release()
            second = pool.submit(self.request()._route_users_set_status, {'user_id': 'alice', 'active': False})
            self.assertEqual(first.result(5)[0], 503)
            status, payload = second.result(5)
            self.assertEqual((status, payload['status']), (200, 'disabled'))
        self.assertEqual(self.saved[-1]['users']['alice']['status'], 'disabled')
        self.assertEqual(self.data['users']['alice']['status'], 'disabled')
        self.assertEqual(self.data['users']['alice']['expires_at'], 2_000_000_000)

    def test_create_save_failure_preserves_other_account_meter_sample(self):
        self.data['usage_meter'] = {'totals': {'alice': {'hysteria': 5}}, 'adjustments': {'alice': 0},
                                    'retired_users': ['bob']}

        def fail_after_sample():
            with self.lock:
                self.data['users']['alice']['used_bytes'] = 27
                self.data['usage_meter']['totals']['alice']['hysteria'] = 27
                self.data['usage_meter']['adjustments']['alice'] = 4
                self.data['usage_meter']['retired_users'].append('carol')
            raise OSError('disk full')

        self.save.side_effect = fail_after_sample
        status, _ = self.request()._route_users_create({'user_id': 'bob', 'used_bytes': 120}, 1_900_000_000)
        self.assertEqual(status, 503)
        self.assertNotIn('bob', self.data['users'])
        self.assertEqual(self.data['usage_meter']['totals']['alice']['hysteria'], 27)
        self.assertEqual(self.data['usage_meter']['adjustments'], {'alice': 4})
        self.assertCountEqual(self.data['usage_meter']['retired_users'], ['bob', 'carol'])

    def test_page_failure_does_not_skip_password_kick_and_protocol_sync(self):
        self.page.side_effect = OSError('page digest fsync failed')
        try:
            response = self.request()._route_users_update({'user_id': 'alice', 'password': 'replacement'})
        finally:
            self.kick.assert_called_once_with('alice')
            self.apply.assert_called_once()
        self.assertEqual(self.saved[0]['users']['alice']['password'], 'replacement')
        self.assertEqual(response[0], 503)

    def test_web_create_partial_sync_does_not_leave_orphan_protocol_access(self):
        anytls = set()
        def sync_anytls(root, snapshot, **kwargs):
            anytls.clear()
            anytls.update(snapshot['users'])

        def apply(*args, **kwargs):
            try:
                portal.enforce_node_access('/fixture', copy.deepcopy(self.data), portal.pending_revocations(self.data))
            except RuntimeError:
                return False
            return True

        self.apply.side_effect = apply
        h = self.request()
        raw = b'action=create&user_id=bob&password=only-fixture-bob'
        h.headers = {'Content-Length': str(len(raw))}
        h.rfile = io.BytesIO(raw)
        with patch.object(portal, 'sync_anytls_users', side_effect=sync_anytls), \
             patch.object(portal, 'sync_tuic_users', side_effect=RuntimeError('offline')), \
             patch.object(portal, '_enforce_node_access_xray_hy2', return_value=True):
            status, message = h._h_post_manage_user('/fixture/')
            self.assertEqual(status, 503)
        self.assertNotIn('bob', self.data['users'])
        self.assertNotIn('bob', self.saved[-1]['users'])
        self.assertIn('尚未确认', message.decode())
        self.assertIn('bob', portal.pending_revocations(self.data))
        self.assertTrue('bob' not in anytls or 'bob' in portal.pending_revocations(self.saved[-1]),
                        '部分协议已放行，但失败开户回滚既未撤回也未留下重试记录')

    def test_failed_profile_writes_preserve_concurrent_meter_fields(self):
        for name, params in (('create', {'ip_limit': 7}),
                             ('create', {'ip_limit': 7, 'used_bytes': 120}),
                             ('update', {'password': 'different', 'ip_limit': 6}),
                             ('renew', {'extend_days': 2, 'add_traffic_gb': 1}),
                             ('set_status', {'active': False})):
            with self.subTest(action=name, params=params):
                self.data['users']['alice'].pop('legacy_auth_value', None)
                self.data['users']['alice']['used_bytes'] = 5
                expected = dict(self.data['users']['alice'], used_bytes=11, legacy_auth_value=5)

                def fail_after_sample():
                    with self.lock:
                        row = self.data['users']['alice']
                        row.update(used_bytes=row['used_bytes'] + 6, legacy_auth_value=row['used_bytes'])
                    raise OSError('write failed')

                self.save.side_effect = fail_after_sample
                change = getattr(self.request(), '_route_users_' + name)
                args = [dict(params, user_id='alice')]
                if name in ('renew', 'create'):
                    args.append(1_900_000_000)
                self.assertEqual(change(*args)[0], 503)
                self.assertEqual(self.data['users']['alice'], expected)
                self.apply.assert_not_called()

    def test_web_rollback_preserves_later_edit_and_releases_lock_before_sync(self):
        def fail_first_sync(*args, **kwargs):
            if self.apply.call_count == 1:
                edit = pool.submit(self.request()._route_users_update, {'user_id': 'bob', 'ip_limit': 7})
                code, _ = edit.result(timeout=3)
                self.assertEqual(code, 200)
                return False
            return True

        self.apply.side_effect = fail_first_sync
        h = self.request()
        raw = b'action=create&user_id=bob&password=only-fixture-bob'
        h.headers = {'Content-Length': str(len(raw))}
        h.rfile = io.BytesIO(raw)
        with ThreadPoolExecutor(max_workers=1) as pool:
            self.assertEqual(h._h_post_manage_user('/fixture/')[0], 503)
        self.assertIn('bob', self.data['users'])
        self.assertEqual(self.data['users']['bob']['ip_limit'], 7)
        self.assertEqual(self.saved[-1]['users']['bob']['ip_limit'], 7)
        self.assertNotIn('bob', portal.pending_revocations(self.data))

    def test_failed_create_rollback_does_not_mistake_meter_progress_for_admin_edit(self):
        def fail_after_sample(*args, **kwargs):
            if self.apply.call_count == 1:
                with self.lock:
                    self.data['users']['bob'].update(used_bytes=11, legacy_auth_value=0)
                    self.data['usage_meter'] = {'totals': {'bob': {'hysteria': 11}}}
            return False

        self.apply.side_effect = fail_after_sample
        h = self.request()
        raw = b'action=create&user_id=bob&password=only-fixture-bob'
        h.headers = {'Content-Length': str(len(raw))}
        h.rfile = io.BytesIO(raw)
        self.assertEqual(h._h_post_manage_user('/fixture/')[0], 503)
        self.assertNotIn('bob', self.data['users'])
        self.assertNotIn('bob', self.data['usage_meter']['totals'])
        self.assertIn('bob', portal.pending_revocations(self.saved[-1]))
        self.assertEqual(self.apply.call_count, 2)

    def test_page_write_error_does_not_prevent_delete_revoke(self):
        self.page.side_effect = OSError('disk full')
        code, _ = self.request()._route_users_delete({'user_id': 'alice'})
        self.assertEqual(code, 503)
        self.assertNotIn('alice', self.saved[-1]['users'])
        self.kick.assert_called_once_with('alice')
        self.apply.assert_called_once_with(['alice'])

    def test_renew_after_expiry_clears_stale_revocation_but_not_password_kick(self):
        self.data['users']['alice']['expires_at'] = 0
        self.data['_pending_revocations'] = ['alice', 'other']
        self.data['_pending_password_kicks'] = ['other']
        self.page.side_effect = OSError('page rebuild failed')
        code, _ = self.request()._route_users_renew({'user_id': 'alice'}, 2_000_000_000)
        self.assertEqual(code, 503)
        self.assertEqual(self.data['_pending_revocations'], ['other'])
        self.assertEqual(self.data['_pending_password_kicks'], ['other'])
        self.assertTrue(portal.user_access_allowed(self.data['users']['alice'], now=2_000_000_001))
        self.apply.assert_called_once_with(core_lock_fd=None)

    def test_saved_user_refreshes_page_even_if_protocol_sync_fails(self):
        self.apply.return_value = False
        for name, params in (('update', {'password': 'changed'}),
                             ('renew', {'extend_days': 1}), ('set_status', {'active': False}),
                             ('create', {'active': True}), ('delete', {})):
            with self.subTest(action=name):
                self.page.reset_mock()
                change = getattr(self.request(), '_route_users_' + name)
                args = [dict(params, user_id='alice')]
                if name in ('create', 'renew'):
                    args.append(1_900_000_000)
                self.assertEqual(change(*args)[0], 503)
                self.page.assert_called_once_with()

    def test_failed_delete_restores_custom_reality_uuid(self):
        custom = '11111111-2222-4333-8444-555555555555'
        self.data['reality_users'] = {'alice': custom}
        self.save.side_effect = OSError('disk full')
        code, _ = self.request()._route_users_delete({'user_id': 'alice'})
        self.assertEqual(code, 503)
        self.assertIn('alice', self.data['users'])
        self.assertEqual(self.data['reality_users']['alice'], custom)
        self.kick.assert_not_called()
        self.apply.assert_not_called()

    def test_failed_repair_restores_the_original_damaged_user(self):
        self.save.side_effect = OSError('disk full')
        for old in (None, 'broken', ['old']):
            self.data['users']['alice'] = old
            code, _ = self.request()._route_users_create({'user_id': 'alice'}, 1_900_000_000)
            self.assertEqual(code, 503)
            self.assertEqual(self.data['users']['alice'], old)

    def test_web_delete_saves_uuid_removal_and_restores_it_on_failure(self):
        custom = '11111111-2222-4333-8444-555555555555'
        self.data['reality_users'] = {'alice': custom}

        def save():
            self.assertNotIn('alice', self.data['reality_users'])
            if self.save.call_count == 1:
                portal.reality_registry(self.data)
                raise OSError('disk full')
            self.saved.append(copy.deepcopy(self.data))

        self.save.side_effect = save
        for fail in (True, False):
            h = self.request()
            raw = b'action=delete&user_id=alice'
            h.headers = {'Content-Length': str(len(raw))}
            h.rfile = io.BytesIO(raw)
            h.send_response = Mock()
            h.send_header = h.end_headers = h._send_transport_security_headers = Mock()
            reply = h._h_post_manage_user('/fixture/')
            if fail:
                self.assertEqual(reply[0], 500)
                self.assertEqual(self.data['reality_users']['alice'], custom)
            else:
                h.send_response.assert_called_once_with(302)
                self.assertNotIn('alice', self.saved[-1]['reality_users'])

    def test_slow_disk_in_another_portal_does_not_block_user_updates(self):
        other = UserCommitConsistencyTests()
        other.setUp()
        first_saving, release = threading.Event(), threading.Event()

        def wait_for_release():
            first_saving.set()
            self.assertTrue(release.wait(5))

        self.save.side_effect = wait_for_release
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.request()._route_users_update, {'user_id': 'alice', 'ip_limit': 1})
            try:
                self.assertTrue(first_saving.wait(3))
                second = pool.submit(other.request()._route_users_update, {'user_id': 'alice', 'ip_limit': 2})
                self.assertEqual(second.result(3)[0], 200)
            finally:
                release.set()
            self.assertEqual(first.result(3)[0], 200)
        self.assertEqual(self.data['users']['alice']['ip_limit'], 1)
        self.assertEqual(other.data['users']['alice']['ip_limit'], 2)


if __name__ == '__main__':
    unittest.main()
