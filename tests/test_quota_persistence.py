"""配额状态与后台保存之间的原子性。所有 I/O 仅使用内存替身。"""
import contextlib
import copy
import hashlib
import io
import json
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_node_traffic_quota_limit import (  # noqa: E402
    GIB, _extract_handler_method, _extract_serve_closure, empty_service_path, portal,
)


def blocked_state(*reasons):
    quota = portal.default_node_traffic_quota()
    quota.update(enabled=True, reset_mode='cumulative', mode='iface_tx',
                 limit_bytes=190 * GIB, used_bytes=191 * GIB, iface_tx_accum=191 * GIB,
                 tripped=True, tripped_at=100, iface_baseline_ready=True,
                 users_baseline_ready=True, last_interfaces=['eth0'], last_raw_tx=200,
                 last_boot_id='boot')
    return dict(users={}, node_traffic_quota=quota,
                traffic_suspend=dict(suspended=True, since=100, units=['hysteria-server'],
                                     reasons=list(reasons)))


def runtime(data, run):
    disk = [json.dumps(data).encode()]

    def write(path, body):
        disk.append(body)

    ns = _extract_serve_closure(
        ('set_traffic_suspension', '_set_traffic_suspension', 'save_data',
         '_prepare_save_payload', 'save_meter_data', 'step_node_traffic_quota'),
        dict(data=data, data_lock=threading.RLock(), state_write_lock=threading.RLock(),
             node_quota_lock=threading.Lock(), traffic_suspend_lock=threading.Lock(),
             Path=empty_service_path, _unit_active=lambda _: False,
             subprocess=SimpleNamespace(run=run),
             portal_path=SimpleNamespace(parent=None, read_bytes=lambda: disk[-1]),
             disk_state={'digest': hashlib.sha256(disk[-1]).digest()},
             atomic_write_private=write, portal_state_file_lock=contextlib.nullcontext,
             node_traffic_counters=lambda: dict(interfaces=['eth0'], tx_bytes=225,
                                                rx_bytes=0, boot_id='boot'),
             _meter_last_save=[None], METER_SAVE_INTERVAL=60, quota_saves=portal.QuotaSaveSchedule()))
    return ns, disk


def request(ns, raw=b'action=reset'):
    post = _extract_handler_method('_h_post_node_traffic_quota', ns)
    handler = SimpleNamespace(
        headers={'Content-Length': str(len(raw))}, rfile=io.BytesIO(raw),
        is_authenticated=lambda: True, reply_json=lambda status, body: (status, body))
    return post(handler, '/test/')


class QuotaPersistenceTests(unittest.TestCase):
    def test_failed_reset_is_not_persisted_by_concurrent_meter_save(self):
        data = blocked_state('local_quota')
        before = copy.deepcopy(data)
        resuming, proceed = threading.Event(), threading.Event()
        commands = []

        def run(cmd, **kwargs):
            commands.append(cmd[1])
            if cmd[1] == 'start':
                resuming.set()
                if not proceed.wait(5):
                    raise TimeoutError('test synchronization failed')
            return SimpleNamespace(returncode=0)

        ns, disk = runtime(data, run)
        write = ns['atomic_write_private']

        def fail_admin_save(path, payload):
            if threading.current_thread() is not owner:
                raise OSError('simulated failure before replacement')
            write(path, payload)

        owner = threading.current_thread()
        ns['atomic_write_private'] = fail_admin_save
        with ThreadPoolExecutor(max_workers=1) as executor:
            result = executor.submit(request, ns)
            try:
                self.assertTrue(resuming.wait(3))
                # 正常计量在持有 data_lock 时尝试非阻塞保存。
                with ns['data_lock']:
                    ns['save_meter_data']()
            finally:
                proceed.set()
            status, _ = result.result(timeout=5)
        self.assertEqual(status, 503)
        self.assertEqual(commands[-2:], ['start', 'stop'])
        self.assertEqual(data, before)
        # 服务启停没有长时间占用写锁，计量线程仍可保存上一份已提交配额。
        self.assertEqual(len(disk), 2)
        for snapshot in disk:
            saved = json.loads(snapshot)
            self.assertEqual(saved['node_traffic_quota']['used_bytes'], 191 * GIB)
            self.assertEqual(saved['traffic_suspend'], before['traffic_suspend'])

    def test_inactive_services_do_not_skip_periodic_save_of_blocked_quota(self):
        data = blocked_state('controller', 'local_quota')
        ns, disk = runtime(data, lambda *args, **kwargs: self.fail('不应启停转发服务'))
        ns['step_node_traffic_quota'](now_ts=500)
        self.assertEqual(data['node_traffic_quota']['used_bytes'], 191 * GIB + 25)
        self.assertEqual(json.loads(disk[-1])['node_traffic_quota']['used_bytes'], 191 * GIB + 25)
        self.assertTrue(data['node_traffic_quota']['tripped'])
        self.assertEqual(data['traffic_suspend']['reasons'], ['controller', 'local_quota'])

    def test_reset_after_replace_keeps_controller_hold_and_new_quota(self):
        data = blocked_state('controller', 'local_quota')
        run = mock.Mock()
        ns, disk = runtime(data, run)

        def replaced(path, body):
            disk.append(body)
            raise portal.AtomicWriteDurabilityError('directory sync failed')

        ns['atomic_write_private'] = replaced
        status, payload = request(ns)
        self.assertEqual(status, 503)
        self.assertIn('已写入', payload['error'])
        self.assertEqual(data, json.loads(disk[-1]))
        self.assertEqual(data['node_traffic_quota']['used_bytes'], 0)
        self.assertEqual(data['node_traffic_quota']['limit_bytes'], 190 * GIB)
        self.assertFalse(data['node_traffic_quota']['tripped'])
        self.assertTrue(data['traffic_suspend']['suspended'])
        self.assertEqual(data['traffic_suspend']['reasons'], ['controller'])
        run.assert_not_called()

    def test_first_save_failure_leaves_missing_quota_missing(self):
        data = {'users': {}}
        ns, disk = runtime(data, mock.Mock())
        ns['atomic_write_private'] = mock.Mock(side_effect=OSError('storage full'))
        status, _ = request(ns, b'action=save&enabled=1&limit_gb=190')
        self.assertEqual(status, 503)
        self.assertEqual(data, {'users': {}})
        self.assertEqual(data, json.loads(disk[-1]))

    def test_quiet_period_retries_a_deferred_increment_until_persisted(self):
        data = blocked_state('local_quota')
        run = mock.Mock()
        ns, disk = runtime(data, run)
        step = ns['step_node_traffic_quota']
        with mock.patch.object(portal.time, 'monotonic', return_value=10) as mono:
            step(now_ts=500)
            self.assertEqual(len(disk), 2)
            ns['node_traffic_counters'] = lambda: dict(
                interfaces=['eth0'], tx_bytes=270, rx_bytes=0, boot_id='boot')
            mono.return_value = 15
            step(now_ts=505)
            self.assertEqual(len(disk), 2)
            write = ns['atomic_write_private']
            ns['atomic_write_private'] = mock.Mock(side_effect=OSError('try again'))
            mono.return_value = 70
            step(now_ts=560)
            ns['atomic_write_private'].assert_called_once()
            ns['atomic_write_private'] = write
            mono.return_value = 75
            step(now_ts=565)
            self.assertEqual(len(disk), 3)
            self.assertEqual(json.loads(disk[-1])['node_traffic_quota']['used_bytes'], 191 * GIB + 70)
            mono.return_value = 140
            step(now_ts=630)
            self.assertEqual(len(disk), 3)
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
