"""损坏的 traffic_suspend 不能阻止节点停用，也不能把 units 字符串当服务名。

真实后果：主控制台判定整机超额后调用 node/suspend，节点里 traffic_suspend
被写成 7 或字符串时 `dict(...)` 抛 TypeError/ValueError → 500，服务一台都
没停，用户继续超量使用；units 被写成字符串时逐字符 systemctl stop，
既停不掉服务又留下错误的停用记录。
"""
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from portal_handler_fixture import load_suspension  # noqa: E402


def load():
    return load_suspension(subprocess=mock.Mock())


class TrafficSuspendStateTests(unittest.TestCase):
    def test_corrupt_state_is_treated_as_not_suspended(self):
        env = load()
        for bad in (None, 7, 'broken', ['x'], {'suspended': 'yes'}, {'suspended': 1}):
            with self.subTest(bad=bad):
                self.assertEqual(env['suspend_state']({'traffic_suspend': bad}), {})

    def test_units_must_be_a_list_of_names(self):
        env = load()
        state = env['suspend_state'](
            {'traffic_suspend': {'suspended': True, 'units': 'hysteria-server'}})
        self.assertEqual(state.get('units'), [])
        state = env['suspend_state'](
            {'traffic_suspend': {'suspended': True,
                                 'units': ['hysteria-server', 'xray', 7, None, '']}})
        self.assertEqual(state.get('units'), ['hysteria-server', 'xray'])

    def test_healthy_state_survives_round_trip(self):
        env = load()
        good = {'suspended': True, 'units': ['hysteria-server'], 'since': 123}
        self.assertEqual(env['suspend_state']({'traffic_suspend': good}), good)

    def test_unit_suspended_never_raises_on_corrupt_state(self):
        env = load()
        data = {'traffic_suspend': {'suspended': True, 'units': ['xray']}}
        env.update(data=data, data_lock=threading.RLock())
        self.assertTrue(env['unit_suspended']('xray'))
        self.assertFalse(env['unit_suspended']('x'))
        env['data'] = {'traffic_suspend': {'suspended': True, 'units': 'xray'}}
        self.assertFalse(env['unit_suspended']('x'))

    def test_controller_and_local_quota_require_both_releases_in_either_order(self):
        for first, other in [('controller', 'local_quota'), ('local_quota', 'controller')]:
            with self.subTest(first=first):
                data = {}
                run = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
                env = load_suspension(
                    data=data, data_lock=threading.RLock(), traffic_suspend_lock=threading.Lock(),
                    subprocess=mock.Mock(run=run), save_data=mock.Mock(),
                    _unit_active=lambda unit: unit == 'hysteria-server',
                )
                suspend = env['set_traffic_suspension']
                suspend(True, first)
                suspend(True, other)
                self.assertEqual(data['traffic_suspend']['reasons'], [first, other])
                run.reset_mock()
                for _ in range(2):
                    state, results = suspend(False, first)
                    self.assertEqual(state['reasons'], [other])
                    self.assertTrue(state['suspended'])
                    self.assertEqual(results, {})
                run.assert_not_called()
                state, results = suspend(False, other)
                self.assertEqual(state, {'suspended': False})
                self.assertEqual(results, {'hysteria-server': True})
                self.assertEqual([c.args[0][1] for c in run.call_args_list], ['reset-failed', 'start'])

    def test_unreadable_service_files_do_not_turn_a_failed_start_into_success(self):
        data = {'traffic_suspend': {'suspended': True, 'units': ['xray']}}
        env = load_suspension(
            data=data, data_lock=threading.RLock(), save_data=mock.Mock(),
            Path=mock.Mock(side_effect=PermissionError('denied')),
            subprocess=mock.Mock(run=mock.Mock(return_value=subprocess.CompletedProcess([], 5))),
        )
        state, results = env['_set_traffic_suspension'](False)
        self.assertEqual(results, {'xray': False})
        self.assertTrue(state['suspended'])
        self.assertEqual(state['units'], ['xray'])


class ResumeSkipsRetiredProtocolsTests(unittest.TestCase):
    """停用期间关掉的 AnyTLS / TUIC 不能让恢复永远失败（2026-11-04 修）。"""
    def run_resume(self, data):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            ok = not (cmd[1] == 'start' and cmd[2] == 'hy2-anytls')  # 配置已删，起不来
            return subprocess.CompletedProcess(cmd, 0 if ok else 1)
        resume = load_suspension(data=data, data_lock=threading.RLock(), save_data=lambda: None,
                                 subprocess=mock.Mock(run=fake_run))
        resume['_set_traffic_suspension'](False)
        return data, calls

    def test_disabled_anytls_is_not_restarted_and_resume_completes(self):
        data = {'traffic_suspend': {'suspended': True, 'units': ['hysteria-server', 'hy2-anytls']},
                'anytls_config': {'enabled': False}}
        data, calls = self.run_resume(data)
        self.assertEqual(data['traffic_suspend'], {'suspended': False})
        self.assertNotIn(['systemctl', 'start', 'hy2-anytls'], calls)
        self.assertIn(['systemctl', 'start', 'hysteria-server'], calls)

    def test_enabled_anytls_that_fails_stays_suspended(self):
        data = {'traffic_suspend': {'suspended': True, 'units': ['hysteria-server', 'hy2-anytls']},
                'anytls_config': {'enabled': True}}
        data, _ = self.run_resume(data)
        self.assertEqual(data['traffic_suspend']['units'], ['hy2-anytls'])


if __name__ == '__main__':
    unittest.main()
