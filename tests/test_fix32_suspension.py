"""重启前后的恢复名单、远端停用复扫与出站任务交接。"""
import contextlib
import json
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
from test_quota_persistence import portal, runtime  # noqa: E402
import test_fix32_admission as admission  # noqa: E402


class SuspensionTests(unittest.TestCase):
    def test_partial_recovery_after_restart_in_both_orders(self):
        units = ['hysteria-server', 'xray']
        for failing in units:
            data = {'users': {}, 'traffic_suspend': {'suspended': True, 'units': units, 'reasons': ['controller']}}
            active = set()
            failures = {failing}

            class Services:
                def __init__(self, *_):
                    pass

                def owned(self, unit):
                    return unit in units

                def uninstalled(self, _):
                    return set()

                def start(self, unit, **kw):
                    if unit in failures:
                        return False, False
                    active.add(unit)
                    return True, False

                def stop(self, unit):
                    active.discard(unit)
                    return True

            ns, disk = runtime(data, Mock())
            ns.update(TrafficServices=Services, _unit_active=active.__contains__)
            state, _ = ns['set_traffic_suspension'](False)
            self.assertEqual(state['units'], [failing])
            self.assertEqual(state['resume_units'], units)
            self.assertEqual(active, set(units) - failures)
            restored = json.loads(disk[-1])
            with patch.object(portal, 'TrafficServices', Services), \
                    patch.object(portal, '_unit_active', side_effect=active.__contains__):
                portal._replay_suspension(restored, threading.RLock())
            self.assertFalse(active)
            newer, disk = runtime(restored, Mock())
            newer.update(TrafficServices=Services, _unit_active=active.__contains__)
            failures.clear()
            state, _ = newer['set_traffic_suspension'](False)
            self.assertEqual(active, set(units))
            self.assertEqual(state, {'suspended': False})

    def test_controller_only_rechecks_both_disabled_and_below_limit(self):
        for enabled in (False, True):
            data = dict(users={}, traffic_suspend=dict(suspended=True, units=['hysteria-server'],
                                                        reasons=['controller']))
            if enabled:
                data['node_traffic_quota'] = dict(enabled=True, limit_bytes=1024**3, mode='iface_tx')
            active = {'hysteria-server'}
            commands = []

            def run(cmd, **kwargs):
                commands.append(cmd)
                if cmd[1] == 'stop':
                    active.discard(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0)

            ns, _ = runtime(data, run)
            ns['_unit_active'] = active.__contains__
            ns['step_node_traffic_quota'](701)
            ns['step_node_traffic_quota'](706)
            self.assertEqual(commands, [['systemctl', 'stop', 'hysteria-server']])
            self.assertEqual(data['traffic_suspend']['reasons'], ['controller'])
            self.assertEqual('node_traffic_quota' in data, enabled)
            ns['set_traffic_suspension'](False)
            active.add('hysteria-server')
            ns['set_traffic_suspension'](True, reason='controller', recheck=True)
            self.assertEqual(data['traffic_suspend'], {'suspended': False})
            self.assertTrue(active)

    def test_egress_worker_blocks_handoff_even_while_saving_final_status(self):
        fixture = admission.MaintenanceAdmissionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        state = fixture.op.data
        blocked, resume, ended = threading.Event(), threading.Event(), threading.Event()
        server = fixture.server

        def save():
            if not state.get('egress_applying'):
                blocked.set()
                resume.wait(5)

        er = portal._make_egress_apply_routes(
            data=state, data_lock=threading.Lock(), save_data=save, warp_apply_lock=threading.Lock())()
        er.server = server
        er.reply_json = lambda c, b: (c, b)
        original = server.finish_write

        def finished(owner):
            original(owner)
            ended.set()

        server.finish_write = finished
        with patch.object(portal, 'apply_egress_config', return_value=(True, '')):
            try:
                self.assertEqual(er._reply_with_egress_apply({})[0], 200)
                self.assertTrue(blocked.wait(3))
                self.assertNotIn('egress_applying', state)
                with self.assertRaises(portal._MaintenanceBusy):
                    server.begin_publication()
            finally:
                resume.set()
            self.assertTrue(ended.wait(3))
        server.begin_publication()
        server.end_publication()

    def test_egress_busy_never_hands_off_update(self):
        fixture = admission.MaintenanceAdmissionTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.op.data.update(port=8080, egress_applying=True)

        @contextlib.contextmanager
        def checking(*args):
            yield 'b'*40, iter([('portal.py', b'new')])

        with fixture.op.slots, patch.object(portal, 'verified_portal_update', checking), \
                patch.object(portal, 'portal_update_restart_prefix', return_value=[]), \
                patch.object(portal, 'portal_start_update') as handoff:
            self.assertEqual(fixture.req._h_post_do_upgrade('/')[0], 409)
            handoff.assert_not_called()
