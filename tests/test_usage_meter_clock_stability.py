"""Exercise wall-clock corrections without changing the host clock or shared modules."""
import copy
import importlib.util
import json
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path


class Clock:
    wall = datetime(2026, 10, 1, tzinfo=timezone.utc).timestamp()
    ns = 0

    def time(self):
        return self.wall + self.monotonic()

    def monotonic(self):
        return self.ns / 1_000_000_000

    def monotonic_ns(self):
        return self.ns


class SampleLifetimeTest(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / 'usage-meter-runtime-20261007-v1.py'
        spec = importlib.util.spec_from_file_location('clock_meter', path)
        runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        self.clock = clock = Clock()

        class TestDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls.fromtimestamp(clock.time(), tz)

        runtime.datetime = TestDateTime
        runtime.time = clock
        self.runtime = runtime
        self.data = {'users': {'example': {'used_bytes': 17}}}
        self.tx = 0
        runtime.readers.read_hysteria = lambda *_: {'example': {'tx': self.tx, 'rx': 0}}
        runtime.readers.read_hysteria_online = lambda *_: {'example': 1}
        runtime.readers.read_live_connections = lambda: {
            'users': {'example': {'hysteria_ok': True, 'ok': True, 'ips': [{'ip': '192.0.2.1'}]}}}
        runtime.readers.read_xray = lambda *_: {'example': {'tx': 0, 'rx': 0}}
        self.meter = self.new_meter(self.data)
        self.meter.poll()
        self.tx = 4 * 1024**2
        self.meter.poll()

    def new_meter(self, data):
        return self.runtime.PortalMeter(
            data, threading.Lock(), lambda: None, {'hysteria': {'test': True}},
            epoch=lambda _: 'epoch')

    def assert_health(self, ok, devices, live):
        full = self.meter.summary('example')
        self.assertEqual(full['measured_bytes'], self.tx)
        self.assertEqual(full['measurement_current_ok'], ok)
        self.assertEqual(full['measurement_ok'], ok)
        self.assertEqual(full['online_devices'], devices)
        self.assertEqual(full['current_online']['ok'], live)
        self.assertEqual(self.meter.current_live_snapshot() is not None, live)
        self.assertEqual(self.meter.hot_summary('example')['measurement_ok'], ok)
        self.assertEqual(self.meter.hot_summaries(['example'])['example']['measurement_ok'], ok)

    def test_clock_correction_does_not_renew_or_discard_samples(self):
        before = copy.deepcopy(self.data)
        self.clock.wall -= 2.498668
        self.clock.ns = 235_146_000
        self.assert_health(True, 1, True)
        self.clock.wall += 120
        self.clock.ns = 29_999_999_999
        self.assert_health(True, 1, True)
        self.clock.wall -= 120
        self.clock.ns += 1
        self.assert_health(False, None, True)
        self.clock.ns = 45_000_000_000
        self.assert_health(False, None, False)
        self.assertEqual(before, self.data)
        self.meter.poll()
        self.assert_health(True, 1, True)
        self.assertEqual(self.data['users']['example']['used_bytes'], self.tx)

    def test_persisted_replaced_and_edited_future_samples_remain_untrusted(self):
        self.clock.wall -= 1
        saved = json.loads(json.dumps(self.data))
        self.assertEqual(set(saved['usage_meter']['health']['hysteria']), {'sampled_at', 'ok', 'error'})
        self.assertFalse(self.new_meter(saved).hot_summary('example')['measurement_ok'])
        self.meter.live_snapshot = copy.deepcopy(self.meter.live_snapshot)
        self.meter.online_counts = dict(self.meter.online_counts)
        self.data['usage_meter'] = copy.deepcopy(self.data['usage_meter'])
        self.assert_health(False, None, False)
        self.meter.poll()
        self.data['usage_meter']['health']['hysteria']['sampled_at'] = self.clock.time() + 120
        self.meter.online_sampled_at = True
        self.assert_health(False, None, False)

    def test_second_source_copy_preserves_first_sample_lifetime(self):
        self.meter.config['reality'] = {'test': True}
        self.meter.poll()
        self.clock.wall -= 15
        self.assert_health(True, 1, True)
        self.data['usage_meter']['gaps'] = [{'reason': 'known', 'at': self.clock.time()}]
        full = self.meter.summary('example')
        self.assertTrue(full['measurement_current_ok'])
        self.assertFalse(full['measurement_ok'])
        self.assertFalse(full['measurement_complete'])

    def test_save_failure_stays_visible_after_clock_correction(self):
        def fail():
            raise OSError('disk')
        self.clock.wall -= 1
        self.meter.save = fail
        self.meter.poll()
        self.assert_health(False, 1, True)
        self.meter.save = lambda: None
        self.meter.poll()
        self.assert_health(True, 1, True)

    def test_slow_save_does_not_reset_sample_age(self):
        self.meter.save = lambda: setattr(self.clock, 'ns', 31_000_000_000)
        self.meter.poll()
        self.clock.wall -= 5
        self.assert_health(False, None, True)
