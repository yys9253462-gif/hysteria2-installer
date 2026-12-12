"""Compare the batch interface against the individual account response, including field order."""
import ast
import importlib.util
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_handler_fixture import service_node  # noqa: E402


class ListSummaryTest(unittest.TestCase):
    def setUp(self):
        path = ROOT / 'usage-meter-runtime-20261007-v1.py'
        spec = importlib.util.spec_from_file_location('meter_for_list', path)
        runtime = self.runtime = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runtime)
        self.ids = ['last', 'first', 'other']
        data = {'users': {uid: {'used_bytes': k} for k, uid in enumerate(self.ids)}}
        self.meter = runtime.PortalMeter(
            data, threading.Lock(), lambda: None, {'hysteria': {'test': True}},
            read=lambda *_: {'last': {'tx': 3, 'rx': 4}}, epoch=lambda _: 'sample')
        self.meter.poll()
        self.node = data['usage_meter']
        self.meter.online_counts = {'last': 1, 'other': -2}
        self.meter.live_snapshot = {'users': {'first': {'ips': [{'ip': '192.0.2.5'}], 'ok': True}}}
        self.meter.online_sampled_at = self.meter.live_sampled_at = runtime.time.time()
        self.env = {'usage_meter': self.meter, 'usage_summary': self.meter.summary}
        fn = service_node('usage_list_summaries')
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<summary>', 'exec'), self.env)
        self.batch = self.env[fn.name]

    def test_node_metadata_computed_once_with_no_cross_request_cache(self):
        # 保持输入顺序。单用户仍需独有的完整元数据，列表只在顶层出现一次。
        for gaps in ([], [{'reason': 'gap', 'at': 100}] * 100, {'broken': True}, []):
            with self.subTest(gaps_type=type(gaps), size=len(gaps)):
                self.node['gaps'] = gaps
                self.env['usage_meter'] = None
                expected = self.batch(self.ids)
                self.env['usage_meter'] = self.meter
                with patch.object(self.runtime, '_has_recent_gaps',
                                  wraps=self.runtime._has_recent_gaps) as probe, \
                     patch.object(self.meter, 'enabled_sources', wraps=self.meter.enabled_sources) as config:
                    rows, history, sources = self.batch(self.ids)
                    self.assertEqual(probe.call_count, 1)
                    self.assertEqual(config.call_count, 1)
                self.assertEqual(json.dumps((rows, history, sources)), json.dumps(expected))
                self.assertEqual([row['online_devices'] for row in rows], [1, 0, 0])
                self.assertEqual([row['legacy_auth_value'] for row in rows], [0, 1, 2])
                for row in rows:
                    self.assertEqual(row['measurement_gap_count'], len(history))
                    self.assertNotIn('measurement_gaps', row)
                    self.assertNotIn('measurement_sources', row)
                self.assertEqual(rows[0]['measurement_complete'], not gaps)
                self.assertIn('measurement_gaps', self.meter.summary('first'))
                rows[1]['current_online']['ips'].clear()
                history.append({'reason': 'local'})
                sources['hysteria']['ok'] = False
                self.assertEqual(self.batch(self.ids), expected)

    def test_empty_list_legacy_and_unavailable_meter(self):
        self.assertEqual(self.batch([]), ([], [], {}))
        self.env['usage_meter'] = object()
        self.assertEqual(self.batch(self.ids), self.meter.list_summaries(self.ids))
        self.env['usage_meter'] = None
        self.env['usage_summary'] = Mock(side_effect=lambda uid: {'measured_bytes': None})
        self.assertEqual(self.batch(['missing']), ([{'measured_bytes': None, 'measurement_gap_count': 0}], [], {}))
