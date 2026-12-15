"""更新时分别验证存活、计量初始化与新采样，避免使用历史记录误判。"""
import inspect
import io
import json
from pathlib import Path
import shlex
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


def routes(meter, current):
    dispatch = portal._make_http_dispatch(**dict.fromkeys(inspect.signature(portal._make_http_dispatch).parameters))
    args = dict.fromkeys(inspect.signature(portal._make_version_routes).parameters)
    args.update(usage_meter=meter, usage_summary=lambda _: {'measurement_current_ok': current})
    versions = portal._make_version_routes(**args)

    class Handler(dispatch, versions):
        def reply_json(self, status, data):
            return status, data

    return Handler()


class ReadinessTests(unittest.TestCase):
    def test_probe_requires_meter_with_fresh_per_process_sample(self):
        for meter, current, level in ((None, False, ''),
                                      (SimpleNamespace(sample_times={}), True, 'initialized'),
                                      (SimpleNamespace(sample_times={'hysteria': 100}), False, 'initialized'),
                                      (SimpleNamespace(sample_times={'hysteria': 100}), True, 'meter')):
            handler = routes(meter, current)
            handler.path = '/api/health'
            self.assertEqual(handler.do_GET(), (200, {'ok': True}))
            self.assertEqual(handler._meter_readiness(), level)
            for expected in ('meter', 'initialized'):
                with self.subTest(level=level, expected=expected):
                    handler.path = '/api/health?ready=' + expected
                    code, body = handler.do_GET()
                    valid = level == 'meter' or level == expected
                    self.assertEqual(code, 200 if valid else 503)
                    self.assertEqual(body['ok'], valid)
                    self.assertEqual(body['ready'], expected if valid else '')

    def test_restart_script_will_not_accept_old_or_unready_health_check(self):
        script = portal.portal_update_restart_script(8901, [], [], meter_check='meter')
        parts = shlex.split(script)
        probe = parts[parts.index('-c') + 1]
        self.assertIn('/api/health?ready=meter', probe)
        for status, data, exitcode in ((200, {'ok': True}, 1),
                                       (503, {'ok': False}, 1),
                                       (200, {'ok': True, 'ready': 'initialized'}, 1),
                                       (200, {'ok': True, 'ready': 'meter'}, 0)):
            response = io.BytesIO(json.dumps(data).encode())
            response.status = status
            opener = SimpleNamespace(open=Mock(return_value=response))
            with patch.object(portal.urllib.request, 'build_opener', return_value=opener), \
                    self.assertRaises(SystemExit) as caught:
                exec(probe, {})
            self.assertEqual(caught.exception.code, exitcode)

    def test_worker_uses_physical_memory_ceiling_even_with_abundant_swap(self):
        mib = 1024**2
        with tempfile.TemporaryDirectory() as wd:
            root = Path(wd)
            (root/'self').mkdir()
            (root/'self/cgroup').write_text('0::/worker')
            cg = root/'cg'
            w = cg/'worker'
            w.mkdir(parents=True)
            for name, size in [('memory.max', 224), ('memory.current', 28),
                               ('memory.swap.max', 0), ('memory.swap.current', 0)]:
                (w/name).write_text(str(size*mib))
            for total, anon in [(80, 8), (80, 128), (512, 8), (512, 256)]:
                (root/'meminfo').write_text(
                    f'MemTotal: {total*1024} kB\nMemAvailable: 49152 kB\nSwapFree: 1048576 kB\nAnonPages: {anon*1024} kB\n')
                budget = portal._portal_update_headroom(root, cg, isolated=True)
                self.assertLessEqual(budget, total*mib)
                self.assertEqual(budget, (196 if total == 512 and anon == 256 else 48)*mib)

    def test_oversized_portal_write_keeps_existing_file(self):
        with tempfile.TemporaryDirectory() as wd:
            path = Path(wd)/'portal.json'
            path.write_bytes(b'{}')
            with self.assertRaisesRegex(OSError, '8 MiB'):
                portal.atomic_write_private(path, b' '*((8 << 20)+1))
            self.assertEqual(path.read_bytes(), b'{}')
            self.assertEqual(list(path.parent.iterdir()), [path])
