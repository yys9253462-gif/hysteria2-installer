"""Offline behavior checks on the same production functions used by the request handlers."""
import contextlib
import errno
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal


class PortalQualityTests(unittest.TestCase):
    def test_runtime_failure_before_action_partial_retry_and_unchanged_digest(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory)
            cert, state = root / 'local.cert', root / 'cert-selfheal.json'
            cert.write_bytes(b'fixture certificate version one')
            generations = {'hysteria-server': 1, 'xray': 5}
            stack.enter_context(mock.patch.object(portal, '_unit_owned_for_suspend', return_value=True))
            stack.enter_context(mock.patch.object(portal, '_systemd_state', side_effect=lambda unit: 'active' if unit in generations else 'inactive'))
            stack.enter_context(mock.patch.object(portal, '_cert_invocation', side_effect=lambda unit: format(generations[unit], '032x')))
            actions = []
            fail_xray = True
            def restart(cmd, **kw):
                unit = cmd[-1]
                actions.append(unit)
                failure = fail_xray and unit == 'xray'
                if not failure:
                    generations[unit] += 1
                return mock.Mock(returncode=int(failure))
            stack.enter_context(mock.patch.object(portal.subprocess, 'run', side_effect=restart))
            with mock.patch.object(portal, 'atomic_write_private', side_effect=OSError(errno.ENOSPC, 'fixture')):
                self.assertIsNone(portal.sync_cert_runtime(root, cert, state))
            self.assertEqual(actions, [])
            self.assertIsNone(portal.sync_cert_runtime(root, cert, state))
            self.assertEqual(actions, ['hysteria-server', 'xray'])
            self.assertNotIn('loaded_cert_sha256', json.loads(state.read_bytes()))
            fail_xray = False
            self.assertTrue(portal.sync_cert_runtime(root, cert, state))
            self.assertEqual(actions, ['hysteria-server', 'xray', 'xray'])
            previous = state.stat().st_mtime_ns
            self.assertFalse(portal.sync_cert_runtime(root, cert, state))
            self.assertEqual(state.stat().st_mtime_ns, previous)
            cert.write_bytes(b'fixture certificate version two')
            original = portal.atomic_write_private
            def failed_completion(path, payload):
                if 'loaded_cert_sha256' in json.loads(payload):
                    raise OSError(errno.ENOSPC, 'fixture')
                original(path, payload)
            with mock.patch.object(portal, 'atomic_write_private', side_effect=failed_completion):
                self.assertIsNone(portal.sync_cert_runtime(root, cert, state))
            self.assertEqual(actions[-2:], ['hysteria-server', 'xray'])
            count = len(actions)
            self.assertTrue(portal.sync_cert_runtime(root, cert, state))
            self.assertEqual(len(actions), count)
            self.assertEqual(json.loads(state.read_bytes())['loaded_cert_sha256'], hashlib.sha256(cert.read_bytes()).hexdigest())

    def test_runtime_unknown_service_state_never_claims_completion(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory)
            cert, state = root / 'node.cert', root / 'cert-selfheal.json'
            cert.write_bytes(b'fixture')
            stack.enter_context(mock.patch.object(portal, '_unit_owned_for_suspend', return_value=False))
            stack.enter_context(mock.patch.object(portal, '_systemd_state', return_value=''))
            run = stack.enter_context(mock.patch.object(portal.subprocess, 'run'))
            self.assertIsNone(portal.sync_cert_runtime(root, cert, state))
            self.assertNotIn('loaded_cert_sha256', json.loads(state.read_bytes()))
            run.assert_not_called()

    def test_one_node_fingerprint_per_batch_and_live_changes_next_batch(self):
        spec = importlib.util.spec_from_file_location('meter_fixture', ROOT / portal.PORTAL_BUNDLE_FILES[4])
        meter_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(meter_mod)
        cls = next(t for t in vars(meter_mod).values() if isinstance(t, type) and hasattr(t, 'hot_summaries'))
        meter = object.__new__(cls)
        meter.lock = threading.RLock()
        meter.enabled_sources = lambda: ['hysteria']
        m = dict(sources={'hysteria': {'epoch': 'fixture', 'counters': {}}}, health={}, totals={}, gaps=[])
        meter.data = {'usage_meter': m}
        users = [f'example-{i}' for i in range(300)]
        with mock.patch.object(meter_mod, '_source_fresh', return_value=True), \
             mock.patch.object(meter_mod, '_has_recent_gaps', side_effect=lambda x: bool(x.get('gaps'))) as gaps:
            for value in ([], [{'reason': 'fixture-gap'}], []):
                m['gaps'][:] = value
                expected = {uid: meter.hot_summary(uid) for uid in users}
                gaps.reset_mock()
                self.assertEqual(meter.hot_summaries(users), expected)
                self.assertEqual(gaps.call_count, 1)
                self.assertEqual(expected[users[0]]['measurement_ok'], not bool(value))
        with mock.patch.object(meter_mod, '_source_fresh', side_effect=[True, False, True]):
            self.assertEqual([meter.hot_summaries(users)[users[0]]['measurement_ok'] for _ in range(3)],
                             [True, False, True])

    def test_shared_form_keeps_original_rejection_and_read_count(self):
        for headers, raw, expected in [({'Content-Length': '3'}, b'a=b', {'a':['b']}),
                                       ({'Content-Length':'9' * 11}, b'', 413),
                                       ({'Transfer-Encoding':'chunked'}, b'', 400),
                                       ({'Content-Length':'7', 'Transfer-Encoding':'chunked'}, b'', 400)]:
            handler = SimpleNamespace(headers=headers, rfile=mock.Mock(wraps=io.BytesIO(raw)))
            body, rejection, _ = portal._read_admin_body(handler, over_limit_msg='请求体过大')
            form = parse_qs(body) if rejection is None else None
            self.assertEqual(form if form is not None else rejection, expected)
            self.assertEqual(handler.rfile.read.call_count, int(isinstance(expected, dict)))

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_poll_deadline_releases_headers_and_body_and_preserves_session_rules(self):
        js = portal.SCRIPT
        start = js.index('async function pollTrafficSpeed()')
        end = js.index('\n}\n', start) + 2
        program = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const label = {dataset: {}}, state = {mode: 'header', calls: 0, timer: null};
const c = {document: {hidden: false, getElementById: k => k === 'traffic-poll-status' ? label : null,
                     querySelectorAll: () => []}, trafficPollPending: false, portalSessionExpired: false,
           AbortController, location: {pathname: '/'}, speedRxEl: null, speedTxEl: null,
           rxTagEl: null, txTagEl: null, setTimeout: (f, ms) => {assert.equal(ms,8000);state.timer=f;return 42;},
           clearTimeout: () => {state.timer=null;}};
c.fetch = (url, opts) => {
  state.calls++;
  const pending = () => new Promise((_, reject) => opts.signal.addEventListener('abort', () => reject(Error('deadline'))));
  if (state.mode === 'header') return pending();
  if (state.mode === 'body') return Promise.resolve({ok:true,status:200,json: pending});
  if (state.mode === 'auth') return Promise.resolve({ok:false,status:401});
  return Promise.resolve({ok:true,status:200,json:async()=>({ok:true})});
};
vm.createContext(c);
"""
        program += 'vm.runInContext(' + json.dumps(js[start:end]) + ',c);\n'
        program += r"""
(async () => {
  for (const mode of ['header','body']) {
    state.mode=mode; const n=state.calls, p=c.pollTrafficSpeed(); await Promise.resolve();
    await c.pollTrafficSpeed(); assert.equal(state.calls,n+1); assert.equal(c.trafficPollPending,true);
    state.timer(); await p; assert.equal(c.trafficPollPending,false); assert.match(label.textContent,/未刷新/);
  }
  state.mode='ok'; await c.pollTrafficSpeed(); assert.match(label.textContent,/更新于/);
  assert.ok(label.dataset.lastUpdate);
  c.document.hidden=true; const n=state.calls; await c.pollTrafficSpeed(); assert.equal(state.calls,n);
  c.document.hidden=false; state.mode='auth'; await c.pollTrafficSpeed(); await c.pollTrafficSpeed();
  assert.equal(state.calls,n+1); assert.equal(c.portalSessionExpired,true); assert.match(label.textContent,/登录已过期/);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        result = subprocess.run(['node', '-'], input=program, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
