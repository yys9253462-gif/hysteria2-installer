"""离线驱动实际安装、开关、规则与页面事件。"""
from contextlib import ExitStack
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402
from test_hash_routing import NODE, page_model, run_portal_page  # noqa: E402

BASH = shutil.which('bash', path=r'C:\Program Files\Git\bin') or shutil.which('bash')


class WarpTests(unittest.TestCase):
    def setUp(self):
        self.data = {'warp_rules': [], 'warp_enabled': False}
        self.save = Mock()
        self.req = portal._make_egress_routes(
            data=self.data, data_lock=threading.Lock(), save_data=self.save, unit_suspended=lambda _: False,
            _ob_probe_sem=None, egress_mutate_lock=threading.Lock(), warp_apply_lock=threading.Lock())()
        self.req.is_authenticated = lambda: True
        self.req._extend_deadline = lambda *a, **kw: True
        self.req.reply_json = lambda code, body: (code, body)
        self.req._reply_with_warp_apply = Mock(side_effect=lambda body: (200, dict(body, applying=True)))
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.cfg = Path(stack.enter_context(tempfile.TemporaryDirectory())) / 'config.yaml'
        self.cfg.write_bytes(b'listen: :443\n')
        self.installed = stack.enter_context(patch.object(portal, 'warp_backend_installed', return_value=False))
        stack.enter_context(patch.object(portal, 'Path', return_value=self.cfg))
        stack.enter_context(patch.object(portal, '_warp_probe_cache', {}))
        self.run = stack.enter_context(patch.object(portal.subprocess, 'run'))

    def install(self, marker='WARP_EGRESS_READY'):
        self.run.return_value = SimpleNamespace(returncode=0, stderr=marker)
        status, body = self.req._h_post_install_warp('/')
        self.assertEqual(status, 200, body)
        self.installed.return_value = True
        return body

    def manage(self, action):
        raw = ('action=' + action).encode()
        self.req.rfile = io.BytesIO(raw)
        self.req.headers = {'Content-Length': str(len(raw))}
        return self.req._h_post_manage_warp('/')

    def test_unverified_never_migrates_or_disables_existing_route(self):
        self.data.update(warp_enabled=True, warp_rules=['old.example'])
        self.installed.return_value = True
        original = b'outbounds:\n  - name: warp\n    socks5:\n      addr: 127.0.0.1:40000\n'
        self.cfg.write_bytes(original)
        for marker in ('WARP_EGRESS_PENDING', '', 'WARP_EGRESS_PENDING\nWARP_EGRESS_READY'):
            body = self.install(marker)
            self.assertTrue(body['installed'] and body['enabled'] and body['warning'])
            self.assertFalse(body['connected'] or body['applying'])
            self.assertEqual(self.data['warp_rules'], ['old.example'])
            self.assertEqual(self.cfg.read_bytes(), original)
            self.req._reply_with_warp_apply.assert_not_called()

    def test_retry_and_reinstall(self):
        custom = {'domain': portal.DEFAULT_WARP_DOMAINS[0], 'outbound': 'direct'}
        self.data['warp_rules'] = [custom]
        self.install('WARP_EGRESS_PENDING')
        self.assertFalse(self.data['warp_enabled'])
        self.assertEqual(self.data['warp_rules'], [custom])
        self.assertTrue(self.req._h_get_warp_status('/')[1]['install_pending'])
        self.assertTrue(self.install()['applying'])
        self.assertEqual(self.data['warp_rules'], [custom] + list(portal.DEFAULT_WARP_DOMAINS[1:]))
        self.assertNotIn('warp_install_pending', self.data)
        self.data['warp_rules'] = []
        self.install()
        self.assertEqual(self.data['warp_rules'], [])

    def test_capacity_reset_and_install(self):
        boundary = 500 - len(portal.DEFAULT_WARP_DOMAINS)
        for n in (500, boundary + 1, boundary):
            self.installed.return_value = False
            rows = [{'domain': 'd%d.example' % i, 'outbound': 'direct'} for i in range(n)]
            self.data.update(warp_enabled=False, warp_rules=list(rows))
            body = self.install()
            if n > boundary:
                self.assertIn('500', body['warning'])
                self.assertFalse(self.data['warp_enabled'] or body['applying'])
                self.assertEqual(self.manage('reset_rules')[0], 400)
                self.assertEqual(self.data['warp_rules'], rows)
                self.req._reply_with_warp_apply.assert_not_called()
            else:
                self.assertTrue(self.data['warp_enabled'])
                self.assertEqual(len(self.data['warp_rules']), 500)

    def test_manual_retry_requires_fresh_probe_on_actual_port(self):
        self.install('WARP_EGRESS_PENDING')
        portal._warp_probe_cache.update(value=('203.0.113.1', True), at=portal.time.monotonic())
        self.run.reset_mock()
        self.run.return_value = SimpleNamespace(returncode=7, stdout='')
        for action in ('enable', 'toggle'):
            self.assertEqual(self.manage(action)[0], 409)
            self.assertFalse(self.data['warp_enabled'])
        self.assertEqual(len(self.run.call_args_list), 4)
        for call in self.run.call_args_list:
            self.assertIn('socks5h://127.0.0.1:19898', call.args[0])
        self.run.side_effect = [self.run.return_value, SimpleNamespace(returncode=0, stdout='ip=203.0.113.9\n')]
        self.assertEqual(self.manage('enable')[0], 200)
        self.assertTrue(self.data['warp_enabled'])
        self.assertEqual(len(self.data['warp_rules']), len(portal.DEFAULT_WARP_DOMAINS))
        self.assertNotIn('warp_install_pending', self.data)
        self.assertEqual(self.manage('disable')[0], 200)


class WarpIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(BASH, 'requires Bash')
    def test_staged_probe_does_not_disable_legacy_service(self):
        script = portal._WARP_INSTALL_SCRIPT
        block = script[script.index('check_warp_egress() {'):script.index('atomic_write_mode /usr/local/bin/hy2-warp-watchdog.sh')]
        for result, marker in ((1, 'WARP_EGRESS_PENDING'), (0, 'WARP_EGRESS_READY')):
            cmd = '''
set -eo pipefail
WARP_SOCKS_ADDR=127.0.0.1:19898
log() { :; }
systemctl() { echo "$*" >&2; echo warp-svc; }
curl() { echo "$*" >&3; [[ "$*" == *cloudflare* ]] && return %d; return 1; }
exec 3>&1
''' % result + block
            run = subprocess.run([BASH, '-c', cmd], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stderr.strip(), marker)
            self.assertEqual(run.stdout.count('socks5h://127.0.0.1:19898'), 2)

    @unittest.skipUnless(NODE, 'requires Node')
    def test_warning_survives_loaded_but_disconnected_status(self):
        result = run_portal_page(page_model(), after="""async ({els, sandbox:s, tick, setRespond}) => {
          const toast=[];
          s.showToast=(message,kind)=>toast.push([message,kind]);
          s.showConfirm=async()=>true;
          s.loadOutbounds=async()=>{};
          s.waitForEgressApply=async()=>({applied:true});
          setRespond(url=>new Response(JSON.stringify(url.endsWith('install-warp')
            ? {ok:true,applying:true,message:'出口探测暂未通过'}
            : {ok:true,installed:true,enabled:true,applied:true,connected:false,rules:['example.org']})));
          els['btn-install-warp'].click();
          await tick();
          return {toast,count:els['warp-rules-count'].textContent,badge:els['warp-badge'].textContent};
        }""")
        self.assertEqual(result['errors'], [])
        self.assertEqual(result['after']['toast'], [['出口探测暂未通过', 'error']])
        self.assertIn('已配置', result['after']['count'])
        self.assertIn('未连通', result['after']['badge'])
