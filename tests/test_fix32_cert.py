"""Offline certificate reload, chain repair dry-run and point-to-point preflight tests."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
from cert_chain_fixture import issue_chain  # noqa: E402

BASH = shutil.which('bash')
OPENSSL = shutil.which('openssl')


class CertRuntime(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cert = self.root / 'leaf.pem'
        self.cert.write_bytes(b'first')
        self.state = self.root / 'cert-selfheal.json'
        lock = mock.patch.dict(os.environ, HY2_CORE_OPERATION_LOCK=str(self.root / 'core.lock'))
        lock.start()
        self.addCleanup(lock.stop)

    def test_failed_reload_is_pending_through_stop_and_rotation_until_active_retry(self):
        active = 'active'
        generation = 1
        actions = []

        def restart(cmd, **kwargs):
            nonlocal active, generation
            self.assertEqual(cmd, ['systemctl', 'try-restart', 'hysteria-server'])
            self.assertEqual(json.loads(self.state.read_bytes())['cert_runtime_progress']['pending'],
                             ['hysteria-server'])
            actions.append(cmd)
            if len(actions) == 1:
                active = 'failed'
                return subprocess.CompletedProcess(cmd, 1)
            generation += 1
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch.object(portal, '_unit_owned_for_suspend', return_value=False), \
                mock.patch.object(portal, '_systemd_state', side_effect=lambda _: active), \
                mock.patch.object(portal, '_cert_invocation', side_effect=lambda _: str(generation) * 32), \
                mock.patch.object(portal.subprocess, 'run', side_effect=restart):
            self.assertIsNone(portal.sync_cert_runtime(self.root, self.cert))
            for active in ('failed', 'unknown', 'inactive'):
                if active == 'inactive':
                    self.cert.write_bytes(b'second')
                self.assertIsNone(portal.sync_cert_runtime(self.root, self.cert))
                state = json.loads(self.state.read_bytes())
                self.assertNotIn('loaded_cert_sha256', state)
                self.assertEqual(state['cert_runtime_progress']['pending'], ['hysteria-server'])
            self.assertEqual(len(actions), 1)
            active = 'active'
            self.assertTrue(portal.sync_cert_runtime(self.root, self.cert))
            self.assertFalse(portal.sync_cert_runtime(self.root, self.cert))
            self.assertEqual(len(actions), 2)
            self.assertEqual(json.loads(self.state.read_bytes()),
                             {'loaded_cert_sha256': hashlib.sha256(b'second').hexdigest()})

    def test_previously_stopped_units_are_never_started(self):
        with mock.patch.object(portal, '_unit_owned_for_suspend', return_value=True), \
                mock.patch.object(portal, '_systemd_state', return_value='inactive'), \
                mock.patch.object(portal.subprocess, 'run') as run:
            self.assertTrue(portal.sync_cert_runtime(self.root, self.cert))
            run.assert_not_called()


@unittest.skipUnless(BASH and os.name == 'posix', 'POSIX Bash')
class CertShell(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def invoke(self, script, **kwargs):
        return subprocess.run([BASH, '--noprofile', '--norc', '-ec', script], cwd=self.base,
                              text=True, encoding='utf-8', capture_output=True, timeout=20, **kwargs)

    def test_timer_returns_python_status_even_if_logger_fails(self):
        installer = (ROOT / 'install.sh').read_text(encoding='utf-8')
        hook = installer.split("<<'EOCS' || return 1\n")[1].split('\nEOCS\n')[0]
        (self.base / 'portal.py').write_text('def selfheal(): pass')
        (self.base / 'client_meta.json').write_text('{}')
        for rc in (0, 1, 23):
            script = 'logger(){ return 1; }\npython3(){ echo diagnostic >&2; return %s; }\n' % rc
            result = self.invoke(script + hook.replace('/etc/hysteria', '$PWD'))
            self.assertEqual(result.returncode, rc)
            self.assertIn('diagnostic', result.stderr)

    def test_peer_is_rejected_before_install_and_static_address_still_passes(self):
        alpine = (ROOT / 'alpine2debian.sh').read_text(encoding='utf-8')
        begin = alpine.index('MAIN_IFACE="$(ip route show default')
        snippet = alpine[begin:alpine.index('\nif [ -z "$MAIN_IFACE"', begin)]
        script = '''
die(){ echo "$*" >&2; exit 44; }
ip(){
    if [ "$1" = route ]; then echo 'default via 192.0.2.1 dev eth0'; return; fi
    echo "$ADDR"
}
''' + snippet + 'echo "$MAIN_IFACE $MAIN_IP/$MAIN_CIDR $MAIN_GATE"\n'
        normal = '    inet 192.0.2.5/24 scope global eth0'
        peer = '    inet 192.0.2.5 peer 192.0.2.1/32 scope global eth0'
        for addr in (peer, peer.replace('/32', ''), normal + '\n' + peer,
                     '1: eth0: <UP,POINTOPOINT,MULTICAST>\n' + normal):
            result = self.invoke(script, env=dict(os.environ, ADDR=addr))
            self.assertEqual(result.returncode, 44, result.stdout + result.stderr)
            self.assertIn('点对点', result.stderr)
            self.assertEqual(result.stdout, '')
        result = self.invoke(script, env=dict(os.environ, ADDR=normal))
        self.assertEqual(result.stdout.strip(), 'eth0 192.0.2.5/24 192.0.2.1')

    @unittest.skipUnless(OPENSSL, 'OpenSSL')
    def test_only_original_leaf_in_ordered_trusted_chain_for_target_is_accepted(self):
        certs = self.base / 'certs'
        certs.mkdir()
        key, leaf = certs / 'temporary.key', certs / 'live.pem'
        valid, env = issue_chain(OPENSSL, leaf, key, 'live.example')
        foreign, _ = issue_chain(OPENSSL, certs / 'other.pem', key, 'other.example', reuse_key=True)
        reissued, _ = issue_chain(OPENSSL, certs / 'new.pem', key, 'live.example', reuse_key=True)
        candidate = certs / 'fullchain.pem'
        cfg = self.base / 'config.yaml'
        cfg.write_text('tls:\n  cert: certs/live.pem\n')
        original = cfg.read_bytes()
        meta = self.base / 'client_meta.json'
        ca = (certs / 'ca.crt').read_bytes()

        def check(pem, expected=1, domain='live.example', environment=env):
            meta.write_text(json.dumps({'server_name': domain}))
            candidate.write_bytes(pem)
            result = subprocess.run([BASH, ROOT / 'fix_cert_chain.sh', '--dry-run', '--config', cfg],
                                    cwd=self.base, env=environment, text=True, encoding='utf-8',
                                    capture_output=True, timeout=20)
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
            self.assertEqual(cfg.read_bytes(), original)
            self.assertEqual('找到完整链文件' in result.stdout, expected == 0)

        for wrong in (foreign, reissued, leaf.read_bytes() * 2, leaf.read_bytes() + ca,
                      valid + ca + ca, valid + foreign, valid + b'junk'):
            check(wrong)
        check(valid, domain='unrelated.example')
        check(valid, environment=dict(env, SSL_CERT_FILE=os.devnull, SSL_CERT_DIR=str(self.base)))
        check(valid, expected=0)
        check(valid + ca, expected=0)
