"""Teyir registration is Bearer-only. Generated requests must not expose the admin token in argv."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PanelJoinContractTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'config.yaml').write_text(
            'listen: :443\nmasquerade:\n  listenHTTPS: 0.0.0.0:8443\n', encoding='utf-8')
        (self.root / 'portal.json').write_text(
            json.dumps({'api_key': 'k'*32, 'port': 3001, 'token': 'path-not-for-import'}), encoding='utf-8')
        (self.root / 'portal-access.json').write_text(
            json.dumps({'username': 'private-user', 'password': 'private-password'}), encoding='utf-8')
        (self.root / 'meta.json').write_text(json.dumps({'server_name': 'node.example'}), encoding='utf-8')

    def run_join(self, *args):
        result = subprocess.run([sys.executable, str(ROOT / 'panel-join.py'), '--config', 'config.yaml',
                                 '--portal', 'portal.json', '--meta', 'meta.json', *args],
                                text=True, encoding='utf-8', capture_output=True, cwd=self.root, timeout=15,
                                env=dict(os.environ, PYTHONIOENCODING='utf-8', PANEL_ADMIN_TOKEN='fixture.jwt'))
        self.assertEqual(result.returncode, 0, result.stderr)
        for secret in ('path-not-for-import', 'private-user', 'private-password', 'fixture.jwt'):
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result.stdout

    def test_basic_registration_does_not_publish_web_credentials(self):
        self.assertIn('菜单 16', self.run_join())
        data = json.loads(self.run_join('--format', 'json'))
        self.assertEqual(data['api_url'], 'https://node.example:8443')
        self.assertEqual(data['api_key'], 'k'*32)
        self.assertNotIn('password', data)

    @unittest.skipUnless(shutil.which('bash'), 'requires bash')
    def test_generated_command_reads_admin_header_from_standard_input(self):
        code = self.run_join('--format', 'curl', '--panel', 'https://panel.example')
        script = 'curl() { printf "%s\\0" "$@" > args; cat > header; }\n' + code
        for token in ('', 'bad\ntoken', 'synthetic.jwt-token'):
            with self.subTest(valid=token.startswith('synthetic')):
                res = subprocess.run(['bash', '--noprofile', '--norc', '-s'], cwd=self.root,
                                     input=script.encode(), capture_output=True, timeout=10,
                                     env=dict(os.environ, PANEL_ADMIN_TOKEN=token))
                if token != 'synthetic.jwt-token':
                    self.assertNotEqual(res.returncode, 0)
                    self.assertFalse((self.root / 'args').exists())
                    continue
                self.assertEqual(res.returncode, 0, res.stderr)
                argv = (self.root / 'args').read_bytes().decode().split('\0')
                self.assertIn('@-', argv)
                self.assertNotIn(token, ' '.join(argv))
                self.assertEqual((self.root / 'header').read_text(), 'Authorization: Bearer ' + token + '\n')
                self.assertEqual(set(json.loads(argv[argv.index('-d')+1])), {'name', 'api_url', 'api_key'})
