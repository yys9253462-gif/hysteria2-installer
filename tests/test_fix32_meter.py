"""Run the two installed meter callbacks against temporary roots and fake services."""
import ast
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from installer_script_fixture import BASH, bundle_program, generated_repair, installer_functions


SOURCE = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
STUBS = r'''
set -eo pipefail
HY2_DIR="$PWD"
HY2_CONFIG="$PWD/config.yaml"
HY2_META_FILE="$PWD/client_meta.json"
log_warn(){ echo "$*" >&2; }
log_info(){ echo "$*"; }
log_err(){ echo "$*" >&2; }
python3(){ "$TEST_PYTHON" "$@"; }
sleep(){ :; }
sync_cert_meta(){ :; }
systemctl(){
    echo "$*" >> events
    case "$1" in
        is-active) [[ ! -e failed ]] ;;
        is-failed) [[ -e failed ]] ;;
        reset-failed) : ;;
        restart)
            if [[ -e broken ]]; then touch failed; return 5; fi
            rm -f failed ;;
        *) exit 90 ;;
    esac
}
curl(){
    read -r header
    [[ "$header" == 'header = "Authorization: keep~Key1"' ]] || return 91
    [[ "$*" != *keep~Key1* ]] || return 92
    echo "${!#}" >> probes
    if [[ -e bad ]]; then printf '[]\n200'; else printf '{}\n200'; fi
}
'''


@unittest.skipUnless(BASH, 'requires Bash')
class MeterRepairTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'portal.py').write_text('pass\n')
        self.state = self.root / 'portal.json'
        self.state.write_text('{"port":"18080"}')
        self.marker = self.root / '.meter-restart-pending'
        self.config = self.root / 'config.yaml'
        self.meter = self.root / 'usage-meter-config.json'
        self.meter.write_text('{"hysteria":{"secret":"old"},"reality":{"address":"127.0.0.1:51001"}}')
        self.base = 'trafficStats:\n  secret: "keep~Key1"\n'
        self.config.write_text(self.base)

    def invoke(self, entry, ok=True):
        if entry == 'terminal':
            code = generated_repair(SOURCE)
        else:
            code = installer_functions(SOURCE, 'traffic_suspended', 'traffic_stats_secret',
                                       'portal_write_meter_config', '_refresh_live_config') + '_refresh_live_config\n'
        result = subprocess.run([BASH, '--noprofile', '--norc', '-s'], input=(STUBS + code).encode(),
                                env=dict(os.environ, TEST_PYTHON=Path(sys.executable).as_posix(), PYTHONUTF8='1'),
                                capture_output=True, cwd=self.root, timeout=20)
        logs = (result.stdout + result.stderr).decode('utf-8', 'replace')
        self.assertNotIn('keep~Key1', logs)
        self.assertEqual(result.returncode == 0, ok, logs)

    def test_retry_failed_core_and_clear_only_after_success(self):
        broken = self.root / 'broken'
        broken.touch()
        for entry in ('refresh', 'terminal'):
            self.invoke(entry, False)
            self.assertTrue(self.marker.exists())
        broken.unlink()
        self.invoke('refresh')
        self.assertFalse(self.marker.exists())
        self.invoke('terminal')
        self.assertEqual((self.root / 'events').read_text().count('restart hysteria-server'), 3)

    def test_quoted_empty_deferred_without_start_then_rechecked(self):
        self.config.write_text(self.base + '  listen: ""  # empty\n')
        self.state.write_text('{"port":18080,"traffic_suspend":{"suspended":true}}')
        self.invoke('terminal')
        self.assertIn('listen: 127.0.0.1:19996', self.config.read_text())
        self.assertTrue(self.marker.exists())
        self.assertFalse((self.root / 'events').exists())
        self.state.write_text('{"port":18080}')
        self.invoke('refresh')
        self.assertFalse(self.marker.exists())
        self.assertNotIn('restart', (self.root / 'events').read_text())

    def test_custom_loopback_and_stale_existing_meter(self):
        for entry, listen in [('refresh', '127.0.0.1:29996'), ('terminal', '[::1]:55555')]:
            self.config.write_text(self.base + f"  listen: '{listen}'  # custom\n")
            self.invoke(entry)
            config = json.loads(self.meter.read_bytes())
            self.assertEqual(config['hysteria'], dict(url='http://' + listen, secret='keep~Key1'))
            self.assertEqual(config['reality']['address'], '127.0.0.1:51001')
            self.assertEqual((self.root / 'probes').read_text().splitlines()[-1], 'http://' + listen + '/traffic')
        self.assertNotIn('restart', (self.root / 'events').read_text())

    def test_bad_response_survives_restart(self):
        (self.root / 'bad').touch()
        self.invoke('terminal', False)
        self.assertTrue(self.marker.exists())
        (self.root / 'bad').unlink()
        self.invoke('refresh')
        self.assertFalse(self.marker.exists())

    def test_invalid_listener_rejected_before_writes(self):
        before = self.meter.read_bytes()
        for listen in ('0.0.0.0:9999', '127.0.0.1:65536', '127.0.0.1:99\n  listen: 127.0.0.1:33'):
            self.config.write_text(self.base + '  listen: ' + listen)
            self.invoke('terminal', False)
            self.assertEqual(self.meter.read_bytes(), before)
        self.assertFalse((self.root / 'events').exists())

    def test_preflight_size_and_port(self):
        program = ast.parse(bundle_program(SOURCE))
        program.body = [n for n in program.body if isinstance(n, ast.FunctionDef)
                        and n.name in ('regular', 'read_port')]
        env = dict(os=os, sys=sys, json=json, stat=stat, NOFOLLOW=0)
        exec(compile(program, 'bundle', 'exec'), env)
        read = env['read_port']
        self.state.write_bytes(self.state.read_bytes().ljust(8388608))
        self.assertEqual(read(self.root), 18080)
        self.state.write_bytes(self.state.read_bytes() + b' ')
        with self.assertRaisesRegex(SystemExit, '8 MiB'):
            read(self.root)
        for invalid in (True, '001', '0', '65536', '１２３'):
            self.state.write_text(json.dumps({'port': invalid}))
            with self.assertRaises(SystemExit):
                read(self.root)
