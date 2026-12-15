"""Run installer functions against local fixtures; no packages, firewall, or service operations."""
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from installer_script_fixture import BASH, PORTAL_METADATA, bundle_files, generated_tool, installer_functions, installer_manifest


ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'install.sh').read_text(encoding='utf-8')
PRELUDE = r"""
set -eo pipefail
HY2_DIR="$PWD/dest"
HY2_META_FILE="$HY2_DIR/client_meta.json"
HY2_CONFIG="$HY2_DIR/config.yaml"
HY2_CERT_DIR="$HY2_DIR/cert"
log_err(){ echo "$*" >&2; }
log_info(){ :; }
log_warn(){ :; }
log_step(){ :; }
check_root(){ :; }
check_arch(){ :; }
refuse_if_suspended(){ :; }
systemctl(){ echo unexpected-service >&2; exit 77; }
curl(){ echo unexpected-download >&2; exit 78; }
"""


@unittest.skipUnless(BASH and os.name == 'posix' and shutil.which('flock'), 'needs Linux and Bash')
class AuditInstallerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.dest = self.root / 'dest'
        self.dest.mkdir()

    def shell(self, names, snippet, *, stdin='', ok=True, script=SRC, **extra):
        env = dict(PATH=os.environ['PATH'], HOME=str(self.root), LANG='C.UTF-8', **extra)
        full = PRELUDE + installer_manifest(SRC) + installer_functions(script, *names) + snippet
        result = subprocess.run([BASH, '-c', full], cwd=self.root, env=env, input=stdin,
                                capture_output=True, text=True, encoding='utf-8', timeout=30)
        self.assertEqual(result.returncode == 0, ok, result.stderr + result.stdout)
        return result

    def test_reinstall_preserves_remaining_portal_and_takes_backup_first(self):
        user = self.dest / 'portal.json'
        user.write_text('{"users":{"existing":{}}}')
        funcs = ['flow_install', 'ask_preserve_portal', '_run_server_setup',
                 'acquire_installer_core_lock', 'release_installer_core_lock', 'backup_state_before_reconfigure']
        snippet = r'''
require_systemd_247(){ test -s "$(echo "$HY2_DIR"/portal.json.bak-*)" && echo "preserve=$PRESERVE_PORTAL"; exit 55; }
flow_install
'''
        self.assertIn('preserve=1', self.shell(funcs, snippet, stdin='y\n\n', ok=False).stdout)
        backup, = self.dest.glob('portal.json.bak-*')
        self.assertEqual(user.read_bytes(), backup.read_bytes())
        user.unlink()
        user.symlink_to(backup)
        for mode in ('install', 'cli', 'reconfigure'):
            ret = self.shell(funcs, snippet.replace('\nflow_install', f'\n_run_server_setup {mode}'), ok=False)
            self.assertIn('符号链接', ret.stderr)

    def test_deferred_hopping_keeps_legacy_snapshot_after_metadata_changes(self):
        (self.dest / 'client_meta.json').write_text('{"listen_port":8443,"hop_port_range":"20000-40000"}')
        unit = self.root / 'hy2-iptables.service'
        unit.write_text('Description=Hysteria 2 Port Hopping iptables persistence\n'
                        'Before=hysteria-server.service\n'
                        'ExecStart=/bin/bash -c "iptables -t nat -A PREROUTING -p udp '
                        '--dport 22000:23000 -j REDIRECT --to-ports 7443"\n')
        source = SRC.replace('/etc/systemd/system/hy2-iptables.service', str(unit))
        run = self.shell(['_hy2_iptables_unit_owned', 'clear_all_hopping_rules'], r'''
systemctl(){ :; }
_clear_hop_chain(){ echo "$*"; }
persist_hopping_rules(){ :; }
if _hy2_iptables_unit_owned; then exit 80; fi
_hy2_iptables_unit_owned 7443 22000-23000
clear_all_hopping_rules 7443 22000-23000
''', script=source)
        self.assertIn('iptables PREROUTING 22000 23000 7443', run.stdout)
        self.assertFalse(unit.exists())

    def test_awg_fetch_can_pin_atom_and_verify_official_archive(self):
        ref = '7' * 40
        payload = b'#!/bin/bash\n# hy2-awgctl\n'
        with tarfile.open(self.root / 'snapshot.tar.gz', 'w:gz') as archive:
            entry = tarfile.TarInfo('repo-' + ref + '/awgctl.sh')
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
        (self.root / 'payload').write_bytes(payload)
        self.shell([*PORTAL_METADATA, 'awg_fetch_ctl'], r'''
curl(){
    local out='' url=''
    while [[ $# -gt 0 ]]; do
        case "$1" in -o) out="$2"; shift 2;; https:*) url="$1"; shift;; *) shift;; esac
    done
    case "$url" in
        https://api.github.com/*) return 22;;
        */main.atom) printf '<link href="https://github.com/%s/commit/%s"/>' "$AWG_REPO" "$REF";;
        */archive/"$REF".tar.gz) cp snapshot.tar.gz "$out";;
        */"$AWG_REPO"@"$REF"/awgctl.sh) cp payload "$out";;
        *) return 22;;
    esac
}
awg_fetch_ctl "$PWD/out"
''', REF=ref)
        self.assertEqual((self.root / 'out').read_bytes(), payload)

    def test_refresh_locks_restarts_only_if_needed_and_restores_old_programs(self):
        names = ['_portal_bundle_program', 'portal_ensure_py', 'traffic_suspended',
                 'portal_write_meter_config', 'traffic_stats_secret', '_refresh_live_config',
                 'acquire_installer_core_lock', 'release_installer_core_lock', 'refresh_portal']
        src = self.root / 'source'
        src.mkdir()
        files = bundle_files(SRC)
        for name in files:
            (src / name).write_text('print("candidate")\n')
        (src / 'portal.py').write_text('''import os,sys,subprocess
assert sys.argv[1]=='refresh'
for lock in ('.portal-update.lock', '.core-operation.lock'):
    assert subprocess.run(['flock','-n',os.path.join(os.environ['TEST_DIR'],lock),'true'], timeout=3).returncode != 0
print('both locks held')
''')
        systemctl = self.root / 'systemctl'
        systemctl.write_text('''#!/bin/sh
echo "$*" >> "$TEST_DIR/events"
case "$1:$2:$MODE" in
    restart:hysteria-portal:crash) if grep -q candidate "$TEST_DIR/portal_assets.py"; then exit 1; fi;;
esac
exit 0
''')
        systemctl.chmod(0o700)
        for mode in ('active', 'suspended', 'crash', 'already-set'):
            with self.subTest(mode=mode):
                for name in files:
                    (self.dest / name).write_text('print("prior")\n')
                cfg = self.dest / 'config.yaml'
                cfg.write_text('trafficStats:\n  secret: "keep~Key1"\n' + (
                    '  listen: 127.0.0.1:19996\n' if mode == 'already-set' else ''))
                (self.dest / 'portal.json').write_text(json.dumps(
                    {'port': 23456, 'traffic_suspend': {'suspended': mode == 'suspended'}}))
                events = self.dest / 'events'
                events.write_text('')
                out = self.shell(names, r'''
export TEST_DIR="$HY2_DIR" PATH="$PWD:$PATH"
curl(){ cat >/dev/null; printf '{}\n200'; }
export -f curl
_hy2_local_source_dir(){ echo "$PWD/source"; }
portal_files_ok(){ :; }
config_tls_cert(){ :; }
sync_cert_meta(){ :; }
setup_cert_selfheal(){ :; }
python3(){
    if [[ "$3" == refresh ]]; then
        # Isolate network I/O, retain the actual publish and rollback implementation.
        { printf '%s\n' 'import urllib.request,io,time' 'time.sleep=lambda _:None' \
          'urllib.request.urlopen=lambda *a,**kw:io.BytesIO(b"{\"ok\": true}")'; cat; } | command python3 "$@"
    else
        command python3 "$@"
    fi
}
refresh_portal
''', MODE=mode, ok=mode != 'crash')
                self.assertIn('both locks held', out.stdout)
                self.assertIn('  listen: 127.0.0.1:19996', cfg.read_text())
                self.assertIn('  secret: "keep~Key1"', cfg.read_text())
                self.assertEqual(events.read_text().count('restart hysteria-server'),
                                 int(mode in ('active', 'crash')))
                if mode == 'crash':
                    self.assertIn('stop hysteria-portal', events.read_text())
                    self.assertEqual(events.read_text().count('restart hysteria-portal'), 2)
                    for name in files:
                        self.assertEqual((self.dest / name).read_text(), 'print("prior")\n')
                else:
                    self.assertEqual(events.read_text().count('restart hysteria-portal'), 1)
                    for name in files:
                        self.assertEqual((self.dest / name).read_bytes(), (src / name).read_bytes())

    def test_awg_menu_after_uninstall_does_not_fetch_or_execute_removed_tool(self):
        self.shell(['menu_amneziawg'], r'''
installed=yes
clear(){ :; }
awg_is_installed(){ [[ $installed == yes ]]; }
awg_ensure_ctl(){ [[ $installed == yes ]] || exit 64; }
controller(){ [[ $installed == yes ]] || exit 65; }
AWG_CTL_BIN=controller
uninstall_amneziawg(){ installed=no; AWG_CTL_BIN=unavailable; }
unavailable(){ exit 66; }
awg_menu_add_peer(){ exit 67; }
awg_menu_del_peer(){ exit 68; }
menu_amneziawg
''', stdin='8\n\n2\n\n3\n\n4\n\n0\n')

    def test_warp_creates_private_state_directory_before_publishing(self):
        body = installer_functions(SRC, 'install_warp_local_proxy').split('    if [[ ! -f "$HY2_WARP_OWNED_MARKER" ]]', 1)[0]
        self.assertTrue(body.endswith('\n'))
        body = body.replace('/usr/local/bin', '$PWD/bin').replace('/root/', '$PWD/home/').replace('/etc/', '$PWD/etc/')
        probe = 'HY2_ARCH=amd64\ninstall_dependencies(){ :; }\n' + body + 'return 0\n}\ninstall_warp_local_proxy\n'
        self.dest.rmdir()
        self.shell([], probe)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o700)
        self.dest.rmdir()
        self.dest.symlink_to(self.root)
        self.shell([], probe, ok=False)

    def test_terminal_core_suspend_check_uses_python_without_jq(self):
        fn = re.search(r'_core_portal_unsuspended\(\) \{.*?\n    \}', generated_tool(SRC, 'do_upgrade.sh'), re.S).group()
        for value, ok in ((False, True), (True, False), ('false', False), (None, False)):
            (self.dest / 'portal.json').write_text(json.dumps({'traffic_suspend': {'suspended': value}}))
            self.shell([], fn + '\njq(){ return 127; }\n_core_portal_unsuspended\n', ok=ok)

    def test_core_update_returns_stderr_to_caller_after_lock_release(self):
        result = self.shell(['flow_update_core'], r'''
require_installed(){ :; }
HY2_BIN=/missing
flock(){ return 1; }
flow_update_core || :
echo after-return >&2
''')
        self.assertIn('after-return', result.stderr)

    def test_acme_dispatch_uses_port_80_owner_not_installed_binaries(self):
        result = self.shell(['setup_acme_certificate'], r'''
HY2_DOMAIN=node.example HY2_EMAIL=fixture@example.com
is_valid_domain(){ :; }; is_valid_email(){ :; }
detect_webserver_squatting(){ :; }; find_cert_in_webserver(){ return 1; }
port_owner(){ [[ $2 == 80 ]] && echo nginx || echo caddy; }
caddy(){ exit 66; }
setup_cert_via_existing_caddy(){ exit 66; }
setup_cert_via_nginx(){ echo "$PWD/cert|$PWD/key"; }
echo fixture > cert; echo fixture > key
setup_acme_certificate
echo "$CERT_FILE"
''')
        self.assertIn('/cert', result.stdout)

    def test_existing_relative_certificate_paths_are_read_from_config_directory(self):
        for name in ('cert.pem', 'key.pem'):
            (self.dest / name).write_text('fixture')
        (self.dest / 'config.yaml').write_text('tls:\n  cert: cert.pem\n  key: key.pem\n')
        (self.dest / 'client_meta.json').write_text('{}')
        result = self.shell(['reuse_existing_cert_config'], 'reuse_existing_cert_config\necho "$CERT_FILE $KEY_FILE"\n')
        self.assertIn(f'{self.dest}/cert.pem {self.dest}/key.pem', result.stdout)
        for invalid in ('../cert.pem', '-option.crt'):
            (self.dest / invalid).write_text('fixture')
            for cert, key in ((invalid, 'key.pem'), ('cert.pem', invalid)):
                (self.dest / 'config.yaml').write_text(f'tls:\n  cert: {cert}\n  key: {key}\n')
                self.shell(['reuse_existing_cert_config'], 'reuse_existing_cert_config\n', ok=False)
