"""Extract only read-only preflight code, lock helpers and the delayed cleanup into a temporary directory."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ALPINE = (ROOT / 'alpine2debian.sh').read_text(encoding='utf-8')
CERT = (ROOT / 'fix_cert_chain.sh').read_text(encoding='utf-8')
AWG = (ROOT / 'awgctl.sh').read_text(encoding='utf-8')
BASH = shutil.which('bash')


@unittest.skipUnless(BASH and os.name == 'posix' and Path('/proc/self/fd').is_dir(), 'Linux Bash')
class MaintenanceHelpers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)

    def invoke(self, snippet, **extra):
        env = dict(PATH=os.environ['PATH'], HOME=str(self.base), LANG='C.UTF-8', **extra)
        return subprocess.run([BASH, '--noprofile', '--norc', '-ec', snippet], env=env, cwd=self.base,
                              text=True, encoding='utf-8', capture_output=True, timeout=10)

    def test_preflight_blocks_unsupported_arch_and_uefi(self):
        start = ALPINE.index('check_boot_platform() {')
        probe = ALPINE[start:ALPINE.index('\nif [ -f /etc/alpine-release', start)]
        probe = probe.replace('/sys/firmware/efi', 'fake-efi')
        before = 'die(){ exit 44; }; uname(){ echo "$ARCH"; }\n'
        for arch in ('aarch64', 'armv7l', 'i386', 'x86_64', 'amd64'):
            result = self.invoke(before + probe, ARCH=arch)
            self.assertEqual(result.returncode, 0 if arch in ('x86_64', 'amd64') else 44)
        (self.base / 'fake-efi').mkdir()
        self.assertEqual(self.invoke(before + probe, ARCH='x86_64').returncode, 44)

    def test_apt_components_and_peer_network(self):
        fragment = ALPINE[ALPINE.index('APT_COMPONENTS='):ALPINE.index('BODY=$(cat <<CHROOT_EOF')]
        source = ALPINE.split('cat > /etc/apt/sources.list <<APT_EOF\n')[1].split('\nAPT_EOF')[0]
        for suite in ('bullseye', 'bookworm', 'trixie'):
            result = self.invoke(fragment + 'cat <<EOF\n' + source + '\nEOF\n',
                                 DEBIAN_SUITE=suite, MIRROR='m', SECURITY_MIRROR='s')
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.count('non-free-firmware'), 0 if suite == 'bullseye' else 3)
            self.assertEqual(result.stdout.count('main contrib non-free'), 3)
        begin = ALPINE.index('MAIN_IFACE="$(ip route show default')
        fragment = ALPINE[begin:ALPINE.index('\nif [ -z "$MAIN_IFACE"', begin)]
        for address in ('192.0.2.5/32', '192.0.2.5 peer 192.0.2.1/32', '192.0.2.5'):
            result = self.invoke('''ip() {
    if [ "$1" = route ]; then echo 'default via 192.0.2.1 dev eth0'; return; fi
    echo "inet $ADDR scope global eth0"
}
''' + fragment + 'echo "$MAIN_IFACE $MAIN_IP $MAIN_GATE $MAIN_CIDR"\n', ADDR=address)
            self.assertEqual(result.stdout.strip(), 'eth0 192.0.2.5 192.0.2.1 32')

    @unittest.skipUnless(shutil.which('flock'), 'flock required')
    def test_chain_repair_uses_config_lock_and_requires_clear_suspension_status(self):
        snippet = CERT[CERT.index('lock_core_for_repair () {'):CERT.index('if [[ "$DRY_RUN" != "1" ]] && ! lock_core_for_repair')]
        state = self.base / 'portal.json'
        for suspended in (True, False, 'false', None):
            state.write_text(json.dumps({'traffic_suspend': {'suspended': suspended}}))
            result = self.invoke('_cfg_dir=$PWD\n' + snippet + '''
lock_core_for_repair
if flock -n .core-operation.lock true; then exit 91; fi
if repair_can_restart; then echo start; else echo wait; fi
''')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), 'start' if suspended is False else 'wait')
        state.unlink()
        os.mkfifo(state)
        self.assertNotEqual(self.invoke('_cfg_dir=$PWD\n' + snippet + 'repair_can_restart\n').returncode, 0)
        lock = self.base / '.core-operation.lock'
        lock.unlink()
        lock.symlink_to(self.base / 'not-touched')
        self.assertNotEqual(self.invoke('_cfg_dir=$PWD\n' + snippet + 'lock_core_for_repair\n').returncode, 0)
        self.assertFalse((self.base / 'not-touched').exists())

    def test_delayed_delete_keeps_a_reinstalled_controller(self):
        # Extract only the post-uninstall cleanup, without invoking the actual uninstall path.
        line = next(row for row in AWG.splitlines() if 'nohup bash -c' in row and 'AWG_CTL_INSTALLED' in row)
        self.assertTrue(re.search(r'9>&-', line))
        body = line.replace('sleep 2;', 'while [[ ! -f go ]]; do sleep 0.01; done;')
        for replaced in (True, False):
            with self.subTest(replaced=replaced):
                script = '''
AWG_CTL_INSTALLED="$PWD/control"
echo old > control
rm -f go
''' + body + '''
pid=$!
if [[ "$REPLACE" == 1 ]]; then echo replacement > fresh; mv fresh control; fi
touch go
wait "$pid" || :
'''
                result = self.invoke(script, REPLACE=str(int(replaced)))
                self.assertEqual(result.returncode, 0, result.stderr)
                ctl = self.base / 'control'
                if replaced:
                    self.assertEqual(ctl.read_text(), 'replacement\n')
                else:
                    self.assertFalse(ctl.exists())
