"""在临时配置目录中运行安装入口，用独立 flock 进程观测真实核心操作锁。"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')
FLOCK = shutil.which('flock')
JQ = shutil.which('jq')
MODES = ('install', 'reconfigure', 'cli')


def setup_script():
    source = (ROOT / 'install.sh').read_text(encoding='utf-8')
    names = ('acquire_installer_core_lock', 'release_installer_core_lock', 'is_valid_port',
             '_rollback_port_hopping', 'ask_preserve_portal', '_run_server_setup',
             'flow_install', 'flow_reconfigure')
    functions = []
    for name in names:
        match = re.search(rf'^{name}\(\) \{{\n.*?^\}}', source, re.M | re.S)
        if not match:
            raise AssertionError(f'找不到安装函数 {name}')
        functions.append(match.group())
    cli = re.search(r'^[ \t]*install\)\s*\n(.*?)^[ \t]*;;', source, re.M | re.S)
    if not cli:
        raise AssertionError('找不到 CLI install 分支')
    functions.append('cli_install() {\n' + cli.group(1) + '\n}')
    return '\n'.join(functions)


FIXTURE = r"""
set -eo pipefail
HY2_DIR=$PWD
HY2_CONFIG=$PWD/config.yaml
HY2_META_FILE=$PWD/client_meta.json
lock=$PWD/.core-operation.lock
log_info() { :; }
log_warn() { :; }
log_err() { :; }
check_root() { :; }
check_arch() { :; }
require_installed() { :; }
refuse_if_suspended() { :; }

# 探测进程重新打开锁文件，不使用安装器原先打开的文件描述符。
event() {
    local tag=$1 state=free rc
    shift
    if flock -n -E 73 "$lock" true; then :
    else
        rc=$?
        [[ $rc == 73 ]] || exit 90
        state=held
    fi
    printf '%s|%s|%s\n' "$tag" "$state" "$*" >>events
    if [[ $FAIL == "$tag" ]]; then return 17; fi
}
backup_state_before_reconfigure() { event backup; }
require_systemd_247() { event systemd_check; }
install_dependencies() { event dependencies; }
get_public_ip() { event address; }
install_binary() { event binary; }
reuse_existing_cert_config() { event reuse; }
setup_certificates() {
    # 模拟下层函数清空 RETURN 及直接 exit 两种行为。
    trap - RETURN
    if [[ $FAIL == cert_exit ]]; then event cert; exit 29; fi
    event cert "$PRESERVE_PORTAL" "${HY2_CERT_REUSE:-0}"
}
setup_ports_and_obfs() {
    event ports "$@" || return $?
    LISTEN_PORT=7443
    HOP_START=21000 HOP_END=22000 HOP_PORT_RANGE=21000-22000
    if [[ $HOP == off ]]; then HOP_START= HOP_END= HOP_PORT_RANGE=; fi
}
generate_server_config() {
    event config || return $?
    printf '{"listen_port":7443}' >"$HY2_META_FILE"
}
setup_system_firewall() { event firewall "$@"; }
setup_iptables_port_hopping() {
    if [[ $1 == 443 ]]; then event restore "$@"; return; fi
    event apply "$@" || return $?
    if [[ $HOP == skipped ]]; then HOP_PORT_RANGE=; fi
}
clear_all_hopping_rules() { event clear; }
_reconcile_skipped_port_hopping() { event reconcile "$@"; }
setup_systemd() { event start; }
close_replaced_ports() { event close "$@"; }
show_client_configs() { event show; }

# 在调用者退出之前检查释放，避免只测到进程退出时内核的自动清理。
trap 'if [[ -f $lock ]]; then event returned; fi' EXIT
if [[ $GUARDED == if ]]; then
    if "$ENTRY"; then exit 0; else exit "$?"; fi
elif [[ $GUARDED == or ]]; then
    "$ENTRY" || exit "$?"
else
    "$ENTRY"
fi
"""


@unittest.skipUnless(os.name == 'posix' and BASH and FLOCK and JQ, '需要 Bash、flock 与 jq')
class InstallSetupTransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = setup_script() + '\n' + FIXTURE

    def run_setup(self, mode, *, fail='', hop='on', answer='y\n\n', guarded='none', busy=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in (
                ('config.yaml', 'listen: :443\n'), ('portal.json', '{}'),
                ('client_meta.json', json.dumps({'listen_port': 443, 'subscription_port': 8443,
                                                 'hop_port_range': '20000-20999'})),
            ):
                (root / name).write_text(content, encoding='utf-8')
            before = {f.name: f.read_bytes() for f in root.iterdir()}
            env = dict(PATH=os.environ['PATH'], HOME=tmp, LANG='C.UTF-8', FAIL=fail, HOP=hop,
                       ENTRY='cli_install' if mode == 'cli' else 'flow_' + mode,
                       GUARDED=guarded)
            cmd = [BASH, '-c', self.script]
            lock = root / '.core-operation.lock'
            if busy:
                cmd = [FLOCK, str(lock), *cmd]
            result = subprocess.run(cmd, cwd=tmp, input=answer, env=env, capture_output=True,
                                    text=True, encoding='utf-8', timeout=15)
            if answer.startswith('n'):
                self.assertEqual({f.name: f.read_bytes() for f in root.iterdir()}, before)
                self.assertEqual(result.returncode, 0, result.stderr)
                return
            events = [line.split('|', 2) for line in (root / 'events').read_text().splitlines()]
            self.assertEqual(events[-1], ['returned', 'held' if busy else 'free', ''], events)
            for name, state, _ in events[:-1]:
                self.assertEqual(state, 'free' if name == 'show' else 'held', events)
            subprocess.run([FLOCK, '-n', str(lock), 'true'], check=True, timeout=5)
            return result.returncode, [(name, args) for name, _, args in events[:-1]]

    def test_success_preserves_portal_and_closes_only_previous_ports(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                rc, events = self.run_setup(mode)
                self.assertEqual(rc, 0, events)
                self.assertEqual(events[0], ('backup', ''))
                self.assertEqual(events.count(('binary', '')), int(mode != 'reconfigure'))
                self.assertEqual(events.count(('reuse', '')), int(mode == 'cli'))
                self.assertIn(('cert', '1 1' if mode == 'cli' else '1 0'), events)
                self.assertIn(('ports', '--defer-hopping'), events)
                self.assertIn(('apply', '7443 21000 22000 443 20000-20999'), events)
                self.assertEqual(events[-3:], [('start', ''), ('close', '443 8443 20000-20999'), ('show', '')])

    def test_failure_stops_even_when_caller_tests_return_status(self):
        for mode in MODES:
            for stage in ('backup', 'systemd_check', 'dependencies', 'address', 'binary', 'cert',
                          'cert_exit', 'ports', 'config', 'firewall', 'apply'):
                if mode == 'reconfigure' and stage == 'binary':
                    continue
                with self.subTest(mode=mode, stage=stage):
                    rc, events = self.run_setup(mode, fail=stage, guarded='if')
                    self.assertNotEqual(rc, 0, events)
                    self.assertEqual(events[-1][0], 'cert' if stage == 'cert_exit' else stage, events)
                    self.assertFalse({'start', 'close', 'show', 'restore', 'clear'} & {n for n, _ in events})
            with self.subTest(mode=mode, stage='reconcile'):
                rc, events = self.run_setup(mode, fail='reconcile', hop='skipped', guarded='or')
                self.assertEqual(rc, 17, events)
                self.assertEqual(events[-1], ('reconcile', '21000-22000'))

    def test_failed_start_restores_only_applied_hopping(self):
        for mode in MODES:
            for hop in ('on', 'off', 'skipped'):
                with self.subTest(mode=mode, hop=hop):
                    rc, events = self.run_setup(mode, fail='start', hop=hop)
                    self.assertEqual(rc, 17, events)
                    expected = [('start', '')]
                    if hop == 'on':
                        expected.append(('restore', '443 20000 20999'))
                    if hop == 'skipped':
                        expected.insert(0, ('reconcile', '21000-22000'))
                    tail = {'start', 'restore', 'clear', 'close', 'show', 'reconcile'}
                    self.assertEqual([e for e in events if e[0] in tail], expected)

    def test_busy_lock_prevents_setup_steps(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                rc, events = self.run_setup(mode, busy=True)
                self.assertNotEqual(rc, 0)
                self.assertEqual(events, [])

    def test_cancel_does_not_touch_files_or_take_lock(self):
        for mode in ('install', 'reconfigure'):
            with self.subTest(mode=mode):
                self.run_setup(mode, answer='n\n')
