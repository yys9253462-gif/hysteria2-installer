"""重建、快照及启动回执。在临时根中执行真实安装函数，系统边界全部打桩。"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from installer_script_fixture import BASH, installer_functions


SOURCE = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
FIXTURE = r'''
set -euo pipefail
HY2_DIR="$PWD/data"
HY2_META_FILE="$HY2_DIR/client_meta.json"
HY2_CONFIG="$HY2_DIR/config.yaml"
HY2_CERT_DIR="$HY2_DIR/cert"
mkdir data units
log_err() { echo "$*" >&2; }
log_step() { :; }
log_info() { :; }
log_warn() { :; }
sleep() { :; }
systemctl() { exit 95; }
ss() { exit 96; }
sysctl() { :; }
curl() { exit 97; }
traffic_suspended() { return 1; }
'''


@unittest.skipUnless(BASH, 'requires bash')
class InstallReceiptTests(unittest.TestCase):
    def run_case(self, names, scenario):
        functions = (installer_functions(SOURCE, *names)
                     .replace('/etc/systemd/system/', 'units/')
                     .replace('/etc/sysctl.d/', 'units/'))
        with tempfile.TemporaryDirectory() as root:
            env = {k: v for k, v in os.environ.items()
                   if k.upper() in ('PATH', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT')}
            env.update(HOME=root, TEMP=root, TMP=root, TMPDIR=root)
            proc = subprocess.run([BASH, '--noprofile', '--norc', '-s'], cwd=root, env=env,
                                  input=(FIXTURE + functions + scenario).encode(),
                                  capture_output=True, timeout=30)
            self.assertEqual(proc.returncode, 0, (proc.stdout + proc.stderr).decode('utf-8', 'replace'))

    def test_old_portal_exit_save_precedes_rebuild_and_failure_restores_both_files(self):
        self.run_case(('setup_portal',), r'''
PORTAL_BUNDLE_PLACED=1 PORTAL_LOCAL_PORT=26001 NODE_API_KEY=demo PRESERVE_PORTAL=0
touch data/portal.py "$HY2_META_FILE" "$HY2_CONFIG"
portal_write_meter_config() { :; }
setup_cert_selfheal() { :; }
systemctl() {
    case "$1" in
        show) echo "$state" ;;
        stop)
            [[ $scenario != stop_failed ]] || return 1
            [[ $scenario != lingering ]] || return 0
            if [[ $state == active ]]; then echo "$on_exit" > data/portal.json; fi
            state=inactive ;;
        restart) [[ $scenario != restart_failed ]] || return 1; state=active ;;
        start) state=active ;;
        is-active) [[ $state == active ]] ;;
    esac
}
python3() {
    action="$4"
    if [[ "$action" == prepare ]]; then
        echo "$fresh" > data/portal.json
        echo new > data/portal-access.json
        [[ $scenario != partial ]]
    fi
}
on_exit='{"users":{"old":{},"last":{}},"proxy_services":[{}]}'
fresh='{"users":{"admin_master":{}},"proxy_services":[]}'
for scenario in stop_failed lingering partial restart_failed success preserve; do
    state=active action=
    echo old > data/portal.json
    echo login > data/portal-access.json
    [[ $scenario != preserve ]] || PRESERVE_PORTAL=1
    rc=0
    setup_portal || rc=$?
    [[ $state == active ]]
    case "$scenario" in
        stop_failed|lingering) [[ $rc != 0 && -z "$action" && $(<data/portal.json) == old ]] ;;
        partial|restart_failed) [[ $rc != 0 && $(<data/portal.json) == "$on_exit" &&
                                   $(<data/portal-access.json) == login ]] ;;
        success) [[ $rc == 0 && $(<data/portal.json) == "$fresh" && $(<data/portal-access.json) == new ]] ;;
        preserve) [[ $rc == 0 && $action == adopt && $(<data/portal.json) == old ]] ;;
    esac
    ! compgen -G 'data/.portal-rebuild.*' >/dev/null || exit 23
done
''')

    def test_rotation_protects_manual_snapshots_and_current_even_after_clock_rollback(self):
        self.run_case(('backup_state_before_reconfigure',), r'''
date() { echo 20250101-000000; }
echo users > data/portal.json
for n in 1 2 3 4 5; do
    echo manual > "data/portal.json.bak-manual$n"
    echo past > "data/portal.json.bak-20260101-00000$n-1-1"
done
backup_state_before_reconfigure
for n in 1 2 3 4 5; do [[ $(<"data/portal.json.bak-manual$n") == manual ]]; done
[[ ! -e data/portal.json.bak-20260101-000001-1-1 ]]
snapshots=(data/portal.json.bak-20*)
[[ ${#snapshots[@]} == 5 && $(<"${snapshots[0]}") == users ]]
''')

    def test_changed_snapshot_stops_setup_before_program_or_configuration_writes(self):
        self.run_case(('backup_state_before_reconfigure', '_run_server_setup'), r'''
echo users > data/portal.json
acquire_installer_core_lock() { :; }
release_installer_core_lock() { :; }
require_systemd_247() { :; }
install_dependencies() { :; }
get_public_ip() { echo corrupt > data/portal.json.bak-*; }
install_binary() { touch unexpected; exit 91; }
if _run_server_setup cli; then exit 92; fi
[[ ! -f unexpected && $(<data/portal.json) == users ]]
''')

    def test_only_new_main_pid_owning_requested_udp_port_confirms_start(self):
        self.run_case(('setup_systemd',), r'''
HY2_BIN="$PWD/hysteria" HY2_SERVICE="$PWD/units/core.service"
HY2_LOG_DROPIN="$PWD/units/log.conf" HY2_LOG_LEVEL=info HY2_LOG_LEVEL_EXPLICIT=1
LISTEN_PORT=7443
systemctl() {
    case "$1" in
        show) echo "$pid" ;;
        restart) [[ $scenario != error ]] || return 1; [[ $scenario == stale ]] || pid=22 ;;
        is-active) return 0 ;;
    esac
}
ss() {
    case "$scenario" in
        wrong_pid) echo 'UNCONN 0 0 *:7443 *:* users:(("other",pid=221,fd=8))' ;;
        wrong_port) echo 'UNCONN 0 0 *:17443 *:* users:(("hysteria",pid=22,fd=8))' ;;
        ipv6) echo 'UNCONN 0 0 [::]:7443 [::]:* users:(("hysteria",pid=22,fd=8))' ;;
        *) echo "UNCONN 0 0 0.0.0.0:7443 *:* users:((hysteria,pid=$pid,fd=8))" ;;
    esac
}
for scenario in error stale wrong_pid wrong_port ipv4 ipv6; do
    pid=11 rc=0
    setup_systemd || rc=$?
    case "$scenario" in
        ipv4|ipv6) [[ $rc == 0 ]] ;;
        *) [[ $rc != 0 ]] ;;
    esac
done
''')
