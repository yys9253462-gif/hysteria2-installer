"""第八十批十项高/中危安全与并发可靠性修复回归测试（门户 2.93）。"""

import ast
import contextlib
import copy
import hashlib
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

from portal_handler_fixture import bind_account_views, handler_node  # noqa: E402
import portal  # noqa: E402
import portal_assets  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
AWG_SRC = (ROOT / 'awgctl.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8').replace('\r\n', '\n')


def _find_posix_bash():
    """查找可用的 GNU Bash 解释器，在 Windows 下优先使用 Git Bash 并跳过 WSL 入口。"""
    cands = []
    if os.name == 'nt':
        cands.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
    found = shutil.which('bash')
    if found:
        cands.append(found)
    for cand in cands:
        if not cand or not Path(cand).is_file():
            continue
        if os.name == 'nt' and 'system32' in cand.lower():
            continue
        return cand
    return None


BASH_BIN = _find_posix_bash()
JQ_BIN = shutil.which('jq')
NODE_BIN = shutil.which('node')


def _to_posix(path: Path) -> str:
    """将本机路径转换为正斜杠路径，兼容 Windows Git Bash 盘符路径。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_bash(script: str, env=None, timeout=30):
    """通过纯 LF 临时脚本文件运行 Bash 回归验证。"""
    assert BASH_BIN is not None
    run_env = os.environ.copy()
    if os.name == 'nt':
        run_env['PATH'] = r'C:\Program Files\Git\bin;C:\Program Files\Git\usr\bin;' + run_env.get('PATH', '')
    if env:
        run_env.update(env)
    with tempfile.TemporaryDirectory(prefix='hy2-b80-sh-') as td:
        sp = Path(td) / 'case.sh'
        sp.write_bytes(script.replace('\r\n', '\n').encode('utf-8'))
        return subprocess.run(
            [BASH_BIN, _to_posix(sp)],
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            env=run_env,
            timeout=timeout,
        )


def _run_node(js_code: str, timeout=20):
    """通过临时文件在 Node.js 运行时执行前端沙盒脚本验证，避免 Windows 命令行长度截断。"""
    assert NODE_BIN is not None
    with tempfile.TemporaryDirectory(prefix='hy2-b80-js-') as td:
        jp = Path(td) / 'case.js'
        jp.write_bytes(js_code.replace('\r\n', '\n').encode('utf-8'))
        return subprocess.run(
            [NODE_BIN, str(jp)],
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _extract_shell_fn(src: str, name: str) -> str:
    """按行首函数定义与闭合花括号提取 awgctl.sh 中的函数体。"""
    m = re.search(rf'^{re.escape(name)}\(\)\s*\{{.*?^\}}', src, re.M | re.S)
    if not m:
        raise AssertionError(f'awgctl.sh 中未找到函数 {name}()')
    return m.group(0)


def _extract_portal_fn(name: str) -> ast.FunctionDef:
    """从 portal.py 语法树中定位首个同名函数节点。"""
    for node in ast.walk(PORTAL_TREE):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return copy.deepcopy(node)
    raise AssertionError(f'portal.py 中未找到函数 {name}')


def _slice_js_block(script: str, start_marker: str, end_marker: str) -> str:
    """按起止标记截取 portal_assets.SCRIPT 片段。"""
    start = script.index(start_marker)
    end = script.index(end_marker, start)
    return script[start:end]


class Batch80SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """第八十批十项高/中危安全与并发可靠性修复全量回归测试。"""

    # ------------------------------------------------------------------ #80-1
    def test_80_01_node_traffic_quota_sampling_under_lock_and_get_snapshot_order(self):
        """#80-1：step 与 POST 必须在 node_quota_lock 内、data_lock 外采样；GET 须先拷贝快照再锁外采样。"""
        step_node = _extract_portal_fn('step_node_traffic_quota')
        post_node = _extract_portal_fn('_h_post_node_traffic_quota')
        get_node = _extract_portal_fn('_h_get_node_traffic_quota')

        # 构造共享命名空间与并发门闩，验证并发 reset + step 绝不因锁外旧采样误判 64 位回绕触发误熔断
        node_quota_lock = threading.Lock()
        data_lock = threading.RLock()
        gig = 1024 * 1024 * 1024
        mib = 1024 * 1024
        data = {
            'users': {},
            'traffic_suspend': {'suspended': False, 'reasons': []},
            'node_traffic_quota': {
                'enabled': True,
                'mode': 'iface_tx',
                'limit_bytes': 10 * gig,
                'reset_mode': 'cumulative',
                'iface_tx_accum': 0,
                'iface_rx_accum': 0,
                'users_accum': 0,
                'used_bytes': 0,
                'last_boot_id': 'boot-80',
                'last_raw_tx': 100 * gig,
                'last_raw_rx': 0,
                'iface_baseline_ready': True,
                'users_baseline_ready': True,
                'last_user_bytes': {},
                'last_interfaces': ['eth0'],
                'tripped': False,
                'tripped_at': 0,
                'cycle_key': 'cumulative',
                'cycle_start_ts': 1700000000,
                'last_reset_at': 1700000000,
                'last_sample_at': 1700000000,
                'updated_at': 1700000000,
            },
        }
        suspend_calls = []
        sample_checks = []
        counter_seq = [100 * gig, 100 * gig + mib, 100 * gig + 2 * mib]
        counter_idx = [0]
        counter_mu = threading.Lock()

        def tracked_counters():
            # 每次采样必须在 node_quota_lock 内、且不持有 data_lock（通过跨线程探针校验 data_lock 未被本线程占用）
            nql_held = node_quota_lock.locked()
            other_can_get_data_lock = []

            def probe():
                got = data_lock.acquire(blocking=False)
                if got:
                    data_lock.release()
                other_can_get_data_lock.append(got)

            pt = threading.Thread(target=probe)
            pt.start()
            pt.join(timeout=2.0)
            sample_checks.append((nql_held, other_can_get_data_lock[0] if other_can_get_data_lock else False))
            with counter_mu:
                val = counter_seq[min(counter_idx[0], len(counter_seq) - 1)]
                counter_idx[0] += 1
            return {'rx_bytes': 0, 'tx_bytes': val, 'interfaces': ['eth0'], 'boot_id': 'boot-80'}

        def fake_set_suspend(flag, reason='local_quota'):
            suspend_calls.append((flag, reason))
            with data_lock:
                data['traffic_suspend'] = {'suspended': bool(flag), 'reasons': [reason] if flag else []}
                return copy.deepcopy(data['traffic_suspend']), {'hysteria-server': True}

        env = dict(portal.__dict__)
        env.update({
            'data': data,
            'data_lock': data_lock,
            'node_quota_lock': node_quota_lock,
            'quota_saves': portal.QuotaSaveSchedule(),
            'node_traffic_counters': tracked_counters,
            'set_traffic_suspension': fake_set_suspend,
            'save_data': lambda: None,
            '_unit_active': lambda u: False,
            'sys': sys,
            'time': time,
            'copy': copy,
            'json': json,
            'parse_qs': parse_qs,
        })
        bind_account_views(env)
        exec(compile(ast.Module(body=[step_node, post_node, get_node], type_ignores=[]), '<b80-1>', 'exec'), env)

        # 场景 A：主线程先持 node_quota_lock，并发启动 step 线程等待锁；
        # 若 step 在锁外提前采到 100 GiB，而随后 reset 在锁内建立 100 GiB + 1 MiB 基线，step 获锁后将误判回绕灌爆 100 GiB！
        step_entered = threading.Event()
        step_done = threading.Event()
        step_errors = []

        def run_step():
            step_entered.set()
            try:
                env['step_node_traffic_quota'](now_ts=1700000100)
            except BaseException as exc:
                step_errors.append(exc)
            finally:
                step_done.set()

        # 先手动占住 node_quota_lock，制造真实竞态窗口：等待 80ms 给未修复实现足够时间在锁外提前采样
        node_quota_lock.acquire()
        t_step = threading.Thread(target=run_step, daemon=True)
        t_step.start()
        self.assertTrue(step_entered.wait(timeout=2.0))
        time.sleep(0.08)
        # 在释放锁前，step 绝不允许已经私自在锁外调用过 node_traffic_counters()
        self.assertEqual(sample_checks, [], 'step_node_traffic_quota 不得在获取 node_quota_lock 前私自采样网卡计数')
        # 模拟 reset 刚刚把基线推进到 100 GiB + 1 MiB（当前 counter_seq[0] 将被 step 在锁内采样，先手动推进序列模拟并发后移）
        with counter_mu:
            data['node_traffic_quota']['last_raw_tx'] = 100 * gig + mib
            data['node_traffic_quota']['iface_tx_accum'] = 0
            data['node_traffic_quota']['used_bytes'] = 0
            counter_idx[0] = 1  # 下一次锁内采样拿到 100 GiB + 1 MiB（与新基线持平或递增），绝不会拿到旧的 100 GiB
        node_quota_lock.release()
        self.assertTrue(step_done.wait(timeout=3.0))
        self.assertEqual(step_errors, [], f'step_node_traffic_quota 执行异常: {step_errors}')
        self.assertEqual(suspend_calls, [], f'并发清零与守护步进不得误判 64 位回绕触发停服熔断: {suspend_calls}')
        self.assertEqual(data['node_traffic_quota']['used_bytes'], 0, '锁内采到最新计数后增量应为 0，不得灌入历史 100 GiB')
        self.assertTrue(sample_checks and all(nql and dl_free for nql, dl_free in sample_checks),
                        f'step 采样必须在 node_quota_lock 内且不占 data_lock，实测: {sample_checks}')

        # 场景 B：验证 _h_post_node_traffic_quota 在锁外绝不提前采样网卡与时间戳
        sample_checks.clear()
        post_started = threading.Event()
        post_done = threading.Event()
        post_replies = []

        class _FakeHandler:
            def __init__(self, body_str):
                self._raw = body_str.encode('utf-8')
                self.headers = {'Content-Length': str(len(self._raw)), 'Content-Type': 'application/x-www-form-urlencoded'}
                self.rfile = io.BytesIO(self._raw)

            def is_authenticated(self):
                return True

            def reply_json(self, code, payload):
                post_replies.append((code, payload))
                return code, payload

        fake_post = _FakeHandler('action=reset')

        def run_post():
            post_started.set()
            env['_h_post_node_traffic_quota'](fake_post, '/t/')
            post_done.set()

        node_quota_lock.acquire()
        t_post = threading.Thread(target=run_post, daemon=True)
        t_post.start()
        self.assertTrue(post_started.wait(timeout=2.0))
        time.sleep(0.08)
        self.assertEqual(sample_checks, [], '_h_post_node_traffic_quota 不得在获取 node_quota_lock 前私自采样网卡计数')
        node_quota_lock.release()
        self.assertTrue(post_done.wait(timeout=3.0))
        self.assertEqual(len(post_replies), 1)
        self.assertEqual(post_replies[0][0], 200, f'POST reset 应返回 200: {post_replies}')
        self.assertTrue(sample_checks and all(nql and dl_free for nql, dl_free in sample_checks),
                        f'POST 采样必须在 node_quota_lock 内且不占 data_lock，实测: {sample_checks}')

        # 场景 C：验证 _h_get_node_traffic_quota 严格「先 data_lock 拷贝快照、释放后再采网卡计数」
        order_trace = []

        class _OrderLock:
            def __enter__(self):
                order_trace.append('data_lock_enter')
                return self

            def __exit__(self, *args):
                order_trace.append('data_lock_exit')
                return False

        def order_counters():
            order_trace.append('counters')
            return {'rx_bytes': 0, 'tx_bytes': 100 * gig + 2 * mib, 'interfaces': ['eth0'], 'boot_id': 'boot-80'}

        env['data_lock'] = _OrderLock()
        env['node_traffic_counters'] = order_counters
        get_replies = []

        class _FakeGetHandler:
            def is_authenticated(self):
                return True

            def reply_json(self, code, payload):
                get_replies.append((code, payload))
                return code, payload

        env['_h_get_node_traffic_quota'](_FakeGetHandler(), 'node-traffic-quota')
        self.assertEqual(len(get_replies), 1)
        self.assertEqual(get_replies[0][0], 200)
        self.assertEqual(order_trace, ['data_lock_enter', 'data_lock_exit', 'counters'],
                         f'_h_get_node_traffic_quota 必须先在 data_lock 内拷贝快照，出锁后再采网卡计数，实际顺序: {order_trace}')

    # ------------------------------------------------------------------ #80-2
    @unittest.skipUnless(BASH_BIN, '需要可用 GNU Bash 执行 awgctl 卸载守卫实测')
    def test_80_02_awgctl_cmd_uninstall_path_normalization_blocks_bypass(self):
        """#80-2：cmd_uninstall 必须拦截 /etc//、///、/etc/.、/etc/./ 等绕过及带尾斜杠软链，同时放行合法目录。"""
        fn_uninstall = _extract_shell_fn(AWG_SRC, 'cmd_uninstall')
        bad_paths = [
            '/etc//',
            '///',
            '/etc/.',
            '/etc/./',
            '/etc/./.',
            '/etc///.',
            '/usr///',
            '/var/..',
            '/etc/amnezia/..',
            '/etc/amnezia/../etc',
            r'/etc\.\ ',
            r'/etc\.',
            r'C:\etc\\',
            r'C:\tmp\.\awg',
            r'C:\tmp\..\Windows',
            '.',
            '..',
            '',
        ]
        with tempfile.TemporaryDirectory(prefix='hy2-b80-un-') as td:
            td_path = Path(td)
            log_file = td_path / 'rm.log'
            safe_dir = td_path / 'etc' / 'amnezia' / 'amneziawg'
            safe_dir.mkdir(parents=True)
            (safe_dir / 'dummy.txt').write_text('ok', encoding='utf-8')
            fake_svc = td_path / 'absent.service'

            # 1) 逐一喂入全部恶意绕过路径，验证全部非零退出且绝不触发 rm -rf
            for raw_bad in bad_paths:
                bad = raw_bad.strip()
                with self.subTest(bad_path=bad):
                    log_file.write_text('', encoding='utf-8')
                    script = (
                        'set -euo pipefail\n'
                        f'RM_LOG="{_to_posix(log_file)}"\n'
                        f'AWG_SERVICE="{_to_posix(fake_svc)}"\n'
                        'AWG_SERVICE_NAME="amneziawg-server"\n'
                        'AWG_LINK="awg0"\n'
                        f'AWG_QUICK_BIN="{_to_posix(td_path / "none")}"\n'
                        f'AWG_GO_BIN="{_to_posix(td_path / "go")}"\n'
                        f'AWG_BIN="{_to_posix(td_path / "awg")}"\n'
                        f'AWG_CTL_INSTALLED="{_to_posix(td_path / "hy2-awgctl")}"\n'
                        'systemctl() { case "$1" in is-active) echo "inactive"; return 3 ;; is-enabled) echo "not-found"; return 4 ;; *) return 0 ;; esac; }\n'
                        'require_root() { :; }\n'
                        'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { echo "$*" >&2; }\n'
                        'die() { echo "DIE:$*" >&2; exit 1; }\n'
                        'meta_get() { echo ""; }; revoke_firewall() { :; }; awg_restart_service() { :; }\n'
                        'rm() {\n'
                        '    if [[ "$*" == *"-rf"* ]]; then printf "RM:%s\\n" "$*" >> "$RM_LOG"; fi\n'
                        '    return 0\n'
                        '}\n'
                        + fn_uninstall + '\n'
                        + 'cmd_uninstall --keep-binaries\n'
                    )
                    res = _run_bash(script, env={'AWG_DIR': bad})
                    self.assertNotEqual(res.returncode, 0, f'危险路径 {bad!r} 竟被放行！stdout={res.stdout!r} stderr={res.stderr!r}')
                    self.assertEqual(log_file.read_text(encoding='utf-8').strip(), '',
                                     f'危险路径 {bad!r} 穿透触发了 rm -rf: {log_file.read_text(encoding="utf-8")}')

            # 2) 对照组：合法测试目录（带尾部单斜杠）必须能够正常卸载清理
            script_ok = (
                'set -euo pipefail\n'
                f'AWG_DIR="{_to_posix(safe_dir)}/"\n'
                f'AWG_SERVICE="{_to_posix(fake_svc)}"\n'
                'AWG_SERVICE_NAME="amneziawg-server"\n'
                'AWG_LINK="awg0"\n'
                f'AWG_QUICK_BIN="{_to_posix(td_path / "none")}"\n'
                f'AWG_GO_BIN="{_to_posix(td_path / "go")}"\n'
                f'AWG_BIN="{_to_posix(td_path / "awg")}"\n'
                f'AWG_CTL_INSTALLED="{_to_posix(td_path / "hy2-awgctl")}"\n'
                'systemctl() { case "$1" in is-active) echo "inactive"; return 3 ;; is-enabled) echo "not-found"; return 4 ;; *) return 0 ;; esac; }\n'
                'require_root() { :; }\n'
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { echo "$*" >&2; }\n'
                'die() { echo "DIE:$*" >&2; exit 1; }\n'
                'meta_get() { echo ""; }; revoke_firewall() { :; }; awg_restart_service() { :; }\n'
                + fn_uninstall + '\n'
                + 'cmd_uninstall --keep-binaries\n'
            )
            res_ok = _run_bash(script_ok)
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
            self.assertFalse(safe_dir.exists(), '合法配置目录带尾斜杠时应正常删除')

            # 3) POSIX 环境下额外验证：带尾斜杠的符号链接目录（可绕过单次 [[ -L "$AWG_DIR" ]]）必须被规范化后拦截
            if os.name != 'nt':
                victim_dir = td_path / 'victim_real'
                victim_dir.mkdir()
                (victim_dir / 'keep.txt').write_text('precious', encoding='utf-8')
                sym_dir = td_path / 'etc' / 'amnezia' / 'sym_awg'
                sym_dir.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(str(victim_dir), str(sym_dir))
                script_sym = (
                    'set -euo pipefail\n'
                    f'AWG_DIR="{_to_posix(sym_dir)}/"\n'
                    f'AWG_SERVICE="{_to_posix(fake_svc)}"\n'
                    'AWG_SERVICE_NAME="amneziawg-server"\n'
                    'AWG_LINK="awg0"\n'
                    f'AWG_QUICK_BIN="{_to_posix(td_path / "none")}"\n'
                    f'AWG_GO_BIN="{_to_posix(td_path / "go")}"\n'
                    f'AWG_BIN="{_to_posix(td_path / "awg")}"\n'
                    f'AWG_CTL_INSTALLED="{_to_posix(td_path / "hy2-awgctl")}"\n'
                    'systemctl() { case "$1" in is-active) echo "inactive"; return 3 ;; is-enabled) echo "not-found"; return 4 ;; *) return 0 ;; esac; }\n'
                    'require_root() { :; }\n'
                    'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { echo "$*" >&2; }\n'
                    'die() { echo "DIE:$*" >&2; exit 1; }\n'
                    'meta_get() { echo ""; }; revoke_firewall() { :; }; awg_restart_service() { :; }\n'
                    + fn_uninstall + '\n'
                    + 'cmd_uninstall --keep-binaries\n'
                )
                res_sym = _run_bash(script_sym)
                self.assertNotEqual(res_sym.returncode, 0, '带尾斜杠的符号链接目录必须被拒绝删除')
                self.assertTrue((victim_dir / 'keep.txt').exists(), '符号链接指向的真实目录不得被误删')

    # ------------------------------------------------------------------ #80-3
    def test_80_03_save_data_acquires_file_lock_before_data_lock_no_auth_block(self):
        """#80-3：save_data 必须先获取跨进程文件锁、再短暂持 data_lock 序列化、出 data_lock 写盘，等文件锁绝不阻塞 /auth。"""
        save_node = _extract_portal_fn('save_data')
        prep_node = _extract_portal_fn('_prepare_save_payload')

        with tempfile.TemporaryDirectory(prefix='hy2-b80-save-') as td:
            p = Path(td) / 'portal.json'
            init_data = {'api_key': 'k1', 'users': {'u1': {'password': 'pw1'}}}
            raw = json.dumps(init_data).encode('utf-8')
            p.write_bytes(raw)

            data_lock = threading.RLock()
            events = []
            waiting_file_lock = threading.Event()
            release_file_lock = threading.Event()

            @contextlib.contextmanager
            def blocking_file_lock(_parent):
                events.append('file_lock_wait')
                waiting_file_lock.set()
                self.assertTrue(release_file_lock.wait(timeout=3.0), '测试栅栏超时')
                events.append('file_lock_enter')
                try:
                    yield
                finally:
                    events.append('file_lock_exit')

            class _TrackedRLock:
                def __init__(self, inner):
                    self._inner = inner

                def acquire(self, blocking=True, timeout=-1):
                    ok = self._inner.acquire(blocking=blocking, timeout=timeout) if blocking else self._inner.acquire(blocking=False)
                    if ok:
                        events.append('data_lock_enter')
                    return ok

                def release(self):
                    events.append('data_lock_exit')
                    return self._inner.release()

                def __enter__(self):
                    self.acquire()
                    return self

                def __exit__(self, *args):
                    self.release()
                    return False

            def tracked_write(path, payload):
                events.append('atomic_write')
                portal.atomic_write_private(path, payload)

            env = {
                'data': copy.deepcopy(init_data),
                'data_lock': _TrackedRLock(data_lock),
                'json': json,
                'hashlib': hashlib,
                'time': time,
                'portal_path': p,
                'atomic_write_private': tracked_write,
                'state_write_lock': threading.RLock(), 'portal_state_file_lock': blocking_file_lock,
                'contextlib': contextlib,
                'disk_state': {'digest': hashlib.sha256(raw).digest()},
                'merge_cli_owned_state': portal.merge_cli_owned_state,
            }
            exec(compile(ast.Module(body=[save_node, prep_node], type_ignores=[]), '<b80-3>', 'exec'), env)

            save_err = []
            t_save = threading.Thread(target=lambda: _call_catch(env['save_data'], save_err), daemon=True)
            t_save.start()
            self.assertTrue(waiting_file_lock.wait(timeout=2.0), 'save_data 未进入跨进程文件锁等待')

            # 此时 save_data 正阻塞等待跨进程文件锁，模拟 /auth 线程申请 data_lock 必须立刻拿到零阻塞！
            auth_got = []

            def auth_probe():
                t0 = time.monotonic()
                got = data_lock.acquire(timeout=0.5)
                dt = time.monotonic() - t0
                if got:
                    data_lock.release()
                auth_got.append((got, dt))

            t_auth = threading.Thread(target=auth_probe)
            t_auth.start()
            t_auth.join(timeout=2.0)
            release_file_lock.set()
            t_save.join(timeout=3.0)

            self.assertEqual(save_err, [], f'save_data 执行异常: {save_err}')
            self.assertTrue(auth_got and auth_got[0][0],
                            f'save_data 等待跨进程文件锁期间霸占 data_lock，导致 /auth 鉴权被阻塞: {auth_got}')
            self.assertEqual(
                events,
                ['file_lock_wait', 'file_lock_enter', 'data_lock_enter', 'data_lock_exit', 'atomic_write', 'file_lock_exit'],
                f'save_data 严格锁序不符预期: {events}',
            )

            # 场景 B：真实 AB-BA 死锁对抗测试（精确正面相撞 + 多轮交错压测）
            # 线程 A（模拟计量线程 save_meter_data）已持 data_lock 再调 save_data；
            # 线程 B（普通线程）不持 data_lock 先拿到文件锁再尝试获 data_lock，必须通过礼让退避 100% 打破死锁！
            abba_data_lock = threading.RLock()
            abba_file_mu = threading.Lock()
            a_got_data = threading.Event()
            b_got_file = threading.Event()
            b_yielded = [0]
            abba_data = copy.deepcopy(init_data)
            abba_writes = []

            @contextlib.contextmanager
            def abba_file_lock(_parent):
                abba_file_mu.acquire()
                try:
                    if not b_got_file.is_set() and threading.current_thread().name == 'thread-B-normal':
                        b_got_file.set()
                        # 确保线程 A 已持 data_lock 并进入等待文件锁状态，制造 100% 必撞的 AB-BA 窗口
                        a_got_data.wait(timeout=1.5)
                    elif threading.current_thread().name == 'thread-B-normal':
                        b_yielded[0] += 1
                    yield
                finally:
                    abba_file_mu.release()

            abba_env = {
                'data': abba_data,
                'data_lock': abba_data_lock,
                'json': json,
                'hashlib': hashlib,
                'time': time,
                'portal_path': p,
                'atomic_write_private': lambda path, payload: (abba_writes.append(threading.current_thread().name), portal.atomic_write_private(path, payload)),
                'state_write_lock': threading.RLock(), 'portal_state_file_lock': abba_file_lock,
                'contextlib': contextlib,
                'disk_state': {'digest': hashlib.sha256(p.read_bytes()).digest()},
                'merge_cli_owned_state': portal.merge_cli_owned_state,
            }
            exec(compile(ast.Module(body=[save_node, prep_node], type_ignores=[]), '<b80-3-abba>', 'exec'), abba_env)

            abba_errs = []

            def worker_a_meter():
                try:
                    with abba_data_lock:
                        a_got_data.set()
                        self.assertTrue(b_got_file.wait(timeout=2.0), '线程 B 未拿到文件锁')
                        abba_data['meter_tick'] = 1
                        abba_env['save_data']()
                except BaseException as exc:
                    abba_errs.append(('A', exc))

            def worker_b_normal():
                try:
                    self.assertTrue(a_got_data.wait(timeout=2.0), '线程 A 未拿到 data_lock')
                    abba_env['save_data']()
                except BaseException as exc:
                    abba_errs.append(('B', exc))

            ta = threading.Thread(target=worker_a_meter, name='thread-A-meter', daemon=True)
            tb = threading.Thread(target=worker_b_normal, name='thread-B-normal', daemon=True)
            ta.start()
            tb.start()
            ta.join(timeout=3.0)
            tb.join(timeout=3.0)
            self.assertFalse(ta.is_alive() or tb.is_alive(),
                             'AB-BA 交叉持锁发生死锁！普通线程持文件锁等待 data_lock 时必须超时礼让释放文件锁')
            self.assertEqual(abba_errs, [], f'AB-BA 精确对抗出现异常: {abba_errs}')
            self.assertEqual(len(abba_writes), 2, f'两线程均须成功完成落盘，实测: {abba_writes}')
            self.assertGreaterEqual(b_yielded[0], 1, '线程 B 应当至少礼让重入一次打破 AB-BA 僵局')

            # 多轮并发交错压测（使用真实 portal.portal_state_file_lock + RLock，验证连续 12 轮零死锁、零丢失）
            stress_lock = threading.RLock()
            stress_data = copy.deepcopy(init_data)
            stress_env = {
                'data': stress_data,
                'data_lock': stress_lock,
                'json': json,
                'hashlib': hashlib,
                'time': time,
                'portal_path': p,
                'atomic_write_private': portal.atomic_write_private,
                'state_write_lock': threading.RLock(), 'portal_state_file_lock': portal.portal_state_file_lock,
                'contextlib': contextlib,
                'disk_state': {'digest': hashlib.sha256(p.read_bytes()).digest()},
                'merge_cli_owned_state': portal.merge_cli_owned_state,
            }
            exec(compile(ast.Module(body=[save_node, prep_node], type_ignores=[]), '<b80-3-stress>', 'exec'), stress_env)
            stress_errs = []

            def stress_meter():
                try:
                    for i in range(12):
                        with stress_lock:
                            stress_data['meter_round'] = i
                            stress_env['save_data']()
                except BaseException as exc:
                    stress_errs.append(('meter', exc))

            def stress_http():
                try:
                    for i in range(12):
                        with stress_lock:
                            stress_data['http_round'] = i
                        stress_env['save_data']()
                except BaseException as exc:
                    stress_errs.append(('http', exc))

            ts1 = threading.Thread(target=stress_meter, daemon=True)
            ts2 = threading.Thread(target=stress_http, daemon=True)
            ts1.start()
            ts2.start()
            ts1.join(timeout=8.0)
            ts2.join(timeout=8.0)
            self.assertFalse(ts1.is_alive() or ts2.is_alive(), '多轮 AB-BA 并发压力测试出现死锁或卡死')
            self.assertEqual(stress_errs, [], f'多轮 AB-BA 并发压力测试异常: {stress_errs}')
            final_disk = json.loads(p.read_text(encoding='utf-8'))
            self.assertEqual(final_disk.get('meter_round'), 11)
            self.assertEqual(final_disk.get('http_round'), 11)

            # 在真 Linux/POSIX 支持 fcntl.flock 时，额外用真实子进程持有跨进程文件锁验证 /auth 获 data_lock 零阻塞
            if os.name != 'nt':
                hold_ready = Path(td) / 'flock.ready'
                hold_stop = Path(td) / 'flock.stop'
                holder_code = (
                    'import sys, time\n'
                    'from pathlib import Path\n'
                    f'sys.path.insert(0, {str(ROOT)!r})\n'
                    'import portal\n'
                    f'ready = Path({str(hold_ready)!r})\n'
                    f'stop = Path({str(hold_stop)!r})\n'
                    f'with portal.portal_state_file_lock(Path({str(td)!r})):\n'
                    '    ready.write_text("1", encoding="utf-8")\n'
                    '    while not stop.exists():\n'
                    '        time.sleep(0.02)\n'
                )
                holder = subprocess.Popen([sys.executable, '-c', holder_code])
                try:
                    deadline = time.monotonic() + 5.0
                    while not hold_ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue(hold_ready.exists(), '跨进程文件锁持有子进程未就绪')

                    real_data_lock = threading.RLock()
                    real_env = {
                        'data': copy.deepcopy(init_data),
                        'data_lock': real_data_lock,
                        'json': json,
                        'hashlib': hashlib,
                        'time': time,
                        'portal_path': p,
                        'atomic_write_private': portal.atomic_write_private,
                        'state_write_lock': threading.RLock(), 'portal_state_file_lock': portal.portal_state_file_lock,
                        'contextlib': contextlib,
                        'disk_state': {'digest': hashlib.sha256(p.read_bytes()).digest()},
                        'merge_cli_owned_state': portal.merge_cli_owned_state,
                    }
                    exec(compile(ast.Module(body=[save_node, prep_node], type_ignores=[]), '<b80-3-real>', 'exec'), real_env)
                    real_err = []
                    t_real_save = threading.Thread(target=lambda: _call_catch(real_env['save_data'], real_err), daemon=True)
                    t_real_save.start()
                    time.sleep(0.1)
                    # 子进程正持有真实 fcntl.flock 锁，save_data 正在等文件锁，此时 /auth 获取 data_lock 必须立刻成功！
                    got_under_flock = []

                    def probe_real():
                        t0 = time.monotonic()
                        ok = real_data_lock.acquire(timeout=0.3)
                        dt = time.monotonic() - t0
                        if ok:
                            real_data_lock.release()
                        got_under_flock.append((ok, dt))

                    t_pr = threading.Thread(target=probe_real)
                    t_pr.start()
                    t_pr.join(timeout=2.0)
                    hold_stop.write_text('1', encoding='utf-8')
                    t_real_save.join(timeout=5.0)
                    self.assertEqual(real_err, [], f'真实 flock 下 save_data 失败: {real_err}')
                    self.assertTrue(got_under_flock and got_under_flock[0][0],
                                    f'真跨进程 flock 阻塞期间 save_data 仍占着 data_lock: {got_under_flock}')
                finally:
                    hold_stop.write_text('1', encoding='utf-8')
                    holder.wait(timeout=5)

    # ------------------------------------------------------------------ #80-4
    def test_80_04_sync_cert_runtime_ownership_and_selfheal_invalid_cert_guard(self):
        """#80-4：sync_cert_runtime 须校验非主服务归属防越权重启第三方服务；selfheal 遇坏证书禁止强重载 5 协议。"""
        invocation = mock.patch.object(portal, '_cert_invocation', side_effect=(format(n, '032x') for n in range(1, 100)))
        invocation.start()
        self.addCleanup(invocation.stop)
        with tempfile.TemporaryDirectory(prefix='hy2-b80-cert-') as td:
            root = Path(td)
            cert = root / 'fullchain.pem'
            # 刻意使用非 PEM 测试字节，验证兼容既有单测传入 b'CERT-DATA-NEW'
            cert.write_bytes(b'CERT-DATA-NEW')
            state_path = root / 'cert-selfheal.json'
            restarted = []

            def fake_owned(unit_name, path_cls=None):
                # 模拟宿主机存在第三方 xray 与 gost，仅 hy2-anytls / hy2-tuic 归本工具托管
                return unit_name not in ('xray', 'gost')

            def fake_run(cmd, **kwargs):
                restarted.append(cmd)
                if cmd[-1] in ('xray', 'gost'):
                    return SimpleNamespace(returncode=1)
                return SimpleNamespace(returncode=0)

            with mock.patch.object(portal, '_unit_owned_for_suspend', side_effect=fake_owned), \
                 mock.patch.object(portal, '_systemd_state', return_value='active'), \
                 mock.patch.object(portal.subprocess, 'run', side_effect=fake_run):
                ok = portal.sync_cert_runtime(root, cert, state_path=state_path)

            self.assertTrue(ok, '跳过第三方单元后，托管单元全部重启成功应返回 True 并落盘指纹')
            restarted_units = [c[-1] for c in restarted]
            self.assertEqual(restarted_units, ['hysteria-server', portal.ANYTLS_SERVICE, portal.TUIC_SERVICE],
                             f'sync_cert_runtime 越权重启了第三方单元或遗漏了托管单元: {restarted_units}')
            saved = json.loads(state_path.read_text(encoding='utf-8'))
            self.assertEqual(saved['loaded_cert_sha256'], hashlib.sha256(b'CERT-DATA-NEW').hexdigest())

            # selfheal 遇损坏/截断证书（cn/sans/self_signed 全假）绝不调用 sync_cert_runtime
            meta_path = root / 'client_meta.json'
            meta_path.write_text(json.dumps({'server_name': 'vpn.example.com'}), encoding='utf-8')
            cfg_path = root / 'config.yaml'
            cfg_path.write_text(f'tls:\n  cert: {cert.as_posix()}\n', encoding='utf-8')

            with mock.patch.object(portal, '_resolve_live_cert', return_value=(cert, '', [], False)), \
                 mock.patch.object(portal, 'sync_cert_trust', return_value=False), \
                 mock.patch.object(portal, 'sync_pin', side_effect=lambda *_: None), \
                 mock.patch.object(portal, 'sync_cert_runtime') as mock_rt:
                portal.selfheal(str(meta_path), config_path=str(cfg_path))
                mock_rt.assert_not_called()

            # 对照组 1：有效域名证书正常触发 sync_cert_runtime
            with mock.patch.object(portal, '_resolve_live_cert', return_value=(cert, 'vpn.example.com', ['vpn.example.com'], False)), \
                 mock.patch.object(portal, 'sync_cert_trust', return_value=False), \
                 mock.patch.object(portal, 'sync_pin', side_effect=lambda *_: None), \
                 mock.patch.object(portal, 'sync_cert_runtime', return_value=False) as mock_rt_ok:
                portal.selfheal(str(meta_path), config_path=str(cfg_path))
                mock_rt_ok.assert_called_once()

            # 对照组 2：合法自签证书（仅 self_signed=True）同样正常触发 sync_cert_runtime
            with mock.patch.object(portal, '_resolve_live_cert', return_value=(cert, '', [], True)), \
                 mock.patch.object(portal, 'sync_cert_trust', return_value=False), \
                 mock.patch.object(portal, 'sync_pin', side_effect=lambda *_: None), \
                 mock.patch.object(portal, 'sync_cert_runtime', return_value=False) as mock_rt_ss:
                portal.selfheal(str(meta_path), config_path=str(cfg_path))
                mock_rt_ss.assert_called_once()

    # ------------------------------------------------------------------ #80-5
    @unittest.skipUnless(BASH_BIN and JQ_BIN, '需要 GNU Bash 与 jq 执行 awgctl peer-del/peer-add 运行时实测')
    def test_80_05_awgctl_peer_del_all_duplicate_pubs_and_rollback_restart(self):
        """#80-5：cmd_peer_del 须移除全部同名去重公钥、缺/非法公钥触发统一重启；增删回滚须拉起已停服务并清净备份。"""
        fns = '\n'.join(
            _extract_shell_fn(AWG_SRC, n) for n in (
                'require_jq', 'peers_init', 'peer_exists', 'awg_atomic_copy_file',
                'restore_peer_files', 'peer_apply_live_add', 'peer_apply_live_del',
                'cmd_peer_add', 'cmd_peer_del',
            )
        )
        with tempfile.TemporaryDirectory(prefix='hy2-b80-pdel-') as td:
            root = Path(td)
            peers_file = root / 'awg_peers.json'
            conf_file = root / 'awg0.conf'
            meta_file = root / 'awg_meta.json'

            # 场景 A：3 条同名 alice（2 个不同有效公钥 + 1 个重复）全部热移除且 0 次重启
            peers_file.write_text(json.dumps({
                'peers': [
                    {'name': 'alice', 'address': '10.66.66.2', 'public_key': 'PUB_A1', 'private_key': 'K1', 'preshared_key': 'S1'},
                    {'name': 'alice', 'address': '10.66.66.3', 'public_key': 'PUB_A2', 'private_key': 'K2', 'preshared_key': 'S2'},
                    {'name': 'alice', 'address': '10.66.66.4', 'public_key': 'PUB_A1', 'private_key': 'K3', 'preshared_key': 'S3'},
                    {'name': 'bob', 'address': '10.66.66.5', 'public_key': 'PUB_B1', 'private_key': 'K4', 'preshared_key': 'S4'},
                ]
            }), encoding='utf-8')
            conf_file.write_text('old-conf\n', encoding='utf-8')

            script_a = f'''set -euo pipefail
AWG_DIR="{_to_posix(root)}"
AWG_PEERS_FILE="{_to_posix(peers_file)}"
AWG_CONFIG="{_to_posix(conf_file)}"
AWG_META_FILE="{_to_posix(meta_file)}"
AWG_LINK="awg0"
AWG_SERVICE_NAME="amneziawg-server"
AWG_BIN="{_to_posix(root / 'fake-awg')}"
cat > "$AWG_BIN" <<'EOF'
#!/usr/bin/env bash
echo "AWG_CALL:$*"
exit 0
EOF
chmod +x "$AWG_BIN"
die() {{ echo "DIE:$*" >&2; exit 1; }}
log_info() {{ :; }}; log_warn() {{ echo "WARN:$*"; }}; log_err() {{ echo "ERR:$*" >&2; }}
require_root() {{ :; }}
render_server_config() {{ printf 'new-conf\\n' > "$AWG_CONFIG"; }}
service_active() {{ return 0; }}
awg_restart_service() {{ echo "RESTART_CALLED"; return 0; }}
{fns}
cmd_peer_del "alice"
'''
            res_a = _run_bash(script_a)
            self.assertEqual(res_a.returncode, 0, res_a.stdout + res_a.stderr)
            self.assertIn('AWG_CALL:set awg0 peer PUB_A1 remove', res_a.stdout)
            self.assertIn('AWG_CALL:set awg0 peer PUB_A2 remove', res_a.stdout)
            self.assertEqual(res_a.stdout.count('PUB_A1'), 1, '重复公钥应去重仅热移除一次')
            self.assertNotIn('RESTART_CALLED', res_a.stdout)
            self.assertEqual([p['name'] for p in json.loads(peers_file.read_text(encoding='utf-8'))['peers']], ['bob'])

            # 场景 B：同名中存在缺失公钥条目 -> 统一触发恰好 1 次 awg_restart_service 全量对齐
            peers_file.write_text(json.dumps({
                'peers': [
                    {'name': 'alice', 'address': '10.66.66.2', 'public_key': 'PUB_A1', 'private_key': 'K1', 'preshared_key': 'S1'},
                    {'name': 'alice', 'address': '10.66.66.3', 'public_key': '', 'private_key': 'K2', 'preshared_key': 'S2'},
                ]
            }), encoding='utf-8')
            res_b = _run_bash(script_a)
            self.assertEqual(res_b.returncode, 0, res_b.stdout + res_b.stderr)
            self.assertEqual(res_b.stdout.count('RESTART_CALLED'), 1,
                             f'存在缺失公钥的同名记录时必须统一触发 1 次重启全量对齐，输出:\n{res_b.stdout}')

            # 场景 C：cmd_peer_del 与 cmd_peer_add 热生效重启把原本在线的服务打挂后，回滚文件必须再次拉起旧配置服务且零残留备份
            for mode in ('del', 'add'):
                with self.subTest(rollback_mode=mode):
                    peers_file.write_text(json.dumps({
                        'peers': [
                            {'name': 'alice', 'address': '10.66.66.2', 'public_key': 'PUB_A1', 'private_key': 'K1', 'preshared_key': 'S1'},
                        ]
                    }), encoding='utf-8')
                    conf_file.write_text('ORIGINAL_CONF\n', encoding='utf-8')
                    state_file = root / f'state_{mode}.txt'
                    state_file.write_text('active\n', encoding='utf-8')
                    restart_log = root / f'restart_{mode}.log'
                    restart_log.write_text('', encoding='utf-8')
                    action_cmd = 'cmd_peer_del "alice"' if mode == 'del' else 'cmd_peer_add "charlie" "1.2.3.4"'
                    script_c = f'''set -euo pipefail
AWG_DIR="{_to_posix(root)}"
AWG_PEERS_FILE="{_to_posix(peers_file)}"
AWG_CONFIG="{_to_posix(conf_file)}"
AWG_META_FILE="{_to_posix(meta_file)}"
AWG_LINK="awg0"
AWG_SERVICE_NAME="amneziawg-server"
AWG_BIN="{_to_posix(root / 'fake-awg-fail')}"
STATE_FILE="{_to_posix(state_file)}"
RESTART_LOG="{_to_posix(restart_log)}"
cat > "$AWG_BIN" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$AWG_BIN"
die() {{ echo "DIE:$*" >&2; exit 1; }}
log_info() {{ :; }}; log_warn() {{ echo "WARN:$*"; }}; log_err() {{ echo "ERR:$*" >&2; }}
require_root() {{ :; }}
is_installed() {{ return 0; }}
validate_endpoint() {{ return 0; }}
genkey() {{ echo "NEW_PRIV"; }}
pubkey_of() {{ echo "NEW_PUB"; }}
genpsk() {{ echo "NEW_PSK"; }}
next_peer_address() {{ echo "10.66.66.9"; }}
render_server_config() {{ printf 'NEW_BROKEN_CONF\\n' > "$AWG_CONFIG"; }}
service_active() {{ [[ "$(cat "$STATE_FILE")" == "active" ]]; }}
awg_restart_service() {{
    local cur_conf
    cur_conf="$(cat "$AWG_CONFIG")"
    echo "RESTART:$cur_conf" >> "$RESTART_LOG"
    if [[ "$cur_conf" == "NEW_BROKEN_CONF" ]]; then
        echo "failed" > "$STATE_FILE"
        return 1
    fi
    echo "active" > "$STATE_FILE"
    return 0
}}
{fns}
if ( {action_cmd} ); then
    echo "SHOULD_HAVE_FAILED"
    exit 99
fi
echo "FINAL_STATE=$(cat "$STATE_FILE")"
echo "FINAL_CONF=$(cat "$AWG_CONFIG")"
'''
                    res_c = _run_bash(script_c)
                    self.assertEqual(res_c.returncode, 0, res_c.stdout + res_c.stderr)
                    self.assertIn('FINAL_STATE=active', res_c.stdout,
                                  f'cmd_peer_{mode} 回滚后未重新拉起已停服的旧配置服务: {res_c.stdout}\n{res_c.stderr}')
                    self.assertIn('FINAL_CONF=ORIGINAL_CONF', res_c.stdout)
                    rlog = restart_log.read_text(encoding='utf-8').splitlines()
                    self.assertEqual(rlog, ['RESTART:NEW_BROKEN_CONF', 'RESTART:ORIGINAL_CONF'],
                                     f'cmd_peer_{mode} 重启序列应先新配置失败、回滚后再以旧配置拉起: {rlog}')
                    leftovers = [p.name for p in root.iterdir() if p.name.startswith(('.peers-backup.', '.conf-backup.', '.peers.'))]
                    self.assertEqual(leftovers, [], f'cmd_peer_{mode} 回滚后不得残留明文私钥备份: {leftovers}')

    # ------------------------------------------------------------------ #80-6
    @unittest.skipUnless(BASH_BIN and JQ_BIN, '需要 GNU Bash 与 jq 执行 awgctl 客户端渲染与更新时序实测')
    def test_80_06_awgctl_render_client_strict_validation_and_cmd_update_stop_before_overwrite(self):
        """#80-6：render_client_config 须拒空混淆参数/空白密钥/畸形 IPv4 且消除重复读盘；cmd_update 须先停旧服务再覆写。"""
        fns_render = '\n'.join(
            _extract_shell_fn(AWG_SRC, n) for n in (
                'require_jq', 'meta_get', 'version_line', 'endpoint_has_port',
                'validate_endpoint', 'render_client_config',
            )
        )
        with tempfile.TemporaryDirectory(prefix='hy2-b80-rc-') as td:
            root = Path(td)
            meta = root / 'awg_meta.json'
            peers = root / 'awg_peers.json'
            good_meta = {
                'line': '3', 'port': 51888, 'endpoint': 'vpn.example.com',
                'server_public_key': 'SRV_PUB_KEY', 'HeaderProtectionKey': 'HP_KEY',
                'Jc': '4', 'Jmin': '40', 'Jmax': '70',
                'S1': '15', 'S2': '25', 'S3': '10', 'S4': '20',
                'H1': '11', 'H2': '22', 'H3': '33', 'H4': '44',
            }
            good_peer = {
                'name': 'alice', 'private_key': 'ALICE_PRIV', 'public_key': 'ALICE_PUB',
                'preshared_key': 'ALICE_PSK', 'address': '10.66.66.2', 'endpoint': 'vpn.example.com',
            }

            def run_render(m_obj, p_obj, count_meta_gets=False):
                meta.write_text(json.dumps(m_obj), encoding='utf-8')
                peers.write_text(json.dumps({'peers': [p_obj]}), encoding='utf-8')
                cnt_log = root / 'meta_get.log'
                cnt_log.write_text('', encoding='utf-8')
                wrap = ''
                if count_meta_gets:
                    wrap = (
                        f'MG_LOG="{_to_posix(cnt_log)}"\n'
                        'eval "$(declare -f meta_get | sed \'1s/^meta_get/_orig_meta_get/\')"\n'
                        'meta_get() { echo "$1" >> "$MG_LOG"; _orig_meta_get "$1"; }\n'
                    )
                sc = (
                    'set -euo pipefail\n'
                    f'AWG_META_FILE="{_to_posix(meta)}"\n'
                    f'AWG_PEERS_FILE="{_to_posix(peers)}"\n'
                    'die() { echo "DIE:$*" >&2; exit 1; }\n'
                    'log_err() { echo "ERR:$*" >&2; }\n'
                    + fns_render + '\n'
                    + wrap
                    + 'render_client_config "alice" "vpn.example.com"\n'
                )
                r = _run_bash(sc)
                return r, cnt_log.read_text(encoding='utf-8').splitlines()

            # 1) 合法配置渲染成功且每个混淆参数仅调用 meta_get 一次（零重复读盘）
            r_ok, mg_calls = run_render(good_meta, good_peer, count_meta_gets=True)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn('S4 = 20', r_ok.stdout)
            self.assertIn('MTU = 1400', r_ok.stdout)
            for ob_k in ('Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4'):
                self.assertEqual(mg_calls.count(ob_k), 1, f'混淆参数 {ob_k} 应缓存局部变量仅读盘 1 次，实测: {mg_calls.count(ob_k)}')

            # 2) 空混淆参数、超范围 S4、空白密钥、畸形 IPv4 必须全部拒绝
            bad_meta_cases = [
                ('empty_S1', {**good_meta, 'S1': ''}),
                ('empty_H4', {**good_meta, 'H4': ''}),
                ('empty_S4', {**good_meta, 'S4': ''}),
                ('oversized_S4', {**good_meta, 'S4': '100000'}),
                ('pub_space', {**good_meta, 'server_public_key': 'SRV PUB'}),
            ]
            for label, bm in bad_meta_cases:
                with self.subTest(bad_meta=label):
                    r, _ = run_render(bm, good_peer)
                    self.assertNotEqual(r.returncode, 0, f'畸形 meta ({label}) 不得被放行渲染: {r.stdout}')

            bad_peer_cases = [
                ('priv_space', {**good_peer, 'private_key': 'ALICE PRIV'}),
                ('psk_tab', {**good_peer, 'preshared_key': 'ALICE\tPSK'}),
                ('ip_leading_zero', {**good_peer, 'address': '10.066.66.2'}),
                ('ip_over_255', {**good_peer, 'address': '10.66.66.256'}),
                ('ip_cidr', {**good_peer, 'address': '10.66.66.2/32'}),
                ('ip_non_ipv4', {**good_peer, 'address': 'not-an-ip'}),
            ]
            for label, bp in bad_peer_cases:
                with self.subTest(bad_peer=label):
                    r, _ = run_render(good_meta, bp)
                    self.assertNotEqual(r.returncode, 0, f'畸形 peer ({label}) 不得被放行渲染: {r.stdout}')

            # 3) cmd_update 跨线切换时，必须在事务快照之后、覆盖二进制与配置之前先用旧二进制/旧配置停止旧服务
            fn_update = _extract_shell_fn(AWG_SRC, 'cmd_update')
            ev_log = root / 'update_events.log'
            ev_log.write_text('', encoding='utf-8')
            script_upd = f'''set -euo pipefail
EV_LOG="{_to_posix(ev_log)}"
AWG_SERVICE_NAME="amneziawg-server"
AWG_DIR="{_to_posix(root)}"
AWG_CONFIG="{_to_posix(root / 'awg0.conf')}"
AWG_GO_BIN="{_to_posix(root / 'amneziawg-go')}"
printf 'OLD_CONF\\n' > "$AWG_CONFIG"
printf 'OLD_BIN\\n' > "$AWG_GO_BIN"
STATE_ACTIVE=active
die() {{ echo "DIE:$*" >&2; exit 1; }}
log_step() {{ :; }}; log_info() {{ :; }}; log_warn() {{ :; }}; log_err() {{ echo "ERR:$*" >&2; }}
require_root() {{ :; }}; require_jq() {{ :; }}; is_installed() {{ return 0; }}
version_line() {{ echo "2"; }}
meta_get() {{ echo "20"; }}
meta_set() {{ echo "META_SET:$1=$2" >> "$EV_LOG"; }}
genkey() {{ echo "NEW_HP_KEY"; }}
sleep() {{ :; }}
awg_transaction_snapshot() {{ echo "SNAPSHOT" >> "$EV_LOG"; }}
awg_transaction_finish() {{ echo "TX_FINISH" >> "$EV_LOG"; }}
awg_transaction_on_exit() {{ :; }}
service_active() {{ [[ "$STATE_ACTIVE" == "active" ]]; }}
systemctl() {{
    if [[ "$1" == "stop" ]]; then
        echo "STOP:bin=$(cat "$AWG_GO_BIN"):conf=$(cat "$AWG_CONFIG")" >> "$EV_LOG"
        STATE_ACTIVE=inactive
        return 0
    fi
    return 0
}}
download_binaries() {{
    printf 'NEW_BIN\\n' > "$AWG_GO_BIN"
    echo "DOWNLOAD:$1:$2" >> "$EV_LOG"
}}
preflight_binaries() {{ echo "PREFLIGHT" >> "$EV_LOG"; }}
render_server_config() {{
    printf 'NEW_CONF\\n' > "$AWG_CONFIG"
    echo "RENDER" >> "$EV_LOG"
}}
awg_restart_service() {{
    echo "RESTART:bin=$(cat "$AWG_GO_BIN"):conf=$(cat "$AWG_CONFIG")" >> "$EV_LOG"
    STATE_ACTIVE=active
    return 0
}}
{fn_update}
cmd_update --line 3
'''
            r_upd = _run_bash(script_upd)
            self.assertEqual(r_upd.returncode, 0, r_upd.stdout + r_upd.stderr)
            ev_lines = ev_log.read_text(encoding='utf-8').splitlines()
            self.assertIn('STOP:bin=OLD_BIN:conf=OLD_CONF', ev_lines,
                          f'cmd_update 必须使用旧二进制与旧配置先停止活跃服务，实际事件流: {ev_lines}')
            idx_snap = ev_lines.index('SNAPSHOT')
            idx_stop = ev_lines.index('STOP:bin=OLD_BIN:conf=OLD_CONF')
            idx_dl = next(i for i, ln in enumerate(ev_lines) if ln.startswith('DOWNLOAD:'))
            idx_render = ev_lines.index('RENDER')
            idx_restart = ev_lines.index('RESTART:bin=NEW_BIN:conf=NEW_CONF')
            self.assertTrue(idx_snap < idx_stop < idx_dl < idx_render < idx_restart,
                            f'cmd_update 执行顺序违背「快照 → 停旧服务 → 下载新二进制 → 写新配置 → 重启」，实际: {ev_lines}')

    # ------------------------------------------------------------------ #80-7
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 执行用户弹窗前端沙盒测试')
    def test_80_07_user_config_live_share_key_and_modal_close_seq_guard(self):
        """#80-7：GET /user-config 须返回与 /u/ 同源的实时 share_key；前端关闭弹窗须递增序号拒晚到回包并同步刷新密钥。"""
        # 1) 编译实际用户配置处理方法，验证两次请求间密钥轮换会立即生效。
        route = handler_node('_route_user_config')

        with tempfile.TemporaryDirectory(prefix='hy2-b80-uc-') as td:
            meta_file = Path(td) / 'client_meta.json'
            meta_file.write_text(json.dumps({
                'public_ip': '203.0.113.10',
                'server_name': 'vpn.example.com',
                'listen_port': 27490,
                'auth_password': 'pw-test-only',
                'obfs_password': 'obfs-test-only',
                'is_insecure': False,
                'hop_port_range': '20000-40000',
                'subscription_port': 11690,
            }), encoding='utf-8')
            data = {
                'token': 'tok80',
                'session_secret': 'sec-v1-test-only',
                'auth_hash': 'hash-fallback-test-only',
                'users': {
                    'alice': {
                        'password': 'pw-alice-test-only',
                        'status': 'active',
                        'note': 'VIP客户',
                        'view_nonce': 'n1',
                        'used_bytes': 1024,
                        'limit_bytes': 0,
                    }
                },
            }
            data_lock = threading.RLock()
            replies = []

            class _FakeUcHandler:
                path = '/tok80/user-config?user_id=alice'

                def is_authenticated(self):
                    return True

                def _user_extra_links(self, uid, host, *, protocols=None):
                    return []

                def reply_json(self, code, payload):
                    replies.append((code, payload))
                    return code, payload

            env = dict(portal.__dict__)
            env.update({
                'data': data,
                'data_lock': data_lock,
                'meta_path': meta_file,
                'parse_qs': parse_qs,
                're': re,
                'math': math,
                'VALID_USER_ID_RE': re.compile(r'^[A-Za-z0-9_.-]{1,64}$'),
                'current_session_secret': lambda: data['session_secret'],
                '_active_reality_config': lambda: None,
                '_active_vmess_config': lambda: None,
                '_active_vlessenc_config': lambda: None,
                '_active_anytls_config': lambda: None,
                '_active_tuic_config': lambda: None,
                '_served_singbox_config': lambda cfg, svc: None,
                '_render_qr_svg_cached': lambda uri, **kw: ('<svg></svg>', 'ok'),
            })
            bind_account_views(env)
            exec(compile(ast.Module(body=[route], type_ignores=[]), '<b80-7>', 'exec'), env)
            handle_config = env[route.name]

            handle_config(_FakeUcHandler(), 'user-config?user_id=alice')
            self.assertEqual(len(replies), 1)
            code1, body1 = replies[0]
            self.assertEqual(code1, 200)
            exp1 = portal.user_view_key('sec-v1-test-only', 'alice', 'n1')
            self.assertEqual(body1.get('share_key'), exp1, 'GET /user-config 必须返回与 /u/ 路由同源的实时 share_key')

            # 轮换 session_secret 与 view_nonce 后立即反映新密钥
            data['session_secret'] = 'sec-v2-rotated'
            data['users']['alice']['view_nonce'] = 'n2'
            handle_config(_FakeUcHandler(), 'user-config?user_id=alice')
            code2, body2 = replies[1]
            self.assertEqual(code2, 200)
            exp2 = portal.user_view_key('sec-v2-rotated', 'alice', 'n2')
            self.assertEqual(body2.get('share_key'), exp2)
            self.assertNotEqual(exp1, exp2)

        # 2) 前端沙盒实测：closeUserModal 递增序号拦晚到回包，且非空 share_key 实时替换链接并同步 btn.dataset.key
        modal_blk = _slice_js_block(
            portal_assets.SCRIPT,
            'function closeUserModal() {',
            '/* ==================== AmneziaWG',
        )
        self.assertIn("const encKey = encodeURIComponent(userKey || '');", modal_blk, '必须保留 encKey 字面锚点兼容旧单测')
        js = f'''
const assert = require('assert');
const cls = new Set();
const uModal = {{
  classList: {{ add: c => cls.add(c), remove: c => cls.delete(c), contains: c => cls.has(c) }},
  addEventListener() {{}},
}};
const uModalClose = {{ addEventListener() {{}}, focus() {{}} }};
const uModalTitle = {{ textContent: '' }};
const uModalSub = {{ textContent: '' }};
const uModalBody = {{ innerHTML: '', querySelectorAll: () => [] }};
const btn = {{
  dataset: {{ uid: 'alice', token: 'tok80', key: 'STALE_OLD_KEY' }},
  _click: null,
  addEventListener(ev, fn) {{ if (ev === 'click') this._click = fn; }},
}};
globalThis.document = {{
  addEventListener() {{}},
  querySelector: () => null,
  querySelectorAll: sel => sel === '.btn-user-connect' ? [btn] : [],
  getElementById: () => null,
}};
globalThis.location = {{ origin: 'https://node.example.com', pathname: '/tok80/' }};
function focusModal() {{}}
function restoreModalFocus() {{}}
function obEsc(s) {{ return String(s == null ? '' : s); }}
function fmtUnits(v) {{ return String(v || 0) + ' B'; }}
function copyWithFeedback() {{}}
let resolvers = [];
globalThis.fetch = () => new Promise((resolve, reject) => resolvers.push({{ resolve, reject }}));

{modal_blk}

(async () => {{
  // 场景 A：点击后立即关闭弹窗，晚到成功回包不得写入 uModalBody
  const pSlow = btn._click();
  assert.strictEqual(uModal.classList.contains('show'), true);
  closeUserModal();
  assert.strictEqual(uModal.classList.contains('show'), false);
  uModalBody.innerHTML = 'CLEAN_CLOSED';
  resolvers.shift().resolve({{
    ok: true, status: 200,
    json: async () => ({{
      ok: true, user_id: 'alice', note: 'stale', share_key: 'STALE_SHOULD_DROP',
      uri: 'hysteria2://a@b', clash: '', sing_box: '', qr_svg: '<svg></svg>',
      expires_at: null, expires_text: '永久有效', traffic_used: 0, traffic_limit: 0, ip_limit: 0, status_text: null,
    }}),
  }});
  await pSlow;
  assert.strictEqual(uModalBody.innerHTML, 'CLEAN_CLOSED', '关闭弹窗后晚到回包不得污染弹窗正文');
  assert.strictEqual(btn.dataset.key, 'STALE_OLD_KEY', '丢弃的晚到回包不得篡改按钮密钥');

  // 场景 B：正常打开弹窗，响应携带实时 share_key -> 替换全部链接并同步写回 btn.dataset.key
  const pLive = btn._click();
  resolvers.shift().resolve({{
    ok: true, status: 200,
    json: async () => ({{
      ok: true, user_id: 'alice', note: 'VIP', share_key: 'FRESH_LIVE_KEY_80',
      uri: 'hysteria2://a@b', clash: 'c', sing_box: 's', qr_svg: '<svg></svg>',
      expires_at: null, expires_text: '永久有效', traffic_used: 0, traffic_limit: 0, ip_limit: 0, status_text: null,
    }}),
  }});
  await pLive;
  assert(uModalBody.innerHTML.includes('?k=FRESH_LIVE_KEY_80'), '弹窗链接未使用后端返回的实时 share_key');
  assert(!uModalBody.innerHTML.includes('STALE_OLD_KEY'), '弹窗仍残留过期旧 key');
  assert.strictEqual(btn.dataset.key, 'FRESH_LIVE_KEY_80', 'btn.dataset.key 必须同步更新为最新 share_key');
  console.log('MODAL_80_07_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        r = _run_node(js)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('MODAL_80_07_OK', r.stdout)

    # ------------------------------------------------------------------ #80-8
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 执行表单与自更新重载锁守卫实测')
    def test_80_08_submit_user_form_and_do_upgrade_portal_stay_locked_during_reload(self):
        """#80-8：submitUserForm 与 doUpgrade('portal') 触发 location.reload() 前必须保持锁定，防止重载完成前重复提交。"""
        sub_blk = _slice_js_block(portal_assets.SCRIPT, 'async function submitUserForm(form) {', '// 🔴 删除用户的二次确认')
        up_blk = _slice_js_block(portal_assets.SCRIPT, 'async function doUpgrade(target) {', 'if (btnRecheckUpdate) {')

        js = f'''
const assert = require('assert');
let reloadCount = 0;
let fetchCount = 0;
const location = {{ pathname: '/t/', hash: '', reload() {{ reloadCount++; }} }};
globalThis.alert = () => {{}};
globalThis.FormData = class {{ constructor() {{}} entries() {{ return [][Symbol.iterator](); }} [Symbol.iterator]() {{ return [][Symbol.iterator](); }} }};
globalThis.showConfirm = async () => true;
globalThis.setTimeout = (fn, _ms) => {{ fn(); return 1; }};
let nextSubmitResp = null;
let portalBack = true;
const updateStatusMsg = {{ textContent: '' }};
const coreVerDisplay = {{ textContent: 'v2.6.0' }};
const btnUpdateCore = {{ disabled: false, textContent: '核心' }};
const btnUpdatePortal = {{ disabled: false, textContent: '面板' }};
const btnUpdateAwgEngine = {{ disabled: false, textContent: 'AWG' }};
async function waitPortalBack() {{ return portalBack; }}
async function waitForCoreUpgrade() {{ return {{}}; }}
globalThis.fetch = async (url) => {{
  fetchCount++;
  if (String(url).includes('do-upgrade')) {{
    return {{ ok: true, status: 200, json: async () => ({{ ok: true, message: '面板更新已触发' }}) }};
  }}
  return nextSubmitResp;
}};

{sub_blk}
{up_blk}

(async () => {{
  // 1) submitUserForm 失败后必须解锁
  const btn1 = {{ disabled: false }};
  const form1 = {{ _submitting: false, getAttribute: () => '/t/manage-user', querySelector: () => btn1 }};
  nextSubmitResp = {{ type: 'basic', ok: false, status: 409, text: async () => '重复' }};
  await submitUserForm(form1);
  assert.strictEqual(form1._submitting, false, '失败分支必须解锁 _submitting');
  assert.strictEqual(btn1.disabled, false, '失败分支必须恢复按钮');

  // 2) submitUserForm 命中 opaqueredirect 触发 reload 后，finally 不得提前解锁
  fetchCount = 0;
  reloadCount = 0;
  nextSubmitResp = {{ type: 'opaqueredirect', ok: false, status: 0, text: async () => '' }};
  await submitUserForm(form1);
  assert.strictEqual(reloadCount, 1);
  assert.strictEqual(form1._submitting, true, '触发 reload 后 _submitting 不得在 finally 中提前解锁');
  assert.strictEqual(btn1.disabled, true, '触发 reload 后提交按钮不得在 finally 中提前解锁');
  await submitUserForm(form1);
  assert.strictEqual(fetchCount, 1, '重载完成前再次提交必须被拦截');

  // 3) submitUserForm 命中 res.ok 触发 reload 后同样保持锁定
  const btn2 = {{ disabled: false }};
  const form2 = {{ _submitting: false, getAttribute: () => '/t/manage-user', querySelector: () => btn2 }};
  fetchCount = 0;
  nextSubmitResp = {{ type: 'basic', ok: true, status: 200, text: async () => 'ok' }};
  await submitUserForm(form2);
  assert.strictEqual(form2._submitting, true);
  assert.strictEqual(btn2.disabled, true);
  await submitUserForm(form2);
  assert.strictEqual(fetchCount, 1);

  // 4) doUpgrade('portal') 面板恢复触发 reload 后，finally 不得提前解锁 doUpgrade._busy
  fetchCount = 0;
  reloadCount = 0;
  portalBack = true;
  await doUpgrade('portal');
  assert.strictEqual(reloadCount, 1);
  assert.strictEqual(doUpgrade._busy, true, '面板恢复触发 reload 时 doUpgrade._busy 不得提前解锁');
  assert.strictEqual(btnUpdatePortal.disabled, true);
  await doUpgrade('portal');
  await doUpgrade('core');
  assert.strictEqual(fetchCount, 1, '面板重载期间再次触发任何升级操作必须被拦截');

  // 5) 对照组：waitPortalBack 超时返回 false 时必须解锁以允许重试
  doUpgrade._busy = false;
  btnUpdatePortal.disabled = false;
  portalBack = false;
  await doUpgrade('portal');
  assert.strictEqual(doUpgrade._busy, false, '等待超时未重载时必须解锁 _busy');
  assert.strictEqual(btnUpdatePortal.disabled, false, '等待超时未重载时必须恢复重试按钮');
  console.log('RELOAD_LOCK_80_08_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        r = _run_node(js)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('RELOAD_LOCK_80_08_OK', r.stdout)

    # ------------------------------------------------------------------ #80-9
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 执行 AWG 四类写操作共享互斥与状态等待实测')
    def test_80_09_awg_four_mutations_shared_mutex_and_await_load_state(self):
        """#80-9：AWG 四处写操作共享 globalThis._awgMutating 互斥，且必须 await loadAwgState() 完成后再解锁。"""
        render_blk = _slice_js_block(portal_assets.SCRIPT, 'function renderAwgPeers(', 'if (btnInstallAwg) {')
        add_blk = _slice_js_block(portal_assets.SCRIPT, 'if (btnAddAwgPeer) {', '\nloadAwgState();')

        js = f'''
const assert = require('assert');
function mkBtn() {{
  return {{ disabled: false, dataset: {{}}, _fn: null, addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }} }};
}}
const delBtn = mkBtn();
delBtn.getAttribute = (k) => k === 'data-awg-del' ? 'alice' : '';
const awgPeerTbody = {{
  innerHTML: '',
  querySelectorAll(sel) {{ return sel === '[data-awg-del]' ? [delBtn] : []; }},
}};
const btnAddAwgPeer = mkBtn();
const btnSwitchAwgLine = mkBtn();
const btnUpdateAwg = mkBtn();
const awgPeerName = {{ value: 'peer1' }};
const awgPeerEndpoint = {{ value: 'vpn.example.com' }};
let awgCurrentLine = '2';
let awgCurrentEndpoint = 'vpn.example.com';
globalThis.location = {{ pathname: '/t/' }};
globalThis.window = {{ open: () => ({{ closed: false, location: '', close() {{}} }}) }};
globalThis.alert = () => {{}};
globalThis.showConfirm = async () => true;
function showToast() {{}}
function obEsc(s) {{ return String(s == null ? '' : s); }}
function fmtAwgCreated() {{ return ''; }}

let postQueue = [];
let postCount = 0;
function awgPost(ep, payload) {{
  postCount++;
  return new Promise(resolve => postQueue.push({{ ep, payload, resolve }}));
}}
let loadQueue = [];
function loadAwgState() {{
  return new Promise(resolve => loadQueue.push(resolve));
}}

{render_blk}
{add_blk}

(async () => {{
  renderAwgPeers([{{ name: 'alice', address: '10.66.66.2', created_at: '' }}]);

  // 1) btnSwitchAwgLine 请求在途：其余三类写按钮点击均须被共享互斥锁拦截
  const pSwitch = btnSwitchAwgLine._fn();
  await new Promise(r => setTimeout(r, 0));
  assert.strictEqual(postCount, 1);
  assert.strictEqual(globalThis._awgMutating, true, '切换协议线期间必须置位 _awgMutating');
  await btnAddAwgPeer._fn();
  await btnUpdateAwg._fn();
  await delBtn._fn();
  assert.strictEqual(postCount, 1, '任一 AWG 写操作在途期间其余三类写按钮不得并发发出请求');

  // 2) awgPost 已完成但 loadAwgState() 仍在挂起：必须保持锁与禁用态直到 loadAwgState() resolve！
  postQueue.shift().resolve({{ ok: true, message: '已切换' }});
  await new Promise(r => setTimeout(r, 0));
  assert.strictEqual(loadQueue.length, 1, '成功后必须调用 loadAwgState()');
  assert.strictEqual(globalThis._awgMutating, true, 'loadAwgState() 尚未完成时不得提前释放 _awgMutating');
  assert.strictEqual(btnSwitchAwgLine.disabled, true, 'loadAwgState() 尚未完成时不得提前解锁按钮');
  await btnAddAwgPeer._fn();
  assert.strictEqual(postCount, 1, '刷新状态期间再次点击新增客户端必须仍被阻断');

  // 放行 loadAwgState()，随后完全解锁
  awgCurrentLine = '3';
  loadQueue.shift()();
  await pSwitch;
  assert.strictEqual(globalThis._awgMutating, false, 'loadAwgState() 完成后必须释放 _awgMutating');
  assert.strictEqual(btnSwitchAwgLine.disabled, false);

  // 3) 依次校验 btnAddAwgPeer / delBtn / btnUpdateAwg 三处均 await loadAwgState() 后才释放锁
  for (const [label, trigger, btn] of [
    ['add', () => btnAddAwgPeer._fn(), btnAddAwgPeer],
    ['del', () => delBtn._fn(), delBtn],
    ['update', () => btnUpdateAwg._fn(), btnUpdateAwg],
  ]) {{
    if (label === 'add') awgPeerName.value = 'peer2';
    const prevPosts = postCount;
    const runP = trigger();
    await new Promise(r => setTimeout(r, 0));
    assert.strictEqual(postCount, prevPosts + 1, label + ' 应发起 1 次请求');
    assert.strictEqual(globalThis._awgMutating, true, label + ' 期间必须持锁');
    postQueue.shift().resolve({{ ok: true }});
    await new Promise(r => setTimeout(r, 0));
    assert.strictEqual(loadQueue.length, 1, label + ' 成功后应调用 loadAwgState()');
    assert.strictEqual(globalThis._awgMutating, true, label + ' 等待 loadAwgState() 期间不得提前释放锁');
    assert.strictEqual(btn.disabled, true, label + ' 等待 loadAwgState() 期间不得提前解锁按钮');
    loadQueue.shift()();
    await runP;
    assert.strictEqual(globalThis._awgMutating, false, label + ' 完成后必须释放锁');
    assert.strictEqual(btn.disabled, false, label + ' 完成后必须恢复按钮');
  }}
  console.log('AWG_MUTEX_80_09_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        r = _run_node(js)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('AWG_MUTEX_80_09_OK', r.stdout)

    # ------------------------------------------------------------------ #80-10
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 执行节点限额与 WARP 规则互斥防重入实测')
    def test_80_10_node_quota_refresh_and_warp_rule_mutex_reentry(self):
        """#80-10：节点限额三按钮联动禁用与 btnRefresh 守卫；WARP delWarpRule 确认防重入与 btnResetWarpRules 共享互斥。"""
        # Part A：节点总流量限额 btnRefresh / btnSave / btnReset
        nq_handlers = _slice_js_block(portal_assets.SCRIPT, 'if (nqEls.btnRefresh) {', '\nloadNodeQuota(true);')
        js_nq = f'''
const assert = require('assert');
function mkBtn() {{ return {{ disabled: false, _fn: null, addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }} }}; }}
const nqEls = {{
  btnRefresh: mkBtn(),
  btnSave: mkBtn(),
  btnReset: mkBtn(),
  enabled: {{ checked: true }},
  limitGb: {{ value: '100' }},
  mode: {{ value: 'iface_tx' }},
  resetMode: {{ value: 'cumulative' }},
  resetTz: {{ value: 'Asia/Shanghai' }},
  resetDay: {{ value: '1' }},
  resetHour: {{ value: '0' }},
  resetMinute: {{ value: '0' }},
  calibrateGb: {{ value: '' }},
}};
let nqMutating = false;
let nqStateGen = 0;
let nqFormDirty = false;
let portalSessionExpired = false;
let loadCalls = 0;
const fetchQueue = [];
globalThis.location = {{ pathname: '/t/' }};
globalThis.showConfirm = async () => true;
globalThis.showToast = () => {{}};
function nqSetMsg() {{}}
function renderNodeQuotaSummary() {{}}
async function loadNodeQuota() {{ loadCalls++; return {{ ok: true }}; }}
globalThis.fetch = () => new Promise(resolve => fetchQueue.push(resolve));

{nq_handlers}

(async () => {{
  // 1) btnSave 在途期间三按钮全部联动禁用；即使外部强解 btnRefresh.disabled，nqMutating 仍须拦截刷新
  const pSave = nqEls.btnSave._fn();
  await new Promise(r => setTimeout(r, 0));
  assert.strictEqual(nqMutating, true);
  assert.strictEqual(nqEls.btnSave.disabled, true);
  assert.strictEqual(nqEls.btnReset.disabled, true, '保存期间必须联动禁用 btnReset');
  assert.strictEqual(nqEls.btnRefresh.disabled, true, '保存期间必须联动禁用 btnRefresh');
  nqEls.btnRefresh.disabled = false;
  await nqEls.btnRefresh._fn();
  assert.strictEqual(loadCalls, 0, 'btnRefresh 入口必须校验 nqMutating 拦截并发刷新');
  nqEls.btnRefresh.disabled = true;
  fetchQueue.shift()({{ ok: true, status: 200, json: async () => ({{ ok: true, message: 'ok' }}) }});
  await pSave;
  assert.strictEqual(nqMutating, false);
  assert.strictEqual(nqEls.btnSave.disabled, false);
  assert.strictEqual(nqEls.btnReset.disabled, false, '保存结束后必须恢复 btnReset');
  assert.strictEqual(nqEls.btnRefresh.disabled, false, '保存结束后必须恢复 btnRefresh');

  // 2) btnReset 在途期间三按钮同样全部联动禁用，结束后统一恢复
  const pReset = nqEls.btnReset._fn();
  await new Promise(r => setTimeout(r, 0));
  assert.strictEqual(nqMutating, true);
  assert.strictEqual(nqEls.btnSave.disabled, true, '清零期间必须联动禁用 btnSave');
  assert.strictEqual(nqEls.btnReset.disabled, true);
  assert.strictEqual(nqEls.btnRefresh.disabled, true, '清零期间必须联动禁用 btnRefresh');
  fetchQueue.shift()({{ ok: true, status: 200, json: async () => ({{ ok: true, message: 'ok' }}) }});
  await pReset;
  assert.strictEqual(nqEls.btnSave.disabled, false);
  assert.strictEqual(nqEls.btnReset.disabled, false);
  assert.strictEqual(nqEls.btnRefresh.disabled, false);

  // 3) 非变更态正常点击 btnRefresh 生效
  await nqEls.btnRefresh._fn();
  assert.strictEqual(loadCalls, 1);
  console.log('NQ_80_10_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        r_nq = _run_node(js_nq)
        self.assertEqual(r_nq.returncode, 0, r_nq.stdout + r_nq.stderr)
        self.assertIn('NQ_80_10_OK', r_nq.stdout)

        # Part B：WARP delWarpRule 确认期防重入 + btnResetWarpRules 共享 warpRuleBusy 互斥
        warp_rules_blk = _slice_js_block(portal_assets.SCRIPT, 'let warpRuleBusy = false;', '// 状态查询失败时徽章')
        reset_warp_blk = _slice_js_block(portal_assets.SCRIPT, 'if (btnResetWarpRules) {', '\ncheckWarpStatus();')
        js_warp = f'''
const assert = require('assert');
const btnResetWarpRules = {{ disabled: false, _fn: null, addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }} }};
const inputWarpDomain = {{ value: '' }};
let portalSessionExpired = false;
globalThis.location = {{ pathname: '/t/' }};
globalThis.alert = () => {{}};
function renderWarpRules() {{}}
async function checkWarpStatus() {{}}

let confirmResolvers = [];
let confirmCalls = 0;
globalThis.showConfirm = () => {{
  confirmCalls++;
  return new Promise(r => confirmResolvers.push(r));
}};
let fetchQueue = [];
let fetchCalls = 0;
globalThis.fetch = () => {{
  fetchCalls++;
  return new Promise(r => fetchQueue.push(r));
}};

{warp_rules_blk}
{reset_warp_blk}

(async () => {{
  // 1) delWarpRule 确认弹窗期间连点两次，必须仅弹出 1 次确认框
  const d1 = delWarpRule('openai.com');
  const d2 = delWarpRule('claude.ai');
  assert.strictEqual(confirmCalls, 1, 'delWarpRule 确认弹窗期间再次调用不得重叠弹出第二个确认框');
  confirmResolvers.shift()(false);
  await Promise.all([d1, d2]);
  assert.strictEqual(delWarpRule._confirming, false, '取消确认后必须恢复 _confirming');

  // 2) addWarpRule 在途期间，btnResetWarpRules 必须被 warpRuleBusy 拦住（不弹确认框也不发请求）
  const a1 = addWarpRule('openai.com');
  assert.strictEqual(warpRuleBusy, true);
  await btnResetWarpRules._fn();
  assert.strictEqual(confirmCalls, 1, 'warpRuleBusy 为真时点击重置不得弹出确认框');
  assert.strictEqual(fetchCalls, 1);
  fetchQueue.shift()({{ ok: true, status: 200, json: async () => ({{ ok: true, rules: [] }}) }});
  await a1;
  assert.strictEqual(warpRuleBusy, false);

  // 3) btnResetWarpRules 确认框打开期间另一路把 warpRuleBusy 置 true，确认返回 true 后必须拦住不发重置请求
  const rBlocked = btnResetWarpRules._fn();
  assert.strictEqual(confirmCalls, 2);
  warpRuleBusy = true;
  confirmResolvers.shift()(true);
  await rBlocked;
  assert.strictEqual(fetchCalls, 1, '确认框期间出现并发规则变更时，确认后复核必须阻断重置请求');
  warpRuleBusy = false;

  // 4) btnResetWarpRules 请求在途期间必须置位 warpRuleBusy=true 阻断 addWarpRule/delWarpRule，结束后置 false
  const rRun = btnResetWarpRules._fn();
  assert.strictEqual(confirmCalls, 3);
  confirmResolvers.shift()(true);
  await new Promise(r => setTimeout(r, 0));
  assert.strictEqual(warpRuleBusy, true, '重置规则请求在途期间必须置位 warpRuleBusy');
  await addWarpRule('example.com');
  await delWarpRule('example.com');
  assert.strictEqual(fetchCalls, 2, '重置在途期间增删规则均须被 warpRuleBusy 拦截');
  fetchQueue.shift()({{ ok: true, status: 200, json: async () => ({{ ok: true, rules: [] }}) }});
  await rRun;
  assert.strictEqual(warpRuleBusy, false, '重置结束后必须复位 warpRuleBusy');
  console.log('WARP_80_10_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        r_warp = _run_node(js_warp)
        self.assertEqual(r_warp.returncode, 0, r_warp.stdout + r_warp.stderr)
        self.assertIn('WARP_80_10_OK', r_warp.stdout)

        # Part C：独立切片无外层 warpRuleBusy 声明时，btnResetWarpRules 仍能平稳运行不抛 ReferenceError
        js_iso = f'''
const assert = require('assert');
const btnResetWarpRules = {{ disabled: false, _fn: null, addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }} }};
let portalSessionExpired = false;
globalThis.location = {{ pathname: '/t/' }};
globalThis.alert = () => {{}};
globalThis.showConfirm = async () => true;
function renderWarpRules() {{}}
async function checkWarpStatus() {{}}
globalThis.fetch = async () => ({{ ok: true, status: 200, json: async () => ({{ ok: true, rules: [] }}) }});
{reset_warp_blk}
(async () => {{
  await btnResetWarpRules._fn();
  assert.strictEqual(btnResetWarpRules.disabled, false);
  console.log('WARP_ISO_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        r_iso = _run_node(js_iso)
        self.assertEqual(r_iso.returncode, 0, r_iso.stdout + r_iso.stderr)
        self.assertIn('WARP_ISO_OK', r_iso.stdout)

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_80_11_portal_version_changelog_and_code_hygiene(self):
        """校验门户版本号 >= 2.93、CHANGELOG.md 第八十批精确 10 条及全部改动文件编码行尾卫生。"""
        ver_tuple = tuple(int(part) for part in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 93), f'PORTAL_VERSION 须不低于 2.93，实际: {portal.PORTAL_VERSION}')

        m_sec = re.search(
            r'^(## [^\n]*第八十批[^\n]*)\n(.*?)(?=\n## |\Z)',
            CHANGELOG_SRC,
            re.M | re.S,
        )
        self.assertIsNotNone(m_sec, 'CHANGELOG.md 缺少行首锚定的第八十批章节标题')
        self.assertIn('2.93', m_sec.group(1))
        bullets = [ln for ln in m_sec.group(2).splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第八十批章节应精确含 10 条记录，实际: {len(bullets)}')

        # portal.py 零函数内 import、零裸 str(e)
        for node in ast.walk(PORTAL_TREE):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for sub in ast.walk(node):
                    self.assertNotIsInstance(sub, (ast.Import, ast.ImportFrom), f'函数 {node.name} 内禁止局部 import')
        self.assertNotIn("'error': str(e)}", PORTAL_SRC)

        code_files = {'portal.py', 'portal_assets.py', 'awgctl.sh'}
        for rel in (
            'portal.py',
            'portal_assets.py',
            'awgctl.sh',
            'CHANGELOG.md',
            'tests/test_batch74_security_and_reliability_guards.py',
            'tests/test_cert_trust_heal.py',
            'tests/test_portal_update_wait.py',
            'tests/test_batch80_security_and_reliability_guards.py',
        ):
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 不得含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 必须为纯 LF 换行')
            text = raw.decode('utf-8')
            if rel in code_files:
                self.assertNotIn('--max-filesize=', text, f'{rel} 禁止使用 --max-filesize= 等号写法')
            bad = [c for c in text if (ord(c) < 32 and c not in '\n\t') or (0xD800 <= ord(c) <= 0xDFFF)]
            self.assertEqual(bad, [], f'{rel} 存在异常控制字符或孤立代理项')


def _call_catch(fn, errors):
    """线程包装辅助：捕获异常记入列表供主线程断言。"""
    try:
        fn()
    except BaseException as exc:
        errors.append(exc)


if __name__ == '__main__':
    unittest.main()
