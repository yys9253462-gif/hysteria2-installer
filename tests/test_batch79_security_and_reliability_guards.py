"""第七十九批十项高/中危安全与可靠性修复回归测试（门户 2.92）。"""

import ast
import copy
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402
import portal_assets  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
INSTALL_SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
README_SRC = (ROOT / 'README.md').read_text(encoding='utf-8').replace('\r\n', '\n')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8').replace('\r\n', '\n')


def _find_posix_bash():
    """查找可用的 GNU Bash 解释器，在 Windows 下避开系统子系统入口。"""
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
NODE_BIN = shutil.which('node')


def _to_posix(path: Path) -> str:
    """将本机路径转换为正斜杠路径，兼容 Git Bash 盘符格式。"""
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
    with tempfile.TemporaryDirectory(prefix='hy2-b79-sh-') as td:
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
    """在 Node.js 运行时执行前端沙盒脚本验证。"""
    assert NODE_BIN is not None
    return subprocess.run(
        [NODE_BIN, '-e', js_code],
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
    )


def _extract_shell_fn(src: str, name: str) -> str:
    """按行首定义与内嵌文档状态提取 install.sh 中的函数体。"""
    m = re.search(rf'^{re.escape(name)}\(\)\s*\{{\n', src, re.M)
    if not m:
        raise AssertionError(f'install.sh 中未找到函数 {name}()')
    lines = src[m.start():].splitlines(keepends=True)
    in_heredoc = None
    out = []
    for idx, line in enumerate(lines):
        out.append(line)
        if in_heredoc is not None:
            if line.strip() == in_heredoc:
                in_heredoc = None
            continue
        m_hd = re.search(r"<<-?\s*'?([A-Za-z0-9_]+)'?", line)
        if m_hd:
            in_heredoc = m_hd.group(1)
            continue
        if idx > 0 and line == '}\n':
            break
    return ''.join(out)


def _extract_js_fn(script: str, fn_name: str) -> str:
    """按大括号配平提取 portal_assets.py 中的前端函数体。"""
    m = re.search(rf'(?:async\s+)?function\s+{re.escape(fn_name)}\s*\([^)]*\)\s*\{{', script)
    if not m:
        raise AssertionError(f'前端脚本中未找到函数 {fn_name}')
    start = m.start()
    idx = m.end() - 1
    depth = 0
    in_str = None
    escaped = False
    while idx < len(script):
        ch = script[idx]
        if in_str:
            if escaped:
                escaped = False
            elif ch == '\\':
                escaped = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'", '`'):
                in_str = ch
            elif ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return script[start:idx + 1]
        idx += 1
    raise AssertionError(f'前端函数括号未闭合: {fn_name}')


def _load_serve_fn(name: str, extra_ns: dict, nonlocal_to_global: bool = False):
    """提取 portal.py serve() 内的嵌套函数或请求处理器方法并在沙盒中编译。"""
    serve_node = next(
        n for n in PORTAL_TREE.body
        if isinstance(n, ast.FunctionDef) and n.name == 'serve'
    )
    target = next(
        n for n in ast.walk(serve_node)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    fn_copy = copy.deepcopy(target)
    if nonlocal_to_global:
        class _Rewriter(ast.NodeTransformer):
            def visit_Nonlocal(self, node):
                return ast.copy_location(ast.Global(names=list(node.names)), node)
        fn_copy = _Rewriter().visit(fn_copy)
    ns = dict(portal.__dict__)
    ns.update(extra_ns)
    mod = ast.Module(body=[fn_copy], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
    return ns[name], ns


def _extract_api_post_fn(extra_ns: dict):
    """提取 do_POST 中的 /api/v1/ 分支，供用户接口恢复准入与改密待踢测试使用。"""
    branch = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.If) and ast.unparse(n.test) == "self.path.startswith('/api/v1/')"
    )
    fn = ast.parse('def handle(self):\n    pass').body[0]
    fn.body = [copy.deepcopy(branch)]
    ns = dict(portal.__dict__)
    ns.update(extra_ns)
    mod = ast.Module(body=[fn], type_ignores=[])
    ast.fix_missing_locations(mod)
    exec(compile(mod, '<portal:api-v1>', 'exec'), ns)
    return ns['handle']


class _DummyLockCtx:
    """用于单测注入的极简可重入上下文锁。"""
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class Batch79SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十九批全部 10 项修复及版本号、变更日志与文件卫生守卫。"""

    # ------------------------------------------------------------------ #79-1
    def test_79_01_install_warp_suspend_fuse_wgcf_symlink_redirect_and_systemctl_guards(self):
        """#79-1：网页装 WARP 持锁后与写入前双停用熔断 409、wgcf 软链拒收与归属落盘、探活锁重定向与严验服务启动。"""
        # 1) Python 沙盒：持锁后三类停用信号均直接返回 409，零脚本执行、零写盘、零改 warp_enabled
        for mode in ('unit_suspended', 'traffic_suspension_active', 'suspend_state'):
            with self.subTest(suspend_mode=mode):
                sub_calls = []
                saves = []
                state = {'warp_enabled': False}
                if mode == 'suspend_state':
                    state['traffic_suspend'] = {'suspended': True, 'units': ['hysteria-server']}
                extra = {
                    'data': state,
                    'data_lock': threading.RLock(),
                    'warp_apply_lock': threading.Lock(),
                    '_warp_install_lock': threading.Lock(),
                    'subprocess': SimpleNamespace(
                        run=lambda *a, **k: (sub_calls.append(a), SimpleNamespace(returncode=0, stdout='ok', stderr=''))[1]
                    ),
                    'save_data': lambda: saves.append(1),
                }
                if mode == 'unit_suspended':
                    extra['unit_suspended'] = lambda u: u == 'wireproxy'
                elif mode == 'traffic_suspension_active':
                    extra['traffic_suspension_active'] = lambda: True

                fn, _ = _load_serve_fn('_h_post_install_warp', extra)

                class _H:
                    def is_authenticated(self): return True
                    def _extend_deadline(self, seconds, heavy=False): return True
                    def reply_json(self, st, body): return st, body
                    def _reply_with_warp_apply(self, payload): return 200, dict(ok=True, **payload)

                st, body = fn(_H(), '/tok/')
                self.assertEqual(st, 409, f'停用模式 {mode} 必须返回 409，实际 {st}: {body}')
                self.assertEqual(sub_calls, [], f'停用模式 {mode} 绝不得执行安装脚本')
                self.assertEqual(saves, [], f'停用模式 {mode} 绝不得落盘')
                self.assertFalse(state['warp_enabled'], f'停用模式 {mode} 绝不得改写 warp_enabled')

        # 2) Python 沙盒：脚本执行期间并发进入整机停用态 -> 写入前二次复核拦截 409、停服且不改配置和状态
        with tempfile.TemporaryDirectory(prefix='hy2-b79-warp-') as td:
            cfg = Path(td) / 'config.yaml'
            cfg.write_text('  addr: 127.0.0.1:40000\n', encoding='utf-8')
            cmds = []
            writes = []
            saves = []
            state = {'warp_enabled': False}

            def fake_run(cmd, **kw):
                cmds.append(list(cmd))
                if cmd and cmd[0] == 'bash':
                    # 模拟脚本运行期间并发触发整机流量停用
                    state['traffic_suspend'] = {'suspended': True, 'units': ['hysteria-server']}
                return SimpleNamespace(returncode=0, stdout='ok', stderr='')

            fn, _ = _load_serve_fn('_h_post_install_warp', {
                'Path': lambda p: cfg if str(p) == '/etc/hysteria/config.yaml' else Path(p),
                'data': state,
                'data_lock': threading.RLock(),
                'warp_apply_lock': threading.Lock(),
                '_warp_install_lock': threading.Lock(),
                'subprocess': SimpleNamespace(run=fake_run),
                'atomic_write_private': lambda p, b: writes.append((p, b)),
                'save_data': lambda: saves.append(1),
            })

            class _H2:
                def is_authenticated(self): return True
                def _extend_deadline(self, seconds, heavy=False): return True
                def reply_json(self, st, body): return st, body
                def _reply_with_warp_apply(self, payload): return 200, dict(ok=True, **payload)

            st2, body2 = fn(_H2(), '/tok/')
            self.assertEqual(st2, 409, body2)
            self.assertEqual(writes, [], '写入前命中并发停用绝不得改写 config.yaml')
            self.assertEqual(saves, [], '写入前命中并发停用绝不得调用 save_data')
            self.assertFalse(state['warp_enabled'], '写入前命中并发停用绝不得改写 warp_enabled')
            self.assertIn(['systemctl', 'stop', 'wireproxy'], cmds)
            self.assertIn(['systemctl', 'stop', 'hy2-warp-watchdog.timer'], cmds)

        # 3) 内嵌安装脚本静态与真 Bash 行为核查
        s0 = PORTAL_SRC.index("install_warp_sh = r'''") + len("install_warp_sh = r'''")
        s1 = PORTAL_SRC.index("\n'''", s0)
        warp_sh = PORTAL_SRC[s0:s1]

        self.assertIn('WGCF_OWNED_MARKER="/etc/hysteria/.hy2-wgcf-owned"', warp_sh)
        self.assertIn('[ -L "$WGCF_OWNED_MARKER" ]', warp_sh)
        self.assertIn('[ -L "${WG_DIR}/wgcf-profile.conf" ]', warp_sh)
        self.assertIn('[ -L /root/wgcf-profile.conf ]', warp_sh)
        self.assertIn('[ ! -L "$WGCF_CONF" ]', warp_sh)
        self.assertIn('claim_wgcf_asset', warp_sh)
        # 两处探活均补齐 --proto-redir '=https' 且严格保持空格写法 --max-filesize 65536
        self.assertEqual(warp_sh.count("--proto '=https' --proto-redir '=https' --proxy"), 2,
                         '两处 WARP 探活均须强制锁定 --proto-redir =https')
        self.assertNotIn('--max-filesize=', warp_sh)
        # 移除安装主体中 systemctl enable/restart wireproxy 与 watchdog timer 的吞错 || true
        install_main_sh = warp_sh[:warp_sh.index('atomic_write_mode /usr/local/bin/hy2-warp-watchdog.sh')]
        self.assertNotIn('systemctl enable wireproxy >/dev/null 2>&1 || true', install_main_sh)
        self.assertNotIn('systemctl restart wireproxy >/dev/null 2>&1 || true', install_main_sh)
        self.assertNotIn('systemctl enable --now hy2-warp-watchdog.timer >/dev/null 2>&1 || true', warp_sh)

        if BASH_BIN:
            # 3a) 搬移前软链检查段真 Bash 验证（POSIX 使用真实 ln -s，Windows 同时通过覆写 [ 模拟软链）
            move_start = warp_sh.index('if [ -L "$WGCF_OWNED_MARKER" ] || [ -L "${WG_DIR}/wgcf-profile.conf" ]')
            move_end = warp_sh.index('WG_PRIV=', move_start)
            move_snip = warp_sh[move_start:move_end]
            with tempfile.TemporaryDirectory(prefix='hy2-b79-wgcf-') as td:
                root = Path(td)
                wg_dir = root / 'wg'
                root_dir = root / 'root'
                hy2_dir = root / 'hy2'
                for d in (wg_dir, root_dir, hy2_dir):
                    d.mkdir()
                decoy = root / 'decoy.txt'
                decoy.write_text('SECRET-HOST-FILE\n', encoding='utf-8')
                if os.name != 'nt':
                    decoy.chmod(0o644)
                    os.symlink(decoy, wg_dir / 'wgcf-profile.conf')
                    sym_script = (
                        'set -eo pipefail\n'
                        f'WG_DIR="{_to_posix(wg_dir)}"\n'
                        f'WGCF_CONF="{_to_posix(wg_dir / "wgcf.conf")}"\n'
                        f'WGCF_OWNED_MARKER="{_to_posix(hy2_dir / ".hy2-wgcf-owned")}"\n'
                        + move_snip.replace('/root/wgcf-profile.conf', _to_posix(root_dir / 'wgcf-profile.conf'))
                    )
                    res = _run_bash(sym_script)
                    self.assertNotEqual(res.returncode, 0, '符号链接 wgcf-profile.conf 必须被拒绝')
                    self.assertEqual(stat.S_IMODE(decoy.stat().st_mode), 0o644, '诱饵文件权限绝不得被改为 0600')
                    self.assertEqual(decoy.read_text(encoding='utf-8'), 'SECRET-HOST-FILE\n')
                else:
                    # Windows 下通过覆写内建 [ 精确验证搬移段对 -L 分支的拒收语义
                    sim_script = (
                        'set -eo pipefail\n'
                        f'WG_DIR="{_to_posix(wg_dir)}"\n'
                        f'WGCF_CONF="{_to_posix(wg_dir / "wgcf.conf")}"\n'
                        f'WGCF_OWNED_MARKER="{_to_posix(hy2_dir / ".hy2-wgcf-owned")}"\n'
                        'test_hook_target="${WG_DIR}/wgcf-profile.conf"\n'
                        '[() { if [[ "$1" == "-L" && "$2" == "$test_hook_target" ]]; then return 0; fi; builtin [ "$@"; }\n'
                        + move_snip.replace('/root/wgcf-profile.conf', _to_posix(root_dir / 'wgcf-profile.conf'))
                    )
                    res = _run_bash(sim_script)
                    self.assertNotEqual(res.returncode, 0, '模拟符号链接 wgcf-profile.conf 必须被拒绝')

            # 3b) claim_wgcf_asset 落盘归属标记及 systemctl enable 失败硬中止
            c_start = warp_sh.index('claim_wgcf_asset() {')
            c_end = warp_sh.index('\n}\n', c_start) + 3
            claim_fn = warp_sh[c_start:c_end]
            svc_start = warp_sh.index('systemctl daemon-reload\nif ! systemctl enable wireproxy')
            svc_end = warp_sh.index('sleep 3', svc_start)
            svc_snip = warp_sh[svc_start:svc_end]
            with tempfile.TemporaryDirectory(prefix='hy2-b79-claim-') as td:
                marker = Path(td) / '.hy2-wgcf-owned'
                r_claim = _run_bash(
                    'set -eo pipefail\n'
                    f'WGCF_OWNED_MARKER="{_to_posix(marker)}"\n'
                    + claim_fn + '\nclaim_wgcf_asset\n'
                )
                self.assertEqual(r_claim.returncode, 0, r_claim.stderr)
                self.assertTrue(marker.is_file(), '下载落盘 wgcf 后必须写入 .hy2-wgcf-owned 归属标记')

                # enable 失败必须非零退出
                r_en_fail = _run_bash(
                    'set -eo pipefail\n'
                    'systemctl() { if [[ "$1" == "enable" ]]; then return 1; fi; return 0; }\n'
                    + svc_snip
                )
                self.assertNotEqual(r_en_fail.returncode, 0, 'systemctl enable wireproxy 失败不得被吞错')

                # restart 后 is-active 返回 inactive 必须非零退出
                r_inact = _run_bash(
                    'set -eo pipefail\n'
                    'systemctl() { if [[ "$1" == "is-active" ]]; then echo inactive; return 3; fi; return 0; }\n'
                    + svc_snip
                )
                self.assertNotEqual(r_inact.returncode, 0, 'wireproxy 未进入 active 态不得静默通过')

    # ------------------------------------------------------------------ #79-2
    def test_79_02_singbox_sync_indeterminate_fail_closed_and_pending_restart_tracking(self):
        """#79-2：AnyTLS/TUIC 默认生产路径遇瞬态或超时空串按故障关闭抛错，且 restart=False 写盘后追踪待重启直至活跃重启确认成功。"""
        cases = (
            ('anytls', portal.sync_anytls_users, 'anytls_config', portal.ANYTLS_CONFIG_NAME, portal.build_anytls_config,
             portal.anytls_users, {'enabled': True, 'port': 2096, 'domain': 'a.example.com', 'sni': 'a.example.com', 'secret': 'a' * 64}),
            ('tuic', portal.sync_tuic_users, 'tuic_config', portal.TUIC_CONFIG_NAME, portal.build_tuic_config,
             portal.tuic_users, {'enabled': True, 'port': 44300, 'domain': 'a.example.com', 'sni': 'a.example.com', 'secret': 'b' * 64}),
        )
        for label, sync_fn, cfg_key, cfg_name, build_fn, users_fn, proto_cfg in cases:
            with self.subTest(protocol=label), tempfile.TemporaryDirectory(prefix=f'hy2-b79-{label}-') as td:
                root = Path(td)
                cfg_path = root / cfg_name

                def make_snap(users_dict, pending=None):
                    snap = {cfg_key: dict(proto_cfg), 'users': users_dict}
                    if pending is not None:
                        snap['_pending_revocations'] = list(pending)
                    return snap

                def write_disk(users_dict):
                    cfg_obj = build_fn(proto_cfg, users_fn(make_snap(users_dict)), '/c.pem', '/k.pem')
                    cfg_path.write_text(json.dumps(cfg_obj), encoding='utf-8')

                # 1) 默认生产路径（不传 service_active）遇瞬态与超时空串：配置存在且需撤权 -> 抛 RuntimeError 且不调 apply
                write_disk({'alice': {}, 'bob': {}})
                revoke_snap = make_snap({'alice': {}, 'bob': {'status': 'disabled'}})
                for bad_state in ('activating', 'reloading', 'deactivating', '', 'unknown'):
                    applied = []
                    with mock.patch.object(portal, '_systemd_state', return_value=bad_state):
                        with self.assertRaises(RuntimeError, msg=f'{label} 瞬态 {bad_state!r} 必须故障关闭抛错'):
                            sync_fn(root, revoke_snap, apply=lambda cfg, p, restart=True: applied.append(restart))
                    self.assertEqual(applied, [], f'{label} 瞬态 {bad_state!r} 不得以 restart=False 返回成功')

                # 2) 配置缺失遇瞬态/空串且存在撤权需求 -> 同样抛 RuntimeError
                cfg_path.unlink()
                for bad_state in ('activating', ''):
                    with mock.patch.object(portal, '_systemd_state', return_value=bad_state):
                        with self.assertRaises(RuntimeError, msg=f'{label} 缺配置+瞬态 {bad_state!r} 必须抛错'):
                            sync_fn(root, revoke_snap, force_ids=('bob',))

                # 3) 确定未运行态（inactive）写盘 restart=False -> 记录待重启；
                #    随后变为 active 即使盘面 users == wanted 仍必须补重启，且重启失败不清除标记，成功后才清除
                write_disk({'alice': {}, 'bob': {}})
                applied_records = []

                def real_disk_apply(cfg, p, restart=True, fail_restart=False):
                    applied_records.append(restart)
                    if fail_restart and restart:
                        raise RuntimeError('simulated restart failure')
                    Path(p).write_text(json.dumps(cfg), encoding='utf-8')

                with mock.patch.object(portal, '_systemd_state', return_value='inactive'):
                    self.assertTrue(sync_fn(root, revoke_snap, apply=real_disk_apply))
                self.assertEqual(applied_records, [False], f'{label} inactive 态只能写盘不拉起服务')

                # 转为 active 但重启失败 -> 抛错且不得清除待重启标记
                with mock.patch.object(portal, '_systemd_state', return_value='active'):
                    with self.assertRaises(RuntimeError):
                        sync_fn(root, revoke_snap, apply=lambda cfg, p, restart=True: real_disk_apply(cfg, p, restart, fail_restart=True))
                self.assertEqual(applied_records, [False, True])

                # 再次 active 重试（盘面已是 wanted，无变更）-> 仍须执行一次 restart=True 并清除标记
                with mock.patch.object(portal, '_systemd_state', return_value='active'):
                    self.assertTrue(sync_fn(root, revoke_snap, apply=real_disk_apply))
                self.assertEqual(applied_records, [False, True, True])

                # 确认重启成功后再次同步（无变更、无 force_ids）-> 恢复 noop 不再无谓重启
                with mock.patch.object(portal, '_systemd_state', return_value='active'):
                    self.assertFalse(sync_fn(root, revoke_snap, apply=real_disk_apply))
                self.assertEqual(applied_records, [False, True, True])

                # 4) 盘面一致但 force_ids 非空 -> 活跃态必须强制重启踢断旧长连接
                with mock.patch.object(portal, '_systemd_state', return_value='active'):
                    self.assertTrue(sync_fn(root, revoke_snap, apply=real_disk_apply, force_ids=('bob',)))
                self.assertEqual(applied_records, [False, True, True, True])

    # ------------------------------------------------------------------ #79-3
    def test_79_03_xray_transaction_and_five_protocols_plus_reality_online_foreign_unit_guard(self):
        """#79-3：apply_xray_config_transaction、Xray 三协议及 reality-online、AnyTLS/TUIC 启停遇宿主机第三方单元均拦截返 409。"""
        # 1) apply_xray_config_transaction：第三方 xray.service 存在时零 systemctl、零文件改写
        with tempfile.TemporaryDirectory(prefix='hy2-b79-xtx-') as td:
            xp = Path(td) / 'xray.json'
            orig_bytes = b'{"inbounds": [], "outbounds": []}'
            xp.write_bytes(orig_bytes)
            sub_calls = []
            with mock.patch.object(portal, 'xray_unit_foreign', return_value=True), \
                 mock.patch.object(portal.subprocess, 'run', side_effect=lambda *a, **k: sub_calls.append(a)):
                with self.assertRaises(portal._ForeignUnitError):
                    portal.apply_xray_config_transaction({'inbounds': [{'tag': 'x'}]}, config_path=str(xp))
            self.assertEqual(sub_calls, [], '检测到第三方 xray.service 时绝不得调用任何 systemctl 或校验命令')
            self.assertEqual(xp.read_bytes(), orig_bytes, '检测到第三方 xray.service 时绝不得改写 xray.json')

        # 2) Xray 协议管理与 reality-online 在第三方 xray.service 下全部返回 409 且零写操作
        with tempfile.TemporaryDirectory(prefix='hy2-b79-xproto-') as td:
            root = Path(td)
            xp = root / 'xray.json'
            xp.write_text(json.dumps({
                'inbounds': [
                    {'tag': portal.REALITY_INBOUND_TAG, 'port': 2053, 'protocol': 'vless', 'settings': {'clients': []}},
                    {'tag': portal.VMESS_INBOUND_TAG, 'port': 2087, 'protocol': 'vmess', 'settings': {'clients': []}},
                    {'tag': portal.VLESSENC_INBOUND_TAG, 'port': 2088, 'protocol': 'vless', 'settings': {'clients': []}},
                ],
                'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
            }), encoding='utf-8')
            (root / 'usage-meter-config.json').write_text(
                json.dumps({'reality': {'binary': '/usr/local/bin/xray', 'address': '127.0.0.1:19997'}}),
                encoding='utf-8',
            )
            fake_bin = root / 'xray'
            fake_bin.write_text('bin', encoding='utf-8')
            sub_calls = []
            state = {
                'users': {},
                'reality_config': {'enabled': True, 'port': 2053},
                'vmess_config': {'enabled': True, 'port': 2087},
                'vlessenc_config': {'enabled': True, 'port': 2088},
            }

            def fake_path(p):
                s = str(p)
                if s == '/etc/hysteria/xray.json':
                    return xp
                if s == '/usr/local/bin/xray':
                    return fake_bin
                return Path(p)

            base_ns = {
                'Path': fake_path,
                'portal_path': root / 'portal.json',
                'meta_path': root / 'client_meta.json',
                'data': state,
                'data_lock': threading.RLock(),
                'core_operation_lock': _DummyLockCtx(),
                'core_operation_file_lock': lambda *a, **k: _DummyLockCtx(),
                'reality_apply_lock': _DummyLockCtx(),
                'unit_suspended': lambda u: False,
                'xray_unit_foreign': lambda: True,
                'read_meta_file': lambda p: {'server_name': 'node.example.com', 'public_ip': '192.0.2.1'},
                'save_data': lambda: (_ for _ in ()).throw(AssertionError('第三方单元场景不得调用 save_data')),
                'regenerate_page': lambda: (_ for _ in ()).throw(AssertionError('第三方单元场景不得调用 regenerate_page')),
                'subprocess': SimpleNamespace(run=lambda *a, **k: sub_calls.append(a)),
            }

            class _PostH:
                def __init__(self, body_str):
                    raw = body_str.encode('utf-8')
                    self.headers = {'Content-Length': str(len(raw))}
                    self.rfile = io.BytesIO(raw)
                def is_authenticated(self): return True
                def _extend_deadline(self, seconds, heavy=False): return True
                def reply_json(self, st, body): return st, body
                def _vmess_certificate(self, domain, protocol='VMess'): return '/c.pem', '/k.pem', domain

            # _generate_and_apply_reality 直接拦截
            fn_gen, _ = _load_serve_fn('_generate_and_apply_reality', base_ns)
            with self.assertRaises(portal._ForeignUnitError):
                fn_gen(_PostH(''))

            # _apply_vmess_enable / _apply_vlessenc_enable 直接拦截
            fn_vm_en, _ = _load_serve_fn('_apply_vmess_enable', base_ns)
            with self.assertRaises(portal._ForeignUnitError):
                fn_vm_en(_PostH(''))
            fn_vl_en, _ = _load_serve_fn('_apply_vlessenc_enable', base_ns)
            with self.assertRaises(portal._ForeignUnitError):
                fn_vl_en(_PostH(''))

            # manage-reality (disable / enable / reset) 全部 409
            fn_mr, _ = _load_serve_fn('_h_post_manage_reality', base_ns)
            for act in ('disable', 'reset'):
                st, body = fn_mr(_PostH(f'action={act}'), '/tok/')
                self.assertEqual(st, 409, f'manage-reality action={act} 应返 409: {body}')
            # enable 分支：先清空 xray.json 入站，确保走入 enable 锁内校验
            xp_empty = root / 'xray_empty.json'
            xp_empty.write_text(json.dumps({'inbounds': [], 'outbounds': []}), encoding='utf-8')
            en_ns = dict(base_ns, Path=lambda p: xp_empty if str(p) == '/etc/hysteria/xray.json' else fake_path(p))
            fn_mr_en, _ = _load_serve_fn('_h_post_manage_reality', en_ns)
            st_re, body_re = fn_mr_en(_PostH('action=enable'), '/tok/')
            self.assertEqual(st_re, 409, f'manage-reality action=enable 应返 409: {body_re}')

            # manage-vmess (disable / enable) 全部 409
            fn_mvm, _ = _load_serve_fn('_h_post_manage_vmess', base_ns)
            st_vd, body_vd = fn_mvm(_PostH('action=disable'), '/tok/')
            self.assertEqual(st_vd, 409, f'manage-vmess disable 应返 409: {body_vd}')
            h_ve = _PostH('action=enable')
            h_ve._apply_vmess_enable = lambda: fn_vm_en(h_ve)
            st_ve, body_ve = fn_mvm(h_ve, '/tok/')
            self.assertEqual(st_ve, 409, f'manage-vmess enable 应返 409: {body_ve}')

            # manage-vlessenc (disable / enable) 全部 409
            fn_mvl, _ = _load_serve_fn('_h_post_manage_vlessenc', base_ns)
            st_ld, body_ld = fn_mvl(_PostH('action=disable'), '/tok/')
            self.assertEqual(st_ld, 409, f'manage-vlessenc disable 应返 409: {body_ld}')
            h_le = _PostH('action=enable')
            h_le._apply_vlessenc_enable = lambda: fn_vl_en(h_le)
            st_le, body_le = fn_mvl(h_le, '/tok/')
            self.assertEqual(st_le, 409, f'manage-vlessenc enable 应返 409: {body_le}')

            # do-upgrade target=reality-online 返回 409
            fn_up, _ = _load_serve_fn('_h_post_do_upgrade_impl', base_ns)
            st_ro, body_ro = fn_up(_PostH('target=reality-online'), '/tok/')
            self.assertEqual(st_ro, 409, f'reality-online 应返 409: {body_ro}')
            self.assertEqual(sub_calls, [], '第三方 xray.service 场景下绝不得触发任何子进程调用')

        # 3) sing-box 协议管理（AnyTLS / TUIC 启停）遇 singbox_unit_foreign() 返回 True 均返 409 且零停服/覆写
        with tempfile.TemporaryDirectory(prefix='hy2-b79-sbproto-') as td:
            root = Path(td)
            (root / 'anytls.json').write_text('{"inbounds":[]}', encoding='utf-8')
            (root / 'tuic.json').write_text('{"inbounds":[]}', encoding='utf-8')
            sub_calls = []
            sb_ns = {
                'portal_path': root / 'portal.json',
                'meta_path': root / 'client_meta.json',
                'data': {
                    'users': {},
                    'anytls_config': {'enabled': True, 'port': 2096},
                    'tuic_config': {'enabled': True, 'port': 44300},
                },
                'data_lock': threading.RLock(),
                'core_operation_lock': _DummyLockCtx(),
                'core_operation_file_lock': lambda *a, **k: _DummyLockCtx(),
                'anytls_apply_lock': _DummyLockCtx(),
                'tuic_apply_lock': _DummyLockCtx(),
                'unit_suspended': lambda u: False,
                'singbox_unit_foreign': lambda: True,
                '_singbox_version': lambda: (1, 14, 0),
                '_active_anytls_config': lambda: {'enabled': True, 'port': 2096},
                '_active_tuic_config': lambda: {'enabled': True, 'port': 44300},
                'read_meta_file': lambda p: {'server_name': 'node.example.com'},
                'save_data': lambda: (_ for _ in ()).throw(AssertionError('第三方 sing-box 场景不得写盘')),
                'regenerate_page': lambda: None,
                'subprocess': SimpleNamespace(run=lambda *a, **k: sub_calls.append(a)),
            }

            class _SbH:
                def __init__(self, body_str):
                    raw = body_str.encode('utf-8')
                    self.headers = {'Content-Length': str(len(raw))}
                    self.rfile = io.BytesIO(raw)
                def is_authenticated(self): return True
                def _extend_deadline(self, seconds, heavy=False): return True
                def reply_json(self, st, body): return st, body
                def _vmess_certificate(self, domain, protocol='AnyTLS'): return '/c.pem', '/k.pem', domain

            fn_ae, _ = _load_serve_fn('_apply_anytls_enable', sb_ns)
            fn_ma, _ = _load_serve_fn('_h_post_manage_anytls', sb_ns)
            fn_te, _ = _load_serve_fn('_apply_tuic_enable', sb_ns)
            fn_mt, _ = _load_serve_fn('_h_post_manage_tuic', sb_ns)

            with self.assertRaises(portal._ForeignUnitError):
                fn_ae(_SbH(''))
            with self.assertRaises(portal._ForeignUnitError):
                fn_te(_SbH(''))

            for act in ('enable', 'disable'):
                h_a = _SbH(f'action={act}')
                h_a._apply_anytls_enable = lambda: fn_ae(h_a)
                st_a, body_a = fn_ma(h_a, '/tok/')
                self.assertEqual(st_a, 409, f'manage-anytls {act} 应返 409: {body_a}')

                h_t = _SbH(f'action={act}')
                h_t._apply_tuic_enable = lambda: fn_te(h_t)
                st_t, body_t = fn_mt(h_t, '/tok/')
                self.assertEqual(st_t, 409, f'manage-tuic {act} 应返 409: {body_t}')

            self.assertEqual(sub_calls, [], '检测到第三方 sing-box 单元绝不得调用 systemctl disable --now 或 daemon-reload')

    # ------------------------------------------------------------------ #79-4
    def test_79_04_restored_access_clears_pending_revocations_and_protects_password_kicks(self):
        """#79-4：恢复准入安全清理 _pending_revocations（无空键），且严防改密踢败后借续费/启用跳过旧密码踢断。"""
        # 1) pending_password_kicks 健壮读取
        for bad in (None, 123, 'abc', {'a': 1}):
            self.assertEqual(portal.pending_password_kicks({'_pending_password_kicks': bad}), set())
        self.assertEqual(
            portal.pending_password_kicks({'_pending_password_kicks': ['alice', 'bad;id', 7, 'bob']}),
            {'alice', 'bob'},
        )

        now_ts = int(time.time())

        def make_api_runner(state, kick_ok=True, sync_ok=True):
            saves = []
            ns = {
                'data': state,
                'data_lock': threading.RLock(),
                'ip_tracker': {},
                'speed_tracker': {},
                'global_ip_deny': {},
                'VALID_USER_ID_RE': portal.USER_ID_RE,
                'save_data': lambda: saves.append(copy.deepcopy(state)),
                'regenerate_page': lambda: None,
                'apply_access': lambda *a, **k: sync_ok,
                'portal_path': Path('/tmp/portal.json'),
                'meta_path': Path('/tmp/meta.json'),
                'read_meta_file': lambda p: {'public_ip': '192.0.2.1', 'server_name': 'n.example.com', 'listen_port': 443},
                '_active_reality_config': lambda: None,
                '_active_vmess_config': lambda: None,
                '_active_vlessenc_config': lambda: None,
                '_active_anytls_config': lambda: None,
                '_active_tuic_config': lambda: None,
                '_served_singbox_config': lambda c, s: None,
            }
            handle = _extract_api_post_fn(ns)

            def call(path, payload):
                raw = json.dumps(payload).encode('utf-8')
                h = SimpleNamespace(
                    path=path,
                    headers={'Content-Length': str(len(raw))},
                    rfile=io.BytesIO(raw),
                    verify_api_key=lambda: True,
                    check_rate_limit=lambda bucket='api': True,
                    _sync_reality_clients=lambda: sync_ok,
                    _kick_old_password_sessions=lambda uid: kick_ok,
                    reply=lambda st, b: (st, b),
                    reply_json=lambda st, obj: (st, obj),
                )
                return handle(h)

            return call, saves

        # 2) users/set_status(active=True)：停用入队后恢复启用 -> 清除 _pending_revocations 且无空键
        s1 = {
            'users': {'u1': {'password': 'pw1', 'status': 'disabled', 'expires_at': now_ts + 3600, 'limit_bytes': 0, 'used_bytes': 0}},
            '_pending_revocations': ['u1'],
        }
        call1, saves1 = make_api_runner(s1)
        st, body = call1('/api/v1/users/set_status', {'user_id': 'u1', 'active': True})
        self.assertEqual(st, 200, body)
        self.assertNotIn('_pending_revocations', s1, '恢复启用后应移除无用空 _pending_revocations 键')
        self.assertGreaterEqual(len(saves1), 2, '清理待撤销队列必须独立持久化落盘')

        # 若恢复 active=True 但账号已过期，user_access_allowed 为 False -> 绝不清理待撤销记录
        s1_exp = {
            'users': {'u1': {'password': 'pw1', 'status': 'disabled', 'expires_at': now_ts - 60, 'limit_bytes': 0, 'used_bytes': 0}},
            '_pending_revocations': ['u1'],
        }
        call1e, _ = make_api_runner(s1_exp)
        st, _ = call1e('/api/v1/users/set_status', {'user_id': 'u1', 'active': True})
        self.assertEqual(st, 200)
        self.assertEqual(s1_exp.get('_pending_revocations'), ['u1'], '已过期用户不得借 set_status(active=True) 清除待撤销记录')

        # 3) users/renew：过期用户续费恢复准入 -> 清理；手动停用用户续费 -> 仍不可准入，绝不清理
        s2 = {
            'users': {
                'u_exp': {'password': 'pw1', 'status': 'active', 'expires_at': now_ts - 60, 'limit_bytes': 0, 'used_bytes': 0},
                'u_dis': {'password': 'pw2', 'status': 'disabled', 'expires_at': now_ts - 60, 'limit_bytes': 0, 'used_bytes': 0},
            },
            '_pending_revocations': ['u_dis', 'u_exp'],
        }
        call2, _ = make_api_runner(s2)
        st, _ = call2('/api/v1/users/renew', {'user_id': 'u_exp', 'extend_days': 30})
        self.assertEqual(st, 200)
        self.assertEqual(s2.get('_pending_revocations'), ['u_dis'], '续费恢复准入应仅移除当前用户')
        st, _ = call2('/api/v1/users/renew', {'user_id': 'u_dis', 'extend_days': 30})
        self.assertEqual(st, 200)
        self.assertEqual(s2.get('_pending_revocations'), ['u_dis'], '已禁用用户续费不得清除待撤销队列')

        # 4) users/update（未改密）恢复准入 -> 清理 _pending_revocations
        s3 = {
            'users': {'u3': {'password': 'pw3', 'status': 'active', 'expires_at': now_ts - 10, 'limit_bytes': 0, 'used_bytes': 0}},
            '_pending_revocations': ['u3'],
        }
        call3, _ = make_api_runner(s3)
        st, _ = call3('/api/v1/users/update', {'user_id': 'u3', 'expires_at': now_ts + 86400})
        self.assertEqual(st, 200)
        self.assertNotIn('_pending_revocations', s3)

        # 5) 改密踢断失败 -> 同步写入 _pending_password_kicks -> 后续 renew / set_status / update 绝不能跳过旧密码踢断
        s4 = {
            'users': {'u4': {'password': 'old-pw', 'status': 'active', 'expires_at': now_ts + 3600, 'limit_bytes': 0, 'used_bytes': 0}},
        }
        call4_fail, _ = make_api_runner(s4, kick_ok=False, sync_ok=False)
        st, _ = call4_fail('/api/v1/users/update', {'user_id': 'u4', 'password': 'new-pw'})
        self.assertEqual(st, 503)
        self.assertEqual(s4.get('_pending_revocations'), ['u4'])
        self.assertEqual(s4.get('_pending_password_kicks'), ['u4'])

        # 尝试借续费、set_status(active=True)、update(ip_limit) 绕过 -> 均不得清除！
        call4_ok, _ = make_api_runner(s4, kick_ok=True, sync_ok=True)
        for path, payload in (
            ('/api/v1/users/renew', {'user_id': 'u4', 'extend_days': 10}),
            ('/api/v1/users/set_status', {'user_id': 'u4', 'active': True}),
            ('/api/v1/users/update', {'user_id': 'u4', 'ip_limit': 5}),
        ):
            st, _ = call4_ok(path, payload)
            self.assertEqual(st, 200)
            self.assertEqual(s4.get('_pending_revocations'), ['u4'], f'{path} 不得清除改密待踢用户')
            self.assertEqual(s4.get('_pending_password_kicks'), ['u4'], f'{path} 不得清除 _pending_password_kicks')

        # 6) apply_access 踢断成功后一并清理 _pending_revocations 与 _pending_password_kicks（无空键残留）
        apply_saves = []
        apply_fn, _ = _load_serve_fn('apply_access', {
            'data': s4,
            'data_lock': threading.RLock(),
            'access_apply_lock': threading.RLock(),
            'reality_apply_lock': threading.RLock(),
            'portal_path': Path('/tmp/portal.json'),
            'blocked_user_ids': lambda: frozenset(),
            'acquire_core_operation_lock': lambda: 88,
            'os': SimpleNamespace(close=lambda fd: None),
            'enforce_node_access': lambda *a, **k: True,
            'save_data': lambda: apply_saves.append(copy.deepcopy(s4)),
            '_log_ignored': lambda *a, **k: None,
            'last_enforced_blocked': None,
            'last_enforce_error': ('', 0.0),
        }, nonlocal_to_global=True)
        self.assertTrue(apply_fn())
        self.assertNotIn('_pending_revocations', s4)
        self.assertNotIn('_pending_password_kicks', s4)
        self.assertEqual(len(apply_saves), 1)

    # ------------------------------------------------------------------ #79-5
    @unittest.skipUnless(BASH_BIN, '需要 GNU Bash 环境')
    def test_79_05_reuse_existing_cert_config_inline_domains_and_atomic_validation(self):
        """#79-5：reuse_existing_cert_config 兼容行内 domains: [...] 列表，先校验后赋值，失败零污染全局变量。"""
        fn_reuse = _extract_shell_fn(INSTALL_SRC, 'reuse_existing_cert_config')
        fn_dom = _extract_shell_fn(INSTALL_SRC, 'is_valid_domain')
        fn_em = _extract_shell_fn(INSTALL_SRC, 'is_valid_email')

        py_posix = _to_posix(Path(sys.executable))
        jq_fallback = (
            'if ! command -v jq >/dev/null 2>&1; then\n'
            '  jq() {\n'
            '    local _expr="$2" _file="$3"\n'
            f'    "{py_posix}" -c "import json,sys; d=json.load(open(sys.argv[2],encoding=\'utf-8\')); e=sys.argv[1]; '
            'print(d.get(\'server_name\',\'\') if \'server_name\' in e else (d.get(\'cert_type\',\'\') if \'cert_type\' in e else (str(d[\'is_insecure\']).lower() if \'is_insecure\' in d else \'\')))" "$_expr" "$_file" 2>/dev/null\n'
            '  }\n'
            'fi'
        )
        with tempfile.TemporaryDirectory(prefix='hy2-b79-reuse-') as td:
            root = Path(td)

            def run_case(yaml_text, meta_obj=None, with_helpers=True):
                cfg = root / 'config.yaml'
                meta = root / 'client_meta.json'
                cfg.write_bytes(yaml_text.encode('utf-8'))
                if meta_obj is not None:
                    meta.write_text(json.dumps(meta_obj), encoding='utf-8')
                elif meta.exists():
                    meta.unlink()
                script = '\n'.join([
                    'set -uo pipefail',
                    'log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                    jq_fallback,
                    f'HY2_CONFIG="{_to_posix(cfg)}"',
                    f'HY2_META_FILE="{_to_posix(meta)}"',
                    'CERT_TYPE="INIT_TYPE"; SERVER_NAME=""; ACME_EMAIL=""; IS_INSECURE="INIT_INSEC"',
                    fn_dom if with_helpers else '',
                    fn_em if with_helpers else '',
                    fn_reuse,
                    'rc=0; reuse_existing_cert_config || rc=$?',
                    'printf "RC=%s|CT=%s|SN=%s|EM=%s|IN=%s\\n" "$rc" "$CERT_TYPE" "$SERVER_NAME" "$ACME_EMAIL" "$IS_INSECURE"',
                ]) + '\n'
                r = _run_bash(script)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                return r.stdout.strip().splitlines()[-1]

            # 1) 行内列表多种写法（无引号+多域名+注释、单引号、双引号+大写规范化）
            self.assertEqual(
                run_case("acme:\n  domains: [hy2.example.com, alt.example.com] # 主备域名\n  email: admin@example.com\n"),
                'RC=0|CT=acme|SN=hy2.example.com|EM=admin@example.com|IN=false',
            )
            self.assertEqual(
                run_case("acme:\n  domains: [ 'Node.Example.COM', 'b.example.com' ]\n  email: 'ops@example.com' # 邮箱\n", with_helpers=False),
                'RC=0|CT=acme|SN=node.example.com|EM=ops@example.com|IN=false',
            )
            self.assertEqual(
                run_case('acme:\n  domains: ["dual.example.com"]\n'),
                'RC=0|CT=acme|SN=dual.example.com|EM=|IN=false',
            )
            # 2) 空行内列表回退合法 client_meta.json
            self.assertEqual(
                run_case("acme:\n  domains: []\n  email: ok@example.com\n", meta_obj={'server_name': 'meta.example.com'}),
                'RC=0|CT=acme|SN=meta.example.com|EM=ok@example.com|IN=false',
            )
            # 3) 各类非法输入必须返回 1 且全局 CERT_TYPE/SERVER_NAME/ACME_EMAIL/IS_INSECURE 分毫不改
            bad_cases = [
                ("acme:\n  domains: []\n  email: ok@example.com\n", None),
                ("acme:\n  domains: [bad;id]\n  email: ok@example.com\n", None),
                ("acme:\n  domains: [1.2.3.4]\n  email: ok@example.com\n", None),
                ("acme:\n  domains: [valid.example.com]\n  email: -evil@example.com\n", None),
                ("acme:\n  domains: [valid.example.com]\n  email: not-an-email\n", None),
                ("acme:\n  domains: []\n", {'server_name': 'evil\nname.example.com'}),
            ]
            for bad_yaml, bad_meta in bad_cases:
                with self.subTest(bad_yaml=bad_yaml, bad_meta=bad_meta):
                    out = run_case(bad_yaml, meta_obj=bad_meta)
                    self.assertEqual(
                        out,
                        'RC=1|CT=INIT_TYPE|SN=|EM=|IN=INIT_INSEC',
                        f'非法配置必须拒绝且严禁污染全局变量，实际: {out}',
                    )

    # ------------------------------------------------------------------ #79-6
    @unittest.skipUnless(BASH_BIN, '需要 GNU Bash 环境')
    def test_79_06_cert_reload_hook_managed_ownership_suspend_guard_and_uninstall(self):
        """#79-6：两处 --reloadcmd 收敛至托管重载脚本 /usr/local/bin/hy2-cert-reload.sh，按停用与单元归属精准重载且卸载安全清理。"""
        fn_ng = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_nginx')
        fn_dns = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_dns_api')
        fn_hook = _extract_shell_fn(INSTALL_SRC, 'hy2_install_cert_reload_hook')
        fn_uninst = _extract_shell_fn(INSTALL_SRC, 'uninstall_all')

        for name, body in (('setup_cert_via_nginx', fn_ng), ('setup_cert_via_dns_api', fn_dns)):
            self.assertNotIn('--reloadcmd "systemctl try-restart hysteria-server xray hy2-anytls hy2-tuic gost"', body,
                             f'{name} 禁止再使用无条件裸重启 --reloadcmd')
            self.assertIn('--reloadcmd "/usr/local/bin/hy2-cert-reload.sh"', body)
            self.assertIn('hy2_install_cert_reload_hook', body)

        with tempfile.TemporaryDirectory(prefix='hy2-b79-reload-') as td:
            root = Path(td)
            hook_path = root / 'bin' / 'hy2-cert-reload.sh'
            # 1) 原子安装重载脚本并验证唯一标记与权限
            r_inst = _run_bash(
                'set -euo pipefail\n'
                'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                + fn_hook + '\n'
                + f'hy2_install_cert_reload_hook "{_to_posix(hook_path)}"\n'
            )
            self.assertEqual(r_inst.returncode, 0, r_inst.stdout + r_inst.stderr)
            self.assertTrue(hook_path.is_file())
            hook_text = hook_path.read_text(encoding='utf-8')
            self.assertIn('# managed by hysteria2-installer (hy2-cert-reload)', hook_text)
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(hook_path.stat().st_mode), 0o755)
                # 软链目标必须拒写
                decoy = root / 'decoy-hook.sh'
                decoy.write_text('# untouched\n', encoding='utf-8')
                sym_hook = root / 'bin' / 'sym-reload.sh'
                os.symlink(decoy, sym_hook)
                r_sym = _run_bash(
                    'set -uo pipefail\n'
                    'log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                    + fn_hook + '\n'
                    + f'hy2_install_cert_reload_hook "{_to_posix(sym_hook)}"\n'
                )
                self.assertNotEqual(r_sym.returncode, 0, '目标为符号链接时必须拒写')
                self.assertEqual(decoy.read_text(encoding='utf-8'), '# untouched\n')

            # 2) 真 Bash 沙盒运行重载脚本：验证第三方单元隔离与整机停用熔断
            cfg_dir = root / 'etc_hy2'
            unit_dir = root / 'etc_systemd'
            stub_bin = root / 'stub_bin'
            for d in (cfg_dir, unit_dir, stub_bin):
                d.mkdir(parents=True)
            sys_log = root / 'systemctl.log'
            (stub_bin / 'systemctl').write_bytes((
                '#!/usr/bin/env bash\n'
                f'printf "%s\\n" "$*" >> "{_to_posix(sys_log)}"\n'
                'exit 0\n'
            ).encode('utf-8'))
            (stub_bin / 'systemctl').chmod(0o755)

            relocated_hook = root / 'bin' / 'run-reload.sh'
            relocated_hook.write_bytes(
                hook_text
                .replace('CFG_DIR="/etc/hysteria"', f'CFG_DIR="{_to_posix(cfg_dir)}"')
                .replace('UNIT_DIR="/etc/systemd/system"', f'UNIT_DIR="{_to_posix(unit_dir)}"')
                .encode('utf-8')
            )
            relocated_hook.chmod(0o755)
            py_posix = _to_posix(Path(sys.executable))

            def run_hook():
                if sys_log.exists():
                    sys_log.unlink()
                r = _run_bash(
                    f'PATH="{_to_posix(stub_bin)}:$PATH"\n'
                    f'python3() {{ "{py_posix}" "$@"; }}\n'
                    'export -f python3\n'
                    f'bash "{_to_posix(relocated_hook)}"\n'
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                return sys_log.read_text(encoding='utf-8').splitlines() if sys_log.exists() else []

            # 2a) 第三方 xray.service + 无标记第三方 gost.service + 托管 hy2-anytls.service + 托管 hy2-tuic.service
            (cfg_dir / 'portal.json').write_text(json.dumps({'traffic_suspend': {'suspended': False}}), encoding='utf-8')
            (unit_dir / 'xray.service').write_text('[Service]\nExecStart=/usr/local/bin/xray run -c /opt/thirdparty/config.json\n', encoding='utf-8')
            (unit_dir / 'gost.service').write_text('[Service]\nExecStart=/usr/local/bin/gost -C /etc/gost/other.yml\n', encoding='utf-8')
            (unit_dir / 'hy2-anytls.service').write_text('[Service]\nExecStart=/usr/local/bin/sing-box run -c /etc/hysteria/anytls.json\n', encoding='utf-8')
            (unit_dir / 'hy2-tuic.service').write_text('[Service]\nExecStart=/usr/local/bin/sing-box run -c /etc/hysteria/tuic.json\n', encoding='utf-8')
            calls_mixed = run_hook()
            self.assertEqual(calls_mixed, [
                'try-restart hysteria-server',
                'try-restart hy2-anytls',
                'try-restart hy2-tuic',
            ], f'仅托管单元允许触发 try-restart，第三方 xray/gost 必须零触发，实际: {calls_mixed}')

            # 2b) 全部切换为托管单元（含 .hy2-gost-owned）-> 五项均触发
            (unit_dir / 'xray.service').write_text('[Service]\nExecStart=/usr/local/bin/xray run -c /etc/hysteria/xray.json\n', encoding='utf-8')
            (unit_dir / 'gost.service').write_text('[Service]\nExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s\n', encoding='utf-8')
            (cfg_dir / '.hy2-gost-owned').write_text('', encoding='utf-8')
            calls_owned = run_hook()
            self.assertEqual(calls_owned, [
                'try-restart hysteria-server',
                'try-restart xray',
                'try-restart hy2-anytls',
                'try-restart hy2-tuic',
                'try-restart gost',
            ])

            # 2c) 整机流量停用态（suspended=true）与损坏 portal.json（故障关闭）-> 零服务重启
            for susp_payload in (json.dumps({'traffic_suspend': {'suspended': True}}), '{corrupt-json'):
                (cfg_dir / 'portal.json').write_text(susp_payload, encoding='utf-8')
                calls_susp = run_hook()
                self.assertEqual(calls_susp, [], f'停用或损坏状态 {susp_payload!r} 下绝不得重启任何服务: {calls_susp}')

            # 3) uninstall_all 清理段：有唯一托管标记才删除，无标记用户脚本完整保留
            m_clean = re.search(
                r'        # 证书续期托管重载脚本：.*?\n        fi\n',
                fn_uninst,
                re.S,
            )
            self.assertIsNotNone(m_clean, 'uninstall_all 缺少 hy2-cert-reload.sh 归属清理段')
            clean_blk = m_clean.group(0)
            owned_f = root / 'owned-reload.sh'
            owned_f.write_text('#!/usr/bin/env bash\n# managed by hysteria2-installer (hy2-cert-reload)\n', encoding='utf-8')
            foreign_f = root / 'foreign-reload.sh'
            foreign_f.write_text('#!/usr/bin/env bash\n# user custom script\n', encoding='utf-8')

            for target_f, expect_exists in ((owned_f, False), (foreign_f, True)):
                r_cl = _run_bash(
                    'set -euo pipefail\n'
                    'run_clean() {\n' + clean_blk.replace('/usr/local/bin/hy2-cert-reload.sh', _to_posix(target_f)) + '}\nrun_clean\n'
                )
                self.assertEqual(r_cl.returncode, 0, r_cl.stderr)
                self.assertEqual(target_f.exists(), expect_exists, f'清理结果不符: {target_f.name}')

    # ------------------------------------------------------------------ #79-7
    @unittest.skipUnless(BASH_BIN, '需要 GNU Bash 环境')
    def test_79_07_caddy_site_header_matching_scrub_extraction_and_rollback_restart(self):
        """#79-7：既有 Caddy 站点头兼容协议/端口/多域名/大小写防重复追加，scrub_caddy_identity 保真提取，超时回滚补 restart 兜底。"""
        fn_caddy = _extract_shell_fn(INSTALL_SRC, 'setup_cert_via_existing_caddy')
        fn_scrub = _extract_shell_fn(INSTALL_SRC, 'scrub_caddy_identity')
        fn_decoy = _extract_shell_fn(INSTALL_SRC, 'caddy_decoy_directives')

        with tempfile.TemporaryDirectory(prefix='hy2-b79-caddy-') as td:
            root = Path(td)
            # 1) setup_cert_via_existing_caddy：多种站点头形式不重复追加，注释行域名正常追加
            cf = root / 'Caddyfile'
            initial_cf = (
                '# commented.example.com {\n'
                'https://Hy2.Example.COM {\n\trespond "ok"\n}\n'
                'http://plain.example.org {\n\trespond "ok"\n}\n'
                'port.example.net:443 {\n\trespond "ok"\n}\n'
                'a.org, b.org {\n\trespond "ok"\n}\n'
                'c.org d.org {\n\trespond "ok"\n}\n'
            )
            cf.write_text(initial_cf, encoding='utf-8', newline='\n')
            patched_caddy = fn_caddy.replace('/etc/caddy/Caddyfile', _to_posix(cf))

            # 所有已存在形式均不应追加任何新块
            script_idem = '\n'.join([
                'set -uo pipefail',
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                'caddy() { return 0; }',
                'systemctl() { return 0; }',
                'curl() { return 0; }',
                'sleep() { return 0; }',
                'n_call=0; find_cert_in_webserver() { n_call=$((n_call+1)); [ "$n_call" -ge 2 ]; }',
                fn_decoy,
                patched_caddy,
                'for d in hy2.example.com plain.example.org port.example.net b.org d.org; do',
                '  n_call=0; setup_cert_via_existing_caddy "$d" || exit 11',
                'done',
            ]) + '\n'
            r_idem = _run_bash(script_idem)
            self.assertEqual(r_idem.returncode, 0, r_idem.stdout + r_idem.stderr)
            self.assertEqual(cf.read_text(encoding='utf-8'), initial_cf, '已有多种形式站点头绝不得重复追加')

            # 注释中的域名应正常追加
            script_cmt = '\n'.join([
                'set -uo pipefail',
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                'caddy() { return 0; }',
                'systemctl() { return 0; }',
                'curl() { return 0; }',
                'sleep() { return 0; }',
                'n_call=0; find_cert_in_webserver() { n_call=$((n_call+1)); [ "$n_call" -ge 2 ]; }',
                fn_decoy,
                patched_caddy,
                'setup_cert_via_existing_caddy "commented.example.com"',
            ]) + '\n'
            r_cmt = _run_bash(script_cmt)
            self.assertEqual(r_cmt.returncode, 0, r_cmt.stdout + r_cmt.stderr)
            self.assertIn('\ncommented.example.com {\n', cf.read_text(encoding='utf-8'))

            # 2) 超时回滚段 reload 失败时必须触发 restart 兜底
            cf_rb = root / 'Caddyfile_rb'
            cf_rb.write_text('base.example.com {\n\trespond "ok"\n}\n', encoding='utf-8', newline='\n')
            sys_log = root / 'caddy_sys.log'
            patched_rb = fn_caddy.replace('/etc/caddy/Caddyfile', _to_posix(cf_rb))
            script_rb = '\n'.join([
                'set -uo pipefail',
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { :; }',
                'caddy() { return 0; }',
                'curl() { return 0; }',
                'sleep() { return 0; }',
                'find_cert_in_webserver() { return 1; }',
                f'systemctl() {{ printf "%s\\n" "$*" >> "{_to_posix(sys_log)}"; [[ "$1" == "reload" ]] && return 1; return 0; }}',
                fn_decoy,
                patched_rb,
                'rc=0; setup_cert_via_existing_caddy "timeout.example.com" || rc=$?',
                'echo "RC=$rc"',
            ]) + '\n'
            r_rb = _run_bash(script_rb)
            self.assertIn('RC=1', r_rb.stdout)
            calls = sys_log.read_text(encoding='utf-8').splitlines()
            # 第一次应用（reload 失败 -> restart）+ 回滚（reload 失败 -> restart），共两次 restart caddy
            self.assertGreaterEqual(calls.count('restart caddy'), 2, f'超时回滚段 reload 失败必须兜底 restart caddy: {calls}')
            self.assertEqual(cf_rb.read_text(encoding='utf-8'), 'base.example.com {\n\trespond "ok"\n}\n')

            # 3) scrub_caddy_identity：前导空白、协议前缀、端口后缀、多域名首项与子块指令共存时正确提取域名不退化 localhost
            cf_scrub = root / 'Caddyfile_scrub'
            cf_scrub.write_text(
                '  https://Hy2.Example.COM { # 注释\n'
                '\ttls {\n\t\tprotocols tls1.3\n\t}\n'
                '\trespond "hy2 cert holder" 200\n'
                '}\n'
                'example.net:443 {\n'
                '\trespond "hy2 cert holder" 200\n'
                '}\n'
                'a.org, b.org {\n'
                '\trespond "hy2 cert holder" 200\n'
                '}\n',
                encoding='utf-8',
                newline='\n',
            )
            patched_scrub = fn_scrub.replace('/etc/caddy/Caddyfile', _to_posix(cf_scrub))
            r_sc = _run_bash('\n'.join([
                'set -euo pipefail',
                'log_err() { printf "ERR:%s\\n" "$*" >&2; }',
                'log_warn() { :; }; log_info() { :; }',
                'caddy() { return 0; }',
                'systemctl() { return 0; }',
                fn_decoy,
                patched_scrub,
                'scrub_caddy_identity',
            ]) + '\n')
            self.assertEqual(r_sc.returncode, 0, r_sc.stdout + r_sc.stderr)
            out_cf = cf_scrub.read_text(encoding='utf-8')
            self.assertNotIn('hy2 cert holder', out_cf)
            self.assertNotIn('<title>localhost</title>', out_cf, '站点头域名不得退化为 localhost')
            self.assertNotIn('<title>tls</title>', out_cf, '子块指令不得覆盖外层站点域名')
            self.assertIn('<title>Hy2.Example.COM</title>', out_cf)
            self.assertIn('<title>example.net</title>', out_cf)
            self.assertIn('<title>a.org</title>', out_cf)

    # ------------------------------------------------------------------ #79-8
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 运行时')
    def test_79_08_portal_assets_bbr_mutex_confirm_guard_409_refresh_and_disabled_fidelity(self):
        """#79-8：.btn-apply-bbr 确认防重入、共享互斥锁全按钮、成功与 409 刷新后保真禁用态、未刷新按快照还原。"""
        script = portal_assets.SCRIPT
        fn_bbr_status = _extract_js_fn(script, 'checkBbrStatus')
        b_start = script.index('let bbrApplyBusy = false;')
        b_end = script.index('// 重启后等门户真正恢复再刷新', b_start)
        bbr_handler_src = script[b_start:b_end]

        js = f'''
const assert = require('assert');
let portalSessionExpired = false;
const toasts = [];
const alerts = [];
const location = {{ pathname: '/tok/' }};
const bbrBadge = {{ textContent: '', style: {{}} }};
const bbrCurrentText = {{ textContent: '' }};
const bbrQdiscText = {{ textContent: '' }};
const bbrKernelText = {{ textContent: '' }};
const bbrRebootTip = null;
const btnRebootServer = null;
function showToast(m, t) {{ toasts.push([m, t]); }}
function alert(m) {{ alerts.push(String(m)); }}
function markStatusUnknown() {{}}
function markBbrFailed() {{}}

function mkBtn(ver, disabled) {{
  return {{
    dataset: {{ version: ver }},
    disabled,
    title: '',
    textContent: '开启 ' + ver,
    _fn: null,
    getAttribute(k) {{ return k === 'data-version' ? ver : null; }},
    addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }},
  }};
}}
const b1 = mkBtn('v1', false);
const b2 = mkBtn('v2', false);
const b3 = mkBtn('v3', true); // 内核不支持，初始禁用
const btns = [b1, b2, b3];
const document = {{
  querySelectorAll(sel) {{ return sel === '.btn-apply-bbr' ? btns : []; }},
}};

const confirmResolvers = [];
function showConfirm() {{ return new Promise(r => confirmResolvers.push(r)); }}

let postMode = 'ok';
let statusMode = 'ok_only_v1';
let postCount = 0;
let statusCount = 0;
let postDeferred = null;
async function fetch(url, opts) {{
  if (url.endsWith('set-bbr')) {{
    postCount++;
    if (postDeferred) {{
      await postDeferred;
    }}
    if (postMode === 'ok') return {{ ok: true, status: 200, json: async () => ({{ ok: true, message: 'OK' }}) }};
    if (postMode === '409') return {{ ok: false, status: 409, json: async () => ({{ ok: false, error: 'busy' }}) }};
    if (postMode === '500') return {{ ok: false, status: 500, json: async () => ({{ ok: false, error: 'err' }}) }};
    if (postMode === '401') return {{ ok: false, status: 401, json: async () => ({{ ok: false }}) }};
  }}
  if (url.endsWith('bbr-status')) {{
    statusCount++;
    if (statusMode === 'fail') return {{ ok: false, status: 500, json: async () => ({{ ok: false }}) }};
    if (statusMode === 'ok_only_v1') {{
      return {{ ok: true, status: 200, json: async () => ({{ ok: true, available: ['bbr'], current: 'bbr', configured: 'bbr', qdisc: 'fq', kernel: '6.1' }}) }};
    }}
    if (statusMode === 'ok_v1_v2') {{
      return {{ ok: true, status: 200, json: async () => ({{ ok: true, available: ['bbr', 'bbr2'], current: 'bbr', configured: 'bbr', qdisc: 'fq', kernel: '6.1' }}) }};
    }}
  }}
  throw new Error('unexpected url: ' + url);
}}

{fn_bbr_status}
{bbr_handler_src}

(async () => {{
  // 场景 1：确认弹窗期间再次点击同一或另一 BBR 按钮 -> 仅弹 1 次确认框
  const p1 = b1._fn();
  const p2 = b2._fn();
  assert.strictEqual(confirmResolvers.length, 1, '确认弹窗期间不得弹出第二个确认框');
  // 准备挂起 POST 以检验请求期跨按钮锁死与互斥
  let releasePost;
  postDeferred = new Promise(r => {{ releasePost = r; }});
  confirmResolvers.shift()(true);
  await new Promise(r => setImmediate(r));
  assert.strictEqual(b1.disabled, true, '请求期间 b1 必须禁用');
  assert.strictEqual(b2.disabled, true, '请求期间 b2 必须被共享互斥锁定');
  assert.strictEqual(b3.disabled, true, '请求期间 b3 保持禁用');
  // 正在请求期间点击其他按钮不得发第二个 POST
  await b2._fn();
  assert.strictEqual(postCount, 1);
  releasePost();
  postDeferred = null;
  await Promise.all([p1, p2]);
  // checkBbrStatus 仅返回 available=['bbr'] -> b1 启用、b2/b3 必须严格保持禁用（绝不被 finally 解禁！）
  assert.strictEqual(b1.textContent, '开启 v1');
  assert.strictEqual(b1.disabled, false);
  assert.strictEqual(b2.disabled, true, 'checkBbrStatus 禁用掉的 b2 绝不得被 finally 覆写为 false');
  assert.strictEqual(b3.disabled, true, '不支持的 b3 绝不得被 finally 覆写为 false');

  // 场景 2：409（非 401）必须触发 checkBbrStatus() 并保持刷新后的禁用态（此时返回 v1+v2 可用）
  statusCount = 0;
  postMode = '409';
  statusMode = 'ok_v1_v2';
  const p409 = b1._fn();
  confirmResolvers.shift()(true);
  await p409;
  assert.strictEqual(statusCount, 1, '遇 409 必须调用一次 checkBbrStatus() 同步可用算法');
  assert.strictEqual(b1.disabled, false);
  assert.strictEqual(b2.disabled, false, '409 刷新后可用算法 b2 应同步解锁');
  assert.strictEqual(b3.disabled, true, '409 刷新后不支持的 b3 保持禁用');

  // 场景 3：500 未触发刷新 -> 按原禁用态快照精确还原（b1=false, b2=false, b3=true）
  statusCount = 0;
  postMode = '500';
  const p500 = b2._fn();
  confirmResolvers.shift()(true);
  await p500;
  assert.strictEqual(statusCount, 0);
  assert.strictEqual(b1.disabled, false);
  assert.strictEqual(b2.disabled, false);
  assert.strictEqual(b3.disabled, true, '失败回退时原本禁用的 b3 必须保持禁用');
  assert.strictEqual(b2.textContent, '开启 v2');

  // 场景 4：200 成功但 checkBbrStatus 自身刷新失败 -> 按原快照还原，不把所有按钮锁死
  postMode = 'ok';
  statusMode = 'fail';
  const pFailSt = b1._fn();
  confirmResolvers.shift()(true);
  await pFailSt;
  assert.strictEqual(b1.disabled, false, '状态刷新失败时应按快照恢复 b1');
  assert.strictEqual(b2.disabled, false, '状态刷新失败时应按快照恢复 b2');
  assert.strictEqual(b3.disabled, true, '状态刷新失败时 b3 保持原禁用态');

  // 场景 5：401 不触发 checkBbrStatus 且按快照还原
  statusCount = 0;
  postMode = '401';
  const p401 = b1._fn();
  confirmResolvers.shift()(true);
  await p401;
  assert.strictEqual(portalSessionExpired, true);
  assert.strictEqual(statusCount, 0, '401 不得额外发起 checkBbrStatus');
  assert.strictEqual(b1.disabled, false);
  assert.strictEqual(b3.disabled, true);
  console.log('BBR_OK');
}})().catch(err => {{ console.error(err); process.exit(1); }});
'''
        res = _run_node(js)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn('BBR_OK', res.stdout)

    # ------------------------------------------------------------------ #79-9
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 运行时')
    def test_79_09_portal_assets_warp_toggle_keeps_disabled_during_status_refresh_and_restores_text(self):
        """#79-9：btnToggleWarp 先 await checkWarpStatus() 再恢复兜底文案，最后才解锁 disabled，杜绝弱网反向误切与文案卡死。"""
        script = portal_assets.SCRIPT
        t_start = script.index('\nif (btnToggleWarp) {\n') + 1
        t_end = script.index('\nif (btnInstallWarp) {', t_start)
        tog_src = script[t_start:t_end]

        js = f'''
const assert = require('assert');
let portalSessionExpired = false;
const location = {{ pathname: '/tok/' }};
const alerts = [];
function alert(m) {{ alerts.push(String(m)); }}

const btnToggleWarp = {{
  disabled: false,
  textContent: '已关闭 (点击开启)',
  className: 'toggle-btn off',
  classList: {{ contains(c) {{ return btnToggleWarp.className.split(' ').includes(c); }} }},
  _fn: null,
  addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }},
}};

const postActions = [];
let statusMode = 'deferred';
let releaseStatus = null;
let disabledDuringRefresh = null;

async function fetch(url, opts) {{
  postActions.push(opts.body);
  if (statusMode === '401') return {{ status: 401, ok: false, json: async () => ({{ ok: false }}) }};
  return {{ status: 200, ok: true, json: async () => ({{ ok: true }}) }};
}}

async function checkWarpStatus() {{
  disabledDuringRefresh = btnToggleWarp.disabled;
  if (statusMode === 'deferred') {{
    await new Promise(r => {{ releaseStatus = r; }});
    btnToggleWarp.textContent = '已开启 (点击关闭)';
    btnToggleWarp.className = 'toggle-btn on';
    return;
  }}
  if (statusMode === 'throw') {{
    throw new Error('status refresh boom');
  }}
}}

{tog_src}

(async () => {{
  // 场景 1：刷新期间按钮必须保持 disabled，弱网连点不得发出第二条反向请求
  const p1 = btnToggleWarp._fn();
  await new Promise(r => setImmediate(r));
  assert.strictEqual(disabledDuringRefresh, true, '进入 checkWarpStatus 时按钮必须仍处于禁用态');
  assert.strictEqual(btnToggleWarp.disabled, true, 'checkWarpStatus 完成前按钮必须保持禁用');
  await btnToggleWarp._fn();
  assert.deepStrictEqual(postActions, ['action=enable'], '弱网刷新期间二次点击不得发出重复或反向请求');
  releaseStatus();
  await p1;
  assert.strictEqual(btnToggleWarp.disabled, false, '刷新完成后才解锁按钮');
  assert.strictEqual(btnToggleWarp.textContent, '已开启 (点击关闭)');

  // 场景 2：checkWarpStatus 抛异常时仍须恢复 prevText 并解锁 disabled，不泄漏未捕获拒绝
  statusMode = 'throw';
  await btnToggleWarp._fn();
  assert.strictEqual(btnToggleWarp.textContent, '已开启 (点击关闭)', '刷新异常时文案不得永久卡死在 切换中...');
  assert.strictEqual(btnToggleWarp.disabled, false, '刷新异常时按钮必须恢复解锁');

  // 场景 3：401 路径不更新文案时恢复 prevText 并解锁
  statusMode = '401';
  await btnToggleWarp._fn();
  assert.strictEqual(portalSessionExpired, true);
  assert.strictEqual(btnToggleWarp.textContent, '已开启 (点击关闭)');
  assert.strictEqual(btnToggleWarp.disabled, false);
  console.log('WARP_TOG_OK');
}})().catch(err => {{ console.error(err); process.exit(1); }});
'''
        res = _run_node(js)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn('WARP_TOG_OK', res.stdout)

    # ------------------------------------------------------------------ #79-10
    @unittest.skipUnless(NODE_BIN, '需要 Node.js 运行时')
    def test_79_10_portal_assets_admin_copy_reentry_orig_timer_and_five_heavy_confirm_guards(self):
        """#79-10：管理页 [data-copy] 防重入/原文缓存/清旧定时器，以及五处重型按钮确认期 _confirming 守卫。"""
        script = portal_assets.SCRIPT
        # 1) 管理页 [data-copy] 行为验证
        c_start = script.index("document.querySelectorAll('[data-copy]').forEach(button => {")
        c_end = script.index('\n});\n', c_start) + 5
        copy_src = script[c_start:c_end]

        js_copy = f'''
const assert = require('assert');
let nextId = 0;
const timers = new Map();
const cleared = [];
globalThis.setTimeout = (fn) => {{ timers.set(++nextId, fn); return nextId; }};
globalThis.clearTimeout = (id) => {{ cleared.push(id); timers.delete(id); }};
let handler = null;
const button = {{ dataset: {{ copy: 'f' }}, textContent: '复制凭据', addEventListener(ev, fn) {{ if (ev === 'click') handler = fn; }} }};
const field = {{ value: 'SECRET-VAL' }};
const status = {{ textContent: '' }};
globalThis.document = {{
  querySelectorAll: sel => sel === '[data-copy]' ? [button] : [],
  getElementById: id => id === 'f' ? field : (id === 'copy-status' ? status : null),
  createElement: () => ({{ style: {{}}, value: '', select() {{}}, remove() {{}} }}),
  body: {{ appendChild() {{}} }},
  execCommand: () => false,
}};
let clipCalls = 0;
let releaseClip = null;
Object.defineProperty(globalThis, 'navigator', {{
  value: {{
    clipboard: {{
      writeText: () => {{
        clipCalls++;
        if (releaseClip === 'DEFER') return new Promise(r => {{ releaseClip = r; }});
        return Promise.resolve();
      }},
    }},
  }},
  configurable: true,
  writable: true,
}});

{copy_src}

(async () => {{
  // 1a) 异步剪贴板写入挂起期间连点被 copyBusy 防重入拦掉
  releaseClip = 'DEFER';
  const p1 = handler();
  const p2 = handler();
  assert.strictEqual(button.dataset.copyBusy, '1');
  assert.strictEqual(button.dataset.orig, '复制凭据');
  assert.strictEqual(clipCalls, 1, '异步复制期间第二次点击必须被 copyBusy 拦截');
  releaseClip();
  releaseClip = null;
  await Promise.all([p1, p2]);
  assert.strictEqual(button.dataset.copyBusy, undefined, '完成后必须清理 copyBusy');
  assert.strictEqual(button.textContent, '已复制 ✓');
  assert.strictEqual(status.textContent, '已复制到剪贴板 ✓');
  const firstTimer = button._restoreTimer;
  assert.ok(firstTimer, '必须登记恢复定时器句柄');

  // 1b) 1800ms 未到期（按钮显示 已复制 ✓）时再点一次：取消旧定时器、保留原 dataset.orig、最终精确恢复原文案
  await handler();
  assert.ok(cleared.includes(firstTimer), '再次复制必须 clearTimeout 清理旧定时器');
  assert.strictEqual(button.dataset.orig, '复制凭据', '原按钮文案绝不得被 已复制 ✓ 覆盖');
  assert.strictEqual(timers.size, 1, '同一按钮同时只应有一个活动恢复定时器');
  for (const fn of [...timers.values()]) fn();
  assert.strictEqual(button.textContent, '复制凭据', '定时器触发后必须恢复原始按钮文案');
  console.log('COPY_OK');
}})().catch(err => {{ console.error(err); process.exit(1); }});
'''
        r_cp = _run_node(js_copy)
        self.assertEqual(r_cp.returncode, 0, r_cp.stdout + r_cp.stderr)
        self.assertIn('COPY_OK', r_cp.stdout)

        # 2) 五处重型按钮确认期 _confirming 守卫实跑验证
        w_start = script.index('\nif (btnInstallWarp) {\n') + 1
        w_end = script.index('\nif (formAddWarpRule)', w_start)
        warp_btn_src = script[w_start:w_end]

        fn_inst_core = _extract_js_fn(script, 'installCore')
        fn_uninst_core = _extract_js_fn(script, 'uninstallCore')

        g_start = script.index('\nif (btnInstallGost) {\n') + 1
        g_end = script.index('\nasync function loadProxyServices()', g_start)
        gost_btn_src = script[g_start:g_end]

        a_start = script.index('\nif (btnDoInstallAwg) {\n') + 1
        a_end = script.index('\nif (btnAddAwgPeer)', a_start)
        awg_btn_src = script[a_start:a_end]

        # 确认全部保留原确认后 disabled 复核锚点
        self.assertIn('if (!confirmed || btnInstallWarp.disabled) return;', warp_btn_src)
        self.assertIn('if (!confirmed || btn.disabled) return;', fn_inst_core)
        self.assertIn('if (!confirmed || btn.disabled) return;', fn_uninst_core)
        self.assertIn('if (!confirmed || btnInstallGost.disabled) return;', gost_btn_src)
        self.assertIn('if (!confirmed || btnDoInstallAwg.disabled) return;', awg_btn_src)

        js_five = f'''
const assert = require('assert');
let portalSessionExpired = false;
const location = {{ pathname: '/tok/' }};
function showToast() {{}}
function alert() {{}}
async function checkWarpStatus() {{}}
async function loadCores() {{}}
async function loadProxyServices() {{}}
function loadAwgState() {{}}
const awgLineSelect = {{ value: '3' }};
const awgEndpointInput = {{ value: 'awg.example.com' }};

let reqCount = 0;
async function fetch() {{ reqCount++; return {{ ok: true, status: 200, json: async () => ({{ ok: true }}) }}; }}
async function awgPost() {{ reqCount++; return {{ ok: true }}; }}

const resolvers = [];
let confirmReject = false;
function showConfirm() {{
  if (confirmReject) return Promise.reject(new Error('dialog err'));
  return new Promise(r => resolvers.push(r));
}}

function mkBtn(txt) {{
  return {{
    disabled: false,
    textContent: txt,
    _fn: null,
    addEventListener(ev, fn) {{ if (ev === 'click') this._fn = fn; }},
  }};
}}
const btnInstallWarp = mkBtn('安装 WARP');
const btnInstallGost = mkBtn('安装 GOST');
const btnDoInstallAwg = mkBtn('安装 AWG');

{warp_btn_src}
{fn_inst_core}
{fn_uninst_core}
{gost_btn_src}
{awg_btn_src}

async function verifyGuard(name, trigger, btnObj) {{
  reqCount = 0;
  resolvers.length = 0;
  // 双击：确认弹窗挂起期第二次点击必须被 _confirming 挡掉（仅弹 1 个框、发 1 次请求）
  const p1 = trigger();
  const p2 = trigger();
  assert.strictEqual(resolvers.length, 1, name + ' 确认弹窗期间被重入弹出第二个确认框');
  assert.strictEqual(btnObj._confirming, true, name + ' 确认期间必须置位 _confirming');
  resolvers.shift()(true);
  await Promise.all([p1, p2]);
  assert.strictEqual(reqCount, 1, name + ' 仅应发起一次请求');
  assert.strictEqual(btnObj._confirming, false, name + ' 确认结束后必须复位 _confirming');

  // 取消后可再次触发
  reqCount = 0;
  resolvers.length = 0;
  const pCancel = trigger();
  assert.strictEqual(resolvers.length, 1, name + ' 取消前应能正常弹窗');
  resolvers.shift()(false);
  await pCancel;
  assert.strictEqual(reqCount, 0);
  assert.strictEqual(btnObj._confirming, false, name + ' 取消后必须复位 _confirming');
}}

(async () => {{
  const core = {{ id: 'xray', name: 'Xray', installed: false }};
  const bInstCore = mkBtn('安装核心');
  const bUninstCore = mkBtn('卸载核心');
  await verifyGuard('btnInstallWarp', () => btnInstallWarp._fn(), btnInstallWarp);
  await verifyGuard('installCore', () => installCore(core, bInstCore), bInstCore);
  await verifyGuard('uninstallCore', () => uninstallCore(core, bUninstCore), bUninstCore);
  await verifyGuard('btnInstallGost', () => btnInstallGost._fn(), btnInstallGost);
  await verifyGuard('btnDoInstallAwg', () => btnDoInstallAwg._fn(), btnDoInstallAwg);
  console.log('FIVE_CONFIRMS_OK');
}})().catch(err => {{ console.error(err); process.exit(1); }});
'''
        r_five = _run_node(js_five)
        self.assertEqual(r_five.returncode, 0, r_five.stdout + r_five.stderr)
        self.assertIn('FIVE_CONFIRMS_OK', r_five.stdout)

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_79_11_portal_version_changelog_and_code_hygiene(self):
        """校验门户版本号 >= 2.92、变更日志第七十九批精确 10 条及全部改动文件卫生与零未文档化环境变量。"""
        ver_tuple = tuple(int(part) for part in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 92), f'PORTAL_VERSION 须不低于 2.92，实际: {portal.PORTAL_VERSION}')

        m_sec = re.search(
            r'^(## [^\n]*第七十九批[^\n]*)\n(.*?)(?=\n## |\Z)',
            CHANGELOG_SRC,
            re.M | re.S,
        )
        self.assertIsNotNone(m_sec, 'CHANGELOG.md 缺少行首锚定的第七十九批章节标题')
        self.assertIn('2.92', m_sec.group(1))
        bullets = [ln for ln in m_sec.group(2).splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十九批章节应精确含 10 条记录，实际: {len(bullets)}')

        # 严禁新增未在 README.md 声明的 ${HY2_...:-...} 环境变量
        internal_vars = {'HY2_ARCH', 'HY2_SUB_PORT', 'HY2_SYSTEMD_DIR', 'HY2_CERT_REUSE', 'HY2_LOG_LEVEL_EXPLICIT'}
        used_vars = set(re.findall(r'\$\{(HY2_[A-Z0-9_]+):?-', INSTALL_SRC)) - internal_vars
        missing_doc = sorted(v for v in used_vars if f'`{v}`' not in README_SRC)
        self.assertEqual(missing_doc, [], f'install.sh 含未在 README.md 文档化的环境变量: {missing_doc}')

        # portal.py 零函数内 import、零裸 str(e)
        for node in ast.walk(PORTAL_TREE):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for sub in ast.walk(node):
                    self.assertNotIsInstance(sub, (ast.Import, ast.ImportFrom), f'函数 {node.name} 内禁止局部 import')
        self.assertNotIn("'error': str(e)}", PORTAL_SRC)

        code_files = {'install.sh', 'portal.py', 'portal_assets.py'}
        for rel in (
            'install.sh',
            'portal.py',
            'portal_assets.py',
            'CHANGELOG.md',
            'tests/test_portal_assets_async_seq_reentry_and_svg_guards.py',
            'tests/test_batch79_security_and_reliability_guards.py',
        ):
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 不得含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 必须为纯 LF 换行')
            text = raw.decode('utf-8')
            if rel in code_files:
                self.assertNotIn('--max-filesize=', text, f'{rel} 禁止使用 --max-filesize= 等号写法')
            bad = [c for c in text if (ord(c) < 32 and c not in '\n\t') or (0xD800 <= ord(c) <= 0xDFFF)]
            self.assertEqual(bad, [], f'{rel} 存在异常控制字符或孤立代理项')


if __name__ == '__main__':
    unittest.main()
