"""第七十三批十项外壳安全与计量核心高危修复回归测试（门户 2.86）。"""

import ast
import copy
import errno
import importlib.util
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
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402


def _load_module(rel_path: str, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_posix_bash():
    """优先查找 GNU Bash，在 Windows 上跳过仅指向 WSL 的 system32/bash.exe。"""
    candidates = []
    if os.name == 'nt':
        candidates.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
    found = shutil.which('bash')
    if found:
        candidates.append(found)
    for path in candidates:
        if not path or not Path(path).is_file():
            continue
        if os.name == 'nt' and 'system32' in path.lower():
            continue
        return path
    return None


def _find_posix_sh():
    """查找可用 POSIX sh，在 Windows 上优先使用 Git 自带 sh.exe。"""
    candidates = []
    if os.name == 'nt':
        candidates.extend([
            r'C:\Program Files\Git\bin\sh.exe',
            r'C:\Program Files\Git\usr\bin\sh.exe',
        ])
    found = shutil.which('sh')
    if found:
        candidates.append(found)
    for path in candidates:
        if path and Path(path).is_file():
            return path
    return _find_posix_bash()


def _to_posix_path(path: Path) -> str:
    """将路径规范化为 POSIX 风格供 Bash/sh 脚本使用。"""
    resolved = str(path.resolve())
    if os.name == 'nt' and len(resolved) >= 2 and resolved[1] == ':':
        return f'/{resolved[0].lower()}{resolved[2:].replace(chr(92), "/")}'
    return resolved.replace('\\', '/')


def _bash_env(extra=None):
    env = os.environ.copy()
    if os.name == 'nt':
        env['PATH'] = r'C:\Program Files\Git\bin;C:\Program Files\Git\usr\bin;' + env.get('PATH', '')
    if extra:
        env.update(extra)
    return env


def _run_bash_file(script: str, cwd: Path, extra_env=None, timeout: int = 40):
    path = cwd / '_run_b73.sh'
    path.write_bytes(script.encode('utf-8'))
    return subprocess.run(
        [BASH_BIN, path.name],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
        env=_bash_env(extra_env),
    )


def _run_sh_file(script: str, cwd: Path, extra_env=None, timeout: int = 40):
    path = cwd / '_run_b73_posix.sh'
    path.write_bytes(script.encode('utf-8'))
    return subprocess.run(
        [SH_BIN, path.name],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
        env=_bash_env(extra_env),
    )


def _extract_fn(src: str, name: str) -> str:
    """按顶层大括号边界提取 shell 函数定义（正确跳过函数内 heredoc 中的顶格大括号）。"""
    start = src.index(f'{name}() {{\n')
    lines = src[start:].splitlines(keepends=True)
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


def _extract_do_upgrade(src: str) -> str:
    m = re.search(r'cat > "\$HY2_DIR/do_upgrade\.sh" <<\'EOUG\'\n(.*?)\nEOUG\n', src, re.S)
    if not m:
        raise AssertionError('install.sh 中未找到 do_upgrade.sh 内嵌块')
    return m.group(1)


def _extract_repair_config(src: str) -> str:
    ug = _extract_do_upgrade(src)
    m = re.search(r"cat > \"\$_bundle_dir/repair-config\.sh\" <<'PORTALREPAIR'\n(.*?)\nPORTALREPAIR\n", ug, re.S)
    if not m:
        raise AssertionError('do_upgrade.sh 中未找到 PORTALREPAIR 块')
    return m.group(1)


def _extract_pybundle(src: str) -> str:
    ug = _extract_do_upgrade(src)
    m = re.search(r"python3 -I - \"\$HY2_DIR\" \"\$_bundle_dir\" \$_bundle_files <<'PYBUNDLE'\n(.*?)\nPYBUNDLE\n", ug, re.S)
    if not m:
        raise AssertionError('do_upgrade.sh 中未找到 PYBUNDLE 块')
    return m.group(1)


def _extract_pyinstallbundle(src: str) -> str:
    m = re.search(r"<<'PYINSTALLBUNDLE'\n(.*?)\nPYINSTALLBUNDLE\n", src, re.S)
    if not m:
        raise AssertionError('install.sh 中未找到 PYINSTALLBUNDLE 块')
    return m.group(1)


def _extract_pysuspend(src: str) -> str:
    repair = _extract_repair_config(src)
    m = re.search(r"<<'PYSUSPEND'\n(.*?)\nPYSUSPEND\n", repair, re.S)
    if not m:
        raise AssertionError('repair-config.sh 中未找到 PYSUSPEND 块')
    return m.group(1)


def _extract_uninstall_acme_snippet(src: str) -> str:
    m = re.search(r'\n(        # 撤掉安装器登记的 acme\.sh 续期.*?\n        fi\n)', src, re.S)
    if not m:
        raise AssertionError('install.sh 中未找到 uninstall_all 的 acme.sh 续期注销段')
    return m.group(1)


BASH_BIN = _find_posix_bash()
SH_BIN = _find_posix_sh()


class Batch73SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十三批全部 10 项纯高危修复及版本、日志与代码卫生检查。"""

    def _read_repo(self, rel: str) -> str:
        return (ROOT / rel).read_text(encoding='utf-8').replace('\r\n', '\n')

    # ------------------------------------------------------------------ #73-1
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_73_1_traffic_suspended_fail_closed_and_pysuspend_strict_bool(self):
        """#73-1：traffic_suspended 故障关闭、拒软链与非常规文件且区分首装无文件；PYSUSPEND 拒绝非布尔假值绕过。"""
        src = self._read_repo('install.sh')
        fn_susp = _extract_fn(src, 'traffic_suspended')
        pysuspend_code = _extract_pysuspend(src)

        self.assertIn('[[ ! -e "$_pj" && ! -L "$_pj" ]]', fn_susp)
        self.assertIn('[[ ! -L "$_pj" && -f "$_pj" && -r "$_pj" ]] || return 0', fn_susp)
        self.assertIn("ts['suspended'] is False", pysuspend_code)

        py_exe = _to_posix_path(Path(sys.executable))

        # 1) 真 Bash 运行 traffic_suspended 矩阵
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            hy2.mkdir()
            pj = hy2 / 'portal.json'

            def run_ts(hide_tools=False):
                prefix = 'set -uo pipefail\n'
                if hide_tools:
                    # 屏蔽 python3 与 jq，验证缺少解析工具时故障关闭
                    prefix += (
                        'command() {\n'
                        '  if [[ "$1" == "-v" && ( "$2" == "python3" || "$2" == "jq" ) ]]; then return 1; fi\n'
                        '  builtin command "$@"\n'
                        '}\n'
                    )
                else:
                    prefix += f'python3() {{ "{py_exe}" "$@"; }}\n'
                script = (
                    prefix
                    + f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                    + fn_susp
                    + 'if traffic_suspended; then echo "SUSPENDED"; else echo "ACTIVE"; fi\n'
                )
                r = _run_bash_file(script, cwd=root)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                return r.stdout.strip()

            # 首装无 portal.json -> 未停用
            self.assertEqual(run_ts(), 'ACTIVE')

            # 合法未停用值
            for payload in (
                '{}',
                '{"traffic_suspend": null}',
                '{"traffic_suspend": {}}',
                '{"traffic_suspend": {"suspended": false}}',
            ):
                pj.write_text(payload, encoding='utf-8')
                self.assertEqual(run_ts(), 'ACTIVE', f'合法未停用配置被误拦: {payload}')

            # 已停用与全部异常/非布尔假值一律故障关闭返回 SUSPENDED
            for payload in (
                '{"traffic_suspend": {"suspended": true}}',
                '{corrupt json',
                '[]',
                'null',
                '{"traffic_suspend": []}',
                '{"traffic_suspend": "no"}',
                '{"traffic_suspend": {"suspended": 0}}',
                '{"traffic_suspend": {"suspended": ""}}',
                '{"traffic_suspend": {"suspended": null}}',
                '{"traffic_suspend": {"suspended": "false"}}',
                '{"traffic_suspend": {"suspended": 1}}',
            ):
                pj.write_text(payload, encoding='utf-8')
                self.assertEqual(run_ts(), 'SUSPENDED', f'损坏或非布尔假值未故障关闭: {payload}')

            # 文件存在但缺少解析工具 -> 故障关闭
            pj.write_text('{"traffic_suspend": {"suspended": false}}', encoding='utf-8')
            self.assertEqual(run_ts(hide_tools=True), 'SUSPENDED', '缺少解析工具时必须故障关闭')

            # POSIX 下验证符号链接、悬空软链、FIFO 与目录均故障关闭且不阻塞
            if os.name != 'nt':
                real_ok = root / 'real_ok.json'
                real_ok.write_text('{"traffic_suspend": {"suspended": false}}', encoding='utf-8')
                pj.unlink()
                os.symlink(real_ok, pj)
                self.assertEqual(run_ts(), 'SUSPENDED', '指向合法文件的符号链接 portal.json 必须被拒绝')

                pj.unlink()
                os.symlink(root / 'missing_target.json', pj)
                self.assertEqual(run_ts(), 'SUSPENDED', '悬空符号链接 portal.json 必须被拒绝')

                pj.unlink()
                os.mkfifo(pj)
                t0 = time.monotonic()
                self.assertEqual(run_ts(), 'SUSPENDED', 'FIFO 形态 portal.json 必须被拒绝')
                self.assertLess(time.monotonic() - t0, 3.0)

        # 2) 真 Python 运行 repair-config.sh 内嵌 PYSUSPEND 块
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pj = root / 'portal.json'

            def run_pysuspend():
                r = subprocess.run(
                    [sys.executable, '-I', '-', str(pj)],
                    input=pysuspend_code.encode('utf-8'),
                    capture_output=True,
                    timeout=15,
                )
                return r.returncode

            for ok_payload in (
                '{}',
                '{"traffic_suspend": null}',
                '{"traffic_suspend": {}}',
                '{"traffic_suspend": {"suspended": false}}',
            ):
                pj.write_text(ok_payload, encoding='utf-8')
                self.assertEqual(run_pysuspend(), 0, f'PYSUSPEND 误拦合法未停用: {ok_payload}')

            for block_payload in (
                '{"traffic_suspend": {"suspended": true}}',
                '{"traffic_suspend": {"suspended": 0}}',
                '{"traffic_suspend": {"suspended": ""}}',
                '{"traffic_suspend": {"suspended": null}}',
                '{"traffic_suspend": {"suspended": "false"}}',
                '{"traffic_suspend": []}',
                '[]',
                '{broken',
            ):
                pj.write_text(block_payload, encoding='utf-8')
                self.assertNotEqual(run_pysuspend(), 0, f'PYSUSPEND 放行了非法/停用配置: {block_payload}')

    # ------------------------------------------------------------------ #73-2
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_73_2_fastpath_group_and_file_write_bits_and_bundle_lock_symlink_guards(self):
        """#73-2：本地快路径统一核验目录与候选脚本写位/属主及物理路径；PYINSTALLBUNDLE 校验锁常规文件并拒目标软链。"""
        src = self._read_repo('install.sh')
        fn_ensure = _extract_fn(src, 'portal_ensure_py')
        fn_awg = _extract_fn(src, 'awg_ensure_ctl')
        pybundle = _extract_pyinstallbundle(src)

        for label, fn_body in (('portal_ensure_py', fn_ensure), ('awg_ensure_ctl', fn_awg)):
            self.assertIn('cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"', fn_body, label)
            self.assertIn('pwd -P', fn_body, label)
            self.assertIn('0o002', fn_body, f'{label} 必须保留 0o002 字面量兼容既有静态断言')
            self.assertIn('0o020', fn_body, f'{label} 必须检查同组写位 0o020')
            self.assertIn('_check_safe(st)', fn_body, f'{label} 必须对每个候选脚本文件统一核验权限与属主')

        self.assertIn('stat.S_ISREG(os.fstat(_lock_fd).st_mode)', pybundle)
        self.assertIn('O_NONBLOCK', pybundle)
        self.assertIn('dest.is_symlink()', pybundle)
        self.assertIn('(dest / f).is_symlink()', pybundle)

        # 1) 跨平台精确单测：提取两处本地快路径的 python 核验逻辑，矩阵验证 root 与普通用户（含 umask 002 私有组）
        m_portal_py = re.search(r"if python3 -I -c '\n(.*?)\n' \"\$dir\"", fn_ensure, re.S)
        m_awg_py = re.search(r"if python3 -I -c '\n(.*?)\n' \"\$dir\"", fn_awg, re.S)
        self.assertIsNotNone(m_portal_py)
        self.assertIsNotNone(m_awg_py)

        def eval_fastpath(code, argv, lstat_map, euid, egid, passwd_entries, group_entries):
            def _getpwuid(u):
                for e in passwd_entries:
                    if e.pw_uid == u:
                        return e
                raise KeyError(u)

            def _getgrgid(g):
                for e in group_entries:
                    if e.gr_gid == g:
                        return e
                raise KeyError(g)

            fake_pwd = SimpleNamespace(
                getpwuid=_getpwuid,
                getpwall=lambda: list(passwd_entries),
            )
            fake_grp = SimpleNamespace(
                getgrgid=_getgrgid,
            )
            fake_os = SimpleNamespace(
                path=os.path,
                lstat=lambda p: lstat_map[p],
                geteuid=lambda: euid,
                getegid=lambda: egid,
            )
            ns = {'__name__': '__main__'}
            with mock.patch.dict(sys.modules, {'pwd': fake_pwd, 'grp': fake_grp}):
                with mock.patch.object(sys, 'argv', ['fastpath'] + argv):
                    orig_import = __import__

                    def custom_import(name, *args, **kwargs):
                        if name == 'os':
                            return fake_os
                        return orig_import(name, *args, **kwargs)

                    ns['__builtins__'] = dict(__builtins__ if isinstance(__builtins__, dict) else __builtins__.__dict__)
                    ns['__builtins__']['__import__'] = custom_import
                    try:
                        exec(compile(code, '<fastpath>', 'exec'), ns)
                        return 0
                    except SystemExit as exc:
                        return exc.code if isinstance(exc.code, int) else 1

        def mk_st(mode, uid, gid, size=100):
            return os.stat_result((mode, 0, 0, 1, uid, gid, size, 0, 0, 0))

        pw_list = [
            SimpleNamespace(pw_name='root', pw_uid=0, pw_gid=0),
            SimpleNamespace(pw_name='ciuser', pw_uid=1000, pw_gid=1000),
            SimpleNamespace(pw_name='other', pw_uid=1001, pw_gid=2000),
        ]
        gr_list = [
            SimpleNamespace(gr_name='root', gr_gid=0, gr_mem=[]),
            SimpleNamespace(gr_name='ciuser', gr_gid=1000, gr_mem=[]),
            SimpleNamespace(gr_name='shared', gr_gid=2000, gr_mem=['ciuser', 'other']),
        ]
        d = '/opt/hy2'
        self_p = '/opt/hy2/install.sh'
        p_files = 'portal.py portal_assets.py'
        m_files = 'usage-meter-core-20261007-v1.py'
        all_p = [self_p] + [os.path.join(d, n) for n in (p_files.split() + m_files.split())]
        awg_p = [self_p, os.path.join(d, 'awgctl.sh')]

        # 1a) root 运行：0775 目录或 0664/0666 候选脚本必拒；0755 目录 + 0644 root 文件放行
        base_root = {d: mk_st(stat.S_IFDIR | 0o755, 0, 0)}
        for p in all_p + awg_p:
            base_root[p] = mk_st(stat.S_IFREG | 0o644, 0, 0)
        self.assertEqual(eval_fastpath(m_portal_py.group(1), [d, self_p, p_files, m_files], base_root, 0, 0, pw_list, gr_list), 0)
        self.assertEqual(eval_fastpath(m_awg_py.group(1), [d, self_p, os.path.join(d, 'awgctl.sh')], base_root, 0, 0, pw_list, gr_list), 0)

        # root + 0775 目录必拒
        bad_dir = dict(base_root, **{d: mk_st(stat.S_IFDIR | 0o775, 0, 0)})
        self.assertEqual(eval_fastpath(m_portal_py.group(1), [d, self_p, p_files, m_files], bad_dir, 0, 0, pw_list, gr_list), 1)
        self.assertEqual(eval_fastpath(m_awg_py.group(1), [d, self_p, os.path.join(d, 'awgctl.sh')], bad_dir, 0, 0, pw_list, gr_list), 1)

        # root + 单个脚本 0664（同组可写）与 0666（全局可写）必拒
        for bad_mode in (0o664, 0o666):
            bad_p = dict(base_root, **{os.path.join(d, 'portal.py'): mk_st(stat.S_IFREG | bad_mode, 0, 0)})
            self.assertEqual(eval_fastpath(m_portal_py.group(1), [d, self_p, p_files, m_files], bad_p, 0, 0, pw_list, gr_list), 1)
            bad_a = dict(base_root, **{os.path.join(d, 'awgctl.sh'): mk_st(stat.S_IFREG | bad_mode, 0, 0)})
            self.assertEqual(eval_fastpath(m_awg_py.group(1), [d, self_p, os.path.join(d, 'awgctl.sh')], bad_a, 0, 0, pw_list, gr_list), 1)

        # 1b) 非 root 用户私有组（umask 002 -> 0775 / 0664）放行；共享组 0664 与全局 0666 必拒
        priv_user = {d: mk_st(stat.S_IFDIR | 0o775, 1000, 1000)}
        for p in all_p + awg_p:
            priv_user[p] = mk_st(stat.S_IFREG | 0o664, 1000, 1000)
        self.assertEqual(eval_fastpath(m_portal_py.group(1), [d, self_p, p_files, m_files], priv_user, 1000, 1000, pw_list, gr_list), 0)
        self.assertEqual(eval_fastpath(m_awg_py.group(1), [d, self_p, os.path.join(d, 'awgctl.sh')], priv_user, 1000, 1000, pw_list, gr_list), 0)

        shared_grp_file = dict(priv_user, **{os.path.join(d, 'portal.py'): mk_st(stat.S_IFREG | 0o664, 1000, 2000)})
        self.assertEqual(eval_fastpath(m_portal_py.group(1), [d, self_p, p_files, m_files], shared_grp_file, 1000, 1000, pw_list, gr_list), 1)
        world_file = dict(priv_user, **{os.path.join(d, 'awgctl.sh'): mk_st(stat.S_IFREG | 0o666, 1000, 1000)})
        self.assertEqual(eval_fastpath(m_awg_py.group(1), [d, self_p, os.path.join(d, 'awgctl.sh')], world_file, 1000, 1000, pw_list, gr_list), 1)

        # 2) PYINSTALLBUNDLE 运行时验证：FIFO 锁文件必拒且不阻塞，目标文件为软链必拒
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dest = root / 'dest'
                stage = root / 'stage'
                dest.mkdir(mode=0o700)
                stage.mkdir(mode=0o700)
                (stage / 'portal.py').write_text('# new\n', encoding='utf-8')
                os.mkfifo(dest / '.portal-update.lock')
                t0 = time.monotonic()
                r_fifo = subprocess.run(
                    [sys.executable, '-I', '-', str(dest), str(stage), 'portal.py'],
                    input=pybundle,
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    timeout=10,
                )
                self.assertNotEqual(r_fifo.returncode, 0, 'FIFO 锁文件必须被 PYINSTALLBUNDLE 拒绝')
                self.assertLess(time.monotonic() - t0, 3.0)
                self.assertFalse((dest / 'portal.py').exists())

                # 换回正常锁，将目标 portal.py 设为符号链接指向哨兵文件，必须拒绝且哨兵不被修改
                (dest / '.portal-update.lock').unlink()
                victim = root / 'victim.py'
                victim.write_text('# KEEP_ME\n', encoding='utf-8')
                os.symlink(victim, dest / 'portal.py')
                r_sym = subprocess.run(
                    [sys.executable, '-I', '-', str(dest), str(stage), 'portal.py'],
                    input=pybundle,
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    timeout=10,
                )
                self.assertNotEqual(r_sym.returncode, 0, '符号链接目标文件必须被 PYINSTALLBUNDLE 拒绝')
                self.assertEqual(victim.read_text(encoding='utf-8'), '# KEEP_ME\n')

                # 3) POSIX 真 Bash 验证：0700 目录中单个 0666 候选文件触发回退网络
                portal_files = re.search(r'^PORTAL_FILES="([^"]+)"', src, re.M).group(1)
                meter_files = re.search(r'^METER_FILES="([^"]+)"', src, re.M).group(1)
                fn_ok = _extract_fn(src, 'portal_files_ok')
                py_exe = _to_posix_path(Path(sys.executable))
                src_dir = root / 'local_src'
                src_dir.mkdir(mode=0o700)
                for name in portal_files.split() + meter_files.split():
                    p = src_dir / name
                    p.write_text('# ok\n', encoding='utf-8')
                    p.chmod(0o644)
                (src_dir / 'portal_assets.py').chmod(0o666)
                (src_dir / 'awgctl.sh').write_text('#!/bin/sh\necho ok\n', encoding='utf-8')
                (src_dir / 'awgctl.sh').chmod(0o666)
                probe = src_dir / 'probe_file_perm.sh'
                probe.write_text(
                    'set -euo pipefail\n'
                    f'python3() {{ "{py_exe}" "$@"; }}\n'
                    f'HY2_DIR="{_to_posix_path(dest)}"\n'
                    f'AWG_CTL_BIN="{_to_posix_path(dest)}/hy2-awgctl"\n'
                    f'PORTAL_FILES="{portal_files}"\n'
                    f'METER_FILES="{meter_files}"\n'
                    'PORTAL_FETCH_ERR=""\nPORTAL_FETCH_ALL_VERIFY_FAILED=0\n'
                    'log_info() { :; }; log_warn() { :; }; log_err() { :; }\n'
                    'portal_fetch_py() { echo "PORTAL_NET_FALLBACK"; return 1; }\n'
                    'awg_fetch_ctl() { echo "AWG_NET_FALLBACK"; return 1; }\n'
                    + fn_ok + fn_ensure + fn_awg
                    + 'portal_ensure_py || true\n'
                    + 'awg_ensure_ctl || true\n',
                    encoding='utf-8',
                    newline='\n',
                )
                r_perm = subprocess.run([BASH_BIN, str(probe)], capture_output=True, text=True,
                                        encoding='utf-8', errors='replace', timeout=30)
                self.assertIn('PORTAL_NET_FALLBACK', r_perm.stdout)
                self.assertIn('AWG_NET_FALLBACK', r_perm.stdout)

    # ------------------------------------------------------------------ #73-3
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_73_3_uninstall_all_acme_owner_perms_and_pin_hash_gates(self):
        """#73-3：uninstall_all 保留既有条件并在内层加属主/写位离线核验与 hy2_acme_verify_existing 固定哈希核验，失败跳过且不阻断后续卸载。"""
        src = self._read_repo('install.sh')
        snippet = _extract_uninstall_acme_snippet(src)
        is_valid = _extract_fn(src, 'is_valid_domain')

        self.assertIn('! -L "$acme_home" && -d "$acme_home" && ! -L "$acme_bin" && -f "$acme_bin" && -x "$acme_bin"', snippet)
        self.assertIn('declare -F hy2_acme_verify_existing', snippet)
        self.assertIn('( hy2_acme_verify_existing "$acme_home" )', snippet)
        self.assertIn('0o002', snippet)
        self.assertIn('0o020', snippet)

        py_exe = _to_posix_path(Path(sys.executable))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / 'home'
            certs = root / 'cert'
            (home / '.acme.sh').mkdir(parents=True)
            certs.mkdir()
            (certs / 'acme-node.example.com.crt').write_text('cert', encoding='utf-8')
            calls_log = root / 'acme_calls.log'
            acme = home / '.acme.sh' / 'acme.sh'
            acme.write_text(f'#!/bin/sh\necho "$*" >> "{_to_posix_path(calls_log)}"\n', encoding='utf-8', newline='\n')
            acme.chmod(0o755)

            # 1) hy2_acme_verify_existing 失败（篡改）-> 跳过执行 acme.sh，告警、不阻断后续清理、且外层 RETURN 陷阱不被破坏
            script_tampered = (
                'set -euo pipefail\n'
                f'python3() {{ "{py_exe}" "$@"; }}\n'
                f'HOME="{_to_posix_path(home)}"\n'
                f'HY2_CERT_DIR="{_to_posix_path(certs)}"\n'
                'log_warn() { printf "WARN:%s\\n" "$*"; }\n'
                'hy2_acme_verify_existing() { trap "trap - RETURN" RETURN; return 1; }\n'
                + is_valid
                + 'run_uninst() {\n'
                + '    trap \'echo "OUTER_TRAP_INTACT"; trap - RETURN\' RETURN\n'
                + snippet
                + '    echo "AFTER_ACME_CLEANUP_OK"\n'
                + '}\n'
                + 'run_uninst\n'
            )
            r_tampered = _run_bash_file(script_tampered, cwd=root)
            self.assertEqual(r_tampered.returncode, 0, r_tampered.stdout + r_tampered.stderr)
            self.assertIn('WARN:', r_tampered.stdout)
            self.assertIn('AFTER_ACME_CLEANUP_OK', r_tampered.stdout)
            self.assertIn('OUTER_TRAP_INTACT', r_tampered.stdout, '子壳调用 hy2_acme_verify_existing 不得破坏外层 RETURN 陷阱')
            self.assertFalse(calls_log.exists(), '未通过固定哈希校验时绝不得执行 acme.sh！')

            # 2) hy2_acme_verify_existing 成功 -> 正常执行 --remove
            script_ok = script_tampered.replace(
                'hy2_acme_verify_existing() { trap "trap - RETURN" RETURN; return 1; }',
                'hy2_acme_verify_existing() { trap "trap - RETURN" RETURN; return 0; }',
            )
            r_ok = _run_bash_file(script_ok, cwd=root)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn('OUTER_TRAP_INTACT', r_ok.stdout)
            self.assertEqual(calls_log.read_text(encoding='utf-8').splitlines(), ['--remove -d node.example.com --ecc'])

            # 3) POSIX 下全局可写 acme.sh（0777）被离线闸门一拦截，即使未定义 hy2_acme_verify_existing 也绝不执行
            if os.name != 'nt':
                calls_log.unlink()
                acme.chmod(0o777)
                script_world = (
                    'set -euo pipefail\n'
                    f'python3() {{ "{py_exe}" "$@"; }}\n'
                    f'HOME="{_to_posix_path(home)}"\n'
                    f'HY2_CERT_DIR="{_to_posix_path(certs)}"\n'
                    'log_warn() { printf "WARN:%s\\n" "$*"; }\n'
                    + is_valid
                    + 'run_uninst() {\n' + snippet + '    echo "CONTINUED"\n}\nrun_uninst\n'
                )
                r_world = _run_bash_file(script_world, cwd=root)
                self.assertEqual(r_world.returncode, 0, r_world.stdout + r_world.stderr)
                self.assertIn('WARN:', r_world.stdout)
                self.assertIn('CONTINUED', r_world.stdout)
                self.assertFalse(calls_log.exists(), '0777 全局可写 acme.sh 必须被离线闸门拒绝执行！')

    # ------------------------------------------------------------------ #73-4
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_73_4_do_upgrade_three_sync_gaps_meter_secret_backup_symlink_custom_core(self):
        """#73-4：do_upgrade.sh 三处补齐：原段修补 trafficStats.secret 并回读校验、PYBUNDLE 拒 backups 软链、core 拦定制 + 核心。"""
        src = self._read_repo('install.sh')
        ug = _extract_do_upgrade(src)
        repair = _extract_repair_config(src)
        pybundle = _extract_pybundle(src)

        self.assertIn(r'(?m)^masquerade:[ \t]*(?:#.*)?$', repair)
        self.assertIn('_verified_secret', repair)
        self.assertIn('if backup_root.is_symlink():', pybundle)
        self.assertIn('HY2_ALLOW_CUSTOM_CORE_REPLACE', ug)

        py_exe = _to_posix_path(Path(sys.executable))

        # 缺口甲：已有 trafficStats 段（缺 secret 或 secret 非法）必须原段补写并与 usage-meter-config.json 逐字符一致
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for case_name, cfg_body in (
                ('missing_secret', 'listen: :443\ntrafficStats:\n  listen: 127.0.0.1:19996\nmasquerade:\n  type: proxy\n'),
                ('bad_secret', 'listen: :443\ntrafficStats:\n  listen: 127.0.0.1:19996\n  secret: "bad secret !"\nmasquerade:\n  type: proxy\n'),
            ):
                with self.subTest(case=case_name):
                    hy2 = root / case_name / 'hy2'
                    ub = root / case_name / 'ub'
                    sysd = root / case_name / 'sysd'
                    for d in (hy2, hy2 / 'cert', ub, sysd):
                        d.mkdir(parents=True)
                    cfg = hy2 / 'config.yaml'
                    cfg.write_text(cfg_body, encoding='utf-8', newline='\n')
                    (hy2 / 'portal.json').write_text('{"traffic_suspend": {"suspended": true}}\n', encoding='utf-8')
                    patched = (
                        repair.replace('/usr/local/bin', _to_posix_path(ub))
                              .replace('/etc/systemd/system', _to_posix_path(sysd))
                    )
                    script = (
                        'umask 077\n'
                        f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                        f'python3() {{ "{py_exe}" "$@"; }}\n'
                        'openssl() { if [[ "$1" == rand ]]; then echo "deadbeef01234567deadbeef01234567"; return 0; fi; return 1; }\n'
                        'systemctl() { return 0; }\n'
                        + patched + '\n'
                    )
                    r = _run_bash_file(script, cwd=root)
                    self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                    updated_cfg = cfg.read_text(encoding='utf-8')
                    self.assertIn('  listen: 127.0.0.1:19996\n', updated_cfg)
                    self.assertIn('  secret: deadbeef01234567deadbeef01234567\n', updated_cfg)
                    self.assertEqual(updated_cfg.count('trafficStats:'), 1, '不得重复追加第二个 trafficStats 段')
                    meter = json.loads((hy2 / 'usage-meter-config.json').read_text(encoding='utf-8'))
                    self.assertEqual(meter['hysteria']['secret'], 'deadbeef01234567deadbeef01234567')

        # 缺口乙：PYBUNDLE 在 backups 为符号链接时必须拒绝执行且不写入符号链接目标目录
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dest = root / 'dest'
                dl = root / 'dl'
                ext_dir = root / 'external_target'
                for d in (dest, dl, ext_dir):
                    d.mkdir(mode=0o700)
                (dest / 'portal.json').write_text('{"port": 18080}\n', encoding='utf-8')
                (dest / 'portal.py').write_text('# old\n', encoding='utf-8')
                (dl / 'portal.py').write_text('# new\n', encoding='utf-8')
                os.symlink(ext_dir, dest / 'backups')
                r_bak = subprocess.run(
                    [sys.executable, '-I', '-', str(dest), str(dl), 'portal.py'],
                    input=pybundle,
                    capture_output=True,
                    text=True,
                    encoding='utf-8',
                    timeout=15,
                )
                self.assertNotEqual(r_bak.returncode, 0, 'backups 符号链接必须被 PYBUNDLE 拒绝')
                self.assertEqual(list(ext_dir.iterdir()), [], '符号链接目标目录不得被写入任何备份')
                self.assertEqual((dest / 'portal.py').read_text(encoding='utf-8'), '# old\n')

        # 缺口丙：do_upgrade.sh core 遇定制版本（含 +）未授权必拒，设 HY2_ALLOW_CUSTOM_CORE_REPLACE=1 放行
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            fbin = root / 'bin'
            hy2.mkdir()
            fbin.mkdir()
            hy2_bin = root / 'hysteria'
            hy2_bin.write_text('#!/bin/sh\necho "Version:    v2.6.1+teyir"\n', encoding='utf-8', newline='\n')
            hy2_bin.chmod(0o755)
            curl_log = root / 'curl.log'
            (fbin / 'flock').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8', newline='\n')
            (fbin / 'flock').chmod(0o755)
            (fbin / 'curl').write_text(f'#!/bin/sh\necho "CURL_CALLED" >> "{_to_posix_path(curl_log)}"\nexit 22\n',
                                       encoding='utf-8', newline='\n')
            (fbin / 'curl').chmod(0o755)

            ug_patched = (
                ug.replace('HY2_DIR="/etc/hysteria"', f'HY2_DIR="{_to_posix_path(hy2)}"')
                  .replace('HY2_BIN="/usr/local/bin/hysteria"', f'HY2_BIN="{_to_posix_path(hy2_bin)}"')
            )
            stub_head = (
                '#!/usr/bin/env bash\n'
                'uname() { echo x86_64; }\n'
                'flock() { return 0; }\n'
                f'curl() {{ echo "CURL_CALLED" >> "{_to_posix_path(curl_log)}"; return 22; }}\n'
            )
            ug_body = ug_patched.split('\n', 1)[1] if ug_patched.startswith('#!') else ug_patched
            ug_file = root / 'do_upgrade.sh'
            ug_file.write_bytes((stub_head + ug_body).encode('utf-8'))

            env_base = _bash_env()
            env_base.pop('HY2_ALLOW_CUSTOM_CORE_REPLACE', None)

            r_block = subprocess.run([BASH_BIN, str(ug_file), 'core'], capture_output=True, text=True,
                                     encoding='utf-8', errors='replace', env=env_base, timeout=20)
            self.assertNotEqual(r_block.returncode, 0, '未授权时必须拒绝覆盖定制核心')
            self.assertIn('HY2_ALLOW_CUSTOM_CORE_REPLACE=1', r_block.stderr)
            self.assertFalse(curl_log.exists(), '拒绝覆盖定制核心前绝不得发起远端下载')

            env_allow = dict(env_base, HY2_ALLOW_CUSTOM_CORE_REPLACE='1')
            r_allow = subprocess.run([BASH_BIN, str(ug_file), 'core'], capture_output=True, text=True,
                                     encoding='utf-8', errors='replace', env=env_allow, timeout=20)
            self.assertNotIn('当前核心是定制版本', r_allow.stderr)
            self.assertTrue(curl_log.exists(), '显式设置 HY2_ALLOW_CUSTOM_CORE_REPLACE=1 后应放行进入下载阶段')

    # ------------------------------------------------------------------ #73-5
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_73_5_gost_private_backup_dir_and_caddy_private_backup_preserving_rollback_perms(self):
        """#73-5：install_gost 全部备份落独占 0700 目录并清净；setup_cert_via_existing_caddy 备份 0600 且回滚保持原权限。"""
        src = self._read_repo('install.sh')
        fn_gost = _extract_fn(src, 'install_gost')
        fn_caddy = _extract_fn(src, 'setup_cert_via_existing_caddy')
        fn_decoy = _extract_fn(src, 'caddy_decoy_directives')

        self.assertIn('_gost_bak_dir="$(umask 077; mktemp -d)"', fn_gost)
        self.assertIn('chmod 700 -- "$_gost_bak_dir"', fn_gost)
        self.assertIn('mktemp "$_gost_bak_dir/asset.XXXXXX"', fn_gost)
        self.assertIn('cp -p -- "$_src" "$_tmp"', fn_gost)
        self.assertIn('(umask 077 && cat -- "$cf" > "$bak" && chmod 600 -- "$bak")', fn_caddy)
        self.assertIn('chmod --reference="$cf" -- "$rb_tmp"', fn_caddy)
        self.assertIn('chown --reference="$cf" -- "$rb_tmp"', fn_caddy)
        self.assertIn('cp -p -- "$bak" "$rb_tmp"', fn_caddy)
        self.assertIn('mv -f -- "$rb_tmp" "$cf"', fn_caddy)

        # 1) install_gost 真 Bash 运行时验证：备份位于独占 0700 目录内且退出后彻底清理
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            tmp_work = root / 'tmp_work'
            (hy2 / 'gost-cert').mkdir(parents=True)
            tmp_work.mkdir()
            gost_bin = root / 'gost'
            gost_unit = root / 'gost.service'
            gost_bin.write_text('#!/bin/sh\necho old\n', encoding='utf-8', newline='\n')
            gost_unit.write_text('[Service]\nExecStart=/usr/local/bin/gost -C /etc/hysteria/gost.yml -R 30s\n',
                                 encoding='utf-8', newline='\n')
            (hy2 / '.hy2-gost-owned').write_text('owned\n', encoding='utf-8')
            (hy2 / 'gost.yml').write_text('services:\n  - auth: SECRET_GOST_PASS\n', encoding='utf-8')
            (hy2 / 'gost-cert' / 'key.pem').write_text('FAKE-KEY-TEST-ONLY\n', encoding='utf-8')
            if os.name != 'nt':
                (hy2 / 'gost.yml').chmod(0o644)
                (hy2 / 'gost-cert' / 'key.pem').chmod(0o600)

            probe_log = root / 'bak_probe.txt'
            fn_gost_reloc = (
                fn_gost
                .replace('GOST_BIN="/usr/local/bin/gost"', f'GOST_BIN="{_to_posix_path(gost_bin)}"')
                .replace('GOST_UNIT="/etc/systemd/system/gost.service"', f'GOST_UNIT="{_to_posix_path(gost_unit)}"')
            )
            py_exe = _to_posix_path(Path(sys.executable))
            script_gost = (
                'set -uo pipefail\n'
                f'export TMPDIR="{_to_posix_path(tmp_work)}"\n'
                f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                'HY2_ARCH=amd64\n'
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { :; }\n'
                'curl() { return 1; }\n'
                'systemctl() { echo inactive; return 0; }\n'
                'hy2_expected_sha256() {\n'
                f'  "{py_exe}" -c \'import json, os, stat, sys, pathlib; r=pathlib.Path(sys.argv[1]); '
                'entries=sorted(r.iterdir()); '
                'files=[p.name for p in entries if p.is_file()]; '
                'dirs=[{"name": p.name, "mode": oct(stat.S_IMODE(p.stat().st_mode)), "count": len(list(p.iterdir()))} for p in entries if p.is_dir()]; '
                'print(json.dumps({"root_files": files, "dirs": dirs}))\' '
                f'"{_to_posix_path(tmp_work)}" > "{_to_posix_path(probe_log)}"\n'
                '  return 1\n'
                '}\n'
                + fn_gost_reloc
                + 'install_gost || true\n'
            )
            r_gost = _run_bash_file(script_gost, cwd=root)
            self.assertEqual(r_gost.returncode, 0, r_gost.stdout + r_gost.stderr)
            probe_data = json.loads(probe_log.read_text(encoding='utf-8'))
            self.assertEqual(probe_data['root_files'], [], f'备份文件不得散落在全局 TMPDIR 根目录: {probe_data}')
            bak_dirs = [d for d in probe_data['dirs'] if d['count'] >= 5]
            self.assertEqual(len(bak_dirs), 1, f'全部 5 份旧资产备份必须集中落在单一独占备份目录内: {probe_data}')
            if os.name != 'nt':
                self.assertEqual(bak_dirs[0]['mode'], '0o700', f'独占备份目录权限必须为 0700: {probe_data}')
            self.assertEqual(list(tmp_work.iterdir()), [], '退出后私密备份目录必须彻底清除')

        # 2) setup_cert_via_existing_caddy 真 Bash 验证：备份 0600 且超时回滚保持原 0644
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cf = root / 'Caddyfile'
            orig_body = 'prod.example.com {\n    respond "live"\n}\n'
            cf.write_text(orig_body, encoding='utf-8', newline='\n')
            if os.name != 'nt':
                cf.chmod(0o644)
            fn_caddy_reloc = fn_caddy.replace('/etc/caddy/Caddyfile', _to_posix_path(cf))
            script_caddy = (
                'set -uo pipefail\n'
                'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { :; }\n'
                'caddy() { return 0; }\n'
                'find_cert_in_webserver() { return 1; }\n'
                'curl() { return 0; }\n'
                'sleep() { return 0; }\n'
                'systemctl() { return 0; }\n'
                + fn_decoy
                + fn_caddy_reloc
                + 'setup_cert_via_existing_caddy "new-node.example.com"; echo "RC=$?"\n'
            )
            r_c = _run_bash_file(script_caddy, cwd=root)
            self.assertIn('RC=1', r_c.stdout, r_c.stdout + r_c.stderr)
            self.assertEqual(cf.read_text(encoding='utf-8'), orig_body)
            baks = list(root.glob('Caddyfile.bak-hy2-*'))
            self.assertEqual(len(baks), 1, f'应生成唯一备份文件，实际: {baks}')
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(baks[0].stat().st_mode), 0o600, 'Caddyfile 备份权限必须严格为 0600')
                self.assertEqual(stat.S_IMODE(cf.stat().st_mode), 0o644, '回滚还原后的生产 Caddyfile 必须保持原 0644 权限')

    # ------------------------------------------------------------------ #73-6
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh')
    def test_73_6_reinstall_debian13_no_wget_fallback_on_curl_security_reject_and_http_downgrade_guard(self):
        """#73-6：curl 安全拒放或非法内容严禁同源跌落 wget；连接不通码仍允许回退；wget 检出 Location: http:// 拒收。"""
        src = self._read_repo('reinstall-debian13.sh')
        fn_valid = _extract_fn(src, 'installnet_looks_valid')
        fn_dl = _extract_fn(src, 'download_installnet')

        self.assertNotIn('--max-filesize=', src)
        non_comment = '\n'.join(ln for ln in src.splitlines() if not ln.lstrip().startswith('#'))
        self.assertNotIn('[[', non_comment, 'reinstall-debian13.sh 非注释行不得含 [[ 字符（须保持 ash/dash 纯 POSIX 兼容）')
        self.assertIn('--max-redirs 5', fn_dl)
        self.assertIn('1|35|47|51|58|60|63|77|83', fn_dl)
        self.assertIn('--server-response', fn_dl)
        self.assertIn('^ *location: *http://', fn_dl)

        # 1) 全部 9 个安全拒放退出码：主源命中后绝不跌落 wget，直接切换镜像源
        for sec_rc in (1, 35, 47, 51, 58, 60, 63, 77, 83):
            with self.subTest(curl_rc=sec_rc), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                wget_log = root / 'wget.log'
                curl_log = root / 'curl.log'
                script = (
                    'set -u\n'
                    f'IN_FILE="{_to_posix_path(root)}/InstallNET.sh"\n'
                    'INSTALLNET_URL="https://primary.example.com/InstallNET.sh"\n'
                    'INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"\n'
                    'curl() {\n'
                    '  _last=""; _out=""\n'
                    '  while [ "$#" -gt 0 ]; do\n'
                    '    if [ "$1" = "-o" ]; then shift; _out="$1"; else _last="$1"; fi\n'
                    '    shift\n'
                    '  done\n'
                    f'  echo "$_last" >> "{_to_posix_path(curl_log)}"\n'
                    '  case "$_last" in\n'
                    f'    *primary.example.com*) return {sec_rc} ;;\n'
                    '    *mirror.example.com*)\n'
                    '      { echo "#!/bin/bash"; i=0; while [ $i -lt 2000 ]; do echo "# mirror line padding 0123456789"; i=$((i+1)); done; } > "$_out"\n'
                    '      return 0 ;;\n'
                    '  esac\n'
                    '}\n'
                    'wget() {\n'
                    '  for _a; do _last="$_a"; done\n'
                    f'  echo "$_last" >> "{_to_posix_path(wget_log)}"\n'
                    '  return 4\n'
                    '}\n'
                    + fn_valid + fn_dl
                    + 'download_installnet; echo "RC=$?"\n'
                )
                r = _run_sh_file(script, cwd=root)
                self.assertIn('RC=0', r.stdout, r.stdout + r.stderr)
                wlog = wget_log.read_text(encoding='utf-8') if wget_log.exists() else ''
                self.assertNotIn('primary.example.com', wlog, f'curl 退码 {sec_rc} 竟对同源跌落到 wget！')

        # 2) curl 返回 0 但内容为 HTML 报错页 -> 严禁对同源跌落 wget
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wget_log = root / 'wget.log'
            script_html = (
                'set -u\n'
                f'IN_FILE="{_to_posix_path(root)}/InstallNET.sh"\n'
                'INSTALLNET_URL="https://primary.example.com/InstallNET.sh"\n'
                'INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"\n'
                'curl() {\n'
                '  _last=""; _out=""\n'
                '  while [ "$#" -gt 0 ]; do\n'
                '    if [ "$1" = "-o" ]; then shift; _out="$1"; else _last="$1"; fi\n'
                '    shift\n'
                '  done\n'
                '  case "$_last" in\n'
                '    *primary.example.com*)\n'
                '      { echo "<html>blocked"; i=0; while [ $i -lt 2000 ]; do echo "html body padding 0123456789"; i=$((i+1)); done; } > "$_out"\n'
                '      return 0 ;;\n'
                '    *mirror.example.com*) return 7 ;;\n'
                '  esac\n'
                '}\n'
                'wget() {\n'
                '  for _a; do _last="$_a"; done\n'
                f'  echo "$_last" >> "{_to_posix_path(wget_log)}"\n'
                '  if [ "$1" = "-qO" ]; then\n'
                '    { echo "#!/bin/bash"; i=0; while [ $i -lt 2000 ]; do echo "# fallback line padding 0123456789"; i=$((i+1)); done; } > "$2"\n'
                '    return 0\n'
                '  fi\n'
                '  return 4\n'
                '}\n'
                + fn_valid + fn_dl
                + 'download_installnet; echo "RC=$?"\n'
            )
            r_html = _run_sh_file(script_html, cwd=root)
            self.assertIn('RC=0', r_html.stdout, r_html.stdout + r_html.stderr)
            wlog = wget_log.read_text(encoding='utf-8').splitlines() if wget_log.exists() else []
            self.assertFalse(any('primary.example.com' in x for x in wlog), f'curl 拿到非法页后竟对同源调用 wget: {wlog}')
            self.assertTrue(any('mirror.example.com' in x for x in wlog), f'镜像源连接失败码 7 应允许回退 wget: {wlog}')

        # 3) 外部 wget 支持 --server-response 时：响应头含 Location: http://（含大写变体）必须拒收；https:// 放行
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                fbin = root / 'wbin'
                fbin.mkdir()
                py_exe = str(Path(sys.executable))
                wget_stub = fbin / 'wget'
                wget_stub.write_text(
                    '#!/bin/sh\n'
                    'if [ "$1" = "--help" ]; then\n'
                    '  echo "  --max-redirect=NUMBER"\n'
                    '  echo "  --server-response"\n'
                    '  echo "  --no-verbose"\n'
                    '  exit 0\n'
                    'fi\n'
                    'if [ "${HDR_MODE:-http}" = "http" ]; then\n'
                    '  echo "  HTTP/1.1 302 Found" >&2\n'
                    '  echo "  Location: http://evil.example/InstallNET.sh" >&2\n'
                    'elif [ "${HDR_MODE:-http}" = "upper" ]; then\n'
                    '  echo "  LOCATION: HTTP://evil.example/InstallNET.sh" >&2\n'
                    'else\n'
                    '  echo "  HTTP/1.1 302 Found" >&2\n'
                    '  echo "  Location: https://good.example/InstallNET.sh" >&2\n'
                    'fi\n'
                    f'"{py_exe}" -c "import sys; sys.stdout.buffer.write(b\'#!/bin/bash\\n\' + b\'#\' * 60000)"\n',
                    encoding='utf-8',
                    newline='\n',
                )
                wget_stub.chmod(0o755)
                script_wg = (
                    'set -u\n'
                    f'PATH="{_to_posix_path(fbin)}:$PATH"\n'
                    f'IN_FILE="{_to_posix_path(root)}/InstallNET.sh"\n'
                    'INSTALLNET_URL="https://example.com/InstallNET.sh"\n'
                    'INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"\n'
                    'curl() { return 7; }\n'
                    + fn_valid + fn_dl
                    + 'download_installnet; echo "RC=$?"\n'
                )
                for mode in ('http', 'upper'):
                    r_bad = _run_sh_file(script_wg, cwd=root, extra_env={'HDR_MODE': mode})
                    self.assertIn('RC=1', r_bad.stdout, f'wget 明文降级模式 {mode} 未被拦截: {r_bad.stdout}{r_bad.stderr}')
                    self.assertFalse((root / 'InstallNET.sh').exists())
                    self.assertFalse((root / 'InstallNET.sh.wghdr').exists())
                r_good = _run_sh_file(script_wg, cwd=root, extra_env={'HDR_MODE': 'https'})
                self.assertIn('RC=0', r_good.stdout, r_good.stdout + r_good.stderr)
                self.assertFalse((root / 'InstallNET.sh.wghdr').exists())

    # ------------------------------------------------------------------ #73-7
    def test_73_7_usage_meter_core_multiprotocol_retired_propagation_and_none_active_users(self):
        """#73-7：多协议删号裁剪退役名单后仍同步次来源 rebaseline_users 防错扣 10 GB；active_users=None 不误丢重设标记。"""
        core = _load_module('usage-meter-core-20261007-v1.py', 'usage_meter_core_b73')
        ten_gb = 10 * 1024 ** 3

        # 场景 1：双协议下 alice 删号，hysteria 换 epoch 空采裁剪 retired_users，随后重建 alice；
        # reality 首次观测到旧进程残留 10 GB 计数器时必须重设基线，绝不把 10 GB 算给新户。
        state = {}
        core.apply_sample(state, 'hysteria', 'hy-e1', {'alice': {'tx': 1000, 'rx': 0}}, 1, active_users={'alice'})
        core.apply_sample(state, 'reality', 'xr-e1', {}, 1, active_users={'alice'})
        # 删号 alice 并记入 retired_users
        state.setdefault('retired_users', []).append('alice')
        state['totals'].pop('alice', None)
        # hysteria 重启换 epoch 且无 alice 游标 -> retired_users 被裁剪为空，但 reality 必须同步收到 rebaseline_users=['alice']
        core.apply_sample(state, 'hysteria', 'hy-e2', {}, 2, active_users=set())
        self.assertEqual(state['retired_users'], [], '无来源持有游标时仍应裁剪 retired_users 防无界增长')
        self.assertIn('alice', state['sources']['reality']['rebaseline_users'])
        # 同名重建 alice，reality 在旧 epoch 上报 10 GB 历史累计
        core.apply_sample(state, 'reality', 'xr-e1', {'alice': {'tx': ten_gb, 'rx': 0}}, 3, active_users={'alice'})
        self.assertEqual(core.total_bytes(state, 'alice'), 0, '重建同名新户绝不得被错扣旧户 10 GB 历史流量！')
        # 后续真实增长 512 字节正常计费
        core.apply_sample(state, 'reality', 'xr-e1', {'alice': {'tx': ten_gb + 512, 'rx': 0}}, 4, active_users={'alice'})
        self.assertEqual(core.total_bytes(state, 'alice'), 512)

        # 场景 2：active_users=None（缺省参数）时绝不得误清 rebaseline_users 而追缴旧账
        state2 = {}
        core.apply_sample(state2, 'reality', 'xr-e1', {'bob': {'tx': 100, 'rx': 0}}, 1, active_users={'bob'})
        state2['sources']['reality']['rebaseline_users'] = ['bob']
        state2['totals']['bob'] = {'reality': 0}
        core.apply_sample(state2, 'reality', 'xr-e1', {'bob': {'tx': ten_gb, 'rx': 0}}, 2, active_users=None)
        self.assertEqual(core.total_bytes(state2, 'bob'), 0, 'active_users=None 时不得误丢 rebaseline_users 追缴 10 GB！')
        core.apply_sample(state2, 'reality', 'xr-e1', {'bob': {'tx': ten_gb + 200, 'rx': 0}}, 3, active_users=None)
        self.assertEqual(core.total_bytes(state2, 'bob'), 200)

    # ------------------------------------------------------------------ #73-8
    def test_73_8_readers_read_bounded_json_nonblock_fifo_and_race_safety(self):
        """#73-8：_read_bounded_json 并入 O_NONBLOCK、转译 ELOOP/ENXIO，真 FIFO 竞态零阻塞零 FD 泄漏。"""
        readers = _load_module('usage-meter-readers-20261007-v1.py', 'usage_meter_readers_b73_8')
        src = self._read_repo('usage-meter-readers-20261007-v1.py')
        self.assertIn("getattr(os, 'O_NONBLOCK', 0)", src)
        self.assertIn('errno.ENXIO', src)

        # 1) 跨平台验证：ELOOP / ENXIO 统一转为 ValueError，且 fstat 非常规文件必关 fd
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'cfg.json'
            p.write_text('{"ok": true}', encoding='utf-8')
            fake_reg = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 12, 0, 0, 0))
            fake_fifo = os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))

            for err_no in (errno.ELOOP, errno.ENXIO):
                with mock.patch.object(readers.os, 'O_NOFOLLOW', 1, create=True), \
                        mock.patch.object(readers.os, 'O_NONBLOCK', 2, create=True), \
                        mock.patch.object(Path, 'lstat', return_value=fake_reg), \
                        mock.patch.object(readers.os, 'open', side_effect=OSError(err_no, 'blocked')) as m_open:
                    with self.assertRaisesRegex(ValueError, 'regular file'):
                        readers._read_bounded_json(p)
                    passed_flags = m_open.call_args[0][1]
                    self.assertTrue(passed_flags & 2, 'os.open 必须并入 O_NONBLOCK 标志')

            closed_fds = []
            with mock.patch.object(readers.os, 'O_NOFOLLOW', 1, create=True), \
                    mock.patch.object(readers.os, 'O_NONBLOCK', 2, create=True), \
                    mock.patch.object(Path, 'lstat', return_value=fake_reg), \
                    mock.patch.object(readers.os, 'open', return_value=987), \
                    mock.patch.object(readers.os, 'fstat', return_value=fake_fifo), \
                    mock.patch.object(readers.os, 'close', side_effect=closed_fds.append):
                with self.assertRaisesRegex(ValueError, 'regular file'):
                    readers._read_bounded_json(p)
            self.assertEqual(closed_fds, [987], 'fstat 拒绝非常规文件后必须立即关闭未移交 fd')

        # 2) POSIX 真 FIFO 竞态实测：绕过前置 lstat 直达 os.open 仍在 0.2s 内抛 ValueError 且零 FD 泄漏
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                fifo = Path(td) / 'trap.fifo'
                os.mkfifo(fifo)
                fd_dir = Path('/proc/self/fd')
                before_fds = len(list(fd_dir.iterdir())) if fd_dir.is_dir() else None
                fake_reg = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 12, 0, 0, 0))
                t0 = time.monotonic()
                with mock.patch.object(Path, 'lstat', return_value=fake_reg):
                    with self.assertRaisesRegex(ValueError, 'regular file'):
                        readers._read_bounded_json(fifo)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 0.5, f'真 FIFO 竞态竟阻塞了 {elapsed:.3f}s！')
                if before_fds is not None:
                    self.assertEqual(len(list(fd_dir.iterdir())), before_fds, 'FIFO 拒绝路径发生文件描述符泄漏')

    # ------------------------------------------------------------------ #73-9
    def test_73_9_parse_xray_omitempty_zero_value_and_strict_rejects(self):
        """#73-9：parse_xray 兼容 json:\"value,omitempty\" 省略键计 0，继续严拒显式非法值与重复省略行。"""
        readers = _load_module('usage-meter-readers-20261007-v1.py', 'usage_meter_readers_b73_9')

        # 单向与双向省略 value 均按 0 处理，不中断全服采集
        parsed = readers.parse_xray(json.dumps({
            'stat': [
                {'name': 'user>>>u1>>>traffic>>>uplink'},
                {'name': 'user>>>u1>>>traffic>>>downlink', 'value': '4096'},
                {'name': 'user>>>u2>>>traffic>>>uplink'},
                {'name': 'user>>>u2>>>traffic>>>downlink'},
            ]
        }))
        self.assertEqual(parsed, {
            'u1': {'tx': 0, 'rx': 4096},
            'u2': {'tx': 0, 'rx': 0},
        })

        # 显式非法 value 仍全部拒收
        for bad_val in (None, False, True, -1, '', 12.5, '1' * 31, '\uff11', [], {}):
            with self.subTest(bad_val=bad_val):
                payload = json.dumps({'stat': [{'name': 'user>>>u1>>>traffic>>>uplink', 'value': bad_val}]})
                with self.assertRaisesRegex(ValueError, 'invalid xray counter'):
                    readers.parse_xray(payload)

        # 重复零值省略条目或与 '0' 重复仍报 duplicate traffic stat
        for dup_rows in (
            [{'name': 'user>>>u1>>>traffic>>>uplink'}, {'name': 'user>>>u1>>>traffic>>>uplink'}],
            [{'name': 'user>>>u1>>>traffic>>>uplink'}, {'name': 'user>>>u1>>>traffic>>>uplink', 'value': '0'}],
        ):
            with self.assertRaisesRegex(ValueError, 'duplicate traffic stat'):
                readers.parse_xray(json.dumps({'stat': dup_rows}))

    # ------------------------------------------------------------------ #73-10
    def test_73_10_reality_online_per_user_isolation_total_budget_and_runtime_cooldown(self):
        """#73-10：单户瞬断隔离不连坐、总超时预算截停不派新进程、live_next_at 置后 finally 防轮询风暴。"""
        readers = _load_module('usage-meter-readers-20261007-v1.py', 'usage_meter_readers_b73_10')
        runtime = _load_module('usage-meter-runtime-20261007-v1.py', 'usage_meter_runtime_b73_10')

        cfg = {
            'hysteria': {'url': 'http://127.0.0.1:19996', 'secret': 'test-sec'},
            'reality': {'binary': '/usr/local/bin/xray', 'address': '127.0.0.1:19997'},
        }
        xray_cfg = {'policy': {'levels': {'0': {'statsUserOnline': True}}}}

        def make_reader(user_ids):
            portal_obj = {'users': {u: {} for u in user_ids}}

            def fake_read(path, *a, **kw):
                name = Path(path).name
                if name == 'usage-meter-config.json':
                    return json.dumps(cfg)
                if name == 'xray.json':
                    return json.dumps(xray_cfg)
                return json.dumps(portal_obj)

            return fake_read

        def make_core_live(user_ids):
            return io.BytesIO(json.dumps({
                'revision': 'teyir-live-ips-v1',
                'users': {u: {'connections': 1, 'ips': [f'198.51.100.{i + 1}']} for i, u in enumerate(user_ids)},
            }).encode('utf-8'))

        # 1) 3 户中第 2 户抛 CalledProcessError：不抹除第 1/3 户 Reality IP，且第 2 户原有 Hy2 IP 保留
        def cmd_mid_fail(args, timeout=8):
            if 'statsgetallonlineusers' in args:
                return json.dumps({'users': ['u1', 'u2', 'u3']})
            if '--email=u1' in args:
                return json.dumps({'ips': {'203.0.113.1': 100}})
            if '--email=u2' in args:
                raise subprocess.CalledProcessError(1, args)
            if '--email=u3' in args:
                return json.dumps({'ips': {'203.0.113.3': 300}})
            raise AssertionError(args)

        with mock.patch.object(readers.pathlib.Path, 'read_text', make_reader(['u1', 'u2', 'u3'])), \
                mock.patch.object(readers.pathlib.Path, 'is_file', return_value=True), \
                mock.patch.object(readers, 'service_running', return_value=True), \
                mock.patch.object(readers.urllib.request, 'urlopen', return_value=make_core_live(['u1', 'u2', 'u3'])), \
                mock.patch.object(readers, 'cmd', side_effect=cmd_mid_fail):
            users = readers.read_live_connections()['users']

        self.assertTrue(users['u1']['reality_ok'])
        self.assertIn('203.0.113.1', [x['ip'] for x in users['u1']['ips'] if x['protocol'] == 'Reality'])
        self.assertFalse(users['u2']['reality_ok'])
        self.assertEqual([x for x in users['u2']['ips'] if x['protocol'] == 'Reality'], [])
        self.assertEqual([x['ip'] for x in users['u2']['ips'] if x['protocol'] == 'Hy2'], ['198.51.100.2'])
        self.assertTrue(users['u3']['reality_ok'])
        self.assertIn('203.0.113.3', [x['ip'] for x in users['u3']['ips'] if x['protocol'] == 'Reality'])

        # 2) 总超时预算 10 秒截停：第 2 户后预算耗尽，绝不再为第 3/4/5 户派生进程，并仅将未查完用户标失败
        clock = {'t': 1000.0}
        queried_emails = []
        seen_timeouts = []

        def cmd_budget(args, timeout=8):
            if 'statsgetallonlineusers' in args:
                return json.dumps({'users': ['u1', 'u2', 'u3', 'u4', 'u5']})
            email_arg = next(a for a in args if a.startswith('--email='))
            queried_emails.append(email_arg.split('=', 1)[1])
            seen_timeouts.append(timeout)
            # 每户模拟耗时 6 秒：u1(1000->1006, rem=10->t=8), u2(1006->1012, rem=4->t=4), u3(rem=-2<=0 截停)
            clock['t'] += 6.0
            return json.dumps({'ips': {f'203.0.113.{len(queried_emails)}': 100}})

        with mock.patch.object(readers.time, 'monotonic', side_effect=lambda: clock['t']), \
                mock.patch.object(readers.pathlib.Path, 'read_text', make_reader(['u1', 'u2', 'u3', 'u4', 'u5'])), \
                mock.patch.object(readers.pathlib.Path, 'is_file', return_value=True), \
                mock.patch.object(readers, 'service_running', return_value=True), \
                mock.patch.object(readers.urllib.request, 'urlopen', return_value=make_core_live(['u1', 'u2', 'u3', 'u4', 'u5'])), \
                mock.patch.object(readers, 'cmd', side_effect=cmd_budget):
            users_b = readers.read_live_connections()['users']

        self.assertEqual(queried_emails, ['u1', 'u2'], f'超 10 秒总预算后不得再派新进程: {queried_emails}')
        self.assertEqual(seen_timeouts, [8.0, 4.0], f'单户超时必须受 min(8.0, 剩余预算) 约束: {seen_timeouts}')
        self.assertTrue(users_b['u1']['reality_ok'])
        self.assertTrue(users_b['u2']['reality_ok'])
        for uid in ('u3', 'u4', 'u5'):
            self.assertFalse(users_b[uid]['reality_ok'], f'未查完用户 {uid} 必须标 reality_ok=False')
            self.assertIn('超时', users_b[uid].get('reality_error', ''))

        # 3) runtime.PortalMeter.poll() 慢采集 20 秒后紧接 5 秒绝不重入，异常同样触发 15 秒冷却
        rt_clock = {'t': 100.0}
        live_calls = []

        def slow_live():
            live_calls.append(('ok', rt_clock['t']))
            rt_clock['t'] += 20.0
            return {'users': {}, 'sampled_at': 120}

        data = {'users': {}}
        meter = runtime.PortalMeter(data, threading.RLock(), lambda: None, {})
        meter.live_next_at = 0.0
        with mock.patch.object(runtime.time, 'monotonic', side_effect=lambda: rt_clock['t']), \
                mock.patch.object(runtime.readers, 'read_live_connections', side_effect=slow_live):
            meter.poll()
            self.assertEqual(len(live_calls), 1)
            self.assertEqual(meter.live_next_at, 135.0, '慢采集 20s 完成后应从结束时刻起算 15s 冷却')
            # 紧接 5 秒后（t=125 < 135）绝不能重入
            rt_clock['t'] = 125.0
            meter.poll()
            self.assertEqual(len(live_calls), 1, '冷却期内不得重入引发轮询风暴！')
            # 满 15 秒冷却后（t=135）正常再采集；模拟耗时 20s 后抛异常仍启动 15s 冷却
            def slow_fail():
                live_calls.append(('fail', rt_clock['t']))
                rt_clock['t'] += 20.0
                raise RuntimeError('boom')

            with mock.patch.object(runtime.readers, 'read_live_connections', side_effect=slow_fail):
                rt_clock['t'] = 135.0
                meter.poll()
                self.assertEqual(len(live_calls), 2)
                self.assertEqual(meter.live_next_at, 170.0)
                rt_clock['t'] = 160.0
                meter.poll()
                self.assertEqual(len(live_calls), 2, '异常慢采集后同样必须遵守 15 秒冷却！')

    # ------------------------------------------------------------------ 版本、日志与卫生
    def test_73_11_portal_version_2_86_changelog_and_file_hygiene(self):
        """门户版本号须不低于 2.86，变更日志第七十三批精确 10 条简体中文，改动文件编码、行尾与语法卫生全合格。"""
        ver_tuple = tuple(int(x) for x in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 86), f'PORTAL_VERSION 须不低于 2.86，实际: {portal.PORTAL_VERSION}')

        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        m = re.search(r'(?m)^## [^\n]*(?:第73批|第七十三批)[^\n]*$', changelog)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第73批/第七十三批章节标题')
        self.assertIn('2.86', m.group(0))
        after = changelog[m.end():]
        nxt = re.search(r'(?m)^## ', after)
        section = after[:nxt.start()] if nxt else after
        bullets = [ln for ln in section.splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十三批章节应精确含 10 条记录，实际: {len(bullets)}')

        changed_files = (
            'install.sh',
            'reinstall-debian13.sh',
            'usage-meter-core-20261007-v1.py',
            'usage-meter-readers-20261007-v1.py',
            'usage-meter-runtime-20261007-v1.py',
            'portal.py',
            'CHANGELOG.md',
            'tests/test_current_online_ips.py',
            'tests/test_install_core_lock_caddy_renew_timer_and_selfsigned_symlink_guards.py',
            'tests/test_usage_meter_accounting.py',
            'tests/test_batch73_security_and_reliability_guards.py',
        )
        for rel in changed_files:
            raw = (ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b'\xef\xbb\xbf'), f'{rel} 不得含 UTF-8 BOM')
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 必须为纯 LF 换行')
            text = raw.decode('utf-8')
            bad = [c for c in text if (ord(c) < 32 and c not in '\n\t') or (0xD800 <= ord(c) <= 0xDFFF)]
            self.assertEqual(bad, [], f'{rel} 存在异常控制字符或孤立代理项')

        # 改动源码 Python 文件禁止函数内 import
        for py_rel in (
            'usage-meter-core-20261007-v1.py',
            'usage-meter-readers-20261007-v1.py',
            'usage-meter-runtime-20261007-v1.py',
            'portal.py',
        ):
            tree = ast.parse((ROOT / py_rel).read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for sub in ast.walk(node):
                        if isinstance(sub, (ast.Import, ast.ImportFrom)):
                            self.fail(f'{py_rel} 函数 {node.name} 内禁止出现函数内 import（第 {sub.lineno} 行）')

        # 禁止 --max-filesize= 等号写法
        for sh_rel in ('install.sh', 'reinstall-debian13.sh'):
            self.assertNotIn('--max-filesize=', (ROOT / sh_rel).read_text(encoding='utf-8'), sh_rel)


if __name__ == '__main__':
    unittest.main()
