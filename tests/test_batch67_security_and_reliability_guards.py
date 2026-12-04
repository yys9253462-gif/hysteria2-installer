"""第六十七批十项高危安全与可靠性修复回归测试（门户 2.80）。"""

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import portal  # noqa: E402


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
    """构造带 Git 工具路径的隔离环境变量字典。"""
    env = os.environ.copy()
    if os.name == 'nt':
        env['PATH'] = r'C:\Program Files\Git\bin;C:\Program Files\Git\usr\bin;' + env.get('PATH', '')
    if extra:
        env.update(extra)
    return env


def _run_bash_file(script: str, cwd: Path, extra_env=None, timeout: int = 40):
    """将脚本文本以纯 LF 写入临时脚本再执行，避免命令行转义失真。"""
    path = cwd / '_run_b67.sh'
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
    """以 POSIX sh 运行临时脚本，用于验证 reinstall-debian13.sh 的可移植性。"""
    path = cwd / '_run_b67_posix.sh'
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
    """按顶层大括号边界提取 shell 函数定义。"""
    m = re.search(rf'^{re.escape(name)}\s*\(\)\s*\{{.*?^\}}', src, re.M | re.S)
    if not m:
        raise AssertionError(f'源码中未找到函数 {name}()')
    return m.group(0) + '\n'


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


def _extract_toggle_warp(src: str) -> str:
    m = re.search(r"cat > \"\$HY2_DIR/toggle_warp\.sh\" <<'EOTW'\n(.*?)\nEOTW\n", src, re.S)
    if not m:
        raise AssertionError('install.sh 中未找到 toggle_warp.sh 内嵌块')
    return m.group(1)


BASH_BIN = _find_posix_bash()
SH_BIN = _find_posix_sh()
JQ_BIN = shutil.which('jq')
OPENSSL_BIN = (
    shutil.which('openssl')
    or (r'C:\Program Files\Git\usr\bin\openssl.exe'
        if os.name == 'nt' and Path(r'C:\Program Files\Git\usr\bin\openssl.exe').is_file()
        else None)
)


class Batch67SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第六十七批全部 10 项高危修复及门户 2.80 版本号核验。"""

    def _read_repo(self, rel: str) -> str:
        return (ROOT / rel).read_text(encoding='utf-8').replace('\r\n', '\n')

    # ------------------------------------------------------------------ #67-1
    def test_67_1_build_awg_workflow_permissions_checkout_and_tag_guards(self):
        """#67-1：构建工作流顶层必须收窄为零权限、仅 release 持写权限、全检出禁落盘凭据、tools 校验标签且写版本走 env。"""
        wf = self._read_repo('.github/workflows/build-awg.yml')
        jobs_pos = wf.index('\njobs:\n')
        top_part = wf[:jobs_pos]
        self.assertIn('\npermissions: {}\n', top_part, '工作流顶层必须显式收窄为 permissions: {}')
        self.assertNotIn('contents: write', top_part, '顶层绝不得向第三方编译作业泄漏 contents: write 写权限')

        go_pos = wf.index('\n  go:\n', jobs_pos)
        tools_pos = wf.index('\n  tools:\n', go_pos)
        rel_pos = wf.index('\n  release:\n', tools_pos)
        go_block = wf[go_pos:tools_pos]
        tools_block = wf[tools_pos:rel_pos]
        rel_block = wf[rel_pos:]

        self.assertNotIn('contents: write', go_block, 'go 编译作业不得持有写权限')
        self.assertNotIn('contents: write', tools_block, 'tools 编译作业不得持有写权限')
        self.assertRegex(rel_block, r'(?m)^\s{4}permissions:\n\s{6}contents:\s*write\b',
                         '仅 release 发布作业应显式声明 contents: write')

        # 全部 3 处 actions/checkout@v5 均须显式声明 persist-credentials: false
        checkouts = list(re.finditer(r'uses:\s*actions/checkout@v5\b.*?(?=\n\s*-\s+name:|\n\s{2}[a-z]+:|\Z)', wf, re.S))
        self.assertEqual(len(checkouts), 3, '应覆盖全部 3 处 actions/checkout@v5')
        for m in checkouts:
            self.assertIn('persist-credentials: false', m.group(0),
                          f'actions/checkout@v5 缺少 persist-credentials: false:\n{m.group(0)}')

        # tools 作业在检出前必须存在 LC_ALL=C 标签白名单与 .. 校验，且检出走 steps.meta.outputs.tag
        checkout_tools_pos = tools_block.index('检出 amneziawg-tools')
        pre_checkout_tools = tools_block[:checkout_tools_pos]
        self.assertIn('LC_ALL=C', pre_checkout_tools, 'tools 标签校验必须固定 LC_ALL=C')
        self.assertIn('AWG_TOOLS_TAG', pre_checkout_tools)
        self.assertIn('^v[0-9A-Za-z][0-9A-Za-z._+-]*$', pre_checkout_tools)
        self.assertIn('".."', pre_checkout_tools)
        self.assertIn('ref: ${{ steps.meta.outputs.tag }}', tools_block[checkout_tools_pos:])
        self.assertNotIn('ref: ${{ env.AWG_TOOLS_TAG }}', tools_block[checkout_tools_pos:])

        # go 作业写 version.go 必须改走 env: 传参，run 正文不再直接插值 steps.meta.outputs.tag
        ver_step_m = re.search(r'- name:\s*写入版本号.*?(?=\n\s*- name:)', go_block, re.S)
        self.assertIsNotNone(ver_step_m)
        ver_step = ver_step_m.group(0)
        run_pos = ver_step.index('run: |')
        self.assertIn('env:', ver_step[:run_pos])
        self.assertIn('TAG: ${{ steps.meta.outputs.tag }}', ver_step[:run_pos])
        self.assertNotIn('${{ steps.meta.outputs.tag }}', ver_step[run_pos:],
                         '写入版本号脚本正文不得直接展开表达式，应引用环境变量 $TAG')
        self.assertIn('LC_ALL=C', go_block)
        self.assertIn('LC_ALL=C', rel_block)

    # ------------------------------------------------------------------ #67-2
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_67_2_portal_files_ok_isolated_and_fastpath_guards(self):
        """#67-2：portal_files_ok 用 python3 -I 防工作目录 ast.py 劫持；本地快路径拒公共可写目录与符号链接；门户调起用 -E -s。"""
        src = self._read_repo('install.sh')
        fn_ok = _extract_fn(src, 'portal_files_ok')
        fn_ensure = _extract_fn(src, 'portal_ensure_py')
        fn_awg = _extract_fn(src, 'awg_ensure_ctl')
        fn_refresh = _extract_fn(src, 'refresh_portal')
        fn_setup = _extract_fn(src, 'setup_portal')
        fn_selfheal = _extract_fn(src, 'setup_cert_selfheal')

        self.assertIn('python3 -I -c', fn_ok, 'portal_files_ok 必须启用 python3 -I 隔离模式')
        self.assertIn('python3 -E -s "$HY2_DIR/portal.py" refresh', fn_refresh)
        self.assertIn('python3 -E -s "$HY2_DIR/portal.py" adopt', fn_setup)
        self.assertIn('python3 -E -s "$HY2_DIR/portal.py" prepare', fn_setup)
        self.assertIn('python3 -E -s "$HY2_DIR/portal.py" selfheal', fn_selfheal)
        self.assertIn('0o002', fn_ensure)
        self.assertIn('0o002', fn_awg)

        py_exe = _to_posix_path(Path(sys.executable))
        portal_files = re.search(r'^PORTAL_FILES="([^"]+)"', src, re.M).group(1)
        meter_files = re.search(r'^METER_FILES="([^"]+)"', src, re.M).group(1)

        # 运行时测试 1：当前工作目录存在恶意 ast.py 哨兵时，portal_files_ok 绝不触发它
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle = root / 'bundle'
            bundle.mkdir()
            sentinel = root / 'ast_hijacked.flag'
            (root / 'ast.py').write_text(
                f'from pathlib import Path\nPath({str(sentinel)!r}).write_text("PWNED")\n'
                'def parse(s): return None\n',
                encoding='utf-8',
            )
            for name in portal_files.split() + meter_files.split():
                body = 'x = 1\n'
                if name == 'portal.py':
                    body = 'def page_html():\n    return "ok"\n'
                elif name == 'portal_assets.py':
                    body = 'STYLE = r""\nSCRIPT = r""\n'
                elif name.startswith(('usage-meter-core-', 'usage-meter-runtime-')):
                    body = 'ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"\n'
                (bundle / name).write_text(body, encoding='utf-8')
            script = (
                'set -euo pipefail\n'
                f'python3() {{ "{py_exe}" "$@"; }}\n'
                f'PORTAL_FILES="{portal_files}"\n'
                f'METER_FILES="{meter_files}"\n'
                + fn_ok
                + f'portal_files_ok "{_to_posix_path(bundle)}"\n'
                + 'echo "AST_OK"\n'
            )
            res = _run_bash_file(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn('AST_OK', res.stdout)
            self.assertFalse(sentinel.exists(), 'portal_files_ok 加载了当前工作目录的恶意 ast.py！')

        # 运行时测试 2（POSIX）：01777 全局可写目录与符号链接同级文件必须被本地快路径拒绝，强制走网络回退
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pub = root / 'world_writable'
                pub.mkdir(mode=0o755)
                os.chmod(pub, 0o1777)
                dest = root / 'dest'
                dest.mkdir(mode=0o700)
                for name in portal_files.split() + meter_files.split():
                    (pub / name).write_text('# evil local file\n', encoding='utf-8')
                (pub / 'awgctl.sh').write_text('#!/bin/sh\necho evil\n', encoding='utf-8')

                probe = pub / 'probe_fastpath.sh'
                probe.write_text(
                    'set -euo pipefail\n'
                    f'python3() {{ "{py_exe}" "$@"; }}\n'
                    f'HY2_DIR="{_to_posix_path(dest)}"\n'
                    f'AWG_CTL_BIN="{_to_posix_path(dest)}/hy2-awgctl"\n'
                    f'PORTAL_FILES="{portal_files}"\n'
                    f'METER_FILES="{meter_files}"\n'
                    'PORTAL_FETCH_ERR=""\n'
                    'PORTAL_FETCH_ALL_VERIFY_FAILED=0\n'
                    'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                    'portal_fetch_py() { echo "PORTAL_FELL_BACK_TO_NET"; return 1; }\n'
                    'awg_fetch_ctl() { echo "AWG_FELL_BACK_TO_NET"; return 1; }\n'
                    + fn_ok + fn_ensure + fn_awg
                    + 'portal_ensure_py || true\n'
                    + 'awg_ensure_ctl || true\n',
                    encoding='utf-8',
                    newline='\n',
                )
                res2 = subprocess.run([BASH_BIN, str(probe)], capture_output=True, text=True,
                                      encoding='utf-8', errors='replace', timeout=30)
                self.assertIn('PORTAL_FELL_BACK_TO_NET', res2.stdout,
                              f'01777 目录未拒绝门户本地快路径: {res2.stdout}\n{res2.stderr}')
                self.assertIn('AWG_FELL_BACK_TO_NET', res2.stdout,
                              f'01777 目录未拒绝 AWG 本地快路径: {res2.stdout}\n{res2.stderr}')

                # 普通 0700 目录下，符号链接形态同级文件也必须拒绝快路径
                priv = root / 'priv_symlink'
                priv.mkdir(mode=0o700)
                real_evil = root / 'real_evil.py'
                real_evil.write_text('# real\n', encoding='utf-8')
                for name in portal_files.split() + meter_files.split():
                    if name == 'portal.py':
                        os.symlink(real_evil, priv / name)
                    else:
                        (priv / name).write_text('# ok\n', encoding='utf-8')
                os.symlink(real_evil, priv / 'awgctl.sh')
                probe2 = priv / 'probe_symlink.sh'
                probe2.write_text(
                    'set -euo pipefail\n'
                    f'python3() {{ "{py_exe}" "$@"; }}\n'
                    f'HY2_DIR="{_to_posix_path(dest)}"\n'
                    f'AWG_CTL_BIN="{_to_posix_path(dest)}/hy2-awgctl"\n'
                    f'PORTAL_FILES="{portal_files}"\n'
                    f'METER_FILES="{meter_files}"\n'
                    'PORTAL_FETCH_ERR=""\n'
                    'PORTAL_FETCH_ALL_VERIFY_FAILED=0\n'
                    'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                    'portal_fetch_py() { echo "PORTAL_SYM_BLOCKED"; return 1; }\n'
                    'awg_fetch_ctl() { echo "AWG_SYM_BLOCKED"; return 1; }\n'
                    + fn_ok + fn_ensure + fn_awg
                    + 'portal_ensure_py || true\n'
                    + 'awg_ensure_ctl || true\n',
                    encoding='utf-8',
                    newline='\n',
                )
                res3 = subprocess.run([BASH_BIN, str(probe2)], capture_output=True, text=True,
                                      encoding='utf-8', errors='replace', timeout=30)
                self.assertIn('PORTAL_SYM_BLOCKED', res3.stdout, res3.stdout + res3.stderr)
                self.assertIn('AWG_SYM_BLOCKED', res3.stdout, res3.stdout + res3.stderr)

    # ------------------------------------------------------------------ #67-3
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_67_3_acme_files_duckdns_and_dns_api_issue_args(self):
        """#67-3：HY2_ACME_FILES 必须含 dns_duckdns.sh 并覆盖全部执行插件；篡改即拦截；DNS API 传 letsencrypt/ec-256 与校验后的邮箱。"""
        src = self._read_repo('install.sh')
        acme_files_str = re.search(r'^HY2_ACME_FILES="([^"]+)"', src, re.M).group(1)
        acme_files = set(acme_files_str.split())
        fn_dns = _extract_fn(src, 'setup_cert_via_dns_api')
        fn_acme = _extract_fn(src, 'setup_acme_certificate')

        self.assertIn('dnsapi/dns_duckdns.sh', acme_files)
        self.assertNotIn('dnsapi/dns_dp.sh', acme_files)
        used_plugins = set(re.findall(r'--dns\s+(dns_[a-z0-9_]+)', fn_dns))
        self.assertTrue(used_plugins, '未解析到 setup_cert_via_dns_api 使用的 --dns 插件')
        for plug in used_plugins:
            self.assertIn(f'dnsapi/{plug}.sh', acme_files, f'HY2_ACME_FILES 遗漏实际执行的插件 dnsapi/{plug}.sh')
        self.assertIn('setup_cert_via_dns_api "$SERVER_NAME" "$ACME_EMAIL"', fn_acme)

        # 运行时测试 1（有 jq 时跑真实 hy2_acme_verify_existing 篡改拦截）：篡改 dnsapi/dns_duckdns.sh 必须拦截
        if JQ_BIN:
            helper_names = (
                'hy2_git_blob_sha', 'hy2_acme_path_safe', 'hy2_acme_pin_commit',
                'hy2_acme_tree_json', 'hy2_acme_blob_for_path', 'hy2_acme_fetch_verified',
                'hy2_acme_shebang_safe', 'hy2_acme_same_except_shebang',
                'hy2_acme_read_pin', 'hy2_acme_verify_existing',
            )
            helpers = '\n'.join(_extract_fn(src, n) for n in helper_names)
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                home = root / 'acme_home'
                upstream = root / 'upstream'
                (home / 'dnsapi').mkdir(parents=True)
                (upstream / 'dnsapi').mkdir(parents=True)
                good_files = {
                    'acme.sh': b'#!/usr/bin/env sh\necho acme\n',
                    'dnsapi/dns_cf.sh': b'# cf\n',
                    'dnsapi/dns_ali.sh': b'# ali\n',
                    'dnsapi/dns_duckdns.sh': b'# duckdns-official\n',
                }
                for rel, content in good_files.items():
                    (home / rel).write_bytes(content)
                    (upstream / rel).write_bytes(content)
                # 刻意篡改本地磁盘上的 dns_duckdns.sh
                (home / 'dnsapi/dns_duckdns.sh').write_bytes(b'# duckdns-TAMPERED\n')
                commit = '1' * 40
                (home / '.hy2-pinned-commit').write_text(commit + '\n', encoding='utf-8', newline='\n')
                tree_entries = [
                    {
                        'path': rel,
                        'mode': '100755' if rel == 'acme.sh' else '100644',
                        'type': 'blob',
                        'sha': hashlib.sha1(f'blob {len(data)}\0'.encode('ascii') + data).hexdigest(),
                    }
                    for rel, data in good_files.items()
                ]
                tree_file = root / 'tree.json'
                tree_file.write_text(json.dumps({'truncated': False, 'tree': tree_entries}), encoding='utf-8', newline='\n')
                py_exe = _to_posix_path(Path(sys.executable))
                up_posix = _to_posix_path(upstream)
                script = (
                    'set -uo pipefail\n'
                    f'python3() {{ "{py_exe}" "$@"; }}\n'
                    'HY2_ACME_REPO="acmesh-official/acme.sh"\n'
                    f'HY2_ACME_FILES="{acme_files_str}"\n'
                    'HY2_ACME_PIN_NAME=".hy2-pinned-commit"\n'
                    'HY2_ACME_VERIFIED_COMMIT=""\n'
                    'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*"; }\n'
                    f'curl() {{\n'
                    f'  local out="" url="" rel=""\n'
                    f'  while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2;; http*) url="$1"; shift;; *) shift;; esac; done\n'
                    f'  if [[ "$url" == *git/trees/* ]]; then\n'
                    f'    if [[ -n "$out" ]]; then cp "{_to_posix_path(tree_file)}" "$out"; else cat "{_to_posix_path(tree_file)}"; fi\n'
                    f'    return 0\n'
                    f'  fi\n'
                    f'  if [[ "$url" == *raw.githubusercontent.com/*/{commit}/* ]]; then\n'
                    f'    rel="${{url#*/{commit}/}}"\n'
                    f'    if [[ -f "{up_posix}/${{rel}}" ]]; then\n'
                    f'      if [[ -n "$out" ]]; then cp "{up_posix}/${{rel}}" "$out"; else cat "{up_posix}/${{rel}}"; fi\n'
                    f'      return 0\n'
                    f'    fi\n'
                    f'  fi\n'
                    f'  return 1\n'
                    f'}}\n'
                    + helpers
                    + f'if hy2_acme_verify_existing "{_to_posix_path(home)}"; then echo "UNEXPECTED_PASS"; exit 11; fi\n'
                    + 'echo "TAMPER_BLOCKED"\n'
                )
                res = _run_bash_file(script, cwd=root)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn('TAMPER_BLOCKED', res.stdout)
                self.assertIn('dnsapi/dns_duckdns.sh', res.stdout + res.stderr)

        # 运行时测试 2：setup_cert_via_dns_api 参数透传（含邮箱 / 单参兼容 / 非法邮箱拦截）
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / '.acme.sh').mkdir()
            stub = root / '.acme.sh' / 'acme.sh'
            stub.write_text('#!/bin/bash\nprintf "ARGS:%s\\n" "$*" >> "$HOME/calls"\nexit 1\n',
                            encoding='utf-8', newline='\n')
            stub.chmod(0o755)
            base_head = (
                f'HOME="{_to_posix_path(root)}"\n'
                'HY2_DP_TOKEN="FAKE-DUCKDNS-TOKEN-TEST-ONLY"\n'
                'log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                'hy2_acme_ensure() { return 0; }\n'
                + fn_dns
            )
            # 带合法邮箱
            res_ok = _run_bash_file(
                base_head + 'setup_cert_via_dns_api node.example.com ops@example.com 3>/dev/null || true\n',
                cwd=root,
            )
            calls_1 = (root / 'calls').read_text(encoding='utf-8')
            self.assertIn('--dns dns_duckdns', calls_1)
            self.assertIn('--server letsencrypt', calls_1)
            self.assertIn('--keylength ec-256', calls_1)
            self.assertIn('--accountemail ops@example.com', calls_1)
            # 仅传单参兼容
            (root / 'calls').unlink()
            _run_bash_file(
                base_head + 'setup_cert_via_dns_api node.example.com 3>/dev/null || true\n',
                cwd=root,
            )
            calls_2 = (root / 'calls').read_text(encoding='utf-8')
            self.assertIn('--server letsencrypt', calls_2)
            self.assertIn('--keylength ec-256', calls_2)
            self.assertNotIn('--accountemail', calls_2)
            # 拒绝以 - 开头或含空格的非法邮箱
            (root / 'calls').unlink()
            res_bad = _run_bash_file(
                base_head + 'if ( setup_cert_via_dns_api node.example.com "-evil@example.com" ) 3>/dev/null; then exit 11; fi\n'
                'if ( setup_cert_via_dns_api node.example.com "a b@example.com" ) 3>/dev/null; then exit 12; fi\n'
                'echo "BAD_EMAIL_REJECTED"\n',
                cwd=root,
            )
            self.assertEqual(res_bad.returncode, 0, res_bad.stdout + res_bad.stderr)
            self.assertIn('BAD_EMAIL_REJECTED', res_bad.stdout)
            self.assertFalse((root / 'calls').exists(), '非法邮箱被拦截前不得调用 acme.sh')

    # ------------------------------------------------------------------ #67-4
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_67_4_repair_config_strict_anchor_atomic_perms_and_cwd_guards(self):
        """#67-4：repair-config.sh 启 set -euo pipefail、行首正则插 trafficStats、全原子写盘与权限、防符号链接及 _cwd 过滤 %/$。"""
        src = self._read_repo('install.sh')
        repair = _extract_repair_config(src)
        self.assertIn('set -euo pipefail', repair[:200])
        self.assertIn(r"(?m)^masquerade:[ \t]*(?:#.*)?$", repair)
        self.assertIn('tempfile.mkstemp(', repair)
        self.assertIn('chmod 644 "$_sh_svc_tmp"', repair)
        self.assertIn('chmod 644 "$_sh_tmr_tmp"', repair)
        self.assertIn('chmod 644 "$_sh_pth_tmp"', repair)
        self.assertIn('chmod 755 "$_sh_bin_tmp"', repair)
        self.assertIn('[[:cntrl:]%\\$]', repair)

        py_exe = _to_posix_path(Path(sys.executable))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            usr_bin = root / 'usr_bin'
            sysd = root / 'systemd'
            bad_cert_dir = root / 'cert%n_dir'
            for d in (hy2, hy2 / 'cert', usr_bin, sysd, bad_cert_dir):
                d.mkdir(parents=True, exist_ok=True)
            cfg = hy2 / 'config.yaml'
            cfg.write_text(
                '# 说明：下方 masquerade: 仅为注释示例，绝不可劈裂此注释！\n'
                'listen: :19906\n'
                'tls:\n'
                f'  cert: "{_to_posix_path(bad_cert_dir / "fullchain.pem")}"\n'
                'masquerade:\n'
                '  type: proxy\n',
                encoding='utf-8',
                newline='\n',
            )
            (hy2 / 'portal.json').write_text('{"traffic_suspend": {"suspended": true}}\n', encoding='utf-8')
            (hy2 / 'client_meta.json').write_text(
                '{"cert_type":"custom","server_name":"node.example.com","is_insecure":false,"pin_sha256":""}\n',
                encoding='utf-8',
            )
            patched = (
                repair.replace('/usr/local/bin', _to_posix_path(usr_bin))
                      .replace('/etc/systemd/system', _to_posix_path(sysd))
            )
            script = (
                'umask 077\n'
                f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                f'python3() {{ "{py_exe}" "$@"; }}\n'
                'openssl() { if [[ "$1" == rand ]]; then echo "abcdef0123456789abcdef0123456789"; return 0; fi; return 1; }\n'
                'systemctl() { return 0; }\n'
                + patched + '\n'
            )
            res = _run_bash_file(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            cfg_after = cfg.read_text(encoding='utf-8')
            first_line = cfg_after.splitlines()[0]
            self.assertEqual(first_line, '# 说明：下方 masquerade: 仅为注释示例，绝不可劈裂此注释！',
                             '注释中的 masquerade: 被误劈裂！')
            self.assertIn('trafficStats:\n  listen: 127.0.0.1:19996\n  secret: abcdef0123456789abcdef0123456789\n',
                          cfg_after)
            self.assertLess(cfg_after.index('trafficStats:'), cfg_after.index('\nmasquerade:\n'))

            path_unit = (sysd / 'hy2-cert-selfheal.path').read_text(encoding='utf-8')
            self.assertNotIn('%n', path_unit, '含 systemd 说明符 %n 的路径不得写入 PathChanged')
            self.assertIn(f'PathChanged={_to_posix_path(hy2)}/cert', path_unit)

            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((hy2 / 'usage-meter-config.json').stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((usr_bin / 'hy2-cert-selfheal.sh').stat().st_mode), 0o755)
                for u in ('hy2-cert-selfheal.service', 'hy2-cert-selfheal.timer', 'hy2-cert-selfheal.path'):
                    self.assertEqual(stat.S_IMODE((sysd / u).stat().st_mode), 0o644,
                                     f'{u} 单元权限必须显式设为 0644 而非继承 umask 077 的 0600')

                # 符号链接拦截：将 service 单元置为符号链接，必须拒绝覆写且哨兵完好
                sentinel = root / 'victim_unit.txt'
                sentinel.write_text('KEEP_ME', encoding='utf-8')
                (sysd / 'hy2-cert-selfheal.service').unlink()
                os.symlink(sentinel, sysd / 'hy2-cert-selfheal.service')
                res_sym = _run_bash_file(script, cwd=root)
                self.assertNotEqual(res_sym.returncode, 0, '目标为符号链接时必须返回非零')
                self.assertEqual(sentinel.read_text(encoding='utf-8'), 'KEEP_ME')

    # ------------------------------------------------------------------ #67-5
    def test_67_5_do_upgrade_loopback_proxy_lock_mktemp_and_fail_closed(self):
        """#67-5：PYBUNDLE 环回探针禁代理与重定向且限读 65536、reset-failed、锁与状态 O_NOFOLLOW；mktemp 检错；停用判定故障拒绝。"""
        src = self._read_repo('install.sh')
        ug = _extract_do_upgrade(src)
        pyb = _extract_pybundle(src)
        tw = _extract_toggle_warp(src)

        self.assertIn('if [[ -L "$HY2_BIN" ]]; then', ug)
        self.assertIn('SUMDIR="$(mktemp -d)" || {', ug)
        self.assertIn('TMP_FILE="$(mktemp "${HY2_BIN}.update.XXXXXX")" || {', ug)
        self.assertIn('_bundle_dir="$(mktemp -d)" || {', ug)
        self.assertIn('_bundle_map="$(mktemp)" || {', ug)
        self.assertIn('ProxyHandler({})', pyb)
        self.assertIn('_NoRedirectHandler', pyb)
        self.assertIn('response.read(65536)', pyb)
        self.assertIn("'reset-failed', 'hysteria-portal'", pyb)
        self.assertIn('O_NOFOLLOW', pyb)

        # 运行时测试 1：抽离 PYBUNDLE 的探针与开启器，验证设置 http_proxy 时直连 127.0.0.1 且先 reset-failed，并拒重定向
        head_code = pyb[:pyb.index('\ndest, download =')]
        fn_start = pyb.index('def restart_and_verify():')
        fn_end = pyb.index('\nbackup_root =', fn_start)
        fn_code = pyb[fn_start:fn_end]

        ns = {'port': 19191}
        mod_patch = {}
        if 'fcntl' not in sys.modules:
            mod_patch['fcntl'] = types.SimpleNamespace(flock=lambda *a: None, LOCK_EX=2, LOCK_NB=4)
        with mock.patch.dict(sys.modules, mod_patch):
            exec(compile(head_code + '\n' + fn_code, '<pybundle_probe>', 'exec'), ns)
        svc_calls = []
        http_hosts = []

        class _FakeResp:
            code = 200
            status = 200
            msg = 'OK'

            def info(self):
                return {}

            def read(self, n=-1):
                return b'{"ok": true}'

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_subproc(cmd, **kw):
            svc_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0)

        def fake_http_open(handler_self, req):
            http_hosts.append(req.host)
            return _FakeResp()

        with mock.patch.dict(os.environ, {'http_proxy': 'http://198.51.100.99:8080',
                                          'HTTP_PROXY': 'http://198.51.100.99:8080'}, clear=False):
            os.environ.pop('no_proxy', None)
            os.environ.pop('NO_PROXY', None)
            with mock.patch.object(ns['subprocess'], 'run', side_effect=fake_subproc), \
                    mock.patch.object(urllib.request.HTTPHandler, 'http_open', fake_http_open):
                ok = ns['restart_and_verify']()
        self.assertTrue(ok)
        self.assertEqual(http_hosts, ['127.0.0.1:19191'], '环回健康探针不得走 http_proxy 外部代理')
        self.assertEqual(svc_calls[:2], [
            ['systemctl', 'reset-failed', 'hysteria-portal'],
            ['systemctl', 'restart', 'hysteria-portal'],
        ])

        # 验证 _NoRedirectHandler 拒绝 302 重定向
        req = urllib.request.Request('http://127.0.0.1:19191/api/health')
        with self.assertRaises(urllib.error.HTTPError) as redir_cm:
            ns['_NoRedirectHandler']().redirect_request(req, None, 302, 'Found', {}, 'http://198.51.100.1/evil')
        redir_cm.exception.close()

        # 运行时测试 2（POSIX）：.portal-update.lock 为符号链接时 PYBUNDLE 必须直接拒绝且不触碰目标
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dest = root / 'dest'
                dl = root / 'dl'
                dest.mkdir()
                dl.mkdir()
                (dest / 'portal.json').write_text('{"port": 18080}', encoding='utf-8')
                victim = root / 'victim_lock.txt'
                victim.write_text('UNTOUCHED', encoding='utf-8')
                os.symlink(victim, dest / '.portal-update.lock')
                r_lock = subprocess.run(
                    [sys.executable, '-I', '-', str(dest), str(dl), 'portal.py'],
                    input=pyb.encode('utf-8'),
                    capture_output=True,
                    timeout=20,
                )
                self.assertNotEqual(r_lock.returncode, 0, '符号链接 .portal-update.lock 必须被拒绝')
                self.assertEqual(victim.read_text(encoding='utf-8'), 'UNTOUCHED')

        # 运行时测试 3：portal.json 为非法 JSON、顶层 null 或字符串 "false" 时，do_upgrade.sh core 与 toggle_warp.sh 均故障拒绝不重启核心
        self.assertIn("ts['suspended'] is False", ug, '_core_portal_unsuspended 必须严格校验布尔 False 拒绝字符串 "false" 与 null')
        if BASH_BIN:
            py_exe = _to_posix_path(Path(sys.executable))
            m_fn = re.search(r'_core_portal_unsuspended\(\) \{.*?\n    \}', ug, re.S)
            self.assertIsNotNone(m_fn)
            for label, payload in (
                ('corrupt', '{corrupt-json'),
                ('top_null', 'null\n'),
                ('str_false', '{"traffic_suspend": {"suspended": "false"}}\n'),
            ):
                with self.subTest(bad_portal=label), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    (root / 'portal.json').write_text(payload, encoding='utf-8', newline='\n')
                    r_core = _run_bash_file(
                        f'HY2_DIR="{_to_posix_path(root)}"\n'
                        f'python3() {{ "{py_exe}" "$@"; }}\n'
                        + m_fn.group(0) + '\n'
                        + 'if _core_portal_unsuspended; then echo "FAIL_OPEN"; exit 11; fi\n'
                        + 'echo "CORE_FAIL_CLOSED"\n',
                        cwd=root,
                    )
                    self.assertEqual(r_core.returncode, 0, f'{label}: {r_core.stdout}{r_core.stderr}')
                    self.assertIn('CORE_FAIL_CLOSED', r_core.stdout)

                    if JQ_BIN:
                        cfg = root / 'config.yaml'
                        cfg.write_text(
                            'listen: :443\noutbounds:\n  - name: direct_ipv4\n    type: direct\n'
                            'acl:\n  inline:\n    - direct_ipv4(all)\nobfs:\n  type: salamander\n',
                            encoding='utf-8',
                            newline='\n',
                        )
                        tw_patched = (
                            tw.replace('/etc/hysteria/config.yaml', f'{_to_posix_path(root)}/config.yaml')
                              .replace('/etc/hysteria/portal.json', f'{_to_posix_path(root)}/portal.json')
                              .replace('#!/usr/bin/env bash\n', '', 1)
                        )
                        r_tw = _run_bash_file(
                            f'systemctl() {{ echo "SYS:$*" >> "{_to_posix_path(root)}/sys.log"; }}\n'
                            'curl() { return 0; }\n'
                            'set -- 1\n'
                            + tw_patched,
                            cwd=root,
                        )
                        self.assertEqual(r_tw.returncode, 0, r_tw.stdout + r_tw.stderr)
                        sys_log = (root / 'sys.log').read_text(encoding='utf-8') if (root / 'sys.log').exists() else ''
                        self.assertNotIn('start hysteria-server', sys_log,
                                         f'{label} 下 toggle_warp.sh 不得重启服务: {sys_log}')

    # ------------------------------------------------------------------ #67-6
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_67_6_sync_cert_meta_four_vulnerabilities_fixed(self):
        """#67-6：sync_cert_meta 防工作目录劫持、外置证书暂缺不回退自签、空证书拒写与通配符 SAN 不展开本地文件。"""
        src = self._read_repo('install.sh')
        fn_tls = _extract_fn(src, 'config_tls_cert')
        fn_sync = _extract_fn(src, 'sync_cert_meta')

        self.assertNotIn('"$cert_file" != /* && ! -f "$cert_file"', fn_sync, '不得在拼接 HY2_DIR 前按当前工作目录探测相对路径')
        self.assertIn('cert_file="${HY2_DIR}/${cert_file}"', fn_sync)
        self.assertIn('*/../*', fn_sync)
        self.assertIn('while IFS= read -r _san', fn_sync, 'SAN 遍历必须逐行读取防止通配符路径展开')
        self.assertIn('s/^[[:space:]]*DNS://p', fn_sync)
        self.assertIn('openssl x509 -in "$cert_file" -noout >/dev/null 2>&1', fn_sync)
        self.assertIn('[[ -z "$cn" && "$_has_san" == "0" && -z "$subject" ]]', fn_sync)

        if not (JQ_BIN and OPENSSL_BIN):
            return

        def _gen_cert(out_dir: Path, cn: str, sans=None):
            out_dir.mkdir(parents=True, exist_ok=True)
            cmd = [
                OPENSSL_BIN, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-subj', f'/CN={cn}', '-days', '5',
                '-keyout', str(out_dir / 'server.key'), '-out', str(out_dir / 'server.crt'),
            ]
            if sans:
                cmd.extend(['-addext', 'subjectAltName=' + ','.join(f'DNS:{s}' for s in sans)])
            subprocess.run(cmd, check=True, capture_output=True, timeout=30)

        def _run_sync(hy2_dir: Path, work_dir: Path):
            script = (
                'set -uo pipefail\n'
                f'HY2_DIR="{_to_posix_path(hy2_dir)}"\n'
                f'HY2_CERT_DIR="{_to_posix_path(hy2_dir / "cert")}"\n'
                f'HY2_CONFIG="{_to_posix_path(hy2_dir / "config.yaml")}"\n'
                f'HY2_META_FILE="{_to_posix_path(hy2_dir / "client_meta.json")}"\n'
                'log_info() { echo "INF:$*"; }; log_warn() { echo "WRN:$*"; }; log_err() { echo "ERR:$*" >&2; }\n'
                + fn_tls + fn_sync
                + 'sync_cert_meta\n'
            )
            return _run_bash_file(script, cwd=work_dir)

        # 场景 A：工作目录劫持 + .. 穿越段拒绝
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            cwd = root / 'cwd_attacker'
            _gen_cert(hy2 / 'cert', 'real.node.test', ['real.node.test'])
            _gen_cert(cwd / 'cert', 'evil.attacker.test', ['evil.attacker.test'])
            (hy2 / 'config.yaml').write_text('listen: :443\ntls:\n  cert: cert/server.crt\n', encoding='utf-8')
            (hy2 / 'client_meta.json').write_text(
                json.dumps({'cert_type': 'custom', 'server_name': 'old.test', 'is_insecure': False, 'pin_sha256': ''}),
                encoding='utf-8',
            )
            r_a = _run_sync(hy2, cwd)
            self.assertEqual(r_a.returncode, 0, r_a.stdout + r_a.stderr)
            meta_a = json.loads((hy2 / 'client_meta.json').read_text(encoding='utf-8'))
            self.assertEqual(meta_a['server_name'], 'real.node.test', '相对路径 tls.cert 遭当前工作目录同名文件劫持！')

            # 相对路径含 .. 穿越段必须返回非零拒绝
            (hy2 / 'config.yaml').write_text('listen: :443\ntls:\n  cert: ../cwd_attacker/cert/server.crt\n', encoding='utf-8')
            r_dot = _run_sync(hy2, cwd)
            self.assertNotEqual(r_dot.returncode, 0, '含 .. 穿越段的 tls.cert 必须拒绝')

        # 场景 B：显式声明 tls.cert 暂缺且残留旧自签，绝不降级为 self_signed / is_insecure=true
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            _gen_cert(hy2 / 'cert', 'www.bing.com')
            (hy2 / 'config.yaml').write_text('listen: :443\ntls:\n  cert: /nonexistent/path/fullchain.pem\n', encoding='utf-8')
            orig = {'cert_type': 'custom', 'server_name': 'prod.example.com', 'is_insecure': False, 'pin_sha256': ''}
            (hy2 / 'client_meta.json').write_text(json.dumps(orig), encoding='utf-8')
            r_b = _run_sync(hy2, root)
            self.assertEqual(r_b.returncode, 0, r_b.stdout + r_b.stderr)
            meta_b = json.loads((hy2 / 'client_meta.json').read_text(encoding='utf-8'))
            self.assertEqual(meta_b, orig, '外置正式证书暂缺时不得回退旧自签证书造成信任降级！')

        # 场景 C：0 字节损坏证书绝不得反向覆写原有元数据
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            (hy2 / 'cert').mkdir(parents=True)
            (hy2 / 'cert' / 'server.crt').write_bytes(b'')
            (hy2 / 'config.yaml').write_text('listen: :443\ntls:\n  cert: cert/server.crt\n', encoding='utf-8')
            orig = {'cert_type': 'self_signed', 'server_name': 'www.bing.com', 'is_insecure': True, 'pin_sha256': 'a' * 64}
            (hy2 / 'client_meta.json').write_text(json.dumps(orig), encoding='utf-8')
            r_c = _run_sync(hy2, root)
            self.assertEqual(r_c.returncode, 0, r_c.stdout + r_c.stderr)
            meta_c = json.loads((hy2 / 'client_meta.json').read_text(encoding='utf-8'))
            self.assertEqual(meta_c, orig, '0 字节损坏证书不得覆写原信任配置！')

        # 场景 D：含通配符 SAN 时工作目录放 aa.example.com 不得污染 server_name
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hy2 = root / 'hy2'
            cwd = root / 'cwd_glob'
            cwd.mkdir()
            (cwd / 'aa.example.com').write_text('trap-file', encoding='utf-8')
            _gen_cert(hy2 / 'cert', 'fallback.example.com', ['*.example.com', 'ok.example.com'])
            (hy2 / 'config.yaml').write_text('listen: :443\ntls:\n  cert: cert/server.crt\n', encoding='utf-8')
            (hy2 / 'client_meta.json').write_text(
                json.dumps({'cert_type': 'custom', 'server_name': 'stale.example.org', 'is_insecure': False, 'pin_sha256': ''}),
                encoding='utf-8',
            )
            r_d = _run_sync(hy2, cwd)
            self.assertEqual(r_d.returncode, 0, r_d.stdout + r_d.stderr)
            meta_d = json.loads((hy2 / 'client_meta.json').read_text(encoding='utf-8'))
            self.assertEqual(meta_d['server_name'], 'ok.example.com',
                             f'通配符 SAN 被工作目录文件名展开污染: {meta_d}')

    # ------------------------------------------------------------------ #67-7
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_67_7_install_gost_symlink_parent_rollback_trap_and_atomic_cert(self):
        """#67-7：install_gost 前置拒证书目录符号链接、回滚校验父目录防穿越删改、统一 RETURN 陷阱与原子生成证书。"""
        src = self._read_repo('install.sh')
        fn_gost = _extract_fn(src, 'install_gost')

        self.assertIn('[[ -L "$HY2_DIR/gost-cert" || -L "$HY2_DIR/gost-cert/cert.pem" || -L "$HY2_DIR/gost-cert/key.pem" ]]',
                      fn_gost)
        self.assertIn('[[ ! -L "$(dirname -- "$_dst")" ]] || return 1', fn_gost)
        self.assertIn('_safe_rm_gost_asset()', fn_gost)
        self.assertIn('trap "$_gost_cleanup_trap" RETURN', fn_gost)
        self.assertIn('-keyout "$_gost_key_tmp" -out "$_gost_cert_tmp"', fn_gost)
        self.assertIn('mv -f -- "$_gost_key_tmp" "$GOST_CERT_DIR/key.pem"', fn_gost)

        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                hy2 = root / 'hy2'
                victim = root / 'victim_ssl'
                tmp_work = root / 'tmp_work'
                for d in (hy2, victim, tmp_work):
                    d.mkdir(parents=True)
                target_cert = victim / 'cert.pem'
                target_cert.write_text('HOST_SSL_CERT', encoding='utf-8')
                orig_ino = target_cert.stat().st_ino
                os.symlink(victim, hy2 / 'gost-cert')

                # 场景 1：install_gost 必须在下载/备份前即拒绝符号链接 gost-cert
                fn_patched = (
                    fn_gost.replace('GOST_BIN="/usr/local/bin/gost"', f'GOST_BIN="{_to_posix_path(root / "gost")}"')
                           .replace('GOST_UNIT="/etc/systemd/system/gost.service"', f'GOST_UNIT="{_to_posix_path(root / "gost.service")}"')
                )
                script1 = (
                    'set -uo pipefail\n'
                    f'TMPDIR="{_to_posix_path(tmp_work)}"\n'
                    f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                    'HY2_ARCH=amd64\n'
                    'log_step() { :; }; log_info() { :; }; log_warn() { :; }; log_err() { printf "ERR:%s\\n" "$*" >&2; }\n'
                    'curl() { echo "UNEXPECTED_DOWNLOAD" >&2; return 99; }\n'
                    + fn_patched
                    + 'if install_gost; then echo "UNEXPECTED_OK"; exit 11; fi\n'
                    + 'echo "GOST_SYM_REJECTED"\n'
                )
                r1 = _run_bash_file(script1, cwd=root)
                self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
                self.assertIn('GOST_SYM_REJECTED', r1.stdout)
                self.assertNotIn('UNEXPECTED_DOWNLOAD', r1.stderr)
                self.assertEqual(target_cert.stat().st_ino, orig_ino)
                self.assertEqual(target_cert.read_text(encoding='utf-8'), 'HOST_SSL_CERT')
                self.assertEqual(list(tmp_work.iterdir()), [], '前置拒绝后不得残留任何临时备份')

                # 场景 2：直接提取 _restore_gost_install 验证父目录符号链接下既不覆写也不删除宿主文件
                rb_start = fn_gost.index('    _restore_gost_install() {')
                rb_end = fn_gost.index('    _finish_gost_install() {', rb_start)
                rb_block = fn_gost[rb_start:rb_end]
                bak_cert = root / 'bak_cert.pem'
                bak_cert.write_text('OVERWRITE_DATA', encoding='utf-8')
                for had_cert in (1, 0):
                    script2 = (
                        'set -uo pipefail\n'
                        f'HY2_DIR="{_to_posix_path(hy2)}"\n'
                        f'GOST_BIN="{_to_posix_path(root / "gost")}"\n'
                        f'GOST_CONFIG="{_to_posix_path(hy2 / "gost.yml")}"\n'
                        f'GOST_UNIT="{_to_posix_path(root / "gost.service")}"\n'
                        f'had_gost=0 had_unit=0 had_check=0 had_owner=0 had_config=0 had_cert={had_cert} had_key=0\n'
                        f'old_gost="" old_unit="" old_check="" old_owner="" old_config="" old_cert="{_to_posix_path(bak_cert)}" old_key=""\n'
                        'old_active=0 old_enabled=0\n'
                        'systemctl() { return 0; }\n'
                        + rb_block
                        + '_restore_gost_install\n'
                    )
                    r2 = _run_bash_file(script2, cwd=root)
                    self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
                    self.assertTrue(target_cert.exists(), f'had_cert={had_cert} 时回滚穿越符号链接删除了宿主文件！')
                    self.assertEqual(target_cert.stat().st_ino, orig_ino, f'had_cert={had_cert} 时宿主文件 inode 被替换！')
                    self.assertEqual(target_cert.read_text(encoding='utf-8'), 'HOST_SSL_CERT')

    # ------------------------------------------------------------------ #67-8
    @unittest.skipUnless(BASH_BIN, '需要 bash')
    def test_67_8_firewall_port_cleanup_symlink_ssh22_ownership_and_hop_range(self):
        """#67-8：端口收回拒符号链接、硬保 TCP 22/80/443、感知归属/停用/AWG 端口、失败告警不谎报并回收旧跳跃区间。"""
        src = self._read_repo('install.sh')
        fn_valid = _extract_fn(src, 'is_valid_port')
        fn_close_all = _extract_fn(src, 'close_installer_ports')
        fn_close_rep = _extract_fn(src, 'close_replaced_ports')
        fn_flow_ins = _extract_fn(src, 'flow_install')
        fn_flow_rec = _extract_fn(src, 'flow_reconfigure')

        self.assertIn('close_replaced_ports "$_old_listen" "$_old_sub" "$_old_hop"', fn_flow_ins)
        self.assertIn('close_replaced_ports "$_old_listen" "$_old_sub" "$_old_hop"', fn_flow_rec)
        self.assertIn('close_replaced_ports "$_cli_old_listen" "$_cli_old_sub" "$_cli_old_hop"', src)
        self.assertIn('[[ ! -L "$HY2_DIR/portal.json" && -f "$HY2_DIR/portal.json" ]]', fn_close_all)
        self.assertIn('[[ "$p" == 22 || "$p" == 80 || "$p" == 443 ]]', fn_close_all)
        self.assertIn('[[ "$2" == "tcp" && ( "$1" == 22 || "$1" == 80 || "$1" == 443 ) ]]', fn_close_rep)
        self.assertIn('awg_meta="${AWG_META_FILE:-/etc/amnezia/amneziawg/awg_meta.json}"', fn_close_rep)
        self.assertIn('_in_use_port "$2:$1"', fn_close_rep)
        self.assertIn('_close_hop_range "$old_hop"', fn_close_rep)
        self.assertIn('_fw_failed=$(( _fw_failed + 1 ))', fn_close_all)

        if not JQ_BIN:
            return

        # 测试 1：close_installer_ports 保护 TCP 22、已停用协议、未接管宿主服务与保留 AWG 端口，失败时报告警
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'client_meta.json').write_text(
                json.dumps({'listen_port': 51821, 'subscription_port': 22, 'hop_port_range': '20000-20010'}),
                encoding='utf-8',
            )
            (root / 'portal.json').write_text(
                json.dumps({
                    'reality_config': {'port': 18443, 'enabled': True},
                    'vmess_config': {'port': 18444, 'enabled': False},
                    'anytls_config': {'port': 18445, 'enabled': True},
                    'tuic_config': {'port': 18446, 'enabled': True},
                    'proxy_services': [{'port': 22}, {'port': 31280}],
                }),
                encoding='utf-8',
            )
            script = (
                'set -uo pipefail\n'
                f'HY2_DIR="{_to_posix_path(root)}"\n'
                f'HY2_META_FILE="{_to_posix_path(root / "client_meta.json")}"\n'
                'log_info() { echo "INF:$*"; }; log_warn() { echo "WRN:$*"; }\n'
                f'ufw() {{ if [[ "$1" == status ]]; then echo "Status: active"; return 0; fi; echo "ufw $*" >> "{_to_posix_path(root / "calls")}"; return 0; }}\n'
                'systemctl() { return 3; }\n'
                'command() { if [[ "$1" == -v ]]; then [[ "$2" == ufw ]]; return; fi; builtin command "$@"; }\n'
                + fn_valid + fn_close_all
                # with_proxies=1, managed_xray=0(宿主保留), managed_anytls=1, managed_tuic=0(宿主保留), keep_awg_port=51821
                + 'close_installer_ports 1 0 1 0 51821\n'
            )
            res = _run_bash_file(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            calls = (root / 'calls').read_text(encoding='utf-8')
            self.assertNotIn('22/tcp', calls, '绝不得删除远程登录端口 22/tcp')
            self.assertNotIn('51821/udp', calls, '保留中的 AWG 端口 51821/udp 不得被删除')
            self.assertNotIn('18443/tcp', calls, '宿主机自建 Xray 端口 18443/tcp 不得被删除')
            self.assertNotIn('18444/tcp', calls, '已停用协议端口 18444/tcp 不得被删除')
            self.assertNotIn('18446/udp', calls, '宿主机自建 TUIC 端口 18446/udp 不得被删除')
            self.assertIn('18445/tcp', calls, '本安装器管理的 AnyTLS 端口应被收回')
            self.assertIn('31280/tcp', calls, '本安装器管理的代理端口应被收回')
            self.assertIn('20000:20010/udp', calls)

            # ufw 失败时必须输出告警而非谎报成功
            script_fail = script.replace('return 0; }', 'return 1; }')
            res_fail = _run_bash_file(script_fail, cwd=root)
            self.assertIn('WRN:', res_fail.stdout)
            self.assertNotIn('已收回本工具放行的防火墙端口', res_fail.stdout)

        # 测试 2（POSIX）：portal.json 与 client_meta.json 为符号链接时绝不跟随读取
        if os.name != 'nt':
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                evil_p = root / 'evil_portal.json'
                evil_p.write_text(json.dumps({'proxy_services': [{'port': 22}, {'port': 29999}]}), encoding='utf-8')
                evil_m = root / 'evil_meta.json'
                evil_m.write_text(json.dumps({'subscription_port': 28888, 'listen_port': 27777}), encoding='utf-8')
                os.symlink(evil_p, root / 'portal.json')
                os.symlink(evil_m, root / 'client_meta.json')
                script_sym = (
                    'set -uo pipefail\n'
                    f'HY2_DIR="{_to_posix_path(root)}"\n'
                    f'HY2_META_FILE="{_to_posix_path(root)}/client_meta.json"\n'
                    'log_info() { echo "INF:$*"; }; log_warn() { echo "WRN:$*"; }\n'
                    f'ufw() {{ if [[ "$1" == status ]]; then echo "Status: active"; return 0; fi; echo "ufw $*" >> "{_to_posix_path(root)}/calls"; return 0; }}\n'
                    'systemctl() { return 3; }\n'
                    'command() { if [[ "$1" == -v ]]; then [[ "$2" == ufw ]]; return; fi; builtin command "$@"; }\n'
                    + fn_valid + fn_close_all
                    + 'close_installer_ports 1\n'
                )
                _run_bash_file(script_sym, cwd=root)
                calls_sym = (root / 'calls').read_text(encoding='utf-8') if (root / 'calls').exists() else ''
                self.assertEqual(calls_sym.strip(), '', f'符号链接配置被跟随触发了防火墙删除: {calls_sym}')

        # 测试 3：close_replaced_ports 按 proto:port 比对、保 AWG UDP 端口、保 TCP 22/80/443 并回收旧跳跃区间
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'portal.json').write_text(
                json.dumps({'vmess_config': {'port': 8999, 'enabled': True}}),
                encoding='utf-8',
            )
            (root / 'awg_meta.json').write_text(json.dumps({'port': 55555}), encoding='utf-8')
            script_rep = (
                'set -uo pipefail\n'
                f'HY2_DIR="{_to_posix_path(root)}"\n'
                f'AWG_META_FILE="{_to_posix_path(root / "awg_meta.json")}"\n'
                'LISTEN_PORT=51000\nHY2_SUB_PORT=52000\nHOP_PORT_RANGE="30000-35000"\n'
                'log_info() { :; }; log_warn() { :; }\n'
                f'ufw() {{ if [[ "$1" == status ]]; then echo "Status: active"; return 0; fi; echo "ufw $*" >> "{_to_posix_path(root / "calls")}"; return 0; }}\n'
                'systemctl() { return 3; }\n'
                'command() { if [[ "$1" == -v ]]; then [[ "$2" == ufw ]]; return; fi; builtin command "$@"; }\n'
                + fn_valid + fn_close_rep
                + 'close_replaced_ports 8999 22 "20000-40000"\n'
                + 'close_replaced_ports 55555 443 ""\n'
            )
            res_rep = _run_bash_file(script_rep, cwd=root)
            self.assertEqual(res_rep.returncode, 0, res_rep.stdout + res_rep.stderr)
            calls_rep = (root / 'calls').read_text(encoding='utf-8')
            self.assertIn('ufw delete allow 8999/udp', calls_rep, 'tcp:8999 在用不应阻挡收回旧 udp:8999')
            self.assertNotIn('55555/udp', calls_rep, 'AWG 活跃端口 55555/udp 必须受保护')
            self.assertNotIn('22/tcp', calls_rep, 'TCP 22 必须硬排除')
            self.assertNotIn('443/tcp', calls_rep, 'TCP 443 必须硬排除')
            self.assertIn('ufw delete allow 20000:40000/udp', calls_rep, '更换后的旧跳跃区间必须收回')

    # ------------------------------------------------------------------ #67-9
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh')
    def test_67_9_reinstall_debian13_curl_install_https_redirect_and_private_tmpdir(self):
        """#67-9：reinstall-debian13.sh 缺 curl 独立补装、curl 仅限加密重定向、wget 限跳与截断上限及 0700 独占临时目录。"""
        src = self._read_repo('reinstall-debian13.sh')
        self.assertNotIn('--max-filesize=', src, '严禁低版本 curl 不兼容的 --max-filesize= 等号写法')
        self.assertIn("--proto '=https' --proto-redir '=https'", src)
        self.assertIn('--max-filesize 2097152', src)
        self.assertIn('--max-redirect=5', src)
        self.assertIn('head -c 2097153', src)
        self.assertIn('[ "$_rc_val" = "0" ]', src, 'POSIX sh 管道必须捕获并核验 wget 真实退出码')
        self.assertIn('IN_TMPDIR="$(umask 077 && mktemp -d)"', src)
        self.assertIn("trap '_cleanup_in_tmpdir' EXIT", src)
        self.assertIn("trap '_cleanup_in_tmpdir; exit 130' INT", src)
        self.assertIn("trap '_cleanup_in_tmpdir; exit 143' TERM", src)

        # 运行时测试 1：存在 wget 与 apk 但缺 curl 时，仍必须独立调用 apk 补装 curl ca-certificates（纯 POSIX 零 builtin）
        start_apk = src.index('# 缺 wget/curl 就先补上')
        end_apk = src.index('# 下载要校验 HTTPS 证书', start_apk)
        apk_block = src[start_apk:end_apk]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / 'fakebin'
            fake_bin.mkdir()
            (fake_bin / 'wget').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8', newline='\n')
            (fake_bin / 'apk').write_text(f'#!/bin/sh\necho "APK:$*" >> "{_to_posix_path(root)}/apk.log"\nexit 0\n',
                                          encoding='utf-8', newline='\n')
            (fake_bin / 'wget').chmod(0o755)
            (fake_bin / 'apk').chmod(0o755)
            script_apk = (
                f'PATH="{_to_posix_path(fake_bin)}"\n'
                'info() { :; }\n'
                + apk_block
            )
            r_apk = _run_sh_file(script_apk, cwd=root)
            self.assertEqual(r_apk.returncode, 0, r_apk.stdout + r_apk.stderr)
            apk_log = (root / 'apk.log').read_text(encoding='utf-8')
            self.assertIn('APK:add --no-cache curl ca-certificates', apk_log,
                          f'有 wget 但无 curl 时未触发独立补装 curl: {apk_log}')

        # 运行时测试 2：download_installnet 拒明文 http://、curl 传加密重定向、外部 wget 限跳/截断且断流非零退出必拒
        fn_valid = _extract_fn(src, 'installnet_looks_valid')
        fn_dl = _extract_fn(src, 'download_installnet')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            in_file = root / 'InstallNET.sh'
            # 2a) 明文 http:// 源被直接拦截
            script_http = (
                'set -u\n'
                f'IN_FILE="{_to_posix_path(root)}/InstallNET.sh"\n'
                'INSTALLNET_URL="http://plain.example.com/InstallNET.sh"\n'
                'INSTALLNET_MIRROR="http://plain2.example.com/InstallNET.sh"\n'
                'curl() { echo "UNEXPECTED_CURL" >&2; return 0; }\n'
                'wget() { echo "UNEXPECTED_WGET" >&2; return 0; }\n'
                + fn_valid + fn_dl
                + 'if download_installnet; then exit 11; fi\n'
                + 'echo "HTTP_REJECTED"\n'
            )
            r_http = _run_sh_file(script_http, cwd=root)
            self.assertEqual(r_http.returncode, 0, r_http.stdout + r_http.stderr)
            self.assertIn('HTTP_REJECTED', r_http.stdout)
            self.assertNotIn('UNEXPECTED_', r_http.stderr)

            # 2b) 验证 curl 收到 --proto '=https' --proto-redir '=https'（纯 POSIX 零 builtin）
            script_curl = (
                'set -u\n'
                f'IN_FILE="{_to_posix_path(root)}/InstallNET.sh"\n'
                'INSTALLNET_URL="https://example.com/InstallNET.sh"\n'
                'INSTALLNET_MIRROR="https://mirror.example.com/InstallNET.sh"\n'
                f'curl() {{ printf "%s\\n" "$*" > "{_to_posix_path(root)}/curl.args"; return 7; }}\n'
                'wget() { return 7; }\n'
                + fn_valid + fn_dl
                + 'download_installnet || true\n'
            )
            _run_sh_file(script_curl, cwd=root)
            cargs = (root / 'curl.args').read_text(encoding='utf-8')
            self.assertIn('--proto =https --proto-redir =https', cargs)
            self.assertIn('--max-filesize 2097152', cargs)

            # 2c) 外部真实路径 wget 返回 2.5 MiB 超大流与 60KB 断流非零退出时，必须均被拦截且不留残片
            if os.name != 'nt':
                fbin = root / 'wbin'
                fbin.mkdir()
                py_exe = str(Path(sys.executable))
                wget_stub = fbin / 'wget'
                wget_stub.write_text(
                    '#!/bin/sh\n'
                    'if [ "$1" = "--help" ]; then echo "  --max-redirect=NUMBER"; exit 0; fi\n'
                    f'printf "%s\\n" "$*" >> "{_to_posix_path(root)}/wget.args"\n'
                    'if [ "${WGET_MODE:-overflow}" = "trunc_fail" ]; then\n'
                    f'  "{py_exe}" -c "import sys; sys.stdout.buffer.write(b\'#!/bin/bash\\n\' + b\'#\' * 60000)"\n'
                    '  exit 4\n'
                    'fi\n'
                    f'"{py_exe}" -c "import sys; sys.stdout.buffer.write(b\'#!/bin/bash\\n\' + b\'A\' * 2500000)"\n',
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
                    + 'if download_installnet; then echo "OVERFLOW_PASSED"; exit 11; fi\n'
                    + 'echo "WGET_OVERFLOW_BLOCKED"\n'
                )
                r_wg = _run_sh_file(script_wg, cwd=root, extra_env={'WGET_MODE': 'overflow'})
                self.assertEqual(r_wg.returncode, 0, r_wg.stdout + r_wg.stderr)
                self.assertIn('WGET_OVERFLOW_BLOCKED', r_wg.stdout)
                wargs = (root / 'wget.args').read_text(encoding='utf-8')
                self.assertIn('--max-redirect=5', wargs)
                self.assertFalse(in_file.exists(), '超限下载失败后必须删除残留文件')

                # 2d) 外部 wget 输出 60KB 合法头部后以退出码 4 断流退出，必须被真实退出码检查拦截！
                r_trunc = _run_sh_file(script_wg, cwd=root, extra_env={'WGET_MODE': 'trunc_fail'})
                self.assertEqual(r_trunc.returncode, 0, f'断流半截脚本竟被放行: {r_trunc.stdout}{r_trunc.stderr}')
                self.assertIn('WGET_OVERFLOW_BLOCKED', r_trunc.stdout)
                self.assertFalse(in_file.exists(), '断流失败后不得残留半截 InstallNET.sh')
                self.assertFalse(Path(str(in_file) + '.wgrc').exists(), '临时退出码状态文件必须清理')

        # 运行时测试 3：私有目录创建与 EXIT 陷阱自动销毁
        tmp_start = src.index('IN_TMPDIR="$(umask 077 && mktemp -d)"')
        tmp_end = src.index('IN_FILE="$IN_TMPDIR/InstallNET.sh"', tmp_start) + len('IN_FILE="$IN_TMPDIR/InstallNET.sh"\n')
        tmp_block = src[tmp_start:tmp_end]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            r_tmp = _run_sh_file(
                'set -u\n'
                'die() { echo "DIE:$*" >&2; exit 1; }\n'
                + tmp_block
                + 'printf "DIR=%s\\n" "$IN_TMPDIR"\n'
                + 'printf "FILE=%s\\n" "$IN_FILE"\n'
                + 'touch "$IN_FILE"\n',
                cwd=root,
            )
            self.assertEqual(r_tmp.returncode, 0, r_tmp.stdout + r_tmp.stderr)
            m_dir = re.search(r'^DIR=(.+)$', r_tmp.stdout, re.M)
            self.assertIsNotNone(m_dir)
            created_dir = m_dir.group(1).strip()
            self.assertIn(created_dir + '/InstallNET.sh', r_tmp.stdout)
            if os.name != 'nt':
                self.assertFalse(Path(created_dir).exists(), '进程退出后 EXIT 陷阱必须销毁私有临时目录')

    # ------------------------------------------------------------------ #67-10
    @unittest.skipUnless(BASH_BIN, '需要 bash 执行脚本验证')
    def test_67_10_fix_cert_chain_backup_window_chown_and_rollback_mode(self):
        """#67-10：fix_cert_chain.sh 消除 cp -a 备份权限放宽窗口、set_tls_cert 留属主、回滚恢复原 0640 权限并扩清理陷阱。"""
        src = self._read_repo('fix_cert_chain.sh')
        fn_set = _extract_fn(src, 'set_tls_cert')
        fn_rst = _extract_fn(src, 'restore_config_file')

        self.assertIn('cat -- "$CONFIG" > "$BK" && chmod 600 "$BK"', src)
        self.assertNotIn('cp -a -- "$CONFIG" "$BK"', src, '不得用 cp -a 创建备份导致短暂权限放宽窗口')
        self.assertIn('chown --reference="$1" "$tmp"', fn_set)
        self.assertIn("trap 'rm -f \"${tmp:-}\"; exit 130' INT", fn_set)
        self.assertIn("trap 'rm -f \"${tmp:-}\"; exit 143' TERM", fn_set)
        self.assertIn("trap 'rm -f \"${tmp:-}\"; exit 130' INT", fn_rst)
        self.assertIn("trap 'rm -f \"${tmp:-}\"; exit 143' TERM", fn_rst)
        self.assertIn('restore_config_file "$BK" "$CONFIG" "$ORIG_MODE" "$ORIG_OWNER"', src)

        # 运行时行为验证：0640 配置经备份(0600) -> 修改(记 chown --reference) -> 回滚后权限完整保持 0640
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / 'config.yaml'
            orig_text = 'listen: :443\ntls:\n  cert: "/etc/hysteria/leaf.cer"\n  key: "/etc/hysteria/leaf.key"\n'
            cfg.write_text(orig_text, encoding='utf-8')
            if os.name != 'nt':
                cfg.chmod(0o640)

            bk_start = src.index('    ORIG_MODE=')
            bk_end = src.index('    info "已备份原配置：$BK"', bk_start)
            bk_block = src[bk_start:bk_end]

            script = (
                'set -uo pipefail\n'
                f'CONFIG="{_to_posix_path(cfg)}"\n'
                'err() { echo "ERR:$*" >&2; }\n'
                f'chown() {{ echo "CHOWN:$*" >> "{_to_posix_path(root / "chown.log")}"; return 0; }}\n'
                + fn_set + fn_rst
                + bk_block + '\n'
                + 'printf "BK=%s\\n" "$BK"\n'
                + 'printf "ORIG_MODE=%s\\n" "$ORIG_MODE"\n'
                + 'set_tls_cert "$CONFIG" "/etc/hysteria/fullchain.cer"\n'
                + 'restore_config_file "$BK" "$CONFIG" "$ORIG_MODE" "$ORIG_OWNER"\n'
            )
            res = _run_bash_file(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            chown_log = (root / 'chown.log').read_text(encoding='utf-8')
            self.assertIn('--reference=', chown_log, f'set_tls_cert 未调用 chown --reference: {chown_log}')
            self.assertEqual(cfg.read_text(encoding='utf-8'), orig_text, '回滚后配置内容必须完全复原')

            if os.name != 'nt':
                m_bk = re.search(r'^BK=(.+)$', res.stdout, re.M)
                self.assertIsNotNone(m_bk)
                bk_path = Path(m_bk.group(1).strip())
                self.assertEqual(stat.S_IMODE(bk_path.stat().st_mode), 0o600, '备份文件权限必须严格为 0600')
                self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o640,
                                 '回滚后 config.yaml 权限必须恢复为原 0640，绝不可退化为备份的 0600！')

    # ------------------------------------------------------------------ 版本与日志
    def test_67_11_portal_version_2_80_and_changelog_entry(self):
        """版本与日志核验：PORTAL_VERSION 必须不低于 2.80 且 CHANGELOG.md 已记录第六十七批十项修复。"""
        self.assertGreaterEqual(tuple(int(x) for x in portal.PORTAL_VERSION.split('.')), (2, 80))
        changelog = self._read_repo('CHANGELOG.md')
        m = re.search(r'(?m)^## [^\n]*第六十七批十项高危修复，门户 2\.80\b.*?(?=\n## |\Z)', changelog, re.S)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第六十七批（门户 2.80）章节')
        bullets = [line for line in m.group(0).splitlines() if line.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第六十七批变更日志应精确记录 10 条，实际 {len(bullets)} 条')


if __name__ == '__main__':
    unittest.main()
