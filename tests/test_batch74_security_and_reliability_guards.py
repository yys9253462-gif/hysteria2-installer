"""第七十四批十项跨端安全与可靠性修复回归测试（门户 2.87）。"""

import ast
import contextlib
import copy
import importlib.util
import io
import json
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

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

from portal_handler_fixture import bind_account_views, handler_source, with_routes  # noqa: E402
import portal  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
PORTAL_TREE = ast.parse(PORTAL_SRC)
ALPINE_SRC = (ROOT / 'alpine2debian.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
FIX_CERT_SRC = (ROOT / 'fix_cert_chain.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8').replace('\r\n', '\n')


def _find_posix_bash():
    """查找可用 GNU Bash 解释器，在 Windows 下跳过指向子系统的 system32 入口。"""
    cands = []
    if os.name == 'nt':
        cands.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
    found = shutil.which('bash')
    if found:
        cands.append(found)
    for c in cands:
        if not c or not Path(c).is_file():
            continue
        if os.name == 'nt' and 'system32' in c.lower():
            continue
        return c
    return None


def _find_posix_sh():
    """查找可用 POSIX sh 解释器，优先使用系统 /bin/sh 或 Git 自带 sh。"""
    cands = ['/bin/sh'] if os.name != 'nt' else [
        r'C:\Program Files\Git\bin\sh.exe',
        r'C:\Program Files\Git\usr\bin\sh.exe',
    ]
    found = shutil.which('sh')
    if found:
        cands.append(found)
    for c in cands:
        if c and Path(c).is_file():
            return c
    return _find_posix_bash()


def _find_openssl():
    """查找可用 openssl 可执行文件，在 Windows 下兼容 Git 自带版本。"""
    found = shutil.which('openssl')
    if found:
        return found
    if os.name == 'nt':
        for cand in (
            r'C:\Program Files\Git\usr\bin\openssl.exe',
            r'C:\Program Files\Git\mingw64\bin\openssl.exe',
        ):
            if Path(cand).is_file():
                return cand
    return None


BASH_BIN = _find_posix_bash()
SH_BIN = _find_posix_sh()
OPENSSL_BIN = _find_openssl()


def _to_posix(path: Path) -> str:
    """将路径转为可移植路径文本，绝不解开符号链接。"""
    s = Path(os.path.abspath(str(path))).as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_shell(exe: str, script: str, cwd=None, env=None, timeout=30):
    """通过二进制 LF 临时脚本文件执行外壳代码，避免 Windows 参数转义与回车污染。"""
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    with tempfile.TemporaryDirectory(prefix='hy2-b74-sh-') as td:
        p = Path(td) / 'run.sh'
        p.write_bytes(script.replace('\r\n', '\n').encode('utf-8'))
        return subprocess.run(
            [exe, _to_posix(p)],
            cwd=str(cwd) if cwd else td,
            env=run_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _extract_sh_func(src: str, name: str) -> str:
    """按顶格定义抽取外壳函数体。"""
    m = re.search(rf'^{re.escape(name)}\s*\(\)\s*\{{.*?^\}}', src, re.M | re.S)
    if not m:
        raise AssertionError(f'未找到顶格函数 {name}()')
    return m.group(0) + '\n'


def _extract_portal_method(name: str, extra_ns=None, base_ns=None):
    """从 portal.py 语法树抽取指定函数并在给定命名空间编译执行。"""
    node = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    ns = dict(portal.__dict__) if base_ns is None else dict(base_ns)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=[copy.deepcopy(node)], type_ignores=[])
    bind_account_views(ns)
    exec(compile(ast.fix_missing_locations(mod), f'<b74-{name}>', 'exec'), ns)
    if name in ('do_GET', 'do_POST'):
        return with_routes(ns[name], ns)
    return ns[name]


def _load_module(name: str, filename: str):
    """独立加载仓库内指定模块，避免全局模块缓存干扰。"""
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_self_signed_cert(cert_path: Path, key_path: Path, cn: str):
    """使用真实 openssl 生成单张自签叶证书与私钥。"""
    r = subprocess.run(
        [
            OPENSSL_BIN, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key_path), '-out', str(cert_path), '-days', '10',
            '-subj', f'/CN={cn}', '-addext', f'subjectAltName=DNS:{cn}',
        ],
        capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30,
    )
    if r.returncode != 0:
        raise AssertionError(f'生成测试证书失败: {r.stderr}')


class Batch74SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十四批全部 10 项高/中危安全与可靠性修复及门户 2.87 版本日志核验。"""

    # ------------------------------------------------------------------ #74-1
    def test_74_01_capabilities_clean_ws_path_preserves_valid_and_drops_dirty(self):
        """#74-1：_clean_ws_path 放行合法 / 路径并拦截脏值；/api/v1/capabilities 原样回传合法 ws_path 且兼容旧沙箱。"""
        fn = getattr(portal, '_clean_ws_path', None)
        self.assertIsNotNone(fn, 'portal.py 必须提供模块级 _clean_ws_path')

        for good in ('/', '/ws_abc12345', '/a/b-c_1.2', '/' + 'a' * 127):
            with self.subTest(good=good):
                self.assertEqual(fn(good), good)

        for bad in (
            '', 'ws_no_slash', ' /ws', '/ws ', '/ws bad', '/ws\t1', '/ws\n1',
            '/ws\r1', '/ws\x001', '/ws\x7f', '/ws?a=1', '/ws#frag', '/ws\\x',
            '/ws"a', "/ws'a", '/' + 'a' * 128, ['bad'], 123, None,
        ):
            with self.subTest(bad=bad):
                self.assertEqual(fn(bad), '', f'非法 ws_path={bad!r} 必须返回空串')

        # 确认 capabilities 代码段改用 _clean_ws_path 而非 _clean_host_scalar 清洗 ws_path
        cap_block = handler_source('_route_capabilities')
        self.assertIn("_clean_ws_path(d_snap['vmess'].get('ws_path'))", cap_block)
        self.assertNotIn("_clean_host_scalar(d_snap['vmess'].get('ws_path'))", cap_block)

        def _invoke_cap(vmess_cfg, omit_clean_ws=False):
            base = dict(portal.__dict__)
            if omit_clean_ws:
                base.pop('_clean_ws_path', None)
            do_get = _extract_portal_method(
                'do_GET',
                extra_ns={
                    'data_lock': threading.RLock(),
                    'data': {'vmess_config': vmess_cfg, 'users': {}},
                    'meta_path': Path('/tmp/client_meta.json'),
                    'read_meta_file': lambda _: {
                        'public_ip': '203.0.113.10',
                        'server_name': 'node.example.com',
                        'hop_port_range': '20000-40000',
                        'listen_port': 443,
                    },
                    '_singbox_version': lambda: None,
                    '_active_anytls_config': lambda: None,
                    '_active_tuic_config': lambda: None,
                    '_cert_summary': lambda r, m: {},
                    'AWG_SVC_NAME': 'amneziawg-server',
                    'subprocess': SimpleNamespace(run=lambda *a, **kw: SimpleNamespace(stdout='inactive\n')),
                },
                base_ns=base,
            )

            class _FakeCap:
                def __init__(self):
                    self.path = '/api/v1/capabilities'
                    self.resp = None

                def verify_api_key(self):
                    return True

                def check_rate_limit(self, bucket='api'):
                    return True

                def _extend_deadline(self, seconds, heavy=False):
                    return True

                def reply_json(self, code, payload):
                    self.resp = (code, payload)
                    return self.resp

            h = _FakeCap()
            do_get(h)
            return h.resp

        # 正常模式与省略 _clean_ws_path 的旧测试沙箱均能原样返回合法 /ws_abc12345
        for omit_flag in (False, True):
            code, body = _invoke_cap(
                {'domain': 'vm.example.com', 'ws_path': '/ws_abc12345', 'sni': 'vm.example.com', 'port': 2087},
                omit_clean_ws=omit_flag,
            )
            self.assertEqual(code, 200)
            self.assertEqual(body['protocols']['vmess'].get('ws_path'), '/ws_abc12345')

        # 脏值（带 ?、换行、列表）均应从响应中省略
        for dirty_ws in ('/ws?a=1', '/ws\nbad', ['bad']):
            code, body = _invoke_cap(
                {'domain': 'vm.example.com', 'ws_path': dirty_ws, 'port': 2087},
                omit_clean_ws=False,
            )
            self.assertEqual(code, 200)
            self.assertNotIn('ws_path', body['protocols']['vmess'], f'脏 ws_path={dirty_ws!r} 不得输出')

    # ------------------------------------------------------------------ #74-2
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh 解释器')
    def test_74_02_alpine2debian_mk_partnode_exact_match_and_digit_disks(self):
        """#74-2：mk_partnode 与分区推导按标准 POSIX 规则覆盖全数字结尾盘，绝不前缀重叠误命中无关整盘。"""
        # 严格 POSIX 检查：无 [[ ... ]] 双括号测试、无 pipefail，且移除 $4==n || $4==m 模糊匹配
        self.assertIsNone(re.search(r'(?m)(?:^|[;&|]\s*)\[\[\s', ALPINE_SRC), 'alpine2debian.sh 不得含 bash 双括号测试 [[ ]]')
        self.assertNotIn('pipefail', ALPINE_SRC)
        self.assertNotIn('$4==n || $4==m', ALPINE_SRC)
        self.assertNotIn('*nvme*|*mmcblk*|*loop*', ALPINE_SRC)

        m_mk = re.search(r'mk_partnode\(\)\s*\{.*?\n    \}', ALPINE_SRC, re.S)
        self.assertIsNotNone(m_mk, '未找到 mk_partnode 定义')
        mk_body = m_mk.group(0) + '\n'
        self.assertIn('$4 == part', mk_body)

        # 1) 验证 _node 与 ROOT_PART 两处对 nvme/mmcblk/loop/nbd/md/rbd 与 vda/sda 的推导
        node_idx = ALPINE_SRC.index('_nodeprefix="$DISK"')
        node_end = ALPINE_SRC.index('info "通知内核加载分区表..."', node_idx)
        node_block = ALPINE_SRC[node_idx:node_end]
        root_idx = ALPINE_SRC.index('case "$DISK" in', node_end)
        root_end = ALPINE_SRC.index('ok "根分区：$ROOT_PART"', root_idx)
        root_block = ALPINE_SRC[root_idx:root_end]

        expected_map = {
            '/dev/nvme0n1': '/dev/nvme0n1p1',
            '/dev/mmcblk0': '/dev/mmcblk0p1',
            '/dev/loop0': '/dev/loop0p1',
            '/dev/nbd0': '/dev/nbd0p1',
            '/dev/md0': '/dev/md0p1',
            '/dev/rbd0': '/dev/rbd0p1',
            '/dev/vda': '/dev/vda1',
            '/dev/sda': '/dev/sda1',
        }
        for disk, want in expected_map.items():
            script = (
                f'set -eu\nDISK="{disk}"\n'
                + node_block + '\n' + root_block + '\n'
                + 'printf "NODE=%s|ROOT=%s\\n" "$_node" "$ROOT_PART"\n'
            )
            r = _run_shell(SH_BIN, script)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), f'NODE={want}|ROOT={want}')

        # 2) 验证 mk_partnode 在 sysfs 与 /proc/partitions 中抵御 nvme0n11 前置整盘碰撞，并精准命中 nvme0n1p1 与 nbd0p1
        with tempfile.TemporaryDirectory(prefix='hy2-b74-mkp-') as td:
            root = Path(td)
            sys_block = root / 'sys_block'
            sys_class = root / 'sys_class_block'
            (sys_block / 'nvme0n1' / 'nvme0n1p1').mkdir(parents=True)
            (sys_block / 'nvme0n1' / 'nvme0n1p1' / 'dev').write_text('259:2\n', encoding='utf-8', newline='\n')
            (sys_block / 'nvme0n1' / 'nvme0n1p1' / 'partition').write_text('1\n', encoding='utf-8', newline='\n')
            (sys_class / 'nvme0n11').mkdir(parents=True)
            (sys_class / 'nvme0n11' / 'dev').write_text('259:9\n', encoding='utf-8', newline='\n')
            (sys_block / 'nbd0' / 'nbd0p1').mkdir(parents=True)
            (sys_block / 'nbd0' / 'nbd0p1' / 'dev').write_text('43:1\n', encoding='utf-8', newline='\n')
            (sys_block / 'nbd0' / 'nbd0p1' / 'partition').write_text('1\n', encoding='utf-8', newline='\n')

            proc_parts = root / 'proc_partitions'
            proc_parts.write_text(
                'major minor  #blocks  name\n\n'
                ' 259        9  10485760 nvme0n11\n'
                ' 259        2  10485760 nvme0n1p1\n'
                '  43        1  10485760 nbd0p1\n',
                encoding='utf-8', newline='\n',
            )
            mk_reloc = mk_body.replace('/proc/partitions', _to_posix(proc_parts))

            # 场景 A：sysfs 命中父盘 nvme0n1 下的 nvme0n1p1（259:2），绝不误拿 nvme0n11（259:9）
            s_sys = (
                'set -eu\n'
                f'SYS_BLOCK="{_to_posix(sys_block)}"\n'
                f'SYS_CLASS_BLOCK="{_to_posix(sys_class)}"\n'
                'partprobe() { :; }; blockdev() { :; }; partx() { :; }; mdev() { :; }; sleep() { :; }\n'
                'mknod() { echo "MKNOD:$*"; return 1; }\n'
                'busybox() { return 1; }\n'
                + mk_reloc
                + f'mk_partnode "{_to_posix(root / "dev_nvme0n1p1")}" "/dev/nvme0n1" 1 || true\n'
                + f'mk_partnode "{_to_posix(root / "dev_nbd0p1")}" "/dev/nbd0" 1 || true\n'
            )
            r_sys = _run_shell(SH_BIN, s_sys)
            self.assertEqual(r_sys.returncode, 0, r_sys.stderr)
            self.assertIn(' b 259 2', r_sys.stdout)
            self.assertNotIn(' b 259 9', r_sys.stdout, '严禁命中无关整盘 nvme0n11')
            self.assertIn(' b 43 1', r_sys.stdout)

            # 场景 B：sysfs 空目录回退 /proc/partitions，nvme0n11 排在 nvme0n1p1 前面，仍必须精确命中 259:2
            empty_sys = root / 'empty_sys'
            empty_sys.mkdir()
            s_proc = (
                'set -eu\n'
                f'SYS_BLOCK="{_to_posix(empty_sys)}"\n'
                f'SYS_CLASS_BLOCK="{_to_posix(empty_sys)}"\n'
                'partprobe() { :; }; blockdev() { :; }; partx() { :; }; mdev() { :; }; sleep() { :; }\n'
                'mknod() { echo "MKNOD:$*"; return 1; }\n'
                'busybox() { return 1; }\n'
                + mk_reloc
                + f'mk_partnode "{_to_posix(root / "dev_nvme0n1p1_b")}" "/dev/nvme0n1" 1 || true\n'
            )
            r_proc = _run_shell(SH_BIN, s_proc)
            self.assertEqual(r_proc.returncode, 0, r_proc.stderr)
            self.assertIn(' b 259 2', r_proc.stdout)
            self.assertNotIn(' b 259 9', r_proc.stdout)

            # 场景 C：/proc/partitions 仅有无关整盘 nvme0n11 而无 nvme0n1p1 -> 必须失败且 0 次 mknod
            proc_only_other = root / 'proc_only_other'
            proc_only_other.write_text('major minor #blocks name\n 259 9 10485760 nvme0n11\n',
                                       encoding='utf-8', newline='\n')
            mk_other = mk_body.replace('/proc/partitions', _to_posix(proc_only_other))
            s_none = (
                'set -eu\n'
                f'SYS_BLOCK="{_to_posix(empty_sys)}"\n'
                f'SYS_CLASS_BLOCK="{_to_posix(empty_sys)}"\n'
                'partprobe() { :; }; blockdev() { :; }; partx() { :; }; mdev() { :; }; sleep() { :; }\n'
                'mknod() { echo "UNEXPECTED_MKNOD:$*"; return 1; }\n'
                'busybox() { echo "UNEXPECTED_BB:$*"; return 1; }\n'
                + mk_other
                + f'if mk_partnode "{_to_posix(root / "dev_miss")}" "/dev/nvme0n1" 1; then exit 9; fi\n'
                + 'echo "SAFE_MISS"\n'
            )
            r_none = _run_shell(SH_BIN, s_none)
            self.assertEqual(r_none.returncode, 0, r_none.stdout + r_none.stderr)
            self.assertIn('SAFE_MISS', r_none.stdout)
            self.assertNotIn('UNEXPECTED_MKNOD', r_none.stdout)

    # ------------------------------------------------------------------ #74-3
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh 解释器')
    def test_74_03_alpine2debian_chroot_policy_rcd_symlink_guard_and_cleanup(self):
        """#74-3：chroot 装包前防软链写入 0755/exit 101 policy-rc.d，装包后及退出陷阱双重安全删净。"""
        step7_start = ALPINE_SRC.index('# ── 第 7 步：chroot 配置')
        step8_start = ALPINE_SRC.index('# ── 第 8 步：网络配置')
        step7_block = ALPINE_SRC[step7_start:step8_start]
        pos_install_prc = step7_block.index('install_chroot_policy_rcd "$MOUNT_DIR"')
        pos_chroot = step7_block.index('chroot "$MOUNT_DIR" /bin/sh /tmp/_setup.sh')
        pos_rm_prc = step7_block.index('rm -f "$MOUNT_DIR/usr/sbin/policy-rc.d"', pos_chroot)
        self.assertLess(pos_install_prc, pos_chroot)
        self.assertLess(pos_chroot, pos_rm_prc)

        fn_install = _extract_sh_func(ALPINE_SRC, 'install_chroot_policy_rcd')
        fn_clean = _extract_sh_func(ALPINE_SRC, 'cleanup_target_mounts')
        fn_exit = _extract_sh_func(ALPINE_SRC, '_on_exit_cleanup')

        with tempfile.TemporaryDirectory(prefix='hy2-b74-prc-') as td:
            root = Path(td)
            mnt = root / 'mnt_debian'
            (mnt / 'usr' / 'sbin').mkdir(parents=True)
            prc = mnt / 'usr' / 'sbin' / 'policy-rc.d'

            # 1) 正常写入 -> 退出码 101 -> _on_exit_cleanup 删净
            script_ok = (
                'set -eu\n'
                'die() { echo "DIE:$*" >&2; exit 44; }\n'
                f'MOUNT_DIR="{_to_posix(mnt)}"\n'
                '_TARGET_MOUNTED=0\n_MOUNTED_BINDS=""\n'
                + fn_install + fn_clean + fn_exit
                + 'install_chroot_policy_rcd "$MOUNT_DIR"\n'
                + 'rc=0; "$MOUNT_DIR/usr/sbin/policy-rc.d" || rc=$?\n'
                + 'printf "PRC_RC=%s\\n" "$rc"\n'
                + '_on_exit_cleanup\n'
                + 'if [ -e "$MOUNT_DIR/usr/sbin/policy-rc.d" ]; then echo "STILL_EXISTS"; exit 9; fi\n'
                + 'echo "CLEANED_OK"\n'
            )
            r_ok = _run_shell(SH_BIN, script_ok)
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn('PRC_RC=101', r_ok.stdout)
            self.assertIn('CLEANED_OK', r_ok.stdout)
            self.assertFalse(prc.exists())

            # 2) 验证权限位与防符号链接（支持真软链的系统实跑验拒）
            self.assertIn('[ ! -L "$_prc_root/usr/sbin" ]', fn_install)
            self.assertIn('[ ! -L "$_prc_file" ]', fn_install)
            self.assertIn('chmod 0755 "$_prc_file"', fn_install)

            victim = root / 'victim_target'
            victim.write_text('KEEP_INTACT\n', encoding='utf-8', newline='\n')
            mnt2 = root / 'mnt_sym'
            (mnt2 / 'usr' / 'sbin').mkdir(parents=True)
            sym_prc = mnt2 / 'usr' / 'sbin' / 'policy-rc.d'
            script_sym = (
                'set -eu\n'
                'die() { echo "DIE:$*" >&2; exit 44; }\n'
                f'MOUNT_DIR="{_to_posix(mnt2)}"\n'
                '_TARGET_MOUNTED=0\n_MOUNTED_BINDS=""\n'
                f'ln -s "{_to_posix(victim)}" "{_to_posix(sym_prc)}" 2>/dev/null || exit 86\n'
                f'[ -L "{_to_posix(sym_prc)}" ] || exit 86\n'
                + fn_install + fn_clean + fn_exit
                + 'install_chroot_policy_rcd "$MOUNT_DIR"\n'
            )
            r_sym = _run_shell(SH_BIN, script_sym)
            if r_sym.returncode != 86:
                self.assertEqual(r_sym.returncode, 44, f'符号链接 policy-rc.d 必须被拒: {r_sym.stderr}')
                self.assertEqual(victim.read_text(encoding='utf-8'), 'KEEP_INTACT\n')
                # 确认 _on_exit_cleanup 不会删除符号链接本身或目标
                script_sym_clean = (
                    'set -eu\n'
                    f'MOUNT_DIR="{_to_posix(mnt2)}"\n'
                    '_TARGET_MOUNTED=0\n_MOUNTED_BINDS=""\n'
                    + fn_clean + fn_exit
                    + '_on_exit_cleanup\n'
                )
                r_sc = _run_shell(SH_BIN, script_sym_clean)
                self.assertEqual(r_sc.returncode, 0, r_sc.stderr)
                self.assertEqual(victim.read_text(encoding='utf-8'), 'KEEP_INTACT\n')

    # ------------------------------------------------------------------ #74-4
    def test_74_04_reality_incremental_rollback_port_order_and_regenerate_page(self):
        """#74-4：Reality 保存失败增量回滚零复活并发撤权用户、保留并发新增入站、换口先放新口后收旧口且 enable/reset 刷页。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b74-rel-') as td:
            root = Path(td)
            xray_path = root / 'xray.json'
            meta_path = root / 'client_meta.json'
            portal_path = root / 'portal.json'
            meta_path.write_text(json.dumps({'public_ip': '203.0.113.10', 'server_name': 'node.example.com'}),
                                 encoding='utf-8')
            old_inbound = {
                'tag': portal.REALITY_INBOUND_TAG,
                'port': 8443,
                'protocol': 'vless',
                'settings': {
                    'clients': [
                        {'id': portal.reality_uuid_for_user('u_keep'), 'flow': 'xtls-rprx-vision', 'email': 'u_keep'},
                        {'id': portal.reality_uuid_for_user('u_revoked'), 'flow': 'xtls-rprx-vision', 'email': 'u_revoked'},
                    ],
                    'decryption': 'none',
                },
                'streamSettings': {'network': 'tcp', 'security': 'reality'},
            }
            xray_path.write_text(json.dumps({'inbounds': [old_inbound], 'outbounds': [{'protocol': 'freedom'}]}),
                                 encoding='utf-8')
            data = {
                'users': {
                    'u_keep': {'password': 'pw1', 'status': 'active', 'expires_at': 4102444800},
                    'u_revoked': {'password': 'pw2', 'status': 'active', 'expires_at': 4102444800},
                },
                'reality_config': {
                    'private_key': 'k' * 43,
                    'public_key': 'p' * 43,
                    'short_id': 'abcd1234',
                    'dest_sni': 'www.apple.com',
                    'port': 8443,
                    'enabled': True,
                },
            }

            real_path = Path

            def fake_path(p):
                if str(p) == '/etc/hysteria/xray.json':
                    return xray_path
                if str(p) == '/usr/local/bin/xray':
                    return SimpleNamespace(exists=lambda: True)
                return real_path(p)

            def fake_apply(cfg, config_path=None, **kw):
                Path(config_path).write_text(json.dumps(cfg), encoding='utf-8')

            def failing_save_with_concurrent_changes():
                # 模拟 save_data 失败期间并发撤权 u_revoked 且磁盘并发新增 vmess-ws-in 入站
                data['users'].pop('u_revoked', None)
                cur = json.loads(xray_path.read_text(encoding='utf-8'))
                cur['inbounds'].append({'tag': portal.VMESS_INBOUND_TAG, 'port': 2087, 'protocol': 'vmess'})
                xray_path.write_text(json.dumps(cur), encoding='utf-8')
                raise OSError('disk full')

            ns = dict(
                portal.__dict__,
                Path=fake_path,
                data=data,
                data_lock=threading.RLock(),
                reality_apply_lock=threading.RLock(),
                meta_path=meta_path,
                portal_path=portal_path,
                MASTER_USER_ID='admin_master',
                managed_reserved_ports=lambda *a, **kw: set(),
                _pick_reality_port=lambda **kw: (8444, 'port changed'),
                add_private_network_guard=lambda cfg: cfg,
                unit_suspended=lambda _: False,
                _systemd_service_snapshot=lambda _: {'active': 'active', 'enabled': 'enabled'},
                _restore_systemd_service_state=lambda u, s: True,
                apply_xray_config_transaction=fake_apply,
                save_data=failing_save_with_concurrent_changes,
                firewall_port=mock.Mock(return_value=True),
                close_protocol_port=mock.Mock(return_value=True),
            )
            gen_fn = _extract_portal_method('_generate_and_apply_reality', base_ns=ns)
            with self.assertRaisesRegex(OSError, 'disk full'):
                gen_fn(SimpleNamespace(), restart=True)

            after_cfg = json.loads(xray_path.read_text(encoding='utf-8'))
            tags = [ib.get('tag') for ib in after_cfg['inbounds']]
            self.assertIn(portal.VMESS_INBOUND_TAG, tags, '并发新增的 VMess 入站不得被旧快照覆盖抹掉')
            self.assertIn(portal.REALITY_INBOUND_TAG, tags)
            rel_ib = next(ib for ib in after_cfg['inbounds'] if ib.get('tag') == portal.REALITY_INBOUND_TAG)
            self.assertEqual(rel_ib['port'], 8443, '应恢复旧 Reality 入站端口')
            emails = [c.get('email') for c in rel_ib['settings']['clients']]
            self.assertIn('u_keep', emails)
            self.assertNotIn('u_revoked', emails, '保存失败回滚绝不得复活并发已撤销用户')

            # 2) 换端口顺序：先 firewall_port(new_port, open_=True)，再 close_protocol_port(old_port)
            order = []
            ns2 = dict(
                ns,
                save_data=lambda: None,
                firewall_port=lambda port, proto, open_=True: (order.append(('open' if open_ else 'close', port)) or True),
                close_protocol_port=lambda port, proto, excl: (order.append(('close_proto', port, excl)) or True),
            )
            gen_fn2 = _extract_portal_method('_generate_and_apply_reality', base_ns=ns2)
            gen_fn2(SimpleNamespace(), restart=True)
            self.assertEqual(order, [('open', 8444), ('close_proto', 8443, 'reality_config')])

            # 新端口放行失败时绝不关闭旧端口
            order_fail = []
            data['reality_config']['port'] = 8443
            ns3 = dict(
                ns,
                save_data=lambda: None,
                firewall_port=lambda port, proto, open_=True: (order_fail.append(('open', port)) or False),
                close_protocol_port=lambda port, proto, excl: (order_fail.append(('close_proto', port)) or True),
            )
            gen_fn3 = _extract_portal_method('_generate_and_apply_reality', base_ns=ns3)
            with self.assertRaisesRegex(RuntimeError, '防火墙放行端口失败'):
                gen_fn3(SimpleNamespace(), restart=True)
            self.assertEqual(order_fail, [('open', 8444)], '放行新端口失败时绝不可提前关闭旧端口')

            # 3) _h_post_manage_reality 的 enable 与 reset 成功分支均须调用 regenerate_page()
            for action, init_inbounds in (
                ('enable', []),
                ('reset', [{'tag': portal.REALITY_INBOUND_TAG, 'port': 8444, 'protocol': 'vless'}]),
            ):
                with self.subTest(action=action):
                    xray_path.write_text(json.dumps({'inbounds': init_inbounds}), encoding='utf-8')
                    regen = mock.Mock()
                    mgr_ns = dict(
                        portal.__dict__,
                        Path=fake_path,
                        data={'reality_config': {'port': 8444}},
                        data_lock=threading.RLock(),
                        core_operation_lock=threading.RLock(),
                        core_operation_file_lock=lambda: contextlib.nullcontext(),
                        unit_suspended=lambda _: False,
                        regenerate_page=regen,
                        subprocess=SimpleNamespace(run=lambda *a, **kw: SimpleNamespace(stdout='active\n', returncode=0)),
                    )
                    mgr_fn = _extract_portal_method('_h_post_manage_reality', base_ns=mgr_ns)
                    body_bytes = f'action={action}'.encode('utf-8')
                    h = SimpleNamespace(
                        headers={'Content-Length': str(len(body_bytes))},
                        rfile=io.BytesIO(body_bytes),
                        is_authenticated=lambda: True,
                        _generate_and_apply_reality=mock.Mock(),
                        reply_json=lambda code, payload: (code, payload),
                    )
                    code, payload = mgr_fn(h, '/tok/')
                    self.assertEqual(code, 200, payload)
                    regen.assert_called_once()

    # ------------------------------------------------------------------ #74-5
    def test_74_05_manage_proxy_delete_protects_portal_meta_awg_and_xray_ports(self):
        """#74-5：删除代理优先调 close_protocol_port(..., None)，无该闭包时兜底护住门户/订阅/隧道/射线端口。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b74-pxy-') as td:
            root = Path(td)
            portal_path = root / 'portal.json'
            meta_path = root / 'client_meta.json'
            xray_path = root / 'xray.json'
            awg_meta = root / 'awg_meta.json'
            xray_path.write_text(json.dumps({
                'inbounds': [{'tag': portal.REALITY_INBOUND_TAG, 'port': 18443, 'protocol': 'vless'}]
            }), encoding='utf-8')
            awg_meta.write_text(json.dumps({'port': 51830}), encoding='utf-8')

            real_path = Path

            def fake_path(p):
                if str(p) == '/usr/local/bin/gost':
                    return SimpleNamespace(exists=lambda: True)
                return real_path(p)

            # 路径 A：作用域存在 close_protocol_port -> 必须调用 close_protocol_port(port, 'tcp', None)
            close_calls = []
            data_a = {'proxy_services': [{'id': 'p1', 'type': 'socks5', 'port': 16666, 'username': 'u', 'password': 'p'}]}
            ns_a = dict(
                portal.__dict__,
                Path=fake_path,
                data=data_a,
                data_lock=threading.RLock(),
                gost_operation_lock=threading.RLock(),
                gost_owned=lambda: True,
                save_data=lambda: None,
                reload_gost=lambda: True,
                portal_path=portal_path,
                meta_path=meta_path,
                read_meta_file=lambda _: {},
                close_protocol_port=lambda port, proto, excl: (close_calls.append((port, proto, excl)) or True),
                firewall_port=mock.Mock(return_value=True),
                _log_ignored=lambda *a, **kw: None,
            )
            fn_a = _extract_portal_method('_manage_proxy_operation', base_ns=ns_a)
            code, payload = fn_a(SimpleNamespace(), 'delete', {'id': 'p1'})
            self.assertEqual(code, 200, payload)
            self.assertEqual(close_calls, [(16666, 'tcp', None)])
            ns_a['firewall_port'].assert_not_called()

            # 路径 B：孤立测试桩无 close_protocol_port -> 兜底保护门户/主监听/订阅/隧道/射线端口，放行独立端口
            protected_cases = [
                ('门户端口', 28080),
                ('主协议端口', 14617),
                ('订阅端口', 29421),
                ('隧道端口', 51830),
                ('射线活跃入站端口', 18443),
            ]
            for label, port in protected_cases:
                with self.subTest(case=label, port=port):
                    fw_calls = []
                    data_b = {
                        'port': 28080,
                        'proxy_services': [{'id': 'px', 'type': 'socks5', 'port': port, 'username': 'u', 'password': 'p'}],
                    }
                    ns_b = dict(
                        portal.__dict__,
                        Path=fake_path,
                        AWG_META_PATH=awg_meta,
                        data=data_b,
                        data_lock=threading.RLock(),
                        gost_operation_lock=threading.RLock(),
                        gost_owned=lambda: True,
                        save_data=lambda: None,
                        reload_gost=lambda: True,
                        portal_path=portal_path,
                        meta_path=meta_path,
                        read_meta_file=lambda _: {'listen_port': 14617, 'subscription_port': 29421},
                        firewall_port=lambda *a, **kw: (fw_calls.append((a, kw)) or True),
                        _log_ignored=lambda *a, **kw: None,
                    )
                    ns_b.pop('close_protocol_port', None)
                    fn_b = _extract_portal_method('_manage_proxy_operation', base_ns=ns_b)
                    with mock.patch.object(portal, '_systemd_state', return_value='inactive'):
                        c_b, p_b = fn_b(SimpleNamespace(), 'delete', {'id': 'px'})
                    self.assertEqual(c_b, 200, p_b)
                    self.assertEqual(fw_calls, [], f'删除代理误关了{label} ({port})')

            # 对照组：独立未冲突端口 16668 必须正常调用 firewall_port(16668, 'tcp', open_=False)
            fw_free = []
            data_c = {
                'port': 28080,
                'proxy_services': [{'id': 'pf', 'type': 'socks5', 'port': 16668, 'username': 'u', 'password': 'p'}],
            }
            ns_c = dict(
                portal.__dict__,
                Path=fake_path,
                AWG_META_PATH=awg_meta,
                data=data_c,
                data_lock=threading.RLock(),
                gost_operation_lock=threading.RLock(),
                gost_owned=lambda: True,
                save_data=lambda: None,
                reload_gost=lambda: True,
                portal_path=portal_path,
                meta_path=meta_path,
                read_meta_file=lambda _: {'listen_port': 14617, 'subscription_port': 29421},
                firewall_port=lambda *a, **kw: (fw_free.append((a, kw)) or True),
                _log_ignored=lambda *a, **kw: None,
            )
            ns_c.pop('close_protocol_port', None)
            fn_c = _extract_portal_method('_manage_proxy_operation', base_ns=ns_c)
            with mock.patch.object(portal, '_systemd_state', return_value='inactive'):
                c_c, p_c = fn_c(SimpleNamespace(), 'delete', {'id': 'pf'})
            self.assertEqual(c_c, 200, p_c)
            self.assertEqual(fw_free, [((16668, 'tcp'), {'open_': False})])

    # ------------------------------------------------------------------ #74-6
    def test_74_06_users_create_revoked_existing_kicks_before_sync_and_queues_on_failure(self):
        """#74-6：/api/v1/users/create 对账停权既有用户须先踢人、踢败入队；新建禁用用户绝不误踢。"""
        def _call_create(data, req_body, kick_result=True, sync_result=True):
            events = []
            saves = []
            ns = dict(
                portal.__dict__,
                data=data,
                data_lock=threading.RLock(),
                MASTER_USER_ID='admin_master',
                VALID_USER_ID_RE=re.compile(r'^[a-zA-Z0-9_.-]{1,64}$'),
                save_data=lambda: saves.append(copy.deepcopy(data)),
                regenerate_page=lambda: None,
                meta_path=Path('/tmp/client_meta.json'),
                read_meta_file=lambda _: {'public_ip': '203.0.113.10', 'server_name': 'node.example.com'},
                _active_reality_config=lambda: None,
                _active_vmess_config=lambda: None,
                _active_vlessenc_config=lambda: None,
                _active_anytls_config=lambda: None,
                _active_tuic_config=lambda: None,
                _served_singbox_config=lambda cfg, svc: cfg,
                _log_ignored=lambda *a, **kw: None,
            )
            do_post = _extract_portal_method('do_POST', base_ns=ns)
            raw = json.dumps(req_body).encode('utf-8')

            class _FakePost:
                def __init__(self):
                    self.path = '/api/v1/users/create'
                    self.headers = {'Content-Length': str(len(raw))}
                    self.rfile = io.BytesIO(raw)
                    self.client_address = ('127.0.0.1', 12345)
                    self.resp = None

                def verify_api_key(self):
                    return True

                def api_auth_rate_limited(self, *args):
                    return False

                def check_rate_limit(self, bucket='api'):
                    return True

                def _kick_old_password_sessions(self, uid):
                    events.append(('kick', uid))
                    return kick_result

                def _sync_reality_clients(self):
                    events.append(('sync',))
                    return sync_result

                def reply_json(self, code, payload):
                    self.resp = (code, payload)
                    return self.resp

            h = _FakePost()
            do_post(h)
            return h.resp, events, saves

        # 场景 1：既有用户停权（active=False），踢人失败且备用同步返回 False -> 须先踢人、入 _pending_revocations 后再返 503
        d1 = {'users': {'alice': {'password': 'pw-a', 'status': 'active', 'expires_at': 4102444800, 'limit_bytes': 0, 'used_bytes': 0}}}
        (c1, _), ev1, saves1 = _call_create(d1, {'user_id': 'alice', 'active': False}, kick_result=False, sync_result=False)
        self.assertEqual(c1, 503)
        self.assertEqual(ev1, [('kick', 'alice'), ('sync',)], '对账停权必须在备用协议同步之前先踢主协议会话')
        self.assertIn('alice', d1.get('_pending_revocations', []), '踢人失败时必须加入 _pending_revocations 队列')
        self.assertGreaterEqual(len(saves1), 2)

        # 场景 2：既有用户保持 active=True 但对账写入过期时间戳 -> user_access_allowed 为 False 同样须先踢人
        d2 = {'users': {'bob': {'password': 'pw-b', 'status': 'active', 'expires_at': 4102444800, 'limit_bytes': 0, 'used_bytes': 0}}}
        (c2, _), ev2, _ = _call_create(d2, {'user_id': 'bob', 'expires_at': 1000}, kick_result=True, sync_result=False)
        self.assertEqual(c2, 503)
        self.assertEqual(ev2, [('kick', 'bob'), ('sync',)])

        # 场景 3：全新创建禁用用户（existing is None） -> 绝不误踢
        d3 = {'users': {}}
        (c3, _), ev3, _ = _call_create(d3, {'user_id': 'fresh_off', 'active': False}, kick_result=True, sync_result=False)
        self.assertEqual(c3, 503)
        self.assertEqual(ev3, [('sync',)], '纯新建禁用账号不得误触发踢人')

    # ------------------------------------------------------------------ #74-7
    @unittest.skipUnless(SH_BIN, '需要 POSIX sh 解释器')
    def test_74_07_alpine2debian_grub_multiline_and_non_eth_iface_guard(self):
        """#74-7：ensure_grub_classic_ifnames 覆盖多行 GRUB_CMDLINE_LINUX= 且仅对 eth<数字> 主网卡调用。"""
        # 静态锚点保持与 test_batch70 第 478 行完全兼容
        pos_grub = ALPINE_SRC.index('ensure_grub_classic_ifnames "$MOUNT_DIR/etc/default/grub"')
        pos_upd = ALPINE_SRC.index('chroot "$MOUNT_DIR" update-grub')
        self.assertLess(pos_grub, pos_upd)

        fn_grub = _extract_sh_func(ALPINE_SRC, 'ensure_grub_classic_ifnames')
        with tempfile.TemporaryDirectory(prefix='hy2-b74-grub-') as td:
            root = Path(td)
            grub_multi = root / 'grub_multi'
            grub_multi.write_text(
                'GRUB_TIMEOUT=5\n'
                'GRUB_CMDLINE_LINUX="quiet"\n'
                '# GRUB_CMDLINE_LINUX="commented"\n'
                'GRUB_CMDLINE_LINUX="console=ttyS0,115200"\n',
                encoding='utf-8', newline='\n',
            )
            script = (
                'set -eu\ndie() { echo "DIE:$*" >&2; exit 1; }\n'
                + fn_grub
                + f'ensure_grub_classic_ifnames "{_to_posix(grub_multi)}"\n'
                + f'ensure_grub_classic_ifnames "{_to_posix(grub_multi)}"\n'  # 二次幂等
            )
            r = _run_shell(SH_BIN, script)
            self.assertEqual(r.returncode, 0, r.stderr)
            txt = grub_multi.read_text(encoding='utf-8')
            self.assertIn('GRUB_CMDLINE_LINUX="quiet net.ifnames=0 biosdevname=0"', txt)
            self.assertIn('GRUB_CMDLINE_LINUX="console=ttyS0,115200 net.ifnames=0 biosdevname=0"', txt)
            self.assertEqual(txt.count('net.ifnames=0'), 2, '两行均须幂等补齐且各出现一次')
            self.assertEqual(txt.count('biosdevname=0'), 2)
            # 真实 POSIX sh 点号加载必须最终生效两个经典命名参数
            chk = _run_shell(SH_BIN, f'set -eu\nGRUB_CMDLINE_LINUX=""\n. "{_to_posix(grub_multi)}"\nprintf "%s" "$GRUB_CMDLINE_LINUX"\n')
            self.assertEqual(chk.returncode, 0, chk.stderr)
            self.assertEqual(chk.stdout, 'console=ttyS0,115200 net.ifnames=0 biosdevname=0')

        # 提取第 9 步非 dry-run 中的网卡分支并实跑：仅 eth0/eth12 触发，ens3/enp0s3/eno1/eth0.100 跳过
        step9_start = ALPINE_SRC.index('# ── 第 9 步：装 GRUB')
        step9_end = ALPINE_SRC.index('# ── 收尾：卸载', step9_start)
        step9 = ALPINE_SRC[step9_start:step9_end]
        else_block = step9[step9.index('\nelse\n') + 6:step9.index('chroot "$MOUNT_DIR" update-grub')]
        guard_snippet = else_block[else_block.index('case "${MAIN_IFACE:-}"'):]
        for iface, should_call in (
            ('eth0', True),
            ('eth12', True),
            ('ens3', False),
            ('enp0s3', False),
            ('eno1', False),
            ('eth0.100', False),
        ):
            with self.subTest(iface=iface):
                s_if = (
                    f'set -eu\nMAIN_IFACE="{iface}"\nMOUNT_DIR="/tmp/m"\n'
                    'ensure_grub_classic_ifnames() { echo "CALLED:$1"; }\n'
                    + guard_snippet + '\n'
                )
                ri = _run_shell(SH_BIN, s_if)
                self.assertEqual(ri.returncode, 0, ri.stderr)
                if should_call:
                    self.assertIn('CALLED:/tmp/m/etc/default/grub', ri.stdout)
                else:
                    self.assertEqual(ri.stdout.strip(), '', f'非经典网卡 {iface} 不得强切经典命名')

    # ------------------------------------------------------------------ #74-8
    def test_74_08_cert_selfheal_locks_order_and_busy_core_lock_skip(self):
        """#74-8：证书自愈严守先核心锁后状态锁顺序，核心锁忙时跳过零重启不覆写，且释放状态锁后再调 refresh。"""
        invocation = mock.patch.object(portal, '_cert_invocation', side_effect=(format(n, '032x') for n in range(1, 100)))
        invocation.start()
        self.addCleanup(invocation.stop)
        with tempfile.TemporaryDirectory(prefix='hy2-b74-lock-') as td:
            root = Path(td)
            cert = root / 'fullchain.pem'
            cert.write_bytes(b'CERT-V1')
            state_path = root / 'cert-selfheal.json'
            state_path.write_text(json.dumps({'loaded_cert_sha256': 'old-digest', 'heal_count': 2}), encoding='utf-8')

            # 1) 验证 sync_cert_runtime 严格遵守「先核心锁、后状态锁」且不持状态锁重启服务
            events = []
            held = {'core': False, 'state': False}

            @contextlib.contextmanager
            def spy_core(d='/etc/hysteria'):
                self.assertFalse(held['state'], '严禁在持有状态文件锁时申领核心操作锁（反向锁序死锁）')
                held['core'] = True
                events.append('core_enter')
                try:
                    yield
                finally:
                    events.append('core_exit')
                    held['core'] = False

            @contextlib.contextmanager
            def spy_state(d='/etc/hysteria'):
                held['state'] = True
                events.append('state_enter')
                try:
                    yield
                finally:
                    events.append('state_exit')
                    held['state'] = False

            def spy_run(cmd, **kw):
                self.assertTrue(held['core'], '执行 try-restart 时必须持有核心操作锁')
                self.assertFalse(held['state'], '执行 try-restart 期间不应持有状态文件锁')
                events.append('restart')
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            with mock.patch.object(portal, 'core_operation_file_lock', side_effect=spy_core), \
                 mock.patch.object(portal, 'portal_state_file_lock', side_effect=spy_state), \
                 mock.patch.object(portal, '_systemd_state', side_effect=lambda s: 'active' if s == 'xray' else 'inactive'), \
                 mock.patch.object(portal.subprocess, 'run', side_effect=spy_run):
                self.assertTrue(portal.sync_cert_runtime(root, cert, state_path))

            self.assertIn('core_enter', events)
            self.assertIn('restart', events)
            self.assertLess(events.index('core_enter'), events.index('restart'))
            self.assertLess(events.index('restart'), events.index('core_exit'))

            # 2) 核心锁忙时（模拟与真 flock 双覆盖）必须跳过零重启、零覆写状态文件
            cert.write_bytes(b'CERT-V2')
            before_state = state_path.read_text(encoding='utf-8')
            run_busy = mock.Mock(return_value=SimpleNamespace(returncode=0))

            @contextlib.contextmanager
            def busy_core(d='/etc/hysteria'):
                raise RuntimeError('another core operation is running')
                yield  # pragma: no cover

            with mock.patch.object(portal, 'core_operation_file_lock', side_effect=busy_core), \
                 mock.patch.object(portal, '_systemd_state', return_value='active'), \
                 mock.patch.object(portal.subprocess, 'run', run_busy):
                self.assertFalse(portal.sync_cert_runtime(root, cert, state_path))
            run_busy.assert_not_called()
            self.assertEqual(state_path.read_text(encoding='utf-8'), before_state)

            # 在 POSIX 系统上用真实子进程 fcntl.flock 占住核心锁进行跨进程对抗验证
            if portal.fcntl is not None:
                lock_file = root / '.core-operation.lock'
                ready = root / 'lock_ready'
                proc = subprocess.Popen(
                    [
                        sys.executable, '-c',
                        (
                            'import fcntl, os, pathlib, sys, time; '
                            'fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600); '
                            'fcntl.flock(fd, fcntl.LOCK_EX); '
                            'pathlib.Path(sys.argv[2]).write_text("OK"); '
                            'time.sleep(15)'
                        ),
                        str(lock_file), str(ready),
                    ],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                try:
                    for _ in range(100):
                        if ready.exists():
                            break
                        time.sleep(0.05)
                    self.assertTrue(ready.exists(), '子进程未能按期获取 flock')
                    with mock.patch.dict(os.environ, {'HY2_CORE_OPERATION_LOCK': str(lock_file)}), \
                         mock.patch.object(portal, '_systemd_state', return_value='active'), \
                         mock.patch.object(portal.subprocess, 'run', run_busy):
                        self.assertFalse(portal.sync_cert_runtime(root, cert, state_path))
                    run_busy.assert_not_called()
                    self.assertEqual(state_path.read_text(encoding='utf-8'), before_state)
                finally:
                    proc.terminate()
                    proc.wait(timeout=5)

            # 3) record_cert_heal 读写须受 portal_state_file_lock 保护；selfheal 须在状态锁内改 meta，出锁后再调 runtime 与 refresh
            rec_state_held = []
            orig_awp = portal.atomic_write_private

            def spy_awp(p, b):
                rec_state_held.append(held['state'])
                return orig_awp(p, b)

            with mock.patch.object(portal, 'portal_state_file_lock', side_effect=spy_state), \
                 mock.patch.object(portal, 'atomic_write_private', side_effect=spy_awp):
                portal.record_cert_heal(root, None, {'pin_sha256': 'a'}, {'pin_sha256': 'b'})
            self.assertEqual(rec_state_held, [True], 'record_cert_heal 写盘时必须持有 portal_state_file_lock')

            meta_path = root / 'client_meta.json'
            meta_path.write_text(json.dumps({'server_name': 'old.example.com'}), encoding='utf-8')
            sh_trace = []
            with mock.patch.object(portal, 'portal_state_file_lock', side_effect=spy_state), \
                 mock.patch.object(portal, '_resolve_live_cert', return_value=(cert, 'example.com', ['example.com'], False)), \
                 mock.patch.object(portal, 'sync_cert_trust', side_effect=lambda *a, **kw: (sh_trace.append(('trust', held['state'])) or True)), \
                 mock.patch.object(portal, 'sync_pin', side_effect=lambda *a, **kw: sh_trace.append(('pin', held['state']))), \
                 mock.patch.object(portal, 'sync_cert_runtime', side_effect=lambda *a, **kw: (sh_trace.append(('runtime', held['state'])) or False)), \
                 mock.patch.object(portal, 'record_cert_heal', side_effect=lambda *a, **kw: sh_trace.append(('record', held['state']))), \
                 mock.patch.object(portal, 'refresh', side_effect=lambda *a, **kw: sh_trace.append(('refresh', held['state']))):
                self.assertTrue(portal.selfheal(str(meta_path), config_path=str(root / 'config.yaml')))
            self.assertEqual(
                sh_trace,
                [('trust', True), ('pin', True), ('runtime', False), ('record', False), ('refresh', False)],
                'selfheal 必须在状态锁内同步 meta/pin，并在释放状态锁后再调 sync_cert_runtime 与 refresh',
            )

    # ------------------------------------------------------------------ #74-9
    @unittest.skipUnless(BASH_BIN and OPENSSL_BIN, '需要 bash 与 openssl')
    def test_74_09_fix_cert_chain_physical_path_blocks_symlink_parent_divergence(self):
        """#74-9：fix_cert_chain.sh 统一用 cd -P/pwd -P 物理路径并复核叶公钥指纹，封死符号链接父目录分叉。"""
        self.assertIn('cd -P -- "$(dirname -- "$CONFIG")" && pwd -P', FIX_CERT_SRC)
        self.assertIn('cd -P -- "$(dirname -- "$FULL")" && pwd -P', FIX_CERT_SRC)
        self.assertGreaterEqual(FIX_CERT_SRC.count('[[ ! -L "$CONFIG" && -f "$CONFIG" ]]'), 2)
        self.assertIn('"$(leaf_pub "$FULL" || true)" != "$_want"', FIX_CERT_SRC)

        with tempfile.TemporaryDirectory(prefix='hy2-b74-fcc-') as td:
            root = Path(td)
            real_root = root / 'real_root'
            real_sub = real_root / 'sub'
            trap_root = root / 'trap_root'
            real_sub.mkdir(parents=True)
            trap_root.mkdir(parents=True)

            # 生成两套不同公钥的证书：A（真链）和 B（陷阱假链）
            leaf_a = real_sub / 'leaf.cer'
            key_a = real_sub / 'leaf.key'
            _make_self_signed_cert(leaf_a, key_a, 'real.example.com')
            pem_a = leaf_a.read_text(encoding='utf-8')
            (real_root / 'fullchain.cer').write_text(pem_a + '\n' + pem_a, encoding='utf-8', newline='\n')

            leaf_b = trap_root / 'evil_leaf.cer'
            key_b = trap_root / 'evil_leaf.key'
            _make_self_signed_cert(leaf_b, key_b, 'evil.example.com')
            pem_b = leaf_b.read_text(encoding='utf-8')
            (trap_root / 'fullchain.cer').write_text(pem_b + '\n' + pem_b, encoding='utf-8', newline='\n')

            # 先在全平台实测正常相对/上级目录路径经物理规范化与叶公钥复核产出正确完整链
            cfg_plain = root / 'plain.yaml'
            cfg_plain.write_text(
                f'tls:\n  cert: "{_to_posix(real_sub)}/leaf.cer"\n  key: "{_to_posix(real_sub)}/leaf.key"\n',
                encoding='utf-8', newline='\n',
            )
            r_plain = subprocess.run(
                [BASH_BIN, _to_posix(ROOT / 'fix_cert_chain.sh'), '--dry-run', '--config', _to_posix(cfg_plain)],
                cwd=str(root), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30,
            )
            self.assertEqual(r_plain.returncode, 0, r_plain.stdout + r_plain.stderr)
            m_plain = re.search(r'改为：(\S+)', r_plain.stdout)
            self.assertIsNotNone(m_plain, r_plain.stdout)
            self.assertTrue(m_plain.group(1).endswith('/real_root/fullchain.cer'), m_plain.group(1))

            # 在支持目录符号链接的平台执行真实符号链接父目录陷阱链对抗 + 叶文件软链名保留验证
            link_dir = trap_root / 'link'
            try:
                os.symlink(str(real_sub), str(link_dir))
            except (OSError, NotImplementedError):
                return

            cfg = root / 'config.yaml'
            cfg.write_text(
                f'tls:\n  cert: "{_to_posix(link_dir)}/leaf.cer"\n  key: "{_to_posix(link_dir)}/leaf.key"\n',
                encoding='utf-8', newline='\n',
            )
            r = subprocess.run(
                [BASH_BIN, _to_posix(ROOT / 'fix_cert_chain.sh'), '--dry-run', '--config', _to_posix(cfg)],
                cwd=str(root), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            m_out = re.search(r'改为：(\S+)', r.stdout)
            self.assertIsNotNone(m_out, r.stdout)
            chosen = m_out.group(1)
            self.assertTrue(chosen.endswith('/real_root/fullchain.cer'), f'必须规范化为真实物理链路径，实际: {chosen}')
            self.assertNotIn('/trap_root/fullchain.cer', chosen, '绝不能被符号链接父目录分叉导向伪造陷阱链')

    # ------------------------------------------------------------------ #74-10
    def test_74_10_usage_meter_dirty_persisted_epoch_resets_safely_without_overcharge(self):
        """#74-10：脏持久化纪元触发 corrupt_state_reset 零错扣，且运行时 _measurement_total 准确返回 None。"""
        core = _load_module('um_core_b74', 'usage-meter-core-20261007-v1.py')
        rt = _load_module('um_runtime_b74', 'usage-meter-runtime-20261007-v1.py')

        self.assertTrue(hasattr(core, '_is_valid_epoch'))
        self.assertTrue(core._is_valid_epoch('inv-2026-abc123'))
        dirty_epochs = ['', '   ', '\t', '\n', 'ep\n1', 'ep\t1', 'ep 1', 'ep\x00x', 'ep\x7fx', None, 123]
        for bad in dirty_epochs:
            with self.subTest(epoch=bad):
                self.assertFalse(core._is_valid_epoch(bad))

        for bad in ('   ', '\t', '\n', 'ep\n1', 'ep\x00x', 'ep\x7fx'):
            with self.subTest(persisted_epoch=bad):
                dirty_state = {
                    'totals': {},
                    'sources': {
                        'hysteria': {'epoch': bad, 'counters': {}},
                    },
                }
                # 运行时不得把脏纪元伪判为已初始化
                self.assertIsNone(rt._measurement_total(dirty_state, ['hysteria'], 'alice'))

                # 核心采样必须按 corrupt_state_reset 安全重建基线、零错扣整进程历史 10 MB 流量
                res = core.apply_sample(
                    dirty_state, 'hysteria', 'valid-epoch-2',
                    {'alice': {'tx': 6_000_000, 'rx': 4_000_000}},
                    '2026-12-05T00:00:00Z', active_users={'alice'},
                )
                self.assertTrue(res['baseline_only'])
                self.assertFalse(res['epoch_changed'])
                self.assertEqual(core.total_bytes(dirty_state, 'alice'), 0, '脏持久化纪元不得错扣整进程历史流量')
                self.assertTrue(
                    any(g.get('reason') == 'corrupt_state_reset' for g in dirty_state.get('gaps', [])),
                    f'必须记入 corrupt_state_reset 缺口: {dirty_state.get("gaps")}',
                )
                # 重建基线后的下一轮增量正常计入
                core.apply_sample(
                    dirty_state, 'hysteria', 'valid-epoch-2',
                    {'alice': {'tx': 6_000_300, 'rx': 4_000_200}},
                    '2026-12-05T00:00:05Z', active_users={'alice'},
                )
                self.assertEqual(core.total_bytes(dirty_state, 'alice'), 500)
                self.assertEqual(rt._measurement_total(dirty_state, ['hysteria'], 'alice'), 500)

    # ------------------------------------------------------------------ 版本与日志
    def test_74_version_and_changelog_section(self):
        """校验 PORTAL_VERSION >= (2, 87) 与 CHANGELOG.md 第七十四批精确 10 条简体中文记录。"""
        m_ver = re.fullmatch(r'(\d+)\.(\d+)', str(portal.PORTAL_VERSION))
        self.assertIsNotNone(m_ver, f'非法版本号: {portal.PORTAL_VERSION!r}')
        self.assertGreaterEqual((int(m_ver.group(1)), int(m_ver.group(2))), (2, 87))

        m_sec = re.search(r'(?m)^## [^\n]*(?:第74批|第七十四批)[^\n]*$', CHANGELOG_SRC)
        self.assertIsNotNone(m_sec, 'CHANGELOG.md 缺少第七十四批章节标题')
        self.assertIn('2.87', m_sec.group(0))
        rest = CHANGELOG_SRC[m_sec.end():]
        nxt = re.search(r'(?m)^## ', rest)
        section = rest[:nxt.start()] if nxt else rest
        bullets = [ln for ln in section.splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十四批变更日志须精确 10 条，实际 {len(bullets)} 条')


if __name__ == '__main__':
    unittest.main()
