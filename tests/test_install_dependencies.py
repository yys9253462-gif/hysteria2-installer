"""依赖安装：一个包装不上不能拖垮整批（2026-11-04 修）。

模拟 dnf 的 strict 行为：命令行里只要有一个未知包（qrencode）就整批失败、一个都不装。
执行 install.sh 里真实的 install_dependencies。
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')
SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')


def fn(name):
    return re.search(r'^%s\(\) \{\n.*?^\}' % name, SRC, re.S | re.M).group(0)


def run_bash(script):
    # 走标准输入执行长脚本，避免 Windows 命令行长度截断并统一 UTF-8 解码。
    return subprocess.run(
        [BASH, '-s'],
        input=script,
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=20,
    )


@unittest.skipUnless(BASH, 'requires bash')
class InstallDependenciesTests(unittest.TestCase):
    def test_missing_optional_package_does_not_block_critical_ones(self):
        with tempfile.TemporaryDirectory() as td:
            script = '\n'.join([
                'INST=%s' % Path(td).as_posix(), 'log_step() { :; }', 'log_warn() { :; }', 'log_err() { echo "ERR $*"; }',
                # dnf：有未知包就整批失败；成功时把包名记成「已安装」
                'dnf() { shift 2; local p; for p in "$@"; do [[ "$p" == qrencode ]] && return 1; done; '
                'for p in "$@"; do touch "$INST/$p"; done; }',
                'command() { if [[ "$1" == -v ]]; then case "$2" in dnf) return 0;; apt-get|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'), 'install_dependencies; echo "RC=$?"'])
            out = run_bash(script).stdout
            installed = {p.name for p in Path(td).iterdir()}
        self.assertIn('RC=0', out, out)
        self.assertTrue({'curl', 'jq', 'openssl', 'python3'} <= installed, installed)

    def run_apt(self, lock_free_after_wait):
        """apt-get 打桩：锁被 unattended-upgrades 占着，只有带了等锁选项才等得到（2026-11-12 修）。"""
        with tempfile.TemporaryDirectory() as td:
            script = '\n'.join([
                'INST=%s' % Path(td).as_posix(), 'log_step() { :; }', 'log_warn() { :; }', 'log_err() { echo "ERR $*"; }',
                'apt-get() { echo "apt-get $*" >> "$INST/.calls"; local waits=0 p; '
                '[[ "$*" == *"DPkg::Lock::Timeout="* ]] && waits=1; '
                'if [[ "$waits" == 0 || %s == 0 ]]; then echo "E: Could not get lock /var/lib/dpkg/lock-frontend" >&2; return 100; fi; '
                '[[ " $* " == *" install "* ]] || return 0; '
                'for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done; }'
                % ('1' if lock_free_after_wait else '0'),
                'command() { if [[ "$1" == -v ]]; then case "$2" in apt-get) return 0;; dnf|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'), 'install_dependencies; echo "RC=$?"'])
            out = run_bash(script).stdout
            calls = (Path(td) / '.calls').read_text(encoding='utf-8')
        return out, calls

    def test_apt_waits_for_the_dpkg_lock_instead_of_failing(self):
        out, calls = self.run_apt(lock_free_after_wait=True)
        self.assertIn('RC=0', out, out + calls)
        for line in calls.splitlines():
            self.assertIn('-o DPkg::Lock::Timeout=300', line)

    def test_lock_still_held_after_waiting_says_why(self):
        out, _ = self.run_apt(lock_free_after_wait=False)
        self.assertIn('RC=1', out)
        self.assertIn('Could not get lock', out)

    def test_portal_warp_installer_waits_for_the_lock_too(self):
        portal_src = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
        start = portal_src.index('for t in curl jq; do')
        loop = portal_src[start:portal_src.index('\ndone\n', start) + 6]
        with tempfile.TemporaryDirectory() as td:
            script = '\n'.join([
                'apt-get() { echo "apt-get $*" >> %s/calls; }' % Path(td).as_posix(),
                'command() { if [[ "$1" == -v ]]; then [[ "$2" == apt-get ]]; return; fi; builtin command "$@"; }',
                loop])
            run_bash(script)
            calls = (Path(td) / 'calls').read_text(encoding='utf-8').splitlines()
        self.assertTrue(calls)
        for line in calls:
            self.assertIn('-o DPkg::Lock::Timeout=', line)

    def test_apt_auto_disables_cdrom_and_adds_default_mirror_when_empty(self):
        """Debian 12 DVD 模板机只有 cdrom:// 源时，自动注释光盘源并补齐官方在线源，使 jq 顺利安装。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apt_etc = root / 'apt'
            (apt_etc / 'sources.list.d').mkdir(parents=True)
            src_list = apt_etc / 'sources.list'
            src_list.write_text(
                'deb cdrom:[Debian GNU/Linux 12.1.0 _Bookworm_ - Official amd64 DVD Binary-1]/ bookworm contrib main non-free-firmware\n',
                encoding='utf-8',
            )
            os_rel = root / 'os-release'
            os_rel.write_text('ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n', encoding='utf-8')
            inst_dir = root / 'inst'
            inst_dir.mkdir()
            script = '\n'.join([
                'INST=%s' % inst_dir.as_posix(),
                'export HY2_APT_ETC_DIR=%s' % apt_etc.as_posix(),
                'export HY2_OS_RELEASE_FILE=%s' % os_rel.as_posix(),
                'log_step() { :; }', 'log_warn() { echo "WARN $*"; }', 'log_err() { echo "ERR $*"; }',
                # 模拟真实 apt-get：遇到未注释的 cdrom:// 就报 Release file 错误失败；无任何在线源则找不到 jq。
                'apt-get() {',
                '  if grep -Eq "^[[:space:]]*deb(-src)?[[:space:]].*cdrom:" "$HY2_APT_ETC_DIR/sources.list" "$HY2_APT_ETC_DIR/sources.list.d/"*.list 2>/dev/null; then',
                '    echo "E: The repository cdrom:// does not have a Release file." >&2',
                '    return 100',
                '  fi',
                '  if ! grep -Eq "^[[:space:]]*deb[[:space:]].*https?://" "$HY2_APT_ETC_DIR/sources.list" "$HY2_APT_ETC_DIR/sources.list.d/"*.list 2>/dev/null; then',
                '    return 100',
                '  fi',
                '  [[ " $* " == *" install "* ]] || return 0',
                '  local p; for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done',
                '}',
                'command() { if [[ "$1" == -v ]]; then case "$2" in apt-get) return 0;; dnf|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'),
                'install_dependencies; echo "RC=$?"',
            ])
            res = run_bash(script)
            out = res.stdout + res.stderr
            self.assertIn('RC=0', out, out)
            updated_list = src_list.read_text(encoding='utf-8')
            self.assertIn('# [hy2-auto-disabled cdrom] deb cdrom:', updated_list)
            self.assertTrue((apt_etc / 'sources.list.hy2-cdrom.bak').exists())
            mirror_file = apt_etc / 'sources.list.d' / 'hy2-default-mirror.list'
            self.assertTrue(mirror_file.exists(), '禁用光盘源后无任何在线源，应自动补齐官方镜像源')
            mirror_text = mirror_file.read_text(encoding='utf-8')
            self.assertIn('http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware', mirror_text)
            self.assertTrue((inst_dir / 'jq').exists())

    def test_apt_disables_deb822_cdrom_stanza_without_breaking_online_stanza(self):
        """DEB822 (.sources) 同时存在 cdrom 与 https 段落时，仅禁用 cdrom 段落且不重复生成默认源。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apt_etc = root / 'apt'
            (apt_etc / 'sources.list.d').mkdir(parents=True)
            deb822 = apt_etc / 'sources.list.d' / 'debian.sources'
            deb822.write_text(
                'Types: deb\nURIs: cdrom:[Debian 12 DVD]\nSuites: bookworm\nComponents: main\n\n'
                'Types: deb\nURIs: https://deb.debian.org/debian\nSuites: bookworm\nComponents: main\n',
                encoding='utf-8',
            )
            os_rel = root / 'os-release'
            os_rel.write_text('ID=debian\nVERSION_CODENAME=bookworm\n', encoding='utf-8')
            inst_dir = root / 'inst'
            inst_dir.mkdir()
            script = '\n'.join([
                'INST=%s' % inst_dir.as_posix(),
                'export HY2_APT_ETC_DIR=%s' % apt_etc.as_posix(),
                'export HY2_OS_RELEASE_FILE=%s' % os_rel.as_posix(),
                'log_step() { :; }', 'log_warn() { echo "WARN $*"; }', 'log_err() { echo "ERR $*"; }',
                'apt-get() { [[ " $* " == *" install "* ]] || return 0; local p; '
                'for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done; }',
                'command() { if [[ "$1" == -v ]]; then case "$2" in apt-get) return 0;; dnf|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'),
                'install_dependencies; echo "RC=$?"',
            ])
            res = run_bash(script)
            self.assertIn('RC=0', res.stdout, res.stdout + res.stderr)
            stanzas = [s.strip() for s in deb822.read_text(encoding='utf-8').strip().split('\n\n') if s.strip()]
            self.assertEqual(len(stanzas), 2, stanzas)
            self.assertIn('Enabled: no', stanzas[0])
            self.assertNotIn('Enabled: no', stanzas[1])
            self.assertFalse((apt_etc / 'sources.list.d' / 'hy2-default-mirror.list').exists())

    def test_apt_fallback_clean_mirror_recovers_when_third_party_repo_broken(self):
        """第三方坏源拖垮常规 apt-get 时，自动以临时纯净官方源兜底装齐 jq，且不修改原配置。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apt_etc = root / 'apt'
            (apt_etc / 'sources.list.d').mkdir(parents=True)
            (apt_etc / 'sources.list').write_text('deb http://deb.debian.org/debian bookworm main\n', encoding='utf-8')
            broken = apt_etc / 'sources.list.d' / 'broken-vendor.list'
            broken.write_text('deb http://dead.vendor.invalid/repo bookworm main\n', encoding='utf-8')
            os_rel = root / 'os-release'
            os_rel.write_text('ID=debian\nVERSION_CODENAME=bookworm\n', encoding='utf-8')
            inst_dir = root / 'inst'
            inst_dir.mkdir()
            script = '\n'.join([
                'INST=%s' % inst_dir.as_posix(),
                'export HY2_APT_ETC_DIR=%s' % apt_etc.as_posix(),
                'export HY2_OS_RELEASE_FILE=%s' % os_rel.as_posix(),
                'log_step() { :; }', 'log_warn() { echo "WARN $*"; }', 'log_err() { echo "ERR $*"; }',
                # 常规 apt-get 因 broken-vendor.list 报错失败；只有带 -oDir::Etc::sourceparts=- 时成功装上 jq
                'apt-get() {',
                '  echo "apt-get $*" >> "$INST/.calls"',
                '  if [[ "$*" != *"-oDir::Etc::sourceparts=-"* ]]; then',
                '    echo "E: The repository http://dead.vendor.invalid/repo does not have a Release file." >&2',
                '    return 100',
                '  fi',
                '  [[ " $* " == *" install "* ]] || return 0',
                '  local p; for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done',
                '}',
                'command() { if [[ "$1" == -v ]]; then case "$2" in apt-get) return 0;; dnf|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'),
                'install_dependencies; echo "RC=$?"',
            ])
            res = run_bash(script)
            out = res.stdout + res.stderr
            self.assertIn('RC=0', out, out)
            self.assertTrue((inst_dir / 'jq').exists())
            # 原第三方源未被篡改
            self.assertEqual(broken.read_text(encoding='utf-8'), 'deb http://dead.vendor.invalid/repo bookworm main\n')
            calls = (inst_dir / '.calls').read_text(encoding='utf-8')
            self.assertIn('-oDir::Etc::sourceparts=-', calls)
            for line in calls.splitlines():
                self.assertIn('-o DPkg::Lock::Timeout=300', line)

    def test_apt_reads_symlink_os_release_and_adds_main_mirror_when_only_security_left(self):
        """真实 Debian 12 的 /etc/os-release 是符号链接，且 DVD 模板常只剩 security 源缺主源，必须都能自动补齐。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apt_etc = root / 'apt'
            (apt_etc / 'sources.list.d').mkdir(parents=True)
            src_list = apt_etc / 'sources.list'
            src_list.write_text(
                'deb cdrom:[Debian GNU/Linux 12.1.0 _Bookworm_ - Official amd64 DVD Binary-1]/ bookworm main non-free-firmware\n'
                'deb http://security.debian.org/debian-security bookworm-security main non-free-firmware\n',
                encoding='utf-8',
            )
            real_rel = root / 'usr_lib_os_release'
            real_rel.write_text('ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n', encoding='utf-8')
            os_rel = root / 'os-release'
            try:
                os_rel.symlink_to(real_rel)
            except OSError:
                # 某些无权限 Windows 环境创建 symlink 失败时，仍可在 Linux 测试机上真跑符号链接
                os_rel.write_text(real_rel.read_text(encoding='utf-8'), encoding='utf-8')
            inst_dir = root / 'inst'
            inst_dir.mkdir()
            script = '\n'.join([
                'INST=%s' % inst_dir.as_posix(),
                'export HY2_APT_ETC_DIR=%s' % apt_etc.as_posix(),
                'export HY2_OS_RELEASE_FILE=%s' % os_rel.as_posix(),
                'log_step() { :; }', 'log_warn() { echo "WARN $*"; }', 'log_err() { echo "ERR $*"; }',
                # 只有存在非 security 的 bookworm 主源时才能找到 jq
                'apt-get() {',
                '  if ! grep -Eq "^[[:space:]]*deb[[:space:]].*http://deb\\.debian\\.org/debian[[:space:]]+bookworm" "$HY2_APT_ETC_DIR/sources.list.d/"*.list 2>/dev/null; then',
                '    echo "E: Unable to locate package jq" >&2',
                '    return 100',
                '  fi',
                '  [[ " $* " == *" install "* ]] || return 0',
                '  local p; for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done',
                '}',
                'command() { if [[ "$1" == -v ]]; then case "$2" in apt-get) return 0;; dnf|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'),
                'install_dependencies; echo "RC=$?"',
            ])
            res = run_bash(script)
            out = res.stdout + res.stderr
            self.assertIn('RC=0', out, out)
            self.assertTrue((apt_etc / 'sources.list.d' / 'hy2-default-mirror.list').exists())
            self.assertTrue((inst_dir / 'jq').exists())

    def test_apt_falls_back_to_cn_mirror_when_official_cdn_unreachable(self):
        """官方 CDN 不可达时，兜底逻辑自动切换阿里云国内镜像源装齐 jq。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apt_etc = root / 'apt'
            (apt_etc / 'sources.list.d').mkdir(parents=True)
            (apt_etc / 'sources.list').write_text('deb http://deb.debian.org/debian bookworm main\n', encoding='utf-8')
            os_rel = root / 'os-release'
            os_rel.write_text('ID=debian\nVERSION_CODENAME=bookworm\n', encoding='utf-8')
            inst_dir = root / 'inst'
            inst_dir.mkdir()
            script = '\n'.join([
                'INST=%s' % inst_dir.as_posix(),
                'export HY2_APT_ETC_DIR=%s' % apt_etc.as_posix(),
                'export HY2_OS_RELEASE_FILE=%s' % os_rel.as_posix(),
                'log_step() { :; }', 'log_warn() { echo "WARN $*"; }', 'log_err() { echo "ERR $*"; }',
                'apt-get() {',
                '  local a src=""',
                '  for a in "$@"; do [[ "$a" == -oDir::Etc::sourcelist=* ]] && src="${a#-oDir::Etc::sourcelist=}"; done',
                '  if [[ -z "$src" ]] || ! grep -q "mirrors.aliyun.com" "$src" 2>/dev/null; then',
                '    echo "E: Unable to locate package jq" >&2',
                '    return 100',
                '  fi',
                '  [[ " $* " == *" install "* ]] || return 0',
                '  local p; for p in "$@"; do [[ "$p" == -* || "$p" == install || "$p" == DPkg::* ]] || touch "$INST/$p"; done',
                '}',
                'command() { if [[ "$1" == -v ]]; then case "$2" in apt-get) return 0;; dnf|yum|apk) return 1;; '
                '*) [[ -e "$INST/$2" ]]; return;; esac; fi; builtin command "$@"; }',
                fn('install_dependencies'),
                'install_dependencies; echo "RC=$?"',
            ])
            res = run_bash(script)
            out = res.stdout + res.stderr
            self.assertIn('RC=0', out, out)
            self.assertIn('阿里云国内镜像源', out)
            self.assertTrue((inst_dir / 'jq').exists())


if __name__ == '__main__':
    unittest.main()
