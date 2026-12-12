"""隔离执行真实安装器的生成函数，测试落盘的独立工具。"""
from functools import lru_cache
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SELFHEAL_FUNCTIONS = ('_publish_selfheal_file', '_write_selfheal_files', '_enable_cert_selfheal')
UPGRADE_FUNCTIONS = ('traffic_stats_secret', 'config_tls_cert', 'sync_cert_meta', *SELFHEAL_FUNCTIONS,
                     '_render_portal_upgrade', '_write_portal_upgrade_script')
BASH = next((s for s in (r'C:\Program Files\Git\bin\bash.exe', shutil.which('bash'))
             if s and Path(s).is_file()), None)


def installer_functions(source, *names):
    functions = []
    for name in names:
        m = re.search(r'^' + re.escape(name) + r'\(\) \{\n.*?^\}$', source, re.M | re.S)
        if not m:
            raise AssertionError(f'安装函数 {name} 未找到')
        functions.append(m.group())
    return '\n'.join(functions) + '\n'


@lru_cache(maxsize=4)
def generated_tool(source, filename):
    names = {'do_upgrade.sh': UPGRADE_FUNCTIONS, 'toggle_warp.sh': ('_write_toggle_warp_script',)}[filename]
    if not BASH:
        raise unittest.SkipTest('需要 Bash 生成独立工具')
    script = ('set -eo pipefail\nHY2_DIR="$PWD"\n'
              + installer_functions(source, '_publish_portal_helper', *names)
              + names[-1] + '\n')
    with tempfile.TemporaryDirectory() as directory:
        result = subprocess.run([BASH, '--noprofile', '--norc', '-s'], input=script.encode('utf-8'),
                                cwd=directory, capture_output=True, timeout=15)
        if result.returncode:
            raise AssertionError(result.stderr.decode('utf-8', errors='replace'))
        return (Path(directory) / filename).read_text(encoding='utf-8')


def generated_repair(source):
    script = generated_tool(source, 'do_upgrade.sh')
    body, end, _ = script.partition("<<'PORTALREPAIR'\n")[2].partition('\nPORTALREPAIR\n')
    if not end or not body:
        raise AssertionError('未找到独立的 repair-config.sh')
    return body + '\n'


def isolated_repair(source):
    """调用方设置 HY2_DIR 并打桩 systemctl，将脚本和单元全部重定向到测试目录。"""
    return (generated_repair(source)
            .replace('/usr/local/bin', '$HY2_DIR/bin')
            .replace('/etc/systemd/system', '$HY2_DIR/units')
            .replace('/etc/hysteria', '$HY2_DIR'))
