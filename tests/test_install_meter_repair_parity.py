"""同时执行安装入口和实际生成的升级工具，核对计量配置及停用行为。"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from installer_script_fixture import BASH, generated_repair, installer_functions


SOURCE = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
FIXED = 'abcdef0123456789abcdef0123456789'
SUPPLIED = 'setupSecret_0123'


@unittest.skipUnless(BASH, '需要 Bash')
class MeterRepairParityTests(unittest.TestCase):
    def invoke(self, root, entry, extra=''):
        # 只在合成的 HY2_DIR 内执行。没有 client_meta.json，证书与服务管理均不接触宿主。
        script = r'''
set -euo pipefail
HY2_DIR="$PWD"
HY2_CONFIG="$HY2_DIR/config.yaml"
log_warn() { :; }
log_info() { :; }
log_err() { echo "$*" >&2; }
systemctl() { echo "$*" >> actions; }
curl() { cat >/dev/null; printf '{}\n200'; }
openssl() { [[ "$*" == 'rand -hex 16' ]] && echo "$GENERATED"; }
python3() { "$TEST_PYTHON" "$@"; }
''' + extra + '\n'
        if entry == 'upgrade':
            script += generated_repair(SOURCE)
        else:
            script += installer_functions(SOURCE, 'portal_write_meter_config', 'traffic_stats_secret')
            # setup_portal 在条件语句中检查返回码，不能依赖 set -e 传播写盘失败。
            script += 'portal_write_meter_config "$HY2_DIR" || exit 1\n'
        result = subprocess.run(
            [BASH, '--noprofile', '--norc', '-s'], input=script, cwd=root,
            env=dict(os.environ, TEST_PYTHON=Path(sys.executable).as_posix(),
                     GENERATED=FIXED, METER_SECRET=SUPPLIED),
            text=True, encoding='utf-8', errors='replace', capture_output=True, timeout=20,
        )
        self.assertNotIn(FIXED, result.stdout + result.stderr)
        self.assertNotIn(SUPPLIED, result.stdout + result.stderr)
        return result

    def test_repair_keeps_listen_and_uses_entry_specific_secret_and_mode(self):
        for entry in ('install', 'upgrade'):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                cfg = root / 'config.yaml'
                cfg.write_bytes(b'listen: :443\ntrafficStats:\n  listen: 127.0.0.1:19996\n'
                                b'  secret: "bad value"\n  secret: duplicate\n'
                                b'masquerade:\n  type: proxy\n')
                cfg.chmod(0o640)
                (root / 'portal.json').write_text('{"traffic_suspend":{"suspended":true}}')
                result = self.invoke(root, entry)
                self.assertEqual(result.returncode, 0, result.stderr)
                secret = SUPPLIED if entry == 'install' else FIXED
                self.assertEqual(cfg.read_text(), 'listen: :443\ntrafficStats:\n  listen: 127.0.0.1:19996\n'
                                 f'  secret: {secret}\nmasquerade:\n  type: proxy\n')
                meter = root / 'usage-meter-config.json'
                self.assertEqual(json.loads(meter.read_bytes())['hysteria']['secret'], secret)
                self.assertFalse((root / 'actions').exists())
                if os.name != 'nt':
                    self.assertEqual(stat.S_IMODE(meter.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o640 if entry == 'install' else 0o600)

    def test_existing_meter_is_rebuilt_and_upgrade_preserves_local_options(self):
        for entry in ('install', 'upgrade'):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                cfg = root / 'config.yaml'
                original = b'listen: :443\ntrafficStats:\n  listen: 127.0.0.1:19996\n  secret: "existing~+/=KEY"\n'
                cfg.write_bytes(original)
                meter = root / 'usage-meter-config.json'
                meter.write_bytes(b'{"sentinel":true}\n')
                result = self.invoke(root, entry)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(cfg.read_bytes(), original)
                if entry == 'install':
                    self.assertEqual(json.loads(meter.read_bytes())['hysteria']['secret'], 'existing~+/=KEY')
                else:
                    config = json.loads(meter.read_bytes())
                    self.assertTrue(config["sentinel"])
                    self.assertEqual(config["hysteria"]["secret"], 'existing~+/=KEY')
                self.assertFalse((root / 'actions').exists())

    def test_quoted_secret_with_comments_is_not_rotated(self):
        for entry in ('install', 'upgrade'):
            for line in ('    secret: "keep_Me123"  # note', "# note\n    secret: 'keep_Me123'"):
                with self.subTest(entry=entry, line=line), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    cfg = root / 'config.yaml'
                    original = ('trafficStats:\n    listen: 127.0.0.1:19996\n' + line + '\n').encode()
                    cfg.write_bytes(original)
                    (root / 'portal.json').write_text('{}')
                    result = self.invoke(root, entry)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(cfg.read_bytes(), original)
                    meter = json.loads((root / 'usage-meter-config.json').read_bytes())
                    self.assertEqual(meter['hysteria']['secret'], 'keep_Me123')
                    if entry == 'upgrade':
                        self.assertEqual((root / 'actions').read_text().splitlines(), ['is-active --quiet hysteria-server'])
                    else:
                        self.assertFalse((root / 'actions').exists())

    def test_repair_uses_existing_yaml_indentation(self):
        for entry in ('install', 'upgrade'):
            for tail in ('', '\n    secret: bad', '\nmasquerade:\n  type: proxy\n'):
                with self.subTest(entry=entry, tail=tail), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    cfg = root / 'config.yaml'
                    start = 'trafficStats:\n    listen: 127.0.0.1:19996'
                    cfg.write_bytes((start + tail).encode())
                    (root / 'portal.json').write_text('{"traffic_suspend":{"suspended":true}}')
                    result = self.invoke(root, entry)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    secret = SUPPLIED if entry == 'install' else FIXED
                    suffix = 'masquerade:\n  type: proxy\n' if 'masquerade:' in tail else ''
                    self.assertEqual(cfg.read_text(), start + '\n    secret: ' + secret + '\n' + suffix)
                    self.assertFalse((root / 'actions').exists())

    def test_readback_mismatch_blocks_meter_publication_and_restart(self):
        for entry in ('install', 'upgrade'):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'config.yaml').write_bytes(b'listen: :443\n')
                (root / 'portal.json').write_text('{}')
                # 模拟另一写者在补写后、回读前更改密钥。仅第二次读出不同值。
                result = self.invoke(root, entry, r'''
python3() {
    if [[ "$3" == "$HY2_CONFIG" && "$4" == secret && -f read-once ]]; then
        cat >/dev/null
        echo ChangedByAnotherWriter
        return 0
    fi
    if [[ "$3" == "$HY2_CONFIG" && "$4" == secret ]]; then touch read-once; fi
    "$TEST_PYTHON" "$@"
}
''')
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('trafficStats:', (root / 'config.yaml').read_text(encoding='utf-8'))
                self.assertFalse((root / 'usage-meter-config.json').exists())
                self.assertFalse((root / 'actions').exists())

    def test_upgrade_restarts_only_after_yaml_change_with_active_node(self):
        for state in ('{}', 'invalid', '{"traffic_suspend":{"suspended":"false"}}'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'config.yaml').write_bytes(b'listen: :443\n')
                (root / 'portal.json').write_text(state)
                for attempt in range(2):
                    if attempt:
                        # 第二次只重建计量 JSON，不得再次重启核心。
                        (root / 'usage-meter-config.json').unlink()
                    result = self.invoke(root, 'upgrade')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue((root / 'usage-meter-config.json').is_file())
                actions = root / 'actions'
                if state == '{}':
                    self.assertEqual([a for a in actions.read_text().splitlines() if not a.startswith('is-active')],
                                     ['reset-failed hysteria-server', 'restart hysteria-server'])
                else:
                    self.assertFalse(actions.exists())


if __name__ == '__main__':
    unittest.main()
