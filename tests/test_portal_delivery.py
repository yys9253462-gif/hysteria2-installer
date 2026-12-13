"""本地下载替身对照真实安装入口和独立终端工具，无外网、无服务启停。"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from installer_script_fixture import (
    BASH, PORTAL_METADATA, bundle_files, generated_tool, installer_functions, installer_manifest,
)


SOURCE = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
FILES = bundle_files(SOURCE)
REF = 'e' * 40

# 只接受按预期提交发出的下载。到达真实发布事务的入口时只核对暂存数据，不执行发布。
STUB = r'''
set -u
export TMPDIR="$PWD/tmp"
systemctl() { echo "unexpected service" >> events; exit 88; }
python3() {
    if [[ "$3" == upgrade && "$2" == - && "$1" == -I ]]; then
        cat >/dev/null
        [[ $# == 11 && "$4" == "$PWD/target" ]] || return 91
        local dir="$5" name
        shift 5
        for name in "$@"; do cmp -s "$dir/$name" "fixture/$name" || return 92; done
        echo ready >> events
        return 0
    fi
    "$TEST_PYTHON" "$@"
}
curl() {
    local url="" out="" name="" origin="" cap="" repo="yys9253462-gif/hysteria2-installer"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -o) out="$2"; shift 2;;
            --max-filesize) cap="$2"; shift 2;;
            https:*) url="$1"; shift;;
            *) shift;;
        esac
    done
    [[ "$cap" =~ ^[1-9][0-9]*$ ]] || { echo "unexpected cap" >> events; return 98; }
    case "$url" in
        "https://api.github.com/repos/$repo/commits/main")
            echo commit >> events
            case "$SCENARIO" in commit_rate|full_rate|no_commit) return 22;; esac
            printf '{"sha":"%s"}' "$REF"; return;;
        "https://github.com/$repo/commits/main.atom")
            echo atom >> events
            [[ "$SCENARIO" != no_commit ]] || return 22
            printf '<feed><entry><link href="https://github.com/%s/commit/%s"/></entry></feed>' "$repo" "$REF"; return;;
        "https://api.github.com/repos/$repo/contents/?ref=$REF")
            echo manifest >> events
            case "$SCENARIO" in manifest_rate|full_rate|no_digest|wrong_archive) return 22;; esac
            cp listing.json "$out"; return;;
        "https://github.com/$repo/archive/$REF.tar.gz")
            echo archive >> events
            [[ "$SCENARIO" != no_digest ]] || return 22
            cp bundle.tar.gz "$out"; return;;
        "https://api.github.com/repos/$repo/contents/"*"?ref=$REF") origin=api;;
        "https://cdn.jsdelivr.net/gh/$repo@$REF/"*) origin=cdn;;
        "https://raw.githubusercontent.com/$repo/$REF/"*) origin=raw;;
        *) echo "unexpected source" >> events; return 98;;
    esac
    name="${url##*/}"; name="${name%%\?*}"
    echo "file $origin $name" >> events
    if [[ "$SCENARIO" == mixed ]]; then
        case "$origin/$name" in api/portal.py|cdn/portal_assets.py|raw/usage-meter-*) ;; *) return 22;; esac
    fi
    [[ "$SCENARIO/$origin" != full_rate/api ]] || return 22
    cp "fixture/$name" "$out" || return 22
    if [[ "$SCENARIO/$name" == wrong_digest/portal.py ]]; then echo '# changed' >> "$out"; fi
}
'''


@unittest.skipUnless(BASH, '需要 Bash')
class PortalDeliveryTests(unittest.TestCase):
    def exercise(self, entry, scenario, expected):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('tmp', 'fixture', 'target', 'stage'):
                (root / name).mkdir()
            files = {name: b'ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"\ndef meter(): pass\n'
                     for name in FILES}
            files['portal.py'] = b'from portal_assets import SCRIPT\ndef page_html(): return SCRIPT\n'
            files['portal_assets.py'] = b'SCRIPT = r"ok"\n'
            if scenario == 'missing_export':
                files['portal.py'] += b'from portal_assets import absent\n'
            if scenario == 'bad_syntax':
                files['portal.py'] += b'def broken(:\n'
            listing = []
            ref = 'a' * 40 if scenario == 'wrong_archive' else REF
            with tarfile.open(root / 'bundle.tar.gz', 'w:gz') as archive:
                for name, payload in files.items():
                    path = root / 'fixture' / name
                    path.write_bytes(payload)
                    archive.add(path, arcname=f'repo-{ref}/{name}')
                    sha = hashlib.sha1(b'blob %d\0' % len(payload) + payload).hexdigest()
                    listing.append({'name': name, 'sha': sha})
            if scenario == 'duplicate':
                listing.append(dict(listing[0], sha='b' * 40))
            elif scenario == 'partial':
                listing.pop()
            elif scenario == 'bad_sha':
                listing[0]['sha'] = 1
            (root / 'listing.json').write_text(json.dumps(listing), encoding='utf-8')
            if entry == 'terminal':
                source = generated_tool(SOURCE, 'do_upgrade.sh')
                self.assertIn('HY2_DIR="/etc/hysteria"', source)
                script = STUB + source.replace('HY2_DIR="/etc/hysteria"', 'HY2_DIR="$PWD/target"')
            else:
                script = STUB + installer_manifest(SOURCE) + installer_functions(
                    SOURCE, *PORTAL_METADATA, 'portal_fetch_files', 'portal_verify_blobs', 'portal_fetch_py')
                script += 'portal_fetch_py "$PWD/stage"\n'
            result = subprocess.run(
                [BASH, '--noprofile', '--norc', '-s', '--', 'portal'], cwd=root, input=script.encode(),
                capture_output=True, timeout=40,
                env=dict(os.environ, TEST_PYTHON=Path(sys.executable).as_posix(), REF=REF, SCENARIO=scenario))
            events = (root / 'events').read_text(encoding='utf-8').splitlines()
            self.assertEqual(events.count('commit'), 1)
            self.assertNotIn('unexpected', '\n'.join(events))
            self.assertEqual(result.returncode == 0, expected, (result.stderr, events))
            self.assertEqual(events.count('ready'), int(expected and entry == 'terminal'))
            self.assertEqual(list((root / 'tmp').iterdir()), [])
            self.assertEqual(list((root / 'target').iterdir()), [])
            if expected and entry == 'install':
                for name, payload in files.items():
                    self.assertEqual((root / 'stage' / name).read_bytes(), payload)
            return events

    def test_official_fallback_is_pinned_for_both_entry_points(self):
        for scenario in ('normal', 'commit_rate', 'manifest_rate', 'full_rate'):
            for entry in ('install', 'terminal'):
                with self.subTest(entry=entry, scenario=scenario):
                    calls = self.exercise(entry, scenario, True)
                    self.assertEqual(calls.count('atom'), int(scenario in ('commit_rate', 'full_rate')))
                    self.assertEqual(calls.count('archive'), int(scenario in ('manifest_rate', 'full_rate')))

    def test_bad_or_missing_identity_stops_before_content_download(self):
        for scenario in ('no_commit', 'no_digest', 'duplicate', 'partial', 'bad_sha', 'wrong_archive'):
            for entry in ('install', 'terminal'):
                with self.subTest(entry=entry, scenario=scenario):
                    events = self.exercise(entry, scenario, False)
                    self.assertFalse(any(e.startswith('file ') for e in events))
                    if scenario in ('duplicate', 'partial', 'bad_sha'):
                        self.assertNotIn('archive', events)

    def test_unusable_or_unverified_content_stops_before_publication(self):
        for scenario in ('wrong_digest', 'bad_syntax', 'missing_export'):
            for entry in ('install', 'terminal'):
                with self.subTest(entry=entry, scenario=scenario):
                    events = self.exercise(entry, scenario, False)
                    self.assertTrue(any(e.startswith('file ') for e in events))

    def test_only_terminal_may_mix_sources_for_the_same_commit(self):
        for entry in ('install', 'terminal'):
            with self.subTest(entry=entry):
                self.exercise(entry, 'mixed', entry == 'terminal')


if __name__ == '__main__':
    unittest.main()
