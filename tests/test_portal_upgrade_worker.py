"""Local regression checks for the isolated portal bundle verifier."""
import json
import sys
import tempfile
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal


class PortalUpgradeWorkerTests(unittest.TestCase):
    def test_stage_accepts_only_complete_matching_syntax_checked_bundle(self):
        revision = 'f' * 40
        files = {name: (ROOT / name).read_bytes() for name in portal.PORTAL_BUNDLE_FILES}
        for fault in ('ok', 'missing', 'digest', 'syntax', 'out-of-memory'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                last = portal.PORTAL_BUNDLE_FILES[-1]
                content = dict(files)
                if fault == 'syntax':
                    content[last] = b'not valid Python syntax!'
                def fetch(name, **kwargs):
                    self.assertEqual(kwargs['ref'], revision)
                    if name == last and fault == 'missing':
                        return None
                    if name == last and fault == 'out-of-memory':
                        raise MemoryError
                    return content[name]
                def expected(name, **kwargs):
                    return '0' * 40 if name == last and fault == 'digest' else portal.git_blob_sha(content[name])
                with mock.patch.object(portal, '_remote_blob_sha', side_effect=expected), \
                     mock.patch.object(portal, '_fetch_repo_file', side_effect=fetch):
                    if fault != 'ok':
                        with self.assertRaises((ValueError, SyntaxError, MemoryError)):
                            portal.stage_portal_update(revision, directory, Path(directory) / "installed")
                        self.assertFalse((Path(directory) / 'verified.json').exists())
                        continue
                    portal.stage_portal_update(revision, directory, Path(directory) / "installed")
                receipt = json.loads((Path(directory) / 'verified.json').read_bytes())
                self.assertEqual(receipt['revision'], revision)
                self.assertEqual(set(receipt['blobs']), set(files))
                for name in files:
                    self.assertEqual(portal.read_staged_portal_file(Path(directory), name, receipt['blobs'][name]), files[name])
                (Path(directory) / last).write_bytes(b'# modified after checking')
                with self.assertRaises(ValueError):
                    portal.read_staged_portal_file(Path(directory), last, receipt['blobs'][last])

    def test_worker_rejects_main_service_missing_memory_controller_and_enabled_swap(self):
        for group, limit, swap, allowed in [
            ('hysteria-portal.service', '234881024', '0', False),
            ('hysteria-portal-verify-'+'b'*32+'.service', 'max', '0', False),
            ('hysteria-portal-verify-'+'b'*32+'.service', '234881024', '1024', False),
            ('hysteria-portal-verify-'+'b'*32+'.service', '234881024', '0', True),
        ]:
            fake = {'cgroup':'0::/system.slice/'+group, 'memory.max':limit, 'memory.swap.max':swap}
            with self.subTest(group=group,limit=limit,swap=swap), mock.patch.object(
                    Path, 'read_text', autospec=True, side_effect=lambda path: fake[path.name]):
                if allowed:
                    self.assertIsNone(portal.portal_check_budget())
                else:
                    with self.assertRaises(RuntimeError):
                        portal.portal_check_budget()


if __name__ == '__main__':
    unittest.main()
