import ast
import threading
import urllib.request
from pathlib import Path
from unittest.mock import patch
import unittest
ROOT=Path(__file__).resolve().parents[1]

class ImmutableUpgradeTests(unittest.TestCase):
    def test_all_fallback_sources_use_same_commit(self):
        tree=ast.parse((ROOT/'portal.py').read_text(encoding='utf-8'))
        fn=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='_fetch_repo_file')
        import re
        env={'urllib':urllib,'AWG_REPO':'yys9253462-gif/hysteria2-installer','re':re}
        exec(compile(ast.Module(body=[fn],type_ignores=[]),'fetch-ref','exec'),env)
        urls=[]
        class Response:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self):return b'MARK'+b' '*4096
        def open_(req,**kwargs):
            urls.append(req.full_url)
            if len(urls)<3:raise OSError('first source unavailable')
            return Response()
        ref='a'*40
        with patch.object(urllib.request,'urlopen',open_):
            result=env['_fetch_repo_file']('portal.py',b'MARK',1024,ref=ref)
        self.assertIsNotNone(result)
        self.assertEqual(len(urls),3)
        self.assertTrue(all(ref in u and '/main/' not in u and '@main/' not in u for u in urls))
        with self.assertRaises(ValueError):env['_fetch_repo_file']('portal.py',ref='../main')

    def test_upgrade_lock_rejects_concurrent_and_releases_on_failure(self):
        import io
        import sys
        import tempfile
        sys.path.insert(0, str(ROOT))
        import portal

        with tempfile.TemporaryDirectory() as root:
            lock = threading.Lock()
            routes = portal._make_maintenance_routes(
                data={}, data_lock=threading.RLock(), save_data=None, portal_path=Path(root) / 'portal.json',
                meta_path=None, unit_suspended=None, PORTAL_SELF=Path(root) / 'portal.py',
                _active_anytls_config=None, _active_tuic_config=None, _usage_runtime=None,
                awg_run=None, portal_upgrade_lock=lock, reality_apply_lock=None,
                usage_meter=None, usage_summary=lambda _: {})

            def invoke():
                h = routes()
                h.is_authenticated = lambda: True
                h._extend_deadline = lambda *a, **kw: True
                h.reply_json = lambda code, body: (code, body)
                h.headers = {'Content-Length': '13'}
                h.rfile = io.BytesIO(b'target=portal')
                return h._h_post_do_upgrade('')

            with patch.object(portal, 'portal_update_restart_prefix', side_effect=OSError('write failed')) as prefix:
                with lock:
                    self.assertEqual(invoke()[0], 409)
                prefix.assert_not_called()
                self.assertEqual(invoke()[0], 500)
                prefix.assert_called_once_with()
                self.assertFalse(lock.locked())
