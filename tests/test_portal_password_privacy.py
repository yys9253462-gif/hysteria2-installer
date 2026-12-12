"""管理员列表和重复开户提示不能还原短密码，认证仍按原始字节匹配。"""
import copy
import io
import re
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402
from test_auth_per_ip_limit import AuthEndToEndHarness  # noqa: E402
from test_portal_web_workflows import extract_method  # noqa: E402


class PortalPasswordPrivacyTests(unittest.TestCase):
    def test_admin_table_masks_short_values_and_escapes_long_hints(self):
        for password, expected in (
            ('Q', '********'), ('xy23', '********'), ('甲乙丙丁五', '********'),
            ('<Qt&9?z>', '********'), ('abcdefgh9', 'abcd****fgh9'),
            ('ab<c-hidden-xy&z', 'ab&lt;c****xy&amp;z'), (None, '（密码无效）'),
        ):
            with self.subTest(length=len(password or '')):
                users = {'sample': {'password': password, 'status': 'active'}}
                row, _, _ = portal._admin_user_rows(users, 'fixture', 'fixture')
                self.assertEqual(re.findall(r'class="credential-hint">([^<]*)</code>', row), [expected])
                self.assertEqual(users['sample']['password'], password)

    def test_duplicate_creation_never_reveals_short_password(self):
        for password in ('sQ4!', '中间-八位XY2', 'abcdefgh', 'abcd-private-wxyz'):
            with self.subTest(length=len(password)):
                data = {'users': {'sample': {'password': password, 'used_bytes': 3 * 1024**3}}}
                original = copy.deepcopy(data)
                env = dict(vars(portal), data=data, data_lock=threading.RLock(),
                           VALID_USER_ID_RE=portal.USER_ID_RE)
                create = extract_method('_h_post_manage_user', env)
                body = urlencode({'action': 'create', 'user_id': 'sample'}).encode()
                request = SimpleNamespace(is_authenticated=lambda: True, rfile=io.BytesIO(body),
                                          headers={'Content-Length': str(len(body))},
                                          reply=lambda status, b: (status, b.decode()))
                status, text = create(request, '/fixture/')
                self.assertEqual(status, 409)
                self.assertIn('3.0 GB', text)
                self.assertNotIn(password, text)
                if len(password) <= 8:
                    self.assertNotIn(password[-4:], text)
                else:
                    self.assertIn(password[-4:], text)
                self.assertEqual(data, original)

    def test_unique_check_compares_unicode_exactly_and_tolerates_damaged_rows(self):
        users = {'damaged': {'password': '\ud800'}, 'one': {'password': '短密碼×🎐'}}
        self.assertTrue(portal.password_taken(users, '短密碼×🎐', 'two'))
        self.assertFalse(portal.password_taken(users, '短密碼×🎐', 'one'))
        self.assertFalse(portal.password_taken(users, '短密碼x🎐', 'two'))
        self.assertFalse(portal.password_taken(users, 'other', 'three'))

    def test_bad_legacy_row_does_not_break_auth_or_rendering(self):
        broken = 'long\ud800broken'
        self.assertEqual(portal.password_hint(broken), '（密码无效）')
        h = AuthEndToEndHarness({'old': {'password': broken}, 'ok': {'password': '中文×🔔'}})
        self.assertEqual(h.auth('中文×🔔', '192.0.2.1:2000'), {'ok': True, 'id': 'ok'})
        self.assertFalse(h.auth('longbroken', '192.0.2.1:2000')['ok'])
        self.assertFalse(h.auth(broken, '192.0.2.1:2000')['ok'])
