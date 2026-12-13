"""portal.json 的会话密钥字段损坏时，门户启动行为必须明确。

serve() 顶部用 `session_secret` 给会话 Cookie 签名。旧写法
`data.get('session_secret') or data['auth_hash']` 直接拿它当字符串用：
被写成数字/None 时 hmac 抛异常，门户进程退出 —— 而它同时是 Hysteria 的
鉴权后端，等于全节点用户都连不上；反过来也不能悄悄替机主换掉 auth_hash
（那会让现有登录凭据静默失效）。
"""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class StartupSecretGuardTests(unittest.TestCase):
    def run_startup(self, **fields):
        data = {'port': 1, 'token': 't', 'auth_hash': 'a' * 64, 'users': {}}
        data.update(fields)
        for name in [k for k, v in fields.items() if v is ...]:
            data.pop(name)
        portal._validate_portal_state(data)
        return data

    def test_port_validation_keeps_supported_legacy_types(self):
        for value in (1, ' 443 ', 65535.0):
            with self.subTest(port=value):
                state = self.run_startup(port=value)
                self.assertIs(type(state['port']), int)
                self.assertEqual(state['port'], int(value))

    def test_invalid_and_oversized_ports_have_consistent_diagnostics(self):
        for value in ('8' * 5000, '00443', True, 1.2, '１２３', 65536):
            with self.subTest(port_type=type(value)):
                with self.assertRaisesRegex(SystemExit, 'port 无效'):
                    self.run_startup(port=value)

    def test_missing_required_field_still_fails_loudly(self):
        with self.assertRaises(SystemExit):
            self.run_startup(**{'port': ...})

    def test_non_object_users_fails_loudly(self):
        """users 不是对象时启动就报错（2026-11-06 修），否则所有用户接口都 500。"""
        for bad in ([], 'x', 7, None):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit) as caught:
                    self.run_startup(users=bad)
                self.assertIn('users', str(caught.exception))

    def test_corrupt_auth_hash_is_reported_not_silently_replaced(self):
        for bad in (..., 0, '', None, 12345):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit) as caught:
                    self.run_startup(**{'auth_hash': bad})
                self.assertIn('auth_hash', str(caught.exception))

    def test_corrupt_session_secret_is_replaced_not_fatal(self):
        for bad in (..., 0, '', None, 12345, ['x']):
            with self.subTest(bad=bad):
                data = self.run_startup(**{'session_secret': bad})
                self.assertIsInstance(data['session_secret'], str)
                self.assertTrue(data['session_secret'])

    def test_healthy_values_pass_through(self):
        data = self.run_startup(session_secret='given-secret')
        self.assertEqual(data['session_secret'], 'given-secret')
        self.assertEqual(data['auth_hash'], 'a' * 64)


if __name__ == '__main__':
    unittest.main()
