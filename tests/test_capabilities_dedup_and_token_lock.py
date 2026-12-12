"""回归测试：/api/v1/capabilities 去重子进程调用与过滤非法端口，及 do_GET/do_POST 在锁内安全读取门户 token。"""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from portal_handler_fixture import handler_source  # noqa: E402
from test_portal_capabilities import probe_capabilities  # noqa: E402

SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')


class CapabilitiesDedupAndTokenLockTests(unittest.TestCase):
    def test_capabilities_calls_singbox_and_bbr_once_and_omits_invalid_ports(self):
        body = handler_source('_route_capabilities')
        self.assertEqual(body.count('_singbox_version()'), 1,
                         'capabilities 不应为 anytls 和 tuic 重复拉起两次 _singbox_version() 子进程')
        after_bbr_def = body[body.index('def _bbr_now():') + len('def _bbr_now():'):]
        self.assertEqual(after_bbr_def.count('_bbr_now()'), 1,
                         'capabilities 不应为 enabled 与 algo 重复拉起两次 _bbr_now() sysctl 子进程')
        self.assertNotIn("if d_snap['vmess'].get('port') else {}", body,
                         '端口非法字符串（如 bad）不应以 port: None 输出，应以 _valid_port 结果为条件')
        self.assertNotIn("if d_snap['anytls'].get('port') else {}", body)

    def test_capabilities_omits_bad_ports_and_shares_probe_results(self):
        version = Mock(return_value=(1, 12, 0))
        run = Mock(return_value=SimpleNamespace(stdout='bbr'))
        status, response = probe_capabilities(
            data={name + '_config': {'port': 'bad'} for name in ('vmess', 'vlessenc', 'anytls', 'tuic')},
            _singbox_version=version, subprocess=SimpleNamespace(run=run))
        self.assertEqual(status, 200)
        version.assert_called_once_with()
        calls = [call for call in run.call_args_list if call.args[0][0] == 'sysctl']
        self.assertEqual(len(calls), 1)
        self.assertEqual(response['extras']['bbr'], {'enabled': True, 'algo': 'bbr'})
        for name in ('vmess', 'vlessenc', 'anytls', 'tuic'):
            self.assertNotIn('port', response['protocols'][name], name)
        for name in ('anytls', 'tuic'):
            self.assertIs(response['protocols'][name]['installed'], True)

    def test_do_get_and_do_post_read_portal_token_under_data_lock(self):
        self.assertNotIn("prefix = '/' + data['token'] + '/'", SRC,
                         "do_GET 与 do_POST 不得在 data_lock 外裸读 data['token']，防止并发修改或损坏抛错")


if __name__ == '__main__':
    unittest.main()
