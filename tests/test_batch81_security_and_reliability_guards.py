"""第八十一批门户 2.94 七项安全加固回归测试（防服务端请求伪造、同源防跨站、可信网关、安全头、登录状态头与保留标识）。"""

import ast
import ipaddress
import os
import re
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

from portal_handler_fixture import handler_node, handler_source  # noqa: E402
import portal  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8').replace('\r\n', '\n')
INSTALL_SRC = (ROOT / 'install.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8').replace('\r\n', '\n')


class _MultiHeaders:
    """支持同名多值请求头测试桩，模拟真实网关消息头对象。"""

    def __init__(self, pairs):
        self._pairs = list(pairs)

    def get_all(self, name):
        ln = name.lower()
        return [v for k, v in self._pairs if k.lower() == ln]

    def get(self, name, default=None):
        vals = self.get_all(name)
        return vals[0] if vals else default


class Batch81Portal294SecurityHardeningTests(unittest.TestCase):
    """覆盖门户 2.94 全部七项安全加固与同步不变量。"""

    def test_81_01_portal_version_2_94_and_changelog_entry(self):
        """版本与变更日志核验：PORTAL_VERSION 不低于 2.94 且变更日志记录第八十一批。"""
        ver_tuple = tuple(int(x) for x in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 94), f'门户版本必须不低于 2.94，实际：{portal.PORTAL_VERSION}')
        self.assertIn('第八十一批', CHANGELOG_SRC)
        self.assertIn('2.94', CHANGELOG_SRC)

    def test_81_02_private_reject_rules_22_and_install_sh_inline_acl_sync(self):
        """私网黑洞升级为 22 条并与安装脚本三处内联访问控制列表逐项同步。"""
        self.assertEqual(len(portal.PRIVATE_REJECT_RULES), 22)
        self.assertIn('64:ff9b:1::/48', portal.PRIVATE_REJECT_RULES)
        self.assertIn('::ffff:198.18.0.0/111', portal.PRIVATE_REJECT_RULES)
        expected_xray_ips = [c for c in portal.PRIVATE_REJECT_RULES if not c.lower().startswith('::ffff:')]
        self.assertEqual(len(expected_xray_ips), 14)
        self.assertEqual(list(portal.XRAY_PRIVATE_REJECT_IPS), expected_xray_ips)
        self.assertFalse(any(c.lower().startswith('::ffff:') for c in portal.XRAY_PRIVATE_REJECT_IPS))

        nets = [ipaddress.ip_network(c, strict=True) for c in portal.PRIVATE_REJECT_RULES]
        for dangerous in (
            '127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1',
            '169.254.169.254', '100.64.0.1', '0.0.0.0', '198.18.0.1',
            '::1', '::', 'fc00::1', 'fe80::1', '64:ff9b::7f00:1', '64:ff9b:1::1',
            '::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:198.18.0.1',
        ):
            ip_obj = ipaddress.ip_address(dangerous)
            self.assertTrue(
                any(ip_obj in n for n in nets if n.version == ip_obj.version),
                f'危险内网目标 {dangerous} 未被私网拒访规则覆盖',
            )
        for public_ip in ('1.1.1.1', '8.8.8.8', '2606:4700:4700::1111'):
            ip_obj = ipaddress.ip_address(public_ip)
            self.assertFalse(any(ip_obj in n for n in nets if n.version == ip_obj.version))

        # 安装脚本 generate_server_config 与内嵌 toggle_warp.sh 开关三处内联 ACL 均须包含新增两条规则
        self.assertGreaterEqual(INSTALL_SRC.count('reject(64:ff9b:1::/48)'), 3)
        self.assertGreaterEqual(INSTALL_SRC.count('reject(::ffff:198.18.0.0/111)'), 3)

    def test_81_03_probe_ip_and_host_ssrf_and_dns_rebinding_guard(self):
        """出口探测拦截高危云元数据、未指定、多播、保留段与混合元数据重绑定，同时放行管理员自用本机与私网/组网代理。"""
        blocked_ips = (
            '169.254.169.254', '0.0.0.0', '224.0.0.1', '240.0.0.1',
            '::', 'fe80::1', 'ff02::1',
            '::ffff:169.254.169.254', '64:ff9b::a9fe:a9fe', '64:ff9b:1::a9fe:a9fe',
        )
        for raw in blocked_ips:
            self.assertTrue(
                portal._is_blocked_probe_ip(ipaddress.ip_address(raw)),
                f'高危或无效地址 {raw} 必须被拦截',
            )
        for raw in ('1.1.1.1', '93.184.216.34', '2606:4700:4700::1111', '127.0.0.1', '10.1.2.3', '192.168.0.1', '100.64.0.1', '::1'):
            self.assertFalse(
                portal._is_blocked_probe_ip(ipaddress.ip_address(raw)),
                f'管理员合法公网/本机/组网地址 {raw} 不应被误拦',
            )

        for bad_host in (
            '', 'metadata.google.internal', 'metadata', 'db.internal',
            '169.254.169.254', '::ffff:169.254.169.254', '64:ff9b:1::a9fe:a9fe',
        ):
            ok, _, ips, _ = portal._resolve_probe_host(bad_host)
            self.assertFalse(ok, f'高危云元数据或非法主机 {bad_host!r} 必须被拒绝')
            self.assertEqual(ips, [])

        # 解析失败与空记录均按故障闭合拒绝
        def _fail_resolver(*_a, **_kw):
            raise OSError('dns fail')

        ok_fail, _, _, _ = portal._resolve_probe_host('proxy.example.com', resolver=_fail_resolver)
        self.assertFalse(ok_fail)
        ok_empty, _, _, _ = portal._resolve_probe_host('proxy.example.com', resolver=lambda *_a, **_kw: [])
        self.assertFalse(ok_empty)

        # 混合记录（公网 + 元数据）必须整单拒绝，防止域名重绑定绕过
        def _mixed_resolver(*_a, **_kw):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 0)),
            ]

        ok_mix, _, ips_mix, _ = portal._resolve_probe_host('rebind.example.com', resolver=_mixed_resolver)
        self.assertFalse(ok_mix)
        self.assertEqual(ips_mix, [])

        # 纯公网解析成功且生成解析绑定参数
        def _pub_resolver(*_a, **_kw):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 0)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('2606:4700:4700::1111', 0, 0, 0)),
            ]

        ok_http, clean_http, _, resolves = portal._resolve_outbound_probe_target(
            'http', 'https://proxy.example.com', resolver=_pub_resolver,
        )
        self.assertTrue(ok_http)
        self.assertEqual(clean_http, 'https://proxy.example.com:443')
        self.assertEqual(resolves, ['proxy.example.com:443:93.184.216.34,[2606:4700:4700::1111]'])

        # 2.96 可用性修复：允许已鉴权管理端测试带账号密码与本机代理，继续拦截云元数据
        ok_raw_cred, clean_raw, _ = portal.validate_outbound_probe_target('socks5', 'user:pass@1.1.1.1:1080')
        self.assertTrue(ok_raw_cred)
        self.assertEqual(clean_raw, 'user:pass@1.1.1.1:1080')
        ok_saved_local, clean_local, _, _ = portal._resolve_outbound_probe_target('socks5', 'user:pass@127.0.0.1:1080')
        self.assertTrue(ok_saved_local)
        self.assertEqual(clean_local, 'user:pass@127.0.0.1:1080')
        ok_meta, _, _, _ = portal._resolve_outbound_probe_target('socks5', 'user:pass@169.254.169.254:1080')
        self.assertFalse(ok_meta)

    def test_81_04_detect_outbound_ip_pins_resolve_and_blocks_private_curl(self):
        """detect_outbound_ip 对域名代理下发 --resolve 绑定参数，云元数据零调用外部探测程序，本机代理正常放行。"""
        with mock.patch.object(portal.subprocess, 'run') as m_run:
            self.assertEqual(portal.detect_outbound_ip('http', 'http://169.254.169.254/latest/meta-data/'), '')
            self.assertEqual(portal.detect_outbound_ip('socks5', '169.254.169.254:8080'), '')
            m_run.assert_not_called()

        fake_proc = mock.Mock(returncode=0, stdout='93.184.216.34\n', stderr='')
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 0))]
        with mock.patch.object(portal.socket, 'getaddrinfo', return_value=fake_dns), \
             mock.patch.object(portal.subprocess, 'run', return_value=fake_proc) as m_run:
            out = portal.detect_outbound_ip('http', 'http://proxy.example.com')
            self.assertEqual(out, '93.184.216.34')
            cmd = m_run.call_args[0][0]
            self.assertIn('--resolve', cmd)
            idx = cmd.index('--resolve')
            self.assertEqual(cmd[idx + 1], 'proxy.example.com:80:93.184.216.34')
            self.assertIn('http://proxy.example.com:80', cmd)

        # 管理员本机代理与旧版回环隧道端口均可正常探测
        with mock.patch.object(portal.subprocess, 'run', return_value=fake_proc) as m_run:
            out_warp = portal.detect_outbound_ip('socks5', '127.0.0.1:40000', _allow_loopback_warp=True)
            self.assertEqual(out_warp, '93.184.216.34')
            out_local = portal.detect_outbound_ip('socks5', '127.0.0.1:7890')
            self.assertEqual(out_local, '93.184.216.34')
            self.assertEqual(m_run.call_count, 2)

    def test_81_05_web_same_origin_csrf_guard_and_basic_auth_exemption(self):
        """网页写路由同源校验拦截跨站与畸形头，豁免无会话凭证的纯基础认证运维通道。"""
        check = portal._check_web_same_origin
        # 同源放行
        self.assertTrue(check({'Host': 'node.example.com', 'Origin': 'https://node.example.com'}, True))
        self.assertTrue(check({'Host': 'node.example.com:8443', 'Referer': 'https://node.example.com:8443/p/x'}, True))
        self.assertTrue(check({'Host': 'node.example.com', 'Origin': 'http://node.example.com:80'}, False))
        # 跨源、协议错配、端口错配、多同名头、畸形主机全部拦截
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'https://evil.example'}, True))
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'http://node.example.com'}, True))
        self.assertFalse(check({'Host': 'node.example.com', 'Referer': 'https://node.example.com:8443/x'}, True))
        self.assertFalse(check(_MultiHeaders([('Host', 'node.example.com'), ('Origin', 'https://node.example.com'), ('Origin', 'https://evil.example')]), True))
        self.assertFalse(check({'Host': 'node.example.com@evil.example', 'Origin': 'https://node.example.com'}, True))
        # 缺失 Origin/Referer 时：纯 Basic 无 Cookie 放行；带 Cookie 或无认证头一律拦截
        self.assertTrue(check({'Host': 'node.example.com', 'Authorization': 'Basic dXNlcjpwYXNz'}, True))
        self.assertFalse(check({'Host': 'node.example.com', 'Authorization': 'Basic dXNlcjpwYXNz', 'Cookie': 'hy2_session=x'}, True))
        self.assertFalse(check({'Host': 'node.example.com'}, True))

        # 源码验证 do_POST 管理通道先校验同源再分发写操作
        post_web_idx = PORTAL_SRC.index('# 3. Web 网页版管理通道')
        self.assertIn('self._verify_web_same_origin()', PORTAL_SRC[post_web_idx:post_web_idx + 1200])

    def test_81_06_trusted_gateway_source_ip_and_auth_header_guard(self):
        """可信网关地址校验：仅末跳精确等于可信网关时采信 X-Caddy-Client-IP，且 /auth 拦截该头。"""
        with mock.patch.dict(os.environ, {'PORTAL_TRUSTED_CADDY_IP': '172.19.0.7'}):
            self.assertEqual(
                portal._extract_web_source_ip(
                    _MultiHeaders([('X-Forwarded-For', '1.2.3.4, 172.19.0.7'), ('X-Caddy-Client-IP', '198.51.100.88')]),
                    '127.0.0.1',
                ),
                '198.51.100.88',
            )
            self.assertEqual(
                portal._extract_web_source_ip(
                    _MultiHeaders([('X-Forwarded-For', '172.19.0.7'), ('X-Forwarded-For', '203.0.113.99'), ('X-Caddy-Client-IP', '8.8.8.8')]),
                    '127.0.0.1',
                ),
                '203.0.113.99',
            )
        auth_idx = PORTAL_SRC.index("if self.path == '/auth':")
        self.assertIn("'X-Caddy-Client-IP'", PORTAL_SRC[auth_idx:auth_idx + 800])

    def test_81_07_transport_security_headers_login_401_and_reserved_uid(self):
        """全分支安全响应头、登录失败 401 状态头与 /u/ 保留用户标识拒绝均在位。"""
        self.assertEqual(PORTAL_SRC.count('self.send_response('), 6)
        self.assertEqual(PORTAL_SRC.count('self._send_transport_security_headers()'), 6)
        self.assertIn("'Strict-Transport-Security', 'max-age=31536000'", PORTAL_SRC)
        self.assertIn("'camera=(), microphone=(), geolocation=(), payment=(), usb=()'", PORTAL_SRC)

        login_idx = PORTAL_SRC.index('def _h_post_login(self, prefix):')
        login_blk = PORTAL_SRC[login_idx:login_idx + 4200]
        self.assertIn("('X-Login-Result', 'invalid_credentials')", login_blk)
        self.assertIn("('X-Login-Result', 'rate_limited')", login_blk)
        self.assertIn("('X-Login-Result', 'invalid_payload')", login_blk)
        self.assertIn("self.send_header('X-Login-Success', 'admin')", login_blk)
        self.assertIn('return self.reply(401,', login_blk)

        # 仅检查分享处理方法，避免另一处同名 ID 校验改变顺序后误命中。
        share = handler_source('_route_share')
        u_idx = share.index("if not VALID_USER_ID_RE.match(target_uid):")
        u_blk = share[u_idx:u_idx + 350]
        self.assertIn('if target_uid in RESERVED_USER_IDS:', u_blk)
        self.assertIn("return self.reply(403, b'Access denied')", u_blk)

        # 保留账号必须在鉴权和读取配置前直接返回 403，分享页和下载路由都要覆盖。
        route = handler_node('_route_share')
        env = dict(portal.__dict__, VALID_USER_ID_RE=portal.USER_ID_RE)
        exec(compile(ast.Module(body=[route], type_ignores=[]), '<portal:share>', 'exec'), env)
        for uid in (portal.MASTER_USER_ID, 'placeholder'):
            for suffix in ('', '/clash.yaml?k=sample'):
                with self.subTest(uid=uid, suffix=suffix):
                    handler = mock.Mock(spec=['reply', 'is_authenticated'])
                    handler.reply.side_effect = lambda status, body: (status, body)
                    reply = env[route.name](handler, 'u/' + uid + suffix, 'tok')
                    self.assertEqual(reply, (403, b'Access denied'))
                    handler.is_authenticated.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
