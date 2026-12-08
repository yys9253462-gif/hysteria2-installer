"""门户 2.96 实用性与反过度限制回归测试：覆盖自签证书无 HSTS、带密码 SOCKS5 表单测试、反代/老核心同源兼容、本机/组网代理探测与真实端到端登录闭环。"""

import base64
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402
from test_portal_web_workflows import extract_method  # noqa: E402

CHANGELOG_SRC = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')


class _MultiHeaders:
    def __init__(self, pairs):
        self._pairs = list(pairs)

    def get_all(self, name):
        ln = name.lower()
        return [v for k, v in self._pairs if k.lower() == ln]

    def get(self, name, default=None):
        vals = self.get_all(name)
        return vals[0] if vals else default


class UsabilityAndPragmaticSecurityTests(unittest.TestCase):
    """覆盖门户 2.96 四项可用性修复及真实端到端网页登录流程。"""

    def test_01_version_and_changelog_recorded(self):
        """门户版本号不低于 2.96 且变更日志已记录本次实用性修复。"""
        ver_tuple = tuple(int(p) for p in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 96))
        self.assertRegex(CHANGELOG_SRC, r'(?m)^## [^\n]*门户 2\.96')

    def test_02_hsts_skipped_for_self_signed_and_ip_hosts_only_sent_for_trusted_domain(self):
        """自签证书或裸 IP 访问绝不下发 HSTS（防浏览器锁死 1 年），正式受信任域名 HTTPS 照常下发。"""
        self.assertTrue(portal._host_is_ip_literal({'Host': '1.2.3.4:8443'}))
        self.assertTrue(portal._host_is_ip_literal({'Host': '[2001:db8::1]:8443'}))
        self.assertFalse(portal._host_is_ip_literal({'Host': 'node.example.com:8443'}))

        def _run_header_check(headers, is_https, self_signed):
            sent = []

            class _H:
                def __init__(self):
                    self.headers = headers

                def _is_https_request(self):
                    return is_https

                def send_header(self, k, v):
                    sent.append((k, v))

            ns = dict(portal.__dict__, _is_self_signed_cert=lambda: self_signed)
            fn = extract_method('_send_transport_security_headers', ns)
            fn(_H())
            return {k.lower(): v for k, v in sent}

        # 1) 自签证书 + 域名 HTTPS -> 绝不发 HSTS
        hdr_self = _run_header_check({'Host': 'node.example.com:8443'}, True, True)
        self.assertNotIn('strict-transport-security', hdr_self)
        self.assertIn('permissions-policy', hdr_self)

        # 2) 裸 IP + HTTPS（哪怕非自签标记）-> 绝不发 HSTS
        hdr_ip = _run_header_check({'Host': '203.0.113.10:8443'}, True, False)
        self.assertNotIn('strict-transport-security', hdr_ip)

        # 3) 正式域名 + 非自签证书 + HTTPS -> 正常发 HSTS
        hdr_domain = _run_header_check({'Host': 'node.example.com:8443'}, True, False)
        self.assertEqual(hdr_domain.get('strict-transport-security'), 'max-age=31536000')

    def test_03_same_origin_compat_for_reverse_proxy_old_core_and_sec_fetch_site(self):
        """同源校验兼容反代/老核心漏传协议头、Sec-Fetch-Site: same-origin 及显式可信网关单地址，仍拦截真实跨站。"""
        check = portal._check_web_same_origin
        # 1) 老核心或外层反代未透传 X-Forwarded-Proto（is_https=False），浏览器发出同主机同端口 https 来源 -> 放行
        self.assertTrue(check({'Host': 'node.example.com', 'Origin': 'https://node.example.com'}, False))
        self.assertTrue(check({'Host': 'node.example.com:13427', 'Origin': 'https://node.example.com:13427'}, False))
        self.assertTrue(check({'Host': 'node.example.com:13427', 'Referer': 'https://node.example.com:13427/tok/login'}, False))
        # 但端口错配或跨主机仍严格拦截
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'https://node.example.com:8443'}, False))
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'https://evil.example'}, False))
        # HTTPS 降级 HTTP 仍拦截
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'http://node.example.com'}, True))

        # 2) 外层网关强加 no-referrer 导致原生表单发 Origin: null + Sec-Fetch-Site: same-origin -> 放行
        self.assertTrue(check({'Host': 'node.example.com', 'Origin': 'null', 'Sec-Fetch-Site': 'same-origin'}, True))
        # 无 Origin/Referer 但带 Sec-Fetch-Site: same-origin -> 放行
        self.assertTrue(check({'Host': 'node.example.com', 'Sec-Fetch-Site': 'same-origin'}, True))
        # 跨站 Sec-Fetch-Site: cross-site 或裸 Origin: null（无 Sec-Fetch-Site）仍严格拦截
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'null'}, True))
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'null', 'Sec-Fetch-Site': 'cross-site'}, True))
        self.assertFalse(check({'Host': 'node.example.com', 'Origin': 'https://node.example.com', 'Sec-Fetch-Site': 'cross-site'}, True))
        self.assertFalse(check(_MultiHeaders([('Host', 'node.example.com'), ('Origin', 'null'), ('Sec-Fetch-Site', 'same-origin'), ('Sec-Fetch-Site', 'cross-site')]), True))

        # 3) _is_trusted_proxy_peer 支持显式 PORTAL_TRUSTED_CADDY_IP 单地址匹配
        h_gw = SimpleNamespace(client_address=('172.19.0.7', 54321))
        h_other = SimpleNamespace(client_address=('172.19.0.8', 54321))
        with mock.patch.dict(os.environ, {'PORTAL_TRUSTED_CADDY_IP': '172.19.0.7'}):
            self.assertTrue(portal._is_trusted_proxy_peer(h_gw))
            self.assertFalse(portal._is_trusted_proxy_peer(h_other))
        with mock.patch.dict(os.environ, {'PORTAL_TRUSTED_CADDY_IP': ''}):
            self.assertFalse(portal._is_trusted_proxy_peer(h_gw))

    def test_04_socks5_form_probe_split_credentials_and_local_or_cgnat_proxy_allowed(self):
        """新建带密码 SOCKS5 表单点测试（前端拆字段 + 后端支持）及本机/组网代理均可正常探测，云元数据仍被拦截。"""
        # 前端 Node 校验 obTestForm 发送独立 username/password 字段而非塞进 addr
        node = shutil.which('node')
        if node:
            script = portal.SCRIPT
            start = script.index('async function obTestForm()')
            end = script.index("document.querySelectorAll('[data-ob-type]')", start)
            snippet = script[start:end]
            js = r"""
const assert = require('assert');
let lastBody = '';
const location = { pathname: '/tok/' };
function obMsg() {}
const obEls = {
  type: { value: 'socks5' },
  socksAddr: { value: '127.0.0.1:7890' },
  socksUser: { value: 'myuser' },
  socksPass: { value: 'my@pass' },
  httpUrl: { value: '' },
  httpInsecure: { checked: false },
  btnTest: { disabled: false },
};
globalThis.fetch = async (_url, opts) => {
  lastBody = opts.body;
  return { ok: true, status: 200, json: async () => ({ ok: true, ip: '198.51.100.5' }) };
};
""" + snippet + r"""
(async () => {
  await obTestForm();
  const p = new URLSearchParams(lastBody);
  assert.strictEqual(p.get('kind'), 'socks5');
  assert.strictEqual(p.get('addr'), '127.0.0.1:7890');
  assert.strictEqual(p.get('username'), 'myuser');
  assert.strictEqual(p.get('password'), 'my@pass');
})().catch(e => { console.error(e); process.exitCode = 1; });
"""
            res = subprocess.run([node, '-e', js], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)

        # 后端放行本机、局域网、Tailscale 组网与带密码代理，仍拦截云元数据
        for good_addr in ('127.0.0.1:7890', '192.168.1.2:1080', '100.64.0.5:1080', 'u:p@127.0.0.1:7890', 'u:p@93.184.216.34:1080'):
            ok, clean, err = portal.validate_outbound_probe_target('socks5', good_addr)
            self.assertTrue(ok, f'合法管理员代理 {good_addr} 不应被误拦: {err}')
            self.assertEqual(clean, good_addr)
        for bad_addr in ('169.254.169.254:80', '[fe80::1]:1080', 'metadata.google.internal:80'):
            ok, _, _ = portal.validate_outbound_probe_target('socks5', bad_addr)
            self.assertFalse(ok, f'云元数据目标 {bad_addr} 必须拦截')

    def test_05_real_e2e_browser_login_manage_logout_and_self_signed_no_hsts(self):
        """端到端真实 HTTP 服务闭环：自签证书模式下发 same-origin 且无 HSTS，模拟浏览器完整登录、带密码探测与退出登录。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / 'client_meta.json'
            meta.write_text(json.dumps({
                'server_name': '203.0.113.55',
                'public_ip': '203.0.113.55',
                'listen_port': 443,
                'sub_port': 13427,
                'auth_password': 'node-secret-password',
                'obfs_password': '',
                'cert_type': 'self_signed',
                'is_insecure': True,
            }), encoding='utf-8')
            s = socket.socket()
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
            s.close()

            portal.prepare(meta, port)
            access = json.loads((root / 'portal-access.json').read_text(encoding='utf-8'))
            data = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            token = data['token']
            prefix = f'/{token}/'

            proc = subprocess.Popen(
                [sys.executable, str(ROOT / 'portal.py'), 'serve', str(root / 'portal.json')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                deadline = time.time() + 10
                while time.time() < deadline:
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=0.3):
                            break
                    except OSError:
                        time.sleep(0.1)

                host_hdr = f'node.example.com:13427'
                # 1) GET 登录页（模拟经反代 HTTPS 访问自签节点）：验证 Referrer-Policy 为 same-origin 且无 HSTS
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('GET', prefix, headers={'Host': host_hdr, 'X-Forwarded-Proto': 'https'})
                r_get = conn.getresponse()
                body_get = r_get.read().decode('utf-8', errors='replace')
                conn.close()
                self.assertEqual(r_get.status, 200)
                self.assertEqual(r_get.getheader('Referrer-Policy'), 'same-origin')
                self.assertIsNone(r_get.getheader('Strict-Transport-Security'), '自签证书节点不得下发 HSTS')
                self.assertIn(f'action="/{token}/login"', body_get)

                # 2) 模拟浏览器提交原生登录表单（即使未传 X-Forwarded-Proto 也须因同主机同端口放行！）
                login_body = urllib.parse.urlencode({
                    'username': access['username'],
                    'password': access['password'],
                }).encode('utf-8')
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', prefix + 'login', body=login_body, headers={
                    'Host': host_hdr,
                    'Origin': f'https://{host_hdr}',
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Content-Length': str(len(login_body)),
                })
                r_login = conn.getresponse()
                r_login.read()
                conn.close()
                self.assertEqual(r_login.status, 302, '老核心/反代漏传 X-Forwarded-Proto 时同主机同端口登录必须成功')
                self.assertEqual(r_login.getheader('Referrer-Policy'), 'same-origin')
                self.assertIsNone(r_login.getheader('Strict-Transport-Security'))
                set_cookie = r_login.getheader('Set-Cookie') or ''
                self.assertIn('hy2_session=', set_cookie)
                cookie_pair = set_cookie.split(';', 1)[0]

                # 3) 模拟前置网关强加 no-referrer 导致浏览器发 Origin: null + Sec-Fetch-Site: same-origin 退出登录
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', prefix + 'logout', body=b'', headers={
                    'Host': host_hdr,
                    'Origin': 'null',
                    'Sec-Fetch-Site': 'same-origin',
                    'Cookie': cookie_pair,
                    'Content-Length': '0',
                })
                r_out = conn.getresponse()
                r_out.read()
                conn.close()
                self.assertEqual(r_out.status, 302, '前置网关强加 no-referrer 时凭 Sec-Fetch-Site: same-origin 必须放行登出')

                # 4) 模拟真实跨站伪造提交登录/登出仍被严格 403 拒绝
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', prefix + 'logout', body=b'', headers={
                    'Host': host_hdr,
                    'Origin': 'https://evil.example',
                    'Sec-Fetch-Site': 'cross-site',
                    'Cookie': cookie_pair,
                    'Content-Length': '0',
                })
                r_evil = conn.getresponse()
                r_evil.read()
                conn.close()
                self.assertEqual(r_evil.status, 403)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
