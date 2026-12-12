"""节点能力端点（/api/v1/capabilities）的单元测试。

背景（2026-10-04）：
  主面板要一眼知道「这台节点有什么能力、什么版本」，但既有状态端点
  （/reality-status、/bbr-status、/warp-status、/awg-state）**全部走网页会话
  鉴权**，Bearer api_key 够不到 —— 主面板只能显示"未知"。
  新端点的价值就在于「让 Bearer 通道也能读到能力」。

同时钉死一条安全边界：
  capabilities 可报告客户端所需的公开参数，绝不透传私钥、UUID、API 密钥或密码。
"""
import ast
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
from portal_handler_fixture import handler_node, handler_source, with_routes  # noqa: E402


def probe_capabilities(*, authorized=True, **overrides):
    """使用真实 GET 分发和能力路由，隔离主机文件、外部进程与节点状态。"""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        def isolated_path(name):
            raw = str(name)
            if raw.startswith(('/etc/', '/usr/')):
                return root / raw.lstrip('/')
            return Path(name)

        ns = dict(
            portal.__dict__, Path=isolated_path, data={}, data_lock=threading.Lock(),
            meta_path=root / 'client_meta.json', read_meta_file=lambda _: {},
            _cert_summary=lambda *_: {}, _singbox_version=lambda: None, AWG_SVC_NAME='amneziawg-server',
            _active_anytls_config=lambda: None, _active_tuic_config=lambda: None,
            subprocess=SimpleNamespace(run=lambda *_a, **_kw: SimpleNamespace(stdout='inactive')),
        )
        ns.update(overrides)
        verify = Mock(return_value=authorized)
        reply = Mock()
        handler = SimpleNamespace(
            path='/api/v1/capabilities?refresh=1',
            headers={'Authorization': 'Bearer example'} if authorized else {},
            verify_api_key=verify, check_rate_limit=lambda **kw: True, reply_json=reply,
        )
        node = handler_node('do_GET')
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<do_GET>', 'exec'), ns)
        with_routes(ns['do_GET'], ns)(handler)
        verify.assert_called_once_with()
        reply.assert_called_once()
        return reply.call_args.args


class TestCapabilitiesEndpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = handler_source('_route_capabilities')

    # ---------- 存在性与注册 ----------

    def test_endpoint_registered_in_bearer_channel(self):
        """必须挂在 /api/v1/（Bearer）分支里 —— 这正是它存在的理由。"""
        head = handler_source('do_GET')
        self.assertIn("self.path.startswith('/api/v1/')", head,
                      'capabilities 必须位于 Bearer 鉴权分支内')
        self.assertIn('verify_api_key()', head, '必须经过 api_key 校验')
        read_meta = Mock(return_value={})
        status, denied = probe_capabilities(authorized=False, read_meta_file=read_meta)
        self.assertEqual(status, 401)
        self.assertFalse(denied['ok'])
        read_meta.assert_not_called()
        status, result = probe_capabilities(read_meta_file=read_meta)
        self.assertEqual(status, 200)
        self.assertTrue(result['ok'])
        read_meta.assert_called_once()

    def test_portal_version_constant_exists(self):
        self.assertTrue(hasattr(portal, 'PORTAL_VERSION'),
                        '缺少 PORTAL_VERSION —— 主面板无法判断节点门户版本')
        v = portal.PORTAL_VERSION
        self.assertIsInstance(v, str)
        self.assertRegex(v, r'^\d+\.\d+$', '版本号格式应为 x.y')

    # ---------- 安全边界：只输出白名单客户端参数 ----------

    def test_response_uses_public_parameter_whitelist(self):
        """端点允许客户端必需的公开参数，但不能透传服务端秘密。"""
        rj = self.block.find('return self.reply_json(200, {')
        self.assertGreater(rj, 0, '找不到 capabilities 的响应体')
        body = self.block[rj:]
        self.assertIn('_reality_public_params(d_snap[\'reality\'])', body)
        self.assertNotIn('api_key', body)
        self.assertNotIn('auth_password', body)

        private = 'internal-only-placeholder'
        public = dict(public_key='example-public', short_id='abcd1234', dest_sni='example.com', port=8443)
        data = dict(api_key=private, reality_config=dict(public, private_key=private, uuid=private, other=private))
        status, response = probe_capabilities(
            data=data, read_meta_file=lambda _: {'auth_password': private, 'public_ip': '203.0.113.5'})
        self.assertEqual(status, 200)
        self.assertNotIn(private, json.dumps(response))
        actual = response['protocols']['vless_reality']
        for field, value in public.items():
            self.assertEqual(actual[field], value)
        self.assertIs(actual['configured'], True)
        self.assertIs(response['protocols']['hysteria2']['installed'], True)

    def test_configured_flag_is_boolean_not_value(self):
        """`configured` 只能是布尔，不能顺手把私钥带出去。"""
        self.assertIn("'configured':", self.block)
        self.assertIn('bool(', self.block,
                      'configured 必须显式转 bool，不能直接塞原值')

    # ---------- 内容完整性 ----------

    def test_reports_both_protocols(self):
        """至少报 Hy2 与 VLESS-Reality 两个协议的状态。"""
        self.assertIn("'hysteria2':", self.block)
        self.assertIn("'vless_reality':", self.block)

    def test_reports_extras(self):
        """gost / amneziawg / warp / bbr 四类扩展都要报。"""
        for name in ('gost', 'amneziawg', 'warp', 'bbr'):
            self.assertIn(f"'{name}':", self.block, f'缺少 {name} 能力项')

    def test_reports_node_identity(self):
        self.assertIn("'node':", self.block)
        for field in ('public_ip', 'server_name', 'users_count'):
            self.assertIn(f"'{field}'", self.block, f'缺少节点字段 {field}')

    def test_portal_version_is_parsed_not_hardcoded(self):
        """版本必须从本文件解析，不能硬编码 —— 否则改版本会两处不一致。"""
        self.assertIn('PORTAL_VERSION', self.block)
        self.assertIn('__file__', self.block,
                      '应从 portal.py 自身读取版本，避免与常量漂移')

    # ---------- 与既有端点的一致性 ----------

    def test_reality_port_matches_config(self):
        """报的端口要来自 reality_config，而不是写死 443。"""
        self.assertIn("d_snap['reality'].get('port'", self.block,
                      'Reality 端口应取自 reality_config（tokyo 就是 8443 不是 443）')

    def test_does_not_claim_hysteria2_installed_by_checking_file(self):
        """Hy2 是主协议，装了 portal 就有 —— 不应靠探测文件假装判断。

        这一条防的是「以后有人把 installed 改成 Path(...).exists()」，
        那会在某些部署形态下误报 false。
        """
        self.assertIn("'installed': True", self.block,
                      'Hy2 主协议应直接报 installed: True')

    def test_reality_active_follows_inbound_not_process(self):
        """Reality 的 active 必须看入站是否存在，不能只看 Xray 进程。

        真实缺口：VMess 上线后，只开 VMess 的节点上 Xray 也是 active，
        按进程判断会让主面板以为 Reality 在服务，实际连不上。
        """
        self.assertIn("'active': d_snap['reality_inbound']", self.block,
                      'Reality 的 active 应使用入站状态，而不是 _svc_active(\'xray\')')
        self.assertNotIn("'active': _svc_active('xray')", self.block)
        # 主机进程即使都在运行，仍不可把缺失的 Reality 入站报为可用。
        status, response = probe_capabilities(
            subprocess=SimpleNamespace(run=lambda *_a, **_kw: SimpleNamespace(stdout='active')))
        self.assertEqual(status, 200)
        self.assertIs(response['protocols']['vless_reality']['active'], False)


if __name__ == '__main__':
    unittest.main(verbosity=2)
