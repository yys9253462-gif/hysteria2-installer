"""议题 #106 专项回归测试：自定义订阅节点名称（节点级默认 + 按用户覆盖 + HY2_NODE_NAME）。

覆盖范围：
1. clean_custom_node_name / validate_custom_node_name 清洗与边界校验（中文、HK\\香港、反斜杠、保留词、长度、控制字符）。
2. 命名优先级（用户专属 > 节点默认自定义名 > 原有默认名）与六类协议（Hy2 + 5 备用协议）及不拼用户名分组约定。
3. Clash / Sing-box JSON 与 YAML（yaml.safe_load）无损往返解析，验证反斜杠与中文零损坏。
4. subscription_profile_headers 的 profile-title 头与安全文件名。
5. Web 管理写路由 POST /<token>/node-name、POST /<token>/user-node-name、manage-user 与 REST API 读写全链路。
6. 首页 HTML 与前端 JS（Node.js 沙盒执行节点级与用户弹窗级保存/恢复默认逻辑）。
7. 真实门户进程端到端 HTTP / 同源防跨站 / 订阅拉取验证（POSIX 环境运行）。
8. install.sh 的 HY2_NODE_NAME 前置校验、client_meta.json 保留逻辑及版本/文档一致性。
"""
import ast
import base64
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
import portal  # noqa: E402
import portal_assets  # noqa: E402
from portal_handler_fixture import bind_account_views, handler_node  # noqa: E402

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

NODE_BIN = shutil.which('node')
BASH_BIN = shutil.which('bash') if os.name != 'nt' else None

SAMPLE_META = {
    'public_ip': '198.51.100.10',
    'server_name': 'hk-edge.example.com',
    'listen_port': 27490,
    'auth_password': 'synthetic-master-pass-only',
    'obfs_password': 'synthetic-obfs-pass-only',
    'is_insecure': False,
    'hop_port_range': '20000-40000',
    'subscription_port': 11690,
}

SAMPLE_PROTOCOLS = {
    'reality': {
        'port': 8443,
        'dest_sni': 'www.microsoft.com',
        'public_key': 'synthetic-pbk-0123456789abcdef',
        'short_id': 'a1b2c3d4',
    },
    'vmess': {
        'port': 2053,
        'domain': 'vm.example.com',
        'ws_path': '/ws-test',
        'sni': 'vm.example.com',
    },
    'vlessenc': {
        'port': 2083,
        'domain': 've.example.com',
        'sni': 've.example.com',
        'encryption': 'mlkem768x25519plus.native.0rtt.synthetic-test-key',
    },
    'anytls': {
        'port': 2087,
        'domain': 'at.example.com',
        'sni': 'at.example.com',
        'secret': 'synthetic-anytls-secret-only',
    },
    'tuic': {
        'port': 2096,
        'domain': 'tu.example.com',
        'sni': 'tu.example.com',
        'secret': 'synthetic-tuic-secret-only',
    },
}


class CustomNodeNameValidationTests(unittest.TestCase):
    def test_valid_names_including_backslashes_slashes_chinese_and_trimming(self):
        cases = [
            ('HK\\香港', 'HK\\香港'),
            ('  JP\\日本  ', 'JP\\日本'),
            ('SG/狮城 [IEPL] "VIP"', 'SG/狮城 [IEPL] "VIP"'),
            ('🇭🇰 HK\\香港-01', '🇭🇰 HK\\香港-01'),
            ('A' * portal.MAX_CUSTOM_NODE_NAME_LEN, 'A' * portal.MAX_CUSTOM_NODE_NAME_LEN),
            ('', ''),
            ('   ', ''),
            (None, ''),
        ]
        for raw, want in cases:
            with self.subTest(raw=raw):
                ok, cleaned, err = portal.validate_custom_node_name(raw)
                self.assertTrue(ok, f'合法名称不应被拒绝: {raw!r} -> {err}')
                self.assertEqual(cleaned, want)
                self.assertEqual(err, '')
                if isinstance(raw, str):
                    self.assertEqual(portal.clean_custom_node_name(raw), want)

    def test_invalid_names_rejected_strictly(self):
        bad_cases = [
            123,
            True,
            ['HK\\香港'],
            {'name': 'HK'},
            'HK\n香港',
            'HK\r香港',
            'HK\t香港',
            'HK\x00香港',
            'HK\x7f香港',
            'A' * (portal.MAX_CUSTOM_NODE_NAME_LEN + 1),
            'proxy',
            'PROXY',
            'Direct',
            'reject',
            'dns-out',
            'BLOCK',
            '\ud800',
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                ok, cleaned, err = portal.validate_custom_node_name(bad)
                self.assertFalse(ok, f'非法输入必须被拒绝: {bad!r}')
                self.assertEqual(cleaned, '')
                self.assertTrue(err, '拒绝时必须提供中文错误提示')

    def test_clean_custom_node_name_handles_corrupt_values_safely(self):
        self.assertEqual(portal.clean_custom_node_name(None), '')
        self.assertEqual(portal.clean_custom_node_name(42), '')
        self.assertEqual(portal.clean_custom_node_name('proxy'), '')
        self.assertEqual(portal.clean_custom_node_name('\ud800'), '')
        self.assertEqual(portal.clean_custom_node_name('  HK\x00\\香港\n '), 'HK\\香港')
        self.assertEqual(len(portal.clean_custom_node_name('字' * 80)), portal.MAX_CUSTOM_NODE_NAME_LEN)


class CustomNodeNamePriorityAndEscapingTests(unittest.TestCase):
    def test_priority_resolution_and_legacy_fallback(self):
        meta_plain = dict(SAMPLE_META)
        meta_named = dict(SAMPLE_META, node_name='HK\\香港')
        user_plain = {'password': 'pw'}
        user_named = {'password': 'pw', 'node_name': 'JP\\日本'}

        self.assertEqual(
            portal.resolve_node_name(meta_plain, user=user_plain, default_name='Hy2-alice'),
            ('Hy2-alice', False),
        )
        self.assertEqual(
            portal.resolve_node_name(meta_named, user=user_plain, default_name='Hy2-alice'),
            ('HK\\香港', True),
        )
        self.assertEqual(
            portal.resolve_node_name(meta_named, user=user_named, default_name='Hy2-alice'),
            ('JP\\日本', True),
        )
        self.assertEqual(
            portal.resolve_protocol_label(meta_plain, 'Reality', 'Teyir-Reality-alice', user=user_plain),
            'Teyir-Reality-alice',
        )
        self.assertEqual(
            portal.resolve_protocol_label(meta_named, 'Reality', 'Teyir-Reality-alice', user=user_plain),
            'HK\\香港-Reality',
        )
        self.assertEqual(
            portal.resolve_protocol_label(meta_named, 'Reality', 'Teyir-Reality-alice', user=user_named),
            'JP\\日本-Reality',
        )

    def test_artifacts_uses_node_name_and_safely_escapes_backslash_slash_and_quotes(self):
        for custom in ('HK\\香港', 'JP\\日本', 'SG/狮城 "VIP" \\ 01'):
            with self.subTest(custom=custom):
                meta = dict(SAMPLE_META, node_name=custom)
                uri, clash_text, sing_text = portal.artifacts(
                    meta, auth_override='user-pass-test', user_id='alice', **SAMPLE_PROTOCOLS
                )
                # 1) 直链 fragment 严格百分号编码，且 unquote 无损还原
                frag = uri.split('#', 1)[1]
                self.assertNotIn('\\', frag)
                self.assertNotIn('/', frag)
                self.assertEqual(urllib.parse.unquote(frag), custom)

                # 2) Clash 配置既满足 JSON 又满足 YAML 1.2 安全解析
                clash_obj = json.loads(clash_text)
                if yaml is not None:
                    clash_yaml_obj = yaml.safe_load(clash_text)
                    self.assertEqual(clash_yaml_obj, clash_obj)
                proxy_names = [p['name'] for p in clash_obj['proxies']]
                self.assertEqual(proxy_names[0], custom)
                self.assertIn(custom + '-Reality', proxy_names)
                self.assertIn(custom + '-VMess', proxy_names)
                self.assertIn(custom + '-VLESS-Enc', proxy_names)
                self.assertIn(custom + '-AnyTLS', proxy_names)
                self.assertIn(custom + '-TUIC', proxy_names)
                for grp in clash_obj['proxy-groups']:
                    self.assertIn(custom, grp['proxies'])

                # 3) Sing-box 配置出站标签与策略组引用严格一致（Sing-box 按设计跳过不支持的 VLESS-Enc）
                sing_obj = json.loads(sing_text)
                tags = [o['tag'] for o in sing_obj['outbounds']]
                self.assertIn(custom, tags)
                self.assertIn(custom + '-Reality', tags)
                self.assertIn(custom + '-VMess', tags)
                self.assertIn(custom + '-AnyTLS', tags)
                self.assertIn(custom + '-TUIC', tags)

    def test_all_five_alt_protocol_uris_encode_special_labels_cleanly(self):
        label = 'HK\\香港/专线'
        r_uri = portal.reality_uri_for_user(SAMPLE_PROTOCOLS['reality'], 'alice', '198.51.100.10', label=label + '-Reality')
        v_uri = portal.vmess_uri_for_user(SAMPLE_PROTOCOLS['vmess'], 'alice', '198.51.100.10', label=label + '-VMess')
        e_uri = portal.vlessenc_uri_for_user(SAMPLE_PROTOCOLS['vlessenc'], 'alice', '198.51.100.10', label=label + '-VLESS-Enc')
        a_uri = portal.anytls_uri_for_user(SAMPLE_PROTOCOLS['anytls'], 'alice', label=label + '-AnyTLS')
        t_uri = portal.tuic_uri_for_user(SAMPLE_PROTOCOLS['tuic'], 'alice', label=label + '-TUIC')

        for u, suffix in ((r_uri, 'Reality'), (e_uri, 'VLESS-Enc'), (a_uri, 'AnyTLS'), (t_uri, 'TUIC')):
            self.assertTrue(u, f'{suffix} 直链不应为空')
            frag = u.split('#', 1)[1]
            self.assertNotIn('/', frag)
            self.assertNotIn('\\', frag)
            self.assertEqual(urllib.parse.unquote(frag), f'{label}-{suffix}')

        self.assertTrue(v_uri.startswith('vmess://'))
        v_payload = json.loads(base64.b64decode(v_uri[len('vmess://'):]).decode('utf-8'))
        self.assertEqual(v_payload['ps'], f'{label}-VMess')

    def test_subscription_profile_headers_profile_title(self):
        plain = dict(portal.subscription_profile_headers(SAMPLE_META, 'alice', 'yaml'))
        self.assertNotIn('profile-title', plain)

        meta_named = dict(SAMPLE_META, node_name='HK\\香港')
        with_node = dict(portal.subscription_profile_headers(meta_named, 'alice', 'yaml'))
        self.assertTrue(with_node['profile-title'].startswith('base64:'))
        self.assertEqual(
            base64.b64decode(with_node['profile-title'][7:]).decode('utf-8'),
            'HK\\香港',
        )

        with_user = dict(portal.subscription_profile_headers(
            meta_named, 'alice', 'yaml', user={'node_name': 'JP\\日本'}))
        self.assertEqual(
            base64.b64decode(with_user['profile-title'][7:]).decode('utf-8'),
            'JP\\日本',
        )


class CustomNodeNameRoutesAndUiTests(unittest.TestCase):
    def test_page_html_renders_node_name_controls_and_user_badge(self):
        meta = dict(SAMPLE_META, node_name='HK\\香港')
        uri, clash, sing = portal.artifacts(meta)
        users = {
            'alice': {
                'password': 'synthetic-user-pass',
                'status': 'active',
                'created_at': 1700000000,
                'note': '测试备注',
                'node_name': 'JP\\日本',
                'view_nonce': 'n1',
            },
        }
        page = portal.page_html(
            meta, uri, 'https://u:p@hk-edge.example.com:11690/tok/clash.yaml',
            clash, sing, users=users, api_key='synthetic-key', token='tok',
            session_secret='synthetic-sec', username='admin', password='pw',
        )
        self.assertIn('id="node-name-input"', page)
        self.assertIn('value="HK\\香港"', page)
        self.assertIn('id="btn-save-node-name"', page)
        self.assertIn('id="btn-reset-node-name"', page)
        self.assertIn('id="f_node_name"', page)
        self.assertIn('节点名: JP\\日本', page)
        html_part = page.split('<script', 1)[0]
        self.assertEqual(re.findall(r'\{[A-Za-z_][A-Za-z0-9_]*\}', html_part), [])
        self.assertNotIn('onclick=', html_part.lower())

    def test_node_name_and_user_node_name_handlers_direct(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta_file = root / 'client_meta.json'
            meta_file.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            data = {
                'token': 'tok106',
                'session_secret': 'sec-test-only',
                'users': {
                    'admin_master': {'password': 'synthetic-master-pass-only', 'status': 'active'},
                    'alice': {'password': 'synthetic-alice-pass', 'status': 'active', 'view_nonce': 'n1'},
                },
            }
            data_lock = threading.RLock()
            saved = []
            refreshed = []

            class _FakeAccounts:
                def users(self):
                    return data['users']

                def read(self):
                    return data['users']

                def changing(self, uid):
                    class _Ctx:
                        def __enter__(self_inner):
                            return []

                        def __exit__(self_inner, *exc):
                            return False
                    return _Ctx()

            NodeInfoRoutes = portal._make_node_info_routes(
                accounts=_FakeAccounts(),
                data=data,
                data_lock=data_lock,
                meta_path=meta_file,
                _active_anytls_config=lambda: None,
                _active_tuic_config=lambda: None,
                regenerate_page=lambda: refreshed.append('regen'),
                meta_write_lock=threading.Lock(),
            )
            UserFormRoutes = portal._make_user_form_routes(
                accounts=_FakeAccounts(),
                data=data,
                data_lock=data_lock,
                save_data=lambda: saved.append(json.dumps(data)),
                regenerate_page=lambda: refreshed.append('user_regen'),
                VALID_USER_ID_RE=re.compile(r'^[A-Za-z0-9_.-]{1,64}$'),
                global_ip_deny={},
                ip_tracker={},
                speed_tracker={},
                meta_path=meta_file,
            )

            def _make_handler(cls, body_str, *, authed=True, ctype='application/json'):
                raw = body_str.encode('utf-8')
                out = []

                class _H(cls):
                    headers = {'Content-Type': ctype, 'Content-Length': str(len(raw))}
                    rfile = SimpleNamespace(read=lambda n: raw[:n])

                    def is_authenticated(self):
                        return authed

                    def reply_json(self, code, payload):
                        out.append((code, payload))
                        return code, payload

                    def reply(self, code, payload, mime='text/plain'):
                        out.append((code, payload.decode('utf-8', 'replace')))
                        return code, payload

                return _H(), out

            # 1) 未鉴权 401
            h_anon, out_anon = _make_handler(NodeInfoRoutes, json.dumps({'node_name': 'HK\\香港'}), authed=False)
            h_anon._h_post_node_name('/tok106/')
            self.assertEqual(out_anon[0][0], 401)

            # 2) 非法保留名 400
            h_bad, out_bad = _make_handler(NodeInfoRoutes, json.dumps({'node_name': 'proxy'}))
            h_bad._h_post_node_name('/tok106/')
            self.assertEqual(out_bad[0][0], 400)

            # 3) 合法设置节点默认名 HK\香港
            h_ok, out_ok = _make_handler(NodeInfoRoutes, json.dumps({'node_name': 'HK\\香港'}))
            h_ok._h_post_node_name('/tok106/')
            self.assertEqual(out_ok[0][0], 200)
            body = out_ok[0][1]
            self.assertTrue(body['ok'])
            self.assertEqual(body['node_name'], 'HK\\香港')
            self.assertEqual(body['effective_name'], 'HK\\香港')
            self.assertEqual(json.loads(meta_file.read_text(encoding='utf-8'))['node_name'], 'HK\\香港')
            self.assertIn('HK\\香港', json.loads(body['clash'])['proxies'][0]['name'])
            self.assertGreaterEqual(len(refreshed), 1)

            # 4) 用户专属节点名覆盖（先拒绝机主账号，再为 alice 设置 JP\日本，再清空）
            h_master, out_master = _make_handler(
                UserFormRoutes, json.dumps({'user_id': 'admin_master', 'node_name': 'US\\美国'}))
            h_master._h_post_user_node_name('/tok106/')
            self.assertEqual(out_master[0][0], 400)

            h_uok, out_uok = _make_handler(
                UserFormRoutes, json.dumps({'user_id': 'alice', 'node_name': 'JP\\日本'}))
            h_uok._h_post_user_node_name('/tok106/')
            self.assertEqual(out_uok[0][0], 200)
            self.assertEqual(out_uok[0][1]['node_name'], 'JP\\日本')
            self.assertEqual(out_uok[0][1]['effective_node_name'], 'JP\\日本')
            self.assertEqual(data['users']['alice']['node_name'], 'JP\\日本')

            h_uclr, out_uclr = _make_handler(
                UserFormRoutes, json.dumps({'user_id': 'alice', 'node_name': ''}))
            h_uclr._h_post_user_node_name('/tok106/')
            self.assertEqual(out_uclr[0][0], 200)
            self.assertEqual(out_uclr[0][1]['node_name'], '')
            self.assertEqual(out_uclr[0][1]['effective_node_name'], 'HK\\香港')
            self.assertNotIn('node_name', data['users']['alice'])

            # 5) 节点默认名清空恢复默认
            h_clr, out_clr = _make_handler(NodeInfoRoutes, json.dumps({'node_name': ''}))
            h_clr._h_post_node_name('/tok106/')
            self.assertEqual(out_clr[0][0], 200)
            self.assertEqual(out_clr[0][1]['node_name'], '')
            self.assertEqual(out_clr[0][1]['effective_name'], 'Hy2-hk-edge.example.com')
            self.assertNotIn('node_name', json.loads(meta_file.read_text(encoding='utf-8')))

    def test_users_list_entry_exposes_clean_node_name(self):
        entry = portal.users_list_entry(
            'alice',
            {'status': 'active', 'node_name': '  HK\\香港  ', 'created_at': 100},
            {}, 200, {'measured_bytes': 0}, 60,
        )
        self.assertEqual(entry['node_name'], 'HK\\香港')
        bad_entry = portal.users_list_entry(
            'bob',
            {'status': 'active', 'node_name': ['bad'], 'created_at': 100},
            {}, 200, {'measured_bytes': 0}, 60,
        )
        self.assertEqual(bad_entry['node_name'], '')

    @unittest.skipUnless(NODE_BIN, '需要 Node.js 执行前端节点改名脚本沙盒测试')
    def test_frontend_node_name_card_js_behavior(self):
        script = portal_assets.SCRIPT
        marker = '// ==================== 自定义订阅节点名称（节点级默认） ===================='
        block = script[script.index(marker):]
        js = f'''
const assert = require('assert');
const listeners = {{}};
const makeEl = (id, init={{}}) => Object.assign({{
  id, value: '', textContent: '', src: '', disabled: false,
  addEventListener(ev, fn) {{ listeners[id + ':' + ev] = fn; }},
}}, init);
const els = {{
  'node-name-input': makeEl('node-name-input', {{ value: 'HK\\\\香港' }}),
  'btn-save-node-name': makeEl('btn-save-node-name'),
  'btn-reset-node-name': makeEl('btn-reset-node-name'),
  'node-name-effective': makeEl('node-name-effective', {{ textContent: 'Hy2-example.com' }}),
  'hy2-link': makeEl('hy2-link'),
  'clash-config': makeEl('clash-config'),
  'sing-config': makeEl('sing-config'),
}};
const qrImg = {{ src: 'qr.svg' }};
const toasts = [];
const reqs = [];
globalThis.document = {{
  getElementById: id => els[id] || null,
  querySelector: sel => sel === '#pane-connect .qr-frame img' ? qrImg : null,
}};
globalThis.location = {{ pathname: '/tok106/' }};
globalThis.showToast = (msg, kind) => toasts.push([msg, kind]);
globalThis.fetch = async (url, opts) => {{
  reqs.push({{ url, opts }});
  const body = JSON.parse(opts.body);
  const nn = body.node_name;
  return {{
    ok: true, status: 200,
    json: async () => ({{
      ok: true,
      node_name: nn,
      effective_name: nn || 'Hy2-example.com',
      uri: 'hysteria2://pw@example.com:443/?sni=example.com#' + encodeURIComponent(nn || 'Hy2-example.com'),
      clash: '{{"proxies":[{{"name":"' + (nn || 'Hy2-example.com').replace(/\\\\/g, '\\\\\\\\') + '"}}]}}',
      sing_box: '{{"outbounds":[{{"tag":"' + (nn || 'Hy2-example.com').replace(/\\\\/g, '\\\\\\\\') + '"}}]}}',
    }}),
  }};
}};
{block}
(async () => {{
  await listeners['btn-save-node-name:click']();
  assert.strictEqual(reqs.length, 1);
  assert.strictEqual(reqs[0].url, '/tok106/node-name');
  assert.strictEqual(JSON.parse(reqs[0].opts.body).node_name, 'HK\\\\香港');
  assert.strictEqual(els['node-name-effective'].textContent, 'HK\\\\香港');
  assert(els['hy2-link'].value.includes('#HK%5C%E9%A6%99%E6%B8%AF'));
  assert(qrImg.src.startsWith('qr.svg?t='));
  assert.strictEqual(toasts[0][1], 'success');

  await listeners['btn-reset-node-name:click']();
  assert.strictEqual(reqs.length, 2);
  assert.strictEqual(JSON.parse(reqs[1].opts.body).node_name, '');
  assert.strictEqual(els['node-name-input'].value, '');
  assert.strictEqual(els['node-name-effective'].textContent, 'Hy2-example.com');
  console.log('NODE_NAME_UI_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        res = subprocess.run([NODE_BIN, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('NODE_NAME_UI_OK', res.stdout)

    @unittest.skipUnless(NODE_BIN, '需要 Node.js 执行用户弹窗专属节点名沙盒测试')
    def test_frontend_user_modal_custom_node_name_hot_refresh(self):
        script = portal_assets.SCRIPT
        start = script.index('function closeUserModal() {')
        end = script.index('/* ==================== AmneziaWG', start)
        modal_blk = script[start:end]
        js = f'''
const assert = require('assert');
const cls = new Set();
const uModal = {{
  classList: {{ add: c => cls.add(c), remove: c => cls.delete(c), contains: c => cls.has(c) }},
  addEventListener() {{}},
}};
const uModalClose = {{ addEventListener() {{}}, focus() {{}} }};
const uModalTitle = {{ textContent: '' }};
const uModalSub = {{ textContent: '' }};
const uModalBody = {{ innerHTML: '', querySelectorAll: () => [] }};
const btn = {{
  dataset: {{ uid: 'alice', token: 'tok106', key: 'k1' }},
  _click: null,
  addEventListener(ev, fn) {{ if (ev === 'click') this._click = fn; }},
}};
const modalInputs = {{}};
const makeModalEl = (id, init={{}}) => Object.assign({{
  id, value: '', textContent: '', disabled: false, _handlers: {{}},
  addEventListener(ev, fn) {{ this._handlers[ev] = fn; }},
}}, init);
modalInputs['um-node-name'] = makeModalEl('um-node-name', {{ value: 'JP\\\\日本' }});
modalInputs['um-save-node-name'] = makeModalEl('um-save-node-name');
modalInputs['um-reset-node-name'] = makeModalEl('um-reset-node-name');
modalInputs['um-node-name-hint'] = makeModalEl('um-node-name-hint');
globalThis.document = {{
  addEventListener() {{}},
  querySelector: () => null,
  querySelectorAll: sel => sel === '.btn-user-connect' ? [btn] : [],
  getElementById: id => modalInputs[id] || null,
}};
globalThis.location = {{ origin: 'https://node.example.com', pathname: '/tok106/' }};
function focusModal() {{}}
function restoreModalFocus() {{}}
function obEsc(s) {{ return String(s == null ? '' : s); }}
function fmtUnits(v) {{ return String(v || 0) + ' B'; }}
function copyWithFeedback() {{}}
const toasts = [];
globalThis.showToast = (m, k) => toasts.push([m, k]);
let currentName = '';
const calls = [];
globalThis.fetch = async (url, opts) => {{
  calls.push({{ url, opts }});
  if (url.endsWith('/user-node-name')) {{
    const body = JSON.parse(opts.body);
    currentName = body.node_name;
    return {{
      ok: true, status: 200,
      json: async () => ({{ ok: true, user_id: 'alice', node_name: currentName, effective_node_name: currentName || 'HK\\\\香港' }}),
    }};
  }}
  const eff = currentName || 'HK\\\\香港';
  return {{
    ok: true, status: 200,
    json: async () => ({{
      ok: true, user_id: 'alice', note: '', share_key: 'k1',
      node_name: currentName, node_default_name: 'HK\\\\香港', effective_node_name: eff,
      uri: 'hysteria2://a@b#' + encodeURIComponent(eff),
      clash: '{{"proxies":[{{"name":"' + eff.replace(/\\\\/g, '\\\\\\\\') + '"}}]}}',
      sing_box: '{{}}', qr_svg: '<svg></svg>',
      expires_at: null, expires_text: '永久有效', traffic_used: 0, traffic_limit: 0, ip_limit: 0, status_text: null,
    }}),
  }};
}};
{modal_blk}
(async () => {{
  await btn._click();
  assert(uModalBody.innerHTML.includes('id="um-node-name"'));
  modalInputs['um-node-name'].value = 'JP\\\\日本';
  await modalInputs['um-save-node-name']._handlers.click();
  assert.strictEqual(calls.length, 3, '应触发初始拉取 + 保存 + 保存后热刷新');
  assert.strictEqual(calls[1].url, '/tok106/user-node-name');
  assert.strictEqual(JSON.parse(calls[1].opts.body).node_name, 'JP\\\\日本');
  assert(uModalBody.innerHTML.includes('#JP%5C%E6%97%A5%E6%9C%AC'), '保存后弹窗直链须实时热刷新');
  assert.strictEqual(toasts[0][1], 'success');
  console.log('USER_MODAL_NODE_NAME_OK');
}})().catch(e => {{ console.error(e); process.exit(1); }});
'''
        res = subprocess.run([NODE_BIN, '-e', js], capture_output=True, text=True, encoding='utf-8', timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('USER_MODAL_NODE_NAME_OK', res.stdout)


@unittest.skipIf(os.name == 'nt', '真实门户端到端服务测试需要 POSIX 环境')
class CustomNodeNameLivePortalE2ETests(unittest.TestCase):
    def test_end_to_end_node_name_and_user_override_live_http(self):
        with tempfile.TemporaryDirectory(prefix='hy2-issue106-e2e-') as td:
            root = Path(td)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            meta_file = root / 'client_meta.json'
            meta_file.write_text(json.dumps(SAMPLE_META), encoding='utf-8')
            portal.prepare(meta_file, port)
            portal_data = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            access = json.loads((root / 'portal-access.json').read_text(encoding='utf-8'))
            token = portal_data['token']
            prefix = f'/{token}/'
            basic = 'Basic ' + base64.b64encode(
                f"{access['username']}:{access['password']}".encode('utf-8')).decode('ascii')
            bearer = 'Bearer ' + access['api_key']

            env = dict(os.environ, HY2_CORE_OPERATION_LOCK=str(root / 'core.lock'))
            proc = subprocess.Popen(
                [sys.executable, portal.__file__, 'serve', str(root / 'portal.json')],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(('127.0.0.1', port), 0.1):
                            break
                    except OSError:
                        time.sleep(0.05)

                def _req(method, path, body=None, headers=None):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
                    try:
                        hdrs = dict(headers or {})
                        payload = None
                        if isinstance(body, dict):
                            payload = json.dumps(body).encode('utf-8')
                            hdrs.setdefault('Content-Type', 'application/json')
                        elif isinstance(body, str):
                            payload = body.encode('utf-8')
                        conn.request(method, path, body=payload, headers=hdrs)
                        resp = conn.getresponse()
                        return resp.status, dict(resp.getheaders()), resp.read()
                    finally:
                        conn.close()

                same_origin = f'http://127.0.0.1:{port}'

                # 1) 跨站写请求必须返回 403；低权限 /api/v1/node-name 必须返回 404
                st, _, _ = _req('POST', prefix + 'node-name', {'node_name': 'HK\\香港'},
                                {'Authorization': basic, 'Origin': 'https://evil.example'})
                self.assertEqual(st, 403)
                st, _, _ = _req('POST', '/api/v1/node-name', {'node_name': 'HK\\香港'},
                                {'Authorization': bearer})
                self.assertEqual(st, 404)

                # 2) 合法设置节点级自定义名 HK\香港
                st, _, raw = _req('POST', prefix + 'node-name', {'node_name': 'HK\\香港'},
                                  {'Authorization': basic, 'Origin': same_origin})
                self.assertEqual(st, 200, raw)
                resp = json.loads(raw)
                self.assertEqual(resp['node_name'], 'HK\\香港')

                # 3) 管理员主订阅 clash.yaml & sing-box.json 均生效且携带 profile-title
                st, hdrs, raw_clash = _req('GET', prefix + 'clash.yaml', headers={'Authorization': basic})
                self.assertEqual(st, 200)
                clash_obj = json.loads(raw_clash.decode('utf-8'))
                if yaml is not None:
                    self.assertEqual(yaml.safe_load(raw_clash.decode('utf-8')), clash_obj)
                self.assertEqual(clash_obj['proxies'][0]['name'], 'HK\\香港')
                hdr_lower = {k.lower(): v for k, v in hdrs.items()}
                self.assertEqual(
                    base64.b64decode(hdr_lower['profile-title'][7:]).decode('utf-8'),
                    'HK\\香港',
                )

                # 4) /api/v1/capabilities 与 /api/v1/node/meta 暴露 node_name
                st, _, raw_meta = _req('GET', '/api/v1/node/meta', headers={'Authorization': bearer})
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw_meta)['meta']['node_name'], 'HK\\香港')
                st, _, raw_cap = _req('GET', '/api/v1/capabilities', headers={'Authorization': bearer})
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw_cap)['node']['node_name'], 'HK\\香港')

                # 5) REST 创建普通用户（未设用户专属名）-> 继承节点名 HK\香港（不拼 -alice）
                st, _, raw_create = _req(
                    'POST', '/api/v1/users/create',
                    {'user_id': 'alice', 'duration_days': 30},
                    {'Authorization': bearer},
                )
                self.assertEqual(st, 200, raw_create)
                c_obj = json.loads(raw_create)
                self.assertEqual(c_obj['effective_node_name'], 'HK\\香港')
                self.assertEqual(json.loads(c_obj['clash'])['proxies'][0]['name'], 'HK\\香港')

                # 6) 通过 user-config 获取分享密钥，拉取 /u/alice/clash.yaml 确认直接是 HK\香港
                st, _, raw_uc = _req('GET', prefix + 'user-config?user_id=alice',
                                     headers={'Authorization': basic})
                self.assertEqual(st, 200)
                uc = json.loads(raw_uc)
                self.assertEqual(uc['node_name'], '')
                self.assertEqual(uc['node_default_name'], 'HK\\香港')
                self.assertEqual(uc['effective_node_name'], 'HK\\香港')
                share_key = uc['share_key']
                st, _, raw_u_clash = _req('GET', f'{prefix}u/alice/clash.yaml?k={urllib.parse.quote(share_key)}')
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw_u_clash.decode('utf-8'))['proxies'][0]['name'], 'HK\\香港')

                # 7) 设置用户专属名 JP\日本 -> 覆盖节点默认名，且不干扰节点主订阅
                st, _, raw_un = _req(
                    'POST', prefix + 'user-node-name',
                    {'user_id': 'alice', 'node_name': 'JP\\日本'},
                    {'Authorization': basic, 'Origin': same_origin},
                )
                self.assertEqual(st, 200, raw_un)
                st, _, raw_u_clash2 = _req('GET', f'{prefix}u/alice/clash.yaml?k={urllib.parse.quote(share_key)}')
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw_u_clash2.decode('utf-8'))['proxies'][0]['name'], 'JP\\日本')
                st, _, raw_master_clash = _req('GET', prefix + 'clash.yaml', headers={'Authorization': basic})
                self.assertEqual(json.loads(raw_master_clash.decode('utf-8'))['proxies'][0]['name'], 'HK\\香港')

                # 8) REST users/update 清空用户专属名 -> 自动回落节点默认名 HK\香港
                st, _, raw_upd = _req(
                    'POST', '/api/v1/users/update',
                    {'user_id': 'alice', 'node_name': ''},
                    {'Authorization': bearer},
                )
                self.assertEqual(st, 200, raw_upd)
                st, _, raw_u_clash3 = _req('GET', f'{prefix}u/alice/clash.yaml?k={urllib.parse.quote(share_key)}')
                self.assertEqual(json.loads(raw_u_clash3.decode('utf-8'))['proxies'][0]['name'], 'HK\\香港')
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()


class InstallShAndDocsTests(unittest.TestCase):
    def test_version_changelog_and_readme_synced(self):
        ver_tuple = tuple(int(p) for p in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 99))
        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        self.assertIn('## 门户 2.99', changelog)
        readme = (ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn('`HY2_NODE_NAME`', readme)

    @unittest.skipUnless(BASH_BIN, '需要 POSIX bash 验证 install.sh 环境变量校验与 jq 写入')
    def test_install_sh_env_validation_and_meta_preservation(self):
        install_src = (ROOT / 'install.sh').read_text(encoding='utf-8')
        self.assertIn('HY2_NODE_NAME', install_src)

        # 提取 HY2_NODE_NAME 前置校验段并在子 bash 中分别验证合法与非法输入
        m = re.search(r'if \[\[ -n "\$\{HY2_NODE_NAME:-\}" \]\]; then[\s\S]*?unset _hy2_nn_trim _hy2_nn_len _hy2_nn_lower\nfi', install_src)
        self.assertIsNotNone(m, 'install.sh 缺少 HY2_NODE_NAME 前置校验块')
        check_block = 'log_err() { echo "$*" >&2; }\n' + m.group(0)

        for good in ('HK\\香港', '  JP\\日本  ', 'A' * 64, ''):
            res = subprocess.run([BASH_BIN, '-c', check_block], env=dict(os.environ, HY2_NODE_NAME=good),
                                 capture_output=True, text=True, encoding='utf-8', timeout=10)
            self.assertEqual(res.returncode, 0, f'合法 HY2_NODE_NAME={good!r} 被误拒: {res.stderr}')

        for bad in ('proxy', 'DIRECT', 'A' * 65, 'bad\nline'):
            res = subprocess.run([BASH_BIN, '-c', check_block], env=dict(os.environ, HY2_NODE_NAME=bad),
                                 capture_output=True, text=True, encoding='utf-8', timeout=10)
            self.assertNotEqual(res.returncode, 0, f'非法 HY2_NODE_NAME={bad!r} 必须被拒绝')

        # 验证 client_meta.json 保留既有 node_name 与显式 HY2_NODE_NAME 写入
        if shutil.which('jq'):
            with tempfile.TemporaryDirectory() as td:
                meta_path = Path(td) / 'client_meta.json'
                meta_path.write_text(json.dumps({'node_name': 'HK\\香港'}), encoding='utf-8')
                write_script = r'''
set -euo pipefail
HY2_META_FILE="$1"
PUBLIC_IP="198.51.100.10"
SERVER_NAME="hk.example.com"
AUTH_PASSWORD="pw"
OBFS_PASSWORD=""
HOP_PORT_RANGE=""
CERT_TYPE="1"
PIN_SHA256=""
LISTEN_PORT=443
IS_INSECURE=false
HY2_SUB_PORT=11690
_meta_node_name=""
if [[ -n "${HY2_NODE_NAME+x}" ]]; then
    _meta_node_name="$(printf '%s' "${HY2_NODE_NAME}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
elif [[ ! -L "$HY2_META_FILE" && -f "$HY2_META_FILE" ]]; then
    _meta_node_name="$(jq -r '.node_name // empty' "$HY2_META_FILE" 2>/dev/null || true)"
fi
jq -n --arg public_ip "$PUBLIC_IP" --arg server_name "$SERVER_NAME" \
    --arg auth_password "$AUTH_PASSWORD" --arg obfs_password "$OBFS_PASSWORD" \
    --arg hop_port_range "$HOP_PORT_RANGE" --arg cert_type "$CERT_TYPE" \
    --arg pin_sha256 "$PIN_SHA256" --arg node_name "$_meta_node_name" \
    --argjson listen_port "$LISTEN_PORT" --argjson is_insecure "$IS_INSECURE" \
    --argjson subscription_port "$HY2_SUB_PORT" \
    '($ARGS.named | del(.node_name)) + (if $node_name != "" then {node_name: $node_name} else {} end)' > "$HY2_META_FILE"
'''
                # 未传 HY2_NODE_NAME -> 保留原有 HK\香港
                env_unset = {k: v for k, v in os.environ.items() if k != 'HY2_NODE_NAME'}
                r1 = subprocess.run([BASH_BIN, '-c', write_script, '--', str(meta_path)],
                                    env=env_unset, capture_output=True, text=True, encoding='utf-8', timeout=10)
                self.assertEqual(r1.returncode, 0, r1.stderr)
                self.assertEqual(json.loads(meta_path.read_text(encoding='utf-8'))['node_name'], 'HK\\香港')

                # 显式传入 HY2_NODE_NAME=JP\日本 -> 覆盖写入
                r2 = subprocess.run([BASH_BIN, '-c', write_script, '--', str(meta_path)],
                                    env=dict(env_unset, HY2_NODE_NAME='  JP\\日本  '),
                                    capture_output=True, text=True, encoding='utf-8', timeout=10)
                self.assertEqual(r2.returncode, 0, r2.stderr)
                self.assertEqual(json.loads(meta_path.read_text(encoding='utf-8'))['node_name'], 'JP\\日本')

                # 显式传入 HY2_NODE_NAME="" -> 清空且不留空键
                r3 = subprocess.run([BASH_BIN, '-c', write_script, '--', str(meta_path)],
                                    env=dict(env_unset, HY2_NODE_NAME=''),
                                    capture_output=True, text=True, encoding='utf-8', timeout=10)
                self.assertEqual(r3.returncode, 0, r3.stderr)
                self.assertNotIn('node_name', json.loads(meta_path.read_text(encoding='utf-8')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
