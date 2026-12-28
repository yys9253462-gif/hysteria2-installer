"""v3.0 门户前端全量修复与优化专项回归测试。

覆盖清单（对应留言板 #341 / #343 / #348）：
  1. [P1] XHTTP「重新生成密钥对」showConfirm 对象参数、isDanger 危险态默认聚焦取消、_confirming 防重入锁；
  2. [P1] 多协议开关报错前先恢复按钮状态 + XHTTP 下方按钮不误改右上角开关 + 失败保留表单草稿 + 非阻塞可复制错误弹窗 + 502/503 HTML 剥离；
  3. [P1] 彻底消除 javascript:void(0)，WARP/出站删除改用 <button type="button"> 且 e.preventDefault() 前置；
  4. [P1] 用户表 .identity 网格布局将 strong/.uid-note 指定到 grid-column: 2（单列断点回退 1）；
  5. [P1] 节点导入页 #node-name-card 移动端网格与全端 #node-name-input 主题样式及 .stack grid-template-rows: auto；
  6. [P1] 专属连接弹窗保存专属节点名后同步更新用户表对应 tr 行徽标、dataset.search 并触发本地筛选重绘；
  7. [P1] 前端 fetchWithTimeout / AbortController 三档超时（25s/60s/240s）与真实超时释放按钮锁；
  8. [P2] XHTTP Toast 类型 success、401 全局单次提示不重复弹窗、XHTTP 独立网格类与 #pane-reality 触控/字号、Ctrl+K 关键词、8 子标签均匀排布、熔断按钮去 emoji、死函数清理与二维码渲染收敛；
  9. [基础] check_tab_behavior.js 跑通（proxies=4, reality=8）且目标文件纯 LF（CR=0）。
"""

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

import portal  # noqa: E402
import portal_assets  # noqa: E402
from test_hash_routing import page_model, run_portal_page  # noqa: E402

NODE = shutil.which('node')


def _run_node(js_code: str) -> str:
    proc = subprocess.run(
        [NODE, '-'],
        input=js_code,
        capture_output=True,
        text=True,
        encoding='utf-8',
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(f'Node 执行失败 (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}')
    return proc.stdout


class FrontendStaticLayoutAndHygieneTests(unittest.TestCase):
    """静态源码、样式、模板、CSP 与换行符守卫。"""

    def test_no_javascript_void_and_delete_buttons_are_native_buttons(self):
        self.assertNotIn('javascript:void(0)', portal_assets.SCRIPT)
        self.assertIn('<button type="button" class="warp-tag-del"', portal_assets.SCRIPT)
        self.assertIn('<button type="button" class="ob-rule-del"', portal_assets.SCRIPT)

        # obEls.rulesList 中 e.preventDefault() 必须位于忙态提前返回之前
        s = portal_assets.SCRIPT
        start = s.index('if (obEls.rulesList) {')
        end = s.index('if (obEls.btnRuleAdd)', start)
        block = s[start:end]
        self.assertLess(
            block.index('e.preventDefault();'),
            block.index('if (del.disabled ||'),
            'e.preventDefault() 必须位于 del.disabled / obMutating 提前返回之前',
        )

    def test_identity_grid_node_name_card_xhttp_grid_and_subtab_css(self):
        style = portal_assets.STYLE
        # [P1-4] .identity 网格第 2 列对齐，且单列断点回退第 1 列
        self.assertIn('.identity>strong,.identity>.uid-note{grid-column:2;min-width:0}', style)
        self.assertIn('.identity>strong,.identity>.uid-note{grid-column:1}', style)
        # [P1-5] #connect-methods .stack 改为 auto、#node-name-input 主题样式、<=492px 跨全列换行
        self.assertIn('#connect-methods .stack{grid-template-rows:auto;gap:16px}', style)
        self.assertNotIn('#connect-methods .stack{grid-template-rows:1fr 1fr', style)
        self.assertIn('#node-name-input{', style)
        self.assertIn('#node-name-effective{grid-column:1/-1', style)
        self.assertIn('#node-name-card .input-with-action{grid-column:1/-1;flex-wrap:wrap}', style)
        # [P2-3] XHTTP 独立网格类与 #pane-reality 触控/字号覆盖
        self.assertIn('class="xhttp-form-grid xhttp-form-grid-3"', portal_assets.XHTTP_PANEL)
        self.assertIn('class="xhttp-form-grid xhttp-form-grid-1"', portal_assets.XHTTP_PANEL)
        self.assertNotIn('ob-form-grid-3', portal_assets.XHTTP_PANEL)
        self.assertNotIn('ob-form-grid-2', portal_assets.XHTTP_PANEL)
        self.assertIn(':is(#pane-proxies,#pane-reality) :is(.svc-port input,.ob-input,.ob-select', style)
        self.assertIn(':is(#pane-proxies,#pane-reality) :is(input,select):not([type=checkbox]){font-size:16px;min-height:44px}', style)
        # [P2-5] 备用通道 8 子标签均匀排布，移除旧 7 标签不均 nth-child 规则
        self.assertIn('#pane-reality .subtab-bar{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}', style)
        self.assertNotIn('#pane-reality .subtab-btn:nth-child(3){flex-basis:36%}', style)
        # [P2-7] 死函数已清理，二维码渲染统一函数存在
        self.assertNotIn('function setAnytlsBadge', portal_assets.SCRIPT)
        self.assertNotIn('function setTuicBadge', portal_assets.SCRIPT)
        self.assertIn('function renderProtocolQr(', portal_assets.SCRIPT)
        # [P2-6] 熔断按钮初始化不含多余 emoji
        self.assertNotIn('⚙️ 修改设置', portal_assets.SCRIPT)

    def test_error_modal_markup_no_inline_handlers_and_valid_csp(self):
        meta = {
            'public_ip': '1.2.3.4', 'server_name': 'h.example.com',
            'subscription_port': 8443, 'listen_port': 443, 'hop_port_range': '20000-40000',
            'auth_password': 'p', 'obfs_password': '', 'cert_type': 'acme',
            'is_insecure': False, 'pin_sha256': '',
        }
        page = portal.page_html(meta, 'hysteria2://x@h:1/', '#s', '{}', '{}',
                                users={}, api_key='k', token='t', session_secret='s')
        for eid in ('custom-error-modal', 'error-modal-title', 'error-modal-text',
                    'error-modal-copy', 'error-modal-close'):
            self.assertIn(f'id="{eid}"', page)
        html_part = page.split('<script', 1)[0]
        self.assertEqual(re.findall(r'\son[a-z]+\s*=', html_part, re.I), [])
        self.assertEqual(re.findall(r'\{[A-Za-z_][A-Za-z0-9_]*\}', html_part), [])
        self.assertNotIn('javascript:void(0)', html_part)

    def test_modified_frontend_files_are_strict_lf(self):
        for rel in ('portal_assets.py', 'tests/test_portal_assets.py',
                    'tests/check_tab_behavior.js', 'tests/test_v30_swarm_frontend_fixes.py'):
            raw = (ROOT / rel).read_bytes()
            self.assertEqual(raw.count(b'\r'), 0, f'{rel} 含有 CR/CRLF 字节')


@unittest.skipUnless(NODE, '需要 Node.js 执行前端运行时回归测试')
class FrontendRuntimeBehaviorTests(unittest.TestCase):
    """在 Node 沙箱中执行真实 SCRIPT，验证各项交互、超时、防重入与 DOM 同步修复。"""

    def test_check_tab_behavior_script_passes(self):
        proc = subprocess.run(
            [NODE, str(ROOT / 'tests' / 'check_tab_behavior.js')],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding='utf-8',
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn('proxies=4, reality=8', proc.stdout)

    def test_xhttp_reset_confirm_danger_focus_and_reentry_lock(self):
        """[P1-1] XHTTP 重置密钥传入配置对象、isDanger 聚焦取消、确认期间防重入。"""
        after = r"""
async ({els, requests, tick, sandbox, setRespond}) => {
  let focusedId = '';
  for (const id of ['confirm-btn-ok', 'confirm-btn-cancel']) {
    els[id].focus = () => { focusedId = id; };
  }
  setRespond(url => {
    if (url.endsWith('xhttp-status')) {
      return new Response(JSON.stringify({
        ok: true, installed: true, active: true, h2_active: true, h3_active: false,
        config: { security: 'reality', http_version: 'h2', mode: 'auto', port: 2096,
                  dest_sni: 'www.apple.com', h2_uri: 'vless://ok', h2_qr_svg: '<svg></svg>' }
      }));
    }
    return new Response(JSON.stringify({ ok: true }));
  });
  await sandbox.checkXhttpStatus();
  const btn = els['btn-reset-xhttp-keys'];
  const before = requests.length;
  // 连点两次，第二次应被 _confirming 锁拦截
  btn.click();
  btn.click();
  await tick();
  const modalShown = els['custom-confirm-modal'].classList.contains('show');
  const title = els['confirm-title'].textContent;
  const text = els['confirm-text'].textContent;
  const okCls = els['confirm-btn-ok'].className;
  const firstFocus = focusedId;
  // 点确定，仅应发出一次 reset 请求
  els['confirm-btn-ok'].click();
  await tick();
  const resetPosts = requests.slice(before).filter(r => r.url.endsWith('manage-xhttp') && r.body.includes('action=reset'));
  return { modalShown, title, text, okCls, firstFocus, resetCount: resetPosts.length };
}
"""
        report = run_portal_page(page_model(), after=after)
        self.assertEqual(report['errors'], [], report['errors'])
        r = report['after']
        self.assertTrue(r['modalShown'])
        self.assertIn('XHTTP Reality', r['title'])
        self.assertIn('Short ID', r['text'])
        self.assertIn('danger', r['okCls'])
        self.assertEqual(r['firstFocus'], 'confirm-btn-cancel')
        self.assertEqual(r['resetCount'], 1)

    def test_xhttp_apply_button_isolation_form_draft_preservation_and_toast_success(self):
        """[P1-2 & P2-1] 下方按钮不误改右上角开关、失败保留草稿、非阻塞错误弹窗、成功 Toast 类型为 success。"""
        after = r"""
async ({els, tick, sandbox, setRespond}) => {
  // 模拟真实浏览器（存在 HTMLElement）：验证 0 次调用原生 window.alert
  sandbox.HTMLElement = function HTMLElement() {};
  let nativeAlertCalls = 0;
  sandbox.alert = () => { nativeAlertCalls += 1; };
  const toasts = [];
  sandbox.showToast = (msg, kind) => toasts.push([msg, kind]);

  // 给表单控件补齐 options
  els['xhttp-http-version'].options = [{value: 'both', disabled: false}, {value: 'h2', disabled: false}, {value: 'h3', disabled: false}];
  let failEnable = true;
  let releaseEnable;
  setRespond((url, init) => {
    if (url.endsWith('xhttp-status')) {
      return new Response(JSON.stringify({
        ok: true, installed: true, active: !failEnable, h2_active: !failEnable, h3_active: false,
        tls_ready: true,
        config: { security: 'tls', http_version: 'both', mode: 'auto', cdn_host: '', dest_sni: 'www.apple.com', port: 2096, h2_uri: 'vless://h2' }
      }));
    }
    if (url.endsWith('manage-xhttp') && init.method === 'POST') {
      if (failEnable) {
        return new Promise(resolve => {
          releaseEnable = () => resolve(new Response(JSON.stringify({ ok: false, error: 'Xray 预检失败：长报错测试详情' }), { status: 500 }));
        });
      }
      return new Response(JSON.stringify({ ok: true }));
    }
    return new Response(JSON.stringify({ ok: true }));
  });

  await sandbox.checkXhttpStatus();
  // 用户修改草稿
  els['xhttp-transfer-mode'].value = 'stream-one';
  els['xhttp-cdn-host'].value = 'cdn2.example.org';

  // 点击下方开启按钮
  els['btn-apply-xhttp'].click();
  await tick();
  const duringReq = {
    toggleText: els['btn-toggle-xhttp'].textContent,
    applyText: els['btn-apply-xhttp'].textContent,
    applyDisabled: els['btn-apply-xhttp'].disabled,
  };

  // 返回失败响应
  releaseEnable();
  await tick(); await tick();
  const afterFail = {
    toggleText: els['btn-toggle-xhttp'].textContent,
    toggleDisabled: els['btn-toggle-xhttp'].disabled,
    applyText: els['btn-apply-xhttp'].textContent,
    applyDisabled: els['btn-apply-xhttp'].disabled,
    draftMode: els['xhttp-transfer-mode'].value,
    draftCdn: els['xhttp-cdn-host'].value,
    errorModalOpen: els['custom-error-modal'].classList.contains('show'),
    errorModalText: els['error-modal-text'].textContent,
    nativeAlertCalls,
  };

  // 关闭错误框，再成功开启 -> Toast 类型必须是 success
  els['error-modal-close'].click();
  failEnable = false;
  els['btn-apply-xhttp'].click();
  await tick(); await tick();
  return { duringReq, afterFail, toasts };
}
"""
        report = run_portal_page(page_model(), after=after)
        self.assertEqual(report['errors'], [], report['errors'])
        out = report['after']
        self.assertEqual(out['duringReq']['toggleText'], '已关闭 (点击开启)')
        self.assertEqual(out['duringReq']['applyText'], '开启中...')
        self.assertTrue(out['duringReq']['applyDisabled'])
        self.assertEqual(out['afterFail']['toggleText'], '已关闭 (点击开启)')
        self.assertFalse(out['afterFail']['toggleDisabled'])
        self.assertEqual(out['afterFail']['applyText'], '按上方参数开启 XHTTP')
        self.assertFalse(out['afterFail']['applyDisabled'])
        self.assertEqual(out['afterFail']['draftMode'], 'stream-one')
        self.assertEqual(out['afterFail']['draftCdn'], 'cdn2.example.org')
        self.assertTrue(out['afterFail']['errorModalOpen'])
        self.assertIn('Xray 预检失败', out['afterFail']['errorModalText'])
        self.assertEqual(out['afterFail']['nativeAlertCalls'], 0)
        self.assertTrue(any(kind == 'success' for _, kind in out['toasts']), out['toasts'])
        self.assertFalse(any(kind == 'ok' for _, kind in out['toasts']), out['toasts'])

    def test_five_protocol_switches_restore_button_before_error_dialog(self):
        """[P1-2] 五套协议开关（Reality/VMess/VLESS-Enc/AnyTLS/TUIC）报错弹出瞬间按钮已恢复非切换中、非禁用。"""
        after = r"""
async ({els, tick, sandbox, setRespond}) => {
  const snapshots = {};
  let currentProto = '';
  const origShowError = sandbox.showErrorDialog;
  sandbox.showErrorDialog = function(msg, opts) {
    const b = els['btn-toggle-' + currentProto];
    if (b) snapshots[currentProto] = { textAtPopup: b.textContent, disabledAtPopup: b.disabled, msg };
    return origShowError.call(this, msg, opts);
  };
  setRespond((url, init) => {
    if (init.method === 'POST' && url.includes('manage-')) {
      return new Response(JSON.stringify({ ok: false, error: '端口冲突模拟报错' }), { status: 500 });
    }
    return new Response(JSON.stringify({ ok: true, installed: true, active: false, enabled: false, config: { port: 2443 } }));
  });
  for (const name of ['reality', 'vmess', 'vlessenc', 'anytls', 'tuic']) {
    currentProto = name;
    const btn = els['btn-toggle-' + name];
    let cls = 'toggle-btn off';
    Object.defineProperty(btn, 'className', { configurable: true, get: () => cls, set: v => { cls = String(v); } });
    btn.classList.contains = c => cls.split(/\s+/).includes(c);
    btn.textContent = '已关闭 (点击开启)';
    btn.disabled = false;
    btn.click();
    await tick(); await tick();
    els['error-modal-close'].click();
  }
  return snapshots;
}
"""
        report = run_portal_page(page_model(), after=after)
        self.assertEqual(report['errors'], [], report['errors'])
        snaps = report['after']
        self.assertEqual(set(snaps), {'reality', 'vmess', 'vlessenc', 'anytls', 'tuic'})
        for name, snap in snaps.items():
            with self.subTest(protocol=name):
                self.assertNotEqual(snap['textAtPopup'], '切换中...')
                self.assertFalse(snap['disabledAtPopup'])
                self.assertIn('端口冲突模拟报错', snap['msg'])

    def test_response_json_strips_html_tags_from_502_503_504_pages(self):
        """[P1-2 / P2-8] Response.prototype.json 遇到 HTML 网关错误页剥离标签输出干净中文摘要。"""
        script = portal_assets.SCRIPT
        prelude = script[:script.index('// 会话过期后停掉后台轮询')]
        js = prelude + r"""
const assert = require('assert');
(async () => {
  const r502 = new Response('<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>', { status: 502 });
  const j502 = await r502.json();
  assert.strictEqual(j502.ok, false);
  assert(j502.error.includes('502') && j502.error.includes('Bad Gateway'), j502.error);
  assert(!/[<>]/.test(j502.error), '不得残留 HTML 标签: ' + j502.error);

  const r503 = new Response('<!doctype html><html><body><h1>503 Service Temporarily Unavailable</h1><script>evil()</script></body></html>', { status: 503 });
  const j503 = await r503.json();
  assert.strictEqual(j503.ok, false);
  assert(j503.error.includes('503') && !j503.error.includes('evil') && !/[<>]/.test(j503.error), j503.error);

  const r504 = new Response('<html><title>504 Gateway Time-out</title></html>', { status: 504 });
  const j504 = await r504.json();
  assert(j504.error.includes('504') && !/[<>]/.test(j504.error), j504.error);
  console.log('HTML_STRIP_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""
        out = _run_node(js)
        self.assertIn('HTML_STRIP_OK', out)

    def test_user_modal_node_name_syncs_table_row_badge_search_and_filter(self):
        """[P1-6] 保存与恢复用户专属节点名实时同步用户表行徽标、dataset.search 并触发本地筛选重绘。"""
        script = portal_assets.SCRIPT
        start = script.index('function syncUserTableNodeNameRow(')
        end = script.index("document.querySelectorAll('.btn-user-connect')", start)
        sync_fn = script[start:end]
        js = r"""
const assert = require('assert');
let rerenderCalls = 0;
function rerenderUserTable() { rerenderCalls += 1; }
const badgeChildren = [];
function mkEl(tag, init = {}) {
  const el = Object.assign({
    tagName: tag, className: '', textContent: '', title: '', style: {}, dataset: {},
    remove() {
      const idx = badgeChildren.indexOf(el);
      if (idx >= 0) badgeChildren.splice(idx, 1);
    },
  }, init);
  return el;
}
const strongEl = mkEl('STRONG', { textContent: 'alice' });
const noteEl = mkEl('DIV', { className: 'uid-note', textContent: 'VIP客户-ORD001', title: 'VIP客户-ORD001' });
const oldBadge = mkEl('DIV', { className: 'uid-note', textContent: '节点名: HK\\香港VIP', title: '专属节点名: HK\\香港VIP' });
badgeChildren.push(oldBadge);
const identity = {
  querySelector: sel => sel === 'strong' ? strongEl : null,
  querySelectorAll: sel => sel === '.uid-note' ? [noteEl, ...badgeChildren] : [],
  appendChild: child => { badgeChildren.push(child); return child; },
};
const row = {
  dataset: { state: 'active', search: 'alice vip客户-ord001 hk\\香港vip' },
  querySelector: sel => sel === '.identity' ? identity : null,
};
const triggerBtn = {
  dataset: { uid: 'alice' },
  closest: sel => sel === 'tr[data-user-row]' ? row : null,
};
globalThis.document = { createElement: tag => mkEl(tag.toUpperCase()) };
""" + sync_fn + r"""
// 1) 更新为新节点名 SG\新加坡专线
assert.strictEqual(syncUserTableNodeNameRow('alice', 'SG\\新加坡专线', triggerBtn), true);
assert.strictEqual(oldBadge.textContent, '节点名: SG\\新加坡专线');
assert.strictEqual(oldBadge.title, '专属节点名: SG\\新加坡专线');
assert.strictEqual(row.dataset.search, 'alice vip客户-ord001 sg\\新加坡专线');
assert.strictEqual(rerenderCalls, 1);

// 2) 清空恢复默认 -> 徽标被移除、索引清掉旧节点名
assert.strictEqual(syncUserTableNodeNameRow('alice', '', triggerBtn), true);
assert.strictEqual(badgeChildren.length, 0);
assert.strictEqual(row.dataset.search, 'alice vip客户-ord001');
assert.strictEqual(rerenderCalls, 2);

// 3) 从无到有新增节点名 -> 动态创建徽标元素
assert.strictEqual(syncUserTableNodeNameRow('alice', 'JP\\日本专线', triggerBtn), true);
assert.strictEqual(badgeChildren.length, 1);
assert.strictEqual(badgeChildren[0].textContent, '节点名: JP\\日本专线');
assert.strictEqual(row.dataset.search, 'alice vip客户-ord001 jp\\日本专线');
assert.strictEqual(rerenderCalls, 3);
console.log('ROW_SYNC_OK');
"""
        out = _run_node(js)
        self.assertIn('ROW_SYNC_OK', out)

    def test_fetch_with_timeout_tiers_and_abort_releases_lock(self):
        """[P1-7] 三档超时（25s/60s/240s）准确推断，挂起请求超时主动 abort 并抛中文错误。"""
        script = portal_assets.SCRIPT
        prelude = script[script.index('let portalSessionExpired = false;'):script.index('// 全局高颜值 Promise 确认框与 Toast 机制')]
        js = r"""
const assert = require('assert');
const seenInits = [];
let hangMode = false;
globalThis.fetch = (url, init) => {
  seenInits.push({ url, init });
  if (hangMode) {
    return new Promise((_resolve, reject) => {
      init.signal.addEventListener('abort', () => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        reject(err);
      });
    });
  }
  return Promise.resolve(new Response(JSON.stringify({ ok: true }), { status: 200 }));
};
""" + prelude + r"""
(async () => {
  assert.strictEqual(_inferFetchTimeoutMs('/t/xhttp-status', { credentials: 'same-origin' }), 25000);
  assert.strictEqual(_inferFetchTimeoutMs('/t/manage-xhttp', { method: 'POST' }), 60000);
  assert.strictEqual(_inferFetchTimeoutMs('/t/install-core', { method: 'POST' }), 240000);
  assert.strictEqual(_inferFetchTimeoutMs('/t/do-upgrade', { method: 'POST' }), 240000);
  assert.strictEqual(_inferFetchTimeoutMs('/t/install-warp', { method: 'POST' }), 240000);
  assert.strictEqual(_inferFetchTimeoutMs('/t/manage-amneziawg', { method: 'POST', body: 'action=update' }), 240000);
  assert.strictEqual(_inferFetchTimeoutMs('/t/manage-amneziawg', { method: 'POST', body: 'action=peer_add&name=p1' }), 60000);

  // 普通 fetch 自动注入 signal 且不泄露内部字段
  await fetch('/t/xhttp-status', { credentials: 'same-origin', _timeoutMs: 25000, _suppressSessionExpired: true });
  assert(seenInits[0].init.signal instanceof AbortSignal, '应自动注入 AbortSignal');
  assert(!('_timeoutMs' in seenInits[0].init) && !('_suppressSessionExpired' in seenInits[0].init));

  // 模拟网络挂起触发 fetchWithTimeout 超时
  hangMode = true;
  let caught = null;
  try {
    await fetchWithTimeout('/t/manage-xhttp', { method: 'POST' }, 40);
  } catch (e) {
    caught = e;
  }
  assert(caught && caught.message.includes('请求超时'), '挂起请求超时应抛中文超时提示: ' + (caught && caught.message));
  console.log('TIMEOUT_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""
        out = _run_node(js)
        self.assertIn('TIMEOUT_OK', out)

    def test_401_single_toast_in_real_browser_mode_and_quick_jump_keywords(self):
        """[P2-2 & P2-4 & P2-6] 真实浏览器态 401 全局仅弹 1 次 Toast；Ctrl+K 命中新关键词；熔断按钮无 emoji。"""
        after = r"""
async ({els, tick, sandbox, setRespond}) => {
  // 模拟真实浏览器环境
  sandbox.HTMLElement = function HTMLElement() {};
  let nativeAlertCalls = 0;
  sandbox.alert = () => { nativeAlertCalls += 1; };
  const toasts = [];
  sandbox.showToast = (msg, kind) => toasts.push([msg, kind]);

  setRespond(() => new Response('Authentication required', { status: 401 }));
  els['node-name-input'].value = 'HK\\测试';
  els['btn-save-node-name'].click();
  await tick(); await tick();

  return {
    toasts,
    nativeAlertCalls,
    nqToggleLabel: els['nq-toggle-label'].textContent,
  };
}
"""
        report = run_portal_page(page_model(), after=after)
        self.assertEqual(report['errors'], [], report['errors'])
        out = report['after']
        self.assertEqual(len(out['toasts']), 1, f'401 只能弹 1 条 Toast，实际: {out["toasts"]}')
        self.assertIn('登录已过期', out['toasts'][0][0])
        self.assertEqual(out['nativeAlertCalls'], 0)
        self.assertEqual(out['nqToggleLabel'], '修改设置')

        # 核查 Ctrl+K 快速查找关键词索引
        s = portal_assets.SCRIPT
        terms_blk = s[s.index('const terms = {'):s.index('const pages = [];')]
        for kw in ('anytls', 'sing-box', '节点名称', '熔断'):
            self.assertIn(kw, terms_blk, f'Ctrl+K 关键词缺少 {kw}')
        # sing-box 应同时覆盖 anytls、tuic 和 cores
        self.assertGreaterEqual(terms_blk.count('sing-box'), 3)

    def test_delete_button_prevent_default_called_even_when_busy(self):
        """[P1-3] 忙态下点击出站规则删除按钮，e.preventDefault() 仍在提前返回前触发。"""
        script = portal_assets.SCRIPT
        start = script.index('if (obEls.rulesList) {')
        end = script.index('if (obEls.btnRuleAdd)', start)
        block = script[start:end]
        js = r"""
const assert = require('assert');
let clickHandler = null;
let obMutating = true;
const obEls = { rulesList: { addEventListener: (_ev, fn) => { clickHandler = fn; } } };
async function obApi() { throw new Error('busy 时不得调用 obApi'); }
async function loadOutbounds() {}
function obMsg() {}
""" + block + r"""
(async () => {
  let prevented = false;
  const fakeDel = { disabled: false, getAttribute: () => 'example.com' };
  await clickHandler({
    target: { closest: sel => sel === '[data-rule-del]' ? fakeDel : null },
    preventDefault() { prevented = true; },
  });
  assert.strictEqual(prevented, true, '忙态提前返回前必须先调用 e.preventDefault()');
  console.log('PREVENT_OK');
})().catch(e => { console.error(e); process.exit(1); });
"""
        out = _run_node(js)
        self.assertIn('PREVENT_OK', out)


if __name__ == '__main__':
    unittest.main(verbosity=2)
