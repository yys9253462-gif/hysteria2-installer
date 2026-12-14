"""Run the portal script in a local DOM with synthetic replies, no browser or external service."""
import io
import json
from pathlib import Path
import re
import sys
import threading
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hash_routing import NODE, page_model, portal, render, run_portal_page  # noqa: E402


class AddressFamilyTests(unittest.TestCase):
    def test_direct_preference_matches_config_value(self):
        options = dict(re.findall(r'<option value="(46|64)">([^<]+)</option>', render()))
        self.assertEqual(options, {'46': '优先 IPv4，回退 IPv6', '64': '优先 IPv6，回退 IPv4'})


@unittest.skipUnless(NODE, 'requires Node')
class AuditPortalUITests(unittest.TestCase):
    def exercise(self, body):
        code = """async ({els, requests, tick, sandbox: s, setRespond, tabBtns}) => {
          const reply = body => new Response(JSON.stringify(body), {status: 200});
          const calls = [];
          s.showConfirm = async () => true;
          setRespond((url, init) => {
            calls.push([url, Object.fromEntries(new URLSearchParams(init.body || ''))]);
            return reply({ok:true, ip:'203.0.113.45', applied:true});
          });
        """ + body + '\n}'
        report = run_portal_page(page_model(), after=code)
        self.assertEqual(report['errors'], [])
        return report['after']

    def test_tabs_without_heading_or_drawer_controls(self):
        state = self.exercise("""
          let current = '', scrolls = 0;
          for (const t of tabBtns) t.setAttribute = (key,value) => {
            if (key === 'aria-current' && value === 'page') current=t.dataset.tab;
          };
          s.document.body.classList.add('drawer-open');
          s.window.scrollTo = () => scrolls++;
          delete els['portal-content'];
          delete els['view-name'];
          s.switchTab('users');
          return {current, scrolls};
        """)
        self.assertEqual(state, {'current': 'users', 'scrolls': 1})

    def test_probe_and_save_share_credentials_only_for_the_original_proxy(self):
        state = self.exercise("""
          const focus = [];
          for (const id of ['ob-socks-addr','ob-direct-mode','ob-http-url']) els[id].focus=()=>focus.push(id);
          s.obFillForm({type:'http', name:'old', url:'https://:pAss@proxy.example:8888', has_password:true});
          const mask=els['ob-http-url'].value;
          els['ob-http-insecure'].checked=true;
          await s.obTestForm();
          const first=calls.pop()[1];
          els['ob-http-url'].value='https://:******@changed.example:8888';
          await s.obTestForm();
          els['btn-ob-save'].click();
          await tick();
          const rejectedHttp=calls.splice(0);
          s.obFillForm({type:'socks5',name:'stored',addr:'proxy.example:8888',username:'u',has_password:true});
          await s.obTestForm();
          const second=calls.pop()[1];
          els['ob-socks-user'].value='other';
          await s.obTestForm();
          els['btn-ob-save'].click();
          await tick();
          const rejectedSocks=calls.splice(0);
          els['btn-ob-pass-eye'].click();
          els['ob-clear-password'].checked=true;
          els['ob-clear-password'].dispatch('change');
          const pw=els['ob-socks-pass'], eye=els['btn-ob-pass-eye'];
          const clearState=[pw.type,pw.placeholder,pw.disabled,eye.disabled];
          els['ob-clear-password'].checked=false;
          els['ob-clear-password'].dispatch('change');
          const restored=[pw.placeholder,pw.disabled,eye.disabled];
          els['ob-clear-password'].checked=true;
          els['ob-clear-password'].dispatch('change');
          await s.obTestForm();
          const cleared=calls.pop()[1];
          els['btn-ob-save'].click();
          await tick();
          const saved=calls.find(x=>x[0].endsWith('manage-outbounds'))[1];
          s.obFillForm({type:'direct',name:'local'});
          return {mask,first,second,cleared,saved,focus,rejectedHttp,rejectedSocks,clearState,restored,reset:eye.disabled};
        """)
        self.assertEqual(state['mask'], 'https://:******@proxy.example:8888')
        self.assertEqual(state['first']['outbound_name'], 'old')
        self.assertEqual(state['first']['insecure'], 'true')
        self.assertEqual(state['second']['outbound_name'], 'stored')
        self.assertEqual(state['rejectedHttp'] + state['rejectedSocks'], [])
        self.assertEqual(state['clearState'], ['password', '保存时清除密码', True, True])
        self.assertEqual(state['restored'], ['留空保持原密码不变', False, False])
        self.assertFalse(state['reset'])
        self.assertNotIn('outbound_name', state['cleared'])
        self.assertEqual(state['cleared']['clear_password'], '1')
        self.assertEqual(state['saved']['clear_password'], '1')
        self.assertEqual(state['focus'], ['ob-http-url', 'ob-socks-addr', 'ob-direct-mode'])

    def test_old_probe_cannot_paint_another_form_and_auto_names_are_unique(self):
        state = self.exercise("""
          s.document.querySelectorAll=sel=>sel==='[data-ob-edit]'
            ? [{dataset:{obEdit:'direct_local'}}, {dataset:{obEdit:'direct_local_2'}}] : [];
          s.obResetForm();
          els['ob-type'].value='direct';
          s.obAutoName();
          const name=els['ob-name'].value;
          let done;
          setRespond(()=>new Promise(resolve=>{done=resolve}));
          const old=s.obTestForm();
          s.obFillForm({type:'direct',name:'different'});
          done(reply({ok:true,ip:'203.0.113.99'}));
          await old;
          return {name,msg:els['ob-form-msg'].textContent,disabled:els['btn-ob-test'].disabled};
        """)
        self.assertEqual(state, {'name': 'direct_local_3', 'msg': '', 'disabled': False})

    def test_warp_install_waits_for_rules_and_recovers_from_missing_status(self):
        state = self.exercise("""
          const feedback=[];
          s.showToast=(msg,kind)=>feedback.push([msg,kind]);
          let finish,refreshes=0;
          s.waitForEgressApply=()=>new Promise(resolve=>{finish=resolve});
          s.loadOutbounds=async()=>{refreshes++};
          s.checkWarpStatus=async()=>{};
          setRespond(()=>reply({ok:true,applying:true}));
          const button=els['btn-install-warp'];button.textContent='安装';
          button.click(); await tick();
          const waiting=[button.disabled,feedback.length];
          finish({ok:true,applied:true,suspended:true});
          await tick();
          return {waiting,feedback,refreshes,text:button.textContent,disabled:button.disabled};
        """)
        self.assertEqual(state['waiting'], [True, 0])
        self.assertEqual(state['feedback'][0][1], 'success')
        self.assertIn('恢复', state['feedback'][0][0])
        self.assertEqual((state['refreshes'],state['text'],state['disabled']), (1, '安装', False))

    def test_core_write_skips_an_older_refresh_and_prevents_second_write(self):
        state = self.exercise("""
          const makeBtn=()=>({dataset:{},disabled:false,textContent:'安装'});
          const first=makeBtn(), other=makeBtn(), grid=els['core-grid'];
          grid.querySelectorAll=()=>[first,other];
          let status=0, posts=0, resolveLoad, resolvePost;
          setRespond(url=>{
            if(url.endsWith('cores-status')){
              if(++status===1) return new Promise(resolve=>resolveLoad=resolve);
              return reply({ok:true,cores:[]});
            }
            posts++;
            return new Promise(resolve=>resolvePost=resolve);
          });
          const pending=s.loadCores();
          const writer=s.installCore({name:'Xray', id:'xray'}, first);
          await tick();
          const before=[first.disabled,other.disabled,els['btn-refresh-cores'].disabled];
          grid.textContent='busy';
          resolveLoad(reply({ok:true,cores:[]}));
          await pending;
          await s.uninstallCore({name:'other',id:'o'},other);
          await s.loadCores();
          const during=[grid.textContent,status,posts];
          resolvePost(reply({ok:false,error:'test'}));
          await writer;
          return {before,during,after:[first.disabled,other.disabled,els['btn-refresh-cores'].disabled]};
        """)
        self.assertEqual(state['before'], [True, True, True])
        self.assertEqual(state['during'], ['busy', 1, 1])
        self.assertEqual(state['after'], [False, False, False])

    def test_version_recheck_cannot_erase_upgrade_feedback(self):
        state = self.exercise("""
          let done,post;
          s.setTimeout = fn=>fn();
          s.waitPortalBack = async()=>false;
          setRespond(url=>new Promise(resolve=>{
            if(url.endsWith('do-upgrade')) post=resolve; else done=resolve;
          }));
          const recheck=els['btn-recheck-update'], msg=els['update-status-msg'];
          recheck.click(); await tick();
          const pending=s.doUpgrade('portal');
          await tick();
          done(reply({ok:true,portal_current:'old',portal_has_update:false}));
          await tick();
          const busy=[recheck.disabled,msg.dataset.tone];
          post(reply({ok:true})); await pending;
          return {busy,after:[recheck.disabled,msg.dataset.tone,msg.textContent]};
        """)
        self.assertEqual(state['busy'], [True, 'pending'])
        self.assertEqual(state['after'][:2], [False, 'error'])
        self.assertIn('未恢复', state['after'][2])

    def test_actual_edit_requests_roundtrip_through_probe_and_save_routes(self):
        entries = [
            {'name': 'via_http', 'type': 'http', 'url': 'https://:sample-pass@proxy.example:8888'},
            {'name': 'via_socks', 'type': 'socks5', 'addr': 'proxy.example:1080',
             'username': 'fixture', 'password': 'sample-pass'},
        ]
        visible = [portal._sanitize_outbound_for_client(x) for x in entries]
        self.assertNotIn('sample-pass', json.dumps(visible))
        calls = self.exercise('const saved=' + json.dumps(visible) + ';' + """
          for (const entry of saved) {
            s.obFillForm(entry);
            if (entry.type === 'http') els['ob-http-insecure'].checked=true;
            await s.obTestForm();
            els['btn-ob-save'].click();
            await tick();
          }
          s.obFillForm(saved[1]);
          els['ob-clear-password'].checked=true;
          els['ob-clear-password'].dispatch('change');
          await s.obTestForm();
          els['btn-ob-save'].click();
          await tick();
          return calls.filter(([url])=>url.endsWith('probe') || url.endsWith('manage-outbounds'));
        """)
        self.assertEqual(len(calls), 6)
        self.assertNotIn('sample-pass', json.dumps(calls))
        data = {'custom_outbounds': entries}
        save = Mock()
        routes = portal._make_egress_routes(
            data=data, data_lock=threading.RLock(), save_data=save, unit_suspended=lambda _: False,
            _ob_probe_sem=threading.BoundedSemaphore(1), egress_mutate_lock=threading.Lock(),
            warp_apply_lock=threading.Lock())
        parsed = []
        retained = []
        for url, params in calls:
            body = urlencode(params).encode()
            h = routes()
            h.headers = {'Content-Length': str(len(body))}
            h.rfile = io.BytesIO(body)
            h.is_authenticated = lambda: True
            h.reply_json = lambda code, result: (code, result)
            h._reply_with_egress_apply = lambda payload, kind: (200, payload)
            if url.endswith('probe'):
                status, message, result = h._read_ob_probe_params()
                self.assertIsNone(status, message)
                parsed.append(result)
            else:
                code, result = h._ob_manage()
                self.assertEqual(code, 200, result)
                updated = next(o for o in data['custom_outbounds'] if o['name'] == params['name'])
                retained.append(updated.get('url', updated.get('password', '')))
        self.assertEqual(parsed[0], ('http', 'https://:sample-pass@proxy.example:8888', True, 'via_http'))
        self.assertEqual(parsed[1], ('socks5', 'fixture:sample-pass@proxy.example:1080', False, 'via_socks'))
        self.assertEqual(parsed[2], ('socks5', 'fixture:@proxy.example:1080', False, ''))
        self.assertEqual(retained, ['https://:sample-pass@proxy.example:8888', 'sample-pass', ''])
        self.assertEqual(save.call_count, 3)

    def test_suspended_node_is_not_shown_as_a_rollback(self):
        state = self.exercise("""
          setRespond(()=>reply({ok:true, installed:true, enabled:false, applying:false,
                                suspended:true, applied:true, rules:[]}));
          await s.checkWarpStatus();
          const message=els['warp-badge'].textContent;
          const waited=await s.waitForEgressApply();
          setRespond(()=>reply({ok:true, applying:false, applied:false, apply_error:'failed'}));
          let error='';
          try { await s.waitForEgressApply() } catch(e){ error=e.message; }
          return [message,waited.suspended,error];
        """)
        self.assertIn('恢复', state[0])
        self.assertNotIn('回滚', state[0])
        self.assertEqual(state[1:], [True, 'failed'])

    def test_await_awg_refresh_and_recover_gost_button(self):
        state = self.exercise("""
          const awg=els['btn-do-install-awg'],gost=els['btn-install-gost'];
          els['awg-endpoint-input'].value='fixture.example';
          gost.textContent='安装 GOST';
          let refreshed;
          s.showToast=()=>{};
          s.loadAwgState=()=>new Promise(resolve=>{refreshed=resolve});
          awg.click();
          await tick();
          awg.click();
          await tick();
          const locked=[awg.disabled,s._awgMutating,calls.length];
          refreshed();
          await tick();
          s.loadProxyServices=async()=>false;
          gost.click();
          await tick();
          return [locked,awg.disabled,s._awgMutating,gost.textContent,gost.disabled];
        """)
        self.assertEqual(state, [[True, True, 1], False, False, '安装 GOST', False])

    def test_quick_proxy_requests_share_a_lock_through_list_refresh(self):
        state = self.exercise("""
          const btns=s.document.querySelectorAll('.btn-quick-proxy');
          const busy=()=>btns.map(b=>b.disabled);
          const port=els['custom-proxy-port'];
          port.value='8100';
          let finish;
          s.showProxyResult=()=>{};
          s.loadProxyServices=()=>new Promise(resolve=>{finish=resolve});
          btns[0].click();
          btns[1].click();
          await tick();
          const pending=busy();
          btns[2].click();
          els['btn-install-gost'].click();
          await tick();
          const writes=calls.splice(0);
          finish(true);
          await tick();
          const idle=busy();
          setRespond(()=>reply({ok:false,error:'blocked'}));
          port.value='8101';
          btns[2].click();
          await tick();
          return [pending,writes,idle,busy(),port.value];
        """)
        self.assertEqual(state[0], [True] * 3)
        self.assertEqual(state[1], [['/t/manage-proxy', {'type': 'socks5', 'action': 'create', 'port': '8100'}]])
        self.assertEqual(state[2:], [[False] * 3, [False] * 3, '8101'])
