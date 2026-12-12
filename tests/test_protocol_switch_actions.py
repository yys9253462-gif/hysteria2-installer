"""协议开关按卡片显示的状态发送明确的开启 / 关闭，关闭前先确认（2026-11-13 修）。

旧实现一律发 action=toggle、由服务端翻转：页面停留久了或在别处改过时，卡片写着「已关闭（点击开启）」，
点下去却把协议关掉；关闭也没有任何确认，手滑一下这个协议上的用户全部断开。控制台一直是
enable / disable，停用要危险确认。在 node 里执行整份页面脚本，逐个点 5 个协议的开关。
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hash_routing import NODE, page_model, run_portal_page  # noqa: E402

AFTER = r"""
async ({els, requests, tick, sandbox, setRespond}) => {
  const PROTOCOLS = {
    reality: {check: 'checkRealityStatus', on: true},
    vmess: {check: 'checkVmessStatus', on: false},
    vlessenc: {check: 'checkVlessencStatus', on: true},
    anytls: {check: 'checkAnytlsStatus', on: true},
    tuic: {check: 'checkTuicStatus', on: false},
  };
  setRespond(url => {
    for (const [name, p] of Object.entries(PROTOCOLS)) {
      if (url.endsWith(name + '-status')) return new Response(JSON.stringify(
        {ok: true, installed: true, active: p.on, enabled: p.on, config: {port: 2443, uri: 'x://y'}}));
    }
    return new Response(JSON.stringify({ok: true}));
  });
  const modal = els['custom-confirm-modal'], ok = els['confirm-btn-ok'], cancel = els['confirm-btn-cancel'];
  const posts = (since, path) => requests.slice(since)
    .filter(q => q.method === 'POST' && (!path || q.url.endsWith(path))).map(q => String(q.body));
  const results = {};
  for (const [name, p] of Object.entries(PROTOCOLS)) {
    const btn = els['btn-toggle-' + name];
    // 真实浏览器里 className 与 classList 同步；假 DOM 里两者各管各的，这里补上同步。
    let cls = '';
    Object.defineProperty(btn, 'className', {configurable: true, get: () => cls, set: v => { cls = String(v); }});
    btn.classList.contains = c => cls.split(/\s+/).includes(c);
    await sandbox[p.check]();
    const r = {state: cls};
    const before = requests.length;
    btn.click(); await tick();
    r.asked = modal.classList.contains('show');
    r.danger = String(ok.className).includes('danger');
    if (r.asked) {
      cancel.click(); await tick();
      r.afterCancel = posts(before);
      btn.click(); await tick();
      ok.click(); await tick();
    }
    r.sent = posts(before, 'manage-' + name);
    results[name] = r;
  }
  return results;
}
"""


@unittest.skipUnless(NODE, 'requires node')
class ProtocolSwitchActionsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_portal_page(page_model(), after=AFTER)
        cls.results = cls.report['after']

    def test_harness_reached_every_switch(self):
        self.assertEqual(self.report['errors'], [])
        self.assertEqual({name: r['state'] for name, r in self.results.items()},
                         {'reality': 'toggle-btn on', 'vmess': 'toggle-btn off', 'vlessenc': 'toggle-btn on',
                          'anytls': 'toggle-btn on', 'tuic': 'toggle-btn off'})

    def test_switching_off_asks_first_and_sends_disable(self):
        for name in ('reality', 'vlessenc', 'anytls'):
            with self.subTest(protocol=name):
                r = self.results[name]
                self.assertTrue(r['asked'], '关闭前没有确认')
                self.assertTrue(r['danger'], '关闭确认没有用危险样式')
                self.assertEqual(r['afterCancel'], [], '点了「取消」仍发出了请求')
                self.assertEqual(r['sent'], ['action=disable'])

    def test_switching_on_sends_enable_without_asking(self):
        for name in ('vmess', 'tuic'):
            with self.subTest(protocol=name):
                r = self.results[name]
                self.assertFalse(r['asked'])
                self.assertEqual(r['sent'], ['action=enable'])

    def test_singbox_cards_isolate_inflight_replies_and_preserve_transport(self):
        """两个协议各发两次。旧成功、旧失败都不得覆盖其它卡片或本卡的新状态。"""
        report = run_portal_page(page_model(), after=r"""
async ({sandbox, setRespond, els, tick}) => {
  const calls=[];
  setRespond((url, init)=>new Promise(resolve=>calls.push({url,resolve,auth:init.credentials})));
  const any=sandbox.checkAnytlsStatus, tuic=sandbox.checkTuicStatus;
  const first=any(), slow=tuic();
  const oldBody={};
  // AnyTLS 收到旧响应头后才发新请求，模拟旧 JSON 比新请求解析得慢。
  calls[0].resolve({ok:true,status:200,json:()=>new Promise(resolve=>oldBody.finish=resolve)});
  await tick();
  const latestA=any(), latestT=tuic();
  const good=(port,uri)=>new Response(JSON.stringify({ok:true,installed:true,active:true,
    version:'1.12.3',config:{port,uri,domain:'node.example',sni:'cert.example'}}));
  calls[3].resolve(good(44001,'tuic://fixture'));
  calls[2].resolve(good(8443,'anytls://fixture'));
  await Promise.all([latestA,latestT]);
  oldBody.finish({ok:true,installed:false});
  calls[1].resolve(new Response('',{status:500}));
  await Promise.all([first,slow]);
  const rows={};
  for(const key of ['anytls','tuic']){
    const val=suffix=>els[key+'-'+suffix].textContent;
    rows[key]=[val('badge'),val('tcp-val'),val('port-tag'),val('domain-val'),val('ver-val'),
                els[key+'-uri-val'].value,els['btn-toggle-'+key].className];
  }
  return {rows,requests:calls.map(c=>[c.url,c.auth])};
}
""")
        self.assertEqual(report['errors'], [])
        result = report['after']
        self.assertEqual(result['requests'], [
            ['/t/anytls-status', 'same-origin'], ['/t/tuic-status', 'same-origin']
        ] * 2)
        for name, label in (('anytls', 'TCP 8443'), ('tuic', 'UDP 44001')):
            with self.subTest(protocol=name):
                self.assertEqual(result['rows'][name], [
                    '● 运行中 (' + label + ')', label, label, 'node.example / cert.example',
                    '1.12.3', name + '://fixture', 'toggle-btn on',
                ])

    def test_singbox_confirm_rechecks_disabled_and_reports_bad_response(self):
        """分别验证确认过程禁止重入、接口返回非 JSON 时有反馈并恢复按钮。"""
        report = run_portal_page(page_model(), after=r"""
async ({els, sandbox, tick, requests, setRespond, alerts}) => {
  const results={};
  for (const key of ['anytls','tuic']) {
    const btn=els['btn-toggle-'+key];
    btn.classList.contains=cls=>btn.className.split(/\s+/).includes(cls);
    const check=key==='anytls'?sandbox.checkAnytlsStatus:sandbox.checkTuicStatus;
    let state={ok:true,installed:false};
    setRespond((url,init)=>init.method==='POST'
      ? new Response('Bad Gateway',{status:502})
      : new Response(JSON.stringify(state)));
    const snapshot=()=>[els[key+'-badge'].textContent,btn.style.display,els[key+'-content-box'].style.display,
                        els[key+'-goto-cores'].style.display];
    await check();
    const missing=snapshot();
    state={ok:true,installed:true,active:false,enabled:true};
    await check();
    const stopped=[...snapshot(),btn.textContent,btn.className];
    const start=requests.length;
    btn.click(); await tick();
    const title=els['confirm-title'].textContent;
    btn.disabled=true;
    els['confirm-btn-ok'].click(); await tick();
    const afterConfirm=requests.length-start;
    btn.disabled=false;
    state={ok:true,installed:true,active:false,enabled:false};
    await check();
    const before=requests.length;
    btn.click(); btn.click(); await tick();
    results[key]={missing,stopped,title,afterConfirm,
        sent:requests.slice(before).filter(r=>r.method==='POST').map(r=>[r.url,r.body]),
        error:alerts[alerts.length-1],disabled:btn.disabled,text:btn.textContent};
  }
  return results;
}
""")
        self.assertEqual(report['errors'], [])
        for key, label in (('anytls', 'AnyTLS'), ('tuic', 'TUIC')):
            with self.subTest(protocol=key):
                result = report['after'][key]
                self.assertEqual(result['missing'], ['● 未安装 sing-box 核心', 'none', 'none', 'inline-flex'])
                self.assertEqual(result['stopped'], [
                    '● 已启用但服务未运行', 'inline-flex', 'none', 'none', '已启用 (点击关闭)', 'toggle-btn on',
                ])
                self.assertEqual(result['title'], '关闭 ' + label)
                self.assertEqual(result['afterConfirm'], 0)
                self.assertEqual(result['sent'], [['/t/manage-' + key, 'action=enable']])
                self.assertIn('502', result['error'])
                self.assertFalse(result['disabled'])
                self.assertEqual(result['text'], '已关闭 (点击开启)')


if __name__ == '__main__':
    unittest.main()
