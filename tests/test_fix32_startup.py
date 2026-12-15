"""Exercise navigation and request counts with the full portal script, using stubbed fetch."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hash_routing import NODE, page_model, portal, run_portal_page  # noqa: E402


@unittest.skipUnless(NODE, 'requires Node')
class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = page_model()

    def run_page(self, start='', after=None, setup=''):
        with patch.object(portal, 'SCRIPT', setup + '\n' + portal.SCRIPT):
            report = run_portal_page(self.model, start=start, after=after)
        self.assertEqual(report['errors'], [])
        return report

    def test_home_only_reads_visible_facts(self):
        report = self.run_page(setup="""
          const fixture = {
            '/t/traffic-speed': {ok:true,total_used_bytes:2048},
            '/t/node-traffic-quota': {ok:true,quota:{enabled:true,limit_bytes:1000,percent:50}},
            '/t/cert-status': {ok:true,expires_in_days:55},
          };
          const record = window.fetch;
          window.fetch = async (url, init) => {
            await record(url, init);
            return new Response(JSON.stringify(fixture[url]));
          };
        """, after="""async ({requests,els,intervals,tick}) => {
          for (const timer of intervals) timer.fn();
          await tick();
          return [requests.map(r=>r.method), ...['usage','limit','cert'].map(k=>els['fact-'+k].textContent)];
        }""")
        self.assertCountEqual(report['initialFetched'], ['/t/node-traffic-quota', '/t/traffic-speed', '/t/cert-status'])
        self.assertEqual(report['after'], [['GET'] * 3, '2.0 KB', '50.0%', '55 天'])

    def test_deep_links_include_global_alert_and_only_requested_card(self):
        for path, endpoint in {
            'users': 'traffic-speed', 'cores': 'cores-status', 'configs': 'check-version',
            'cluster': None, 'reality/cert': 'cert-status', 'reality/vmess': 'vmess-status',
            'proxies/awg': 'awg-state', 'proxies/invalid': 'proxy-services',
        }.items():
            with self.subTest(path=path):
                report = self.run_page('#' + path)
                expected = ['/t/node-traffic-quota'] + (['/t/' + endpoint] if endpoint else [])
                self.assertCountEqual(report['initialFetched'], expected)

    def test_menu_subtab_manual_probe_jump_and_return(self):
        report = self.run_page('#cluster', """async ({requests,els,sandbox:s,tabBtns,subBtns,tick,go,state})=>{
          requests.length=0;
          tabBtns.find(b=>b.dataset.tab==='proxies').click();
          await tick();
          subBtns.find(b=>b.dataset.subtab==='outbound').click();
          await tick();
          const before=requests.map(r=>[r.method,r.url]);
          requests.length=0;
          els['ob-probe-kind'].value='direct';
          els['btn-ob-probe'].click();
          await tick();
          s.gotoTarget('reality/tuic');
          await tick();
          await go('');
          return [before, requests.map(r=>[r.method,r.url]),state().tab];
        }""")
        before, after, tab = report['after']
        self.assertEqual(before, [['GET', '/t/proxy-services'], ['GET', '/t/outbounds/list']])
        self.assertEqual(after, [['POST', '/t/outbounds/probe'], ['GET', '/t/tuic-status'],
                                 ['GET', '/t/traffic-speed'], ['GET', '/t/cert-status']])
        self.assertEqual(tab, ['pane-connect'])

    def test_background_routes_wait_for_visibility_and_merge_pending_reads(self):
        report = self.run_page('#proxies/warp', setup="""
          document.hidden = true;
          document.addEventListener = (event, fn) => {
            if (event === 'visibilitychange') window.visibility = fn;
          };
        """, after="""async ({sandbox:s,go,intervals,requests,setRespond,tick})=>{
          intervals.forEach(t=>t.fn());
          await go('#reality/anytls');
          const hidden = requests.length;
          let release;
          setRespond(url=>url.endsWith('anytls-status') ? new Promise(r=>release=r) : new Response('{}'));
          s.document.hidden=false;
          s.visibility();
          s.gotoTarget('reality/anytls');
          const visible=requests.splice(0).map(r=>r.url);
          release(new Response('{}'));
          await tick();
          s.gotoTarget('reality/anytls');
          await tick();
          return [hidden,visible,requests.map(r=>r.url)];
        }""")
        self.assertEqual(report['after'], [0, ['/t/node-traffic-quota', '/t/anytls-status'], ['/t/anytls-status']])
