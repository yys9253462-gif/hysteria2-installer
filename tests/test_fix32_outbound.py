"""N11/H21: exercise the actual portal and request parsers with synthetic data."""
import io
import json
from pathlib import Path
import sys
import threading
import unittest
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hash_routing import NODE, page_model, portal, run_portal_page  # noqa: E402


def proxy(password, user='sample', host='proxy.example:80'):
    return f'http://{user}:{password}@{host}'


class HTTPAuthTests(unittest.TestCase):
    def test_legacy_mask_keeps_empty_and_literal_passwords(self):
        for password in ('', '******', 'fixture******', 'p:a:ss'):
            with self.subTest(password=password):
                saved = dict(type='http', url=proxy(password))
                entry = dict(type='http', url=proxy('******'))
                self.assertFalse(portal._outbound_credentials(entry, saved))
                self.assertEqual(entry, saved)
                safe = portal._sanitize_outbound_for_client(saved)
                self.assertEqual(safe['has_password'], bool(password))
                self.assertEqual(safe['url'], proxy('******' if password else ''))

    def test_reuse_is_bound_to_protocol_host_port_and_user(self):
        saved = dict(type='http', url=proxy('fixture'))
        mask = proxy('******')
        for url in (mask.replace('http:', 'https:'), mask.replace('proxy.', 'other.'),
                    mask.replace(':80', ':81'), mask.replace('sample', 'changed')):
            for mode in ('', 'reuse'):
                with self.subTest(url=url, mode=mode):
                    entry = dict(type='http', url=url)
                    self.assertTrue(portal._outbound_credentials(entry, saved, http_auth=mode))
                    self.assertEqual(entry['url'], url)
        for mode in ('unknown', 'clear'):
            self.assertTrue(portal._outbound_credentials(dict(type='http', url=mask), saved, http_auth=mode))


@unittest.skipUnless(NODE, 'requires Node')
class OutboundUITests(unittest.TestCase):
    def exercise(self, js):
        code = """async ({els, tick, sandbox:s, setRespond}) => {
          const reply = () => new Response(JSON.stringify({ok:true,ip:'192.0.2.88',applied:true}));
        """ + js + '\n}'
        report = run_portal_page(page_model(), after=code)
        self.assertEqual(report['errors'], [])
        return report['after']

    def test_edit_probe_and_save_roundtrip(self):
        cases = [('', None, 'clear'), ('******', None, 'reuse'),
                 ('fixture', 'new******', 'replace'), ('fixture', '******', 'replace'),
                 ('fixture', '', 'clear'), ('fixture', None, 'reuse')]
        entries = [dict(name=f'proxy_{i}', type='http', url=proxy(old))
                   for i, (old, _, _) in enumerate(cases)]
        edits = [(portal._sanitize_outbound_for_client(entry), proxy(new) if new is not None else None)
                 for entry, (_, new, _) in zip(entries, cases)]
        calls = self.exercise('const edits=' + json.dumps(edits) + ';' + """
          const calls=[];
          setRespond((url,init)=>{
            if (url.endsWith('probe') || url.endsWith('manage-outbounds'))
              calls.push(Object.fromEntries(new URLSearchParams(init.body)));
            return reply();
          });
          for (const [entry,replacement] of edits) {
            s.obFillForm(entry);
            if (replacement !== null) {
              els['ob-http-url'].value=replacement;
              els['ob-http-url'].dispatch('input');
              if (replacement.includes(':******@')) els['ob-http-literal'].checked=true;
            }
            await s.obTestForm();
            els['btn-ob-save'].click();
            await tick();
          }
          return calls;
        """)
        self.assertEqual(len(calls), 2 * len(cases))
        self.assertNotIn('fixture', json.dumps(calls))
        data = {'custom_outbounds': entries}
        routes = portal._make_egress_routes(
            data=data, data_lock=threading.RLock(), save_data=lambda: None, unit_suspended=lambda _: False,
            _ob_probe_sem=None, egress_mutate_lock=threading.Lock(), warp_apply_lock=threading.Lock())
        for i, (old, new, mode) in enumerate(cases):
            expected = proxy(new if new is not None else old)
            for params in calls[2*i:2*i+2]:
                self.assertEqual(params['http_auth'], mode)
                body = urlencode(params).encode()
                h = routes()
                h.headers = {'Content-Length': str(len(body))}
                h.rfile = io.BytesIO(body)
                h.is_authenticated = lambda: True
                h.reply_json = lambda code, result: (code, result)
                h._reply_with_egress_apply = lambda payload, kind: (200, payload)
                if 'kind' in params:
                    status, error, target = h._read_ob_probe_params()
                    self.assertIsNone(status, error)
                    self.assertEqual(target[1], expected)
                    self.assertEqual('outbound_name' in params, mode == 'reuse')
                else:
                    status, result = h._ob_manage()
                    self.assertEqual(status, 200, result)
                    self.assertEqual(data['custom_outbounds'][i]['url'], expected)

    def test_toolbar_late_success_and_failure_after_edits_or_invalid_input(self):
        results = self.exercise("""
          const addr=els['ob-probe-addr'], kind=els['ob-probe-kind'], button=els['btn-ob-probe'];
          const state=()=>[els['ob-outbound-ip'].textContent,els['ob-outbound-ip-note'].textContent];
          const mask='http://sample:******@proxy.example:80', results=[];
          for (const change of [
            ()=>{addr.value=''; addr.dispatch('input')},
            ()=>{kind.value='warp'; kind.dispatch('change')},
            ()=>{addr.value=mask; button.click()},
            ()=>s.probeOutbound('http', ''),
            ()=>s.probeOutbound('http', mask)
          ]) {
            for (const fail of [false,true]) {
              kind.value='http';
              let finish, count=0;
              setRespond(()=>{count++;return new Promise((resolve,reject)=>{
                finish=()=>fail ? reject(new Error('old probe')) : resolve(reply());
              })});
              const previous=s.probeOutbound('http','',false,'prior');
              await change();
              const before=state();
              finish();
              await previous;
              results.push({count,before,after:state()});
            }
          }
          return results;
        """)
        self.assertEqual(len(results), 10)
        for result in results:
            self.assertEqual(result['count'], 1)
            self.assertEqual(result['before'][0], '未探测')
            self.assertEqual(result['after'], result['before'])

    def test_toolbar_allows_password_with_star_suffix(self):
        sent = self.exercise("""
          let addr;
          setRespond((url,init)=>{addr=new URLSearchParams(init.body).get('addr');return reply();});
          els['ob-probe-kind'].value='http';
          els['ob-probe-addr'].value='http://sample:new******@proxy.example:80';
          els['btn-ob-probe'].click();
          await tick();
          return addr || '';
        """)
        self.assertEqual(sent, proxy('new******'))
