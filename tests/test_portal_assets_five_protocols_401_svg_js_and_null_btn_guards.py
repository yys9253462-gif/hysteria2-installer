"""回归测试：portal_assets.py 五大协议状态查询与切换按钮的 401 会话过期处理、qr_svg 拦截 javascript: URI 及切换按钮判空守卫。"""

import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_hash_routing import page_model, run_portal_page  # noqa: E402

NODE = shutil.which('node')
STATUS = {
    'reality': 'checkRealityStatus', 'vmess': 'checkVmessStatus', 'vlessenc': 'checkVlessencStatus',
    'anytls': 'checkAnytlsStatus', 'tuic': 'checkTuicStatus',
}


def _load_script() -> str:
    ns = {}
    exec(compile((ROOT / 'portal_assets.py').read_text(encoding='utf-8'), 'portal_assets.py', 'exec'), ns)
    return ns['SCRIPT']


class TestPortalAssetsFiveProtocols401SvgJsAndNullBtnGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = _load_script()

    @unittest.skipUnless(NODE, '需要 node 验证协议状态')
    def test_five_protocol_status_functions_handle_401_block_js_uri_and_guard_null_btn(self):
        """移除开关按钮后渲染合法配置、拒绝无效二维码，再模拟各接口独立过期。"""
        model = page_model()
        model['ids'] = [x for x in model['ids'] if not x.startswith('btn-toggle-')]
        for protocol, fn in STATUS.items():
            with self.subTest(protocol=protocol):
                report = run_portal_page(model, after=r"""
async ({els,sandbox}) => {
  const name=%s, refresh=sandbox[%s], badge=els[name+'-badge'], qr=els[name+'-qr-box'];
  const calls=[];
  let response;
  // 直接模拟底层响应，防止全局 fetch 拦截器掩盖卡片自己的 401 分支。
  sandbox.fetch=async url=>{calls.push(url); return response;};
  const read=async svg=>{
    response=new Response(JSON.stringify({ok:true,installed:true,active:true,
      config:{port:2443,qr_svg:svg}}));
    await refresh();
    return [badge.textContent,qr.innerHTML];
  };
  const good=await read('<svg viewBox="0 0 4 4"><rect width="4" height="4"/></svg>');
  const rejected=[];
  for(const value of ['<svg><use href="javascript:bad"/></svg>',
                      '<svg><foreignObject/></svg>', '<svg onload="bad()"></svg>',
                      '<svg></svg><div>fake</div>', '']) {
    rejected.push(await read(value));
  }
  response=new Response('',{status:401});
  const before=calls.length;
  await refresh();
  await refresh();
  return {good,rejected,title:badge.title,error:badge.textContent,calls:calls.slice(before)};
}
""" % (json.dumps(protocol), json.dumps(fn)))
                self.assertEqual(report['errors'], [])
                result = report['after']
                self.assertIn('运行中', result['good'][0])
                self.assertIn('<svg', result['good'][1])
                self.assertEqual(len(result['rejected']), 5)
                for label, html in result['rejected']:
                    self.assertIn('运行中', label)
                    self.assertEqual(html, '')
                self.assertEqual(result['error'], '● 状态未知（请求失败）')
                self.assertIn('登录已过期', result['title'])
                self.assertEqual(result['calls'], ['/t/' + protocol + '-status'])

    @unittest.skipUnless(NODE, '需要 node 验证协议切换')
    def test_five_protocol_toggle_and_reset_buttons_handle_401(self):
        """各开关和重置按钮独立接收 401，中文提示后停止后续请求并解除忙碌状态。"""
        for name in (*STATUS, 'reset-reality-keys'):
            with self.subTest(action=name):
                report = run_portal_page(page_model(), after=r"""
async ({els,sandbox,alerts,tick}) => {
  const name=%s, reset=name==='reset-reality-keys';
  const btn=els[reset ? 'btn-reset-reality-keys' : 'btn-toggle-'+name];
  const calls=[];
  sandbox.fetch=async (url,opts)=>{
    calls.push([url,opts.method,opts.body]);
    return new Response('',{status:401});
  };
  btn.click();
  await tick();
  if(reset){els['confirm-btn-ok'].click();await tick();}
  await sandbox.checkAnytlsStatus();
  await sandbox.checkTuicStatus();
  return {calls,alerts,disabled:btn.disabled,text:btn.textContent};
}
""" % json.dumps(name))
                self.assertEqual(report['errors'], [])
                result = report['after']
                reset = name == 'reset-reality-keys'
                self.assertEqual(result['calls'], [
                    ['/t/manage-' + ('reality' if reset else name), 'POST', 'action=reset' if reset else 'action=enable']
                ])
                self.assertIn('登录已过期，请刷新页面重新登录', result['alerts'])
                self.assertFalse(result['disabled'])
                self.assertNotEqual(result['text'], '切换中...')

    @unittest.skipUnless(NODE, '需要 node 验证 JS 语法')
    def test_script_syntax_valid_in_node(self):
        """修改后的前端 SCRIPT 必须通过 Node.js 完整语法解析。"""
        probe = 'new Function(' + repr(self.script) + '); console.log("SYNTAX_OK");\n'
        r = subprocess.run([NODE, '-'], input=probe, capture_output=True, text=True, encoding='utf-8', timeout=15)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('SYNTAX_OK', r.stdout)


if __name__ == '__main__':
    unittest.main()
