import unittest,json,importlib.util,threading
from http.server import HTTPServer,BaseHTTPRequestHandler
from unittest.mock import patch
from urllib.error import HTTPError
from pathlib import Path
s=importlib.util.spec_from_file_location('live',Path(__file__).resolve().parents[1] / 'usage-meter-readers-20261007-v1.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def row(event,addr='203.0.113.8:1234',uid='user',time=1,binary=False):
 msg='2026-10-12T00:00:00Z\t\x1b[34mINFO\x1b[0m\t'+event+'\t'+json.dumps({'addr':addr,'id':uid})
 return {'MESSAGE':list(msg.encode()) if binary else msg,'__MONOTONIC_TIMESTAMP':str(time)}
class LiveTests(unittest.TestCase):
 def test_authoritative_core_without_ssh_or_journal(self):
  class Handler(BaseHTTPRequestHandler):
   def do_GET(self):
    self.send_response(200);self.end_headers();self.wfile.write(json.dumps({'revision':'teyir-live-ips-v1','users':{'user':{'connections':2,'ips':['203.0.113.8']}}}).encode())
   def log_message(self,*args):pass
  server=HTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  cfg={'hysteria':{'url':'http://127.0.0.1:'+str(server.server_port),'secret':'test-secret'}}
  def read(path,*args,**kwargs):return json.dumps(cfg if path.name=='usage-meter-config.json' else {'users':{'user':{},'offline':{}}})
  try:
   with patch.object(m.pathlib.Path,'read_text',read),patch.object(m,'cmd',side_effect=AssertionError('must not use journal for authoritative API')):
    result=m.read_live_connections()['users']
   self.assertTrue(result['user']['hysteria_ok']);self.assertEqual(result['user']['hysteria_count'],2)
   self.assertEqual(result['user']['ips'][0]['ip'],'203.0.113.8');self.assertTrue(result['offline']['hysteria_ok']);self.assertEqual(result['offline']['ips'],[])
  finally:server.shutdown();server.server_close();thread.join()
 def test_core_zero_survives_other_users_journal_failure(self):
  from urllib.error import HTTPError
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'}}
  def read(path,*args,**kwargs):return json.dumps(cfg if path.name=='usage-meter-config.json' else {'users':{'offline':{},'active':{}}})
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.urllib.request,'urlopen',side_effect=HTTPError('http://127.0.0.1:19996/online/ips',404,'missing',{},None)),patch.object(m,'read_hysteria_online',return_value={'active':2}),patch.object(m,'cmd',side_effect=ValueError('journal unavailable')):
   result=m.read_live_connections()['users']
  self.assertTrue(result['offline']['hysteria_ok']);self.assertEqual(result['offline']['ips'],[])
  self.assertFalse(result['active']['hysteria_ok'])
 def test_invalid_core_ip_invalidates_entire_snapshot(self):
  import io
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test'}}
  def read(path,*args,**kwargs):return json.dumps(cfg if path.name=='usage-meter-config.json' else {'users':{'good':{},'bad':{}}})
  payload={'revision':'teyir-live-ips-v1','users':{'good':{'connections':1,'ips':['203.0.113.1']},'bad':{'connections':1,'ips':['bad-ip']}}}
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.urllib.request,'urlopen',return_value=io.BytesIO(json.dumps(payload).encode())):
   users=m.read_live_connections()['users']
  for result in users.values():
   self.assertFalse(result['hysteria_ok']);self.assertEqual(result['ips'],[])
 def test_reality_query_failure_invalidates_snapshot(self):
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test'},'reality':{'binary':'/xray','address':'127.0.0.1:19997'}}
  def read(path,*args,**kwargs):
   if path.name=='usage-meter-config.json':return json.dumps(cfg)
   if path.name=='xray.json':return json.dumps({'policy':{'levels':{'0':{'statsUserOnline':True}}}})
   return json.dumps({'users':{'a':{},'b':{}}})
  def command(args):
   if 'statsgetallonlineusers' in args:return json.dumps({'users':['a','b']})
   if '--email=a' in args:return json.dumps({'ips':{'203.0.113.1':1}})
   raise OSError('query failed')
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',side_effect=HTTPError('http://127.0.0.1:19996/online/ips',404,'missing',{},None)),patch.object(m,'read_hysteria_online',return_value={}),patch.object(m,'cmd',side_effect=command):
   users=m.read_live_connections()['users']
  # 第 73 批 #73-10：单户查询失败仅隔离故障用户 b，不得连坐抹除正常用户 a 的在线地址快照。
  self.assertTrue(users['a']['reality_ok'])
  self.assertEqual([item['ip'] for item in users['a']['ips']],['203.0.113.1'])
  self.assertFalse(users['b']['reality_ok'])
  self.assertEqual(users['b']['ips'],[])
  # 全局在线列表接口失败时仍应令全员 reality_ok=False 并清空射线在线地址。
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',side_effect=HTTPError('http://127.0.0.1:19996/online/ips',404,'missing',{},None)),patch.object(m,'read_hysteria_online',return_value={}),patch.object(m,'cmd',side_effect=OSError('allusers failed')):
   users_global=m.read_live_connections()['users']
  for result in users_global.values():
   self.assertFalse(result['reality_ok']);self.assertEqual(result['ips'],[])
 def test_reality_counter_names_resolve_to_user_ids(self):
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'},'reality':{'binary':'/usr/local/bin/xray','address':'127.0.0.1:19997'}}
  def read(path,*args,**kwargs):
   if path.name=='usage-meter-config.json':return json.dumps(cfg)
   if path.name=='xray.json':return json.dumps({'policy':{'levels':{'0':{'statsUserOnline':True}}}})
   return json.dumps({'users':{'active':{}}})
  def command(args):
   if 'statsgetallonlineusers' in args:return json.dumps({'users':['user>>>active>>>online']})
   if 'statsonlineiplist' in args:return json.dumps({'ips':{'203.0.113.12':12345}})
   raise AssertionError(args)
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',side_effect=HTTPError('http://127.0.0.1:19996/online/ips',404,'missing',{},None)),patch.object(m,'read_hysteria_online',return_value={}),patch.object(m,'cmd',side_effect=command):
   result=m.read_live_connections()['users']['active']
  self.assertTrue(result['reality_ok']);self.assertEqual(result['ips'][0]['protocol'],'Reality');self.assertEqual(result['ips'][0]['ip'],'203.0.113.12')
 def test_installed_but_stopped_xray_skips_reality_online_query(self):
  """已装 Xray 但服务未运行时按空闲处理，不查统计接口也不给全员标 reality_ok=False。"""
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'},'reality':{'binary':'/usr/local/bin/xray','address':'127.0.0.1:19997'}}
  def read(path,*args,**kwargs):
   if path.name=='usage-meter-config.json':return json.dumps(cfg)
   if path.name=='xray.json':return json.dumps({'policy':{'levels':{'0':{'statsUserOnline':True}}}})
   return json.dumps({'users':{'u1':{}}})
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=False),patch.object(m.urllib.request,'urlopen',side_effect=HTTPError('http://127.0.0.1:19996/online/ips',404,'missing',{},None)),patch.object(m,'read_hysteria_online',return_value={}),patch.object(m,'cmd',side_effect=AssertionError('Xray 停用时不应调用在线查询')):
   result=m.read_live_connections()['users']['u1']
  self.assertTrue(result['reality_ok'])
  self.assertNotIn('reality_error',result)
 def test_service_running_treats_systemd_errors_as_running(self):
  """systemd 缺失或超时时按在跑处理，符合函数约定并交给后续读取报错。"""
  import subprocess
  for exc in (FileNotFoundError('systemctl'), subprocess.TimeoutExpired(['systemctl'], 5)):
   with self.subTest(exc=type(exc).__name__), patch.object(m.subprocess,'run',side_effect=exc):
    self.assertTrue(m.service_running('xray'))
 def test_long_connection_does_not_expire(self):self.assertEqual(m.parse_events([row('client connected')]),{('user','203.0.113.8'):1})
 def test_core_zero_removes_ghost(self):self.assertEqual(m.confirmed_ips({('user','203.0.113.8'):1},'user',0),[])
 def test_count_mismatch_unknown(self):self.assertIsNone(m.confirmed_ips({},'user',1))
 def test_deduplicate_same_ip(self):self.assertEqual(m.confirmed_ips({('user','203.0.113.8'):2},'user',2),['203.0.113.8'])
 def test_disconnect_removes(self):self.assertEqual(m.parse_events([row('client connected'),row('client disconnected',time=2)]),{})
 def test_reversed_binary_journal(self):self.assertEqual(m.parse_events([row('client disconnected',time=2,binary=True),row('client connected',binary=True)]),{})
 def test_same_ip_multiple_instances(self):self.assertEqual(m.parse_events([row('client connected'),row('client connected',addr='203.0.113.8:5678')]),{('user','203.0.113.8'):2})
 def test_ipv6(self):self.assertEqual(list(m.parse_events([row('client connected',addr='[2001:db8::1]:1234')])),[('user','2001:db8::1')])
 def test_invalid_rejected(self):
  with self.assertRaises(ValueError):m.parse_events([row('client connected',addr='not-ip:1')])
 def test_portless_addresses_of_both_families(self):
  # 不带端口的 IPv6 曾被截成 '2001:db8:'，整台节点的在线快照失败（2026-11-03 修）。
  self.assertEqual(list(m.parse_events([row('client connected',addr='2001:db8::1')])),[('user','2001:db8::1')])
  self.assertEqual(list(m.parse_events([row('client connected',addr='203.0.113.9')])),[('user','203.0.113.9')])
 def test_users_isolated(self):self.assertEqual(len(m.parse_events([row('client connected'),row('client connected',uid='other')])),2)
 def test_structured_logs(self):self.assertEqual(len(m.parse_events([{'MESSAGE':json.dumps({'msg':'client connected','id':'u','addr':'203.0.113.7:1'})}])),1)
 # 2026-11-02 生产实测（东京③）：端口跳跃 / QUIC 迁移后断开事件的源端口与连上时不同，
 # 按 (uid, addr) 配对时旧连接永远不消失，日志连接数 > 核心计数，整台节点判「暂不一致」。
 def test_port_hopping_disconnect_on_other_port_still_closes(self):
  events=[row('client connected',addr='153.37.136.218:7206',time=1),row('client connected',addr='153.37.136.218:7457',time=2),
          row('client disconnected',addr='153.37.136.218:7215',time=3)]
  connections=m.parse_events(events)
  self.assertEqual(m.confirmed_ips(connections,'user',1),['153.37.136.218'])
 def test_disconnect_never_seen_makes_user_unknown(self):
  connections=m.parse_events([row('client connected',addr='203.0.113.8:1',time=1),row('client disconnected',addr='198.51.100.9:2',time=2)])
  self.assertIsNone(m.confirmed_ips(connections,'user',1))
  self.assertEqual(m.confirmed_ips(connections,'user',0),[])
 def test_more_logged_than_core_is_still_unknown(self):
  connections=m.parse_events([row('client connected',addr='203.0.113.8:1',time=1),row('client connected',addr='198.51.100.9:2',time=2)])
  self.assertIsNone(m.confirmed_ips(connections,'user',1))
 def test_other_users_unknown_does_not_leak(self):
  connections=m.parse_events([row('client disconnected',uid='other',addr='198.51.100.9:2',time=1),row('client connected',addr='203.0.113.8:1',time=2)])
  self.assertEqual(m.confirmed_ips(connections,'user',1),['203.0.113.8'])
  self.assertIsNone(m.confirmed_ips(connections,'other',1))
class MappedIpTests(unittest.TestCase):
 """双栈监听报来的 ::ffff:a.b.c.d 还原成 IPv4（2026-11-06 修）。"""
 def test_journal_address_is_unmapped(self):
  self.assertEqual(m._addr_ip('[::ffff:203.0.113.8]:1234'),'203.0.113.8')
  self.assertEqual(m._addr_ip('203.0.113.8:1234'),'203.0.113.8')
  self.assertEqual(m._addr_ip('[2001:db8::1]:1'),'2001:db8::1')
 def test_core_live_ip_is_unmapped(self):
  self.assertEqual(m._norm_ip('::ffff:203.0.113.8'),'203.0.113.8')
 def test_reality_online_ip_is_unmapped(self):
  """双栈监听时 Xray statsonlineiplist 同样报 ::ffff:a.b.c.d，必须与 Hy2 一致还原成 IPv4。"""
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'},'reality':{'binary':'/usr/local/bin/xray','address':'127.0.0.1:19997'}}
  def read(path,*args,**kwargs):
   if path.name=='usage-meter-config.json':return json.dumps(cfg)
   if path.name=='xray.json':return json.dumps({'policy':{'levels':{'0':{'statsUserOnline':True}}}})
   return json.dumps({'users':{'active':{}}})
  def command(args):
   if 'statsgetallonlineusers' in args:return json.dumps({'users':['user>>>active>>>online']})
   if 'statsonlineiplist' in args:return json.dumps({'ips':{'::ffff:203.0.113.12':12345,'2001:db8::9':12346}})
   raise AssertionError(args)
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',side_effect=HTTPError('http://127.0.0.1:19996/online/ips',404,'missing',{},None)),patch.object(m,'read_hysteria_online',return_value={}),patch.object(m,'cmd',side_effect=command):
   result=m.read_live_connections()['users']['active']
  self.assertTrue(result['reality_ok'])
  self.assertEqual([item['ip'] for item in result['ips']],['203.0.113.12','2001:db8::9'])

 def test_go_null_users_and_ips_do_not_invalidate_snapshot(self):
  """Go 序列化空切片或空映射产出 null 时按空集合处理，不拖垮全机在线采集。"""
  import io
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'},'reality':{'binary':'/usr/local/bin/xray','address':'127.0.0.1:19997'}}
  def read(path,*args,**kwargs):
   if path.name=='usage-meter-config.json':return json.dumps(cfg)
   if path.name=='xray.json':return json.dumps({'policy':{'levels':{'0':{'statsUserOnline':True}}}})
   return json.dumps({'users':{'u1':{},'u2':{}}})
  core_payload={'revision':'teyir-live-ips-v1','users':{'u1':{'connections':0,'ips':None}}}
  # 情况一：Reality statsgetallonlineusers 返回 {"users": null}
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',return_value=io.BytesIO(json.dumps(core_payload).encode())),patch.object(m,'cmd',return_value=json.dumps({'users':None})):
   users=m.read_live_connections()['users']
  self.assertTrue(users['u1']['hysteria_ok'])
  self.assertEqual(users['u1']['ips'],[])
  self.assertTrue(users['u1']['reality_ok'])
  self.assertTrue(users['u2']['reality_ok'])
  # 情况二：Reality statsonlineiplist 返回 {"ips": null}
  def command_null_ips(args):
   if 'statsgetallonlineusers' in args:return json.dumps({'users':['u1']})
   if 'statsonlineiplist' in args:return json.dumps({'ips':None})
   raise AssertionError(args)
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',return_value=io.BytesIO(json.dumps(core_payload).encode())),patch.object(m,'cmd',side_effect=command_null_ips):
   users2=m.read_live_connections()['users']
  self.assertTrue(users2['u1']['reality_ok'])
  self.assertEqual(users2['u1']['ips'],[])

 def test_dual_stack_duplicate_ips_are_deduplicated(self):
  """同协议下 IPv4 与 ::ffff:IPv4 同时出现时去重，Reality 保留较新的活跃时间戳。"""
  import io
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'},'reality':{'binary':'/usr/local/bin/xray','address':'127.0.0.1:19997'}}
  def read(path,*args,**kwargs):
   if path.name=='usage-meter-config.json':return json.dumps(cfg)
   if path.name=='xray.json':return json.dumps({'policy':{'levels':{'0':{'statsUserOnline':True}}}})
   return json.dumps({'users':{'u1':{}}})
  core_payload={'revision':'teyir-live-ips-v1','users':{'u1':{'connections':2,'ips':['203.0.113.5','::ffff:203.0.113.5']}}}
  def command_dup(args):
   if 'statsgetallonlineusers' in args:return json.dumps({'users':['u1']})
   if 'statsonlineiplist' in args:return json.dumps({'ips':{'203.0.113.5':100,'::ffff:203.0.113.5':250}})
   raise AssertionError(args)
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.pathlib.Path,'is_file',return_value=True),patch.object(m,'service_running',return_value=True),patch.object(m.urllib.request,'urlopen',return_value=io.BytesIO(json.dumps(core_payload).encode())),patch.object(m,'cmd',side_effect=command_dup):
   ips=m.read_live_connections()['users']['u1']['ips']
  hy2_ips=[item for item in ips if item['protocol']=='Hy2']
  reality_ips=[item for item in ips if item['protocol']=='Reality']
  self.assertEqual([item['ip'] for item in hy2_ips],['203.0.113.5'])
  self.assertEqual(reality_ips,[{'ip':'203.0.113.5','protocol':'Reality','last_seen':250}])

 def test_parse_events_rejects_non_dict_json_fields(self):
  """连接日志负载解析出非对象 JSON 时按约定抛出 ValueError 而非 AttributeError。"""
  with self.assertRaises(ValueError):
   m.parse_events([{'MESSAGE':'2026-10-12T00:00:00Z\tINFO\tclient connected\t[1,2,3]'}])

 def test_live_ips_oversized_response_rejected(self):
  """核心 /online/ips 响应超过 4 MiB 上限时拒收并标记失败。"""
  import io
  cfg={'hysteria':{'url':'http://127.0.0.1:19996','secret':'test-secret'}}
  def read(path,*args,**kwargs):return json.dumps(cfg if path.name=='usage-meter-config.json' else {'users':{'u1':{}}})
  valid_head='{"revision":"teyir-live-ips-v1","users":{"u1":{"connections":0,"ips":[]}},"pad":"'
  oversized=(valid_head + 'x' * (4 * 1024 * 1024 + 64) + '"}').encode()
  with patch.object(m.pathlib.Path,'read_text',read),patch.object(m.urllib.request,'urlopen',return_value=io.BytesIO(oversized)):
   users=m.read_live_connections()['users']
  self.assertFalse(users['u1']['hysteria_ok'])

if __name__=='__main__':unittest.main()
