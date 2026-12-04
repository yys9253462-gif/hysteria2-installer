"""第六十六批十项高危安全与可靠性修复回归测试（门户 2.79）。"""

import copy
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_module(name: str, filename: str):
    """按路径加载仓库内指定模块，避免测试间共享全局状态污染。"""
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_posix_bash():
    """优先查找 GNU Bash，在 Windows 上跳过仅指向 WSL 的 system32/bash.exe。"""
    candidates = []
    if os.name == 'nt':
        candidates.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
    found = shutil.which('bash')
    if found:
        candidates.append(found)
    for path in candidates:
        if not path or not Path(path).is_file():
            continue
        if os.name == 'nt' and 'system32' in path.lower():
            continue
        return path
    return None


def _find_posix_sh():
    """查找可用 POSIX sh，在 Windows 上优先使用 Git 自带 sh.exe。"""
    candidates = []
    if os.name == 'nt':
        candidates.extend([
            r'C:\Program Files\Git\bin\sh.exe',
            r'C:\Program Files\Git\usr\bin\sh.exe',
        ])
    found = shutil.which('sh')
    if found:
        candidates.append(found)
    for path in candidates:
        if path and Path(path).is_file():
            return path
    return _find_posix_bash()


def _to_posix_path(path: Path) -> str:
    """将路径规范化为 POSIX 风格供 Bash/sh 脚本使用。"""
    resolved = str(path.resolve())
    if os.name == 'nt' and len(resolved) >= 2 and resolved[1] == ':':
        return f'/{resolved[0].lower()}{resolved[2:].replace(chr(92), "/")}'
    return resolved.replace('\\', '/')


BASH_BIN = _find_posix_bash()
SH_BIN = _find_posix_sh()


class Batch66SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第六十六批全部 10 项高危修复及版本号校验。"""

    def test_66_1_open_no_redirect_ignores_env_proxy_and_preserves_urlopen_stub(self):
        """#66-1：环回统计请求必须禁用环境代理，防止明文密钥泄露并保留 urlopen 测试桩兼容。"""
        readers = _load_module('readers_b66_1', 'usage-meter-readers-20261007-v1.py')
        captured = []

        class _FakeResp:
            code = 200
            status = 200
            msg = 'OK'

            def info(self):
                return {}

            def read(self, n=-1):
                return b'{}'

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_http_open(handler_self, req):
            captured.append((req.host, req.get_header('Authorization')))
            return _FakeResp()

        env_patch = {
            'http_proxy': 'http://198.51.100.99:8080',
            'HTTP_PROXY': 'http://198.51.100.99:8080',
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            os.environ.pop('no_proxy', None)
            os.environ.pop('NO_PROXY', None)
            with mock.patch.object(urllib.request.HTTPHandler, 'http_open', fake_http_open):
                req = urllib.request.Request(
                    'http://127.0.0.1:9999/traffic',
                    headers={'Authorization': 'FAKE-STATS-SECRET-TEST-ONLY'},
                )
                with readers._open_no_redirect(req, timeout=2) as resp:
                    self.assertEqual(resp.read(), b'{}')

        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0][0], '127.0.0.1:9999', '环回请求不得被环境变量代理劫持到外部主机')
        self.assertEqual(captured[0][1], 'FAKE-STATS-SECRET-TEST-ONLY')

        # 保留单测直接打桩 urllib.request.urlopen 的兼容分支
        stub_calls = []

        def fake_urlopen(req, timeout=4):
            stub_calls.append(req.full_url)
            return io.BytesIO(b'{"alice":{"tx":1,"rx":2}}')

        with mock.patch.object(readers.urllib.request, 'urlopen', side_effect=fake_urlopen):
            res = readers.read_hysteria('http://127.0.0.1:9999', 'FAKE-STATS-SECRET-TEST-ONLY')
        self.assertEqual(res, {'alice': {'tx': 1, 'rx': 2}})
        self.assertEqual(stub_calls, ['http://127.0.0.1:9999/traffic'])

    def test_66_2_apply_sample_decouples_rebaseline_and_purges_same_round_recreated_user(self):
        """#66-2：新用户首轮、瞬断恢复与换纪元不得丢流量；停用复启用重设基线；同轮同名重建必清旧账与旧偏移。"""
        core = _load_module('core_b66_2', 'usage-meter-core-20261007-v1.py')

        # 场景 1：新活跃用户第 1 轮不在计数器，第 2 轮突增 500 MB 必须全额计入且不出假速率
        state = {}
        core.apply_sample(state, 'hysteria', 'ep-1', {}, '2026-12-04T00:00:00Z', active_users={'alice'})
        r2 = core.apply_sample(
            state, 'hysteria', 'ep-1',
            {'alice': {'tx': 300_000_000, 'rx': 200_000_000}},
            '2026-12-04T00:00:05Z',
            active_users={'alice'},
        )
        self.assertEqual(core.total_bytes(state, 'alice'), 500_000_000, '新活跃用户首轮流量不得丢失')
        self.assertNotIn('alice', r2['deltas'], '首次出现不得输出虚假速率尖峰')

        # 场景 2：活跃用户经历一轮空响应后新增 200 MB，必须全额计入且不产生速率尖峰
        core.apply_sample(state, 'hysteria', 'ep-1', {}, '2026-12-04T00:00:10Z', active_users={'alice'})
        r4 = core.apply_sample(
            state, 'hysteria', 'ep-1',
            {'alice': {'tx': 400_000_000, 'rx': 300_000_000}},
            '2026-12-04T00:00:15Z',
            active_users={'alice'},
        )
        self.assertEqual(core.total_bytes(state, 'alice'), 700_000_000, '瞬断空响应恢复后的增量不得丢失')
        self.assertNotIn('alice', r4['deltas'], '非相邻采样恢复轮不得输出虚假速率')

        # 场景 3：服务换纪元后上一轮未出现在计数器的活跃用户必须计入新纪元增量
        core.apply_sample(state, 'hysteria', 'ep-1', {}, '2026-12-04T00:00:20Z', active_users={'alice'})
        core.apply_sample(
            state, 'hysteria', 'ep-2',
            {'alice': {'tx': 50, 'rx': 50}},
            '2026-12-04T00:00:25Z',
            active_users={'alice'},
        )
        self.assertEqual(core.total_bytes(state, 'alice'), 700_000_100, '服务换纪元后活跃用户增量不得丢失')

        # 场景 4：停用用户（含停用期间计数器空响应）不计费，复启用首轮重设基线，次轮恢复计费
        core.apply_sample(state, 'hysteria', 'ep-2', {}, '2026-12-04T00:00:30Z', active_users=set())
        core.apply_sample(
            state, 'hysteria', 'ep-2',
            {'alice': {'tx': 200, 'rx': 100}},
            '2026-12-04T00:00:35Z',
            active_users={'alice'},
        )
        self.assertEqual(core.total_bytes(state, 'alice'), 700_000_100, '停用复启用首轮必须重设基线不追缴')
        core.apply_sample(
            state, 'hysteria', 'ep-2',
            {'alice': {'tx': 230, 'rx': 120}},
            '2026-12-04T00:00:40Z',
            active_users={'alice'},
        )
        self.assertEqual(core.total_bytes(state, 'alice'), 700_000_150)

        # 场景 5：同轮同名删号重建必须清理旧 totals、旧负 adjustments 且跨来源同步待重设基线
        recreate_state = {
            'retired_users': ['bob'],
            'totals': {'bob': {'hysteria': 100, 'reality': 40}},
            'adjustments': {'bob': -100},
            'sources': {
                'hysteria': {
                    'epoch': 'ep-h',
                    'counters': {'bob': {'tx': 100, 'rx': 0}},
                    'sampled_users': ['bob'],
                },
                'reality': {
                    'epoch': 'ep-r',
                    'counters': {'bob': {'tx': 40, 'rx': 0}},
                    'sampled_users': ['bob'],
                },
            },
        }
        core.apply_sample(
            recreate_state, 'hysteria', 'ep-h',
            {'bob': {'tx': 150, 'rx': 0}},
            '2026-12-04T00:01:00Z',
            active_users={'bob'},
        )
        self.assertNotIn('bob', recreate_state['totals'], '同轮同名重建必须清零旧 totals')
        self.assertNotIn('bob', recreate_state['adjustments'], '同轮同名重建必须清除旧负偏移')
        self.assertEqual(core.adjusted_bytes(recreate_state, 'bob'), 0)
        # 多来源次协议（reality）同轮也应只重设基线，绝不追缴删号前流量
        core.apply_sample(
            recreate_state, 'reality', 'ep-r',
            {'bob': {'tx': 90, 'rx': 0}},
            '2026-12-04T00:01:00Z',
            active_users={'bob'},
        )
        self.assertEqual(core.total_bytes(recreate_state, 'bob'), 0)
        # 下一轮产生真实新流量正常计费
        core.apply_sample(
            recreate_state, 'hysteria', 'ep-h',
            {'bob': {'tx': 170, 'rx': 0}},
            '2026-12-04T00:01:05Z',
            active_users={'bob'},
        )
        self.assertEqual(core.adjusted_bytes(recreate_state, 'bob'), 20)

    def test_66_3_parse_events_anchors_console_column_and_unifies_clock_domain(self):
        """#66-3：parse_events 必须锚定第 3 列防日志注入瘫痪与伪造，并在缺失单调时钟时统一按实时墙钟排序。"""
        readers = _load_module('readers_b66_3', 'usage-meter-readers-20261007-v1.py')

        rows = [
            {
                '__MONOTONIC_TIMESTAMP': '10',
                'MESSAGE': '2026-12-04T00:00:00Z\tINFO\tclient connected\t' + json.dumps({'id': 'alice', 'addr': '203.0.113.1:5000'}),
            },
            {
                '__MONOTONIC_TIMESTAMP': '11',
                'MESSAGE': 'client connected\t' + json.dumps({'id': 'bob', 'addr': '203.0.113.2:5001'}),
            },
            {
                '__MONOTONIC_TIMESTAMP': '12',
                'MESSAGE': '2026-12-04T00:00:01Z\tERROR\tHTTP error\tfoo\tclient connected\tnot-json',
            },
            {
                '__MONOTONIC_TIMESTAMP': '13',
                'MESSAGE': '2026-12-04T00:00:02Z\tINFO\tHTTP masquerade\treq\tclient connected\t'
                           + json.dumps({'id': 'victim', 'addr': '198.51.100.9:1234'}),
            },
            {
                '__MONOTONIC_TIMESTAMP': '14',
                'MESSAGE': '2026-12-04T00:00:03Z\tWARN\tmasquerade\t\tclient disconnected\t'
                           + json.dumps({'id': 'alice', 'addr': '198.51.100.8:2222'}),
            },
        ]
        res = readers.parse_events(rows)
        self.assertEqual(res, {('alice', '203.0.113.1'): 1, ('bob', '203.0.113.2'): 1})
        self.assertNotIn(('victim', '198.51.100.9'), res, '伪装正文夹带的连接事件不得被伪造采信')
        self.assertNotIn(('alice', None), res, '伪装正文夹带的断开事件不得污染 unmatched')

        # 真正的第 3 列连接事件若负载 JSON 损坏，必须依然抛出 ValueError
        with self.assertRaises(ValueError):
            readers.parse_events([
                {'__MONOTONIC_TIMESTAMP': '1', 'MESSAGE': '2026-12-04T00:00:00Z\tINFO\tclient connected\tnot-json'}
            ])

        # 混合时钟域：连上行缺单调时钟（实时 1760000000000001），断开行带单调时钟 50000（实时 1760000000000002）
        # 若混比单调与实时，50000 < 1760000000000001 会把断开排在连上前面，污染 unmatched！
        mixed_clock_rows = [
            {
                '__MONOTONIC_TIMESTAMP': '50000',
                '__REALTIME_TIMESTAMP': '1760000000000002',
                'MESSAGE': '2026-12-04T00:00:02Z\tINFO\tclient disconnected\t' + json.dumps({'id': 'u1', 'addr': '203.0.113.7:1234'}),
            },
            {
                '__REALTIME_TIMESTAMP': '1760000000000001',
                'MESSAGE': '2026-12-04T00:00:01Z\tINFO\tclient connected\t' + json.dumps({'id': 'u1', 'addr': '203.0.113.7:1234'}),
            },
        ]
        self.assertEqual(readers.parse_events(mixed_clock_rows), {}, '单调时钟缺失时必须整批统一按实时墙钟排序')

    def test_66_4_read_live_connections_invalidates_stale_core_counts_on_restart_and_error(self):
        """#66-4：服务重启或二次在线读取失败时必须作废旧 core_counts，绝不误报健康零在线。"""
        readers = _load_module('readers_b66_4', 'usage-meter-readers-20261007-v1.py')
        cfg = {'hysteria': {'url': 'http://127.0.0.1:19996', 'secret': 'FAKE-STATS-SECRET-TEST-ONLY'}}
        portal_doc = {'users': {'alice': {}, 'bob': {}}}

        def fake_read_text(path, *args, **kwargs):
            return json.dumps(cfg if path.name == 'usage-meter-config.json' else portal_doc)

        def make_404(*args, **kwargs):
            raise urllib.error.HTTPError('http://127.0.0.1:19996/online/ips', 404, 'missing', {}, None)

        # 场景 1：首次 alice=0, bob=1；随后 alice 连上 3 台设备且服务换纪元触发重启异常
        epoch_a = 'a' * 32
        epoch_b = 'b' * 32
        cmd_seq = iter([
            epoch_a,
            json.dumps({
                '__MONOTONIC_TIMESTAMP': '1',
                'MESSAGE': '2026-12-04T00:00:00Z\tINFO\tclient connected\t' + json.dumps({'id': 'bob', 'addr': '203.0.113.3:1'}),
            }),
            epoch_b,
        ])
        online_seq = iter([{'alice': 0, 'bob': 1}, {'alice': 3, 'bob': 1}])

        with mock.patch.object(readers.pathlib.Path, 'read_text', fake_read_text), \
             mock.patch.object(readers.urllib.request, 'urlopen', side_effect=make_404), \
             mock.patch.object(readers, 'read_hysteria_online', side_effect=lambda *a: next(online_seq)), \
             mock.patch.object(readers, 'cmd', side_effect=lambda args: next(cmd_seq)):
            users = readers.read_live_connections()['users']

        self.assertFalse(users['alice']['hysteria_ok'], '服务换纪元后不得沿用过期 core_counts 误报 alice 健康零在线')
        self.assertFalse(users['alice']['ok'])
        self.assertFalse(users['bob']['hysteria_ok'])
        self.assertFalse(users['bob']['ok'])

        # 场景 2：二次 read_hysteria_online 抛 OSError，同样必须对全员严格宁拒勿放
        cmd_seq2 = iter([
            epoch_a,
            json.dumps({
                '__MONOTONIC_TIMESTAMP': '1',
                'MESSAGE': '2026-12-04T00:00:00Z\tINFO\tclient connected\t' + json.dumps({'id': 'bob', 'addr': '203.0.113.3:1'}),
            }),
        ])
        online_calls = {'n': 0}

        def online_second_fail(*args):
            online_calls['n'] += 1
            if online_calls['n'] == 1:
                return {'alice': 0, 'bob': 1}
            raise OSError('loopback stats connection reset')

        with mock.patch.object(readers.pathlib.Path, 'read_text', fake_read_text), \
             mock.patch.object(readers.urllib.request, 'urlopen', side_effect=make_404), \
             mock.patch.object(readers, 'read_hysteria_online', side_effect=online_second_fail), \
             mock.patch.object(readers, 'cmd', side_effect=lambda args: next(cmd_seq2)):
            users2 = readers.read_live_connections()['users']

        self.assertFalse(users2['alice']['hysteria_ok'], '二次读取失败后不得沿用首次 0 在线放行')
        self.assertFalse(users2['alice']['ok'])
        self.assertFalse(users2['bob']['hysteria_ok'])

        # 场景 3：同纪元确认零在线兜底路径必须同步剥离 out['ips'] 中的 Hy2 旧项（核查源码与行为）
        src = (ROOT / 'usage-meter-readers-20261007-v1.py').read_text(encoding='utf-8')
        except_block = src[src.index('except Exception as exc:'):src.index('# Reality 若已启用核心在线统计')]
        self.assertGreaterEqual(
            except_block.count("out['ips']=[ip for ip in out['ips'] if ip['protocol']!='Hy2']"),
            2,
            '零在线兜底与失败分支均必须剥离 Hy2 残留地址项',
        )

    def test_66_5_runtime_filters_control_char_uids_and_preserves_ledger_atomicity(self):
        """#66-5：计量运行时须隔离含控制字符脏用户键防拖死全节点，并保留正常用户损坏账本整批拒绝语义。"""
        rt = _load_module('runtime_b66_5', 'usage-meter-runtime-20261007-v1.py')

        # 场景 1：启用态挂载 user_allowed，users 表混入含换行/空字节/DEL 控制字符脏键
        data = {
            'users': {
                'alice': {'used_bytes': 0, 'status': 'active'},
                'bad\nuid': {'used_bytes': 0, 'status': 'active'},
                'bad\x00uid': {'used_bytes': 0, 'status': 'disabled'},
                'bad\x7fuid': {'used_bytes': 0, 'status': 'active'},
            },
        }
        counters = {'alice': {'tx': 100, 'rx': 50}}
        meter = rt.PortalMeter(
            data,
            threading.RLock(),
            lambda: None,
            {'hysteria': {'url': 'http://127.0.0.1:19996', 'secret': 'FAKE-STATS-SECRET-TEST-ONLY'}},
            read=lambda src, cfg: copy.deepcopy(counters),
            epoch=lambda svc: 'ep-1',
        )
        meter.user_allowed = lambda user: user.get('status') == 'active'
        meter.poll()
        self.assertNotIn('hysteria', meter.failed_sources, '脏控制字符键不得令整机计量失败')
        self.assertEqual(data['usage_meter']['registered_users'], ['alice'])
        counters['alice'] = {'tx': 220, 'rx': 130}
        meter.poll()
        self.assertNotIn('hysteria', meter.failed_sources)
        self.assertEqual(data['users']['alice']['used_bytes'], 200)
        self.assertIsNone(rt._measurement_total(data['usage_meter'], ['hysteria'], 'bad\nuid'))

        # 场景 2：未挂载 user_allowed 且含控制字符脏键时，adjusted 预校验同样隔离脏键
        data2 = {
            'users': {
                'bob': {'used_bytes': 0},
                'dirty\tkey': {'used_bytes': 0},
            },
        }
        counters2 = {'bob': {'tx': 10, 'rx': 20}}
        meter2 = rt.PortalMeter(
            data2,
            threading.RLock(),
            lambda: None,
            {'hysteria': {'url': 'http://127.0.0.1:19996', 'secret': 'FAKE-STATS-SECRET-TEST-ONLY'}},
            read=lambda src, cfg: copy.deepcopy(counters2),
            epoch=lambda svc: 'ep-2',
        )
        meter2.poll()
        counters2['bob'] = {'tx': 40, 'rx': 50}
        meter2.poll()
        self.assertNotIn('hysteria', meter2.failed_sources)
        self.assertEqual(data2['users']['bob']['used_bytes'], 60)

        # 场景 3：正常用户损坏账本（负偏移致 adjusted < 0）必须保持整批拒绝语义
        data2['usage_meter']['adjustments'] = {'bob': -9999}
        counters2['bob'] = {'tx': 50, 'rx': 50}
        meter2.poll()
        self.assertIn('hysteria', meter2.failed_sources, '正常用户账本损坏仍必须整批拒绝')

    def test_66_6_xray_iplimit_routing_ready_and_strict_online_bool(self):
        """#66-6：iplimit_routing_ready 与 add_iplimit_routing 不变量对齐；enable_reality_online 严格判断 is True。"""
        xcfg = _load_module('xcfg_b66_6', 'usage-meter-xray-config-20261007-v1.py')
        api_rule = copy.deepcopy(xcfg.API_RULE)

        bad_repairable = [
            (
                '黑洞占首位且重复',
                {
                    'api': {'tag': 'usage-meter-api', 'services': ['StatsService', 'RoutingService']},
                    'inbounds': [],
                    'outbounds': [
                        {'protocol': 'blackhole', 'tag': xcfg.IPLIMIT_OUTBOUND_TAG},
                        {'protocol': 'blackhole', 'tag': xcfg.IPLIMIT_OUTBOUND_TAG},
                    ],
                    'routing': {'rules': [copy.deepcopy(api_rule)]},
                },
            ),
            (
                '首位为非字典脏项',
                {
                    'api': {'tag': 'usage-meter-api', 'services': ['StatsService', 'RoutingService']},
                    'inbounds': [],
                    'outbounds': [None, {'protocol': 'blackhole', 'tag': xcfg.IPLIMIT_OUTBOUND_TAG}],
                    'routing': {'rules': [copy.deepcopy(api_rule)]},
                },
            ),
            (
                '同名自由出站遮蔽黑洞',
                {
                    'api': {'tag': 'usage-meter-api', 'services': ['StatsService', 'RoutingService']},
                    'inbounds': [],
                    'outbounds': [
                        {'protocol': 'freedom', 'tag': 'direct'},
                        {'protocol': 'freedom', 'tag': xcfg.IPLIMIT_OUTBOUND_TAG},
                        {'protocol': 'blackhole', 'tag': xcfg.IPLIMIT_OUTBOUND_TAG},
                    ],
                    'routing': {'rules': [copy.deepcopy(api_rule)]},
                },
            ),
        ]

        with tempfile.TemporaryDirectory() as td:
            for label, cfg in bad_repairable:
                with self.subTest(case=label):
                    self.assertFalse(xcfg.iplimit_routing_ready(cfg), f'{label} 不得误判为已就绪')
                    cfg_path = Path(td) / f'{abs(hash(label))}.json'
                    cfg_path.write_text(json.dumps(cfg), encoding='utf-8')
                    with mock.patch.object(xcfg.subprocess, 'run',
                                           return_value=subprocess.CompletedProcess([], 0)):
                        res1 = xcfg.enable_iplimit_routing(str(cfg_path), '/usr/local/bin/xray', '127.0.0.1:19997')
                        self.assertTrue(res1['changed'])
                        repaired = json.loads(cfg_path.read_text(encoding='utf-8'))
                        self.assertTrue(xcfg.iplimit_routing_ready(repaired))
                        self.assertNotEqual(repaired['outbounds'][0].get('tag'), xcfg.IPLIMIT_OUTBOUND_TAG)
                        res2 = xcfg.enable_iplimit_routing(str(cfg_path), '/usr/local/bin/xray', '127.0.0.1:19997')
                        self.assertFalse(res2['changed'])

            # 第 4 组：api.tag 非 usage-meter-api 必须判为未就绪，且 enable_iplimit_routing 抛 ValueError
            wrong_api_cfg = {
                'api': {'tag': 'other-api', 'services': ['StatsService', 'RoutingService']},
                'inbounds': [],
                'outbounds': [
                    {'protocol': 'freedom', 'tag': 'direct'},
                    {'protocol': 'blackhole', 'tag': xcfg.IPLIMIT_OUTBOUND_TAG},
                ],
                'routing': {'rules': [copy.deepcopy(api_rule)]},
            }
            self.assertFalse(xcfg.iplimit_routing_ready(wrong_api_cfg))
            wrong_path = Path(td) / 'wrong_api.json'
            wrong_path.write_text(json.dumps(wrong_api_cfg), encoding='utf-8')
            with self.assertRaises(ValueError):
                xcfg.enable_iplimit_routing(str(wrong_path), '/usr/local/bin/xray', '127.0.0.1:19997')

            # enable_reality_online 必须将非布尔真值（如字符串 "false"、整数 1）视为需修复写盘
            for bad_bool in ('false', 1):
                with self.subTest(bad_bool=bad_bool):
                    online_path = Path(td) / f'online_{type(bad_bool).__name__}.json'
                    online_path.write_text(json.dumps({
                        'policy': {'levels': {'0': {'statsUserOnline': bad_bool}}},
                        'inbounds': [],
                    }), encoding='utf-8')
                    with mock.patch.object(xcfg.subprocess, 'run',
                                           return_value=subprocess.CompletedProcess([], 0)):
                        out = xcfg.enable_reality_online(str(online_path), '/usr/local/bin/xray', '127.0.0.1:19997')
                    self.assertTrue(out['changed'], f'statsUserOnline={bad_bool!r} 必须判定为需要修复')
                    saved = json.loads(online_path.read_text(encoding='utf-8'))
                    self.assertIs(saved['policy']['levels']['0']['statsUserOnline'], True)

    @unittest.skipUnless(BASH_BIN, '需要可用 Bash 运行 awgctl.sh 真实行为验证')
    def test_66_7_awgctl_postdown_resilient_and_postup_idempotent_drop_order(self):
        """#66-7：PostDown 遇缺失规则不得在 set -e 下中止清理，PostUp 须幂等且 5 条 DROP 恒顶置在 ACCEPT 之上。"""
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            awg_src = (ROOT / 'awgctl.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
            lib_path = t / 'awgctl-lib.sh'
            lib_path.write_bytes(awg_src[:awg_src.rfind('\nmain "$@"')].encode('utf-8'))

            script = f'''
set -euo pipefail
source "{_to_posix_path(lib_path)}"
AWG_DIR="{_to_posix_path(t / 'awg')}"
AWG_LINK="awg0"
AWG_SUBNET="10.66.66"
AWG_CONFIG="$AWG_DIR/awg0.conf"
AWG_META_FILE="$AWG_DIR/awg_meta.json"
AWG_PEERS_FILE="$AWG_DIR/awg_peers.json"
mkdir -p "$AWG_DIR"
meta_get() {{
    case "$1" in
        line) echo "3" ;;
        port) echo "52341" ;;
        Jc) echo "5" ;;
        Jmin) echo "8" ;;
        Jmax) echo "80" ;;
        S1) echo "23" ;;
        S2) echo "41" ;;
        S3) echo "37" ;;
        S4) echo "20" ;;
        H1) echo "100000" ;;
        H2) echo "200000" ;;
        H3) echo "300000" ;;
        H4) echo "400000" ;;
        server_private_key) echo "FAKE-SERVER-PRIV-TEST-ONLY" ;;
        HeaderProtectionKey) echo "FAKE-HPKEY-TEST-ONLY" ;;
        *) echo "" ;;
    esac
}}
require_jq() {{ :; }}
render_server_config
POST_UP="$(sed -n 's/^PostUp = //p' "$AWG_CONFIG")"
POST_DOWN="$(sed -n 's/^PostDown = //p' "$AWG_CONFIG")"
[[ -n "$POST_UP" && -n "$POST_DOWN" ]]

# 用内存数组完整模拟 iptables FORWARD、INPUT 与 nat POSTROUTING 规则链
declare -a FWD_RULES=()
declare -a IN_RULES=()
declare -a NAT_RULES=()
sysctl() {{ :; }}
iptables() {{
    local tbl="filter" op="" chain="" rule="" i
    if [[ "${{1:-}}" == "-t" ]]; then tbl="$2"; shift 2; fi
    op="$1"; chain="$2"; shift 2
    rule="$*"
    if [[ "$tbl" == "filter" && "$chain" == "FORWARD" ]]; then
        case "$op" in
            -C)
                for r in "${{FWD_RULES[@]}}"; do [[ "$r" == "$rule" ]] && return 0; done
                return 1 ;;
            -I)
                FWD_RULES=("$rule" "${{FWD_RULES[@]}}")
                return 0 ;;
            -A)
                FWD_RULES+=("$rule")
                return 0 ;;
            -D)
                for i in "${{!FWD_RULES[@]}}"; do
                    if [[ "${{FWD_RULES[$i]}}" == "$rule" ]]; then
                        unset 'FWD_RULES[i]'
                        FWD_RULES=("${{FWD_RULES[@]}}")
                        return 0
                    fi
                done
                return 1 ;;
        esac
    elif [[ "$tbl" == "filter" && "$chain" == "INPUT" ]]; then
        case "$op" in
            -C)
                for r in "${{IN_RULES[@]}}"; do [[ "$r" == "$rule" ]] && return 0; done
                return 1 ;;
            -I)
                IN_RULES=("$rule" "${{IN_RULES[@]}}")
                return 0 ;;
            -A)
                IN_RULES+=("$rule")
                return 0 ;;
            -D)
                for i in "${{!IN_RULES[@]}}"; do
                    if [[ "${{IN_RULES[$i]}}" == "$rule" ]]; then
                        unset 'IN_RULES[i]'
                        IN_RULES=("${{IN_RULES[@]}}")
                        return 0
                    fi
                done
                return 1 ;;
        esac
    elif [[ "$tbl" == "nat" && "$chain" == "POSTROUTING" ]]; then
        case "$op" in
            -C)
                for r in "${{NAT_RULES[@]}}"; do [[ "$r" == "$rule" ]] && return 0; done
                return 1 ;;
            -A)
                NAT_RULES+=("$rule")
                return 0 ;;
            -D)
                for i in "${{!NAT_RULES[@]}}"; do
                    if [[ "${{NAT_RULES[$i]}}" == "$rule" ]]; then
                        unset 'NAT_RULES[i]'
                        NAT_RULES=("${{NAT_RULES[@]}}")
                        return 0
                    fi
                done
                return 1 ;;
        esac
    fi
    return 1
}}

# 1. 连续两次执行 PostUp：零重复，且 8 条 DROP（含原 5 条）索引均严格小于 -i awg0 -j ACCEPT
eval "$POST_UP"
eval "$POST_UP"
[[ "${{#FWD_RULES[@]}}" -eq 10 ]] || {{ echo "FWD_COUNT=${{#FWD_RULES[@]}}"; exit 11; }}
[[ "${{#IN_RULES[@]}}" -eq 1 ]] || {{ echo "IN_COUNT=${{#IN_RULES[@]}}"; exit 19; }}
[[ "${{#NAT_RULES[@]}}" -eq 1 ]] || {{ echo "NAT_COUNT=${{#NAT_RULES[@]}}"; exit 12; }}

accept_idx=-1
for i in "${{!FWD_RULES[@]}}"; do
    [[ "${{FWD_RULES[$i]}}" == "-i awg0 -j ACCEPT" ]] && accept_idx=$i
done
[[ "$accept_idx" -ge 8 ]] || {{ echo "ACCEPT_IDX_TOO_HIGH=$accept_idx"; exit 13; }}
for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
    found_idx=-1
    for i in "${{!FWD_RULES[@]}}"; do
        [[ "${{FWD_RULES[$i]}}" == "-i awg0 ! -o awg0 -d ${{cidr}} -j DROP" ]] && found_idx=$i
    done
    [[ "$found_idx" -ge 0 && "$found_idx" -lt "$accept_idx" ]] || {{ echo "DROP_ORDER_FAIL=$cidr:$found_idx:$accept_idx"; exit 14; }}
done

# 2. 模拟 ACCEPT 丢失但 DROP 仍在时再跑 PostUp：DROP 仍须顶置在 ACCEPT 之上且不重复
iptables -D FORWARD -i awg0 -j ACCEPT
eval "$POST_UP"
[[ "${{#FWD_RULES[@]}}" -eq 10 ]] || {{ echo "FWD_RECOVER_COUNT=${{#FWD_RULES[@]}}"; exit 15; }}
accept_idx=-1
for i in "${{!FWD_RULES[@]}}"; do
    [[ "${{FWD_RULES[$i]}}" == "-i awg0 -j ACCEPT" ]] && accept_idx=$i
done
for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
    found_idx=-1
    for i in "${{!FWD_RULES[@]}}"; do
        [[ "${{FWD_RULES[$i]}}" == "-i awg0 ! -o awg0 -d ${{cidr}} -j DROP" ]] && found_idx=$i
    done
    [[ "$found_idx" -ge 0 && "$found_idx" -lt "$accept_idx" ]] || {{ echo "DROP_RECOVER_FAIL=$cidr:$found_idx:$accept_idx"; exit 16; }}
done

# 3. 模拟首条 ACCEPT 已缺失且存在重复 MASQUERADE，在 set -e 下执行 PostDown 必须净零清完全部规则
iptables -D FORWARD -i awg0 -j ACCEPT
NAT_RULES+=("${{NAT_RULES[0]}}")
eval "$POST_DOWN"
[[ "${{#FWD_RULES[@]}}" -eq 0 ]] || {{ echo "FWD_LEAK=${{#FWD_RULES[@]}}"; exit 17; }}
[[ "${{#IN_RULES[@]}}" -eq 0 ]] || {{ echo "IN_LEAK=${{#IN_RULES[@]}}"; exit 20; }}
[[ "${{#NAT_RULES[@]}}" -eq 0 ]] || {{ echo "NAT_LEAK=${{#NAT_RULES[@]}}"; exit 18; }}
echo "POST_HOOKS_OK"
'''
            res = subprocess.run(
                [BASH_BIN, '-c', script],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=25,
            )
            self.assertEqual(res.returncode, 0, res.stdout + '\n' + res.stderr)
            self.assertIn('POST_HOOKS_OK', res.stdout)

    @unittest.skipUnless(BASH_BIN, '需要可用 Bash 运行 awgctl.sh 真实事务回滚验证')
    def test_66_8_awg_transaction_restore_handles_real_systemd_empty_output_and_dir_order(self):
        """#66-8：真实 systemd 未安装单元输出空串且有版本文件时，事务回滚须返回 0 并彻底清零目录与服务。"""
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            awg_src = (ROOT / 'awgctl.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
            lib_path = t / 'awgctl-lib.sh'
            lib_path.write_bytes(awg_src[:awg_src.rfind('\nmain "$@"')].encode('utf-8'))

            script = f'''
set -euo pipefail
source "{_to_posix_path(lib_path)}"
ROOT="{_to_posix_path(t)}"
AWG_DIR="$ROOT/etc/amnezia/amneziawg"
AWG_LINK="awg0"
AWG_CONFIG="$AWG_DIR/awg0.conf"
AWG_META_FILE="$AWG_DIR/awg_meta.json"
AWG_PEERS_FILE="$AWG_DIR/awg_peers.json"
AWG_SERVICE="$ROOT/etc/systemd/system/amneziawg-server.service"
AWG_VERSION_FILE="$AWG_DIR/binaries.VERSION"
AWG_GO_BIN="$ROOT/usr/local/bin/amneziawg-go"
AWG_BIN="$ROOT/usr/local/bin/awg"
AWG_QUICK_BIN="$ROOT/usr/local/bin/awg-quick"
AWG_SERVICE_NAME="amneziawg-server"
AWG_TRANSACTION_DIR=""
mkdir -p "$(dirname "$AWG_SERVICE")" "$(dirname "$AWG_BIN")"

STATE_ACTIVE="inactive"
STATE_ENABLED=""
LOG="$ROOT/sys.log"
systemctl() {{
    echo "$*" >> "$LOG"
    case "$*" in
        "is-active $AWG_SERVICE_NAME")
            printf '%s' "$STATE_ACTIVE"
            [[ "$STATE_ACTIVE" == "active" ]] && return 0 || return 3 ;;
        "is-enabled $AWG_SERVICE_NAME")
            if [[ ! -e "$AWG_SERVICE" ]]; then
                # 真实 Debian/Ubuntu systemd：单元缺失时报错走 stderr，stdout 为空串，返回码 1
                echo "Failed to get unit file state: No such file or directory" >&2
                return 1
            fi
            printf '%s' "$STATE_ENABLED"
            [[ "$STATE_ENABLED" == "enabled" ]] && return 0 || return 1 ;;
        "enable $AWG_SERVICE_NAME")
            [[ -e "$AWG_SERVICE" ]] || return 1
            STATE_ENABLED="enabled" ;;
        "disable $AWG_SERVICE_NAME")
            [[ -e "$AWG_SERVICE" ]] || return 1
            STATE_ENABLED="disabled" ;;
        "start $AWG_SERVICE_NAME"|"restart $AWG_SERVICE_NAME")
            [[ -e "$AWG_SERVICE" ]] || return 5
            STATE_ACTIVE="active" ;;
        "stop $AWG_SERVICE_NAME")
            [[ -e "$AWG_SERVICE" ]] || return 5
            STATE_ACTIVE="inactive" ;;
        "daemon-reload")
            return 0 ;;
    esac
}}

# 场景 1：完整首次安装快照 -> 写出目录/版本文件/单元并启服 -> 失败回滚
awg_transaction_snapshot
[[ "$(sed -n '2p' "$AWG_TRANSACTION_DIR/service-state")" == "not-found" ]]
mkdir -p "$AWG_DIR"
printf 'awg3\n' > "$AWG_VERSION_FILE"
printf 'unit\n' > "$AWG_SERVICE"
systemctl daemon-reload
systemctl enable "$AWG_SERVICE_NAME"
systemctl start "$AWG_SERVICE_NAME"
TX_SAVED="$AWG_TRANSACTION_DIR"
awg_transaction_restore
[[ "$STATE_ACTIVE" == "inactive" && "$STATE_ENABLED" == "disabled" ]]
[[ ! -e "$AWG_SERVICE" ]]
[[ ! -e "$AWG_VERSION_FILE" ]]
[[ ! -e "$AWG_DIR" ]] || {{ echo "AWG_DIR_REMAINED"; exit 21; }}
[[ ! -e "$TX_SAVED" ]]

# 场景 2：历史/手工快照中第 2 行直接为空串 ""（无 3.present），回滚同样返回 0 且净零清理
mkdir -p "$AWG_DIR" "$ROOT/tx2"
printf 'inactive\n\n' > "$ROOT/tx2/service-state"
printf 'awg3\n' > "$AWG_VERSION_FILE"
printf 'unit\n' > "$AWG_SERVICE"
STATE_ACTIVE="active"
STATE_ENABLED="enabled"
AWG_TRANSACTION_DIR="$ROOT/tx2"
awg_transaction_restore
[[ "$STATE_ACTIVE" == "inactive" && "$STATE_ENABLED" == "disabled" ]]
[[ ! -e "$AWG_SERVICE" && ! -e "$AWG_VERSION_FILE" && ! -e "$AWG_DIR" && ! -e "$ROOT/tx2" ]]
echo "TX_RESTORE_OK"
'''
            res = subprocess.run(
                [BASH_BIN, '-c', script],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=25,
            )
            self.assertEqual(res.returncode, 0, res.stdout + '\n' + res.stderr)
            self.assertIn('TX_RESTORE_OK', res.stdout)

    @unittest.skipUnless(SH_BIN, '需要可用 POSIX sh 运行 alpine2debian.sh mk_partnode 行为验证')
    def test_66_9_alpine2debian_mk_partnode_reloads_first_and_delays_sysdev_lookup(self):
        """#66-9：mk_partnode 不得在重载前短路返回，须在重载后求值 _sysdev 并容错 cat 失败。"""
        a2d = (ROOT / 'alpine2debian.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
        m = re.search(r'mk_partnode\(\)\s*\{.*?\n    \}', a2d, re.S)
        self.assertIsNotNone(m, '未在 alpine2debian.sh 中找到 mk_partnode')
        mk_body = m.group(0)

        # 断言静态先后顺序：partprobe 与 blockdev 均出现在首次 [ -b "$_node" ] 返回之前，_sysdev 求值出现在 sleep 1 之后
        first_return_b = mk_body.index('[ -b "$_node" ] && return 0')
        self.assertLess(mk_body.index('partprobe "$_disk"'), first_return_b, 'partprobe 必须在 [ -b "$_node" ] 短路之前执行')
        self.assertLess(mk_body.index('blockdev --rereadpt "$_disk"'), first_return_b, 'blockdev --rereadpt 必须在返回之前执行')
        self.assertLess(mk_body.index('sleep 1'), mk_body.index('_sysdev='), '_sysdev 必须在重载与 sleep 1 之后再求值')
        self.assertIn('cat "$_sysdev" 2>/dev/null || true', mk_body, 'cat "$_sysdev" 必须补充 || true 防止 set -e 崩溃')

        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            sys_block = t / 'sys_block'
            sys_block.mkdir()
            # 场景 1：新盘节点尚不存在，partprobe 桩运行后才在 sysfs 产生 vda1/dev -> 必须命中 vda1/dev 而非提前求值成 vdap1/dev
            script_new = f'''
set -eu
SYS_CLASS_BLOCK="{_to_posix_path(sys_block)}"
CALLS="{_to_posix_path(t / 'calls.log')}"
partprobe() {{
    echo "PARTPROBE:$1" >> "$CALLS"
    mkdir -p "$SYS_CLASS_BLOCK/vda1"
    printf '253:1\n' > "$SYS_CLASS_BLOCK/vda1/dev"
}}
blockdev() {{ echo "BLOCKDEV:$*" >> "$CALLS"; }}
partx() {{ echo "PARTX:$*" >> "$CALLS"; }}
mdev() {{ echo "MDEV:$*" >> "$CALLS"; }}
sleep() {{ echo "SLEEP:$1" >> "$CALLS"; }}
mknod() {{ echo "MKNOD:$*" >> "$CALLS"; return 1; }}
busybox() {{ echo "BUSYBOX:$*" >> "$CALLS"; return 1; }}
{mk_body}
mk_partnode "{_to_posix_path(t / 'vda1_missing')}" "/dev/vda" 1 || true
cat "$CALLS"
'''
            res1 = subprocess.run(
                [SH_BIN, '-c', script_new],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20,
            )
            self.assertEqual(res1.returncode, 0, res1.stdout + '\n' + res1.stderr)
            self.assertIn('PARTPROBE:/dev/vda', res1.stdout)
            self.assertIn('BLOCKDEV:--rereadpt /dev/vda', res1.stdout)
            self.assertIn('PARTX:-u /dev/vda', res1.stdout)
            self.assertIn('MKNOD:', res1.stdout, '重载后生成的 vda1/dev 应被准确读出并触发 mknod')
            self.assertIn(' b 253 1', res1.stdout)

            # 场景 2：在 set -eu 下 cat "$_sysdev" 返回失败（例如权限或瞬时消失），不得崩溃退出
            script_cat_fail = f'''
set -eu
SYS_CLASS_BLOCK="{_to_posix_path(sys_block)}"
partprobe() {{ :; }}
blockdev() {{ :; }}
partx() {{ :; }}
mdev() {{ :; }}
sleep() {{ :; }}
cat() {{ return 1; }}
awk() {{ return 1; }}
{mk_body}
if mk_partnode "{_to_posix_path(t / 'vda1_missing2')}" "/dev/vda" 1; then
    echo "UNEXPECTED_OK"
    exit 9
fi
echo "CONTROLLED_FAIL_OK"
'''
            res2 = subprocess.run(
                [SH_BIN, '-c', script_cat_fail],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20,
            )
            self.assertEqual(res2.returncode, 0, res2.stdout + '\n' + res2.stderr)
            self.assertIn('CONTROLLED_FAIL_OK', res2.stdout)

    @unittest.skipUnless(SH_BIN, '需要可用 POSIX sh 运行 reinstall-debian13.sh 清盘逻辑验证')
    def test_66_10_reinstall_releases_before_wipe_aborts_on_busy_and_cleans_iso_subpart(self):
        """#66-10：活跃挂载盘卸载失败时绝不调用 wipe_disk 并立刻 die 中止；仅分区含 iso9660 时正常触发清盘。"""
        rd13 = (ROOT / 'reinstall-debian13.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
        start = rd13.index('if [ "$CHECK_ONLY" != "1" ] && [ "$DRY_RUN" != "1" ]; then')
        end = rd13.index('# ── 第 6 步：下载并执行 InstallNET', start)
        clean_block = rd13[start:end]

        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            # 场景 1：活跃挂载盘持续被挂载且未指定 --force-rescue-disk -> 绝不 wipe_disk、绝不 umount -l、必须非零 die
            script_busy = f'''
set -eu
LOG="{_to_posix_path(t / 'busy.log')}"
CHECK_ONLY=0; DRY_RUN=0; FORCE_RESCUE=0
DISK="/dev/vda"; _mounted_suspicious=1; _sig=""; _iso_signature=0
info() {{ echo "INFO:$*" >> "$LOG"; }}
warn() {{ echo "WARN:$*" >> "$LOG"; }}
ok()   {{ echo "OK:$*" >> "$LOG"; }}
die()  {{ echo "DIE:$*" >> "$LOG"; exit 42; }}
sleep() {{ :; }}
release_disk() {{ echo "RELEASE:$1" >> "$LOG"; }}
disk_mounts()  {{ echo "/mnt/busy"; }}
disk_devices() {{ echo "$1"; }}
wipe_disk()    {{ echo "WIPE:$1" >> "$LOG"; }}
umount()       {{ echo "UMOUNT:$*" >> "$LOG"; }}
{clean_block}
echo "SHOULD_NOT_REACH"
'''
            res_busy = subprocess.run(
                [SH_BIN, '-c', script_busy],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20,
            )
            busy_log = (t / 'busy.log').read_text(encoding='utf-8')
            self.assertEqual(res_busy.returncode, 42, f'活跃挂载盘卸载失败必须调用 die 中止，log=\n{busy_log}')
            self.assertNotIn('WIPE:', busy_log, '挂载未清空前绝不得调用 wipe_disk')
            self.assertNotIn('UMOUNT:-l', busy_log, '未指定强制参数时绝不得延迟卸载放行')
            self.assertIn('DIE:', busy_log)

            # 场景 2：第 2 轮卸载成功清空挂载 -> 仅在确认清空后才调用 wipe_disk，退出码 0
            cnt_file = t / 'cnt'
            cnt_file.write_text('0', encoding='utf-8')
            script_clear = f'''
set -eu
LOG="{_to_posix_path(t / 'clear.log')}"
CNT="{_to_posix_path(cnt_file)}"
CHECK_ONLY=0; DRY_RUN=0; FORCE_RESCUE=0
DISK="/dev/vda"; _mounted_suspicious=1; _sig=""; _iso_signature=0
info() {{ :; }}; warn() {{ :; }}; ok() {{ echo "OK" >> "$LOG"; }}
die()  {{ echo "DIE:$*" >> "$LOG"; exit 42; }}
sleep() {{ :; }}
release_disk() {{
    n=$(cat "$CNT"); n=$((n + 1)); printf '%s' "$n" > "$CNT"
    echo "RELEASE:$n" >> "$LOG"
}}
disk_mounts() {{
    n=$(cat "$CNT")
    [ "$n" -lt 2 ] && echo "/mnt/busy" || true
}}
disk_devices() {{ echo "$1"; }}
wipe_disk()    {{ echo "WIPE:$1" >> "$LOG"; }}
{clean_block}
'''
            res_clear = subprocess.run(
                [SH_BIN, '-c', script_clear],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20,
            )
            clear_log = (t / 'clear.log').read_text(encoding='utf-8').splitlines()
            self.assertEqual(res_clear.returncode, 0, '\n'.join(clear_log) + '\n' + res_clear.stderr)
            self.assertEqual(clear_log, ['RELEASE:1', 'RELEASE:2', 'WIPE:/dev/vda', 'OK'])

            # 场景 3：未挂载且整盘无 _sig，但子分区含 iso9660（_iso_signature=1）-> 必须进入清盘调用 wipe_disk
            script_iso = f'''
set -eu
LOG="{_to_posix_path(t / 'iso.log')}"
CHECK_ONLY=0; DRY_RUN=0; FORCE_RESCUE=0
DISK="/dev/vdb"; _mounted_suspicious=0; _sig=""; _iso_signature=1
info() {{ :; }}; warn() {{ :; }}; ok() {{ echo "OK" >> "$LOG"; }}
die()  {{ echo "DIE:$*" >> "$LOG"; exit 42; }}
sleep() {{ :; }}
release_disk() {{ echo "RELEASE:$1" >> "$LOG"; }}
disk_mounts()  {{ true; }}
disk_devices() {{ echo "$1"; }}
wipe_disk()    {{ echo "WIPE:$1" >> "$LOG"; }}
{clean_block}
'''
            res_iso = subprocess.run(
                [SH_BIN, '-c', script_iso],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20,
            )
            iso_log = (t / 'iso.log').read_text(encoding='utf-8')
            self.assertEqual(res_iso.returncode, 0, iso_log + '\n' + res_iso.stderr)
            self.assertIn('WIPE:/dev/vdb', iso_log, '仅子分区含光盘映像签名时同样必须执行清盘擦签')

    def test_66_portal_version_and_changelog_updated(self):
        """门户版本号须不低于 2.79 且变更日志须包含第六十六批十项修复记录。"""
        portal = _load_module('portal_b66_ver', 'portal.py')
        self.assertGreaterEqual(tuple(int(x) for x in portal.PORTAL_VERSION.split('.')), (2, 79))
        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        self.assertRegex(changelog, r'(?m)^## .*第六十六批.*2\.79\b')


if __name__ == '__main__':
    unittest.main()
