"""节点总流量限额与自动硬熔断（防云服务器超量计费）全链路离线回归测试。

覆盖范围：
  1. 三种统计口径（物理出口网卡仅出站 iface_tx / 所有用户累计 users_total / 物理出口网卡双向 iface_both）；
  2. 整机重启 boot_id 变化、网卡计数器回绕连续累计，首次启用建基线增量为 0 不误自锁；
  3. 删除用户或单用户数值下调绝不倒退累计流量，首次启用对齐总已用流量；
  4. 月周期（UTC+00:00，含非闰年/闰年 2 月对 31 日自动钳制与墙钟回拨免疫）自动归零恢复；
  5. 累计模式（cumulative）绝不自动重置；
  6. 硬熔断立即关停全部 6 个对外代理服务、绕过 60 秒节流立刻落盘、熔断期间持续防复活与永生兜底守护线程；
  7. 与主控制台 /api/v1/node/suspend 的 reasons 原因列表隔离和平共存（互不误解封、互不越权启动）；
  8. 网页会话路由 GET/POST <prefix>node-traffic-quota（含 401/413/边界校验/手动校准/清零恢复）、
     traffic-speed 摘要并入、低权限 /api/v1 不可达、CLI 状态合并保护（merge_cli_owned_state / refresh / adopt）；
  9. 前端渲染、登录页零泄漏、CSP 哈希、无裸花括号、无内联事件，以及 Node 执行真实 portal.SCRIPT 交互验收。
"""
import ast
import base64
import copy
import datetime
import email.message
import hashlib
import http.client
import io
import json
import re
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
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

import portal  # noqa: E402
from portal_handler_fixture import bind_account_views, empty_service_path, managed_gost_paths  # noqa: E402
from test_hash_routing import NODE, page_model, run_portal_page  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')
PORTAL_TREE = ast.parse(PORTAL_SRC)
GIB = 1024 ** 3


def _utc_ts(year, month, day, hour=0, minute=0, second=0):
    return int(datetime.datetime(year, month, day, hour, minute, second,
                                 tzinfo=datetime.timezone.utc).timestamp())


def _extract_serve_closure(names, extra_ns):
    """提取 serve() 内部的指定嵌套函数到受控命名空间中执行测试。"""
    wanted = set(names)
    serve_node = next(n for n in PORTAL_TREE.body if isinstance(n, ast.FunctionDef) and n.name == 'serve')
    nodes = [copy.deepcopy(n) for n in serve_node.body if isinstance(n, ast.FunctionDef) and n.name in wanted]
    missing = wanted - {n.name for n in nodes}
    if missing:
        raise AssertionError(f'serve() 中未找到目标嵌套函数: {sorted(missing)}')
    mod = ast.Module(body=nodes, type_ignores=[])
    ast.fix_missing_locations(mod)
    ns = dict(portal.__dict__)
    ns.update(extra_ns)
    bind_account_views(ns)
    exec(compile(mod, '<serve-node-quota-test>', 'exec'), ns)
    return ns


def _extract_handler_method(name, extra_ns):
    """提取 Handler 类内单个方法，构造离线可测的处理函数。"""
    for node in ast.walk(PORTAL_TREE):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            src = ast.get_source_segment(PORTAL_SRC, node)
            dedented = '\n'.join(line[8:] if line.startswith('        ') else line for line in src.splitlines())
            ns = dict(portal.__dict__)
            ns.update(extra_ns)
            bind_account_views(ns)
            exec(compile(dedented, f'<{name}>', 'exec'), ns)
            return ns[name]
    raise AssertionError(f'portal.py 未找到 Handler 方法 {name}')


class NodeQuotaPureEngineTests(unittest.TestCase):
    """纯函数计量引擎：三口径、重启、回绕、删用户、短月钳制、累计模式与损坏数据防御。"""

    def test_three_modes_and_first_baseline_never_self_locks(self):
        """首次启用网卡口径仅建基线（增量=0），绝不把机器开机历史大流量直接当成当前周期自锁。"""
        now = _utc_ts(2026, 11, 10, 12, 0, 0)
        q = portal.default_node_traffic_quota()
        q.update(enabled=True, mode='iface_tx', limit_bytes=50 * GIB, reset_mode='monthly', reset_day=1)

        # 机器已开机累计出站 500 GB（远超 50 GB 限额），首次采样只建基线，已用必须保持 0
        c0 = {'tx_bytes': 500 * GIB, 'rx_bytes': 300 * GIB, 'interfaces': ['ens4'], 'boot_id': 'boot-a'}
        q1, ev1 = portal.advance_node_traffic_quota(q, c0, {'u1': 5 * GIB}, now)
        self.assertTrue(ev1['baseline_initialized'])
        self.assertEqual(q1['used_bytes'], 0)
        self.assertFalse(ev1['over_limit'])
        self.assertEqual(q1['last_interfaces'], ['ens4'])

        # 后续产生 10 GB 出站 + 20 GB 入站：iface_tx 仅计 10 GB
        c1 = {'tx_bytes': 510 * GIB, 'rx_bytes': 320 * GIB, 'interfaces': ['ens4'], 'boot_id': 'boot-a'}
        q2, ev2 = portal.advance_node_traffic_quota(q1, c1, {'u1': 5 * GIB}, now + 5)
        self.assertEqual(q2['used_bytes'], 10 * GIB)
        self.assertFalse(ev2['over_limit'])

        # 切换为 iface_both（双向总计）：10 GB + 20 GB = 30 GB
        q2['mode'] = 'iface_both'
        q3, _ = portal.advance_node_traffic_quota(q2, c1, {'u1': 5 * GIB}, now + 10)
        self.assertEqual(q3['used_bytes'], 30 * GIB)

        # 切换为 users_total（所有用户累计）：首次初始化时对齐 5 GB，再加 12 GB 用户增量 -> 17 GB
        q3['mode'] = 'users_total'
        q4, _ = portal.advance_node_traffic_quota(q3, c1, {'u1': 17 * GIB}, now + 15)
        self.assertEqual(q4['used_bytes'], 17 * GIB)

    def test_reboot_boot_id_change_and_counter_wrap_preserve_accumulated_usage(self):
        """整机重启（boot_id 变化）与同开机网卡计数回绕均只累加新值，绝不丢旧累计。"""
        now = _utc_ts(2026, 11, 10, 12, 0, 0)
        q = portal.default_node_traffic_quota()
        q.update(enabled=True, mode='iface_tx', limit_bytes=100 * GIB)

        c0 = {'tx_bytes': 40 * GIB, 'rx_bytes': 10 * GIB, 'interfaces': ['eth0'], 'boot_id': 'boot-1'}
        q, _ = portal.advance_node_traffic_quota(q, c0, {}, now)
        # 正常增量 +25 GB -> 累计 25 GB
        c1 = {'tx_bytes': 65 * GIB, 'rx_bytes': 15 * GIB, 'interfaces': ['eth0'], 'boot_id': 'boot-1'}
        q, _ = portal.advance_node_traffic_quota(q, c1, {}, now + 5)
        self.assertEqual(q['used_bytes'], 25 * GIB)

        # 整机重启，boot_id 变为 boot-2，新开机计数器为 8 GB -> 累计 25 + 8 = 33 GB
        c2 = {'tx_bytes': 8 * GIB, 'rx_bytes': 2 * GIB, 'interfaces': ['eth0'], 'boot_id': 'boot-2'}
        q, _ = portal.advance_node_traffic_quota(q, c2, {}, now + 60)
        self.assertEqual(q['used_bytes'], 33 * GIB)
        self.assertEqual(q['last_boot_id'], 'boot-2')

        # 再次整机重启（boot-3），且重启后门户首次采样前已产生 12 GB（大于重启前的 8 GB）：
        # 必须依靠 boot_id 变化识别重启并全额累加 12 GB（33 + 12 = 45 GB），而非误算差值 12 - 8 = 4 GB！
        c2b = {'tx_bytes': 12 * GIB, 'rx_bytes': 4 * GIB, 'interfaces': ['eth0'], 'boot_id': 'boot-3'}
        q, _ = portal.advance_node_traffic_quota(q, c2b, {}, now + 120)
        self.assertEqual(q['used_bytes'], 45 * GIB)
        self.assertEqual(q['last_boot_id'], 'boot-3')

        # 同一次开机内驱动重载导致计数器从 12 GB 回绕到 3 GB -> 累加新值 3 GB -> 48 GB
        c3 = {'tx_bytes': 3 * GIB, 'rx_bytes': 1 * GIB, 'interfaces': ['eth0'], 'boot_id': 'boot-3'}
        q, _ = portal.advance_node_traffic_quota(q, c3, {}, now + 125)
        self.assertEqual(q['used_bytes'], 48 * GIB)

    def test_users_total_deleting_or_resetting_user_never_decreases_usage(self):
        """删除用户或用户计数回落绝不导致节点累计流量倒退，新用户与存量正增量正常累加。"""
        now = _utc_ts(2026, 11, 10, 12, 0, 0)
        q = portal.default_node_traffic_quota()
        q.update(enabled=True, mode='users_total', limit_bytes=20 * GIB)
        c = {'tx_bytes': 0, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}

        # 首次初始化：对齐当前用户总已用流量 5 + 3 = 8 GB
        q, _ = portal.advance_node_traffic_quota(q, c, {'alice': 5 * GIB, 'bob': 3 * GIB}, now)
        self.assertEqual(q['used_bytes'], 8 * GIB)

        # 删除用户 bob：已用必须维持 8 GB 不倒退
        q, _ = portal.advance_node_traffic_quota(q, c, {'alice': 5 * GIB}, now + 5)
        self.assertEqual(q['used_bytes'], 8 * GIB)
        self.assertNotIn('bob', q['last_user_bytes'])

        # alice 增长 2 GB -> 10 GB；随后 alice 被误清成 1 GB（回退不减）-> 仍 10 GB
        q, _ = portal.advance_node_traffic_quota(q, c, {'alice': 7 * GIB}, now + 10)
        self.assertEqual(q['used_bytes'], 10 * GIB)
        q, _ = portal.advance_node_traffic_quota(q, c, {'alice': 1 * GIB}, now + 15)
        self.assertEqual(q['used_bytes'], 10 * GIB)

        # 同名新用户 bob 产生 11 GB -> 10 + 11 = 21 GB >= 20 GB 触发超限
        q, ev = portal.advance_node_traffic_quota(q, c, {'alice': 1 * GIB, 'bob': 11 * GIB}, now + 20)
        self.assertEqual(q['used_bytes'], 21 * GIB)
        self.assertTrue(ev['over_limit'])

    def test_monthly_reset_clamps_short_months_and_resists_clock_rollback(self):
        """月度重置按 UTC+00:00 将 31 日自动钳制到 2 月 28/29 日，且免疫墙钟回拨误清零。"""
        # 1) 非闰年 2026 年，账单日 31 日
        ck, start, nxt = portal.node_quota_cycle_window(_utc_ts(2026, 1, 31, 10), 31)
        self.assertEqual(ck, '2026-01-31')
        self.assertEqual(start, _utc_ts(2026, 1, 31, 0))
        self.assertEqual(nxt, _utc_ts(2026, 2, 28, 0))

        # 2 月 27 日 23:59:59 仍在 2026-01-31 周期，不触发重置（显式指定 UTC 场景）
        q = portal.default_node_traffic_quota()
        q.update(enabled=True, mode='iface_tx', limit_bytes=10 * GIB, reset_mode='monthly', reset_day=31,
                 reset_hour=0, reset_minute=0, reset_tz='UTC',
                 cycle_key='2026-01-31', cycle_start_ts=_utc_ts(2026, 1, 31, 0),
                 iface_tx_accum=12 * GIB, iface_baseline_ready=True, last_boot_id='b1', last_raw_tx=50 * GIB,
                 tripped=True, tripped_at=_utc_ts(2026, 2, 20, 0))
        c = {'tx_bytes': 50 * GIB, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}
        q_before, ev_before = portal.advance_node_traffic_quota(q, c, {}, _utc_ts(2026, 2, 27, 23, 59, 59))
        self.assertFalse(ev_before['did_reset'])
        self.assertEqual(q_before['used_bytes'], 12 * GIB)
        self.assertTrue(ev_before['over_limit'])

        # 跨到 2026-02-28 00:00:00 UTC：自动归零并清除 tripped
        q_after, ev_after = portal.advance_node_traffic_quota(q_before, c, {}, _utc_ts(2026, 2, 28, 0, 0, 0))
        self.assertTrue(ev_after['did_reset'])
        self.assertEqual(q_after['cycle_key'], '2026-02-28')
        self.assertEqual(q_after['used_bytes'], 0)
        self.assertFalse(q_after['tripped'])
        self.assertFalse(ev_after['over_limit'])

        # 墙钟回拨到 2026-02-27 23:00：绝不能把新周期已用的 3 GB 误重置
        c_used = {'tx_bytes': 53 * GIB, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}
        q_used, _ = portal.advance_node_traffic_quota(q_after, c_used, {}, _utc_ts(2026, 3, 1, 0, 0, 0))
        self.assertEqual(q_used['used_bytes'], 3 * GIB)
        q_back, ev_back = portal.advance_node_traffic_quota(q_used, c_used, {}, _utc_ts(2026, 2, 27, 23, 0, 0))
        self.assertFalse(ev_back['did_reset'])
        self.assertEqual(q_back['used_bytes'], 3 * GIB)

        # 2) 闰年 2024 年，账单日 31 日：2 月 28 日不重置，2 月 29 日才切换周期
        ck28, _, nxt28 = portal.node_quota_cycle_window(_utc_ts(2024, 2, 28, 12), 31)
        self.assertEqual(ck28, '2024-01-31')
        self.assertEqual(nxt28, _utc_ts(2024, 2, 29, 0))
        ck29, _, nxt29 = portal.node_quota_cycle_window(_utc_ts(2024, 2, 29, 0), 31)
        self.assertEqual(ck29, '2024-02-29')
        self.assertEqual(nxt29, _utc_ts(2024, 3, 31, 0))

    def test_cumulative_mode_never_auto_resets(self):
        """累计模式下跨过多个月绝不自动清零，始终保持超限状态。"""
        q = portal.default_node_traffic_quota()
        q.update(enabled=True, mode='iface_tx', limit_bytes=10 * GIB, reset_mode='cumulative', reset_day=1,
                 cycle_key='cumulative', cycle_start_ts=_utc_ts(2026, 1, 1),
                 iface_tx_accum=11 * GIB, iface_baseline_ready=True, last_boot_id='b1', last_raw_tx=11 * GIB,
                 tripped=True, tripped_at=_utc_ts(2026, 1, 5))
        c = {'tx_bytes': 11 * GIB, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}
        q2, ev = portal.advance_node_traffic_quota(q, c, {}, _utc_ts(2026, 6, 15, 0, 0, 0))
        self.assertFalse(ev['did_reset'])
        self.assertEqual(q2['used_bytes'], 11 * GIB)
        self.assertTrue(ev['over_limit'])

    def test_corrupt_quota_data_is_sanitized_without_crashing(self):
        """磁盘上损坏的 node_traffic_quota 字段必须安全降级而不抛异常。"""
        for bad in (None, 123, 'broken', ['x'], {'enabled': 'yes', 'mode': 'bad', 'reset_day': True,
                                                 'reset_hour': True, 'reset_minute': 99, 'reset_tz': 'Mars/Olympus',
                                                 'limit_bytes': float('nan'), 'iface_tx_accum': -9,
                                                 'last_interfaces': [123, 'bad\nname', 'eth0']}):
            q = portal.normalize_node_traffic_quota(bad)
            self.assertIsInstance(q, dict)
            self.assertIn(q['mode'], portal.NODE_TRAFFIC_QUOTA_MODES)
            self.assertIn(q['reset_mode'], portal.NODE_TRAFFIC_QUOTA_RESETS)
            self.assertTrue(1 <= q['reset_day'] <= 31)
            self.assertTrue(0 <= q['reset_hour'] <= 23)
            self.assertTrue(0 <= q['reset_minute'] <= 59)
            self.assertTrue(portal._is_valid_quota_tz(q['reset_tz']))
            self.assertGreaterEqual(q['used_bytes'], 0)

    def test_beijing_midnight_and_custom_day_hour_minute_auto_reset(self):
        """北京时间跨零点与自定义几号几点几分均能精准触发自动清零并清除熔断。"""
        # 1) 北京时间每月 1 日 00:00（对应 UTC 上月最后一天 16:00）
        q = portal.default_node_traffic_quota()
        self.assertEqual(q['reset_tz'], 'Asia/Shanghai')
        self.assertEqual(q['reset_hour'], 0)
        self.assertEqual(q['reset_minute'], 0)
        ck0, start0, nxt0 = portal.node_quota_cycle_window(
            _utc_ts(2026, 11, 30, 15, 59, 59), 1, 0, 0, 'Asia/Shanghai')
        self.assertEqual(ck0, '2026-11-01')
        self.assertEqual(start0, _utc_ts(2026, 10, 31, 16, 0, 0))
        self.assertEqual(nxt0, _utc_ts(2026, 11, 30, 16, 0, 0))

        q.update(enabled=True, mode='iface_tx', limit_bytes=10 * GIB, reset_mode='monthly',
                 reset_day=1, reset_hour=0, reset_minute=0, reset_tz='Asia/Shanghai',
                 cycle_key=ck0, cycle_start_ts=start0,
                 iface_tx_accum=12 * GIB, iface_baseline_ready=True, last_boot_id='b1', last_raw_tx=50 * GIB,
                 tripped=True, tripped_at=_utc_ts(2026, 11, 20, 0))
        c = {'tx_bytes': 50 * GIB, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}
        q_before, ev_before = portal.advance_node_traffic_quota(q, c, {}, _utc_ts(2026, 11, 30, 15, 59, 59))
        self.assertFalse(ev_before['did_reset'])
        self.assertTrue(q_before['tripped'])

        # 北京时间 2026-12-01 00:00:00（即 2026-11-30 16:00:00 UTC）触发自动归零并清除 tripped
        q_after, ev_after = portal.advance_node_traffic_quota(q_before, c, {}, _utc_ts(2026, 11, 30, 16, 0, 0))
        self.assertTrue(ev_after['did_reset'])
        self.assertEqual(q_after['cycle_key'], '2026-12-01')
        self.assertEqual(q_after['used_bytes'], 0)
        self.assertFalse(q_after['tripped'])

        # 2) 自定义北京时间每月 15 日 08:35（即 UTC 00:35）
        ck1, start1, nxt1 = portal.node_quota_cycle_window(
            _utc_ts(2026, 11, 15, 0, 34, 59), 15, 8, 35, 'Asia/Shanghai')
        self.assertEqual(ck1, '2026-10-15')
        self.assertEqual(nxt1, _utc_ts(2026, 11, 15, 0, 35, 0))
        ck2, start2, nxt2 = portal.node_quota_cycle_window(
            _utc_ts(2026, 11, 15, 0, 35, 0), 15, 8, 35, 'Asia/Shanghai')
        self.assertEqual(ck2, '2026-11-15')
        self.assertEqual(start2, _utc_ts(2026, 11, 15, 0, 35, 0))
        self.assertEqual(nxt2, _utc_ts(2026, 12, 15, 0, 35, 0))

    def test_dst_timezones_and_missing_tzdata_fallback_are_exact(self):
        """无 tzdata 环境下北美/欧洲夏令时规则、春跳与秋叠解析零异常且与冬夏偏移精准一致。"""
        # 强制模拟缺少 tzdata（ZoneInfo 不可用或抛 ZoneInfoNotFoundError）
        for patch_target in (None, mock.Mock(side_effect=portal.ZoneInfoNotFoundError('no tzdata'))):
            with mock.patch.object(portal, 'ZoneInfo', patch_target):
                # 1) 全部 10 个常用命名时区绝不抛异常
                for tz_id, _, _, _, _ in portal.NODE_TRAFFIC_QUOTA_NAMED_TZS:
                    tz_obj = portal._resolve_quota_tzinfo(tz_id)
                    self.assertIsNotNone(tz_obj)
                    dt_probe = datetime.datetime.fromtimestamp(_utc_ts(2026, 7, 1, 0), tz=tz_obj)
                    self.assertIsNotNone(dt_probe.utcoffset())

                # 2) 美国太平洋时间（谷歌云免费层）：冬令时 UTC-8，夏令时 UTC-7
                ck_win, start_win, nxt_win = portal.node_quota_cycle_window(
                    _utc_ts(2026, 11, 15, 12, 0, 0), 1, 0, 0, 'America/Los_Angeles')
                self.assertEqual(ck_win, '2026-11-01')
                # 2026-11-01 00:00 PDT（尚未到 02:00 秋叠回拨，仍为 UTC-7 => 07:00 UTC）
                self.assertEqual(start_win, _utc_ts(2026, 11, 1, 7, 0, 0))
                # 2026-12-01 00:00 PST（冬令时 UTC-8 => 08:00 UTC）
                self.assertEqual(nxt_win, _utc_ts(2026, 12, 1, 8, 0, 0))

                ck_sum, start_sum, nxt_sum = portal.node_quota_cycle_window(
                    _utc_ts(2026, 7, 15, 12, 0, 0), 1, 0, 0, 'America/Los_Angeles')
                self.assertEqual(ck_sum, '2026-07-01')
                # 2026-07-01 00:00 PDT（夏令时 UTC-7 => 07:00 UTC）
                self.assertEqual(start_sum, _utc_ts(2026, 7, 1, 7, 0, 0))
                self.assertEqual(nxt_sum, _utc_ts(2026, 8, 1, 7, 0, 0))

                # 3) 跨春跳窗口：2 月 20 日处于冬令时 UTC-8，下次重置 3 月 15 日已进入夏令时 UTC-7
                q_la = portal.default_node_traffic_quota()
                q_la.update(enabled=True, reset_mode='monthly', reset_day=15,
                            reset_hour=0, reset_minute=0, reset_tz='America/Los_Angeles')
                s_feb = portal.node_traffic_quota_summary(q_la, {}, now_ts=_utc_ts(2026, 2, 20, 12, 0, 0))
                self.assertEqual(s_feb['reset_tz_offset'], 'UTC-08:00')
                self.assertEqual(s_feb['next_reset_display'], '2026-03-15 00:00 (UTC-07:00)')
                self.assertEqual(s_feb['next_reset_beijing_display'], '2026-03-15 15:00')

                # 4) 夏令时春跳不存在时刻（2026-03-08 02:30 洛杉矶）：向前落至有效时刻且 next_ts > start_ts
                ck_gap, start_gap, nxt_gap = portal.node_quota_cycle_window(
                    _utc_ts(2026, 3, 8, 10, 30, 0), 8, 2, 30, 'America/Los_Angeles')
                self.assertEqual(ck_gap, '2026-03-08')
                self.assertEqual(start_gap, _utc_ts(2026, 3, 8, 10, 30, 0))
                self.assertGreater(nxt_gap, start_gap)
                la_tz = portal._resolve_quota_tzinfo('America/Los_Angeles')
                resolved_gap = datetime.datetime.fromtimestamp(start_gap, tz=la_tz)
                self.assertEqual((resolved_gap.hour, resolved_gap.minute), (3, 30))
                self.assertEqual(resolved_gap.utcoffset(), datetime.timedelta(hours=-7))

                # 5) 夏令时秋叠重复时刻（2026-11-01 01:30 洛杉矶）：fold=0 确定性落于 08:30 UTC（PDT）；
                #    当时间走到 09:15 UTC（当地 01:15 PST fold=1，墙钟看似早于 01:30）时，必须已判定进入新周期！
                ck_ov, start_ov, nxt_ov = portal.node_quota_cycle_window(
                    _utc_ts(2026, 11, 1, 9, 15, 0), 1, 1, 30, 'America/Los_Angeles')
                self.assertEqual(ck_ov, '2026-11-01')
                self.assertEqual(start_ov, _utc_ts(2026, 11, 1, 8, 30, 0))
                self.assertGreater(nxt_ov, start_ov)

                # 6) 欧洲夏令时（伦敦与柏林）：3 月最后一个周日 01:00 UTC -> 10 月最后一个周日 01:00 UTC
                lon_tz = portal._resolve_quota_tzinfo('Europe/London')
                ber_tz = portal._resolve_quota_tzinfo('Europe/Berlin')
                self.assertEqual(datetime.datetime.fromtimestamp(_utc_ts(2026, 3, 29, 0, 59), tz=lon_tz).utcoffset(),
                                 datetime.timedelta(hours=0))
                self.assertEqual(datetime.datetime.fromtimestamp(_utc_ts(2026, 3, 29, 1, 0), tz=lon_tz).utcoffset(),
                                 datetime.timedelta(hours=1))
                self.assertEqual(datetime.datetime.fromtimestamp(_utc_ts(2026, 10, 25, 0, 59), tz=ber_tz).utcoffset(),
                                 datetime.timedelta(hours=2))
                self.assertEqual(datetime.datetime.fromtimestamp(_utc_ts(2026, 10, 25, 1, 0), tz=ber_tz).utcoffset(),
                                 datetime.timedelta(hours=1))

    def test_custom_fixed_offsets_short_months_and_cross_year_boundaries(self):
        """固定偏移（如 UTC+05:30/UTC-08:00/UTC+14:00）、短月+时分钳制与跨年窗口切换精准无误。"""
        # 1) UTC+05:30（印度标准时间）：2026-11-10 08:15 +05:30 = 2026-11-10 02:45 UTC
        ck_in, start_in, nxt_in = portal.node_quota_cycle_window(
            _utc_ts(2026, 11, 10, 2, 45, 0), 10, 8, 15, 'UTC+05:30')
        self.assertEqual(ck_in, '2026-11-10')
        self.assertEqual(start_in, _utc_ts(2026, 11, 10, 2, 45, 0))
        self.assertEqual(nxt_in, _utc_ts(2026, 12, 10, 2, 45, 0))

        # 2) 极值固定偏移 UTC-12:00 与 UTC+14:00
        _, s_min, _ = portal.node_quota_cycle_window(_utc_ts(2026, 6, 1, 12, 0, 0), 1, 0, 0, 'UTC-12:00')
        self.assertEqual(s_min, _utc_ts(2026, 6, 1, 12, 0, 0))
        _, s_max, _ = portal.node_quota_cycle_window(_utc_ts(2026, 5, 31, 10, 0, 0), 1, 0, 0, 'UTC+14:00')
        self.assertEqual(s_max, _utc_ts(2026, 5, 31, 10, 0, 0))

        # 3) 短月 + 自定义时分：31 日 23:45（北京时间），非闰年 2 月钳制为 28 日 23:45，闰年钳制为 29 日 23:45
        ck_feb26, _, nxt_feb26 = portal.node_quota_cycle_window(
            _utc_ts(2026, 2, 28, 15, 44, 59), 31, 23, 45, 'Asia/Shanghai')
        self.assertEqual(ck_feb26, '2026-01-31')
        self.assertEqual(nxt_feb26, _utc_ts(2026, 2, 28, 15, 45, 0))
        ck_feb24, _, nxt_feb24 = portal.node_quota_cycle_window(
            _utc_ts(2024, 2, 28, 16, 0, 0), 31, 23, 45, 'Asia/Shanghai')
        self.assertEqual(ck_feb24, '2024-01-31')
        self.assertEqual(nxt_feb24, _utc_ts(2024, 2, 29, 15, 45, 0))

        # 4) 跨年边界：1 月初退上一年 12 月，12 月底进次年 1 月
        ck_jan, start_jan, nxt_jan = portal.node_quota_cycle_window(
            _utc_ts(2026, 1, 5, 0, 0, 0), 15, 9, 30, 'Asia/Shanghai')
        self.assertEqual(ck_jan, '2025-12-15')
        self.assertEqual(start_jan, _utc_ts(2025, 12, 15, 1, 30, 0))
        self.assertEqual(nxt_jan, _utc_ts(2026, 1, 15, 1, 30, 0))

        ck_dec, start_dec, nxt_dec = portal.node_quota_cycle_window(
            _utc_ts(2026, 12, 20, 0, 0, 0), 15, 9, 30, 'Asia/Shanghai')
        self.assertEqual(ck_dec, '2026-12-15')
        self.assertEqual(start_dec, _utc_ts(2026, 12, 15, 1, 30, 0))
        self.assertEqual(nxt_dec, _utc_ts(2027, 1, 15, 1, 30, 0))

    def test_legacy_config_compat_utc_and_fresh_config_default_beijing(self):
        """存量 2.76 无 reset_tz 配置自动兼容 UTC 00:00 不漂移；全新配置默认北京时间 Asia/Shanghai。"""
        # 1) 全新配置（None / 空字典）默认 Asia/Shanghai 00:00
        for fresh in (None, {}):
            q_fresh = portal.normalize_node_traffic_quota(fresh)
            self.assertEqual(q_fresh['reset_tz'], 'Asia/Shanghai')
            self.assertEqual(q_fresh['reset_hour'], 0)
            self.assertEqual(q_fresh['reset_minute'], 0)

        # 2) 存量 2.76 旧配置（含旧字段但不含 reset_tz）自动兼容 UTC 00:00，绝不因升级而静默漂移周期
        legacy_raw = {
            'enabled': True, 'mode': 'iface_tx', 'limit_bytes': 100 * GIB,
            'reset_mode': 'monthly', 'reset_day': 1,
            'cycle_key': '2026-11-01', 'cycle_start_ts': _utc_ts(2026, 11, 1, 0),
            'iface_tx_accum': 40 * GIB, 'iface_baseline_ready': True,
            'last_boot_id': 'b1', 'last_raw_tx': 40 * GIB,
        }
        q_legacy = portal.normalize_node_traffic_quota(legacy_raw)
        self.assertEqual(q_legacy['reset_tz'], 'UTC')
        self.assertEqual(q_legacy['reset_hour'], 0)
        self.assertEqual(q_legacy['reset_minute'], 0)
        # 2026-11-30 17:00 UTC（北京时间已是 12-01 01:00，但 UTC 仍在 11 月）：存量老配置绝不提前误清零！
        c = {'tx_bytes': 40 * GIB, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}
        q_after, ev = portal.advance_node_traffic_quota(q_legacy, c, {}, _utc_ts(2026, 11, 30, 17, 0, 0))
        self.assertFalse(ev['did_reset'])
        self.assertEqual(q_after['used_bytes'], 40 * GIB)

    def test_summary_fields_and_beijing_equivalent_display(self):
        """摘要正确返回时区标签、实时偏移、下次重置显示与非北京时间时的折合北京时间。"""
        # 1) 北京时间：无时差，不重复附带折合北京时间
        q_bj = portal.default_node_traffic_quota()
        q_bj.update(enabled=True, limit_bytes=100 * GIB, reset_mode='monthly',
                    reset_day=5, reset_hour=8, reset_minute=30, reset_tz='Asia/Shanghai')
        s_bj = portal.node_traffic_quota_summary(q_bj, {}, now_ts=_utc_ts(2026, 11, 10, 0, 0, 0))
        self.assertEqual(s_bj['reset_hour'], 8)
        self.assertEqual(s_bj['reset_minute'], 30)
        self.assertEqual(s_bj['reset_tz'], 'Asia/Shanghai')
        self.assertEqual(s_bj['reset_tz_label'], '北京时间')
        self.assertEqual(s_bj['reset_tz_offset'], 'UTC+08:00')
        self.assertEqual(s_bj['next_reset_display'], '2026-12-05 08:30 (UTC+08:00)')
        self.assertEqual(s_bj['next_reset_beijing_display'], '')

        # 2) UTC+08:00 固定偏移或新加坡时间：偏移同为 +08:00，也不重复显示折合北京时间
        q_sg = dict(q_bj, reset_tz='Asia/Singapore')
        s_sg = portal.node_traffic_quota_summary(q_sg, {}, now_ts=_utc_ts(2026, 11, 10, 0, 0, 0))
        self.assertEqual(s_sg['next_reset_beijing_display'], '')

        # 3) 美国太平洋时间（冬令时 12 月 UTC-8）：精确附带折合北京时间（+16 小时）
        q_la = dict(q_bj, reset_day=1, reset_hour=0, reset_minute=0, reset_tz='America/Los_Angeles')
        s_la = portal.node_traffic_quota_summary(q_la, {}, now_ts=_utc_ts(2026, 11, 10, 0, 0, 0))
        self.assertEqual(s_la['reset_tz_label'], '美国太平洋时间')
        self.assertEqual(s_la['reset_tz_offset'], 'UTC-08:00')
        self.assertEqual(s_la['next_reset_display'], '2026-12-01 00:00 (UTC-08:00)')
        self.assertEqual(s_la['next_reset_beijing_display'], '2026-12-01 16:00')

        # 4) 固定半点偏移 UTC+05:30（如 08:00 -> 北京时间 10:30）
        q_in = dict(q_bj, reset_day=1, reset_hour=8, reset_minute=0, reset_tz='UTC+05:30')
        s_in = portal.node_traffic_quota_summary(q_in, {}, now_ts=_utc_ts(2026, 11, 10, 0, 0, 0))
        self.assertEqual(s_in['reset_tz_offset'], 'UTC+05:30')
        self.assertEqual(s_in['next_reset_display'], '2026-12-01 08:00 (UTC+05:30)')
        self.assertEqual(s_in['next_reset_beijing_display'], '2026-12-01 10:30')

    def test_tripped_at_display_matches_selected_timezone_and_beijing_hint(self):
        """缺陷 3 回归：熔断触发时间 tripped_at_display 按所选结算时区格式化，非东八区自动附折合北京时间。"""
        trip_ts_winter = _utc_ts(2026, 12, 1, 13, 30, 12)  # 北京时间 2026-12-01 21:30:12
        trip_ts_summer = _utc_ts(2026, 7, 1, 13, 30, 12)   # 北京时间 2026-07-01 21:30:12

        # 1) 北京时间（UTC+08:00）：仅展示东八区时间，不重复附折合北京时间
        q_bj = portal.default_node_traffic_quota()
        q_bj.update(enabled=True, limit_bytes=10 * GIB, iface_tx_accum=12 * GIB,
                    reset_tz='Asia/Shanghai', tripped=True, tripped_at=trip_ts_winter)
        s_bj = portal.node_traffic_quota_summary(q_bj, {}, now_ts=trip_ts_winter + 5)
        self.assertEqual(s_bj['tripped_at_display'], '2026-12-01 21:30:12 (UTC+08:00)')
        self.assertNotIn('约北京时间', s_bj['tripped_at_display'])

        # 2) 美国太平洋时间冬令时（UTC-08:00）：附折合北京时间
        q_la_w = dict(q_bj, reset_tz='America/Los_Angeles', tripped_at=trip_ts_winter)
        s_la_w = portal.node_traffic_quota_summary(q_la_w, {}, now_ts=trip_ts_winter + 5)
        self.assertEqual(
            s_la_w['tripped_at_display'],
            '2026-12-01 05:30:12 (UTC-08:00)，约北京时间 2026-12-01 21:30:12',
        )

        # 3) 无 tzdata 环境下美国太平洋时间夏令时（UTC-07:00）：精准切换夏令时偏移并附折合北京时间
        q_la_s = dict(q_bj, reset_tz='America/Los_Angeles', tripped_at=trip_ts_summer)
        with mock.patch.object(portal, 'ZoneInfo', None):
            s_la_s = portal.node_traffic_quota_summary(q_la_s, {}, now_ts=trip_ts_summer + 5)
        self.assertEqual(
            s_la_s['tripped_at_display'],
            '2026-07-01 06:30:12 (UTC-07:00)，约北京时间 2026-07-01 21:30:12',
        )

        # 4) 未熔断或 tripped_at 为 0 / 损坏超大时间戳时安全返回空字符串
        q_ok = dict(q_bj, tripped=False, tripped_at=trip_ts_winter)
        self.assertEqual(portal.node_traffic_quota_summary(q_ok, {}, now_ts=trip_ts_winter)['tripped_at_display'], '')
        q_zero = dict(q_bj, tripped=True, tripped_at=0)
        self.assertEqual(portal.node_traffic_quota_summary(q_zero, {}, now_ts=trip_ts_winter)['tripped_at_display'], '')
        q_huge = dict(q_bj, tripped=True, tripped_at=10**18)
        self.assertEqual(portal.node_traffic_quota_summary(q_huge, {}, now_ts=trip_ts_winter)['tripped_at_display'], '')


class HardTripAntiReviveAndReasonsCoexistenceTests(unittest.TestCase):
    """硬熔断关停全部 6 服务、绕过节流强落盘、5 秒防复活、与主控 reasons 和平共存。"""

    def _build_runtime(self, data, active_units, counters_ref):
        calls = []
        saves = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            if cmd[:2] == ['systemctl', 'stop']:
                active_units.discard(cmd[2])
            elif cmd[:2] == ['systemctl', 'start']:
                active_units.add(cmd[2])
            return subprocess.CompletedProcess(cmd, 0, '', '')

        def fake_save():
            saves.append(copy.deepcopy(data))

        ns = _extract_serve_closure(
            ('set_traffic_suspension', '_set_traffic_suspension', 'step_node_traffic_quota', 'node_traffic_quota_worker'),
            {
                'data': data,
                'data_lock': threading.RLock(),
                'traffic_suspend_lock': threading.Lock(),
                'Path': managed_gost_paths(self),
                'node_quota_lock': threading.Lock(),
                'quota_saves': portal.QuotaSaveSchedule(time.monotonic()),  # 故意设成刚刚落盘，验证超额瞬间能绕过 60 秒节流！
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server',
                                          portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
                '_unit_active': lambda u: u in active_units,
                'node_traffic_counters': lambda: dict(counters_ref['v']),
                'save_data': fake_save,
                'subprocess': SimpleNamespace(
                    run=fake_run,
                    TimeoutExpired=subprocess.TimeoutExpired,
                    SubprocessError=subprocess.SubprocessError,
                ),
            },
        )
        return ns, calls, saves

    def test_hard_trip_stops_all_six_units_forces_immediate_save_and_blocks_revival(self):
        """触达阈值立即关停全部 6 个对外代理服务、绕过 60 秒节流强落盘，并拦截手动复活。"""
        all_six = {'hysteria-server', 'xray', 'gost', 'amneziawg-server',
                   portal.ANYTLS_SERVICE, portal.TUIC_SERVICE}
        active = set(all_six)
        data = {
            'users': {},
            'anytls_config': {'enabled': True},
            'tuic_config': {'enabled': True},
            'node_traffic_quota': {
                'enabled': True,
                'mode': 'iface_tx',
                'limit_bytes': 10 * GIB,
                'reset_mode': 'monthly',
                'reset_day': 1,
                'cycle_key': '2026-11-01',
                'cycle_start_ts': _utc_ts(2026, 11, 1),
                'iface_tx_accum': 9 * GIB,
                'iface_baseline_ready': True,
                'last_boot_id': 'b1',
                'last_raw_tx': 100 * GIB,
                'last_raw_rx': 0,
            },
        }
        counters_ref = {'v': {'tx_bytes': 101 * GIB, 'rx_bytes': 0, 'interfaces': ['ens4'], 'boot_id': 'b1'}}
        ns, calls, saves = self._build_runtime(data, active, counters_ref)

        # 1) 达到 10 GB：立即触发硬熔断，6 个对外代理服务全部被停，且立即强制落盘（绕过 60 秒节流）
        ns['step_node_traffic_quota'](now_ts=_utc_ts(2026, 11, 15, 10))
        self.assertEqual(active, set(), '全部 6 个对外代理服务必须立即停用')
        stopped = {c[2] for c in calls if c[:2] == ['systemctl', 'stop']}
        self.assertEqual(stopped, all_six)
        self.assertNotIn('hysteria-portal', stopped, '绝不可停用门户自身')
        self.assertTrue(data['node_traffic_quota']['tripped'])
        self.assertEqual(data['traffic_suspend']['suspended'], True)
        self.assertEqual(data['traffic_suspend']['reasons'], ['local_quota'])
        self.assertGreaterEqual(len(saves), 1, '触发熔断瞬间必须绕过 60 秒节流立即落盘')

        # 2) 防复活：有人手工 systemctl start 拉起 hysteria-server 和 xray，下轮检测必须立刻强行掐停
        calls.clear()
        active.add('hysteria-server')
        active.add('xray')
        ns['step_node_traffic_quota'](now_ts=_utc_ts(2026, 11, 15, 10, 0, 5))
        self.assertEqual(active, set(), '防复活复核必须把手动拉起的服务再次掐停')
        restopped = {c[2] for c in calls if c[:2] == ['systemctl', 'stop']}
        self.assertTrue({'hysteria-server', 'xray'} <= restopped)

        # 3) 跨入下月账单日（2026-12-01 00:00 UTC）：自动归零并自动解除本机熔断、拉起 6 个服务
        calls.clear()
        ns['step_node_traffic_quota'](now_ts=_utc_ts(2026, 12, 1, 0, 0, 1))
        self.assertFalse(data['node_traffic_quota']['tripped'])
        self.assertEqual(data['node_traffic_quota']['used_bytes'], 0)
        self.assertEqual(data['traffic_suspend'], {'suspended': False})
        self.assertEqual(active, all_six, '月度自动重置后应恢复全部原本运行的代理服务')

    def test_controller_and_local_quota_reasons_coexist_without_stepping_on_each_other(self):
        """外部主控制台与本机限额通过 reasons 严格隔离：互不误解封、互不越权启动，并兼容旧无 reasons 状态。"""
        # 1) 旧版无 reasons 字段且 suspended=True 兼容视作 ['controller']
        self.assertEqual(portal.suspend_reasons({'suspended': True, 'units': ['hysteria-server']}), ['controller'])
        self.assertEqual(portal.suspend_reasons({'suspended': False}), [])

        # 2) 仅本机超量触发停用 -> 主控制台调 suspended=False 绝不误恢复
        active = {'hysteria-server', 'xray'}
        data = {'users': {}}
        counters_ref = {'v': {'tx_bytes': 0, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}}
        ns, calls, _ = self._build_runtime(data, active, counters_ref)

        ns['set_traffic_suspension'](True, reason='local_quota')
        self.assertEqual(active, set())
        self.assertEqual(data['traffic_suspend']['reasons'], ['local_quota'])

        calls.clear()
        st, res = ns['set_traffic_suspension'](False, reason='controller')
        self.assertTrue(st['suspended'], '主控制台解封绝不得误解除本机超量熔断')
        self.assertEqual(st['reasons'], ['local_quota'])
        self.assertEqual(active, set(), '本机超量熔断仍在，不得启动任何代理服务')
        self.assertEqual(res, {})
        self.assertEqual([c for c in calls if c[:2] == ['systemctl', 'start']], [])

        # 3) 叠加上主控制台停用 -> 变成双原因 ['local_quota', 'controller']
        ns['set_traffic_suspension'](True, reason='controller')
        self.assertEqual(data['traffic_suspend']['reasons'], ['local_quota', 'controller'])

        # 本机解除 'local_quota' -> 主控原因仍在，绝不越权启动服务
        calls.clear()
        st2, res2 = ns['set_traffic_suspension'](False, reason='local_quota')
        self.assertTrue(st2['suspended'])
        self.assertEqual(st2['reasons'], ['controller'])
        self.assertEqual(active, set(), '主控制台仍停用中，本机不得越权拉起服务')
        self.assertEqual(res2, {})

        # 最后主控制台也解除 'controller' -> 全部原因清空，正式拉起原服务并恢复为 {'suspended': False}
        st3, res3 = ns['set_traffic_suspension'](False, reason='controller')
        self.assertEqual(st3, {'suspended': False})
        self.assertEqual(active, {'hysteria-server', 'xray'})
        self.assertTrue(all(res3.values()))

    def test_worker_has_5s_interval_and_immortal_guard_without_swallowing_exit_signals(self):
        """守护线程源码必须每 5 秒轮询、永生兜底 BaseException，且显式透传 SystemExit/KeyboardInterrupt。"""
        start = PORTAL_SRC.index('    def node_traffic_quota_worker():')
        end = PORTAL_SRC.index('        # 每个来源使用实际采样间隔计算速率', start)
        body = PORTAL_SRC[start:end]
        self.assertIn('time.sleep(5)', body)
        self.assertIn('except (SystemExit, KeyboardInterrupt):', body)
        self.assertIn('except BaseException as exc:', body)
        self.assertIn('target=node_traffic_quota_worker', PORTAL_SRC)


class RouteHandlerAndCliMergeTests(unittest.TestCase):
    """HTTP 路由 401/413/边界校验、校准/清零交互、traffic-speed 并入与 CLI 状态合并保护。"""

    def _call_post(self, data, body_bytes, *, headers=None, authenticated=True,
                   counters=None, active_units=None):
        active = set(active_units or ())
        replies = []
        saves = []

        def fake_run(cmd, **kw):
            if cmd[:2] == ['systemctl', 'stop']:
                active.discard(cmd[2])
            elif cmd[:2] == ['systemctl', 'start']:
                active.add(cmd[2])
            return subprocess.CompletedProcess(cmd, 0, '', '')

        def fake_save():
            saves.append(copy.deepcopy(data))

        susp_ns = _extract_serve_closure(
            ('set_traffic_suspension', '_set_traffic_suspension'),
            {
                'data': data,
                'data_lock': threading.RLock(),
                'traffic_suspend_lock': threading.Lock(),
                'Path': empty_service_path,
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server', 'xray', 'gost', 'amneziawg-server',
                                          portal.ANYTLS_SERVICE, portal.TUIC_SERVICE),
                '_unit_active': lambda u: u in active,
                'save_data': fake_save,
                'subprocess': SimpleNamespace(
                    run=fake_run,
                    TimeoutExpired=subprocess.TimeoutExpired,
                    SubprocessError=subprocess.SubprocessError,
                ),
            },
        )
        fn = _extract_handler_method('_h_post_node_traffic_quota', {
            'data': data,
            'data_lock': susp_ns['data_lock'],
            'node_quota_lock': threading.Lock(),
            'quota_saves': portal.QuotaSaveSchedule(),
            'node_traffic_counters': lambda: dict(counters or {'tx_bytes': 0, 'rx_bytes': 0, 'interfaces': ['eth0'], 'boot_id': 'b1'}),
            'set_traffic_suspension': susp_ns['set_traffic_suspension'],
            'save_data': fake_save,
        })

        hdrs = headers if headers is not None else {'Content-Length': str(len(body_bytes)),
                                                    'Content-Type': 'application/x-www-form-urlencoded'}
        h = SimpleNamespace(
            headers=hdrs,
            rfile=io.BytesIO(body_bytes),
            is_authenticated=lambda: authenticated,
            _extend_deadline=lambda s: None,
            reply_json=lambda code, payload: (replies.append((code, payload)) or (code, payload)),
        )
        fn(h, '/tok/')
        return replies[0][0], replies[0][1], active, saves

    def test_post_security_401_413_duplicate_cl_and_input_bounds(self):
        """未鉴权返回 401；5000 位或超 64 KiB Content-Length 返回 413；重复/畸形头及越界参数返回 400。"""
        data = {'users': {}}
        # 401 未鉴权
        code, _, _, _ = self._call_post(data, b'action=reset', authenticated=False)
        self.assertEqual(code, 401)

        # 5000 位 Content-Length 返回 413（防整数 DoS）
        code, _, _, _ = self._call_post(data, b'', headers={'Content-Length': '9' * 5000})
        self.assertEqual(code, 413)

        # 超 64 KiB 返回 413
        code, _, _, _ = self._call_post(data, b'', headers={'Content-Length': '70000'})
        self.assertEqual(code, 413)

        # 重复 / 全角 / 负数 Content-Length 返回 400
        dup = email.message.Message()
        dup.add_header('Content-Length', '10')
        dup.add_header('Content-Length', '20')
        for bad_hdr in (dup, {'Content-Length': '１０'}, {'Content-Length': '-5'}, {'Content-Length': '+5'}):
            code, _, _, _ = self._call_post(data, b'', headers=bad_hdr)
            self.assertEqual(code, 400, f'畸形头应返回 400: {bad_hdr}')

        # 参数边界校验
        bad_payloads = [
            {'action': 'unknown'},
            {'action': 'save', 'enabled': 'maybe', 'limit_gb': '10'},
            {'action': 'save', 'enabled': 'true', 'mode': 'bad_mode', 'limit_gb': '10'},
            {'action': 'save', 'enabled': 'true', 'reset_mode': 'weekly', 'limit_gb': '10'},
            {'action': 'save', 'enabled': 'true', 'reset_day': '0', 'limit_gb': '10'},
            {'action': 'save', 'enabled': 'true', 'reset_day': '32', 'limit_gb': '10'},
            {'action': 'save', 'enabled': 'true', 'reset_day': '05', 'limit_gb': '10'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '0'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '0.0000000001'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '-1'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': 'NaN'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'calibrate_used_gb': '-0.5'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'calibrate_used_gb': 'inf'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '1000001'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_mode': 'cumulative', 'reset_day': '99'},
            # 新增小时 / 分钟 / 结算时区边界非法值
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_hour': '-1'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_hour': '24'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_hour': '008'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_hour': '1.5'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_hour': '８'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_hour': ''},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_minute': '-1'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_minute': '60'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_minute': '005'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_minute': '2.5'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_minute': '５'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_minute': ''},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': ''},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'Mars/Olympus'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'UTC+15:00'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'UTC+14:15'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'UTC-12:15'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'UTC+08:10'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'UTC-00:00'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_tz': 'UTC+8:00'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_mode': 'cumulative', 'reset_hour': '25'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_mode': 'cumulative', 'reset_minute': '70'},
            {'action': 'save', 'enabled': 'true', 'limit_gb': '10', 'reset_mode': 'cumulative', 'reset_tz': 'Bad/Zone'},
        ]
        for form in bad_payloads:
            with self.subTest(form=form):
                body = urllib.parse.urlencode(form).encode('utf-8')
                code, payload, _, _ = self._call_post(data, body)
                self.assertEqual(code, 400, f'非法入参应返回 400: {form} -> {payload}')
                self.assertFalse(payload['ok'])

        # JSON 布尔值 / 浮点 / 非字符串型 reset_hour / reset_minute / reset_tz 同样必须返 400
        for bad_json in (
            {'action': 'save', 'enabled': True, 'limit_gb': 10, 'reset_hour': True},
            {'action': 'save', 'enabled': True, 'limit_gb': 10, 'reset_hour': 1.5},
            {'action': 'save', 'enabled': True, 'limit_gb': 10, 'reset_minute': False},
            {'action': 'save', 'enabled': True, 'limit_gb': 10, 'reset_minute': 30.5},
            {'action': 'save', 'enabled': True, 'limit_gb': 10, 'reset_tz': 8},
            {'action': 'save', 'enabled': True, 'limit_gb': 10, 'reset_tz': True},
        ):
            with self.subTest(bad_json=bad_json):
                raw_j = json.dumps(bad_json).encode('utf-8')
                code, payload, _, _ = self._call_post(
                    data, raw_j,
                    headers={'Content-Length': str(len(raw_j)), 'Content-Type': 'application/json'},
                )
                self.assertEqual(code, 400, f'非法 JSON 参数应返回 400: {bad_json} -> {payload}')
                self.assertFalse(payload['ok'])

        # 累计模式省略或传空 reset_day/reset_hour/reset_minute/reset_tz 必须合法并保留旧计划
        data_cum = {'users': {}, 'node_traffic_quota': {
            'reset_day': 18, 'reset_hour': 9, 'reset_minute': 45, 'reset_tz': 'America/Los_Angeles',
        }}
        for extra in ({}, {'reset_day': '', 'reset_hour': '', 'reset_minute': '', 'reset_tz': ''}):
            form_ok = {'action': 'save', 'enabled': 'true', 'mode': 'iface_tx',
                       'limit_gb': '50', 'reset_mode': 'cumulative'}
            form_ok.update(extra)
            code, payload, _, _ = self._call_post(data_cum, urllib.parse.urlencode(form_ok).encode('utf-8'))
            self.assertEqual(code, 200, payload)
            self.assertEqual(payload['quota']['reset_mode'], 'cumulative')
            self.assertEqual(payload['quota']['reset_day'], 18)
            self.assertEqual(payload['quota']['reset_hour'], 9)
            self.assertEqual(payload['quota']['reset_minute'], 45)
            self.assertEqual(payload['quota']['reset_tz'], 'America/Los_Angeles')

    def test_changing_schedule_tz_or_time_never_clears_usage_and_resets_at_new_boundary(self):
        """修改结算时区或重置时分保存时绝不误清零本周期已用，跨过新定时边界后立刻归零并恢复熔断。"""
        base_ts = _utc_ts(2026, 11, 28, 14, 30, 20)  # 北京时间 2026-11-28 22:30:20
        counters = {'tx_bytes': 200 * GIB, 'rx_bytes': 0, 'interfaces': ['ens4'], 'boot_id': 'b1'}
        data = {
            'users': {},
            'node_traffic_quota': {
                'enabled': True, 'mode': 'iface_tx', 'limit_bytes': 50 * GIB,
                'reset_mode': 'monthly', 'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0,
                'reset_tz': 'UTC', 'cycle_key': '2026-11-01', 'cycle_start_ts': _utc_ts(2026, 11, 1, 0),
                'iface_tx_accum': 60 * GIB, 'iface_baseline_ready': True,
                'last_boot_id': 'b1', 'last_raw_tx': 200 * GIB, 'tripped': True, 'tripped_at': base_ts - 600,
            },
            'traffic_suspend': {'suspended': True, 'units': ['hysteria-server'], 'since': base_ts - 600, 'reasons': ['local_quota']},
        }
        # 1) 在北京时间 22:30:20 把定时规则改为「北京时间 每月 28 日 22:31」保存：绝不误清零 60 GB，保持熔断
        form = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx', 'limit_gb': '50',
            'reset_mode': 'monthly', 'reset_day': '28', 'reset_hour': '22', 'reset_minute': '31',
            'reset_tz': 'Asia/Shanghai', 'calibrate_used_gb': '',
        }).encode('utf-8')
        with mock.patch.object(portal.time, 'time', return_value=base_ts):
            code, payload, _, _ = self._call_post(data, form, counters=counters, active_units=set())
        self.assertEqual(code, 200, payload)
        self.assertEqual(payload['quota']['used_bytes'], 60 * GIB, '改时区与重置时间绝不可误清零已用流量')
        self.assertTrue(payload['quota']['tripped'])
        self.assertEqual(payload['quota']['reset_tz'], 'Asia/Shanghai')
        self.assertEqual(payload['quota']['reset_hour'], 22)
        self.assertEqual(payload['quota']['reset_minute'], 31)
        self.assertEqual(payload['quota']['next_reset_display'], '2026-11-28 22:31 (UTC+08:00)')

        # 2) 守护线程在 22:30:55 巡检：未到 22:31，绝不误清零，保持 60 GB 超限
        q_wait, ev_wait = portal.advance_node_traffic_quota(
            data['node_traffic_quota'], counters, {}, _utc_ts(2026, 11, 28, 14, 30, 55))
        self.assertFalse(ev_wait['did_reset'])
        self.assertEqual(q_wait['used_bytes'], 60 * GIB)
        self.assertTrue(ev_wait['over_limit'])

        # 3) 跨过北京时间 22:31:00（14:31:02 UTC）：守护线程立即自动归零并清除 tripped！
        q_done, ev_done = portal.advance_node_traffic_quota(
            q_wait, counters, {}, _utc_ts(2026, 11, 28, 14, 31, 2))
        self.assertTrue(ev_done['did_reset'])
        self.assertEqual(q_done['used_bytes'], 0)
        self.assertFalse(q_done['tripped'])
        self.assertFalse(ev_done['over_limit'])
        self.assertEqual(q_done['cycle_key'], '2026-11-28')

        # 4) 保持 reset_day 与 reset_mode 完全不变，分别仅改 reset_tz / 仅改 reset_hour / 仅改 reset_minute
        #    （新周期起点均晚于旧周期起点）：保存必须重对齐周期锚点，随后守护线程绝不得误清零已用 40 GB！
        mid_ts = _utc_ts(2026, 11, 15, 10, 0, 0)
        for label, init_sched, new_sched in (
            ('仅改时区', {'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0, 'reset_tz': 'Asia/Shanghai'},
             {'reset_day': '1', 'reset_hour': '0', 'reset_minute': '0', 'reset_tz': 'UTC'}),
            ('仅改小时', {'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0, 'reset_tz': 'Asia/Shanghai'},
             {'reset_day': '1', 'reset_hour': '8', 'reset_minute': '0', 'reset_tz': 'Asia/Shanghai'}),
            ('仅改分钟', {'reset_day': 1, 'reset_hour': 8, 'reset_minute': 0, 'reset_tz': 'Asia/Shanghai'},
             {'reset_day': '1', 'reset_hour': '8', 'reset_minute': '30', 'reset_tz': 'Asia/Shanghai'}),
        ):
            with self.subTest(case=label):
                init_ck, init_start, _ = portal.node_quota_cycle_window(
                    mid_ts, init_sched['reset_day'], init_sched['reset_hour'],
                    init_sched['reset_minute'], init_sched['reset_tz'])
                d_iso = {
                    'users': {},
                    'node_traffic_quota': dict(
                        enabled=True, mode='iface_tx', limit_bytes=100 * GIB, reset_mode='monthly',
                        cycle_key=init_ck, cycle_start_ts=init_start,
                        iface_tx_accum=40 * GIB, iface_baseline_ready=True,
                        last_boot_id='b1', last_raw_tx=200 * GIB,
                        **init_sched,
                    ),
                }
                body_iso = urllib.parse.urlencode(dict(
                    action='save', enabled='true', mode='iface_tx', limit_gb='100',
                    reset_mode='monthly', calibrate_used_gb='', **new_sched,
                )).encode('utf-8')
                with mock.patch.object(portal.time, 'time', return_value=mid_ts):
                    c_iso, p_iso, _, _ = self._call_post(d_iso, body_iso, counters=counters)
                self.assertEqual(c_iso, 200, p_iso)
                self.assertEqual(p_iso['quota']['used_bytes'], 40 * GIB, f'{label}保存瞬间误清零')
                q_next, ev_next = portal.advance_node_traffic_quota(
                    d_iso['node_traffic_quota'], counters, {}, mid_ts + 5)
                self.assertFalse(ev_next['did_reset'], f'{label}后守护线程 5 秒巡检误清零本周期已用')
                self.assertEqual(q_next['used_bytes'], 40 * GIB)

    def test_post_save_calibrate_immediate_trip_raise_limit_and_reset_recovery(self):
        """校准已用流量留空不变、填超限立即硬熔断、调高限额恢复、手动清零恢复。"""
        data = {'users': {'u1': {'used_bytes': 2 * GIB}}}
        counters = {'tx_bytes': 500 * GIB, 'rx_bytes': 100 * GIB, 'interfaces': ['ens4'], 'boot_id': 'b1'}
        active = {'hysteria-server', 'xray'}

        # 1) 启用 100 GB + 校准 80 GB：不熔断，已用精确校准为 80 GB
        body1 = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx',
            'limit_gb': '100', 'reset_mode': 'monthly', 'reset_day': '15', 'calibrate_used_gb': '80',
        }).encode('utf-8')
        code, payload, active, _ = self._call_post(data, body1, counters=counters, active_units=active)
        self.assertEqual(code, 200, payload)
        self.assertEqual(payload['quota']['used_bytes'], 80 * GIB)
        self.assertFalse(payload['quota']['tripped'])
        self.assertEqual(active, {'hysteria-server', 'xray'})

        # 2) 留空 calibrate_used_gb 保存：已用保持 80 GB 不变
        body2 = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx',
            'limit_gb': '90', 'reset_mode': 'monthly', 'reset_day': '15', 'calibrate_used_gb': '',
        }).encode('utf-8')
        code, payload, active, _ = self._call_post(data, body2, counters=counters, active_units=active)
        self.assertEqual(code, 200, payload)
        self.assertEqual(payload['quota']['used_bytes'], 80 * GIB)
        self.assertFalse(payload['quota']['tripped'])

        # 3) 校准为 95 GB（>= 90 GB）：立刻触发硬熔断关停全部对外代理服务
        body3 = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx',
            'limit_gb': '90', 'reset_mode': 'cumulative', 'reset_day': '15', 'calibrate_used_gb': '95',
        }).encode('utf-8')
        code, payload, active, _ = self._call_post(data, body3, counters=counters, active_units=active)
        self.assertEqual(code, 200, payload)
        self.assertTrue(payload['quota']['tripped'])
        self.assertTrue(payload['suspended'])
        self.assertEqual(active, set())

        # 4) 手动清零 action=reset：累计归 0、自动解除本机熔断并拉起服务
        body4 = urllib.parse.urlencode({'action': 'reset'}).encode('utf-8')
        code, payload, active, _ = self._call_post(data, body4, counters=counters, active_units=active)
        self.assertEqual(code, 200, payload)
        self.assertEqual(payload['quota']['used_bytes'], 0)
        self.assertFalse(payload['quota']['tripped'])
        self.assertFalse(payload['suspended'])
        self.assertEqual(active, {'hysteria-server', 'xray'})

        # 5) JSON 格式也同样可用：再次校准超限熔断，然后调高限额恢复
        j1 = json.dumps({'action': 'save', 'enabled': True, 'mode': 'iface_tx', 'limit_gb': 10,
                         'reset_mode': 'cumulative', 'reset_day': 1, 'calibrate_used_gb': 12}).encode('utf-8')
        code, payload, active, _ = self._call_post(
            data, j1, headers={'Content-Length': str(len(j1)), 'Content-Type': 'application/json'},
            counters=counters, active_units=active)
        self.assertEqual(code, 200)
        self.assertTrue(payload['quota']['tripped'])
        self.assertEqual(active, set())

        j2 = json.dumps({'action': 'save', 'enabled': True, 'mode': 'iface_tx', 'limit_gb': 50,
                         'reset_mode': 'cumulative', 'reset_day': 1, 'calibrate_used_gb': ''}).encode('utf-8')
        code, payload, active, _ = self._call_post(
            data, j2, headers={'Content-Length': str(len(j2)), 'Content-Type': 'application/json'},
            counters=counters, active_units=active)
        self.assertEqual(code, 200)
        self.assertFalse(payload['quota']['tripped'])
        self.assertEqual(active, {'hysteria-server', 'xray'})

    def test_reenable_after_cross_month_and_calibrate_never_reset_by_worker(self):
        """缺陷 1 回归：停用跨月再开启或手动校准时立即重对齐当前周期，5 秒后守护线程绝不误归零。"""
        # 上月周期起点：北京时间 2026-10-01 00:00（UTC 2026-09-30 16:00）
        old_start = _utc_ts(2026, 9, 30, 16, 0, 0)
        # 当前时刻已跨入下月：北京时间 2026-11-15 10:00（UTC 2026-11-15 02:00）
        now_ts = _utc_ts(2026, 11, 15, 2, 0, 0)
        expected_start = _utc_ts(2026, 10, 31, 16, 0, 0)
        counters = {'tx_bytes': 120 * GIB, 'rx_bytes': 40 * GIB, 'interfaces': ['ens4'], 'boot_id': 'b1'}

        # 场景 A：停用跨月后重新开启并手动校准 5 GB（不改重置日/时分/时区）
        data_a = {
            'users': {},
            'node_traffic_quota': {
                'enabled': False, 'mode': 'iface_tx', 'limit_bytes': 100 * GIB,
                'reset_mode': 'monthly', 'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0,
                'reset_tz': 'Asia/Shanghai', 'cycle_key': '2026-10-01', 'cycle_start_ts': old_start,
                'iface_tx_accum': 2 * GIB, 'iface_baseline_ready': True,
                'last_boot_id': 'b1', 'last_raw_tx': 100 * GIB, 'last_raw_rx': 20 * GIB,
            },
        }
        body_a = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx', 'limit_gb': '100',
            'reset_mode': 'monthly', 'reset_day': '1', 'reset_hour': '0', 'reset_minute': '0',
            'reset_tz': 'Asia/Shanghai', 'calibrate_used_gb': '5',
        }).encode('utf-8')
        with mock.patch.object(portal.time, 'time', return_value=now_ts):
            code, payload, _, _ = self._call_post(data_a, body_a, counters=counters)
        self.assertEqual(code, 200, payload)
        self.assertEqual(data_a['node_traffic_quota']['cycle_key'], '2026-11-01')
        self.assertEqual(data_a['node_traffic_quota']['cycle_start_ts'], expected_start)
        self.assertEqual(payload['quota']['used_bytes'], 5 * GIB)

        # 模拟守护线程 5 秒后按 allow_auto_reset=True 巡检，并再走一次完整 step_node_traffic_quota 闭环
        q_adv, ev_adv = portal.advance_node_traffic_quota(
            data_a['node_traffic_quota'], counters, {}, now_ts + 5, allow_auto_reset=True)
        self.assertFalse(ev_adv['did_reset'], '停用跨月再开启并校准后 5 秒绝不可被误清零')
        self.assertEqual(q_adv['used_bytes'], 5 * GIB)

        step_ns = _extract_serve_closure(
            ('set_traffic_suspension', '_set_traffic_suspension', 'step_node_traffic_quota'),
            {
                'data': data_a, 'data_lock': threading.RLock(), 'traffic_suspend_lock': threading.Lock(),
                'Path': empty_service_path, 'node_quota_lock': threading.Lock(),
                'quota_saves': portal.QuotaSaveSchedule(time.monotonic()),
                'TRAFFIC_SUSPEND_UNITS': ('hysteria-server',),
                '_unit_active': lambda u: True,
                'node_traffic_counters': lambda: dict(counters),
                'save_data': lambda: None,
                'subprocess': SimpleNamespace(
                    run=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, '', ''),
                    TimeoutExpired=subprocess.TimeoutExpired,
                    SubprocessError=subprocess.SubprocessError,
                ),
            },
        )
        step_ns['step_node_traffic_quota'](now_ts=now_ts + 5)
        self.assertEqual(data_a['node_traffic_quota']['used_bytes'], 5 * GIB)
        self.assertEqual(data_a['node_traffic_quota']['cycle_start_ts'], expected_start)

        # 场景 B：停用跨月后仅重新开启（不填校准、不改计划），保留历史 3 GB 且同样对齐当前周期不误归零
        data_b = copy.deepcopy(data_a)
        data_b['node_traffic_quota'].update(
            enabled=False, cycle_key='2026-10-01', cycle_start_ts=old_start, iface_tx_accum=3 * GIB)
        body_b = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx', 'limit_gb': '100',
            'reset_mode': 'monthly', 'reset_day': '1', 'reset_hour': '0', 'reset_minute': '0',
            'reset_tz': 'Asia/Shanghai', 'calibrate_used_gb': '',
        }).encode('utf-8')
        with mock.patch.object(portal.time, 'time', return_value=now_ts):
            code_b, payload_b, _, _ = self._call_post(data_b, body_b, counters=counters)
        self.assertEqual(code_b, 200, payload_b)
        self.assertEqual(data_b['node_traffic_quota']['cycle_start_ts'], expected_start)
        q_b2, ev_b2 = portal.advance_node_traffic_quota(
            data_b['node_traffic_quota'], counters, {}, now_ts + 5, allow_auto_reset=True)
        self.assertFalse(ev_b2['did_reset'])
        self.assertEqual(q_b2['used_bytes'], 3 * GIB)

        # 场景 C：原本已启用态在刚跨月的 5 秒窗口内手动校准 5 GB（不改计划），5 秒后同样绝不误归零
        data_c = copy.deepcopy(data_a)
        data_c['node_traffic_quota'].update(
            enabled=True, cycle_key='2026-10-01', cycle_start_ts=old_start, iface_tx_accum=90 * GIB)
        cross_ts = expected_start + 2  # 刚跨过 11 月 1 日 00:00 两秒，守护线程尚未执行该轮
        with mock.patch.object(portal.time, 'time', return_value=cross_ts):
            code_c, payload_c, _, _ = self._call_post(data_c, body_a, counters=counters)
        self.assertEqual(code_c, 200, payload_c)
        self.assertEqual(data_c['node_traffic_quota']['cycle_start_ts'], expected_start)
        q_c2, ev_c2 = portal.advance_node_traffic_quota(
            data_c['node_traffic_quota'], counters, {}, cross_ts + 5, allow_auto_reset=True)
        self.assertFalse(ev_c2['did_reset'], '启用态跨月瞬间手动校准后 5 秒绝不可被误清零')
        self.assertEqual(q_c2['used_bytes'], 5 * GIB)

    def test_iface_tx_calibration_clears_stale_rx_accum_before_switching_to_both(self):
        """缺陷 2 回归：仅出站（iface_tx）手动校准同步清零历史入站累计（iface_rx_accum），切回双向总计无残留暴涨。"""
        now_ts = _utc_ts(2026, 11, 15, 2, 0, 0)
        counters = {'tx_bytes': 200 * GIB, 'rx_bytes': 300 * GIB, 'interfaces': ['ens4'], 'boot_id': 'b1'}
        active = {'hysteria-server', 'xray'}
        data = {
            'users': {},
            'node_traffic_quota': {
                'enabled': True, 'mode': 'iface_tx', 'limit_bytes': 20 * GIB,
                'reset_mode': 'monthly', 'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0,
                'reset_tz': 'Asia/Shanghai', 'cycle_key': '2026-11-01',
                'cycle_start_ts': _utc_ts(2026, 10, 31, 16, 0, 0),
                'iface_tx_accum': 8 * GIB, 'iface_rx_accum': 30 * GIB,
                'iface_baseline_ready': True, 'last_boot_id': 'b1',
                'last_raw_tx': 200 * GIB, 'last_raw_rx': 300 * GIB,
            },
        }
        # 1) 在 iface_tx 下手动校准为 5 GB：必须同时清零 30 GB 历史 iface_rx_accum
        body_cal = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_tx', 'limit_gb': '20',
            'reset_mode': 'monthly', 'reset_day': '1', 'reset_hour': '0', 'reset_minute': '0',
            'reset_tz': 'Asia/Shanghai', 'calibrate_used_gb': '5',
        }).encode('utf-8')
        with mock.patch.object(portal.time, 'time', return_value=now_ts):
            code1, payload1, active, _ = self._call_post(data, body_cal, counters=counters, active_units=active)
        self.assertEqual(code1, 200, payload1)
        self.assertEqual(data['node_traffic_quota']['iface_tx_accum'], 5 * GIB)
        self.assertEqual(data['node_traffic_quota']['iface_rx_accum'], 0, '仅出站校准必须同步归零历史入站累计')
        self.assertEqual(payload1['quota']['used_bytes'], 5 * GIB)

        # 2) 切换口径为 iface_both（留空校准）：已用必须精确为 5 GB（绝不能叠加 30 GB 变 35 GB 触发 20 GB 误熔断）
        body_both = urllib.parse.urlencode({
            'action': 'save', 'enabled': 'true', 'mode': 'iface_both', 'limit_gb': '20',
            'reset_mode': 'monthly', 'reset_day': '1', 'reset_hour': '0', 'reset_minute': '0',
            'reset_tz': 'Asia/Shanghai', 'calibrate_used_gb': '',
        }).encode('utf-8')
        with mock.patch.object(portal.time, 'time', return_value=now_ts + 5):
            code2, payload2, active, _ = self._call_post(data, body_both, counters=counters, active_units=active)
        self.assertEqual(code2, 200, payload2)
        self.assertEqual(payload2['quota']['used_bytes'], 5 * GIB)
        self.assertEqual(payload2['quota']['iface_rx_bytes'], 0)
        self.assertFalse(payload2['quota']['tripped'], '切双向总计不应因历史入站残留误熔断')
        self.assertEqual(active, {'hysteria-server', 'xray'})

    def test_cli_merge_refresh_and_adopt_preserve_node_traffic_quota(self):
        """merge_cli_owned_state / refresh / adopt 绝不可清除已配置的 node_traffic_quota 与 traffic_suspend。"""
        quota_cfg = {
            'enabled': True, 'mode': 'iface_tx', 'limit_bytes': 120 * GIB,
            'reset_mode': 'monthly', 'reset_day': 10, 'reset_hour': 8, 'reset_minute': 30,
            'reset_tz': 'America/Los_Angeles', 'iface_tx_accum': 45 * GIB,
            'tripped': False,
        }
        susp_cfg = {'suspended': True, 'units': ['hysteria-server'], 'since': 1700000000, 'reasons': ['local_quota']}

        # 1) merge_cli_owned_state
        mem = {'port': 10000, 'api_key': 'old', 'node_traffic_quota': copy.deepcopy(quota_cfg),
               'traffic_suspend': copy.deepcopy(susp_cfg), 'users': {portal.MASTER_USER_ID: {'password': 'p1'}}}
        disk = {'port': 10001, 'api_key': 'new-key', 'users': {portal.MASTER_USER_ID: {'password': 'p2'}}}
        portal.merge_cli_owned_state(mem, disk)
        self.assertEqual(mem['api_key'], 'new-key')
        self.assertEqual(mem['node_traffic_quota'], quota_cfg)
        self.assertEqual(mem['traffic_suspend'], susp_cfg)

        # 2) refresh & adopt 全流程保留
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta = {
                'public_ip': '192.0.2.1', 'server_name': 'hy2.example.com', 'listen_port': 27490,
                'auth_password': 'secret-pass', 'obfs_password': 'obfs-secret', 'is_insecure': False,
                'hop_port_range': '20000-40000', 'subscription_port': 11690,
            }
            (root / 'client_meta.json').write_text(json.dumps(meta), encoding='utf-8')
            portal.prepare(root / 'client_meta.json', 28888)
            pfile = root / 'portal.json'
            pdata = json.loads(pfile.read_text(encoding='utf-8'))
            pdata['node_traffic_quota'] = copy.deepcopy(quota_cfg)
            pdata['traffic_suspend'] = copy.deepcopy(susp_cfg)
            pfile.write_text(json.dumps(pdata, ensure_ascii=False), encoding='utf-8')

            with mock.patch.object(portal, 'qr_svg_for', return_value=None):
                portal.refresh(root / 'client_meta.json')
            after_refresh = json.loads(pfile.read_text(encoding='utf-8'))
            self.assertEqual(after_refresh.get('node_traffic_quota'), quota_cfg)
            self.assertEqual(after_refresh.get('traffic_suspend'), susp_cfg)

            with mock.patch.object(portal, 'qr_svg_for', return_value=None), \
                 mock.patch.object(portal, 'restore_egress_into_config', return_value=None):
                portal.adopt(root / 'client_meta.json', 28889)
            after_adopt = json.loads(pfile.read_text(encoding='utf-8'))
            self.assertEqual(after_adopt.get('node_traffic_quota'), quota_cfg)
            self.assertEqual(after_adopt.get('traffic_suspend'), susp_cfg)

    def test_live_http_server_routes_auth_and_traffic_speed_embedding(self):
        """起真实门户进程验证：GET/POST <prefix>node-traffic-quota、traffic-speed 摘要与 /api/v1 隔离。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with socket.socket() as s:
                s.bind(('127.0.0.1', 0))
                port = s.getsockname()[1]
            meta = {
                'public_ip': '192.0.2.9', 'server_name': 'quota.example.com', 'listen_port': 27490,
                'auth_password': 'pw-test-only', 'obfs_password': '', 'is_insecure': False,
                'hop_port_range': '20000-40000', 'subscription_port': 11690,
            }
            (root / 'client_meta.json').write_text(json.dumps(meta), encoding='utf-8')
            portal.prepare(root / 'client_meta.json', port)
            pdata = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            access = json.loads((root / 'portal-access.json').read_text(encoding='utf-8'))
            prefix = '/' + pdata['token'] + '/'
            basic = 'Basic ' + base64.b64encode(f"{access['username']}:{access['password']}".encode()).decode()
            bearer = 'Bearer ' + pdata['api_key']

            proc = subprocess.Popen(
                [sys.executable, str(ROOT / 'portal.py'), 'serve', str(root / 'portal.json')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(80):
                    try:
                        with socket.create_connection(('127.0.0.1', port), 0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('真实门户服务未能按时启动')

                def req(method, path, body=None, headers=None):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                    try:
                        conn.request(method, path, body=body, headers=headers or {})
                        r = conn.getresponse()
                        return r.status, r.read()
                    finally:
                        conn.close()

                # 1) 匿名访问 GET/POST 均返 401；低权限 /api/v1/node-traffic-quota 返 404
                self.assertEqual(req('GET', prefix + 'node-traffic-quota')[0], 401)
                self.assertEqual(
                    req('POST', prefix + 'node-traffic-quota', b'action=reset',
                        headers={'Origin': f'http://127.0.0.1:{port}'})[0],
                    401,
                )
                self.assertEqual(req('GET', '/api/v1/node-traffic-quota', headers={'Authorization': bearer})[0], 404)
                self.assertEqual(req('POST', '/api/v1/node-traffic-quota', b'{}',
                                     headers={'Authorization': bearer, 'Content-Type': 'application/json'})[0], 404)

                # 2) 已鉴权 GET（含查询串）返回 200 及完整摘要
                st, raw = req('GET', prefix + 'node-traffic-quota?t=1', headers={'Authorization': basic})
                self.assertEqual(st, 200, raw)
                j = json.loads(raw)
                self.assertTrue(j['ok'])
                self.assertEqual(j['quota']['mode'], 'iface_tx')
                self.assertEqual(j['quota']['reset_mode'], 'monthly')

                # 3) 已鉴权 POST 保存多时区与精确时分并校准已用流量，随后 traffic-speed 同步返回新摘要
                form = urllib.parse.urlencode({
                    'action': 'save', 'enabled': 'true', 'mode': 'users_total',
                    'limit_gb': '200', 'reset_mode': 'monthly', 'reset_day': '5',
                    'reset_hour': '8', 'reset_minute': '45', 'reset_tz': 'America/Los_Angeles',
                    'calibrate_used_gb': '50',
                }).encode('utf-8')
                st, raw = req('POST', prefix + 'node-traffic-quota', form, headers={
                    'Authorization': basic, 'Content-Type': 'application/x-www-form-urlencoded'})
                self.assertEqual(st, 200, raw)
                pj = json.loads(raw)
                self.assertTrue(pj['ok'])
                self.assertEqual(pj['quota']['used_bytes'], 50 * GIB)
                self.assertEqual(pj['quota']['percent'], 25.0)
                self.assertEqual(pj['quota']['reset_hour'], 8)
                self.assertEqual(pj['quota']['reset_minute'], 45)
                self.assertEqual(pj['quota']['reset_tz'], 'America/Los_Angeles')
                self.assertEqual(pj['quota']['reset_tz_label'], '美国太平洋时间')
                self.assertTrue(pj['quota']['next_reset_beijing_display'])

                st, raw = req('GET', prefix + 'traffic-speed', headers={'Authorization': basic})
                self.assertEqual(st, 200, raw)
                sj = json.loads(raw)
                self.assertIn('node_traffic_quota', sj)
                self.assertEqual(sj['node_traffic_quota']['used_bytes'], 50 * GIB)
                self.assertEqual(sj['node_traffic_quota']['limit_bytes'], 200 * GIB)
                self.assertEqual(sj['node_traffic_quota']['mode'], 'users_total')
                self.assertEqual(sj['node_traffic_quota']['reset_tz'], 'America/Los_Angeles')
                self.assertEqual(sj['node_traffic_quota']['reset_hour'], 8)
                self.assertEqual(sj['node_traffic_quota']['reset_minute'], 45)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()


class FrontendQuotaUiAndCspTests(unittest.TestCase):
    """前端 HTML、无裸花括号、CSP 哈希、登录页隔离以及 Node 真实脚本交互验证。"""

    def test_html_has_quota_card_banner_no_braces_no_inline_handlers_and_login_no_leak(self):
        meta = {
            'public_ip': '192.0.2.1', 'server_name': 'hy2.example.com', 'listen_port': 27490,
            'auth_password': 'pw', 'obfs_password': '', 'is_insecure': False,
            'hop_port_range': '20000-40000', 'subscription_port': 11690,
        }
        page = portal.page_html(meta, 'hysteria2://pw@hy2.example.com:27490/', '#s', 'c', '{}',
                                users={}, api_key='k', token='tok', session_secret='sec',
                                username='u', password='p')
        html_part = page.split('<script', 1)[0]
        # 无裸 Python f-string 花括号
        self.assertEqual(re.findall(r'\{[A-Za-z_][A-Za-z0-9_]*\}', html_part), [])
        # 无内联事件处理器（CSP 红线）
        self.assertIsNone(re.search(r'\son(?:click|change|submit|input)\s*=', html_part, re.I))
        # 必需 DOM 节点齐全（含折叠切换按钮、可折叠设置面板、剩余额度、结算时区与时分下拉）
        for eid in ('node-quota-alert-banner', 'btn-quota-banner-goto', 'node-quota-header-badge',
                    'node-quota-card', 'nq-status-pill', 'nq-usage-text', 'nq-usage-used', 'nq-usage-limit',
                    'nq-remaining-text', 'nq-percent-text', 'nq-progress-bar',
                    'nq-meta-mode', 'nq-meta-ifaces', 'nq-meta-reset', 'nq-trip-notice',
                    'btn-nq-toggle-settings', 'nq-toggle-label', 'nq-settings-panel', 'btn-nq-collapse-settings',
                    'nq-enabled', 'nq-limit-gb', 'nq-mode', 'nq-reset-mode',
                    'nq-reset-tz-wrap', 'nq-reset-tz', 'nq-reset-day-wrap', 'nq-reset-day',
                    'nq-reset-time-wrap', 'nq-reset-hour', 'nq-reset-minute', 'nq-calibrate-gb',
                    'btn-nq-save', 'btn-nq-reset', 'btn-nq-refresh', 'nq-msg'):
            self.assertIn(f'id="{eid}"', html_part, f'首页缺少必要节点 id={eid}')
        for ctl_id in ('nq-enabled', 'nq-limit-gb', 'nq-mode', 'nq-reset-mode',
                       'nq-reset-tz', 'nq-reset-day', 'nq-reset-hour', 'nq-reset-minute', 'nq-calibrate-gb'):
            self.assertIn(f'for="{ctl_id}"', html_part, f'控件缺少无障碍 label for={ctl_id}')
        # 标题去除英文缩写、版本不低于 2.78、默认折叠且熔断提示位于折叠区之外、时分采用屏读隐藏无障碍标签
        self.assertGreaterEqual(tuple(int(x) for x in portal.PORTAL_VERSION.split('.')), (2, 78))
        self.assertNotIn('防 VPS 超量', html_part)
        self.assertIn('节点总流量限额与自动熔断', html_part)
        self.assertIn('id="btn-nq-toggle-settings" aria-expanded="false" aria-controls="nq-settings-panel"', html_part)
        self.assertIn('id="nq-settings-panel" hidden', html_part)
        self.assertLess(html_part.index('id="nq-trip-notice"'), html_part.index('id="nq-settings-panel"'),
                        '熔断提示必须位于折叠设置区之外，确保默认折叠态仍醒目可见')
        self.assertIn('class="sr-only" for="nq-reset-hour"', html_part)
        self.assertIn('class="sr-only" for="nq-reset-minute"', html_part)
        self.assertIn('每月定时自动重置（到期自动清零并恢复）', html_part)
        self.assertIn('value="Asia/Shanghai" selected', html_part)
        self.assertIn('value="America/Los_Angeles"', html_part)
        self.assertIn('value="UTC+05:30"', html_part)
        self.assertIn('<optgroup label="全球固定时区偏移（无夏令时）">', html_part)
        self.assertIn('>23 时</option>', html_part)
        self.assertIn('>59 分</option>', html_part)
        self.assertIn('>每月 31 日</option>', html_part)

        # CSP 哈希必须覆盖 SCRIPT 且不允许 unsafe-inline
        policy = portal.content_policy()
        digest = base64.b64encode(hashlib.sha256(portal.SCRIPT.encode()).digest()).decode()
        self.assertIn('sha256-' + digest, policy)
        self.assertNotIn('unsafe-inline', policy.split('script-src', 1)[1].split(';', 1)[0])

        # 未登录页绝不泄露节点总流量限额卡片或配置标识
        login_page = portal.login_html('tok')
        for secret_id in ('node-quota-card', 'node-traffic-quota', 'node-quota-alert-banner'):
            self.assertNotIn(secret_id, login_page)

    @unittest.skipUnless(NODE, 'requires node')
    def test_real_portal_script_renders_polling_banner_save_and_reset(self):
        """在 Node 中执行整份真实 portal.SCRIPT，验证轮询更新、横幅跳转、表单保存与清零确认。"""
        after = r"""
async ctx => {
  const posted = [];
  let currentQuota = {
    enabled: true, mode: 'iface_tx', mode_label: '物理出口网卡（仅出站）',
    limit_bytes: 100 * 1073741824, limit_gb: 100, used_bytes: 100 * 1073741824,
    percent: 100.0, remaining_bytes: 0, reset_mode: 'monthly', reset_day: 15,
    reset_hour: 8, reset_minute: 30, reset_tz: 'America/Los_Angeles',
    reset_tz_label: '美国太平洋时间', reset_tz_offset: 'UTC-08:00',
    next_reset_display: '2026-12-15 08:30 (UTC-08:00)',
    next_reset_beijing_display: '2026-12-16 00:30',
    next_reset_text: '2026-12-15 08:30 (UTC-08:00)', interfaces: ['ens4'],
    tripped: true, tripped_at: 1763200000, suspended: true,
    suspend_reasons: ['local_quota'], controller_suspended: false,
  };
  ctx.setRespond(async (url, init) => {
    const method = (init && init.method) || 'GET';
    if (url.endsWith('traffic-speed')) {
      return new Response(JSON.stringify({
        ok: true, node_tx: 0, node_rx: 0, users: {}, total_used_bytes: 0,
        node_traffic_quota: currentQuota,
      }), {status: 200});
    }
    if (url.endsWith('node-traffic-quota') && method === 'GET') {
      return new Response(JSON.stringify({ok: true, quota: currentQuota}), {status: 200});
    }
    if (url.endsWith('node-traffic-quota') && method === 'POST') {
      posted.push(String(init.body || ''));
      const params = new URLSearchParams(String(init.body || ''));
      if (params.get('action') === 'reset') {
        currentQuota = Object.assign({}, currentQuota, {used_bytes: 0, percent: 0, tripped: false, suspended: false, suspend_reasons: []});
      } else {
        currentQuota = Object.assign({}, currentQuota, {
          enabled: params.get('enabled') === 'true',
          limit_gb: Number(params.get('limit_gb') || 0),
          limit_bytes: Number(params.get('limit_gb') || 0) * 1073741824,
          reset_mode: params.get('reset_mode') || 'monthly',
          reset_day: params.has('reset_day') ? Number(params.get('reset_day')) : currentQuota.reset_day,
          reset_hour: params.has('reset_hour') ? Number(params.get('reset_hour')) : currentQuota.reset_hour,
          reset_minute: params.has('reset_minute') ? Number(params.get('reset_minute')) : currentQuota.reset_minute,
          reset_tz: params.has('reset_tz') ? params.get('reset_tz') : currentQuota.reset_tz,
          used_bytes: 20 * 1073741824, percent: 10.0, tripped: false, suspended: false,
        });
      }
      return new Response(JSON.stringify({ok: true, message: '操作成功', quota: currentQuota}), {status: 200});
    }
    return new Response(JSON.stringify({ok: true}), {status: 200});
  });

  // 触发一次限额加载与轮询刷新，确认红色横幅、徽章、进度条以及折合北京时间状态栏立即渲染
  await ctx.sandbox.loadNodeQuota(true);
  await ctx.sandbox.pollTrafficSpeed();
  const trippedView = {
    bannerDisplay: ctx.els['node-quota-alert-banner'].style.display,
    badgeText: ctx.els['node-quota-header-badge'].textContent,
    progressWidth: ctx.els['nq-progress-bar'].style.width,
    ifacesText: ctx.els['nq-meta-ifaces'].textContent,
    metaResetText: ctx.els['nq-meta-reset'].textContent,
    formSynced: {
      tz: ctx.els['nq-reset-tz'].value,
      day: ctx.els['nq-reset-day'].value,
      hour: ctx.els['nq-reset-hour'].value,
      minute: ctx.els['nq-reset-minute'].value,
    },
  };

  // 点击顶部红色横幅跳转按钮应切到 users 页签
  ctx.els['btn-quota-banner-goto'].click();
  await ctx.tick();
  const tabAfterGoto = ctx.state().tab;

  // 先在 monthly 模式下修改时区、日、时、分并保存，确认完整透传 4 个定时参数
  ctx.els['nq-reset-mode'].value = 'monthly';
  ctx.els['nq-reset-mode'].dispatch('change');
  ctx.els['nq-reset-tz'].value = 'Asia/Shanghai';
  ctx.els['nq-reset-day'].value = '20';
  ctx.els['nq-reset-hour'].value = '9';
  ctx.els['nq-reset-minute'].value = '45';
  ctx.els['nq-limit-gb'].value = '150';
  ctx.els['btn-nq-save'].click();
  await ctx.tick();

  // 切换为累计模式时隐藏全部按月控件；即使隐藏控件残留非法值，保存也不得附带任何脏定时参数
  ctx.els['nq-reset-day'].value = '99';
  ctx.els['nq-reset-hour'].value = '99';
  ctx.els['nq-reset-minute'].value = '99';
  ctx.els['nq-reset-tz'].value = 'Bad/Zone';
  ctx.els['nq-reset-mode'].value = 'cumulative';
  ctx.els['nq-reset-mode'].dispatch('change');
  const hiddenWhenCumulative = {
    tz: ctx.els['nq-reset-tz-wrap'].style.display,
    day: ctx.els['nq-reset-day-wrap'].style.display,
    time: ctx.els['nq-reset-time-wrap'].style.display,
  };

  // 修改表单并点击保存（含校准值），保存后校准框应自动清空且熔断横幅消失
  ctx.els['nq-enabled'].checked = true;
  ctx.els['nq-limit-gb'].value = '200';
  ctx.els['nq-calibrate-gb'].value = '20';
  ctx.els['btn-nq-save'].click();
  await ctx.tick();
  const afterSave = {
    calibrateAfter: ctx.els['nq-calibrate-gb'].value,
    bannerDisplay: ctx.els['node-quota-alert-banner'].style.display,
    badgeText: ctx.els['node-quota-header-badge'].textContent,
  };

  // 点击清零（模拟确认框确认）：发送 action=reset 并归零
  ctx.sandbox.showConfirm = async () => true;
  ctx.els['btn-nq-reset'].click();
  await ctx.tick();
  const afterReset = {
    progressWidth: ctx.els['nq-progress-bar'].style.width,
    posted,
  };

  // 验证「刷新状态」按钮在 500 服务端错误与 401 登录过期时如实报红，绝不谎报成功
  ctx.setRespond(async () => new Response(JSON.stringify({ok: false, error: '后端读取超时'}), {status: 500}));
  ctx.els['btn-nq-refresh'].click();
  await ctx.tick();
  const refresh500 = {text: ctx.els['nq-msg'].textContent, cls: ctx.els['nq-msg'].className};

  ctx.setRespond(async () => new Response('Authentication required', {status: 401}));
  ctx.els['btn-nq-refresh'].click();
  await ctx.tick();
  const refresh401 = {text: ctx.els['nq-msg'].textContent, cls: ctx.els['nq-msg'].className};

  return {trippedView, tabAfterGoto, hiddenWhenCumulative, afterSave, afterReset, refresh500, refresh401};
}
"""
        report = run_portal_page(page_model(), '', after=after)
        self.assertEqual(report['errors'], [], report['errors'])
        out = report['after']
        self.assertEqual(out['trippedView']['bannerDisplay'], 'flex')
        self.assertIn('已熔断停服', out['trippedView']['badgeText'])
        self.assertEqual(out['trippedView']['progressWidth'], '100%')
        self.assertEqual(out['trippedView']['ifacesText'], 'ens4')
        self.assertIn('每月 15 日 08:30（美国太平洋时间）', out['trippedView']['metaResetText'])
        self.assertIn('约北京时间 2026-12-16 00:30', out['trippedView']['metaResetText'])
        self.assertEqual(out['trippedView']['formSynced'], {
            'tz': 'America/Los_Angeles', 'day': '15', 'hour': '8', 'minute': '30',
        })
        self.assertEqual(out['tabAfterGoto'], ['pane-users'])
        self.assertEqual(out['hiddenWhenCumulative'], {'tz': 'none', 'day': 'none', 'time': 'none'})
        self.assertEqual(out['afterSave']['calibrateAfter'], '')
        self.assertEqual(out['afterSave']['bannerDisplay'], 'none')
        self.assertIn('200', out['afterSave']['badgeText'])
        self.assertEqual(out['afterReset']['progressWidth'], '0%')
        self.assertEqual(len(out['afterReset']['posted']), 3)
        # 第 1 次保存（monthly）必须完整携带 4 个定时字段
        self.assertIn('reset_tz=Asia%2FShanghai', out['afterReset']['posted'][0])
        self.assertIn('reset_day=20', out['afterReset']['posted'][0])
        self.assertIn('reset_hour=9', out['afterReset']['posted'][0])
        self.assertIn('reset_minute=45', out['afterReset']['posted'][0])
        # 第 2 次保存（cumulative）绝不携带任何隐藏控件脏字段
        self.assertIn('action=save', out['afterReset']['posted'][1])
        for omit_k in ('reset_day=', 'reset_hour=', 'reset_minute=', 'reset_tz='):
            self.assertNotIn(omit_k, out['afterReset']['posted'][1])
        # 第 3 次为手动清零
        self.assertIn('action=reset', out['afterReset']['posted'][2])
        self.assertIn('err', out['refresh500']['cls'])
        self.assertIn('后端读取超时', out['refresh500']['text'])
        self.assertIn('err', out['refresh401']['cls'])
        self.assertIn('登录已过期', out['refresh401']['text'])

    @unittest.skipUnless(NODE, 'requires node')
    def test_real_portal_script_collapsible_settings_remaining_and_tripped_tz_display(self):
        """在 Node 中执行真实 portal.SCRIPT，验证折叠态切换、横幅自动展开、剩余额度三态与熔断本地时区提示。"""
        after = r"""
async ctx => {
  const toggleBtn = ctx.els['btn-nq-toggle-settings'];
  const attrs = {};
  toggleBtn.setAttribute = (k, v) => { attrs[k] = String(v); };
  toggleBtn.getAttribute = k => (k in attrs ? attrs[k] : null);

  // 1) 验证初始默认折叠态
  const initialState = {
    panelHidden: ctx.els['nq-settings-panel'].hidden,
    panelIsOpen: ctx.els['nq-settings-panel'].classList.contains('is-open'),
    toggleLabel: ctx.els['nq-toggle-label'].textContent,
  };

  // 2) 点击「修改设置」展开，再点击收起；展开后再点底部「收起设置」收起
  toggleBtn.click();
  const afterExpand = {
    panelHidden: ctx.els['nq-settings-panel'].hidden,
    ariaExpanded: attrs['aria-expanded'],
    toggleLabel: ctx.els['nq-toggle-label'].textContent,
  };
  toggleBtn.click();
  const afterCollapse = {
    panelHidden: ctx.els['nq-settings-panel'].hidden,
    ariaExpanded: attrs['aria-expanded'],
    toggleLabel: ctx.els['nq-toggle-label'].textContent,
  };
  toggleBtn.click();
  ctx.els['btn-nq-collapse-settings'].click();
  const afterBottomCollapse = {
    panelHidden: ctx.els['nq-settings-panel'].hidden,
    ariaExpanded: attrs['aria-expanded'],
  };

  // 3) 剩余额度四态（正常 / 预警 / 熔断 / 未启用）与熔断本地时区提示（含兼容老响应回退）
  const baseQ = {
    enabled: true, mode: 'iface_tx', mode_label: '物理出口网卡（仅出站）',
    limit_bytes: 200 * 1073741824, limit_gb: 200, reset_mode: 'monthly',
    reset_day: 1, reset_hour: 0, reset_minute: 0, reset_tz: 'Asia/Shanghai',
    reset_tz_label: '北京时间', reset_tz_offset: 'UTC+08:00',
    next_reset_display: '2027-01-01 00:00 (UTC+08:00)', next_reset_beijing_display: '',
    interfaces: ['eth0'], suspended: false, suspend_reasons: [], controller_suspended: false,
  };
  ctx.sandbox.renderNodeQuotaSummary(Object.assign({}, baseQ, {
    used_bytes: 15 * 1073741824, remaining_bytes: 185 * 1073741824, percent: 7.5, tripped: false,
  }), false);
  const viewOk = {
    remText: ctx.els['nq-remaining-text'].textContent,
    remCls: ctx.els['nq-remaining-text'].className,
    pctText: ctx.els['nq-percent-text'].textContent,
    usageText: ctx.els['nq-usage-text'].textContent,
  };

  ctx.sandbox.renderNodeQuotaSummary(Object.assign({}, baseQ, {
    used_bytes: 170 * 1073741824, remaining_bytes: 30 * 1073741824, percent: 85.0, tripped: false,
  }), false);
  const viewWarn = {
    remText: ctx.els['nq-remaining-text'].textContent,
    remCls: ctx.els['nq-remaining-text'].className,
    pctCls: ctx.els['nq-percent-text'].className,
  };

  ctx.sandbox.renderNodeQuotaSummary(Object.assign({}, baseQ, {
    used_bytes: 200 * 1073741824, remaining_bytes: 0, percent: 100.0, tripped: true,
    tripped_at: 1796131812,
    tripped_at_display: '2026-12-01 05:30:12 (UTC-08:00)，约北京时间 2026-12-01 21:30:12',
  }), false);
  const viewTrippedTz = {
    remText: ctx.els['nq-remaining-text'].textContent,
    remCls: ctx.els['nq-remaining-text'].className,
    tripDisplay: ctx.els['nq-trip-notice'].style.display,
    tripText: ctx.els['nq-trip-notice'].textContent,
  };

  // 老版本响应缺失 tripped_at_display 时安全回退 UTC 格式化
  ctx.sandbox.renderNodeQuotaSummary(Object.assign({}, baseQ, {
    used_bytes: 200 * 1073741824, remaining_bytes: 0, percent: 100.0, tripped: true,
    tripped_at: 1796131812,
  }), false);
  const viewTrippedLegacy = {
    tripText: ctx.els['nq-trip-notice'].textContent,
  };

  // 折叠态下点击顶部红色横幅跳转按钮，应切到 users 页签并自动展开设置面板
  ctx.els['btn-quota-banner-goto'].click();
  await ctx.tick();
  const afterBannerGoto = {
    tab: ctx.state().tab,
    panelHidden: ctx.els['nq-settings-panel'].hidden,
    ariaExpanded: attrs['aria-expanded'],
  };

  ctx.sandbox.renderNodeQuotaSummary(Object.assign({}, baseQ, {
    enabled: false, limit_bytes: 0, limit_gb: 0, used_bytes: 0, remaining_bytes: 0, percent: 0, tripped: false,
  }), false);
  const viewDisabled = {
    remText: ctx.els['nq-remaining-text'].textContent,
    pctText: ctx.els['nq-percent-text'].textContent,
  };

  return {
    initialState, afterExpand, afterCollapse, afterBottomCollapse,
    viewOk, viewWarn, viewTrippedTz, viewTrippedLegacy, afterBannerGoto, viewDisabled,
  };
}
"""
        report = run_portal_page(page_model(), '', after=after)
        self.assertEqual(report['errors'], [], report['errors'])
        out = report['after']
        self.assertTrue(out['initialState']['panelHidden'])
        self.assertFalse(out['initialState']['panelIsOpen'])
        self.assertEqual(out['initialState']['toggleLabel'], '⚙️ 修改设置')
        self.assertFalse(out['afterExpand']['panelHidden'])
        self.assertEqual(out['afterExpand']['ariaExpanded'], 'true')
        self.assertEqual(out['afterExpand']['toggleLabel'], '收起设置')
        self.assertTrue(out['afterCollapse']['panelHidden'])
        self.assertEqual(out['afterCollapse']['ariaExpanded'], 'false')
        self.assertEqual(out['afterCollapse']['toggleLabel'], '⚙️ 修改设置')
        self.assertTrue(out['afterBottomCollapse']['panelHidden'])
        self.assertEqual(out['afterBottomCollapse']['ariaExpanded'], 'false')
        self.assertEqual(out['viewOk']['remText'], '剩余 185.00 GB')
        self.assertIn('ok', out['viewOk']['remCls'])
        self.assertEqual(out['viewOk']['pctText'], '7.5%')
        self.assertEqual(out['viewWarn']['remText'], '剩余 30.00 GB')
        self.assertIn('warn', out['viewWarn']['remCls'])
        self.assertIn('warn', out['viewWarn']['pctCls'])
        self.assertEqual(out['viewTrippedTz']['remText'], '已用尽')
        self.assertIn('tripped', out['viewTrippedTz']['remCls'])
        self.assertEqual(out['viewTrippedTz']['tripDisplay'], 'block')
        self.assertIn('2026-12-01 05:30:12 (UTC-08:00)，约北京时间 2026-12-01 21:30:12', out['viewTrippedTz']['tripText'])
        self.assertNotIn('2026-12-01 13:30:12 UTC', out['viewTrippedTz']['tripText'])
        self.assertIn('2026-12-01 13:30:12 UTC', out['viewTrippedLegacy']['tripText'])
        self.assertEqual(out['afterBannerGoto']['tab'], ['pane-users'])
        self.assertFalse(out['afterBannerGoto']['panelHidden'])
        self.assertEqual(out['afterBannerGoto']['ariaExpanded'], 'true')
        self.assertEqual(out['viewDisabled']['remText'], '暂未限额')
        self.assertEqual(out['viewDisabled']['pctText'], '未设限')


if __name__ == '__main__':
    unittest.main()
