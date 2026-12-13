"""门户计量运行时：真实累计同步到 used_bytes；旧值另存 legacy_auth_value，不混入新窗口。"""
import contextlib
import copy
import errno
import importlib.util
import json
import math
import os
import pathlib
import stat
import sys
import threading
import time
from datetime import datetime, timezone

ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"
ROOT = pathlib.Path(__file__).parent

def load(name, filename):
    spec=importlib.util.spec_from_file_location(name, ROOT / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError('unable to load module: ' + str(filename))
    mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

core=load('usage_meter_core', 'usage-meter-core-20261007-v1.py')
readers=load('usage_meter_readers', 'usage-meter-readers-20261007-v1.py')
if getattr(core, 'ACCOUNTING_REVISION', None) != ACCOUNTING_REVISION:
    raise RuntimeError('usage_meter_core_revision_mismatch')

def _parse_iso_utc_ts(raw):
    cleaned = raw.strip()
    if cleaned.endswith(('Z', 'z')):
        cleaned = cleaned[:-1] + '+00:00'
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _parse_ts(raw):
    """把 ISO 字符串或有限数值时间戳转为 UTC epoch 秒；非法抛 ValueError。"""
    if isinstance(raw, bool):
        raise ValueError('bool timestamp')
    if isinstance(raw, (int, float)):
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError('non-finite timestamp')
        return val
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError('empty timestamp')
    val = _parse_iso_utc_ts(raw)
    if not math.isfinite(val):
        raise ValueError('non-finite timestamp')
    return val


class _SampleClock:
    """仅绑定本进程采到的对象和原始时间戳，绝不写入计量文件。"""

    def __init__(self, record, sampled_at, tick):
        self.record = record
        self.sampled_at = sampled_at
        self.tick = tick

    def matches(self, record, sampled_at):
        return (self.record is record and type(self.sampled_at) is type(sampled_at)
                and self.sampled_at == sampled_at)


def _sample_fresh(record, raw, clock, max_age):
    if clock is not None and clock.matches(record, raw):
        return 0 <= time.monotonic_ns() - clock.tick < max_age * 1_000_000_000
    # 冷启动、恢复备份或外部替换的记录没有可信的单调时间。
    try:
        when = _parse_ts(raw)
    except (TypeError, ValueError, OSError, OverflowError):
        return False
    return 0 <= time.time() - when < max_age


def _source_fresh(health, source, max_age=30, clock=None):
    """某来源的健康条目是否新鲜且可用。

    health 里的 sampled_at 可能缺失、为空或不是合法 ISO（恢复旧备份、
    手工编辑）。旧实现直接 health[s]['sampled_at'] + fromisoformat，
    会让 /traffic-speed 与 users/list 在 data_lock 内抛异常 → 整个列表接口
    500（2026-10-29 修）。解析失败一律视为「不新鲜」。
    """
    if not isinstance(health, dict):
        return False
    if (isinstance(max_age, bool) or not isinstance(max_age, (int, float))
            or not math.isfinite(max_age) or max_age <= 0):
        max_age = 30
    entry = health.get(source)
    if not isinstance(entry, dict) or not entry.get('ok'):
        return False
    return _sample_fresh(entry, entry.get('sampled_at'), clock, max_age)


_recent_gaps_cache = {'key': None, 'value': []}
_recent_gaps_lock = threading.Lock()


def _typed_cache_fingerprint(value, _depth=0):
    """生成严格区分类型的不可变指纹，杜绝 1 == True 与 0 == False 碰撞污染缺口缓存。"""
    t = type(value)
    if _depth > 16:
        return (t.__qualname__, repr(value))
    if t is bool:
        return ('bool', value)
    if t is int:
        return ('int', value)
    if t is float:
        return ('float', 'nan' if math.isnan(value) else value)
    if t is str or value is None:
        return (t.__name__, value)
    if t is dict:
        items = [
            (_typed_cache_fingerprint(k, _depth + 1), _typed_cache_fingerprint(v, _depth + 1))
            for k, v in value.items()
        ]
        items.sort(key=lambda pair: repr(pair[0]))
        return ('dict', tuple(items))
    if t is list:
        return ('list', tuple(_typed_cache_fingerprint(x, _depth + 1) for x in value))
    if t is tuple:
        return ('tuple', tuple(_typed_cache_fingerprint(x, _depth + 1) for x in value))
    return (t.__qualname__, repr(value))


def _recent_gaps(m, window_seconds=86400):
    """最近 window_seconds 内是否发生过计量缺口。

    `gaps` 是**历史事实**，只在超过 100 条时截断，从不按时间失效。
    旧实现用 `not m.get('gaps')` 判断健康度，于是节点第一次重启之后
    measurement_ok 永久为 false —— 控制台再也分不清「刚重启过一次」
    与「计量真的坏了」（2026-10-29 修）。
    没有时间戳的条目按「最近」处理（保守，宁可报异常）。
    """
    if not isinstance(m, dict):
        return [{'reason': 'invalid_meter_container'}]
    gaps = m.get('gaps', [])
    if not isinstance(gaps, list):
        return [{'reason': 'invalid_gaps_container'}]
    if not gaps:
        return []
    if (isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds) or window_seconds <= 0):
        window_seconds = 86400
    # 结果只取决于全局 gaps，而 summary()/hot_summary() 会**按用户**各调一次，
    # /traffic-speed 每 2 秒 × 全部用户 × 最多 100 条 gap，实测 2000 用户
    # 单次 0.12 秒全花在重复计算上（2026-10-29 修）。
    # 缺口列表可能整体替换，也可能在时间戳相同时发生改变；不能只看长度
    # 和最后一条时间，否则会把旧列表的健康结果复用到新的状态。
    cache_key = (
        _typed_cache_fingerprint(gaps),
        int(time.time() // 30),
        (type(window_seconds).__name__, window_seconds),
    )
    with _recent_gaps_lock:
        if _recent_gaps_cache.get('key') == cache_key:
            return copy.deepcopy(_recent_gaps_cache['value'])
    cutoff = time.time() - window_seconds
    recent = []
    for gap in gaps:
        at = (gap or {}).get('at') if isinstance(gap, dict) else None
        if at is None or at == '':
            recent.append(gap)
            continue
        try:
            when = _parse_ts(at)
        except (TypeError, ValueError, OSError, OverflowError):
            recent.append(gap)
            continue
        if when >= cutoff:
            recent.append(gap)
    # 内容快照保留原地修改检测；命中与返回均提供深拷贝副本，防止调用方修改内部字典污染缓存。
    snapshot_val = copy.deepcopy(recent)
    with _recent_gaps_lock:
        _recent_gaps_cache.update(key=cache_key, value=snapshot_val)
    return copy.deepcopy(snapshot_val)


def _has_recent_gaps(m, window_seconds=86400):
    """热路径布尔判据：命中缓存时直接返回布尔值，避免对每用户做整表 copy.deepcopy。"""
    if not isinstance(m, dict):
        return True
    gaps = m.get('gaps', [])
    if not isinstance(gaps, list):
        return True
    if not gaps:
        return False
    if (isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds) or window_seconds <= 0):
        window_seconds = 86400
    cache_key = (
        _typed_cache_fingerprint(gaps),
        int(time.time() // 30),
        (type(window_seconds).__name__, window_seconds),
    )
    with _recent_gaps_lock:
        if _recent_gaps_cache.get('key') == cache_key:
            return bool(_recent_gaps_cache['value'])
    return bool(_recent_gaps(m, window_seconds))

def _users_view(data):
    """门户的用户表；损坏（null/list/str）时按空表处理。

    这个模块每个采样周期都会遍历用户表更新 used_bytes，summary/hot_summary
    也会读它。users 被手工改坏时旧写法直接 `.items()` / `.get()` 抛
    AttributeError —— 采样线程退出、控制台所有用量显示 500。
    """
    users=data.get('users') if isinstance(data,dict) else None
    return users if isinstance(users,dict) else {}


def _is_valid_uid(uid):
    """合法用户标识判据：非空字符串且不含控制字符，与计量核心模块保持同源。"""
    return (
        isinstance(uid, str)
        and bool(uid)
        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in uid)
    )


def _measurement_total(meter, enabled, uid):
    if not _is_valid_uid(uid):
        return None
    sources=meter.get('sources')
    if not enabled or not isinstance(sources,dict):
        return None
    for source in enabled:
        saved=sources.get(source)
        if (not isinstance(saved,dict) or not core._is_valid_epoch(saved.get('epoch'))
                or not isinstance(saved.get('counters'),dict)):
            return None
    try:
        return core.total_bytes(meter,uid)
    except ValueError:
        return None


def _rollback_sample(current, before, applied):
    """撤销仍属于本次采样的字段；锁外发生的删除和修改优先。"""
    missing=object()
    for key in before.keys() | applied.keys():
        old=before.get(key,missing)
        written=applied.get(key,missing)
        live=current.get(key,missing)
        if old == written:
            continue
        if (old is missing or isinstance(old,dict)) and isinstance(written,dict) and isinstance(live,dict):
            _rollback_sample(live,{} if old is missing else old,written)
            if old is missing and not live:
                current.pop(key,None)
        elif live == written:
            if old is missing:
                current.pop(key,None)
            else:
                current[key]=copy.deepcopy(old)


class PortalMeter:
    def __init__(self, data, lock, save, config, read=None, epoch=None, on_speed=None, running=None):
        if not isinstance(config, dict):
            raise ValueError('invalid usage meter config')
        self.data, self.lock, self.save, self.config=data,lock,save,config
        self.read=read or self._read
        self.user_allowed = None
        self.state_write_lock = contextlib.nullcontext()
        self.epoch=epoch or readers.service_epoch
        self.running=running
        # Xray 装了但没在跑时 reality 记在这里，由 poll() 每轮刷新。
        self.idle_sources=set()
        self.stop=threading.Event()
        # 速率采样回调（2026-10-08）：on_speed(uid, tx, rx, elapsed, source)
        # 由 portal.py 注入，把本轮真实字节增量写进 speed_tracker。
        # 之前 speed_tracker 没有写入侧，/traffic-speed 长期返回 0。
        # 参数是单用户增量、实际区间及来源；不是整个 deltas 字典。
        # 每个来源每个用户各调一次。
        self.on_speed=on_speed
        self.sample_times={}
        self.failed_sources=set()
        self._source_clocks = {}
        self._online_clock = None
        self._live_clock = None
        self.online_counts=None
        self.online_sampled_at=0
        self.live_snapshot=None
        self.live_sampled_at=0
        self.live_next_at=0

    def configured_sources(self):
        if not isinstance(self.config, dict):
            return []
        sources=[s for s in ("hysteria", "reality") if self.config.get(s)]
        # 默认安装会写 Reality 配置，但未安装 xray 时不应阻塞 Hy2 计量。
        cfg=self.config.get("reality", {})
        if self.read == self._read and "reality" in sources and isinstance(cfg, dict):
            binary = cfg.get("binary")
            if isinstance(binary, str) and binary:
                safe_bin = (
                    bool(binary.strip())
                    and not binary.strip().startswith('-')
                    and not any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in binary)
                )
                if safe_bin:
                    try:
                        exists = pathlib.Path(binary).is_file()
                    except (OSError, ValueError):
                        exists = False
                else:
                    exists = False
                if not exists:
                    sources.remove("reality")
        return sources

    def enabled_sources(self):
        # 装了 Xray 但没在跑同理（2026-11-12 修）：旧实现照样每 5 秒去读、每次都失败，
        # 所有用户的 measurement_ok 一直是 false；从没启动过时 measured_bytes 还是 null，
        # 页面显示「计量未就绪」。没在跑就没有流量可计，再启动时按换 epoch 正常衔接。
        idle=getattr(self, 'idle_sources', ())
        return [s for s in self.configured_sources() if s not in idle]

    def _xray_running(self):
        check=self.running or (readers.service_running if self.read == self._read else None)
        return check is None or bool(check('xray'))

    def _read(self, source, cfg):
        if not isinstance(cfg, dict):
            raise ValueError('invalid source config')
        if source=='hysteria':
            counters=readers.read_hysteria(cfg.get('url'),cfg.get('secret'))
            # 计数与采样时间一起在锁内换掉（2026-11-04 修）：旧实现分两句、在锁外赋值，
            # summary() 恰好落在两句之间时，会拿新计数配时间 0，或 None 计数配新时间 ——
            # 后者在 .get 上抛 AttributeError，用户页随之 500。
            try:
                online=(readers.read_hysteria_online(cfg.get('url'),cfg.get('secret')),time.time())
                online_clock = _SampleClock(*online, time.monotonic_ns())
            except Exception:
                online=(None,0)
                online_clock = None
            with self.lock:
                self.online_counts,self.online_sampled_at=online
                self._online_clock = online_clock
            return counters
        return readers.read_xray(cfg.get('binary'),cfg.get('address'))

    def poll(self):
        if self.read == self._read and time.monotonic() >= self.live_next_at:
            try:
                snapshot=readers.read_live_connections()
                live_clock = _SampleClock(snapshot, time.time(), time.monotonic_ns())
                with self.lock:
                    self.live_snapshot=snapshot
                    self.live_sampled_at = live_clock.sampled_at
                    self._live_clock = live_clock
            except Exception:
                with self.lock:
                    self.live_snapshot=None
                    self.live_sampled_at=0
                    self._live_clock = None
            finally:
                # 无论本次采集耗时多长或是否异常，均在完成后启动 15 秒冷却，防止慢采集引发连续轮询风暴。
                self.live_next_at=time.monotonic()+15
        for source in self.configured_sources():
            cfg=self.config.get(source)
            tick = time.monotonic_ns()
            now=datetime.now(timezone.utc).isoformat()
            try:
                if not cfg: raise RuntimeError('source_not_configured')
                service='hysteria-server' if source=='hysteria' else 'xray'
                # 配置本身损坏时照旧去读并记失败：那是要人处理的问题，不能当成「没在跑」吞掉。
                if source=='reality' and isinstance(cfg, dict) and isinstance(cfg.get('binary'), str) and cfg['binary']:
                    idle=not self._xray_running()
                    with self.lock:
                        if idle:
                            self.idle_sources.add(source)
                            self.failed_sources.discard(source)
                        else:
                            self.idle_sources.discard(source)
                    if idle:
                        continue
                before=self.epoch(service)
                if not core._is_valid_epoch(before):
                    raise ValueError('invalid_service_epoch')
                counters=self.read(source,cfg)
                if self.epoch(service)!=before: raise RuntimeError('service_changed_during_read')
                # self.lock 是门户共享的可重入 data_lock：采样写入、保存及
                # 失败回滚必须是同一事务，避免对账看到未提交的累计。
                # 读完核心后，先等账户写入提交或回滚，再判断是否给账户累计。
                # 如果在账户临时停用时前移计数器游标，写盘失败后将丢掉该段用量。
                # on_speed 留在锁外，避免回调引入额外锁顺序。
                with self.state_write_lock, self.lock:
                    if not isinstance(self.data, dict):
                        raise ValueError('invalid portal data container')
                    raw_meter=self.data.get('usage_meter',{})
                    if not isinstance(raw_meter, dict):
                        raise ValueError('invalid usage_meter container')
                    meter=copy.deepcopy(raw_meter)
                    # 每个账户首次基线：不将已存在、未归属新窗口的进程计数混入。
                    # 注意：registered_users 只用于诊断（首次接入时记录当时的账户集合），
                    # 计量准入完全由 totals/sources 决定，没有任何代码读取它。
                    users_view=_users_view(self.data)
                    meter.setdefault('registered_users', [u for u in users_view if _is_valid_uid(u)])
                    # 已存在客户在后续才第一次出现在计数器中时，core 从零累加是有效的：
                    # 当前服务为所有用户保持单调累计，且初始窗口无计数表示0。
                    active_users = ({uid for uid, user in users_view.items()
                                     if _is_valid_uid(uid) and isinstance(user, dict) and self.user_allowed(user)}
                                    if self.user_allowed is not None else None)
                    outcome = core.apply_sample(meter,source,before,counters,now,
                                                active_users=active_users)
                    if not isinstance(meter.get('health'), dict):
                        meter['health']={}
                    entry = {'ok':True,'sampled_at':now,'error':''}
                    meter['health'][source] = entry
                    meter.setdefault('started_at',now)
                    old=self.data.get('usage_meter')
                    user_changes=[]
                    # 先验证所有待写账户，后面的损坏累计不能让前面的账户半提交；
                    # 跳过空串、非字符串或含控制字符的脏用户键，防止单条坏键拖死全节点流量采样。
                    adjusted={uid: core.adjusted_bytes(meter, uid)
                              for uid, user in users_view.items()
                              if _is_valid_uid(uid) and isinstance(user, dict)}
                    for uid, user in users_view.items():
                        if not _is_valid_uid(uid) or not isinstance(user, dict):
                            continue
                        user_before={k: user[k] for k in ('used_bytes', 'legacy_auth_value') if k in user}
                        if 'legacy_auth_value' not in user:
                            raw_used = user.get('used_bytes', 0)
                            if (isinstance(raw_used, int) and not isinstance(raw_used, bool) and raw_used >= 0):
                                user['legacy_auth_value'] = raw_used
                            elif (isinstance(raw_used, float) and math.isfinite(raw_used)
                                  and raw_used >= 0 and raw_used.is_integer()):
                                user['legacy_auth_value'] = int(raw_used)
                            else:
                                user['legacy_auth_value'] = 0
                        user['used_bytes']=adjusted[uid]
                        user_after={k: user[k] for k in ('used_bytes', 'legacy_auth_value')}
                        user_changes.append((uid, user, user_before, user_after))
                    applied_meter=copy.deepcopy(meter)
                    self._carry_source_clocks(raw_meter, meter, source)
                    self.data['usage_meter']=meter
                    sampled=time.monotonic()
                    previous=self.sample_times.get(source)
                    deltas=dict(outcome.get('deltas') or {})
                    interval=sampled-previous if previous is not None else 0
                    try:
                        self.save()
                    except Exception as save_error:
                        # replace 已成功而目录 fsync 失败时磁盘已是新快照；
                        # 回滚内存会使下一轮重复累计。保留新状态并标记不健康。
                        if getattr(save_error, 'replaced', False):
                            raise
                        # 当前仍处于上方 with self.lock 块内，不得再次获取 self.lock（否则非可重入锁直接死锁）。
                        # 只撤销本次仍未被改动的计量字段，不能用旧快照替换整张用户表。
                        for uid, user, before, after in user_changes:
                            if _users_view(self.data).get(uid) is not user:
                                continue
                            for key, value in after.items():
                                if key not in user or user[key] != value:
                                    continue
                                if key in before: user[key]=before[key]
                                else: user.pop(key, None)
                        if self.data.get('usage_meter') is meter:
                            _rollback_sample(meter,old if isinstance(old,dict) else {},applied_meter)
                            if old is None and not meter:
                                self.data.pop('usage_meter',None)
                        raise
                    self.failed_sources.discard(source)
                    self.sample_times[source]=sampled
                    self._source_clocks[source] = _SampleClock(entry, now, tick)
                if self.on_speed is not None and math.isfinite(interval) and interval > 0:
                    for uid, pair in deltas.items():
                        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                            continue
                        try:
                            self.on_speed(uid, pair[0], pair[1], interval, source)
                        except Exception as exc:
                            print(f'[meter] on_speed failed: {type(exc).__name__}', file=sys.stderr)
            except Exception as exc:
                with self.lock:
                    self._source_clocks.pop(source, None)
                    if not isinstance(self.data, dict):
                        self.failed_sources.add(source)
                        print('[meter] invalid portal data container', file=sys.stderr)
                        continue
                    missing=object()
                    old_meter=self.data.get('usage_meter',missing)
                    failed_meter=self.data.setdefault('usage_meter',{})
                    if not isinstance(failed_meter, dict):
                        # 财务状态损坏时保留原件，不能清零，同时标定来源失败以免误报健康。
                        self.failed_sources.add(source)
                        print('[meter] invalid usage_meter container', file=sys.stderr)
                        continue
                    old_health=failed_meter.get('health',missing)
                    health=old_health if isinstance(old_health,dict) else {}
                    failed_meter['health']=health
                    old_entry=health.get(source,missing)
                    failure={'ok':False,'sampled_at':now,'error':type(exc).__name__}
                    health[source]=failure
                    # 独立于持久化的运行时故障标记：磁盘写入失败时，不能把
                    # 上一次成功的 health 当作本轮仍健康。
                    self.failed_sources.add(source)
                try:
                    self.save()
                except Exception as save_error:
                    if getattr(save_error, 'replaced', False):
                        continue
                    with self.lock:
                        # 只撤销本轮诊断，保留锁外保存期间的账户删除与累计修改。
                        if (self.data.get('usage_meter') is failed_meter
                                and failed_meter.get('health') is health
                                and health.get(source) is failure):
                            if old_entry is missing: health.pop(source,None)
                            else: health[source]=old_entry
                            if not isinstance(old_health,dict) and not health:
                                if old_health is missing: failed_meter.pop('health',None)
                                else: failed_meter['health']=old_health
                            if old_meter is missing and not failed_meter:
                                self.data.pop('usage_meter',None)

    def _carry_source_clocks(self, original, cloned, source):
        """poll 每个来源各复制一次计量表。只有内部复制的其他来源能沿用原采样时刻。"""
        health = original.get('health')
        if not isinstance(health, dict):
            return
        for name, clock in self._source_clocks.items():
            old = health.get(name)
            new = cloned['health'].get(name)
            if (name != source and isinstance(old, dict) and old == new
                    and clock.matches(old, old.get('sampled_at'))):
                clock.record = new

    def _sources_fresh(self, enabled, health):
        failed = getattr(self, 'failed_sources', ())
        clocks = getattr(self, '_source_clocks', {})
        return bool(enabled) and all(
            name not in failed and _source_fresh(health, name, clock=clocks.get(name))
            for name in enabled)

    def _live_snapshot_locked(self):
        snapshot, at = self.live_snapshot, self.live_sampled_at
        if (isinstance(snapshot, dict) and isinstance(snapshot.get('users'), dict)
                and isinstance(at, (int, float))
                and _sample_fresh(snapshot, at, getattr(self, '_live_clock', None), 45)):
            return snapshot
        return None

    def current_live_snapshot(self):
        """只读快照，供门户的在线 IP 判定与用户列表共用同一有效期。"""
        with self.lock:
            return self._live_snapshot_locked()

    # 由门户绑定到当前实例的账户视图。独立运行时直接使用原数据。
    read_state = None

    def _node_snapshot(self):
        # 每个请求只判断一次来源与采样健康，调用方在整个请求中持有计量锁。
        data = self.read_state() if self.read_state is not None else self.data
        meter = data.get('usage_meter') if isinstance(data, dict) else None
        meter = meter if isinstance(meter, dict) else {}
        health = meter.get('health')
        health = health if isinstance(health, dict) else {}
        enabled = self.enabled_sources()
        current = self._sources_fresh(enabled, health)
        return data, meter, enabled, health, current, current and not _has_recent_gaps(meter)

    def _summary_rows_locked(self, uids, *, compact):
        data, meter, enabled, health, current, healthy = self._node_snapshot()
        gaps = meter.get('gaps', [])
        if not isinstance(gaps, list):
            gaps = [{'reason': 'invalid_gaps_container'}]
        gaps = copy.deepcopy(gaps)
        sources = {name: copy.deepcopy(health[name]) if isinstance(health.get(name), dict) else {}
                   for name in enabled}
        live = self._live_snapshot_locked()
        counts, at = self.online_counts, self.online_sampled_at
        if not (isinstance(counts, dict) and isinstance(at, (int, float))
                and _sample_fresh(counts, at, getattr(self, '_online_clock', None), 30)):
            counts = None
        users = _users_view(data)
        rows = []
        for uid in uids:
            measured = _measurement_total(meter, enabled, uid)
            initialized = measured is not None
            safe_uid = uid if isinstance(uid, str) else None
            user = users.get(safe_uid, {}) if safe_uid is not None else {}
            legacy = user.get('legacy_auth_value', user.get('used_bytes', 0)) if isinstance(user, dict) else None
            if isinstance(legacy, float) and not math.isfinite(legacy):
                legacy = None
            live_entry = live['users'].get(safe_uid) if live and safe_uid is not None else None
            if isinstance(live_entry, dict):
                live_entry = copy.deepcopy(live_entry)
            else:
                live_entry = {'ips': [], 'ok': False, 'hysteria_ok': False, 'reality_ok': False,
                              'error': 'current online IP unavailable'}
            devices = None
            if counts is not None:
                raw = counts.get(safe_uid, 0) if safe_uid is not None else 0
                devices = raw if type(raw) is int and raw >= 0 else 0
            row = {
                'measured_bytes': measured,
                'measurement_started_at': meter.get('started_at'),
                'measurement_ok': initialized and healthy,
                'measurement_current_ok': initialized and current,
                'measurement_complete': initialized and not gaps,
                'current_online': live_entry,
                'online_ip_scope': 'recent_authentication',
                'online_devices': devices,
                'online_devices_scope': 'hysteria_core_instances_only',
                'measurement_scope': 'since_measurement_started',
            }
            if not compact:
                row['measurement_sources'] = sources
                row['measurement_gaps'] = gaps
            row['legacy_auth_value'] = legacy
            if compact:
                row['measurement_gap_count'] = len(gaps)
            rows.append(row)
        return rows, gaps, sources

    def summary(self, uid):
        with self.lock:
            rows, _, _ = self._summary_rows_locked((uid,), compact=False)
            return rows[0]

    def list_summaries(self, uids):
        """仅 users/list 使用。节点级缺口和来源在响应中各保留一份。"""
        with self.lock:
            return self._summary_rows_locked(uids, compact=True)

    def _hot_snapshot(self):
        _, meter, enabled, _, _, healthy = self._node_snapshot()
        return meter, enabled, healthy

    @staticmethod
    def _hot_user(snapshot, uid):
        meter, enabled, complete = snapshot
        measured = _measurement_total(meter, enabled, uid)
        return {'measured_bytes': measured, 'measurement_ok': measured is not None and complete,
                'measurement_started_at': meter.get('started_at'),
                'measurement_scope': 'since_measurement_started'}

    def hot_summary(self, uid):
        with self.lock:
            return self._hot_user(self._hot_snapshot(), uid)

    def hot_summaries(self, users):
        with self.lock:
            snapshot = self._hot_snapshot()
            return {uid: self._hot_user(snapshot, uid) for uid in users}

    def run(self):
        # 🔴 2026-10-31：poll() 内部已尽量兜住每个来源，但它自己仍可能以
        # 非 Exception 的形式退出（KeyboardInterrupt、被 re-raise 的 SystemExit，
        # 或某处 raise 了 BaseException 子类）。这个线程是计量与「同时在线 IP」
        # 的唯一采样者，静默死掉的表现是：面板流量不再增长、ip_limit 形同虚设，
        # 而 systemd 只看得到主进程活着。这里兜住并记录，线程继续下一轮。
        while not self.stop.is_set():
            try:
                self.poll()
            except BaseException as exc:
                print('[meter] poll interrupted by %s; retrying' % type(exc).__name__,
                      file=sys.stderr)
            self.stop.wait(5)

    def start(self):
        thread=threading.Thread(target=self.run,name='portal-real-usage-meter',daemon=True)
        thread.start(); return thread


def from_file(data,lock,save,path,on_speed=None):
    cfg_path = pathlib.Path(path)
    max_bytes = 2 * 1024 * 1024
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    nonblock = getattr(os, 'O_NONBLOCK', 0)
    if nofollow:
        fd = None
        try:
            try:
                fd = os.open(str(cfg_path), os.O_RDONLY | nofollow | nonblock)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError('usage meter config must be a regular file') from None
                raise
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError('usage meter config must be a regular file')
            if st.st_size > max_bytes:
                raise ValueError('usage meter config too large')
            with os.fdopen(fd, 'rb') as fh:
                fd = None
                raw = fh.read(max_bytes + 1)
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    else:
        st = cfg_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError('usage meter config must be a regular file')
        if st.st_size > max_bytes:
            raise ValueError('usage meter config too large')
        with open(cfg_path, 'rb') as fh:
            raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError('usage meter config too large')
    config=json.loads(raw.decode('utf-8', errors='replace'))
    if not isinstance(config, dict):
        raise ValueError('usage meter config must be a JSON object')
    return PortalMeter(data,lock,save,config,on_speed=on_speed)
