"""真实计数器累计核心；调用方须在门户 data_lock 内调用并原子持久化整个 state。
读取计数器不得 clear/reset。epoch 应取服务 InvocationID，而非 PID。
历史 used_bytes 不用作真实计量初值；首次接入默认只建立基线。
"""
import copy
import math

ACCOUNTING_REVISION = "2026-10-12-real-usage-v2"


def _is_valid_epoch(val):
    """合法服务纪元判据：非空字符串且不含空白或控制字符（用于输入与持久化状态双向核验）。"""
    return (
        isinstance(val, str)
        and bool(val.strip())
        and not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in val)
    )


def apply_sample(state, source, epoch, counters, sampled_at, active_users=None):
    if not isinstance(state, dict):
        raise ValueError('invalid usage meter state')
    if source not in ('hysteria', 'reality'):
        raise ValueError('unknown source')
    if not _is_valid_epoch(epoch):
        raise ValueError('missing service epoch')
    if not isinstance(counters, dict):
        raise ValueError('counters must be a dict')
    valid_ts = (
        (isinstance(sampled_at, str) and bool(sampled_at.strip())
         and not any(ord(c) < 32 or ord(c) == 127 for c in sampled_at))
        or (isinstance(sampled_at, (int, float)) and not isinstance(sampled_at, bool)
            and math.isfinite(sampled_at))
    )
    if not valid_ts:
        raise ValueError('invalid sampled_at')
    if active_users is not None:
        if isinstance(active_users, (str, bytes)) or not hasattr(active_users, '__iter__'):
            raise ValueError('invalid active_users')
        normalized_active = set()
        for item in active_users:
            if not isinstance(item, str) or not item or any(ord(c) < 32 or ord(c) == 127 for c in item):
                raise ValueError('invalid active_users')
            normalized_active.add(item)
        active_users = normalized_active
    clean = {}
    for uid, pair in counters.items():
        if (not isinstance(uid, str) or not uid
                or any(ord(c) < 32 or ord(c) == 127 for c in uid)
                or not isinstance(pair, dict)):
            raise ValueError('invalid counter entry')
        tx, rx = pair.get('tx'), pair.get('rx')
        if type(tx) is not int or type(rx) is not int or min(tx, rx) < 0:
            raise ValueError('invalid byte counters')
        clean[uid] = {'tx': tx, 'rx': rx}
    # 先完整验证，失败时不能留下部分写入。
    new = copy.deepcopy(state)
    sources_were_corrupt = 'sources' in new and not isinstance(new.get('sources'), dict)
    gaps_were_corrupt = 'gaps' in new and not isinstance(new.get('gaps'), list)
    sources = new.get('sources')
    if not isinstance(sources, dict):
        sources = {}
        new['sources'] = sources
    gaps = new.get('gaps')
    if not isinstance(gaps, list):
        gaps = []
        new['gaps'] = gaps
    if sources_were_corrupt:
        gaps.append({'source': source, 'at': sampled_at,
                     'reason': 'corrupt_sources_reset'})
    if gaps_were_corrupt:
        gaps.append({'source': source, 'at': sampled_at,
                     'reason': 'corrupt_gaps_reset'})
    previous = sources.get(source)
    # 旧备份 / 截断写入可能留下缺 epoch 或 counters 的残缺状态，直接取键会
    # KeyError，而 runtime 每个 poll 周期都会重试 → 计量永久失效，只能手工
    # 删掉 usage_meter 才能恢复（2026-10-29 修）。
    # 结构不合法时把它当作首次采样，并显式记一条缺口。
    if previous is not None:
        if (not isinstance(previous, dict)
                or not _is_valid_epoch(previous.get('epoch'))
                or not isinstance(previous.get('counters'), dict)):
            previous = None
            sources.pop(source, None)
            new.setdefault('gaps', []).append(
                {'source': source, 'at': sampled_at,
                 'reason': 'corrupt_state_reset'})

    if 'totals' in new and not isinstance(new.get('totals'), dict):
        raise ValueError('invalid totals')
    totals = new.setdefault('totals', {})
    retired_was_corrupt = 'retired_users' in new and not isinstance(new.get('retired_users'), list)
    retired_value = new.get('retired_users', [])
    retired = (
        {uid for uid in retired_value
         if isinstance(uid, str) and uid and not any(ord(c) < 32 or ord(c) == 127 for c in uid)}
        if isinstance(retired_value, list) else set()
    )
    if retired_was_corrupt:
        gaps.append({'source': source, 'at': sampled_at, 'reason': 'corrupt_retired_reset'})
        new['retired_users'] = []
    elif 'retired_users' in new:
        new['retired_users'] = sorted(retired)
    recreated = set()
    if active_users is not None:
        # 先捕获同轮由退役名单同名重建的活跃用户，确保后续一并清除旧累计与旧偏移并重设基线。
        recreated = retired & active_users
        retired.difference_update(active_users)
        new['retired_users'] = sorted(retired)
    inactive = set()
    if active_users is not None:
        inactive = {uid for uid in clean if uid not in active_users}
    ignored = retired | inactive
    ignored_counters = {uid: clean.pop(uid) for uid in ignored if uid in clean}
    purged_users = retired | recreated
    for uid in purged_users:
        totals.pop(uid, None)
    # 加上增量前校验活跃用户的原值，负数/布尔值不能被一次采样洗成正常整数；
    # 已退役及同轮同名重建用户的残余脏 totals 已在上方清掉，不再拖死正常用户的计量。
    for uid in clean:
        total_bytes(new, uid)
    adjustments = new.get('adjustments')
    if adjustments is not None and not isinstance(adjustments, dict):
        raise ValueError('invalid adjustments')
    if isinstance(adjustments, dict):
        # 账户删除或同轮同名重建清空 totals 时，必须一并清掉平级 adjustments[uid]；
        # 否则残留的负偏移会在同名重建后让 adjusted_bytes 算出负值，导致整机计量循环持续失败。
        for uid in purged_users:
            adjustments.pop(uid, None)
        for adjustment in adjustments.values():
            if isinstance(adjustment, dict) and isinstance(adjustment.get('users'), dict):
                for uid in ignored | recreated:
                    adjustment['users'].pop(uid, None)
    reset_users = []
    corrupt_users = []
    first_sample = previous is None
    new_epoch = previous is not None and previous['epoch'] != epoch
    cursors = {} if previous is None else dict(previous['counters'])
    if new_epoch:
        cursors = {}
    for uid in ignored:
        # 保留已删除或停用用户的最新计数器游标但不计费，确保后续同名重建或复启用以此为边界。
        if uid in ignored_counters:
            cursors[uid] = ignored_counters[uid]
    deltas = {}
    # 游标为防止重复累计而保留；速率只能使用相邻两轮都出现的计数。
    sampled_users = set()
    if previous is not None:
        if 'sampled_users' not in previous:
            sampled_users = set(cursors)  # 兼容没有相邻采样元数据的旧状态。
        else:
            recorded = previous['sampled_users']
            if isinstance(recorded, list):
                sampled_users = {
                    uid for uid in recorded
                    if isinstance(uid, str) and uid and not any(ord(c) < 32 or ord(c) == 127 for c in uid)
                }
    # 将“仅用于计算瞬时速率的相邻出现集”与“因停用/删除需重设基线的集合”彻底解耦。
    rebaseline_users = set()
    if previous is not None and isinstance(previous.get('rebaseline_users'), list):
        rebaseline_users = {
            uid for uid in previous['rebaseline_users']
            if isinstance(uid, str) and uid and not any(ord(c) < 32 or ord(c) == 127 for c in uid)
        }
    if new_epoch:
        # 服务换纪元后旧计数器归零，已激活用户无需沿用旧纪元的待重设基线标记。
        if active_users is not None:
            rebaseline_users.difference_update(active_users)
        else:
            rebaseline_users.clear()
    rebaseline_users.update(recreated)
    rebaseline_users.update(ignored)
    if active_users is not None:
        rebaseline_users.update(uid for uid in cursors if uid not in active_users)
    propagate_rb = purged_users
    if propagate_rb:
        # 多协议来源并行时同步将退役与同名重建用户写入其余已有来源的待重设基线集合，
        # 防止退役名单裁剪或先消费后次来源漏重设基线而把旧户历史流量错扣给新户。
        for other_src, other_entry in sources.items():
            if other_src == source or not isinstance(other_entry, dict):
                continue
            prev_rb = other_entry.get('rebaseline_users')
            merged_rb = {
                uid for uid in prev_rb
                if isinstance(uid, str) and uid and not any(ord(c) < 32 or ord(c) == 127 for c in uid)
            } if isinstance(prev_rb, list) else set()
            merged_rb.update(propagate_rb)
            other_entry['rebaseline_users'] = sorted(merged_rb)
    baseline_sampled = set()
    for uid, pair in clean.items():
        old = cursors.get(uid)
        if uid in rebaseline_users and (active_users is None or uid in active_users):
            # 停用后复启用或退役后同名重建后的首次观测重新建立基线，不追缴缺席期间流量。
            cursors[uid] = pair
            baseline_sampled.add(uid)
            rebaseline_users.discard(uid)
            continue
        rebaseline_users.discard(uid)
        if first_sample:
            delta = 0  # 不声称此前进程内的历史计数属于新计量窗口。
        elif new_epoch or uid not in cursors:
            delta = pair['tx'] + pair['rx']
        elif (not isinstance(old, dict) or
              any(type(old.get(k)) is not int or old[k] < 0 for k in ('tx', 'rx'))):
            delta = 0
            corrupt_users.append(uid)
        elif pair['tx'] < old['tx'] or pair['rx'] < old['rx']:
            # 同一 epoch 出现倒退：不能断言是完整 reset（也可能有人 clear）。
            # 保守重建基线并显式标记缺口，不重复累加旧值。
            delta = 0
            reset_users.append(uid)
        else:
            delta = pair['tx'] - old['tx'] + pair['rx'] - old['rx']
        bucket = totals.setdefault(uid, {})
        bucket[source] = bucket.get(source, 0) + delta
        cursors[uid] = pair
        # 分方向记录本轮增量（2026-10-08）：/traffic-speed 需要 tx/rx 分开算速率，
        # 而上面的 delta 是二者之和（用于 totals 累计）。
        # ⚠️ 仅在真能拆出方向时才采样，且只在有字节流动时采样：
        #   - 方向不可知（新 epoch 或该用户首次出现）时不采样。那种情况下
        #     delta 是「自服务启动起的累计」而非本轮增量，当成 5 秒的增量
        #     会算出荒谬的速率尖峰。
        #   - 零字节增量也通知速率端点，及时清除上一轮非零速度。
        if (old is not None and not new_epoch and not first_sample
                and uid in sampled_users and uid not in baseline_sampled
                and uid not in reset_users and uid not in corrupt_users):
            deltas[uid] = (pair['tx'] - old['tx'], pair['rx'] - old['rx'])
    # 上一轮还在、这一轮从计数里消失的用户（断开了）补一个 0 增量（2026-11-04 修）：
    # 旧实现不发样本，速率端点在 15 秒窗口里继续显示他断开前的网速。同一 epoch 内才补，
    # 换 epoch 时谁都没有可比的上一轮。
    if not new_epoch and not first_sample:
        for uid in sampled_users - set(clean) - ignored:
            deltas.setdefault(uid, (0, 0))
    # 仅保留仍持有游标或本轮刚同名重建且尚未观测到的待重设基线用户，防止列表随删号无界增长。
    rebaseline_users = {uid for uid in rebaseline_users if uid in cursors or uid in recreated}
    # 消失的用户保持旧游标：临时空响应不能让再次出现的累计值重复计数。
    sources[source] = {'epoch': epoch, 'counters': cursors, 'sampled_at': sampled_at,
                       'sampled_users': sorted(set(clean) | baseline_sampled),
                       'rebaseline_users': sorted(rebaseline_users)}
    # 已删用户只在还有数据源留着它的游标时才需要记住（2026-11-03 修）：旧实现
    # retired_users 只增不减，按订单开号、到期删号的店铺里 portal.json 无界增长，
    # 每轮采样都在 data_lock 内遍历。所有来源都没有它的游标（例如服务重启换了
    # epoch）后，同名重建只会从新基线开始，不会把旧计数算进去。
    if active_users is not None and retired:
        held = set()
        for item in sources.values():
            if isinstance(item, dict) and isinstance(item.get('counters'), dict):
                held.update(item['counters'])
        new['retired_users'] = sorted(retired & held)
    if first_sample:
        sources[source]['baseline_at'] = sampled_at
    elif 'baseline_at' in previous:
        prev_bl = previous['baseline_at']
        if ((isinstance(prev_bl, str) and bool(prev_bl.strip())
             and not any(ord(c) < 32 or ord(c) == 127 for c in prev_bl))
                or (isinstance(prev_bl, (int, float)) and not isinstance(prev_bl, bool)
                    and math.isfinite(prev_bl))):
            sources[source]['baseline_at'] = prev_bl
    gaps = new.setdefault('gaps', [])
    if new_epoch:
        gaps.append({'source': source, 'at': sampled_at,
                     'reason': 'service_restart_unsampled_tail_unknown'})
    if reset_users:
        gaps.append({'source': source, 'at': sampled_at,
                     'reason': 'counter_regressed_rebased', 'users': reset_users})
    if corrupt_users:
        gaps.append({'source': source, 'at': sampled_at,
                     'reason': 'corrupt_cursor_rebased', 'users': corrupt_users})
    new['gaps'] = gaps[-100:]
    state.clear()
    state.update(new)
    # deltas 的 value 是 (tx, rx) 元组 —— 见循环内的注释。
    return {'deltas': deltas, 'baseline_only': first_sample, 'epoch_changed': new_epoch,
            'counter_regressions': reset_users}


def total_bytes(state, uid):
    if not isinstance(state, dict):
        raise ValueError('invalid usage meter state')
    if not isinstance(uid, str) or not uid or any(ord(c) < 32 or ord(c) == 127 for c in uid):
        raise ValueError('invalid user id')
    totals = state.get('totals', {})
    if not isinstance(totals, dict):
        raise ValueError('invalid totals')
    bucket = totals.get(uid, {})
    if (not isinstance(bucket, dict)
            or any(type(value) is not int or value < 0 for value in bucket.values())):
        raise ValueError('invalid user totals')
    return sum(bucket.values())


def adjusted_bytes(state, uid):
    """返回实测累计加账户有符号偏移；损坏状态和负结果均失败。"""
    if not isinstance(state, dict):
        raise ValueError('invalid usage meter state')
    if not isinstance(uid, str) or not uid or any(ord(c) < 32 or ord(c) == 127 for c in uid):
        raise ValueError('invalid user id')
    total = total_bytes(state, uid)
    adjustments = state.get('adjustments', {})
    if not isinstance(adjustments, dict):
        raise ValueError('invalid adjustments')
    offset = adjustments.get(uid, 0)
    if type(offset) is not int:
        raise ValueError('invalid adjustment')
    result = total + offset
    if result < 0:
        raise ValueError('negative adjusted usage')
    return result
