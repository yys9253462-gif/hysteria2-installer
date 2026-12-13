"""回归测试：users/set-active 持久性不确定态不重复重建页面、apply_access 锁外容错保存、损坏用量/限额容错。"""

import ast
import copy
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import portal  # noqa: E402
from portal_handler_fixture import bind_account_views, handler_node, handler_source  # noqa: E402


class _TrackableLock:
    def __init__(self):
        self._lock = threading.RLock()
        self.depth = 0

    def __enter__(self):
        self._lock.acquire()
        self.depth += 1
        return self

    def __exit__(self, exc_type, exc, tb):
        self.depth -= 1
        self._lock.release()


def _load_apply_access(ns):
    source = (ROOT / 'portal.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    serve = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'serve')
    apply_fn = next(n for n in ast.walk(serve) if isinstance(n, ast.FunctionDef) and n.name == 'apply_access')
    wrapper = ast.parse(
        'def outer():\n'
        '    last_enforced_blocked = None\n'
        '    last_enforce_error = ("", 0.0)\n'
        '    def apply_access(): pass\n'
        '    return apply_access\n'
    )
    wrapper.body[0].body[2] = copy.deepcopy(apply_fn)
    ast.fix_missing_locations(wrapper)
    exec(compile(wrapper, str(ROOT / 'portal.py'), 'exec'), ns)
    return ns['outer']()


class ApiUserDurabilityAndApplyAccessTests(unittest.TestCase):
    def test_protocol_snapshot_excludes_failed_account_creation(self):
        # 已经排队的其他协议同步必须等待开户回滚，且不占用鉴权的读取锁。
        writer = threading.RLock()
        waiting = threading.Event()

        class ObservedWriter:
            def __enter__(self):
                waiting.set()
                writer.acquire()

            def __exit__(self, *exc):
                writer.release()

        data = {'users': {'failed': {'status': 'active'}}}
        enforce = mock.Mock()
        read_lock = threading.RLock()
        sync = _load_apply_access(dict(
            vars(portal), data=data, state_write_lock=ObservedWriter(), data_lock=read_lock,
            portal_path=Path('/fixture/portal.json'), access_apply_lock=threading.RLock(),
            reality_apply_lock=threading.RLock(), enforce_node_access=enforce, save_data=mock.Mock(),
            blocked_user_ids=frozenset))
        with writer:
            worker = threading.Thread(target=sync, kwargs={'core_lock_fd': 1}, daemon=True)
            worker.start()
            self.assertTrue(waiting.wait(3))
            self.assertTrue(read_lock.acquire(timeout=1))
            try:
                data['users'].pop('failed')
            finally:
                read_lock.release()
            enforce.assert_not_called()
        worker.join(3)
        self.assertFalse(worker.is_alive())
        enforce.assert_called_once()
        self.assertEqual(enforce.call_args.args[1]['users'], {})

    def test_apply_access_saves_pending_outside_data_lock_and_survives_save_error(self):
        """apply_access 在收回失败落盘待撤销队列时，不得在 data_lock 内写盘，且落盘失败不得抛穿。"""
        lock = _TrackableLock()
        save_under_lock = []

        def flaky_save():
            save_under_lock.append(lock.depth > 0)
            raise OSError('disk full')

        data = {'users': {}}
        ns = dict(
            portal.__dict__,
            data=data,
            data_lock=lock,
            access_apply_lock=threading.RLock(), state_write_lock=threading.RLock(),
            reality_apply_lock=threading.RLock(),
            portal_path=Path('/tmp/portal.json'),
            pending_revocations=portal.pending_revocations,
            blocked_user_ids=lambda: frozenset(),
            acquire_core_operation_lock=mock.Mock(return_value=99),
            os=SimpleNamespace(close=mock.Mock()),
            enforce_node_access=mock.Mock(side_effect=RuntimeError('xray unreachable')),
            save_data=flaky_save,
            _log_ignored=lambda *a, **kw: None,
        )
        apply_access = _load_apply_access(ns)
        ok = apply_access(force_ids={'alice'})
        self.assertFalse(ok)
        self.assertEqual(data.get('_pending_revocations'), ['alice'])
        self.assertEqual(save_under_lock, [False], f'apply_access 在持有 data_lock 期间调用了 save_data: {save_under_lock}')

    def test_set_status_skips_regenerate_page_on_durability_uncertain(self):
        """users/set_status 遇到 AtomicWriteDurabilityError 时不得再调用 regenerate_page，应返回 503。"""
        fn = handler_node('_route_users_set_status')
        data = {'users': {'alice': {'status': 'active'}}}
        refresh = mock.Mock()
        ns = dict(vars(portal), VALID_USER_ID_RE=portal.USER_ID_RE, data=data, data_lock=threading.RLock(),
                  state_write_lock=threading.RLock(), regenerate_page=refresh,
                  save_data=mock.Mock(side_effect=portal.AtomicWriteDurabilityError('directory fsync')))
        bind_account_views(ns)
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<status>', 'exec'), ns)
        handler = SimpleNamespace(_kick_old_password_sessions=mock.Mock(return_value=True),
                                  _sync_reality_clients=mock.Mock(return_value=True),
                                  reply_json=lambda status, payload: (status, payload))
        code, response = ns[fn.name](handler, {'user_id': 'alice', 'active': False})
        self.assertEqual(code, 503, response)
        self.assertEqual(data['users']['alice']['status'], 'disabled')
        handler._kick_old_password_sessions.assert_called_once_with('alice')
        handler._sync_reality_clients.assert_called_once_with()
        refresh.assert_not_called()

    def test_users_create_and_renew_tolerate_none_used_bytes_and_limit_bytes(self):
        """已有用户的 used_bytes 或 limit_bytes 为 None/非数字时，users/create 与 users/renew 不得抛异常。"""
        create_block = handler_source('_route_users_create')
        self.assertNotIn("int(existing.get('used_bytes', 0))", create_block)

        renew_block = handler_source('_route_users_renew')
        self.assertNotIn("int(u.get('limit_bytes', 0))", renew_block)


if __name__ == '__main__':
    unittest.main()
