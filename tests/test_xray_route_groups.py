"""从真实 Xray 路由入口核对跨组调用，不接触宿主的文件、网络或服务。"""
from contextlib import contextmanager
import copy
import io
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


TAGS = {'vmess': portal.VMESS_INBOUND_TAG, 'vlessenc': portal.VLESSENC_INBOUND_TAG,
        'reality': portal.REALITY_INBOUND_TAG}


class XrayRouteGroupTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            name + '_config': {'enabled': True, 'port': 2100 + i, 'uri': 'fixture-' + name}
            for i, name in enumerate(TAGS)
        }
        self.inbounds = [{'tag': tag, 'port': self.data[name + '_config']['port']}
                         for name, tag in TAGS.items()]
        self.save, self.refresh, self.close = Mock(), Mock(), Mock(return_value=True)
        self.suspended = Mock(return_value=False)
        self.held = []

        @contextmanager
        def lock(name):
            self.held.append(name)
            try:
                yield
            finally:
                self.assertEqual(self.held.pop(), name)

        data_lock = threading.RLock()
        routes = portal._make_xray_routes(
            accounts=portal.AccountViews(self.data, data_lock, threading.RLock()),
            data=self.data, data_lock=data_lock, save_data=self.save,
            portal_path=Path('/fixture/portal.json'), meta_path=Path('/fixture/client_meta.json'),
            regenerate_page=self.refresh, unit_suspended=self.suspended,
            close_protocol_port=self.close, reality_apply_lock=lock('protocol'))
        self.h = routes()
        self.h.is_authenticated = Mock(return_value=True)
        self.h.reply_json = lambda status, body: (status, body)
        self.h._extend_deadline = Mock(return_value=True)
        self.read, self.apply = Mock(), Mock()
        self.qr = Mock(return_value=('<svg/>', None))
        path = Mock()
        path.return_value.is_file.return_value = path.return_value.exists.return_value = True
        patches = patch.multiple(
            portal, Path=path, subprocess=Mock(), _read_xray_json=self.read,
            _render_qr_svg_cached=self.qr, _require_owned_xray_unit=Mock(),
            core_operation_lock=lock('core'), core_operation_file_lock=lambda: lock('file'),
            apply_xray_config_transaction=self.apply,
            _systemd_state=lambda _: 'active', _listening_ports=lambda: {2100, 2101, 2102})
        patches.start()
        self.addCleanup(patches.stop)

    def toggle(self, name):
        raw = b'action=toggle'
        self.h.headers = {'Content-Length': str(len(raw))}
        self.h.rfile = io.BytesIO(raw)
        return getattr(self.h, '_h_post_manage_' + name)('/fixture/')

    def test_toggle_selects_only_the_requested_enable_handler(self):
        self.read.return_value = {'inbounds': [self.inbounds[-1]]}
        with patch.object(self.h, '_apply_vmess_enable') as vmess, \
                patch.object(self.h, '_apply_vlessenc_enable') as vless:
            for name, selected, other in [('vmess', vmess, vless), ('vlessenc', vless, vmess)]:
                with self.subTest(name=name):
                    selected.reset_mock()
                    other.reset_mock()
                    cfg = self.data[name + '_config']
                    selected.return_value = cfg
                    status, body = self.toggle(name)
                    self.assertEqual(status, 200, body)
                    self.assertEqual(body, dict(ok=True, active=True, port=cfg['port'], uri=cfg['uri']))
                    selected.assert_called_once_with()
                    other.assert_not_called()
        self.apply.assert_not_called()

    def test_disable_rereads_under_shared_locks_and_preserves_other_inbounds(self):
        changed = {'tag': 'new-unmanaged', 'port': 4000}
        seen = []

        def read(path, *, strict=False):
            seen.append(tuple(self.held))
            self.assertTrue(strict)
            current = self.inbounds if not self.held else self.inbounds + [changed]
            return {'inbounds': copy.deepcopy(current)}

        self.read.side_effect = read
        self.apply.side_effect = lambda *a, **kw: seen.append(tuple(self.held))
        self.suspended.return_value = True
        status, body = self.toggle('vlessenc')
        self.assertEqual((status, body), (200, {'ok': True, 'active': False}))
        locks = ('core', 'file', 'protocol')
        self.assertEqual(seen, [(), locks, locks])
        self.assertEqual(self.held, [])
        self.apply.assert_called_once()
        self.assertEqual(self.apply.call_args.args[0]['inbounds'],
                         [self.inbounds[0], self.inbounds[2], changed])
        self.assertFalse(self.apply.call_args.kwargs['restart'])
        self.assertFalse(self.data['vlessenc_config']['enabled'])
        self.assertTrue(self.data['vmess_config']['enabled'])
        self.assertTrue(self.data['reality_config']['enabled'])
        self.save.assert_called_once_with()
        self.refresh.assert_called_once_with()
        self.close.assert_called_once_with(2101, 'tcp', 'vlessenc_config')

    def test_status_requires_authentication_before_snapshot_and_qr(self):
        self.h.is_authenticated.return_value = False
        self.h.record_failure = Mock()
        for name in TAGS:
            with self.subTest(name=name):
                status, _ = getattr(self.h, '_h_get_' + name + '_status')(name + '-status')
                self.assertEqual(status, 401)
        self.assertEqual(self.h.record_failure.call_count, len(TAGS))
        self.h._extend_deadline.assert_not_called()
        self.read.assert_not_called()
        self.qr.assert_not_called()

    def test_status_exposes_links_only_for_the_running_tag(self):
        old = copy.deepcopy(self.data)
        self.read.return_value = {'inbounds': self.inbounds[:1]}
        for name in TAGS:
            with self.subTest(name=name):
                status, body = getattr(self.h, '_h_get_' + name + '_status')(name + '-status')
                self.assertEqual(status, 200)
                self.assertEqual(body['active'], name == 'vmess')
                cfg = body['config']
                self.assertEqual(cfg['uri'], 'fixture-vmess' if name == 'vmess' else '')
                self.assertEqual(cfg['port'], 2100 if name == 'vmess' else 0)
                self.assertEqual(cfg['qr_svg'], '<svg/>' if name == 'vmess' else '')
        self.qr.assert_called_once()
        self.assertEqual(self.data, old)
        self.apply.assert_not_called()
        self.save.assert_not_called()


if __name__ == '__main__':
    unittest.main()
