"""第七十一批十项安全与可靠性修复回归测试（门户 2.84，9 高危 + 1 中危）。"""

import ast
import base64
import copy
import datetime
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / 'tests') not in sys.path:
    sys.path.insert(0, str(ROOT / 'tests'))

from portal_handler_fixture import bind_account_views, with_routes  # noqa: E402
import portal  # noqa: E402

PORTAL_SRC = (ROOT / 'portal.py').read_text(encoding='utf-8')
PORTAL_TREE = ast.parse(PORTAL_SRC)
AWG_SRC = (ROOT / 'awgctl.sh').read_text(encoding='utf-8').replace('\r\n', '\n')
GIB = 1024 ** 3


def _find_bash():
    """查找可用 GNU Bash（Windows 上优先 Git Bash，避免命中仅导向 WSL 的 system32/bash.exe）。"""
    candidates = []
    if os.name == 'nt':
        candidates.extend([
            r'C:\Program Files\Git\bin\bash.exe',
            r'C:\Program Files\Git\usr\bin\bash.exe',
        ])
    found = shutil.which('bash')
    if found:
        candidates.append(found)
    for cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        if os.name == 'nt' and 'system32' in cand.lower():
            continue
        return str(cand)
    return None


BASH_BIN = _find_bash()


def _to_posix(p: Path) -> str:
    s = p.resolve().as_posix()
    if os.name == 'nt' and len(s) >= 2 and s[1] == ':':
        return '/' + s[0].lower() + s[2:]
    return s


def _run_bash(script: str, cwd=None, env=None, timeout=30):
    assert BASH_BIN is not None, '需要可用 GNU Bash'
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    with tempfile.TemporaryDirectory(prefix='hy2-b71-sh-') as td:
        sf = Path(td) / 'run.sh'
        sf.write_bytes(script.encode('utf-8'))
        return subprocess.run(
            [BASH_BIN, _to_posix(sf)],
            cwd=str(cwd) if cwd else td,
            env=full_env,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=timeout,
        )


def _write_awg_lib(dest_dir: Path) -> Path:
    lib_path = dest_dir / 'awgctl-lib.sh'
    lib_src = AWG_SRC[:AWG_SRC.rfind('\nmain "$@"')]
    lib_path.write_bytes((lib_src + '\n').encode('utf-8'))
    return lib_path


def _extract_portal_func(name: str, extra_ns=None):
    node = next(
        n for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    ns = dict(portal.__dict__)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=[copy.deepcopy(node)], type_ignores=[])
    ast.fix_missing_locations(mod)
    bind_account_views(ns)
    exec(compile(mod, f'<portal:{name}>', 'exec'), ns)
    if name in ('do_GET', 'do_POST'):
        return with_routes(ns[name], ns)
    return ns[name]


def _extract_portal_funcs(names, extra_ns=None):
    want = set(names)
    nodes = [
        copy.deepcopy(n)
        for n in ast.walk(PORTAL_TREE)
        if isinstance(n, ast.FunctionDef) and n.name in want
    ]
    missing = want - {n.name for n in nodes}
    assert not missing, f'未在 portal.py 找到函数: {sorted(missing)}'
    ns = dict(portal.__dict__)
    if extra_ns:
        ns.update(extra_ns)
    mod = ast.Module(body=nodes, type_ignores=[])
    ast.fix_missing_locations(mod)
    bind_account_views(ns)
    exec(compile(mod, '<portal:multi>', 'exec'), ns)
    return {name: with_routes(ns[name], ns) if name.startswith('_h_') else ns[name]
            for name in names}


def _utc_ts(year, month, day, hour=0, minute=0, second=0):
    return int(datetime.datetime(
        year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc
    ).timestamp())


class Batch71SecurityAndReliabilityGuardsTests(unittest.TestCase):
    """覆盖第七十一批全部 10 项高/中危修复及版本号与变更日志校验。"""

    def setUp(self):
        with portal._qr_svg_cache_lock:
            portal._qr_svg_cache.clear()

    def tearDown(self):
        with portal._qr_svg_cache_lock:
            portal._qr_svg_cache.clear()

    # ------------------------------------------------------------------ #71-1
    def test_71_1_share_qr_lru_cache_semaphore_isolation_and_429_degrade(self):
        """#71-1：二维码有界 LRU 内存缓存、独立低容量信号量与繁忙快速降级（/u/<uid>/qr.svg 返 429 + Retry-After: 2）。"""
        self.assertIsInstance(portal._share_qr_sem, threading.BoundedSemaphore)
        self.assertEqual(portal._QR_SVG_CACHE_MAX, 256)

        # 1) 有界 LRU 缓存容量上限 256、安全清洗入池、恶意 SVG 拒入池、命中零子进程调用
        call_count = [0]
        good_svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>'
        evil_svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'

        def fake_run(cmd, input=b'', **kw):
            call_count[0] += 1
            if b'evil-uri' in input:
                return subprocess.CompletedProcess(cmd, 0, stdout=evil_svg, stderr=b'')
            return subprocess.CompletedProcess(cmd, 0, stdout=good_svg, stderr=b'')

        with mock.patch.object(portal.subprocess, 'run', side_effect=fake_run):
            # 恶意 SVG 不得入缓存且返回 error
            s_bad, st_bad = portal._render_qr_svg_cached('hysteria2://evil-uri')
            self.assertEqual(s_bad, '')
            self.assertEqual(st_bad, 'error')
            with portal._qr_svg_cache_lock:
                self.assertEqual(len(portal._qr_svg_cache), 0)

            # 首次生成走子进程，第二次命中缓存零子进程开销
            s1, st1 = portal._render_qr_svg_cached('hysteria2://u0@example.com:443')
            self.assertEqual(st1, 'ok')
            self.assertIn('<svg', s1)
            before_hit = call_count[0]
            s2, st2 = portal._render_qr_svg_cached('hysteria2://u0@example.com:443')
            self.assertEqual(st2, 'hit')
            self.assertEqual(s2, s1)
            self.assertEqual(call_count[0], before_hit, '命中缓存后不得再派生 qrencode 子进程')

            # 写入超过 256 个不同直链，验证容量严格受 256 上限且按 LRU 淘汰最久未用
            for i in range(1, 270):
                _, st_i = portal._render_qr_svg_cached(f'hysteria2://u{i}@example.com:443')
                self.assertEqual(st_i, 'ok')
            with portal._qr_svg_cache_lock:
                self.assertEqual(len(portal._qr_svg_cache), 256)
                k0 = hashlib.sha256(b'hysteria2://u0@example.com:443').hexdigest()
                k_last = hashlib.sha256(b'hysteria2://u269@example.com:443').hexdigest()
                self.assertNotIn(k0, portal._qr_svg_cache, '超出容量上限后最久未用条目应被淘汰')
                self.assertIn(k_last, portal._qr_svg_cache)

        # 2) 独立并发信号量满载时快速降级：/u/<uid>/qr.svg 返 429 + Retry-After: 2；
        #    /u/<uid> 分享页与 _user_extra_links 降级无图快速返 200；已缓存项仍零子进程命中返 200；/user-config 复用降级
        with portal._qr_svg_cache_lock:
            portal._qr_svg_cache.clear()
        data = {
            'token': 'tok71',
            'session_secret': 'FAKE-SESSION-SECRET-TEST-ONLY',
            'users': {
                'alice': {'password': 'FAKE-PW-ALICE-TEST-ONLY', 'status': 'active', 'view_nonce': 'n1'},
                'bob': {'password': 'FAKE-PW-BOB-TEST-ONLY', 'status': 'active', 'view_nonce': 'n2'},
            },
        }
        meta = {'server_name': 'node71.example.com', 'public_ip': '192.0.2.71', 'listen_port': 19984, 'subscription_port': 11690}
        alice_k = portal.user_view_key(data['session_secret'], 'alice', 'n1')
        bob_k = portal.user_view_key(data['session_secret'], 'bob', 'n2')
        sub_calls = [0]

        def fake_sub_run(cmd, input=b'', **kw):
            sub_calls[0] += 1
            return subprocess.CompletedProcess(cmd, 0, stdout=good_svg, stderr=b'')

        do_get = _extract_portal_func('do_GET', {
            'data': data,
            'data_lock': threading.RLock(),
            'VALID_USER_ID_RE': portal.USER_ID_RE,
            'VALID_AWG_NAME_RE': re.compile(r'^[A-Za-z0-9_.\-]{1,32}$'),
            'current_session_secret': lambda: data['session_secret'],
            'meta_path': Path('/tmp/meta71.json'),
            'read_meta_file': lambda p: dict(meta),
            '_active_reality_config': lambda: None,
            '_active_vmess_config': lambda: None,
            '_active_vlessenc_config': lambda: None,
            '_active_anytls_config': lambda: None,
            '_active_tuic_config': lambda: None,
            '_served_singbox_config': lambda cfg, svc: None,
            'awg_installed': lambda: True,
            'ensure_awgctl': lambda: True,
            'awg_endpoint_error': lambda ep: '',
            'awg_peers': lambda: [{'name': 'peer1', 'endpoint': 'node71.example.com'}],
            'awg_run': lambda args, timeout=30: (0, '[Interface]\nPrivateKey = FAKE-KEY\n', ''),
        })

        class _FakeHandler:
            def __init__(self, path, authed=False):
                self.path = path
                self.headers = {}
                self._authed = authed
                self.resp = None

            def _has_valid_web_credential(self, prefix, allow_share_key=False):
                return True

            def check_rate_limit(self, bucket='web'):
                return True

            def is_authenticated(self):
                return self._authed

            def record_failure(self):
                pass

            def _extend_deadline(self, seconds, heavy=False):
                return True

            def _user_extra_links(self, uid, pub, with_qr=False):
                return [('Reality', 'vless://FAKE-LINK-TEST-ONLY', portal.qr_svg_for('vless://FAKE-LINK-TEST-ONLY', timeout=5) or '')] if with_qr else []

            def reply(self, code, body, ctype='text/plain', extra_headers=()):
                self.resp = (code, body, ctype, tuple(extra_headers))
                return self.resp

            def reply_json(self, code, payload):
                self.resp = (code, payload)
                return self.resp

        # 先预热 alice 的主码入缓存
        with mock.patch.object(portal.subprocess, 'run', side_effect=fake_sub_run):
            h_warm = _FakeHandler(f'/tok71/u/alice/qr.svg?k={alice_k}')
            do_get(h_warm)
            self.assertEqual(h_warm.resp[0], 200)
            self.assertIn(b'<svg', h_warm.resp[1])
            warm_calls = sub_calls[0]

            # 占满全部 4 个 _share_qr_sem 并发槽位
            held = 0
            while portal._share_qr_sem.acquire(blocking=False):
                held += 1
            self.assertEqual(held, 4, '_share_qr_sem 容量必须为 4')
            try:
                # 2a) 已缓存的 alice/qr.svg 即使信号量全满仍瞬间命中返 200（零子进程）
                h_hit = _FakeHandler(f'/tok71/u/alice/qr.svg?k={alice_k}')
                do_get(h_hit)
                self.assertEqual(h_hit.resp[0], 200)
                self.assertEqual(sub_calls[0], warm_calls)

                # 2b) 未缓存的 bob/qr.svg 在信号量全满时快速返 429 + Retry-After: 2
                t0 = time.monotonic()
                h_busy_qr = _FakeHandler(f'/tok71/u/bob/qr.svg?k={bob_k}')
                do_get(h_busy_qr)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 2.0, '信号量繁忙时必须快速超时降级，不得阻塞 quick_slots')
                self.assertEqual(h_busy_qr.resp[0], 429)
                self.assertIn(('Retry-After', '2'), h_busy_qr.resp[3])

                # 2c) 未缓存的 bob 分享页降级无图并展示繁忙提示，备用码也快速无图降级
                h_busy_page = _FakeHandler(f'/tok71/u/bob?k={bob_k}')
                do_get(h_busy_page)
                self.assertEqual(h_busy_page.resp[0], 200)
                page_text = h_busy_page.resp[1].decode('utf-8')
                self.assertIn('二维码生成繁忙', page_text)
                self.assertIn('vless://FAKE-LINK-TEST-ONLY', page_text)

                # 2d) 管理员 /user-config 与 /awg-qr 同步复用信号量（前者无图降级、后者 429 + Retry-After: 2）
                h_uc = _FakeHandler('/tok71/user-config?user_id=bob', authed=True)
                do_get(h_uc)
                self.assertEqual(h_uc.resp[0], 200)
                self.assertEqual(h_uc.resp[1]['qr_svg'], '')

                h_awg_qr = _FakeHandler('/tok71/awg-qr.svg?name=peer1', authed=True)
                do_get(h_awg_qr)
                self.assertEqual(h_awg_qr.resp[0], 429)
                self.assertIn(('Retry-After', '2'), h_awg_qr.resp[3])
            finally:
                for _ in range(held):
                    portal._share_qr_sem.release()

        # 3) 真实 Handler.reply() 在 429 且带自定义 Retry-After 时不得再追加默认 Retry-After: 60；
        #    未带自定义 Retry-After 时须保留默认唯一 ['60']。
        real_reply = _extract_portal_func('reply', {
            'content_policy': lambda: "default-src 'self'",
            '_SVG_RESPONSE_CSP': "default-src 'none'",
        })

        class _WireCapture:
            def __init__(self):
                self.status = None
                self.sent_headers = []
                self.wfile = io.BytesIO()
                self.connection = type('_Conn', (), {'shutdown': lambda _self, _how: None})()

            def send_response(self, code):
                self.status = code

            def send_header(self, name, value):
                self.sent_headers.append((name, value))

            def _send_transport_security_headers(self):
                pass

            def end_headers(self):
                pass

            def retry_after_values(self):
                return [v for k, v in self.sent_headers if k.lower() == 'retry-after']

        cap_custom = _WireCapture()
        real_reply(cap_custom, 429, b'busy', extra_headers=(('Retry-After', '2'),))
        self.assertEqual(cap_custom.status, 429)
        self.assertEqual(cap_custom.retry_after_values(), ['2'],
                         f'自定义 429 响应头 Retry-After 必须精确唯一为 [\'2\']，实际: {cap_custom.retry_after_values()}')

        cap_lower = _WireCapture()
        real_reply(cap_lower, 429, b'busy', extra_headers=(('retry-after', '5'),))
        self.assertEqual(cap_lower.retry_after_values(), ['5'],
                         '自定义小写 retry-after 同样不得被追加默认 Retry-After: 60')

        cap_default = _WireCapture()
        real_reply(cap_default, 429, b'too many')
        self.assertEqual(cap_default.status, 429)
        self.assertEqual(cap_default.retry_after_values(), ['60'],
                         f'默认 429 响应头 Retry-After 必须保持唯一 [\'60\']，实际: {cap_default.retry_after_values()}')

    # ------------------------------------------------------------------ #71-2
    def test_71_2_unlock_redirect_blocks_ssrf_downgrade_and_bounds_http_error_body(self):
        """#71-2：_UnlockHttpOnlyRedirectHandler 拦内网/元数据/明文降级，_unlock_fetch 入口拦私网且收敛 HTTPError 读上限。"""
        handler = portal._UnlockHttpOnlyRedirectHandler()
        https_req = urllib.request.Request('https://www.netflix.com/title/81280792')

        # 1) 拦截回环、私网、云元数据、运营商私网、非常规进制、localhost 与 HTTPS->HTTP 明文降级
        blocked_targets = [
            'https://127.0.0.1/admin',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.0.1/secret',
            'https://172.16.0.1/',
            'https://192.168.1.1/',
            'https://100.64.0.1/',
            'https://[::1]/',
            'https://[::ffff:127.0.0.1]/',
            'https://0x7f000001/',
            'https://2130706433/',
            'https://localhost/internal',
            'https://a.localhost/internal',
            'http://www.netflix.com/downgraded',
            'ftp://example.com/file',
            'file:///etc/passwd',
            'https://example.com/\r\nX-Inject: 1',
        ]
        for target in blocked_targets:
            with self.subTest(redirect_target=target):
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    handler.redirect_request(https_req, None, 302, 'Found', {}, target)
                cm.exception.close()

        # 超过 max_redirections=5 必须拒绝
        req_max = urllib.request.Request('https://www.netflix.com/a')
        req_max.redirect_dict = {'https://a.example/': 5}
        with self.assertRaises(urllib.error.HTTPError) as cm_max:
            handler.redirect_request(req_max, None, 302, 'Found', {}, 'https://cdn.example.com/ok')
        cm_max.exception.close()

        # 合法公网 HTTPS -> HTTPS 重定向正常放行
        ok_req = handler.redirect_request(https_req, None, 302, 'Found', {}, 'https://www.netflix.com/us/title/81280792')
        self.assertEqual(ok_req.full_url, 'https://www.netflix.com/us/title/81280792')

        # 2) _unlock_fetch 入口直连内网/回环/云元数据必须抛 ValueError
        for forbidden_url in (
            'http://169.254.169.254/latest/meta-data/',
            'https://127.0.0.1:8080/auth',
            'http://localhost/secret',
            'http://10.0.0.2/internal',
            'https://[::1]/',
            'http://0177.0.0.1/',
        ):
            with self.subTest(initial_url=forbidden_url):
                with self.assertRaises(ValueError):
                    portal._unlock_fetch(forbidden_url)

        # 3) _unlock_fetch 遇 HTTPError 时读取上限严格收敛为 min(limit, 200000)（limit > 0）
        read_limits = []

        class _FakeErr(urllib.error.HTTPError):
            def __init__(self):
                super().__init__('https://example.com/err', 403, 'Forbidden', {}, io.BytesIO(b''))

            def read(self, n=-1):
                read_limits.append(n)
                return b'X' * (n if n and n > 0 else 10)

            def close(self):
                super().close()

        with mock.patch.object(portal.urllib.request, 'urlopen', side_effect=lambda *a, **kw: (_ for _ in ()).throw(_FakeErr())):
            code1, _, body1 = portal._unlock_fetch('https://example.com/err', limit=64)
            self.assertEqual(code1, 403)
            self.assertEqual(len(body1), 64)
            code2, _, body2 = portal._unlock_fetch('https://example.com/err', limit=500000)
            self.assertEqual(code2, 403)
            self.assertEqual(len(body2), 200000)
            code3, _, body3 = portal._unlock_fetch('https://example.com/err', limit=0)
            self.assertEqual(code3, 403)
            self.assertEqual(body3, '')
        self.assertEqual(read_limits, [64, 200000])

    # ------------------------------------------------------------------ #71-3
    @unittest.skipUnless(BASH_BIN, '需要可用 GNU Bash')
    def test_71_3_awgctl_postup_order_8_cidrs_input_drop_symlinks_and_uninstall_fallback(self):
        """#71-3：render_server_config 拒符号链接、PostUp 消除位序绕过并补齐 8 网段+INPUT 链、卸载缺 awg-quick 兜底清规则。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b71-3-') as td:
            t = Path(td)
            lib = _write_awg_lib(t)
            awg_dir = t / 'awg'
            awg_dir.mkdir()

            # 1) 符号链接拒检（AWG_CONFIG / AWG_PEERS_FILE / AWG_DIR）
            real_target = t / 'real.txt'
            real_target.write_text('x', encoding='utf-8')
            sym_cfg = awg_dir / 'sym_awg0.conf'
            try:
                os.symlink(real_target, sym_cfg)
                has_symlink = True
            except OSError:
                has_symlink = False

            if has_symlink:
                res_sym = _run_bash(f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_CONFIG="{_to_posix(sym_cfg)}"
AWG_PEERS_FILE="{_to_posix(awg_dir / 'peers.json')}"
require_jq() {{ :; }}
render_server_config
''')
                self.assertNotEqual(res_sym.returncode, 0, 'AWG_CONFIG 为符号链接时 render_server_config 必须报错拒绝')

            # 静态核验三路径软链拒检均存在
            self.assertIn('[[ -L "$AWG_DIR" || -L "$AWG_CONFIG" || -L "$AWG_PEERS_FILE" ]]', AWG_SRC)

            # 2) 真跑 render_server_config + 模拟倒挂位序下执行 PostUp / 重复 PostUp / PostDown + 卸载兜底清理
            res = _run_bash(f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_LINK="awg0"
AWG_SUBNET="10.66.66"
AWG_CONFIG="$AWG_DIR/awg0.conf"
AWG_META_FILE="$AWG_DIR/awg_meta.json"
AWG_PEERS_FILE="$AWG_DIR/awg_peers.json"
AWG_SERVICE="{_to_posix(t / 'awg.service')}"
AWG_SERVICE_NAME="amneziawg-server"
AWG_GO_BIN="{_to_posix(t / 'bin-go')}"
AWG_BIN="{_to_posix(t / 'bin-awg')}"
AWG_QUICK_BIN="{_to_posix(t / 'missing-awg-quick')}"
require_jq() {{ :; }}
require_root() {{ :; }}
detect_wan_iface() {{ echo "eth0"; }}
meta_get() {{
    case "$1" in
        line) echo "3" ;;
        port) echo "52341" ;;
        Jc) echo "5" ;; Jmin) echo "8" ;; Jmax) echo "80" ;;
        S1) echo "23" ;; S2) echo "41" ;; S3) echo "37" ;; S4) echo "20" ;;
        H1) echo "100000" ;; H2) echo "200000" ;; H3) echo "300000" ;; H4) echo "400000" ;;
        server_private_key) echo "FAKE-SERVER-PRIV-TEST-ONLY" ;;
        HeaderProtectionKey) echo "FAKE-HPKEY-TEST-ONLY" ;;
        *) echo "" ;;
    esac
}}

render_server_config
POST_UP="$(sed -n 's/^PostUp = //p' "$AWG_CONFIG")"
POST_DOWN="$(sed -n 's/^PostDown = //p' "$AWG_CONFIG")"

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
            -C) for r in "${{FWD_RULES[@]}}"; do [[ "$r" == "$rule" ]] && return 0; done; return 1 ;;
            -I) FWD_RULES=("$rule" "${{FWD_RULES[@]}}"); return 0 ;;
            -A) FWD_RULES+=("$rule"); return 0 ;;
            -D) for i in "${{!FWD_RULES[@]}}"; do
                    if [[ "${{FWD_RULES[$i]}}" == "$rule" ]]; then
                        unset 'FWD_RULES[i]'; FWD_RULES=("${{FWD_RULES[@]}}"); return 0
                    fi
                done; return 1 ;;
        esac
    elif [[ "$tbl" == "filter" && "$chain" == "INPUT" ]]; then
        case "$op" in
            -C) for r in "${{IN_RULES[@]}}"; do [[ "$r" == "$rule" ]] && return 0; done; return 1 ;;
            -I) IN_RULES=("$rule" "${{IN_RULES[@]}}"); return 0 ;;
            -A) IN_RULES+=("$rule"); return 0 ;;
            -D) for i in "${{!IN_RULES[@]}}"; do
                    if [[ "${{IN_RULES[$i]}}" == "$rule" ]]; then
                        unset 'IN_RULES[i]'; IN_RULES=("${{IN_RULES[@]}}"); return 0
                    fi
                done; return 1 ;;
        esac
    elif [[ "$tbl" == "nat" && "$chain" == "POSTROUTING" ]]; then
        case "$op" in
            -C) for r in "${{NAT_RULES[@]}}"; do [[ "$r" == "$rule" ]] && return 0; done; return 1 ;;
            -A) NAT_RULES+=("$rule"); return 0 ;;
            -D) for i in "${{!NAT_RULES[@]}}"; do
                    if [[ "${{NAT_RULES[$i]}}" == "$rule" ]]; then
                        unset 'NAT_RULES[i]'; NAT_RULES=("${{NAT_RULES[@]}}"); return 0
                    fi
                done; return 1 ;;
        esac
    fi
    return 1
}}

# 预先制造位序绕过：ACCEPT 排在最前面，5 条旧 DROP 排在后面！
FWD_RULES=(
    "-i awg0 -j ACCEPT"
    "-i awg0 ! -o awg0 -d 10.0.0.0/8 -j DROP"
    "-i awg0 ! -o awg0 -d 169.254.0.0/16 -j DROP"
)
eval "$POST_UP"
eval "$POST_UP"

[[ "${{#FWD_RULES[@]}}" -eq 10 ]] || {{ echo "BAD_FWD_CNT=${{#FWD_RULES[@]}}"; exit 21; }}
[[ "${{#IN_RULES[@]}}" -eq 1 ]] || {{ echo "BAD_IN_CNT=${{#IN_RULES[@]}}"; exit 22; }}
[[ "${{IN_RULES[0]}}" == "-i awg0 -m conntrack --ctstate NEW -j DROP" ]] || {{ echo "BAD_IN_RULE=${{IN_RULES[0]}}"; exit 23; }}
[[ "${{#NAT_RULES[@]}}" -eq 1 ]] || {{ echo "BAD_NAT_CNT=${{#NAT_RULES[@]}}"; exit 24; }}

accept_idx=-1
for i in "${{!FWD_RULES[@]}}"; do
    [[ "${{FWD_RULES[$i]}}" == "-i awg0 -j ACCEPT" ]] && accept_idx=$i
done
for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8 198.18.0.0/15; do
    found_idx=-1
    for i in "${{!FWD_RULES[@]}}"; do
        [[ "${{FWD_RULES[$i]}}" == "-i awg0 ! -o awg0 -d ${{cidr}} -j DROP" ]] && found_idx=$i
    done
    [[ "$found_idx" -ge 0 && "$found_idx" -lt "$accept_idx" ]] || {{ echo "BAD_ORDER:$cidr:$found_idx:$accept_idx"; exit 25; }}
done

# PostDown 全量清净
eval "$POST_DOWN"
[[ "${{#FWD_RULES[@]}}" -eq 0 && "${{#IN_RULES[@]}}" -eq 0 && "${{#NAT_RULES[@]}}" -eq 0 ]] || {{ echo "POSTDOWN_LEAK"; exit 26; }}

# 重新挂载规则后，模拟 awg-quick 缺失时的 cmd_uninstall 兜底清理
eval "$POST_UP"
systemctl() {{
    if [[ "$1" == "is-enabled" ]]; then echo "not-found"; return 0; fi
    return 1
}}
ip() {{ return 0; }}
revoke_firewall() {{ :; }}
command() {{
    if [[ "$1" == "-v" ]]; then
        case "$2" in ip|iptables) return 0 ;; *) return 1 ;; esac
    fi
    builtin command "$@"
}}
cmd_uninstall --keep-binaries >/dev/null 2>&1
[[ "${{#FWD_RULES[@]}}" -eq 0 && "${{#IN_RULES[@]}}" -eq 0 && "${{#NAT_RULES[@]}}" -eq 0 ]] || {{ echo "UNINSTALL_FALLBACK_LEAK:${{#FWD_RULES[@]}}:${{#IN_RULES[@]}}:${{#NAT_RULES[@]}}"; exit 27; }}
echo "AWG_FW_ALL_OK"
''')
            self.assertEqual(res.returncode, 0, res.stdout + '\n' + res.stderr)
            self.assertIn('AWG_FW_ALL_OK', res.stdout)

    # ------------------------------------------------------------------ #71-4
    @unittest.skipUnless(BASH_BIN, '需要可用 GNU Bash')
    def test_71_4_awgctl_download_repo_tag_https_tar_opts_and_version_rollback(self):
        """#71-4：download_binaries 校验 AWG_REPO/AWG_RELEASE_TAG、两处 curl 强制 HTTPS+限跳、tar 去属主权限、VERSION 失败回滚三二进制。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b71-4-') as td:
            t = Path(td)
            lib = _write_awg_lib(t)

            # 1) 非法 AWG_REPO 与 AWG_RELEASE_TAG 在调用 curl 前必须被拒
            bad_cases = [
                ('../evil/repo', 'awg-binaries'),
                ('owner/..', 'awg-binaries'),
                ('./repo', 'awg-binaries'),
                ('owner/repo/extra', 'awg-binaries'),
                ('owner/repo?x=1', 'awg-binaries'),
                ('yys9253462-gif/hysteria2-installer', '..'),
                ('yys9253462-gif/hysteria2-installer', '.'),
                ('yys9253462-gif/hysteria2-installer', 'v1/../v2'),
                ('yys9253462-gif/hysteria2-installer', 'tag?a=1'),
            ]
            for repo, tag in bad_cases:
                with self.subTest(repo=repo, tag=tag):
                    r = _run_bash(f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_REPO="{repo}"
AWG_RELEASE_TAG="{tag}"
curl() {{ echo "CURL_SHOULD_NOT_RUN" >&2; return 0; }}
download_binaries 3 amd64
''')
                    self.assertNotEqual(r.returncode, 0, f'非法仓库/标签未被拦截: {repo} / {tag}')
                    self.assertNotIn('CURL_SHOULD_NOT_RUN', r.stderr)

            # 2) 构造合法 tar.gz（含 3 二进制 + VERSION），验证 curl 参数、tar 参数与 VERSION 落盘失败回滚三二进制
            pkg_dir = t / 'pkg'
            pkg_dir.mkdir()
            (pkg_dir / 'amneziawg-go').write_bytes(b'NEW-GO-BIN')
            (pkg_dir / 'awg').write_bytes(b'#!/usr/bin/env bash\necho "awg v-new"\n')
            (pkg_dir / 'awg-quick').write_bytes(b'NEW-QUICK-BIN')
            (pkg_dir / 'VERSION').write_bytes(b'awg3-new\n')
            pkg_tgz = t / 'amneziawg-linux-amd64-awg3.tar.gz'
            with tarfile.open(pkg_tgz, 'w:gz') as tf:
                for fn in ('amneziawg-go', 'awg', 'awg-quick', 'VERSION'):
                    tf.add(pkg_dir / fn, arcname=fn)
            digest = hashlib.sha256(pkg_tgz.read_bytes()).hexdigest()
            sums = t / 'SHA256SUMS'
            sums.write_text(f'{digest}  amneziawg-linux-amd64-awg3.tar.gz\n', encoding='utf-8')

            dest_dir = t / 'dest'
            dest_dir.mkdir()
            go_bin = dest_dir / 'amneziawg-go'
            awg_bin = dest_dir / 'awg'
            quick_bin = dest_dir / 'awg-quick'
            go_bin.write_bytes(b'OLD-GO-BIN')
            awg_bin.write_bytes(b'OLD-AWG-BIN')
            quick_bin.write_bytes(b'OLD-QUICK-BIN')
            curl_log = t / 'curl.log'
            tar_log = t / 'tar.log'

            # 模拟 install -m 0600 落盘 VERSION 失败 -> 必须回滚三个现役二进制到 OLD-*
            res_rb = _run_bash(f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(dest_dir / 'cfg')}"
AWG_GO_BIN="{_to_posix(go_bin)}"
AWG_BIN="{_to_posix(awg_bin)}"
AWG_QUICK_BIN="{_to_posix(quick_bin)}"
AWG_VERSION_FILE="$AWG_DIR/binaries.VERSION"
curl() {{
    echo "CURL: $*" >> "{_to_posix(curl_log)}"
    local out="" prev="" a
    for a in "$@"; do
        [[ "$prev" == "-o" ]] && out="$a"
        prev="$a"
    done
    if [[ "$*" == *SHA256SUMS* ]]; then
        cp "{_to_posix(sums)}" "$out"
    else
        cp "{_to_posix(pkg_tgz)}" "$out"
    fi
}}
tar() {{
    echo "TAR: $*" >> "{_to_posix(tar_log)}"
    command tar "$@"
}}
install() {{
    if [[ "$*" == *"0600"* ]]; then
        return 1
    fi
    command install "$@"
}}
if download_binaries 3 amd64; then
    echo "UNEXPECTED_SUCCESS"
    exit 99
fi
echo "ROLLBACK_FAILED_AS_EXPECTED"
''')
            self.assertEqual(res_rb.returncode, 0, res_rb.stdout + '\n' + res_rb.stderr)
            self.assertIn('ROLLBACK_FAILED_AS_EXPECTED', res_rb.stdout)
            self.assertEqual(go_bin.read_bytes(), b'OLD-GO-BIN', 'VERSION 落盘失败后必须还原 amneziawg-go')
            self.assertEqual(awg_bin.read_bytes(), b'OLD-AWG-BIN', 'VERSION 落盘失败后必须还原 awg')
            self.assertEqual(quick_bin.read_bytes(), b'OLD-QUICK-BIN', 'VERSION 落盘失败后必须还原 awg-quick')

            # 检查两处 curl 均带防降级与跳数上限，且无 --max-filesize= 等号写法
            curl_lines = curl_log.read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(curl_lines), 2, f'预期两处 curl 调用，实际: {curl_lines}')
            for cl in curl_lines:
                self.assertIn('--proto =https', cl)
                self.assertIn('--proto-redir =https', cl)
                self.assertIn('--max-redirs 5', cl)
                self.assertNotIn('--max-filesize=', cl)

            tar_text = tar_log.read_text(encoding='utf-8')
            self.assertIn('--no-same-owner', tar_text)
            self.assertIn('--no-same-permissions', tar_text)

    # ------------------------------------------------------------------ #71-5
    def test_71_5_warp_embedded_script_6_downloads_and_2_probes_force_https(self):
        """#71-5：WARP 内嵌脚本 6 处 curl -fsSL 下载强制 HTTPS+限 5 跳，2 处探活强制 HTTPS，全脚本零等号 --max-filesize=。"""
        m = re.search(r"install_warp_sh = r'''(.*?)'''", PORTAL_SRC, re.S)
        self.assertIsNotNone(m, '未找到 install_warp_sh')
        script = m.group(1)
        self.assertNotIn('--max-filesize=', script, '严禁使用 curl 7 不兼容的 --max-filesize= 等号写法')

        # 合并续行后逐条检查所有 curl 调用
        logical_lines = re.sub(r'\\\n\s*', ' ', script).splitlines()
        dl_lines = [ln.strip() for ln in logical_lines if 'curl -fsSL' in ln]
        probe_lines = [ln.strip() for ln in logical_lines if re.search(r'(?:^|\s)curl\s+-', ln) and 'curl -fsSL' not in ln]

        self.assertEqual(len(dl_lines), 6, f'预期 6 处 curl -fsSL 下载，实际 {len(dl_lines)}: {dl_lines}')
        for ln in dl_lines:
            self.assertIn("--proto '=https'", ln, f'缺少 --proto 强制 HTTPS: {ln}')
            self.assertIn("--proto-redir '=https'", ln, f'缺少 --proto-redir 防降级: {ln}')
            self.assertIn('--max-redirs 5', ln, f'缺少 --max-redirs 5 上限: {ln}')

        self.assertGreaterEqual(len(probe_lines), 2, f'预期至少 2 处探活 curl，实际: {probe_lines}')
        for ln in probe_lines:
            self.assertIn("--proto '=https'", ln, f'探活 curl 缺少 --proto 强制 HTTPS: {ln}')
            self.assertIn('--max-filesize 65536', ln, f'探活 curl 缺少空格 --max-filesize 65536: {ln}')

    # ------------------------------------------------------------------ #71-6
    def test_71_6_web_anon_rate_bucket_split_side_effect_free_and_no_side_channel(self):
        """#71-6：匿名网页速率桶独立计数防零凭据 404 洪泛、无副作用轻量预判不重复记登录失败且无路径枚举侧信道。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b71-6-') as td:
            root = Path(td)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            meta = {
                'public_ip': '192.0.2.71', 'server_name': 'node71.example.com',
                'listen_port': 27490, 'auth_password': 'FAKE-HY2-PASS-TEST-ONLY',
                'obfs_password': 'FAKE-OBFS-PASS-TEST-ONLY', 'is_insecure': False,
                'hop_port_range': '20000-40000', 'subscription_port': 11690,
            }
            (root / 'client_meta.json').write_text(json.dumps(meta), encoding='utf-8')
            portal.prepare(root / 'client_meta.json', port)
            pdata = json.loads((root / 'portal.json').read_text(encoding='utf-8'))
            pdata['users']['alice'] = {
                'password': 'FAKE-ALICE-PW-TEST-ONLY', 'status': 'active', 'view_nonce': 'nv71',
                'used_bytes': 0, 'limit_bytes': 0, 'expires_at': None,
            }
            (root / 'portal.json').write_text(json.dumps(pdata), encoding='utf-8')
            access = json.loads((root / 'portal-access.json').read_text(encoding='utf-8'))
            prefix = '/' + pdata['token'] + '/'
            good_basic = 'Basic ' + base64.b64encode(
                f"{access['username']}:{access['password']}".encode('utf-8')
            ).decode('ascii')
            bad_basic = 'Basic ' + base64.b64encode(b'admin:FAKE-WRONG-PW-71').decode('ascii')
            alice_k = portal.user_view_key(pdata['session_secret'], 'alice', 'nv71')

            proc = subprocess.Popen(
                [sys.executable, str(ROOT / 'portal.py'), 'serve', str(root / 'portal.json')],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(('127.0.0.1', port), 0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('临时门户服务未能在超时内启动')

                def req(method, path, headers=None, body=None):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                    try:
                        conn.request(method, path, body=body, headers=headers or {})
                        resp = conn.getresponse()
                        data_b = resp.read()
                        return resp.status, dict(resp.getheaders()), data_b
                    finally:
                        conn.close()

                # 先通过登录拿到管理员会话 Cookie
                login_body = urllib.parse.urlencode({'username': access['username'], 'password': access['password']})
                st_login, hdrs_login, _ = req(
                    'POST', prefix + 'login',
                    {
                        'X-Forwarded-For': '203.0.113.10',
                        'Origin': f'http://127.0.0.1:{port}',
                        'Content-Type': 'application/x-www-form-urlencoded',
                    },
                    login_body,
                )
                self.assertEqual(st_login, 302)
                set_cookie = next((v for k, v in hdrs_login.items() if k.lower() == 'set-cookie'), '')
                sess_cookie = set_cookie.split(';', 1)[0]
                self.assertTrue(sess_cookie.startswith('hy2_session='))

                # 1) 同秒发送 65 次零凭据匿名 404 洪泛打满 web_anon 桶
                flood_statuses = [
                    req('GET', '/nonexistent-path-71', {'X-Forwarded-For': '198.51.100.71'})[0]
                    for _ in range(65)
                ]
                self.assertIn(429, flood_statuses, '零凭据匿名 404 洪泛本身必须被 web_anon 桶限流返 429')

                # 2) web_anon 已满时，未知前缀与已知前缀无凭据均同走 web_anon 返 429（无路径枚举侧信道）
                st_known_anon, _, _ = req('GET', prefix + 'clash.yaml', {'X-Forwarded-For': '198.51.100.72'})
                self.assertEqual(st_known_anon, 429, '已知前缀无凭据请求必须与匿名 404 共用 web_anon 桶防侧信道')

                # 3) 同一秒内已认证管理会话（Cookie / Basic）与合法客户订阅/分享页全部走受保护 web 桶返回 200
                st_basic, _, _ = req('GET', prefix + 'upgrade-status',
                                     {'X-Forwarded-For': '203.0.113.11', 'Authorization': good_basic})
                self.assertEqual(st_basic, 200, '匿名 404 洪泛不得阻塞合法 Basic 管理请求')
                st_cookie, _, _ = req('GET', prefix + 'upgrade-status',
                                      {'X-Forwarded-For': '203.0.113.10', 'Cookie': sess_cookie})
                self.assertEqual(st_cookie, 200, '匿名 404 洪泛不得阻塞合法会话 Cookie 管理请求')
                st_share_sub, _, _ = req('GET', f'{prefix}u/alice/clash.yaml?k={alice_k}',
                                         {'X-Forwarded-For': '203.0.113.12'})
                self.assertEqual(st_share_sub, 200, '匿名 404 洪泛不得阻塞合法客户订阅更新')

                # 4) 等 1.1 秒滑窗清空后验证：错 Basic 不被预判重复记失败（必须精确 10 次 401，第 11 次 429）
                time.sleep(1.1)
                atk_src = '198.51.100.88'
                for i in range(10):
                    st_i, _, _ = req('GET', prefix + 'upgrade-status',
                                     {'X-Forwarded-For': atk_src, 'Authorization': bad_basic})
                    self.assertEqual(st_i, 401, f'第 {i + 1} 次错 Basic 应返 401（不得因重复计数提前锁定）')
                    time.sleep(0.025)
                st_11, _, _ = req('GET', prefix + 'upgrade-status',
                                  {'X-Forwarded-For': atk_src, 'Authorization': bad_basic})
                self.assertEqual(st_11, 429, '第 11 次错 Basic 应精确触发 10 次登录锁返回 429')
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()

    # ------------------------------------------------------------------ #71-7
    def test_71_7_suspend_toctou_lock_recheck_all_8_paths_return_409(self):
        """#71-7：全部 8 条 Xray / AmneziaWG 路径在锁外放行后于锁内遇并发停服均须精确返回 409，不写盘不启服。"""
        class _FlippingLock:
            """模拟并发停服竞态：锁外未停用，一进入操作锁即切换为停用态。"""
            def __init__(self, state_box):
                self.box = state_box

            def __enter__(self):
                self.box['suspended'] = True
                return self

            def __exit__(self, *args):
                return False

        class _NoopLock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeReqHandler:
            def __init__(self, body=b''):
                self.headers = {'Content-Length': str(len(body))}
                self.rfile = io.BytesIO(body)
                self.replies = []

            def is_authenticated(self):
                return True

            def _extend_deadline(self, seconds, heavy=False):
                return True

            def reply_json(self, code, payload):
                self.replies.append((code, payload))
                return code, payload

        # 路径 1：do-upgrade(target='reality-online') 锁内复查返 409 且不调 enable_reality_online
        with tempfile.TemporaryDirectory(prefix='hy2-b71-7-') as td:
            root = Path(td)
            (root / 'usage-meter-config.json').write_text(
                json.dumps({'reality': {'binary': '/usr/local/bin/xray', 'address': '127.0.0.1:19997'}}),
                encoding='utf-8',
            )
            box1 = {'suspended': False}
            called_online = []
            fake_mod = SimpleNamespace(enable_reality_online=lambda *a, **kw: called_online.append(a))
            fake_loader = SimpleNamespace(exec_module=lambda m: None)
            fake_spec = SimpleNamespace(loader=fake_loader)
            fn_upgrade = _extract_portal_func('_h_post_do_upgrade_impl', {
                'portal_path': root / 'portal.json',
                'unit_suspended': lambda u: box1['suspended'],
                'core_operation_lock': _NoopLock(),
                'core_operation_file_lock': lambda: _NoopLock(),
                'reality_apply_lock': _FlippingLock(box1),
                'importlib': SimpleNamespace(util=SimpleNamespace(
                    spec_from_file_location=lambda *a, **kw: fake_spec,
                    module_from_spec=lambda s: fake_mod,
                )),
            })
            h1 = _FakeReqHandler(b'target=reality-online')
            fn_upgrade(h1, '/tok/')
            self.assertEqual(h1.replies[-1][0], 409)
            self.assertEqual(called_online, [], '锁内命中停用不得执行 enable_reality_online')

        # 路径 2：manage-amneziawg start/restart 锁内复查返 409（stop 仍放行）
        for act in ('start', 'restart'):
            box2 = {'suspended': False}
            sub_called = []
            fn_awg_m = _extract_portal_func('_h_post_manage_amneziawg', {
                'AWG_SVC_NAME': 'amneziawg-server',
                'VALID_AWG_NAME_RE': re.compile(r'^[A-Za-z0-9_.\-]{1,32}$'),
                'awg_installed': lambda: True,
                'unit_suspended': lambda u: box2['suspended'],
                'awg_operation_lock': _FlippingLock(box2),
                'subprocess': SimpleNamespace(
                    run=lambda *a, **kw: (sub_called.append(a) or SimpleNamespace(returncode=0, stdout='', stderr='')),
                    SubprocessError=subprocess.SubprocessError,
                    TimeoutExpired=subprocess.TimeoutExpired,
                ),
            })
            h2 = _FakeReqHandler(f'action={act}'.encode('utf-8'))
            fn_awg_m(h2, '/tok/')
            self.assertEqual(h2.replies[-1][0], 409, f'manage-amneziawg action={act} 锁内停服必须返 409')
            self.assertEqual(sub_called, [], f'action={act} 锁内命中停服不得调用 systemctl')

        # 路径 3、4、5：awg_run 默认放行 peer-add/del，传 refuse_if_suspended=True 抛 _UnitSuspendedError，
        # 以及 install-amneziawg、manage-amneziawg(set_line/update)、do-upgrade(awg) 全部返 409
        box3 = {'suspended': False}
        awg_sub_called = []
        awg_run_fn = _extract_portal_func('awg_run', {
            'AWG_CTL': '/usr/local/bin/hy2-awgctl',
            'AWG_SVC_NAME': 'amneziawg-server',
            'awg_operation_lock': _FlippingLock(box3),
            'unit_suspended': lambda u: box3['suspended'],
            'subprocess': SimpleNamespace(
                run=lambda *a, **kw: (awg_sub_called.append(a) or SimpleNamespace(returncode=0, stdout='ok', stderr=''))
            ),
        })
        # peer-add 默认 refuse_if_suspended=False 放行
        rc_p, _, _ = awg_run_fn(['peer-add', 'c1'])
        self.assertEqual(rc_p, 0)
        self.assertEqual(len(awg_sub_called), 1)
        # refuse_if_suspended=True 锁内抛 _UnitSuspendedError 且不调 subprocess
        box3['suspended'] = False
        with self.assertRaises(portal._UnitSuspendedError):
            awg_run_fn(['update'], refuse_if_suspended=True)
        self.assertEqual(len(awg_sub_called), 1)

        # 5a) install-amneziawg
        box3a = {'suspended': False}
        awg_run_3a = _extract_portal_func('awg_run', {
            'AWG_CTL': '/usr/local/bin/hy2-awgctl',
            'AWG_SVC_NAME': 'amneziawg-server',
            'awg_operation_lock': _FlippingLock(box3a),
            'unit_suspended': lambda u: box3a['suspended'],
            'subprocess': SimpleNamespace(run=lambda *a, **kw: self.fail('不应执行 awgctl install')),
        })
        fn_inst_awg = _extract_portal_func('_h_post_install_amneziawg', {
            'AWG_SVC_NAME': 'amneziawg-server',
            'awg_endpoint_error': lambda ep: '',
            'data': {}, 'data_lock': threading.RLock(), 'meta_path': Path('/tmp/m.json'),
            'read_meta_file': lambda p: {}, 'unit_suspended': lambda u: box3a['suspended'],
            'ensure_awgctl': lambda force=False: True, 'awg_run': awg_run_3a,
        })
        h3a = _FakeReqHandler(b'line=3&endpoint=node.example.com&port=52000')
        fn_inst_awg(h3a, '/tok/')
        self.assertEqual(h3a.replies[-1][0], 409)

        # 5b) manage-amneziawg set_line 与 update
        for body_s in (b'action=set_line&line=2', b'action=update'):
            box3b = {'suspended': False}
            awg_run_3b = _extract_portal_func('awg_run', {
                'AWG_CTL': '/usr/local/bin/hy2-awgctl',
                'AWG_SVC_NAME': 'amneziawg-server',
                'awg_operation_lock': _FlippingLock(box3b),
                'unit_suspended': lambda u: box3b['suspended'],
                'subprocess': SimpleNamespace(run=lambda *a, **kw: self.fail('不应执行 awgctl update')),
            })
            fn_m_awg = _extract_portal_func('_h_post_manage_amneziawg', {
                'AWG_SVC_NAME': 'amneziawg-server',
                'VALID_AWG_NAME_RE': re.compile(r'^[A-Za-z0-9_.\-]{1,32}$'),
                'awg_installed': lambda: True, 'awg_state': lambda: {'line': '3'},
                'unit_suspended': lambda u: box3b['suspended'],
                'ensure_awgctl': lambda force=False: True, 'awg_run': awg_run_3b,
            })
            h3b = _FakeReqHandler(body_s)
            fn_m_awg(h3b, '/tok/')
            self.assertEqual(h3b.replies[-1][0], 409)

        # 5c) do-upgrade(target='awg')
        box3c = {'suspended': False}
        awg_run_3c = _extract_portal_func('awg_run', {
            'AWG_CTL': '/usr/local/bin/hy2-awgctl',
            'AWG_SVC_NAME': 'amneziawg-server',
            'awg_operation_lock': _FlippingLock(box3c),
            'unit_suspended': lambda u: box3c['suspended'],
            'subprocess': SimpleNamespace(run=lambda *a, **kw: self.fail('不应执行 awgctl update')),
        })
        fn_up_awg = _extract_portal_func('_h_post_do_upgrade_impl', {
            'AWG_SVC_NAME': 'amneziawg-server',
            'awg_installed': lambda: True, 'unit_suspended': lambda u: box3c['suspended'],
            'ensure_awgctl': lambda force=False: True, 'awg_run': awg_run_3c,
        })
        h3c = _FakeReqHandler(b'target=awg')
        fn_up_awg(h3c, '/tok/')
        self.assertEqual(h3c.replies[-1][0], 409)

        # 路径 6 & 7：_apply_vmess_enable / _apply_vlessenc_enable 锁内复查抛 _UnitSuspendedError，经 handler 映射 409
        for proto, apply_name, handler_name in (
            ('vmess', '_apply_vmess_enable', '_h_post_manage_vmess'),
            ('vlessenc', '_apply_vlessenc_enable', '_h_post_manage_vlessenc'),
        ):
            box_p = {'suspended': False}
            wrote = []

            class _FakePath:
                def __init__(self, p):
                    self.p = str(p)

                def exists(self):
                    return self.p == '/usr/local/bin/xray'

                def is_symlink(self):
                    return False

                def is_file(self):
                    return False

            fns_p = _extract_portal_funcs((apply_name, handler_name), {
                'data': {}, 'data_lock': threading.RLock(), 'meta_path': Path('/tmp/m.json'),
                'portal_path': Path('/tmp/portal.json'),
                'read_meta_file': lambda p: {'server_name': 'node71.example.com', 'public_ip': '192.0.2.71'},
                'Path': _FakePath,
                '_read_xray_json': lambda *a, **kw: None,
                '_pick_reality_port': lambda **kw: (2087, 'ok'),
                'generate_vless_encryption_pair': lambda: ('dec71', 'enc71'),
                'unit_suspended': lambda u: box_p['suspended'], '_require_owned_xray_unit': lambda: None,
                'core_operation_lock': _NoopLock(),
                'core_operation_file_lock': lambda: _NoopLock(),
                'reality_apply_lock': _FlippingLock(box_p),
                'apply_xray_config_with_meter': lambda *a, **kw: wrote.append(proto),
                'firewall_port': lambda *a, **kw: (wrote.append('fw') or True),
                'save_data': lambda: wrote.append('save'),
            })
            h_p = _FakeReqHandler(b'action=enable')
            h_p._vmess_certificate = lambda dom, p='VMess': ('/c.pem', '/k.pem', dom)
            h_p._vmess_ws_path = lambda: '/ws71path'
            setattr(h_p, apply_name, fns_p[apply_name].__get__(h_p))
            fns_p[handler_name](h_p, '/tok/')
            self.assertEqual(h_p.replies[-1][0], 409, f'{handler_name} 锁内命中停用必须返 409')
            self.assertEqual(wrote, [], f'{apply_name} 锁内命中停用不得写盘或开端口')

        # 路径 8a：_h_post_manage_reality(enable) 锁内复查返 409，不写配置、不谎报 active: True
        box_r = {'suspended': False}
        gen_called = []
        fn_mr = _extract_portal_func('_h_post_manage_reality', {
            'data': {}, 'data_lock': threading.RLock(),
            '_read_xray_json': lambda *a, **kw: None,
            'unit_suspended': lambda u: box_r['suspended'],
            'core_operation_lock': _FlippingLock(box_r),
            'core_operation_file_lock': lambda: _NoopLock(),
        })
        h_mr = _FakeReqHandler(b'action=enable')
        h_mr._generate_and_apply_reality = lambda *a, **kw: gen_called.append((a, kw))
        fn_mr(h_mr, '/tok/')
        self.assertEqual(h_mr.replies[-1][0], 409)
        self.assertEqual(gen_called, [], '锁内命中停用不得生成或写入 Reality 配置')

        # 路径 8b：_h_post_install_xray 下载二进制期间触发停服，写入单元与配置前锁内复查返 409
        box_ix = {'suspended': False}
        side_effects = []

        def fake_install_xray_bin():
            # 模拟下载耗时期间整机触发超额熔断停服
            box_ix['suspended'] = True
            return True, 'ok'

        fn_ix = _extract_portal_func('_h_post_install_xray', {
            'data': {}, 'data_lock': threading.RLock(),
            'unit_suspended': lambda u: box_ix['suspended'],
            'core_operation_lock': _NoopLock(),
            'acquire_core_operation_lock': lambda: 99,
            'os': SimpleNamespace(close=lambda fd: None),
            'xray_unit_foreign': lambda: False,
            'install_xray_binary': fake_install_xray_bin,
            'write_xray_unit': lambda: side_effects.append('write_unit'),
            'subprocess': SimpleNamespace(run=lambda *a, **kw: (side_effects.append(a) or SimpleNamespace(returncode=0, stdout='', stderr=''))),
        })
        h_ix = _FakeReqHandler()
        h_ix._generate_and_apply_reality = lambda *a, **kw: side_effects.append('gen_reality')
        h_ix._sync_reality_clients = lambda **kw: (side_effects.append('sync') or True)
        fn_ix(h_ix, '/tok/')
        self.assertEqual(h_ix.replies[-1][0], 409, '下载二进制后锁内复核命中停用必须返 409 而非 500/200')
        self.assertEqual(side_effects, [], '锁内复核命中停用不得写服务单元、enable 或写配置')

    # ------------------------------------------------------------------ #71-8
    def test_71_8_node_quota_reenable_and_calibrate_empty_iface_resets_baseline(self):
        """#71-8：节点限额重启用与手动校准遇空网卡采样须重置 iface_baseline_ready=False，绝不残留旧基线误熔断。"""
        now_ts = _utc_ts(2026, 12, 4, 12, 0, 0)

        def run_post(old_q, payload, counters):
            data = {'node_traffic_quota': copy.deepcopy(old_q), 'users': {}, 'traffic_suspend': {}}
            fn = _extract_portal_func('_h_post_node_traffic_quota', {
                'data': data,
                'data_lock': threading.RLock(),
                'node_quota_lock': threading.Lock(),
                'quota_saves': portal.QuotaSaveSchedule(0.0),
                'node_traffic_counters': lambda: dict(counters),
                'save_data': lambda: None,
                'set_traffic_suspension': lambda suspend, reason='local_quota': ({'suspended': suspend}, {}),
                'time': SimpleNamespace(time=lambda: now_ts, monotonic=time.monotonic),
            })
            raw = json.dumps(payload).encode('utf-8')
            replies = []
            handler = SimpleNamespace(
                headers={'Content-Length': str(len(raw)), 'Content-Type': 'application/json'},
                rfile=io.BytesIO(raw),
                is_authenticated=lambda: True,
                _extend_deadline=lambda s, heavy=False: True,
                reply_json=lambda code, body: replies.append((code, body)),
            )
            fn(handler, '/tok/')
            return replies[-1], data['node_traffic_quota']

        # 场景 1：停用期间旧基线为 10 GiB，重启用瞬间遇到空网卡采样 -> 必须置 iface_baseline_ready=False
        old_disabled = portal.default_node_traffic_quota()
        old_disabled.update(
            enabled=False, mode='iface_tx', limit_bytes=50 * GIB,
            iface_baseline_ready=True, last_boot_id='boot-1', last_raw_tx=10 * GIB, last_raw_rx=5 * GIB,
            last_interfaces=['eth0'],
        )
        (code1, _), q1 = run_post(
            old_disabled,
            {'action': 'save', 'enabled': True, 'mode': 'iface_tx', 'limit_gb': 50,
             'reset_mode': 'monthly', 'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0, 'reset_tz': 'UTC'},
            {'interfaces': [], 'tx_bytes': 0, 'rx_bytes': 0, 'boot_id': 'boot-1'},
        )
        self.assertEqual(code1, 200)
        self.assertFalse(q1['iface_baseline_ready'], '重启用遇空网卡采样必须将 iface_baseline_ready 置 False')
        # 5 秒后路由恢复采到 90 GiB（远超 50 GiB 限额）：因为基线已重置，本轮只建新基线不误熔断！
        q1_next, ev1 = portal.advance_node_traffic_quota(
            q1, {'interfaces': ['eth0'], 'tx_bytes': 90 * GIB, 'rx_bytes': 20 * GIB, 'boot_id': 'boot-1'}, {}, now_ts + 5
        )
        self.assertTrue(ev1['baseline_initialized'])
        self.assertEqual(q1_next['used_bytes'], 0)
        self.assertFalse(ev1['over_limit'])

        # 场景 2：手动校准 iface_both 与 iface_tx 遇空网卡采样均须置 iface_baseline_ready=False
        for mode in ('iface_both', 'iface_tx'):
            with self.subTest(calibrate_mode=mode):
                old_enabled = portal.default_node_traffic_quota()
                old_enabled.update(
                    enabled=True, mode=mode, limit_bytes=50 * GIB,
                    iface_baseline_ready=True, last_boot_id='boot-1', last_raw_tx=10 * GIB, last_raw_rx=10 * GIB,
                    last_interfaces=['eth0'],
                )
                (code_c, _), q_c = run_post(
                    old_enabled,
                    {'action': 'save', 'enabled': True, 'mode': mode, 'limit_gb': 50,
                     'reset_mode': 'monthly', 'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0, 'reset_tz': 'UTC',
                     'calibrate_used_gb': 5},
                    {'interfaces': [], 'tx_bytes': 0, 'rx_bytes': 0, 'boot_id': 'boot-1'},
                )
                self.assertEqual(code_c, 200)
                self.assertFalse(q_c['iface_baseline_ready'], f'校准 {mode} 遇空网卡采样必须重置 iface_baseline_ready=False')
                q_rec, ev_rec = portal.advance_node_traffic_quota(
                    q_c, {'interfaces': ['eth0'], 'tx_bytes': 200 * GIB, 'rx_bytes': 100 * GIB, 'boot_id': 'boot-1'}, {}, now_ts + 5
                )
                self.assertEqual(q_rec['used_bytes'], 5 * GIB, '恢复采样后不得把过期差值叠加到校准值上')
                self.assertFalse(ev_rec['over_limit'])

        # 场景 3：有有效采样且 ifaces 非空时同步刷新 last_interfaces
        (code_ok, _), q_ok = run_post(
            old_disabled,
            {'action': 'save', 'enabled': True, 'mode': 'iface_tx', 'limit_gb': 50,
             'reset_mode': 'monthly', 'reset_day': 1, 'reset_hour': 0, 'reset_minute': 0, 'reset_tz': 'UTC'},
            {'interfaces': ['ens5'], 'tx_bytes': 100 * GIB, 'rx_bytes': 10 * GIB, 'boot_id': 'boot-1'},
        )
        self.assertEqual(code_ok, 200)
        self.assertTrue(q_ok['iface_baseline_ready'])
        self.assertEqual(q_ok['last_interfaces'], ['ens5'])

    # ------------------------------------------------------------------ #71-9
    def test_71_9_node_default_ifaces_flags_mask_and_quota_iface_drift_rebase(self):
        """#71-9：node_default_ifaces 校验 /0 掩码与 RTF_UP/RTF_REJECT，advance_node_traffic_quota 网卡漂移无损重建基线。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b71-9-') as td:
            root = Path(td)
            # /proc/net/route：含 /1 拆半路由（mask=00000080）、无 RTF_UP 路由（flags=0002）、以及真实默认路由（eth0）
            (root / 'route').write_text(
                'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n'
                'ens9\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n'
                'eth1\t00000000\t010010AC\t0002\t0\t0\t100\t00000000\t0\t0\t0\n'
                'eth0\t00000000\t010010AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n',
                encoding='utf-8',
            )
            # /proc/net/ipv6_route：含 RTF_REJECT（00000201）、无 RTF_UP（00000002）、与合法默认路由（ens4）
            z32 = '0' * 32
            (root / 'ipv6_route').write_text(
                f'{z32} 00 {z32} 00 {z32} 00000001 00000000 00000000 00000201 ens_rej\n'
                f'{z32} 00 {z32} 00 {z32} 00000001 00000000 00000000 00000002 ens_down\n'
                f'{z32} 00 {z32} 00 {z32} 00000001 00000000 00000000 00000003 ens4\n',
                encoding='utf-8',
            )
            real_open = open
            mapping = {'/proc/net/route': root / 'route', '/proc/net/ipv6_route': root / 'ipv6_route'}
            fn_ifaces = _extract_portal_func('node_default_ifaces', {
                'open': lambda p, *a, **kw: real_open(mapping.get(p, p), *a, **kw),
                '_TUNNEL_IFACE_PREFIXES': ('lo', 'wg', 'warp', 'awg', 'tun', 'tap', 'docker', 'veth', 'br-', 'virbr'),
            })
            got_ifaces = fn_ifaces()
            self.assertEqual(got_ifaces, ['ens4', 'eth0'], f'非 /0、非 UP 或 REJECT 路由必须被过滤，实际: {got_ifaces}')

        # 网卡集合漂移：不清零既有累计，按新集合无损重建基线，本轮增量=0 且标注 iface_rebased=True
        now = _utc_ts(2026, 12, 4, 12, 0, 0)
        q = portal.default_node_traffic_quota()
        q.update(enabled=True, mode='iface_tx', limit_bytes=50 * GIB)
        q, _ = portal.advance_node_traffic_quota(
            q, {'interfaces': ['eth0'], 'tx_bytes': 100 * GIB, 'rx_bytes': 10 * GIB, 'boot_id': 'b1'}, {}, now
        )
        q, _ = portal.advance_node_traffic_quota(
            q, {'interfaces': ['eth0'], 'tx_bytes': 115 * GIB, 'rx_bytes': 12 * GIB, 'boot_id': 'b1'}, {}, now + 5
        )
        self.assertEqual(q['used_bytes'], 15 * GIB)

        # 默认路由波动多出一张物理网卡，合计数暴涨至 500 GiB -> 必须重建基线而非误加 +385 GiB 触发熔断
        q_drift, ev_drift = portal.advance_node_traffic_quota(
            q, {'interfaces': ['eth0', 'eth1'], 'tx_bytes': 500 * GIB, 'rx_bytes': 80 * GIB, 'boot_id': 'b1'}, {}, now + 10
        )
        self.assertTrue(ev_drift['iface_rebased'])
        self.assertEqual(q_drift['used_bytes'], 15 * GIB, '网卡集合漂移不得清零既有累计，也不得拿异构差值相加')
        self.assertFalse(ev_drift['over_limit'])
        self.assertEqual(q_drift['last_raw_tx'], 500 * GIB)
        self.assertEqual(q_drift['last_interfaces'], ['eth0', 'eth1'])

        # 同新集合（即使顺序不同）后续新增 +4 GiB 正常累计为 19 GiB
        q_next, ev_next = portal.advance_node_traffic_quota(
            q_drift, {'interfaces': ['eth1', 'eth0'], 'tx_bytes': 504 * GIB, 'rx_bytes': 81 * GIB, 'boot_id': 'b1'}, {}, now + 15
        )
        self.assertFalse(ev_next['iface_rebased'])
        self.assertEqual(q_next['used_bytes'], 19 * GIB)

    # ------------------------------------------------------------------ #71-10
    @unittest.skipUnless(BASH_BIN, '需要可用 GNU Bash')
    def test_71_10_awgctl_live_peer_fail_rollback_and_port_protection(self):
        """#71-10：peer_apply_live_add/del 双败回滚配置与备份防僵尸连接；revoke_firewall 护核心/主协议/TUIC 端口；install 拒撞 hy2 端口。"""
        with tempfile.TemporaryDirectory(prefix='hy2-b71-10-') as td:
            t = Path(td)
            lib = _write_awg_lib(t)
            awg_dir = t / 'awg'
            awg_dir.mkdir()
            peers_file = awg_dir / 'awg_peers.json'
            conf_file = awg_dir / 'awg0.conf'
            meta_file = awg_dir / 'awg_meta.json'

            # 1) cmd_peer_add 与 cmd_peer_del 热生效与重启双败时必须完整回滚文件并清备份，且支持重试
            orig_peers = '{"peers":[{"name":"keep","address":"10.66.66.2","private_key":"FAKE-P1","public_key":"FAKE-PUB1","preshared_key":"FAKE-PSK1","endpoint":"node.example.com","created_at":"2026-12-04T00:00:00Z","enabled":true}]}\n'
            orig_conf = '[Interface]\nPrivateKey = FAKE-SRV\n[Peer]\nPublicKey = FAKE-PUB1\nAllowedIPs = 10.66.66.2/32\n'
            peers_file.write_text(orig_peers, encoding='utf-8', newline='\n')
            conf_file.write_text(orig_conf, encoding='utf-8', newline='\n')
            meta_file.write_text('{"port":52341,"line":"3","endpoint":"node.example.com"}\n', encoding='utf-8', newline='\n')

            res_peer = _run_bash(f'''set -euo pipefail
source "{_to_posix(lib)}"
AWG_DIR="{_to_posix(awg_dir)}"
AWG_PEERS_FILE="{_to_posix(peers_file)}"
AWG_CONFIG="{_to_posix(conf_file)}"
AWG_META_FILE="{_to_posix(meta_file)}"
AWG_LINK="awg0"
AWG_BIN="{_to_posix(t / 'fake-awg')}"
AWG_SERVICE_NAME="amneziawg-server"
cat > "$AWG_BIN" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$AWG_BIN"
require_root() {{ :; }}
require_jq() {{ :; }}
is_installed() {{ return 0; }}
service_active() {{ return 0; }}
awg_restart_service() {{ return 1; }}
genkey() {{ echo "FAKE-PRIV-NEW"; }}
pubkey_of() {{ echo "FAKE-PUB-NEW"; }}
genpsk() {{ echo "FAKE-PSK-NEW"; }}
render_server_config() {{ printf '[Interface]\nPrivateKey = FAKE-UPDATED\n' > "$AWG_CONFIG"; }}
# 用纯 bash jq 桩兼容无 jq 的 Windows Git Bash 环境
jq() {{
    local args="$*"
    if [[ "$args" == *"length"* ]]; then
        if grep -q '"name":"keep"' "$AWG_PEERS_FILE" && [[ "$args" == *"keep"* ]]; then echo "1"; else echo "0"; fi
    elif [[ "$args" == *"split"* ]]; then
        echo "10.66.66.2"
    elif [[ "$args" == *"first("* ]]; then
        echo "FAKE-PUB1"
    elif [[ "$args" == *".name != \\$n"* ]]; then
        printf '{{"peers":[]}}\n'
    else
        printf '{{"peers":[{{"name":"keep","address":"10.66.66.2"}},{{"name":"newuser","address":"10.66.66.3"}}]}}\n'
    fi
}}

# 1a) cmd_peer_add 热添加与重启双败 -> 报错退出且两文件逐字节还原、零备份残留
if ( cmd_peer_add newuser node.example.com ) >/dev/null 2>&1; then
    echo "ADD_SHOULD_FAIL"; exit 31
fi
[[ "$(cat "$AWG_PEERS_FILE")" == *'"name":"keep"'* && "$(cat "$AWG_PEERS_FILE")" != *'newuser'* ]] || {{ echo "ADD_NOT_ROLLED_BACK"; exit 32; }}
[[ "$(cat "$AWG_CONFIG")" == *'FAKE-SRV'* ]] || {{ echo "ADD_CONF_NOT_ROLLED_BACK"; exit 33; }}
! compgen -G "$AWG_DIR/.peers-backup.*" >/dev/null && ! compgen -G "$AWG_DIR/.conf-backup.*" >/dev/null || {{ echo "ADD_BAK_LEAK"; exit 34; }}

# 1b) cmd_peer_del 热移除与重启双败 -> 报错退出且两文件逐字节还原（keep 仍在、可重试）、零备份残留
if ( cmd_peer_del keep ) >/dev/null 2>&1; then
    echo "DEL_SHOULD_FAIL"; exit 35
fi
[[ "$(cat "$AWG_PEERS_FILE")" == *'"name":"keep"'* ]] || {{ echo "DEL_NOT_ROLLED_BACK"; exit 36; }}
[[ "$(cat "$AWG_CONFIG")" == *'FAKE-SRV'* ]] || {{ echo "DEL_CONF_NOT_ROLLED_BACK"; exit 37; }}
! compgen -G "$AWG_DIR/.peers-backup.*" >/dev/null && ! compgen -G "$AWG_DIR/.conf-backup.*" >/dev/null || {{ echo "DEL_BAK_LEAK"; exit 38; }}
echo "PEER_ROLLBACK_OK"
''')
            self.assertEqual(res_peer.returncode, 0, res_peer.stdout + '\n' + res_peer.stderr)
            self.assertIn('PEER_ROLLBACK_OK', res_peer.stdout)
            self.assertEqual(peers_file.read_text(encoding='utf-8'), orig_peers)
            self.assertEqual(conf_file.read_text(encoding='utf-8'), orig_conf)

            # 2) revoke_firewall 护核心端口 22/80/443 + client_meta listen_port + portal tuic_config.port；
            #    cmd_install --port 拒绝撞 hy2_port
            hy2_meta = t / 'client_meta.json'
            hy2_portal = t / 'portal.json'
            hy2_meta.write_text('{"listen_port": 51111}\n', encoding='utf-8')
            hy2_portal.write_text('{"tuic_config": {"enabled": true, "port": 52222}}\n', encoding='utf-8')
            fw_log = t / 'fw.log'

            res_fw = _run_bash(f'''set -euo pipefail
source "{_to_posix(lib)}"
HY2_CLIENT_META_FILE="{_to_posix(hy2_meta)}"
HY2_PORTAL_FILE="{_to_posix(hy2_portal)}"
jq() {{
    if [[ "$*" == *"listen_port"* ]]; then echo "51111"
    elif [[ "$*" == *"tuic_config"* ]]; then echo "52222"
    else echo ""
    fi
}}
command() {{
    if [[ "$1" == "-v" ]]; then
        case "$2" in jq|ufw|ip|python3|iptables) return 0 ;; *) return 1 ;; esac
    fi
    builtin command "$@"
}}
ufw() {{
    if [[ "$1" == "status" ]]; then echo "Status: active"; return 0; fi
    echo "UFW:$*" >> "{_to_posix(fw_log)}"
}}
systemctl() {{ return 1; }}

for p in 22 80 443 51111 52222 53333; do
    revoke_firewall "$p"
done

# cmd_install 显式 --port 撞 hy2_port (51111) 必须拒绝
require_root() {{ :; }}
require_jq() {{ :; }}
is_installed() {{ return 1; }}
uname() {{ echo "x86_64"; }}
awg_transaction_snapshot() {{ echo "SHOULD_NOT_INSTALL"; exit 99; }}
if ( cmd_install --line 3 --port 51111 --endpoint node.example.com ) >/dev/null 2>&1; then
    echo "INSTALL_PORT_CONFLICT_ALLOWED"
    exit 41
fi
echo "FW_AND_INSTALL_PORT_GUARD_OK"
''')
            self.assertEqual(res_fw.returncode, 0, res_fw.stdout + '\n' + res_fw.stderr)
            self.assertIn('FW_AND_INSTALL_PORT_GUARD_OK', res_fw.stdout)
            fw_lines = fw_log.read_text(encoding='utf-8').splitlines()
            self.assertEqual(fw_lines, ['UFW:delete allow 53333/udp'],
                             f'22/80/443/hy2(51111)/tuic(52222) 必须跳过，仅允许收回普通端口 53333，实际: {fw_lines}')

    # ------------------------------------------------------------------ 版本与日志
    def test_71_11_portal_version_2_84_and_changelog_entry(self):
        """门户版本号须不低于 2.84，且变更日志第七十一批章节精确包含 10 条简体中文记录。"""
        ver_tuple = tuple(int(x) for x in portal.PORTAL_VERSION.split('.'))
        self.assertGreaterEqual(ver_tuple, (2, 84), f'PORTAL_VERSION 须不低于 2.84，实际: {portal.PORTAL_VERSION}')

        changelog = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        m = re.search(r'(?m)^## [^\n]*(?:第71批|第七十一批)[^\n]*$', changelog)
        self.assertIsNotNone(m, 'CHANGELOG.md 缺少第71批/第七十一批章节标题')
        self.assertIn('2.84', m.group(0))
        after = changelog[m.end():]
        nxt = re.search(r'(?m)^## ', after)
        section = after[:nxt.start()] if nxt else after
        bullets = [ln for ln in section.splitlines() if ln.startswith('- ')]
        self.assertEqual(len(bullets), 10, f'第七十一批章节应精确含 10 条记录，实际: {len(bullets)}')


if __name__ == '__main__':
    unittest.main()
