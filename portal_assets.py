"""门户前端资源（CSS / 内嵌 JS）。

🔴 这个文件里的 JS 常量必须是**原始字符串**（三引号前加 r）。
写成普通三引号字符串的话，源码里为 JS 字符串准备的 `\n` 会被 Python
在解析阶段转成真实换行、塞进 JS 单引号字符串里 —— JS 语法错误会让整段脚本
失效：页面能打开，但标签页切不动、所有按钮失灵。真实事故过一次。

由 portal.py 引入使用；部署时必须与 portal.py 成对存在（见 install.sh 的
portal_ensure_py —— 两个文件一起拉，要么都成功要么都不落地）。
"""


# 只在模板中按固定名称选取图标，所有描边继承控件的文字颜色。
_ICON_PATHS = {
    "connect": "M9 3H4a1 1 0 0 0-1 1v5m12-6h5a1 1 0 0 1 1 1v5M3 15v5a1 1 0 0 0 1 1h5m6 0h5a1 1 0 0 0 1-1v-5M3 12h18M8 8h8M8 16h8",
    "users": "M15 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M12.5 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M16 3a4 4 0 0 1 0 8m2 4a4 4 0 0 1 4 4v2",
    "proxies": "M4 4h5V3a2.5 2.5 0 1 1 5 0v1h5v6h1a2.5 2.5 0 1 1 0 5h-1v5h-6v-1a2.5 2.5 0 1 0-5 0v1H4v-6h1a2.5 2.5 0 1 0 0-5H4z",
    "reality": "M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M3 12h18M12 2.5c-6 5-6 14 0 19 6-5 6-14 0-19Z",
    "cores": "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
    "cluster": "M9 2h6v6H9zM2 16h6v6H2zm14 0h6v6h-6zM5 16v-4h14v4m-7-8v4",
    "configs": "M10 2h4l.7 2.6 2.3 1.3 2.6-.7 2 3.5-1.9 1.9v2.8l1.9 1.9-2 3.5-2.6-.7-2.3 1.3L14 22h-4l-.7-2.6L7 18.1l-2.6.7-2-3.5 1.9-1.9v-2.8L2.4 8.7l2-3.5 2.6.7 2.3-1.3ZM15.4 12a3.4 3.4 0 1 1-6.8 0 3.4 3.4 0 1 1 6.8 0",
    "cube": "M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5",
    "menu": "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1ZM9 5v14",
    "next": "m9 6 6 6-6 6",
    "close": "M6 6l12 12M6 18 18 6",
    "user": "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-1a6 6 0 0 1 6-5h4a6 6 0 0 1 6 5v1",
    "logout": "M10 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h5m0-9h11m-4-4 4 4-4 4",
    "server": "M4 3h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1ZM4 14h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1ZM7 6.5h.5M7 17.5h.5",
    "bolt": "M14 2 4 14h7l-1 8 10-12h-7z",
    "ports": "M3 5h18v14H3zM7 9v3m3.3-3v3m3.4-3v3M17 9v3M9 16h6",
    "shield": "M12 2 3.5 5.5V11q0 6 8.5 11 8.5-5 8.5-11V5.5zM8 12l3 3 5-6",
    "layers": "M12 2 2 7l10 5 10-5zM2 12l10 5 10-5M2 17l10 5 10-5",
    "eye-off": "m3 3 18 18M10 5a11 11 0 0 1 12 7q-1 2-3 4M6 6q-3 2-4 6 4 7 10 7 3 0 5-1M9 9a4 4 0 0 0 6 6",
    "eye": "M2 12q10-14 20 0-10 14-20 0M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
    "qr": "M3 3h7v7H3zm11 0h7v7h-7zM3 14h7v7H3zm11 0h3v3h-3zm7 0v3m-7 4h2m5-2v2h-2",
    "download": "M12 3v12m-5-5 5 5 5-5M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4",
    "link": "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.8 1.8M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.8-1.8",
}


def portal_icon(name):
    return f'<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="{_ICON_PATHS[name]}"/></svg>'


# 共享图形随门户发布，浏览器无需请求外部图标或字体。
PORTAL_MARK = """<svg class="brand-mark" viewBox="0 0 40 42" fill="none" aria-hidden="true">
<path fill="#579aff" d="M14 2h23L19 20H1z"/><path fill="#2563eb" d="M19 20h19L6 41l8-16H1z"/>
<path fill="#16c9ff" d="M19 20 37 2 26 16h12L6 41z"/></svg>"""

THEME_SCRIPT = r"""
// 本地只保存外观偏好，禁用存储时仍允许切换。
document.querySelectorAll('.theme-toggle').forEach(button => {
  const apply = dark => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    button.setAttribute('aria-pressed', String(dark));
    button.title = dark ? '切换浅色模式' : '切换深色模式';
  };
  try { apply(localStorage.getItem('hy2-theme') === 'dark'); } catch (_) { apply(false); }
  button.addEventListener('click', () => {
    apply(document.documentElement.dataset.theme !== 'dark');
    try { localStorage.setItem('hy2-theme', document.documentElement.dataset.theme); } catch (_) {}
  });
});
"""

PORTAL_THEME_BUTTON = """<button type="button" class="icon-button theme-toggle" aria-label="深色模式" title="切换深色模式" aria-pressed="false">
<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.8 14A9 9 0 0 1 10 3.2 9 9 0 1 0 20.8 14Z"/></svg>
<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></svg></button>"""

# 点阵陆地、经纬网和轨道均为装饰，不代表实际服务器位置及链路。
PORTAL_GLOBE = """<svg class="orbital-map" viewBox="0 0 640 300" fill="none" aria-hidden="true" focusable="false">
<defs>
  <radialGradient id="hy-ocean" cx=".73" cy=".16" r=".85">
    <stop stop-color="#7eeaff" stop-opacity=".6"/><stop offset=".52" stop-color="#4fa4ff" stop-opacity=".14"/>
    <stop offset="1" stop-color="#022ca3" stop-opacity=".5"/>
  </radialGradient>
  <linearGradient id="hy-rim" x2=".2" y2="1">
    <stop stop-color="#ceffff"/><stop offset=".45" stop-color="#71d9ff" stop-opacity=".7"/><stop offset="1" stop-color="#96bfff" stop-opacity="0"/>
  </linearGradient>
  <linearGradient id="hy-trail">
    <stop stop-color="#d7fcff" stop-opacity="0"/><stop offset=".55" stop-color="#b6f9ff"/><stop offset="1" stop-color="#ccfaff" stop-opacity=".1"/>
  </linearGradient>
  <pattern id="hy-lands" width="5" height="5" patternUnits="userSpaceOnUse">
    <circle cx="2" cy="2" r="1.55" fill="#bcfaff"/>
  </pattern>
  <clipPath id="hy-sphere"><circle cx="404" cy="209" r="179"/></clipPath>
  <g id="hy-point"><circle r="13" fill="#a0fbff" opacity=".16"/><circle r="7.5" fill="#85ecff" opacity=".4"/>
    <circle r="4" fill="white"/></g>
</defs>
<g stroke="url(#hy-trail)" stroke-width=".85" opacity=".6">
  <path d="M0 228Q134 267 326 106T665 68"/><path d="M76 208Q268 93 465 206T690 210" stroke-dasharray="4 5"/>
  <path d="M66 252C226 228 500 15 685 156"/><path d="M137 94Q315 286 729 167"/>
</g>
<circle cx="404" cy="209" r="179" fill="url(#hy-ocean)" stroke="url(#hy-rim)" stroke-width="1.6"/>
<circle cx="404" cy="209" r="183" stroke="url(#hy-rim)" stroke-opacity=".35" stroke-width="4"/>
<g clip-path="url(#hy-sphere)" transform="rotate(-14 404 209)">
  <g stroke="#b1efff" opacity=".28" stroke-width=".85">
    <ellipse cx="404" cy="209" rx="51" ry="179"/><ellipse cx="404" cy="209" rx="105" ry="179"/>
    <ellipse cx="404" cy="209" rx="152" ry="179"/><path d="M404 30V388M225 209H583"/>
    <path d="M217 137Q393 222 595 137M226 91Q395 180 584 91M248 46Q415 145 557 46M226 267Q403 201 582 267M248 318Q402 229 557 318"/>
  </g>
  <g fill="url(#hy-lands)" opacity=".78">
    <path d="M230 121 260 89 301 69 333 65 329 82 349 80 345 70 373 66 377 52 424 48 440 58 459 55 490 73 519 77 535 94 566 113 570 139 543 128 513 134 527 148 505 161 493 153 482 168 477 154 457 156 460 168 448 176 432 174 417 192 424 211 416 216 394 202 385 182 376 182 363 192 351 206 338 185 332 171 313 167 292 153 276 160 267 139 256 140 263 153 248 158 242 135 230 145Z"/>
    <path d="m242 163 26-1 18 18 12 1 18 22-27 14-14 29-9 39-26-10-8-50-15-28zM276 166l18-2 23 19-15 10zM415 215l19 18 11-8 14 9-8 10-24-3-23-25zM448 187l8 6-7 25-5-16zM490 166l13-12 3 11-12 13-18 4zM484 256l15 6 4-12 10 21 12 23-24 20-27-12-31 3 2-26 21-18zM465 231l18-7 35 13-7 10-26-10z"/>
  </g>
</g>
<g stroke="url(#hy-trail)" stroke-width="1.4">
  <path d="M72 298Q172 125 298 151Q420 66 491 139Q581 112 676 37"/>
  <path d="M257 242Q329 63 458 195Q523 210 645 80"/>
  <path d="M191 173Q372 268 540 105Q592 51 619 82Q652 132 431 239T119 249"/>
  <path d="M309 234Q405 15 541 177" stroke-dasharray="3 5"/>
</g>
<use href="#hy-point" x="298" y="151"/><use href="#hy-point" x="491" y="139"/>
<use href="#hy-point" x="458" y="195"/><use href="#hy-point" x="540" y="105"/>
<circle cx="215" cy="162" r="3" fill="#caffff"/><circle cx="363" cy="203" r="3" fill="#bfffff"/>
</svg>"""


# ============================================================================
# STYLE
# ============================================================================
STYLE = """
:root {
  color-scheme:light;
  --ink:#14233f; --muted:#586b85; --line:#dfe6f0; --frame:#c7d2e2;
  --canvas:#f4f7fc; --surface:#fff; --soft:#f6f8fc; --inset:#edf2f9;
  --accent:#245fe6; --accent-hover:#164bc9; --accent-soft:#eaf1ff; --primary:#245fe6;
  --good:#087556; --good-bg:#e1f7ef; --amber:#925310; --amber-bg:#fff5dd;
  --danger:#c42e42; --danger-bg:#fff0f1; --danger-fill:#c42e42;
  --brand-bg:var(--accent-soft); --card-bg:var(--surface); --radius:16px;
  --shadow:0 3px 10px rgba(29,54,102,.035),0 1px 2px rgba(29,54,102,.025);
  --sans:"IBM Plex Sans","Source Han Sans SC","PingFang SC","Microsoft YaHei","Noto Sans CJK SC",sans-serif;
  --mono:"IBM Plex Mono","SFMono-Regular",Consolas,"Liberation Mono",monospace;
  --space:clamp(18px,2.4vw,38px); --gap:20px;
  --sidebar:232px; --bar:68px; --ease:180ms ease;
}
html[data-theme="dark"] {
  color-scheme:dark;
  --ink:#e5edff; --muted:#a6b8d3; --line:#2a3b56; --frame:#465d7c;
  --canvas:#0c1423; --surface:#152136; --soft:#101b2e; --inset:#1d2d46;
  --accent:#8db6ff; --accent-hover:#bfd7ff; --accent-soft:#1e3964;
  --good:#6ae5b4; --good-bg:#123e39; --amber:#ffcf80; --amber-bg:#493518;
  --danger:#ff99a5; --danger-bg:#4b2333; --shadow:0 4px 14px #020a161e;
}
*{box-sizing:border-box}
body{margin:0;background:var(--canvas);color:var(--ink);font:15px/1.65 var(--sans);font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
button,input,select,textarea{font:inherit;color:inherit;accent-color:var(--primary)}
button,a,summary,input,textarea,select{touch-action:manipulation}
button,a,summary{transition:background var(--ease),color var(--ease),border-color var(--ease),box-shadow var(--ease)}
button:enabled,summary{cursor:pointer}
button:disabled{cursor:not-allowed}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}
h1,h2,h3,p{margin:0;overflow-wrap:anywhere}
h1,h2,h3{line-height:1.4;font-weight:700;letter-spacing:-.015em}
h2{font-size:19px;margin-bottom:5px}
h3{font-size:16px}
p{color:var(--muted)}
a{color:var(--accent)}
[hidden]{display:none!important}
.eyebrow{font-size:11px;letter-spacing:.14em;font-weight:700;color:var(--accent)}
.icon,.icon-button svg{display:block;flex:none;width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.icon-button{display:inline-grid;place-items:center;background:transparent;border:none;color:var(--muted);padding:0;width:44px;height:44px;border-radius:10px}
.icon-button:hover{color:var(--accent);background:var(--accent-soft)}
.theme-toggle svg+svg,html[data-theme=dark] .theme-toggle svg:first-child{display:none}
html[data-theme=dark] .theme-toggle svg+svg{display:block}

/* 主导航和工具栏 */
.console{min-height:100vh}
.sidebar{position:fixed;inset:0 auto 0 0;width:var(--sidebar);z-index:60;background:linear-gradient(166deg,#101f3d,#0e1a32 58%,#101f3c);color:#ccdaef;display:flex;flex-direction:column;overflow:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:#354968 transparent}
.wordmark{display:flex;align-items:center;gap:10px;min-height:var(--bar);padding:0 25px;color:#fff;font:bold 23px/1 "Trebuchet MS",var(--sans);letter-spacing:-.04em}
.wordmark b{color:#77baff}
.brand-mark{width:34px;height:36px;flex:none}
.tab-bar{display:grid;gap:5px;padding:0 15px 30px}
.nav-label{font-size:12px;color:#92a6c8;margin:26px 14px 6px;font-weight:500;letter-spacing:.08em}
.tab-btn{border:0;border-radius:10px;padding:0 14px;display:flex;gap:13px;align-items:center;min-height:46px;background:none;font-size:14px;font-weight:550;text-align:left;white-space:nowrap}
.tab-btn .icon{order:-1;width:19px;height:19px}
.tab-btn:hover,.drawer-close:hover{background:#ffffff12;color:#fff}
.tab-btn.active{color:white;background:linear-gradient(103deg,#266afb,#255ce0);box-shadow:0 4px 16px #00133b50,inset 0 1px 0 #ffffff21}
.nav-count{font:600 12px/21px var(--mono);text-align:center;margin-left:auto;padding:0 7px;min-width:24px;background:#ffffff16;border-radius:6px}
.sidebar-end{margin-top:auto;padding:14px 20px 19px}
.version-note{border-top:1px solid #ffffff1a;display:flex;gap:10px;align-items:center;padding:19px 5px 0;color:#a2b6d6;font-size:13px}
.version-note strong{margin-left:auto;font:500 12px var(--mono);color:#c6daf9}
.drawer-close{display:none;margin-left:auto;color:white}
.drawer-shade{position:fixed;inset:0;z-index:59;background:#07132a80;backdrop-filter:blur(3px)}
.sidebar :focus-visible{outline-color:#97c6ff}
.workspace{margin-left:var(--sidebar)}
.command-bar,.crumbs,.account-tools,.admin-identity,.avatar{display:flex;align-items:center}
.command-bar{position:sticky;top:0;background:var(--surface);border-bottom:1px solid var(--line);min-height:var(--bar);padding:0 var(--space);z-index:32;gap:16px}
.nav-toggle{margin-left:-11px}
.nav-toggle svg{width:22px;height:22px}
.crumbs{gap:13px;font-size:14px;color:var(--muted);border-left:1px solid var(--line);padding-left:22px;line-height:20px}
.crumbs strong{color:var(--ink);font-weight:600}
.crumbs .icon{width:14px;opacity:.7}
.account-tools{margin-left:auto;gap:9px;margin-right:-10px}
.admin-identity{gap:10px;font-size:14px;font-weight:550}
.admin-identity:before{content:"";height:20px;border-left:1px solid var(--line);margin-right:10px}
.avatar{width:33px;height:33px;background:var(--accent-soft);color:var(--accent);justify-content:center;border-radius:50%}
.sign-out:hover{background:var(--danger-bg);color:var(--danger)}
#portal-content{max-width:1400px;margin-inline:auto;padding:28px var(--space) 30px;outline:none}
.console :is(.tab-pane,.subtab-pane,.card,details,.user-toolbar,input,select,textarea,button,summary,a){scroll-margin-top:calc(var(--bar) + 12px)}
.tab-pane,.subtab-pane{display:none}
.tab-pane.active,.subtab-pane.active{display:block;animation:fadeIn .23s ease-out}
@keyframes fadeIn{from{opacity:.25;transform:translateY(4px)}to{opacity:1;transform:none}}
.subtab-bar{position:relative;display:flex;gap:5px;flex-wrap:wrap;background:var(--surface);padding:6px;margin-bottom:var(--gap);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}
.subtab-btn{flex:auto;border:none;background:none;color:var(--muted);font-size:14px;font-weight:600;min-height:44px;padding:8px 12px;border-radius:9px;white-space:nowrap}
.subtab-btn:hover{background:var(--soft);color:var(--ink)}
.subtab-btn.active{color:var(--accent);background:var(--accent-soft)}
.toggle-btn:disabled,.button:disabled{opacity:.56;filter:saturate(.6)}
@media(min-width:981px){
  .compact-nav{--sidebar:78px}
  .compact-nav .wordmark,.compact-nav .tab-btn{justify-content:center;padding:0;gap:0;font-size:0}
  .compact-nav .nav-count,.compact-nav .wordmark span,.compact-nav .sidebar-end{display:none}
  .compact-nav .tab-bar{padding:0 13px}
  .compact-nav .nav-label{font-size:0;border-top:1px solid #ffffff1a;margin:15px 5px}
}
@media(max-width:980px){
  :root{--bar:60px;--gap:16px}
  .sidebar{width:min(284px,86vw);display:none}
  .drawer-open{overflow:hidden}
  .drawer-open .sidebar{display:flex;animation:slide-in .18s ease-out}
  .drawer-close{display:grid}
  .wordmark{padding:0 14px 0 24px}
  .workspace{margin-left:0}
  #portal-content{padding-top:20px}
  @keyframes slide-in{from{transform:translateX(-100%)}to{transform:translateX(0)}}
}
@media(max-width:600px){
  :root{--space:15px;--radius:14px;--gap:14px}
  .command-bar{gap:6px}
  .crumbs{border:0;padding:0}
  .crumbs strong{font-size:16px}
  .crumbs span,.crumbs .icon,.admin-identity{display:none}
  .account-tools{gap:0}
  #portal-content{padding-top:15px}
  .subtab-btn{padding:8px;font-size:13px}
  #pane-proxies .subtab-bar{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  #pane-reality .subtab-btn{flex:1 0 auto}
}

/* 卡片、表单和配置文件 */
.layout{display:grid;grid-template-columns:minmax(260px,31%) minmax(0,1fr);gap:var(--gap);align-items:start}
.card,.stack,.card-head>div,.user-header>div,.config-grid>*{min-width:0}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow)}
.qr-card{text-align:center}
.qr-frame{background:#fff;border:1px solid var(--line);border-radius:12px;padding:12px;margin:20px auto;max-width:280px}
.qr-frame img{display:block;width:100%;height:auto}
.qr-frame svg{display:block;max-width:100%;height:auto;margin:0 auto}
.hint,.note,.card-head p{font-size:13px}
.tags{display:flex;gap:6px;justify-content:center;flex-wrap:wrap;margin-top:16px}
.tag{background:var(--inset);color:var(--muted);border-radius:6px;padding:3px 9px;font-size:12px}
.stack{display:grid;gap:var(--gap);grid-template-columns:minmax(0,1fr)}
.card-head{display:flex;gap:14px;align-items:center;margin-bottom:18px}
.step,.method-icon{display:grid;place-items:center;flex:none;width:40px;height:40px;background:var(--accent-soft);color:var(--accent);border-radius:11px;font:600 14px var(--mono)}
textarea{display:block;width:100%;min-width:0;border:1px solid var(--line);background:var(--soft);border-radius:10px;padding:12px 14px;color:var(--ink);font:13px/1.65 var(--mono);resize:vertical;overflow-wrap:anywhere}
textarea.link{height:92px}
textarea.config{height:290px;margin-top:18px}
textarea:focus{outline:2px solid var(--accent);outline-offset:1px}
.actions{display:flex;gap:10px;align-items:center;margin-top:14px;flex-wrap:wrap}
.button{display:inline-flex;align-items:center;justify-content:center;gap:7px;border:1px solid var(--frame);background:var(--surface);border-radius:9px;min-height:40px;padding:9px 16px;color:var(--ink);text-decoration:none;font:600 13px/1.5 var(--sans);cursor:pointer}
.button .icon{width:17px;height:17px}
.button:hover{background:var(--soft);color:var(--accent);border-color:var(--accent)}
.button.primary,.button.danger{background:var(--primary);color:white;border-color:transparent;box-shadow:0 2px 4px #0e45b819}
.button.danger{background:var(--danger-fill)}
.button.primary:hover,.button.danger:hover{filter:brightness(.91);box-shadow:0 3px 10px #153d832a}
.button:active{transform:translateY(1px)}
.note{margin-top:12px}
.advanced{margin-top:24px}
.advanced-title{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}
.advanced-title p{font-size:13px}
.config-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--gap)}
summary{font-weight:650;list-style-position:inside}
summary span{font-size:12px;font-weight:400;color:var(--muted);margin-left:10px}
.security{display:flex;gap:10px;align-items:center;margin-top:var(--gap);padding:14px 18px;border:1px solid var(--line);border-radius:12px;background:var(--accent-soft);color:var(--muted);font-size:13px}
.security .icon{color:var(--accent);width:18px;height:18px}
footer{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:22px;color:var(--muted);font-size:12px}
.status{font-size:12px;color:var(--accent)}
#copy-status:not(:empty){position:fixed;inset:auto 50% 22px auto;transform:translateX(50%);background:#0c2042;color:white;padding:10px 16px;z-index:99999;border-radius:12px;box-shadow:0 4px 18px #0002;width:max-content;max-width:90vw;pointer-events:none}

/* 节点导入 */
.node-hero{isolation:isolate;position:relative;overflow:hidden;border-radius:18px;color:white;background:radial-gradient(ellipse at 89% 105%,#24a9fc 0,transparent 52%),linear-gradient(115deg,#1248c0 0%,#1a5de7 52%,#237cf3 100%);box-shadow:0 6px 18px rgba(37,96,220,.12)}
.node-hero:before{content:"";position:absolute;inset:0;z-index:-1;background:linear-gradient(90deg,#e0f3ff10 1px,transparent 1px),linear-gradient(#e0f3ff10 1px,transparent 1px);background-size:38px 38px;mask-image:linear-gradient(90deg,transparent 10%,black)}
.node-hero .orbital-map{position:absolute;top:-7%;width:clamp(485px,61%,785px);right:-1%;z-index:-1;pointer-events:none}
.node-info{padding:28px 34px;max-width:66%;overflow-wrap:anywhere}
.node-label,.node-meta,.node-meta span,.connect-head,.method-head,.method-actions,.privacy-toggle{display:flex;align-items:center}
.node-label{color:#e3f1ff;font-size:14px;font-weight:550;gap:8px}
.node-info .icon{width:17px;height:17px}
.node-info h1{font:700 clamp(30px,2.7vw,42px)/1.25 "Trebuchet MS",var(--sans);letter-spacing:-.025em;margin:7px 0 20px}
.node-meta{gap:12px 0;flex-wrap:wrap;font-size:14px}
.node-meta span{gap:7px;line-height:16px;padding:0 17px;border-left:1px solid #ffffff50}
.node-meta span:first-child{padding-left:0;border:0}
.node-info .sni-note{margin-top:14px;color:#edf6ff;font-size:13px}
.connect-head{justify-content:space-between;margin:20px 0 11px}
.connect-head h2{margin:0;font-size:21px}
.privacy-toggle{border:0;background:none;color:var(--muted);gap:7px;padding:0 10px;min-height:44px;margin-right:-10px;border-radius:8px;font-size:14px}
.privacy-toggle:hover,.privacy-toggle[aria-pressed=true]{background:var(--accent-soft);color:var(--accent)}
.privacy-toggle .icon{width:18px;height:18px}
.privacy-toggle[aria-pressed=false] svg+svg,.privacy-toggle[aria-pressed=true] svg:first-child{display:none}
#connect-methods{align-items:stretch;grid-template-columns:minmax(290px,33%) minmax(0,1fr)}
#connect-methods .card{display:flex;flex-direction:column;gap:14px;padding:22px 24px}
#connect-methods .qr-card{align-items:center}
#connect-methods .qr-frame{width:min(88%,234px);margin:auto;position:relative;border:1px solid #dbe3f1;border-radius:14px}
#connect-methods .qr-card .button{padding-inline:22px}
#connect-methods .stack{grid-template-rows:1fr 1fr}
#connect-methods .method-head{width:100%;gap:11px;text-align:left}
.method-head h3{font-size:17px}
.method-head small{color:var(--muted);font-size:11px;font-weight:600;background:var(--inset);border-radius:5px;padding:3px 6px;margin-left:3px;vertical-align:2px}
.method-icon{width:37px;height:37px}
.method-icon .icon{width:21px;height:21px;stroke-width:2}
#connect-methods .stack .card:last-child .method-icon{background:var(--good-bg);color:var(--good)}
.method-actions{gap:10px;margin-left:auto}
.method-actions .button{padding:8px 13px}
.method-actions .primary:before{content:"";width:16px;height:16px;background:currentColor;mask:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2' xmlns='http://www.w3.org/2000/svg'%3E%3Crect x='8' y='8' rx='2' width='13' height='13'/%3E%3Cpath d='M16 5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v11a1 1 0 0 0 1 1h1'/%3E%3C/svg%3E") center / contain no-repeat}
.secret-field{position:relative;flex:auto;display:grid;grid-template-columns:minmax(0,1fr)}
.secret-field textarea.link{height:100%;min-height:72px;max-height:240px;resize:vertical;line-height:1.7;color:var(--ink)}
.credentials-hidden :is(.qr-frame img,.secret-field textarea){visibility:hidden}
.credentials-hidden :is(.qr-frame,.secret-field):after{content:"凭据已隐藏";display:grid;place-items:center;position:absolute;inset:0;background:var(--soft);color:var(--muted);font-size:13px;border-radius:10px}
.credentials-hidden .qr-frame:after{content:"二维码已隐藏"}
@media(prefers-reduced-motion:no-preference){
  #pane-connect.active .node-hero,#pane-connect.active .qr-card,#pane-connect.active .stack .card{animation:fadeIn .3s ease-out backwards}
  #pane-connect.active .qr-card{animation-delay:60ms}
  #pane-connect.active .stack .card{animation-delay:110ms}
  #pane-connect.active .stack .card+.card{animation-delay:160ms}
}
@media(max-width:1140px){
  #connect-methods .card,.card{padding:19px}
  #connect-methods{grid-template-columns:minmax(252px,31%) minmax(0,1fr)}
  #connect-methods .method-head{flex-wrap:wrap}
  .method-actions{gap:6px}
  .method-actions .button{padding:8px 11px}
  .node-info{padding:25px;max-width:70%}
}
@media(max-width:760px){
  .layout,.config-grid,#connect-methods{grid-template-columns:minmax(0,1fr)}
  .node-info{padding:22px;max-width:none}
  .node-hero .orbital-map{right:-120px;opacity:.58}
  .node-hero:before{background:linear-gradient(90deg,#1248c0 15%,#1248c0b0 52%,transparent);z-index:0;mask-image:none}
  .node-info{position:relative}
  .node-meta{font-size:13px}
  .node-meta span{padding:0 10px}
  .advanced-title{display:block}
  .button{min-height:44px}
  #connect-methods .qr-frame{max-width:205px}
  .connect-head{margin:11px 0 6px}
}
@media(max-width:540px){
  #connect-methods .card,.card{padding:16px}
  .node-hero{border-radius:var(--radius)}
  .node-info{padding:20px}
  .node-info h1{font-size:clamp(22px,6.1vw,29px);margin:7px 0 15px}
  .node-meta{gap:12px 16px;font-size:12px}
  .node-meta span{padding:0;border:none;gap:4px}
  .node-meta .icon{height:14px;width:14px}
  .method-head h3{font-size:16px}
  .method-head:has(a) .method-actions{width:100%}
  .method-actions .button{flex:auto}
  .security{align-items:start;padding:13px}
  .security svg{margin-top:2px}
}

/* 多用户与集群专属卡片样式 */
.user-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;flex-wrap:wrap;gap:12px}
.badge-count{background:var(--brand-bg);color:var(--accent);border:1px solid var(--line);border-radius:20px;padding:4px 12px;font-size:12px;font-weight:700}
.switch-box{display:flex;align-items:center;gap:12px;background:var(--soft);border:1px solid var(--line);border-radius:14px;padding:16px 20px;margin-bottom:20px;justify-content:space-between;flex-wrap:wrap}
.switch-info{display:flex;flex-direction:column;gap:4px}
.switch-title{font-size:14px;font-weight:700;color:var(--ink);display:flex;align-items:center;gap:8px}
.switch-desc{font-size:12px;color:var(--muted)}
.toggle-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:8px 18px;border-radius:10px;font-size:13px;font-weight:700;cursor:pointer;border:1px solid transparent;transition:all .15s ease}
.toggle-btn.on{background:var(--primary);color:#fff;border-color:var(--accent)}
.toggle-btn.off{background:var(--surface);color:var(--muted);border-color:var(--line)}
.toggle-btn:hover{filter:brightness(.92)}
.user-table-wrap{width:100%;overflow-x:auto;border:1px solid var(--line);border-radius:14px;background:var(--surface)}
.user-table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}
.user-table th{background:var(--soft);padding:12px 14px;color:var(--muted);font-weight:700;border-bottom:1px solid var(--line);white-space:nowrap}
.user-table td{padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap}
.user-table tr:last-child td{border-bottom:none}
.user-toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
.user-toolbar input,.user-toolbar select{height:36px;border:1px solid var(--line);border-radius:10px;padding:0 12px;font-size:13px;background:var(--surface);color:var(--ink)}
.user-toolbar input{flex:1 1 260px;min-width:0}
.user-count{font-size:12px;color:var(--muted);margin-left:auto}
.user-table-scroll{max-height:640px;overflow:auto}
.user-table-scroll thead th{position:sticky;top:0;z-index:2}
.user-table td{padding:8px 12px}
.user-table th{padding:10px 12px}
.user-table .uid-cell{max-width:300px}
.user-table .uid-cell strong,.user-table .uid-note{display:block;overflow:hidden;text-overflow:ellipsis}
.user-table .uid-note{font-size:11px;color:var(--muted)}
.user-table th:last-child,.user-table td:last-child{position:sticky;right:0;background:var(--surface);box-shadow:-6px 0 8px -6px rgba(18,43,49,.18)}
.user-table th:last-child{background:var(--soft);z-index:3}
.user-pager{display:flex;flex-wrap:wrap;gap:6px;align-items:center;justify-content:center;margin-top:12px}
.user-pager button{min-width:34px;height:32px;border:1px solid var(--line);border-radius:8px;background:var(--surface);cursor:pointer;font-size:12px;color:var(--ink)}
.user-pager button.active{background:var(--primary);border-color:var(--primary);color:#fff}
.user-pager button:disabled{opacity:.4;cursor:not-allowed}
.user-pager .pager-info{font-size:12px;color:var(--muted);margin:0 6px}
.status-pill{display:inline-block;padding:2px 8px;border-radius:20px;font-size:11px;font-weight:700}
.status-pill.active{background:var(--good-bg);color:var(--good)}
.status-pill.expired{background:var(--danger-bg);color:var(--danger)}
.traffic-bar{height:6px;width:90px;background:var(--inset);border-radius:4px;overflow:hidden;margin-top:5px}
.traffic-fill{height:100%;background:var(--accent);border-radius:4px}
.traffic-fill.danger{background:var(--danger)}
.speed-badge{display:inline-flex;align-items:center;gap:4px;background:var(--accent-soft);color:var(--accent);border-radius:6px;padding:2px 6px;font-size:11px;font-weight:700;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.speed-badge.active{background:var(--good-bg);color:var(--good)}
.speed-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:18px}
.speed-card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px 16px;display:flex;align-items:center;justify-content:space-between}
.speed-card .val{font-size:20px;font-weight:800;letter-spacing:-.02em;color:var(--ink);font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.speed-card .lbl{font-size:11px;color:var(--muted);font-weight:700;text-transform:uppercase}
.proxy-card{border-left:4px solid #534AB7}
.proxy-table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}
.proxy-table th{background:var(--soft);padding:10px 12px;color:var(--muted);font-weight:700;border-bottom:1px solid var(--line);white-space:nowrap}
.proxy-table td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
.proxy-table tr:last-child td{border-bottom:none}
.proxy-type{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.proxy-type.socks5{background:#EEEDFE;color:#3C3489}
.proxy-type.http{background:var(--accent-soft);color:var(--accent)}
.proxy-type.https{background:var(--good-bg);color:var(--good)}
.api-box{background:var(--soft);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.api-key-code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px;color:var(--ink);word-break:break-all;margin-top:4px}
.modal-form{display:grid;grid-template-columns:1fr 1fr;gap:16px 20px;background:var(--soft);border:1px solid var(--line);border-radius:14px;padding:22px;margin-bottom:20px}
.form-field{display:flex;flex-direction:column;gap:6px}
.form-field-full{grid-column:1/-1}
.form-field label{font-size:13px;font-weight:700;color:var(--ink);display:flex;justify-content:space-between;align-items:center}
.form-field label span{font-weight:400;color:var(--muted);font-size:12px}
.form-field input{height:42px;padding:0 12px;border:1px solid var(--line);border-radius:9px;font-size:13px;background:var(--surface);outline:none;transition:border-color .15s}
.form-field input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(8,127,116,0.12)}
.form-field small{font-size:11px;color:var(--muted);line-height:1.4;margin-top:2px}
.input-with-action{display:flex;gap:8px}
.input-with-action input{flex:1;min-width:0}
.btn-mini{padding:0 12px;height:42px;background:var(--accent-soft);border:1px solid var(--line);color:var(--accent);border-radius:9px;font-size:12px;font-weight:700;cursor:pointer;white-space:nowrap;display:inline-flex;align-items:center;justify-content:center;transition:background .15s}
.btn-mini:hover{background:var(--line)}

@media(max-width:760px){.modal-form{grid-template-columns:1fr;gap:14px;padding:16px}}

/* 专属连接弹窗与独立页面样式 */
.modal-backdrop{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(18,43,49,0.48);backdrop-filter:blur(5px);display:none;align-items:center;justify-content:center;z-index:9999;padding:16px}
.modal-backdrop.show{display:flex;animation:fadeIn .15s ease-out}
.modal-card{width:100%;max-width:700px;background:var(--surface);border:1px solid var(--line);border-radius:22px;padding:26px;box-shadow:0 20px 48px rgba(18,43,49,0.18);max-height:90vh;overflow-y:auto;display:flex;flex-direction:column;gap:16px}
.modal-head{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:14px}
.modal-close{background:none;border:none;font-size:24px;color:var(--muted);cursor:pointer;padding:4px 8px;border-radius:6px;line-height:1}
.modal-close:hover{background:var(--inset);color:var(--ink)}
.user-connect-grid{display:grid;grid-template-columns:250px minmax(0,1fr);gap:18px;align-items:start}
@media(max-width:660px){.user-connect-grid{grid-template-columns:1fr}}
.user-meta-bar{display:flex;gap:12px;align-items:center;flex-wrap:wrap;background:var(--soft);padding:10px 14px;border-radius:10px;border:1px solid var(--line);font-size:12px}

/* 代理成功专属弹窗高颜值设计 */
.pm-card{width:100%;max-width:650px;background:var(--surface);border:1px solid var(--line);border-radius:24px;padding:26px;box-shadow:0 24px 60px rgba(18,43,49,0.2);max-height:92vh;overflow-y:auto;display:flex;flex-direction:column;gap:16px}
.pm-banner{background:var(--soft);border:1.5px solid var(--line);border-radius:16px;padding:14px 18px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
.pm-host-box{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.pm-host-box,.pm-host-val{min-width:0;max-width:100%;overflow-wrap:anywhere}
.pm-host-val{font-size:17px;font-weight:800;color:var(--ink);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:-.02em}
.pm-port-val{color:var(--accent);font-weight:850}
.pm-status-tag{display:inline-flex;align-items:center;gap:4px;background:var(--good-bg);color:var(--good);font-size:11px;font-weight:700;border-radius:20px;padding:3px 10px;border:1px solid #b7ebd8}
.pm-cred-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.pm-cred-card{background:var(--soft);border:1px solid var(--line);border-radius:12px;padding:12px 14px;display:flex;justify-content:space-between;align-items:center}
.pm-cred-lbl{font-size:11px;color:var(--muted);font-weight:700;margin-bottom:3px}
.pm-cred-val{font-size:13px;font-weight:750;color:var(--ink);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;word-break:break-all}
.pm-main-grid{display:grid;grid-template-columns:140px minmax(0,1fr);gap:16px;align-items:center;background:var(--soft);border:1px solid var(--line);border-radius:14px;padding:14px}
@media(max-width:560px){.pm-main-grid{grid-template-columns:1fr;justify-items:center}.pm-cred-grid{grid-template-columns:1fr}}
.pm-qr-frame{background:white;border:1px solid var(--line);border-radius:10px;padding:6px;display:flex;justify-content:center;align-items:center;width:130px;height:130px;box-shadow:0 3px 10px rgba(0,0,0,0.03)}
.pm-qr-frame svg{display:block;width:100%;height:100%}
.pm-links-stack{display:flex;flex-direction:column;gap:10px;min-width:0;width:100%}
.pm-code-box{display:flex;gap:6px;align-items:center;background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:4px 6px 4px 10px;transition:border-color .15s}
.pm-code-box:focus-within{border-color:var(--accent);box-shadow:0 0 0 2px rgba(8,127,116,0.1)}
.pm-code-input{flex:1;min-width:0;border:none;background:transparent;font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--ink);outline:none}

/* WARP 与自定义分流模块高阶专业排版 */
.warp-section { margin-top: 10px; }
.warp-switch-card { background: var(--soft); border: 1px solid var(--line); border-radius: 14px; padding: 16px 20px; margin-bottom: 20px; }
.warp-desc-title { font-size: 13.5px; font-weight: 750; color: var(--ink); display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
.warp-desc-text { font-size: 12.5px; color: var(--muted); line-height: 1.6; margin: 0; }

.warp-rules-card { background: var(--surface); border: 1px solid var(--line); border-radius: 16px; padding: 22px; box-shadow: 0 4px 16px rgba(18, 43, 49, 0.03); }
.warp-rules-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 10px; }
.warp-rules-title-box { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.warp-rules-title { font-size: 14px; font-weight: 800; color: var(--ink); margin: 0; }
.warp-count-badge { background: var(--accent-soft); color: var(--accent); border: 1px solid var(--line); border-radius: 20px; padding: 3px 10px; font-size: 11.5px; font-weight: 700; }
.warp-reset-btn { background: var(--surface); border: 1px solid var(--line); color: var(--muted); border-radius: 8px; padding: 5px 12px; font-size: 12px; font-weight: 600; cursor: pointer; transition: all .15s ease; }
.warp-reset-btn:hover { background: var(--inset); color: var(--ink); border-color: var(--line); }

.warp-add-form { display: flex; gap: 10px; margin-bottom: 14px; }
@media(max-width: 600px) { .warp-add-form { flex-direction: column; } }

/* ===== 自定义出站（Custom Outbounds）区块 =====
   与 WARP 区块同风格但独立命名，避免选择器互相污染。 */
.ob-card { margin-top: 22px; }
.ob-head { display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; }
.ob-title-box { min-width: 0; flex: 1 1 320px; }
.ob-title { font-size: 17px; font-weight: 800; color: var(--ink); margin: 0; }
.ob-subtitle { font-size: 13px; margin: 4px 0 0; color: var(--muted); }
/* 模式切换：标题栏右侧的分段按钮 */
.ob-mode-switch { display: inline-flex; padding: 4px; gap: 4px; border-radius: 12px; background: var(--inset); border: 1px solid var(--line); }
.ob-mode-btn { border: 0; background: transparent; padding: 8px 16px; border-radius: 9px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.ob-mode-btn b { font-size: 13px; font-weight: 750; color: var(--muted); white-space: nowrap; }
.ob-mode-btn:hover b { color: var(--ink); }
.ob-mode-btn.active { background: var(--surface); box-shadow: 0 1px 3px rgba(16,42,38,.14); }
.ob-mode-btn.active b { color: var(--accent); }
.ob-mode-btn.active[data-mode="global"] b { color: var(--amber); }
.ob-mode-note { font-size: 12.5px; color: var(--muted); margin: 12px 0 16px; line-height: 1.6; padding: 9px 13px; border-radius: 10px; background: var(--soft); border-left: 3px solid var(--accent); }
.ob-mode-note.global { background: var(--amber-bg); border-left-color: #e0a040; color: var(--amber); }

.ob-grid { display: grid; grid-template-columns: minmax(260px, 2fr) 3fr; gap: 14px; margin-bottom: 14px; }
@media(max-width: 860px) { .ob-grid { grid-template-columns: 1fr; } }
.ob-probe-card, .ob-list-card, .ob-form-card, .ob-rules-card {
  border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; background: var(--surface); min-width: 0; }
.ob-form-card, .ob-rules-card { margin-bottom: 14px; }
.ob-rules-card { margin-bottom: 0; transition: opacity .2s; }
.ob-rules-card.inactive { opacity: .55; }
.ob-probe-card { background: var(--soft); border-color: var(--line); display: flex; flex-direction: column; }
.ob-probe-title { font-size: 12.5px; font-weight: 700; color: var(--accent); margin-bottom: 6px; }
.ob-probe-ip { font-size: 22px; font-weight: 800; color: var(--ink); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; letter-spacing: -.02em; word-break: break-all; }
.ob-probe-sub { font-size: 11.5px; color: var(--muted); margin-top: 3px; }
.ob-probe-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: auto; padding-top: 14px; }
.ob-probe-actions .ob-select, .ob-probe-actions .ob-input { flex: 1 1 150px; min-width: 0; }

.ob-list-title { font-size: 14px; font-weight: 800; color: var(--ink); display: inline-flex; align-items: center; gap: 8px; }
.ob-list-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 10px; flex-wrap: wrap; }
.ob-new-btn { height: 32px; padding: 0 14px; font-size: 12.5px; }
.ob-count-badge { font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 20px; background: var(--accent-soft); color: var(--accent); border: 1px solid var(--line); }
.ob-empty { font-size: 12.5px; color: var(--muted); line-height: 1.6; }
.ob-list { display: flex; flex-direction: column; gap: 8px; }
.ob-item { display: flex; justify-content: space-between; align-items: center; gap: 12px;
  padding: 10px 13px; border: 1px solid var(--line); border-radius: 11px; background: var(--soft); flex-wrap: wrap; }
.ob-item-main { min-width: 0; flex: 1 1 200px; }
.ob-item-name { font-size: 13.5px; font-weight: 750; color: var(--ink); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.ob-item-meta { font-size: 12px; color: var(--muted); margin-top: 3px; word-break: break-all; }
.ob-item-type { font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 6px; margin-left: 8px; vertical-align: middle; }
.ob-item-first { font-size: 10.5px; font-weight: 700; padding: 2px 8px; border-radius: 6px; margin-left: 6px; background: var(--amber-bg); color: var(--amber); vertical-align: middle; }
.ob-type-socks5 { background: var(--accent-soft); color: var(--accent); }
.ob-type-http { background: var(--amber-bg); color: var(--amber); }
.ob-type-direct { background: var(--accent-soft); color: var(--good); }
.ob-item-actions { display: flex; gap: 6px; flex-shrink: 0; }
.ob-mini-btn { height: 28px; padding: 0 11px; font-size: 12px; font-weight: 650; border-radius: 8px;
  border: 1px solid var(--line); background: var(--surface); color: var(--ink); cursor: pointer; }
.ob-mini-btn:hover { border-color: var(--accent); color: var(--accent); }
.ob-mini-btn.danger:hover { border-color: var(--danger); color: var(--danger); background: var(--danger-bg); }

.ob-form-card { background: var(--soft); border-color: var(--line); box-shadow: 0 0 0 3px rgba(8,127,116,.06); }
.ob-form-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
.ob-form-title { font-size: 14px; font-weight: 800; color: var(--ink); }
.ob-form-close { border: 0; background: transparent; font-size: 20px; line-height: 1; color: var(--muted); cursor: pointer; padding: 2px 6px; border-radius: 6px; }
.ob-form-close:hover { color: var(--ink); background: var(--inset); }
.ob-quick .ob-input { border-style: dashed; background: var(--soft); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; }
.ob-quick.ok .ob-input { border-color: #6fbf9a; border-style: solid; }
.ob-quick.ok > em { color: var(--good); }
.ob-quick.err > em { color: var(--danger); }
.ob-type-switch { display: inline-flex; flex-wrap: wrap; gap: 6px; }
.ob-type-btn { height: 34px; padding: 0 16px; border-radius: 9px; border: 1.5px solid var(--line); background: var(--surface);
  font-size: 12.5px; font-weight: 700; color: var(--muted); cursor: pointer; }
.ob-type-btn:hover { border-color: var(--accent); color: var(--ink); }
.ob-type-btn.active { border-color: var(--accent); background: var(--accent-soft); color: var(--accent); }
.ob-pass-wrap { position: relative; display: block; }
.ob-pass-wrap .ob-input { padding-right: 52px; }
.ob-pass-eye { position: absolute; right: 6px; top: 50%; transform: translateY(-50%); height: 26px; padding: 0 8px;
  border: 0; border-radius: 6px; background: var(--inset); color: var(--muted); font-size: 11.5px; font-weight: 700; cursor: pointer; }
.ob-name-field { max-width: 420px; }
.ob-name-field .ob-input[readonly] { background: var(--inset); color: var(--muted); }
.ob-form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.ob-form-grid-3 { grid-template-columns: 2fr 1fr 1fr; }
@media(max-width: 640px) { .ob-form-grid, .ob-form-grid-3 { grid-template-columns: 1fr; } .ob-mode-switch { width: 100%; } .ob-mode-btn { flex: 1; } }
.ob-field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 12px; min-width: 0; }
.ob-field[hidden] { display: none !important; }
.ob-field-wide { width: 100%; }
.ob-field > span { font-size: 12px; font-weight: 700; color: var(--muted); }
.ob-field > em { font-size: 11px; color: var(--muted); font-style: normal; line-height: 1.5; }
.ob-input, .ob-select { height: 38px; padding: 0 12px; border: 1.5px solid var(--line); border-radius: 10px;
  font-size: 13px; background: var(--surface); color: var(--ink); outline: none; width: 100%; box-sizing: border-box; min-width: 0; }
.ob-input:focus, .ob-select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(8,127,116,.12); }
.ob-inline-check { display: flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--muted); margin-bottom: 12px; cursor: pointer; }
.ob-form-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 4px; }
.ob-form-msg { font-size: 12px; font-weight: 650; }
.ob-form-msg.ok { color: var(--good); }
.ob-form-msg.err { color: var(--danger); }
.ob-status { display: block; margin: -6px 0 12px; }
.ob-status:empty { display: none; }

.ob-rules-hint { font-size: 11.5px; color: var(--muted); }
.ob-add-form { display: grid; grid-template-columns: 1fr minmax(140px, 220px) auto; gap: 10px; margin-bottom: 14px; }
@media(max-width: 640px) { .ob-add-form { grid-template-columns: 1fr; } }
.ob-rules-list { display: flex; flex-wrap: wrap; gap: 8px; }
.ob-rule-item { display: inline-flex; align-items: center; gap: 8px; padding: 6px 13px; background: var(--surface);
  border: 1px solid var(--line); border-radius: 20px; font-size: 12.5px; color: var(--ink); }
.ob-rule-domain { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.ob-rule-target { font-size: 11px; color: var(--muted); font-weight: 600; }
.ob-rule-target::before { content: '→ '; }
.ob-rule-del { color: var(--danger); text-decoration: none; font-size: 15px; line-height: 1; font-weight: 800; cursor: pointer; border-radius: 50%; }
.ob-rule-del:hover { color: var(--danger); transform: scale(1.15); }
.warp-domain-input { flex: 1; height: 42px; padding: 0 14px; border: 1.5px solid var(--line); border-radius: 10px; font-size: 13px; color: var(--ink); background: var(--soft); outline: none; transition: all .15s ease; }
.warp-domain-input:focus { border-color: var(--accent); background: var(--surface); box-shadow: 0 0 0 3px rgba(8, 127, 116, 0.12); }
.warp-add-btn { height: 42px; padding: 0 20px; font-size: 13px; font-weight: 700; border-radius: 10px; background: var(--primary); color: #fff; border: none; cursor: pointer; white-space: nowrap; transition: all .15s ease; }
.warp-add-btn:hover { filter: brightness(0.92); }

.warp-presets-bar { display: flex; align-items: center; gap: 8px; margin-bottom: 18px; flex-wrap: wrap; font-size: 12px; color: var(--muted); }
.warp-preset-chip { display: inline-flex; align-items: center; gap: 4px; background: var(--soft); color: var(--ink); border: 1px solid var(--line); border-radius: 14px; padding: 3px 10px; text-decoration: none; font-size: 11.5px; font-weight: 600; transition: all .15s ease; }
.warp-preset-chip:hover { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); transform: translateY(-1px); }

.warp-tags-wrap { display: flex; flex-wrap: wrap; gap: 8px; padding: 14px; background: var(--soft); border: 1px solid var(--line); border-radius: 12px; min-height: 48px; align-items: center; }
.warp-tag-item { display: inline-flex; align-items: center; gap: 6px; background: var(--surface); border: 1.5px solid var(--line); color: var(--ink); border-radius: 20px; padding: 5px 12px; font-size: 12.5px; font-weight: 650; box-shadow: 0 2px 6px rgba(18, 43, 49, 0.03); transition: all .15s ease; }
.warp-tag-item:hover { border-color: var(--line); box-shadow: 0 3px 8px rgba(18, 43, 49, 0.06); }
.warp-tag-text { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; letter-spacing: -0.01em; }
.warp-tag-del { color: var(--danger); text-decoration: none; font-size: 15px; line-height: 1; padding: 0 2px; font-weight: 800; cursor: pointer; border-radius: 50%; }
.warp-tag-del:hover { color: var(--danger); transform: scale(1.2); }

/* BBR 拥塞控制模块全局专属高质感样式 */
.bbr-section { margin-top: 24px; border-left: 4px solid var(--accent); }
.bbr-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-top: 14px; }
@media(max-width: 860px) { .bbr-grid { grid-template-columns: 1fr; } }
.bbr-card { background: var(--surface); border: 1.5px solid var(--line); border-radius: 16px; padding: 20px; display: flex; flex-direction: column; justify-content: space-between; gap: 14px; box-shadow: 0 4px 14px rgba(18, 43, 49, 0.03); transition: all .18s ease; }
.bbr-card:hover { border-color: var(--line); transform: translateY(-2px); box-shadow: 0 6px 20px rgba(18, 43, 49, 0.06); }
.bbr-card-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; }
.bbr-card-title { font-size: 14.5px; font-weight: 800; color: var(--ink); }
.bbr-card-desc { font-size: 12px; color: var(--muted); margin: 0; line-height: 1.6; }
.bbr-btn { width: 100%; height: 42px; font-size: 13px; font-weight: 750; border-radius: 10px; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; transition: all .15s ease; border: 1px solid transparent; }
.bbr-btn.v1 { background: var(--primary); color: #fff; }
.bbr-btn.v1:hover { filter: brightness(0.92); }
.bbr-btn.v2 { background: var(--good-bg); border-color: #b7eb8f; color: var(--good); }
.bbr-btn.v2:hover { background: var(--good-bg); }
.bbr-btn.v3 { background: #fff0f6; border-color: #ffd6e7; color: #c41d7f; }
.bbr-btn.v3:hover { background: #ffadd2; }
.bbr-btn:disabled { opacity: .45; cursor: not-allowed; filter: grayscale(.6); }

.bbr-info-bar { background: var(--soft); border: 1px solid var(--line); border-radius: 14px; padding: 16px 20px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
.bbr-stat-val { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: var(--accent); font-weight: 800; font-size: 14px; }
.bbr-sub-text { font-size: 12px; color: var(--muted); margin-top: 3px; }

/* 证书状态模块（2026-10-09）
   核心目的是让「证书快过期 / 已过期 / 与元数据不一致」在掉线**之前**可见。 */
.cert-section { margin-top: 24px; border-left: 4px solid var(--accent); }
.cert-bar { background: var(--soft); border: 1px solid var(--line); border-radius: 14px; padding: 16px 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
.cert-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px 20px; margin-top: 14px; }
.cert-field-label { font-size: 11.5px; color: var(--muted); margin-bottom: 2px; }
.cert-field-val { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 13px; font-weight: 750; color: var(--ink); word-break: break-all; }
/* 告警条：三档配色与 portal 既有告警一致（黄=注意，橙红=紧急） */
.cert-alert { display: none; margin-top: 14px; border-radius: 12px; padding: 12px 16px; font-size: 12.5px; font-weight: 700; line-height: 1.6; }
.cert-alert.warn { display: block; background: var(--amber-bg); border: 1px solid #ffe58f; color: var(--amber); }
.cert-alert.critical { display: block; background: var(--danger-bg); border: 1px solid #ffccc7; color: var(--danger); }
.cert-alert.info { display: block; background: var(--accent-soft); border: 1px solid #91caff; color: var(--accent); }
.cert-heal-note { font-size: 11.5px; color: var(--muted); margin-top: 8px; }

/* 全局自定义高颜值确认弹窗与 Toast 样式 */
.confirm-card { width: 100%; max-width: 440px; background: var(--surface); border: 1.5px solid var(--line); border-radius: 20px; padding: 24px; box-shadow: 0 20px 50px rgba(18, 43, 49, 0.22); animation: scaleUp .18s cubic-bezier(0.16, 1, 0.3, 1); }
@keyframes scaleUp { from { opacity: 0; transform: scale(0.94); } to { opacity: 1; transform: scale(1); } }
.confirm-icon-box { width: 48px; height: 48px; border-radius: 14px; background: var(--accent-soft); color: var(--accent); display: flex; align-items: center; justify-content: center; font-size: 24px; margin-bottom: 14px; }
.confirm-icon-box.danger { background: var(--danger-bg); color: var(--danger); }
.confirm-icon-box.warn { background: var(--amber-bg); color: var(--amber); }
.confirm-title { font-size: 17px; font-weight: 800; color: var(--ink); margin-bottom: 8px; }
.confirm-text { font-size: 13px; color: var(--muted); line-height: 1.6; margin-bottom: 22px; white-space: pre-line; }
.confirm-actions { display: flex; gap: 10px; justify-content: flex-end; }
.confirm-btn { height: 40px; padding: 0 18px; border-radius: 10px; font-size: 13px; font-weight: 700; cursor: pointer; transition: all .15s ease; border: 1px solid transparent; }
.confirm-btn.cancel { background: var(--soft); color: var(--ink); border-color: var(--line); }
.confirm-btn.cancel:hover { background: var(--inset); }
.confirm-btn.primary { background: var(--primary); color: #fff; }
.confirm-btn.primary:hover { filter: brightness(0.92); }
.confirm-btn.danger { background: var(--danger-fill); color: #fff; }
.confirm-btn.danger:hover { filter: brightness(0.92); }

/* 全局通知 */
.toast-container { position: fixed; top: 24px; right: 24px; z-index: 99999; display: flex; flex-direction: column; gap: 10px; pointer-events: none; }
.toast-item { background: #162c4c; color: #fff; border-radius: 12px; padding: 12px 20px; font-size: 13px; font-weight: 650; box-shadow: 0 10px 30px rgba(0,0,0,0.18); display: flex; align-items: center; gap: 10px; pointer-events: auto; animation: toastIn .2s cubic-bezier(0.16, 1, 0.3, 1); }
.toast-item.success { background: var(--primary); }
.toast-item.error { background: var(--danger-fill); }
@keyframes toastIn { from { opacity: 0; transform: translateY(-10px); } to { opacity: 1; transform: translateY(0); } }

/* ===== AmneziaWG 抗 DPI 协议卡片 ===== */
.awg-card { background: var(--surface); border: 1px solid var(--line); border-radius: 16px; padding: 22px; box-shadow: 0 4px 16px rgba(18, 43, 49, 0.03); }
.awg-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; flex-wrap: wrap; gap: 10px; }
.awg-title-box { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.awg-title { font-size: 15px; font-weight: 800; color: var(--ink); margin: 0; }
.awg-desc { font-size: 12.5px; color: var(--muted); line-height: 1.7; margin: 0 0 14px; }
.awg-meta { display: flex; gap: 10px; flex-wrap: wrap; font-size: 12px; color: var(--muted); margin-bottom: 16px; }
.awg-meta span { background: var(--soft); border: 1px solid var(--line); border-radius: 12px; padding: 4px 11px; font-weight: 650; }
/* 核心管理页（2026-10-28） */
.core-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr)); gap: 14px; margin-top: 16px; }
.core-card { border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; background: var(--surface); display: flex; flex-direction: column; gap: 10px; }
.core-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.core-name { font-size: 15px; font-weight: 800; color: var(--ink); }
.core-meta { font-size: 12px; color: var(--muted); line-height: 1.7; }
.core-meta b { color: var(--ink); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-weight: 700; }
.core-note { font-size: 11.5px; color: var(--muted); background: var(--soft); border-radius: 8px; padding: 6px 10px; }
.core-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: auto; }
.core-actions .button { padding: 6px 14px; font-size: 12px; }
.core-empty { color: var(--muted); font-size: 13px; padding: 12px 0; }
.awg-install-box { background: var(--soft); border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; margin-bottom: 18px; }
.awg-label { display: block; font-size: 12px; font-weight: 700; color: var(--muted); margin: 12px 0 5px; }
.awg-label:first-child { margin-top: 0; }
.awg-input, .awg-select { width: 100%; height: 40px; padding: 0 12px; border: 1.5px solid var(--line); border-radius: 10px; font-size: 13px; color: var(--ink); background: var(--soft); outline: none; box-sizing: border-box; }
.awg-input:focus, .awg-select:focus { border-color: var(--accent); background: var(--surface); box-shadow: 0 0 0 3px rgba(8, 127, 116, 0.12); }
.awg-warn { font-size: 11.5px; color: #993c1d; background: #faece7; border: 1px solid #f5c4b3; border-radius: 10px; padding: 9px 12px; line-height: 1.6; margin: 12px 0 0; }
.awg-add-form { display: flex; gap: 10px; margin-bottom: 16px; flex-wrap: wrap; }
.awg-add-form .awg-input { flex: 1; min-width: 150px; width: auto; }
.awg-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.awg-table th { text-align: left; font-size: 11.5px; color: var(--muted); font-weight: 700; padding: 8px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
.awg-table td { padding: 10px; border-bottom: 1px solid var(--line); color: var(--ink); vertical-align: middle; }
.awg-foot { display: flex; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
.awg-hint { font-size: 11.5px; color: var(--muted); margin: 10px 0 0; line-height: 1.6; }
@media(max-width: 600px) { .awg-add-form { flex-direction: column; } .awg-add-form .awg-input { width: 100%; } }

/* ===== 节点总流量限额与自动硬熔断卡片（门户 2.78） ===== */
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
.quota-alert-banner { display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; margin: 0 0 18px; padding: 14px 18px; border-radius: 14px; background: var(--danger-bg); border: 1.5px solid #f5b8b4; color: var(--danger); box-shadow: 0 6px 18px rgba(207, 60, 60, 0.12); }
.quota-alert-body { flex: 1; min-width: 220px; }
.quota-alert-title { font-size: 14px; font-weight: 800; color: var(--danger); margin-bottom: 4px; }
.quota-alert-desc { font-size: 12.5px; color: var(--danger); line-height: 1.5; }
.user-stats { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.quota-pill { display: inline-flex; align-items: center; background: var(--soft); color: var(--muted); border-color: var(--line); max-width: 100%; }
.quota-pill.ok { background: var(--good-bg); color: var(--good); border-color: var(--line); }
.quota-pill.warn { background: var(--amber-bg); color: var(--amber); border-color: #f6d598; }
.quota-pill.tripped { background: var(--danger-bg); color: var(--danger); border-color: #f5b8b4; }
.nq-card { background: var(--soft); border: 1px solid var(--line); border-left: 4px solid var(--accent); border-radius: 14px; padding: 14px 18px; margin-bottom: 16px; transition: border-color .2s ease, background .2s ease; }
.nq-card.tripped { background: var(--danger-bg); border-color: #f5c2be; border-left-color: var(--danger); }
.nq-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 10px; }
.nq-head-left { min-width: 0; flex: 1 1 auto; }
.nq-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.nq-title { font-size: 14.5px; font-weight: 800; color: var(--ink); margin: 0; line-height: 1.35; }
.nq-sub { font-size: 11.5px; color: var(--muted); margin: 3px 0 0; line-height: 1.4; }
.nq-head-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
.nq-ghost-btn, .nq-toggle-btn { display: inline-flex; align-items: center; justify-content: center; gap: 5px; height: 30px; padding: 0 11px; border-radius: 8px; font: 600 13px/1 var(--sans); cursor: pointer; white-space: nowrap; transition: background .15s ease, border-color .15s ease, color .15s ease; }
.nq-ghost-btn { background: var(--surface); border: 1px solid var(--line); color: var(--muted); }
.nq-ghost-btn:hover { color: var(--ink); border-color: var(--line); background: var(--soft); }
.nq-ghost-btn:disabled { opacity: .55; cursor: not-allowed; }
.nq-toggle-btn { background: var(--accent-soft); border: 1px solid var(--line); color: var(--accent); }
.nq-toggle-btn:hover { background: var(--accent-soft); border-color: #a4cfc2; }
.nq-toggle-btn.is-open { background: var(--accent); border-color: var(--accent); color: #fff; }
.nq-toggle-btn:focus-visible, .nq-ghost-btn:focus-visible, .nq-collapse-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.nq-toggle-arrow { display: inline-block; font-size: 11px; transition: transform .18s ease; }
.nq-toggle-btn.is-open .nq-toggle-arrow { transform: rotate(180deg); }
.nq-pill { background: var(--inset); color: var(--muted); }
.nq-pill.ok { background: var(--good-bg); color: var(--good); }
.nq-pill.warn { background: var(--amber-bg); color: var(--amber); }
.nq-pill.tripped { background: var(--danger-bg); color: var(--danger); }
.nq-meter { background: var(--surface); border: 1px solid var(--line); border-radius: 11px; padding: 11px 14px; }
.nq-meter-top { display: flex; justify-content: space-between; align-items: baseline; gap: 10px 14px; flex-wrap: wrap; margin-bottom: 7px; }
.nq-usage-main { display: inline-flex; align-items: baseline; gap: 2px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; min-width: 0; }
.nq-usage-used { font-size: 19px; font-weight: 850; letter-spacing: -.02em; color: var(--ink); line-height: 1.2; }
.nq-usage-sep, .nq-usage-limit { font-size: 12.5px; font-weight: 600; color: var(--muted); }
.nq-usage-sep { padding: 0 3px; }
.nq-meter-right { display: inline-flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
.nq-remaining { font-size: 12.5px; font-weight: 700; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.nq-remaining.ok { color: var(--good); }
.nq-remaining.warn { color: var(--amber); }
.nq-remaining.tripped { color: var(--danger); }
.nq-percent { font-size: 12px; font-weight: 800; color: var(--accent); background: var(--accent-soft); border-radius: 999px; padding: 2px 8px; line-height: 1.4; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.nq-percent.muted { background: var(--soft); color: var(--muted); }
.nq-percent.warn { background: var(--amber-bg); color: var(--amber); }
.nq-percent.tripped { background: var(--danger-bg); color: var(--danger); }
.nq-progress-track { height: 8px; width: 100%; background: var(--inset); border-radius: 999px; overflow: hidden; margin-bottom: 9px; }
.nq-progress-fill { height: 100%; width: 0%; background: linear-gradient(90deg, #0b9b8a 0%, #10b981 100%); border-radius: 999px; transition: width .25s ease, background .2s ease; }
.nq-progress-fill.warn { background: linear-gradient(90deg, #f59e0b 0%, #d97706 100%); }
.nq-progress-fill.tripped { background: linear-gradient(90deg, #ef4444 0%, #dc2626 100%); }
.nq-meta-bar { display: flex; flex-wrap: wrap; align-items: baseline; gap: 5px 16px; font-size: 12px; line-height: 1.45; padding-top: 7px; border-top: 1px dashed var(--line); }
.nq-meta-item { display: inline-flex; align-items: baseline; gap: 5px; min-width: 0; }
.nq-meta-compact { flex: 0 0 auto; }
.nq-meta-wide { flex: 1 1 280px; }
.nq-meta-k { font-size: 11px; font-weight: 650; color: var(--muted); white-space: nowrap; flex-shrink: 0; }
.nq-meta-v { font-size: 12px; font-weight: 700; color: var(--ink); min-width: 0; overflow-wrap: anywhere; }
.nq-meta-reset-val { font-weight: 650; overflow-wrap: break-word; }
.nq-nowrap { white-space: nowrap; display: inline-block; }
.nq-reset-next { white-space: nowrap; display: inline-block; }
.nq-reset-bj { color: var(--muted); font-weight: 500; white-space: nowrap; }
.nq-trip-notice { margin-top: 10px; padding: 10px 13px; border-radius: 10px; background: var(--danger-bg); border: 1px solid #f5b8b4; color: var(--danger); font-size: 12.5px; line-height: 1.55; }
.nq-settings-panel { margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--line); animation: fadeIn .16s ease-out; }
.nq-settings-panel[hidden] { display: none !important; }
.nq-form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 13px 18px; align-items: start; }
.nq-field { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.nq-field-full { grid-column: 1 / -1; }
.nq-field-label { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; font-size: 12.5px; font-weight: 700; line-height: 18px; min-height: 18px; color: var(--ink); margin: 0; }
.nq-label-opt { font-size: 11.5px; font-weight: 500; color: var(--muted); }
.nq-field input[type="number"], .nq-field select { width: 100%; min-width: 0; height: 40px; padding: 0 12px; border: 1px solid var(--line); border-radius: 9px; font-size: 13px; color: var(--ink); background: var(--surface); outline: none; box-sizing: border-box; transition: border-color .15s ease, box-shadow .15s ease; }
.nq-field input[type="number"]:focus, .nq-field select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(8, 127, 116, 0.12); }
.nq-field-note { font-size: 11.5px; color: var(--muted); line-height: 1.4; margin: 0; }
.nq-time-row { display: grid; grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr); gap: 8px; align-items: center; }
.nq-time-col { position: relative; min-width: 0; }
.nq-time-col select { width: 100%; }
.nq-time-sep { font-size: 15px; font-weight: 800; color: var(--muted); line-height: 1; user-select: none; }
.nq-switch-row { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 10px 14px; background: var(--surface); border: 1px solid var(--line); border-radius: 10px; cursor: pointer; transition: border-color .15s ease; }
.nq-switch-row:hover { border-color: var(--line); }
.nq-switch-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.nq-switch-title { font-size: 13px; font-weight: 750; color: var(--ink); line-height: 1.35; }
.nq-switch-hint { font-size: 11.5px; color: var(--muted); line-height: 1.35; }
.nq-switch { position: relative; display: inline-flex; align-items: center; flex-shrink: 0; }
.nq-switch-input { position: absolute; opacity: 0; width: 1px; height: 1px; margin: 0; pointer-events: none; }
.nq-switch-track { position: relative; display: inline-block; width: 42px; height: 24px; border-radius: 999px; background: #cbd9d6; transition: background .18s ease, box-shadow .18s ease; }
.nq-switch-thumb { position: absolute; top: 3px; left: 3px; width: 18px; height: 18px; border-radius: 50%; background: var(--surface); box-shadow: 0 1px 3px rgba(18, 43, 49, 0.25); transition: transform .18s ease; }
.nq-switch-input:checked + .nq-switch-track { background: var(--accent); }
.nq-switch-input:checked + .nq-switch-track .nq-switch-thumb { transform: translateX(18px); }
.nq-switch-input:focus-visible + .nq-switch-track { outline: 2px solid var(--accent); outline-offset: 2px; }
.nq-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
.nq-collapse-btn { margin-left: auto; border: none; background: transparent; color: var(--muted); font: 600 13px/1.4 var(--sans); padding: 6px 10px; border-radius: 8px; cursor: pointer; }
.nq-collapse-btn:hover { background: var(--soft); color: var(--ink); }
.nq-msg { margin-top: 10px; font-size: 12px; color: var(--muted); line-height: 1.5; }
.nq-msg:empty { display: none; margin-top: 0; }
.nq-msg.ok { color: var(--good); font-weight: 600; }
.nq-msg.err { color: var(--danger); font-weight: 600; }
@media(max-width: 760px) {
  .nq-card { padding: 13px 14px; }
  .nq-head { flex-direction: column; align-items: stretch; gap: 9px; }
  .nq-head-actions { justify-content: flex-start; flex-wrap: wrap; }
  .nq-meter { padding: 10px 12px; }
  .nq-meter-top { flex-direction: column; align-items: flex-start; gap: 4px; }
  .nq-meta-bar { flex-direction: column; gap: 5px; }
  .nq-meta-compact, .nq-meta-wide { flex: 1 1 auto; }
  .nq-reset-bj { white-space: normal; }
  .nq-form-grid { grid-template-columns: 1fr; }
  .nq-collapse-btn { margin-left: 0; }
}

/* 登录、个人订阅与不可用页共用标识。 */
.access-brand{display:flex;align-items:center;gap:10px;color:var(--ink);font-weight:760;font-size:21px;letter-spacing:-.035em;line-height:1.15}
.access-brand .brand-mark{display:block;width:34px;height:34px;flex-shrink:0}
.login-page,.unavailable-page{background:radial-gradient(ellipse at 12% 18%,rgba(55,117,255,.10),transparent 56%),var(--canvas)}
.login-page .gateway-shell,.unavailable-page .access-issue{display:grid;align-content:center;min-height:100vh;min-height:100svh;margin:auto;padding:36px 24px}
.gateway-input svg,.gateway-panel .btn-submit svg,.client-metrics svg,.client-reminder svg,.access-issue .issue-icon{display:block;flex:none;width:19px;height:19px;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;fill:none}
.gateway-panel .login-form,.gateway-panel .field-group{display:grid;grid-template-columns:minmax(0,1fr)}
.login-page .gateway-shell{grid-template-columns:minmax(0,1fr) minmax(390px,1fr);max-width:1060px;align-items:stretch;filter:drop-shadow(0 20px 40px rgba(16,41,86,.10))}
.gateway-art,.client-banner{position:relative;isolation:isolate;overflow:hidden;color:#fff;background:radial-gradient(ellipse at 90% 85%,#287bfc,transparent 77%),linear-gradient(135deg,#071937,#123988 68%,#1756d6)}
.gateway-art{border-radius:22px 0 0 22px;display:flex;flex-direction:column;gap:62px;min-height:564px;padding:46px clamp(34px,4vw,56px)}
.gateway-art .access-brand{color:#fff;font-size:24px;letter-spacing:-.03em}
.gateway-art .orbital-map,.client-banner .orbital-map{position:absolute;z-index:-1;pointer-events:none;max-width:none;height:auto}
.gateway-art .orbital-map{width:151%;inset:auto -8% -3% auto}
.gateway-caption div{font:600 12px/1.5 var(--mono);letter-spacing:.19em;color:#add3ff;margin:0 0 10px}
.gateway-caption strong{display:block;font-size:clamp(32px,3.4vw,44px);line-height:1.2;letter-spacing:.015em}
.gateway-panel{position:relative;display:flex;justify-content:center;flex-direction:column;min-width:0;padding:68px clamp(32px,5vw,68px) 42px;background:var(--surface);border:1px solid var(--line);border-left:none;border-radius:0 22px 22px 0}
.gateway-theme{position:absolute;top:16px;right:18px}
.gateway-panel h1,.access-issue h1{margin:0 0 7px;line-height:1.4;font-size:28px;color:var(--ink);letter-spacing:-.02em}
.gateway-panel p{font-size:14px;color:var(--muted)}
.gateway-panel .login-form{gap:19px;margin-top:28px}
.gateway-panel .field-group{gap:8px}
.gateway-panel label{color:var(--ink);font-size:14px;font-weight:600;line-height:1.5}
.gateway-input{position:relative;display:flex;align-items:center;color:var(--muted)}
.gateway-input svg{pointer-events:none;position:absolute;left:15px}
.gateway-input:focus-within{color:var(--accent)}
.gateway-input .field-input{width:100%;min-width:0;height:48px;border-radius:10px;border:1px solid var(--line);padding:0 15px 0 44px;background:var(--canvas);color:var(--ink);font:inherit;font-size:16px}
.gateway-input .field-input::placeholder{font-size:14px;color:var(--muted);opacity:1}
.gateway-input .field-input:focus{background:var(--surface);border-color:var(--accent);outline:3px solid var(--accent-soft);outline-offset:0}
.gateway-input.field-pwd .field-input{padding-right:60px}
.gateway-input .toggle-pwd{position:absolute;inset:2px 2px 2px auto;transform:none;padding:0 13px;background:none;border:0;border-radius:9px;color:var(--muted);font:inherit;font-size:13px;cursor:pointer}
.gateway-input .toggle-pwd:hover{color:var(--accent);background:var(--accent-soft)}
.gateway-panel .remember-row{display:flex;align-items:center;gap:9px;margin:-9px 0}
.gateway-panel .remember-row input{width:16px;height:16px;margin:0;cursor:pointer;accent-color:var(--accent)}
.gateway-panel .remember-row label{cursor:pointer;display:flex;align-items:center;min-height:44px;font-size:13px;font-weight:450;user-select:none}
.gateway-panel .btn-submit{display:flex;align-items:center;justify-content:center;gap:9px;height:48px;background:#2563eb;color:#fff;border:0;border-radius:10px;font:inherit;font-weight:650;cursor:pointer;box-shadow:0 4px 10px rgba(37,99,235,.17)}
.gateway-panel .btn-submit:hover{background:#1d4ed8}
.gateway-help{margin-top:20px;color:var(--muted);text-align:center}
.gateway-help summary,.client-methods details summary{font-size:13px;font-weight:500;color:var(--muted);padding:12px 0;overflow-wrap:anywhere}
.gateway-help summary:hover,.client-methods details summary:hover{color:var(--accent)}
.gateway-help p{font-size:13px;line-height:1.85}
.gateway-help code{color:var(--ink);background:var(--canvas);border-radius:4px;font:13px var(--mono);padding:2px 5px}
.gateway-panel .error-tip{display:flex;align-items:center;gap:8px;padding:10px 14px;border-radius:9px;color:var(--danger);background:var(--danger-bg);font-size:13px;overflow-wrap:anywhere}
.unavailable-page .access-issue{max-width:534px;text-align:center;gap:30px;overflow-wrap:anywhere}
.access-issue .access-brand{justify-content:center}
.access-issue .card{padding:44px 24px}
.access-issue .issue-icon{margin:0 auto 20px;width:58px;height:58px;padding:15px;background:var(--accent-soft);color:var(--accent);border-radius:18px}
.access-issue .issue-reason{color:var(--ink);margin-bottom:8px}
.access-issue p{font-size:14px}

/* 个人连接中心：首屏展示账号和配额，二维码与远程订阅并列。 */
.personal-page .client-shell{max-width:1120px;margin:0 auto;padding:22px 28px 52px;overflow-wrap:anywhere}
.client-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:22px;gap:10px}
.client-top .access-brand span{font-weight:500;font-size:14px;letter-spacing:0;color:var(--muted);border-left:1px solid var(--line);padding-left:14px;margin-left:4px;line-height:1.4}
.client-overview{overflow:hidden;border-radius:18px;background:var(--surface);box-shadow:var(--shadow);margin-bottom:22px}
.client-banner{padding:30px 34px}
.client-banner .orbital-map{inset:-12% 0 auto auto;width:min(62%,630px);mask-image:linear-gradient(to right,transparent,#000 50%)}
.client-identity{display:flex;align-items:center;gap:15px;flex-wrap:wrap}
.client-identity h1{font-size:32px;line-height:1.28;letter-spacing:-.025em;color:#fff;margin:0}
.client-banner p{margin:10px 0 0;color:#e5efff;font:14px/1.55 var(--mono)}
.client-banner .client-note{font:inherit;font-size:13px;margin-top:6px}
.client-metrics{display:grid;grid-template-columns:1fr 1.2fr 1.2fr;padding:24px 0;font-size:15px;line-height:1.55;font-variant-numeric:tabular-nums}
.client-metrics>div{padding:0 28px;text-wrap:balance}
.client-metrics>div+div{border-left:1px solid var(--line)}
.client-metrics h2{display:flex;gap:7px;align-items:center;margin:0 0 9px;color:var(--muted);font-size:13px;font-weight:500}
.client-metrics svg,.client-reminder svg{width:17px;height:17px;color:var(--accent)}
.client-metrics .traffic-bar{background:var(--line);margin-top:8px}
.client-grid{display:grid;grid-template-columns:minmax(270px,32%) minmax(0,1fr);gap:22px;align-items:start}
.client-aside{position:sticky;top:20px}
.client-aside .qr-card{padding:26px 22px}
.client-aside .hint{font-size:13px}
.client-aside .qr-frame{display:grid;place-items:center;max-width:246px;margin:20px auto;min-height:80px;background:#fff}
.client-aside .qr-frame svg,.client-methods .qr-frame svg{display:block;width:100%;height:auto}
.client-aside .qr-frame .hint{color:#475569}
.client-reminder{display:flex;gap:9px;font-size:13px;line-height:1.7;margin:17px 8px;color:var(--muted)}
.client-reminder svg{margin-top:3px}
.client-methods{display:grid;grid-template-columns:minmax(0,1fr);gap:18px}
.client-methods .step{background:var(--accent-soft);color:var(--accent);font:600 15px var(--mono)}
.client-methods .card-head p{font-size:13px}
.client-methods textarea.link{height:76px}
.client-methods details{margin:10px 0 -10px;border-top:1px solid var(--line)}
.client-methods .config{height:148px;margin:0 0 12px}
.client-methods details .button{margin-bottom:9px}
@media(max-width:840px){
  .client-metrics>div{padding:0 18px;font-size:14px}
  .client-grid{gap:16px}
  .gateway-art{padding:36px 26px}
  .gateway-art .orbital-map{width:195%;right:-24%}
}
@media(max-width:760px){
  .login-page .gateway-shell{max-width:512px;grid-template-columns:minmax(0,1fr);padding:22px 16px}
  .gateway-art{padding:24px;min-height:124px;border-radius:18px 18px 0 0;gap:14px}
  .gateway-art .orbital-map{width:92%;right:-16%;bottom:-24%}
  .gateway-art .access-brand{font-size:20px}
  .gateway-caption div{display:none}
  .gateway-caption strong{font-size:25px}
  .gateway-panel{padding:28px 24px 14px;border-radius:0 0 18px 18px;border-left:1px solid var(--line)}
  .gateway-panel h1{font-size:22px}
  .gateway-panel .login-form{margin-top:22px;gap:15px}
  .gateway-help{margin-top:12px}
  .personal-page .client-shell{padding:14px 16px 28px}
  .client-top{margin-bottom:16px}
  .client-top .access-brand{font-size:17px;gap:7px}
  .client-top .access-brand span{font-size:13px;padding-left:10px}
  .client-banner{padding:22px}
  .client-banner .orbital-map{inset:auto -15% -6% auto;width:85%;opacity:.68;mask-image:linear-gradient(to right,transparent 22%,#000 95%)}
  .client-identity h1{font-size:25px}
  .client-metrics{grid-template-columns:minmax(0,1fr);gap:12px;padding:18px 20px}
  .client-metrics>div{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:6px 8px;padding:0;font-size:14px}
  .client-metrics>div+div{border-left:none}
  .client-metrics h2{margin:0}
  .client-metrics .traffic-bar{margin-top:0}
  .client-grid{grid-template-columns:minmax(0,1fr)}
  .client-aside{position:static}
  .client-reminder{margin:12px 4px 0}
  .client-methods .actions>*{flex:1 0 auto;max-width:100%}
}
@media(max-width:440px){
  .client-metrics>div{display:grid;grid-template-columns:minmax(0,1fr);gap:4px}
  .client-metrics .traffic-bar{margin-top:3px}
}
@media(prefers-reduced-motion:no-preference){
  .gateway-panel .btn-submit svg{transition:transform .18s ease-out}
  .gateway-panel .btn-submit:hover svg{transform:translateX(4px)}
}

/* 用户、服务与设置页 */
.user-header{gap:16px}
.user-header h2{font-size:20px}
.user-stats .badge-count{padding:5px 10px;border-radius:8px;border-color:transparent}
.speed-card{position:relative;min-width:0;gap:8px;background:var(--soft);padding:16px 18px}
.speed-card .lbl{display:flex;align-items:center;gap:6px;font-size:13px;font-weight:500;margin-bottom:5px}
.speed-card .lbl svg{width:17px;height:17px;color:var(--accent)}
.speed-card+.speed-card .lbl svg{transform:rotate(180deg);color:var(--good)}
.speed-card .val{font:700 23px/1.4 var(--mono);letter-spacing:-.04em}
.speed-card .speed-badge{flex:none;white-space:nowrap}
.nq-title{font-size:16px}
.nq-sub,.nq-field-note,.nq-switch-hint,.form-field small{font-size:12px;line-height:1.65}
.nq-meter{padding:12px 14px}
.nq-ghost-btn,.nq-toggle-btn,.nq-collapse-btn{min-height:38px;font-size:13px}
.nq-toggle-btn.is-open{background:var(--primary);border-color:var(--primary)}
.nq-meta-v{overflow-wrap:anywhere}
.nq-meta-k{flex:none}
.nq-usage-main{flex-wrap:wrap}
.nq-field-label{flex-wrap:wrap}
.user-table .button,.core-actions .button{box-shadow:none}
.user-table .button.danger,.core-actions .button.danger{color:var(--danger);background:var(--danger-bg);border-color:transparent}
.user-table .button.danger:hover,.core-actions .button.danger:hover{color:white;background:var(--danger-fill)}
.user-table td:last-child{max-width:185px;white-space:normal}
.user-table tbody tr:hover td{background:var(--soft)}
.user-table .uid-cell{min-width:104px}
.user-table .uid-cell strong{font-size:14px}
.user-table .uid-note{font-size:12px}
.user-toolbar input,.user-toolbar select{height:42px;border-color:var(--frame)}
.user-toolbar input::placeholder,input::placeholder{color:var(--muted);opacity:1}
.user-count{font-size:13px}
.user-table .speed-badge{margin-top:3px}
.user-table .traffic-bar{width:100%;max-width:160px}
.status-pill{padding:4px 9px;line-height:1.5;font-size:12px}
.user-table td .button{font-size:12px}
.user-table .btn-user-connect{color:var(--accent);background:var(--accent-soft)}
.user-table .btn-user-connect:hover{color:#fff;background:var(--primary)}
.core-head{flex-wrap:wrap}
.core-head .status-pill{flex:none}
.core-meta{font-size:13px;overflow-wrap:anywhere}
.core-card{gap:15px;padding:19px 17px}
.core-name{font-size:17px}
.core-actions .button{padding-inline:12px;flex:auto}
.core-actions{padding-top:13px;border-top:1px solid var(--line)}
.core-actions .button:only-child{flex:none}
.core-grid{gap:16px}
#pane-cluster>.card+.card{margin-top:var(--gap)}
.api-box>div,.form-field,.input-with-action,.nq-field,.ob-panel,.core-card{min-width:0;overflow-wrap:anywhere}
.form-field input,.form-field select,.ob-input,.awg-input{max-width:100%;min-width:0}
.form-field input:focus,.nq-field select:focus,.nq-field input[type=number]:focus{box-shadow:0 0 0 3px var(--accent-soft)}
.confirm-card,.modal-card{box-shadow:0 18px 70px #07163238;border-radius:var(--radius)}
.confirm-actions{flex-wrap:wrap}
.modal-card{overscroll-behavior:contain}
#um-body{display:grid;gap:14px;grid-template-columns:minmax(0,1fr)}
#um-body .user-meta-bar{justify-content:space-between;color:var(--muted)}
#um-body .user-meta-bar b{color:var(--ink)}
#um-body .input-with-action input{padding:0 10px;border:1px solid var(--frame);border-radius:9px;background:var(--surface);font-family:var(--mono)}
.modal-qr-panel{text-align:center;background:var(--soft);border:1px solid var(--line);border-radius:14px;padding:14px}
.modal-card .button,.confirm-btn,.modal-close{min-height:44px}
.modal-card .modal-close{min-width:44px}
#sub-ingress .user-table-wrap,.awg-table-wrap{scrollbar-width:thin}
.awg-table-wrap{width:100%;overflow-x:auto;border:1px solid var(--line);border-radius:12px}
.awg-table th{background:var(--soft)}
.awg-table td{white-space:nowrap}
#pane-cluster .card-head,#pane-configs .card-head{align-items:flex-start}
.modal-card,.confirm-card,.card{overflow-wrap:anywhere}
@media(max-width:760px){
  .nq-head-actions{gap:6px}
  .awg-add-form .awg-input,.warp-add-form .warp-domain-input{flex:auto;min-height:44px}
  .awg-table,.proxy-table,.awg-table tbody,.proxy-table tbody{display:block}
  .awg-table thead,.proxy-table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(100%)}
  .awg-table tr,.proxy-table tr{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px;padding:14px;border-bottom:1px solid var(--line)}
  .awg-table tr:last-child,.proxy-table tr:last-child{border:none}
  .awg-table td,.proxy-table td{min-width:0;white-space:normal;overflow-wrap:anywhere;border:none;padding:0}
  .awg-table td:nth-child(3){flex-basis:100%}
  .awg-table td:nth-child(3):before{content:"创建时间　"}
  .awg-table td:nth-child(4){display:flex;flex-wrap:wrap;gap:6px}
  .proxy-table td:nth-child(3),.proxy-table td:nth-child(4){flex-basis:100%}
  .proxy-table td:nth-child(3):before{content:"账号　";color:var(--muted)}
  .proxy-table td:nth-child(4):before{content:"密码　";color:var(--muted)}
  .proxy-table td:nth-child(5){flex-basis:100%}
  .proxy-table td:nth-child(5) code{min-width:0}
  .toast-container{inset:12px 12px auto}
  .user-connect-grid{grid-template-columns:minmax(0,1fr)}
  #um-body .input-with-action{flex-wrap:wrap}
  #um-body .input-with-action .button{flex:auto}
  #um-body .input-with-action input{flex:1 1 100%}
  .pm-card{padding:16px}
  .pm-cred-card>div{min-width:0}
  .nq-ghost-btn,.nq-toggle-btn,.nq-collapse-btn,.btn-mini,.toggle-btn,.user-pager button{min-height:44px}
  .user-pager button{min-width:44px}
  .user-stats{gap:8px}
  .user-stats .badge-count{font-size:12px;padding:5px 8px}
  .speed-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
  .speed-card{flex-direction:column;align-items:flex-start;padding:12px;gap:6px}
  .speed-card .val{font-size:clamp(15px,4vw,19px);overflow-wrap:anywhere}
  .speed-card .lbl{font-size:12px}
  .speed-card .speed-badge{font-size:11px}
  .nq-meter{padding:11px}
  .nq-switch-row{padding:10px;gap:8px}
  .nq-usage-used{font-size:17px}
  .nq-field input[type=number],.nq-field select,.form-field input{min-height:44px;font-size:16px}
  .modal-form,.ob-grid,.ob-form-grid,.ob-form-grid-3,.nq-form-grid{grid-template-columns:minmax(0,1fr)}
  .user-toolbar input,.user-toolbar select{width:100%;min-width:0;min-height:44px;font-size:15px}
  .user-count{margin:0}
  .user-table-scroll{max-height:none;border:0;overflow:visible}
  .user-table,.user-table tbody{display:block}
  .user-table thead{position:absolute;width:1px;height:1px;clip-path:inset(100%);overflow:hidden}
  .user-table tr[data-user-row]{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:10px 8px;border:1px solid var(--line);border-radius:14px;margin-bottom:14px;padding:14px}
  .user-table tr[data-user-row] td{padding:0;border:none;min-width:0;max-width:none;white-space:normal;box-shadow:none;position:static;background:transparent}
  .user-table tr[data-user-row] td:nth-child(n+3){grid-column:1/-1}
  .user-table tr[data-user-row] td:nth-child(n+3):before{color:var(--muted);font-size:12px;display:inline-block;margin-right:12px;min-width:52px}
  .user-table td:nth-child(3):before{content:"IP 限制"}
  .user-table td:nth-child(4):before{content:"流量配额";margin-bottom:4px}
  .user-table td:nth-child(5):before{content:"到期时间"}
  .user-table td:nth-child(6):before{content:"连接密码"}
  .user-table tr[data-user-row] td:last-child{padding-top:12px;border-top:1px solid var(--line)}
  .user-table .traffic-bar{max-width:none}
  .user-table tr[data-user-row] .button{min-width:86px}
  .modal-card,.confirm-card{padding:16px}
  .api-box{padding:13px}
  .card-head{gap:10px}
  h2,.user-header h2{font-size:17px}
  .core-card{padding:15px}
  .core-grid{gap:12px}
}
@media(max-width:360px){
  .speed-grid{grid-template-columns:minmax(0,1fr)}
  .speed-card{flex-direction:row;align-items:center}
  .nq-switch-row{flex-wrap:wrap}
  .method-head small{display:none}
  .card-head .step{width:32px;height:32px;font-size:12px}
}
@media(prefers-reduced-motion:reduce){
  *,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
}
"""

# ============================================================================
# SCRIPT
# ============================================================================
SCRIPT = r"""

// 非 JSON 响应统一变成可读的 {ok:false,error}（2026-11-03 修）：限流 429、
// 会话过期的 401 等是纯文本，旧代码 `await res.json()` 直接抛
// "Unexpected token 'T'…"，管理员看到的是一串解析错误而不是原因。
(function () {
  const parseJson = Response.prototype.json;
  Response.prototype.json = async function () {
    // 页面请求只靠 Cookie 鉴权，401 只能是登录过期（2026-11-13 修）：多数端点的 401 回的是
    // JSON {"error":"Unauthorized"}，解析得出来，旧实现就把这个英文单词原样弹给管理员。
    if (this.status === 401) return { ok: false, error: '登录已过期，请刷新页面重新登录' };
    const copy = this.clone();
    try {
      const parsed = await parseJson.call(this);
      if (parsed === null || typeof parsed !== 'object') {
        return { ok: false, error: '服务器返回了无效数据结构（HTTP ' + this.status + '）' };
      }
      return parsed;
    } catch (err) {
      let text = '';
      try { text = (await copy.text()).trim().slice(0, 200); } catch (_) {}
      if (this.status === 429) return { ok: false, error: '请求太频繁，请稍后再试' };
      return { ok: false, error: text ? ('服务器返回 ' + this.status + '：' + text) : ('服务器返回 ' + this.status) };
    }
  };
})();

// 会话过期后停掉后台轮询（2026-11-04 修）：旧实现每 2 秒 / 10 秒继续发未认证请求，
// 页面上的网速停在旧数值像是实时的，这些请求还在消耗本来源的限流额度。
// 任何一个本站请求回 401 就置位；轮询函数看到它直接跳过，并提示刷新。
let portalSessionExpired = false;
(function () {
  if (typeof globalThis.fetch !== 'function') return;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async function (...args) {
    let suppressExpired = false;
    let callArgs = args;
    if (args.length >= 2 && args[1] && typeof args[1] === 'object' && args[1]._suppressSessionExpired) {
      suppressExpired = true;
      const cleanedInit = Object.assign({}, args[1]);
      delete cleanedInit._suppressSessionExpired;
      callArgs = [args[0], cleanedInit].concat(args.slice(2));
    }
    let res;
    try {
      res = await realFetch.apply(this, callArgs);
    } catch (err) {
      // 网络层失败（断网、服务器正在重启）时浏览器只给「Failed to fetch」「Load failed」这类英文，
      // 各按钮照「请求异常: + 原文」弹出（2026-11-13 修）。只换这一类，中止请求（AbortError）原样抛出。
      if (err && err.name === 'TypeError') throw new TypeError('无法连接服务器（网络中断，或服务器正在重启）');
      throw err;
    }
    if (!suppressExpired && res && res.status === 401 && !portalSessionExpired) {
      portalSessionExpired = true;
      try {
        if (typeof showToast === 'function') showToast('登录已过期，请刷新页面重新登录', 'error');
      } catch (_) {}
    }
    return res;
  };
})();

// 全局高颜值 Promise 确认框与 Toast 机制
function showToast(msg, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) { alert(msg); return; }
  const toast = document.createElement('div');
  toast.className = 'toast-item ' + type;
  const icon = type === 'success' ? '✓ ' : (type === 'error' ? '✕ ' : 'ℹ ');
  toast.textContent = icon + msg;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.transition = 'all .25s ease';
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(-8px)';
    setTimeout(() => toast.remove(), 250);
  }, 2800);
}

// 统一二维码 SVG 严格白名单清洗与隔离渲染（第 69 批安全加固）：
// 拒绝 <!DOCTYPE / <!ENTITY / <![CDATA[、闭合 </svg> 后 HTML 逃逸、非白名单标签（如 style/form/iframe/a/set/animate/foreignObject/script）、
// on* 事件与 style 属性及非 #id 外部或伪协议引用；在真实浏览器中通过 <img src="data:image/svg+xml;charset=utf-8,..."> 彻底隔离文档上下文。
const _QR_SVG_ALLOWED_TAGS = new Set([
  'svg', 'g', 'defs', 'rect', 'path', 'polygon', 'polyline',
  'line', 'circle', 'title', 'desc', 'use'
]);
const _QR_SVG_ALLOWED_ATTRS = new Set([
  'xmlns', 'xmlns:xlink', 'version', 'baseprofile', 'viewbox', 'preserveaspectratio',
  'width', 'height', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'rx', 'ry',
  'd', 'points', 'fill', 'fill-opacity', 'fill-rule', 'clip-rule',
  'stroke', 'stroke-width', 'stroke-linecap', 'stroke-linejoin', 'stroke-opacity',
  'opacity', 'transform', 'shape-rendering',
  'id', 'class', 'role', 'aria-label', 'aria-hidden', 'focusable',
  'href', 'xlink:href', 'xml:space', 'xml:lang'
]);

function _decodeQrXmlEntities(val) {
  return String(val || '')
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => {
      const cp = parseInt(h, 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#([0-9]+);/g, (_, d) => {
      const cp = parseInt(d, 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&');
}

function _isSafeQrSvgAttr(tagName, attrName, attrVal) {
  const lowAttr = String(attrName || '').toLowerCase();
  if (!lowAttr || lowAttr.startsWith('on') || lowAttr === 'style') return false;
  if (!_QR_SVG_ALLOWED_ATTRS.has(lowAttr)) return false;
  const decoded = _decodeQrXmlEntities(attrVal);
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(decoded)) return false;
  if (lowAttr === 'href' || lowAttr === 'xlink:href') {
    return tagName === 'use' && /^#[A-Za-z0-9_.:-]{1,128}$/.test(decoded.trim());
  }
  if (lowAttr === 'xmlns') return decoded.trim() === 'http://www.w3.org/2000/svg';
  if (lowAttr === 'xmlns:xlink') return decoded.trim() === 'http://www.w3.org/1999/xlink';
  if (/(?:javascript|vbscript|data)\s*:|url\s*\(/i.test(decoded)) return false;
  return true;
}

function sanitizeQrSvg(raw) {
  if (typeof raw !== 'string' || !raw || raw.length > 2 * 1024 * 1024) return '';
  let cleaned = raw.replace(/^\ufeff/, '').trim();
  if (!cleaned || /<!\s*(?:doctype|entity|\[cdata\[)/i.test(cleaned)) return '';
  cleaned = cleaned.replace(/^(?:(?:<\?xml\s+[^?]*\?>|<!--[\s\S]*?-->)\s*)+/i, '').trim();
  if (!cleaned || /<\?/.test(cleaned) || !/^<svg(?:\s|>|\/)/i.test(cleaned)) return '';
  if (typeof DOMParser === 'function') {
    try {
      const doc = new DOMParser().parseFromString(cleaned, 'image/svg+xml');
      if (!doc || !doc.documentElement) return '';
      if (doc.getElementsByTagName && doc.getElementsByTagName('parsererror').length > 0) return '';
      const root = doc.documentElement;
      const rootName = (root.localName || root.nodeName || '').toLowerCase();
      if (rootName !== 'svg') return '';
      if (root.namespaceURI && root.namespaceURI !== 'http://www.w3.org/2000/svg') return '';
      const stack = [[root, 0]];
      let count = 0;
      while (stack.length) {
        const pair = stack.pop();
        const node = pair[0];
        const depth = pair[1];
        count += 1;
        if (depth > 64 || count > 200000) return '';
        const tname = (node.localName || node.nodeName || '').toLowerCase();
        if (!_QR_SVG_ALLOWED_TAGS.has(tname)) return '';
        if (node.namespaceURI && node.namespaceURI !== 'http://www.w3.org/2000/svg') return '';
        const attrs = node.attributes || [];
        for (let i = 0; i < attrs.length; i += 1) {
          const a = attrs[i];
          if (!_isSafeQrSvgAttr(tname, a.name, a.value)) return '';
        }
        const rawChildNodes = node.childNodes || [];
        for (let i = 0; i < rawChildNodes.length; i += 1) {
          const cn = rawChildNodes[i];
          if (cn && cn.nodeType === 7) return '';
        }
        const children = node.children || [];
        for (let i = 0; i < children.length; i += 1) {
          stack.push([children[i], depth + 1]);
        }
      }
      if (typeof XMLSerializer === 'function') {
        return new XMLSerializer().serializeToString(root);
      }
      return cleaned;
    } catch (_) {
      return '';
    }
  }
  // 无 DOMParser 环境（如离线单测沙箱）：使用严格标签栈与属性词法校验兜底，同样拦截闭合逃逸与实体绕过。
  const noComments = cleaned.replace(/<!--[\s\S]*?-->/g, '').trim();
  if (/<!--|-->|<\?|<!/.test(noComments)) return '';
  const tagStack = [];
  let pos = 0;
  let rootClosed = false;
  let nodes = 0;
  while (pos < noComments.length) {
    const lt = noComments.indexOf('<', pos);
    if (lt < 0) {
      if (rootClosed && noComments.slice(pos).trim()) return '';
      break;
    }
    const between = noComments.slice(pos, lt);
    if (rootClosed && between.trim()) return '';
    if (!rootClosed && tagStack.length === 0 && between.trim()) return '';
    const gt = noComments.indexOf('>', lt + 1);
    if (gt < 0) return '';
    if (rootClosed) return '';
    const inner = noComments.slice(lt + 1, gt).trim();
    if (!inner || inner.includes('<')) return '';
    if (inner.startsWith('/')) {
      const closeName = inner.slice(1).trim().toLowerCase();
      if (!tagStack.length || tagStack[tagStack.length - 1] !== closeName) return '';
      tagStack.pop();
      if (tagStack.length === 0) rootClosed = true;
    } else {
      const selfClose = inner.endsWith('/');
      const body = selfClose ? inner.slice(0, -1).trim() : inner;
      const mName = /^([A-Za-z][A-Za-z0-9_-]*)(?:\s+([\s\S]*))?$/.exec(body);
      if (!mName) return '';
      const tname = mName[1].toLowerCase();
      if (!_QR_SVG_ALLOWED_TAGS.has(tname)) return '';
      if (tagStack.length === 0 && tname !== 'svg') return '';
      nodes += 1;
      if (tagStack.length > 64 || nodes > 200000) return '';
      let attrRest = (mName[2] || '').trim();
      while (attrRest) {
        const mAttr = /^([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(attrRest);
        if (!mAttr) return '';
        const aName = mAttr[1];
        const aVal = mAttr[2] !== undefined ? mAttr[2] : (mAttr[3] || '');
        if (!_isSafeQrSvgAttr(tname, aName, aVal)) return '';
        attrRest = attrRest.slice(mAttr[0].length).trim();
      }
      if (!selfClose) {
        tagStack.push(tname);
      } else if (tagStack.length === 0) {
        rootClosed = true;
      }
    }
    pos = gt + 1;
  }
  if (!rootClosed || tagStack.length !== 0) return '';
  return cleaned;
}

function renderSafeQrHtml(raw, fallbackHtml = '') {
  const safe = sanitizeQrSvg(raw);
  if (!safe) return fallbackHtml || '';
  if (typeof DOMParser === 'function') {
    return '<img class="qr-svg-img" alt="二维码" style="display:block;width:100%;height:auto;max-width:210px;margin:0 auto" src="data:image/svg+xml;charset=utf-8,' + encodeURIComponent(safe) + '">';
  }
  return safe;
}

// 所有二次确认都走这里（2026-11-13 修）：原生 confirm() 的默认按钮是「确定」，回车即执行，
// 切换 AWG 协议线、重新生成 Reality 密钥这类操作一碰就生效；这里危险操作的焦点停在「取消」。
let confirmOpen = false;
function showConfirm(options = {}) {
  // 弹窗已经打开时忽略新的请求（返回 false）。
  // 旧实现每次调用都往同一组按钮上再加一对监听：连续两次提交会让
  // 一次「确定」同时 resolve 两个 Promise，同一个操作被执行两遍
  // （2026-10-29 修）。
  if (confirmOpen) return Promise.resolve(false);

  const modal = document.getElementById('custom-confirm-modal');
  const titleEl = document.getElementById('confirm-title');
  const textEl = document.getElementById('confirm-text');
  const iconEl = document.getElementById('confirm-icon');
  const okBtn = document.getElementById('confirm-btn-ok');
  const cancelBtn = document.getElementById('confirm-btn-cancel');

  if (!modal || !titleEl || !textEl || !okBtn || !cancelBtn) {
    return Promise.resolve(confirm(options.text || '确定执行吗？'));
  }

  titleEl.textContent = options.title || '操作确认';
  textEl.textContent = options.text || '确定要继续执行吗？';
  if (iconEl) {
    iconEl.textContent = options.icon || '💡';
    iconEl.className = 'confirm-icon-box ' + (options.isDanger ? 'danger' : (options.isWarn ? 'warn' : ''));
  }
  okBtn.textContent = options.confirmText || '确定执行';
  okBtn.className = 'confirm-btn ' + (options.isDanger ? 'danger' : 'primary');
  // 焦点移进弹窗、关闭后还回去（2026-11-13 修）：旧实现焦点留在背后触发它的按钮上，键盘用户
  // 要按好几下 Tab 才摸到「确定 / 取消」，Tab 还会跑到弹窗背后的页面。危险操作默认停在「取消」，
  // 回车不会误删；普通确认停在「确定」。
  const previousFocus = document.activeElement;
  modal.classList.add('show');
  confirmOpen = true;
  try { (options.isDanger ? cancelBtn : okBtn).focus(); } catch (_) {}

  return new Promise((resolve) => {
    function cleanup(result) {
      modal.classList.remove('show');
      okBtn.removeEventListener('click', onOk);
      cancelBtn.removeEventListener('click', onCancel);
      document.removeEventListener('keydown', onKey);
      modal.removeEventListener('click', onBackdrop);
      confirmOpen = false;
      try { if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus(); } catch (_) {}
      resolve(result);
    }
    function onOk() { cleanup(true); }
    function onCancel() { cleanup(false); }
    // Esc 关闭；Tab 只在两个按钮间切换。
    function onKey(e) {
      if (e.key === 'Escape') { cleanup(false); return; }
      if (e.key === 'Tab') {
        e.preventDefault();
        (document.activeElement === okBtn ? cancelBtn : okBtn).focus();
      }
    }
    // 点背板关闭：与用户弹窗行为一致（此前确认弹窗只能点按钮）。
    function onBackdrop(e) { if (e.target === modal) cleanup(false); }
    okBtn.addEventListener('click', onOk);
    cancelBtn.addEventListener('click', onCancel);
    modal.addEventListener('click', onBackdrop);
    document.addEventListener('keydown', onKey);
  });
}

// 用户表单在页内提交（2026-11-12 修）：原生提交时，重名、密码已被占用、收回未完成等错误
// 让浏览器跳到一张只有一行纯文本的错误页，填好的表单也跟着没了。成功时服务端回 302，
// 整页刷新看新列表；没有 JS 时表单照旧原生提交。
async function submitUserForm(form) {
  const btn = form.querySelector('[type="submit"]');
  if (form._submitting || (btn && btn.disabled)) return;
  form._submitting = true;
  if (btn) btn.disabled = true;
  let reloading = false;
  try {
    const res = await fetch(form.getAttribute('action'), {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(new FormData(form)).toString()
    });
    if (res.type === 'opaqueredirect' || res.ok) {
      reloading = true;
      location.hash = '#users';
      location.reload();
      return;
    }
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      alert('登录已过期，请刷新页面重新登录');
      return;
    }
    const text = (await res.text()).trim();
    let msg = '';
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object' && typeof parsed.error === 'string') msg = parsed.error;
    } catch (_) {}
    alert(msg || (text ? text.slice(0, 200) : ('操作失败（HTTP ' + res.status + '）')));
  } catch (e) {
    alert('请求异常: ' + e.message);
  } finally {
    if (!reloading) {
      form._submitting = false;
      if (btn) btn.disabled = false;
    }
  }
}

// 🔴 删除用户的二次确认不能写成内联的 onsubmit="return confirm(...)"：
// CSP 的 script-src 只允许带哈希的脚本、没有 'unsafe-inline'，内联事件处理器
// 会被浏览器直接拒绝 —— 表现为点了「删除」毫无提示、用户被静默删掉。
// 必须在这里用 addEventListener 绑定。
function bindUserForms() {
  document.querySelectorAll('form.js-confirm-delete').forEach(form => {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (form._submitting || form._confirming) return;
      form._confirming = true;
      let ok = false;
      try {
        ok = await showConfirm({
          title: '注销用户',
          text: form.dataset.confirm || '确定注销此用户？此操作不可撤销。',
          icon: '⚠️',
          isDanger: true,
          confirmText: '确定注销'
        });
      } finally {
        form._confirming = false;
      }
      if (ok && !form._submitting) submitUserForm(form);
    });
  });
  document.querySelectorAll('form.js-user-form').forEach(form => {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      submitUserForm(form);
    });
  });
}
bindUserForms();

function switchSubtab(paneId, subId) {
  if (typeof paneId !== 'string' || !/^[a-z0-9_-]+$/i.test(paneId)) return;
  if (typeof subId !== 'string' || !/^[a-z0-9_-]+$/i.test(subId)) return;
  const pane = document.getElementById('pane-' + paneId);
  if (!pane) return;
  pane.querySelectorAll('.subtab-btn').forEach(b => {
    b.classList.remove('active');
    b.setAttribute('aria-pressed', 'false');
  });
  pane.querySelectorAll('.subtab-pane').forEach(p => p.classList.remove('active'));
  const btn = pane.querySelector('[data-subtab="' + subId + '"]');
  const sub = document.getElementById('sub-' + subId);
  if (btn && sub) {
    btn.classList.add('active');
    sub.classList.add('active');
    btn.setAttribute('aria-pressed', 'true');
  }
}

function panelVisible(paneId, subId) {
  const pane = document.getElementById('pane-' + paneId);
  if (!pane || !pane.classList.contains('active')) return false;
  if (!subId) return true;
  const sub = document.getElementById('sub-' + subId);
  return !!(sub && sub.classList.contains('active'));
}

// 顶层标签：默认打开组内第一个子页；也支持 #proxies/awg 这种直达写法。
function switchTab(tabId, subId) {
  if (typeof tabId !== 'string' || !/^[a-z0-9_-]+$/i.test(tabId)) return;
  const btn = document.querySelector('[data-tab="' + tabId + '"]');
  const pane = document.getElementById('pane-' + tabId);
  if (!btn || !pane) return;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  pane.classList.add('active');
  const heading = document.getElementById('view-name');
  if (heading && btn.title) {
    heading.textContent = btn.title;
    document.querySelectorAll('.tab-btn').forEach(item => item.removeAttribute('aria-current'));
    btn.setAttribute('aria-current', 'page');
    if (document.body.classList.contains('drawer-open')) {
      document.querySelector('.drawer-close').click();
      document.getElementById('portal-content').focus({preventScroll:true});
    }
    window.scrollTo(0, 0);
  }
  const subs = pane.querySelectorAll('.subtab-btn');
  if (subs.length) {
    const safeSub = (typeof subId === 'string' && /^[a-z0-9_-]+$/i.test(subId)) ? subId : '';
    const wanted = safeSub && pane.querySelector('[data-subtab="' + safeSub + '"]');
    // 用实际生效的子页写哈希：传入的 subId 不存在时 switchSubtab 会回退到
    // 第一个子页，旧实现却把不存在的 id 写进 URL，刷新后显示与地址不一致。
    const effective = wanted ? safeSub : subs[0].dataset.subtab;
    switchSubtab(tabId, effective);
    history.replaceState(null, null, '#' + tabId + '/' + effective);
  } else {
    history.replaceState(null, null, '#' + tabId);
  }
}

document.querySelectorAll('[data-tab]').forEach(btn => {
  btn.addEventListener('click', () => {
    switchTab(btn.dataset.tab);
    if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
    // 备用通道页的状态可能在别处（终端、REST API、整机停用）被改过，
    // 每次切回来都重新拉一次，避免显示上次加载时的旧状态。
    if (btn.dataset.tab === 'reality') {
      checkRealityStatus();
      checkVmessStatus();
      checkVlessencStatus();
      checkAnytlsStatus();
      checkTuicStatus();
    }
    if (btn.dataset.tab === 'cores') loadCores();
    if (btn.dataset.tab === 'users') pollTrafficSpeed();
  });
});

document.querySelectorAll('.subtab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const pane = btn.closest('.tab-pane');
    if (!pane) return;
    const paneId = pane.id.replace(/^pane-/, '');
    switchSubtab(paneId, btn.dataset.subtab);
    history.replaceState(null, null, '#' + paneId + '/' + btn.dataset.subtab);
    if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
    // 子页状态同样可能被终端 / REST API / 整机停用改过，切进来时重新拉一次。
    if (btn.dataset.subtab === 'vmess') checkVmessStatus();
    if (btn.dataset.subtab === 'vlessenc') checkVlessencStatus();
    if (btn.dataset.subtab === 'anytls') checkAnytlsStatus();
    if (btn.dataset.subtab === 'tuic') checkTuicStatus();
    if (btn.dataset.subtab === 'reality-node') checkRealityStatus();
    if (btn.dataset.subtab === 'warp') checkWarpStatus();
  });
});

// 这里只切页、不拉状态：脚本还没执行到各状态卡片的 const 声明，此时调用 check*Status
// 只会抛「Cannot access … before initialization」；各卡片在定义处已各自拉过一次。
if (location.hash) {
  const hash = location.hash.substring(1);
  const [tabId, subId] = hash.split('/');
  if (document.getElementById('pane-' + tabId)) switchTab(tabId, subId);
}

function genRandom(targetId, prefix='') {
  const el = document.getElementById(targetId);
  if (!el) return;
  const rand = Array.from(crypto.getRandomValues(new Uint8Array(8))).map(b => b.toString(16).padStart(2, '0')).join('');
  el.value = prefix ? (prefix + '_' + rand.substring(0, 8)) : rand;
}

document.querySelectorAll('[data-gen]').forEach(btn => {
  btn.addEventListener('click', () => {
    genRandom(btn.dataset.gen, btn.dataset.prefix || '');
  });
});

document.querySelectorAll('[data-copy]').forEach(button => {
  button.addEventListener('click', async () => {
    if (button.dataset && button.dataset.copyBusy === '1') return;
    const field = document.getElementById(button.dataset.copy);
    const status = document.getElementById('copy-status');
    if (!field) return;
    if (button.dataset) {
      if (!button.dataset.orig) button.dataset.orig = button.textContent;
      button.dataset.copyBusy = '1';
    }
    const val = field.value || field.textContent || '';
    // http 下没有 navigator.clipboard、或权限被拒时走 execCommand 兜底（2026-11-06 修）：
    // 旧实现对 <div> 类的字段（API Key、pin）什么都没选中，却提示「已选中，请按 Ctrl+C」。
    let copied = false;
    try {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(val);
          copied = true;
        }
      } catch (_) { copied = false; }
      if (!copied) {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        try {
          ta.select();
          copied = document.execCommand('copy');
        } catch (_) {
          copied = false;
        } finally {
          ta.remove();
        }
      }
      if (copied) {
        if (status) status.textContent = '已复制到剪贴板 ✓';
        button.textContent = '已复制 ✓';
        if (button._restoreTimer) {
          clearTimeout(button._restoreTimer);
          button._restoreTimer = null;
        }
        button._restoreTimer = setTimeout(() => {
          button._restoreTimer = null;
          button.textContent = (button.dataset && button.dataset.orig) || '复制';
        }, 1800);
      } else if (field.closest && field.closest('.credentials-hidden')) {
        if (status) status.textContent = '自动复制失败，请先显示凭据再手动复制';
      } else if (field.select) {
        field.focus(); field.select();
        if (status) status.textContent = '已选中，请按 Ctrl+C 复制';
      } else {
        if (status) status.textContent = '浏览器不允许自动复制，请手动选中内容后复制';
      }
    } finally {
      if (button.dataset) delete button.dataset.copyBusy;
    }
  });
});

// 专属连接弹窗逻辑
const uModal = document.getElementById('user-modal');
const uModalTitle = document.getElementById('um-title');
const uModalSub = document.getElementById('um-sub');
const uModalBody = document.getElementById('um-body');
const uModalClose = document.getElementById('um-close');

// WARP 状态与一键安装与自定义分流交互
const warpBadge = document.getElementById('warp-badge');
const btnToggleWarp = document.getElementById('btn-toggle-warp');
const btnInstallWarp = document.getElementById('btn-install-warp');
const warpTagsCloud = document.getElementById('warp-tags-cloud');
const warpRulesCount = document.getElementById('warp-rules-count');
const formAddWarpRule = document.getElementById('form-add-warp-rule');
const inputWarpDomain = document.getElementById('input-warp-domain');
const btnResetWarpRules = document.getElementById('btn-reset-warp-rules');

function renderWarpRules(rules, active = false) {
  if (!warpTagsCloud) return;
  const list = Array.isArray(rules) ? rules : [];
  const domains = list
    .map(r => (typeof r === 'string' ? { domain: r, outbound: 'warp_socks' } : r))
    .filter(r => r && typeof r === 'object' && ['warp', 'warp_socks'].includes(r.outbound)
      && typeof r.domain === 'string' && r.domain.trim())
    .map(r => r.domain.trim());
  if (warpRulesCount) warpRulesCount.textContent = domains.length + (active ? ' 个生效中' : ' 个已配置');
  if (!domains.length) {
    warpTagsCloud.innerHTML = '<span style="font-size:12px;color:var(--muted)">暂无 WARP 分流域名</span>';
    return;
  }
  warpTagsCloud.innerHTML = domains.map(d => '<span class="warp-tag-item"><span class="warp-tag-text">'
    + obEsc(d) + '</span><a href="javascript:void(0)" class="warp-tag-del" data-domain="'
    + obEsc(d) + '" title="移除此域名">×</a></span>').join('');
}

// WARP 分流标签的删除按钮：容器级事件委托（标签是动态重渲染的，不能逐个绑定）
if (warpTagsCloud) {
  warpTagsCloud.addEventListener('click', (e) => {
    const del = e.target.closest('.warp-tag-del');
    if (!del) return;
    e.preventDefault();
    const dom = del.getAttribute('data-domain');
    if (dom) delWarpRule(dom);
  });
}

let warpRuleBusy = false;
async function addWarpRule(domain) {
  if (!domain || warpRuleBusy) return;
  warpRuleBusy = true;
  try {
    const res = await fetch(location.pathname + 'manage-warp', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'action=add_rule&domain=' + encodeURIComponent(domain)
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      alert('登录已过期，请刷新页面重新登录');
      return;
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (res.ok !== false && json && json.ok) {
      if (inputWarpDomain) inputWarpDomain.value = '';
      if (Array.isArray(json.rules)) renderWarpRules(json.rules);
      if (json.applying && typeof waitForEgressApply === 'function') {
        try {
          await waitForEgressApply();
        } catch (waitErr) {
          alert('配置应用未成功：' + ((waitErr && waitErr.message) || waitErr));
        }
      }
      // 与删除路径一致：新增后也要刷新状态，「N 个生效中」与徽章才会更新。
      await checkWarpStatus();
    } else {
      alert((json && json.error) || ('添加失败（HTTP ' + res.status + '）'));
    }
  } catch (e) {
    alert('请求异常: ' + (e && e.message ? e.message : e));
  } finally {
    warpRuleBusy = false;
  }
}

async function delWarpRule(domain) {
  if (!domain || warpRuleBusy || delWarpRule._confirming) return;
  delWarpRule._confirming = true;
  let confirmed = false;
  try {
    confirmed = await showConfirm({
      title: '移除分流域名',
      text: '确定将 ' + domain + ' 从 WARP 分流列表中移除吗？',
      icon: '🗑️',
      confirmText: '移除',
      isDanger: true
    });
  } finally {
    delWarpRule._confirming = false;
  }
  if (!confirmed || warpRuleBusy) return;
  warpRuleBusy = true;
  try {
    const res = await fetch(location.pathname + 'manage-warp', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'action=del_rule&domain=' + encodeURIComponent(domain)
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      throw new Error('登录已过期，请刷新页面重新登录');
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (res.ok === false || !json || !json.ok) throw new Error((json && json.error) || ('分流规则应用失败（HTTP ' + res.status + '）'));
    if (Array.isArray(json.rules)) renderWarpRules(json.rules);
    if (json.applying && typeof waitForEgressApply === 'function') {
      try {
        await waitForEgressApply();
      } catch (waitErr) {
        alert('配置应用未成功：' + ((waitErr && waitErr.message) || waitErr));
      }
    }
    await checkWarpStatus();
  } catch (e) {
    alert('请求异常: ' + (e && e.message ? e.message : e));
  } finally {
    warpRuleBusy = false;
  }
}

// 状态查询失败时徽章不能停在「检测中...」（2026-11-12 修，各卡片统一走这里）：旧实现
// 接口报错、回 ok:false 或网络中断时直接 return，分不清是查询失败还是仍在加载。
function markStatusUnknown(badge, detail) {
  if (!badge) return;
  badge.textContent = '● 状态未知（请求失败）';
  badge.title = detail || '';
  badge.style.background = '#f1efe8';
  badge.style.color = '#5f5e5a';
}

// 列表 / 表格加载失败时同样不能停在「加载中」（2026-11-12 修）。只替换仍是加载占位的
// 元素：已经渲染过的数据不因之后某次刷新失败被清空。
function markLoadFailed(el, text) {
  if (!el || !/加载中|正在加载|正在拉取/.test(el.textContent || '')) return;
  if (el.tagName === 'TBODY') {
    const cell = el.querySelector('td');
    const cols = (cell && cell.getAttribute('colspan')) || '1';
    el.innerHTML = '<tr><td colspan="' + obEsc(cols) + '" style="text-align:center;color:var(--danger);padding:20px">'
      + obEsc(text) + '</td></tr>';
  } else if (el.tagName === 'P' || el.tagName === 'SPAN') {
    el.textContent = text;
  } else {
    el.innerHTML = '<span class="ob-empty">' + obEsc(text) + '</span>';
  }
}

// 只认最新一次请求（2026-11-04 修，与 VMess 卡片同一做法）：轮询回包比开关后的状态查询
// 晚到时会把卡片刷回切换之前的状态，管理员再点一次就切反了。
let warpStatusSeq = 0;
function markWarpRulesFailed() {
  markLoadFailed(warpRulesCount, '数量未知');
  markLoadFailed(warpTagsCloud, '分流规则读取失败，请刷新页面重试');
}

async function checkWarpStatus() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!warpBadge) return;
  const seq = ++warpStatusSeq;
  checkWarpStatus._pending = (checkWarpStatus._pending || 0) + 1;
  try {
    const res = await fetch(location.pathname + 'warp-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === warpStatusSeq) { markStatusUnknown(warpBadge, '登录已过期'); markWarpRulesFailed(); } return; }
    if (!res.ok) { if (seq === warpStatusSeq) { markStatusUnknown(warpBadge); markWarpRulesFailed(); } return; }
    const json = await res.json().catch(() => null);
    if (seq !== warpStatusSeq) return;
    if (!json || !json.ok) { markStatusUnknown(warpBadge, json && json.error); markWarpRulesFailed(); return; }

    // 分流名单与 WARP 装没装无关（门户里一直有默认名单，未安装时也能增删）：先渲染。
    // 旧实现在「未安装」分支提前 return，数量与列表永远停在「加载中…」（2026-11-12 修）。
    if (Array.isArray(json.rules)) {
      renderWarpRules(json.rules, json.installed && json.enabled && json.applied && !json.overridden);
    }

    if (btnInstallWarp) {
      if (!json.installed) {
        btnInstallWarp.style.display = 'inline-flex';
      } else {
        btnInstallWarp.style.display = 'none';
      }
    }

    if (!json.installed) {
      warpBadge.textContent = '● 未安装 WARP 客户端';
      warpBadge.style.background = '#fff1f0';
      warpBadge.style.color = '#cf3c3c';
      if (btnToggleWarp) btnToggleWarp.style.display = 'none';
      return;
    } else {
      if (btnToggleWarp) btnToggleWarp.style.display = 'inline-flex';
    }

    if (json.enabled) {
      const effective = json.connected && json.applied && !json.overridden;
      warpBadge.textContent = effective
        ? ('● 运行中 (' + (json.ip || '已连通') + ')')
        : (json.overridden ? '● 全局出口优先，WARP 名单分流待命'
           : json.applying ? '● 正在应用分流配置...'
           : (json.connected ? '● WARP通道可用，分流未应用' : '● 正在连接 / 异常'));
      warpBadge.title = json.apply_error || '';
      warpBadge.style.background = effective ? 'var(--good-bg)' : '#fff1f0';
      warpBadge.style.color = effective ? 'var(--good)' : '#cf3c3c';
      if (btnToggleWarp) {
        btnToggleWarp.textContent = '已开启 (点击关闭)';
        btnToggleWarp.className = 'toggle-btn on';
      }
    } else {
      if (json.applying) {
        warpBadge.textContent = '● 正在应用直连配置...';
        warpBadge.title = '';
        warpBadge.style.background = '#e6f4ff';
        warpBadge.style.color = '#0958d9';
      } else if (json.applied === false) {
        warpBadge.textContent = '● 停用未生效（配置已回滚，请检查）';
        warpBadge.title = json.apply_error || '';
        warpBadge.style.background = '#fff1f0';
        warpBadge.style.color = '#cf3c3c';
      } else {
        warpBadge.textContent = '○ 已停用 (直连模式)';
        warpBadge.title = '';
        warpBadge.style.background = '#f1efe8';
        warpBadge.style.color = '#5f5e5a';
      }
      if (btnToggleWarp) {
        btnToggleWarp.textContent = '已关闭 (点击开启)';
        btnToggleWarp.className = 'toggle-btn off';
      }
    }
  } catch (_) { if (seq === warpStatusSeq) { markStatusUnknown(warpBadge); markWarpRulesFailed(); } }
  finally { checkWarpStatus._pending = Math.max(0, (checkWarpStatus._pending || 1) - 1); }
}

if (btnToggleWarp) {
  btnToggleWarp.addEventListener('click', async () => {
    if (btnToggleWarp.disabled) return;
    // 按卡片显示的状态发送明确的 enable / disable（2026-11-13 修，同协议开关）；开关要等状态查询
    // 成功才显示，旧页面一加载就显示「切换中...」且可点，查询失败时点下去是盲翻。
    const action = btnToggleWarp.classList.contains('on') ? 'disable' : 'enable';
    const prevText = btnToggleWarp.textContent;
    btnToggleWarp.disabled = true;
    btnToggleWarp.textContent = '切换中...';
    try {
      const res = await fetch(location.pathname + 'manage-warp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        alert('登录已过期，请刷新页面重新登录');
        return;
      }
      const json = await res.json().catch(() => null);
      if (!res.ok || !json || !json.ok) {
        alert((json && json.error) || ('切换失败 (HTTP ' + res.status + ')'));
      } else if (json.applying && typeof waitForEgressApply === 'function') {
        try {
          await waitForEgressApply();
        } catch (waitErr) {
          alert('配置应用未成功：' + ((waitErr && waitErr.message) || waitErr));
        }
      }
    } catch (e) {
      alert('操作失败: ' + e.message);
    } finally {
      try {
        await checkWarpStatus();
      } catch (_) {
      } finally {
        if (btnToggleWarp.textContent === '切换中...') btnToggleWarp.textContent = prevText;
        btnToggleWarp.disabled = false;
      }
    }
  });
}

if (btnInstallWarp) {
  btnInstallWarp.addEventListener('click', async () => {
    if (btnInstallWarp.disabled) return;
    if (btnInstallWarp._confirming) return;
    btnInstallWarp._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '部署 Cloudflare WARP',
        text: '确定要在服务器上一键部署 Cloudflare WARP 本地出口吗？将自动安装 wgcf + wireproxy，并启用 127.0.0.1:19898 的 socks5 出口。',
        icon: '☁️',
        confirmText: '开始部署'
      });
    } finally {
      btnInstallWarp._confirming = false;
    }
    if (!confirmed || btnInstallWarp.disabled) return;
    btnInstallWarp.disabled = true;
    const origText = btnInstallWarp.textContent;
    let installedOk = false;
    btnInstallWarp.textContent = '⏳ 正在安装 WARP (耗时约 30 秒)...';
    try {
      const res = await fetch(location.pathname + 'install-warp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        showToast('登录已过期，请刷新页面重新登录', 'error');
        return;
      }
      // 失败回包按 JSON 读出原因（2026-11-12 修）：旧实现把整段响应原文拼进提示，用户看到的是
      // {"ok": false, "error": ...} 一串；会话过期或反代回 502 时是整页 HTML。
      const json = await res.json().catch(() => null);
      if (res.ok && json && json.ok) {
        installedOk = true;
        showToast(json.message || 'Cloudflare WARP 安装成功！服务已自动就绪。', 'success');
        await checkWarpStatus();
      } else {
        showToast((json && json.error) || ('安装失败（HTTP ' + res.status + '），请检查网络'), 'error');
      }
    } catch (e) {
      showToast('安装请求异常: ' + e.message, 'error');
    } finally {
      btnInstallWarp.disabled = false;
      if (!installedOk) btnInstallWarp.textContent = origText;
    }
  });
}

if (formAddWarpRule) {
  formAddWarpRule.addEventListener('submit', (e) => {
    e.preventDefault();
    if (inputWarpDomain) addWarpRule(inputWarpDomain.value.trim());
  });
}

document.querySelectorAll('.preset-rule').forEach(el => {
  el.addEventListener('click', () => {
    const dom = el.getAttribute('data-domain');
    if (dom) addWarpRule(dom);
  });
});

if (btnResetWarpRules) {
  btnResetWarpRules.addEventListener('click', async () => {
    if (btnResetWarpRules.disabled) return;
    if (typeof warpRuleBusy !== 'undefined' && warpRuleBusy) return;
    if (btnResetWarpRules._confirming) return;
    btnResetWarpRules._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '重置分流规则',
        text: '确定重置为系统默认推荐的 AI 域名规则列表吗？手动添加的 WARP 分流域名会被清掉，走其它出站的规则不受影响。',
        icon: '♻️',
        confirmText: '重置',
        isDanger: true
      });
    } finally {
      btnResetWarpRules._confirming = false;
    }
    if (!confirmed || btnResetWarpRules.disabled) return;
    if (typeof warpRuleBusy !== 'undefined' && warpRuleBusy) return;
    if (typeof warpRuleBusy !== 'undefined') warpRuleBusy = true;
    btnResetWarpRules.disabled = true;
    try {
      const res = await fetch(location.pathname + 'manage-warp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=reset_rules'
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        throw new Error('登录已过期，请刷新页面重新登录');
      }
      // 失败要说出来（2026-11-12 修）：旧实现只处理成功，保存 / 应用失败回 ok:false 时
      // 点了「重置」毫无反应；也没刷新状态，WARP 生效中仍显示「N 个已配置」。
      const json = await res.json().catch(() => ({}));
      if (!res.ok || !json || !json.ok) throw new Error((json && json.error) || ('HTTP ' + res.status));
      if (Array.isArray(json.rules)) renderWarpRules(json.rules);
      if (json.applying && typeof waitForEgressApply === 'function') {
        try {
          await waitForEgressApply();
        } catch (waitErr) {
          alert('配置应用未成功：' + ((waitErr && waitErr.message) || waitErr));
        }
      }
      await checkWarpStatus();
    } catch (e) {
      alert('重置失败: ' + e.message);
    } finally {
      if (typeof warpRuleBusy !== 'undefined') warpRuleBusy = false;
      btnResetWarpRules.disabled = false;
    }
  });
}

checkWarpStatus();
// 后台轮询只在对应页面可见时进行（2026-11-12 修）：旧实现不论停在哪一页，WARP 状态每 10 秒、
// 网速每 2 秒各请求一次。/warp-status 每次都要 systemctl show、把出站配置重渲染一遍比对，
// 30 秒一次还要经 WARP 探测出口；/traffic-speed 在 data_lock 内给每个用户算用量摘要，会拖慢鉴权。
setInterval(() => {
  if (!document.hidden && !portalSessionExpired && !checkWarpStatus._pending && panelVisible('proxies', 'warp')) checkWarpStatus();
}, 10000);

// ============================================================================
// 自定义出站（Custom Outbounds）
// ============================================================================
// 🔴 CSP 的 script-src 只有哈希白名单、没有 'unsafe-inline'，
//    所以任何 onclick="..." 内联事件都会被浏览器丢弃（表现为"按钮点了没反应"）。
//    全部交互统一用 data-* 属性 + 事件委托。
const obEls = {
  formCard: document.getElementById('ob-form-card'),
  quick: document.getElementById('ob-quick'),
  quickBox: document.getElementById('ob-quick-box'),
  quickHint: document.getElementById('ob-quick-hint'),
  nameHint: document.getElementById('ob-name-hint'),
  btnTest: document.getElementById('btn-ob-test'),
  btnClose: document.getElementById('btn-ob-close'),
  btnEye: document.getElementById('btn-ob-pass-eye'),
  status: document.getElementById('ob-status'),
  btnNew: document.getElementById('btn-ob-new'),
  rulesCard: document.getElementById('ob-rules-card'),
  modeNote: document.getElementById('ob-mode-note'),
  btnRules: document.getElementById('btn-ob-mode-rules'),
  btnGlobal: document.getElementById('btn-ob-mode-global'),
  ip: document.getElementById('ob-outbound-ip'),
  ipNote: document.getElementById('ob-outbound-ip-note'),
  probeKind: document.getElementById('ob-probe-kind'),
  probeAddr: document.getElementById('ob-probe-addr'),
  btnProbe: document.getElementById('btn-ob-probe'),
  list: document.getElementById('ob-list'),
  count: document.getElementById('ob-count'),
  formTitle: document.getElementById('ob-form-title'),
  name: document.getElementById('ob-name'),
  type: document.getElementById('ob-type'),
  typeHint: document.getElementById('ob-type-hint'),
  blockSocks: document.getElementById('ob-block-socks5'),
  blockHttp: document.getElementById('ob-block-http'),
  socksAddr: document.getElementById('ob-socks-addr'),
  socksUser: document.getElementById('ob-socks-user'),
  socksPass: document.getElementById('ob-socks-pass'),
  httpUrl: document.getElementById('ob-http-url'),
  httpInsecure: document.getElementById('ob-http-insecure'),
  directMode: document.getElementById('ob-direct-mode'),
  blockDirect: document.getElementById('ob-block-direct'),
  btnSave: document.getElementById('btn-ob-save'),
  btnCancel: document.getElementById('btn-ob-cancel'),
  msg: document.getElementById('ob-form-msg'),
  ruleDomain: document.getElementById('ob-rule-domain'),
  ruleOutbound: document.getElementById('ob-rule-outbound'),
  btnRuleAdd: document.getElementById('btn-ob-rule-add'),
  rulesList: document.getElementById('ob-rules-list'),
  rulesCount: document.getElementById('ob-rules-count'),
};

const OB_TYPE_LABEL = {
  socks5: { label: 'SOCKS5', cls: 'ob-type-socks5', hint: '填 host:port，如 1.2.3.4:1080（暂不支持 IPv6 地址）' },
  http: { label: 'HTTP/HTTPS', cls: 'ob-type-http', hint: '填完整地址，如 http://1.2.3.4:8080' },
  direct: { label: '直连', cls: 'ob-type-direct', hint: '走服务器本机网络，可设置 IPv4/IPv6 地址族（一般用于分流规则里的例外）' },
};

// 对代理链接或地址中内嵌的认证凭据进行脱敏，确保页面文档节点与可见输入框绝不暴露明文密码
function obMaskProxyUrl(raw) {
  const s = String(raw == null ? '' : raw);
  if (!s) return '';
  const mAuth = /^(https?:\/\/)([^/\s]+)@(\[[0-9a-fA-F:]+\](?::[0-9]+)?|[^/\s@?#]+)([\s\S]*)$/i.exec(s);
  if (mAuth) {
    const userinfo = mAuth[2];
    const hostPart = mAuth[3];
    const colon = userinfo.indexOf(':');
    const maskedAuth = colon >= 0
      ? (userinfo.slice(0, colon) ? userinfo.slice(0, colon) + ':******@' : '******@')
      : '******@';
    return mAuth[1] + maskedAuth + hostPart + mAuth[4];
  }
  if (/^https?:\/\//i.test(s)) return s;
  const atPlain = s.lastIndexOf('@');
  if (atPlain >= 0) {
    const userinfo = s.slice(0, atPlain);
    const hostPart = s.slice(atPlain + 1);
    const colon = userinfo.indexOf(':');
    const maskedAuth = colon >= 0
      ? (userinfo.slice(0, colon) ? userinfo.slice(0, colon) + ':******@' : '******@')
      : '******@';
    return maskedAuth + hostPart;
  }
  return s;
}

// 🔴 密码绝不显示在列表里（门户有被截图的风险），只显示"已设置"或脱敏掩码
function obMetaOf(o) {
  if (!o || typeof o !== 'object') return '';
  if (o.type === 'socks5') {
    let s = obMaskProxyUrl(o.addr || '');
    if (o.username) s += ' · 认证 ' + o.username + ':******';
    else if (o.has_password || o.password) s += ' · 密码已设置';
    return s;
  }
  if (o.type === 'http') return obMaskProxyUrl(o.url || '') + (o.insecure ? ' · 跳过证书校验' : '');
  return '服务器本地网络直连' + (o.mode && o.mode !== 'auto' ? ' (mode:' + o.mode + ')' : '');
}

function obEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function renderOutboundList(outs) {
  if (!obEls.list) return;
  const list = Array.isArray(outs) ? outs.filter(o => o && typeof o === 'object') : [];
  if (obEls.count) obEls.count.textContent = list.length + ' 个';
  if (!list.length) {
    obEls.list.innerHTML = '<span class="ob-empty">还没有自定义出站。'
      + '点右上角「＋ 新增出站」添加一个 SOCKS5 / HTTP 代理，再切到「全局出口」即可让所有流量走它。</span>';
    return;
  }
  const maskDisplay = (val) => {
    if (typeof obMaskProxyUrl === 'function') return obMaskProxyUrl(val);
    const s = String(val == null ? '' : val);
    return s.replace(/^(https?:\/\/)[^/?#]*@/i, '$1******@').replace(/^[^/?#@]*@/, '******@');
  };
  obEls.list.innerHTML = list.map((o, idx) => {
    const t = OB_TYPE_LABEL[o.type] || { label: o.type, cls: '' };
    // 绝不把含明文密码的地址写入文档属性；列表测出口改传出站名由服务端读取凭据探测
    const displayAddr = (o.type === 'socks5')
      ? maskDisplay(o.addr || '')
      : (o.type === 'http' ? maskDisplay(o.url || '') : '');
    return '<div class="ob-item">'
      + '<div class="ob-item-main">'
      + '<div class="ob-item-name">' + obEsc(o.name)
      + '<span class="ob-item-type ' + obEsc(t.cls) + '">' + obEsc(t.label) + '</span>'
      + (idx === 0 ? '<span class="ob-item-first" title="全局出口模式下所有流量走这个出站">全局出口</span>' : '')
      + '</div>'
      + '<div class="ob-item-meta">' + obEsc(obMetaOf(o)) + '</div></div>'
      + '<div class="ob-item-actions">'
      + '<button class="ob-mini-btn" data-ob-test="' + obEsc(o.name) + '" data-ob-kind="' + obEsc(o.type)
      + '" data-ob-display="' + obEsc(displayAddr) + '" data-ob-insecure="' + (o.insecure ? 'true' : 'false')
      + '">测出口</button>'
      + '<button class="ob-mini-btn" data-ob-edit="' + obEsc(o.name) + '">编辑</button>'
      + '<button class="ob-mini-btn danger" data-ob-del="' + obEsc(o.name) + '">删除</button>'
      + '</div></div>';
  }).join('');
}

function renderOutboundRules(rules, outs, builtin) {
  if (!obEls.rulesList) return;
  const norm = [];
  (Array.isArray(rules) ? rules : []).forEach(r => {
    if (r == null) return;
    if (typeof r === 'object') {
      const dom = typeof r.domain === 'string' ? r.domain.trim() : '';
      if (!dom) return;
      norm.push({ domain: dom, outbound: r.outbound || 'warp_socks' });
    } else {
      const dom = String(r).trim();
      if (!dom) return;
      norm.push({ domain: dom, outbound: 'warp_socks' });
    }
  });
  if (obEls.rulesCount) obEls.rulesCount.textContent = norm.length + ' 条';

  const safeOuts = Array.isArray(outs) ? outs.filter(o => o && typeof o === 'object') : [];
  const safeBuiltin = Array.isArray(builtin) ? builtin : [];
  const customNames = new Set(safeOuts.map(o => o.name).filter(Boolean));
  const builtinTypes = { warp_socks: 'socks5', direct_ipv4: 'direct', warp: 'socks5' };
  const configured = safeBuiltin.filter(name => typeof name === 'string' && name && !customNames.has(name))
    .map(name => ({ name: name, type: builtinTypes[name] || '' }));
  const all = configured.concat([{ name: 'direct', type: 'direct' }, { name: 'reject', type: '' }], safeOuts);
  const seen = new Set(); const uniq = [];
  all.forEach(o => { if (o && o.name && !seen.has(o.name)) { seen.add(o.name); uniq.push(o); } });

  if (obEls.ruleOutbound) {
    const cur = obEls.ruleOutbound.value;
    obEls.ruleOutbound.innerHTML = uniq.map(o => {
      const t = OB_TYPE_LABEL[o.type];
      return '<option value="' + obEsc(o.name) + '">' + obEsc(o.name)
        + (t ? ' (' + obEsc(t.label) + ')' : '') + '</option>';
    }).join('');
    if (cur && uniq.some(o => o.name === cur)) {
      obEls.ruleOutbound.value = cur;
    } else if (uniq.length > 0) {
      obEls.ruleOutbound.value = uniq[0].name;
    } else {
      obEls.ruleOutbound.value = '';
    }
  }

  if (!norm.length) {
    obEls.rulesList.innerHTML = '<span class="ob-empty">暂无分流规则。'
      + '添加后该域名走指定出站，其余流量不受影响。</span>';
    return;
  }
  obEls.rulesList.innerHTML = norm.map(r => {
    return '<span class="ob-rule-item">'
      + '<span class="ob-rule-domain">' + obEsc(r.domain) + '</span>'
      + '<span class="ob-rule-target">' + obEsc(r.outbound) + '</span>'
      + '<a href="javascript:void(0)" class="ob-rule-del" data-rule-del="'
      + obEsc(r.domain) + '" title="移除">×</a></span>';
  }).join('');
}

function obSetModeUI(mode) {
  const isGlobal = mode === 'global';
  if (obEls.rulesCard) obEls.rulesCard.classList.toggle('inactive', isGlobal);
  if (obEls.btnGlobal) obEls.btnGlobal.classList.toggle('active', isGlobal);
  if (obEls.btnRules) obEls.btnRules.classList.toggle('active', !isGlobal);
  if (obEls.modeNote) {
    obEls.modeNote.classList.toggle('global', isGlobal);
    obEls.modeNote.textContent = isGlobal
      ? '全局模式：客户端访问任何网站都从列表里第一个出站出去。列表顺序即优先级。'
      : '按域名分流：名单内域名走指定出站，其余走直连（影响面可控，建议先用这个）。';
  }
}

function obTypeSwitch() {
  const t = obEls.type ? obEls.type.value : 'socks5';
  if (obEls.blockSocks) obEls.blockSocks.hidden = (t !== 'socks5');
  if (obEls.blockHttp) obEls.blockHttp.hidden = (t !== 'http');
  if (obEls.blockDirect) obEls.blockDirect.hidden = (t !== 'direct');
  document.querySelectorAll('[data-ob-type]').forEach(b => {
    const on = b.dataset.obType === t;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
  });
  if (obEls.typeHint) {
    const meta = OB_TYPE_LABEL[t];
    if (meta) obEls.typeHint.textContent = meta.hint;
  }
}

// 表单展开时消息写在表单里（贴着出错的字段）；收起时写在标题栏下的状态行，
// 否则「保存成功」「模式切换中」会写进看不见的表单。
function obMsg(text, kind) {
  const formOpen = obEls.formCard && !obEls.formCard.hidden;
  [obEls.msg, obEls.status].forEach(el => {
    if (!el) return;
    const target = (el === obEls.msg) === !!formOpen;
    el.textContent = target ? (text || '') : '';
    el.className = (el === obEls.msg ? 'ob-form-msg ' : 'ob-form-msg ob-status ') + (target ? (kind || '') : '');
  });
}

// 🔴 端点走<prefix>manage-outbounds（网页会话认证），不是 /api/v1/。
//    出站配置能改流量出口，属管理操作，不能仅凭 api_key 就能动。
async function waitForEgressApply() {
  const deadline = Date.now() + 45000;
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) {
    throw new Error('登录已失效，请重新登录');
  }
  while (Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 500));
    if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) {
      throw new Error('登录已失效，请重新登录');
    }
    let json;
    try {
      const res = await fetch(location.pathname + 'outbounds/list', {credentials:'same-origin'});
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        throw new Error('登录已失效，请重新登录');
      }
      if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) {
        throw new Error('登录已失效，请重新登录');
      }
      if (!res.ok) continue;
      json = await res.json();
      if (!json || typeof json !== 'object') continue;
    } catch (err) {
      if (String(err && err.message).includes('登录已失效')) throw err;
      continue;
    }
    if (!json.applying) {
      if (!json.applied) throw new Error(json.apply_error || '配置尚未成功加载');
      return json;
    }
  }
  throw new Error('配置状态暂未确认，请刷新查看；不要重复提交同一操作');
}

async function obApi(action, params) {
  const p = Object.assign({ action: action }, params || {});
  const body = new URLSearchParams(p).toString();
  const res = await fetch(location.pathname + 'manage-outbounds', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body,
  });
  if (res.status === 401) {
    if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
    throw new Error('登录已失效，请刷新页面重新登录');
  }
  let json = {};
  try {
    const parsed = await res.json();
    if (parsed && typeof parsed === 'object') json = parsed;
  } catch (_) {}
  if (!res.ok || !json.ok) throw new Error(json.error || ('请求失败 HTTP ' + res.status));
  if (json.applying) json = Object.assign(json, await waitForEgressApply());
  return json;
}

let OB_STATE = { mode: 'rules', outbounds: [], rules: [], builtin: [] };

async function loadOutbounds() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!obEls.list) return;
  const seq = (loadOutbounds._seq = (loadOutbounds._seq || 0) + 1);
  let failure = '';
  try {
    const res = await fetch(location.pathname + 'outbounds/list',
      { credentials: 'same-origin' });
    if (seq !== loadOutbounds._seq) return;
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      failure = '登录已过期，请刷新页面重新登录';
      return;
    }
    if (!res.ok) { failure = 'HTTP ' + res.status; return; }
    const json = await res.json();
    if (seq !== loadOutbounds._seq) return;
    if (!json || !json.ok) { failure = (json && json.error) || '服务器返回失败'; return; }
    OB_STATE = {
      mode: json.mode || 'rules',
      outbounds: Array.isArray(json.outbounds) ? json.outbounds.filter(o => o && typeof o === 'object') : [],
      rules: Array.isArray(json.rules) ? json.rules.filter(r => r && typeof r === 'object') : [],
      builtin: Array.isArray(json.builtin) ? json.builtin.map(b => typeof b === 'string' ? b.trim() : (b && typeof b === 'object' && typeof b.name === 'string' ? b.name.trim() : '')).filter(Boolean) : [],
    };
    obSetModeUI(OB_STATE.mode);
    renderOutboundList(OB_STATE.outbounds);
    renderOutboundRules(OB_STATE.rules, OB_STATE.outbounds, OB_STATE.builtin);
    if (json.apply_error && !json.applying && !json.applied) obMsg(json.apply_error, 'err');
  } catch (e) {
    if (seq !== loadOutbounds._seq) return;
    failure = (e && e.message) || '网络异常';
  } finally {
    if (failure && seq === loadOutbounds._seq) {
      const text = '出站配置加载失败（' + failure + '），请刷新页面重试';
      [obEls.modeNote, obEls.list, obEls.rulesList].forEach(el => markLoadFailed(el, text));
    }
  }
}

async function probeOutbound(kind, addr, insecure = false, outboundName = '') {
  if (!obEls.ip) return;
  const savedName = typeof outboundName === 'string' ? outboundName.trim() : '';
  // 代理地址没填且未指定已保存出站名就不发请求（2026-11-13 修）：旧实现照发，换回一行英文报错。
  if (!savedName && (kind === 'socks5' || kind === 'http') && !addr) {
    obEls.ip.textContent = '未探测';
    if (obEls.ipNote) obEls.ipNote.textContent = '请先填写要探测的代理地址';
    if (obEls.probeAddr && typeof obEls.probeAddr.focus === 'function') obEls.probeAddr.focus();
    return;
  }
  const seq = (probeOutbound._seq = (probeOutbound._seq || 0) + 1);
  obEls.ip.textContent = '探测中...';
  if (obEls.ipNote) obEls.ipNote.textContent = '只检测所选出站端点的可达性，不代表已配置分流规则的实际出口';
  try {
    const params = savedName
      ? { outbound_name: savedName, kind: kind || 'direct', insecure: insecure ? 'true' : '' }
      : { kind: kind || 'direct', addr: addr || '', insecure: insecure ? 'true' : '' };
    const body = new URLSearchParams(params);
    const res = await fetch(location.pathname + 'outbounds/probe', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== probeOutbound._seq) return;
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      throw new Error('登录已失效，请刷新页面重新登录');
    }
    if (res.ok === false || !json || !json.ok) {
      throw new Error((json && json.error) || ('探测失败（HTTP ' + res.status + '）'));
    }
    const probedIp = (typeof json.ip === 'string') ? json.ip.trim() : '';
    if (probedIp) {
      obEls.ip.textContent = probedIp;
      if (obEls.ipNote) obEls.ipNote.textContent = '探测地址：' + probedIp + '；客户端实际出口仍取决于当前模式与分流规则';
    } else {
      obEls.ip.textContent = '探测失败';
      if (obEls.ipNote) {
        obEls.ipNote.textContent = (kind === 'direct' || kind === 'warp')
          ? '本机无法访问 ipify —— 请检查出站网络连通性'
          : '该出站无法连通 —— 请检查地址、端口与认证信息';
      }
    }
  } catch (e) {
    if (seq !== probeOutbound._seq) return;
    obEls.ip.textContent = '探测失败';
    if (obEls.ipNote) obEls.ipNote.textContent = String((e && e.message) || e);
  }
}

function obResetForm() {
  if (obEls.name) obEls.name.value = '';
  if (obEls.socksAddr) obEls.socksAddr.value = '';
  if (obEls.socksUser) obEls.socksUser.value = '';
  if (obEls.socksPass) {
    obEls.socksPass.value = '';
    obEls.socksPass.placeholder = '选填';
  }
  if (obEls.httpUrl) obEls.httpUrl.value = '';
  if (obEls.httpInsecure) obEls.httpInsecure.checked = false;
  if (obEls.directMode) obEls.directMode.value = 'auto';
  if (obEls.formTitle) obEls.formTitle.textContent = '➕ 新增出站';
  if (obEls.formCard) obEls.formCard.hidden = true;
  if (obEls.type) obEls.type.value = 'socks5';
  if (obEls.quick) obEls.quick.value = '';
  if (obEls.quickBox) { obEls.quickBox.hidden = false; obEls.quickBox.className = 'ob-field ob-quick'; }
  if (obEls.quickHint) obEls.quickHint.textContent = OB_QUICK_HINT;
  obNameLock(false);
  obNameAuto = true;
  obShowPass(false);
  obMsg('');
  obTypeSwitch();
}

// ---- 新增出站：快速填写 / 自动命名 / 测连通（2026-10-31）----
const OB_QUICK_HINT = '支持 socks5:// · socks:// · http(s):// 链接，以及代理商常见的 host:port:user:pass 格式';
let obNameAuto = true;   // 用户没手动改过名称时，随地址自动生成

function obNameLock(locked) {
  if (!obEls.name) return;
  obEls.name.readOnly = !!locked;
  if (obEls.nameHint) {
    obEls.nameHint.textContent = locked
      ? '编辑时不能改名；要换名称请删除后重新添加'
      : '字母、数字与下划线，不能以数字开头；分流规则里用它来指定出站';
  }
}

function obShowPass(show) {
  if (!obEls.socksPass || !obEls.btnEye) return;
  obEls.socksPass.type = show ? 'text' : 'password';
  obEls.btnEye.textContent = show ? '隐藏' : '显示';
  obEls.btnEye.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
}

function obDecode(s) {
  try { return decodeURIComponent(s || ''); } catch (e) { return s || ''; }
}

// 识别常见代理写法（兼容 IPv6 字面量与严格端口范围 1-65535）；认不出返回 null。只解析、不发请求。
function obParseLink(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  const okPort = (p) => {
    const n = Number(p);
    return /^[1-9]\d{0,4}$/.test(p) && n >= 1 && n <= 65535;
  };
  let m = s.match(/^(?:socks5h?|socks):\/\/(?:([^:@\/\s]*)(?::([^@\/\s]*))?@)?(\[[0-9a-fA-F:]+\]|[^\/:@\s[\]]+):(\d{1,5})\/?(?:[?#].*)?$/i);
  if (m && okPort(m[4])) {
    const host = m[3].replace(/^\[|\]$/g, '');
    return { type: 'socks5', host: host, addr: m[3] + ':' + m[4], user: obDecode(m[1]), pass: obDecode(m[2]) };
  }
  m = s.match(/^https?:\/\/(?:[^@\/\s]*@)?(\[[0-9a-fA-F:]+\]|[^\/:@\s[\]]+)(?::(\d{1,5}))?\/?$/i);
  if (m && (!m[2] || okPort(m[2]))) {
    const host = m[1].replace(/^\[|\]$/g, '');
    return { type: 'http', host: host, url: s.replace(/\/$/, '') };
  }
  m = s.match(/^([^\s:@\/[\]]+):(\d{1,5}):([^\s:]+):(\S+)$/);         // host:port:user:pass
  if (m && okPort(m[2])) return { type: 'socks5', host: m[1], addr: m[1] + ':' + m[2], user: m[3], pass: m[4] };
  m = s.match(/^([^\s:@\/]+):([^\s:@]+)@(\[[0-9a-fA-F:]+\]|[^\s:@\/[\]]+):(\d{1,5})$/);   // user:pass@host:port
  if (m && okPort(m[4])) {
    const host = m[3].replace(/^\[|\]$/g, '');
    return { type: 'socks5', host: host, addr: m[3] + ':' + m[4], user: m[1], pass: m[2] };
  }
  m = s.match(/^(\[[0-9a-fA-F:]+\]|[^\s:@\/[\]]+):(\d{1,5})$/);       // host:port 或 [ipv6]:port
  if (m && okPort(m[2])) {
    const host = m[1].replace(/^\[|\]$/g, '');
    return { type: 'socks5', host: host, addr: s, user: '', pass: '' };
  }
  return null;
}

function obSuggestName(type, host) {
  let base = (type === 'http' ? 'http_' : 'socks_') + String(host || '').toLowerCase().replace(/[^a-z0-9]+/g, '_');
  base = base.replace(/_+$/, '').slice(0, 32);
  const taken = new Set(Array.from(document.querySelectorAll('[data-ob-edit]')).map(b => b.dataset.obEdit));
  let name = base, n = 2;
  while (taken.has(name)) {
    const suffix = '_' + (n++);
    name = base.slice(0, Math.max(1, 32 - suffix.length)) + suffix;
  }
  return name;
}

function obAutoName() {
  if (!obNameAuto || !obEls.name || obEls.name.readOnly) return;
  const t = obEls.type ? obEls.type.value : 'socks5';
  let host = '';
  if (t === 'socks5' && obEls.socksAddr) host = obEls.socksAddr.value.trim().replace(/:\d+$/, '');
  else if (t === 'http' && obEls.httpUrl) {
    const m = obEls.httpUrl.value.trim().match(/^https?:\/\/(?:[^@\/\s]*@)?(\[[0-9a-fA-F:]+\]|[^\/:@\s]+)/i);
    host = m ? m[1] : '';
  }
  obEls.name.value = t === 'direct' ? 'direct_local' : (host ? obSuggestName(t, host) : '');
}

function obApplyQuick() {
  if (!obEls.quick) return;
  const raw = obEls.quick.value;
  const r = obParseLink(raw);
  if (!raw.trim()) {
    if (obEls.quickBox && !obEls.quickBox.hidden) {
      obEls.quickBox.className = 'ob-field ob-quick';
      if (obEls.quickHint) obEls.quickHint.textContent = OB_QUICK_HINT;
    }
    return;
  }
  if (!r) {
    // 清掉上一次识别出的凭据，防止用户换成无效链接后误保存旧代理。
    if (obEls.type) obEls.type.value = 'socks5';
    if (obEls.socksAddr) obEls.socksAddr.value = '';
    if (obEls.socksUser) obEls.socksUser.value = '';
    if (obEls.socksPass) {
    obEls.socksPass.value = '';
    obEls.socksPass.placeholder = '选填';
  }
    if (obEls.httpUrl) obEls.httpUrl.value = '';
    if (obEls.httpInsecure) obEls.httpInsecure.checked = false;
    obTypeSwitch();
    obAutoName();
    if (obEls.quickBox) obEls.quickBox.className = 'ob-field ob-quick err';
    if (obEls.quickHint) obEls.quickHint.textContent = '没认出这个格式，请直接在下方逐项填写';
    return;
  }
  if (obEls.type) obEls.type.value = r.type;
  if (r.type === 'socks5') {
    if (obEls.socksAddr) obEls.socksAddr.value = r.addr;
    if (obEls.socksUser) obEls.socksUser.value = r.user || '';
    if (obEls.socksPass) obEls.socksPass.value = r.pass || '';
  } else {
    if (obEls.httpUrl) obEls.httpUrl.value = r.url;
  }
  obTypeSwitch();
  obAutoName();
  if (obEls.quickBox) obEls.quickBox.className = 'ob-field ob-quick ok';
  if (obEls.quickHint) obEls.quickHint.textContent = '✓ 已识别为 ' + (r.type === 'http' ? 'HTTP 代理' : 'SOCKS5 代理')
    + (r.user ? '（带认证）' : '') + '，可点「测试连通」确认后再保存';
}

// 用表单当前填写的参数探测出口 IP —— 不保存、不改配置。
async function obTestForm() {
  if (obEls.btnTest && obEls.btnTest.disabled) return;
  const t = obEls.type ? obEls.type.value : 'socks5';
  let kind = t, addr = '', socksUser = '', socksPass = '';
  if (t === 'socks5') {
    const a = obEls.socksAddr ? obEls.socksAddr.value.trim() : '';
    const am = a.match(/^(?:\[[0-9a-fA-F:]+\]|[^\s:[\]]+):([1-9]\d{0,4})$/);
    const port = am ? Number(am[1]) : 0;
    if (!am || port < 1 || port > 65535) { obMsg('SOCKS5 地址格式应为 host:port（端口 1-65535，不含前导零）', 'err'); return; }
    socksUser = obEls.socksUser ? obEls.socksUser.value.trim() : '';
    socksPass = obEls.socksPass ? obEls.socksPass.value.trim() : '';
    addr = a;
  } else if (t === 'http') {
    addr = obEls.httpUrl ? obEls.httpUrl.value.trim() : '';
    if (!/^https?:\/\/\S+$/i.test(addr)) { obMsg('HTTP 代理地址应以 http:// 或 https:// 开头', 'err'); return; }
  } else {
    kind = 'direct';
  }
  if (obEls.btnTest) obEls.btnTest.disabled = true;
  obMsg('测试中...', '');
  try {
    const params = { kind: kind, addr: addr,
      insecure: (kind === 'http' && obEls.httpInsecure && obEls.httpInsecure.checked) ? 'true' : '' };
    if (kind === 'socks5' && (socksUser || socksPass)) {
      params.username = socksUser;
      params.password = socksPass;
    }
    const body = new URLSearchParams(params);
    const res = await fetch(location.pathname + 'outbounds/probe', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      throw new Error('登录已失效，请刷新页面重新登录');
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (res.ok === false || !json || !json.ok) {
      throw new Error((json && json.error) || ('测试失败（HTTP ' + res.status + '）'));
    }
    const probedIp = (typeof json.ip === 'string') ? json.ip.trim() : '';
    if (probedIp) obMsg('✓ 连通，出口 IP：' + probedIp, 'ok');
    else obMsg('✗ 连不通：请检查地址、端口与认证信息', 'err');
  } catch (e) {
    obMsg('测试失败：' + (e && e.message ? e.message : e), 'err');
  } finally {
    if (obEls.btnTest) obEls.btnTest.disabled = false;
  }
}

document.querySelectorAll('[data-ob-type]').forEach(b => {
  b.addEventListener('click', () => {
    if (obEls.type) obEls.type.value = b.dataset.obType;
    obTypeSwitch();
    obAutoName();
  });
});
if (obEls.quick) {
  obEls.quick.addEventListener('input', obApplyQuick);
  obEls.quick.addEventListener('paste', () => setTimeout(obApplyQuick, 0));
}
[obEls.socksAddr, obEls.httpUrl].forEach(el => { if (el) el.addEventListener('input', obAutoName); });
if (obEls.name) obEls.name.addEventListener('input', () => { obNameAuto = !obEls.name.value.trim(); });
if (obEls.btnEye) obEls.btnEye.addEventListener('click', () => { if (obEls.socksPass) obShowPass(obEls.socksPass.type === 'password'); });
if (obEls.btnTest) obEls.btnTest.addEventListener('click', obTestForm);
if (obEls.btnClose) obEls.btnClose.addEventListener('click', () => obResetForm());
if (obEls.formCard) {
  // 表单里按回车 = 保存（快速填写框除外：回车只是确认识别）。
  obEls.formCard.addEventListener('keydown', e => {
    if (e.key !== 'Enter' || e.isComposing || e.target === obEls.quick || e.target.tagName !== 'INPUT') return;
    e.preventDefault();
    if (obEls.btnSave && !obEls.btnSave.disabled) obEls.btnSave.click();
  });
}

// 表单默认收起：点「新增」或「编辑」才展开，并滚到可见处。
function obOpenForm() {
  if (!obEls.formCard) return;
  obEls.formCard.hidden = false;
  obEls.formCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  const first = (obEls.quickBox && !obEls.quickBox.hidden) ? obEls.quick : obEls.socksAddr;
  if (first) first.focus({ preventScroll: true });
}

if (obEls.btnNew) {
  obEls.btnNew.addEventListener('click', () => { obResetForm(); obOpenForm(); });
}

function obFillForm(o) {
  if (!o) return;
  if (obEls.name) obEls.name.value = o.name;
  if (obEls.type) obEls.type.value = o.type;
  if (obEls.socksAddr) obEls.socksAddr.value = o.addr || '';
  if (obEls.socksUser) obEls.socksUser.value = o.username || '';
  if (obEls.socksPass) {
    // 编辑已保存出站时绝不回填明文密码；留空提交由服务端保留原密码。
    obEls.socksPass.value = '';
    obEls.socksPass.placeholder = (o.has_password || o.password) ? '留空保持原密码不变' : '选填';
  }
  if (obEls.httpUrl) {
    const rawUrl = o.url || '';
    obEls.httpUrl.value = (typeof obMaskProxyUrl === 'function') ? obMaskProxyUrl(rawUrl) : rawUrl;
  }
  if (obEls.httpInsecure) obEls.httpInsecure.checked = !!o.insecure;
  if (obEls.directMode) obEls.directMode.value = o.mode || 'auto';
  if (obEls.formTitle) obEls.formTitle.textContent = '✏️ 编辑出站：' + o.name;
  // 编辑时名称锁定：保存按名称覆盖，改名会变成「新增一条 + 旧的还在」。
  obNameLock(true);
  obNameAuto = false;
  if (obEls.quickBox) obEls.quickBox.hidden = true;
  obTypeSwitch();
  obOpenForm();
}

// 每次切换都要重启服务（2026-11-13 修）：请求期间两个按钮都禁用，点当前模式不发请求；全局模式下
// 所有网站都走列表里的第一个出站，它不通时所有人断网，切过去前先确认。
let obModeBusy = false;
let obMutating = false;
async function setOutboundMode(mode) {
  if (obModeBusy || (typeof obMutating !== 'undefined' && obMutating)) return;
  const label = mode === 'global' ? '全局出口' : '按域名分流';
  const target = mode === 'global' ? obEls.btnGlobal : obEls.btnRules;
  if (target && target.classList.contains('active')) {
    obMsg('当前已经是' + label, 'ok');
    return;
  }
  if (mode === 'global') {
    const confirmed = await showConfirm({
      title: '切到全局出口',
      text: '切到全局后，所有客户端访问任何网站都从出站列表里的第一个出站出去；它不通时所有人都会断网。'
        + '建议先用「按域名分流」确认出站可用。',
      icon: '🌐',
      confirmText: '切到全局',
      isDanger: true
    });
    if (!confirmed || obModeBusy) return;
    if (typeof obMutating !== 'undefined' && obMutating) return;
  }
  obModeBusy = true;
  if (typeof obMutating !== 'undefined') obMutating = true;
  [obEls.btnGlobal, obEls.btnRules].forEach(b => { if (b) b.disabled = true; });
  try {
    obMsg('切换中，正在重启服务...', '');
    const result = await obApi('mode', { mode: mode });
    mode = result.mode || mode;
    obSetModeUI(mode);
    obMsg('已切换到' + (mode === 'global' ? '全局出口' : '按域名分流') + ' ✓', 'ok');
    await loadOutbounds();
  } catch (e) {
    obMsg('切换失败：' + (e.message || e), 'err');
  } finally {
    obModeBusy = false;
    if (typeof obMutating !== 'undefined') obMutating = false;
    [obEls.btnGlobal, obEls.btnRules].forEach(b => { if (b) b.disabled = false; });
  }
}

// --- 事件绑定（全部 data-* + 委托，无内联 onclick）---
if (obEls.type) obEls.type.addEventListener('change', obTypeSwitch);
if (obEls.btnCancel) obEls.btnCancel.addEventListener('click', () => obResetForm());

if (obEls.btnSave) {
  obEls.btnSave.addEventListener('click', async () => {
    if (obEls.btnSave.disabled) return;
    if (typeof obMutating !== 'undefined' && obMutating) return;
    if (typeof obMutating !== 'undefined') obMutating = true;
    obMsg('保存中，正在重启服务生效...', '');
    obEls.btnSave.disabled = true;
    try {
      const t = obEls.type ? obEls.type.value : 'socks5';
      await obApi('save', {
        name: obEls.name ? obEls.name.value.trim() : '',
        type: t,
        addr: obEls.socksAddr ? obEls.socksAddr.value.trim() : '',
        url: obEls.httpUrl ? obEls.httpUrl.value.trim() : '',
        username: obEls.socksUser ? obEls.socksUser.value : '',
        password: obEls.socksPass ? obEls.socksPass.value : '',
        insecure: (obEls.httpInsecure && obEls.httpInsecure.checked) ? 'true' : '',
        mode: t === 'direct' && obEls.directMode ? obEls.directMode.value : '',
      });
      obResetForm();
      obMsg('已保存并生效 ✓', 'ok');
      await loadOutbounds();
    } catch (e) {
      // 🔴 失败必须原样显示原因 —— 服务可能已被回滚，用户需要知道
      obMsg('保存失败：' + (e.message || e), 'err');
    } finally {
      obEls.btnSave.disabled = false;
      if (typeof obMutating !== 'undefined') obMutating = false;
    }
  });
}

if (obEls.list) {
  obEls.list.addEventListener('click', async (e) => {
    const del = e.target.closest('[data-ob-del]');
    const edit = e.target.closest('[data-ob-edit]');
    const test = e.target.closest('[data-ob-test]');
    if (del) {
      e.preventDefault();
      const delDs = del.dataset || (del.dataset = {});
      if (del.disabled || delDs.confirming === '1' || (typeof obMutating !== 'undefined' && obMutating)) return;
      const name = del.getAttribute('data-ob-del');
      delDs.confirming = '1';
      let confirmed = false;
      try {
        confirmed = await showConfirm({
          title: '删除出站',
          text: '确认删除出站「' + name + '」？\n引用它的分流规则也会一并移除。',
          icon: '🗑️',
          confirmText: '删除',
          isDanger: true
        });
      } finally {
        delete delDs.confirming;
      }
      if (!confirmed || del.disabled) return;
      if (typeof obMutating !== 'undefined' && obMutating) return;
      if (typeof obMutating !== 'undefined') obMutating = true;
      del.disabled = true;
      try {
        await obApi('delete', { name: name });
        await loadOutbounds();
        obMsg('已删除「' + name + '」', 'ok');
      } catch (err) {
        obMsg('删除失败：' + (err.message || err), 'err');
      } finally {
        del.disabled = false;
        if (typeof obMutating !== 'undefined') obMutating = false;
      }
    } else if (edit) {
      e.preventDefault();
      const name = edit.getAttribute('data-ob-edit');
      const found = (Array.isArray(OB_STATE.outbounds) ? OB_STATE.outbounds : []).find(x => x && x.name === name);
      if (!found) return;
      obFillForm(found);
      window.scrollTo({ top: obEls.list.offsetTop - 120, behavior: 'smooth' });
    } else if (test) {
      e.preventDefault();
      if (test.disabled) return;
      const name = test.getAttribute('data-ob-test') || '';
      const kind = test.getAttribute('data-ob-kind') || 'direct';
      const displayAddr = test.getAttribute('data-ob-display') || '';
      const legacyAddr = test.getAttribute('data-ob-addr') || '';
      const insecure = test.getAttribute('data-ob-insecure') === 'true';
      const safeDisplay = displayAddr || (legacyAddr
        ? (typeof obMaskProxyUrl === 'function'
          ? obMaskProxyUrl(legacyAddr)
          : legacyAddr.replace(/^(https?:\/\/)[^/?#]*@/i, '$1******@').replace(/^[^/?#@]*@/, '******@'))
        : '');
      if (obEls.probeKind) obEls.probeKind.value = kind;
      if (obEls.probeAddr) {
        obEls.probeAddr.value = safeDisplay;
        obEls.probeAddr.hidden = (kind !== 'socks5' && kind !== 'http');
        // 记录已保存出站绑定，避免再次点工具栏「探测」按钮时把脱敏占位符当作真实密码外发
        const ds = obEls.probeAddr.dataset || (obEls.probeAddr.dataset = {});
        if (name) {
          ds.boundOutboundName = name;
          ds.boundKind = kind;
          ds.boundInsecure = insecure ? 'true' : 'false';
        } else {
          delete ds.boundOutboundName;
          delete ds.boundKind;
          delete ds.boundInsecure;
        }
      }
      test.disabled = true;
      try {
        if (name) {
          await probeOutbound(kind, '', insecure, name);
        } else {
          await probeOutbound(kind, legacyAddr, insecure);
        }
        if (obEls.ip) window.scrollTo({ top: obEls.ip.offsetTop - 200, behavior: 'smooth' });
      } finally {
        test.disabled = false;
      }
    }
  });
}

if (obEls.rulesList) {
  obEls.rulesList.addEventListener('click', async (e) => {
    const del = e.target.closest('[data-rule-del]');
    if (!del || del.disabled || (typeof obMutating !== 'undefined' && obMutating)) return;
    e.preventDefault();
    const dom = del.getAttribute('data-rule-del');
    if (typeof obMutating !== 'undefined') obMutating = true;
    del.disabled = true;
    try {
      await obApi('rule-del', { domain: dom });
      await loadOutbounds();
    } catch (err) {
      obMsg('删除规则失败：' + (err.message || err), 'err');
    } finally {
      del.disabled = false;
      if (typeof obMutating !== 'undefined') obMutating = false;
    }
  });
}

if (obEls.btnRuleAdd) {
  obEls.btnRuleAdd.addEventListener('click', async () => {
    if (obEls.btnRuleAdd.disabled || (typeof obMutating !== 'undefined' && obMutating)) return;
    const dom = obEls.ruleDomain ? obEls.ruleDomain.value.trim() : '';
    const tgt = obEls.ruleOutbound ? obEls.ruleOutbound.value : 'warp_socks';
    if (!dom) { obMsg('请填写域名', 'err'); return; }
    if (typeof obMutating !== 'undefined') obMutating = true;
    obEls.btnRuleAdd.disabled = true;
    try {
      await obApi('rule-add', { domain: dom, outbound: tgt });
      if (obEls.ruleDomain) obEls.ruleDomain.value = '';
      await loadOutbounds();
      obMsg('规则已添加 ✓', 'ok');
    } catch (e) {
      obMsg('添加规则失败：' + (e.message || e), 'err');
    } finally {
      obEls.btnRuleAdd.disabled = false;
      if (typeof obMutating !== 'undefined') obMutating = false;
    }
  });
}

if (obEls.btnRules) obEls.btnRules.addEventListener('click', () => setOutboundMode('rules'));
if (obEls.btnGlobal) obEls.btnGlobal.addEventListener('click', () => setOutboundMode('global'));

if (obEls.btnProbe) {
  obEls.btnProbe.addEventListener('click', () => {
    const kind = obEls.probeKind ? obEls.probeKind.value : 'direct';
    const addr = obEls.probeAddr ? obEls.probeAddr.value.trim() : '';
    const ds = (obEls.probeAddr && obEls.probeAddr.dataset) ? obEls.probeAddr.dataset : null;
    const boundName = (ds && typeof ds.boundOutboundName === 'string') ? ds.boundOutboundName.trim() : '';
    const boundKind = (ds && typeof ds.boundKind === 'string') ? ds.boundKind.trim() : '';
    const boundInsecure = !!(ds && ds.boundInsecure === 'true');
    if (boundName && boundKind === kind) {
      probeOutbound(kind, '', boundInsecure, boundName);
      return;
    }
    // 拦截手工编辑残留的脱敏密码占位符，防止将字面量 ****** 当作真实密码发送
    if ((kind === 'socks5' || kind === 'http') && /(?:^|\/|:)\*{6}@/.test(addr)) {
      if (obEls.ip) obEls.ip.textContent = '未探测';
      if (obEls.ipNote) obEls.ipNote.textContent = '代理地址包含脱敏密码占位符（******），请填写完整真实密码，或从下方出站列表点击「测出口」按出站名探测';
      if (obEls.probeAddr && typeof obEls.probeAddr.focus === 'function') obEls.probeAddr.focus();
      return;
    }
    probeOutbound(kind, addr, false);
  });
}
if (obEls.probeAddr && typeof obEls.probeAddr.addEventListener === 'function') {
  obEls.probeAddr.addEventListener('input', () => {
    if (obEls.probeAddr.dataset) {
      delete obEls.probeAddr.dataset.boundOutboundName;
      delete obEls.probeAddr.dataset.boundKind;
      delete obEls.probeAddr.dataset.boundInsecure;
    }
  });
}
if (obEls.probeKind) {
  obEls.probeKind.addEventListener('change', () => {
    if (!obEls.probeAddr) return;
    if (obEls.probeAddr.dataset) {
      delete obEls.probeAddr.dataset.boundOutboundName;
      delete obEls.probeAddr.dataset.boundKind;
      delete obEls.probeAddr.dataset.boundInsecure;
    }
    const k = obEls.probeKind.value;
    obEls.probeAddr.hidden = (k !== 'socks5' && k !== 'http');
    obEls.probeAddr.placeholder = (k === 'http') ? 'http://1.2.3.4:8080' : '1.2.3.4:1080';
  });
}

loadOutbounds();
probeOutbound('direct', '');
obTypeSwitch();

// VLESS-Reality 客户端与状态交互
const realityBadge = document.getElementById('reality-badge');
const btnInstallXray = document.getElementById('btn-install-xray');
const btnToggleReality = document.getElementById('btn-toggle-reality');
const realityContentBox = document.getElementById('reality-content-box');
const realityUriVal = document.getElementById('reality-uri-val');
const realityQrBox = document.getElementById('reality-qr-box');
const realitySniVal = document.getElementById('reality-sni-val');
const realityUuidVal = document.getElementById('reality-uuid-val');
const realityPubkeyVal = document.getElementById('reality-pubkey-val');
const realityFlowVal = document.getElementById('reality-flow-val');
const btnCopyRealityUri = document.getElementById('btn-copy-reality-uri');
const btnResetRealityKeys = document.getElementById('btn-reset-reality-keys');

// 只认最新一次请求（2026-11-04 修，与 VMess 卡片同一做法）：轮询回包比开关后的状态查询
// 晚到时会把卡片刷回切换之前的状态，管理员再点一次就切反了。
let realityStatusSeq = 0;
async function checkRealityStatus() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!realityBadge) return;
  const seq = ++realityStatusSeq;
  try {
    const res = await fetch(location.pathname + 'reality-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === realityStatusSeq) markStatusUnknown(realityBadge, '登录已过期，请刷新页面重新登录'); return; }
    if (!res.ok) { if (seq === realityStatusSeq) markStatusUnknown(realityBadge); return; }
    const json = await res.json();
    if (seq !== realityStatusSeq) return;
    if (!json || !json.ok) { markStatusUnknown(realityBadge, json && json.error); return; }
    const portTag = document.getElementById('reality-port-tag');
    if (portTag) portTag.textContent = 'TCP ' + (json.config?.port || '--');

    if (!json.installed) {
      realityBadge.textContent = '● 未安装 Xray 核心';
      realityBadge.style.background = '#fff1f0';
      realityBadge.style.color = '#cf3c3c';
      if (btnInstallXray) btnInstallXray.style.display = 'inline-flex';
      if (btnToggleReality) btnToggleReality.style.display = 'none';
      if (realityContentBox) realityContentBox.style.display = 'none';
      return;
    }

    if (btnInstallXray) btnInstallXray.style.display = 'none';
    if (btnToggleReality) btnToggleReality.style.display = 'inline-flex';

    if (json.active) {
      // 端口来自实际配置，不能写死 443：Reality 会自动避让到 8443 等空闲端口。
      realityBadge.textContent = '● 运行中 (TCP ' + (json.config?.port || '--') + ' 端口)';
      realityBadge.style.background = 'var(--good-bg)';
      realityBadge.style.color = 'var(--good)';
      if (btnToggleReality) btnToggleReality.textContent = '已开启 (点击关闭)';
      if (btnToggleReality) btnToggleReality.className = 'toggle-btn on';
      if (realityContentBox) realityContentBox.style.display = 'block';
    } else {
      realityBadge.textContent = '○ 已停止';
      realityBadge.style.background = '#f1efe8';
      realityBadge.style.color = '#5f5e5a';
      if (btnToggleReality) btnToggleReality.textContent = '已关闭 (点击开启)';
      if (btnToggleReality) btnToggleReality.className = 'toggle-btn off';
      if (realityContentBox) realityContentBox.style.display = 'none';
    }

    if (json.config) {
      const cfg = json.config;
      if (realityUriVal) realityUriVal.value = cfg.uri || '';
      // 没有新二维码时清空旧的（2026-11-04 修，与 VMess 一致）：重置密钥后 qrencode 超时
      // 返回空，旧二维码留在页面上，里面还是旧 pbk，扫了连不上。同时校验只渲染合法 SVG。
      if (realityQrBox) {
        const _qrRaw = (typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '';
        realityQrBox.innerHTML = (typeof renderSafeQrHtml === 'function')
          ? renderSafeQrHtml(_qrRaw, '')
          : ((_qrRaw && !/<\?(?!xml\s)/i.test(_qrRaw) && !/<\/svg>\s*\S/i.test(_qrRaw) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_qrRaw) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_qrRaw) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_qrRaw)) ? _qrRaw : '');
      }
      if (realitySniVal) realitySniVal.textContent = (cfg.sni || 'www.apple.com') + ':' + (cfg.port || 443);
      if (realityUuidVal) realityUuidVal.textContent = cfg.uuid || '-';
      if (realityPubkeyVal) realityPubkeyVal.textContent = cfg.pub_key || '-';
      if (realityFlowVal) realityFlowVal.textContent = (cfg.short_id || '') + ' · ' + (cfg.flow || 'xtls-rprx-vision');
    }
  } catch (_) { if (seq === realityStatusSeq) markStatusUnknown(realityBadge); }
}

// 协议开关按卡片显示的状态发送明确的 enable / disable（2026-11-13 修，同控制台）：toggle 由服务端翻转，
// 页面停留久了或在别处改过时，卡片写着「已关闭（点击开启）」，点下去却把协议关掉。
// 关闭前先确认：正在使用这个协议的用户会立即断开。卡片要状态查询成功才显示开关，class 一定是 on / off。
async function protocolSwitchAction(btn, name) {
  if (!btn.classList.contains('on')) return 'enable';
  const confirmed = await showConfirm({
    title: '关闭 ' + name,
    text: '关闭后，正在使用 ' + name + ' 的用户会立即断开，直到重新开启。',
    icon: '⏸️',
    confirmText: '确定关闭',
    isDanger: true
  });
  return confirmed ? 'disable' : '';
}

if (btnToggleReality) {
  btnToggleReality.addEventListener('click', async () => {
    if (btnToggleReality.disabled) return;
    const action = await protocolSwitchAction(btnToggleReality, 'Reality');
    if (!action || btnToggleReality.disabled) return;
    const prevText = btnToggleReality.textContent;
    btnToggleReality.disabled = true;
    btnToggleReality.textContent = '切换中...';
    try {
      const res = await fetch(location.pathname + 'manage-reality', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; alert('登录已过期，请刷新页面重新登录'); return; }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        alert((json && json.error) || ('切换失败（HTTP ' + res.status + '）'));
      }
      await checkRealityStatus();
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      if (btnToggleReality.textContent === '切换中...') btnToggleReality.textContent = prevText;
      btnToggleReality.disabled = false;
    }
  });
}

if (btnResetRealityKeys) {
  btnResetRealityKeys.addEventListener('click', async () => {
    if (btnResetRealityKeys.disabled) return;
    if (btnResetRealityKeys._confirming) return;
    btnResetRealityKeys._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '重新生成 Reality 密钥',
        text: '确定要重新生成 Reality 密钥对吗？用户 UUID 不变，但客户端需要重新导入订阅（公钥 pbk 会变）。',
        icon: '🔑',
        confirmText: '重新生成',
        isDanger: true
      });
    } finally {
      btnResetRealityKeys._confirming = false;
    }
    if (!confirmed || btnResetRealityKeys.disabled) return;
    // 请求期间禁用（2026-11-04 修）：连点会连续重置两次，第一次导出的订阅随即失效。
    btnResetRealityKeys.disabled = true;
    try {
      const res = await fetch(location.pathname + 'manage-reality', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=reset'
      });
      if (res.status === 401) { portalSessionExpired = true; alert('登录已过期，请刷新页面重新登录'); return; }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok !== false && json && json.ok) {
        // 用服务端的说明（2026-11-03 修）：UUID 从不变；节点停用期间新密钥要等恢复后才生效。
        alert(json.message || '密钥对已重新生成，请让客户端重新导入订阅');
        await checkRealityStatus();
      } else {
        alert((json && json.error) || ('重置失败（HTTP ' + res.status + '）'));
      }
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      btnResetRealityKeys.disabled = false;
    }
  });
}


// 复制到剪贴板：统一处理失败。
// navigator.clipboard 在非 HTTPS、权限被拒、旧浏览器下会 reject；
// 旧实现只有 .then 没有 .catch，失败时按钮毫无反应，看起来像点坏了。
// 失败时退回「选中文本」并提示手动复制（与页面通用 [data-copy] 处理器一致）。
function copyWithFeedback(text, button, doneText) {
  if (!button) return;
  const value = text == null ? '' : String(text);
  // 原文只记第一次（同用户页，2026-11-12 修）：恢复前再点一下会把「已复制 ✓」当成原文。
  const orig = button.dataset.orig || (button.dataset.orig = button.textContent);
  const ok = () => {
    button.textContent = doneText;
    clearTimeout(button._restoreTimer);
    button._restoreTimer = setTimeout(() => { button.textContent = orig; }, 1500);
  };
  const fallback = () => {
    const ta = document.createElement('textarea');
    ta.value = value;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    let copied = false;
    document.body.appendChild(ta);
    try {
      ta.select();
      copied = document.execCommand('copy');
    } catch (_) {
      copied = false;
    } finally {
      ta.remove();
    }
    if (copied) ok();
    else alert('复制失败，请手动选中后复制');
  };
  if (!navigator.clipboard || !navigator.clipboard.writeText) { fallback(); return; }
  navigator.clipboard.writeText(value).then(ok).catch(fallback);
}

if (btnCopyRealityUri) {
  btnCopyRealityUri.addEventListener('click', () => {
    if (realityUriVal && realityUriVal.value) {
      copyWithFeedback(realityUriVal.value, btnCopyRealityUri, '✓ 已复制直链');
    }
  });
}

checkRealityStatus();

// VMess-WS-TLS 卡片：与 Reality 分开显示，状态以「入站是否真的存在」为准。
const vmessBadge = document.getElementById('vmess-badge');
const btnToggleVmess = document.getElementById('btn-toggle-vmess');
const vmessContentBox = document.getElementById('vmess-content-box');
const vmessUriVal = document.getElementById('vmess-uri-val');
const vmessQrBox = document.getElementById('vmess-qr-box');
const vmessDomainVal = document.getElementById('vmess-domain-val');
const vmessUuidVal = document.getElementById('vmess-uuid-val');
const vmessPathVal = document.getElementById('vmess-path-val');
const btnCopyVmessUri = document.getElementById('btn-copy-vmess-uri');

// 请求序号：切换标签/子页会并发触发多次状态查询，旧响应晚到时
// 会把新状态覆盖回旧值（实测会出现徽章闪回「已关闭」）。
let vmessStatusSeq = 0;
async function checkVmessStatus() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!vmessBadge) return;
  const seq = ++vmessStatusSeq;
  try {
    const res = await fetch(location.pathname + 'vmess-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === vmessStatusSeq) markStatusUnknown(vmessBadge, '登录已过期，请刷新页面重新登录'); return; }
    if (!res.ok) { if (seq === vmessStatusSeq) markStatusUnknown(vmessBadge); return; }
    const json = await res.json();
    if (seq !== vmessStatusSeq) return;   // 已有更新的请求，丢弃本次结果
    if (!json || !json.ok) { markStatusUnknown(vmessBadge, json && json.error); return; }
    if (!json.installed) {
      // 没有 Xray 核心时不能显示「已关闭」—— 那会让人以为点一下就能开。
      vmessBadge.textContent = '● 未安装 Xray 核心';
      const gotoVmess = document.getElementById('vmess-goto-cores');
      if (gotoVmess) gotoVmess.style.display = 'inline-flex';
      vmessBadge.style.background = '#fff1f0';
      vmessBadge.style.color = '#cf3c3c';
      if (btnToggleVmess) btnToggleVmess.style.display = 'none';
      if (vmessContentBox) vmessContentBox.style.display = 'none';
      return;
    }
    if (btnToggleVmess) btnToggleVmess.style.display = 'inline-flex';
    const gotoVmessOk = document.getElementById('vmess-goto-cores');
    if (gotoVmessOk) gotoVmessOk.style.display = 'none';
    if (json.active) {
      const cfg = json.config || {};
      vmessBadge.textContent = '● 运行中 (TCP ' + (cfg.port || '--') + ')';
      vmessBadge.style.background = 'var(--good-bg)';
      vmessBadge.style.color = 'var(--good)';
      if (btnToggleVmess) btnToggleVmess.textContent = '已开启 (点击关闭)';
      if (btnToggleVmess) btnToggleVmess.className = 'toggle-btn on';
      if (vmessContentBox) vmessContentBox.style.display = 'block';
      if (vmessUriVal) vmessUriVal.value = cfg.uri || '';
      if (vmessQrBox) {
        const _qrRaw = (typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '';
        vmessQrBox.innerHTML = (typeof renderSafeQrHtml === 'function')
          ? renderSafeQrHtml(_qrRaw, '')
          : ((_qrRaw && !/<\?(?!xml\s)/i.test(_qrRaw) && !/<\/svg>\s*\S/i.test(_qrRaw) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_qrRaw) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_qrRaw) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_qrRaw)) ? _qrRaw : '');
      }
      if (vmessDomainVal) vmessDomainVal.textContent = (cfg.domain || '-') + (cfg.sni && cfg.sni !== cfg.domain ? ' / ' + cfg.sni : '');
      if (vmessUuidVal) vmessUuidVal.textContent = cfg.uuid || '-';
      if (vmessPathVal) vmessPathVal.textContent = cfg.ws_path || '-';
      const portTag = document.getElementById('vmess-port-tag');
      if (portTag) portTag.textContent = 'TCP ' + (cfg.port || '--');
    } else {
      vmessBadge.textContent = '○ 已关闭';
      vmessBadge.style.background = '#f1efe8';
      vmessBadge.style.color = '#5f5e5a';
      if (btnToggleVmess) btnToggleVmess.textContent = '已关闭 (点击开启)';
      if (btnToggleVmess) btnToggleVmess.className = 'toggle-btn off';
      if (vmessContentBox) vmessContentBox.style.display = 'none';
    }
  } catch (_) { if (seq === vmessStatusSeq) markStatusUnknown(vmessBadge); }
}

if (btnToggleVmess) {
  btnToggleVmess.addEventListener('click', async () => {
    // 双击防护：请求未返回前直接忽略后续点击。
    // 否则两次 toggle 会一开一关，最终状态与用户预期相反。
    if (btnToggleVmess.disabled) return;
    const action = await protocolSwitchAction(btnToggleVmess, 'VMess');
    if (!action || btnToggleVmess.disabled) return;
    const prevText = btnToggleVmess.textContent;
    btnToggleVmess.disabled = true;
    btnToggleVmess.textContent = '切换中...';
    try {
      const res = await fetch(location.pathname + 'manage-vmess', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; alert('登录已过期，请刷新页面重新登录'); return; }
      // 先看 HTTP 状态：反向代理出错时返回的是 HTML 错误页，
      // 直接 res.json() 会抛「Unexpected token <」，把真实原因盖掉。
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        alert((json && json.error) || ('切换失败（HTTP ' + res.status + '）'));
      }
      // 只有成功时才刷新；失败保留原状态，避免把错误状态画到界面上。
      await checkVmessStatus();
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      // 仅当状态刷新未更新文案时还原原按钮文字，避免网络异常后卡死在「切换中...」。
      if (btnToggleVmess.textContent === '切换中...') btnToggleVmess.textContent = prevText;
      btnToggleVmess.disabled = false;
    }
  });
}

if (btnCopyVmessUri) {
  btnCopyVmessUri.addEventListener('click', () => {
    if (vmessUriVal && vmessUriVal.value) {
      copyWithFeedback(vmessUriVal.value, btnCopyVmessUri, '✓ 已复制直链');
    }
  });
}

checkVmessStatus();

// VLESS Encryption 卡片：与 VMess / Reality 各自独立一个开关。
const vlessencBadge = document.getElementById('vlessenc-badge');
const btnToggleVlessenc = document.getElementById('btn-toggle-vlessenc');
const vlessencContentBox = document.getElementById('vlessenc-content-box');
const vlessencUriVal = document.getElementById('vlessenc-uri-val');
const vlessencQrBox = document.getElementById('vlessenc-qr-box');
const vlessencDomainVal = document.getElementById('vlessenc-domain-val');
const vlessencUuidVal = document.getElementById('vlessenc-uuid-val');
const vlessencTcpVal = document.getElementById('vlessenc-tcp-val');
const btnCopyVlessencUri = document.getElementById('btn-copy-vlessenc-uri');

let vlessencStatusSeq = 0;
async function checkVlessencStatus() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!vlessencBadge) return;
  const seq = ++vlessencStatusSeq;
  try {
    const res = await fetch(location.pathname + 'vlessenc-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === vlessencStatusSeq) markStatusUnknown(vlessencBadge, '登录已过期，请刷新页面重新登录'); return; }
    if (!res.ok) { if (seq === vlessencStatusSeq) markStatusUnknown(vlessencBadge); return; }
    const json = await res.json();
    if (seq !== vlessencStatusSeq) return;
    if (!json || !json.ok) { markStatusUnknown(vlessencBadge, json && json.error); return; }
    if (!json.installed) {
      vlessencBadge.textContent = '● 未安装 Xray 核心';
      const gotoVlessenc = document.getElementById('vlessenc-goto-cores');
      if (gotoVlessenc) gotoVlessenc.style.display = 'inline-flex';
      vlessencBadge.style.background = '#fff1f0';
      vlessencBadge.style.color = '#cf3c3c';
      if (btnToggleVlessenc) btnToggleVlessenc.style.display = 'none';
      if (vlessencContentBox) vlessencContentBox.style.display = 'none';
      return;
    }
    if (btnToggleVlessenc) btnToggleVlessenc.style.display = 'inline-flex';
    const gotoVlessencOk = document.getElementById('vlessenc-goto-cores');
    if (gotoVlessencOk) gotoVlessencOk.style.display = 'none';
    if (json.active) {
      const cfg = json.config || {};
      vlessencBadge.textContent = '● 运行中 (TCP ' + (cfg.port || '--') + ')';
      vlessencBadge.style.background = 'var(--good-bg)';
      vlessencBadge.style.color = 'var(--good)';
      if (btnToggleVlessenc) btnToggleVlessenc.textContent = '已开启 (点击关闭)';
      if (btnToggleVlessenc) btnToggleVlessenc.className = 'toggle-btn on';
      if (vlessencContentBox) vlessencContentBox.style.display = 'block';
      if (vlessencUriVal) vlessencUriVal.value = cfg.uri || '';
      if (vlessencQrBox) {
        const _qrRaw = (typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '';
        vlessencQrBox.innerHTML = (typeof renderSafeQrHtml === 'function')
          ? renderSafeQrHtml(_qrRaw, '')
          : ((_qrRaw && !/<\?(?!xml\s)/i.test(_qrRaw) && !/<\/svg>\s*\S/i.test(_qrRaw) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_qrRaw) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_qrRaw) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_qrRaw)) ? _qrRaw : '');
      }
      if (vlessencDomainVal) vlessencDomainVal.textContent = (cfg.domain || '-') + (cfg.sni && cfg.sni !== cfg.domain ? ' / ' + cfg.sni : '');
      if (vlessencUuidVal) vlessencUuidVal.textContent = cfg.uuid || '-';
      if (vlessencTcpVal) vlessencTcpVal.textContent = 'TCP ' + (cfg.port || '--');
      const portTag = document.getElementById('vlessenc-port-tag');
      if (portTag) portTag.textContent = 'TCP ' + (cfg.port || '--');
    } else {
      vlessencBadge.textContent = '○ 已关闭';
      vlessencBadge.style.background = '#f1efe8';
      vlessencBadge.style.color = '#5f5e5a';
      if (btnToggleVlessenc) btnToggleVlessenc.textContent = '已关闭 (点击开启)';
      if (btnToggleVlessenc) btnToggleVlessenc.className = 'toggle-btn off';
      if (vlessencContentBox) vlessencContentBox.style.display = 'none';
    }
  } catch (_) { if (seq === vlessencStatusSeq) markStatusUnknown(vlessencBadge); }
}

if (btnToggleVlessenc) {
  btnToggleVlessenc.addEventListener('click', async () => {
    if (btnToggleVlessenc.disabled) return;
    const action = await protocolSwitchAction(btnToggleVlessenc, 'VLESS Encryption');
    if (!action || btnToggleVlessenc.disabled) return;
    const prevText = btnToggleVlessenc.textContent;
    btnToggleVlessenc.disabled = true;
    btnToggleVlessenc.textContent = '切换中...';
    try {
      const res = await fetch(location.pathname + 'manage-vlessenc', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; alert('登录已过期，请刷新页面重新登录'); return; }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        alert((json && json.error) || ('切换失败（HTTP ' + res.status + '）'));
      }
      await checkVlessencStatus();
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      if (btnToggleVlessenc.textContent === '切换中...') btnToggleVlessenc.textContent = prevText;
      btnToggleVlessenc.disabled = false;
    }
  });
}

if (btnCopyVlessencUri) {
  btnCopyVlessencUri.addEventListener('click', () => {
    if (vlessencUriVal && vlessencUriVal.value) {
      copyWithFeedback(vlessencUriVal.value, btnCopyVlessencUri, '✓ 已复制直链');
    }
  });
}

checkVlessencStatus();

// AnyTLS 卡片：由独立的 sing-box 承载，开关与 Xray 系协议互不影响。
const anytlsBadge = document.getElementById('anytls-badge');
const btnToggleAnytls = document.getElementById('btn-toggle-anytls');
const anytlsContentBox = document.getElementById('anytls-content-box');
const anytlsUriVal = document.getElementById('anytls-uri-val');
const btnCopyAnytlsUri = document.getElementById('btn-copy-anytls-uri');

function setAnytlsBadge(text, bg, color) {
  anytlsBadge.textContent = text;
  anytlsBadge.style.background = bg;
  anytlsBadge.style.color = color;
}

let anytlsStatusSeq = 0;
async function checkAnytlsStatus() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!anytlsBadge) return;
  const seq = ++anytlsStatusSeq;
  try {
    const res = await fetch(location.pathname + 'anytls-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === anytlsStatusSeq) markStatusUnknown(anytlsBadge, '登录已过期，请刷新页面重新登录'); return; }
    if (!res.ok) { if (seq === anytlsStatusSeq) markStatusUnknown(anytlsBadge); return; }
    const json = await res.json();
    if (seq !== anytlsStatusSeq) return;
    if (!json || !json.ok) { markStatusUnknown(anytlsBadge, json && json.error); return; }
    const gotoAnytls = document.getElementById('anytls-goto-cores');
    if (!json.installed) {
      setAnytlsBadge('● 未安装 sing-box 核心', '#fff1f0', '#cf3c3c');
      if (btnToggleAnytls) btnToggleAnytls.style.display = 'none';
      if (gotoAnytls) gotoAnytls.style.display = 'inline-flex';
      if (anytlsContentBox) anytlsContentBox.style.display = 'none';
      return;
    }
    if (gotoAnytls) gotoAnytls.style.display = 'none';
    if (btnToggleAnytls) btnToggleAnytls.style.display = 'inline-flex';
    const verEl = document.getElementById('anytls-ver-val');
    if (verEl) verEl.textContent = json.version || '未安装';
    const cfg = json.config || {};
    if (json.active) {
      setAnytlsBadge('● 运行中 (TCP ' + (cfg.port || '--') + ')', 'var(--good-bg)', 'var(--good)');
      if (btnToggleAnytls) btnToggleAnytls.textContent = '已开启 (点击关闭)';
      if (btnToggleAnytls) btnToggleAnytls.className = 'toggle-btn on';
      if (anytlsContentBox) anytlsContentBox.style.display = 'block';
      if (anytlsUriVal) anytlsUriVal.value = cfg.uri || '';
      const qrBox = document.getElementById('anytls-qr-box');
      if (qrBox) {
        const _qrRaw = (typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '';
        qrBox.innerHTML = (typeof renderSafeQrHtml === 'function')
          ? renderSafeQrHtml(_qrRaw, '')
          : ((_qrRaw && !/<\?(?!xml\s)/i.test(_qrRaw) && !/<\/svg>\s*\S/i.test(_qrRaw) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_qrRaw) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_qrRaw) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_qrRaw)) ? _qrRaw : '');
      }
      const domainEl = document.getElementById('anytls-domain-val');
      if (domainEl) domainEl.textContent = (cfg.domain || '-') + (cfg.sni && cfg.sni !== cfg.domain ? ' / ' + cfg.sni : '');
      const tcpEl = document.getElementById('anytls-tcp-val');
      if (tcpEl) tcpEl.textContent = 'TCP ' + (cfg.port || '--');
      const portTag = document.getElementById('anytls-port-tag');
      if (portTag) portTag.textContent = 'TCP ' + (cfg.port || '--');
    } else {
      if (json.enabled) setAnytlsBadge('● 已启用但服务未运行', '#fff1f0', '#cf3c3c');
      else setAnytlsBadge('○ 已关闭', '#f1efe8', '#5f5e5a');
      if (btnToggleAnytls) btnToggleAnytls.textContent = json.enabled ? '已启用 (点击关闭)' : '已关闭 (点击开启)';
      if (btnToggleAnytls) btnToggleAnytls.className = json.enabled ? 'toggle-btn on' : 'toggle-btn off';
      if (anytlsContentBox) anytlsContentBox.style.display = 'none';
    }
  } catch (_) { if (seq === anytlsStatusSeq) markStatusUnknown(anytlsBadge); }
}

if (btnToggleAnytls) {
  btnToggleAnytls.addEventListener('click', async () => {
    if (btnToggleAnytls.disabled) return;
    const action = await protocolSwitchAction(btnToggleAnytls, 'AnyTLS');
    if (!action || btnToggleAnytls.disabled) return;
    const prevText = btnToggleAnytls.textContent;
    btnToggleAnytls.disabled = true;
    btnToggleAnytls.textContent = '切换中...';
    try {
      const res = await fetch(location.pathname + 'manage-anytls', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; alert('登录已过期，请刷新页面重新登录'); return; }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        alert((json && json.error) || ('切换失败（HTTP ' + res.status + '）'));
      }
      await checkAnytlsStatus();
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      if (btnToggleAnytls.textContent === '切换中...') btnToggleAnytls.textContent = prevText;
      btnToggleAnytls.disabled = false;
    }
  });
}

if (btnCopyAnytlsUri) {
  btnCopyAnytlsUri.addEventListener('click', () => {
    if (anytlsUriVal && anytlsUriVal.value) {
      copyWithFeedback(anytlsUriVal.value, btnCopyAnytlsUri, '✓ 已复制直链');
    }
  });
}

checkAnytlsStatus();

// TUIC 卡片：由独立的 sing-box（hy2-tuic）承载，开关与 AnyTLS / Xray 系协议互不影响。
const tuicBadge = document.getElementById('tuic-badge');
const btnToggleTuic = document.getElementById('btn-toggle-tuic');
const tuicContentBox = document.getElementById('tuic-content-box');
const tuicUriVal = document.getElementById('tuic-uri-val');
const btnCopyTuicUri = document.getElementById('btn-copy-tuic-uri');

function setTuicBadge(text, bg, color) {
  tuicBadge.textContent = text;
  tuicBadge.style.background = bg;
  tuicBadge.style.color = color;
}

let tuicStatusSeq = 0;
async function checkTuicStatus() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!tuicBadge) return;
  const seq = ++tuicStatusSeq;
  try {
    const res = await fetch(location.pathname + 'tuic-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === tuicStatusSeq) markStatusUnknown(tuicBadge, '登录已过期，请刷新页面重新登录'); return; }
    if (!res.ok) { if (seq === tuicStatusSeq) markStatusUnknown(tuicBadge); return; }
    const json = await res.json();
    if (seq !== tuicStatusSeq) return;
    if (!json || !json.ok) { markStatusUnknown(tuicBadge, json && json.error); return; }
    const gotoTuic = document.getElementById('tuic-goto-cores');
    if (!json.installed) {
      setTuicBadge('● 未安装 sing-box 核心', '#fff1f0', '#cf3c3c');
      if (btnToggleTuic) btnToggleTuic.style.display = 'none';
      if (gotoTuic) gotoTuic.style.display = 'inline-flex';
      if (tuicContentBox) tuicContentBox.style.display = 'none';
      return;
    }
    if (gotoTuic) gotoTuic.style.display = 'none';
    if (btnToggleTuic) btnToggleTuic.style.display = 'inline-flex';
    const verEl = document.getElementById('tuic-ver-val');
    if (verEl) verEl.textContent = json.version || '未安装';
    const cfg = json.config || {};
    if (json.active) {
      setTuicBadge('● 运行中 (UDP ' + (cfg.port || '--') + ')', 'var(--good-bg)', 'var(--good)');
      if (btnToggleTuic) btnToggleTuic.textContent = '已开启 (点击关闭)';
      if (btnToggleTuic) btnToggleTuic.className = 'toggle-btn on';
      if (tuicContentBox) tuicContentBox.style.display = 'block';
      if (tuicUriVal) tuicUriVal.value = cfg.uri || '';
      const qrBox = document.getElementById('tuic-qr-box');
      if (qrBox) {
        const _qrRaw = (typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '';
        qrBox.innerHTML = (typeof renderSafeQrHtml === 'function')
          ? renderSafeQrHtml(_qrRaw, '')
          : ((_qrRaw && !/<\?(?!xml\s)/i.test(_qrRaw) && !/<\/svg>\s*\S/i.test(_qrRaw) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_qrRaw) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_qrRaw) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_qrRaw)) ? _qrRaw : '');
      }
      const domainEl = document.getElementById('tuic-domain-val');
      if (domainEl) domainEl.textContent = (cfg.domain || '-') + (cfg.sni && cfg.sni !== cfg.domain ? ' / ' + cfg.sni : '');
      const tcpEl = document.getElementById('tuic-tcp-val');
      if (tcpEl) tcpEl.textContent = 'UDP ' + (cfg.port || '--');
      const portTag = document.getElementById('tuic-port-tag');
      if (portTag) portTag.textContent = 'UDP ' + (cfg.port || '--');
    } else {
      if (json.enabled) setTuicBadge('● 已启用但服务未运行', '#fff1f0', '#cf3c3c');
      else setTuicBadge('○ 已关闭', '#f1efe8', '#5f5e5a');
      if (btnToggleTuic) btnToggleTuic.textContent = json.enabled ? '已启用 (点击关闭)' : '已关闭 (点击开启)';
      if (btnToggleTuic) btnToggleTuic.className = json.enabled ? 'toggle-btn on' : 'toggle-btn off';
      if (tuicContentBox) tuicContentBox.style.display = 'none';
    }
  } catch (_) { if (seq === tuicStatusSeq) markStatusUnknown(tuicBadge); }
}

if (btnToggleTuic) {
  btnToggleTuic.addEventListener('click', async () => {
    if (btnToggleTuic.disabled) return;
    const action = await protocolSwitchAction(btnToggleTuic, 'TUIC');
    if (!action || btnToggleTuic.disabled) return;
    const prevText = btnToggleTuic.textContent;
    btnToggleTuic.disabled = true;
    btnToggleTuic.textContent = '切换中...';
    try {
      const res = await fetch(location.pathname + 'manage-tuic', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; alert('登录已过期，请刷新页面重新登录'); return; }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        alert((json && json.error) || ('切换失败（HTTP ' + res.status + '）'));
      }
      await checkTuicStatus();
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      if (btnToggleTuic.textContent === '切换中...') btnToggleTuic.textContent = prevText;
      btnToggleTuic.disabled = false;
    }
  });
}

if (btnCopyTuicUri) {
  btnCopyTuicUri.addEventListener('click', () => {
    if (tuicUriVal && tuicUriVal.value) {
      copyWithFeedback(tuicUriVal.value, btnCopyTuicUri, '✓ 已复制直链');
    }
  });
}

checkTuicStatus();

// BBR 状态获取与一键切换交互
const bbrBadge = document.getElementById('bbr-badge');
const bbrCurrentText = document.getElementById('bbr-current-text');
const bbrQdiscText = document.getElementById('bbr-qdisc-text');
const bbrKernelText = document.getElementById('bbr-kernel-text');
const bbrRebootTip = document.getElementById('bbr-reboot-tip');
const btnRebootServer = document.getElementById('btn-reboot-server');

// 「当前内核拥塞控制」同样不能停在「读取中...」（2026-11-12 修，徽章已有 markStatusUnknown）。
function markBbrFailed(detail) {
  markStatusUnknown(bbrBadge, detail);
  if (bbrCurrentText && /读取中/.test(bbrCurrentText.textContent || '')) bbrCurrentText.textContent = '读取失败';
}

async function checkBbrStatus() {
  if (!bbrBadge) return false;
  const seq = (checkBbrStatus._seq = (checkBbrStatus._seq || 0) + 1);
  try {
    const res = await fetch(location.pathname + 'bbr-status', { credentials: 'same-origin' });
    if (seq !== checkBbrStatus._seq) return false;
    if (res.status === 401) { portalSessionExpired = true; markBbrFailed('登录已过期'); return false; }
    if (!res.ok) { markBbrFailed(); return false; }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== checkBbrStatus._seq) return false;
    if (!json || typeof json !== 'object' || !json.ok) { markBbrFailed(json && json.error); return false; }

    const bbrAlgoMap = {v1:'bbr',v2:'bbr2',v3:'bbr3'};
    const hasAvail = Array.isArray(json.available);
    if (hasAvail) document.querySelectorAll('.btn-apply-bbr').forEach(btn => {
      const ver = btn.dataset ? btn.dataset.version : '';
      const algo = Object.prototype.hasOwnProperty.call(bbrAlgoMap, ver) ? bbrAlgoMap[ver] : '';
      btn.disabled = !algo || !json.available.includes(algo);
      btn.title = btn.disabled ? '当前内核未提供该算法，需要先使用支持它的内核' : '';
    });
    if (bbrCurrentText) bbrCurrentText.textContent = json.current || 'cubic';
    if (bbrQdiscText) bbrQdiscText.textContent = json.qdisc || 'fq_codel';
    if (bbrKernelText) bbrKernelText.textContent = json.kernel || '--';

    const curAlgo = String(json.current || '');
    const cfgAlgo = String(json.configured || 'bbr');
    const isBbrActive = curAlgo.includes('bbr');
    if (bbrBadge) {
      if (isBbrActive) {
        bbrBadge.textContent = '● 已开启 ' + curAlgo.toUpperCase();
        bbrBadge.style.background = 'var(--good-bg)';
        bbrBadge.style.color = 'var(--good)';
      } else {
        bbrBadge.textContent = '○ 未开启 BBR (' + (curAlgo || 'cubic') + ')';
        bbrBadge.style.background = '#f1efe8';
        bbrBadge.style.color = '#5f5e5a';
      }
    }

    if (bbrRebootTip && btnRebootServer) {
      // /etc/sysctl.conf 覆盖了我们的设置时，重启也没用：直接说出冲突的那一行。
      if (Array.isArray(json.overridden_by) && json.overridden_by.length) {
        bbrRebootTip.style.display = 'block';
        bbrRebootTip.textContent = '⚠️ /etc/sysctl.conf 里的「' + json.overridden_by.join('；')
          + '」会在开机时覆盖 BBR 设置，请删除或改成 ' + cfgAlgo + ' 后再重启。';
        btnRebootServer.style.display = 'none';
      } else if (json.need_reboot) {
        bbrRebootTip.style.display = 'block';
        bbrRebootTip.textContent = '⚠️ 已成功配置 ' + cfgAlgo.toUpperCase() + '，需要重启服务器后生效！';
        btnRebootServer.style.display = 'inline-flex';
      } else {
        bbrRebootTip.style.display = 'none';
        btnRebootServer.style.display = 'none';
      }
    }
    return hasAvail;
  } catch (_) { if (seq === checkBbrStatus._seq) markBbrFailed(); return false; }
}

// ---------------------------------------------------------------------------
// 证书状态 + 到期告警（2026-10-09）
//
// 为什么要把「还剩几天到期」摆到界面上：证书过期是「昨天还好好的、今天突然
// 连不上」这类故障里最高频的真凶，而自动自愈只对齐信任模型、**不会去续期证书**。
// 不显示剩余天数，过期就永远只能在掉线之后才发现。
// ---------------------------------------------------------------------------
const certBadge = document.getElementById('cert-badge');
const certAlert = document.getElementById('cert-alert');
const certRenewalNote = document.getElementById('cert-renewal-note');

function certSetField(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = (value === undefined || value === null || value === '') ? '--' : String(value);
}

function certShortIssuer(issuer) {
  if (!issuer) return '--';
  // "CN=Fake Root CA, O=..., C=US" -> 只留 CN，界面上更清爽
  const text = String(issuer);
  const m = text.match(/CN=([^,]+)/);
  return m ? m[1] : text;
}

async function checkCertStatus() {
  if (!certBadge) return;
  const seq = (checkCertStatus._seq = (checkCertStatus._seq || 0) + 1);
  let json = null;
  // 取不到状态也要在卡片上说出来（2026-11-04 修）：旧实现静默 return，卡片一直停在
  // 「检测中…」—— 而这张卡片的用途正是把证书故障摆到眼前。
  const showFetchError = (msg) => {
    certBadge.textContent = '⚠️ 证书状态获取失败';
    certBadge.style.background = '#fff1f0';
    certBadge.style.color = 'var(--danger)';
    if (certRenewalNote) certRenewalNote.textContent = msg;
  };
  try {
    const res = await fetch(location.pathname + 'cert-status', { credentials: 'same-origin' });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      if (seq === checkCertStatus._seq) showFetchError('登录已过期，请刷新页面重新登录');
      return;
    }
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== checkCertStatus._seq) return;
    // HTTP 失败 = 状态取不到；HTTP 200 + ok:false 是「证书不可读」，交给下面正常渲染。
    if (res.ok === false || !json || typeof json !== 'object') {
      showFetchError((json && json.error) || ('服务器返回 ' + res.status));
      return;
    }
  } catch (e) {
    if (seq === checkCertStatus._seq) showFetchError('请求异常：' + (e && e.message ? e.message : e));
    return;
  }

  certSetField('cert-cn', json.common_name);
  // 后端正常返回数组，但数据被改坏/版本不一致时可能是字符串或 null。
  // 直接 .join 会抛 TypeError，把整张证书卡片（含到期告警）一起废掉，
  // 而这张卡片恰恰是排查「证书过期」的唯一入口（2026-10-30 修）。
  const sansList = Array.isArray(json.sans) ? json.sans.filter(x => typeof x === 'string' && x)
                 : (typeof json.sans === 'string' && json.sans ? [json.sans] : []);
  certSetField('cert-sans', sansList.length ? sansList.join(', ') : '--');
  certSetField('cert-issuer', certShortIssuer(json.issuer));
  certSetField('cert-type', json.self_signed ? '自签名证书' : (json.cert_type === 'acme' ? "Let's Encrypt (ACME)" : '正式证书'));
  certSetField('cert-notafter', json.not_after || '--');
  if (certRenewalNote) {
    if (!json.ok) {
      certRenewalNote.textContent = '续期状态暂时无法确认：当前证书不可读取，请先修复证书文件。';
    } else if (json.self_signed || json.is_insecure) {
      certRenewalNote.textContent = '当前为自签名证书：不会自动续期；到期前请重新生成并更新客户端配置。';
    } else if (json.cert_type === 'acme' && json.renewal_managed) {
      certRenewalNote.textContent = '当前由 Hysteria 内置 ACME 管理：系统会在到期前自动尝试续期。请留意下方有效期与告警，确保域名解析和证书验证条件正常。';
    } else {
      certRenewalNote.textContent = '当前使用外部或手动配置的正式证书：是否自动续期取决于签发工具（如 Caddy / acme.sh）的续期任务，请确认任务正常运行。';
    }
  }
  certSetField('cert-servername', json.server_name || '--');
  certSetField('cert-pin', json.is_insecure ? (json.pin_sha256 ? String(json.pin_sha256).slice(0, 16) + '…' : '未设置') : '不需要（可信链）');

  const days = json.expires_in_days;
  const hasValidDays = (typeof days === 'number' && Number.isFinite(days));
  certSetField('cert-daysleft', hasValidDays ? days : '--');

  // 到期倒计时徽章
  if (!json.ok) {
    certBadge.textContent = '⚠️ 证书不可读';
    certBadge.style.background = '#fff1f0';
    certBadge.style.color = 'var(--danger)';
  } else if (json.expired) {
    certBadge.textContent = hasValidDays ? ('🔴 已过期 ' + Math.abs(days) + ' 天') : '🔴 证书已过期';
    certBadge.style.background = '#fff1f0';
    certBadge.style.color = 'var(--danger)';
  } else if (json.warn_level === 'critical' && hasValidDays) {
    certBadge.textContent = '🔴 仅剩 ' + days + ' 天到期';
    certBadge.style.background = '#fff1f0';
    certBadge.style.color = 'var(--danger)';
  } else if (json.warn_level === 'warn' && hasValidDays) {
    certBadge.textContent = '🟡 ' + days + ' 天后到期';
    certBadge.style.background = 'var(--amber-bg)';
    certBadge.style.color = 'var(--amber)';
  } else if (json.warn_level === 'unknown' || !hasValidDays) {
    // ⚠️ 必须单列一支：判级 unknown = 到期时间**读不出来**。
    // 若让它落进下面的 else，会显示成「● 正常 · null 天后到期」——
    // 一块绿色的安慰性假象，恰好毁掉这张卡片唯一的存在理由。
    certBadge.textContent = '⚠️ 到期时间未知';
    certBadge.style.background = 'var(--amber-bg)';
    certBadge.style.color = 'var(--amber)';
  } else {
    certBadge.textContent = '● 正常 · ' + days + ' 天后到期';
    certBadge.style.background = 'var(--good-bg)';
    certBadge.style.color = 'var(--good)';
  }

  // 告警条：过期 / 临期 / 元数据不一致，三种情况分开说清楚该做什么
  if (certAlert) {
    certAlert.className = 'cert-alert';
    let msg = '';
    if (!json.ok) {
      certAlert.classList.add('critical');
      msg = '🔴 无法读取证书（' + (json.cert_path || '未知路径') + '）。请检查证书文件是否被误删或权限异常。';
    } else if (json.expired) {
      certAlert.classList.add('critical');
      msg = '🔴 证书已于 ' + (json.not_after || '未知时间') + ' 过期，客户端会直接握手失败。请立即续期（ACME 会自动续；自签名需重跑安装生成）。';
    } else if (json.warn_level === 'critical' && hasValidDays) {
      certAlert.classList.add('critical');
      msg = '🔴 证书只剩 ' + days + ' 天到期（' + (json.not_after || '--') + '）。请立刻确认续期链路是否正常，避免随时掉线。';
    } else if (json.warn_level === 'warn' && hasValidDays) {
      certAlert.classList.add('warn');
      msg = '🟡 证书将在 ' + days + ' 天后到期（' + (json.not_after || '--') + '）。若使用的是外部签发工具（Caddy / acme.sh），请确认其续期定时任务正常。';
    } else if (json.warn_level === 'unknown' || !hasValidDays) {
      certAlert.classList.add('warn');
      msg = '⚠️ 证书到期时间读不出来（解析失败），无法判断临期风险。请手动执行：openssl x509 -enddate -noout -in ' + (json.cert_path || '/etc/hysteria/cert/fullchain.pem') + ' 核对到期时刻。';
    } else if (json.meta_matches_cert === false) {
      certAlert.classList.add('info');
      msg = 'ℹ️ 证书与节点记录存在偏差：订阅使用的 SNI 是「' + (json.server_name || '空') +
            '」，而证书实际覆盖「' + (json.live_server_name || '空') + '」。自动自愈会在换证后自动对齐；若持续出现请检查自愈单元。';
    }
    if (msg) { certAlert.textContent = msg; certAlert.style.display = 'block'; }
    else { certAlert.style.display = 'none'; }
  }

  // 上次自动对齐时间：让「静默发生过什么」变可见
  const healNote = document.getElementById('cert-heal-note');
  if (healNote) {
    const healedTs = (typeof json.healed_at === 'number') ? json.healed_at : Number(json.healed_at);
    if (json.healed_at && Number.isFinite(healedTs) && healedTs > 0) {
      const t = new Date(healedTs * 1000);
      const p = n => String(n).padStart(2, '0');
      const healCount = (typeof json.heal_count === 'number' && Number.isFinite(json.heal_count)) ? json.heal_count : 0;
      healNote.textContent = '最近一次自动对齐：' + t.getFullYear() + '-' + p(t.getMonth() + 1) + '-' + p(t.getDate()) +
        ' ' + p(t.getHours()) + ':' + p(t.getMinutes()) + '（累计 ' + healCount + ' 次）';
      healNote.style.display = 'block';
    } else {
      healNote.textContent = '尚未发生过自动对齐（证书与节点记录始终一致）';
      healNote.style.display = 'block';
    }
  }
}

let bbrApplyBusy = false;
let bbrConfirming = false;
document.querySelectorAll('.btn-apply-bbr').forEach(btn => {
  btn.addEventListener('click', async () => {
    if (btn.disabled) return;
    if (bbrApplyBusy || bbrConfirming) return;
    const ver = btn.getAttribute('data-version') || 'v1';
    const bbrLabels = { v1: 'BBR V1 (经典官方)', v2: 'BBR V2 (低丢包)', v3: 'BBR V3 (极限吞吐)' };
    const label = Object.prototype.hasOwnProperty.call(bbrLabels, ver) ? bbrLabels[ver] : 'BBR';
    bbrConfirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '开启 ' + label + ' 加速引擎',
        text: '系统将自动将拥塞控制与排队规则写入 Linux 内核持久化配置（/etc/sysctl.d/99-bbr.conf）。配置后可能需要安全重启服务器以完成生效。',
        icon: '🚀',
        confirmText: '立即开启 ' + ver.toUpperCase()
      });
    } finally {
      bbrConfirming = false;
    }
    if (!confirmed || btn.disabled) return;
    if (bbrApplyBusy) return;

    bbrApplyBusy = true;
    const allBbrBtns = Array.from(document.querySelectorAll('.btn-apply-bbr'));
    const prevDisabled = new Map(allBbrBtns.map(b => [b, Boolean(b.disabled)]));
    allBbrBtns.forEach(b => { b.disabled = true; });
    const orig = btn.textContent;
    btn.textContent = '正在配置...';
    let refreshed = false;
    try {
      const res = await fetch(location.pathname + 'set-bbr', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'version=' + encodeURIComponent(ver)
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        showToast('登录已过期，请刷新页面重新登录', 'error');
        return;
      }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok !== false && json && json.ok) {
        showToast(json.message || '配置成功！', 'success');
        refreshed = (await checkBbrStatus()) !== false;
      } else {
        showToast((json && json.error) || ('配置失败（HTTP ' + res.status + '）'), 'error');
        if (res.status === 409) {
          refreshed = (await checkBbrStatus()) !== false;
        }
      }
    } catch (e) {
      alert('请求异常: ' + e.message);
    } finally {
      btn.textContent = orig;
      if (!refreshed) {
        allBbrBtns.forEach(b => { b.disabled = Boolean(prevDisabled.get(b)); });
      }
      bbrApplyBusy = false;
    }
  });
});

// 重启后等门户真正恢复再刷新（2026-11-12 修）：确认框承诺「就绪后重连」，旧实现却到 25 秒
// 无条件刷新；VPS 重启常要 30~90 秒，多半落在浏览器的「无法访问此网站」错误页。
// 只认 2xx 或 401（会话随重启失效，刷新后重新登录即可）；反代先起来时回的 502 不算恢复。
async function waitPortalBack(timeoutMs = 300000, intervalMs = 3000) {
  const maxWait = (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) ? timeoutMs : 300000;
  const stepMs = (typeof intervalMs === 'number' && Number.isFinite(intervalMs) && intervalMs >= 200) ? intervalMs : 3000;
  const started = Date.now();
  while (Date.now() - started < maxWait) {
    const ctrl = (typeof AbortController === 'function') ? new AbortController() : null;
    const abortTimer = ctrl ? setTimeout(() => ctrl.abort(), 5000) : null;
    try {
      const opts = { credentials: 'same-origin', cache: 'no-store', _suppressSessionExpired: true };
      if (ctrl) opts.signal = ctrl.signal;
      const res = await fetch(location.pathname + 'traffic-speed', opts);
      if (res.ok || res.status === 401) return true;
    } catch (_) {
    } finally { if (abortTimer !== null) clearTimeout(abortTimer); }
    await new Promise(r => setTimeout(r, stepMs));
  }
  return false;
}

if (btnRebootServer) {
  btnRebootServer.addEventListener('click', async () => {
    if (btnRebootServer.disabled) return;
    if (btnRebootServer._confirming) return;
    // 按危险操作处理（2026-11-13 修）：重启期间所有连接都会中断，旧实现焦点停在「确定」，回车就重启。
    btnRebootServer._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '安全重启服务器',
        text: '确定要立即重启服务器以完成新 BBR 内核网络参数生效吗？服务器将在 10 秒内安全完成重启，页面将自动发起 25 秒倒计时并在就绪后重连。\n'
          + '重启期间所有用户的连接都会中断，直到服务器重新启动完成。',
        icon: '🔄',
        confirmText: '确定立即重启',
        isDanger: true
      });
    } finally {
      btnRebootServer._confirming = false;
    }
    if (!confirmed || btnRebootServer.disabled) return;
    btnRebootServer.disabled = true;
    btnRebootServer.textContent = '⏳ 重启指令已发送...';
    try {
      const res = await fetch(location.pathname + 'reboot-server', {
        method: 'POST',
        credentials: 'same-origin'
      });
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        alert('登录已过期，请刷新页面重新登录');
        btnRebootServer.disabled = false;
        btnRebootServer.textContent = '🔄 立即重启服务器生效';
        return;
      }
      // 看服务器怎么答（2026-11-04 修）：有重型任务在跑时回 409、会话过期回 401，
      // 旧实现一律倒计时 25 秒再刷新，机器其实从未重启。
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        alert('未能发起重启：' + ((json && json.error) || ('服务器返回 ' + res.status)));
        btnRebootServer.disabled = false;
        btnRebootServer.textContent = '🔄 立即重启服务器生效';
        return;
      }
      alert("服务器正在重启中，25 秒后开始检测，恢复后自动刷新页面！");
      let countdown = 25;
      const timer = setInterval(async () => {
        countdown--;
        btnRebootServer.textContent = '正在重启中 (' + countdown + 's)...';
        if (countdown <= 0) {
          clearInterval(timer);
          btnRebootServer.textContent = '⏳ 等待服务器恢复...';
          let back = false;
          try {
            back = await waitPortalBack();
          } catch (_) {
            back = false;
          }
          if (back) {
            try { location.reload(); } finally { btnRebootServer.disabled = false; }
            return;
          }
          btnRebootServer.disabled = false;
          btnRebootServer.textContent = '🔄 立即重启服务器生效';
          alert('5 分钟内仍未检测到服务器恢复：请稍后手动刷新页面，或到服务商控制台查看机器状态。');
        }
      }, 1000);
    } catch (e) {
      // 网络错误：请求可能根本没到服务器，按钮必须恢复，否则只能刷新页面才能重试。
      alert('未能发起重启：' + e.message);
      btnRebootServer.disabled = false;
      btnRebootServer.textContent = '🔄 立即重启服务器生效';
    }
  });
}

// 多用户表：搜索 / 状态筛选 / 分页。用户上百时整表直出会把页面拉得极长，
// 「操作」列也被挤出视口；这里只在客户端切显隐，不改动行内的按钮与表单。
(function initUserTable() {
  const tbody = document.getElementById('user-tbody');
  if (!tbody) return;
  const rows = Array.from(tbody.querySelectorAll('tr[data-user-row]'));
  const search = document.getElementById('user-search');
  const filter = document.getElementById('user-filter');
  const countEl = document.getElementById('user-count');
  const pager = document.getElementById('user-pager');
  const PAGE_SIZE = 20;
  let page = 1;

  function render() {
    const q = (search && search.value || '').trim().toLowerCase();
    const st = filter ? filter.value : 'all';
    const matched = rows.filter(r => (st === 'all' || r.dataset.state === st) && (!q || (r.dataset.search || '').includes(q)));
    const pages = Math.max(1, Math.ceil(matched.length / PAGE_SIZE));
    if (page > pages) page = pages;
    const start = (page - 1) * PAGE_SIZE;
    const visible = new Set(matched.slice(start, start + PAGE_SIZE));
    rows.forEach(r => { r.style.display = visible.has(r) ? '' : 'none'; });
    if (countEl) countEl.textContent = '共 ' + rows.length + ' 个用户 · 匹配 ' + matched.length + ' 个';
    if (!pager) return;
    pager.textContent = '';
    if (pages <= 1) return;
    const btn = (label, target, opts = {}) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = label;
      // 读屏念的是名称（2026-11-13 修）：「‹」「›」念出来是符号名，页码按钮也听不出哪页是当前页。
      b.setAttribute('aria-label', opts.name || ('第 ' + label + ' 页'));
      if (opts.active) { b.className = 'active'; b.setAttribute('aria-current', 'page'); }
      b.disabled = !!opts.disabled;
      b.addEventListener('click', () => {
        page = target;
        render();
        // 分页按钮会重新生成。桌面重置表内滚动，移动端从本页第一条开始。
        const scroller = tbody.closest && tbody.closest('.user-table-scroll');
        if (scroller) scroller.scrollTop = 0;
        if (countEl) {
          countEl.focus({preventScroll: true});
          countEl.parentElement.scrollIntoView({block: 'start'});
        }
      });
      pager.appendChild(b);
    };
    btn('‹', page - 1, { disabled: page === 1, name: '上一页' });
    for (let i = 1; i <= pages; i++) {
      if (i === 1 || i === pages || Math.abs(i - page) <= 2) btn(String(i), i, { active: i === page });
      else if (Math.abs(i - page) === 3) {
        const s = document.createElement('span'); s.className = 'pager-info'; s.textContent = '…'; pager.appendChild(s);
      }
    }
    btn('›', page + 1, { disabled: page === pages, name: '下一页' });
  }

  if (search) search.addEventListener('input', () => { page = 1; render(); });
  if (filter) filter.addEventListener('change', () => { page = 1; render(); });
  render();
})();

checkBbrStatus();
checkCertStatus();

// ---------------------------------------------------------------------------
// 核心管理页（2026-10-28）：核心集中安装与查看，协议页只做启停。
// ---------------------------------------------------------------------------
const coreGrid = document.getElementById('core-grid');
const CORE_STATE_TEXT = {
  active: ['● 运行中', 'var(--good-bg)', 'var(--good)'],
  inactive: ['○ 未运行', '#f1efe8', '#5f5e5a'],
  failed: ['● 运行失败', '#fff1f0', '#cf3c3c'],
  activating: ['● 启动中', 'var(--amber-bg)', 'var(--amber)'],
  none: ['○ 无服务', '#f1efe8', '#5f5e5a'],
  // 查不到状态、正在停止或重载时不再显示英文原词（2026-11-13 修）：后端 systemctl 没回话时
  // 给的是 unknown，旧卡片显示「已安装 · ● unknown」。
  deactivating: ['● 停止中', 'var(--amber-bg)', 'var(--amber)'],
  reloading: ['● 重载中', 'var(--amber-bg)', 'var(--amber)'],
  unknown: ['? 状态未知', '#f1efe8', '#5f5e5a'],
};

function coreEl(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}

function renderCore(core) {
  const card = coreEl('div', 'core-card');
  const head = coreEl('div', 'core-head');
  head.appendChild(coreEl('div', 'core-name', core.name));
  const pill = coreEl('span', 'status-pill');
  if (core.installed) {
    const stateKey = (typeof core.state === 'string') ? core.state : '';
    const st = Object.prototype.hasOwnProperty.call(CORE_STATE_TEXT, stateKey)
      ? CORE_STATE_TEXT[stateKey]
      : ['● ' + (stateKey || '状态未知'), '#f1efe8', '#5f5e5a'];
    pill.textContent = '已安装 · ' + st[0];
    pill.style.background = st[1];
    pill.style.color = st[2];
  } else {
    pill.textContent = '未安装';
    pill.style.background = '#fff1f0';
    pill.style.color = '#cf3c3c';
  }
  head.appendChild(pill);
  card.appendChild(head);

  const meta = coreEl('div', 'core-meta');
  const line = (label, value) => {
    const row = coreEl('div');
    row.appendChild(document.createTextNode(label + '：'));
    row.appendChild(coreEl('b', '', value));
    meta.appendChild(row);
  };
  line('版本', core.installed ? (core.version || '未知') : '—');
  line('服务', core.service || '—');
  line('用于', Array.isArray(core.used_by) ? core.used_by.filter(x => typeof x === 'string' && x).join('、') : (typeof core.used_by === 'string' ? core.used_by : ''));
  card.appendChild(meta);
  if (core.note) card.appendChild(coreEl('div', 'core-note', core.note));

  const actions = coreEl('div', 'core-actions');
  if (core.installable) {
    const btn = coreEl('button', 'button primary', core.installed ? '重新安装 / 修复' : '⚡ 安装');
    btn.type = 'button';
    btn.addEventListener('click', () => installCore(core, btn));
    actions.appendChild(btn);
    if (core.installed) {
      const del = coreEl('button', 'button danger', '卸载');
      del.type = 'button';
      del.addEventListener('click', () => uninstallCore(core, del));
      actions.appendChild(del);
    }
  }
  if (core.manage) {
    const go = coreEl('button', 'button', core.installable ? '前往使用' : (core.installed ? '前往管理' : '前往安装'));
    go.type = 'button';
    go.addEventListener('click', () => gotoTarget(core.manage));
    actions.appendChild(go);
  }
  card.appendChild(actions);
  return card;
}

let coresSeq = 0;
async function loadCores() {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!coreGrid) return;
  const seq = ++coresSeq;
  try {
    const res = await fetch(location.pathname + 'cores-status', { credentials: 'same-origin' });
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== coresSeq) return;
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      throw new Error('登录已失效，请刷新页面重新登录');
    }
    if (res.ok === false || !json || !json.ok) throw new Error((json && json.error) || ('HTTP ' + res.status));
    coreGrid.textContent = '';
    // 后端异常时 cores 可能不是数组（错误对象/undefined），直接 forEach 会
    // 抛出未处理的 rejection，核心卡片停在「读取中」且没有提示。
    const cores = Array.isArray(json.cores) ? json.cores.filter(c => c && typeof c === 'object') : [];
    if (!cores.length) throw new Error('节点没有返回任何核心信息');
    cores.forEach(core => coreGrid.appendChild(renderCore(core)));
  } catch (e) {
    if (seq === coresSeq) coreGrid.replaceChildren(coreEl('div', 'core-empty', '读取核心状态失败：' + e.message));
  }
}

async function installCore(core, btn) {
  if (!core || !btn || btn.disabled) return;
  if (btn._confirming) return;
  btn._confirming = true;
  let confirmed = false;
  try {
    confirmed = await showConfirm({
      title: (core.installed ? '重新安装 ' : '安装 ') + core.name,
      text: '将从官方 Release 下载并校验 SHA256 后安装，只安装核心程序，不会自动开启任何协议。可能需要一两分钟。',
      icon: '🧱',
      confirmText: '开始安装'
    });
  } finally {
    btn._confirming = false;
  }
  if (!confirmed || btn.disabled) return;
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = '⏳ 正在下载并校验...';
  try {
    const res = await fetch(location.pathname + 'install-core', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'name=' + encodeURIComponent(core.id)
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      alert('登录已过期，请刷新页面重新登录');
      return;
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (res.ok !== false && json && json.ok) showToast(json.message || '安装完成', 'success');
    else alert((json && json.error) || ('安装失败（HTTP ' + res.status + '）'));
  } catch (e) {
    alert('请求异常: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
    await loadCores();
  }
}

async function uninstallCore(core, btn) {
  if (!core || !btn || btn.disabled) return;
  if (btn._confirming) return;
  btn._confirming = true;
  let confirmed = false;
  try {
    confirmed = await showConfirm({
      title: '卸载 ' + core.name,
      text: '将停止并删除 ' + core.name + ' 程序与 systemd 服务。若还有协议在使用它会被拒绝，请先到协议页关闭。协议的配置会保留，重新安装后再开启即可沿用。',
      icon: '🗑️',
      confirmText: '确定卸载',
      isDanger: true
    });
  } finally {
    btn._confirming = false;
  }
  if (!confirmed || btn.disabled) return;
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = '⏳ 正在卸载...';
  try {
    const res = await fetch(location.pathname + 'uninstall-core', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'name=' + encodeURIComponent(core.id)
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      alert('登录已过期，请刷新页面重新登录');
      return;
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (res.ok !== false && json && json.ok) showToast(json.message || '已卸载', 'success');
    else alert((json && json.error) || ('卸载失败（HTTP ' + res.status + '）'));
  } catch (e) {
    alert('请求异常: ' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
    await loadCores();
  }
}

function gotoTarget(target) {
  const [tabId, subId] = String(target).split('/');
  switchTab(tabId, subId);
  if (!(typeof portalSessionExpired !== 'undefined' && portalSessionExpired)) {
    if (tabId === 'cores') loadCores();
    if (tabId === 'users') pollTrafficSpeed();
    if (panelVisible('proxies', 'warp')) checkWarpStatus();
    if (tabId === 'reality') {
      checkRealityStatus();
      checkVmessStatus();
      checkVlessencStatus();
      checkAnytlsStatus();
      checkTuicStatus();
    }
  }
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

document.querySelectorAll('.js-goto').forEach(btn => {
  btn.addEventListener('click', () => gotoTarget(btn.dataset.goto));
});
const btnRefreshCores = document.getElementById('btn-refresh-cores');
if (btnRefreshCores) btnRefreshCores.addEventListener('click', loadCores);
if (location.hash.startsWith('#cores')) loadCores();

// 门户开着时改地址栏哈希、打开同页书签不会重新加载页面，只触发 hashchange；
// 旧实现没监听，地址栏写着 #cores，页面还停在原来的标签（2026-11-12 修）。
function routeFromHash() {
  const target = location.hash.substring(1);
  if (document.getElementById('pane-' + target.split('/')[0])) gotoTarget(target);
}
window.addEventListener('hashchange', routeFromHash);


// 版本检测与一键更新交互
const coreVerDisplay = document.getElementById('core-ver-display');
const portalVerDisplay = document.getElementById('portal-ver-display');
const awgVerDisplay = document.getElementById('awg-ver-display');
const btnUpdateCore = document.getElementById('btn-update-core');
const btnUpdatePortal = document.getElementById('btn-update-portal');
const btnUpdateAwgEngine = document.getElementById('btn-update-awg-engine');
const updateStatusMsg = document.getElementById('update-status-msg');
const btnRecheckUpdate = document.getElementById('btn-recheck-update');

// 版本展示：区分「未安装 / 拿不到远端 / 有新版本 / 最新」四种情况，
// 避免拿不到远端时误报「最新」。
function fmtVer(current, latest, hasUpdate, installed) {
  if (installed === false) return '未安装';
  if (!current || current === '未安装') return '未安装';
  // 后端读不出版本时给的是「未知」（2026-11-04 修）：旧实现照样拼上「（最新）」并隐藏
  // 更新按钮，坏掉 / 读超时的核心被显示成已是最新。
  if (current === '未知') return '未知（本机版本读取失败，无法比对）';
  if (hasUpdate) return current + ' → ' + (latest || '新版本（部分文件尚未完成比对）') + ' 有新版本';
  if (!latest) return current + '（远端未取到，无法比对）';
  return current + '（最新）';
}

// 检测失败时版本栏不能停在「检测中...」（2026-11-12 修）：旧实现接口报错、回 ok:false 或网络中断时
// 直接 return，三栏一直像是还在查。已经显示过的结果不被之后某次失败覆盖。
function markVersionsUnknown() {
  [coreVerDisplay, portalVerDisplay, awgVerDisplay].forEach(el => {
    if (el && /检测中/.test(el.textContent || '')) el.textContent = '检测失败（可点「重新检测」重试）';
  });
}

async function checkVersions(force = false) {
  if (!coreVerDisplay || !portalVerDisplay) return;
  const seq = (checkVersions._seq = (checkVersions._seq || 0) + 1);
  try {
    const res = await fetch(location.pathname + 'check-version' + (force ? '?force=1' : ''), { credentials: 'same-origin' });
    if (seq !== checkVersions._seq) return false;
    if (res.status === 401) { portalSessionExpired = true; markVersionsUnknown(); return false; }
    if (!res.ok) { markVersionsUnknown(); return false; }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== checkVersions._seq) return false;
    if (!json || typeof json !== 'object' || !json.ok) { markVersionsUnknown(); return false; }

    // 核心展示
    coreVerDisplay.textContent = fmtVer(json.core_current, json.core_latest, json.core_has_update, true);
    if (btnUpdateCore) {
      btnUpdateCore.style.display = json.core_has_update ? 'inline-flex' : 'none';
      btnUpdateCore.onclick = () => doUpgrade('core');
    }

    // 面板展示
    portalVerDisplay.textContent = json.portal_update_status === 'unknown'
      ? json.portal_current + '（整包检测不完整，无法确认是否最新）'
      : fmtVer(json.portal_current, json.portal_latest, json.portal_has_update, true);
    if (btnUpdatePortal) {
      btnUpdatePortal.style.display = json.portal_has_update ? 'inline-flex' : 'none';
      btnUpdatePortal.onclick = () => doUpgrade('portal');
    }

    // AmneziaWG 引擎展示
    if (awgVerDisplay) {
      awgVerDisplay.textContent = fmtVer(json.awg_current, json.awg_latest, json.awg_has_update, json.awg_installed);
      if (btnUpdateAwgEngine) {
        btnUpdateAwgEngine.style.display = json.awg_has_update ? 'inline-flex' : 'none';
        btnUpdateAwgEngine.onclick = () => doUpgrade('awg');
      }
    }
    return true;
  } catch (_) { if (seq === checkVersions._seq) markVersionsUnknown(); return false; }
}

async function waitForCoreUpgrade() {
  const deadline = Date.now() + 300000;
  if (portalSessionExpired) {
    throw new Error('登录已失效，请刷新页面重新登录后查看更新结果');
  }
  while (Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 2000));
    let state;
    try {
      const res = await fetch(location.pathname + 'upgrade-status', {credentials:'same-origin'});
      // 会话过期不再空等 5 分钟（2026-11-06 修）
      if (res.status === 401 || portalSessionExpired) {
        portalSessionExpired = true;
        throw new Error('登录已失效，请刷新页面重新登录后查看更新结果');
      }
      if (!res.ok) continue;
      const payload = await res.json();
      if (!payload || typeof payload !== 'object') continue;
      state = (payload.job && typeof payload.job === 'object') ? payload.job : {};
    } catch (e) {
      if (e && String(e.message || '').startsWith('登录已失效')) throw e;
      continue;
    }
    // 把任务自己的结果交给调用方：「未替换现有补丁」「停用中已就位」等不能被「已接受」盖掉
    if (state.state === 'completed') return state;
    if (state.state === 'failed' || state.state === 'interrupted') throw new Error(state.error || '核心更新失败');
  }
  throw new Error('更新任务尚未确认完成，请刷新查看版本状态');
}

async function doUpgrade(target) {
  if (doUpgrade._busy) return;
  if (doUpgrade._confirming) return;
  const names = { core: 'Hysteria 2 官方核心', portal: '控制面板自身', awg: 'AmneziaWG 引擎' };
  const btns = { core: btnUpdateCore, portal: btnUpdatePortal, awg: btnUpdateAwgEngine };
  if (!Object.prototype.hasOwnProperty.call(names, target)) return;
  const btn = btns[target];
  const custom = target === 'core' && coreVerDisplay?.textContent.includes('+');
  // SCRIPT 是 Python 原始字符串：换行写 \n。写成 \\n 到 JS 里是字面的反斜杠加 n，弹窗上显示「\n」（2026-11-13 修）。
  doUpgrade._confirming = true;
  let confirmed = false;
  try {
    confirmed = await showConfirm({
      title: '升级 ' + names[target],
      text: '确定要升级 ' + names[target] + ' 吗？' + (custom ? '\n当前含定制补丁，升级官方核心会替换补丁。' : ''),
      icon: '⬆️',
      confirmText: '开始升级',
      isDanger: custom,
      isWarn: !custom
    });
  } finally {
    doUpgrade._confirming = false;
  }
  if (!confirmed || doUpgrade._busy) return;
  doUpgrade._busy = true;
  let reloading = false;
  if (btn) { btn.disabled = true; btn.textContent = '升级中...'; }
  if (updateStatusMsg) updateStatusMsg.textContent = '正在下载并应用更新，请稍候...';
  try {
    const res = await fetch(location.pathname + 'do-upgrade', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'target=' + encodeURIComponent(target) + (custom ? '&allow_custom=1' : '')
    });
    if (res.status === 401) {
      portalSessionExpired = true;
      const expMsg = '登录已过期，请刷新页面重新登录后再升级';
      alert(expMsg);
      if (updateStatusMsg) updateStatusMsg.textContent = expMsg;
      if (btn) { btn.disabled = false; btn.textContent = '重试升级'; }
      return;
    }
    const json = await res.json().catch(() => null);
    if (res.ok !== false && json && json.ok) {
      if (target === 'core' && json.applying) {
        if (updateStatusMsg) updateStatusMsg.textContent = '更新任务运行中，正在等待验证实际结果...';
        const job = await waitForCoreUpgrade();
        if (job && job.message) json.message = job.message;
      }
      const msg = json.message || '升级已触发';
      if (target === 'portal') {
        // 面板更新会重启门户，新版本起不来时 20 秒后自动回滚再重启：等门户真正恢复再刷新
        // （2026-11-12 修，同「重启服务器」）。旧实现固定 5 秒后刷新，重启稍慢或走了回滚
        // 就落到浏览器的「无法访问此网站」。先等 3 秒，让旧进程退出，免得马上被它应答。
        if (updateStatusMsg) updateStatusMsg.textContent = msg + '，正在等待面板重启完成...';
        await new Promise(resolve => setTimeout(resolve, 3000));
        const back = await waitPortalBack();
        if (updateStatusMsg) updateStatusMsg.textContent = back ? '面板已恢复，正在刷新...' : '面板长时间未恢复，请稍后手动刷新页面';
        if (back) reloading = true;
        if (back) { location.reload(); return; }
        if (btn) { btn.disabled = false; btn.textContent = '重试升级'; }
        return;
      }
      reloading = true;
      if (updateStatusMsg) updateStatusMsg.textContent = msg + '，5 秒后自动刷新页面...';
      setTimeout(() => { try { location.reload(); } finally { doUpgrade._busy = false; } }, 5000);
    } else {
      const errMsg = (json && json.error) || ('升级失败 (HTTP ' + res.status + ')');
      alert(errMsg);
      if (updateStatusMsg) updateStatusMsg.textContent = errMsg;
      if (btn) { btn.disabled = false; btn.textContent = '重试升级'; }
    }
  } catch (e) {
    const errMsg = '升级请求异常: ' + (e && e.message ? e.message : e);
    alert(errMsg);
    if (updateStatusMsg) updateStatusMsg.textContent = errMsg;
    if (btn) { btn.disabled = false; btn.textContent = '重试升级'; }
  } finally {
    if (!reloading) doUpgrade._busy = false;
  }
}

if (btnRecheckUpdate) {
  btnRecheckUpdate.addEventListener('click', async () => {
    if (btnRecheckUpdate.disabled) return;
    btnRecheckUpdate.disabled = true;
    if (updateStatusMsg) updateStatusMsg.textContent = '正在重新检测...';
    try {
      const ok = await checkVersions(true);
      if (updateStatusMsg) updateStatusMsg.textContent = ok ? '检测完成（已主动刷新缓存）' : '检测失败，请检查网络；未把未知结果当成最新';
    } finally { btnRecheckUpdate.disabled = false; }
  });
}

checkVersions();

// 实时吞吐量与网速轮询 (每 2 秒更新一次)
const speedRxEl = document.getElementById('node-speed-rx');
const speedTxEl = document.getElementById('node-speed-tx');
const rxTagEl = document.getElementById('rx-active-tag');
const txTagEl = document.getElementById('tx-active-tag');

// 按当前单位的小数位取整后满 1024 就进位（2026-11-13 修，同后端 format_bytes 与用户弹窗）：
// 旧实现先换算再四舍五入，1048575 B 显示成「1024.00 KB」、1023.6 B/s 显示成「1024 B/s」——
// 首屏服务端渲染的「1.00 MB」两秒后就被轮询改写成「1024.00 KB」。digits[i] 是第 i 级单位的小数位。
function fmtUnits(value, units, digits) {
  let n = Number(value || 0), i = 0;
  if (!Number.isFinite(n) || n < 0) n = 0;
  while (i < units.length - 1 && Number(n.toFixed(digits[i])) >= 1024) { n /= 1024; i++; }
  return n.toFixed(digits[i]) + ' ' + units[i];
}

function fmtSpeed(bytesPerSec) {
  return fmtUnits(bytesPerSec, ['B/s', 'KB/s', 'MB/s'], [0, 1, 2]);
}

let nqStateGen = 0;
let nqFormDirty = false;
let nqMutating = false;
let trafficPollPending = false;
async function pollTrafficSpeed() {
  if (document.hidden || trafficPollPending || portalSessionExpired) return;
  trafficPollPending = true;
  const nqGenAtStart = (typeof nqStateGen === 'number') ? nqStateGen : 0;
  try {
    const res = await fetch(location.pathname + 'traffic-speed', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; return; }
    if (!res.ok) return;
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (!json || typeof json !== 'object' || !json.ok) return;

    if (speedRxEl) speedRxEl.textContent = fmtSpeed(json.node_rx || 0);
    if (speedTxEl) speedTxEl.textContent = fmtSpeed(json.node_tx || 0);

    if (rxTagEl) rxTagEl.className = (json.node_rx > 1024) ? 'speed-badge active' : 'speed-badge';
    if (txTagEl) txTagEl.className = (json.node_tx > 1024) ? 'speed-badge active' : 'speed-badge';

    // 累计用量同样实时更新，避免只能刷新页面后看到新值。
    // 小数位与后端 format_bytes 相同（KB 一位、其余两位），刷新前后同一个数字写法不变。
    const usersMap = (json.users && typeof json.users === 'object' && !Array.isArray(json.users)) ? json.users : null;
    const fmtUsage = value => fmtUnits(value, ['B', 'KB', 'MB', 'GB', 'TB'], [0, 1, 2, 2, 2]);
    const totalUsage = document.getElementById('total-used-bytes');
    if (totalUsage) totalUsage.textContent = fmtUsage(json.total_used_bytes);
    document.querySelectorAll('[data-user-usage]').forEach(el => {
      const uid = el.dataset.userUsage;
      const u = (usersMap && Object.prototype.hasOwnProperty.call(usersMap, uid)) ? usersMap[uid] : null;
      if (!u || typeof u !== 'object') return;
      // 首屏由服务端渲染的是 used_bytes，这里保持一致：
      // 计量未就绪时旧实现会把它换成「计量未就绪」，数字凭空消失。
      el.textContent = fmtUsage(u.used_bytes);
      el.title = u.measured_bytes === null
        ? '计量未就绪，显示的是已记录用量'
        : (u.measurement_ok ? '真实累计用量（自计量开始）' : '计量异常或存在统计缺口；保留最近累计值');
    });

    // 更新各个用户的实时速率标签
    if (usersMap) {
      document.querySelectorAll('[data-user-speed]').forEach(badge => {
        const uid = badge.dataset.userSpeed;
        const u = Object.prototype.hasOwnProperty.call(usersMap, uid) ? usersMap[uid] : null;
        if (u && typeof u === 'object' && ((Number.isFinite(u.rx) && u.rx > 0) || (Number.isFinite(u.tx) && u.tx > 0))) {
          badge.textContent = '↓ ' + fmtSpeed(u.rx) + ' · ↑ ' + fmtSpeed(u.tx);
          badge.className = 'speed-badge active';
        } else {
          badge.textContent = '↓ 0 B/s · ↑ 0 B/s';
          badge.className = 'speed-badge';
        }
      });
    }

    // 同步刷新节点总流量限额进度条、顶部徽章与红色熔断横幅（严格核验代次与在途互斥锁，绝不回滚或覆写用户输入）
    if (json.node_traffic_quota && typeof renderNodeQuotaSummary === 'function') {
      if (!(typeof nqMutating !== 'undefined' && nqMutating)
          && (typeof nqStateGen !== 'number' || nqGenAtStart === nqStateGen)) {
        renderNodeQuotaSummary(json.node_traffic_quota, false, { gen: nqGenAtStart, fromPoll: true });
      }
    }
  } catch (_) {} finally { trafficPollPending = false; }
}

setInterval(() => { if (!document.hidden && !portalSessionExpired && panelVisible('users')) pollTrafficSpeed(); }, 2000);
pollTrafficSpeed();

// 入站代理服务管理 (gost 驱动)
const gostBadge = document.getElementById('gost-badge');
const proxyTbody = document.getElementById('proxy-tbody');
const btnInstallGost = document.getElementById('btn-install-gost');
const proxyModal = document.getElementById('proxy-modal');
const pmClose = document.getElementById('pm-close');
const resPHost = document.getElementById('res-phost');
const resPPort = document.getElementById('res-pport');
const resPUser = document.getElementById('res-puser');
const resPPass = document.getElementById('res-ppass');
const resPUrl = document.getElementById('res-purl');
const resPFmt = document.getElementById('res-pfmt');
const btnCopyPUrl = document.getElementById('btn-copy-purl');
const btnCopyPFmt = document.getElementById('btn-copy-pfmt');

let curProxyServerHost = location.hostname;

// 弹窗打开时把焦点放到关闭按钮、关闭后还回去（2026-11-13 修，同确认框）：旧实现焦点留在背后的
// 触发按钮上，读屏与纯键盘用户不知道弹窗已经打开，关掉后焦点也丢了。
let modalReturnFocus = null;
function focusModal(closeBtn) {
  if (modalReturnFocus === null) modalReturnFocus = document.activeElement || null;
  if (closeBtn && typeof closeBtn.focus === 'function') {
    try { closeBtn.focus(); } catch (_) {}
  }
}
function restoreModalFocus() {
  const target = modalReturnFocus;
  modalReturnFocus = null;
  if (target && typeof target.focus === 'function') {
    try { target.focus(); } catch (_) {}
  }
}

function closeProxyModal() {
  if (proxyModal && proxyModal.classList.contains('show')) {
    proxyModal.classList.remove('show');
    restoreModalFocus();
  }
}
if (pmClose) pmClose.addEventListener('click', closeProxyModal);
if (proxyModal) {
  proxyModal.addEventListener('click', (e) => {
    if (e.target === proxyModal) closeProxyModal();
  });
}

const resPTypeBadge = document.getElementById('res-ptype-badge');
const resPQr = document.getElementById('res-pqr');

function showProxyResult(data) {
  if (!proxyModal) return;
  const host = String(data.host || curProxyServerHost || '');
  const hostPart = (host.includes(':') && !host.startsWith('[')) ? ('[' + host + ']') : host;
  const ptype = String(data.type || 'socks5');
  const safePtype = (ptype === 'socks5' || ptype === 'http' || ptype === 'https') ? ptype : '';
  const url = data.url || (ptype + '://' + encodeURIComponent(data.username || '') + ':' + encodeURIComponent(data.password || '') + '@' + hostPart + ':' + data.port);
  const fmt = data.format || (host + ':' + data.port + ':' + (data.username || '') + ':' + (data.password || ''));

  if (resPTypeBadge) {
    resPTypeBadge.textContent = ptype.toUpperCase();
    resPTypeBadge.className = safePtype ? ('proxy-type ' + safePtype) : 'proxy-type';
  }
  if (resPHost) resPHost.textContent = host;
  if (resPPort) resPPort.textContent = data.port;
  if (resPUser) resPUser.textContent = data.username;
  if (resPPass) resPPass.textContent = data.password;
  if (resPUrl) resPUrl.value = url;
  if (resPFmt) resPFmt.value = fmt;

  if (resPQr) {
    // 统一经安全二维码白名单清洗与隔离渲染，拦截闭合标签逃逸、<!DOCTYPE、style/form/iframe/a/set/use 外链及脚本事件。
    const _qrFallback = '<p style="color:var(--muted);font-size:12px;margin:0;text-align:center">二维码生成失败（服务器可能未安装 qrencode），请复制右侧代理链接导入</p>';
    const _qrRaw = (typeof data.qr === 'string' && data.qr.includes('<svg') && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(data.qr.trim()) && !/<script/i.test(data.qr) && !/<foreignObject\b/i.test(data.qr) && !/\bon[a-z]+\s*=/i.test(data.qr) && !/javascript\s*:/i.test(data.qr)) ? data.qr : '';
    resPQr.innerHTML = (typeof renderSafeQrHtml === 'function')
      ? renderSafeQrHtml(_qrRaw, _qrFallback)
      : ((_qrRaw && !/<\?(?!xml\s)/i.test(_qrRaw) && !/<\/svg>\s*\S/i.test(_qrRaw) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_qrRaw) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_qrRaw) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_qrRaw)) ? _qrRaw : _qrFallback);
  }

  // 代理详情的复制按钮都走统一兜底（2026-11-03 修）：剪贴板接口不可用时旧写法
  // 只弹「复制失败」，现在退回 execCommand，仍不行才提示手动复制。
  if (btnCopyPUrl) {
    btnCopyPUrl.onclick = () => copyWithFeedback(url, btnCopyPUrl, '已复制 ✓');
  }

  if (btnCopyPFmt) {
    btnCopyPFmt.onclick = () => copyWithFeedback(fmt, btnCopyPFmt, '已复制 ✓');
  }

  document.querySelectorAll('[data-copy-field]').forEach(b => {
    b.onclick = async () => {
      const el = document.getElementById(b.dataset.copyField);
      // 走统一的复制兜底（2026-11-03 修）：旧写法 catch 里什么都不做，剪贴板不可用时
      // 点了毫无反应，看起来像按钮坏了。
      if (el) copyWithFeedback(el.textContent, b, '✓');
    };
  });

  proxyModal.classList.add('show');
  focusModal(pmClose);
}

// 绑定秒级一键生成按钮
document.querySelectorAll('.btn-quick-proxy').forEach(btn => {
  btn.addEventListener('click', async () => {
    if (btn.disabled) return;
    const ptype = btn.dataset.ptype;
    const cPortEl = document.getElementById('custom-proxy-port');
    const customPort = cPortEl ? cPortEl.value.trim() : '';
    btn.disabled = true;
    const origText = btn.textContent;
    btn.textContent = '⚡ 正在生成...';
    try {
      let body = 'action=create&type=' + encodeURIComponent(ptype);
      if (customPort) body += '&port=' + encodeURIComponent(customPort);

      const res = await fetch(location.pathname + 'manage-proxy', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body
      });
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        alert('登录已过期，请刷新页面重新登录');
        return;
      }
      const json = await res.json().catch(() => null);
      if (res.ok !== false && json && json.ok) {
        if (cPortEl) cPortEl.value = '';
        showProxyResult(json);
        loadProxyServices();
      } else {
        alert((json && json.error) || ('生成失败 (HTTP ' + res.status + ')'));
      }
    } catch (e) {
      alert('生成异常: ' + (e && e.message ? e.message : e));
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  });
});

if (btnInstallGost) {
  btnInstallGost.addEventListener('click', async () => {
    if (btnInstallGost.disabled) return;
    if (btnInstallGost._confirming) return;
    btnInstallGost._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '安装 GOST 代理服务',
        text: '确定要一键安装或更新 GOST 代理服务吗？系统将自动匹配架构并配置自启。',
        icon: '🧱',
        confirmText: '开始安装'
      });
    } finally {
      btnInstallGost._confirming = false;
    }
    if (!confirmed || btnInstallGost.disabled) return;
    btnInstallGost.disabled = true;
    const origText = btnInstallGost.textContent;
    let installedOk = false;
    btnInstallGost.textContent = '⏳ 正在安装 GOST...';
    try {
      const res = await fetch(location.pathname + 'install-gost', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        alert('登录已过期，请刷新页面重新登录');
        return;
      }
      const json = await res.json().catch(() => null);
      if (res.ok !== false && json && json.ok) {
        installedOk = true;
        alert(json.message || 'GOST 安装成功！服务已就绪。');
        await loadProxyServices();
      } else {
        alert((json && json.error) || ('安装失败 (HTTP ' + res.status + ')，请检查服务器网络或日志'));
      }
    } catch (e) {
      alert('安装请求异常: ' + (e && e.message ? e.message : e));
    } finally {
      btnInstallGost.disabled = false;
      if (!installedOk) btnInstallGost.textContent = origText;
    }
  });
}

async function loadProxyServices() {
  if (!proxyTbody) return;
  const seq = (loadProxyServices._seq = (loadProxyServices._seq || 0) + 1);
  try {
    const res = await fetch(location.pathname + 'proxy-services', { credentials: 'same-origin' });
    if (seq !== loadProxyServices._seq) return;
    if (res.status === 401) {
      portalSessionExpired = true;
      markStatusUnknown(gostBadge, '登录已过期');
      markLoadFailed(proxyTbody, '登录已过期，请刷新页面重新登录');
      return;
    }
    if (!res.ok) {
      markStatusUnknown(gostBadge);
      markLoadFailed(proxyTbody, '代理服务列表加载失败（HTTP ' + res.status + '），请刷新页面重试');
      return;
    }
    const json = await res.json();
    if (seq !== loadProxyServices._seq) return;
    if (!json || !json.ok) {
      markStatusUnknown(gostBadge, json && json.error);
      markLoadFailed(proxyTbody, '代理服务列表加载失败（' + ((json && json.error) || '服务器返回失败') + '），请刷新页面重试');
      return;
    }

    if (gostBadge) {
      if (!json.gost_installed) {
        gostBadge.textContent = '● 未安装 gost';
        gostBadge.style.background = '#fff1f0';
        gostBadge.style.color = '#cf3c3c';
        if (btnInstallGost) {
          btnInstallGost.style.display = 'inline-flex';
          btnInstallGost.textContent = '⚡ 一键安装 GOST';
        }
      } else if (json.gost_active) {
        gostBadge.textContent = '● gost 运行中';
        gostBadge.style.background = 'var(--good-bg)';
        gostBadge.style.color = 'var(--good)';
        if (btnInstallGost) {
          btnInstallGost.style.display = 'none';
        }
      } else {
        gostBadge.textContent = '● gost 未启动';
        gostBadge.style.background = '#f1efe8';
        gostBadge.style.color = '#5f5e5a';
        if (btnInstallGost) {
          btnInstallGost.style.display = 'inline-flex';
          btnInstallGost.textContent = '🔄 重启/修复 GOST';
        }
      }
    }

    const services = (Array.isArray(json.services) ? json.services : []).filter(s => s && typeof s === 'object');
    if (services.length === 0) {
      proxyTbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:24px">暂无代理服务，点击上方「添加代理服务」创建</td></tr>';
      return;
    }
    if (typeof json.host === 'string' && json.host.trim()) curProxyServerHost = json.host.trim();
    const rawHost = String(curProxyServerHost || '');
    const proxyHostPart = (rawHost.includes(':') && !rawHost.startsWith('[')) ? ('[' + rawHost + ']') : rawHost;
    const typeLabel = { socks5: 'SOCKS5', http: 'HTTP', https: 'HTTPS' };
    proxyTbody.innerHTML = services.map(s => {
      const safeTypeClass = Object.prototype.hasOwnProperty.call(typeLabel, s.type) ? s.type : '';
      const safeScheme = safeTypeClass || 'socks5';
      const displayType = safeTypeClass ? typeLabel[safeTypeClass] : String(s.type || '');
      const safeUser = typeof s.username === 'string' ? s.username : '';
      const safePass = typeof s.password === 'string' ? s.password : '';
      const fullUrl = `${safeScheme}://${encodeURIComponent(safeUser)}:${encodeURIComponent(safePass)}@${proxyHostPart}:${s.port}`;
      return `
      <tr>
        <td><span class="proxy-type ${safeTypeClass}">${obEsc(displayType)}</span></td>
        <td><code style="font-size:12px;font-weight:700;color:var(--accent)">:${obEsc(s.port)}</code></td>
        <td><code style="font-size:12px">${obEsc(safeUser)}</code></td>
        <td><code style="font-size:12px">${obEsc(safePass)}</code></td>
        <td>
          <div style="display:flex;align-items:center;gap:6px">
            <code style="font-size:11px;background:var(--soft);padding:2px 6px;border-radius:4px;word-break:break-all">${obEsc(safeScheme)}://${obEsc(safeUser)}:****@${obEsc(proxyHostPart)}:${obEsc(s.port)}</code>
            <button class="button" style="padding:2px 8px;font-size:11px;white-space:nowrap" type="button" data-copy-link="${obEsc(fullUrl)}">复制链接</button>
          </div>
        </td>
        <td><button class="button danger" style="padding:4px 10px;font-size:11px" type="button" data-proxy-del="${obEsc(s.id)}">删除</button></td>
      </tr>`;
    }).join('');

    proxyTbody.querySelectorAll('[data-copy-link]').forEach(btn => {
      btn.addEventListener('click', () => copyWithFeedback(btn.dataset.copyLink, btn, '已复制 ✓'));
    });
    proxyTbody.querySelectorAll('[data-proxy-del]').forEach(btn => {
      btn.addEventListener('click', async () => {
        if (btn.disabled) return;
        if (btn.dataset.confirming === '1') return;
        btn.dataset.confirming = '1';
        let confirmed = false;
        try {
          confirmed = await showConfirm({
            title: '删除代理服务',
            text: '确定删除该代理服务？',
            icon: '🗑️',
            confirmText: '删除',
            isDanger: true
          });
        } finally {
          delete btn.dataset.confirming;
        }
        if (!confirmed || btn.disabled) return;
        btn.disabled = true;
        try {
          const res = await fetch(location.pathname + 'manage-proxy', {
            method: 'POST', credentials: 'same-origin',
            headers: {'Content-Type':'application/x-www-form-urlencoded'},
            body: 'action=delete&id=' + encodeURIComponent(btn.dataset.proxyDel)
          });
          if (res.status === 401) {
            if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
            throw new Error('登录已过期，请刷新页面重新登录');
          }
          const json = await res.json().catch(() => null);
          if (res.ok === false || !json || !json.ok) throw new Error((json && json.error) || ('删除代理失败 (HTTP ' + res.status + ')'));
          await loadProxyServices();
        } catch (err) {
          alert(err.message || '删除代理请求失败');
        } finally { btn.disabled = false; }
      });
    });
  } catch (_) {
    if (seq === loadProxyServices._seq) {
      markStatusUnknown(gostBadge);
      markLoadFailed(proxyTbody, '代理服务列表加载失败，请刷新页面重试');
    }
  }
}

// proxyForm replaced with instant buttons

loadProxyServices();

function closeUserModal() {
  if (typeof userModalSeq !== 'undefined') userModalSeq += 1;
  if (uModal && uModal.classList.contains('show')) {
    uModal.classList.remove('show');
    restoreModalFocus();
  }
}
// 详情异步载入，按键时重新读取可聚焦控件，避免 Tab 进入弹窗背后的删除表单。
document.addEventListener('keydown', e => {
  if (e.key !== 'Tab' || document.querySelector('#custom-confirm-modal.show')) return;
  const dialog = document.querySelector('#user-modal.show, #proxy-modal.show');
  if (!dialog) return;
  const controls = Array.from(dialog.querySelectorAll(
    'button, a[href], input, textarea, select, summary, [tabindex]'
  )).filter(el => {
    if (el.tabIndex < 0 || el.disabled || getComputedStyle(el).visibility !== 'visible') return false;
    // 折叠的 details 内容在部分浏览器仍有布局尺寸，但只有 summary 可聚焦。
    if (el.matches('details:not([open]) > :not(summary), details:not([open]) > :not(summary) *')) return false;
    return el.getClientRects().length > 0;
  });
  const active = document.activeElement;
  const first = controls[0], last = controls[controls.length - 1];
  if (!controls.includes(active) || active === (e.shiftKey ? first : last)) {
    e.preventDefault();
    if (first) (e.shiftKey ? last : first).focus();
  }
});
// Esc 关闭专属连接 / 代理详情弹窗（2026-11-06 加）：确认框已支持 Esc，这两个此前只能点 × 或遮罩。
// 确认框开着时它自己的 Esc 处理优先，这里不抢。
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || document.querySelector('#custom-confirm-modal.show')) return;
  if (uModal && uModal.classList.contains('show')) closeUserModal();
  if (typeof proxyModal !== 'undefined' && proxyModal && proxyModal.classList.contains('show')) closeProxyModal();
});
if (uModalClose) uModalClose.addEventListener('click', closeUserModal);
if (uModal) {
  uModal.addEventListener('click', (e) => {
    if (e.target === uModal) closeUserModal();
  });
}

// 只认最后一次点击的回包（2026-11-04 修）：先点慢的 A、关掉再点 B，A 的回包晚到会把
// B 标题下的内容换成 A 的链接与二维码，管理员复制出去就把 A 的凭据发给了 B 的客户。
let userModalSeq = 0;
// 账号当前连不上时在弹窗顶部说清楚（2026-11-12 修）：旧弹窗只列到期时间，停用 / 到期 /
// 超额的账号也照样给出「可直接发给客户」的链接。
function userStatusBanner(statusText) {
  if (!statusText) return '';
  return '<div style="background:var(--danger-bg);border:1px solid #ffccc7;color:var(--danger);border-radius:12px;'
    + 'padding:10px 14px;font-size:13px;font-weight:600">⚠️ 该账号当前不可用（' + obEsc(statusText)
    + '）：客户端现在连不上，发链接前请先续期、启用或调整流量。</div>';
}

document.querySelectorAll('.btn-user-connect').forEach(btn => {
  btn.addEventListener('click', async () => {
    const mySeq = ++userModalSeq;
    const uid = btn.dataset.uid;
    const token = btn.dataset.token;
    let userKey = btn.dataset.key;
    if (!uModal || !uModalBody) return;
    
    if (uModalTitle) uModalTitle.textContent = '用户专属连接: ' + uid;
    if (uModalSub) uModalSub.textContent = '正在获取专属配置与独立连接页...';
    uModalBody.innerHTML = '<div style="text-align:center;padding:36px;color:var(--muted)">加载专属数据中...</div>';
    uModal.classList.add('show');
    focusModal(uModalClose);
    
    try {
      const res = await fetch('/' + token + '/user-config?user_id=' + encodeURIComponent(uid), { credentials: 'same-origin' });
      // 先经 Response.prototype.json 解析：401/429/404/503 都带有明确中文原因；
      // 若网关返回非 JSON 502 错误页则优雅回退为含状态码提示，不暴露底层 SyntaxError。
      const json = await res.json().catch(() => null);
      if (mySeq !== userModalSeq) return;
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        throw new Error('登录已失效，请刷新页面重新登录');
      }
      if (res.ok === false || !json || !json.ok) throw new Error((json && json.error) || ('网络请求异常 (HTTP ' + res.status + ')'));
      
      if (uModalSub) uModalSub.textContent = (typeof json.note === 'string' && json.note) ? ('备注: ' + json.note) : '专属独立配置与下载链接';
      if (typeof json.share_key === 'string' && json.share_key) {
        userKey = json.share_key;
        if (btn && btn.dataset) btn.dataset.key = json.share_key;
      }
      
      const encKey = encodeURIComponent(userKey || '');
      const shareUrl = location.origin + '/' + token + '/u/' + encodeURIComponent(uid) + '?k=' + encKey;
      // 与客户分享页一致也给 sing-box 订阅（2026-11-13 加）：接口一直回着 sing_box，旧弹窗只用了
      // Clash 那份，用 sing-box / Hiddify 的客户只能让管理员另开分享页去找。
      const singSubPath = '/' + token + '/u/' + encodeURIComponent(uid) + '/sing-box.json?k=' + encKey;
      // 其它已启用协议的直链，与客户分享页一致（2026-11-13 加）：UDP 不通的客户要靠 Reality / VMess
      // 等 TCP 协议兜底，旧弹窗只有 Hy2 一条，管理员只能另开分享页去找。
      const extraLinksHtml = (Array.isArray(json.extra_links) ? json.extra_links : [])
        .filter(x => x && typeof x === 'object' && typeof x.uri === 'string' && x.uri)
        .map((x, i) => `
            <div>
              <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:4px">${obEsc(x.label || '备用协议')} 直链（UDP 不通时用）:</div>
              <textarea id="um-extra-${i}" class="link" aria-label="${obEsc(x.label || '备用协议')} 直链" style="height:52px;font-size:11px" readonly>${obEsc(x.uri)}</textarea>
              <div style="margin-top:6px"><button class="button" style="padding:6px 14px;font-size:11px" type="button" data-modal-copy="um-extra-${i}">复制 ${obEsc(x.label || '备用协议')} 直链</button></div>
            </div>`).join('');
      
      // 统一用 fmtBytes：旧写法把已用强制成 MB、配额强制成 GB，
      // 小配额（如 500 MB）会显示成「0.5 GB」，大用量则是「1536.0 MB」。
      // 与用户表、后端 format_bytes 同一写法（2026-11-13 修）：此前 KB 显示两位小数，
      // 同一个用量在表格里是「1.5 KB」、弹窗里是「1.50 KB」。
      const fmtBytes = v => fmtUnits(v, ['B', 'KB', 'MB', 'GB', 'TB'], [0, 1, 2, 2, 2]);
      const hasLimit = typeof json.traffic_limit === 'number' && Number.isFinite(json.traffic_limit) && json.traffic_limit > 0;
      let trafficText = hasLimit
        ? (fmtBytes(json.traffic_used) + ' / ' + fmtBytes(json.traffic_limit))
        : (fmtBytes(json.traffic_used) + ' (不限)');
      // 与后端 _expiry_text 同一条规则：只有「没有到期时间」才是永久。
      // 旧阈值 2e9（2033 年）会把十年有效的用户显示成永久有效（2026-10-30 修）。
      // 优先用服务端渲染的文本（带服务器时区），与用户表 / 分享页一字不差（2026-11-04 修）
      let expireText = (typeof json.expires_text === 'string' && json.expires_text) ? json.expires_text : '';
      if (!expireText) {
        if (json.expires_at === null || json.expires_at === undefined) {
          expireText = '永久有效';
        } else if (typeof json.expires_at === 'number' && Number.isFinite(json.expires_at)) {
          const dt = new Date(json.expires_at * 1000);
          expireText = Number.isFinite(dt.getTime()) ? dt.toLocaleString() : '未知';
        } else {
          expireText = '未知';
        }
      }
      const hasIpLimit = typeof json.ip_limit === 'number' && Number.isFinite(json.ip_limit) && json.ip_limit > 0;
      let ipText = hasIpLimit ? (json.ip_limit + ' IP') : '不限';
      
      const _umQrFallback = '<p style="color:var(--muted)">二维码生成失败（服务器可能未安装 qrencode），请复制节点直链导入</p>';
      const _umQrPre = (typeof json.qr_svg === 'string' && json.qr_svg.includes('<svg') && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(json.qr_svg.trim()) && !/<script/i.test(json.qr_svg) && !/<foreignObject\b/i.test(json.qr_svg) && !/\bon[a-z]+\s*=/i.test(json.qr_svg) && !/javascript\s*:/i.test(json.qr_svg)) ? json.qr_svg : '';
      const _umQrHtml = (typeof renderSafeQrHtml === 'function')
        ? renderSafeQrHtml(_umQrPre, _umQrFallback)
        : ((_umQrPre && !/<\?(?!xml\s)/i.test(_umQrPre) && !/<\/svg>\s*\S/i.test(_umQrPre) && !/<!\s*(?:doctype|entity|\[cdata\[)/i.test(_umQrPre) && !/<(?:style|iframe|form|a|set|animate|image|object|embed)\b/i.test(_umQrPre) && !/\b(?:xlink:)?href\s*=\s*["']\s*(?!#)/i.test(_umQrPre)) ? _umQrPre : _umQrFallback);

      uModalBody.innerHTML = `${userStatusBanner(json.status_text)}
        <div class="user-meta-bar">
          <span>📅 到期: <b>${obEsc(expireText)}</b></span>
          <span>📊 流量: <b>${obEsc(trafficText)}</b></span>
          <span>📱 IP限制: <b>${obEsc(ipText)}</b></span>
        </div>
        
        <div style="background:var(--accent-soft);border:1px solid var(--line);border-radius:12px;padding:12px 14px">
          <div style="font-size:12px;font-weight:700;color:var(--accent);margin-bottom:6px">个人订阅页（可发给该用户）</div>
          <div class="input-with-action">
            <input type="text" id="um-share-url" aria-label="专属连接页面链接" value="${obEsc(shareUrl)}" readonly style="font-size:12px;height:38px">
            <button class="button primary" style="padding:0 12px;height:38px;font-size:12px" type="button" data-modal-copy="um-share-url">复制页面链接</button>
            <a class="button" style="padding:0 12px;height:38px;font-size:12px" href="${obEsc(shareUrl)}" target="_blank" rel="noopener noreferrer">打开页面 ↗</a>
          </div>
        </div>

        <div class="user-connect-grid">
          <div class="modal-qr-panel">
            <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:8px">专属二维码扫码导入</div>
            <div class="qr-frame" style="margin:0 auto;max-width:210px;padding:8px">${_umQrHtml}</div>
            <div style="font-size:11px;color:var(--muted);margin-top:8px">Shadowrocket / v2rayNG / Nekobox</div>
          </div>
          <div style="display:flex;flex-direction:column;gap:12px">
            <div>
              <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:4px">专属节点直链 (URI):</div>
              <textarea id="um-uri" class="link" aria-label="Hy2 节点直链" style="height:65px;font-size:11px" readonly>${obEsc(json.uri)}</textarea>
              <div style="margin-top:6px;display:flex;gap:8px">
                <button class="button primary" style="padding:6px 14px;font-size:11px" type="button" data-modal-copy="um-uri">复制直链</button>
              </div>
            </div>
            ${extraLinksHtml}
            <div>
              <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:4px">Clash / Mihomo 专属订阅链接:</div>
              <div class="input-with-action">
                <input type="text" id="um-clash-sub" aria-label="Clash 订阅链接" value="${obEsc(location.origin + '/' + token + '/u/' + encodeURIComponent(uid) + '/clash.yaml?k=' + encKey)}" readonly style="font-size:11px;height:36px">
                <button class="button primary" style="padding:0 12px;height:36px;font-size:11px" type="button" data-modal-copy="um-clash-sub">复制订阅</button>
                <a class="button" style="padding:0 10px;height:36px;font-size:11px" href="${obEsc('/' + token + '/u/' + encodeURIComponent(uid) + '/clash.yaml?k=' + encKey)}" download="clash-${obEsc(uid)}.yaml">下载 ↓</a>
              </div>
              <details style="margin-top:6px">
                <summary style="font-size:11px;color:var(--muted)">查看/复制配置文本</summary>
                <textarea id="um-clash" class="link" aria-label="Clash 配置文本" style="height:65px;font-size:10px;margin-top:4px" readonly>${obEsc(json.clash)}</textarea>
                <div style="margin-top:4px"><button class="button" style="padding:2px 8px;font-size:10px" type="button" data-modal-copy="um-clash">复制文本</button></div>
              </details>
            </div>
            <div>
              <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:4px">Sing-box 专属订阅链接:</div>
              <div class="input-with-action">
                <input type="text" id="um-sing-sub" aria-label="Sing-box 订阅链接" value="${obEsc(location.origin + singSubPath)}" readonly style="font-size:11px;height:36px">
                <button class="button primary" style="padding:0 12px;height:36px;font-size:11px" type="button" data-modal-copy="um-sing-sub">复制订阅</button>
                <a class="button" style="padding:0 10px;height:36px;font-size:11px" href="${obEsc(singSubPath)}" download="sing-box-${obEsc(uid)}.json">下载 ↓</a>
              </div>
              <details style="margin-top:6px">
                <summary style="font-size:11px;color:var(--muted)">查看/复制配置文本</summary>
                <textarea id="um-sing" class="link" aria-label="Sing-box 配置文本" style="height:65px;font-size:10px;margin-top:4px" readonly>${obEsc(json.sing_box)}</textarea>
                <div style="margin-top:4px"><button class="button" style="padding:2px 8px;font-size:10px" type="button" data-modal-copy="um-sing">复制文本</button></div>
              </details>
            </div>
          </div>
        </div>
      `;
      
      uModalBody.querySelectorAll('[data-modal-copy]').forEach(b => {
        b.addEventListener('click', async () => {
          const target = document.getElementById(b.dataset.modalCopy);
          if (!target) return;
          const text = target.value || target.textContent || '';
          // 用户弹窗里同样要处理失败：非 HTTPS 或权限被拒时会 reject，
          // 旧实现没有 catch，按钮静默无反应且控制台报未处理 rejection。
          copyWithFeedback(text, b, '已复制 ✓');
        });
      });
      
    } catch (err) {
      if (mySeq !== userModalSeq) return;
      uModalBody.innerHTML = `<div style="text-align:center;padding:24px;color:var(--danger)">加载失败: ${obEsc(err.message)}</div>`;
    }
  });
});

/* ==================== AmneziaWG 抗 DPI 协议管理 ==================== */
const awgBadge = document.getElementById('awg-badge');
const awgInstallBox = document.getElementById('awg-install-box');
const btnInstallAwg = document.getElementById('btn-install-awg');
const btnDoInstallAwg = document.getElementById('btn-do-install-awg');
const awgLineSelect = document.getElementById('awg-line-select');
const awgEndpointInput = document.getElementById('awg-endpoint-input');
const awgMetaBox = document.getElementById('awg-meta');
const awgMetaLine = document.getElementById('awg-meta-line');
const awgMetaPort = document.getElementById('awg-meta-port');
const awgMetaPeers = document.getElementById('awg-meta-peers');
const awgMetaChip = document.getElementById('awg-meta-chip');
const awgPanel = document.getElementById('awg-panel');
const awgPeerTbody = document.getElementById('awg-peer-tbody');
const awgPeerName = document.getElementById('awg-peer-name');
const awgPeerEndpoint = document.getElementById('awg-peer-endpoint');
const btnAddAwgPeer = document.getElementById('btn-add-awg-peer');
const btnSwitchAwgLine = document.getElementById('btn-switch-awg-line');
const btnUpdateAwg = document.getElementById('btn-update-awg');
let awgCurrentEndpoint = '';
let awgCurrentLine = '3';

function awgPost(endpoint, params) {
  return fetch(location.pathname + endpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params || {}).toString()
  }).then(async r => {
    if (r.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      return { ok: false, error: '登录已过期，请刷新页面重新登录' };
    }
    const data = await r.json().catch(() => null);
    if (!data || typeof data !== 'object') {
      return { ok: false, error: '服务返回非 JSON 响应 (HTTP ' + r.status + ')' };
    }
    if (r.ok === false && data.ok !== false) {
      return Object.assign({}, data, { ok: false, error: data.error || ('请求失败 (HTTP ' + r.status + ')') });
    }
    return data;
  }).catch(e => ({ ok: false, error: '请求异常: ' + (e && e.message ? e.message : e) }));
}

function setAwgBadge(text, bg, color) {
  if (!awgBadge) return;
  awgBadge.textContent = text;
  awgBadge.style.background = bg;
  awgBadge.style.color = color;
}

async function loadAwgState() {
  if (!awgBadge) return;
  const seq = (loadAwgState._seq = (loadAwgState._seq || 0) + 1);
  try {
    const res = await fetch(location.pathname + 'awg-state', { credentials: 'same-origin' });
    if (seq !== loadAwgState._seq) return;
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      markStatusUnknown(awgBadge, '登录已过期');
      return;
    }
    if (!res.ok) { markStatusUnknown(awgBadge); return; }
    const json = await res.json();
    if (seq !== loadAwgState._seq) return;
    if (!json || !json.ok) { markStatusUnknown(awgBadge, json && json.error); return; }

    awgCurrentEndpoint = typeof json.endpoint === 'string' ? json.endpoint : '';
    awgCurrentLine = (typeof json.line === 'string' && json.line) ? json.line : '3';
    if (awgEndpointInput && !awgEndpointInput.value) awgEndpointInput.value = awgCurrentEndpoint;
    if (awgPeerEndpoint && !awgPeerEndpoint.value) awgPeerEndpoint.value = awgCurrentEndpoint;
    if (awgMetaChip) awgMetaChip.textContent = json.installed ? ('AWG ' + awgCurrentLine + '.x') : '未安装';

    if (!json.installed) {
      setAwgBadge('● 未安装 AmneziaWG', '#fff1f0', '#cf3c3c');
      if (awgMetaBox) awgMetaBox.style.display = 'none';
      if (awgPanel) awgPanel.style.display = 'none';
      if (awgInstallBox) awgInstallBox.style.display = 'none';
      if (btnInstallAwg) { btnInstallAwg.style.display = 'inline-flex'; btnInstallAwg.textContent = '⚡ 一键安装 AmneziaWG'; }
      return;
    }

    if (awgLineSelect && awgCurrentLine) awgLineSelect.value = awgCurrentLine;

    if (json.active) {
      setAwgBadge('● AmneziaWG 运行中', 'var(--good-bg)', 'var(--good)');
    } else {
      setAwgBadge('● AmneziaWG 已安装未运行', '#f1efe8', '#5f5e5a');
    }
    if (btnInstallAwg) btnInstallAwg.style.display = 'none';
    if (awgInstallBox) awgInstallBox.style.display = 'none';
    if (awgMetaBox) awgMetaBox.style.display = 'flex';
    if (awgMetaLine) awgMetaLine.textContent = '协议线 AWG ' + awgCurrentLine + '.x';
    if (awgMetaPort) awgMetaPort.textContent = 'UDP ' + (json.port || '未知');
    if (awgMetaPeers) awgMetaPeers.textContent = '客户端 ' + (json.peer_count || 0) + ' 个';
    if (awgPanel) awgPanel.style.display = 'block';

    renderAwgPeers(Array.isArray(json.peers) ? json.peers : []);
  } catch (e) { if (seq === loadAwgState._seq) markStatusUnknown(awgBadge); }   // 不弹窗，只在徽章上标出查询失败
}

// 创建时间按浏览器本地时间显示（2026-11-13 修）：awgctl 存的是 UTC（…Z），旧实现原样显示，
// 国内看到的钟点差 8 小时。原文留在悬停提示里；解析不了的值照原样显示。
function fmtAwgCreated(value) {
  const d = typeof value === 'string' && value ? new Date(value) : null;
  if (!d || isNaN(d.getTime())) return value || '-';
  const pad = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate())
    + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function renderAwgPeers(peers) {
  if (!awgPeerTbody) return;
  const safePeers = (Array.isArray(peers) ? peers : []).filter(p => p && typeof p === 'object' && typeof p.name === 'string' && p.name);
  if (!safePeers.length) {
    awgPeerTbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">暂无客户端，用上方表单新增</td></tr>';
    return;
  }
  awgPeerTbody.innerHTML = safePeers.map(p => {
    const enc = encodeURIComponent(p.name);
    const safeEnc = obEsc(enc);
    const bs = 'padding:3px 10px;font-size:11px';
    return '<tr data-awg-endpoint="' + obEsc(p.endpoint || '') + '">'
      // 名称/地址虽受后端正则限制，仍统一走 obEsc —— 与其他表格保持同一套转义习惯。
      + '<td><strong>' + obEsc(p.name) + '</strong></td>'
      + '<td>' + obEsc(p.address) + '</td>'
      + '<td style="color:var(--muted);font-size:11.5px" title="' + obEsc(p.created_at || '') + '">'
      + obEsc(fmtAwgCreated(p.created_at)) + '</td>'
      + '<td style="white-space:nowrap">'
      + '<button class="button" type="button" data-awg-conf="' + safeEnc + '" style="' + bs + '">下载配置</button> '
      + '<button class="button" type="button" data-awg-qr="' + safeEnc + '" style="' + bs + '">二维码</button> '
      + '<button class="button" type="button" data-awg-del="' + safeEnc + '" style="' + bs + ';color:var(--danger)">删除</button>'
      + '</td></tr>';
  }).join('');

  awgPeerTbody.querySelectorAll('[data-awg-conf]').forEach(b => {
    b.addEventListener('click', () => {
      const row = b.closest('tr');
      const endpoint = row && row.dataset.awgEndpoint ? '&endpoint=' + encodeURIComponent(row.dataset.awgEndpoint) : '';
      window.open(location.pathname + 'awg-conf?name=' + b.getAttribute('data-awg-conf') + endpoint, '_blank', 'noopener,noreferrer');
    });
  });
  awgPeerTbody.querySelectorAll('[data-awg-qr]').forEach(b => {
    b.addEventListener('click', () => {
      const row = b.closest('tr');
      const endpoint = row && row.dataset.awgEndpoint ? '&endpoint=' + encodeURIComponent(row.dataset.awgEndpoint) : '';
      window.open(location.pathname + 'awg-qr.svg?name=' + b.getAttribute('data-awg-qr') + endpoint, '_blank', 'noopener,noreferrer');
    });
  });
  awgPeerTbody.querySelectorAll('[data-awg-del]').forEach(b => {
    b.addEventListener('click', async () => {
      if (b.disabled) return;
      if (globalThis._awgMutating) return;
      if (b.dataset.confirming === '1') return;
      const rawName = b.getAttribute('data-awg-del') || '';
      let n = rawName;
      try { n = decodeURIComponent(rawName); } catch (_) { n = rawName; }
      if (!n) return;
      b.dataset.confirming = '1';
      let confirmed = false;
      try {
        confirmed = await showConfirm({
          title: '删除 AWG 客户端',
          text: '确认删除客户端「' + n + '」？该客户端会立即断开连接。',
          icon: '🗑️',
          confirmText: '删除',
          isDanger: true
        });
      } finally {
        delete b.dataset.confirming;
      }
      if (!confirmed || b.disabled) return;
      if (globalThis._awgMutating) return;
      // 请求期间禁用按钮并加共享写锁（2026-11-04 修 / 第 80 批加固）：防双击与跨按钮并发写冲突。
      globalThis._awgMutating = true;
      b.disabled = true;
      try {
        const json = await awgPost('manage-amneziawg', { action: 'peer_del', name: n });
        if (json && json.ok) { showToast('已删除客户端 ' + n, 'success'); await loadAwgState(); }
        else { alert((json && json.error) || '删除失败'); }
      } catch (err) {
        alert('删除失败: ' + (err && err.message ? err.message : err));
      } finally {
        globalThis._awgMutating = false;
        b.disabled = false;
      }
    });
  });
}

if (btnInstallAwg) {
  btnInstallAwg.addEventListener('click', () => {
    if (!awgInstallBox) return;
    awgInstallBox.style.display = (awgInstallBox.style.display === 'none') ? 'block' : 'none';
  });
}

if (btnDoInstallAwg) {
  btnDoInstallAwg.addEventListener('click', async () => {
    if (btnDoInstallAwg.disabled) return;
    if (btnDoInstallAwg._confirming) return;
    const line = awgLineSelect ? awgLineSelect.value : '3';
    const endpoint = awgEndpointInput ? awgEndpointInput.value.trim() : '';
    if (!endpoint) { alert('请填写客户端连接地址（域名或公网 IP）'); return; }
    btnDoInstallAwg._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '安装 AmneziaWG',
        text: '确认安装 AmneziaWG（协议线 AWG ' + line + '.x）？\n\n会下载自建静态二进制并启动独立服务，不影响现有的 Hysteria 2。',
        icon: '🧱',
        confirmText: '开始安装'
      });
    } finally {
      btnDoInstallAwg._confirming = false;
    }
    if (!confirmed || btnDoInstallAwg.disabled) return;
    btnDoInstallAwg.disabled = true;
    const orig = btnDoInstallAwg.textContent;
    btnDoInstallAwg.textContent = '⏳ 安装中，请稍候...';
    try {
      const json = await awgPost('install-amneziawg', { line: line, endpoint: endpoint });
      if (json && json.ok) { showToast(json.message || '安装完成', 'success'); loadAwgState(); }
      else { alert((json && json.error) || '安装失败'); }
    } catch (err) {
      alert('安装失败: ' + (err && err.message ? err.message : err));
    } finally {
      btnDoInstallAwg.disabled = false;
      btnDoInstallAwg.textContent = orig;
    }
  });
}

if (btnAddAwgPeer) {
  btnAddAwgPeer.addEventListener('click', async () => {
    if (btnAddAwgPeer.disabled) return;
    if (globalThis._awgMutating) return;
    const name = awgPeerName ? awgPeerName.value.trim() : '';
    const endpoint = (awgPeerEndpoint && awgPeerEndpoint.value.trim()) || awgCurrentEndpoint;
    if (!name) { alert('请填写客户端名称'); return; }
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(name)) { alert('名称须以字母或数字开头，仅允许字母、数字、点、下划线、连字符，且不超过 32 字符'); return; }
    if (!endpoint) { alert('请填写连接地址'); return; }
    // Open the tab synchronously in the click gesture; browsers block window.open
    // after an await because it no longer has transient user activation.
    const confTab = window.open('about:blank', '_blank');
    try { if (confTab) confTab.opener = null; } catch (_) {}
    globalThis._awgMutating = true;
    btnAddAwgPeer.disabled = true;
    try {
      const json = await awgPost('manage-amneziawg', { action: 'peer_add', name: name, endpoint: endpoint });
      if (json && json.ok) {
        if (awgPeerName) awgPeerName.value = '';
        const confUrl = location.pathname + 'awg-conf?name=' + encodeURIComponent(name)
          + '&endpoint=' + encodeURIComponent(endpoint);
        if (confTab && !confTab.closed) {
          confTab.location = confUrl;
          showToast('已新增客户端 ' + name + '，正在打开配置', 'success');
        } else {
          showToast('客户端已新增，请用列表中的“配置”按钮打开配置', 'success');
        }
        await loadAwgState();
      } else {
        if (confTab && !confTab.closed) confTab.close();
        alert((json && json.error) || '新增失败');
      }
    } catch (e) {
      if (confTab && !confTab.closed) confTab.close();
      alert('新增失败: ' + (e && e.message ? e.message : e));
    } finally {
      globalThis._awgMutating = false;
      btnAddAwgPeer.disabled = false;
    }
  });
}

if (btnSwitchAwgLine) {
  btnSwitchAwgLine.addEventListener('click', async () => {
    if (btnSwitchAwgLine.disabled) return;
    if (globalThis._awgMutating) return;
    if (btnSwitchAwgLine._confirming) return;
    // 只有两条协议线，直接切到另一条（2026-11-13 修，同终端菜单）：旧实现先弹原生输入框让人手打 2 / 3，
    // 打成当前线还要再弹一次「无需切换」。
    const target = awgCurrentLine === '3' ? '2' : '3';
    btnSwitchAwgLine._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '切换 AWG 协议线',
        text: '确认从 AWG ' + awgCurrentLine + '.x 切换到 AWG ' + target + '.x？\n'
          + (target === '3' ? 'AWG 3.x 含头部保护与抗行为分析。' : 'AWG 2.x 参数体系稳定。') + '\n'
          + '切换会重新生成全部混淆参数，所有已发放的客户端配置都会立即失效，必须重新导出。',
        icon: '⚠️',
        confirmText: '切换到 AWG ' + target + '.x',
        isDanger: true
      });
    } finally {
      btnSwitchAwgLine._confirming = false;
    }
    if (!confirmed || btnSwitchAwgLine.disabled) return;
    if (globalThis._awgMutating) return;
    // 请求期间禁用并加共享写锁（2026-11-04 修 / 第 80 批加固）：确保状态刷新完成前不重复提交。
    globalThis._awgMutating = true;
    btnSwitchAwgLine.disabled = true;
    try {
      const json = await awgPost('manage-amneziawg', { action: 'set_line', line: target });
      if (json && json.ok) { showToast(json.message || '已切换协议线', 'success'); await loadAwgState(); }
      else { alert((json && json.error) || '切换失败'); }
    } catch (err) {
      alert('切换失败: ' + (err && err.message ? err.message : err));
    } finally {
      globalThis._awgMutating = false;
      btnSwitchAwgLine.disabled = false;
    }
  });
}

if (btnUpdateAwg) {
  btnUpdateAwg.addEventListener('click', async () => {
    if (btnUpdateAwg.disabled) return;
    if (globalThis._awgMutating) return;
    if (btnUpdateAwg._confirming) return;
    btnUpdateAwg._confirming = true;
    let confirmed = false;
    try {
      confirmed = await showConfirm({
        title: '更新 AmneziaWG',
        text: '确认更新 AmneziaWG 二进制？协议线与混淆参数保持不变，客户端无需重新导入。',
        icon: '⬆️',
        confirmText: '开始更新',
        isWarn: true
      });
    } finally {
      btnUpdateAwg._confirming = false;
    }
    if (!confirmed || btnUpdateAwg.disabled) return;
    if (globalThis._awgMutating) return;
    globalThis._awgMutating = true;
    btnUpdateAwg.disabled = true;
    try {
      const json = await awgPost('manage-amneziawg', { action: 'update' });
      if (json && json.ok) { showToast(json.message || '更新完成', 'success'); await loadAwgState(); }
      else { alert((json && json.error) || '更新失败'); }
    } catch (err) {
      alert('更新失败: ' + (err && err.message ? err.message : err));
    } finally {
      globalThis._awgMutating = false;
      btnUpdateAwg.disabled = false;
    }
  });
}

loadAwgState();

// ============================================================================
// 节点总流量限额与自动硬熔断交互与实时渲染
// ============================================================================
const nqEls = {
  banner: document.getElementById('node-quota-alert-banner'),
  bannerTitle: document.getElementById('nq-banner-title'),
  bannerDesc: document.getElementById('nq-banner-desc'),
  bannerGoto: document.getElementById('btn-quota-banner-goto'),
  headerBadge: document.getElementById('node-quota-header-badge'),
  card: document.getElementById('node-quota-card'),
  pill: document.getElementById('nq-status-pill'),
  usageText: document.getElementById('nq-usage-text'),
  usageUsed: document.getElementById('nq-usage-used'),
  usageLimit: document.getElementById('nq-usage-limit'),
  remainingText: document.getElementById('nq-remaining-text'),
  percentText: document.getElementById('nq-percent-text'),
  progressBar: document.getElementById('nq-progress-bar'),
  metaMode: document.getElementById('nq-meta-mode'),
  metaIfaces: document.getElementById('nq-meta-ifaces'),
  metaReset: document.getElementById('nq-meta-reset'),
  tripNotice: document.getElementById('nq-trip-notice'),
  settingsPanel: document.getElementById('nq-settings-panel'),
  btnToggleSettings: document.getElementById('btn-nq-toggle-settings'),
  toggleLabel: document.getElementById('nq-toggle-label'),
  btnCollapseSettings: document.getElementById('btn-nq-collapse-settings'),
  enabled: document.getElementById('nq-enabled'),
  limitGb: document.getElementById('nq-limit-gb'),
  mode: document.getElementById('nq-mode'),
  resetMode: document.getElementById('nq-reset-mode'),
  resetTzWrap: document.getElementById('nq-reset-tz-wrap'),
  resetTz: document.getElementById('nq-reset-tz'),
  resetDayWrap: document.getElementById('nq-reset-day-wrap'),
  resetDay: document.getElementById('nq-reset-day'),
  resetTimeWrap: document.getElementById('nq-reset-time-wrap'),
  resetHour: document.getElementById('nq-reset-hour'),
  resetMinute: document.getElementById('nq-reset-minute'),
  calibrateGb: document.getElementById('nq-calibrate-gb'),
  btnSave: document.getElementById('btn-nq-save'),
  btnReset: document.getElementById('btn-nq-reset'),
  btnRefresh: document.getElementById('btn-nq-refresh'),
  msg: document.getElementById('nq-msg'),
};

let nqFormSynced = false;
let nqSettingsOpen = false;

[nqEls.enabled, nqEls.limitGb, nqEls.mode, nqEls.resetMode, nqEls.resetTz,
 nqEls.resetDay, nqEls.resetHour, nqEls.resetMinute, nqEls.calibrateGb].forEach(el => {
  if (!el || typeof el.addEventListener !== 'function') return;
  el.addEventListener('input', () => { nqFormDirty = true; });
  el.addEventListener('change', () => { nqFormDirty = true; });
});

function nqSetSettingsOpen(open) {
  nqSettingsOpen = !!open;
  if (nqEls.settingsPanel) {
    nqEls.settingsPanel.hidden = !nqSettingsOpen;
    if (nqEls.settingsPanel.classList) {
      nqEls.settingsPanel.classList.toggle('is-open', nqSettingsOpen);
    }
  }
  if (nqEls.btnToggleSettings) {
    nqEls.btnToggleSettings.setAttribute('aria-expanded', nqSettingsOpen ? 'true' : 'false');
    if (nqEls.btnToggleSettings.classList) {
      nqEls.btnToggleSettings.classList.toggle('is-open', nqSettingsOpen);
    }
  }
  if (nqEls.toggleLabel) {
    nqEls.toggleLabel.textContent = nqSettingsOpen ? '收起设置' : '⚙️ 修改设置';
  }
}

nqSetSettingsOpen(false);

function nqFmtBytes(val) {
  if (typeof fmtUnits === 'function') {
    return fmtUnits(val, ['B', 'KB', 'MB', 'GB', 'TB'], [0, 1, 2, 2, 2]);
  }
  const n = Number(val || 0);
  return (Number.isFinite(n) && n >= 0 ? Math.round(n) : 0) + ' B';
}

function nqFmtUtcTime(ts) {
  const sec = Number(ts || 0);
  if (!Number.isFinite(sec) || sec <= 0) return '';
  try {
    return new Date(sec * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch (_) {
    return '';
  }
}

function nqSetMsg(text, kind) {
  if (!nqEls.msg) return;
  nqEls.msg.textContent = text || '';
  nqEls.msg.className = 'nq-msg' + (kind ? (' ' + kind) : '');
}

function nqPad2(val) {
  const n = Number(val);
  const safe = Number.isFinite(n) ? Math.max(0, Math.floor(n)) : 0;
  return safe < 10 ? ('0' + safe) : String(safe);
}

function nqSyncResetDayVisibility() {
  if (!nqEls.resetMode) return;
  const isMonthly = nqEls.resetMode.value !== 'cumulative';
  if (nqEls.resetTzWrap) nqEls.resetTzWrap.style.display = isMonthly ? '' : 'none';
  if (nqEls.resetDayWrap) nqEls.resetDayWrap.style.display = isMonthly ? '' : 'none';
  if (nqEls.resetTimeWrap) nqEls.resetTimeWrap.style.display = isMonthly ? '' : 'none';
  if (nqEls.resetTz) nqEls.resetTz.disabled = !isMonthly;
  if (nqEls.resetDay) nqEls.resetDay.disabled = !isMonthly;
  if (nqEls.resetHour) nqEls.resetHour.disabled = !isMonthly;
  if (nqEls.resetMinute) nqEls.resetMinute.disabled = !isMonthly;
}

function fillNodeQuotaForm(q) {
  if (!q || typeof q !== 'object') return;
  if (nqEls.enabled) nqEls.enabled.checked = q.enabled === true;
  if (nqEls.limitGb) {
    const gb = Number(q.limit_gb || 0);
    nqEls.limitGb.value = (Number.isFinite(gb) && gb > 0) ? String(gb) : '0';
  }
  if (nqEls.mode && typeof q.mode === 'string') nqEls.mode.value = q.mode;
  if (nqEls.resetMode && typeof q.reset_mode === 'string') nqEls.resetMode.value = q.reset_mode;
  if (nqEls.resetTz) {
    const tzVal = (typeof q.reset_tz === 'string' && q.reset_tz) ? q.reset_tz : 'Asia/Shanghai';
    if (nqEls.resetTz.options && nqEls.resetTz.options.length > 0) {
      let matched = false;
      for (let i = 0; i < nqEls.resetTz.options.length; i++) {
        if (nqEls.resetTz.options[i].value === tzVal) { matched = true; break; }
      }
      if (!matched && typeof document.createElement === 'function') {
        const opt = document.createElement('option');
        opt.value = tzVal;
        opt.textContent = tzVal;
        nqEls.resetTz.appendChild(opt);
      }
    }
    nqEls.resetTz.value = tzVal;
  }
  if (nqEls.resetDay) {
    const day = Number(q.reset_day || 1);
    nqEls.resetDay.value = (Number.isFinite(day) && day >= 1 && day <= 31) ? String(Math.floor(day)) : '1';
  }
  if (nqEls.resetHour) {
    const hr = Number(q.reset_hour);
    nqEls.resetHour.value = (Number.isFinite(hr) && hr >= 0 && hr <= 23) ? String(Math.floor(hr)) : '0';
  }
  if (nqEls.resetMinute) {
    const mn = Number(q.reset_minute);
    nqEls.resetMinute.value = (Number.isFinite(mn) && mn >= 0 && mn <= 59) ? String(Math.floor(mn)) : '0';
  }
  nqSyncResetDayVisibility();
  nqFormSynced = true;
  nqFormDirty = false;
}

function renderNodeQuotaSummary(q, syncForm, opts) {
  if (!q || typeof q !== 'object') return;
  const forceForm = !!(opts && opts.forceForm);
  if (opts && !forceForm) {
    if (nqMutating) return;
    if (typeof opts.gen === 'number' && opts.gen !== nqStateGen) return;
  }
  const enabled = q.enabled === true;
  const tripped = q.tripped === true;
  const controllerSuspended = q.controller_suspended === true;
  const usedBytes = Number(q.used_bytes || 0);
  const limitBytes = Number(q.limit_bytes || 0);
  const rawPct = Number(q.percent || 0);
  const pct = Number.isFinite(rawPct) ? Math.max(0, Math.min(100, rawPct)) : 0;
  const pctText = pct.toFixed(1) + '%';
  const usedStr = nqFmtBytes(usedBytes);
  const limitStr = limitBytes > 0 ? nqFmtBytes(limitBytes) : '未设置上限';

  let level = '';
  if (tripped) level = 'tripped';
  else if (enabled && limitBytes > 0 && pct >= 80) level = 'warn';
  else if (enabled && limitBytes > 0) level = 'ok';

  // 1. 页面顶部红色熔断横幅（任意页签均可见）
  if (nqEls.banner) {
    if (tripped) {
      nqEls.banner.style.display = 'flex';
      if (nqEls.bannerTitle) {
        nqEls.bannerTitle.textContent = '⛔ 节点总流量已达上限，对外代理服务已自动熔断关停';
      }
      if (nqEls.bannerDesc) {
        let desc = '当前周期已用 ' + usedStr + ' / 上限 ' + limitStr + '（' + pctText + '），已停用全部对外代理服务；控制中心与远程登录仍保持可用。';
        if (controllerSuspended) desc += ' 同时检测到外部主控制台也处于停用状态。';
        nqEls.bannerDesc.textContent = desc;
      }
    } else {
      nqEls.banner.style.display = 'none';
    }
  }

  // 2. 多用户头部徽章（紧邻总已用流量）
  if (nqEls.headerBadge) {
    if (tripped) {
      nqEls.headerBadge.textContent = '节点限额: 已熔断停服 (' + pctText + ')';
      nqEls.headerBadge.className = 'badge-count quota-pill tripped';
    } else if (enabled && limitBytes > 0) {
      nqEls.headerBadge.textContent = '节点限额: ' + usedStr + ' / ' + limitStr + ' (' + pctText + ')';
      nqEls.headerBadge.className = 'badge-count quota-pill ' + (level || 'ok');
    } else {
      nqEls.headerBadge.textContent = '节点限额: 未启用';
      nqEls.headerBadge.className = 'badge-count quota-pill';
    }
  }

  // 3. 节点限额卡片状态与进度条
  if (nqEls.card) nqEls.card.className = tripped ? 'nq-card tripped' : 'nq-card';
  if (nqEls.pill) {
    if (tripped && controllerSuspended) {
      nqEls.pill.textContent = '本机熔断 + 主控停用';
      nqEls.pill.className = 'status-pill nq-pill tripped';
    } else if (tripped) {
      nqEls.pill.textContent = '已自动熔断停服';
      nqEls.pill.className = 'status-pill nq-pill tripped';
    } else if (controllerSuspended) {
      nqEls.pill.textContent = enabled ? '监控中（主控停用中）' : '未启用（主控停用中）';
      nqEls.pill.className = 'status-pill nq-pill warn';
    } else if (enabled && limitBytes > 0 && pct >= 80) {
      nqEls.pill.textContent = '即将达限（预警）';
      nqEls.pill.className = 'status-pill nq-pill warn';
    } else if (enabled && limitBytes > 0) {
      nqEls.pill.textContent = '实时监控中';
      nqEls.pill.className = 'status-pill nq-pill ok';
    } else {
      nqEls.pill.textContent = '未启用';
      nqEls.pill.className = 'status-pill nq-pill';
    }
  }

  if (nqEls.usageUsed && nqEls.usageLimit) {
    nqEls.usageUsed.textContent = usedStr;
    nqEls.usageLimit.textContent = limitStr;
    if (nqEls.usageText && !nqEls.usageUsed.parentNode) {
      nqEls.usageText.textContent = usedStr + ' / ' + limitStr;
    }
  } else if (nqEls.usageText) {
    nqEls.usageText.textContent = usedStr + ' / ' + limitStr;
  }
  const hasRemaining = q.remaining_bytes !== undefined && q.remaining_bytes !== null && Number.isFinite(Number(q.remaining_bytes));
  const remainingBytes = hasRemaining ? Math.max(0, Number(q.remaining_bytes)) : Math.max(0, limitBytes - usedBytes);
  if (nqEls.remainingText) {
    if (tripped) {
      nqEls.remainingText.textContent = '已用尽';
      nqEls.remainingText.className = 'nq-remaining tripped';
    } else if (enabled && limitBytes > 0) {
      if (remainingBytes <= 0) {
        nqEls.remainingText.textContent = '已用尽';
        nqEls.remainingText.className = 'nq-remaining tripped';
      } else {
        nqEls.remainingText.textContent = '剩余 ' + nqFmtBytes(remainingBytes);
        nqEls.remainingText.className = 'nq-remaining ' + (level === 'warn' ? 'warn' : 'ok');
      }
    } else {
      nqEls.remainingText.textContent = '暂未限额';
      nqEls.remainingText.className = 'nq-remaining';
    }
  }
  if (nqEls.percentText) {
    nqEls.percentText.textContent = (enabled && limitBytes > 0) ? pctText : '未设限';
    nqEls.percentText.className = 'nq-percent'
      + (level === 'tripped' ? ' tripped' : (level === 'warn' ? ' warn' : ((enabled && limitBytes > 0) ? '' : ' muted')));
  }
  if (nqEls.progressBar) {
    nqEls.progressBar.style.width = ((enabled && limitBytes > 0) ? pct : 0) + '%';
    nqEls.progressBar.className = 'nq-progress-fill' + (level === 'tripped' ? ' tripped' : (level === 'warn' ? ' warn' : ''));
  }

  if (nqEls.metaMode) nqEls.metaMode.textContent = typeof q.mode_label === 'string' ? q.mode_label : '物理出口网卡（仅出站）';
  if (nqEls.metaIfaces) {
    const ifaces = Array.isArray(q.interfaces) ? q.interfaces.filter(x => typeof x === 'string' && x) : [];
    nqEls.metaIfaces.textContent = ifaces.length ? ifaces.join(', ') : (q.mode === 'users_total' ? '按全用户统计' : '未探测到物理网卡');
  }
  if (nqEls.metaReset) {
    if (q.reset_mode === 'monthly') {
      const dayNum = Number(q.reset_day || 1);
      const hrRaw = Number(q.reset_hour);
      const mnRaw = Number(q.reset_minute);
      const hrNum = (Number.isFinite(hrRaw) && hrRaw >= 0 && hrRaw <= 23) ? Math.floor(hrRaw) : 0;
      const mnNum = (Number.isFinite(mnRaw) && mnRaw >= 0 && mnRaw <= 59) ? Math.floor(mnRaw) : 0;
      const tzLabel = (typeof q.reset_tz_label === 'string' && q.reset_tz_label)
        ? q.reset_tz_label
        : ((typeof q.reset_tz === 'string' && q.reset_tz) ? q.reset_tz : '北京时间');
      const nextTxt = (typeof q.next_reset_display === 'string' && q.next_reset_display)
        ? q.next_reset_display
        : ((typeof q.next_reset_text === 'string' && q.next_reset_text) ? q.next_reset_text : '自动计算');
      const bjTxt = (typeof q.next_reset_beijing_display === 'string' && q.next_reset_beijing_display)
        ? q.next_reset_beijing_display
        : '';
      const rulePart = '每月 ' + dayNum + ' 日 ' + nqPad2(hrNum) + ':' + nqPad2(mnNum) + '（' + tzLabel + '）';
      const fullLine = rulePart + ' · 下次：' + nextTxt + (bjTxt ? ('（约北京时间 ' + bjTxt + '）') : '');
      if (nqEls.metaReset.nodeType === 1 && typeof document.createElement === 'function') {
        nqEls.metaReset.textContent = '';
        const ruleSpan = document.createElement('span');
        ruleSpan.textContent = rulePart + ' · ';
        const nextWrap = document.createElement('span');
        nextWrap.className = 'nq-reset-next';
        nextWrap.appendChild(document.createTextNode('下次：'));
        const nextSpan = document.createElement('span');
        nextSpan.className = 'nq-nowrap';
        nextSpan.textContent = nextTxt;
        nextWrap.appendChild(nextSpan);
        nqEls.metaReset.appendChild(ruleSpan);
        nqEls.metaReset.appendChild(nextWrap);
        if (bjTxt) {
          const bjWrap = document.createElement('span');
          bjWrap.className = 'nq-reset-bj';
          bjWrap.appendChild(document.createTextNode('（约北京时间 '));
          const bjTime = document.createElement('span');
          bjTime.className = 'nq-nowrap';
          bjTime.textContent = bjTxt;
          bjWrap.appendChild(bjTime);
          bjWrap.appendChild(document.createTextNode('）'));
          nqEls.metaReset.appendChild(bjWrap);
        }
      } else {
        nqEls.metaReset.textContent = fullLine;
      }
    } else {
      nqEls.metaReset.textContent = '累计上限（不自动重置，需手动清零）';
    }
  }

  if (nqEls.tripNotice) {
    if (tripped) {
      const tripTime = (typeof q.tripped_at_display === 'string' && q.tripped_at_display.trim())
        ? q.tripped_at_display.trim()
        : nqFmtUtcTime(q.tripped_at);
      let tip = '⛔ 节点已触发本机超量硬熔断' + (tripTime ? ('（触发时间：' + tripTime + '）') : '')
        + '：全部对外代理服务已被关停并持续防复活。请点击右上「修改设置」展开面板，通过「清零本周期已用」、调高限额或等待月度重置恢复服务。';
      if (controllerSuspended) {
        tip += ' 注意：外部主控制台当前也处于停用状态，解除本机熔断后仍需主控制台恢复才会启动服务。';
      }
      nqEls.tripNotice.textContent = tip;
      nqEls.tripNotice.style.display = 'block';
    } else if (controllerSuspended) {
      nqEls.tripNotice.textContent = 'ℹ️ 当前节点处于外部主控制台停用状态（非本机总流量限额触发），本机总流量限额运行正常。';
      nqEls.tripNotice.style.display = 'block';
    } else {
      nqEls.tripNotice.style.display = 'none';
    }
  }

  if (forceForm || ((syncForm || !nqFormSynced) && !nqFormDirty)) fillNodeQuotaForm(q);
}

async function loadNodeQuota(syncForm) {
  if (portalSessionExpired) {
    return { ok: false, expired: true, error: '登录已过期，请刷新页面重新登录' };
  }
  if (nqMutating) {
    return { ok: false, busy: true, error: '配置保存或清零进行中，请稍候' };
  }
  const reqGen = ++nqStateGen;
  try {
    const res = await fetch(location.pathname + 'node-traffic-quota', { credentials: 'same-origin' });
    if (res.status === 401) {
      portalSessionExpired = true;
      return { ok: false, expired: true, error: '登录已过期，请刷新页面重新登录' };
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (nqMutating || reqGen !== nqStateGen) {
      return { ok: false, stale: true, error: '已有更新的状态变更，已忽略过期数据' };
    }
    if (res.ok !== false && json && json.ok && json.quota) {
      renderNodeQuotaSummary(json.quota, !!syncForm, { gen: reqGen });
      return { ok: true, quota: json.quota };
    }
    return { ok: false, error: (json && json.error) || ('获取状态失败（HTTP ' + res.status + '）') };
  } catch (e) {
    return { ok: false, error: '刷新请求异常：' + (e && e.message ? e.message : e) };
  }
}

if (nqEls.resetMode) {
  nqEls.resetMode.addEventListener('change', nqSyncResetDayVisibility);
}

if (nqEls.btnToggleSettings) {
  nqEls.btnToggleSettings.addEventListener('click', () => {
    nqSetSettingsOpen(!nqSettingsOpen);
  });
}

if (nqEls.btnCollapseSettings) {
  nqEls.btnCollapseSettings.addEventListener('click', () => {
    nqSetSettingsOpen(false);
  });
}

if (nqEls.bannerGoto) {
  nqEls.bannerGoto.addEventListener('click', () => {
    if (typeof gotoTarget === 'function') gotoTarget('users');
    else if (typeof switchTab === 'function') switchTab('users');
    nqSetSettingsOpen(true);
    if (nqEls.card && typeof nqEls.card.scrollIntoView === 'function') {
      try { nqEls.card.scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch (_) {}
    }
  });
}

if (nqEls.btnRefresh) {
  nqEls.btnRefresh.addEventListener('click', async () => {
    if (nqEls.btnRefresh.disabled || nqMutating) return;
    nqEls.btnRefresh.disabled = true;
    nqSetMsg('正在刷新节点限额状态…', '');
    try {
      const outcome = await loadNodeQuota(true);
      if (outcome && outcome.ok) {
        nqSetMsg('已刷新最新统计数据', 'ok');
      } else {
        nqSetMsg((outcome && outcome.error) || '刷新失败，请稍后重试', 'err');
      }
    } finally {
      nqEls.btnRefresh.disabled = false;
    }
  });
}

if (nqEls.btnSave) {
  nqEls.btnSave.addEventListener('click', async () => {
    if (nqEls.btnSave.disabled || nqMutating) return;
    const enabled = !!(nqEls.enabled && nqEls.enabled.checked);
    const limitVal = nqEls.limitGb ? String(nqEls.limitGb.value || '').trim() : '0';
    const modeVal = nqEls.mode ? String(nqEls.mode.value || 'iface_tx') : 'iface_tx';
    const resetModeVal = nqEls.resetMode ? String(nqEls.resetMode.value || 'monthly') : 'monthly';
    const resetTzVal = nqEls.resetTz ? String(nqEls.resetTz.value || 'Asia/Shanghai').trim() : 'Asia/Shanghai';
    const resetDayVal = nqEls.resetDay ? String(nqEls.resetDay.value || '1').trim() : '1';
    const resetHourVal = nqEls.resetHour ? String(nqEls.resetHour.value || '0').trim() : '0';
    const resetMinuteVal = nqEls.resetMinute ? String(nqEls.resetMinute.value || '0').trim() : '0';
    const calVal = nqEls.calibrateGb ? String(nqEls.calibrateGb.value || '').trim() : '';

    if (enabled) {
      const limNum = Number(limitVal);
      if (!limitVal || !Number.isFinite(limNum) || limNum <= 0 || Math.round(limNum * 1073741824) <= 0) {
        nqSetMsg('启用节点总流量限额时，限额折合字节数必须大于 0', 'err');
        return;
      }
    }
    if (resetModeVal === 'monthly') {
      const dNum = Number(resetDayVal);
      if (!/^[1-9][0-9]?$/.test(resetDayVal) || dNum < 1 || dNum > 31) {
        nqSetMsg('每月重置日必须为 1 至 31 的整数', 'err');
        return;
      }
      const hNum = Number(resetHourVal);
      if (!/^[0-9]{1,2}$/.test(resetHourVal) || hNum < 0 || hNum > 23) {
        nqSetMsg('重置小时必须为 0 至 23 的整数', 'err');
        return;
      }
      const mNum = Number(resetMinuteVal);
      if (!/^[0-9]{1,2}$/.test(resetMinuteVal) || mNum < 0 || mNum > 59) {
        nqSetMsg('重置分钟必须为 0 至 59 的整数', 'err');
        return;
      }
      if (!resetTzVal) {
        nqSetMsg('请选择合法的结算时区', 'err');
        return;
      }
    }
    if (calVal !== '') {
      const cNum = Number(calVal);
      if (!Number.isFinite(cNum) || cNum < 0) {
        nqSetMsg('校准已用流量必须为非负数字，留空表示不校准', 'err');
        return;
      }
    }

    nqMutating = true;
    const mutateGen = ++nqStateGen;
    nqEls.btnSave.disabled = true;
    if (nqEls.btnReset) nqEls.btnReset.disabled = true;
    if (nqEls.btnRefresh) nqEls.btnRefresh.disabled = true;
    nqSetMsg('正在保存配置…', '');
    try {
      const payloadMap = {
        action: 'save',
        enabled: enabled ? 'true' : 'false',
        mode: modeVal,
        limit_gb: limitVal || '0',
        reset_mode: resetModeVal,
        calibrate_used_gb: calVal,
      };
      // 仅按月重置模式才携带时区/重置日/重置时分，避免累计模式隐藏控件后残留脏值触发 400
      if (resetModeVal === 'monthly') {
        payloadMap.reset_tz = resetTzVal;
        payloadMap.reset_day = resetDayVal || '1';
        payloadMap.reset_hour = resetHourVal || '0';
        payloadMap.reset_minute = resetMinuteVal || '0';
      }
      const body = new URLSearchParams(payloadMap);
      const res = await fetch(location.pathname + 'node-traffic-quota', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        nqSetMsg('登录已过期，请刷新页面重新登录', 'err');
        return;
      }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok !== false && json && json.ok) {
        nqStateGen = Math.max(nqStateGen, mutateGen) + 1;
        if (nqEls.calibrateGb) nqEls.calibrateGb.value = '';
        if (json.quota) renderNodeQuotaSummary(json.quota, true, { forceForm: true });
        else nqFormDirty = false;
        const msg = json.message || '配置已保存';
        nqSetMsg(msg, 'ok');
        if (typeof showToast === 'function') showToast(msg, 'success');
      } else {
        const err = (json && json.error) || ('保存失败（HTTP ' + res.status + '）');
        nqSetMsg(err, 'err');
        if (typeof showToast === 'function') showToast(err, 'error');
      }
    } catch (e) {
      const err = '保存请求异常：' + (e && e.message ? e.message : e);
      nqSetMsg(err, 'err');
    } finally {
      nqMutating = false;
      nqEls.btnSave.disabled = false;
      if (nqEls.btnReset) nqEls.btnReset.disabled = false;
      if (nqEls.btnRefresh) nqEls.btnRefresh.disabled = false;
    }
  });
}

if (nqEls.btnReset) {
  nqEls.btnReset.addEventListener('click', async () => {
    if (nqEls.btnReset.disabled || nqEls.btnReset._confirming || nqMutating) return;
    nqEls.btnReset._confirming = true;
    let confirmed = false;
    try {
      if (typeof showConfirm === 'function') {
        confirmed = await showConfirm({
          title: '清零本周期节点已用流量',
          text: '确认将本周期已用流量归零并重建网卡/用户统计基线？\n若当前处于本机超量熔断状态，清零后将立即自动恢复代理服务（外部主控停用不受影响）。',
          icon: '🧹',
          confirmText: '确认清零并恢复',
          isDanger: true,
        });
      } else {
        confirmed = true;
      }
    } finally {
      nqEls.btnReset._confirming = false;
    }
    if (!confirmed || nqEls.btnReset.disabled || nqMutating) return;
    nqMutating = true;
    const mutateGen = ++nqStateGen;
    nqEls.btnReset.disabled = true;
    if (nqEls.btnSave) nqEls.btnSave.disabled = true;
    if (nqEls.btnRefresh) nqEls.btnRefresh.disabled = true;
    nqSetMsg('正在清零本周期计数…', '');
    try {
      const body = new URLSearchParams({ action: 'reset' });
      const res = await fetch(location.pathname + 'node-traffic-quota', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        nqSetMsg('登录已过期，请刷新页面重新登录', 'err');
        return;
      }
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok !== false && json && json.ok) {
        nqStateGen = Math.max(nqStateGen, mutateGen) + 1;
        if (nqEls.calibrateGb) nqEls.calibrateGb.value = '';
        if (json.quota) renderNodeQuotaSummary(json.quota, true, { forceForm: true });
        else nqFormDirty = false;
        const msg = json.message || '已清零本周期已用流量';
        nqSetMsg(msg, 'ok');
        if (typeof showToast === 'function') showToast(msg, 'success');
      } else {
        const err = (json && json.error) || ('清零失败（HTTP ' + res.status + '）');
        nqSetMsg(err, 'err');
        if (typeof showToast === 'function') showToast(err, 'error');
      }
    } catch (e) {
      nqSetMsg('清零请求异常：' + (e && e.message ? e.message : e), 'err');
    } finally {
      nqMutating = false;
      nqEls.btnReset.disabled = false;
      if (nqEls.btnSave) nqEls.btnSave.disabled = false;
      if (nqEls.btnRefresh) nqEls.btnRefresh.disabled = false;
    }
  });
}

loadNodeQuota(true);

// 手机使用抽屉，桌面端可收起导航。切换断点时清理遮罩和焦点限制。
(function initWorkspace() {
  const toggle = document.querySelector('.nav-toggle');
  if (!toggle) return;
  const body = document.body;
  const drawer = document.getElementById('portal-sidebar');
  const shade = document.querySelector('.drawer-shade');
  const mobile = window.matchMedia('(max-width:980px)');
  const close = drawer.querySelector('.drawer-close');
  function setNav(open) {
    const modal = mobile.matches && open;
    body.classList.toggle('drawer-open', modal);
    body.classList.toggle('compact-nav', !mobile.matches && !open);
    shade.hidden = !modal;
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? '收起导航' : '展开导航');
    document.querySelector('.workspace').inert = modal;
    if (modal) close.focus();
    else if (mobile.matches && drawer.contains(document.activeElement)) toggle.focus();
  }
  toggle.addEventListener('click', () => setNav(toggle.getAttribute('aria-expanded') !== 'true'));
  shade.addEventListener('click', () => { setNav(false); toggle.focus(); });
  close.addEventListener('click', () => { setNav(false); toggle.focus(); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !shade.hidden) { setNav(false); toggle.focus(); }
  });
  const reset = () => setNav(!mobile.matches);
  if (mobile.addEventListener) mobile.addEventListener('change', reset);
  else mobile.addListener(reset);
  reset();

  const privacy = document.querySelector('.privacy-toggle');
  const methods = document.getElementById('connect-methods');
  privacy.addEventListener('click', () => {
    const conceal = privacy.getAttribute('aria-pressed') !== 'true';
    methods.classList.toggle('credentials-hidden', conceal);
    privacy.setAttribute('aria-pressed', String(conceal));
    privacy.querySelector('span').textContent = conceal ? '显示凭据' : '隐藏凭据';
  });
  // 隐藏后仍可复制。复制提示定时消失，读屏区域保持挂载。
  const status = document.getElementById('copy-status');
  let clearStatus;
  new MutationObserver(() => {
    clearTimeout(clearStatus);
    if (status.textContent) clearStatus = setTimeout(() => { status.textContent = ''; }, 2600);
  }).observe(status, {childList:true});
})();
"""

# ============================================================================
# LOGIN_SCRIPT
# ============================================================================
LOGIN_SCRIPT = r"""
function toggleSecret(id, btn) {
  const el = document.getElementById(id);
  if (!el) return;
  if (!btn) return;
  if (el.type === 'password') {
    el.type = 'text';
    btn.textContent = '隐藏';
  } else {
    el.type = 'password';
    btn.textContent = '显示';
  }
}

// 🔴 不能写成 <button onclick="toggleSecret(...)"> —— CSP 的 script-src 只有
// 哈希白名单、没有 'unsafe-inline'，内联事件处理器会被浏览器直接拒绝执行，
// 按钮点了毫无反应。必须在这里用 addEventListener 绑定（整段脚本有 CSP 哈希，
// 因此被允许）。
document.querySelectorAll('.toggle-pwd').forEach(btn => {
  btn.addEventListener('click', () => {
    const input = btn.parentElement && btn.parentElement.querySelector('input');
    if (input) toggleSecret(input.id, btn);
  });
});
"""

# ============================================================================
# USER_SCRIPT
# ============================================================================
USER_SCRIPT = r"""
document.querySelectorAll('[data-copy]').forEach(button => {
  button.addEventListener('click', async () => {
    if (button.dataset.copyBusy === '1') return;
    const field = document.getElementById(button.dataset.copy);
    if (!field) return;
    button.dataset.copyBusy = '1';
    try {
      const val = field.value || field.textContent || '';
      // 原文只在第一次点击时记下（2026-11-12 修）：旧实现每次都读当前文字，恢复前再点一下，
      // 「已复制 ✓」/「已选中，请按 Ctrl+C」就被当成原文，按钮永远停在那句话上。
      const orig = button.dataset.orig || (button.dataset.orig = button.textContent);
      // 同管理页（2026-11-06 修）：http 下 navigator.clipboard 不存在，旧实现静默失败，
      // 按钮不变也没有提示。先试 execCommand 兜底，都不行再选中并明确告诉用户按 Ctrl+C。
      let copied = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(val);
          copied = true;
        }
      } catch (_) { copied = false; }
      if (!copied) {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        try {
          ta.select();
          copied = document.execCommand('copy');
        } catch (_) {
          copied = false;
        } finally {
          ta.remove();
        }
      }
      if (copied) {
        button.textContent = '已复制 ✓';
      } else {
        if (field.select) { field.focus(); field.select(); }
        button.textContent = '已选中，请按 Ctrl+C';
      }
      clearTimeout(button._restoreTimer);
      button._restoreTimer = setTimeout(() => { button.textContent = orig; }, copied ? 1800 : 4000);
    } finally {
      button.dataset.copyBusy = '';
    }
  });
});
"""
