"""门户前端资源（CSS / 内嵌 JS）。

🔴 这个文件里的 JS 常量必须是**原始字符串**（三引号前加 r）。
写成普通三引号字符串的话，源码里为 JS 字符串准备的 `\n` 会被 Python
在解析阶段转成真实换行、塞进 JS 单引号字符串里 —— JS 语法错误会让整段脚本
失效：页面能打开，但标签页切不动、所有按钮失灵。真实事故过一次。

由 portal.py 引入使用；部署时必须与 portal.py 成对存在（见 install.sh 的
portal_ensure_py —— 两个文件一起拉，要么都成功要么都不落地）。
"""


import html


# 只在模板中按固定名称选取图标，所有描边继承控件的文字颜色。
_ICON_PATHS = {
    "file": "M5 3h9l5 5v13H5zM14 3v6h5M9 13h6m-6 4h4",
    "transfer": "M7 3v17l-4-4m4 4 4-4M17 21V4l4 4m-4-4-4 4",
    "gauge": "M3 18a10 10 0 1 1 18 0H3zM12 14l5-6M5 13h1m-1-5 1 1m6-5v1M19 13h-1",
    "verified": "m12 2 8 3v6q0 6-8 11-8-5-8-11V5Zm-4 9 3 3 5-6",
    "search": "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0Zm-2 5.5 5 5",
    "expand": "M3 9V3h6M3 15v6h6m6 0h6v-6M15 3h6v6",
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
<path d="M16 2 1 23h14L8 40l31-25H24L35 2Z" fill="#357bf9"/>
<path d="M16 2h19L15 23H1Z" fill="#6eb5ff"/><path d="M15 23 39 15 8 40Z" fill="#3ddcf9"/>
<path d="M15 23 35 2 24 15 39 15Z" fill="#1673ff"/><path d="m15 23 5-2-12 19Z" fill="#2760ea"/></svg>"""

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

# 原创雪山、湖面和信号轨迹。仅作装饰，不表示节点位置。
PORTAL_LANDSCAPE = """<svg class="alpine" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 320" preserveAspectRatio="none" aria-hidden="true" focusable="false">
<defs>
 <linearGradient id="n-sky" x1="0" x2=".15" y2="1">
  <stop stop-color="#0d1b53"/><stop offset=".25" stop-color="#204798"/><stop offset=".58" stop-color="#488dea"/>
  <stop offset=".76" stop-color="#a2dcff"/><stop offset="1" stop-color="#e4faff"/>
 </linearGradient>
 <radialGradient id="n-morning"><stop stop-color="#ffeabb"/><stop offset=".3" stop-color="#ffc4a4" stop-opacity=".94"/>
  <stop offset=".5" stop-color="#e3adff" stop-opacity=".46"/><stop offset="1" stop-color="#af94ff" stop-opacity="0"/></radialGradient>
 <radialGradient id="n-glint"><stop stop-color="white"/><stop offset=".08" stop-color="#f4fcff"/><stop offset=".32" stop-color="#a4f1ff" stop-opacity=".55"/><stop offset="1" stop-color="#5abaff" stop-opacity="0"/></radialGradient>
 <linearGradient id="n-fog" x1="0" x2="0" y2="1"><stop stop-color="#cde9ff" stop-opacity="0"/><stop offset="1" stop-color="#9fcdff" stop-opacity=".7"/></linearGradient>
 <linearGradient id="n-peak" x1=".24" x2=".56" y2="1"><stop stop-color="#4a65c4"/><stop offset=".5" stop-color="#364aa9"/><stop offset="1" stop-color="#182d7a"/></linearGradient>
 <linearGradient id="n-snow" x1=".7" y1="0" x2=".22" y2=".84"><stop stop-color="#fff3de"/><stop offset=".32" stop-color="#deedff"/><stop offset="1" stop-color="#7cacf9"/></linearGradient>
 <linearGradient id="n-sea" x1="0" x2="0" y2="1"><stop stop-color="#bcecff"/><stop offset=".25" stop-color="#6cb9ff"/><stop offset="1" stop-color="#1d4ec4"/></linearGradient>
 <linearGradient id="n-shore"><stop stop-color="#0a1e54"/><stop offset=".4" stop-color="#153380"/><stop offset=".77" stop-color="#2366b5"/><stop offset="1" stop-color="#081b46"/></linearGradient>
 <linearGradient id="n-trail"><stop stop-color="#94deff" stop-opacity="0"/><stop offset=".38" stop-color="#c2f8ff" stop-opacity=".66"/><stop offset=".8" stop-color="#f4fcff"/><stop offset="1" stop-color="#98eaff" stop-opacity=".5"/></linearGradient>
 <linearGradient id="n-veil"><stop stop-color="#0d2050"/><stop offset=".21" stop-color="#102b6a" stop-opacity=".98"/>
  <stop offset=".42" stop-color="#16357c" stop-opacity=".78"/><stop offset=".62" stop-color="#203e8e" stop-opacity=".12"/>
  <stop offset=".75" stop-color="#203e8e" stop-opacity="0"/></linearGradient>
 <linearGradient id="n-aurora" x1=".5" x2=".3" y2="1"><stop stop-color="#42f6fa" stop-opacity="0"/><stop offset=".56" stop-color="#38eeff" stop-opacity=".19"/><stop offset="1" stop-color="#2ae6ff" stop-opacity="0"/></linearGradient>
 <pattern id="n-stars" patternUnits="userSpaceOnUse" width="291" height="143" fill="#ebfaff">
  <path d="M12 53h1v1h-1zM32 20h1v1h-1zM266 12h1v1h-1zM134 38h1v1h-1zM200 84h1v1h-1zM28 110h1v1h-1zM241 116h1v1h-1zM142 119h1v1h-1zM35 89h1v1h-1zM60 48h1v1h-1zM73 10h1v1h-1zM177 26h1v1h-1zM164 105h1v1h-1z"/>
  <g opacity=".83"><circle cx="69" cy="88" r="1.4"/><circle cx="242" cy="34" r="1"/><circle cx="165" cy="75" r=".85"/><circle cx="100" cy="49" r=".85"/><circle cx="38" cy="102" r=".65"/></g>
 </pattern>
 <g id="n-pine"><path d="M0 0-2-26-9-23-6-30-15-28-9-39-13-38-6-50-10-48-5-59-7-58-3-67-5-66 0-86 5-65 3-66 8-55 5-57 11-44 6-47 14-35 9-36 16-24 9-27 12-22 2-25 2 0Z"/></g>
 <g id="n-grove">
  <use href="#n-pine" transform="translate(0 5) scale(.7 .86)"/><use href="#n-pine" transform="translate(12 7) scale(.65 .64)"/>
  <use href="#n-pine" transform="translate(25 5) scale(.9 1.14)"/><use href="#n-pine" transform="translate(44 1) scale(.52 .62)"/>
  <use href="#n-pine" transform="translate(52 8) scale(.9 .97)"/><use href="#n-pine" transform="translate(69 2) scale(.77 1.04)"/>
  <use href="#n-pine" transform="translate(78 4) scale(.8 .75)"/><use href="#n-pine" transform="translate(91 0) scale(.9 .68)"/>
  <path d="M-4-30h104v45H-4z"/>
 </g>
 <g id="n-forest"><use href="#n-grove"/><use href="#n-grove" transform="translate(190 4) scale(-1 1.25)"/><use href="#n-grove" transform="translate(188 0) scale(1 .8)"/></g>
 <g id="n-signal">
   <circle r="28" fill="url(#n-glint)"/><circle r="10.5" stroke="#b0f4ff" stroke-opacity=".6" stroke-width="1.2" fill="none"/>
   <circle r="4.2" fill="#fff"/><circle class="signal-wave" r="14" fill="none" stroke="#c8f6ff" stroke-width="1.2" opacity=".5"/>
 </g>
</defs>
<path fill="url(#n-sky)" d="M0 0h1440v320H0z"/>
<path fill="url(#n-aurora)" d="M198 163C670 -39 1025 55 1439 -56L1440 96C1094 130 688 63 198 215Z"/>
<ellipse cx="850" cy="192" rx="409" ry="166" fill="url(#n-morning)"/>
<path fill="url(#n-stars)" d="M0 0h1440v167H0z"/>
<g fill="#d9f9ff" opacity=".56">
 <path d="M637 135q101-6 182 1l-130 2zM750 122l76-2 50 3zM1205 113l119-6 116 5-91 6-76-5zM547 173l184-2-93 5zM707 156l91-4 106 4-165 2zM1231 94l161-5-60 5z"/>
</g>
<circle cx="889" cy="112" r="52" fill="url(#n-glint)" opacity=".38"/>
<circle class="sky-orb" cx="889" cy="112" r="19" fill="#fff8dd"/>
<g fill="#b1d9ff" opacity=".69"><path d="M832 121l70-2 27 2-87 2zM874 126l56-2 30 2-82 2z"/></g>
<path fill="#758dd9" d="M270 213 444 123 506 163 592 120 618 116 645 140 701 115 731 133 772 164 791 160 831 179 878 157 945 181 1218 130 1292 112 1338 138 1393 88 1440 128V267H270Z"/>
<path fill="#cbdfff" d="M643 138 701 115 721 127 759 156 724 140 721 144 710 138 690 155 699 138 682 150 688 136ZM742 171 791 160 811 169 833 179 794 171 778 178 782 169ZM849 178 878 157 913 172 882 166 868 182ZM1357 121 1393 88 1440 128 1403 107 1400 115 1386 104Z"/>
<path fill="#9cb8ea" d="M433 233 673 165 718 188 737 182 768 203 817 185 869 198 959 153 1036 182 1313 152 1440 134V251H432Z"/>
<path fill="url(#n-peak)" d="M675 244 816 188 856 182 927 134 940 131 971 108 990 114 1043 74 1056 72 1084 43 1103 59 1114 63 1144 98 1156 95 1189 123 1198 121 1219 139 1281 90 1294 85 1327 105 1348 102 1364 123 1387 138 1440 145V253Z"/>
<g fill="url(#n-snow)">
 <path d="M808 197 856 182 927 134 940 131 971 108 990 114 1043 74 1056 72 1084 43 1069 75 1057 84 1045 105 1030 107 1021 125 989 141 972 171 964 156 933 176 944 152 910 167 902 161 860 187Z"/>
 <path d="M1084 43 1103 59 1114 63 1144 98 1115 78 1108 82 1095 62 1090 71Z"/>
 <path d="M1144 98 1156 95 1189 123 1160 108 1151 113 1132 103 1119 87Z"/>
 <path d="M1206 148 1281 90 1294 85 1282 102 1285 109 1259 126 1246 145 1224 143 1199 160Z"/>
 <path d="M1294 85 1327 105 1348 102 1364 123 1345 111 1335 122 1311 110Z"/>
</g>
<g fill="#87aefa">
 <path d="M1084 43 1065 97 1047 109 1036 133 1006 156 993 178 972 191 995 147 1021 125 1030 107 1045 105 1057 84 1069 75Z"/>
 <path d="M1064 77 1026 100 1000 135 991 129 970 154 979 127 996 117 1011 114 1028 93Z"/>
 <path d="M967 117 950 143 930 153 907 172 910 151 922 150 930 139 940 136Z"/>
 <path d="M1064 121 1084 89 1069 147 1033 173 1039 156Z"/>
 <path d="M1090 71 1101 78 1129 129 1107 105 1105 113 1092 89Z"/>
 <path d="M1217 150 1260 126 1282 102 1243 166 1252 143 1237 158Z"/>
</g>
<g fill="#20377f">
 <path d="M1073 204 1096 134 1082 106 1085 60 1100 119 1121 137 1130 154 1152 167 1168 181 1194 206Z"/>
 <path d="M1084 106 1054 166 1039 177 1019 197 991 211 1036 172 1069 147Z"/>
 <path d="M1114 93 1158 134 1173 124 1201 153 1217 189 1175 165 1167 171Z"/>
 <path d="M1293 92 1307 126 1330 126 1366 170 1375 193 1347 167 1312 164 1283 129Z"/>
</g>
<path fill="#fff0d7" d="M891 158 927 134 940 131 971 108 990 114 1043 74 1056 72 1084 43 1056 78 1045 79 1020 94 989 118 973 113 940 135 930 136Z"/>
<path d="M364 146 556 87 650 154 665 146 746 190 809 209 859 222 914 229 1038 170 1061 168 1099 145 1141 162 1172 158 1272 191 1328 136 1440 111V260H364Z" fill="#254592"/>
<path d="M375 116H1440V252H375z" fill="url(#n-fog)"/>
<path fill="#24468a" d="M0 181 470 135 619 175 669 182 771 211 808 223 837 221 895 238 1013 221 1044 216 1139 202 1198 179 1240 184 1320 149 1440 137V262H0Z"/>
<path d="M0 235H1440V320H0z" fill="url(#n-sea)"/>
<path d="M660 238 750 268 895 320 1029 320 1120 239Z" fill="#9aabff" opacity=".48"/>
<path d="M858 236h76l-26 4 29 1-73 2 17-3-39-1zm-39 14 126-3-14 3 75 2-185 1zm41 11 53-3 34 2zM832 274l112-3 24 3zm-18 12 97-5 17 3 49-1-34 4 7 2-107 1zm19 19 140-4-1 3-87 4z" fill="#ffe3d1" opacity=".82"/>
<g fill="#c7efff" opacity=".9">
 <path d="M641 246h187l-34 2zm156 19 70 1-99 3zm144 8 163-4-72 4zm-14 19 124-2-50 4zm-154 25 200-5-88 5zm216-71 173-5-43 4zm4 11 127-2-47 3z"/>
</g>
<path d="M0 196 478 155 662 202 746 216 812 233 878 238 702 249 504 267 0 320ZM1440 132l-76 33-62 10-59 17-57 11-36 15-80 9-132 12 189 6 206 31 107 26Z" fill="url(#n-shore)"/>
<g fill="#102963"><use href="#n-forest" transform="translate(1064 249) scale(.27 .17)"/>
 <use href="#n-forest" transform="translate(1130 249) scale(.44 .32)"/><use href="#n-forest" transform="translate(1233 243) scale(.57 .47)"/>
 <use href="#n-forest" transform="translate(1310 228) scale(.54 .72)"/>
 <path d="m1013 250 175-20 79 3 104-45 69-10v113l-266-31z"/>
</g>
<g fill="#081c48">
 <use href="#n-forest" transform="translate(330 262) scale(.74 .7)"/>
 <use href="#n-forest" transform="translate(482 264) scale(.63 .52)"/>
 <use href="#n-forest" transform="translate(615 270) scale(.5 .42)"/>
 <use href="#n-forest" transform="translate(732 272) scale(.29 .21)"/>
 <path d="M0 235 390 212 598 237 680 264 808 269 840 279 746 291 700 320H0Z"/>
</g>
<g fill="#051634">
 <use href="#n-forest" transform="translate(1127 291) scale(.43 .32)"/>
 <use href="#n-forest" transform="translate(1235 281) scale(.55 .61)"/>
 <use href="#n-forest" transform="translate(1372 249) scale(1 1.2)"/>
 <path d="m981 320 90-30 169-17 73-33 127-29v109z"/>
</g>
<g fill="#ffe9bd">
 <path d="m1168 244 4 0v2h-4zm9-2h5v2h-5zm19-3h5v2h-5zm14-2h3v2h-3zm-73 7h4v2h-4zm-7 0h2v2h-2zm-345 21h4v2h-4zm-7-2h3v2h-3zm-11 0h2v2h-2z"/>
</g>
<path fill="url(#n-veil)" d="M0 0h1440v320H0z"/>
<g fill="none" stroke="url(#n-trail)" stroke-width="1.35">
 <path d="M411 224Q743-65 1084 43Q1249 4 1375 153"/>
 <path d="M674 198Q873 10 1084 43Q1211 74 1272 181"/>
 <path d="M437 315Q700 87 999 183Q1148 4 1354 122" stroke-dasharray="4 7" opacity=".68"/>
</g>
<use href="#n-signal" x="674" y="198"/><use href="#n-signal" x="1084" y="43"/><use href="#n-signal" x="1272" y="181"/>
<circle fill="#fff" cx="999" cy="183" r="3"/>
</svg>"""

# ============================================================================
# STYLE
# ============================================================================
# 共用色板、排版、主题、品牌与焦点。各页面只内联对应样式。
_BASE_STYLE = """
:root {
  color-scheme:light;
  --ink:#12213d; --muted:#536783; --line:#e0e6f0; --frame:#c5d0e1;
  --aqua:#00776e; --aqua-bg:#ddf7f4; --lilac:#6441cb; --lilac-bg:#f0eaff; --code:#29415f;
  --canvas:#f4f7fc; --surface:#fff; --soft:#f6f8fc; --inset:#edf2f9;
  --accent:#2855cf; --accent-hover:#164bc9; --accent-soft:#eaf1ff; --primary:#315de5;
  --good:#087556; --good-bg:#e1f7ef; --amber:#925310; --amber-bg:#fff5dd;
  --danger:#c42e42; --danger-bg:#fff0f1; --danger-fill:#c42e42;
  --brand-bg:var(--accent-soft); --card-bg:var(--surface); --radius:16px;
  --shadow:0 6px 20px -9px #1b38631a,0 2px 4px #0c2f6c04;
  --sans:"IBM Plex Sans","Segoe UI","Source Han Sans SC","PingFang SC","Microsoft YaHei UI","Microsoft YaHei","Noto Sans CJK SC",sans-serif;
  --display:"Segoe UI Variable Display","Segoe UI",var(--sans);
  --mono:"IBM Plex Mono","SFMono-Regular",Consolas,"Liberation Mono",monospace;
  --space:clamp(18px,2.4vw,38px); --gap:20px;
  --sidebar:236px; --bar:68px; --ease:175ms cubic-bezier(.2,.7,.25,1);
}
html[data-theme="dark"] {
  color-scheme:dark;
  --aqua:#5de4d7; --aqua-bg:#13383e; --lilac:#c6acff; --lilac-bg:#382f58; --code:#cddcf6;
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
.wordmark,.access-brand{font-family:var(--display)}
.brand-mark{width:37px;height:40px;flex:none;filter:drop-shadow(0 3px 8px #2387ff36)}
summary{font-weight:650;list-style-position:inside}
summary span{font-size:12px;font-weight:400;color:var(--muted);margin-left:10px}
.node-hero,.client-banner,.gateway-art,.issue-scene{position:relative;isolation:isolate;overflow:hidden;color:white;background:#0e2153}
.alpine{display:block;position:absolute;inset:0 0 0 auto;z-index:-1;width:100%;height:100%;max-width:none;pointer-events:none}
::selection{background:#356fff3d;color:inherit}
body{font-kerning:normal;text-rendering:optimizeLegibility}
body,textarea,input,select{scrollbar-width:thin;scrollbar-color:var(--frame) transparent}
button,.button,summary{-webkit-tap-highlight-color:transparent}
.button,.icon-button,.tab-btn,.subtab-btn,.nav-label,.method-head h3{user-select:none}
input:focus-visible:not([readonly]),select:focus-visible,textarea:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
@media(max-width:980px){
  :root{--bar:60px;--gap:16px}
}
@media(max-width:600px){
  :root{--space:15px;--radius:14px;--gap:14px}
}
@media(prefers-reduced-motion:no-preference){
   .signal-wave{animation:ripple 4.8s ease-out infinite;transform-box:fill-box;transform-origin:center}
   @keyframes ripple{0%,20%{opacity:0;transform:scale(.5)}36%{opacity:.44}75%,100%{transform:scale(1.75);opacity:0}}
  .theme-toggle:active svg{transform:rotate(26deg)}
  .privacy-toggle:active svg,.icon-button:active svg{transform:scale(.88)}
}
@media(prefers-reduced-motion:reduce){
  *,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
}
.card{min-width:0;overflow-wrap:anywhere;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow)}
"""

# 管理员和个人订阅页共用的连接控件。
_CONNECTION_STYLE = """
/* 连接卡片、二维码、凭据和用量 */
.qr-card{text-align:center}
.qr-frame{background:#fff;border:1px solid var(--line);border-radius:12px;padding:12px;margin:20px auto;max-width:280px}
.qr-frame img{display:block;width:100%;height:auto}
.qr-frame svg{display:block;max-width:100%;height:auto;margin:0 auto}
.hint,.note,.card-head p{font-size:13px}
.tags{display:flex;gap:6px;justify-content:center;flex-wrap:wrap;margin-top:16px}
.tag{background:var(--inset);color:var(--muted);border-radius:6px;padding:3px 9px;font-size:12px}
.card-head>div{min-width:0}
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
.node-overview,.client-overview{isolation:isolate;background:var(--surface);border-radius:19px;overflow:hidden;box-shadow:var(--shadow),0 0 0 1px var(--line)}
.privacy-toggle{display:flex;align-items:center;border:1px solid transparent;background:none;font-size:13px;color:var(--muted);gap:7px;padding:0 10px;min-height:42px;margin-right:-10px;border-radius:9px}
.privacy-toggle:hover,.privacy-toggle[aria-pressed=true]{background:var(--accent-soft);color:var(--accent);border-color:var(--line)}
.privacy-toggle .icon{width:17px;height:17px}
.privacy-toggle[aria-pressed=false] svg+svg,.privacy-toggle[aria-pressed=true] svg:first-child{display:none}
.secret-field{position:relative;flex:auto;display:grid;grid-template-columns:minmax(0,1fr)}
.secret-field textarea.link{height:100%;min-height:68px;max-height:255px;resize:vertical;line-height:1.62;color:var(--code);background:var(--soft)}
#connect-methods .qr-frame,.client-aside .qr-frame{--corner:linear-gradient(var(--primary),var(--primary)) no-repeat;position:relative;border:1px solid #d9e4f2;border-radius:14px;padding:10px}
#connect-methods:not(.credentials-hidden) .qr-frame:before,.client-grid:not(.credentials-hidden) .client-aside .qr-frame:before{content:"";position:absolute;inset:-1px;pointer-events:none;border-radius:inherit;
 background:var(--corner) left top/24px 2px,var(--corner) left top/2px 24px,
            var(--corner) right top/24px 2px,var(--corner) right top/2px 24px,
            var(--corner) right bottom/24px 2px,var(--corner) right bottom/2px 24px,
            var(--corner) left bottom/24px 2px,var(--corner) left bottom/2px 24px}
.credentials-hidden :is(.qr-frame img,.secret-field textarea){visibility:hidden}
.credentials-hidden :is(.qr-frame,.secret-field):after{content:"凭据已隐藏";display:grid;place-items:center;position:absolute;inset:0;background:var(--soft);color:var(--muted);font-size:13px;border:1px dashed var(--frame);border-radius:10px}
.credentials-hidden .qr-frame:after{content:"二维码已隐藏"}
.status-pill{display:inline-block;padding:4px 9px;border-radius:20px;line-height:1.5;font-size:12px;font-weight:700}
.status-pill.active{background:var(--good-bg);color:var(--good)}
.status-pill.expired{background:var(--danger-bg);color:var(--danger)}
.traffic-bar{height:6px;width:90px;background:var(--inset);border-radius:4px;overflow:hidden;margin-top:5px}
.traffic-fill{height:100%;background:var(--accent);border-radius:4px}
.traffic-fill.danger{background:var(--danger)}
@media(max-width:1180px){
  .card{padding:18px}
}
@media(max-width:760px){
  .node-hero .alpine,.client-banner .alpine{width:120%;right:-4%}
  .button{min-height:44px}
  .card-head{gap:10px}
  h2,.user-header h2{font-size:17px}
}
@media(max-width:600px){
  .node-overview,.client-overview{border-radius:var(--radius)}
  .card{padding:16px}
}
@media(max-width:360px){
  .card-head .step{width:32px;height:32px;font-size:12px}
}
"""

# 复制、焦点与小屏反馈，排在各控件之后以保持层叠顺序。
_FEEDBACK_STYLE = """
/* 复制图标和交互反馈 */
:root{
  --ic-copy:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.85' stroke-linecap='round' stroke-linejoin='round' xmlns='http://www.w3.org/2000/svg'%3E%3Crect x='8' y='8' rx='2' width='13' height='13'/%3E%3Cpath d='M16 5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v11a1 1 0 0 0 1 1h1'/%3E%3C/svg%3E");
  --ic-tick:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' xmlns='http://www.w3.org/2000/svg'%3E%3Cpath d='m4 12 5 5L20 6'/%3E%3C/svg%3E")
}
.button{font-size:13px;letter-spacing:.008em;border-radius:10px}
.button.primary:where(:not(.btn-user-connect)){background:linear-gradient(115deg,#3469ed,#2b56d8);border-color:#2b59d1;box-shadow:inset 0 1px 0 #ffffff21,0 2px 6px #1c45a321}
.button.primary:disabled,.button.danger:disabled{box-shadow:none}
.button:is(.primary,.danger):disabled:hover{filter:saturate(.6)}
.button:not(:disabled):focus-visible{outline-color:var(--accent);outline-offset:3px}
.button[data-copy]:before,.confirm-icon-box:before,.toast-item:before,#update-status-msg[data-tone=error]:before{content:"";display:block;flex:none;width:16px;height:16px;background:currentColor;mask:var(--ic-copy) center/contain no-repeat}
.button[data-copy][data-feedback=done]:before{mask-image:var(--ic-tick)}
.node-hero .sky-orb,.client-banner .sky-orb{transform-box:fill-box;transform-origin:center;transform:scaleX(.74)}
.node-info,.node-info h1,.client-identity h1{min-width:0}
#connect-methods .secret-field textarea,.client-methods .secret-field .link{line-height:1.69;font-size:13px}
#portal-content .card,.client-grid .card{transition:box-shadow .22s ease,border-color .22s ease}
#connect-methods .card:focus-within,.client-grid .card:focus-within{border-color:var(--frame);box-shadow:0 6px 22px #14357a0c}
@media(prefers-reduced-motion:no-preference){
  .tab-btn .icon,.button .icon,.button:before,.icon-button svg{transition:transform var(--ease)}
  a[download].button:hover svg{transform:translateY(1px)}
  .button[data-feedback=done]:before{animation:confirm-tick .2s ease-out}
  @keyframes confirm-tick{from{opacity:0;transform:scale(.6) rotate(-20deg)}to{opacity:1;transform:none}}
}
@media(min-width:761px) and (max-width:1100px){
  .node-hero .sky-orb,.client-banner .sky-orb{transform:scaleX(1)}
}
@media(max-width:760px){
  .node-hero .sky-orb,.client-banner .sky-orb{transform:scaleX(.97)}
  .node-hero:after,.client-banner:after{content:"";position:absolute;inset:0;z-index:-1;background:linear-gradient(90deg,#0c2156df 4%,#0c215699 55%,transparent 98%)}
  .node-info h1,.node-info .node-meta,.client-banner p,.client-identity h1{text-shadow:0 1px 5px #09183999}
  /* 优先按内容撑开短链接；超长配置仍可在框内滚动或手动拉高。 */
  #connect-methods .stack .link,.client-methods .secret-field textarea.link{height:116px;min-height:94px}
  @supports (field-sizing:content){
    #connect-methods .stack .link,.client-methods .secret-field textarea.link{field-sizing:content;height:auto;min-height:72px;max-height:220px}
  }
}
@media(max-width:520px){
  .node-hero .alpine,.client-banner .alpine{width:165%;right:-20%}
  .node-hero .sky-orb,.client-banner .sky-orb{transform:scaleX(1.04)}
}
"""

# 登录、个人订阅和失效说明页。
_PUBLIC_STYLE = """
/* 登录、个人订阅与不可用页共用标识。 */
.access-brand{display:flex;align-items:center;gap:10px;color:var(--ink);font-weight:760;font-size:21px;letter-spacing:-.035em;line-height:1.15}
.access-brand .brand-mark{display:block;width:34px;height:34px;flex-shrink:0}
.gateway-input svg,.gateway-panel .btn-submit svg,.client-metrics svg,.client-reminder svg,.access-issue .issue-icon{display:block;flex:none;width:19px;height:19px;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;fill:none}
.access-brand b{color:#70dfff;font-weight:700;margin-left:-4px}
@media(max-width:365px){
  .access-brand{font-size:17px}
}
.gateway-help summary,.client-methods details summary{font-size:13px;font-weight:500;color:var(--muted);padding:12px 0;overflow-wrap:anywhere}
.gateway-help summary:hover,.client-methods details summary:hover{color:var(--accent)}
.gateway-help summary,.client-methods details summary{display:flex;gap:8px;align-items:center;justify-content:center;list-style:none;min-height:44px}
.gateway-help summary::-webkit-details-marker,.client-methods details summary::-webkit-details-marker{display:none}
.gateway-help summary:after,.client-methods details summary:after{content:"";transform:translateY(-2px) rotate(45deg);width:6px;height:6px;border:solid currentColor;border-width:0 1.5px 1.5px 0;transition:transform var(--ease)}
.gateway-help[open] summary:after,.client-methods details[open] summary:after{transform:translateY(1px) rotate(225deg)}
"""

# 登录与失效说明页的居中框架。
_ENTRY_STYLE = """
.login-page,.unavailable-page{min-height:100vh;background:radial-gradient(ellipse at 18% 7%,#558eff17,transparent 45%),radial-gradient(ellipse at 80% 100%,#6995ff0e,transparent 42%),var(--canvas)}
.login-page .gateway-shell,.unavailable-page .access-issue{display:grid;align-content:center;min-height:100vh;min-height:100svh;margin:auto;padding:36px 24px}
.gateway-panel h1,.access-issue h1{margin:0 0 7px;line-height:1.4;font-size:28px;color:var(--ink);letter-spacing:-.02em}
"""

LOGIN_STYLE = _BASE_STYLE + _PUBLIC_STYLE + _ENTRY_STYLE + """
.login-page .gateway-shell{align-items:stretch;max-width:1104px;grid-template-columns:minmax(0,1.07fr) minmax(414px,1fr);filter:drop-shadow(0 24px 45px #10275419)}
.gateway-art{display:flex;flex-direction:column;min-height:595px;gap:64px;padding:44px 10%;background:linear-gradient(178deg,#0a1536 0%,#152d66 44%,#305cb5);border-radius:24px 0 0 24px}
.gateway-art:before{content:"";position:absolute;inset:0;z-index:-2;background:radial-gradient(ellipse 70% 52% at 79% 42%,#578aff30,transparent),url("data:image/svg+xml,%3Csvg width='150' height='136' xmlns='http://www.w3.org/2000/svg' fill='white' opacity='.55'%3E%3Ccircle cx='90' cy='11' r='1'/%3E%3Ccircle cx='7' cy='83' r='.7'/%3E%3Ccircle cx='120' cy='51' r='.8'/%3E%3Ccircle cx='75' cy='45' r='.5'/%3E%3C/svg%3E")}
.gateway-art .alpine{inset:auto -24% 0 auto;width:252%;height:56%;mask-image:linear-gradient(transparent,#000 10%)}
.gateway-art .access-brand{color:#fff;font-size:24px;letter-spacing:-.03em}
.gateway-caption div{display:flex;align-items:center;gap:11px;font:600 12px/1.5 var(--mono);letter-spacing:.16em;color:#b8daff;margin:0 0 16px}
.gateway-caption div:before{content:"";width:26px;height:2px;background:#75d5ff;border-radius:2px}
.gateway-caption strong{display:block;font-size:clamp(33px,3.25vw,46px);letter-spacing:.015em;line-height:1.25}
.gateway-panel{position:relative;display:flex;justify-content:center;flex-direction:column;min-width:0;background:var(--surface);border:1px solid var(--line);border-left:none;border-radius:0 24px 24px 0;padding:50px clamp(36px,4.4vw,67px) 35px}
.access-symbol{display:grid;place-items:center;width:46px;height:46px;background:var(--accent-soft);color:var(--accent);border-radius:15px;margin-bottom:17px}
.access-symbol svg{width:24px;height:24px}
.gateway-panel h1{font-size:26px}
.gateway-theme{position:absolute;top:18px;right:22px}
.gateway-panel .login-form{margin-top:24px;gap:17px}
.gateway-panel .login-form,.gateway-panel .field-group{display:grid;grid-template-columns:minmax(0,1fr)}
.gateway-panel p{font-size:14px;color:var(--muted)}
.gateway-panel .field-group{gap:8px}
.gateway-panel label{color:var(--ink);font-size:14px;font-weight:600;line-height:1.5}
.gateway-input{position:relative;display:flex;align-items:center;color:var(--muted)}
.gateway-input svg{pointer-events:none;position:absolute;left:15px}
.gateway-input:focus-within{color:var(--accent)}
.gateway-input .field-input{width:100%;min-width:0;padding:0 15px 0 44px;color:var(--ink);font:inherit;font-size:16px;height:49px;background:var(--soft);border:1px solid var(--frame);border-radius:11px}
.gateway-input .field-input::placeholder{font-size:14px;color:var(--muted);opacity:1}
.gateway-input .field-input:focus{background:var(--surface);border-color:var(--accent);outline-offset:0;outline:none;box-shadow:0 0 0 3px var(--accent-soft)}
.gateway-input.field-pwd .field-input{padding-right:60px}
.gateway-input .toggle-pwd{position:absolute;inset:2px 2px 2px auto;transform:none;padding:0 13px;background:none;border:0;border-radius:9px;color:var(--muted);font:inherit;font-size:13px;cursor:pointer}
.gateway-input .toggle-pwd:hover{color:var(--accent);background:var(--accent-soft)}
.gateway-panel .remember-row{display:flex;align-items:center;gap:9px;margin:-9px 0}
.gateway-panel .remember-row label{cursor:pointer;display:flex;align-items:center;min-height:44px;font-size:13px;font-weight:450;user-select:none}
.gateway-panel .remember-row input{margin:0;cursor:pointer;accent-color:var(--accent);appearance:none;width:17px;height:17px;display:grid;place-content:center;border:1px solid var(--frame);border-radius:5px}
.gateway-panel .remember-row input:checked{background:var(--primary);border-color:var(--primary)}
.gateway-panel .remember-row input:checked:before{content:"";width:8px;height:4px;border:solid white;border-width:0 0 2px 2px;transform:rotate(-45deg) translateY(-1px)}
.gateway-panel .btn-submit{display:flex;align-items:center;justify-content:center;color:#fff;border:0;font:inherit;font-weight:650;cursor:pointer;height:48px;gap:12px;background:linear-gradient(112deg,#3469f2,#2754d5);box-shadow:0 4px 10px #245be533,inset 0 1px #ffffff30;border-radius:11px}
.gateway-help{color:var(--muted);text-align:center;margin-top:12px}
.gateway-panel .btn-submit:hover{background:#1d4ed8}
.gateway-help p{font-size:13px;line-height:1.85}
.gateway-help code{color:var(--ink);background:var(--canvas);border-radius:4px;font:13px var(--mono);padding:2px 5px}
.gateway-panel .error-tip{display:flex;align-items:center;gap:8px;padding:10px 14px;border-radius:9px;color:var(--danger);background:var(--danger-bg);font-size:13px;overflow-wrap:anywhere}
.gateway-help[open] p{background:var(--soft);border-radius:10px;padding:10px 14px;text-align:left}
.gateway-panel .error-tip span:first-child{flex:none;width:18px;height:18px;display:grid;place-items:center;border:1.5px solid;border-radius:50%;font:700 13px var(--display)}
@media(max-width:980px){
  .gateway-art{padding:36px 8%}
  .gateway-art .alpine{width:335%;right:-39%}
}
@media(max-width:760px){
  .gateway-art .access-brand{font-size:20px}
  .login-page .gateway-shell{grid-template-columns:minmax(0,1fr);padding:24px 16px;max-width:490px}
  .gateway-art{padding:23px 24px;min-height:140px;border-radius:18px 18px 0 0;gap:17px}
  .gateway-art .alpine{inset:0 -7% 0 auto;width:151%;height:100%;mask-image:linear-gradient(90deg,transparent 37%,#000 96%)}
  .gateway-caption div,.access-symbol{display:none}
  .gateway-caption strong{font-size:25px;letter-spacing:0}
  .gateway-panel{border-left:1px solid var(--line);padding:27px 24px 12px;border-radius:0 0 18px 18px}
  .gateway-panel h1{font-size:23px}
  .gateway-theme{top:17px;right:16px}
  .gateway-panel .login-form{gap:15px;margin-top:20px}
}
@media(max-width:365px){
  .gateway-panel{padding-inline:18px}
  .gateway-caption strong{font-size:22px}
}
@media(prefers-reduced-motion:no-preference){
  .gateway-panel .btn-submit svg{transition:transform .18s ease-out}
  .gateway-panel .btn-submit:hover svg{transform:translateX(4px)}
}
"""

UNAVAILABLE_STYLE = _BASE_STYLE + _PUBLIC_STYLE + _ENTRY_STYLE + """
.unavailable-page .access-brand b{color:var(--accent)}
.unavailable-page .access-issue{max-width:534px;text-align:center;gap:30px;overflow-wrap:anywhere}
.access-issue .access-brand{justify-content:center}
.access-issue .issue-reason{color:var(--ink);margin-bottom:8px}
.access-issue p{font-size:14px}
.unavailable-page .access-issue .card{overflow:hidden;padding:0 0 34px;border-radius:21px;box-shadow:0 18px 60px -24px #213b7130}
.access-issue .issue-scene{height:144px}
.access-issue .issue-scene .alpine{width:148%;right:-8%}
.access-issue .issue-icon{margin:0 auto 20px;width:58px;height:58px;padding:15px;border-radius:18px;position:relative;margin-top:-29px;background:var(--surface);color:var(--accent);box-shadow:var(--shadow),0 0 0 1px var(--line)}
.access-issue .card h1{font-size:22px;margin:0 20px 16px}
.access-issue .card p{padding:0 22px}
.access-issue .issue-reason{font-size:16px;font-weight:600}
"""

USER_STYLE = _BASE_STYLE + _PUBLIC_STYLE + _CONNECTION_STYLE + """
/* 个人连接中心：首屏展示账号和配额，二维码与远程订阅并列。 */
.personal-page .client-shell{max-width:1120px;margin:0 auto;padding:22px 28px 52px;overflow-wrap:anywhere}
.client-top{display:flex;align-items:center;min-height:46px;justify-content:space-between;margin-bottom:22px;gap:10px}
.client-top .access-brand span{font-weight:500;font-size:14px;letter-spacing:0;color:var(--muted);border-left:1px solid var(--line);padding-left:14px;margin-left:4px;line-height:1.4}
.client-overview{margin:0}
.client-banner{min-height:166px;padding:31px 34px;display:flex;flex-direction:column;justify-content:center;background:#0d2050;overflow-wrap:anywhere}
.client-identity{display:flex;align-items:center;max-width:63%;gap:12px;flex-wrap:wrap}
.client-identity h1{color:#fff;margin:0;font:700 34px/1.3 var(--display);letter-spacing:-.025em}
.client-banner .status-pill{font-size:12px;padding:5px 12px}
.client-banner p{margin:10px 0 0;max-width:63%;color:#eaf6ff;font:14px/1.55 var(--mono)}
.client-banner .client-note{color:#d6e7ff;font:inherit;font-size:13px;margin-top:6px}
.client-metrics{display:grid;grid-template-columns:1fr 1.2fr 1.2fr;padding:24px 0;font-size:15px;line-height:1.55;font-variant-numeric:tabular-nums}
.client-metrics>div{padding:0 28px;text-wrap:balance}
.client-metrics>div+div{border-left:1px solid var(--line)}
.client-metrics h2{display:flex;gap:7px;align-items:center;margin:0 0 9px;color:var(--muted);font-size:14px;font-weight:500}
.client-metrics svg,.client-reminder svg{width:17px;height:17px;color:var(--accent)}
.client-metrics .traffic-bar{background:var(--line);margin-top:8px}
.client-grid{display:grid;grid-template-columns:minmax(270px,32%) minmax(0,1fr);gap:22px;align-items:start}
.client-aside{position:sticky;top:20px}
.client-aside .qr-card{padding:26px 22px}
.client-aside .hint{text-align:left;font-size:13px}
.client-aside .qr-frame{display:grid;place-items:center;max-width:228px;margin:20px auto;min-height:80px;background:#fff}
.client-aside .qr-frame svg,.client-methods .qr-frame svg{display:block;width:100%;height:auto}
.client-aside .qr-frame .hint{color:#475569}
.client-reminder{display:flex;gap:9px;font-size:13px;line-height:1.7;margin:17px 8px;color:var(--muted)}
.client-reminder svg{margin-top:3px}
.client-methods{display:grid;grid-template-columns:minmax(0,1fr);gap:18px}
.client-methods .step{flex:none;width:37px;height:37px;background:var(--accent-soft);color:var(--accent);font:600 15px var(--mono)}
.client-methods .card-head p{font-size:13px;margin-top:4px}
.client-methods textarea.link{height:76px}
.client-methods details{margin:16px 0 -13px;border-top:1px solid var(--line)}
.client-methods .config{height:220px;margin:0 0 12px}
.client-methods details .button{margin-bottom:9px}
.client-metrics>div{padding-inline:25px}
.client-metrics strong{font:600 15px/1.5 var(--sans)}
.client-metrics .traffic-fill:not(.danger){background:linear-gradient(90deg,#2f62e6,#41acfd)}
.client-section-head{display:flex;justify-content:space-between;align-items:center;margin:18px 0 10px}
.client-section-head h2{margin:0;font-size:20px}
.client-aside .scan-title{display:flex;align-items:center;gap:10px;margin-bottom:12px}
.scan-title h2,.client-methods h2{margin:0;font-size:17px}
.scan-title .icon{color:var(--accent)}
.client-grid.credentials-hidden .qr-frame{background:var(--soft);border-color:transparent}
.client-grid.credentials-hidden .qr-frame>*{visibility:hidden}
.client-grid.credentials-hidden details{display:none}
.client-aside .tags{gap:6px;margin-top:17px}
.client-aside .tag{color:var(--muted);background:var(--inset);font-weight:550;padding:4px 9px;font-size:12px}
.client-methods .card-head{margin:0 0 14px;gap:12px}
.client-methods .card:nth-child(2) .step{color:var(--aqua);background:var(--aqua-bg)}
.client-methods .card:nth-child(3) .step{color:var(--lilac);background:var(--lilac-bg)}
.client-methods .alt-link{padding-top:15px;margin-top:18px;border-top:1px solid var(--line)}
.alt-link .note{margin:0 0 9px;color:var(--ink);font-size:14px;font-weight:600}
.client-methods details summary{justify-content:start;gap:8px;padding-inline-end:5px}
.client-methods details summary:after{margin-left:auto}
.client-methods details summary svg{width:16px;height:16px}
.client-methods .secret-field .link{height:68px}
.client-methods .actions{gap:10px}
@media(max-width:980px){
  .client-aside .qr-card{padding:20px 18px}
}
@media(max-width:840px){
  .client-metrics>div{font-size:14px}
  .client-grid{gap:16px}
}
@media(max-width:760px){
  .personal-page .client-shell{padding:14px 16px 28px}
  .client-top .access-brand{font-size:17px;gap:7px}
  .client-top .access-brand span{font-size:13px;padding-left:10px}
  .client-metrics{grid-template-columns:minmax(0,1fr);gap:12px;padding:18px 20px}
  .client-metrics>div{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:6px 8px;padding:0;font-size:14px}
  .client-metrics>div+div{border-left:none}
  .client-metrics h2{margin:0}
  .client-metrics .traffic-bar{margin-top:0}
  .client-grid{grid-template-columns:minmax(0,1fr)}
  .client-aside{position:static}
  .client-reminder{margin:12px 4px 0}
  .client-methods .actions>*{flex:1 0 auto;max-width:100%}
  .client-banner{padding:20px;min-height:140px}
  .client-identity,.client-banner p{max-width:95%}
  .client-identity h1{font-size:26px}
  .client-metrics>div{padding-inline:0}
  .client-grid .client-aside{order:2}
  .client-section-head{margin:10px 0 6px}
  .client-methods,.client-grid{gap:14px}
  .client-methods .card-head{gap:10px}
  .client-methods .card-head p{font-size:12px}
  .client-methods .actions{gap:8px}
  .client-methods .button{font-size:13px;padding:9px}
  .client-methods .secret-field .link{height:94px}
  .client-aside .qr-card{padding:18px}
  .client-methods details{margin-bottom:-7px}
}
@media(max-width:440px){
  .client-metrics>div{display:grid;grid-template-columns:minmax(0,1fr);gap:4px}
  .client-metrics .traffic-bar{margin-top:3px}
}
@media(max-width:365px){
  .personal-page .client-top .access-brand span{font-size:12px;letter-spacing:-.04em}
  .personal-page .client-top .access-brand{gap:4px;font-size:15px}
}
@media(max-width:360px){
  .client-methods .step{width:32px;height:32px;font-size:12px}
}
""" + _FEEDBACK_STYLE

# 管理控制台。对外保留 STYLE 名称。
STYLE = _BASE_STYLE + _CONNECTION_STYLE + """
/* 侧栏、页眉和快速查找 */
.console{min-height:100vh}
.sidebar{position:fixed;inset:0 auto 0 0;z-index:60;display:flex;flex-direction:column;width:var(--sidebar);background:radial-gradient(ellipse 110% 40% at 30% 0,#142955,transparent),linear-gradient(180deg,#0b1734,#0c1630 72%,#102655);color:#c8d5ef;overflow:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:#394c73 transparent}
.wordmark{display:flex;align-items:center;gap:10px;padding:0 26px;height:86px;flex:none;color:#f5f8ff;font-size:23px;font-weight:700;letter-spacing:-.045em}
.wordmark b{color:#7fdfff}
.tab-bar{display:grid;gap:4px;padding:0 16px 24px}
.nav-label{display:flex;align-items:center;gap:12px;color:#8fa3c9;font-size:12px;font-weight:500;letter-spacing:.07em;margin:23px 13px 8px}
.nav-label:first-child{margin-top:14px}
.nav-label:after{content:"";height:1px;background:linear-gradient(90deg,#aec8ff23,transparent);flex:1}
.tab-btn{position:relative;border:1px solid transparent;border-radius:11px;padding:0 14px;display:flex;align-items:center;gap:13px;min-height:47px;background:none;font-size:14px;font-weight:550;text-align:left;white-space:nowrap}
.tab-btn .icon{order:-1;stroke-width:1.75;width:19px;height:19px;color:#9db3d8}
.tab-btn:hover,.drawer-close:hover{background-color:#c3dbff10;color:white}
.tab-btn.active{color:#fff;border-color:#89b6ff36;background:linear-gradient(112deg,#386df4,#264ed2);box-shadow:0 6px 22px #001a7440,inset 0 1px #ffffff12}
.tab-btn:is(.active,:hover) .icon{color:white}
.nav-count{font:600 12px/22px var(--mono);text-align:center;margin-left:auto;padding:0 8px;min-width:24px;background:#ffffff14;border-radius:7px}
.sidebar-end{display:grid;align-content:end;flex:1;position:relative;padding:18px 18px 20px;overflow:hidden;isolation:isolate;min-height:87px}
.sidebar-terrain{position:absolute;bottom:60px;left:0;width:100%;height:auto;z-index:-1;opacity:.94;pointer-events:none}
.version-note{display:flex;align-items:center;gap:10px;justify-content:flex-start;border:1px solid #afcaff26;min-height:48px;background:#0c183882;backdrop-filter:blur(10px);color:#bbcced;border-radius:12px;padding:11px 14px;font-size:13px;white-space:nowrap}
.version-note .icon{width:17px;height:17px;color:#91bdff}
.version-note:hover{border-color:#9bc3ff75;background:#1a3361;color:white}
.version-note strong{margin-left:auto;font:500 13px var(--mono);color:white}
.drawer-close{display:none;margin-left:auto;color:white}
.drawer-shade{position:fixed;inset:0;z-index:59;background:#07132a93;backdrop-filter:blur(3px)}
.sidebar :focus-visible{outline-color:#97c6ff}
.workspace{margin-left:var(--sidebar)}
.command-bar,.crumbs,.account-tools,.admin-identity,.avatar,.jump-trigger{display:flex;align-items:center}
.command-bar{position:sticky;top:0;background:var(--surface);background:color-mix(in srgb,var(--surface) 92%,transparent);backdrop-filter:blur(20px);border-bottom:1px solid var(--line);min-height:var(--bar);padding:0 var(--space);z-index:32;gap:16px}
.nav-toggle{margin-left:-11px}
.nav-toggle svg{width:21px;height:21px}
.crumbs{gap:12px;font-size:14px;color:var(--muted);border-left:1px solid var(--line);padding-left:20px;line-height:20px}
.crumbs strong{color:var(--ink);font-weight:600}
.crumbs .icon{width:14px;opacity:.68}
.account-tools{margin-left:auto;gap:10px;margin-right:-10px}
.jump-trigger{width:clamp(170px,18vw,256px);gap:10px;color:var(--muted);background:var(--soft);font-size:13px;min-height:38px;border:1px solid var(--line);padding:4px 8px 4px 13px;border-radius:10px}
.jump-trigger:hover{border-color:var(--frame);background:var(--inset)}
.jump-trigger .icon{width:17px;height:17px}
kbd{display:inline-block;font:500 12px/1.5 var(--mono);padding:1px 6px;color:var(--muted);background:var(--surface);border:1px solid var(--line);box-shadow:0 1px 1px #111f3e09;border-radius:5px}
.jump-trigger kbd{margin-left:auto;white-space:nowrap}
.admin-identity{gap:10px;font-size:14px;font-weight:550}
.admin-identity:before{content:"";height:21px;border-left:1px solid var(--line);margin-right:10px}
.avatar{width:34px;height:34px;border-radius:50%;color:#f3f9ff;background:linear-gradient(145deg,#569bff,#3255d6);box-shadow:inset 0 0 0 1px #3669d01a,0 2px 8px #174eac26;justify-content:center}
.avatar svg{stroke-width:1.75}
.sign-out:hover{background:var(--danger-bg);color:var(--danger)}
#portal-content{max-width:1470px;margin-inline:auto;padding:26px var(--space) 38px;outline:none}
.console :is(.tab-pane,.subtab-pane,.card,details,.user-toolbar,input,select,textarea,button,summary,a){scroll-margin-top:calc(var(--bar) + 12px)}
.tab-pane,.subtab-pane{display:none}
.tab-pane.active,.subtab-pane.active{display:block;animation:fadeIn .22s ease-out}
@keyframes fadeIn{from{opacity:.16;transform:translateY(5px)}to{opacity:1;transform:none}}
.subtab-bar{position:relative;display:flex;gap:5px;flex-wrap:wrap;background:var(--surface);padding:6px;margin-bottom:var(--gap);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}
.subtab-btn{flex:auto;border:none;background:none;color:var(--muted);font-size:14px;font-weight:600;min-height:44px;padding:8px 12px;border-radius:9px;white-space:nowrap}
.subtab-btn:hover{background:var(--soft);color:var(--ink)}
.subtab-btn.active{color:var(--accent);background:var(--accent-soft)}
.toggle-btn:disabled,.button:disabled{opacity:.56;filter:saturate(.6)}
.floating-panel{padding:0;margin:auto;width:min(590px,92vw);max-height:90dvh;overflow:auto;border:1px solid var(--line);color:var(--ink);background:var(--surface);border-radius:20px;box-shadow:0 32px 100px #050d2a42,0 8px 26px #050d2a18}
.floating-panel[open]{animation:fadeIn .16s ease-out}
.floating-panel::backdrop,.console .modal-backdrop{background:#08142d78;backdrop-filter:blur(6px)}
body:has(.floating-panel[open],.modal-backdrop.show){overflow:hidden}
.finder-bar,.jump-keys,.floating-head,.jump-zero{display:flex;align-items:center;gap:12px;padding:14px 18px}
.finder-bar{padding:11px 12px 11px 22px;color:var(--muted);border-bottom:1px solid var(--line)}
.finder-bar input{border:0;outline:0;background:transparent;color:var(--ink);width:100%;min-width:0;font-size:17px}
.finder-bar:focus-within{box-shadow:inset 0 -2px var(--accent)}
#jump-query:focus-visible{outline:0}
#jump-list{padding:9px;max-height:min(394px,54vh);overflow:auto;overscroll-behavior:contain}
#jump-list [role=option]{cursor:pointer;user-select:none;display:flex;align-items:center;gap:13px;border-radius:10px;min-height:47px;padding:9px 15px;font-weight:550;font-size:14px}
#jump-list .icon{color:var(--muted);width:18px;height:18px}
#jump-list small{margin-left:auto;color:var(--muted);font-weight:400;text-align:right}
#jump-list [role=option]:hover{background:var(--soft)}
#jump-list [aria-selected=true],#jump-list [aria-selected=true]:hover{color:var(--accent);background:var(--accent-soft)}
#jump-list [aria-selected=true] .icon{color:inherit}
.jump-zero{justify-content:center;min-height:140px;color:var(--muted);font-size:14px}
.jump-keys{padding:13px 24px;border-top:1px solid var(--line);background:var(--soft);color:var(--muted);font-size:12px;gap:20px;flex-wrap:wrap}
.floating-head{justify-content:space-between;border-bottom:1px solid var(--line)}
.floating-head h2{margin:0}
#qr-view{width:min(470px,92vw)}
#qr-view .qr-frame{max-width:none;margin:18px 6%}
#qr-view .hint{text-align:center;margin:0 15px 20px}
@media(min-width:981px){
  .compact-nav{--sidebar:80px}
  .compact-nav .wordmark,.compact-nav .tab-btn{justify-content:center;padding:0;gap:0;font-size:0}
  .compact-nav .nav-count,.compact-nav .wordmark span,.compact-nav .sidebar-end{display:none}
  .compact-nav .tab-bar{padding:0 14px}
  .compact-nav .nav-label{font-size:0;border-top:1px solid #ffffff1a;margin:15px 5px}
}
@media(max-width:980px){
  .sidebar{width:min(288px,86vw);display:none}
  .drawer-open{overflow:hidden}
  .drawer-open .sidebar{display:flex;animation:slide-in .18s ease-out}
  .drawer-close{display:grid}
  .wordmark{padding:0 14px 0 24px;height:74px}
  .workspace{margin-left:0}
  #portal-content{padding-top:20px}
  @keyframes slide-in{from{transform:translateX(-100%)}to{transform:translateX(0)}}
}
@media(max-width:745px){
  .jump-trigger{border:none;padding:0;width:44px;height:44px;background:none;justify-content:center}
  .jump-trigger .icon{width:20px;height:20px}
  .jump-trigger kbd,.jump-trigger span,.admin-identity,.jump-keys{display:none}
  .command-bar{gap:6px}
  .crumbs{border:0;padding:0}
  .crumbs strong{font-size:16px}
  .crumbs span,.crumbs .icon{display:none}
  .account-tools{gap:0}
}
@media(max-width:600px){
  #portal-content{padding-top:15px}
  .subtab-btn{padding:8px;font-size:13px}
  #pane-proxies .subtab-bar{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  #pane-reality .subtab-btn{flex:1 0 auto}
}

/* 卡片、表单和配置文件 */
.layout{display:grid;grid-template-columns:minmax(260px,31%) minmax(0,1fr);gap:var(--gap);align-items:start}
.stack,.user-header>div,.config-grid>*{min-width:0}
.stack{display:grid;gap:var(--gap);grid-template-columns:minmax(0,1fr)}
.advanced{margin-top:24px}
.advanced-title{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}
.advanced-title p{font-size:13px}
.config-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--gap)}
.security{display:flex;gap:10px;align-items:center;margin-top:var(--gap);padding:14px 18px;border:1px solid var(--line);border-radius:12px;background:var(--accent-soft);color:var(--muted);font-size:13px}
.security .icon{color:var(--accent);width:18px;height:18px}
footer{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:22px;color:var(--muted);font-size:12px}
.status{font-size:12px;color:var(--accent)}
#copy-status:not(:empty){position:fixed;inset:auto 50% 22px auto;transform:translateX(50%);background:#0c2042;color:white;padding:10px 16px;z-index:99999;border-radius:12px;box-shadow:0 4px 18px #0002;width:max-content;max-width:90vw;pointer-events:none}

/* 入口概览与客户端配置 */
.node-info{max-width:61%;padding:clamp(23px,2vw,34px) clamp(24px,2.4vw,42px);overflow-wrap:anywhere}
.node-label,.node-meta,.node-meta span,.connect-head,.method-head,.method-actions{display:flex;align-items:center}
.node-label{font-size:14px;font-weight:550;gap:8px;color:#d1e5ff}
.node-label svg{color:#9adaff}
.node-info .icon{width:17px;height:17px}
.node-info h1{font:700 clamp(29px,2.56vw,43px)/1.24 var(--display);letter-spacing:-.034em;margin:8px 0 18px;text-shadow:0 2px 12px #0b1d4c30}
.node-meta{gap:7px 9px;flex-wrap:wrap;font-size:13px;font-weight:500}
.node-meta span{border:1px solid #cfe6ff30;border-radius:8px;padding:5px 10px;gap:7px;line-height:18px;background:#82beff19;color:#f0f7ff}
.node-meta .icon{width:15px;height:15px;stroke:#a5ddff}
.node-info .sni-note{margin-top:10px;color:#eef3ff;font-size:13px}
.node-facts{padding:20px 0;display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
.node-facts button{display:flex;align-items:center;gap:14px;background:none;border:none;text-align:left;min-width:0;padding:0 clamp(19px,2.08vw,38px)}
.node-facts button+button{border-left:1px solid var(--line)}
.fact-icon{width:41px;height:41px;display:grid;place-items:center;flex:none;border-radius:13px;color:var(--accent);background:var(--accent-soft);transition:transform var(--ease)}
.fact-icon .icon{width:21px;height:21px}
.node-facts button:nth-child(2) .fact-icon{background:var(--aqua-bg);color:var(--aqua)}
.node-facts button:nth-child(3) .fact-icon{background:var(--lilac-bg);color:var(--lilac)}
.node-facts button:nth-child(4) .fact-icon{background:var(--good-bg);color:var(--good)}
.fact-data{display:grid;gap:3px;min-width:0;line-height:1.35}
.fact-data>span{font-size:13px;color:var(--muted)}
.fact-data strong{font-family:var(--display);font-weight:650;font-size:clamp(17px,1.46vw,22px);overflow-wrap:anywhere;letter-spacing:-.01em}
.fact-data small{font-size:14px;color:var(--muted);font-weight:500}
.node-facts button:hover .fact-data>span{color:var(--accent)}
.node-facts button:hover .fact-icon{transform:translateY(-2px)}
.fact-data strong[data-tone=warn]{color:var(--amber)}
.fact-data strong[data-tone=bad]{color:var(--danger)}
.fact-data strong[data-tone=quiet]{font-size:15px;color:var(--muted)}
.connect-head{justify-content:space-between;margin:17px 0 11px}
.connect-head h2{font-size:20px;margin:0}
#connect-methods{align-items:stretch;grid-template-columns:minmax(284px,32%) minmax(0,1fr)}
#connect-methods .card{display:flex;flex-direction:column;gap:13px;padding:20px 23px}
#connect-methods .qr-card{align-items:center}
#connect-methods .qr-frame{width:min(87%,221px);margin:auto;position:relative;cursor:zoom-in;box-shadow:0 6px 24px #0d244608}
#connect-methods .qr-card .button{padding-inline:21px}
#connect-methods .stack{grid-template-rows:auto;gap:16px}
#node-name-card .method-head{flex-wrap:wrap}
#node-name-effective{margin-left:auto;max-width:100%;overflow-wrap:anywhere}
#node-name-input{height:40px;padding:0 12px;border:1px solid var(--frame);border-radius:9px;background:var(--surface);color:var(--ink);font:400 13px/1.4 var(--sans);outline:none;transition:border-color .15s,box-shadow .15s}
#node-name-input::placeholder{color:var(--muted)}
#node-name-input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
#connect-methods .method-head{width:100%;gap:11px;text-align:left;min-height:40px}
.method-head h3{font-size:17px}
.method-head small{color:var(--muted);font:600 11px/1.4 var(--mono);background:var(--inset);border-radius:5px;padding:3px 6px;margin-left:4px;vertical-align:2px}
.method-icon{width:36px;height:36px;border-radius:11px}
.method-icon .icon{width:21px;height:21px;stroke-width:1.9}
#connect-methods .qr-card .method-icon{background:var(--lilac-bg);color:var(--lilac)}
#connect-methods .stack .card:last-child .method-icon{background:var(--aqua-bg);color:var(--aqua)}
.zoom-qr{margin-left:auto;margin-right:-8px;width:40px;height:40px}
.zoom-qr .icon{width:18px;height:18px}
.zoom-qr:disabled{opacity:.45}
.method-actions{gap:10px;margin-left:auto}
.method-actions .button{padding:8px 14px}
#connect-methods.credentials-hidden .qr-frame{cursor:default;background:var(--soft);border-color:transparent}
@media(prefers-reduced-motion:no-preference){
  #pane-connect.active .node-overview,#pane-connect.active .qr-card,#pane-connect.active .stack .card{animation:fadeIn .3s ease-out backwards}
  #pane-connect.active .qr-card{animation-delay:55ms}
  #pane-connect.active .stack .card{animation-delay:95ms}
  #pane-connect.active .stack .card+.card{animation-delay:135ms}
}
@media(max-width:1180px){
  #connect-methods .card{padding:18px}
  #connect-methods{grid-template-columns:minmax(244px,31%) minmax(0,1fr)}
  #connect-methods .method-head{flex-wrap:wrap}
  .method-actions{gap:7px}
  .method-actions .button{padding:8px 11px}
  .node-info{padding:23px;max-width:64%}
  .node-meta{gap:6px}
  .node-meta span{padding:5px 8px}
  .node-facts button{gap:10px;padding:0 16px}
}
@media(max-width:760px){
  .layout,.config-grid,#connect-methods{grid-template-columns:minmax(0,1fr)}
  .node-info{padding:22px;max-width:none}
  .node-info h1{font-size:clamp(22px,5.2vw,29px)}
  .node-facts{padding:17px 0}
  .node-facts button{flex-direction:column;align-items:flex-start}
  .fact-icon{width:32px;height:32px}
  .fact-icon .icon{width:17px;height:17px}
  .advanced-title{display:block}
  .connect-head{margin:10px 0 5px}
  #connect-methods .qr-card{order:2}
  #connect-methods .qr-frame{max-width:208px}
}
@media(max-width:600px){
  .node-facts{grid-template-columns:repeat(2,minmax(0,1fr));gap:16px 0}
  .node-facts button{flex-direction:row;align-items:center;gap:10px;padding:0 14px}
  .node-facts button:nth-child(odd){border:none}
  .fact-data>span{font-size:12px}
  .fact-data strong{font-size:16px}
  .fact-data small{font-size:12px}
  .node-hero .alpine{width:133%;right:-4%}
  .node-info{padding:20px}
  .node-info h1{margin:7px 0 16px;letter-spacing:-.02em}
  .node-meta{gap:5px 12px;font-size:12px}
  .node-meta span{padding:0;background:none;gap:4px;border:0}
  .node-meta .icon{height:14px;width:14px;stroke:white}
  #connect-methods .card{padding:16px}
  .method-head h3{font-size:16px}
  .security{align-items:start;padding:13px}
  .security svg{margin-top:2px}
}
@media(max-width:492px){
  #connect-methods .method-head{display:contents}
  #connect-methods .card{display:grid;grid-template-columns:36px minmax(0,1fr) auto;column-gap:10px;align-items:center}
  #connect-methods .method-icon{grid-column:1}
  #connect-methods .method-head h3{grid-column:2}
  #connect-methods .stack .method-head h3{grid-column:2/-1}
  #connect-methods .method-actions{order:4;grid-column:1/-1;margin:0}
  #connect-methods .hint,#connect-methods .secret-field,#connect-methods .qr-frame,#connect-methods .qr-card a{grid-column:1/-1}
  #connect-methods .method-actions .button{flex:1}
  #connect-methods .stack{grid-template-rows:auto}
  #node-name-effective{grid-column:1/-1;justify-self:start;margin-left:0}
  #node-name-card .input-with-action{grid-column:1/-1;flex-wrap:wrap}
  #node-name-card .input-with-action input{flex:1 1 100%;min-height:44px;font-size:16px}
  #node-name-card .input-with-action .button{flex:1 1 auto;min-height:44px}
  .zoom-qr{grid-column:3}
}
@media(max-width:380px){
  .node-facts button{gap:7px;padding:0 10px}
  .fact-data strong{font-size:15px}
  .node-meta{gap:5px 9px}
  .node-info{padding:17px}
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
.speed-badge{display:inline-flex;align-items:center;gap:4px;background:var(--accent-soft);color:var(--accent);border-radius:6px;padding:2px 6px;font-size:11px;font-weight:700;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.speed-badge.active{background:var(--good-bg);color:var(--good)}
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
#custom-confirm-modal{z-index:10010}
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
.xhttp-form-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; }
.xhttp-form-grid-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.xhttp-form-grid-1 { grid-template-columns: minmax(0, 1fr); }
@media(max-width: 760px) { .xhttp-form-grid-3 { grid-template-columns: minmax(0, 1fr); } }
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
.ob-rule-del { border: 0; background: transparent; padding: 0; font-family: inherit; display: inline-grid; place-items: center; color: var(--danger); text-decoration: none; font-size: 15px; line-height: 1; font-weight: 800; cursor: pointer; border-radius: 50%; }
.ob-rule-del:hover { color: var(--danger); transform: scale(1.15); }
.ob-rule-del:disabled { opacity: .45; cursor: not-allowed; transform: none; }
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
.warp-tag-del { border: 0; background: transparent; font-family: inherit; display: inline-grid; place-items: center; color: var(--danger); text-decoration: none; font-size: 15px; line-height: 1; padding: 0 2px; font-weight: 800; cursor: pointer; border-radius: 50%; }
.warp-tag-del:hover { color: var(--danger); transform: scale(1.2); }
.warp-tag-del:disabled { opacity: .45; cursor: not-allowed; transform: none; }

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
#custom-error-modal { z-index: 10020; }
.error-modal-card { width: min(540px, 100%); background: var(--surface); border: 1.5px solid var(--line); border-radius: var(--radius); padding: 24px; box-shadow: 0 20px 56px rgba(18, 43, 49, 0.26); max-height: calc(100dvh - 36px); display: flex; flex-direction: column; gap: 14px; animation: scaleUp .18s cubic-bezier(0.16, 1, 0.3, 1); overflow-wrap: anywhere; }
.error-modal-head { display: flex; align-items: center; gap: 12px; }
.error-modal-head .confirm-icon-box { margin: 0; flex: none; width: 42px; height: 42px; }
.error-modal-head .confirm-title { margin: 0; flex: 1; min-width: 0; }
.error-modal-body { margin: 0; padding: 12px 14px; border-radius: 11px; border: 1px solid var(--line); background: var(--soft); color: var(--ink); font: 400 13px/1.65 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; max-height: 46vh; overflow: auto; user-select: text; }

/* 全局通知 */
.toast-container { position: fixed; top: 24px; right: 24px; z-index: 99999; display: flex; flex-direction: column; gap: 10px; pointer-events: none; }
.toast-item { border-radius: 12px; display: flex; align-items: center; gap: 10px; pointer-events: auto; animation: toastIn .2s cubic-bezier(0.16, 1, 0.3, 1); }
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



/* 用户、服务与设置页 */
#total-used-bytes{display:block}
.user-header{gap:16px}
.user-header h2{font-size:20px}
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
.modal-card,.confirm-card{overflow-wrap:anywhere}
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
  #node-name-card .input-with-action{flex-wrap:wrap}
  #node-name-card .input-with-action .button{flex:1 1 auto;min-height:44px}
  #node-name-card .input-with-action input{flex:1 1 100%;min-height:44px;font-size:16px}
  .pm-card{padding:16px}
  .pm-cred-card>div{min-width:0}
  .nq-ghost-btn,.nq-toggle-btn,.nq-collapse-btn,.btn-mini,.toggle-btn,.user-pager button{min-height:44px}
  .user-pager button{min-width:44px}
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
  .core-card{padding:15px}
  .core-grid{gap:12px}
}
@media(max-width:360px){
  .nq-switch-row{flex-wrap:wrap}
  .method-head small{display:none}
}

/* 用户管理。独立的用量概览、节点限额和账号列表共享同一套边界与字号。 */
#pane-users{--directory-pad:22px;--account-gap:18px}
.accounts-heading,.directory-title,.directory-filters,.metric-label,#pane-users .nq-title{display:flex;align-items:center;gap:10px}
.accounts-heading{justify-content:space-between;flex-wrap:wrap;margin-bottom:16px}
.accounts-heading h2{margin:0;font-size:24px}
.accounts-heading .quota-pill{font-size:12px;font-weight:550;border-radius:8px;overflow-wrap:anywhere}
.account-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:var(--account-gap)}
.account-metric,#pane-users .nq-card{background:var(--surface);border:1px solid var(--line);box-shadow:var(--shadow);border-radius:var(--radius);overflow-wrap:anywhere}
.account-metric{display:grid;align-content:space-between;gap:13px;position:relative;isolation:isolate;overflow:hidden;padding:16px 19px;--trace-color:var(--accent)}
.metric-label{gap:8px;font-size:13px;color:var(--muted);font-weight:550}
.metric-label .icon{width:28px;height:28px;padding:5px;color:var(--accent);background:var(--accent-soft);border-radius:8px}
.account-metric:nth-child(even) .icon{color:var(--good);background:var(--good-bg)}
.metric-up{--trace-color:var(--good)}
.metric-up .icon{transform:rotate(180deg)}
.metric-label .speed-badge{display:none}
.account-metric:has(polyline[points=""]) .speed-badge.active{display:inline-flex;margin-left:auto;padding:0;width:7px;height:7px;border-radius:50%;background:var(--trace-color);outline:4px solid var(--soft)}
.metric-value{font:650 clamp(20px,1.72vw,28px)/1.25 var(--mono);letter-spacing:-.045em;color:var(--ink);min-width:0}
.metric-limit{font:500 .65em var(--mono);letter-spacing:0;color:var(--muted)}
.speed-trace{position:absolute;pointer-events:none;z-index:-1;width:43%;max-width:calc(100% - 132px);height:28px;right:13px;top:18px;fill:none;stroke:var(--trace-color);stroke-width:1.8;stroke-linejoin:round;stroke-linecap:round;opacity:.76}
.speed-trace polyline{vector-effect:non-scaling-stroke}
#pane-users .nq-card{padding:18px var(--directory-pad);margin-bottom:var(--account-gap)}
#pane-users .nq-card.tripped{border-color:var(--danger);background:var(--danger-bg)}
#pane-users .nq-title{font-size:17px;gap:8px}
#pane-users .nq-title .icon{color:var(--accent)}
#pane-users .nq-head{align-items:center;gap:10px;margin-bottom:16px}
#pane-users .nq-sub{font-size:12px;line-height:1.6;margin-top:5px}
#pane-users .nq-head-actions .icon{width:15px;height:15px}
#pane-users .nq-ghost-btn,#pane-users .nq-toggle-btn{border-color:var(--line);height:auto;min-height:40px;gap:7px;padding:8px 13px}
#pane-users .nq-toggle-btn:not(.is-open){background:var(--accent-soft);border-color:transparent}
#pane-users .nq-head-actions button:hover{border-color:var(--accent)}
#pane-users .nq-meter{border:0;padding:0;background:none}
#pane-users .nq-usage-main,#pane-users .nq-remaining,#pane-users .nq-percent{font-family:var(--mono)}
#pane-users .nq-usage-used{font-size:21px;font-weight:650}
#pane-users .nq-meter-top{margin-bottom:10px}
#pane-users .nq-progress-track{height:9px;overflow:hidden;margin-bottom:12px}
#pane-users .nq-progress-fill:not(.tripped):not(.warn){background:linear-gradient(90deg,var(--primary),#4c8bff)}
#pane-users .nq-meta-bar{border:none;padding:0;gap:7px 20px}
#pane-users .nq-meta-k{font-size:12px;font-weight:500}
#pane-users .nq-meta-v{font-weight:550}
#pane-users .nq-meta-compact{flex:0 1 auto;max-width:100%}
#pane-users .nq-nowrap,#pane-users .nq-reset-next{white-space:normal;max-width:100%}
#pane-users .nq-switch-row{background:var(--soft);padding:14px;border-color:transparent}
#pane-users .nq-switch-input:checked+.nq-switch-track{background:var(--primary)}
#pane-users .nq-field-label{font-size:13px}
#pane-users .nq-form-grid{gap:16px 20px}
#pane-users :is(.nq-field select,.nq-field input[type=number],.form-field input){border-color:var(--frame);text-overflow:ellipsis}
#pane-users :is(.nq-field select,.nq-field input[type=number],.form-field input):focus{border-color:var(--accent)}
#pane-users .nq-actions{border-top:1px solid var(--line);padding-top:15px}
#pane-users .nq-actions .danger{background:var(--danger-bg);color:var(--danger);box-shadow:none}

#pane-users .user-directory{padding:0;position:relative;overflow-wrap:anywhere}
.user-directory .user-toolbar{display:flex;align-items:center;padding:17px var(--directory-pad);padding-right:calc(var(--directory-pad) + 126px);gap:10px 18px;margin:0}
.directory-title{gap:10px;scroll-margin-top:calc(var(--bar) + 18px)}
.directory-title h3{font-size:18px}
.directory-title .user-count{background:var(--inset);font-size:12px;border-radius:6px;padding:2px 8px}
.directory-filters{margin-left:auto;flex:1;justify-content:flex-end;min-width:250px}
.directory-search{flex:1;max-width:310px;min-width:120px;position:relative;display:block}
.directory-search .icon{position:absolute;left:12px;top:50%;transform:translateY(-50%);width:17px;color:var(--muted);pointer-events:none}
.user-directory .user-toolbar input{width:100%;padding:0 12px 0 37px}
.user-directory .user-toolbar select{width:120px;text-overflow:ellipsis}
.user-directory .user-toolbar :is(input,select){height:40px;font-size:13px;min-width:0;border-color:var(--line);background:var(--soft);border-radius:9px}
.user-directory .user-toolbar :is(input,select):focus{background:var(--surface);border-color:var(--accent)}
.account-create>summary{position:absolute;top:17px;right:var(--directory-pad);list-style:none;min-width:110px}
.account-create>summary::-webkit-details-marker{display:none}
.account-create>summary span{font:inherit;color:inherit;margin:0}
.account-create[open]>summary span:nth-child(2),.account-create:not([open])>summary span:last-child{display:none}
.account-create[open]>summary .icon{transform:rotate(45deg)}
.account-create .modal-form{padding:19px;margin:0 var(--directory-pad) 18px;gap:16px 22px;grid-template-columns:repeat(2,minmax(0,1fr))}
.account-create .form-field{gap:7px}
.account-create .form-field label{font-weight:600;flex-wrap:wrap;gap:4px 12px}
.account-create .btn-mini{background:var(--surface);color:var(--accent);border-color:var(--frame);font-size:13px}
.account-create .btn-mini:hover{background:var(--accent-soft);border-color:var(--accent)}
.account-create .create-actions{display:flex;justify-content:flex-end}

#pane-users .user-table-wrap{border:0;border-radius:0 0 var(--radius) var(--radius);scrollbar-width:thin;scrollbar-color:var(--frame) transparent}
#pane-users .user-table :is(th,td){font-size:13px;padding:12px 10px}
#pane-users .user-table th{background:var(--soft);color:var(--muted);font-weight:550;font-size:12px}
#pane-users .user-table :is(th,td):first-child{padding-left:var(--directory-pad)}
#pane-users .user-table :is(th,td):last-child{padding-right:var(--directory-pad)}
#pane-users .user-table td:last-child{min-width:162px}
#pane-users .uid-cell{max-width:213px;min-width:140px}
.identity{display:grid;grid-template-columns:34px minmax(0,1fr);column-gap:10px;align-items:center;min-width:0}
.identity:before{content:attr(data-initial);grid-column:1;grid-row:1/3;display:grid;place-items:center;border-radius:10px;width:34px;height:34px;font:650 15px var(--sans);color:var(--accent);background:var(--accent-soft)}
#user-tbody tr:nth-child(3n+2) .identity:before{color:var(--good);background:var(--good-bg)}
#user-tbody tr[data-state=inactive] .identity:before{color:var(--muted);background:var(--inset)}
.identity>strong,.identity>.uid-note{grid-column:2;min-width:0}
.identity strong{font-weight:650;letter-spacing:-.01em;color:var(--ink)}
.identity .uid-note{line-height:1.5}
#user-tbody .status-pill{display:inline-flex;align-items:center;gap:6px;font-weight:550;padding:3px 9px}
#user-tbody .status-pill:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.ip-online{display:block;color:var(--muted);margin-top:1px;font-size:12px}
.ip-online span:not(.badge-count):after{content:" 在线"}
.ip-online .badge-count{background:none;border:0;padding:0;color:var(--good);font-weight:550}
#user-tbody td:nth-child(4){font:500 12px/1.6 var(--mono)}
#user-tbody .usage-percent{color:var(--muted);font-size:11px}
#user-tbody .traffic-bar{margin-top:5px;max-width:none;height:5px}
#user-tbody .traffic-fill{background:var(--accent)}
#user-tbody .traffic-fill.danger{background:#da8b19}
#user-tbody tr[data-state=inactive] .traffic-fill.danger{background:var(--danger)}
#user-tbody .speed-badge{font:500 11px/1.5 var(--mono);padding:0;margin:0;background:none;color:var(--muted)}
#user-tbody .speed-badge.active{color:var(--good)}
#user-tbody .user-expires{font-size:12px;white-space:normal;max-width:112px;line-height:1.65}
#user-tbody .credential-hint{font:12px var(--mono);color:var(--muted)}
#user-tbody .button{font-size:12px;min-height:36px;padding:6px 10px;border-radius:8px}
#user-tbody .button.danger{background:transparent;color:var(--danger)}
#user-tbody .button.danger:hover{background:var(--danger-bg)}
#pane-users .user-table .directory-empty,#user-no-results{padding:38px 14px;text-align:center;white-space:normal;color:var(--muted);font-size:14px}
#user-no-results .icon{margin:0 auto 12px;color:var(--accent);width:34px;height:34px}
#user-no-results strong{font-size:16px;color:var(--ink)}
#user-no-results p{margin-top:4px}
#pane-users .user-pager{margin:0;padding:16px;border-top:1px solid var(--line)}
#pane-users .user-pager:empty{display:none}
#pane-users .user-pager button:not(.active):enabled:hover{background:var(--accent-soft);color:var(--accent)}

#user-modal .modal-card{max-width:790px;gap:18px;padding:24px}
#user-modal .modal-head{gap:12px}
#um-title{font-size:19px;margin:0}
#um-sub{font-size:13px;margin-top:4px}
#user-modal .modal-close{flex:none;background:var(--soft);border-radius:12px}
#user-modal .modal-close:hover{background:var(--inset);color:var(--ink)}
#um-body .user-meta-bar{display:grid;grid-template-columns:1.2fr 1.25fr .7fr;gap:12px;padding:14px 16px;border:none}
#um-body .user-meta-bar span{min-width:0;overflow-wrap:anywhere}
#um-body .user-meta-bar b{display:block;margin-top:3px;font-size:13px}
.user-share-panel{background:var(--accent-soft);border-radius:12px;padding:14px 16px}
#um-body .user-connect-grid{grid-template-columns:218px minmax(0,1fr);align-items:start;gap:18px}
#um-body .modal-qr-panel{padding:13px;background:var(--surface)}
#um-body .user-share-methods{display:grid;grid-template-columns:minmax(0,1fr);gap:14px}
#um-body .user-share-methods>div+div{border-top:1px solid var(--line);padding-top:12px}
.share-caption{font-weight:650;font-size:13px;color:var(--ink);margin-bottom:6px}
#um-body textarea.link,#um-body .share-input{font:12px/1.6 var(--mono)}
#um-body .share-input{background:var(--soft);border:1px solid var(--line);border-radius:9px;padding:0 10px;height:44px}
#um-body .user-share-methods .button{font-size:12px;min-height:38px;padding:7px 12px}
#um-body .share-details{color:var(--muted);font-weight:500;font-size:12px;min-height:30px;line-height:30px}

@media(max-width:1190px){
  #pane-users{--directory-pad:18px}
  .account-metrics{gap:10px}
  .account-metric{padding:14px}
  .speed-trace{width:31%;top:15px}
  .directory-filters{gap:8px}
  .user-directory .user-toolbar{padding-right:calc(var(--directory-pad) + 120px)}
  .user-directory .user-toolbar select{width:100px}
}
@media(min-width:761px) and (max-width:880px),(min-width:981px) and (max-width:1160px){
  #pane-users .user-table :is(th,td){padding-inline:6px;font-size:12px}
  #pane-users .user-table :is(th,td):first-child{padding-left:12px}
  #pane-users .user-table :is(th,td):last-child{padding-right:10px;min-width:124px}
  #pane-users .uid-cell{min-width:84px;max-width:122px}
  #user-tbody .user-expires{min-width:90px}
  .identity{grid-template-columns:minmax(0,1fr)}
  .identity:before{display:none}
  .identity>strong,.identity>.uid-note{grid-column:1}
  #user-tbody .button{padding-inline:7px}
  #user-tbody .status-pill{padding-inline:7px;gap:4px}
  #user-tbody .credential-hint,#pane-users #user-tbody td:nth-child(4){font-size:11.5px}
}
@media(max-width:760px){
  #pane-users{--directory-pad:16px;--account-gap:14px}
  .accounts-heading h2{font-size:21px}
  .accounts-heading{margin-bottom:12px;gap:9px}
  .accounts-heading .quota-pill{font-size:11px}
  .account-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
  .account-metric{gap:10px;padding:13px}
  .metric-label{font-size:12px;gap:6px}
  .metric-label .icon{width:23px;height:23px;padding:3px}
  .metric-value{font-size:clamp(17px,4.6vw,21px)}
  .speed-trace{top:14px;height:21px;width:29%;max-width:calc(100% - 109px);right:12px}
  #pane-users .nq-card{padding:16px}
  #pane-users .nq-title{font-size:15px;gap:6px}
  #pane-users .nq-head{align-items:stretch}
  #pane-users .nq-head-actions button{min-height:44px}
  #pane-users .nq-head-actions #btn-nq-toggle-settings{flex:1}
  #pane-users .nq-meter-top{flex-flow:row wrap;gap:8px}
  #pane-users .nq-meter-right{gap:8px}
  #pane-users .nq-usage-used{font-size:18px}
  #pane-users .nq-meta-item{width:100%;display:grid;grid-template-columns:32px minmax(0,1fr)}
  #pane-users .nq-meta-bar{gap:6px;align-items:stretch}
  #pane-users .nq-reset-next{display:block}
  #pane-users .nq-actions>:is(.button,button){flex:1 1 auto}
  #pane-users .nq-switch-row{padding:13px}
  .user-directory .user-toolbar{padding:14px var(--directory-pad)}
  .directory-title{min-height:44px;max-width:calc(100% - 115px);flex-wrap:wrap;gap:4px 8px}
  .directory-title h3{font-size:17px}
  .directory-title .user-count{margin-left:0}
  .directory-filters{flex:1 1 100%;min-width:0}
  .directory-search{max-width:none;min-width:0}
  .user-directory .user-toolbar input{padding-left:32px;font-size:16px}
  .user-directory .user-toolbar :is(input,select){height:44px}
  .user-directory .user-toolbar input::placeholder{font-size:12px}
  .user-directory .user-toolbar select{width:98px}
  .directory-search .icon{left:10px}
  .account-create>summary{top:14px;min-width:106px;padding-inline:12px}
  .account-create .modal-form{grid-template-columns:minmax(0,1fr);padding:14px;gap:14px}
  .create-actions .button{width:100%}
  #pane-users .user-table-wrap{background:none;padding:0 var(--directory-pad) 14px}
  #pane-users .user-table tr[data-user-row]{padding:14px;margin-bottom:12px;gap:9px 8px}
  #pane-users .user-table tr[data-user-row]:last-child{margin-bottom:0}
  #pane-users .user-table tr[data-user-row] td{padding:0;min-width:0;max-width:none;background:none}
  #pane-users .user-table tr[data-user-row] td:last-child{padding-top:12px;display:flex;gap:8px;flex-wrap:wrap}
  #user-tbody .ip-online{display:inline;margin-left:12px}
  #user-tbody .speed-badge{font-size:12px}
  #user-tbody .credential-hint{font-size:13px}
  #user-tbody .button{min-height:44px;flex:auto;font-size:13px}
  #user-tbody .button.danger{background:var(--danger-bg)}
  #user-modal .modal-card{padding:15px;gap:14px}
  #um-title{font-size:17px}
  #um-body .user-meta-bar{grid-template-columns:minmax(0,1fr);gap:6px;padding:12px}
  #um-body .user-meta-bar b{display:inline;margin:0}
  #um-body .user-connect-grid{grid-template-columns:minmax(0,1fr)}
  #um-body .user-share-methods .button,#um-body .share-details{min-height:44px}
  #um-body .share-details{line-height:44px}
  #um-body .modal-qr-panel{justify-self:stretch}
  .user-share-panel{padding:12px}
}
@media(max-width:380px){
  .account-metric{padding:11px}
  .metric-label .icon{width:22px;height:22px}
  .speed-trace{width:25%;right:10px}
  .account-create .modal-form{padding:11px}
  #pane-users .user-table tr[data-user-row]{padding:11px}
}

/* 扩展服务、备用通道。容器宽度随侧栏变化。 */
:is(#pane-proxies,#pane-reality){container:svc/inline-size;--svc-pad:clamp(16px,2.1vw,28px)}
:is(#pane-proxies,#pane-reality) .subtab-bar{display:flex;flex-wrap:wrap;align-items:stretch;gap:4px;padding:5px;background:var(--inset);box-shadow:none;border:1px solid var(--line);border-radius:15px;margin:0 0 18px}
:is(#pane-proxies,#pane-reality) .subtab-btn{flex:1 1 auto;display:flex;align-items:center;justify-content:center;gap:8px;min-height:44px;min-width:0;padding:8px clamp(7px,1cqi,16px);font:600 14px/1.35 var(--sans);color:var(--muted);border-radius:10px}
.svc-glyph{flex:none;width:1.25em;height:1.25em}
:is(#pane-proxies,#pane-reality) .subtab-btn:hover{color:var(--ink);background:var(--soft)}
:is(#pane-proxies,#pane-reality) .subtab-btn.active{background:var(--surface);color:var(--accent);box-shadow:0 1px 4px #10294b16,0 2px 6px #10294b08}
:is(#pane-proxies,#pane-reality) .subtab-pane>.card{margin:0!important;border:1px solid var(--line);border-radius:16px;padding:var(--svc-pad);box-shadow:var(--shadow);min-width:0}
:is(#pane-proxies,#pane-reality) :is(.user-header,.ob-head,.awg-head){display:flex;align-items:center;flex-wrap:wrap;gap:16px;justify-content:space-between;margin:0 0 20px;padding-bottom:20px;border-bottom:1px solid var(--line)}
.svc-title,.svc-controls,.svc-create-head,.svc-section-head{display:flex;align-items:center;gap:12px;min-width:0}
.svc-title{flex:1 1 260px}
.svc-title>div,.svc-fields>div,.svc-create-head>div,.svc-controls>*{min-width:0}
.svc-emblem,.svc-link-icon{display:grid;place-items:center;flex:none;color:var(--accent);background:var(--accent-soft);width:46px;height:46px;border-radius:13px;font-size:19px}
.svc-title h2{font:700 20px/1.4 var(--sans);letter-spacing:-.025em;margin:0;color:var(--ink)}
.svc-title p,.svc-create-head p,.svc-section-head p{font:400 13px/1.55 var(--sans);margin:3px 0 0;color:var(--muted)}
.svc-controls{flex-wrap:wrap;gap:10px}
:is(#pane-proxies,#pane-reality) .status-pill{border-radius:8px;display:inline-flex;align-items:center;max-width:100%;white-space:normal;font-size:12.5px;padding:6px 10px;font-weight:600}
:is(#pane-proxies,#pane-reality) .status-pill:is([style*="rgb(255, 241, 240)"],[style*="#fff1f0"]){background:var(--danger-bg)!important;color:var(--danger)!important}
:is(#pane-proxies,#pane-reality) .status-pill:is([style*="rgb(241, 239, 232)"],[style*="#f1efe8"]){background:var(--inset)!important;color:var(--muted)!important}
:is(#pane-proxies,#pane-reality) .toggle-btn{border-radius:10px;gap:9px;min-height:44px;background:var(--surface);color:var(--ink);border:1px solid var(--frame);padding:8px 12px;font-weight:550;filter:none}
:is(#pane-proxies,#pane-reality) .toggle-btn:hover{background:var(--soft);border-color:var(--accent)}
:is(#pane-proxies,#pane-reality) .toggle-btn:before{content:"";width:32px;height:19px;border-radius:20px;background:radial-gradient(circle at 9px center,#fff 6px,transparent 6.8px),var(--muted);flex:none}
:is(#pane-proxies,#pane-reality) .toggle-btn.on:before{background:radial-gradient(circle at 23px center,#fff 6px,transparent 6.8px),var(--primary)}
.svc-controls .button,#btn-install-awg{min-height:42px;font-size:13px!important;padding-inline:14px!important}
.svc-create{background:var(--soft);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:24px}
.svc-create-head,.svc-section-head{justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:14px}
.svc-create-head h3,.svc-section-head h3{font:650 16px/1.45 var(--sans);margin:0;color:var(--ink)}
.svc-port{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px}
.svc-quick{display:flex;gap:10px;flex-wrap:wrap}
.svc-quick .button{min-height:44px}
.svc-quick .button:before{content:"";width:13px;height:13px;background:linear-gradient(currentColor,currentColor) center/100% 1.6px no-repeat,linear-gradient(currentColor,currentColor) center/1.6px 100% no-repeat;border-radius:2px}
:is(#pane-proxies,#pane-reality) :is(.svc-port input,.ob-input,.ob-select,.awg-input,.awg-select,.warp-domain-input){background:var(--surface);color:var(--ink);font:400 14px/1.45 var(--sans);border:1px solid var(--frame);min-width:0;border-radius:9px;min-height:44px;padding-inline:12px}
#pane-proxies .svc-port input{max-width:140px}
:is(#pane-proxies,#pane-reality) :is(input,select):not([type=checkbox]):focus{outline:2px solid var(--accent);outline-offset:1px}
#pane-proxies :is(.proxy-table,.awg-table){font-size:13px;table-layout:auto}
#pane-proxies :is(.proxy-table,.awg-table) th{font-size:12px;padding:12px 14px}
#pane-proxies :is(.proxy-table,.awg-table) td{overflow-wrap:anywhere;white-space:normal}
#pane-proxies :is(.proxy-table,.awg-table) tr:hover{background:var(--soft)}
#pane-proxies :is(.proxy-table,.awg-table) td[colspan]{width:100%;text-align:center;padding:30px 14px!important;color:var(--muted)}
#pane-proxies :is(.proxy-table,.awg-table) td[colspan]:before,#pane-proxies .ob-empty:before{content:"";display:block;width:30px;height:20px;background:linear-gradient(var(--frame),var(--frame)) center/55% 2px no-repeat,var(--soft);border:1px solid var(--frame);margin:0 auto 9px;border-radius:5px}
#pane-proxies :is(.proxy-table,.awg-table) .button,#proxy-modal .button{padding:6px 10px!important;min-height:36px;font-size:12px!important;white-space:nowrap}
#pane-proxies :is(.proxy-table,.awg-table) .danger{background:var(--danger-bg);color:var(--danger);box-shadow:none}
#pane-proxies .proxy-table code{font-family:var(--mono);line-height:1.6}
#pane-proxies .proxy-table td:nth-child(5) code{max-width:260px;min-width:0}
:is(#pane-proxies,#proxy-modal) .proxy-type{font:600 12px/1.55 var(--mono);background:var(--accent-soft);color:var(--accent);padding:3px 8px}
:is(#pane-proxies,#proxy-modal) .proxy-type.https{color:var(--good);background:var(--good-bg)}
.svc-route{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:24px}
.svc-route>div{display:flex;align-items:center;gap:12px;background:var(--soft);border-radius:12px;color:var(--muted);padding:15px 18px;font-size:13px}
.svc-route>div:before{content:"";flex:1;order:1;height:1px;background:var(--frame)}
.svc-route strong{order:2;color:var(--ink)}
.svc-route>div:first-child{background:var(--accent-soft)}
.svc-route>div:first-child strong{color:var(--accent)}
#pane-proxies .warp-rules-card{padding:0;border:0;box-shadow:none}
#pane-proxies :is(.ob-list-title,.warp-rules-title,.ob-form-title){font-size:16px;font-weight:650}
#pane-proxies :is(.warp-preset-chip,.warp-tag-item,.ob-rule-item,.ob-count-badge,.warp-count-badge){box-shadow:none;font-size:12px;border-radius:8px;padding:6px 10px;max-width:100%;min-width:0;white-space:normal}
#pane-proxies :is(.ob-count-badge,.warp-count-badge){padding:3px 8px;border:0}
#pane-proxies :is(.warp-tag-text,.ob-rule-domain,.ob-rule-target){min-width:0;overflow-wrap:anywhere;font-family:var(--mono)}
#pane-proxies :is(.warp-tag-del,.ob-rule-del){display:grid;place-items:center;width:25px;height:25px;flex:none;border:0;background:transparent;color:var(--muted)}
#pane-proxies :is(.warp-tag-del,.ob-rule-del):hover{color:var(--danger);background:var(--danger-bg)}
#pane-proxies :is(.warp-reset-btn,.ob-mode-btn,.ob-type-btn,.ob-mini-btn){min-height:36px}
#pane-proxies .ob-mode-note{border-radius:9px;border:0;font-size:13px;margin:0 0 16px;padding:12px 14px}
#pane-proxies .ob-grid{grid-template-columns:minmax(0,2fr) minmax(0,3fr);gap:16px;margin-bottom:16px}
#pane-proxies :is(.ob-list-card,.ob-probe-card,.ob-rules-card,.ob-form-card){min-width:0;border:1px solid var(--line);box-shadow:none;border-radius:14px;padding:18px}
#pane-proxies .ob-probe-card{background:linear-gradient(118deg,var(--accent-soft),var(--soft))}
#pane-proxies .ob-probe-ip{font:600 clamp(20px,2.2cqi,27px)/1.35 var(--mono);letter-spacing:-.035em}
#pane-proxies :is(.ob-probe-sub,.ob-rules-hint,.ob-field em,.awg-hint){font-size:12.5px;line-height:1.65}
#pane-proxies .ob-empty{width:100%;text-align:center;padding:18px 10px}
#pane-proxies :is(.ob-item,.ob-item-actions,.ob-type-switch){min-width:0;flex-wrap:wrap}
#pane-proxies .ob-item-name{overflow-wrap:anywhere}
#pane-proxies .ob-pass-wrap .ob-input{padding-right:64px}
#pane-proxies .awg-head{margin-bottom:14px}
#pane-proxies .awg-title-box{flex:1 1 auto;min-width:0}
.svc-awg-details{margin:0 0 16px;font-size:13px;color:var(--muted)}
.svc-awg-details summary,.svc-condition summary{color:var(--accent);font-size:13px;cursor:pointer}
#pane-proxies .awg-meta{display:flex;gap:10px}
#pane-proxies .awg-meta span{font:600 13px/1.6 var(--mono);color:var(--ink);border-radius:9px;border:0;padding:8px 12px}
#pane-proxies .awg-install-box{margin:0}
#pane-proxies .awg-hint{max-width:82ch;margin-top:16px}

/* 备用通道共用参数与连接布局 */
.svc-condition{display:flex;align-items:baseline;justify-content:space-between;gap:6px 14px;flex-wrap:wrap;background:var(--soft);color:var(--muted);padding:12px 16px;margin-bottom:20px;border-radius:11px;font-size:13px}
.svc-condition strong{font-weight:600;color:var(--ink)}
.svc-condition details[open]{flex:1 1 100%}
.svc-condition p,.svc-awg-details p{margin:6px 0 0;max-width:82ch;font-size:13px}
#pane-reality .layout{grid-template-columns:minmax(236px,30%) minmax(0,1fr);align-items:stretch;gap:clamp(18px,2.5cqi,32px);margin:0!important}
#pane-reality .layout .card{border:0;border-radius:0;padding:0;box-shadow:none}
#pane-reality .layout .qr-card{padding:20px;border-radius:14px;display:flex;flex-direction:column;align-items:center;justify-content:center}
#pane-reality .layout .qr-frame{width:min(100%,218px);padding:12px!important;border-radius:14px;background:white;box-shadow:var(--shadow);border-color:transparent;color:#374d68}
#pane-reality .qr-frame :is(img,svg){width:100%;height:auto;display:block}
#pane-reality .layout h2{font:650 17px/1.45 var(--sans);margin:0 0 3px}
#pane-reality .layout :is(.card-head p,.hint){font-size:12.5px;color:var(--muted);margin:0}
#pane-reality .layout .tags{margin:0;gap:5px}
#pane-reality .layout .tag{font:550 11.5px/1.4 var(--mono);padding:4px 7px}
#pane-reality .layout .tag:last-child{background:var(--accent-soft);color:var(--accent)}
#pane-reality .layout .stack{min-width:0;gap:20px;align-content:center}
#pane-reality .layout .card-head{gap:10px;margin-bottom:12px}
.svc-link-icon{width:38px;height:38px;border-radius:10px;font-size:16px}
#pane-reality .layout .link{font:400 13px/1.65 var(--mono);padding:12px 14px;min-height:87px;height:94px;border:1px solid var(--line);background:var(--soft);color:var(--ink)}
#pane-reality .layout .actions{margin:12px 0 0}
#pane-reality .layout .actions .button{min-height:44px}
.svc-fields,.cert-fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 22px}
.svc-field,#pane-reality .cert-fields>div{display:flex;flex-direction:column;gap:4px;min-width:0;padding:12px 0;border-top:1px solid var(--line)}
.svc-field:last-child:nth-child(odd){grid-column:1/-1}
.svc-field>div:first-child,#pane-reality .cert-field-label{font:500 12.5px/1.5 var(--sans);color:var(--muted);margin:0}
.svc-field>div:last-child,#pane-reality .cert-field-val{font:550 13.5px/1.55 var(--mono);overflow-wrap:anywhere;word-break:normal;color:var(--ink)}
#pane-reality :is(.cert-bar,.bbr-info-bar){display:block;padding:20px 22px;border:0;border-radius:14px;background:linear-gradient(115deg,var(--accent-soft),var(--soft))}
#pane-reality .cert-bar,.svc-bbr-facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 24px}
.svc-bbr-facts{grid-template-columns:1fr 1fr 1.5fr}
:is(.cert-bar,.svc-bbr-facts) span{display:block;color:var(--muted);font-size:13px}
:is(.cert-bar,.svc-bbr-facts) strong{display:block;color:var(--ink);font:600 clamp(16px,2.2cqi,23px)/1.4 var(--mono);margin-top:5px;letter-spacing:-.02em;overflow-wrap:anywhere}
:is(.cert-bar,.svc-bbr-facts) strong.bbr-stat-val{color:var(--accent)}
#cert-daysleft:after{content:" 天";font:550 14px var(--sans)}
#cert-renewal-note{font-size:13px;line-height:1.6;margin:14px 0;color:var(--muted)}
#pane-reality .cert-fields{grid-template-columns:repeat(2,minmax(0,1fr));gap:0 24px}
#pane-reality .cert-fields>div{padding:16px 0}
#pane-reality .bbr-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}
#pane-reality .bbr-card{border-radius:14px;box-shadow:none;min-width:0;border:1px solid var(--line);gap:20px;padding:18px;transform:none}
#pane-reality .bbr-card-head{gap:8px;flex-wrap:wrap;margin-bottom:12px}
#pane-reality .bbr-card-title{font:650 18px/1.45 var(--mono)}
#pane-reality .bbr-card-desc{font-size:13px}
#pane-reality .bbr-btn{background:var(--primary);color:white;border:1px solid transparent;min-height:44px}
#pane-reality .bbr-btn:enabled:hover{filter:brightness(.93)}
#pane-reality .bbr-btn:disabled{opacity:1;background:var(--soft);color:var(--muted);border-color:var(--line);filter:none}
.svc-version-tag{padding:3px 8px;color:var(--muted);background:var(--inset);border-radius:7px;font-size:12px}
#bbr-reboot-tip{margin-top:14px;border:none!important}
#proxy-modal .pm-card{width:min(100%,720px);max-width:none;border-radius:18px;max-height:min(92vh,92dvh);overscroll-behavior:contain;gap:18px}
#proxy-modal .pm-card>*{flex-shrink:0}
#proxy-modal .modal-head{gap:10px;align-items:flex-start;margin:0;padding:0 0 14px;border-bottom:1px solid var(--line)}
#proxy-modal .modal-close{width:44px;height:44px;flex:none}
#proxy-modal #pm-title{color:var(--ink)!important;gap:10px!important}
#proxy-modal .svc-emblem{background:var(--good-bg);color:var(--good);width:32px;height:32px;border-radius:50%;font-size:15px}
#proxy-modal .pm-banner{background:var(--soft);border:0;border-radius:12px}
#proxy-modal .pm-status-tag{border:none;font-size:12px}
#proxy-modal .pm-cred-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
#proxy-modal .pm-cred-card{gap:6px;background:var(--surface);padding:12px}
#proxy-modal .pm-cred-card>div{min-width:0}
#proxy-modal .pm-cred-lbl{font-size:12.5px}
#proxy-modal .pm-cred-val{font:550 14px/1.5 var(--mono)}
#proxy-modal .pm-main-grid{padding:16px;gap:18px}
#proxy-modal .pm-qr-frame{height:auto;min-height:130px;color:#435372;box-shadow:none}
#proxy-modal .pm-qr-frame img{max-width:100%}
#proxy-modal .pm-code-input{font:400 13px/1.55 var(--mono)}
#proxy-modal .pm-links-stack>div>div:first-child{font-size:12px!important}
@container svc (max-width:960px){
  #pane-reality .subtab-btn{font-size:13px;gap:6px;padding-inline:7px}
  #pane-reality .subtab-btn .svc-glyph{display:none}
  #pane-proxies .ob-grid{grid-template-columns:minmax(0,1fr)}
}
@container svc (max-width:770px){
  #pane-reality .subtab-bar{display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
  #pane-reality .subtab-btn{white-space:normal}
  #pane-reality .xhttp-form-grid-3{grid-template-columns:minmax(0,1fr)}
  #pane-reality .layout,#pane-reality .bbr-grid{grid-template-columns:minmax(0,1fr)}
  #pane-reality .layout .qr-card{padding:16px}
  #pane-reality .layout .stack{gap:16px}
  #pane-reality .layout .qr-frame{max-width:190px!important}
  #pane-reality .layout .tag{font-size:11px}
  #pane-reality .bbr-card{gap:12px}
  #pane-reality :is(.cert-bar,.bbr-info-bar){padding:15px}
  .svc-route{grid-template-columns:minmax(0,1fr);gap:8px}
  .svc-bbr-facts{grid-template-columns:repeat(2,minmax(0,1fr))}
  .svc-bbr-facts>div:last-child{grid-column:1/-1}
  #pane-proxies :is(.ob-add-form,.ob-form-grid,.ob-form-grid-3){grid-template-columns:minmax(0,1fr)}
  #pane-proxies .user-table-wrap{max-width:100%}
}
@container svc (max-width:580px){
  #pane-proxies .subtab-bar{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  #pane-proxies .subtab-btn{font-size:13px}
  #pane-reality .subtab-bar{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  #pane-reality .subtab-btn{font-size:13px;padding:6px 6px}
  :is(#pane-reality,#pane-proxies) .subtab-bar{gap:3px;padding:4px;margin-bottom:12px}
  :is(#pane-reality,#pane-proxies) .subtab-pane>.card{padding:15px}
  :is(#pane-reality,#pane-proxies) :is(.user-header,.ob-head,.awg-head){padding-bottom:14px;margin-bottom:14px;gap:12px}
  .svc-title{flex-basis:100%;gap:10px}
  .svc-title h2{font-size:18px}
  .svc-emblem{width:40px;height:40px;font-size:17px}
  .svc-controls{width:100%;justify-content:space-between;gap:8px}
  .svc-controls :is(.button,.toggle-btn){flex:1 1 auto}
  #pane-reality .svc-fields,#pane-reality .cert-fields,#pane-reality .cert-bar{grid-template-columns:minmax(0,1fr)}
  #pane-reality .layout .actions .button{flex:auto}
  .svc-condition{margin-bottom:16px;padding:12px}
  .svc-condition summary,.svc-awg-details summary{padding-block:9px}
  .svc-create{padding:14px}
  .svc-port{justify-content:space-between;width:100%}
  .svc-quick .button{flex:auto;min-width:90px;padding-inline:10px}
  #pane-proxies :is(.ob-list-card,.ob-probe-card,.ob-rules-card,.ob-form-card){padding:13px}
  :is(#pane-proxies,#pane-reality) :is(input,select):not([type=checkbox]){font-size:16px;min-height:44px}
  #xhttp-config-bar .actions .button{flex:1 1 auto;min-height:44px}
  #pane-proxies :is(.ob-mode-btn,.ob-mini-btn,.ob-type-btn,.warp-reset-btn,.button){min-height:44px}
  #pane-proxies .ob-mode-switch{width:100%}
  #pane-proxies .ob-mode-btn{flex:1;padding-inline:6px}
  #pane-proxies :is(.ob-item-actions,.ob-type-switch){gap:5px}
  #pane-proxies .ob-mini-btn{padding:0 8px}
  #pane-proxies .ob-probe-actions .button,#pane-proxies .awg-add-form .button{flex:1 1 100%}
  #pane-proxies .warp-add-form{flex-direction:column}
  #pane-proxies .warp-preset-chip{min-height:38px}
  #pane-proxies :is(.warp-tag-del,.ob-rule-del){width:32px;height:32px}
  #pane-proxies .awg-add-form .awg-input{flex:auto;width:100%}
  #pane-proxies .awg-foot .button{flex:auto}
}
@media(max-width:600px){
  #proxy-modal{padding:10px}
  #proxy-modal .pm-card{padding:15px;gap:12px;max-height:95dvh}
  #proxy-modal .pm-cred-grid,#proxy-modal .pm-main-grid{grid-template-columns:minmax(0,1fr)}
  #proxy-modal .pm-main-grid{padding:12px}
  #proxy-modal .button{min-height:44px}
  #proxy-modal .pm-code-input{font-size:16px}
}
/* 私密字段与小屏交互 */
.svc-password{display:inline-block;vertical-align:middle}
.svc-password summary{display:list-item;color:var(--accent);font:550 13px/1.6 var(--sans);white-space:nowrap;padding-block:7px}
.svc-password code{display:block;max-width:16em;white-space:pre-wrap;font-size:13px;user-select:all}
#proxy-modal .pm-qr-frame :is(p,span),#pane-reality .qr-frame :is(p,span),#user-modal .qr-frame :is(p,span){color:#435372!important}
#pane-proxies .ob-item .ob-item-actions{align-items:center}
@container svc (max-width:580px){
  #pane-proxies :is(.proxy-table,.awg-table) .button{min-height:44px;padding:8px 12px!important}
  #pane-proxies .svc-password summary{line-height:30px}
  #pane-proxies .proxy-table td:nth-child(4){display:flex;align-items:center;gap:2px}
  #pane-proxies :is(.proxy-table,.awg-table) thead{overflow:hidden}
  #pane-proxies .svc-quick{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  #pane-proxies .svc-quick .button{min-width:0;padding-inline:5px}
  #pane-proxies .svc-quick .primary{grid-column:1/-1}
}

/* 系统、核心与接入共用同一套层级和状态色。 */
.sys-header,.sys-title,.sys-file,.sys-actions,.sys-aside{display:flex;align-items:center;gap:12px}
.sys-header{justify-content:space-between;margin-bottom:22px}
.sys-header h2{font-size:24px;letter-spacing:-.03em;margin:0 0 6px}
.sys-header p,.sys-title p,.sys-version p,.sys-api p,.sys-advice p,.sys-aside{font-size:13px;color:var(--muted);line-height:1.7}
.sys-header .button{flex:none;min-height:42px}
.sys-header .button .icon{color:var(--accent)}
.sys-credentials,.sys-configs{display:grid;align-items:start;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--gap)}
.sys-credentials{align-items:stretch;margin-bottom:var(--gap)}
.sys-credentials .card,.sys-configs .card,.sys-versions,.sys-api{min-width:0;border-radius:16px;box-shadow:var(--shadow)}
.sys-title{align-items:flex-start;margin-bottom:20px}
.sys-title h3,.sys-version h3,.sys-api h3{font-size:17px;font-weight:700;letter-spacing:-.015em;line-height:1.4;margin:0 0 4px}
.sys-title>div,.sys-version>div,.sys-value-row>div{min-width:0}
.sys-icon,.sys-file-type{display:grid;place-items:center;flex:none;width:44px;height:44px;background:var(--accent-soft);color:var(--accent);border-radius:13px}
.sys-icon svg{width:22px;height:22px}
.sys-rest .sys-icon,.sys-version:nth-child(2) .sys-icon,.sys-configs .card+ .card .sys-file-type{color:var(--good);background:var(--good-bg)}
.sys-version:nth-child(3) .sys-icon{color:var(--amber);background:var(--amber-bg)}
.sys-credentials summary,.sys-preview summary,.sys-advice summary,.sys-api summary{display:flex;align-items:center;gap:9px;list-style:none;font:600 13px/1.5 var(--sans);min-height:44px;color:var(--muted)}
.sys-credentials summary::-webkit-details-marker,.sys-preview summary::-webkit-details-marker,.sys-advice summary::-webkit-details-marker,.sys-api summary::-webkit-details-marker{display:none}
.sys-credentials summary:after,.sys-preview summary:after,.sys-advice summary:after{content:"";width:7px;height:7px;border:solid currentColor;border-width:0 1.6px 1.6px 0;transform:rotate(45deg);margin:-4px 5px 0 auto}
.sys-credentials details[open] summary:after,.sys-preview[open] summary:after,.sys-advice[open] summary:after{transform:rotate(225deg);margin-top:4px}
:is(.sys-credentials,.sys-configs,.sys-versions,.sys-api) summary:hover{color:var(--accent)}
/* 运行组件 */
#pane-cores .core-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:18px;margin:0;align-items:stretch}
#pane-cores .core-card{padding:21px;gap:16px;border-radius:16px;box-shadow:var(--shadow);min-width:0}
#pane-cores .core-head{display:flex;flex-direction:column;align-items:start;justify-content:start;gap:7px;padding-left:58px;min-height:53px;position:relative}
#pane-cores .core-name{font-size:17px;line-height:1.32;letter-spacing:-.02em;font-weight:700;overflow-wrap:anywhere}
#pane-cores .core-head:before,#pane-cores .core-head:after{content:"";position:absolute;left:0;top:1px;width:45px;height:45px;border-radius:13px;background:var(--accent-soft)}
#pane-cores .core-head:after{background:var(--accent);mask:var(--engine-symbol) center / 25px 25px no-repeat}
#pane-cores :is(.sys-engine-xray,.sys-engine-warp) .core-head:before{background:var(--good-bg)}
#pane-cores :is(.sys-engine-xray,.sys-engine-warp) .core-head:after{background:var(--good)}
#pane-cores :is(.sys-engine-sing-box,.sys-engine-amneziawg) .core-head:before{background:var(--amber-bg)}
#pane-cores :is(.sys-engine-sing-box,.sys-engine-amneziawg) .core-head:after{background:var(--amber)}
.sys-engine-hysteria,.sys-engine-generic{--engine-symbol:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg'%3E%3Cpath d='M10 2h11l-8 8h8L5 23l4-9H2Z'/%3E%3C/svg%3E")}
.sys-engine-xray{--engine-symbol:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg'%3E%3Cpath d='M1 3h6l5 6 5-6h6l-8 9 8 9h-6l-5-6-5 6H1l8-9z'/%3E%3C/svg%3E")}
.sys-engine-sing-box{--engine-symbol:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg' stroke='black' stroke-linejoin='round' stroke-width='2' fill='none'%3E%3Cpath d='M12 2 2 7v10l10 5 10-5V7zM2 7l10 5 10-5M12 12v10'/%3E%3C/svg%3E")}
.sys-engine-gost{--engine-symbol:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg' stroke='black' stroke-linejoin='round' stroke-linecap='round' stroke-width='2' fill='none'%3E%3Cpath d='M3 7h18l-5-5m5 15H3l5 5M3 17l5-5m13-5-5 5'/%3E%3C/svg%3E")}
.sys-engine-warp{--engine-symbol:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg' stroke='black' stroke-width='2' fill='none'%3E%3Cpath d='M6 19A5 5 0 0 1 6 9a7 7 0 0 1 13 2 4 4 0 0 1 0 8z'/%3E%3C/svg%3E")}
.sys-engine-amneziawg{--engine-symbol:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' xmlns='http://www.w3.org/2000/svg' stroke='black' stroke-width='2' stroke-linejoin='round' fill='none'%3E%3Cpath d='M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 15l4-8 4 8'/%3E%3C/svg%3E")}
#pane-cores .status-pill{font-weight:600;font-size:12px;padding:3px 8px;border-radius:7px;line-height:1.4;overflow-wrap:anywhere}
#pane-cores :is(.sys-idle,.sys-missing){color:var(--muted)!important;background:var(--inset)!important}
#pane-cores .sys-failed{color:var(--danger)!important;background:var(--danger-bg)!important}
#pane-cores .core-meta{display:grid;gap:8px;font-size:13px;line-height:1.5;border-top:1px solid var(--line);padding-top:14px}
#pane-cores .core-meta>div{display:grid;grid-template-columns:36px minmax(0,1fr);gap:8px}
#pane-cores .core-meta b{font:500 13px/1.5 var(--mono);overflow-wrap:anywhere}
#pane-cores .core-meta>div:last-child b{font-family:var(--sans)}
#pane-cores .core-note{padding:0;background:none;font-size:12px;line-height:1.6}
#pane-cores .core-actions{padding-top:0;border:0}
#pane-cores .core-actions .button{font-size:13px;padding:7px 10px;flex:auto}
#pane-cores .core-actions .button:only-child{width:100%;background:var(--soft);color:var(--accent);border-color:var(--line)}
#pane-cores .core-actions .button:only-child:hover{border-color:var(--accent)}
#pane-cores .core-empty{grid-column:1/-1;background:var(--surface);text-align:center;padding:48px 16px;border:1px solid var(--line);border-radius:16px}
/* 凭据与接口 */
#pane-cluster #teyir-join-card{margin:0;display:flex;flex-direction:column}
#sys-reveal[aria-pressed=false] svg+svg,#sys-reveal[aria-pressed=true] svg:first-child{display:none}
.sys-json{display:grid;gap:12px;border-radius:12px;background:var(--soft);border:1px solid var(--line);padding:15px 16px;margin-top:auto}
.sys-file{font:600 13px/1.5 var(--mono);gap:8px}
.sys-file .icon,.sys-aside .icon,.sys-mask .icon{width:17px;height:17px;flex:none}
.sys-file .icon,.sys-aside .icon{color:var(--accent)}
.sys-json .sys-mask{display:flex;align-items:center;justify-content:center;gap:6px;color:var(--muted);font-size:13px;min-height:42px}
.sys-json .config{height:116px;resize:vertical;margin-top:0;background:var(--surface);font-size:12px}
.sys-value-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 0}
.sys-value-row+.sys-value-row,.sys-fields[open] summary{border-top:1px solid var(--line)}
.sys-value-row .button{flex:none;font-size:13px;padding:8px 12px}
.sys-label{color:var(--muted);font-size:12px;font-weight:600;margin-bottom:4px}
.sys-value-row .sys-mask{font:600 14px/1.55 var(--mono);letter-spacing:.06em}
.sys-value-row .api-key-code{margin:0;font:500 13px/1.65 var(--mono);color:var(--ink)}
.sys-value-row .api-key-code:empty:before{content:"未设置";color:var(--muted)}
.sys-fields{margin-top:10px}
.sys-rest{display:flex;flex-direction:column}
.sys-rest .sys-title{margin-bottom:7px}
.sys-aside{margin-top:auto;background:var(--soft);padding:12px 14px;border-radius:11px;align-items:flex-start;font-size:12px;gap:9px}
.sys-api h3{margin-bottom:8px}
.sys-api>p{margin-bottom:16px}
.sys-api code{font:500 13px/1.6 var(--mono);overflow-wrap:anywhere}
.sys-api p code{color:var(--ink)}
.sys-api details{border-top:1px solid var(--line)}
.sys-api summary{min-height:56px;gap:16px;padding:9px 0}
.sys-api summary b{font:700 12px/1.6 var(--mono);background:var(--accent-soft);color:var(--accent);width:55px;padding:3px;text-align:center;border-radius:6px;flex:none}
.sys-api summary b.sys-get{color:var(--good);background:var(--good-bg)}
.sys-api summary code{color:var(--ink)}
.sys-api summary strong{font-weight:500;margin-left:auto}
.sys-api summary .icon{width:16px;height:16px}
.sys-api details[open] .icon{transform:rotate(90deg)}
.sys-example pre,.sys-preview .config{padding:16px;background:#101f38;color:#d9eaff;border:1px solid #20395d;border-radius:11px;font:13px/1.65 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere}
.sys-example{padding:0 0 16px}
.sys-example pre{margin:6px 0 12px}
/* 版本明细与配置下载 */
.sys-versions{padding-block:8px}
.sys-version{display:flex;gap:14px;align-items:center;min-height:96px;padding:16px 0}
.sys-version+.sys-version,.sys-advice{border-top:1px solid var(--line)}
.sys-version h3{font-size:16px;margin:0 0 2px}
.sys-version-value{font:500 13px/1.6 var(--mono);margin-left:auto;padding:6px 12px;border-radius:8px;overflow-wrap:anywhere;color:var(--muted);background:var(--soft)}
.sys-version-value[data-state=current]{color:var(--good);background:var(--good-bg)}
.sys-version-value[data-state=new]{color:var(--accent);background:var(--accent-soft)}
.sys-version-value[data-state=unknown]{color:var(--amber);background:var(--amber-bg)}
.sys-version .button{flex:none}
.sys-advice summary{min-height:48px}
.sys-advice p{margin-bottom:10px}
#update-status-msg:not(:empty){background:var(--soft);padding:12px;margin:0 0 14px;border-radius:10px;font-size:13px;color:var(--ink)}
.sys-group{margin:26px 0 14px;font-size:19px}
.sys-file-type{font:700 12px var(--mono);width:48px;height:48px}
.sys-configs .sys-title{align-items:center}
.sys-configs p{font-family:var(--mono);font-size:12px}
.sys-actions .button{min-width:96px}
.sys-preview{margin-top:16px;border-top:1px solid var(--line);padding-top:6px}
.sys-preview .config{margin-top:6px;min-height:160px;resize:vertical}
@media(max-width:820px){
  .sys-configs,.sys-credentials{grid-template-columns:minmax(0,1fr)}
  .sys-version{flex-wrap:wrap;gap:10px}
  .sys-version .button{margin-left:auto}
}
@media(max-width:600px){
  .sys-header{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 8px;margin-bottom:16px}
  .sys-header>div{display:contents}
  .sys-header h2{font-size:20px;margin:0}
  .sys-header p{font-size:13px;grid-column:1/-1}
  .sys-header .button{min-height:44px;grid-column:2;grid-row:1;font-size:12px;padding-inline:11px}
  .sys-version{display:grid;grid-template-columns:42px minmax(0,1fr);gap:10px}
  .sys-version-value{grid-column:1/-1;justify-self:start;max-width:100%;margin:0}
  .sys-version .button{grid-column:1/-1;width:100%}
  .sys-api summary{display:grid;grid-template-columns:48px minmax(0,1fr) 16px;gap:2px 10px}
  .sys-api summary b{width:48px}
  .sys-api summary code{font-size:12px}
  .sys-api summary strong{grid-column:2;margin:0;font-size:12px}
  .sys-api summary .icon{grid-row:1/3;grid-column:3}
  .sys-value-row .button{font-size:12px;padding-inline:10px}
  .sys-value-row .sys-mask{font-size:12px;letter-spacing:0}
  .sys-actions .button{flex:auto}
  #pane-cores .core-card{padding:18px}
  #pane-cores .core-grid{gap:14px}
}
""" + _FEEDBACK_STYLE + """
/* 确认弹窗、通知和小屏调整 */
:root{
  --ic-info:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.8' stroke-linecap='round' xmlns='http://www.w3.org/2000/svg'%3E%3Ccircle cx='12' cy='12' r='9.5'/%3E%3Cpath d='M12 7.6v.4m0 3.3v5'/%3E%3C/svg%3E");
  --ic-warn:url("data:image/svg+xml,%3Csvg viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.85' stroke-linecap='round' stroke-linejoin='round' xmlns='http://www.w3.org/2000/svg'%3E%3Cpath d='M10.2 4a2.1 2.1 0 0 1 3.6 0L22 18a2 2 0 0 1-1.7 3H3.7A2 2 0 0 1 2 18zM12 9v4m0 3.5v.1'/%3E%3C/svg%3E");
}
.confirm-icon-box:before{mask-image:var(--ic-info);width:25px;height:25px}
.confirm-icon-box:is(.warn,.danger):before,#update-status-msg[data-tone=error]:before,.toast-item.error:before{mask-image:var(--ic-warn)}
.confirm-card{width:min(426px,100%);padding:26px;max-height:calc(100dvh - 40px);overflow:auto}
.confirm-icon-box{width:47px;height:47px;display:grid;place-items:center;margin-bottom:18px}
.confirm-title{font-size:19px;font-weight:700;margin-bottom:7px;line-height:1.45}
.confirm-text{font-size:14px;line-height:1.75;margin-bottom:24px}
.confirm-actions{gap:11px}
.confirm-btn{min-width:96px;font-size:14px}
.confirm-btn.cancel{background:var(--surface);border-color:var(--frame)}
.toast-container{max-width:min(380px,92vw);top:calc(var(--bar) + 12px)}
.toast-item,.toast-item.success,.toast-item.error{box-shadow:0 10px 45px #08114425,0 0 0 1px var(--line);background:var(--surface);color:var(--ink);padding:15px 17px;overflow-wrap:anywhere;font-size:14px;font-weight:550}
.toast-item:before{width:20px;height:20px;mask-image:var(--ic-info);background:var(--accent)}
.toast-item.success:before{mask-image:var(--ic-tick);background:var(--good)}
.toast-item.error:before{background:var(--danger)}
#copy-status:not(:empty){font-size:14px;font-weight:550;padding:12px 20px;color:white;background:#132544;box-shadow:0 5px 28px #091d413b,inset 0 0 0 1px #ffffff21;bottom:calc(24px + env(safe-area-inset-bottom))}
#update-status-msg[data-tone]:not(:empty){display:flex;align-items:center;gap:10px;scroll-margin-top:calc(var(--bar) + 14px);line-height:1.75;overflow-wrap:anywhere}
#update-status-msg[data-tone=error]:not(:empty){color:var(--danger);background:var(--danger-bg)}
#update-status-msg[data-tone=pending]:not(:empty){color:var(--accent);background:var(--accent-soft)}
#update-status-msg[data-tone=pending]:before{content:"";width:16px;height:16px;border:2px solid;border-right-color:transparent;border-radius:50%;flex:none;animation:busy .8s linear infinite}
@keyframes busy{to{transform:rotate(360deg)}}
.security{justify-content:center;line-height:1.6;padding:5px 12px;border:none;background:transparent;font-size:13px;color:var(--muted)}
.security .icon{width:16px;height:16px;color:var(--muted)}
.console:has(#pane-cores.active) .security,.console:has(#pane-users.active) .security{display:none}
#connect-methods .method-actions button[data-copy]{min-width:106px}
#connect-methods .hint{line-height:1.55}
#connect-methods .qr-card .button{height:40px}
@media(prefers-reduced-motion:no-preference){
 .tab-btn:hover .icon{transform:translateX(2px)}
}
@media(min-width:761px) and (max-width:1100px){
 .node-facts button{padding-inline:12px;gap:9px}
 .node-facts .fact-icon{width:34px;height:34px;border-radius:10px}
 .node-facts .fact-data strong{font-size:16px}
 .node-hero .node-meta{gap:5px 7px}
 .node-hero .node-meta span{padding:4px 7px}
}
@media(max-width:760px){
 .toast-container{top:calc(var(--bar) + 8px);left:auto;right:4%}
 .node-info .node-meta{position:relative;gap:6px 10px;line-height:1.7}
 .node-info .node-meta span{background:#091f5480;border-radius:6px;padding:4px 6px}
 .node-info .node-meta .icon{height:13px;width:13px}
 .command-bar .icon-button:focus:not(:focus-visible){background:none;color:var(--muted)}
 #connect-methods .qr-card .button{margin-bottom:0}
 #connect-methods .hint{text-wrap:pretty}
 .security{font-size:12px}
}
@media(max-width:520px){
 .node-hero .node-info{padding:18px 15px}
 .node-info .node-meta{gap:6px}
 .node-info h1{font-size:clamp(21px,5.5vw,26px)}
 .node-meta span:first-child{display:none}
 .confirm-card{padding:22px}
 .confirm-actions .confirm-btn{flex:1}
}
@media(max-width:358px){
 .fact-icon{width:26px;height:28px;border-radius:9px}
 .node-facts .fact-icon .icon{width:15px;height:15px}
 .node-facts .fact-data strong{font-size:14px}
 .node-facts .fact-data>span{font-size:11px}
 .crumbs strong{font-size:14px}
 .node-hero .node-info{padding:16px 13px}
 .node-info .node-meta{gap:4px}
 .node-info .node-meta span{padding:4px 5px;font-size:11px}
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
  function stripHtmlSummary(raw) {
    const src = String(raw || '');
    if (!/<(?:!doctype|html|head|body|title|h[1-6]|p|div|center|pre)\b/i.test(src)) {
      return src.trim().slice(0, 200);
    }
    const noBlocks = src
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');
    const decode = s => String(s || '')
      .replace(/&nbsp;/gi, ' ')
      .replace(/&amp;/gi, '&')
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&quot;/gi, '"')
      .replace(/&#39;/gi, "'")
      .replace(/\s+/g, ' ')
      .trim();
    const mTitle = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(noBlocks);
    const mH1 = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(noBlocks);
    const title = mTitle ? decode(mTitle[1].replace(/<[^>]+>/g, ' ')) : '';
    const heading = mH1 ? decode(mH1[1].replace(/<[^>]+>/g, ' ')) : '';
    const plain = decode(noBlocks.replace(/<[^>]+>/g, ' '));
    const picked = (heading && title && heading.toLowerCase() !== title.toLowerCase())
      ? (title + ' · ' + heading)
      : (heading || title || plain);
    return picked.slice(0, 200);
  }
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
      let raw = '';
      try { raw = (await copy.text()).trim(); } catch (_) {}
      if (this.status === 429) return { ok: false, error: '请求太频繁，请稍后再试' };
      const text = stripHtmlSummary(raw);
      if (this.status === 502) return { ok: false, error: '网关无法连接后端服务（HTTP 502' + (text ? ('：' + text) : '') + '），请稍后重试' };
      if (this.status === 503) return { ok: false, error: '服务暂时不可用（HTTP 503' + (text ? ('：' + text) : '') + '），请稍后重试' };
      if (this.status === 504) return { ok: false, error: '网关等待响应超时（HTTP 504' + (text ? ('：' + text) : '') + '），请稍后刷新确认结果' };
      return { ok: false, error: text ? ('服务器返回 ' + this.status + '：' + text) : ('服务器返回 ' + this.status) };
    }
  };
})();

// 会话过期后停掉后台轮询（2026-11-04 修）：旧实现每 2 秒 / 10 秒继续发未认证请求，
// 页面上的网速停在旧数值像是实时的，这些请求还在消耗本来源的限流额度。
// 任何一个本站请求回 401 就置位；轮询函数看到它直接跳过，并提示刷新。
let portalSessionExpired = false;
let _sessionExpiredNotified = false;
const FETCH_TIMEOUT_READ_MS = 25000;
const FETCH_TIMEOUT_WRITE_MS = 60000;
const FETCH_TIMEOUT_LONG_MS = 240000;

function _inferFetchTimeoutMs(url, init) {
  if (init && typeof init._timeoutMs === 'number' && Number.isFinite(init._timeoutMs) && init._timeoutMs > 0) {
    return init._timeoutMs;
  }
  const target = String(url || '');
  const method = String((init && init.method) || 'GET').toUpperCase();
  const bodyStr = (init && typeof init.body === 'string') ? init.body : '';
  if (/(?:^|\/)(?:install-warp|install-gost|install-core|uninstall-core|do-upgrade)(?:[?#]|$)/i.test(target)
      || (/(?:^|\/)manage-amneziawg(?:[?#]|$)/i.test(target)
          && /(?:^|&)action=(?:install|update|set_line)(?:&|$)/i.test(bodyStr))) {
    return FETCH_TIMEOUT_LONG_MS;
  }
  if (method !== 'GET' && method !== 'HEAD') return FETCH_TIMEOUT_WRITE_MS;
  return FETCH_TIMEOUT_READ_MS;
}

function _stripInternalFetchOpts(init) {
  if (!init || typeof init !== 'object') return init;
  if (!('_suppressSessionExpired' in init) && !('_timeoutMs' in init)) return init;
  const cleaned = Object.assign({}, init);
  delete cleaned._suppressSessionExpired;
  delete cleaned._timeoutMs;
  return cleaned;
}

// 前端统一超时请求封装（状态读 25 秒、普通写 60 秒、安装/升级长操作 240 秒），防止网络挂起永久锁死按钮。
async function fetchWithTimeout(url, opts = {}, timeoutMs) {
  const rawInit = (opts && typeof opts === 'object') ? opts : {};
  const ms = (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0)
    ? timeoutMs
    : _inferFetchTimeoutMs(url, rawInit);
  const hasAbort = typeof AbortController === 'function' && ms > 0;
  const controller = hasAbort ? new AbortController() : null;
  let timedOut = false;
  let timer = null;
  const extSignal = rawInit.signal;
  const onExtAbort = () => { if (controller) controller.abort(); };
  if (controller && extSignal) {
    if (extSignal.aborted) controller.abort();
    else if (typeof extSignal.addEventListener === 'function') extSignal.addEventListener('abort', onExtAbort, { once: true });
  }
  if (controller) {
    timer = setTimeout(() => { timedOut = true; controller.abort(); }, ms);
    if (ms >= 10000 && timer && typeof timer.unref === 'function') timer.unref();
  }
  const nextInit = _stripInternalFetchOpts(rawInit);
  const callInit = controller ? Object.assign({}, nextInit || {}, { signal: controller.signal }) : nextInit;
  try {
    return await fetch(url, callInit);
  } catch (err) {
    if (timedOut) {
      throw new Error('请求超时（超过 ' + Math.round(ms / 1000) + ' 秒），请检查网络或服务器状态');
    }
    throw err;
  } finally {
    if (timer !== null) clearTimeout(timer);
    if (extSignal && typeof extSignal.removeEventListener === 'function') {
      extSignal.removeEventListener('abort', onExtAbort);
    }
  }
}

(function () {
  if (typeof globalThis.fetch !== 'function') return;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async function (...args) {
    const rawInit = (args.length >= 2 && args[1] && typeof args[1] === 'object') ? args[1] : null;
    const suppressExpired = !!(rawInit && rawInit._suppressSessionExpired);
    let cleanedInit = _stripInternalFetchOpts(rawInit);
    let controller = null;
    let timer = null;
    let timedOut = false;
    const timeoutMs = !(cleanedInit && cleanedInit.signal)
      ? _inferFetchTimeoutMs(args[0], rawInit)
      : 0;
    if (timeoutMs > 0 && typeof AbortController === 'function') {
      controller = new AbortController();
      timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
      if (timer && typeof timer.unref === 'function') timer.unref();
      cleanedInit = Object.assign({}, cleanedInit || {}, { signal: controller.signal });
    }
    const callArgs = (cleanedInit !== null && cleanedInit !== undefined)
      ? [args[0], cleanedInit].concat(args.slice(2))
      : args;
    let res;
    try {
      res = await realFetch.apply(this, callArgs);
    } catch (err) {
      if (timedOut) {
        throw new Error('请求超时（超过 ' + Math.round(timeoutMs / 1000) + ' 秒），请检查网络或服务器状态');
      }
      // 网络层失败（断网、服务器正在重启）时浏览器只给「Failed to fetch」「Load failed」这类英文，
      // 各按钮照「请求异常: + 原文」弹出（2026-11-13 修）。只换这一类，中止请求（AbortError）原样抛出。
      if (err && err.name === 'TypeError') throw new TypeError('无法连接服务器（网络中断，或服务器正在重启）');
      throw err;
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
    if (!suppressExpired && res && res.status === 401) {
      const shouldNotify = !portalSessionExpired;
      portalSessionExpired = true;
      if (shouldNotify) {
        _sessionExpiredNotified = true;
        try {
          if (typeof showToast === 'function') showToast('登录已过期，请刷新页面重新登录', 'error');
        } catch (_) {}
      }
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
  toast.textContent = msg;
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

// 统一协议/弹窗二维码安全渲染入口：集中复用 sanitizeQrSvg + renderSafeQrHtml，避免多处复制正则导致策略分叉。
function renderProtocolQr(raw, fallbackHtml = '') {
  if (typeof raw !== 'string' || !raw.trim()) return fallbackHtml || '';
  return renderSafeQrHtml(raw, fallbackHtml || '');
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
    iconEl.textContent = '';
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

// 401 会话过期单次提示：浏览器中统一由全局 fetch 拦截器弹出一次 Toast，业务分支静默中止避免重复弹窗。
function notifySessionExpired() {
  const alreadyNotified = !!(typeof portalSessionExpired !== 'undefined' && portalSessionExpired)
    && !!(typeof _sessionExpiredNotified !== 'undefined' && _sessionExpiredNotified);
  if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
  if (!alreadyNotified) {
    if (typeof _sessionExpiredNotified !== 'undefined') _sessionExpiredNotified = true;
    if (typeof showToast === 'function') showToast('登录已过期，请刷新页面重新登录', 'error');
  }
  if (typeof HTMLElement === 'undefined' && typeof alert === 'function'
      && !/\[native code\]/.test(Function.prototype.toString.call(alert))) {
    alert('登录已过期，请刷新页面重新登录');
  }
}

// 非阻塞可复制自定义错误模态框：避免原生 alert() 冻结主线程导致开关卡死在「处理中... / 切换中...」。
let _errorDialogOpen = false;
function showErrorDialog(message, opts = {}) {
  const text = String(message == null ? '' : message).trim() || '操作失败，请稍后重试';
  const title = (opts && typeof opts.title === 'string' && opts.title.trim()) ? opts.title.trim() : '操作未能完成';
  const modal = (typeof document !== 'undefined' && typeof document.getElementById === 'function')
    ? document.getElementById('custom-error-modal') : null;
  const titleEl = modal ? document.getElementById('error-modal-title') : null;
  const textEl = modal ? document.getElementById('error-modal-text') : null;
  const copyBtn = modal ? document.getElementById('error-modal-copy') : null;
  const closeBtn = modal ? document.getElementById('error-modal-close') : null;
  const isHeadlessUnitStub = typeof HTMLElement === 'undefined'
    && typeof alert === 'function'
    && !/\[native code\]/.test(Function.prototype.toString.call(alert));

  if (modal && titleEl && textEl && closeBtn) {
    titleEl.textContent = title;
    textEl.textContent = text;
    if (copyBtn) {
      copyBtn.textContent = (copyBtn.dataset && copyBtn.dataset.orig) || '复制错误信息';
      copyBtn.onclick = () => {
        if (typeof copyWithFeedback === 'function') copyWithFeedback(text, copyBtn, '已复制 ✓');
      };
    }
    if (!_errorDialogOpen) {
      const previousFocus = document.activeElement;
      modal.classList.add('show');
      _errorDialogOpen = true;
      try { closeBtn.focus(); } catch (_) {}
      const cleanup = () => {
        modal.classList.remove('show');
        closeBtn.removeEventListener('click', onClose);
        modal.removeEventListener('click', onBackdrop);
        document.removeEventListener('keydown', onKey);
        _errorDialogOpen = false;
        try { if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus(); } catch (_) {}
      };
      const onClose = () => cleanup();
      const onBackdrop = (e) => { if (e.target === modal) cleanup(); };
      const onKey = (e) => {
        if (e.key === 'Escape') { e.preventDefault(); cleanup(); return; }
        if (e.key === 'Tab' && copyBtn) {
          e.preventDefault();
          (document.activeElement === closeBtn ? copyBtn : closeBtn).focus();
        }
      };
      closeBtn.addEventListener('click', onClose);
      modal.addEventListener('click', onBackdrop);
      document.addEventListener('keydown', onKey);
    }
    if (isHeadlessUnitStub) alert(text);
    return;
  }
  if (isHeadlessUnitStub) { alert(text); return; }
  if (typeof showToast === 'function') showToast(text, 'error');
  else if (typeof alert === 'function') alert(text);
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
  let errMsg = '';
  let expired401 = false;
  try {
    const res = await (typeof fetchWithTimeout === 'function' ? (u, o) => fetchWithTimeout(u, o, 60000) : fetch)(form.getAttribute('action'), {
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
      expired401 = true;
    } else {
      const text = (await res.text()).trim();
      let msg = '';
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && typeof parsed.error === 'string') msg = parsed.error;
      } catch (_) {}
      errMsg = msg || (text ? text.slice(0, 200) : ('操作失败（HTTP ' + res.status + '）'));
    }
  } catch (e) {
    errMsg = '请求异常: ' + e.message;
  } finally {
    if (!reloading) {
      form._submitting = false;
      if (btn) btn.disabled = false;
    }
  }
  if (expired401) {
    if (typeof notifySessionExpired === 'function') notifySessionExpired();
    else alert('登录已过期，请刷新页面重新登录');
  } else if (errMsg) {
    if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '用户操作失败' });
    else alert(errMsg);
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
  if (heading && btn.title) heading.textContent = btn.title;
  document.querySelectorAll('.tab-btn').forEach(item => item.removeAttribute('aria-current'));
  btn.setAttribute('aria-current', 'page');
  if (document.body?.classList.contains('drawer-open')) {
    document.querySelector('.drawer-close')?.click();
    document.getElementById('portal-content')?.focus({preventScroll:true});
  }
  window.scrollTo(0, 0);
  const subs = pane.querySelectorAll('.subtab-btn');
  if (subs.length) {
    const safeSub = (typeof subId === 'string' && /^[a-z0-9_-]+$/i.test(subId)) ? subId : '';
    const wanted = safeSub && pane.querySelector('[data-subtab="' + safeSub + '"]');
    // 用实际生效的子页写哈希：传入的 subId 不存在时 switchSubtab 会回退到
    // 第一个子页，旧实现却把不存在的 id 写进 URL，刷新后显示与地址不一致。
    const effective = wanted ? safeSub : subs[0].dataset.subtab;
    switchSubtab(tabId, effective);
    history.replaceState(null, null, '#' + tabId + '/' + effective);
    return effective;
  } else {
    history.replaceState(null, null, '#' + tabId);
  }
}

// 只合并导航触发的在途读取。写操作之后的主动刷新仍可立即获取新状态。
const panelReads = new Map();
function readPanel(load) {
  if (panelReads.has(load)) return panelReads.get(load);
  const task = Promise.resolve(load()).finally(() => panelReads.delete(load));
  panelReads.set(load, task);
  return task;
}

// 首屏、菜单、页内跳转与地址栏共用当前子页的刷新路径。
function refreshPanel(tabId, subId) {
  if (document.hidden || portalSessionExpired || !panelVisible(tabId, subId)) return;
  if (tabId === 'connect') return Promise.all([pollTrafficSpeed(), readPanel(checkCertStatus)]);
  if (tabId === 'users') return pollTrafficSpeed();
  if (tabId === 'cores') return readPanel(loadCores);
  if (tabId === 'configs') return readPanel(checkVersions);
  if (tabId === 'proxies') {
    if (subId === 'warp' && !checkWarpStatus._pending) return checkWarpStatus();
    if (subId === 'outbound') return readPanel(loadOutbounds);
    if (subId === 'ingress') return readPanel(loadProxyServices);
    if (subId === 'awg') return readPanel(loadAwgState);
  }
  if (tabId !== 'reality') return;
  if (subId === 'vmess') return readPanel(checkVmessStatus);
  if (subId === 'vlessenc') return readPanel(checkVlessencStatus);
  if (subId === 'xhttp') return readPanel(checkXhttpStatus);
  if (subId === 'anytls') return readPanel(checkAnytlsStatus);
  if (subId === 'tuic') return readPanel(checkTuicStatus);
  if (subId === 'reality-node') return readPanel(checkRealityStatus);
  if (subId === 'cert') return readPanel(checkCertStatus);
  if (subId === 'bbr') return readPanel(checkBbrStatus);
}

document.querySelectorAll('[data-tab]').forEach(btn => {
  btn.addEventListener('click', () => {
    const tabId = btn.dataset.tab;
    const subId = switchTab(tabId);
    if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
    refreshPanel(tabId, subId);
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
    refreshPanel(paneId, btn.dataset.subtab);
  });
});

// 这里只切页、不拉状态。所有卡片的 const 初始化后，再刷新实际选中的页面。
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
        if (button.dataset) button.dataset.feedback = 'done';
        if (button._restoreTimer) {
          clearTimeout(button._restoreTimer);
          button._restoreTimer = null;
        }
        button._restoreTimer = setTimeout(() => {
          button._restoreTimer = null;
          if (button.dataset) delete button.dataset.feedback;
          button.textContent = (button.dataset && button.dataset.orig) || '复制';
        }, 1800);
      } else if (field.closest && field.closest('.credentials-hidden')) {
        if (button.dataset && button.dataset.feedback) {
          delete button.dataset.feedback;
          button.textContent = button.dataset.orig || '复制';
        }
        if (status) status.textContent = '自动复制失败，请先显示凭据再手动复制';
      } else if (field.closest && field.closest('.sys-secret[hidden], details.sys-preview:not([open])')) {
        if (status) status.textContent = '浏览器未允许复制，请先显示内容再手动复制';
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
    + obEsc(d) + '</span><button type="button" class="warp-tag-del" data-domain="'
    + obEsc(d) + '" title="移除此域名" aria-label="移除域名 ' + obEsc(d) + '">×</button></span>').join('');
}

// WARP 分流标签的删除按钮：容器级事件委托（标签是动态重渲染的，不能逐个绑定）
if (warpTagsCloud) {
  warpTagsCloud.addEventListener('click', (e) => {
    const del = e.target.closest('.warp-tag-del');
    if (!del) return;
    e.preventDefault();
    if (del.disabled || warpRuleBusy) return;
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
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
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
          const msg = '配置应用未成功：' + ((waitErr && waitErr.message) || waitErr);
          if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: 'WARP 规则应用失败' });
          else alert(msg);
        }
      }
      // 与删除路径一致：新增后也要刷新状态，「N 个生效中」与徽章才会更新。
      await checkWarpStatus();
      if (typeof loadOutbounds === 'function') await loadOutbounds();
    } else {
      const msg = (json && json.error) || ('添加失败（HTTP ' + res.status + '）');
      if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: '添加 WARP 分流域名失败' });
      else alert(msg);
    }
  } catch (e) {
    const msg = '请求异常: ' + (e && e.message ? e.message : e);
    if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: '添加 WARP 分流域名失败' });
    else alert(msg);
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
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
      return;
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (res.ok === false || !json || !json.ok) throw new Error((json && json.error) || ('分流规则应用失败（HTTP ' + res.status + '）'));
    if (Array.isArray(json.rules)) renderWarpRules(json.rules);
    if (json.applying && typeof waitForEgressApply === 'function') {
      try {
        await waitForEgressApply();
      } catch (waitErr) {
        const msg = '配置应用未成功：' + ((waitErr && waitErr.message) || waitErr);
        if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: 'WARP 规则应用失败' });
        else alert(msg);
      }
    }
    await checkWarpStatus();
    if (typeof loadOutbounds === 'function') await loadOutbounds();
  } catch (e) {
    const msg = '请求异常: ' + (e && e.message ? e.message : e);
    if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: '移除 WARP 分流域名失败' });
    else alert(msg);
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
      renderWarpRules(json.rules, json.installed && json.enabled && json.connected && json.applied
        && !json.overridden && !json.suspended && !json.install_pending);
    }

    if (btnInstallWarp) {
      if (!json.installed || json.install_pending) {
        btnInstallWarp.style.display = 'inline-flex';
        if (json.install_pending) btnInstallWarp.textContent = '重新验证安装';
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

    if (json.install_pending) {
      warpBadge.textContent = '● 已安装，出口探测暂未通过，保留原分流，请重新验证';
      warpBadge.title = json.apply_error || '';
      warpBadge.style.background = '#fff1f0';
      warpBadge.style.color = '#cf3c3c';
      if (btnToggleWarp) {
        btnToggleWarp.textContent = json.enabled ? '已开启 (点击关闭)' : '已关闭 (点击验证并开启)';
        btnToggleWarp.className = 'toggle-btn ' + (json.enabled ? 'on' : 'off');
      }
    } else if (json.suspended && json.applied && !json.applying && !json.apply_error) {
      warpBadge.textContent = '● 已保存，节点恢复后应用';
      warpBadge.title = '';
      warpBadge.style.background = 'var(--inset)';
      warpBadge.style.color = 'var(--muted)';
      if (btnToggleWarp) {
        btnToggleWarp.textContent = json.enabled ? '已开启 (点击关闭)' : '已关闭 (点击开启)';
        btnToggleWarp.className = 'toggle-btn ' + (json.enabled ? 'on' : 'off');
      }
    } else if (json.enabled) {
      const effective = json.connected && json.applied && !json.overridden;
      warpBadge.textContent = effective
        ? ('● 运行中 (' + (json.ip || '已连通') + ')')
        : (json.overridden ? '● 全局出口优先，WARP 名单分流待命'
           : json.applying ? '● 正在应用分流配置...'
           : (json.connected ? '● WARP通道可用，分流未应用'
              : json.applied ? '● 配置已加载，出口未连通' : '● 配置未加载，出口未连通'));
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
        warpBadge.textContent = '● 停用尚未生效，请检查配置';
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
    return json;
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
    let errMsg = '';
    let expired401 = false;
    try {
      const res = await fetch(location.pathname + 'manage-warp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        expired401 = true;
      } else {
        const json = await res.json().catch(() => null);
        if (!res.ok || !json || !json.ok) {
          errMsg = (json && json.error) || ('切换失败 (HTTP ' + res.status + ')');
        } else if (json.applying && typeof waitForEgressApply === 'function') {
          try {
            await waitForEgressApply();
            if (json.warning) showToast(json.warning, 'error');
          } catch (waitErr) {
            errMsg = '配置应用未成功：' + ((waitErr && waitErr.message) || waitErr);
          }
        }
      }
    } catch (e) {
      errMsg = '操作失败: ' + e.message;
    } finally {
      try {
        await checkWarpStatus();
        if (typeof loadOutbounds === 'function') await loadOutbounds();
      } catch (_) {
      } finally {
        if (btnToggleWarp.textContent === '切换中...') btnToggleWarp.textContent = prevText;
        btnToggleWarp.disabled = false;
      }
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'WARP 切换失败' });
      else alert(errMsg);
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
        text: '安装或复用 wgcf + wireproxy，验证 127.0.0.1:19898 的 SOCKS5 出口。验证通过后开启分流，失败时保留原分流。确定继续吗？',
        icon: '☁️',
        confirmText: '开始部署'
      });
    } finally {
      btnInstallWarp._confirming = false;
    }
    if (!confirmed || btnInstallWarp.disabled) return;
    btnInstallWarp.disabled = true;
    const origText = btnInstallWarp.textContent;
    const busyText = '⏳ 正在安装 WARP (耗时约 30 秒)...';
    btnInstallWarp.textContent = busyText;
    try {
      const res = await fetch(location.pathname + 'install-warp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        if (typeof notifySessionExpired === 'function') notifySessionExpired();
        else showToast('登录已过期，请刷新页面重新登录', 'error');
        return;
      }
      // 失败回包按 JSON 读出原因（2026-11-12 修）：旧实现把整段响应原文拼进提示，用户看到的是
      // {"ok": false, "error": ...} 一串；会话过期或反代回 502 时是整页 HTML。
      const json = await res.json().catch(() => null);
      if (res.ok && json && json.ok) {
        let applied, applyError;
        try {
          if (json.applying) applied = await waitForEgressApply();
        } catch (err) {
          applyError = err.message || String(err);
        }
        const current = await checkWarpStatus();
        const warning = json.warning || (json.install_pending || json.connected === false || /探测暂未通过/.test(json.message || '')
          ? (json.message || 'WARP 已安装，出口探测暂未通过，请重新验证') : '');
        if (warning || applyError) {
          showToast([warning, applyError && ('WARP 已安装，分流应用未确认：' + applyError)].filter(Boolean).join('。'), 'error');
        } else if (applied?.suspended || current?.suspended) {
          showToast('安装完成，节点恢复后应用分流配置', 'success');
        } else if (!current?.applied || !current.enabled || current.install_pending || !current.connected) {
          showToast('WARP 已安装，' + (current?.applied ? '配置已加载' : '配置加载未确认')
            + (current?.connected ? '，分流开启未确认' : '，出口连通未确认，请重试'), 'error');
        } else {
          showToast('WARP 已安装，配置已加载，出口已连通' + (current.overridden ? '，全局出口优先' : ''), 'success');
        }
        if (typeof loadOutbounds === 'function') await loadOutbounds();
      } else {
        showToast((json && json.error) || ('安装失败（HTTP ' + res.status + '），请检查网络'), 'error');
      }
    } catch (e) {
      showToast('安装请求异常: ' + e.message, 'error');
    } finally {
      btnInstallWarp.disabled = false;
      const installedOk = btnInstallWarp.textContent !== busyText;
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
        if (typeof notifySessionExpired === 'function') notifySessionExpired();
        else alert('登录已过期，请刷新页面重新登录');
        return;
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
          const msg = '配置应用未成功：' + ((waitErr && waitErr.message) || waitErr);
          if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: 'WARP 规则应用失败' });
          else alert(msg);
        }
      }
      await checkWarpStatus();
      if (typeof loadOutbounds === 'function') await loadOutbounds();
    } catch (e) {
      const msg = '重置失败: ' + e.message;
      if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: '重置 WARP 分流规则失败' });
      else alert(msg);
    } finally {
      if (typeof warpRuleBusy !== 'undefined') warpRuleBusy = false;
      btnResetWarpRules.disabled = false;
    }
  });
}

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
  clearPass: document.getElementById('ob-clear-password'),
  clearPassBox: document.getElementById('ob-clear-password-box'),
  httpUrl: document.getElementById('ob-http-url'),
  httpLiteral: document.getElementById('ob-http-literal'),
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
  const mAuth = /^(https?:\/\/)([^/\s]+)@([^/\s@?#]+)([/?#].*|)$/i.exec(s);
  if (mAuth) {
    const userinfo = mAuth[2];
    const hostPart = mAuth[3];
    const colon = userinfo.indexOf(':');
    if (colon === userinfo.length - 1) return s;
    const maskedAuth = colon >= 0
      ? userinfo.slice(0, colon) + ':******@'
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
      ? userinfo.slice(0, colon) + ':******@'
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
      + '<button type="button" class="ob-rule-del" data-rule-del="'
      + obEsc(r.domain) + '" title="移除" aria-label="移除规则 ' + obEsc(r.domain) + '">×</button></span>';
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
  if (obEls.clearPassBox) obEls.clearPassBox.hidden = !(t === 'socks5' && obEls.savedAuth?.type === t);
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
      if (json.apply_error || !json.applied) throw new Error(json.apply_error || '配置尚未成功加载');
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
    if (!json.applying && json.apply_error) obMsg(json.apply_error, 'err');
    else if (!json.applying && json.applied && json.suspended) obMsg('配置已保存，节点恢复后应用', 'ok');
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
  const seq = (probeOutbound._seq = (probeOutbound._seq || 0) + 1);
  if (!obEls.ip) return;
  const savedName = typeof outboundName === 'string' ? outboundName.trim() : '';
  addr = (kind === 'http' || kind === 'socks5') ? String(addr || '').trim() : '';
  if (!savedName && /^(?:https?:\/\/)?(?:[^:/\s]*:)?\*{6}@[^/\s@?#]+(?:[/?#]|$)/i.test(addr)) {
    obEls.ip.textContent = '未探测';
    if (obEls.ipNote) obEls.ipNote.textContent = '地址包含脱敏密码，请填写真实密码，或从出站列表点击「测出口」';
    obEls.probeAddr?.focus?.();
    return;
  }
  // 代理地址没填且未指定已保存出站名就不发请求（2026-11-13 修）：旧实现照发，换回一行英文报错。
  if (!savedName && (kind === 'socks5' || kind === 'http') && !addr) {
    obEls.ip.textContent = '未探测';
    if (obEls.ipNote) obEls.ipNote.textContent = '请先填写要探测的代理地址';
    if (obEls.probeAddr && typeof obEls.probeAddr.focus === 'function') obEls.probeAddr.focus();
    return;
  }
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
  obEls.savedAuth = null;
  obEls.probeSeq = (obEls.probeSeq || 0) + 1;
  if (obEls.btnTest) obEls.btnTest.disabled = false;
  if (obEls.clearPass) obEls.clearPass.checked = false;
  if (obEls.btnEye) obEls.btnEye.disabled = false;
  if (obEls.socksPass) obEls.socksPass.disabled = false;
  if (obEls.name) obEls.name.value = '';
  if (obEls.socksAddr) obEls.socksAddr.value = '';
  if (obEls.socksUser) obEls.socksUser.value = '';
  if (obEls.socksPass) {
    obEls.socksPass.value = '';
    obEls.socksPass.placeholder = '选填';
  }
  if (obEls.httpUrl) obEls.httpUrl.value = '';
  if (obEls.httpLiteral) obEls.httpLiteral.checked = false;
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
  const prefix = type === 'http' ? 'http_' : 'socks_';
  const stem = type === 'direct' ? 'direct_local' : prefix + String(host || '').toLowerCase().replace(/[^a-z0-9]+/g, '_');
  const base = stem.slice(0, 32).replace(/_+$/, '');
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
  obEls.name.value = t === 'direct' || host ? obSuggestName(t, host) : '';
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
  const seq = (obEls.probeSeq = (obEls.probeSeq || 0) + 1);
  if (obEls.btnTest) obEls.btnTest.disabled = true;
  obMsg('测试中...', '');
  try {
    const params = { kind: kind, addr: addr,
      insecure: (kind === 'http' && obEls.httpInsecure && obEls.httpInsecure.checked) ? 'true' : 'false' };
    const credentials = obFormCredentials(kind, addr, socksUser, socksPass);
    if (credentials.httpAuth) params.http_auth = credentials.httpAuth;
    if (credentials.reuse) params.outbound_name = obEls.savedAuth.name;
    if (credentials.clear) params.clear_password = '1';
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
    if (seq !== obEls.probeSeq) return;
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      throw new Error('登录已失效，请刷新页面重新登录');
    }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== obEls.probeSeq) return;
    if (res.ok === false || !json || !json.ok) {
      throw new Error((json && json.error) || ('测试失败（HTTP ' + res.status + '）'));
    }
    const probedIp = (typeof json.ip === 'string') ? json.ip.trim() : '';
    if (probedIp) obMsg('✓ 连通，出口 IP：' + probedIp, 'ok');
    else obMsg('✗ 连不通：请检查地址、端口与认证信息', 'err');
  } catch (e) {
    if (seq !== obEls.probeSeq) return;
    obMsg('测试失败：' + (e && e.message ? e.message : e), 'err');
  } finally {
    if (seq === obEls.probeSeq && obEls.btnTest) obEls.btnTest.disabled = false;
  }
}

// 仅使用已脱敏的信息匹配编辑前后的目标，原密码由服务端按相同条件补齐。
function obFormCredentials(type, addr, user, pass) {
  const saved = obEls.savedAuth;
  if (type === 'socks5') {
    if (obEls.clearPass?.checked) return {clear: true};
    if (!pass && saved?.type === type) {
      if (saved.addr.toLowerCase() !== addr.toLowerCase() || saved.username !== user) {
        throw new Error('代理地址或用户名已更改，请重新填写密码或选择清除已保存密码');
      }
      return {reuse: true};
    }
  }
  if (type === 'http') {
    const identity = value => {
      const match = /^(https?:\/\/)([^/\s]+)@([^/\s@?#]+)(?:[/?#]|$)/i.exec(value);
      return match && [match[1].toLowerCase(), match[2], match[3].toLowerCase()];
    };
    const next = identity(addr);
    const auth = next ? next[1] : '';
    const password = auth.slice(auth.indexOf(':') + 1);
    if (!password) return {httpAuth: 'clear'};
    if (password !== '******' || obEls.httpLiteral?.checked) return {httpAuth: 'replace'};
    const prior = saved?.type === type && identity(saved.url);
    if (!prior) throw new Error('没有可沿用的密码，请填写真实密码。如果密码正好是六个星号，请勾选下方选项');
    if (prior.some((value, i) => value !== next[i])) {
      throw new Error('代理协议、地址或用户名已更改，请重新填写密码或移除认证信息');
    }
    return {reuse: true, httpAuth: 'reuse'};
  }
  return {};
}

function cancelOutboundTest() {
  obEls.probeSeq = (obEls.probeSeq || 0) + 1;
  if (obEls.btnTest) obEls.btnTest.disabled = false;
  if (obEls.msg) obEls.msg.textContent = '';
}

document.querySelectorAll('[data-ob-type]').forEach(b => {
  b.addEventListener('click', () => {
    cancelOutboundTest();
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
if (obEls.clearPass) obEls.clearPass.addEventListener('change', () => {
  cancelOutboundTest();
  if (obEls.socksPass) {
    const clear = obEls.clearPass.checked;
    if (clear) {
      obEls.socksPass.value = '';
      obShowPass(false);
    }
    obEls.socksPass.disabled = clear;
    obEls.socksPass.placeholder = clear ? '保存时清除密码' : '留空保持原密码不变';
    if (obEls.btnEye) obEls.btnEye.disabled = clear;
  }
});
if (obEls.formCard) {
  obEls.formCard.addEventListener('input', cancelOutboundTest);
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
  const type = obEls.type?.value;
  const first = obEls.quickBox && !obEls.quickBox.hidden ? obEls.quick
    : type === 'http' ? obEls.httpUrl : type === 'direct' ? obEls.directMode : obEls.socksAddr;
  first?.focus?.({ preventScroll: true });
}

if (obEls.btnNew) {
  obEls.btnNew.addEventListener('click', () => { obResetForm(); obOpenForm(); });
}

function obFillForm(o) {
  if (!o) return;
  obEls.probeSeq = (obEls.probeSeq || 0) + 1;
  if (obEls.btnTest) obEls.btnTest.disabled = false;
  if (obEls.msg) obEls.msg.textContent = '';
  if (obEls.clearPass) obEls.clearPass.checked = false;
  if (obEls.btnEye) obEls.btnEye.disabled = false;
  if (obEls.socksPass) { obEls.socksPass.disabled = false; obEls.socksPass.type = 'password'; }
  if (obEls.btnEye) { obEls.btnEye.textContent = '显示'; obEls.btnEye.setAttribute('aria-label', '显示密码'); }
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
  if (obEls.httpLiteral) obEls.httpLiteral.checked = false;
  obEls.savedAuth = (o.has_password || o.password || (o.type === 'http' && o.has_password == null
    && /^https?:\/\/(?:[^:/\s]*:)?\*{6}@/i.test(obEls.httpUrl?.value || '')))
    ? {type: o.type, name: o.name, addr: (o.addr || '').trim(), username: (o.username || '').trim(), url: obEls.httpUrl?.value || ''}
    : null;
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
      const addr = t === 'socks5' && obEls.socksAddr ? obEls.socksAddr.value.trim() : '';
      const url = t === 'http' && obEls.httpUrl ? obEls.httpUrl.value.trim() : '';
      const username = t === 'socks5' && obEls.socksUser ? obEls.socksUser.value.trim() : '';
      const password = t === 'socks5' && obEls.socksPass ? obEls.socksPass.value.trim() : '';
      const credentials = t === 'direct' ? {} : obFormCredentials(t, addr || url, username, password);
      const result = await obApi('save', {
        name: obEls.name ? obEls.name.value.trim() : '',
        type: t, addr, url, username, password,
        http_auth: credentials.httpAuth || '',
        clear_password: credentials.clear ? '1' : '',
        insecure: (t === 'http' && obEls.httpInsecure && obEls.httpInsecure.checked) ? 'true' : '',
        mode: t === 'direct' && obEls.directMode ? obEls.directMode.value : '',
      });
      obResetForm();
      obMsg(result?.suspended ? '配置已保存，节点恢复后应用' : '已保存并生效 ✓', 'ok');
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
    if (!del) return;
    e.preventDefault();
    if (del.disabled || (typeof obMutating !== 'undefined' && obMutating)) return;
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
    probeOutbound(kind, addr, false);
  });
}
function resetOutboundProbeTarget() {
  probeOutbound._seq = (probeOutbound._seq || 0) + 1;
  if (obEls.ip) obEls.ip.textContent = '未探测';
  if (obEls.ipNote) obEls.ipNote.textContent = '';
  const ds = obEls.probeAddr?.dataset;
  if (ds) {
    delete ds.boundOutboundName;
    delete ds.boundKind;
    delete ds.boundInsecure;
  }
}
if (obEls.probeAddr && typeof obEls.probeAddr.addEventListener === 'function') {
  obEls.probeAddr.addEventListener('input', resetOutboundProbeTarget);
}
if (obEls.probeKind) {
  obEls.probeKind.addEventListener('change', () => {
    resetOutboundProbeTarget();
    if (!obEls.probeAddr) return;
    const k = obEls.probeKind.value;
    obEls.probeAddr.hidden = (k !== 'socks5' && k !== 'http');
    obEls.probeAddr.placeholder = (k === 'http') ? 'http://1.2.3.4:8080' : '1.2.3.4:1080';
  });
}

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
        realityQrBox.innerHTML = (typeof renderProtocolQr === 'function')
          ? renderProtocolQr(cfg.qr_svg, '')
          : ((typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '');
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
    let errMsg = '';
    let expired401 = false;
    try {
      const res = await fetch(location.pathname + 'manage-reality', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; expired401 = true; }
      else {
        let json = null;
        try { json = await res.json(); } catch (_) { json = null; }
        if (res.ok === false || !json || !json.ok) {
          errMsg = (json && json.error) || ('切换失败（HTTP ' + res.status + '）');
        }
        await checkRealityStatus();
      }
    } catch (e) {
      errMsg = '请求异常: ' + e.message;
    } finally {
      if (btnToggleReality.textContent === '切换中...') btnToggleReality.textContent = prevText;
      btnToggleReality.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'Reality 切换失败' });
      else alert(errMsg);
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
    let okMsg = '';
    let errMsg = '';
    let expired401 = false;
    try {
      const res = await fetch(location.pathname + 'manage-reality', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=reset'
      });
      if (res.status === 401) { portalSessionExpired = true; expired401 = true; }
      else {
        let json = null;
        try { json = await res.json(); } catch (_) { json = null; }
        if (res.ok !== false && json && json.ok) {
          // 用服务端的说明（2026-11-03 修）：UUID 从不变；节点停用期间新密钥要等恢复后才生效。
          okMsg = json.message || '密钥对已重新生成，请让客户端重新导入订阅';
          await checkRealityStatus();
        } else {
          errMsg = (json && json.error) || ('重置失败（HTTP ' + res.status + '）');
        }
      }
    } catch (e) {
      errMsg = '请求异常: ' + e.message;
    } finally {
      btnResetRealityKeys.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (okMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(okMsg, { title: 'Reality 密钥已重新生成' });
      else alert(okMsg);
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'Reality 密钥重置失败' });
      else alert(errMsg);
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
    else if (typeof showErrorDialog === 'function') showErrorDialog('复制失败，请手动选中后复制', { title: '复制提示' });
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
        vmessQrBox.innerHTML = (typeof renderProtocolQr === 'function')
          ? renderProtocolQr(cfg.qr_svg, '')
          : ((typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '');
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
    let errMsg = '';
    let expired401 = false;
    try {
      const res = await fetch(location.pathname + 'manage-vmess', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; expired401 = true; }
      else {
        // 先看 HTTP 状态：反向代理出错时返回的是 HTML 错误页，
        // 直接 res.json() 会抛「Unexpected token <」，把真实原因盖掉。
        let json = null;
        try { json = await res.json(); } catch (_) { json = null; }
        if (res.ok === false || !json || !json.ok) {
          errMsg = (json && json.error) || ('切换失败（HTTP ' + res.status + '）');
        }
        await checkVmessStatus();
      }
    } catch (e) {
      errMsg = '请求异常: ' + e.message;
    } finally {
      // 仅当状态刷新未更新文案时还原原按钮文字，避免网络异常后卡死在「切换中...」。
      if (btnToggleVmess.textContent === '切换中...') btnToggleVmess.textContent = prevText;
      btnToggleVmess.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'VMess 切换失败' });
      else alert(errMsg);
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
        vlessencQrBox.innerHTML = (typeof renderProtocolQr === 'function')
          ? renderProtocolQr(cfg.qr_svg, '')
          : ((typeof cfg.qr_svg === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(cfg.qr_svg.trim()) && !/<script\b/i.test(cfg.qr_svg) && !/<foreignObject\b/i.test(cfg.qr_svg) && !/javascript\s*:/i.test(cfg.qr_svg) && !/\bon[a-z]+\s*=/i.test(cfg.qr_svg)) ? cfg.qr_svg : '');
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
    let errMsg = '';
    let expired401 = false;
    try {
      const res = await fetch(location.pathname + 'manage-vlessenc', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) { portalSessionExpired = true; expired401 = true; }
      else {
        let json = null;
        try { json = await res.json(); } catch (_) { json = null; }
        if (res.ok === false || !json || !json.ok) {
          errMsg = (json && json.error) || ('切换失败（HTTP ' + res.status + '）');
        }
        await checkVlessencStatus();
      }
    } catch (e) {
      errMsg = '请求异常: ' + e.message;
    } finally {
      if (btnToggleVlessenc.textContent === '切换中...') btnToggleVlessenc.textContent = prevText;
      btnToggleVlessenc.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'VLESS Encryption 切换失败' });
      else alert(errMsg);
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

// VLESS-XHTTP 卡片：支持 TLS（HTTP/2 + HTTP/3 双栈 / 过 CDN）与 Reality（免域名 HTTP/2 直连）双模切换。
const xhttpBadge = document.getElementById('xhttp-badge');
const btnToggleXhttp = document.getElementById('btn-toggle-xhttp');
const btnApplyXhttp = document.getElementById('btn-apply-xhttp');
const btnResetXhttpKeys = document.getElementById('btn-reset-xhttp-keys');
const xhttpConfigBar = document.getElementById('xhttp-config-bar');
const xhttpSecurityEl = document.getElementById('xhttp-security');
const xhttpVersionEl = document.getElementById('xhttp-http-version');
const xhttpModeEl = document.getElementById('xhttp-transfer-mode');
const xhttpCdnWrap = document.getElementById('xhttp-cdn-wrap');
const xhttpCdnHostEl = document.getElementById('xhttp-cdn-host');
const xhttpSniWrap = document.getElementById('xhttp-sni-wrap');
const xhttpDestSniEl = document.getElementById('xhttp-dest-sni');
const xhttpModeHint = document.getElementById('xhttp-mode-hint');
const xhttpContentBox = document.getElementById('xhttp-content-box');
const xhttpQrBox = document.getElementById('xhttp-qr-box');
const xhttpQrTabs = document.getElementById('xhttp-qr-tabs');
const btnXhttpQrH2 = document.getElementById('btn-xhttp-qr-h2');
const btnXhttpQrH3 = document.getElementById('btn-xhttp-qr-h3');
const xhttpH2Box = document.getElementById('xhttp-h2-box');
const xhttpH2UriVal = document.getElementById('xhttp-h2-uri-val');
const btnCopyXhttpH2 = document.getElementById('btn-copy-xhttp-h2');
const xhttpH3Box = document.getElementById('xhttp-h3-box');
const xhttpH3UriVal = document.getElementById('xhttp-h3-uri-val');
const btnCopyXhttpH3 = document.getElementById('btn-copy-xhttp-h3');
const xhttpHostVal = document.getElementById('xhttp-host-val');
const xhttpUuidVal = document.getElementById('xhttp-uuid-val');
const xhttpPathVal = document.getElementById('xhttp-path-val');
const xhttpExtraLabel = document.getElementById('xhttp-extra-label');
const xhttpExtraVal = document.getElementById('xhttp-extra-val');

let xhttpStatusSeq = 0;
let xhttpBusy = false;
let xhttpActiveState = false;
let xhttpTlsReady = false;
let xhttpTlsReason = '';
let xhttpQrCache = { h2: '', h3: '', current: 'h2' };

function sanitizeXhttpQr(raw) {
  return (typeof renderProtocolQr === 'function') ? renderProtocolQr(raw, '') : '';
}

function renderXhttpQr(kind) {
  xhttpQrCache.current = kind;
  if (xhttpQrBox) {
    const svg = kind === 'h3' ? xhttpQrCache.h3 : xhttpQrCache.h2;
    xhttpQrBox.innerHTML = sanitizeXhttpQr(svg);
  }
  if (btnXhttpQrH2) btnXhttpQrH2.classList.toggle('primary', kind !== 'h3');
  if (btnXhttpQrH3) btnXhttpQrH3.classList.toggle('primary', kind === 'h3');
}

function syncXhttpFormControls() {
  const sec = xhttpSecurityEl ? xhttpSecurityEl.value : 'tls';
  const isTls = sec === 'tls';
  if (xhttpCdnWrap) xhttpCdnWrap.hidden = !isTls;
  if (xhttpSniWrap) xhttpSniWrap.hidden = isTls;
  if (xhttpVersionEl) {
    Array.from(xhttpVersionEl.options).forEach(opt => {
      if (opt.value === 'both' || opt.value === 'h3') {
        opt.disabled = !isTls;
      }
    });
    if (!isTls) xhttpVersionEl.value = 'h2';
  }
  if (xhttpModeHint) {
    if (isTls) {
      xhttpModeHint.textContent = xhttpTlsReady
        ? 'TLS 模式将同端口并行开放 HTTP/2（TCP）与 HTTP/3（UDP/QUIC），原生兼容 Cloudflare CDN 与主流客户端。'
        : ('提示：' + (xhttpTlsReason || '当前节点暂未满足域名可信证书要求，建议先选 Reality 模式，或配置域名证书后再用 TLS。'));
    } else {
      xhttpModeHint.textContent = 'Reality 模式免域名、免证书直接伪装大站握手，支持 HTTP/2（TCP）；如需 HTTP/3（QUIC）请切回 TLS 模式。';
    }
  }
}

if (xhttpSecurityEl) {
  xhttpSecurityEl.addEventListener('change', syncXhttpFormControls);
}
if (btnXhttpQrH2) btnXhttpQrH2.addEventListener('click', () => renderXhttpQr('h2'));
if (btnXhttpQrH3) btnXhttpQrH3.addEventListener('click', () => renderXhttpQr('h3'));

function setXhttpBusy(busy) {
  xhttpBusy = busy;
  [btnToggleXhttp, btnApplyXhttp, btnResetXhttpKeys].forEach(btn => {
    if (btn) btn.disabled = busy;
  });
}

async function checkXhttpStatus(opts = {}) {
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  if (!xhttpBadge) return;
  const preserveForm = !!(opts && opts.preserveForm);
  const seq = ++xhttpStatusSeq;
  try {
    const res = await fetch(location.pathname + 'xhttp-status', { credentials: 'same-origin' });
    if (res.status === 401) { portalSessionExpired = true; if (seq === xhttpStatusSeq) markStatusUnknown(xhttpBadge, '登录已过期，请刷新页面重新登录'); return; }
    if (!res.ok) { if (seq === xhttpStatusSeq) markStatusUnknown(xhttpBadge); return; }
    const json = await res.json();
    if (seq !== xhttpStatusSeq) return;
    if (!json || !json.ok) { markStatusUnknown(xhttpBadge, json && json.error); return; }
    xhttpTlsReady = !!json.tls_ready;
    xhttpTlsReason = json.tls_reason || '';
    if (!json.installed) {
      xhttpActiveState = false;
      xhttpBadge.textContent = '● 未安装 Xray 核心';
      const gotoEl = document.getElementById('xhttp-goto-cores');
      if (gotoEl) gotoEl.style.display = 'inline-flex';
      xhttpBadge.style.background = '#fff1f0';
      xhttpBadge.style.color = '#cf3c3c';
      if (btnToggleXhttp) btnToggleXhttp.style.display = 'none';
      if (xhttpConfigBar) xhttpConfigBar.style.display = 'none';
      if (xhttpContentBox) xhttpContentBox.style.display = 'none';
      return;
    }
    const gotoOk = document.getElementById('xhttp-goto-cores');
    if (gotoOk) gotoOk.style.display = 'none';
    if (btnToggleXhttp) btnToggleXhttp.style.display = 'inline-flex';
    if (xhttpConfigBar) xhttpConfigBar.style.display = 'block';
    const cfg = json.config || {};
    if (!preserveForm) {
      if (xhttpSecurityEl && cfg.security) xhttpSecurityEl.value = cfg.security;
      if (xhttpVersionEl && cfg.http_version) xhttpVersionEl.value = cfg.http_version;
      if (xhttpModeEl && cfg.mode) xhttpModeEl.value = cfg.mode;
      if (xhttpCdnHostEl) xhttpCdnHostEl.value = cfg.cdn_host || '';
      if (xhttpDestSniEl) xhttpDestSniEl.value = cfg.dest_sni || 'www.apple.com';
    }
    syncXhttpFormControls();
    xhttpActiveState = !!json.active;
    if (json.active) {
      const protoLabel = (json.h2_active && json.h3_active) ? 'H2+H3' : (json.h3_active ? 'H3' : 'H2');
      const secLabel = cfg.security === 'reality' ? 'Reality' : 'TLS';
      const netLabel = (json.h2_active && json.h3_active) ? 'TCP+UDP' : (json.h3_active ? 'UDP' : 'TCP');
      xhttpBadge.textContent = '● 运行中 (' + secLabel + ' · ' + protoLabel + ' · ' + (cfg.port || '--') + ')';
      xhttpBadge.style.background = 'var(--good-bg)';
      xhttpBadge.style.color = 'var(--good)';
      if (btnToggleXhttp) { btnToggleXhttp.textContent = '已开启 (点击关闭)'; btnToggleXhttp.className = 'toggle-btn on'; }
      if (btnApplyXhttp) btnApplyXhttp.textContent = '保存并热更新配置';
      if (btnResetXhttpKeys) btnResetXhttpKeys.style.display = cfg.security === 'reality' ? 'inline-flex' : 'none';
      if (xhttpContentBox) xhttpContentBox.style.display = 'block';
      const hasH2 = !!json.h2_active && !!cfg.h2_uri;
      const hasH3 = !!json.h3_active && !!cfg.h3_uri;
      if (xhttpH2Box) xhttpH2Box.style.display = hasH2 ? 'block' : 'none';
      if (xhttpH2UriVal) xhttpH2UriVal.value = cfg.h2_uri || '';
      if (xhttpH3Box) xhttpH3Box.style.display = hasH3 ? 'block' : 'none';
      if (xhttpH3UriVal) xhttpH3UriVal.value = cfg.h3_uri || '';
      xhttpQrCache.h2 = cfg.h2_qr_svg || '';
      xhttpQrCache.h3 = cfg.h3_qr_svg || '';
      if (xhttpQrTabs) xhttpQrTabs.style.display = (hasH2 && hasH3) ? 'flex' : 'none';
      renderXhttpQr(hasH2 ? 'h2' : 'h3');
      const secTag = document.getElementById('xhttp-sec-tag');
      const verTag = document.getElementById('xhttp-ver-tag');
      const portTag = document.getElementById('xhttp-port-tag');
      if (secTag) secTag.textContent = secLabel;
      if (verTag) verTag.textContent = protoLabel;
      if (portTag) portTag.textContent = netLabel + ' ' + (cfg.port || '--');
      if (xhttpHostVal) {
        xhttpHostVal.textContent = cfg.security === 'reality'
          ? ((cfg.dest_sni || 'www.apple.com') + ':443')
          : ((cfg.domain || '-') + (cfg.cdn_host ? (' · CDN: ' + cfg.cdn_host) : ''));
      }
      if (xhttpUuidVal) xhttpUuidVal.textContent = cfg.uuid || '-';
      if (xhttpPathVal) xhttpPathVal.textContent = (cfg.xhttp_path || '/') + ' (' + (cfg.mode || 'auto') + ')';
      if (xhttpExtraLabel) xhttpExtraLabel.textContent = cfg.security === 'reality' ? '公钥 / Short ID' : '监听端口与协议栈';
      if (xhttpExtraVal) {
        xhttpExtraVal.textContent = cfg.security === 'reality'
          ? ((cfg.pub_key || '-') + ' / ' + (cfg.short_id || '-'))
          : (netLabel + ' ' + (cfg.port || '--') + ' · ' + protoLabel);
      }
    } else {
      xhttpBadge.textContent = '○ 已关闭';
      xhttpBadge.style.background = '#f1efe8';
      xhttpBadge.style.color = '#5f5e5a';
      if (btnToggleXhttp) { btnToggleXhttp.textContent = '已关闭 (点击开启)'; btnToggleXhttp.className = 'toggle-btn off'; }
      if (btnApplyXhttp) btnApplyXhttp.textContent = '按上方参数开启 XHTTP';
      if (btnResetXhttpKeys) btnResetXhttpKeys.style.display = 'none';
      if (xhttpContentBox) xhttpContentBox.style.display = 'none';
    }
  } catch (_) { if (seq === xhttpStatusSeq) markStatusUnknown(xhttpBadge); }
}

async function submitXhttpAction(action, triggerBtn = null) {
  if (xhttpBusy) return;
  const params = new URLSearchParams();
  params.set('action', action);
  if (action === 'enable' || action === 'apply' || action === 'reset') {
    if (xhttpSecurityEl) params.set('security', action === 'reset' ? 'reality' : xhttpSecurityEl.value);
    if (xhttpVersionEl) params.set('http_version', action === 'reset' ? 'h2' : xhttpVersionEl.value);
    if (xhttpModeEl) params.set('mode', xhttpModeEl.value);
    if (xhttpCdnHostEl) params.set('cdn_host', xhttpCdnHostEl.value.trim());
    if (xhttpDestSniEl) params.set('dest_sni', xhttpDestSniEl.value.trim());
  }
  const prevToggleText = btnToggleXhttp ? btnToggleXhttp.textContent : '';
  const prevApplyText = btnApplyXhttp ? btnApplyXhttp.textContent : '';
  const prevResetText = btnResetXhttpKeys ? btnResetXhttpKeys.textContent : '';
  const isApplyTrigger = triggerBtn === btnApplyXhttp || (!triggerBtn && action === 'apply');
  const isResetTrigger = triggerBtn === btnResetXhttpKeys || (!triggerBtn && action === 'reset');
  const isToggleTrigger = triggerBtn === btnToggleXhttp || (!triggerBtn && (action === 'enable' || action === 'disable'));
  const applyBusyText = action === 'enable' ? '开启中...' : '应用中...';
  setXhttpBusy(true);
  if (isToggleTrigger && btnToggleXhttp) btnToggleXhttp.textContent = '处理中...';
  if (isApplyTrigger && btnApplyXhttp) btnApplyXhttp.textContent = applyBusyText;
  if (isResetTrigger && btnResetXhttpKeys) btnResetXhttpKeys.textContent = '重置中...';
  let errMsg = '';
  let expired401 = false;
  let okToast = '';
  try {
    const res = await fetch(location.pathname + 'manage-xhttp', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString()
    });
    if (res.status === 401) { portalSessionExpired = true; expired401 = true; }
    else {
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        errMsg = (json && json.error) || ('操作失败（HTTP ' + res.status + '）');
        await checkXhttpStatus({ preserveForm: true });
      } else {
        okToast = action === 'disable'
          ? 'VLESS-XHTTP 已关闭'
          : (action === 'reset' ? 'VLESS-XHTTP Reality 密钥对已重新生成' : 'VLESS-XHTTP 配置已生效');
        await checkXhttpStatus();
      }
    }
  } catch (e) {
    errMsg = '请求异常: ' + e.message;
  } finally {
    if (btnToggleXhttp && btnToggleXhttp.textContent === '处理中...') btnToggleXhttp.textContent = prevToggleText;
    if (btnApplyXhttp && btnApplyXhttp.textContent === applyBusyText) btnApplyXhttp.textContent = prevApplyText;
    if (btnResetXhttpKeys && btnResetXhttpKeys.textContent === '重置中...') btnResetXhttpKeys.textContent = prevResetText;
    setXhttpBusy(false);
  }
  if (expired401) {
    if (typeof notifySessionExpired === 'function') notifySessionExpired();
    else alert('登录已过期，请刷新页面重新登录');
  } else if (errMsg) {
    if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'VLESS-XHTTP 操作失败' });
    else alert(errMsg);
  } else if (okToast && typeof showToast === 'function') {
    showToast(okToast, 'success');
  }
}

if (btnToggleXhttp) {
  btnToggleXhttp.addEventListener('click', async () => {
    if (xhttpBusy) return;
    const action = await protocolSwitchAction(btnToggleXhttp, 'VLESS-XHTTP');
    if (!action || xhttpBusy) return;
    await submitXhttpAction(action, btnToggleXhttp);
  });
}

if (btnApplyXhttp) {
  btnApplyXhttp.addEventListener('click', async () => {
    if (xhttpBusy) return;
    await submitXhttpAction(xhttpActiveState ? 'apply' : 'enable', btnApplyXhttp);
  });
}

if (btnResetXhttpKeys) {
  btnResetXhttpKeys.addEventListener('click', async () => {
    if (xhttpBusy || btnResetXhttpKeys.disabled || btnResetXhttpKeys._confirming) return;
    btnResetXhttpKeys._confirming = true;
    let ok = false;
    try {
      ok = typeof showConfirm === 'function'
        ? await showConfirm({
            title: '重新生成 XHTTP Reality 密钥对',
            text: '重置后公钥与 Short ID 将更换，原有 XHTTP Reality 直链需重新导入（用户 UUID 不变）。',
            icon: '🔑',
            confirmText: '重新生成',
            isDanger: true
          })
        : confirm('确认重新生成 XHTTP Reality 密钥对？');
    } finally {
      btnResetXhttpKeys._confirming = false;
    }
    if (!ok || xhttpBusy || btnResetXhttpKeys.disabled) return;
    await submitXhttpAction('reset', btnResetXhttpKeys);
  });
}

if (btnCopyXhttpH2) {
  btnCopyXhttpH2.addEventListener('click', () => {
    if (xhttpH2UriVal && xhttpH2UriVal.value) {
      copyWithFeedback(xhttpH2UriVal.value, btnCopyXhttpH2, '✓ 已复制 HTTP/2 直链');
    }
  });
}

if (btnCopyXhttpH3) {
  btnCopyXhttpH3.addEventListener('click', () => {
    if (xhttpH3UriVal && xhttpH3UriVal.value) {
      copyWithFeedback(xhttpH3UriVal.value, btnCopyXhttpH3, '✓ 已复制 HTTP/3 直链');
    }
  });
}

// AnyTLS 与 TUIC 共用 sing-box 卡片行为。每张卡的 DOM 引用与请求序号只在各自闭包内使用。
function createSingBoxCard({id, label, transport, statusPath, managePath}) {
  const element = suffix => document.getElementById(id + '-' + suffix);
  const badge = element('badge');
  const content = element('content-box');
  const uri = element('uri-val');
  const toggle = document.getElementById('btn-toggle-' + id);
  const copy = document.getElementById('btn-copy-' + id + '-uri');
  let statusSeq = 0;

  function setBadge(text, bg, color) {
    if (!badge) return;
    badge.textContent = text;
    badge.style.background = bg;
    badge.style.color = color;
  }

  function renderStatus(json) {
    const install = element('goto-cores');
    if (install) install.style.display = json.installed ? 'none' : 'inline-flex';
    if (toggle) toggle.style.display = json.installed ? 'inline-flex' : 'none';
    if (content) content.style.display = json.installed && json.active ? 'block' : 'none';
    if (!json.installed) {
      setBadge('● 未安装 sing-box 核心', '#fff1f0', '#cf3c3c');
      return;
    }

    const version = element('ver-val');
    if (version) version.textContent = json.version || '未安装';
    if (toggle) {
      toggle.className = json.active || json.enabled ? 'toggle-btn on' : 'toggle-btn off';
      toggle.textContent = json.active ? '已开启 (点击关闭)'
        : json.enabled ? '已启用 (点击关闭)' : '已关闭 (点击开启)';
    }
    if (!json.active) {
      if (json.enabled) setBadge('● 已启用但服务未运行', '#fff1f0', '#cf3c3c');
      else setBadge('○ 已关闭', '#f1efe8', '#5f5e5a');
      return;
    }

    const cfg = json.config || {};
    const portLabel = transport + ' ' + (cfg.port || '--');
    setBadge('● 运行中 (' + portLabel + ')', 'var(--good-bg)', 'var(--good)');
    if (uri) uri.value = cfg.uri || '';
    const qrBox = element('qr-box');
    if (qrBox) {
      qrBox.innerHTML = (typeof renderProtocolQr === 'function') ? renderProtocolQr(cfg.qr_svg, '') : '';
    }
    const domain = element('domain-val');
    if (domain) domain.textContent = (cfg.domain || '-') + (cfg.sni && cfg.sni !== cfg.domain ? ' / ' + cfg.sni : '');
    // 两份现有模板均使用 -tcp-val 作为端口字段 ID，展示时以协议实际传输层为准。
    const port = element('tcp-val');
    const tag = element('port-tag');
    if (port) port.textContent = portLabel;
    if (tag) tag.textContent = portLabel;
  }

  async function refresh() {
    if (!badge || (typeof portalSessionExpired !== 'undefined' && portalSessionExpired)) return;
    const seq = ++statusSeq;
    try {
      const res = await fetch(location.pathname + statusPath, { credentials: 'same-origin' });
      if (res.status === 401) {
        portalSessionExpired = true;
        if (seq === statusSeq) markStatusUnknown(badge, '登录已过期，请刷新页面重新登录');
        return;
      }
      if (seq !== statusSeq) return;
      if (!res.ok) { markStatusUnknown(badge); return; }
      const json = await res.json();
      if (seq !== statusSeq) return;
      if (!json || !json.ok) { markStatusUnknown(badge, json && json.error); return; }
      renderStatus(json);
    } catch (_) {
      if (seq === statusSeq) markStatusUnknown(badge);
    }
  }

  if (toggle) toggle.addEventListener('click', async () => {
    if (toggle.disabled) return;
    const action = await protocolSwitchAction(toggle, label);
    if (!action || toggle.disabled) return;
    const prevText = toggle.textContent;
    toggle.disabled = true;
    toggle.textContent = '切换中...';
    let errMsg = '';
    let expired401 = false;
    try {
      const res = await fetch(location.pathname + managePath, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'action=' + action
      });
      if (res.status === 401) {
        portalSessionExpired = true;
        expired401 = true;
      } else {
        let json = null;
        try { json = await res.json(); } catch (_) { json = null; }
        if (res.ok === false || !json || !json.ok) {
          errMsg = (json && json.error) || ('切换失败（HTTP ' + res.status + '）');
        }
        await refresh();
      }
    } catch (e) {
      errMsg = '请求异常: ' + e.message;
    } finally {
      if (toggle.textContent === '切换中...') toggle.textContent = prevText;
      toggle.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: label + ' 切换失败' });
      else alert(errMsg);
    }
  });

  if (copy) copy.addEventListener('click', () => {
    if (uri && uri.value) copyWithFeedback(uri.value, copy, '✓ 已复制直链');
  });
  return {refresh, setBadge};
}

const anytlsCard = createSingBoxCard({
  id: 'anytls', label: 'AnyTLS', transport: 'TCP', statusPath: 'anytls-status', managePath: 'manage-anytls'
});
const tuicCard = createSingBoxCard({
  id: 'tuic', label: 'TUIC', transport: 'UDP', statusPath: 'tuic-status', managePath: 'manage-tuic'
});
function checkAnytlsStatus() { return anytlsCard.refresh(); }
function checkTuicStatus() { return tuicCard.refresh(); }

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
    if (typeof updateOverviewValue === 'function') updateOverviewValue('cert', '获取失败', 'quiet');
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
  if (typeof updateOverviewValue === 'function') {
    if (!json.ok || json.warn_level === 'unknown' || !hasValidDays) updateOverviewValue('cert','未知','quiet');
    else if (json.expired || days < 0) updateOverviewValue('cert','已过期','bad');
    else updateOverviewValue('cert',days + ' 天', days <= 7 ? 'bad' : days <= 30 ? 'warn' : '');
  }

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
        if (typeof notifySessionExpired === 'function') notifySessionExpired();
        else showToast('登录已过期，请刷新页面重新登录', 'error');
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
      const msg = '请求异常: ' + e.message;
      if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: 'BBR 配置失败' });
      else alert(msg);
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
        btnRebootServer.disabled = false;
        btnRebootServer.textContent = '🔄 立即重启服务器生效';
        if (typeof notifySessionExpired === 'function') notifySessionExpired();
        else alert('登录已过期，请刷新页面重新登录');
        return;
      }
      // 看服务器怎么答（2026-11-04 修）：有重型任务在跑时回 409、会话过期回 401，
      // 旧实现一律倒计时 25 秒再刷新，机器其实从未重启。
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok === false || !json || !json.ok) {
        const msg = '未能发起重启：' + ((json && json.error) || ('服务器返回 ' + res.status));
        btnRebootServer.disabled = false;
        btnRebootServer.textContent = '🔄 立即重启服务器生效';
        if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: '未能发起重启' });
        else alert(msg);
        return;
      }
      if (typeof showToast === 'function') showToast('服务器正在重启中，25 秒后开始检测，恢复后自动刷新页面！', 'info');
      else alert("服务器正在重启中，25 秒后开始检测，恢复后自动刷新页面！");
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
          const timeoutMsg = '5 分钟内仍未检测到服务器恢复：请稍后手动刷新页面，或到服务商控制台查看机器状态。';
          if (typeof showErrorDialog === 'function') showErrorDialog(timeoutMsg, { title: '重启恢复检测超时' });
          else alert(timeoutMsg);
        }
      }, 1000);
    } catch (e) {
      // 网络错误：请求可能根本没到服务器，按钮必须恢复，否则只能刷新页面才能重试。
      const msg = '未能发起重启：' + e.message;
      btnRebootServer.disabled = false;
      btnRebootServer.textContent = '🔄 立即重启服务器生效';
      if (typeof showErrorDialog === 'function') showErrorDialog(msg, { title: '未能发起重启' });
      else alert(msg);
    }
  });
}

// 多用户表：搜索 / 状态筛选 / 分页。用户上百时整表直出会把页面拉得极长，
// 「操作」列也被挤出视口；这里只在客户端切显隐，不改动行内的按钮与表单。
let rerenderUserTable = null;
(function initUserTable() {
  const tbody = document.getElementById('user-tbody');
  if (!tbody) return;
  const rows = Array.from(tbody.querySelectorAll('tr[data-user-row]'));
  const search = document.getElementById('user-search');
  const filter = document.getElementById('user-filter');
  const countEl = document.getElementById('user-count');
  const pager = document.getElementById('user-pager');
  const noResults = document.getElementById('user-no-results');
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
    if (countEl) countEl.textContent = (q || st !== 'all')
      ? '匹配 ' + matched.length + ' / ' + rows.length + ' 人' : '共 ' + rows.length + ' 人';
    if (noResults) noResults.hidden = !rows.length || !!matched.length;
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
  rerenderUserTable = render;
  render();
})();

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
  const kind = ['hysteria', 'xray', 'sing-box', 'gost', 'warp', 'amneziawg'].includes(core.id)
    ? core.id : 'generic';
  card.className += ' sys-engine-' + kind;
  const head = coreEl('div', 'core-head');
  head.appendChild(coreEl('div', 'core-name', core.name || '未知核心'));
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
  if (!core.installed) pill.className += ' sys-missing';
  else if (core.state === 'failed') pill.className += ' sys-failed';
  else if (!['active', 'activating', 'deactivating', 'reloading'].includes(core.state)) pill.className += ' sys-idle';
  head.appendChild(pill);
  card.appendChild(head);

  const meta = coreEl('div', 'core-meta');
  const line = (label, value) => {
    const row = coreEl('div');
    row.appendChild(document.createTextNode(label));
    row.appendChild(coreEl('b', '', value || '—'));
    meta.appendChild(row);
  };
  line('版本', core.installed ? (core.version === '已安装' ? '未提供版本号' : core.version || '未知') : '—');
  line('服务', core.service || '—');
  line('用于', Array.isArray(core.used_by) ? core.used_by.filter(x => typeof x === 'string' && x).join('、') : (typeof core.used_by === 'string' ? core.used_by : ''));
  card.appendChild(meta);
  if (core.note) card.appendChild(coreEl('div', 'core-note', core.note));

  const actions = coreEl('div', 'core-actions');
  if (core.installable) {
    const btn = coreEl('button', 'button primary', core.installed ? '重装 / 修复' : '安装');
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
  if (!coreGrid || loadCores._mutating) return;
  const seq = ++coresSeq;
  try {
    const res = await fetch(location.pathname + 'cores-status', { credentials: 'same-origin' });
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== coresSeq || loadCores._mutating) return;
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
    if (seq === coresSeq && !loadCores._mutating) coreGrid.replaceChildren(coreEl('div', 'core-empty', '读取核心状态失败：' + e.message));
  }
}

// 核心共用操作锁。切页和手动刷新均不能在写入中替换当前卡片。
function setCoreControlsBusy(busy) {
  if (busy) ++coresSeq;
  if (btnRefreshCores) btnRefreshCores.disabled = busy;
  if (coreGrid) coreGrid.querySelectorAll('button').forEach(control => {
    if (busy && !control.disabled) {
      control.disabled = true;
      control.dataset.coreLocked = '1';
    } else if (!busy && control.dataset.coreLocked) {
      control.disabled = false;
      delete control.dataset.coreLocked;
    }
  });
}

async function installCore(core, btn) {
  if (!core || !btn || btn.disabled) return;
  if (btn._confirming || loadCores._mutating || loadCores._confirming) return;
  btn._confirming = true;
  loadCores._confirming = true;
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
    loadCores._confirming = false;
  }
  if (!confirmed || btn.disabled) return;
  if (loadCores._mutating) return;
  loadCores._mutating = true;
  if (typeof setCoreControlsBusy === 'function') setCoreControlsBusy(true);
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = '⏳ 正在下载并校验...';
  let errMsg = '';
  let expired401 = false;
  try {
    const res = await fetch(location.pathname + 'install-core', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'name=' + encodeURIComponent(core.id)
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      expired401 = true;
    } else {
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok !== false && json && json.ok) showToast(json.message || '安装完成', 'success');
      else errMsg = (json && json.error) || ('安装失败（HTTP ' + res.status + '）');
    }
  } catch (e) {
    errMsg = '请求异常: ' + e.message;
  } finally {
    loadCores._mutating = false;
    if (typeof setCoreControlsBusy === 'function') setCoreControlsBusy(false);
    btn.disabled = false;
    btn.textContent = orig;
    await loadCores();
  }
  if (expired401) {
    if (typeof notifySessionExpired === 'function') notifySessionExpired();
    else alert('登录已过期，请刷新页面重新登录');
  } else if (errMsg) {
    if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '核心安装失败' });
    else alert(errMsg);
  }
}

async function uninstallCore(core, btn) {
  if (!core || !btn || btn.disabled) return;
  if (btn._confirming || loadCores._mutating || loadCores._confirming) return;
  btn._confirming = true;
  loadCores._confirming = true;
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
    loadCores._confirming = false;
  }
  if (!confirmed || btn.disabled) return;
  if (loadCores._mutating) return;
  loadCores._mutating = true;
  if (typeof setCoreControlsBusy === 'function') setCoreControlsBusy(true);
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = '⏳ 正在卸载...';
  let errMsg = '';
  let expired401 = false;
  try {
    const res = await fetch(location.pathname + 'uninstall-core', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'name=' + encodeURIComponent(core.id)
    });
    if (res.status === 401) {
      if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
      expired401 = true;
    } else {
      let json = null;
      try { json = await res.json(); } catch (_) { json = null; }
      if (res.ok !== false && json && json.ok) showToast(json.message || '已卸载', 'success');
      else errMsg = (json && json.error) || ('卸载失败（HTTP ' + res.status + '）');
    }
  } catch (e) {
    errMsg = '请求异常: ' + e.message;
  } finally {
    loadCores._mutating = false;
    if (typeof setCoreControlsBusy === 'function') setCoreControlsBusy(false);
    btn.disabled = false;
    btn.textContent = orig;
    await loadCores();
  }
  if (expired401) {
    if (typeof notifySessionExpired === 'function') notifySessionExpired();
    else alert('登录已过期，请刷新页面重新登录');
  } else if (errMsg) {
    if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '核心卸载失败' });
    else alert(errMsg);
  }
}

function gotoTarget(target) {
  const [tabId, subId] = String(target).split('/');
  const effective = switchTab(tabId, subId);
  if (typeof portalSessionExpired !== 'undefined' && portalSessionExpired) return;
  refreshPanel(tabId, effective);
}

document.querySelectorAll('.js-goto').forEach(btn => {
  btn.addEventListener('click', () => gotoTarget(btn.dataset.goto));
});
const btnRefreshCores = document.getElementById('btn-refresh-cores');
if (btnRefreshCores) btnRefreshCores.addEventListener('click', loadCores);

// 门户开着时改地址栏哈希、打开同页书签不会重新加载页面，只触发 hashchange；
// 旧实现没监听，地址栏写着 #cores，页面还停在原来的标签（2026-11-12 修）。
function routeFromHash() {
  const target = location.hash.substring(1) || 'connect';
  if (document.getElementById('pane-' + target.split('/')[0])) gotoTarget(target);
}
window.addEventListener('hashchange', routeFromHash);


// 凭据仅在接入页主动展开，离开该页即重新遮挡。复制时仍读取原始字段。
(function initCredentialMask() {
  const button = document.getElementById('sys-reveal');
  const pane = document.getElementById('pane-cluster');
  if (!button || !pane || !button.querySelector('span')) return;
  function reveal(open) {
    button.setAttribute('aria-pressed', String(open));
    button.querySelector('span').textContent = open ? '隐藏凭据' : '显示凭据';
    pane.querySelectorAll('.sys-secret').forEach(el => { el.hidden = !open; });
    pane.querySelectorAll('.sys-mask').forEach(el => { el.hidden = open; });
  }
  button.addEventListener('click', () => reveal(button.getAttribute('aria-pressed') !== 'true'));
  new MutationObserver(() => {
    if (!pane.classList.contains('active')) reveal(false);
  }).observe(pane, {attributes: true, attributeFilter: ['class']});
})();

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
    if (el && /检测中/.test(el.textContent || '')) {
      el.textContent = '检测失败（可点「重新检测」重试）';
      if (el.dataset) el.dataset.state = 'unknown';
    }
  });
}

async function checkVersions(force = false) {
  if (!coreVerDisplay || !portalVerDisplay) return;
  if (typeof doUpgrade === 'function' && doUpgrade._busy) return false;
  const seq = (checkVersions._seq = (checkVersions._seq || 0) + 1);
  try {
    const res = await fetch(location.pathname + 'check-version' + (force ? '?force=1' : ''), { credentials: 'same-origin' });
    if (seq !== checkVersions._seq || (typeof doUpgrade === 'function' && doUpgrade._busy)) return false;
    if (res.status === 401) { portalSessionExpired = true; markVersionsUnknown(); return false; }
    if (!res.ok) { markVersionsUnknown(); return false; }
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (seq !== checkVersions._seq || (typeof doUpgrade === 'function' && doUpgrade._busy)) return false;
    if (!json || typeof json !== 'object' || !json.ok) { markVersionsUnknown(); return false; }

    // 只设置展示状态，保留原版本文本和定制核心检测逻辑。
    const paint = (el, current, latest, changed, installed = true, partial = false) => {
      if (!el.dataset) return;
      el.dataset.state = !installed || current === '未安装' ? 'missing'
        : !current || current === '未知' || partial ? 'unknown'
        : changed ? 'new' : latest ? 'current' : 'unknown';
    };
    // 核心展示
    coreVerDisplay.textContent = fmtVer(json.core_current, json.core_latest, json.core_has_update, true);
    paint(coreVerDisplay, json.core_current, json.core_latest, json.core_has_update);
    if (btnUpdateCore) {
      btnUpdateCore.style.display = json.core_has_update ? 'inline-flex' : 'none';
      btnUpdateCore.onclick = () => doUpgrade('core');
    }

    // 面板展示
    portalVerDisplay.textContent = json.portal_update_status === 'unknown'
      ? json.portal_current + '（整包检测不完整，无法确认是否最新）'
      : fmtVer(json.portal_current, json.portal_latest, json.portal_has_update, true);
    paint(portalVerDisplay, json.portal_current, json.portal_latest, json.portal_has_update,
          true, json.portal_update_status === 'unknown');
    if (btnUpdatePortal) {
      btnUpdatePortal.style.display = json.portal_has_update ? 'inline-flex' : 'none';
      btnUpdatePortal.onclick = () => doUpgrade('portal');
    }

    // AmneziaWG 引擎展示
    if (awgVerDisplay) {
      awgVerDisplay.textContent = fmtVer(json.awg_current, json.awg_latest, json.awg_has_update, json.awg_installed);
      paint(awgVerDisplay, json.awg_current, json.awg_latest, json.awg_has_update, json.awg_installed);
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
  // 已发出的检查也失效，避免它在升级结束后覆盖这一轮的反馈。
  if (typeof checkVersions === 'function') checkVersions._seq = (checkVersions._seq || 0) + 1;
  const recheck = typeof btnRecheckUpdate === 'undefined' ? null : btnRecheckUpdate;
  if (recheck) recheck.disabled = true;
  let reloading = false;
  if (btn) { btn.disabled = true; btn.textContent = '升级中...'; }
  if (updateStatusMsg && updateStatusMsg.dataset) updateStatusMsg.dataset.tone = 'pending';
  if (updateStatusMsg) updateStatusMsg.textContent = '正在下载并应用更新，请稍候...';
  function showUpdateError(message) {
    if (!updateStatusMsg || !updateStatusMsg.dataset) {
      if (updateStatusMsg) updateStatusMsg.textContent = message;
      if (typeof showErrorDialog === 'function') showErrorDialog(message, { title: '升级失败' });
      else alert(message);
      return;
    }
    updateStatusMsg.dataset.tone = 'error';
    updateStatusMsg.textContent = message;
    updateStatusMsg.scrollIntoView?.({block:'nearest'});
  }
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
      showUpdateError(expMsg);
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
        if (!back) showUpdateError('面板长时间未恢复，请稍后手动刷新页面');
        else if (updateStatusMsg) updateStatusMsg.textContent = '面板已恢复，正在刷新...';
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
      if (target === 'portal' && [502, 503, 504].includes(res.status)) {
        showUpdateError('面板连接中断（HTTP ' + res.status + '），升级结果尚未确认。请等服务恢复后重新检测版本，避免重复升级。');
      } else {
        showUpdateError(errMsg);
      }
      if (btn) { btn.disabled = false; btn.textContent = '重试升级'; }
    }
  } catch (e) {
    const errMsg = '升级请求异常: ' + (e && e.message ? e.message : e);
    showUpdateError(errMsg);
    if (btn) { btn.disabled = false; btn.textContent = '重试升级'; }
  } finally {
    if (!reloading) doUpgrade._busy = false;
    if (!reloading && recheck) recheck.disabled = false;
    if (!reloading && updateStatusMsg && updateStatusMsg.dataset && updateStatusMsg.dataset.tone === 'pending') {
      delete updateStatusMsg.dataset.tone;
    }
  }
}

if (btnRecheckUpdate) {
  btnRecheckUpdate.addEventListener('click', async () => {
    if (btnRecheckUpdate.disabled) return;
    if (doUpgrade._busy) return;
    btnRecheckUpdate.disabled = true;
    if (updateStatusMsg && updateStatusMsg.dataset) delete updateStatusMsg.dataset.tone;
    if (updateStatusMsg) updateStatusMsg.textContent = '正在重新检测...';
    try {
      const task = checkVersions(true);
      const seq = checkVersions._seq;
      const ok = await task;
      if (doUpgrade._busy || checkVersions._seq !== seq) return;
      if (updateStatusMsg) updateStatusMsg.textContent = ok ? '检测完成（已主动刷新缓存）' : '检测失败，请检查网络；未把未知结果当成最新';
    } finally { btnRecheckUpdate.disabled = !!doUpgrade._busy; }
  });
}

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

// 只绘制已收到的速率样本。跳出本页、网络中断等造成的长间隔不能连成连续趋势。
const speedSamples = {rx: [], tx: []};
function drawSpeedTrace(direction, speed) {
  const line = document.getElementById(direction + '-trace');
  if (!line || !line.setAttribute) return;
  const samples = speedSamples[direction];
  const now = Date.now();
  const previous = samples[samples.length - 1];
  if (previous && (now < previous.at || now - previous.at > 6000)) samples.length = 0;
  if (!Number.isFinite(speed) || speed < 0) samples.length = 0;
  else samples.push({at: now, speed});
  if (samples.length > 24) samples.shift();
  const peak = Math.max(1, ...samples.map(point => point.speed));
  const points = samples.length < 2 ? '' : samples.map((point, i) => {
    const x = 2 + i * 140 / (samples.length - 1);
    const y = 38 - point.speed / peak * 35;
    return x.toFixed(1) + ',' + y.toFixed(1);
  }).join(' ');
  line.setAttribute('points', points);
}

function renderUserSpeed(label, direction, speed) {
  label.textContent = Number.isFinite(speed) && speed >= 0 ? fmtSpeed(speed) : '—';
  drawSpeedTrace(direction, speed);
}

// 使用页面已显示的配额，令进度条和本次累计读数一致。
function renderUsageProgress(cell, used) {
  const track = cell && cell.querySelector('[data-traffic-limit]');
  const limit = track && Number(track.dataset.trafficLimit);
  if (!Number.isFinite(limit) || limit <= 0 || !Number.isFinite(used) || used < 0) return;
  const pct = used >= limit ? 100 : Math.min(99, Math.floor(used * 100 / limit));
  const fill = track.querySelector('.traffic-fill');
  const label = cell.querySelector('.usage-percent');
  if (fill) {
    fill.style.width = pct + '%';
    fill.classList.toggle('danger', pct >= 90);
  }
  if (label) label.textContent = '(' + pct + '%)';
}

let nqStateGen = 0;
let nqFormDirty = false;
let nqMutating = false;
let trafficPollPending = false;
async function pollTrafficSpeed() {
  if (document.hidden || trafficPollPending || portalSessionExpired) return;
  trafficPollPending = true;
  const nqGenAtStart = (typeof nqStateGen === 'number') ? nqStateGen : 0;
  let deadline;
  let refreshed = false;
  try {
    const controller = new AbortController();
    deadline = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(location.pathname + 'traffic-speed', { credentials: 'same-origin', signal: controller.signal });
    if (res.status === 401) { portalSessionExpired = true; return; }
    if (!res.ok) return;
    let json = null;
    try { json = await res.json(); } catch (_) { json = null; }
    if (controller.signal.aborted || !json || typeof json !== 'object' || !json.ok) return;

    if (speedRxEl) renderUserSpeed(speedRxEl, 'rx', json.node_rx);
    if (speedTxEl) renderUserSpeed(speedTxEl, 'tx', json.node_tx);

    if (rxTagEl) rxTagEl.className = (json.node_rx > 1024) ? 'speed-badge active' : 'speed-badge';
    if (txTagEl) txTagEl.className = (json.node_tx > 1024) ? 'speed-badge active' : 'speed-badge';

    // 累计用量同样实时更新，避免只能刷新页面后看到新值。
    // 小数位与后端 format_bytes 相同（KB 一位、其余两位），刷新前后同一个数字写法不变。
    const usersMap = (json.users && typeof json.users === 'object' && !Array.isArray(json.users)) ? json.users : null;
    const fmtUsage = value => fmtUnits(value, ['B', 'KB', 'MB', 'GB', 'TB'], [0, 1, 2, 2, 2]);
    const totalUsage = document.getElementById('total-used-bytes');
    if (totalUsage) totalUsage.textContent = fmtUsage(json.total_used_bytes);
    if (typeof updateOverviewValue === 'function') updateOverviewValue('usage', fmtUsage(json.total_used_bytes));
    document.querySelectorAll('[data-user-usage]').forEach(el => {
      const uid = el.dataset.userUsage;
      const u = (usersMap && Object.prototype.hasOwnProperty.call(usersMap, uid)) ? usersMap[uid] : null;
      if (!u || typeof u !== 'object') return;
      // 首屏由服务端渲染的是 used_bytes，这里保持一致：
      // 计量未就绪时旧实现会把它换成「计量未就绪」，数字凭空消失。
      el.textContent = fmtUsage(u.used_bytes);
      if (el.closest) renderUsageProgress(el.closest('td'), u.used_bytes);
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
    refreshed = true;
  } catch (_) {
    // A failed poll keeps the last valid values on screen.
  } finally {
    clearTimeout(deadline);
    trafficPollPending = false;
    const status = document.getElementById('traffic-poll-status');
    if (status) {
      if (refreshed) status.dataset.lastUpdate = new Date().toLocaleTimeString();
      const last = status.dataset.lastUpdate;
      status.textContent = refreshed ? '更新于 ' + last :
        (portalSessionExpired ? '登录已过期' : '实时数据未刷新') + (last ? '，上次更新于 ' + last : '');
    }
  }
}

setInterval(() => { if (!document.hidden && !portalSessionExpired && panelVisible('users')) pollTrafficSpeed(); }, 2000);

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
    // 统一经安全二维码白名单清洗与隔离渲染（renderProtocolQr），孤立单测缺失辅助函数时保底拦截高危载体。
    const _qrFallback = '<p style="color:var(--muted);font-size:12px;margin:0;text-align:center">二维码生成失败，请复制代理链接导入。</p>';
    resPQr.innerHTML = (typeof renderProtocolQr === 'function')
      ? renderProtocolQr(data.qr, _qrFallback)
      : ((typeof data.qr === 'string' && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(data.qr.trim()) && !/<script/i.test(data.qr) && !/<foreignObject\b/i.test(data.qr) && !/\bon[a-z]+\s*=/i.test(data.qr) && !/javascript\s*:/i.test(data.qr)) ? data.qr : _qrFallback);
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
    if (loadProxyServices._mutating) return;
    loadProxyServices._mutating = true;
    const controls = Array.from(document.querySelectorAll('.btn-quick-proxy')).filter(b => !b.disabled);
    controls.forEach(b => { b.disabled = true; });
    const ptype = btn.dataset.ptype;
    const cPortEl = document.getElementById('custom-proxy-port');
    const customPort = cPortEl ? cPortEl.value.trim() : '';
    btn.disabled = true;
    const origText = btn.textContent;
    btn.textContent = '⚡ 正在生成...';
    let errMsg = '';
    let expired401 = false;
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
        expired401 = true;
      } else {
        const json = await res.json().catch(() => null);
        if (res.ok !== false && json && json.ok) {
          if (cPortEl) cPortEl.value = '';
          showProxyResult(json);
          await loadProxyServices();
        } else {
          errMsg = (json && json.error) || ('生成失败 (HTTP ' + res.status + ')');
        }
      }
    } catch (e) {
      errMsg = '生成异常: ' + (e && e.message ? e.message : e);
    } finally {
      loadProxyServices._mutating = false;
      controls.forEach(b => { b.disabled = false; });
      btn.disabled = false;
      btn.textContent = origText;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '创建入站代理失败' });
      else alert(errMsg);
    }
  });
});

if (btnInstallGost) {
  btnInstallGost.addEventListener('click', async () => {
    if (btnInstallGost.disabled) return;
    if (btnInstallGost._confirming || loadProxyServices._mutating) return;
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
    if (loadProxyServices._mutating) return;
    loadProxyServices._mutating = true;
    btnInstallGost.disabled = true;
    const origText = btnInstallGost.textContent;
    let installedOk = false;
    let okMsg = '';
    let errMsg = '';
    let expired401 = false;
    btnInstallGost.textContent = '⏳ 正在安装 GOST...';
    try {
      const res = await fetch(location.pathname + 'install-gost', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        expired401 = true;
      } else {
        const json = await res.json().catch(() => null);
        if (res.ok !== false && json && json.ok) {
          okMsg = json.message || 'GOST 安装成功！服务已就绪。';
          installedOk = await loadProxyServices();
        } else {
          errMsg = (json && json.error) || ('安装失败 (HTTP ' + res.status + ')，请检查服务器网络或日志');
        }
      }
    } catch (e) {
      errMsg = '安装请求异常: ' + (e && e.message ? e.message : e);
    } finally {
      loadProxyServices._mutating = false;
      btnInstallGost.disabled = false;
      if (!installedOk) btnInstallGost.textContent = origText;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (okMsg) {
      if (typeof showToast === 'function') showToast(okMsg, 'success');
      else alert(okMsg);
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: 'GOST 安装失败' });
      else alert(errMsg);
    }
  });
}

async function loadProxyServices() {
  if (!proxyTbody || (typeof portalSessionExpired !== 'undefined' && portalSessionExpired)) return false;
  const seq = (loadProxyServices._seq = (loadProxyServices._seq || 0) + 1);
  try {
    const res = await fetch(location.pathname + 'proxy-services', { credentials: 'same-origin' });
    if (seq !== loadProxyServices._seq) return false;
    if (res.status === 401) {
      portalSessionExpired = true;
      markStatusUnknown(gostBadge, '登录已过期');
      markLoadFailed(proxyTbody, '登录已过期，请刷新页面重新登录');
      return false;
    }
    if (!res.ok) {
      markStatusUnknown(gostBadge);
      markLoadFailed(proxyTbody, '代理服务列表加载失败（HTTP ' + res.status + '），请刷新页面重试');
      return false;
    }
    const json = await res.json();
    if (seq !== loadProxyServices._seq) return false;
    if (!json || !json.ok) {
      markStatusUnknown(gostBadge, json && json.error);
      markLoadFailed(proxyTbody, '代理服务列表加载失败（' + ((json && json.error) || '服务器返回失败') + '），请刷新页面重试');
      return false;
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
      proxyTbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:24px">暂无代理服务，请在上方选择协议创建。</td></tr>';
      return true;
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
        <td><details class="svc-password"><summary>查看密码</summary><code>${obEsc(safePass)}</code></details></td>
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
        if (loadProxyServices._mutating) return;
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
        if (loadProxyServices._mutating) return;
        loadProxyServices._mutating = true;
        btn.disabled = true;
        let errMsg = '';
        let expired401 = false;
        try {
          const res = await fetch(location.pathname + 'manage-proxy', {
            method: 'POST', credentials: 'same-origin',
            headers: {'Content-Type':'application/x-www-form-urlencoded'},
            body: 'action=delete&id=' + encodeURIComponent(btn.dataset.proxyDel)
          });
          if (res.status === 401) {
            if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
            expired401 = true;
          } else {
            const json = await res.json().catch(() => null);
            if (res.ok === false || !json || !json.ok) throw new Error((json && json.error) || ('删除代理失败 (HTTP ' + res.status + ')'));
            await loadProxyServices();
          }
        } catch (err) {
          errMsg = err.message || '删除代理请求失败';
        } finally { loadProxyServices._mutating = false; btn.disabled = false; }
        if (expired401) {
          if (typeof notifySessionExpired === 'function') notifySessionExpired();
          else alert('登录已过期，请刷新页面重新登录');
        } else if (errMsg) {
          if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '删除代理服务失败' });
          else alert(errMsg);
        }
      });
    });
    return true;
  } catch (_) {
    if (seq === loadProxyServices._seq) {
      markStatusUnknown(gostBadge);
      markLoadFailed(proxyTbody, '代理服务列表加载失败，请刷新页面重试');
    }
    return false;
  }
}

// proxyForm replaced with instant buttons

function closeUserModal() {
  if (typeof userModalSeq !== 'undefined') userModalSeq += 1;
  if (uModal && uModal.classList.contains('show')) {
    uModal.classList.remove('show');
    restoreModalFocus();
  }
}
// 详情异步载入，按键时重新读取可聚焦控件，避免 Tab 进入弹窗背后的删除表单。
document.addEventListener('keydown', e => {
  if (e.key !== 'Tab' || document.querySelector('#custom-confirm-modal.show') || document.querySelector('#custom-error-modal.show')) return;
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
// Esc 关闭专属连接 / 代理详情弹窗（2026-11-06 加）：确认框与错误框开着时它们自己的 Esc 处理优先，这里不抢。
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || document.querySelector('#custom-confirm-modal.show') || document.querySelector('#custom-error-modal.show')) return;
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

// 同步更新用户列表对应 tr 行的专属节点名徽标、dataset.search 并触发一次本地筛选重绘。
function syncUserTableNodeNameRow(uid, nodeName, triggerBtn) {
  const cleanUid = typeof uid === 'string' ? uid : '';
  const cleanName = typeof nodeName === 'string' ? nodeName.trim() : '';
  let row = (triggerBtn && typeof triggerBtn.closest === 'function')
    ? triggerBtn.closest('tr[data-user-row]')
    : null;
  if (!row && typeof document !== 'undefined' && typeof document.getElementById === 'function') {
    const tbody = document.getElementById('user-tbody');
    if (tbody && typeof tbody.querySelectorAll === 'function') {
      const rows = Array.from(tbody.querySelectorAll('tr[data-user-row]'));
      row = rows.find(r => {
        const b = r && typeof r.querySelector === 'function' ? r.querySelector('.btn-user-connect') : null;
        if (b && b.dataset && b.dataset.uid === cleanUid) return true;
        const st = r && typeof r.querySelector === 'function' ? r.querySelector('.identity strong') : null;
        return !!(st && st.textContent === cleanUid);
      }) || null;
    }
  }
  if (!row) return false;
  const identity = typeof row.querySelector === 'function' ? row.querySelector('.identity') : null;
  let noteText = '-';
  if (identity) {
    const notes = typeof identity.querySelectorAll === 'function'
      ? Array.from(identity.querySelectorAll('.uid-note'))
      : [];
    let badgeEl = notes.find(el =>
      (el.dataset && el.dataset.userNodeNameBadge === '1')
      || String(el.title || '').startsWith('专属节点名:')
      || String(el.textContent || '').startsWith('节点名:')
    ) || null;
    const primaryNote = notes.find(el => el !== badgeEl) || null;
    if (primaryNote && typeof primaryNote.textContent === 'string' && primaryNote.textContent.trim()) {
      noteText = primaryNote.textContent.trim();
    }
    if (cleanName) {
      if (!badgeEl && typeof document !== 'undefined' && typeof document.createElement === 'function') {
        badgeEl = document.createElement('div');
        badgeEl.className = 'uid-note';
        if (badgeEl.style) badgeEl.style.color = 'var(--accent)';
        if (typeof identity.appendChild === 'function') identity.appendChild(badgeEl);
      }
      if (badgeEl) {
        badgeEl.textContent = '节点名: ' + cleanName;
        badgeEl.title = '专属节点名: ' + cleanName;
        if (badgeEl.dataset) badgeEl.dataset.userNodeNameBadge = '1';
      }
    } else if (badgeEl && typeof badgeEl.remove === 'function') {
      badgeEl.remove();
    }
  }
  const strongEl = identity && typeof identity.querySelector === 'function' ? identity.querySelector('strong') : null;
  const uidText = (strongEl && strongEl.textContent) ? strongEl.textContent : cleanUid;
  if (row.dataset) {
    row.dataset.search = (uidText + ' ' + noteText + (cleanName ? (' ' + cleanName) : '')).toLowerCase();
  }
  if (typeof rerenderUserTable === 'function') rerenderUserTable();
  return true;
}

document.querySelectorAll('.btn-user-connect').forEach(btn => {
  const openUserModal = async () => {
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
        throw new Error('登录已过期，请刷新页面重新登录');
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
              <div class="share-caption">${obEsc(x.label || '备用协议')} 直链（UDP 不通时使用）</div>
              <textarea id="um-extra-${i}" class="link" aria-label="${obEsc(x.label || '备用协议')} 直链" style="height:74px" readonly>${obEsc(x.uri)}</textarea>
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
      const userNodeName = typeof json.node_name === 'string' ? json.node_name : '';
      const nodeDefaultName = typeof json.node_default_name === 'string' ? json.node_default_name : '';
      const effectiveNodeName = typeof json.effective_node_name === 'string' && json.effective_node_name
        ? json.effective_node_name
        : (userNodeName || nodeDefaultName || ('Hy2-' + uid));
      const userNodeHint = nodeDefaultName
        ? ('当前生效：' + effectiveNodeName + '（留空将沿用节点名称：' + nodeDefaultName + '）')
        : ('当前生效：' + effectiveNodeName + '（留空将使用默认名称：Hy2-' + uid + '）');
      
      const _umQrFallback = '<p style="color:var(--muted)">二维码生成失败（服务器可能未安装 qrencode），请复制节点直链导入</p>';
      const _umQrHtml = (typeof renderProtocolQr === 'function')
        ? renderProtocolQr(json.qr_svg, _umQrFallback)
        : ((typeof json.qr_svg === 'string' && json.qr_svg.includes('<svg') && /^(?:(?:<\?xml[\s\S]*?\?>|<!--[\s\S]*?-->)\s*)*<svg\b/i.test(json.qr_svg.trim()) && !/<script/i.test(json.qr_svg) && !/<foreignObject\b/i.test(json.qr_svg) && !/\bon[a-z]+\s*=/i.test(json.qr_svg) && !/javascript\s*:/i.test(json.qr_svg)) ? json.qr_svg : _umQrFallback);

      uModalBody.innerHTML = `${userStatusBanner(json.status_text)}
        <div class="user-meta-bar">
          <span>📅 到期: <b>${obEsc(expireText)}</b></span>
          <span>📊 流量: <b>${obEsc(trafficText)}</b></span>
          <span>📱 IP限制: <b>${obEsc(ipText)}</b></span>
        </div>
        
        <div class="user-share-panel">
          <div style="font-size:12px;font-weight:700;color:var(--accent);margin-bottom:6px">个人订阅页（可发给该用户）</div>
          <div class="input-with-action">
            <input type="text" id="um-share-url" aria-label="专属连接页面链接" value="${obEsc(shareUrl)}" readonly style="font-size:12px;height:38px">
            <button class="button primary" style="padding:0 12px;height:38px;font-size:12px" type="button" data-modal-copy="um-share-url">复制页面链接</button>
            <a class="button" style="padding:0 12px;height:38px;font-size:12px" href="${obEsc(shareUrl)}" target="_blank" rel="noopener noreferrer">打开页面 ↗</a>
          </div>
        </div>

        <div class="user-share-panel">
          <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:6px">专属订阅节点名称（支持中文与 HK\\香港 等分组前缀）</div>
          <div class="input-with-action">
            <input type="text" id="um-node-name" aria-label="该用户专属订阅节点名称" value="${obEsc(userNodeName)}" placeholder="留空沿用节点名称，例如：HK\\香港 或 JP\\日本" maxlength="64" autocomplete="off" spellcheck="false" style="font-size:12px;height:38px">
            <button class="button primary" id="um-save-node-name" style="padding:0 12px;height:38px;font-size:12px" type="button">保存名称</button>
            <button class="button" id="um-reset-node-name" style="padding:0 12px;height:38px;font-size:12px" type="button">恢复默认</button>
          </div>
          <div id="um-node-name-hint" style="font-size:11px;color:var(--muted);margin-top:6px">${obEsc(userNodeHint)}</div>
        </div>

        <div class="user-connect-grid">
          <div class="modal-qr-panel">
            <div style="font-size:12px;font-weight:700;color:var(--ink);margin-bottom:8px">专属二维码扫码导入</div>
            <div class="qr-frame" style="margin:0 auto;max-width:210px;padding:8px">${_umQrHtml}</div>
            <div style="font-size:11px;color:var(--muted);margin-top:8px">Shadowrocket / v2rayNG / Nekobox</div>
          </div>
          <div class="user-share-methods">
            <div>
              <div class="share-caption">Hysteria 2 直链</div>
              <textarea id="um-uri" class="link" aria-label="Hy2 节点直链" style="height:74px" readonly>${obEsc(json.uri)}</textarea>
              <div style="margin-top:6px;display:flex;gap:8px">
                <button class="button primary" style="padding:6px 14px;font-size:11px" type="button" data-modal-copy="um-uri">复制直链</button>
              </div>
            </div>
            ${extraLinksHtml}
            <div>
              <div class="share-caption">Clash / Mihomo 订阅链接</div>
              <div class="input-with-action">
                <input type="text" id="um-clash-sub" aria-label="Clash 订阅链接" value="${obEsc(location.origin + '/' + token + '/u/' + encodeURIComponent(uid) + '/clash.yaml?k=' + encKey)}" readonly class="share-input">
                <button class="button primary" type="button" data-modal-copy="um-clash-sub">复制订阅</button>
                <a class="button" href="${obEsc('/' + token + '/u/' + encodeURIComponent(uid) + '/clash.yaml?k=' + encKey)}" download="clash-${obEsc(uid)}.yaml">下载 ↓</a>
              </div>
              <details style="margin-top:6px">
                <summary class="share-details">查看/复制配置文本</summary>
                <textarea id="um-clash" class="link" aria-label="Clash 配置文本" style="height:120px;margin-top:6px" readonly>${obEsc(json.clash)}</textarea>
                <div style="margin-top:4px"><button class="button" type="button" data-modal-copy="um-clash">复制文本</button></div>
              </details>
            </div>
            <div>
              <div class="share-caption">Sing-box 订阅链接</div>
              <div class="input-with-action">
                <input type="text" id="um-sing-sub" aria-label="Sing-box 订阅链接" value="${obEsc(location.origin + singSubPath)}" readonly class="share-input">
                <button class="button primary" type="button" data-modal-copy="um-sing-sub">复制订阅</button>
                <a class="button" href="${obEsc(singSubPath)}" download="sing-box-${obEsc(uid)}.json">下载 ↓</a>
              </div>
              <details style="margin-top:6px">
                <summary class="share-details">查看/复制配置文本</summary>
                <textarea id="um-sing" class="link" aria-label="Sing-box 配置文本" style="height:120px;margin-top:6px" readonly>${obEsc(json.sing_box)}</textarea>
                <div style="margin-top:4px"><button class="button" type="button" data-modal-copy="um-sing">复制文本</button></div>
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

      const _getById = (id) => (typeof document !== 'undefined' && typeof document.getElementById === 'function')
        ? document.getElementById(id)
        : null;
      const umNodeInput = _getById('um-node-name');
      const umNodeSave = _getById('um-save-node-name');
      const umNodeReset = _getById('um-reset-node-name');
      const umNodeHint = _getById('um-node-name-hint');
      if (umNodeInput && umNodeSave && umNodeReset) {
        let umNodeBusy = false;
        const submitUserNodeName = async (nextName) => {
          if (umNodeBusy) return;
          umNodeBusy = true;
          umNodeSave.disabled = true;
          umNodeReset.disabled = true;
          if (umNodeHint) umNodeHint.textContent = '正在保存专属节点名称...';
          try {
            const resp = await fetch('/' + token + '/user-node-name', {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ user_id: uid, node_name: nextName }),
            });
            const data = await resp.json().catch(() => null);
            if (mySeq !== userModalSeq) return;
            if (resp.status === 401) {
              if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
              if (umNodeHint) umNodeHint.textContent = '登录已过期，请刷新页面重新登录';
              if (typeof notifySessionExpired === 'function') notifySessionExpired();
              umNodeSave.disabled = false;
              umNodeReset.disabled = false;
              umNodeBusy = false;
              return;
            }
            if (!resp.ok || !data || !data.ok) {
              throw new Error((data && data.error) || ('保存失败 (HTTP ' + resp.status + ')'));
            }
            syncUserTableNodeNameRow(uid, typeof data.node_name === 'string' ? data.node_name : '', btn);
            if (typeof showToast === 'function') {
              showToast(data.node_name ? ('已更新专属节点名：' + data.node_name) : '已恢复默认节点名称', 'success');
            }
            await openUserModal();
          } catch (err) {
            if (mySeq !== userModalSeq) return;
            if (umNodeHint) umNodeHint.textContent = '保存失败：' + (err && err.message ? err.message : '未知错误');
            if (typeof showToast === 'function') {
              showToast(err && err.message ? err.message : '保存失败', 'error');
            }
            umNodeSave.disabled = false;
            umNodeReset.disabled = false;
            umNodeBusy = false;
          }
        };
        umNodeSave.addEventListener('click', () => submitUserNodeName(umNodeInput.value));
        umNodeReset.addEventListener('click', () => submitUserNodeName(''));
        umNodeInput.addEventListener('keydown', (e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            submitUserNodeName(umNodeInput.value);
          }
        });
      }
      
    } catch (err) {
      if (mySeq !== userModalSeq) return;
      uModalBody.innerHTML = `<div style="text-align:center;padding:24px;color:var(--danger)">加载失败: ${obEsc(err.message)}</div>`;
    }
  };
  btn.addEventListener('click', openUserModal);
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
      return { ok: false, error: '登录已过期，请刷新页面重新登录', _sessionExpired: true };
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
      let errMsg = '';
      let expired401 = false;
      try {
        const json = await awgPost('manage-amneziawg', { action: 'peer_del', name: n });
        if (json && json._sessionExpired) { expired401 = true; }
        else if (json && json.ok) { showToast('已删除客户端 ' + n, 'success'); await loadAwgState(); }
        else { errMsg = (json && json.error) || '删除失败'; }
      } catch (err) {
        errMsg = (err && err.message) ? err.message : String(err);
      } finally { globalThis._awgMutating = false; b.disabled = false; }
      if (expired401) { if (typeof notifySessionExpired === 'function') notifySessionExpired(); else alert('登录已过期，请刷新页面重新登录'); }
      else if (errMsg) { if (typeof showErrorDialog === 'function') showErrorDialog('删除失败: ' + errMsg, { title: '删除 AWG 客户端失败' }); else alert('删除失败: ' + errMsg); }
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
    if (btnDoInstallAwg._confirming || globalThis._awgMutating) return;
    const line = awgLineSelect ? awgLineSelect.value : '3';
    const endpoint = awgEndpointInput ? awgEndpointInput.value.trim() : '';
    if (!endpoint) {
      if (typeof showErrorDialog === 'function') showErrorDialog('请填写客户端连接地址（域名或公网 IP）', { title: '参数未填写' });
      else alert('请填写客户端连接地址（域名或公网 IP）');
      return;
    }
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
    if (globalThis._awgMutating) return;
    globalThis._awgMutating = true;
    btnDoInstallAwg.disabled = true;
    const orig = btnDoInstallAwg.textContent;
    btnDoInstallAwg.textContent = '⏳ 安装中，请稍候...';
    let errMsg = '';
    let expired401 = false;
    try {
      const json = await awgPost('install-amneziawg', { line: line, endpoint: endpoint });
      if (json && json._sessionExpired) { expired401 = true; }
      else if (json && json.ok) { showToast(json.message || '安装完成', 'success'); await loadAwgState(); }
      else { errMsg = (json && json.error) || '安装失败'; }
    } catch (err) {
      errMsg = '安装失败: ' + (err && err.message ? err.message : err);
    } finally {
      globalThis._awgMutating = false;
      btnDoInstallAwg.disabled = false;
      btnDoInstallAwg.textContent = orig;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '安装 AmneziaWG 失败' });
      else alert(errMsg);
    }
  });
}

if (btnAddAwgPeer) {
  btnAddAwgPeer.addEventListener('click', async () => {
    if (btnAddAwgPeer.disabled) return;
    if (globalThis._awgMutating) return;
    const name = awgPeerName ? awgPeerName.value.trim() : '';
    const endpoint = (awgPeerEndpoint && awgPeerEndpoint.value.trim()) || awgCurrentEndpoint;
    if (!name) {
      if (typeof showErrorDialog === 'function') showErrorDialog('请填写客户端名称', { title: '参数未填写' });
      else alert('请填写客户端名称');
      return;
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(name)) {
      const badNameMsg = '名称须以字母或数字开头，仅允许字母、数字、点、下划线、连字符，且不超过 32 字符';
      if (typeof showErrorDialog === 'function') showErrorDialog(badNameMsg, { title: '名称格式不正确' });
      else alert(badNameMsg);
      return;
    }
    if (!endpoint) {
      if (typeof showErrorDialog === 'function') showErrorDialog('请填写连接地址', { title: '参数未填写' });
      else alert('请填写连接地址');
      return;
    }
    // Open the tab synchronously in the click gesture; browsers block window.open
    // after an await because it no longer has transient user activation.
    const confTab = window.open('about:blank', '_blank');
    try { if (confTab) confTab.opener = null; } catch (_) {}
    globalThis._awgMutating = true;
    btnAddAwgPeer.disabled = true;
    let errMsg = '';
    let expired401 = false;
    try {
      const json = await awgPost('manage-amneziawg', { action: 'peer_add', name: name, endpoint: endpoint });
      if (json && json._sessionExpired) {
        if (confTab && !confTab.closed) confTab.close();
        expired401 = true;
      } else if (json && json.ok) {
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
        errMsg = (json && json.error) || '新增失败';
      }
    } catch (e) {
      if (confTab && !confTab.closed) confTab.close();
      errMsg = '新增失败: ' + (e && e.message ? e.message : e);
    } finally {
      globalThis._awgMutating = false;
      btnAddAwgPeer.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '新增 AWG 客户端失败' });
      else alert(errMsg);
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
    let errMsg = '';
    let expired401 = false;
    try {
      const json = await awgPost('manage-amneziawg', { action: 'set_line', line: target });
      if (json && json._sessionExpired) { expired401 = true; }
      else if (json && json.ok) { showToast(json.message || '已切换协议线', 'success'); await loadAwgState(); }
      else { errMsg = (json && json.error) || '切换失败'; }
    } catch (err) {
      errMsg = '切换失败: ' + (err && err.message ? err.message : err);
    } finally {
      globalThis._awgMutating = false;
      btnSwitchAwgLine.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '切换 AWG 协议线失败' });
      else alert(errMsg);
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
    let errMsg = '';
    let expired401 = false;
    try {
      const json = await awgPost('manage-amneziawg', { action: 'update' });
      if (json && json._sessionExpired) { expired401 = true; }
      else if (json && json.ok) { showToast(json.message || '更新完成', 'success'); await loadAwgState(); }
      else { errMsg = (json && json.error) || '更新失败'; }
    } catch (err) {
      errMsg = '更新失败: ' + (err && err.message ? err.message : err);
    } finally {
      globalThis._awgMutating = false;
      btnUpdateAwg.disabled = false;
    }
    if (expired401) {
      if (typeof notifySessionExpired === 'function') notifySessionExpired();
      else alert('登录已过期，请刷新页面重新登录');
    } else if (errMsg) {
      if (typeof showErrorDialog === 'function') showErrorDialog(errMsg, { title: '更新 AmneziaWG 失败' });
      else alert(errMsg);
    }
  });
}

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
    nqEls.toggleLabel.textContent = nqSettingsOpen ? '收起设置' : '修改设置';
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

  if (typeof updateOverviewValue === 'function') {
    if (tripped) updateOverviewValue('limit','已熔断','bad');
    else if (q.enabled === false) updateOverviewValue('limit','未启用','quiet');
    else if (enabled && limitBytes > 0 && Number.isFinite(limitBytes) && typeof q.percent === 'number' && Number.isFinite(q.percent) && q.percent >= 0)
      updateOverviewValue('limit',pctText,level === 'warn' ? 'warn' : '');
    else updateOverviewValue('limit','未知','quiet');
  }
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
  const markUnknown = () => {
    if (typeof updateOverviewValue === 'function') updateOverviewValue('limit', '未知', 'quiet');
  };
  if (portalSessionExpired) {
    markUnknown();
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
      markUnknown();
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
    markUnknown();
    return { ok: false, error: (json && json.error) || ('获取状态失败（HTTP ' + res.status + '）') };
  } catch (e) {
    if (!nqMutating && reqGen === nqStateGen) markUnknown();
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

// 超额横幅全站可见，首次显示时同步一次完整配置。之后的流量轮询只更新摘要。
let quotaStarted = false;
function refreshVisiblePanel() {
  if (document.hidden || portalSessionExpired) return;
  if (!quotaStarted) {
    quotaStarted = true;
    loadNodeQuota(true);
  }
  const pane = Array.from(document.querySelectorAll('.tab-pane')).find(p => p.classList.contains('active'));
  if (!pane) return;
  const sub = Array.from(pane.querySelectorAll('.subtab-btn')).find(b => b.classList.contains('active'));
  refreshPanel(pane.id.slice(5), sub?.dataset.subtab);
}
document.addEventListener('visibilitychange', refreshVisiblePanel);
refreshVisiblePanel();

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

// 概览复用已有的证书与限额结果，不额外轮询。
function updateOverviewValue(key, value, tone = '') {
  const field = document.getElementById('fact-' + key);
  if (!field) return;
  field.textContent = value;
  if (field.dataset) field.dataset.tone = tone;
}

// 快速查找只索引导航，不把配置、用户、密钥或订阅内容放进搜索记录。
(function initJumpPanel() {
  const trigger = document.querySelector('.jump-trigger');
  if (!trigger) return;
  if (/Mac|iPhone|iPad/.test(navigator.platform || '')) trigger.querySelector('kbd').textContent = '⌘ K';
  const panel = document.getElementById('jump-panel');
  const input = document.getElementById('jump-query');
  const list = document.getElementById('jump-list');
  const empty = panel.querySelector('.jump-zero');
  const qrPanel = document.getElementById('qr-view');
  const zoom = document.querySelector('.zoom-qr');
  const privacy = document.querySelector('.privacy-toggle');
  if (!panel.showModal) {
    trigger.hidden = true;
    zoom.hidden = true;
    return;
  }
  [panel, qrPanel].forEach(dialog => {
    dialog.querySelector('[data-dismiss]').addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', e => {
      if (e.target !== dialog) return;
      const box = dialog.getBoundingClientRect();
      if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom) dialog.close();
    });
  });
  const frame = document.querySelector('#connect-methods .qr-frame');
  function showQr() {
    if (privacy.getAttribute('aria-pressed') === 'true' || qrPanel.open) return;
    const source = frame.querySelector('img');
    if (!source) return;
    const image = document.createElement('img');
    image.src = source.src;
    image.alt = '节点二维码大图';
    qrPanel.querySelector('.qr-frame').replaceChildren(image);
    qrPanel.showModal();
  }
  zoom.addEventListener('click', showQr);
  frame.addEventListener('click', showQr);
  qrPanel.addEventListener('close', () => qrPanel.querySelector('.qr-frame').replaceChildren());
  privacy.addEventListener('click', () => {
    zoom.disabled = privacy.getAttribute('aria-pressed') === 'true';
    if (zoom.disabled && qrPanel.open) qrPanel.close();
  });

  const terms = {
    connect:'导入 链接 扫码 二维码 订阅 直链 clash mihomo uri hy2 节点名称 节点名 名称 改名 重命名',
    users:'账号 流量 限额 到期 用量 quota 熔断 总流量 节点限额 硬熔断',
    ingress:'代理 入站 gost http socks', warp:'分流 cloudflare', outbound:'路由 出站 规则', awg:'amneziawg',
    'reality-node':'vless reality xray', vmess:'vmess ws tls xray', vlessenc:'vless encryption xray',
    xhttp:'vless xhttp xhttp2 http2 http3 h2 h3 quic cdn splithttp xray',
    anytls:'anytls sing-box tls tcp', tuic:'tuic v5 sing-box quic udp',
    cert:'域名 证书 tls acme', bbr:'加速 tcp', cores:'内核 xray sing-box 安装', cluster:'集群 teyir api key',
    configs:'检测 升级 更新 系统 版本 配置 下载 yaml json'
  };
  const pages = [];
  document.querySelectorAll('.tab-btn').forEach(tab => {
    const id = tab.dataset.tab;
    const subpages = document.getElementById('pane-' + id).querySelectorAll('.subtab-btn');
    const glyph = tab.querySelector('svg');
    const add = (label, sub) => {
      const key = sub || id;
      const path = sub ? id + '/' + sub : id;
      pages.push({ label, glyph, path, parent:sub ? tab.title : '',
        text:[label, tab.title, path, terms[key] || ''].join(' ').toLowerCase() });
    };
    if (!subpages.length) add(tab.title);
    else subpages.forEach(sub => add(sub.textContent.trim(), sub.dataset.subtab));
  });
  let results = [], current = -1;
  function select(index) {
    if (current >= 0 && list.children[current]) list.children[current].setAttribute('aria-selected','false');
    current = results.length ? (index + results.length) % results.length : -1;
    if (current < 0) { input.removeAttribute('aria-activedescendant'); return; }
    const entry = list.children[current];
    entry.setAttribute('aria-selected','true');
    input.setAttribute('aria-activedescendant',entry.id);
    entry.scrollIntoView({block:'nearest'});
  }
  function go(index) {
    const item = results[index];
    if (!item) return;
    panel.close();
    gotoTarget(item.path);
    document.getElementById('portal-content').focus({preventScroll:true});
  }
  function filter() {
    const words = input.value.trim().toLowerCase().split(/\s+/);
    results = pages.filter(entry => words.every(word => entry.text.includes(word)));
    list.replaceChildren();
    current = -1;
    for (const [i, item] of results.entries()) {
      const row = document.createElement('div');
      row.id = 'jump-item-' + i;
      row.setAttribute('role','option');
      row.setAttribute('aria-selected','false');
      if (item.glyph) row.appendChild(item.glyph.cloneNode(true));
      const label = document.createElement('span');
      label.textContent = item.label;
      const group = document.createElement('small');
      group.textContent = item.parent;
      row.append(label, group);
      row.addEventListener('click', () => go(i));
      list.appendChild(row);
    }
    empty.hidden = results.length > 0;
    list.hidden = !results.length;
    list.scrollTop = 0;
    select(0);
  }
  function openJump() {
    if (panel.open || qrPanel.open || document.querySelector('.modal-backdrop.show, .drawer-open')) return;
    input.value = '';
    panel.showModal();
    filter();
    input.focus();
  }
  trigger.addEventListener('click', openJump);
  input.addEventListener('input', filter);
  input.addEventListener('keydown', event => {
    if (event.isComposing) return;
    if (event.key === 'Escape') { event.preventDefault(); panel.close(); return; }
    if (event.key === 'Enter') { event.preventDefault(); go(current); }
    if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
      event.preventDefault();
      select(current + (event.key === 'ArrowUp' ? -1 : 1));
    }
  });
  document.addEventListener('keydown', event => {
    if (!event.defaultPrevented && !event.isComposing && !event.altKey && !event.shiftKey &&
        (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (panel.open) panel.close(); else openJump();
    }
  });
})();

// ==================== 自定义订阅节点名称（节点级默认） ====================
(() => {
  const input = document.getElementById('node-name-input');
  const btnSave = document.getElementById('btn-save-node-name');
  const btnReset = document.getElementById('btn-reset-node-name');
  const badge = document.getElementById('node-name-effective');
  if (!input || !btnSave || !btnReset) return;
  let nodeNameBusy = false;
  const saveNodeName = async (nextName) => {
    if (nodeNameBusy) return;
    nodeNameBusy = true;
    btnSave.disabled = true;
    btnReset.disabled = true;
    try {
      const res = await fetch(location.pathname + 'node-name', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_name: nextName }),
      });
      const json = await res.json().catch(() => null);
      if (res.status === 401) {
        if (typeof portalSessionExpired !== 'undefined') portalSessionExpired = true;
        if (typeof notifySessionExpired === 'function') notifySessionExpired();
        return;
      }
      if (!res.ok || !json || !json.ok) {
        throw new Error((json && json.error) || ('保存失败 (HTTP ' + res.status + ')'));
      }
      input.value = typeof json.node_name === 'string' ? json.node_name : '';
      if (badge && typeof json.effective_name === 'string' && json.effective_name) {
        badge.textContent = json.effective_name;
      }
      const hy2Field = document.getElementById('hy2-link');
      if (hy2Field && typeof json.uri === 'string') hy2Field.value = json.uri;
      const clashField = document.getElementById('clash-config');
      if (clashField && typeof json.clash === 'string') clashField.value = json.clash;
      const singField = document.getElementById('sing-config');
      if (singField && typeof json.sing_box === 'string') singField.value = json.sing_box;
      const qrImg = document.querySelector('#pane-connect .qr-frame img');
      if (qrImg) qrImg.src = 'qr.svg?t=' + Date.now();
      if (typeof showToast === 'function') {
        showToast(json.node_name ? ('订阅节点名称已更新：' + json.node_name) : '已恢复默认节点名称', 'success');
      }
    } catch (err) {
      if (typeof showToast === 'function') {
        showToast(err && err.message ? err.message : '保存节点名称失败', 'error');
      }
    } finally {
      btnSave.disabled = false;
      btnReset.disabled = false;
      nodeNameBusy = false;
    }
  };
  btnSave.addEventListener('click', () => saveNodeName(input.value));
  btnReset.addEventListener('click', () => saveNodeName(''));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveNodeName(input.value);
    }
  });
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
(function () {
  const trigger = document.getElementById('client-privacy');
  if (!trigger) return;
  const links = document.getElementById('client-links');
  trigger.addEventListener('click', () => {
    const hide = trigger.getAttribute('aria-pressed') !== 'true';
    links.classList.toggle('credentials-hidden', hide);
    trigger.setAttribute('aria-pressed', String(hide));
    trigger.querySelector('span').textContent = hide ? '显示凭据' : '隐藏凭据';
    if (hide) links.querySelectorAll('details[open]').forEach(item => { item.open = false; });
  });
})();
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
        if (button.dataset) button.dataset.feedback = 'done';
      } else if (field.closest && field.closest('.credentials-hidden')) {
        delete button.dataset.feedback;
        button.textContent = '请显示后手动复制';
      } else {
        if (field.select) { field.focus(); field.select(); }
        button.textContent = '已选中，请按 Ctrl+C';
      }
      clearTimeout(button._restoreTimer);
      button._restoreTimer = setTimeout(() => { delete button.dataset.feedback; button.textContent = orig; }, copied ? 1800 : 4000);
    } finally {
      button.dataset.copyBusy = '';
    }
  });
});
"""


# 管理页视图只处理展示。动态值由 portal.py 明确传入，各区块都不访问服务和用户存储。
# 字段名以 _attr 结尾的参数已经按 HTML 属性转义；代码框、按钮和表格行是预渲染片段。
def admin_header(version, user_count, token_attr):
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>HY2 · 节点与集群中心</title><style>{STYLE}</style></head><body class="console">
<aside class="sidebar" id="portal-sidebar" aria-label="控制中心导航">
  <div class="wordmark">{PORTAL_MARK}<span>Hysteria <b>2</b></span>
    <button type="button" class="icon-button drawer-close" aria-label="关闭导航">{portal_icon("close")}</button>
  </div>
  <nav class="tab-bar" aria-label="主菜单">
    <div class="nav-label">工作台</div>
    <button class="tab-btn active" data-tab="connect" type="button" aria-current="page" title="节点导入">节点导入{portal_icon("connect")}</button>
    <button class="tab-btn" data-tab="users" type="button" title="用户管理">用户管理{portal_icon("users")}<span class="nav-count">{user_count}</span></button>
    <div class="nav-label">网络服务</div>
    <button class="tab-btn" data-tab="proxies" type="button" title="扩展服务">扩展服务{portal_icon("proxies")}</button>
    <button class="tab-btn" data-tab="reality" type="button" title="备用通道与网络">备用通道与网络{portal_icon("reality")}</button>
    <button class="tab-btn" data-tab="cores" type="button" title="核心管理">核心管理{portal_icon("cores")}</button>
    <div class="nav-label">系统管理</div>
    <button class="tab-btn" data-tab="cluster" type="button" title="接入控制台 / API">接入控制台 / API{portal_icon("cluster")}</button>
    <button class="tab-btn" data-tab="configs" type="button" title="系统与版本">系统与版本{portal_icon("configs")}</button>
  </nav>
  <div class="sidebar-end">
    <svg class="sidebar-terrain" viewBox="0 0 260 148" fill="none" aria-hidden="true">
      <path d="M0 98 40 72l21 8 26-14 10 2 39-36 28 29 16-7 32 34 13-5 35 12v53H0z" fill="#34579c" opacity=".24"/>
      <path d="M0 99 40 72l21 8 26-14 10 2 39-36 28 29 16-7 32 34 13-5 35 12M59 102l38-34 29-8 10-28 16 51 28-29 30 45" stroke="#7aa9f7" stroke-opacity=".26"/>
      <path d="M0 73 31 84 39 82 72 99 100 97 143 113 190 81 217 77 235 52 260 46V148H0z" fill="#11254b"/>
      <path d="m0 100 59-5 48 28 43-11 16 1 87-26 7 4v57H0z" fill="#101f42"/>
      <path d="M0 60Q91-7 136 32T260 46" stroke="#76bcff" stroke-dasharray="2 5" stroke-opacity=".38"/>
      <circle cx="136" cy="32" r="8" fill="#6acfff" fill-opacity=".19"/><circle cx="136" cy="32" r="2.6" fill="#a3edff"/>
    </svg>
    <button class="version-note js-goto" type="button" data-goto="configs" title="查看系统与版本">{portal_icon("cube")}<span>面板版本</span><strong>v{version}</strong></button>
  </div>
</aside>
<div class="drawer-shade" hidden></div>
<div class="workspace">
  <header class="command-bar">
    <button class="icon-button nav-toggle" type="button" aria-controls="portal-sidebar" aria-label="切换导航" aria-expanded="true">{portal_icon("menu")}</button>
    <div class="crumbs"><span>控制中心</span>{portal_icon("next")}<strong id="view-name">节点导入</strong></div>
    <div class="account-tools">
      <button class="jump-trigger" type="button" aria-label="快速查找页面" aria-haspopup="dialog" aria-controls="jump-panel">
        {portal_icon('search')}<span>快速查找</span><kbd>Ctrl K</kbd>
      </button>
      {PORTAL_THEME_BUTTON}
      <div class="admin-identity"><span class="avatar">{portal_icon("user")}</span><span>管理员</span></div>
      <form method="POST" action="/{token_attr}/logout">
        <button class="icon-button sign-out" type="submit" aria-label="退出登录" title="退出登录">{portal_icon("logout")}</button>
      </form>
    </div>
  </header>
<dialog class="floating-panel" id="jump-panel" aria-label="查找页面">
  <div class="finder-bar">
    {portal_icon('search')}
    <input id="jump-query" type="search" role="combobox" aria-controls="jump-list" aria-expanded="true" aria-autocomplete="list" aria-label="搜索页面和服务" autocomplete="off" spellcheck="false" placeholder="搜索页面、协议或服务" autofocus>
    <button type="button" data-dismiss aria-label="关闭查找" class="icon-button">{portal_icon('close')}</button>
  </div>
  <div id="jump-list" role="listbox" aria-label="匹配的页面"></div>
  <div class="jump-zero" hidden>{portal_icon("search")}没有匹配的页面，试试「用户」或「证书」</div>
  <div class="jump-keys">
    <span><kbd>↑</kbd> <kbd>↓</kbd> 选择</span><span><kbd>Enter</kbd> 前往</span><span><kbd>Esc</kbd> 关闭</span>
  </div>
</dialog>
<main id="portal-content" tabindex="-1">
<!-- 节点总流量超额熔断顶部醒目横幅（实时状态由脚本自动同步） -->
<div class="quota-alert-banner" id="node-quota-alert-banner" role="alert" style="display:none">
  <div class="quota-alert-body">
    <div class="quota-alert-title" id="nq-banner-title">⛔ 节点总流量已达上限，对外代理服务已自动熔断关停</div>
    <div class="quota-alert-desc" id="nq-banner-desc">已停用全部对外代理服务，控制中心与远程登录保持可用。</div>
  </div>
  <button class="button danger" type="button" id="btn-quota-banner-goto">前往管理与恢复 →</button>
</div>


"""


def admin_connect(host, listen_port, obfs_badge, fake_sni_hint,
                  active_count, user_count, used_text,
                  field_hy2, copy_hy2, field_sub, copy_sub,
                  node_name="", effective_node_name=""):
    node_name_str = node_name if isinstance(node_name, str) else ""
    eff_name_str = effective_node_name if isinstance(effective_node_name, str) and effective_node_name else (node_name_str or ("Hy2-" + str(host)))
    return f"""<div class="tab-pane active" id="pane-connect">
  <section class="node-overview" aria-label="节点概览">
    <header class="node-hero">
      {PORTAL_LANDSCAPE}
      <div class="node-info">
        <div class="node-label">{portal_icon("server")} 当前节点</div>
        <h1>{html.escape(host)}</h1>
        <div class="node-meta">
          <span>{portal_icon("bolt")}Hysteria 2</span><span>{portal_icon("ports")}UDP {listen_port}</span>
          <span>{portal_icon("shield")}TLS</span><span>{portal_icon("layers")}{obfs_badge}</span>
        </div>
        {fake_sni_hint}
      </div>
    </header>
    <div class="node-facts">
      <button class="js-goto" type="button" data-goto="users" title="查看用户管理">
        <span class="fact-icon">{portal_icon("users")}</span>
        <span class="fact-data"><span>有效用户</span><strong>{active_count} <small>/ {user_count}</small></strong></span>
      </button>
      <button class="js-goto" type="button" data-goto="users" title="查看用户用量">
        <span class="fact-icon">{portal_icon("transfer")}</span>
        <span class="fact-data"><span>用户累计流量</span><strong id="fact-usage">{used_text}</strong></span>
      </button>
      <button class="js-goto" type="button" data-goto="users" title="查看节点流量限额">
        <span class="fact-icon">{portal_icon("gauge")}</span>
        <span class="fact-data"><span>节点限额用量</span><strong id="fact-limit">待获取</strong></span>
      </button>
      <button class="js-goto" type="button" data-goto="reality/cert" title="查看证书状态">
        <span class="fact-icon">{portal_icon("verified")}</span>
        <span class="fact-data"><span>证书剩余时间</span><strong id="fact-cert">待获取</strong></span>
      </button>
    </div>
  </section>
  <div class="connect-head">
    <h2>快速导入</h2>
    <button type="button" class="privacy-toggle" aria-pressed="false" aria-controls="connect-methods">
      {portal_icon("eye-off")}{portal_icon("eye")}<span>隐藏凭据</span>
    </button>
  </div>
  <div class="layout" id="connect-methods">
    <section class="card qr-card">
      <div class="method-head"><span class="method-icon">{portal_icon("qr")}</span><h3>扫码导入</h3>
        <button type="button" class="icon-button zoom-qr" title="放大二维码" aria-label="放大二维码" aria-haspopup="dialog" aria-controls="qr-view">{portal_icon("expand")}</button>
      </div>
      <div class="qr-frame"><img src="qr.svg" alt="HY2 节点导入二维码" width="260" height="260"></div>
      <p class="hint">使用支持 Hysteria 2 的客户端扫码</p>
      <a class="button" href="qr.svg" download="hysteria2.svg">{portal_icon("download")}下载二维码</a>
    </section>
    <div class="stack">
      <section class="card" id="node-name-card">
        <div class="method-head"><span class="method-icon">{portal_icon("server")}</span><h3>订阅节点名称</h3>
          <span class="badge-count" id="node-name-effective" title="当前生效的默认订阅节点名">{html.escape(eff_name_str)}</span>
        </div>
        <div class="input-with-action">
          <input type="text" id="node-name-input" aria-label="自定义订阅节点名称" value="{html.escape(node_name_str, quote=True)}" placeholder="例如：HK\\香港 或 JP\\日本（留空恢复默认）" maxlength="64" autocomplete="off" spellcheck="false">
          <button class="button primary" type="button" id="btn-save-node-name">保存名称</button>
          <button class="button" type="button" id="btn-reset-node-name">恢复默认</button>
        </div>
        <p class="hint">支持中文与 <code>HK\\香港</code>、<code>JP\\日本</code> 等分组前缀；保存后自动更新直链、二维码、Clash 与 Sing-box 配置（单个用户可在「用户管理 → 专属连接」中单独覆盖）。</p>
      </section>
      <section class="card">
        <div class="method-head"><span class="method-icon">{portal_icon("link")}</span><h3>节点直链 <small>URI</small></h3>
          <div class="method-actions">{copy_hy2}</div>
        </div>
        <div class="secret-field">{field_hy2}</div>
        <p class="hint">适用于 v2rayN、NekoBox、Shadowrocket 等客户端</p>
      </section>
      <section class="card">
        <div class="method-head"><span class="method-icon">{portal_icon("layers")}</span><h3>Clash 订阅</h3>
          <div class="method-actions">
            <a class="button" href="clash.yaml" download="clash.yaml">{portal_icon("download")}下载配置</a>{copy_sub}
          </div>
        </div>
        <div class="secret-field">{field_sub}</div>
        <p class="hint">在 Clash Meta 或 Mihomo 中添加订阅链接</p>
      </section>
    </div>
  </div>
  <dialog class="floating-panel" id="qr-view" aria-labelledby="qr-view-title">
    <div class="floating-head"><h2 id="qr-view-title">扫码导入</h2>
      <button class="icon-button" type="button" data-dismiss aria-label="关闭二维码">{portal_icon('close')}</button>
    </div>
    <div class="qr-frame"></div>
    <p class="hint">二维码包含连接密钥，请勿转发。</p>
  </dialog>
</div>

"""


def admin_user_metrics(active_count, user_count, used_text):
    return f"""<!-- Tab 2: 多用户与流量/IP 限制视图 -->
<div class="tab-pane" id="pane-users">
  <header class="accounts-heading">
    <h2>用户与用量</h2>
    <small id="traffic-poll-status"></small>
    <span class="badge-count quota-pill" id="node-quota-header-badge">节点限额: 未启用</span>
  </header>

  <div class="account-metrics" aria-label="用户与流量概况">
    <div class="account-metric">
      <div class="metric-label">{portal_icon("users")}有效用户</div>
      <div class="metric-value">{active_count}<span class="metric-limit"> / {user_count}</span></div>
    </div>
    <div class="account-metric">
      <div class="metric-label">{portal_icon("layers")}用户累计流量</div>
      <span class="metric-value" id="total-used-bytes">{used_text}</span>
    </div>
    <div class="account-metric metric-down">
      <div class="metric-label">{portal_icon("download")}实时下行<span class="speed-badge" id="rx-active-tag" aria-hidden="true"></span></div>
      <div class="metric-value" id="node-speed-rx">—</div>
      <svg class="speed-trace" viewBox="0 0 144 40" preserveAspectRatio="none" aria-hidden="true">
        <polyline id="rx-trace" points=""></polyline>
      </svg>
    </div>
    <div class="account-metric metric-up">
      <div class="metric-label">{portal_icon("download")}实时上行<span class="speed-badge" id="tx-active-tag" aria-hidden="true"></span></div>
      <div class="metric-value" id="node-speed-tx">—</div>
      <svg class="speed-trace" viewBox="0 0 144 40" preserveAspectRatio="none" aria-hidden="true">
        <polyline id="tx-trace" points=""></polyline>
      </svg>
    </div>
  </div>

"""


def admin_quota(nq_tz_options, nq_day_options, nq_hour_options, nq_minute_options):
    return f"""  <!-- 节点总流量限额与自动硬熔断卡片（防云服务器超量计费） -->
  <div class="nq-card" id="node-quota-card">
    <div class="nq-head">
      <div class="nq-head-left">
        <div class="nq-title-row">
          <h3 class="nq-title">{portal_icon("shield")}节点总流量限额与自动熔断</h3>
          <span class="status-pill nq-pill" id="nq-status-pill">未启用</span>
        </div>
        <p class="nq-sub">每 5 秒检查一次，达到上限后暂停代理服务。控制中心和远程登录仍可用。</p>
      </div>
      <div class="nq-head-actions">
        <button class="nq-ghost-btn" type="button" id="btn-nq-refresh"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 10a8 8 0 1 0-1 7m1-13v6h-6"/></svg>刷新</button>
        <button class="nq-toggle-btn" type="button" id="btn-nq-toggle-settings" aria-expanded="false" aria-controls="nq-settings-panel"><span id="nq-toggle-label">修改设置</span><span class="nq-toggle-arrow" aria-hidden="true">▾</span></button>
      </div>
    </div>

    <div class="nq-meter">
      <div class="nq-meter-top">
        <div class="nq-usage-main" id="nq-usage-text"><strong class="nq-usage-used" id="nq-usage-used">0 B</strong><span class="nq-usage-sep"> / </span><span class="nq-usage-limit" id="nq-usage-limit">未设置上限</span></div>
        <div class="nq-meter-right">
          <span class="nq-remaining" id="nq-remaining-text">暂未限额</span>
          <span class="nq-percent" id="nq-percent-text">0.0%</span>
        </div>
      </div>
      <div class="nq-progress-track">
        <div class="nq-progress-fill" id="nq-progress-bar" style="width:0%"></div>
      </div>
      <div class="nq-meta-bar">
        <div class="nq-meta-item nq-meta-compact"><span class="nq-meta-k">口径</span><strong class="nq-meta-v" id="nq-meta-mode">物理出口网卡（仅出站）</strong></div>
        <div class="nq-meta-item nq-meta-compact"><span class="nq-meta-k">网卡</span><strong class="nq-meta-v" id="nq-meta-ifaces">自动探测中</strong></div>
        <div class="nq-meta-item nq-meta-wide"><span class="nq-meta-k">重置</span><strong class="nq-meta-v nq-meta-reset-val" id="nq-meta-reset">每月 1 日 00:00（北京时间）· 下次重置自动计算</strong></div>
      </div>
    </div>

    <div class="nq-trip-notice" id="nq-trip-notice" style="display:none"></div>

    <div class="nq-settings-panel" id="nq-settings-panel" hidden>
      <div class="nq-form-grid">
        <div class="nq-field nq-field-full">
          <label class="nq-switch-row" for="nq-enabled">
            <span class="nq-switch-copy">
              <strong class="nq-switch-title">启用流量限额与自动熔断</strong>
              <span class="nq-switch-hint">超额后持续停用代理，直到流量重置或调高限额。</span>
            </span>
            <span class="nq-switch">
              <input id="nq-enabled" class="nq-switch-input" type="checkbox">
              <span class="nq-switch-track" aria-hidden="true"><span class="nq-switch-thumb"></span></span>
            </span>
          </label>
        </div>

        <div class="nq-field">
          <label class="nq-field-label" for="nq-limit-gb">节点总流量上限 (GB)</label>
          <input id="nq-limit-gb" type="number" step="any" min="0" max="1000000" value="0" placeholder="例如 180">
          <small class="nq-field-note">启用时须大于 0，建议设为月包额度的 85%–95%</small>
        </div>

        <div class="nq-field">
          <label class="nq-field-label" for="nq-mode">流量统计口径</label>
          <select id="nq-mode">
            <option value="iface_tx">物理出口网卡 · 仅出站（推荐，贴合云商出站计费）</option>
            <option value="users_total">所有用户累计总流量（与用户累计流量同源）</option>
            <option value="iface_both">物理出口网卡 · 双向总计（入站 + 出站）</option>
          </select>
          <small class="nq-field-note">物理网卡自动排除隧道与虚拟接口，重启不丢累计</small>
        </div>

        <div class="nq-field">
          <label class="nq-field-label" for="nq-reset-mode">周期重置模式</label>
          <select id="nq-reset-mode">
            <option value="monthly">每月定时自动重置（到期自动清零并恢复）</option>
            <option value="cumulative">累计上限（不自动重置，超额后需手动清零）</option>
          </select>
        </div>

        <div class="nq-field" id="nq-reset-tz-wrap">
          <label class="nq-field-label" for="nq-reset-tz">结算时区</label>
          <select id="nq-reset-tz">
            {nq_tz_options}
          </select>
        </div>

        <div class="nq-field" id="nq-reset-day-wrap">
          <label class="nq-field-label" for="nq-reset-day">每月重置日</label>
          <select id="nq-reset-day">
            {nq_day_options}
          </select>
          <small class="nq-field-note">短月自动对齐当月最后一天（如 2 月 28/29 日）</small>
        </div>

        <div class="nq-field" id="nq-reset-time-wrap">
          <span class="nq-field-label" id="nq-reset-time-label">重置时间（24 小时制）</span>
          <div class="nq-time-row" role="group" aria-labelledby="nq-reset-time-label">
            <div class="nq-time-col">
              <label class="sr-only" for="nq-reset-hour">重置小时（00–23 时）</label>
              <select id="nq-reset-hour">
                {nq_hour_options}
              </select>
            </div>
            <span class="nq-time-sep" aria-hidden="true">:</span>
            <div class="nq-time-col">
              <label class="sr-only" for="nq-reset-minute">重置分钟（00–59 分）</label>
              <select id="nq-reset-minute">
                {nq_minute_options}
              </select>
            </div>
          </div>
          <small class="nq-field-note">到点后 5 秒内自动清零并恢复（主控停用除外）</small>
        </div>

        <div class="nq-field nq-field-full">
          <label class="nq-field-label" for="nq-calibrate-gb">校准当前周期已用流量 (GB) <span class="nq-label-opt">可选，留空不变</span></label>
          <input id="nq-calibrate-gb" type="number" step="any" min="0" max="1000000" value="" placeholder="例如 80，留空保持不变">
          <small class="nq-field-note">填写后立即对齐当前统计口径的本周期累计值，并即时重判熔断或恢复状态</small>
        </div>
      </div>

      <div class="nq-actions">
        <button class="button primary" type="button" id="btn-nq-save">保存限额设置</button>
        <button class="button danger" type="button" id="btn-nq-reset">清零本周期已用</button>
        <button class="nq-collapse-btn" type="button" id="btn-nq-collapse-settings">收起设置 ▴</button>
      </div>
    </div>

    <div class="nq-msg" id="nq-msg" role="status" aria-live="polite"></div>
  </div>

"""


def admin_user_table(token_attr, users_table_html):
    return f"""  <section class="card user-directory" aria-labelledby="directory-heading">
    <div class="user-toolbar">
      <div class="directory-title">
        <h3 id="directory-heading">用户列表</h3>
        <span class="user-count" id="user-count" role="status" tabindex="-1"></span>
      </div>
      <div class="directory-filters">
        <label class="directory-search">
          <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/></svg>
          <input id="user-search" type="search" aria-label="搜索用户" placeholder="搜索用户标识、备注或订单号" autocomplete="off">
        </label>
        <select id="user-filter" aria-label="按状态筛选">
          <option value="all">全部状态</option>
          <option value="active">仅正常</option>
          <option value="inactive">仅异常（到期、超额或停用）</option>
        </select>
      </div>
    </div>

    <details class="account-create">
      <summary class="button primary">
        <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v16M4 12h16"/></svg>
        <span>添加用户</span><span>收起表单</span>
      </summary>
      <form class="modal-form js-user-form" method="POST" action="/{token_attr}/manage-user">
        <input type="hidden" name="action" value="create">

        <div class="form-field">
          <label for="f_uid">用户标识 <span>必填</span></label>
          <div class="input-with-action">
            <input id="f_uid" name="user_id" placeholder="例如: user_01" required maxlength="64" pattern="[A-Za-z0-9_.\\-]{{1,64}}" title="只能用字母、数字、点、下划线和连字符，长度 1-64" autocomplete="off" spellcheck="false">
            <button type="button" class="btn-mini" data-gen="f_uid" data-prefix="user">随机生成</button>
          </div>
          <small>支持字母、数字、点、下划线和连字符，最多 64 位。</small>
        </div>

        <div class="form-field">
          <label for="f_pwd">连接认证密码 <span>留空随机</span></label>
          <div class="input-with-action">
            <input id="f_pwd" name="password" placeholder="留空提交时自动生成" pattern="\\S(?:.*\\S)?" title="密码首尾不能有空白字符" autocomplete="off" spellcheck="false">
            <button type="button" class="btn-mini" data-gen="f_pwd">随机密码</button>
          </div>
          <small>客户端连接时使用，请妥善保管。</small>
        </div>

        <div class="form-field">
          <label for="f_days">服务有效期 (天) <span>默认 30</span></label>
          <input id="f_days" name="duration_days" type="number" min="1" max="36500" value="30" placeholder="默认 30 天">
          <small>从创建时间起算的有效天数</small>
        </div>

        <div class="form-field">
          <label for="f_traffic">流量限额 (GB) <span>0 为不限</span></label>
          <input id="f_traffic" name="traffic_gb" type="number" step="any" min="0" max="1000000" value="0" placeholder="输入例如 100">
          <small>达到限额后系统将自动阻断连接</small>
        </div>

        <div class="form-field">
          <label for="f_iplimit">同时在线网络数 <span>按公网 IP 计，0 为不限</span></label>
          <input id="f_iplimit" name="ip_limit" type="number" min="0" max="1000" value="0" placeholder="例如填 1 或 2">
          <small>同一公网 IP 下的多台设备共用一个名额。</small>
        </div>

        <div class="form-field">
          <label for="f_note">备注信息 <span>选填</span></label>
          <input id="f_note" name="note" placeholder="例如订单号或账号用途" maxlength="200">
          <small>可在用户列表中按备注搜索。</small>
        </div>

        <div class="form-field">
          <label for="f_node_name">专属订阅节点名称 <span>选填</span></label>
          <input id="f_node_name" name="node_name" placeholder="例如：HK\\香港（留空沿用节点名称）" maxlength="64" autocomplete="off" spellcheck="false">
          <small>仅覆盖该用户的订阅与备用协议节点名，方便 Clash 按前缀分组。</small>
        </div>

        <div class="form-field-full create-actions">
          <button class="button primary" type="submit">创建并开通用户</button>
        </div>
      </form>
    </details>

    <div class="user-table-wrap user-table-scroll">
      <table class="user-table" aria-labelledby="directory-heading">
        <thead><tr><th>用户标识</th><th>状态</th><th>IP 限制</th><th>已用流量 / 配额</th><th>到期时间</th><th>密码提示</th><th>操作</th></tr></thead>
        <tbody id="user-tbody">{users_table_html}</tbody>
      </table>
      <div class="directory-empty" id="user-no-results" hidden>
        {portal_icon("users")}<strong>没有匹配的用户</strong><p>请更换关键词或调整状态筛选。</p>
      </div>
    </div>
    <div class="user-pager" id="user-pager"></div>
  </section>
</div>

"""


PROXIES_NAV = r"""<!-- Tab 3: 扩展服务视图 —— 入站代理 / WARP 分流 / 自定义出站 / AmneziaWG -->
<div class="tab-pane" id="pane-proxies">
  <!-- 这四块互相独立，原来全部纵向堆在一页里：最长的「自定义出站」把
       AmneziaWG 推到几屏之外，用户以为没有这个功能。改为组内子标签，
       每页只呈现一件事；按钮 id 与接口保持不变。 -->
  <div class="subtab-bar" role="group" aria-label="扩展服务分类">
    <button class="subtab-btn active" data-subtab="ingress" type="button" aria-pressed="true" aria-controls="sub-ingress"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 4h13a2 2 0 0 1 2 2v2M3 20h13a2 2 0 0 0 2-2v-2M4 12h17m-4-4 4 4-4 4M4 4v16"/></svg>入站代理</button>
    <button class="subtab-btn" data-subtab="warp" type="button" aria-pressed="false" aria-controls="sub-warp"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17H5a4 4 0 0 1-.6-7.95A7 7 0 0 1 18 8a4.5 4.5 0 1 1 .5 9H17M9 14l3-3 3 3m-3-3v10"/></svg>WARP 分流</button>
    <button class="subtab-btn" data-subtab="outbound" type="button" aria-pressed="false" aria-controls="sub-outbound"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h5a3 3 0 0 1 3 3v6a3 3 0 0 0 3 3h5M4 18h5a3 3 0 0 0 3-3V9a3 3 0 0 1 3-3h5M17 3l3 3-3 3m0 6 3 3-3 3"/></svg>自定义出站</button>
    <button class="subtab-btn" data-subtab="awg" type="button" aria-pressed="false" aria-controls="sub-awg"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6zM8 12h2l2-4 2 7 1-3h2"/></svg>AmneziaWG</button>
  </div>
"""


INGRESS_PANEL = r"""  <div class="subtab-pane active" id="sub-ingress">
  <!-- 区块 1: 入站代理服务 (GOST 驱动) -->
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 4h13a2 2 0 0 1 2 2v2M3 20h13a2 2 0 0 0 2-2v-2M4 12h17m-4-4 4 4-4 4M4 4v16"/></svg></span><div><h2>入站代理</h2><p>GOST · SOCKS5 / HTTP / HTTPS</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="gost-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary" id="btn-install-gost" type="button" style="padding:6px 14px;font-size:12px;display:none">一键安装 GOST</button>
      </div>
    </div>

    <div class="svc-create">
      <div class="svc-create-head">
        <div><h3>创建代理</h3><p>选择协议后自动分配端口和密码。</p></div>
        <label class="svc-port">指定端口<input id="custom-proxy-port" type="number" aria-label="自定义端口" inputmode="numeric" min="1" max="65535" placeholder="自动分配"></label>
      </div>
      <div class="svc-quick">
        <button class="button primary btn-quick-proxy" data-ptype="socks5" type="button">创建 SOCKS5</button>
        <button class="button btn-quick-proxy" data-ptype="http" type="button">创建 HTTP</button>
        <button class="button btn-quick-proxy" data-ptype="https" type="button">创建 HTTPS</button>
      </div>
    </div>
    <div class="svc-section-head"><h3>代理列表</h3><p>复制的链接包含完整登录凭据，请妥善保管。</p></div>
    <div class="user-table-wrap" role="region" aria-label="代理列表" tabindex="0">
      <table class="proxy-table">
        <thead><tr><th>类型</th><th>端口</th><th>账号</th><th>密码</th><th>直连地址</th><th>操作</th></tr></thead>
        <tbody id="proxy-tbody"><tr><td colspan="6" style="text-align:center;color:var(--muted);padding:24px">正在加载代理服务...</td></tr></tbody>
      </table>
    </div>
  </section>
  </div>

"""


WARP_PANEL = r"""  <div class="subtab-pane" id="sub-warp">
  <!-- 区块 2: Cloudflare WARP 智能分流出口 -->
  <section class="card warp-section">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 17H5a4 4 0 0 1-.6-7.95A7 7 0 0 1 18 8a4.5 4.5 0 1 1 .5 9H17M9 14l3-3 3 3m-3-3v10"/></svg></span><div><h2>Cloudflare WARP</h2><p>按域名分流，未匹配的流量保持直连。</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="warp-badge" style="background:var(--good-bg);color:var(--good)">检测中...</span>
        <button class="button primary" id="btn-install-warp" type="button" style="padding:6px 14px;font-size:12px;display:none">一键安装 WARP</button>
        <button class="toggle-btn off" id="btn-toggle-warp" type="button" style="display:none">切换中...</button>
      </div>
    </div>

    <div class="svc-route" aria-label="启用后的分流路径">
      <div><span>匹配列表中的域名</span><strong>WARP 出口</strong></div>
      <div><span>其他域名</span><strong>服务器直连</strong></div>
    </div>

    <div class="warp-rules-card">
      <div class="warp-rules-head">
        <div class="warp-rules-title-box">
          <span class="warp-rules-title">分流域名</span>
          <span class="warp-count-badge" id="warp-rules-count">加载中...</span>
        </div>
        <button class="warp-reset-btn" id="btn-reset-warp-rules" type="button" title="恢复为系统推荐的常用 AI 域名规则">恢复预设</button>
      </div>

      <form class="warp-add-form" id="form-add-warp-rule">
        <input class="warp-domain-input" id="input-warp-domain" type="text" aria-label="要走 WARP 的域名" placeholder="输入域名，例如 example.com" required>
        <button class="warp-add-btn" type="submit">添加域名</button>
      </form>

      <div class="warp-presets-bar">
        <span>快速添加</span>
        <button type="button" class="warp-preset-chip preset-rule" data-domain="netflix.com">+ Netflix</button>
        <button type="button" class="warp-preset-chip preset-rule" data-domain="disneyplus.com">+ Disney+</button>
        <button type="button" class="warp-preset-chip preset-rule" data-domain="spotify.com">+ Spotify</button>
        <button type="button" class="warp-preset-chip preset-rule" data-domain="bing.com">+ Bing/Copilot</button>
        <button type="button" class="warp-preset-chip preset-rule" data-domain="twitter.com">+ Twitter/X</button>
      </div>

      <div class="warp-tags-wrap" id="warp-tags-cloud">
        <span style="font-size:12px;color:var(--muted)">正在拉取规则...</span>
      </div>
    </div>
  </section>
  </div>

"""


OUTBOUND_PANEL = r"""  <div class="subtab-pane" id="sub-outbound">
  <!-- 区块 2.5: 自定义出站（全局出口 / 自定义 http·socks5 代理）
       2026-10-31 改版：模式切换并入标题栏，出口探测与出站列表并排，新增表单默认收起。 -->
  <section class="card ob-card" style="margin-top:0">
    <div class="ob-head">
      <div class="ob-title-box">
        <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h5a3 3 0 0 1 3 3v6a3 3 0 0 0 3 3h5M4 18h5a3 3 0 0 0 3-3V9a3 3 0 0 1 3-3h5M17 3l3 3-3 3m0 6 3 3-3 3"/></svg></span><div><h2>自定义出站</h2><p>按域名选择出站，或为全部流量指定同一个出口。</p></div></div>
      </div>
      <div class="ob-mode-switch" role="group" aria-label="出站模式">
        <button class="ob-mode-btn active" id="btn-ob-mode-rules" data-mode="rules" type="button">
          <b>按域名分流</b>
        </button>
        <button class="ob-mode-btn" id="btn-ob-mode-global" data-mode="global" type="button">
          <b>全局出口</b>
        </button>
      </div>
    </div>
    <p class="ob-mode-note" id="ob-mode-note">加载中...</p>
    <span class="ob-form-msg ob-status" id="ob-status" role="status"></span>

    <div class="ob-grid">
      <!-- 真实出口 IP 探测 -->
      <div class="ob-probe-card">
        <div class="ob-probe-title">出口 IP</div>
        <div class="ob-probe-ip" role="status" id="ob-outbound-ip">未探测</div>
        <div class="ob-probe-sub" id="ob-outbound-ip-note">只检测所选出站端点的可达性，不代表已配置分流规则的实际出口</div>
        <div class="ob-probe-actions">
          <select id="ob-probe-kind" class="ob-select" aria-label="探测哪个出站">
            <option value="direct">直连（服务器本机）</option>
            <option value="warp">WARP (127.0.0.1:19898)</option>
            <option value="socks5">自定义 SOCKS5</option>
            <option value="http">自定义 HTTP</option>
          </select>
          <input type="text" id="ob-probe-addr" class="ob-input" aria-label="要探测的代理地址"
                 placeholder="1.2.3.4:1080 或 http://1.2.3.4:8080" hidden>
          <button class="button" id="btn-ob-probe" type="button">探测出口</button>
        </div>
      </div>

      <!-- 自定义出站列表 -->
      <div class="ob-list-card">
        <div class="ob-list-head">
          <span class="ob-list-title">已配置的出站 <span class="ob-count-badge" id="ob-count">0 个</span></span>
          <button class="button primary ob-new-btn" id="btn-ob-new" type="button">＋ 新增出站</button>
        </div>
        <div class="ob-list" id="ob-list">
          <span class="ob-empty">加载中...</span>
        </div>
      </div>
    </div>

    <!-- 新增/编辑出站表单（点「新增」或「编辑」时展开）
         2026-10-31：粘贴链接自动填写、类型改为分段按钮、保存前可先测连通。 -->
    <div class="ob-form-card" id="ob-form-card" hidden>
      <div class="ob-form-head">
        <div class="ob-form-title" id="ob-form-title">新增出站</div>
        <button class="ob-form-close" id="btn-ob-close" type="button" aria-label="收起">×</button>
      </div>

      <label class="ob-field ob-quick" id="ob-quick-box">
        <span>粘贴代理链接，自动识别填写（可选）</span>
        <input type="text" id="ob-quick" class="ob-input" autocomplete="off" spellcheck="false"
               placeholder="socks5://user:pass@1.2.3.4:1080　·　http://1.2.3.4:8080　·　1.2.3.4:1080:user:pass">
        <em id="ob-quick-hint">支持 socks5:// · socks:// · http(s):// 链接，以及代理商常见的 host:port:user:pass 格式</em>
      </label>

      <div class="ob-field">
        <span>类型</span>
        <div class="ob-type-switch" role="radiogroup" aria-label="出站类型">
          <button type="button" class="ob-type-btn active" data-ob-type="socks5" role="radio">SOCKS5</button>
          <button type="button" class="ob-type-btn" data-ob-type="http" role="radio">HTTP / HTTPS</button>
          <button type="button" class="ob-type-btn" data-ob-type="direct" role="radio">直连</button>
        </div>
        <select id="ob-type" class="ob-select" hidden aria-hidden="true" tabindex="-1">
          <option value="socks5">SOCKS5 代理</option>
          <option value="http">HTTP / HTTPS 代理</option>
          <option value="direct">直连（服务器本地网络）</option>
        </select>
        <em id="ob-type-hint">需填 host:port</em>
      </div>

      <!-- SOCKS5 专用字段 -->
      <div class="ob-form-block" id="ob-block-socks5">
        <div class="ob-form-grid ob-form-grid-3">
          <label class="ob-field">
            <span>SOCKS5 地址</span>
            <input type="text" id="ob-socks-addr" class="ob-input" placeholder="1.2.3.4:1080 或 proxy.example.com:1080" spellcheck="false">
          </label>
          <label class="ob-field">
            <span>用户名（可选）</span>
            <input type="text" id="ob-socks-user" class="ob-input" placeholder="留空表示无认证" autocomplete="off" spellcheck="false">
          </label>
          <label class="ob-field">
            <span>密码（可选）</span>
            <span class="ob-pass-wrap">
              <input type="password" id="ob-socks-pass" class="ob-input" placeholder="留空表示无认证" autocomplete="new-password">
              <button type="button" class="ob-pass-eye" id="btn-ob-pass-eye" aria-label="显示密码">显示</button>
            </span>
          </label>
        </div>
        <div id="ob-clear-password-box" hidden>
          <label class="ob-inline-check">
            <input type="checkbox" id="ob-clear-password">清除已保存密码
          </label>
        </div>
      </div>
      <!-- 直连地址族（Hysteria direct outbound 的 mode） -->
      <div class="ob-form-block" id="ob-block-direct" hidden>
        <label class="ob-field ob-field-wide">
          <span>IP 地址族</span>
          <select id="ob-direct-mode" class="ob-select">
            <option value="auto">自动选择</option>
            <option value="4">仅 IPv4</option>
            <option value="6">仅 IPv6</option>
            <option value="46">优先 IPv4，回退 IPv6</option>
            <option value="64">优先 IPv6，回退 IPv4</option>
          </select>
        </label>
      </div>

      <!-- HTTP 专用字段 -->
      <div class="ob-form-block" id="ob-block-http" hidden>
        <label class="ob-field ob-field-wide">
          <span>HTTP 代理地址</span>
          <input type="text" id="ob-http-url" class="ob-input" placeholder="http://1.2.3.4:8080" spellcheck="false">
          <em>HTTP 出站不支持 UDP，UDP 流量会被拒绝</em>
        </label>
        <label class="ob-inline-check">
          <input type="checkbox" id="ob-http-literal">
          <span>把地址中的 ****** 作为新密码（仅当真实密码正好是六个星号时勾选）</span>
        </label>
        <label class="ob-inline-check">
          <input type="checkbox" id="ob-http-insecure">
          <span>跳过证书校验（代理是自签 https 证书时勾选）</span>
        </label>
      </div>

      <label class="ob-field ob-name-field">
        <span>名称</span>
        <input type="text" id="ob-name" class="ob-input" placeholder="填好地址后自动生成，可改" spellcheck="false">
        <em id="ob-name-hint">字母、数字与下划线，不能以数字开头；分流规则里用它来指定出站</em>
      </label>

      <div class="ob-form-actions">
        <button class="button primary" id="btn-ob-save" type="button">保存并生效</button>
        <button class="button" id="btn-ob-test" type="button">测试连通</button>
        <button class="button" id="btn-ob-cancel" type="button">取消</button>
        <span class="ob-form-msg" id="ob-form-msg"></span>
      </div>
    </div>

    <!-- 分流规则（每条可指定走哪个出站）-->
    <div class="ob-rules-card" id="ob-rules-card">
      <div class="ob-list-head">
        <span class="ob-list-title">分流规则 <span class="ob-count-badge" id="ob-rules-count">0 条</span></span>
        <span class="ob-rules-hint" id="ob-rules-hint">仅在「按域名分流」模式下生效</span>
      </div>
      <div class="ob-add-form">
        <input type="text" id="ob-rule-domain" class="ob-input" aria-label="分流规则的域名" aria-describedby="ob-rules-hint" placeholder="域名，如 openai.com">
        <select id="ob-rule-outbound" class="ob-select" aria-label="该域名走哪个出站" aria-describedby="ob-rules-hint"></select>
        <button class="button" id="btn-ob-rule-add" type="button">添加规则</button>
      </div>
      <div class="ob-rules-list" id="ob-rules-list">
        <span class="ob-empty">加载中...</span>
      </div>
    </div>
  </section>
  </div>

"""


AWG_PANEL = r"""  <div class="subtab-pane" id="sub-awg">
  <!-- 区块 3: AmneziaWG 抗 DPI 协议 (用户态 WireGuard 分支) -->
  <section class="card awg-card" style="margin-top:0">
    <div class="awg-head">
      <div class="awg-title-box">
        <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6zM8 12h2l2-4 2 7 1-3h2"/></svg></span><div><h2>AmneziaWG</h2><p>管理 UDP 端口与客户端配置。</p></div></div>
        <span class="status-pill" role="status" id="awg-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <span class="status-pill" id="awg-meta-chip" style="background:var(--soft);color:var(--ink)">—</span>
      </div>
      <button class="button primary" id="btn-install-awg" type="button" style="padding:6px 14px;font-size:12px;display:none">一键安装 AmneziaWG</button>
    </div>

    <details class="svc-awg-details"><summary>协议说明</summary>
      <p>AmneziaWG (抗 DPI 的 WireGuard 分支) 使用用户态 amneziawg-go，无需编译内核模块或安装 Docker。</p>
    </details>

    <div class="awg-meta" id="awg-meta" style="display:none">
      <span id="awg-meta-line">协议线 —</span>
      <span id="awg-meta-port">UDP —</span>
      <span id="awg-meta-peers">客户端 —</span>
    </div>

    <!-- 安装表单（未安装或需要重装时展开） -->
    <div class="awg-install-box" id="awg-install-box" style="display:none">
      <label class="awg-label" for="awg-line-select">协议线</label>
      <select class="awg-select" id="awg-line-select">
        <option value="3">AWG 3.x — 最新，含头部保护与抗连接行为分析</option>
        <option value="2">AWG 2.x — 参数体系成熟，生态验证更充分</option>
      </select>

      <label class="awg-label" for="awg-endpoint-input">客户端连接地址（域名或公网 IP）</label>
      <input class="awg-input" id="awg-endpoint-input" type="text" placeholder="例如 vpn.example.com" autocomplete="off" spellcheck="false">

      <p class="awg-hint">监听端口自动从 50000-59000 中选取空闲端口，以避开 Hysteria 2 的端口跳跃区间 20000-40000。</p>

      <button class="button primary" id="btn-do-install-awg" type="button" style="margin-top:14px;padding:9px 20px;font-size:13px">开始安装</button>
    </div>

    <!-- 已安装后的客户端管理面板 -->
    <div id="awg-panel" style="display:none">
      <div class="svc-section-head"><h3>客户端</h3><p>不填连接地址时，沿用已保存的地址。</p></div>
      <div class="awg-add-form">
        <input class="awg-input" id="awg-peer-name" type="text" aria-label="新客户端名称" placeholder="新客户端名称（字母/数字/._-）" autocomplete="off" spellcheck="false">
        <input class="awg-input" id="awg-peer-endpoint" type="text" aria-label="客户端连接地址" placeholder="连接地址（可选）" autocomplete="off" spellcheck="false">
        <button class="button primary" id="btn-add-awg-peer" type="button" style="white-space:nowrap">＋ 新增客户端</button>
      </div>

      <div class="awg-table-wrap" tabindex="0" role="region" aria-label="客户端列表">
      <table class="awg-table">
        <thead><tr><th>名称</th><th>隧道地址</th><th>创建时间</th><th>操作</th></tr></thead>
        <tbody id="awg-peer-tbody"><tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">正在加载客户端...</td></tr></tbody>
      </table>
      </div>

      <div class="awg-foot">
        <button class="button" id="btn-switch-awg-line" type="button" style="padding:6px 14px;font-size:12px">切换协议线</button>
        <button class="button" id="btn-update-awg" type="button" style="padding:6px 14px;font-size:12px">更新二进制</button>
      </div>

      <p class="awg-hint">
        下载 .conf 文件导入 AmneziaWG 或 WG Tunnel，也可用手机扫码。
        请勿手动修改 S1–S4 与 H1–H4，客户端和服务端必须一致。
      </p>
    </div>
  </section>
  </div>
</div>

"""


CHANNELS_NAV = r"""<!-- Tab 4: 备用通道与网络加速（Reality / 证书 / BBR） -->
<div class="tab-pane" id="pane-reality">
  <div class="subtab-bar" role="group" aria-label="备用通道与网络分类">
    <button class="subtab-btn active" data-subtab="reality-node" type="button" aria-pressed="true" aria-controls="sub-reality-node"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16v6H4zM4 14h16v6H4zM8 7h.1M8 17h.1M11 7h3M11 17h3"/></svg>Reality</button>
    <button class="subtab-btn" data-subtab="vmess" type="button" aria-pressed="false" aria-controls="sub-vmess"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 5h18v14H3zM3 9h18M10 12l-2 2 2 2m4-4 2 2-2 2"/></svg>VMess</button>
    <button class="subtab-btn" data-subtab="vlessenc" type="button" aria-pressed="false" aria-controls="sub-vlessenc"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg>VLESS Encryption</button>
    <button class="subtab-btn" data-subtab="xhttp" type="button" aria-pressed="false" aria-controls="sub-xhttp"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M4 17h16M8 4l-4 3 4 3M16 14l4 3-4 3"/></svg>XHTTP</button>
    <button class="subtab-btn" data-subtab="anytls" type="button" aria-pressed="false" aria-controls="sub-anytls"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6zM9 12l2 2 4-4"/></svg>AnyTLS</button>
    <button class="subtab-btn" data-subtab="tuic" type="button" aria-pressed="false" aria-controls="sub-tuic"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8h17l-4-4m4 12H3l4 4M3 12h2m4 0h2m4 0h2m3 0h1"/></svg>TUIC</button>
    <button class="subtab-btn" data-subtab="cert" type="button" aria-pressed="false" aria-controls="sub-cert"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 20H5V3h13v5M8 7h6M8 11h3M14 16v6l3-2 3 2v-6M13 13.5a4 4 0 1 0 8 0 4 4 0 1 0-8 0"/></svg>证书状态</button>
    <button class="subtab-btn" data-subtab="bbr" type="button" aria-pressed="false" aria-controls="sub-bbr"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 19a10 10 0 1 1 16 0H4zM12 15l5-6M5 13h1m1-5 1 1m4-4v1m6 7h1"/></svg>BBR 加速</button>
  </div>
"""


REALITY_PANEL = r"""  <div class="subtab-pane active" id="sub-reality-node">
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16v6H4zM4 14h16v6H4zM8 7h.1M8 17h.1M11 7h3M11 17h3"/></svg></span><div><h2>VLESS-Reality</h2><p>Xray · TCP / TLS 1.3</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="reality-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary js-goto" data-goto="cores" id="btn-install-xray" type="button" style="padding:6px 14px;font-size:12px;display:none">前往核心管理安装</button>
        <button class="toggle-btn off" id="btn-toggle-reality" type="button" style="display:none">切换中...</button>
      </div>
    </div>

    <div class="svc-condition"><div>UDP 网络不稳定时，可切换到此 TCP 备用通道。</div><details><summary>使用说明</summary><p>无需另行申请域名或证书。默认目标为 www.apple.com:443，启用后请以实际连接参数为准。</p></details></div>

    <div id="reality-content-box" style="display:none">
      <div class="layout" style="margin-top:10px">
        <section class="card qr-card" style="background:var(--soft);border-color:var(--line)">
          <h2>扫码导入</h2>
          <p class="hint">适用于 v2rayN / Shadowrocket / sing-box</p>
          <div class="qr-frame" style="max-width:220px;margin:16px auto;padding:10px"><div id="reality-qr-box" style="width:100%;height:auto"></div></div>
          <div class="tags"><span class="tag">VLESS</span><span class="tag">Reality</span><span class="tag">Vision</span><span class="tag" id="reality-port-tag">TCP --</span></div>
        </section>

        <div class="stack">
          <section class="card" style="border-color:var(--line)">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>VLESS 直链 (URI)</h2><p>支持一键导入主流现代客户端</p></div></div>
            <textarea class="link" id="reality-uri-val" aria-label="VLESS-Reality 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-reality-uri" type="button">复制 Reality 直链</button>
              <button class="button" id="btn-reset-reality-keys" type="button" title="重置将重新生成密钥对（用户 UUID 不变）">重新生成密钥对</button>
            </div>
          </section>

          <div class="svc-fields">
            <div class="svc-field">
              <div>目标域名 / SNI</div>
              <div id="reality-sni-val">www.apple.com:443</div>
            </div>
            <div class="svc-field">
              <div>用户 UUID</div>
              <div id="reality-uuid-val">-</div>
            </div>
            <div class="svc-field">
              <div>公钥</div>
              <div id="reality-pubkey-val">-</div>
            </div>
            <div class="svc-field">
              <div>Short ID / Flow</div>
              <div id="reality-flow-val">-</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
  </div>

"""


VMESS_PANEL = r"""  <div class="subtab-pane" id="sub-vmess">
  <!-- VMess-WS-TLS 独立卡片（2026-10-24 加）。
       与 Reality 分开一张卡、各自一个开关：两者共用 Xray 进程，但启用条件
       完全不同（Reality 偷握手，VMess 必须出示自己的域名证书），
       混在一个开关里会出现「点了开启，其实只开了其中一个」。 -->
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 5h18v14H3zM3 9h18M10 12l-2 2 2 2m4-4 2 2-2 2"/></svg></span><div><h2>VMess-WS-TLS</h2><p>Xray · WebSocket / TLS</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="vmess-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary js-goto" data-goto="cores" id="vmess-goto-cores" type="button" style="padding:6px 14px;font-size:12px;display:none">前往核心管理安装</button>
        <button class="toggle-btn off" id="btn-toggle-vmess" type="button" style="display:none">切换中...</button>
      </div>
    </div>
    <div class="svc-condition"><div>适合支持 VMess 的客户端。需绑定域名并使用受信任的证书。</div><details><summary>使用说明</summary><p>不接受自签证书。系统自动选择空闲 TCP 端口，首次生成的 WebSocket 路径会保留。可与 Reality 同时启用。</p></details></div>
    <div id="vmess-content-box" style="display:none">
      <div class="layout" style="margin-top:10px">
        <section class="card qr-card" style="background:var(--soft);border-color:var(--line)">
          <h2>扫码导入</h2>
          <p class="hint">适用于 v2rayN / NekoBox / Shadowrocket</p>
          <div class="qr-frame" style="max-width:220px;margin:16px auto;padding:10px"><div id="vmess-qr-box" style="width:100%;height:auto"></div></div>
          <div class="tags"><span class="tag">VMess</span><span class="tag">WebSocket</span><span class="tag">TLS</span><span class="tag" id="vmess-port-tag">TCP --</span></div>
        </section>
        <div class="stack">
          <section class="card" style="border-color:var(--line)">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>VMess 直链 (URI)</h2><p>Base64 标准格式，导入即用</p></div></div>
            <textarea class="link" id="vmess-uri-val" aria-label="VMess 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-vmess-uri" type="button">复制 VMess 直链</button>
            </div>
          </section>
          <div class="svc-fields">
            <div class="svc-field">
              <div>域名 / SNI</div>
              <div id="vmess-domain-val">-</div>
            </div>
            <div class="svc-field">
              <div>用户 UUID</div>
              <div id="vmess-uuid-val">-</div>
            </div>
            <div class="svc-field">
              <div>WS 路径</div>
              <div id="vmess-path-val">-</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
  </div>

"""


VLESSENC_PANEL = r"""  <div class="subtab-pane" id="sub-vlessenc">
  <!-- VLESS Encryption（2026-10-24 加）：VMess 的上游替代路线，
       与 VMess 一样需要域名 + 可信证书，但多一层后量子密钥交换。 -->
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg></span><div><h2>VLESS Encryption</h2><p>Xray · ML-KEM-768 / TLS</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="vlessenc-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary js-goto" data-goto="cores" id="vlessenc-goto-cores" type="button" style="padding:6px 14px;font-size:12px;display:none">前往核心管理安装</button>
        <button class="toggle-btn off" id="btn-toggle-vlessenc" type="button" style="display:none">切换中...</button>
      </div>
    </div>
    <div class="svc-condition"><div>需绑定域名、使用受信任的证书，并确认客户端支持 VLESS Encryption。</div><details><summary>使用说明</summary><p>使用 ML-KEM-768 密钥交换及 1-RTT 前向保密。可与 Reality、VMess 同时启用，旧版客户端可能无法识别加密参数。</p></details></div>
    <div id="vlessenc-content-box" style="display:none">
      <div class="layout" style="margin-top:10px">
        <section class="card qr-card" style="background:var(--soft);border-color:var(--line)">
          <h2>扫码导入</h2>
          <p class="hint">需要支持 VLESS Encryption 的新版客户端</p>
          <div class="qr-frame" style="max-width:220px;margin:16px auto;padding:10px"><div id="vlessenc-qr-box" style="width:100%;height:auto"></div></div>
          <div class="tags"><span class="tag">VLESS</span><span class="tag">ML-KEM-768</span><span class="tag">TLS</span><span class="tag" id="vlessenc-port-tag">TCP --</span></div>
        </section>
        <div class="stack">
          <section class="card" style="border-color:var(--line)">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>VLESS 直链 (URI)</h2><p>含 encryption 参数，导入即用</p></div></div>
            <textarea class="link" id="vlessenc-uri-val" aria-label="VLESS Encryption 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-vlessenc-uri" type="button">复制 VLESS 直链</button>
            </div>
          </section>
          <div class="svc-fields">
            <div class="svc-field">
              <div>域名 / SNI</div>
              <div id="vlessenc-domain-val">-</div>
            </div>
            <div class="svc-field">
              <div>用户 UUID</div>
              <div id="vlessenc-uuid-val">-</div>
            </div>
            <div class="svc-field">
              <div>监听端口</div>
              <div id="vlessenc-tcp-val">-</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
  </div>

"""


XHTTP_PANEL = r"""  <div class="subtab-pane" id="sub-xhttp">
  <!-- VLESS-XHTTP（支持 HTTP/2 与 HTTP/3，TLS/Reality 双模）：复用共享 Xray 进程与流量计量。 -->
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M4 17h16M8 4l-4 3 4 3M16 14l4 3-4 3"/></svg></span><div><h2>VLESS-XHTTP</h2><p>Xray · HTTP/2 &amp; HTTP/3 (QUIC)</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="xhttp-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary js-goto" data-goto="cores" id="xhttp-goto-cores" type="button" style="padding:6px 14px;font-size:12px;display:none">前往核心管理安装</button>
        <button class="toggle-btn off" id="btn-toggle-xhttp" type="button" style="display:none">切换中...</button>
      </div>
    </div>
    <div class="svc-condition"><div>新一代抗封锁 HTTP 传输，支持 <strong>TLS（HTTP/2 + HTTP/3 双开，可过 Cloudflare CDN）</strong> 与 <strong>Reality（免域名免证书 HTTP/2 直连）</strong>，流量与限额原生计入用户统计。</div><details><summary>使用说明</summary><p>TLS 模式会在同一空闲端口上并行监听 TCP（HTTP/2）与 UDP（HTTP/3 QUIC），优先选用 Cloudflare 支持端口并自动避开 20000–40000 跳跃区间；若云主机开启了安全组，请同时放行该端口的 TCP 与 UDP。Reality 模式仅支持 HTTP/2（TCP）。客户端支持 v2rayN / v2rayNG / Shadowrocket / Happ / Mihomo（Clash 订阅已自动写入；官方原版 sing-box 暂未原生支持 xhttp，因此不下发到 sing-box.json）。</p></details></div>

    <div id="xhttp-config-bar" style="display:none;margin:14px 0 10px;padding:14px;border:1px solid var(--line);border-radius:12px;background:var(--soft)">
      <div class="xhttp-form-grid xhttp-form-grid-3">
        <label class="ob-field">
          <span>安全模式</span>
          <select id="xhttp-security" class="ob-select">
            <option value="tls">TLS 域名证书（支持 H2 + H3 / CDN）</option>
            <option value="reality">Reality 免域名直连（仅 H2）</option>
          </select>
        </label>
        <label class="ob-field">
          <span>HTTP 协议版本</span>
          <select id="xhttp-http-version" class="ob-select">
            <option value="both">HTTP/2 + HTTP/3 双开（推荐）</option>
            <option value="h2">仅 HTTP/2 (TCP)</option>
            <option value="h3">仅 HTTP/3 (UDP/QUIC)</option>
          </select>
        </label>
        <label class="ob-field">
          <span>传输模式 (mode)</span>
          <select id="xhttp-transfer-mode" class="ob-select">
            <option value="auto">auto（自动协商，推荐）</option>
            <option value="packet-up">packet-up（分包上行，CDN 兼容强）</option>
            <option value="stream-up">stream-up（流式上行）</option>
            <option value="stream-one">stream-one（单流双向，直连高效）</option>
          </select>
        </label>
      </div>
      <div class="xhttp-form-grid xhttp-form-grid-1" style="margin-top:10px">
        <label class="ob-field" id="xhttp-cdn-wrap">
          <span>CDN 优选连接地址（选填）</span>
          <input type="text" id="xhttp-cdn-host" class="ob-input" autocomplete="off" spellcheck="false" placeholder="留空直连域名；过 Cloudflare 可填优选域名或 IP">
        </label>
        <label class="ob-field" id="xhttp-sni-wrap" hidden>
          <span>Reality 伪装目标域名（选填）</span>
          <input type="text" id="xhttp-dest-sni" class="ob-input" autocomplete="off" spellcheck="false" placeholder="默认 www.apple.com">
        </label>
      </div>
      <p class="hint" id="xhttp-mode-hint" style="margin:8px 0 10px"></p>
      <div class="actions">
        <button class="button primary" id="btn-apply-xhttp" type="button">保存并热更新配置</button>
        <button class="button" id="btn-reset-xhttp-keys" type="button" style="display:none" title="仅重置 XHTTP 自己的 Reality 密钥对（用户 UUID 不变）">重新生成密钥对</button>
      </div>
    </div>

    <div id="xhttp-content-box" style="display:none">
      <div class="layout" style="margin-top:10px">
        <section class="card qr-card" style="background:var(--soft);border-color:var(--line)">
          <h2>扫码导入</h2>
          <p class="hint">适用于 v2rayN / v2rayNG / Shadowrocket / Happ</p>
          <div class="actions" id="xhttp-qr-tabs" style="display:none;justify-content:center;margin-top:8px">
            <button class="button primary" id="btn-xhttp-qr-h2" type="button" style="padding:4px 12px;font-size:12px">HTTP/2 二维码</button>
            <button class="button" id="btn-xhttp-qr-h3" type="button" style="padding:4px 12px;font-size:12px">HTTP/3 二维码</button>
          </div>
          <div class="qr-frame" style="max-width:220px;margin:16px auto;padding:10px"><div id="xhttp-qr-box" style="width:100%;height:auto"></div></div>
          <div class="tags"><span class="tag">VLESS</span><span class="tag">XHTTP</span><span class="tag" id="xhttp-sec-tag">TLS</span><span class="tag" id="xhttp-ver-tag">H2+H3</span><span class="tag" id="xhttp-port-tag">TCP+UDP --</span></div>
        </section>
        <div class="stack">
          <section class="card" id="xhttp-h2-box" style="border-color:var(--line)">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>VLESS-XHTTP 直链 (HTTP/2 · TCP)</h2><p>支持直连与 CDN，导入即用</p></div></div>
            <textarea class="link" id="xhttp-h2-uri-val" aria-label="VLESS-XHTTP HTTP/2 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-xhttp-h2" type="button">复制 HTTP/2 直链</button>
            </div>
          </section>
          <section class="card" id="xhttp-h3-box" style="border-color:var(--line);display:none">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>VLESS-XHTTP 直链 (HTTP/3 · QUIC/UDP)</h2><p>低延迟抗丢包，支持过 Cloudflare HTTP/3</p></div></div>
            <textarea class="link" id="xhttp-h3-uri-val" aria-label="VLESS-XHTTP HTTP/3 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-xhttp-h3" type="button">复制 HTTP/3 直链</button>
            </div>
          </section>
          <div class="svc-fields">
            <div class="svc-field">
              <div>域名 / 伪装目标</div>
              <div id="xhttp-host-val">-</div>
            </div>
            <div class="svc-field">
              <div>用户 UUID</div>
              <div id="xhttp-uuid-val">-</div>
            </div>
            <div class="svc-field">
              <div>XHTTP 路径 / 模式</div>
              <div id="xhttp-path-val">-</div>
            </div>
            <div class="svc-field">
              <div id="xhttp-extra-label">监听端口与协议栈</div>
              <div id="xhttp-extra-val">-</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
  </div>

"""


ANYTLS_PANEL = r"""  <div class="subtab-pane" id="sub-anytls">
  <!-- AnyTLS（2026-10-28 加）：由独立的 sing-box 进程承载，不在 xray.json 里。 -->
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4-4 7-8 9-4-2-8-5-8-9V6zM9 12l2 2 4-4"/></svg></span><div><h2>AnyTLS</h2><p>sing-box · TCP / TLS</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="anytls-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary js-goto" data-goto="cores" id="anytls-goto-cores" type="button" style="padding:6px 14px;font-size:12px;display:none">前往核心管理安装</button>
        <button class="toggle-btn off" id="btn-toggle-anytls" type="button" style="display:none">切换中...</button>
      </div>
    </div>
    <div class="svc-condition"><div>需绑定域名并使用受信任的证书。客户端需支持 AnyTLS。 <strong>AnyTLS 的流量暂不计入用户已用流量。</strong></div><details><summary>使用说明</summary><p>需使用 sing-box 1.12 或更高版本。首次下载并校验核心可能耗时一两分钟。可用 Clash Verge、mihomo、sing-box 或 Shadowrocket。UDP 由客户端封装转发。每位用户使用独立密码，停用、到期或超额时同步收回权限。</p></details></div>
    <div id="anytls-content-box" style="display:none">
      <div class="layout" style="margin-top:10px">
        <section class="card qr-card" style="background:var(--soft);border-color:var(--line)">
          <h2>扫码导入</h2>
          <p class="hint">机主账号的连接；其他用户请用「专属连接」</p>
          <div class="qr-frame" style="max-width:220px;margin:16px auto;padding:10px"><div id="anytls-qr-box" style="width:100%;height:auto"></div></div>
          <div class="tags"><span class="tag">AnyTLS</span><span class="tag">TLS</span><span class="tag" id="anytls-port-tag">TCP --</span></div>
        </section>
        <div class="stack">
          <section class="card" style="border-color:var(--line)">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>AnyTLS 直链 (URI)</h2><p>anytls:// 格式，导入即用</p></div></div>
            <textarea class="link" id="anytls-uri-val" aria-label="AnyTLS 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-anytls-uri" type="button">复制 AnyTLS 直链</button>
            </div>
          </section>
          <div class="svc-fields">
            <div class="svc-field">
              <div>域名 / SNI</div>
              <div id="anytls-domain-val">-</div>
            </div>
            <div class="svc-field">
              <div>监听端口</div>
              <div id="anytls-tcp-val">-</div>
            </div>
            <div class="svc-field">
              <div>sing-box 版本</div>
              <div id="anytls-ver-val">-</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
  </div>
"""


TUIC_PANEL = r"""  <div class="subtab-pane" id="sub-tuic">
  <!-- TUIC（2026-10-31 加）：由独立的 sing-box 进程 hy2-tuic 承载，与 AnyTLS 互不影响。 -->
  <section class="card" style="margin-bottom:22px">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8h17l-4-4m4 12H3l4 4M3 12h2m4 0h2m4 0h2m3 0h1"/></svg></span><div><h2>TUIC v5</h2><p>sing-box · QUIC / TLS 1.3</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="tuic-badge" style="background:var(--inset);color:var(--muted)">检测中...</span>
        <button class="button primary js-goto" data-goto="cores" id="tuic-goto-cores" type="button" style="padding:6px 14px;font-size:12px;display:none">前往核心管理安装</button>
        <button class="toggle-btn off" id="btn-toggle-tuic" type="button" style="display:none">切换中...</button>
      </div>
    </div>
    <div class="svc-condition"><div>需绑定域名、使用受信任的证书，并在云安全组放行对应 UDP 端口。 <strong>TUIC 的流量暂不计入用户已用流量。</strong></div><details><summary>使用说明</summary><p>请先在「核心管理」安装 sing-box 1.12 或更高版本。系统从 41000–49999 自动选择端口，避开主节点跳跃端口。UDP 受限时此通道也可能受影响。支持 Clash Verge、mihomo、sing-box、v2rayN、NekoBox 和 Shadowrocket 等。每位用户使用独立 UUID 和密码，停用、到期或超额时同步收回权限。</p></details></div>
    <div id="tuic-content-box" style="display:none">
      <div class="layout" style="margin-top:10px">
        <section class="card qr-card" style="background:var(--soft);border-color:var(--line)">
          <h2>扫码导入</h2>
          <p class="hint">机主账号的连接；其他用户请用「专属连接」</p>
          <div class="qr-frame" style="max-width:220px;margin:16px auto;padding:10px"><div id="tuic-qr-box" style="width:100%;height:auto"></div></div>
          <div class="tags"><span class="tag">TUIC</span><span class="tag">QUIC</span><span class="tag" id="tuic-port-tag">UDP --</span></div>
        </section>
        <div class="stack">
          <section class="card" style="border-color:var(--line)">
            <div class="card-head"><span class="svc-link-icon"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 15l6-6M8 10 6 12a4 4 0 0 0 6 6l2-2M10 8l2-2a4 4 0 1 1 6 6l-2 2"/></svg></span><div><h2>TUIC 直链 (URI)</h2><p>tuic:// 格式（v5），导入即用</p></div></div>
            <textarea class="link" id="tuic-uri-val" aria-label="TUIC 直链" readonly spellcheck="false"></textarea>
            <div class="actions">
              <button class="button primary" id="btn-copy-tuic-uri" type="button">复制 TUIC 直链</button>
            </div>
          </section>
          <div class="svc-fields">
            <div class="svc-field">
              <div>域名 / SNI</div>
              <div id="tuic-domain-val">-</div>
            </div>
            <div class="svc-field">
              <div>监听端口</div>
              <div id="tuic-tcp-val">-</div>
            </div>
            <div class="svc-field">
              <div>sing-box 版本</div>
              <div id="tuic-ver-val">-</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
  </div>
"""


CERT_PANEL = r"""  <div class="subtab-pane" id="sub-cert">
  <!-- 区块: 证书状态与到期告警
       为什么放在最前面：证书过期/临期是「昨天还好好的、今天突然连不上」里最高频的真凶，
       而自动自愈只对齐信任模型、不会去续期证书 —— 不把剩余天数摆出来就只能在掉线后才发现。 -->
  <section class="card cert-section">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 20H5V3h13v5M8 7h6M8 11h3M14 16v6l3-2 3 2v-6M13 13.5a4 4 0 1 0 8 0 4 4 0 1 0-8 0"/></svg></span><div><h2>TLS 证书</h2><p>检查剩余有效期、签发信息与续期方式。</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="cert-badge" style="background:var(--accent-soft);color:var(--accent)">检测中...</span>
      </div>
    </div>

    <div class="cert-bar">
      <div><span>剩余有效期</span><strong id="cert-daysleft" class="bbr-stat-val">--</strong></div>
      <div><span>到期时间</span><strong id="cert-notafter">--</strong></div>
    </div>

    <p id="cert-renewal-note" role="status">证书续期方式检测中...</p>
    <div class="cert-fields">
      <div><div class="cert-field-label">证书主体 (CN)</div><div class="cert-field-val" id="cert-cn">--</div></div>
      <div><div class="cert-field-label">覆盖域名 (SAN)</div><div class="cert-field-val" id="cert-sans">--</div></div>
      <div><div class="cert-field-label">签发方</div><div class="cert-field-val" id="cert-issuer">--</div></div>
      <div><div class="cert-field-label">证书类型</div><div class="cert-field-val" id="cert-type">--</div></div>
      <div><div class="cert-field-label">订阅使用的 SNI</div><div class="cert-field-val" id="cert-servername">--</div></div>
      <div><div class="cert-field-label">指纹校验 (pinSHA256)</div><div class="cert-field-val" id="cert-pin">--</div></div>
    </div>

    <div class="cert-alert" id="cert-alert"></div>
    <div class="cert-heal-note" id="cert-heal-note" style="display:none"></div>
  </section>
  </div>

"""


BBR_PANEL = r"""  <div class="subtab-pane" id="sub-bbr">
  <!-- 区块: TCP 拥塞控制加速引擎 (BBR V1 / V2 / V3) -->
  <section class="card bbr-section">
    <div class="user-header">
      <div class="svc-title"><span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 19a10 10 0 1 1 16 0H4zM12 15l5-6M5 13h1m1-5 1 1m4-4v1m6 7h1"/></svg></span><div><h2>TCP 拥塞控制</h2><p>BBR 仅作用于 TCP 连接，可选版本取决于当前内核。</p></div></div>
      <div class="svc-controls">
        <span class="status-pill" role="status" id="bbr-badge" style="background:var(--accent-soft);color:var(--accent)">检测中...</span>
        <button class="button danger" id="btn-reboot-server" type="button" style="display:none;padding:5px 12px;font-size:11.5px">立即重启服务器生效</button>
      </div>
    </div>

    <!-- 内核状态横幅 -->
    <div class="bbr-info-bar">
      <div class="svc-bbr-facts">
        <div><span>当前算法</span><strong class="bbr-stat-val" id="bbr-current-text">读取中...</strong></div>
        <div><span>排队规则</span><strong id="bbr-qdisc-text">--</strong></div>
        <div><span>系统内核</span><strong id="bbr-kernel-text">--</strong></div>
      </div>
      <div id="bbr-reboot-tip" style="display:none;background:var(--amber-bg);border:1px solid #ffd591;color:var(--amber);padding:6px 14px;border-radius:8px;font-size:12px;font-weight:700">
        新配置已写入，重启服务器后生效
      </div>
    </div>

    <!-- 横向三列高质感卡片布局 (彻底消灭挤压堆叠) -->
    <div class="svc-section-head"><h3>可选算法</h3><p>当前内核不支持的版本已禁用。</p></div>
    <div class="bbr-grid">
      <div class="bbr-card">
        <div>
          <div class="bbr-card-head">
            <span class="bbr-card-title">BBR V1</span>
            <span class="svc-version-tag">基础版</span>
          </div>
          <p class="bbr-card-desc">首代 BBR 算法，通过带宽和往返时延估算合适的发送速率。</p>
        </div>
        <button class="bbr-btn v1 btn-apply-bbr" data-version="v1" type="button">启用 BBR V1</button>
      </div>

      <div class="bbr-card">
        <div>
          <div class="bbr-card-head">
            <span class="bbr-card-title">BBR V2</span>
            <span class="svc-version-tag">排队延迟</span>
          </div>
          <p class="bbr-card-desc">在带宽和时延之外，结合丢包及 ECN 信号调整发送速率。</p>
        </div>
        <button class="bbr-btn v2 btn-apply-bbr" data-version="v2" type="button">启用 BBR V2</button>
      </div>

      <div class="bbr-card">
        <div>
          <div class="bbr-card-head">
            <span class="bbr-card-title">BBR V3</span>
            <span class="svc-version-tag">长距离传输</span>
          </div>
          <p class="bbr-card-desc">进一步调整带宽探测和丢包响应，适用于需要评估长距离传输表现的场景。</p>
        </div>
        <button class="bbr-btn v3 btn-apply-bbr" data-version="v3" type="button">启用 BBR V3</button>
      </div>
    </div>
  </section>
  </div>
</div>

"""


CORES_PANEL = r"""<!-- Tab 3: 集群与通用 REST API 对接视图 -->
<!-- 核心管理（2026-10-28）：所有核心集中在这里看装没装、版本与服务状态，
     Xray / sing-box 在这里单独安装；各协议页只负责启停，不再各自放安装按钮。 -->
<div class="tab-pane" id="pane-cores">
  <header class="sys-header">
    <div><h2>核心管理</h2><p>查看节点服务的运行状态，安装或维护协议组件。</p></div>
    <button class="button" id="btn-refresh-cores" type="button"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 4v6h-6M4 20v-6h6M20 10a8.3 8.3 0 0 0-15-3m-1 7a8.3 8.3 0 0 0 15 3"/></svg>刷新状态</button>
  </header>
  <div class="core-grid" id="core-grid"><div class="core-empty" role="status">正在读取核心状态…</div></div>
</div>

"""


def admin_cluster(teyir_block, api_host, sub_port, api_key_str, pin_block):
    return f"""<div class="tab-pane" id="pane-cluster">
  <header class="sys-header">
    <div><h2>接入控制台与 API</h2><p>选择管理方式。凭据隐藏时也可以直接复制。</p></div>
    <button class="button" type="button" id="sys-reveal" aria-pressed="false" aria-controls="sys-credentials">
      {portal_icon("eye")}{portal_icon("eye-off")}<span>显示凭据</span>
    </button>
  </header>
  <div class="sys-credentials" id="sys-credentials">
{teyir_block}
    <section class="card sys-rest">
      <div class="sys-title"><span class="sys-icon">{portal_icon("link")}</span><div>
        <h3>REST API</h3><p>供商城、机器人或自建服务管理用户及配额。</p>
      </div></div>
      <div class="sys-value-row">
        <div><div class="sys-label">API 基础地址</div>
          <div class="api-key-code" id="api-base-val">https://{html.escape(api_host)}:{sub_port}</div>
        </div>
        <button class="button" type="button" data-copy="api-base-val" data-orig="复制地址">复制地址</button>
      </div>
      <div class="sys-value-row">
        <div><div class="sys-label">Bearer API Key</div>
          <div class="sys-mask">{"•••• •••• •••• ••••" if api_key_str else "未设置"}</div>
          <div class="sys-secret" hidden><div class="api-key-code" id="api-key-val">{html.escape(api_key_str)}</div></div>
        </div>
        <button class="button" type="button" data-copy="api-key-val" data-orig="复制 Key" {"" if api_key_str else "disabled"}>复制 Key</button>
      </div>
      {pin_block}
      <p class="sys-aside">{portal_icon("shield")}API Key 仅用于接口鉴权。管理门户需使用用户名和密码，请妥善保管。</p>
    </section>
  </div>

  <section class="card sys-api">
    <h3>接口示例</h3>
    <p>请求头使用 <code>Authorization: Bearer &lt;API_KEY&gt;</code>，提交 JSON 时添加 <code>Content-Type: application/json</code>。</p>
    <details>
      <summary><b>POST</b><code>/api/v1/users/create</code><strong>开通用户</strong>{portal_icon("next")}</summary>
      <div class="sys-example"><pre>{{
  "user_id": "buyer_01",
  "password": "custom_password",
  "duration_days": 30,
  "traffic_gb": 100,
  "ip_limit": 1,
  "note": "客户订单"
}}</pre>
        <p>成功时返回 <code>ok: true</code>、节点直链 <code>uri</code> 和 <code>clash</code> 配置。</p>
      </div>
    </details>
    <details>
      <summary><b>POST</b><code>/api/v1/users/renew</code><strong>续期与加量</strong>{portal_icon("next")}</summary>
      <div class="sys-example"><pre>{{"user_id": "buyer_01", "extend_days": 30, "add_traffic_gb": 100}}</pre></div>
    </details>
    <details>
      <summary><b>POST</b><code>/api/v1/users/delete</code><strong>删除用户</strong>{portal_icon("next")}</summary>
      <div class="sys-example"><pre>{{"user_id": "buyer_01"}}</pre></div>
    </details>
    <details>
      <summary aria-label="GET /api/v1/node/meta 节点信息与用户数"><b class="sys-get">GET</b><code>/api/v1/node/meta</code><strong>节点信息与用户数</strong>{portal_icon("next")}</summary>
      <div class="sys-example">
        <p>返回不含密钥的节点信息 <code>meta</code>、用户总数 <code>users_count</code> 和服务器时间 <code>time</code>。总数含机主、停用及过期账号。通过 <code>GET /api/v1/users/list</code> 查询各用户用量。</p>
        <pre>meta: public_ip, server_name, listen_port, subscription_port, hop_port_range, cert_type, is_insecure</pre>
      </div>
    </details>
  </section>
</div>

"""


def admin_versions(version, field_clash_cfg, copy_clash_cfg, field_sing_cfg, copy_sing_cfg):
    return f"""<div class="tab-pane" id="pane-configs">
  <header class="sys-header">
    <div><h2>系统与版本</h2><p>对比当前安装与远端版本，按需更新组件。</p></div>
    <button class="button" id="btn-recheck-update" type="button"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 4v6h-6M4 20v-6h6M20 10a8.3 8.3 0 0 0-15-3m-1 7a8.3 8.3 0 0 0 15 3"/></svg>重新检测</button>
  </header>
  <section class="card sys-versions" aria-label="组件版本">
    <div class="sys-version">
      <span class="sys-icon">{portal_icon("bolt")}</span>
      <div><h3>Hysteria 2</h3><p>服务端核心</p></div>
      <div class="sys-version-value" id="core-ver-display">检测中...</div>
      <button class="button primary" id="btn-update-core" type="button" style="display:none">一键升级核心</button>
    </div>
    <div class="sys-version">
      <span class="sys-icon">{portal_icon("layers")}</span>
      <div><h3>控制面板</h3><p>v{version} · 整包指纹</p></div>
      <div class="sys-version-value" id="portal-ver-display">检测中...</div>
      <button class="button primary" id="btn-update-portal" type="button" style="display:none">一键更新面板</button>
    </div>
    <div class="sys-version">
      <span class="sys-icon">{portal_icon("shield")}</span>
      <div><h3>AmneziaWG</h3><p>hy2-awgctl 引擎</p></div>
      <div class="sys-version-value" id="awg-ver-display">检测中...</div>
      <button class="button primary" id="btn-update-awg-engine" type="button" style="display:none">一键更新 AWG</button>
    </div>
    <div id="update-status-msg" role="status" aria-live="polite"></div>
    <details class="sys-advice">
      <summary>更新与备份说明</summary>
      <p>面板按六个文件的整包内容指纹与 main 分支比对。文件缺失或内容不同时提示更新，检测结果缓存 5 分钟。</p>
      <p>更新面板会备份旧文件、替换整包并重启面板。升级官方核心会替换自定义补丁，更新 AWG 引擎不影响已发放的客户端配置。</p>
    </details>
  </section>
  <h2 class="sys-group">客户端配置</h2>
  <div class="sys-configs">
    <section class="card">
      <div class="sys-title"><span class="sys-file-type">YML</span><div><h3>Clash / Mihomo</h3><p>clash.yaml</p></div></div>
      <div class="sys-actions">{copy_clash_cfg}<a class="button" href="clash.yaml" download="clash.yaml">{portal_icon("download")}下载配置</a></div>
      <details class="sys-preview"><summary>预览 YAML</summary>{field_clash_cfg}</details>
    </section>
    <section class="card">
      <div class="sys-title"><span class="sys-file-type">JSON</span><div><h3>sing-box</h3><p>sing-box.json</p></div></div>
      <div class="sys-actions">{copy_sing_cfg}<a class="button" href="sing-box.json" download="sing-box.json">{portal_icon("download")}下载配置</a></div>
      <details class="sys-preview"><summary>预览 JSON</summary>{field_sing_cfg}</details>
    </section>
  </div>
</div>

"""


def admin_dialogs():
    return f"""<div class="security">{portal_icon("shield")}链接和二维码包含连接凭据，请勿公开分享或发送截图给他人。</div>
<p id="copy-status" class="status" role="status" aria-live="polite"></p>

<!-- 入站代理创建成功高颜值模态框 (现代轻奢 + 二维码) -->
<div class="modal-backdrop" id="proxy-modal" role="dialog" aria-modal="true" aria-labelledby="pm-title">
  <div class="pm-card">
    <div class="modal-head">
      <div>
        <h2 id="pm-title" style="margin:0;font-size:19px;color:var(--accent);display:flex;align-items:center;gap:6px">
          <span class="svc-emblem"><svg class="svc-glyph" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12l5 5L20 7"/></svg></span><span>入站代理已创建</span>
        </h2>
        <p style="font-size:12px;margin-top:2px;color:var(--muted)">以下链接包含账号和密码，请仅分享给授权用户。</p>
      </div>
      <button class="modal-close" type="button" id="pm-close" aria-label="关闭">&times;</button>
    </div>

    <!-- 顶部主连接节点 Banner -->
    <div class="pm-banner">
      <div class="pm-host-box">
        <span class="proxy-type" id="res-ptype-badge">SOCKS5</span>
        <div class="pm-host-val"><span id="res-phost">—</span> :<span class="pm-port-val" id="res-pport">—</span></div>
      </div>
      <span class="pm-status-tag">已创建</span>
    </div>

    <!-- 中间对称凭据卡片 (告别孤立留白) -->
    <div class="pm-cred-grid">
      <div class="pm-cred-card">
        <div>
          <div class="pm-cred-lbl">用户名</div>
          <div class="pm-cred-val" id="res-puser">—</div>
        </div>
        <button class="button" type="button" style="padding:4px 8px;font-size:11px" data-copy-field="res-puser">复制</button>
      </div>
      <div class="pm-cred-card">
        <div>
          <div class="pm-cred-lbl">密码</div>
          <div class="pm-cred-val" id="res-ppass">—</div>
        </div>
        <button class="button" type="button" style="padding:4px 8px;font-size:11px" data-copy-field="res-ppass">复制</button>
      </div>
    </div>

    <!-- 二维码与链接复合展示区 (左侧扫码 · 右侧直链) -->
    <div class="pm-main-grid">
      <div style="display:flex;flex-direction:column;align-items:center;gap:6px">
        <div class="pm-qr-frame" id="res-pqr">
          <span style="font-size:11px;color:var(--muted)">生成中...</span>
        </div>
        <span style="font-size:11px;color:var(--muted);font-weight:600">客户端扫码导入</span>
      </div>

      <div class="pm-links-stack">
        <div>
          <div style="font-size:11px;font-weight:700;color:var(--muted);margin-bottom:4px">直连地址</div>
          <div class="pm-code-box">
            <input class="pm-code-input" id="res-purl" aria-label="代理标准直连 URL" readonly value="">
            <button class="button primary" id="btn-copy-purl" type="button" style="padding:4px 12px;font-size:11px;white-space:nowrap">复制 URL</button>
          </div>
        </div>
        <div>
          <div style="font-size:11px;font-weight:700;color:var(--muted);margin-bottom:4px">通用格式 · Host:Port:User:Pass</div>
          <div class="pm-code-box">
            <input class="pm-code-input" id="res-pfmt" aria-label="代理 Host:Port:User:Pass 格式" readonly value="">
            <button class="button" id="btn-copy-pfmt" type="button" style="padding:4px 12px;font-size:11px;white-space:nowrap">复制格式</button>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>


<!-- 操作确认 -->
<div class="modal-backdrop" id="custom-confirm-modal" role="dialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-text">
  <div class="confirm-card">
    <div class="confirm-icon-box" id="confirm-icon" aria-hidden="true"></div>
    <div class="confirm-title" id="confirm-title">请确认操作</div>
    <div class="confirm-text" id="confirm-text">确定要执行此操作吗？</div>
    <div class="confirm-actions">
      <button class="confirm-btn cancel" id="confirm-btn-cancel" type="button">取消</button>
      <button class="confirm-btn primary" id="confirm-btn-ok" type="button">确定执行</button>
    </div>
  </div>
</div>

<!-- 错误提示模态框（非阻塞、支持复制长错误信息） -->
<div class="modal-backdrop" id="custom-error-modal" role="alertdialog" aria-modal="true" aria-labelledby="error-modal-title" aria-describedby="error-modal-text">
  <div class="error-modal-card">
    <div class="error-modal-head">
      <div class="confirm-icon-box danger" aria-hidden="true"></div>
      <div class="confirm-title" id="error-modal-title">操作未能完成</div>
    </div>
    <pre class="error-modal-body" id="error-modal-text"></pre>
    <div class="confirm-actions">
      <button class="confirm-btn cancel" id="error-modal-copy" type="button">复制错误信息</button>
      <button class="confirm-btn primary" id="error-modal-close" type="button">知道了</button>
    </div>
  </div>
</div>
<div class="toast-container" id="toast-container" role="status" aria-live="polite"></div>

<!-- 专属用户连接模态框 -->
<div class="modal-backdrop" id="user-modal" role="dialog" aria-modal="true" aria-labelledby="um-title">
  <div class="modal-card">
    <div class="modal-head">
      <div>
        <h2 id="um-title">专属用户连接</h2>
        <p id="um-sub"></p>
      </div>
      <button class="modal-close" type="button" id="um-close" aria-label="关闭">&times;</button>
    </div>
    <div id="um-body"></div>
  </div>
</div>

</main></div><script>{THEME_SCRIPT}</script><script>{SCRIPT}</script></body></html>"""


# 纯静态分区在模块加载时组合一次，不随每次用户列表刷新反复格式化。
ADMIN_SERVICES = ''.join((PROXIES_NAV, INGRESS_PANEL, WARP_PANEL, OUTBOUND_PANEL, AWG_PANEL))
ADMIN_CHANNELS = ''.join((CHANNELS_NAV, REALITY_PANEL, VMESS_PANEL, VLESSENC_PANEL, XHTTP_PANEL,
                          ANYTLS_PANEL, TUIC_PANEL, CERT_PANEL, BBR_PANEL))
