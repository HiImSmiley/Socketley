// The idp admin page, whole: markup, its own style and script. The storage interface's stylesheet and helpers go
// in at /*STYLE*/ and /*KIT*/ (idp_admin.cpp), so it looks and behaves as they and the SQL studio do.
constexpr std::string_view idp_admin_page = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#07080c">
<title>Accounts</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x2='1' y2='1'%3E%3Cstop stop-color='%23c084fc'/%3E%3Cstop offset='.55' stop-color='%23f472b6'/%3E%3Cstop offset='1' stop-color='%23fb923c'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='6' fill='url(%23g)'/%3E%3Cpath d='M14.5 9.5a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM13.6 11.8 18 16.2v2.3h-2.3v-1.6h-1.6v-1.6l-2-2' fill='none' stroke='%23fff' stroke-width='1.9' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
/*STYLE*/
/* ── the admin page's own ── */
input[type=checkbox]{appearance:none;-webkit-appearance:none;margin:0;width:17px;height:17px;flex:none;border-radius:5px;border:1.5px solid rgba(255,255,255,.28);background:rgba(255,255,255,.04);
  display:inline-grid;place-content:center;cursor:pointer;vertical-align:middle;transition:background .12s,border-color .12s}
input[type=checkbox]:hover{border-color:rgba(var(--glow),.8)}
input[type=checkbox]:checked{background:var(--a1);border-color:var(--a1)}
input[type=checkbox]::before{content:"";width:9px;height:9px;clip-path:polygon(14% 44%,0 65%,50% 100%,100% 16%,80% 0%,43% 62%);background:var(--on);transform:scale(0);transition:transform .1s}
input[type=checkbox]:checked::before{transform:scale(1)}
input[type=checkbox]:focus-visible{outline:2px solid rgba(var(--glow),.8);outline-offset:2px}
#side .nav .n{margin-left:auto;font-size:11px;color:var(--dim);font-variant-numeric:tabular-nums}
#side .sec{padding:14px 10px 4px;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--dim)}
#side .grow{flex:1}
#side .foot{border-top:1px solid var(--line);margin-top:8px;padding-top:8px}
#top .acts{display:flex;gap:8px;align-items:center}
.proof{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 11px;border-radius:999px;font-size:12px;font-weight:600;color:#bfe9d6;
  background:rgba(52,211,153,.1);border:1px solid rgba(52,211,153,.28);font-variant-numeric:tabular-nums}
.proof .i{width:14px;height:14px;color:#34d399}
.th-h{display:flex;align-items:flex-end;gap:16px;flex-wrap:wrap;padding:22px 24px 14px}
.th-h h1{margin:0;font-size:26px;font-weight:850;letter-spacing:-.02em;display:flex;align-items:center;gap:14px;min-width:0}
.th-h h1 .hb{width:38px;height:38px;border-radius:12px;display:flex;align-items:center;justify-content:center;background:var(--grad);color:var(--on);box-shadow:0 8px 22px -10px rgba(var(--glow),.9);flex:none}
.th-h h1 .hb .i{width:20px;height:20px;stroke-width:2.1}
.th-h h1 span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.th-h h1 small{font-size:14px;font-weight:500;color:var(--mut)}
.th-h .sub{color:var(--mut);font-size:13px;margin-top:5px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.th-h .sp{flex:1}
.th-h .hacts{display:flex;gap:8px;flex-wrap:wrap}
.body{padding:0 24px 80px}
.bar{display:flex;align-items:center;gap:10px;padding:0 24px 14px;flex-wrap:wrap}
.bar .sp{flex:1}
.bar .sbox{position:relative}
.bar .sbox .i{position:absolute;left:12px;top:50%;transform:translateY(-50%);width:16px;height:16px;color:var(--dim);pointer-events:none}
.bar .sbox .inp{width:320px;height:38px;padding-left:36px}
.btn.sm{height:32px;padding:0 11px;font-size:12.5px;gap:.4rem;border-radius:9px}.btn.sm .i{width:16px;height:16px}
.statrow{display:grid;grid-template-columns:repeat(auto-fit,minmax(128px,1fr));gap:12px;margin:0 0 26px}
.stat{padding:14px 16px;border-radius:14px;background:rgba(18,21,31,.7);border:1px solid var(--line);text-align:left;transition:border-color .15s,background .15s}
button.stat{cursor:pointer}
button.stat:hover{border-color:rgba(var(--glow),.5);background:rgba(24,28,42,.8)}
.stat b{display:block;font-size:24px;font-weight:800;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.stat span{font-size:12.5px;color:var(--mut)}
.stat.warn b{color:#fbbf24}.stat.bad b{color:var(--bad)}
.h2{display:flex;align-items:center;gap:10px;margin:26px 0 10px}
.h2:first-child{margin-top:4px}
.h2 h3{margin:0;font-size:15px;font-weight:750}
.h2 .cnt{color:var(--dim);font-size:13px;font-weight:600}
.h2 .sp{flex:1}
.hint{color:var(--mut);font-size:13px;line-height:1.55;margin:0 0 12px;max-width:720px}
.hint code{font-family:var(--mono);font-size:12px;background:rgba(255,255,255,.06);border:1px solid var(--line);border-radius:5px;padding:1px 5px}
/* a person's mark: initials on a colour of their own */
.av{flex:none;width:34px;height:34px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font:700 13px/1 Inter,system-ui,sans-serif;color:#fff;
  background:linear-gradient(135deg,hsl(var(--h) 70% 58%),hsl(calc(var(--h) + 40) 70% 46%));box-shadow:inset 0 0 0 1px rgba(255,255,255,.12)}
.av.lg{width:56px;height:56px;font-size:20px}
.av.sm{width:24px;height:24px;font-size:10px}
.av.off{filter:grayscale(1);opacity:.55}
.av.sq{border-radius:10px}
/* the people table */
.tw{border:1px solid var(--line2);border-radius:14px;overflow:hidden;background:rgba(10,12,19,.72)}
.pt{width:100%;border-collapse:separate;border-spacing:0;font-size:13.5px}
.pt th{font-size:11px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--dim);text-align:left;padding:11px 14px;border-bottom:1px solid var(--line2);background:#121624;white-space:nowrap}
.pt td{padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:middle}
.pt tr:last-child td{border-bottom:0}
.pt tbody tr{cursor:pointer;transition:background .1s}
.pt tbody tr:hover td{background:rgba(255,255,255,.03)}
.pt .who{display:flex;align-items:center;gap:12px;min-width:0}
.pt .who div{min-width:0}
.pt .who b{display:block;font-weight:650;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pt .who small{display:block;color:var(--mut);font:12px var(--mono);margin-top:2px}
.pt td.mail{color:var(--mut);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pt td.dt{color:var(--mut);white-space:nowrap;font-size:12.5px}
.pt td.st{white-space:nowrap}
.pt td.go{width:1%;color:var(--dim)}.pt td.go .i{width:16px;height:16px}
.pt tr.off .who b{color:var(--mut)}
.pt.clients tbody tr{cursor:default}
.pt .mono{font-family:var(--mono);font-size:12.5px}
/* marks of state and groups */
.chip{display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 9px;border-radius:999px;font:600 11.5px/1 Inter,system-ui,sans-serif;white-space:nowrap;
  color:#d9dcea;background:rgba(255,255,255,.07);border:1px solid var(--line2)}
.chip .i{width:12px;height:12px;stroke-width:2.4}
.chip.adm{color:var(--on);background:var(--grad);border-color:transparent;box-shadow:0 4px 12px -6px rgba(var(--glow),.9)}
.chip.grp{color:var(--c);background:color-mix(in srgb,var(--c) 13%,transparent);border-color:color-mix(in srgb,var(--c) 28%,transparent)}
.chip.ok{color:#6ee7b7;background:rgba(52,211,153,.1);border-color:rgba(52,211,153,.28)}
.chip.warn{color:#fcd34d;background:rgba(251,191,36,.1);border-color:rgba(251,191,36,.3)}
.chip.bad{color:#fda4af;background:rgba(251,88,118,.11);border-color:rgba(251,88,118,.34)}
.chip.mut{color:var(--mut)}
.chips{display:flex;gap:5px;flex-wrap:wrap}
.chip button{display:inline-flex;margin-right:-4px;color:inherit;opacity:.7}.chip button:hover{opacity:1}
.chip button .i{width:11px;height:11px}
/* a person */
.cols{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:16px;align-items:start}
.panel{border:1px solid var(--line);border-radius:16px;background:rgba(18,21,31,.62);padding:18px 18px 14px}
.panel>.ch{display:flex;align-items:center;gap:10px;margin:0 0 12px}
.panel>.ch .i{width:17px;height:17px;color:var(--a1)}
.panel>.ch h3{margin:0;font-size:14.5px;font-weight:750}
.panel>.ch .sp{flex:1}
.kv{display:grid;grid-template-columns:130px minmax(0,1fr);gap:0;font-size:13.5px}
.kv>div{padding:9px 0;border-top:1px solid var(--line);min-width:0}
.kv>div:nth-child(-n+2){border-top:0}
.kv .k{color:var(--mut)}
.kv .v{overflow-wrap:anywhere}
.kv .v.mono{font:12.5px var(--mono)}
.kv .v .none{color:var(--dim)}
.row{display:flex;align-items:center;gap:12px;padding:10px 0;border-top:1px solid var(--line)}
.panel>.ch+.row,.panel>.hint+.row{border-top:0}
.row .ic{width:34px;height:34px;border-radius:10px;display:flex;align-items:center;justify-content:center;background:rgba(255,255,255,.05);border:1px solid var(--line);flex:none}
.row .ic .i{width:17px;height:17px;color:var(--mut)}
.row .ic.on{background:rgba(52,211,153,.1);border-color:rgba(52,211,153,.3)}.row .ic.on .i{color:#34d399}
.row .ic.warn{background:rgba(251,191,36,.1);border-color:rgba(251,191,36,.3)}.row .ic.warn .i{color:#fbbf24}
.row .tx{flex:1;min-width:0}
.row .tx b{display:block;font-size:13.5px;font-weight:650}
.row .tx small{display:block;color:var(--mut);font-size:12.5px;margin-top:2px}
.row .btn.sm{flex:none}
.nothing{color:var(--dim);font-size:13px;padding:6px 0 4px}
.danger{border-color:rgba(251,88,118,.3);background:rgba(251,88,118,.04)}
.danger>.ch .i{color:var(--bad)}
/* groups */
.gcards{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
.gcard{display:flex;flex-direction:column;gap:12px;padding:16px;border-radius:16px;background:rgba(18,21,31,.7);border:1px solid var(--line);cursor:pointer;text-align:left;transition:border-color .15s,transform .15s}
.gcard:hover{border-color:rgba(var(--glow),.5);transform:translateY(-2px)}
.gcard .t{display:flex;align-items:center;gap:10px}
.gcard .t .gi{width:34px;height:34px;border-radius:10px;display:flex;align-items:center;justify-content:center;background:color-mix(in srgb,var(--c) 16%,transparent);color:var(--c);flex:none}
.gcard .t .gi .i{width:18px;height:18px}
.gcard .t b{font-size:15px;font-weight:750;display:block}
.gcard .t small{color:var(--mut);font-size:12.5px}
.stack{display:flex;align-items:center}.stack .av{width:30px;height:30px;font-size:11px;margin-left:-4px;box-shadow:0 0 0 2.5px #141824}.stack .av:first-child{margin-left:0}
.stack .more{margin-left:6px;color:var(--mut);font-size:12px;align-self:center}
/* attention */
.alist{display:flex;flex-direction:column;gap:8px}
.aitem{display:flex;align-items:center;gap:12px;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:rgba(18,21,31,.62);cursor:pointer;text-align:left;width:100%}
.aitem:hover{border-color:rgba(var(--glow),.45)}
.aitem .tx{flex:1;min-width:0}.aitem .tx b{font-weight:650}.aitem .tx small{display:block;color:var(--mut);font-size:12.5px;margin-top:2px}
.aitem>.i{width:16px;height:16px;color:var(--dim)}
.allgood{display:flex;align-items:center;gap:12px;padding:16px;border-radius:14px;border:1px solid rgba(52,211,153,.25);background:rgba(52,211,153,.06);color:#bfe9d6;font-size:13.5px}
.allgood .i{color:#34d399;width:20px;height:20px}
/* dialogs */
.dlg .fv{margin-bottom:12px}
.dlg .fv>label{display:block;font-size:12.5px;font-weight:600;color:var(--mut);margin-bottom:6px}
.dlg .fv .inp{width:100%}
.dlg .fv .fnote{font-size:12px;color:var(--dim);margin-top:5px}
.dlg .inl{display:flex;gap:8px}.dlg .inl .inp{flex:1;min-width:0}.dlg .inl .btn{height:38px;flex:none}
.dlg .chk{display:flex;align-items:center;gap:9px;margin:10px 0 2px;color:var(--fg);font-size:13px;cursor:pointer}
.dlg .two{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.dlg .err{color:var(--bad);font-size:12.5px;min-height:18px;margin-top:6px}
.dlg .lead{color:var(--mut);font-size:13px;margin:0 0 14px;line-height:1.55}
.gpick{display:flex;flex-wrap:wrap;gap:6px;padding:8px;border-radius:10px;border:1px solid var(--line);background:rgba(255,255,255,.03);min-height:42px;align-items:center}
.gpick input{flex:1;min-width:120px;background:none;border:0;outline:none;color:inherit;font:inherit;font-size:13px;padding:3px 4px}
.gsug{display:flex;flex-wrap:wrap;gap:5px;margin-top:7px}
.gsug button{height:24px;padding:0 9px;border-radius:999px;font-size:11.5px;font-weight:600;color:var(--mut);border:1px dashed var(--line2)}
.gsug button:hover{color:var(--fg);border-color:rgba(var(--glow),.6)}
.secret{display:flex;align-items:center;gap:8px;padding:12px 14px;border-radius:12px;background:#0b0d13;border:1px solid var(--line2);font:14px var(--mono);letter-spacing:.04em;margin-top:4px}
.secret span{flex:1;overflow-wrap:anywhere}
.empty{text-align:center;padding:54px 20px}
@media (max-width:1000px){.cols{grid-template-columns:1fr}}
@media (max-width:760px){.th-h{padding:16px}.bar,.body{padding-left:16px;padding-right:16px}.bar .sbox .inp{width:100%}.bar .sbox{flex:1}
  .pt .hide-s{display:none}.kv{grid-template-columns:105px minmax(0,1fr)}.dlg .two{grid-template-columns:1fr}}
</style>
</head>
<body>
<div id="aurora"><i></i><i></i><i></i></div>
<div id="app">
  <aside id="side">
    <div class="logo" id="logo"><div class="mk"><svg viewBox="0 0 24 24"><path d="M14.5 9.5a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM13.6 11.8 18 16.2v2.3h-2.3v-1.6h-1.6v-1.6l-2-2"/></svg></div><span id="ltitle">Accounts</span></div>
    <button class="nav" id="nHome"></button>
    <button class="nav" id="nPeople"></button>
    <button class="nav" id="nGroups"></button>
    <button class="nav" id="nApps"></button>
    <div class="grow"></div>
    <div class="foot">
      <div class="themes" id="themes"></div>
      <button class="nav" id="nMine"></button>
      <button class="nav" id="nOut"></button>
    </div>
  </aside>
  <div id="main">
    <div id="top">
      <button class="ib" id="menuB"></button>
      <nav class="crumbs" id="crumbs"></nav>
      <div class="acts" id="tacts"></div>
    </div>
    <div id="scroll"><div id="content"></div></div>
  </div>
</div>
<div id="toasts"></div>
<script>
/*KIT*/
// ─── the admin page ─────────────────────────────────────────────────────────
Object.assign(P, {
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5 17 11"/>',
  app: '<rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/><rect x="3.5" y="13.5" width="7" height="7" rx="2"/><rect x="13.5" y="13.5" width="7" height="7" rx="2"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="m3.5 6.5 8.5 6.5 8.5-6.5"/>',
  ban: '<circle cx="12" cy="12" r="8.5"/><path d="m6 6 12 12"/>',
  phone: '<rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M11 18h2"/>',
  drive: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M5.5 13 8 5h8l2.5 8M7 16.5h.01"/>',
  tag: '<path d="M3.5 12.5V4.5a1 1 0 0 1 1-1h8l8 8-9 9z"/><circle cx="8" cy="8" r="1.5"/>',
  alert: '<path d="M12 4 2.5 20h19z"/><path d="M12 10v4.5M12 17.5h.01"/>',
  shieldok: '<path d="M12 3 4.5 6v5.5c0 4.5 3.2 8.2 7.5 9.5 4.3-1.3 7.5-5 7.5-9.5V6z"/><path d="m8.8 12 2.2 2.2 4.2-4.4"/>',
  door: '<path d="M14 4H6.5v16H14"/><path d="M10 12h10M17 9l3 3-3 3"/>',
  dice: '<rect x="3.5" y="3.5" width="17" height="17" rx="3.5"/><path d="M8.5 8.5h.01M15.5 8.5h.01M12 12h.01M8.5 15.5h.01M15.5 15.5h.01" stroke-width="3"/>',
  fields: '<path d="M4 6h7M4 12h7M4 18h7M14 6h6M14 12h6M14 18h6"/>',
});

const S = { st: null, view: { v: 'home' }, q: '', only: 'all', proofEnd: 0 };
const ME = () => S.st.me;
const users = () => S.st.users;
const userBy = n => users().find(u => u.username === n);
const groupsOf = u => (u.groups || '').split(',').map(s => s.trim()).filter(Boolean);
const isAdmin = u => groupsOf(u).includes('admins');
const shown = u => u.name || u.username;
const initials = u => { const w = shown(u).trim().split(/\s+/).filter(Boolean); return ((w[0] || '?')[0] + (w.length > 1 ? w[w.length - 1][0] : (w[0] || '')[1] || '')).toUpperCase(); };
const ago = s => s ? when(s * 1000) : '';
const day = s => s ? new Date(s * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '';
function avatar(u, cls) { return el('span', { class: 'av' + (cls ? ' ' + cls : '') + (u.disabled ? ' off' : ''), style: '--h:' + hue(u.username), text: initials(u) }); }
function groupChip(g, remove) {
  if (g === 'admins') return el('span', { class: 'chip adm' }, ico('shield'), el('span', { text: 'admins' }), remove ? el('button', { title: say('Remove'), onclick: remove }, ico('close')) : null);
  return el('span', { class: 'chip grp', style: '--c:hsl(' + hue(g) + ' 75% 72%)' }, el('span', { text: g }), remove ? el('button', { title: say('Remove'), onclick: remove }, ico('close')) : null);
}
function stateChips(u) {
  const out = [];
  if (u.disabled) out.push(el('span', { class: 'chip bad' }, ico('ban'), el('span', { text: say('Disabled') })));
  if (u.totp) out.push(el('span', { class: 'chip ok', title: say('Signs in with a code from an authenticator app') }, ico('phone'), el('span', { text: '2FA' })));
  if (u.reset) out.push(el('span', { class: 'chip warn', title: say('Must set a new password at the next sign-in') }, ico('key'), el('span', { text: say('New password due') })));
  if (!u.password) out.push(el('span', { class: 'chip mut', title: say('Cannot sign in with a password yet') }, ico('lock'), el('span', { text: say('No password') })));
  return out;
}

// ─── talking to the provider ────────────────────────────────────────────────
async function api(path, body) {
  const r = await fetch('/admin/api/' + path, body === undefined ? { credentials: 'same-origin', headers: { 'X-Idp-Admin': '1' } } :
    { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Idp-Admin': '1' }, body: JSON.stringify(body) });
  let j = null;
  try { j = await r.json(); } catch (e) {}
  if (r.status === 401) { location.href = '/login?rd=%2Fadmin'; throw new Error(say('Not signed in')); }
  if (!r.ok) { const e = new Error((j && j.message) || r.statusText || ('HTTP ' + r.status)); e.prove = j && j.prove; throw e; }
  return j;
}
async function load() {
  S.st = await api('state');
  S.proofEnd = S.st.me.proved ? Date.now() + S.st.me.proved * 1000 : 0;
  paintSide(); paintProof();
}
// One change, as `socketley <idp> user` makes it. Asked to confirm first where the last confirmation is over.
async function change(args, done) {
  if (S.proofEnd <= Date.now() && !(await prove())) return null;
  try {
    const j = await api('run', { args });
    await load();
    if (done) toast(done);
    rerender();
    return j;
  } catch (e) {
    if (e.prove) { S.proofEnd = 0; if (await prove()) return change(args, done); return null; }
    fail(e);
    return null;
  }
}
function prove() {
  return new Promise(res => {
    let done = false;
    const code = ME().totp;
    const inp = el('input', { class: 'inp', type: code ? 'text' : 'password', inputmode: code ? 'numeric' : null, autocomplete: code ? 'one-time-code' : 'current-password', placeholder: code ? '123456' : '' });
    const err = el('div', { class: 'err' });
    const go = async () => {
      if (!inp.value) { inp.focus(); return; }
      okb.disabled = true; err.textContent = '';
      try {
        const j = await api('prove', code ? { code: inp.value.trim() } : { password: inp.value });
        S.proofEnd = Date.now() + j.proved * 1000; paintProof();
        done = true; L.close(); res(true);
      } catch (e) { err.textContent = e.message; inp.select(); }
      finally { okb.disabled = false; }
    };
    const okb = btn('shieldok', say('Confirm'), go, 'pri');
    const L = modal(say('Confirm it is you'), [
      el('p', { class: 'lead', text: code ? say('Before you change accounts, enter the code your authenticator app shows. It holds for ten minutes.')
        : say('Before you change accounts, enter your password again. It holds for ten minutes.') }),
      el('div', { class: 'fv' }, el('label', { text: code ? say('Code') : say('Password') }), inp), err],
      [btn(null, say('Cancel'), () => L.close()), okb]);
    L.onclose = () => { if (!done) res(false); };
    L.box.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); go(); } });
    setTimeout(() => inp.focus(), 30);
  });
}
function paintProof() {
  const T = $('#tacts'), old = T.querySelector('.proof');
  if (old) old.remove();
  const left = Math.round((S.proofEnd - Date.now()) / 60000);
  if (S.proofEnd > Date.now()) T.prepend(el('span', { class: 'proof', title: say('Changes need no confirmation until then') }, ico('shieldok'), el('span', { text: say('Confirmed · % min', Math.max(1, left)) })));
}
setInterval(paintProof, 30000);

// ─── frame ──────────────────────────────────────────────────────────────────
function navBtn(id, icon, label, fn, n) {
  const b = $(id); b.textContent = '';
  b.append(ico(icon), el('span', { text: say(label) }));
  if (n != null) b.append(el('span', { class: 'n', text: n }));
  b.onclick = fn;
}
function allGroups() {
  const m = new Map();
  for (const u of users()) for (const g of groupsOf(u)) { if (!m.has(g)) m.set(g, []); m.get(g).push(u); }
  return [...m.entries()].sort((a, b) => a[0] === 'admins' ? -1 : b[0] === 'admins' ? 1 : a[0].localeCompare(b[0]));
}
function paintSide() {
  navBtn('#nHome', 'home', 'Overview', () => go({ v: 'home' }));
  navBtn('#nPeople', 'users', 'People', () => go({ v: 'people' }), users().length);
  navBtn('#nGroups', 'tag', 'Groups', () => go({ v: 'groups' }), allGroups().length);
  navBtn('#nApps', 'app', 'Applications', () => go({ v: 'apps' }), S.st.clients.length);
  navBtn('#nMine', 'user', 'Your account', () => { location.href = '/account'; });
  navBtn('#nOut', 'out', 'Sign out', () => { location.href = '/logout'; });
  const v = S.view.v;
  for (const [id, on] of [['#nHome', v === 'home'], ['#nPeople', v === 'people' || v === 'person'], ['#nGroups', v === 'groups' || v === 'group'], ['#nApps', v === 'apps']])
    $(id).classList.toggle('on', on);
}
function go(v, push = true) {
  S.view = v;
  if (push) { const h = hashOf(v); if (location.hash !== h) history.pushState(null, '', h); }
  $('#side').classList.remove('open');
  rerender();
  $('#scroll').scrollTop = 0;
}
function rerender() {
  const v = S.view;
  $('#content').textContent = ''; [...$('#tacts').children].forEach(c => { if (!c.classList.contains('proof')) c.remove(); });
  paintSide();
  if (v.v === 'people') return showPeople();
  if (v.v === 'person') return showPerson(v.name);
  if (v.v === 'groups') return showGroups();
  if (v.v === 'group') return showGroup(v.name);
  if (v.v === 'apps') return showApps();
  return showHome();
}
const hashOf = v => '#/' + (v.v === 'home' ? '' : v.v + (v.name ? '/' + encodeURIComponent(v.name) : ''));
function fromHash() {
  const p = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
  if (['people', 'groups', 'apps'].includes(p[0])) return { v: p[0] };
  if ((p[0] === 'person' || p[0] === 'group') && p[1]) return { v: p[0], name: p[1] };
  return { v: 'home' };
}
addEventListener('popstate', () => { if (S.st) go(fromHash(), false); });
function crumbs(...parts) {
  const C = $('#crumbs'); C.textContent = '';
  [[S.st.name, () => go({ v: 'home' })], ...parts].forEach(([t, fn], i) => { if (i) C.append(ico('chev')); C.append(el('button', { text: t, onclick: fn || null })); });
}
function head(icon, title, sub, acts) {
  return el('div', { class: 'th-h' },
    el('div', { style: 'min-width:0' }, el('h1', {}, typeof icon === 'string' ? el('div', { class: 'hb' }, ico(icon)) : icon, el('span', { text: title })),
      sub ? el('div', { class: 'sub' }, ...[].concat(sub)) : null),
    el('div', { class: 'sp' }), acts ? el('div', { class: 'hacts' }, ...acts) : null);
}
const act = (...b) => $('#tacts').append(...b);

// ─── overview ───────────────────────────────────────────────────────────────
function showHome() {
  crumbs();
  const U = users(), admins = U.filter(isAdmin), off = U.filter(u => u.disabled);
  const no2fa = admins.filter(u => !u.totp && !u.disabled), due = U.filter(u => u.reset && !u.disabled), nopw = U.filter(u => !u.password && !u.disabled);
  act(btn('plus', say('New person'), () => newPerson(), 'pri'));
  const B = el('div', { class: 'body' });
  const stat = (n, label, fn, cls) => el('button', { class: 'stat' + (cls && n ? ' ' + cls : ''), onclick: fn }, el('b', { text: n }), el('span', { text: say(label) }));
  B.append(el('div', { class: 'statrow' },
    stat(U.length, 'People', () => go({ v: 'people' })),
    stat(admins.length, 'Admins', () => { S.only = 'admins'; go({ v: 'people' }); }),
    stat(U.filter(u => u.totp).length, 'With 2FA', () => { S.only = '2fa'; go({ v: 'people' }); }),
    stat(off.length, 'Disabled', () => { S.only = 'off'; go({ v: 'people' }); }, 'bad'),
    stat(allGroups().length, 'Groups', () => go({ v: 'groups' })),
    stat(S.st.clients.length, 'Applications', () => go({ v: 'apps' }))));
  B.append(el('div', { class: 'h2' }, el('h3', { text: say('Needs attention') })));
  const items = [];
  for (const u of no2fa) items.push([u, 'shield', say('Admin without a second step'), u.username === ME().username ? say('You sign in with a password alone. Turn on a second step on your account page.')
    : say('An admin who signs in with a password alone; % turns it on at /account.', u.username)]);
  for (const u of nopw) items.push([u, 'lock', say('No password'), say('Cannot sign in until a password is set.')]);
  for (const u of due) items.push([u, 'key', say('New password due'), say('Is asked for a new password at the next sign-in.')]);
  if (!items.length) B.append(el('div', { class: 'allgood' }, ico('shieldok'), el('span', { text: say('Nothing to look at: every admin has a second step and every account can sign in.') })));
  else B.append(el('div', { class: 'alist' }, ...items.map(([u, icon, title, text]) =>
    el('button', { class: 'aitem', onclick: () => go({ v: 'person', name: u.username }) }, avatar(u),
      el('div', { class: 'tx' }, el('b', { text: shown(u) + ' · ' + title }), el('small', { text })), ico('chev')))));
  const recent = [...U].sort((a, b) => b.created - a.created).slice(0, 6);
  if (recent.length) {
    B.append(el('div', { class: 'h2' }, el('h3', { text: say('Newest') }), el('div', { class: 'sp' }), btn(null, say('All people'), () => go({ v: 'people' }), 'sm')));
    B.append(peopleTable(recent));
  }
  $('#content').append(head('key', say('Accounts of %', S.st.name), [el('span', { text: S.st.issuer })]), B);
}

// ─── people ─────────────────────────────────────────────────────────────────
function peopleTable(list) {
  const tb = el('tbody');
  for (const u of list)
    tb.append(el('tr', { class: u.disabled ? 'off' : '', onclick: () => go({ v: 'person', name: u.username }) },
      el('td', {}, el('div', { class: 'who' }, avatar(u), el('div', {}, el('b', { text: shown(u) }), el('small', { text: u.username })))),
      el('td', { class: 'mail hide-s', text: u.email || '' }),
      el('td', {}, el('div', { class: 'chips' }, ...groupsOf(u).map(g => groupChip(g)))),
      el('td', { class: 'st' }, el('div', { class: 'chips' }, ...stateChips(u))),
      el('td', { class: 'dt hide-s', text: day(u.created) }),
      el('td', { class: 'go' }, ico('chev'))));
  return el('div', { class: 'tw' }, el('table', { class: 'pt' },
    el('thead', {}, el('tr', {}, el('th', { text: say('Person') }), el('th', { class: 'hide-s', text: say('E-mail') }), el('th', { text: say('Groups') }),
      el('th', { text: say('State') }), el('th', { class: 'hide-s', text: say('Since') }), el('th'))), tb));
}
function showPeople() {
  crumbs([say('People')]);
  act(btn('plus', say('New person'), () => newPerson(), 'pri'));
  const box = el('div', { class: 'body' });
  const q = el('input', { class: 'inp', placeholder: say('Search by name, user, e-mail or group'), value: S.q, spellcheck: 'false' });
  const seg = el('div', { class: 'seg' });
  for (const [id, label] of [['all', 'All'], ['admins', 'Admins'], ['2fa', 'With 2FA'], ['no2fa', 'Without 2FA'], ['off', 'Disabled']])
    seg.append(el('button', { class: S.only === id ? 'on' : '', 'data-k': id, text: say(label),
      onclick: () => { S.only = id; for (const b of seg.children) b.classList.toggle('on', b.dataset.k === id); paint(); } }));
  const paint = () => {
    const t = S.q.toLowerCase();
    const list = users().filter(u => {
      if (S.only === 'admins' && !isAdmin(u)) return false;
      if (S.only === '2fa' && !u.totp) return false;
      if (S.only === 'no2fa' && u.totp) return false;
      if (S.only === 'off' && !u.disabled) return false;
      return !t || [u.username, u.name, u.email, u.groups].some(x => (x || '').toLowerCase().includes(t));
    }).sort((a, b) => shown(a).localeCompare(shown(b)));
    box.textContent = '';
    if (!users().length) box.append(el('div', { class: 'empty' }, ico('users', 'big'), el('h3', { text: say('No accounts yet') }), el('p', { text: say('Make the first one; put yourself in admins.') }), btn('plus', say('New person'), () => newPerson(), 'pri')));
    else if (!list.length) box.append(el('div', { class: 'empty' }, ico('search', 'big'), el('h3', { text: say('Nobody matches') })));
    else box.append(peopleTable(list));
  };
  q.addEventListener('input', () => { S.q = q.value; paint(); });
  $('#content').append(head('users', say('People'), [el('span', { text: say('% accounts', users().length) })]),
    el('div', { class: 'bar' }, el('div', { class: 'sbox' }, ico('search'), q), el('div', { class: 'sp' }), seg), box);
  paint();
  setTimeout(() => q.focus(), 0);
}

// ─── a person ───────────────────────────────────────────────────────────────
function showPerson(name) {
  const u = userBy(name);
  if (!u) { crumbs([say('People'), () => go({ v: 'people' })], [name]); $('#content').append(el('div', { class: 'empty' }, ico('user', 'big'), el('h3', { text: say('No account named %', name) }))); return; }
  const self = u.username === ME().username;
  crumbs([say('People'), () => go({ v: 'people' })], [shown(u)]);
  const sub = [el('span', { class: 'mono', text: u.username }), ...stateChips(u), self ? el('span', { class: 'chip', text: say('You') }) : null];
  const acts = [btn('edit', say('Edit'), () => editPerson(u))];
  if (!self) acts.push(btn('key', say('Set password'), () => setPassword(u)));
  const H = head(avatar(u, 'lg'), shown(u), sub, acts);
  const profile = el('div', { class: 'panel' }, el('div', { class: 'ch' }, ico('user'), el('h3', { text: say('Profile') }), el('div', { class: 'sp' }), btn('edit', say('Edit'), () => editPerson(u), 'sm')),
    el('div', { class: 'kv' },
      el('div', { class: 'k', text: say('Name') }), el('div', { class: 'v' }, u.name ? document.createTextNode(u.name) : el('span', { class: 'none', text: '—' })),
      el('div', { class: 'k', text: say('User') }), el('div', { class: 'v mono', text: u.username }),
      el('div', { class: 'k', text: say('E-mail') }), el('div', { class: 'v', style: 'display:flex;gap:8px;align-items:center;flex-wrap:wrap' }, u.email ? el('span', { text: u.email }) : el('span', { class: 'none', text: '—' }),
        u.email && u.email_verified ? el('span', { class: 'chip ok', title: say('Given by an admin, or the person\'s own name on a domain of this provider: runtimes trust it') }, ico('check'), el('span', { text: say('verified') })) : null),
      el('div', { class: 'k', text: say('Groups') }), el('div', { class: 'v' }, groupsOf(u).length ? el('div', { class: 'chips' }, ...groupsOf(u).map(g => groupChip(g))) : el('span', { class: 'none', text: say('none') })),
      el('div', { class: 'k', text: say('Since') }), el('div', { class: 'v', text: day(u.created) || '—' }),
      el('div', { class: 'k', text: say('Id') }), el('div', { class: 'v mono', text: u.id })));
  const fields = Object.entries(u.fields || {});
  const extra = el('div', { class: 'panel' }, el('div', { class: 'ch' }, ico('fields'), el('h3', { text: say('More fields') }), el('div', { class: 'sp' }), btn('plus', say('Add'), () => editField(u), 'sm')),
    el('p', { class: 'hint', text: say('Claims the tokens carry and the runtimes read, such as mail_quota or ssh:<principal>.') }),
    fields.length ? el('div', { class: 'kv' }, ...fields.flatMap(([k, v]) => [el('div', { class: 'k mono', text: k, style: 'font:12.5px var(--mono)' }),
      el('div', { class: 'v', style: 'display:flex;gap:8px;align-items:center' }, el('span', { class: 'mono', style: 'flex:1;font:12.5px var(--mono);overflow-wrap:anywhere', text: v }),
        ibtn('edit', say('Change'), () => editField(u, k, v)), ibtn('trash', say('Remove'), () => removeField(u, k)))]))
      : el('div', { class: 'nothing', text: say('None.') }));
  const sec = el('div', { class: 'panel' }, el('div', { class: 'ch' }, ico('lock'), el('h3', { text: say('Signing in') })));
  sec.append(el('div', { class: 'row' }, el('div', { class: 'ic' + (u.password ? ' on' : ' warn') }, ico('key')),
    el('div', { class: 'tx' }, el('b', { text: u.password ? say('Password') : say('No password') }),
      el('small', { text: u.password ? (u.password_set ? say('Set %', ago(u.password_set)) : say('Set')) + (u.reset ? ' · ' + say('a new one is due at the next sign-in') : '') : say('Cannot sign in until one is set.') })),
    self ? btn(null, say('On your account page'), () => { location.href = '/account'; }, 'sm') : btn(null, u.password ? say('Set new') : say('Set'), () => setPassword(u), 'sm')));
  sec.append(el('div', { class: 'row' }, el('div', { class: 'ic' + (u.totp ? ' on' : '') }, ico('phone')),
    el('div', { class: 'tx' }, el('b', { text: say('Second step') }), el('small', { text: u.totp ? say('A code from an authenticator app') : say('Off — only the person turns it on, at /account') })),
    u.totp && !self ? btn(null, say('Turn off'), () => totpOff(u), 'sm') : null));
  const list = (title, icon, items, meta, fn, label) => {
    const c = el('div', { class: 'panel' }, el('div', { class: 'ch' }, ico(icon), el('h3', { text: title }), el('div', { class: 'sp' }), el('span', { class: 'chip mut', text: items.length })));
    if (!items.length) c.append(el('div', { class: 'nothing', text: say('None. The person makes them at /account.') }));
    for (const x of items) c.append(el('div', { class: 'row' }, el('div', { class: 'ic' }, ico(icon)), el('div', { class: 'tx' }, el('b', { text: x.label }), el('small', { text: meta(x) })), btn(null, label, () => fn(x), 'sm')));
    return c;
  };
  const apps = list(say('App passwords'), 'mail', u.app_passwords, x => say('Made %', ago(x.created)), x => change(['app-password', u.username, 'remove', x.label], say('Removed')), say('Remove'));
  const drives = list(say('Drive passwords'), 'drive', u.drive_passwords, x => say('Made %', ago(x.created)) + ' · ' + (x.used ? say('used %', ago(x.used)) : say('never used')),
    x => change(['drive-password', u.username, 'revoke', x.label], say('Revoked; its sessions end')), say('Revoke'));
  const danger = el('div', { class: 'panel danger' }, el('div', { class: 'ch' }, ico('alert'), el('h3', { text: say('Access') })));
  if (self) danger.append(el('p', { class: 'hint', text: say('This is your own account: you do not sign yourself out, disable or delete yourself here.') }));
  else {
    danger.append(el('div', { class: 'row' }, el('div', { class: 'ic' }, ico('door')), el('div', { class: 'tx' }, el('b', { text: say('Sign out everywhere') }),
      el('small', { text: say('Ends every session and token, and removes the app and drive passwords.') })), btn(null, say('Sign out'), () => signOutAll(u), 'sm')));
    danger.append(el('div', { class: 'row' }, el('div', { class: 'ic' + (u.disabled ? ' warn' : '') }, ico('ban')), el('div', { class: 'tx' }, el('b', { text: u.disabled ? say('Disabled') : say('Disable') }),
      el('small', { text: u.disabled ? say('Cannot sign in. Everything is kept.') : say('Stops every sign-in at once; everything is kept.') })),
      u.disabled ? btn(null, say('Enable'), () => change(['enable', u.username], say('% can sign in again', u.username)), 'sm') : btn(null, say('Disable'), () => disable(u), 'sm')));
    danger.append(el('div', { class: 'row' }, el('div', { class: 'ic' }, ico('trash')), el('div', { class: 'tx' }, el('b', { text: say('Delete') }),
      el('small', { text: say('Removes the account and revokes its SSH certificates. It cannot be undone.') })), btn(null, say('Delete'), () => removePerson(u), 'sm badf')));
  }
  $('#content').append(H, el('div', { class: 'body' }, el('div', { class: 'cols' },
    el('div', { style: 'display:flex;flex-direction:column;gap:16px' }, profile, extra),
    el('div', { style: 'display:flex;flex-direction:column;gap:16px' }, sec, apps, drives, danger))));
}

// ─── dialogs ────────────────────────────────────────────────────────────────
function field(label, input, note) { return el('div', { class: 'fv' }, el('label', { text: label }), input, note ? el('div', { class: 'fnote', text: note }) : null); }
function randomPassword() {
  const a = 'abcdefghijkmnpqrstuvwxyz23456789', b = new Uint32Array(20); crypto.getRandomValues(b);
  return [0, 5, 10, 15].map(i => [...b.slice(i, i + 5)].map(x => a[x % a.length]).join('')).join('-');
}
function passwordInput() {
  const inp = el('input', { class: 'inp', type: 'password', autocomplete: 'new-password', spellcheck: 'false' });
  const eye = ibtn('eye', say('Show'), () => { inp.type = inp.type === 'password' ? 'text' : 'password'; });
  const dice = btn('dice', say('Make one'), () => { inp.value = randomPassword(); inp.type = 'text'; inp.dispatchEvent(new Event('input')); });
  return [inp, el('div', { class: 'inl' }, inp, eye, dice)];
}
// The groups as chips, with the ones already used offered.
function groupPicker(initial) {
  const cur = [...initial];
  const box = el('div', { class: 'gpick' }), inp = el('input', { placeholder: say('Add a group'), spellcheck: 'false' }), sug = el('div', { class: 'gsug' });
  const paint = () => {
    box.textContent = '';
    cur.forEach((g, i) => box.append(groupChip(g, e => { e.preventDefault(); cur.splice(i, 1); paint(); })));
    box.append(inp);
    sug.textContent = '';
    for (const [g] of allGroups()) if (!cur.includes(g)) sug.append(el('button', { type: 'button', text: '+ ' + g, onclick: () => { cur.push(g); paint(); } }));
    if (!cur.includes('admins') && !allGroups().some(([g]) => g === 'admins')) sug.append(el('button', { type: 'button', text: '+ admins', onclick: () => { cur.push('admins'); paint(); } }));
  };
  const take = () => { for (const g of inp.value.split(/[,\s]+/).map(s => s.trim()).filter(Boolean)) if (!cur.includes(g)) cur.push(g); inp.value = ''; paint(); inp.focus(); };
  inp.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ',') && inp.value.trim()) { e.preventDefault(); e.stopPropagation(); take(); }
    else if (e.key === 'Backspace' && !inp.value && cur.length) { cur.pop(); paint(); inp.focus(); } });
  inp.addEventListener('blur', () => { if (inp.value.trim()) take(); });
  box.addEventListener('mousedown', e => { if (e.target === box) { e.preventDefault(); inp.focus(); } });
  paint();
  return { node: el('div', {}, box, sug), value: () => { if (inp.value.trim()) take(); return cur.join(','); } };
}
function form(title, nodes, okLabel, submit, wide) {
  const err = el('div', { class: 'err' });
  let L;
  const go = async () => {
    okb.disabled = true; err.textContent = '';
    try { const r = await submit(); if (r !== false) L.close(); }
    catch (e) { err.textContent = e.message; }
    finally { okb.disabled = false; }
  };
  const okb = btn(null, okLabel, go, 'pri');
  L = modal(title, [...nodes, err], [btn(null, say('Cancel'), () => L.close()), okb], wide);
  L.box.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.tagName === 'INPUT' && !e.target.closest('.gpick')) { e.preventDefault(); go(); } });
  setTimeout(() => { const f = L.box.querySelector('.db input'); if (f) f.focus(); }, 30);
  return L;
}
// A change whose error is shown in the dialog instead of a toast.
async function changeIn(args, done) {
  if (S.proofEnd <= Date.now() && !(await prove())) return false;
  try { await api('run', { args }); }
  catch (e) { if (e.prove) { S.proofEnd = 0; if (await prove()) return changeIn(args, done); return false; } throw e; }
  await load(); toast(done); rerender();
  return true;
}
function newPerson() {
  const user = el('input', { class: 'inp', spellcheck: 'false', autocapitalize: 'off', placeholder: 'ana' });
  const name = el('input', { class: 'inp', placeholder: 'Ana Silva' }), mail = el('input', { class: 'inp', type: 'email', spellcheck: 'false', placeholder: 'ana@example.com' });
  const [pw, pwRow] = passwordInput();
  const due = el('input', { type: 'checkbox', checked: true });
  const g = groupPicker([]);
  form(say('New person'), [
    el('div', { class: 'two' }, field(say('User'), user, say('What they sign in with.')), field(say('Name'), name)),
    field(say('E-mail'), mail),
    field(say('Groups'), g.node),
    field(say('Password'), pwRow, say('Leave empty to set one later. Give it to them in person.')),
    el('label', { class: 'chk' }, due, el('span', { text: say('Ask for a new password at the first sign-in') }))],
  say('Create'), async () => {
    const u = user.value.trim();
    if (!u) throw new Error(say('A user name is needed.'));
    const args = ['add', u];
    if (name.value.trim()) args.push('--name', name.value.trim());
    if (mail.value.trim()) args.push('--email', mail.value.trim());
    const gs = g.value(); if (gs) args.push('--groups', gs);
    if (pw.value) { args.push('--password', pw.value); if (due.checked) args.push('--reset'); }
    const ok = await changeIn(args, say('% is made', u));
    if (ok) go({ v: 'person', name: u });
    return ok;
  });
}
function editPerson(u) {
  const self = u.username === ME().username;
  const name = el('input', { class: 'inp', value: u.name || '' }), mail = el('input', { class: 'inp', type: 'email', spellcheck: 'false', value: u.email || '' });
  const g = groupPicker(groupsOf(u));
  form(say('Edit %', shown(u)), [field(say('Name'), name), field(say('E-mail'), mail, say('An address you give is one the provider vouches for.')),
    field(say('Groups'), g.node, self ? say('You stay in admins: another admin takes you out.') : null)],
  say('Save'), async () => {
    const args = ['set', u.username];
    if (name.value.trim() !== (u.name || '')) args.push('name=' + name.value.trim());
    if (mail.value.trim() !== (u.email || '')) args.push('email=' + mail.value.trim());
    const gs = g.value(); if (gs !== groupsOf(u).join(',')) args.push('groups=' + gs);
    if (args.length === 2) return true;
    return changeIn(args, say('Saved'));
  });
}
function setPassword(u) {
  const [pw, pwRow] = passwordInput();
  const due = el('input', { type: 'checkbox', checked: true });
  form(say('New password for %', shown(u)), [
    el('p', { class: 'lead', text: say('Their sessions, tokens, app passwords and drive passwords end: they sign in again everywhere.') }),
    field(say('Password'), pwRow), el('label', { class: 'chk' }, due, el('span', { text: say('Ask for a new password at the next sign-in') }))],
  say('Set password'), async () => {
    if (!pw.value) throw new Error(say('Type a password or make one.'));
    const args = ['passwd', u.username, '--password', pw.value];
    if (due.checked) args.push('--reset');
    return changeIn(args, say('The password is set'));
  });
}
function editField(u, k, v) {
  const key = el('input', { class: 'inp', spellcheck: 'false', value: k || '', placeholder: 'mail_quota', disabled: !!k });
  const val = el('input', { class: 'inp', spellcheck: 'false', value: v || '' });
  form(k ? say('Change %', k) : say('Add a field'), [field(say('Field'), key), field(say('Value'), val)], say('Save'), async () => {
    const kk = key.value.trim();
    if (!/^[A-Za-z0-9_.:-]+$/.test(kk)) throw new Error(say('A field is a word: letters, digits, _ . : -'));
    if (['username', 'name', 'email', 'groups', 'password', 'disabled', 'created', 'totp', 'reset'].includes(kk)) throw new Error(say('% is set elsewhere on this page.', kk));
    return changeIn(['set', u.username, kk + '=' + val.value], say('Saved'));
  });
}
async function removeField(u, k) {
  if (await ask({ title: say('Remove %?', k), text: say('The field goes from % and from the tokens they are given from now on.', shown(u)), ok: say('Remove'), danger: true }))
    change(['set', u.username, k + '='], say('Removed'));
}
async function totpOff(u) {
  if (await ask({ title: say('Turn off the second step?'), text: say('% signs in with the password alone until they turn it on again. Do it when they lost their phone.', shown(u)), ok: say('Turn off'), danger: true }))
    change(['totp', u.username, 'off'], say('The second step is off'));
}
async function signOutAll(u) {
  if (await ask({ title: say('Sign % out everywhere?', shown(u)), text: say('Every session and token ends, and the app and drive passwords are removed. The password stays.'), ok: say('Sign out'), danger: true }))
    change(['logout', u.username], say('% is signed out everywhere', u.username));
}
async function disable(u) {
  if (await ask({ title: say('Disable %?', shown(u)), text: say('They cannot sign in anywhere from now on. The account and what it holds are kept; enable it again at any time.'), ok: say('Disable'), danger: true }))
    change(['disable', u.username], say('% is disabled', u.username));
}
async function removePerson(u) {
  const typed = await ask({ title: say('Delete %?', shown(u)), text: say('The account is gone for good and its SSH certificates are revoked. Type the user name to delete it.'), input: u.username, ok: say('Delete'), danger: true });
  if (typed == null) return;
  if (typed !== u.username) { toast(say('The name typed is not %', u.username), 'bad'); return; }
  if (await change(['remove', u.username], say('% is deleted', u.username))) go({ v: 'people' });
}

// ─── groups ─────────────────────────────────────────────────────────────────
function showGroups() {
  crumbs([say('Groups')]);
  const G = allGroups(), B = el('div', { class: 'body' });
  B.append(el('p', { class: 'hint' }, document.createTextNode(say('A group is a name the accounts carry: tokens name it in their groups claim, and runtimes let it in (') ),
    el('code', { text: '--groups' }), document.createTextNode(say('). Members of admins manage everything here.'))));
  if (!G.length) B.append(el('div', { class: 'empty' }, ico('tag', 'big'), el('h3', { text: say('No groups yet') }), el('p', { text: say('Give a person a group when you edit them.') })));
  const cards = el('div', { class: 'gcards' });
  for (const [g, us] of G) {
    const c = g === 'admins' ? 'var(--a1)' : 'hsl(' + hue(g) + ' 75% 72%)';
    cards.append(el('button', { class: 'gcard', style: '--c:' + c, onclick: () => go({ v: 'group', name: g }) },
      el('div', { class: 't' }, el('div', { class: 'gi' }, ico(g === 'admins' ? 'shield' : 'tag')), el('div', {}, el('b', { text: g }), el('small', { text: say(us.length === 1 ? '% member' : '% members', us.length) }))),
      el('div', { class: 'stack' }, ...us.slice(0, 7).map(u => avatar(u, 'sm')), us.length > 7 ? el('span', { class: 'more', text: '+' + (us.length - 7) }) : null)));
  }
  B.append(cards);
  $('#content').append(head('tag', say('Groups'), [el('span', { text: say('% groups', G.length) })]), B);
}
function showGroup(g) {
  crumbs([say('Groups'), () => go({ v: 'groups' })], [g]);
  const members = users().filter(u => groupsOf(u).includes(g)).sort((a, b) => shown(a).localeCompare(shown(b)));
  act(btn('plus', say('Add people'), () => addToGroup(g), 'pri'));
  const B = el('div', { class: 'body' });
  if (g === 'admins') B.append(el('p', { class: 'hint', text: say('Admins manage the accounts on this page, and get SSH certificates naming root where the provider is an SSH authority.') }));
  if (!members.length) B.append(el('div', { class: 'empty' }, ico('users', 'big'), el('h3', { text: say('Nobody is in %', g) })));
  else {
    const tb = el('tbody');
    for (const u of members) {
      const self = u.username === ME().username;
      tb.append(el('tr', { onclick: () => go({ v: 'person', name: u.username }) },
        el('td', {}, el('div', { class: 'who' }, avatar(u), el('div', {}, el('b', { text: shown(u) }), el('small', { text: u.username })))),
        el('td', { class: 'mail hide-s', text: u.email || '' }),
        el('td', { class: 'st' }, el('div', { class: 'chips' }, ...stateChips(u))),
        el('td', { style: 'text-align:right;width:1%' }, self && g === 'admins' ? el('span', { class: 'chip', text: say('You') }) :
          btn(null, say('Take out'), e => { e.stopPropagation(); change(['set', u.username, 'groups=' + groupsOf(u).filter(x => x !== g).join(',')], say('% is out of %', u.username, g)); }, 'sm'))));
    }
    B.append(el('div', { class: 'tw' }, el('table', { class: 'pt' }, el('thead', {}, el('tr', {}, el('th', { text: say('Person') }), el('th', { class: 'hide-s', text: say('E-mail') }), el('th', { text: say('State') }), el('th'))), tb)));
  }
  $('#content').append(head(g === 'admins' ? 'shield' : 'tag', g, [el('span', { text: say(members.length === 1 ? '% member' : '% members', members.length) })]), B);
}
function addToGroup(g) {
  const out = users().filter(u => !groupsOf(u).includes(g)).sort((a, b) => shown(a).localeCompare(shown(b)));
  const picked = new Set();
  const q = el('input', { class: 'inp', placeholder: say('Search'), spellcheck: 'false' });
  const list = el('div', { style: 'max-height:46vh;overflow:auto;margin-top:10px' });
  const paint = () => {
    const t = q.value.toLowerCase(); list.textContent = '';
    for (const u of out.filter(u => !t || [u.username, u.name, u.email].some(x => (x || '').toLowerCase().includes(t)))) {
      const cb = el('input', { type: 'checkbox', checked: picked.has(u.username), onchange: () => cb.checked ? picked.add(u.username) : picked.delete(u.username) });
      list.append(el('label', { class: 'row', style: 'cursor:pointer' }, cb, avatar(u, 'sm'), el('div', { class: 'tx' }, el('b', { text: shown(u) }), el('small', { text: u.username }))));
    }
    if (!list.children.length) list.append(el('div', { class: 'nothing', text: out.length ? say('Nobody matches') : say('Everyone is in % already', g) }));
  };
  q.addEventListener('input', paint); paint();
  form(say('Add people to %', g), [q, list], say('Add'), async () => {
    if (!picked.size) return true;
    for (const n of picked) {
      const u = userBy(n);
      if (!(await changeIn(['set', n, 'groups=' + [...groupsOf(u), g].join(',')], say('Added to %', g)))) return false;
    }
    return true;
  });
}

// ─── applications ───────────────────────────────────────────────────────────
function showApps() {
  crumbs([say('Applications')]);
  const C = S.st.clients, B = el('div', { class: 'body' });
  B.append(el('p', { class: 'hint' }, document.createTextNode(say('The applications that sign people in here, as the clients file names them. Change them in ')),
    el('code', { text: S.st.clients_file || '--clients' }), document.createTextNode(say('; the provider reads it again within a second.'))));
  if (!C.length) B.append(el('div', { class: 'empty' }, ico('app', 'big'), el('h3', { text: say('No applications') }), el('p', { text: say('A line `id secret redirect` in the clients file adds one.') })));
  else {
    const tb = el('tbody');
    for (const c of C) {
      const kinds = [el('span', { class: 'chip ' + (c.public ? 'mut' : 'ok'), text: c.public ? say('Public') : say('Confidential') })];
      if (c.device) kinds.push(el('span', { class: 'chip', text: say('Device sign-in') }));
      if (c.ssh) kinds.push(el('span', { class: 'chip', text: 'SSH' }));
      if (c.service) kinds.push(el('span', { class: 'chip', text: say('Service') }));
      tb.append(el('tr', {}, el('td', {}, el('div', { class: 'who' }, el('span', { class: 'av sq', style: '--h:' + hue(c.id), text: (c.name || c.id).slice(0, 2).toUpperCase() }),
        el('div', {}, el('b', { text: c.name || c.id }), c.name ? el('small', { text: c.id }) : null))),
        el('td', {}, el('div', { class: 'chips' }, ...kinds)),
        el('td', { class: 'mono hide-s', style: 'color:var(--mut)' }, ...(c.redirects.length ? c.redirects.flatMap((r, i) => [i ? el('br') : null, document.createTextNode(r)]) : [el('span', { text: '—' })]))));
    }
    B.append(el('div', { class: 'tw' }, el('table', { class: 'pt clients' }, el('thead', {}, el('tr', {}, el('th', { text: say('Application') }), el('th', { text: say('Kind') }), el('th', { class: 'hide-s', text: say('Returns to') }))), tb)));
  }
  $('#content').append(head('app', say('Applications'), [el('span', { text: say('% applications', C.length) })]), B);
}

// ─── German ─────────────────────────────────────────────────────────────────
if (/^de\b/i.test(navigator.language || '')) { document.documentElement.lang = 'de'; Object.assign(SAY, {
  'Accounts': 'Konten', 'Overview': 'Übersicht', 'People': 'Personen', 'Groups': 'Gruppen', 'Applications': 'Anwendungen', 'Your account': 'Dein Konto', 'Sign out': 'Abmelden',
  'Accounts of %': 'Konten von %', 'New person': 'Neue Person', 'Admins': 'Admins', 'With 2FA': 'Mit 2FA', 'Without 2FA': 'Ohne 2FA', 'Disabled': 'Deaktiviert', 'All': 'Alle',
  'Needs attention': 'Braucht Aufmerksamkeit', 'Admin without a second step': 'Admin ohne zweiten Schritt',
  'An admin who signs in with a password alone; % turns it on at /account.': 'Ein Admin, der sich nur mit Passwort anmeldet; % schaltet ihn unter /account ein.',
  'No password': 'Kein Passwort', 'Cannot sign in until a password is set.': 'Kann sich erst anmelden, wenn ein Passwort gesetzt ist.',
  'New password due': 'Neues Passwort fällig', 'Is asked for a new password at the next sign-in.': 'Wird bei der nächsten Anmeldung nach einem neuen Passwort gefragt.',
  'Nothing to look at: every admin has a second step and every account can sign in.': 'Nichts zu tun: Jeder Admin hat einen zweiten Schritt, und jedes Konto kann sich anmelden.',
  'You sign in with a password alone. Turn on a second step on your account page.': 'Du meldest dich nur mit Passwort an. Schalte auf deiner Kontoseite einen zweiten Schritt ein.',
  'verified': 'bestätigt', 'Given by an admin, or the person\'s own name on a domain of this provider: runtimes trust it': 'Von einem Admin eingetragen oder der eigene Name auf einer Domain dieses Providers: Laufzeiten vertrauen ihr',
  'Cannot sign in until one is set.': 'Kann sich erst anmelden, wenn eines gesetzt ist.',
  'Newest': 'Neueste', 'All people': 'Alle Personen', 'Person': 'Person', 'E-mail': 'E-Mail', 'State': 'Status', 'Since': 'Seit',
  'Search by name, user, e-mail or group': 'Nach Name, Benutzer, E-Mail oder Gruppe suchen', '% accounts': '% Konten', 'No accounts yet': 'Noch keine Konten',
  'Make the first one; put yourself in admins.': 'Lege das erste an und nimm dich in admins auf.', 'Nobody matches': 'Niemand passt', 'No account named %': 'Kein Konto namens %',
  'You': 'Du', 'Edit': 'Bearbeiten', 'Set password': 'Passwort setzen', 'Profile': 'Profil', 'Name': 'Name', 'User': 'Benutzer', 'none': 'keine', 'Id': 'ID',
  'More fields': 'Weitere Felder', 'Add': 'Hinzufügen', 'Change': 'Ändern', 'Remove': 'Entfernen', 'None.': 'Keine.',
  'Claims the tokens carry and the runtimes read, such as mail_quota or ssh:<principal>.': 'Angaben, die die Tokens tragen und die Laufzeiten lesen, etwa mail_quota oder ssh:<principal>.',
  'Signing in': 'Anmeldung', 'Password': 'Passwort', 'Set %': 'Gesetzt %', 'Set': 'Setzen', 'a new one is due at the next sign-in': 'bei der nächsten Anmeldung ist ein neues fällig',
  'On your account page': 'Auf deiner Kontoseite', 'Set new': 'Neu setzen', 'Second step': 'Zweiter Schritt', 'A code from an authenticator app': 'Ein Code aus einer Authenticator-App',
  'Off — only the person turns it on, at /account': 'Aus – nur die Person selbst schaltet ihn unter /account ein', 'Turn off': 'Abschalten',
  'App passwords': 'App-Passwörter', 'Drive passwords': 'Laufwerk-Passwörter', 'None. The person makes them at /account.': 'Keine. Die Person legt sie unter /account an.',
  'Made %': 'Angelegt %', 'used %': 'benutzt %', 'never used': 'nie benutzt', 'Revoke': 'Widerrufen', 'Removed': 'Entfernt', 'Revoked; its sessions end': 'Widerrufen; seine Sitzungen enden',
  'Access': 'Zugang', 'This is your own account: you do not sign yourself out, disable or delete yourself here.': 'Das ist dein eigenes Konto: Hier meldest du dich nicht überall ab, deaktivierst oder löschst dich nicht.',
  'Sign out everywhere': 'Überall abmelden', 'Ends every session and token, and removes the app and drive passwords.': 'Beendet alle Sitzungen und Tokens und entfernt App- und Laufwerk-Passwörter.',
  'Disable': 'Deaktivieren', 'Enable': 'Aktivieren', 'Cannot sign in. Everything is kept.': 'Kann sich nicht anmelden. Alles bleibt erhalten.',
  'Stops every sign-in at once; everything is kept.': 'Stoppt sofort jede Anmeldung; alles bleibt erhalten.', 'Delete': 'Löschen',
  'Removes the account and revokes its SSH certificates. It cannot be undone.': 'Entfernt das Konto und widerruft seine SSH-Zertifikate. Lässt sich nicht rückgängig machen.',
  '% can sign in again': '% kann sich wieder anmelden', 'Show': 'Zeigen', 'Make one': 'Erzeugen', 'Add a group': 'Gruppe hinzufügen', 'Cancel': 'Abbrechen', 'Create': 'Anlegen',
  'What they sign in with.': 'Damit meldet sich die Person an.', 'Groups': 'Gruppen',
  'Leave empty to set one later. Give it to them in person.': 'Leer lassen, um es später zu setzen. Gib es persönlich weiter.',
  'Ask for a new password at the first sign-in': 'Bei der ersten Anmeldung ein neues Passwort verlangen', 'A user name is needed.': 'Ein Benutzername wird gebraucht.',
  '% is made': '% ist angelegt', 'Edit %': '% bearbeiten', 'An address you give is one the provider vouches for.': 'Eine Adresse, die du einträgst, gilt beim Provider als bestätigt.',
  'You stay in admins: another admin takes you out.': 'Du bleibst in admins: Herausnehmen kann dich nur ein anderer Admin.', 'Save': 'Speichern', 'Saved': 'Gespeichert',
  'New password for %': 'Neues Passwort für %', 'Their sessions, tokens, app passwords and drive passwords end: they sign in again everywhere.': 'Sitzungen, Tokens, App- und Laufwerk-Passwörter enden: Die Person meldet sich überall neu an.',
  'Ask for a new password at the next sign-in': 'Bei der nächsten Anmeldung ein neues Passwort verlangen', 'Type a password or make one.': 'Gib ein Passwort ein oder erzeuge eins.',
  'The password is set': 'Das Passwort ist gesetzt', 'Change %': '% ändern', 'Add a field': 'Feld hinzufügen', 'Field': 'Feld', 'Value': 'Wert',
  'A field is a word: letters, digits, _ . : -': 'Ein Feld ist ein Wort: Buchstaben, Ziffern, _ . : -', '% is set elsewhere on this page.': '% wird an anderer Stelle dieser Seite gesetzt.',
  'Remove %?': '% entfernen?', 'The field goes from % and from the tokens they are given from now on.': 'Das Feld verschwindet bei % und aus den Tokens, die ab jetzt ausgestellt werden.',
  'Turn off the second step?': 'Zweiten Schritt abschalten?', '% signs in with the password alone until they turn it on again. Do it when they lost their phone.': '% meldet sich nur noch mit Passwort an, bis der Schritt wieder eingeschaltet wird. Für den Fall eines verlorenen Telefons.',
  'The second step is off': 'Der zweite Schritt ist aus', 'Sign % out everywhere?': '% überall abmelden?',
  'Every session and token ends, and the app and drive passwords are removed. The password stays.': 'Alle Sitzungen und Tokens enden, App- und Laufwerk-Passwörter werden entfernt. Das Passwort bleibt.',
  '% is signed out everywhere': '% ist überall abgemeldet', 'Disable %?': '% deaktivieren?',
  'They cannot sign in anywhere from now on. The account and what it holds are kept; enable it again at any time.': 'Ab jetzt keine Anmeldung mehr. Das Konto und seine Daten bleiben; du kannst es jederzeit wieder aktivieren.',
  '% is disabled': '% ist deaktiviert', 'Delete %?': '% löschen?',
  'The account is gone for good and its SSH certificates are revoked. Type the user name to delete it.': 'Das Konto ist endgültig weg, seine SSH-Zertifikate werden widerrufen. Gib den Benutzernamen ein, um es zu löschen.',
  'The name typed is not %': 'Der eingegebene Name ist nicht %', '% is deleted': '% ist gelöscht',
  'A group is a name the accounts carry: tokens name it in their groups claim, and runtimes let it in (': 'Eine Gruppe ist ein Name, den Konten tragen: Tokens nennen ihn im groups-Claim, und Laufzeiten lassen ihn herein (',
  '). Members of admins manage everything here.': '). Mitglieder von admins verwalten hier alles.', 'No groups yet': 'Noch keine Gruppen',
  'Give a person a group when you edit them.': 'Gib einer Person beim Bearbeiten eine Gruppe.', '% member': '% Mitglied', '% members': '% Mitglieder', '% groups': '% Gruppen',
  'Add people': 'Personen hinzufügen', 'Admins manage the accounts on this page, and get SSH certificates naming root where the provider is an SSH authority.': 'Admins verwalten die Konten auf dieser Seite und erhalten SSH-Zertifikate für root, wo der Provider SSH-Zertifikate ausstellt.',
  'Nobody is in %': 'Niemand ist in %', 'Take out': 'Herausnehmen', '% is out of %': '% ist nicht mehr in %', 'Search': 'Suchen',
  'Everyone is in % already': 'Alle sind schon in %', 'Add people to %': 'Personen zu % hinzufügen', 'Added to %': 'Zu % hinzugefügt',
  'The applications that sign people in here, as the clients file names them. Change them in ': 'Die Anwendungen, die Personen hier anmelden, wie sie in der Clients-Datei stehen. Ändern in ',
  '; the provider reads it again within a second.': '; der Provider liest sie innerhalb einer Sekunde neu.', 'No applications': 'Keine Anwendungen',
  'A line `id secret redirect` in the clients file adds one.': 'Eine Zeile `id secret redirect` in der Clients-Datei fügt eine hinzu.',
  'Public': 'Öffentlich', 'Confidential': 'Vertraulich', 'Device sign-in': 'Geräte-Anmeldung', 'Service': 'Dienst', 'Application': 'Anwendung', 'Kind': 'Art', 'Returns to': 'Kehrt zurück zu',
  '% applications': '% Anwendungen', 'Confirm it is you': 'Bestätige, dass du es bist', 'Confirm': 'Bestätigen', 'Code': 'Code',
  'Before you change accounts, enter the code your authenticator app shows. It holds for ten minutes.': 'Bevor du Konten änderst, gib den Code aus deiner Authenticator-App ein. Das gilt zehn Minuten.',
  'Before you change accounts, enter your password again. It holds for ten minutes.': 'Bevor du Konten änderst, gib dein Passwort noch einmal ein. Das gilt zehn Minuten.',
  'Confirmed · % min': 'Bestätigt · % Min.', 'Changes need no confirmation until then': 'Bis dahin brauchen Änderungen keine Bestätigung', 'Not signed in': 'Nicht angemeldet',
  'Signs in with a code from an authenticator app': 'Meldet sich mit einem Code aus einer Authenticator-App an', 'Must set a new password at the next sign-in': 'Muss bei der nächsten Anmeldung ein neues Passwort setzen',
  'Cannot sign in with a password yet': 'Kann sich noch nicht mit Passwort anmelden',
}); }

// ─── start ──────────────────────────────────────────────────────────────────
(async () => {
  $('#ltitle').textContent = say('Accounts');
  $('#logo').onclick = () => go({ v: 'home' });
  $('#menuB').append(ico('menu')); $('#menuB').onclick = () => $('#side').classList.toggle('open');
  paintThemes();
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && layers.length) { e.preventDefault(); layers[layers.length - 1].esc(); } });
  try { await load(); document.title = say('Accounts') + ' · ' + S.st.name; go(fromHash(), false); }
  catch (e) { fail(e); }
})();
</script>
</body>
</html>)HTML";
