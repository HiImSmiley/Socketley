// The db browser, whole: markup, its own style and script. The storage interface's stylesheet and helpers go in at
// /*STYLE*/ and /*KIT*/ (db_ui.cpp), so it looks and behaves as they, the SQL studio and the idp admin page do.
constexpr std::string_view db_ui_page = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#07080c">
<title>Data</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x2='1' y2='1'%3E%3Cstop stop-color='%23c084fc'/%3E%3Cstop offset='.55' stop-color='%23f472b6'/%3E%3Cstop offset='1' stop-color='%23fb923c'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='6' fill='url(%23g)'/%3E%3Cpath d='M9 5.5c-1.7 0-2.5.8-2.5 2.3v2.4c0 1-.6 1.6-1.6 1.8 1 .2 1.6.8 1.6 1.8v2.4c0 1.5.8 2.3 2.5 2.3M15 5.5c1.7 0 2.5.8 2.5 2.3v2.4c0 1 .6 1.6 1.6 1.8-1 .2-1.6.8-1.6 1.8v2.4c0 1.5-.8 2.3-2.5 2.3' fill='none' stroke='%23fff' stroke-width='1.9' stroke-linecap='round'/%3E%3C/svg%3E">
<style>
/*STYLE*/
/* ── the db page's own ── */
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

/* the documents' grid */
:root{--c-num:#fdba74;--c-str:#e5e7f0;--c-bool:#6ee7b7;--c-obj:#bef264;--c-arr:#fda4af;--c-null:#94a3b8;--c-id:#c4b5fd}
.dgw{flex:1;min-height:0;overflow:auto;margin:0 24px;border:1px solid var(--line2);border-radius:14px;background:rgba(10,12,19,.72)}
.dg{border-collapse:separate;border-spacing:0;font-size:13px;width:100%}
.dg th{position:sticky;top:0;z-index:2;background:#131726;text-align:left;padding:0;border-bottom:1px solid var(--line2);border-right:1px solid var(--line);white-space:nowrap;font-weight:600}
.dg th .hd{display:flex;align-items:center;gap:6px;padding:10px 12px;cursor:pointer;user-select:none;min-width:80px;font:600 12.5px var(--mono);color:var(--fg)}
.dg th .hd:hover{background:rgba(255,255,255,.04)}
.dg th .hd .i{width:14px;height:14px;color:var(--a1);stroke-width:2.4}
.dg th .hd.sys{color:var(--mut)}
.dg th.fill,.dg td.fill{width:100%;border-right:0;padding:0}
.dg td{height:38px;padding:0 12px;border-bottom:1px solid var(--line);border-right:1px solid var(--line);white-space:nowrap;max-width:360px;overflow:hidden;text-overflow:ellipsis;
  font-family:var(--mono);font-size:12.5px;color:var(--c-str);vertical-align:middle;cursor:pointer}
.dg tbody tr:hover td{background-color:rgba(255,255,255,.03)}
.dg tr.new td{animation:flash 1.6s ease-out}
@keyframes flash{from{background:rgba(var(--glow),.25)}to{background:transparent}}
.dg td.id{color:var(--c-id);font-weight:600}
.dg td.num{color:var(--c-num);text-align:right;font-variant-numeric:tabular-nums}
.dg td.sys{color:var(--mut)}
.dg td.none{color:var(--dim)}
.v-null{display:inline-flex;align-items:center;height:18px;padding:0 6px;border-radius:5px;border:1px dashed rgba(255,255,255,.18);color:var(--dim);font:italic 500 10.5px Inter,system-ui,sans-serif}
.v-bool{display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 9px 0 7px;border-radius:999px;font:600 11.5px Inter,system-ui,sans-serif}
.v-bool .i{width:13px;height:13px;stroke-width:2.6}
.v-bool.t{color:#04271a;background:var(--c-bool)}
.v-bool.f{color:#c3c8d8;background:rgba(255,255,255,.08);border:1px solid var(--line2)}
.v-obj{color:var(--c-obj)}.v-arr{color:var(--c-arr)}
.v-cnt{display:inline-flex;align-items:center;height:18px;padding:0 6px;margin-right:6px;border-radius:5px;font:700 10.5px Inter,system-ui,sans-serif;background:rgba(255,255,255,.07);color:var(--mut)}
.pager{display:flex;align-items:center;gap:10px;padding:12px 24px 16px;color:var(--mut);font-size:12.5px;flex-wrap:wrap;font-variant-numeric:tabular-nums}
.pager .sp{flex:1}
.pager .pg{min-width:110px;text-align:center}
.pager .ib{width:32px;height:32px}
.pager select.inp{height:32px;font-size:12.5px;padding:0 30px 0 10px}
#content.full{padding:0;height:100%;display:flex;flex-direction:column}
#scroll.full{overflow:hidden}
.where{flex:1;min-width:240px;position:relative}
.where .inp{width:100%;height:38px;font-family:var(--mono);font-size:12.5px;padding-left:70px}
.where.bad .inp{border-color:rgba(251,88,118,.6)}
.where b{position:absolute;left:13px;top:50%;transform:translateY(-50%);font:700 10.5px var(--mono);letter-spacing:.09em;color:var(--a1);pointer-events:none}
.livebtn.on{background:rgba(52,211,153,.12);border-color:rgba(52,211,153,.4);color:#bfe9d6}
.livebtn.on .i{color:#34d399}
.newpill{display:inline-flex;align-items:center;gap:6px;height:30px;padding:0 12px;border-radius:999px;font-size:12px;font-weight:650;color:var(--on);background:var(--grad);cursor:pointer;box-shadow:0 6px 18px -8px rgba(var(--glow),.9)}
.tabs{display:flex;gap:4px;padding:0 24px;border-bottom:1px solid var(--line);margin-bottom:14px}
.tabs button{padding:9px 14px;color:var(--mut);font-weight:600;font-size:13px;border-bottom:2px solid transparent;margin-bottom:-1px;display:flex;align-items:center;gap:8px}
.tabs button .i{width:16px;height:16px}
.tabs button:hover{color:var(--fg)}
.tabs button.on{color:var(--fg);border-bottom-color:var(--a1)}
.err-box{margin:0 24px 12px;padding:12px 14px;border-radius:12px;background:rgba(251,88,118,.09);border:1px solid rgba(251,88,118,.35);font-size:13px}
.err-box b{color:var(--bad);font-family:var(--mono);margin-right:8px}
/* the JSON editor */
.jed{display:flex;border:1px solid var(--line2);border-radius:12px;overflow:hidden;background:#0b0d13;height:min(56vh,520px)}
.jed .gut div.bad{color:var(--bad);font-weight:700}
.jmeta{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.jmeta .chip{font-family:var(--mono)}
.jerr{min-height:20px;margin-top:8px;font-size:12.5px;color:var(--bad);font-family:var(--mono)}
.jerr.ok{color:var(--mut);font-family:Inter,system-ui,sans-serif}
.dlg.xwide{max-width:980px}
/* sign-in */
#signin{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:16px;z-index:40}
#signin .lcard{width:min(440px,100%)}
#signin .alt{display:flex;align-items:center;gap:10px;margin:18px 0 4px;color:var(--dim);font-size:12px}
#signin .alt::before,#signin .alt::after{content:"";flex:1;height:1px;background:var(--line)}
#signin .btn{width:100%;justify-content:center;height:44px;margin-top:10px}
#signin .snote{font-size:12.5px;color:var(--mut);margin-top:12px;line-height:1.5}
/* overview */
.ccards{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}
.ccard{display:flex;flex-direction:column;gap:10px;padding:16px;border-radius:16px;background:rgba(18,21,31,.7);border:1px solid var(--line);cursor:pointer;text-align:left;transition:border-color .15s,transform .15s}
.ccard:hover{border-color:rgba(var(--glow),.5);transform:translateY(-2px)}
.ccard .t{display:flex;align-items:center;gap:10px}
.ccard .t .ci{width:34px;height:34px;border-radius:10px;display:flex;align-items:center;justify-content:center;background:rgba(var(--glow),.14);color:var(--a1);flex:none}
.ccard .t .ci .i{width:18px;height:18px}
.ccard .t b{font:700 14.5px var(--mono);display:block}
.ccard .t small{color:var(--mut);font-size:12.5px}
#side .nav .n{margin-left:auto}
#side .flt{padding:6px 2px 4px}
#side .flt .inp{width:100%;height:34px;font-size:13px}
#tree{flex:1;min-height:0;overflow:auto;margin:0 -4px;padding:0 4px}
#tree .nav{font-family:var(--mono);font-size:13px}
#tree .none{padding:6px 10px;color:var(--dim);font-size:12.5px}
@media (max-width:760px){.dgw{margin:0 12px}.pager{padding-left:16px;padding-right:16px;gap:6px;flex-wrap:nowrap}.pager>span:first-child{white-space:nowrap}
  .pager .pg{min-width:0;padding:0 4px}.pager select.inp{padding-right:26px}.where{min-width:100%}
  .bar>.btn:not(.pri)>span{display:none}.bar>.btn:not(.pri){padding-left:12px;padding-right:12px}.bar>.btn.pri{margin-left:auto}
  .dlg.xwide .df{gap:8px}.dlg.xwide .df .btn:not(.pri)>svg+span{display:none}.dlg.xwide .df .btn:not(.pri):has(svg){padding-left:12px;padding-right:12px}}
</style>
</head>
<body>
<div id="aurora"><i></i><i></i><i></i></div>
<div id="signin" hidden>
  <div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>
  <form class="lcard" id="sf">
    <div class="logo"><div class="mk"><svg viewBox="0 0 24 24"><path d="M9 5.5c-1.7 0-2.5.8-2.5 2.3v2.4c0 1-.6 1.6-1.6 1.8 1 .2 1.6.8 1.6 1.8v2.4c0 1.5.8 2.3 2.5 2.3M15 5.5c1.7 0 2.5.8 2.5 2.3v2.4c0 1 .6 1.6 1.6 1.8-1 .2-1.6.8-1.6 1.8v2.4c0 1.5-.8 2.3-2.5 2.3"/></svg></div>socketley</div>
    <h1 id="sh">Data</h1>
    <p class="mut" id="ssub"></p>
    <div id="sidp"></div>
    <div class="alt" id="salt"></div>
    <label for="sk" id="slk">Key</label><input class="inp" id="sk" type="password" autocomplete="off" spellcheck="false">
    <div class="err" id="se"></div>
    <button class="btn pri" id="ssb">Open</button>
    <div id="sguest"></div>
    <p class="snote" id="snote"></p>
  </form>
</div>
<div id="app" hidden>
  <aside id="side">
    <div class="logo" id="logo"><div class="mk"><svg viewBox="0 0 24 24"><path d="M9 5.5c-1.7 0-2.5.8-2.5 2.3v2.4c0 1-.6 1.6-1.6 1.8 1 .2 1.6.8 1.6 1.8v2.4c0 1.5.8 2.3 2.5 2.3M15 5.5c1.7 0 2.5.8 2.5 2.3v2.4c0 1 .6 1.6 1.6 1.8-1 .2-1.6.8-1.6 1.8v2.4c0 1.5-.8 2.3-2.5 2.3"/></svg></div><span id="ltitle">Data</span></div>
    <button class="nav" id="nHome"></button>
    <div class="flt"><input class="inp" id="tf" spellcheck="false"></div>
    <div id="tree"></div>
    <div class="foot">
      <div class="themes" id="themes"></div>
      <button class="nav" id="nWho"></button>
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
// ─── the db page ────────────────────────────────────────────────────────────
Object.assign(P, {
  coll: '<path d="M9 5.5c-1.7 0-2.5.8-2.5 2.3v2.4c0 1-.6 1.6-1.6 1.8 1 .2 1.6.8 1.6 1.8v2.4c0 1.5.8 2.3 2.5 2.3M15 5.5c1.7 0 2.5.8 2.5 2.3v2.4c0 1 .6 1.6 1.6 1.8-1 .2-1.6.8-1.6 1.8v2.4c0 1.5-.8 2.3-2.5 2.3"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5 17 11"/>',
  globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.5 2.6 3.7 5.4 3.7 8.5s-1.2 5.9-3.7 8.5c-2.5-2.6-3.7-5.4-3.7-8.5S9.5 6.1 12 3.5z"/>',
  book: '<path d="M4.5 5a2 2 0 0 1 2-2H19v15H6.5a2 2 0 0 0-2 2z"/><path d="M4.5 20a2 2 0 0 0 2 2H19v-4"/>',
  idx: '<path d="M5 4h4M5 20h4M7 4v16M13 8h6M13 12h6M13 16h4"/>',
  up: '<path d="M12 19V5M6 11l6-6 6 6"/>', down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  fmt: '<path d="M4 6h16M4 10h10M4 14h16M4 18h10"/>',
  live: '<circle cx="12" cy="12" r="2.5"/><path d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 16.2a6 6 0 0 0 0-8.4M5 5a10 10 0 0 0 0 14M19 19a10 10 0 0 0 0-14"/>',
  hour: '<path d="M7 3.5h10M7 20.5h10M8 3.5c0 4 8 4.5 8 8.5s-8 4.5-8 8.5M16 3.5c0 4-8 4.5-8 8.5s8 4.5 8 8.5"/>',
});

// What the API answers, the asker it answers, and what the page shows.
const S = { meta: null, key: null, guest: false, view: { v: 'home' }, filter: '', q: {}, live: null };
const ACCESS = {
  private: ['lock', 'Private', 'Only a key reaches it.'],
  owner: ['user', 'Owner', 'A signed-in account reads and writes the documents it owns.'],
  shared: ['users', 'Shared', 'A signed-in account reads every document and writes the ones it owns.'],
  public: ['globe', 'Public', 'Anybody reads; a signed-in account writes the ones it owns.'],
  catalog: ['book', 'Catalog', 'Anybody reads; only a key writes.'],
};
const isKey = () => S.meta && S.meta.who.kind === 'key';
const canWrite = c => !S.meta.copy_of && (isKey() || (S.meta.who.kind === 'user' && c.access !== 'catalog'));
const collBy = n => S.meta.collections.find(c => c.name === n);
const fmtN = n => n == null ? '—' : Number(n).toLocaleString();

// ─── talking to the database ────────────────────────────────────────────────
// A key typed into the page is kept for this tab alone and sent as Bearer; without one the browser's cookie speaks.
function headers(extra) {
  const h = Object.assign({}, extra || {});
  if (S.key) h.Authorization = 'Bearer ' + S.key;
  return h;
}
class ApiError extends Error { constructor(status, j) { super((j && (j.message || j.error)) || ('HTTP ' + status)); this.status = status; this.code = j && j.error; } }
async function api(method, path, body, extra) {
  const init = { method, credentials: 'same-origin', headers: headers(extra) };
  if (body !== undefined) { init.body = typeof body === 'string' ? body : JSON.stringify(body); init.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(path, init);
  let j = null;
  try { j = await r.json(); } catch (e) {}
  if (r.status === 401 && S.meta) { signOut(say('The database no longer takes this sign-in.')); throw new ApiError(401, j); }
  if (!r.ok) throw new ApiError(r.status, j);
  return { j, etag: (r.headers.get('ETag') || '').replace(/"/g, '') };
}
const cpath = (c, id) => '/c/' + encodeURIComponent(c) + (id != null ? '/' + encodeURIComponent(id) : '');

// ─── signing in ─────────────────────────────────────────────────────────────
async function begin() {
  S.key = sessionStorage.getItem('db-key');
  let m;
  try { m = (await api('GET', '/_meta')).j; }
  catch (e) {
    if (e.status === 401 && S.key) { sessionStorage.removeItem('db-key'); S.key = null; return begin(); }
    return showSignIn(e.message);
  }
  if (m.who.kind === 'anyone' && !S.guest) { S.meta = null; return showSignIn('', m); }
  S.meta = m;
  enter();
}
function showSignIn(msg, m) {
  $('#app').hidden = true; $('#signin').hidden = false;
  $('#sh').textContent = m ? m.database : say('Data');
  $('#ssub').textContent = say('Browse and edit the documents of this database.');
  const idp = $('#sidp'); idp.textContent = '';
  const issuer = m && m.issuer;
  if (issuer) idp.append(btn('user', say('Sign in with %', new URL(issuer).host), () => { location.href = issuer + '/login?rd=' + encodeURIComponent(location.href); }, 'pri'));
  $('#salt').textContent = issuer ? say('or with a key') : '';
  $('#salt').hidden = !issuer;
  $('#slk').textContent = say('Key');
  $('#sk').placeholder = say('The secret of a key of --keys');
  $('#ssb').textContent = say('Open with this key');
  $('#ssb').classList.toggle('pri', !issuer);
  const g = $('#sguest'); g.textContent = '';
  if (m && m.collections.length) g.append(btn('globe', say('Look at the public collections'), () => { S.guest = true; S.meta = m; enter(); }));
  $('#snote').textContent = say('A key is kept in this tab only, and sent to this database alone. Closing the tab forgets it.');
  $('#se').textContent = msg || '';
  setTimeout(() => $('#sk').focus(), 50);
}
$('#sf').addEventListener('submit', async e => {
  e.preventDefault();
  const k = $('#sk').value.trim();
  if (!k) { $('#sk').focus(); return; }
  $('#ssb').disabled = true; $('#se').textContent = '';
  try {
    const r = await fetch('/_meta', { headers: { Authorization: 'Bearer ' + k } });
    const j = await r.json().catch(() => null);
    if (!r.ok) throw new Error((j && j.message) || ('HTTP ' + r.status));
    if (j.who.kind !== 'key') throw new Error(say('That is no key of this database.'));
    S.key = k; sessionStorage.setItem('db-key', k); $('#sk').value = '';
    S.meta = j; enter();
  } catch (x) { $('#se').textContent = x.message; }
  finally { $('#ssb').disabled = false; }
});
function signOut(msg) {
  stopLive();
  sessionStorage.removeItem('db-key');
  const wasUser = S.meta && S.meta.who.kind === 'user' && !S.key;
  S.key = null; S.guest = false;
  if (wasUser && S.meta.issuer && !msg) { location.href = S.meta.issuer + '/logout?post_logout_redirect_uri=' + encodeURIComponent(location.href); return; }
  S.meta = null;
  begin().then(() => { if (msg) $('#se').textContent = msg; });
}
async function reloadMeta() { S.meta = (await api('GET', '/_meta')).j; paintSide(); }

// ─── frame ──────────────────────────────────────────────────────────────────
function enter() {
  $('#signin').hidden = true; $('#app').hidden = false;
  document.title = S.meta.database + ' · ' + say('Data');
  paintSide();
  go(fromHash(), false);
}
function navBtn(id, icon, label, fn, n) {
  const b = $(id); b.textContent = '';
  b.append(ico(icon), el('span', { text: label }));
  if (n != null) b.append(el('span', { class: 'n', text: n }));
  b.onclick = fn;
}
function paintSide() {
  navBtn('#nHome', 'home', say('Overview'), () => go({ v: 'home' }));
  const w = S.meta.who;
  navBtn('#nWho', w.kind === 'key' ? 'key' : w.kind === 'user' ? 'user' : 'globe',
    w.kind === 'key' ? say('Key %', w.name) : w.kind === 'user' ? (w.username || say('Signed in')) : say('Guest'), () => {});
  $('#nWho').style.cursor = 'default';
  navBtn('#nOut', 'out', w.kind === 'anyone' ? say('Sign in') : w.kind === 'key' ? say('Forget the key') : say('Sign out'), () => signOut());
  paintTree();
}
function paintTree() {
  const T = $('#tree'); T.textContent = '';
  const f = S.filter.toLowerCase();
  const list = S.meta.collections.filter(c => !f || c.name.includes(f));
  T.append(el('div', { class: 'sec', text: say('Collections') }));
  if (!list.length) T.append(el('div', { class: 'none', text: S.meta.collections.length ? say('Nothing matches') : say('None yet') }));
  for (const c of list)
    T.append(el('button', { class: 'nav' + (S.view.v === 'coll' && S.view.name === c.name ? ' on' : ''), title: say(ACCESS[c.access][2]), onclick: () => go({ v: 'coll', name: c.name }) },
      ico(ACCESS[c.access][0]), el('span', { text: c.name }), c.count != null ? el('span', { class: 'n', text: fmtN(c.count) }) : null));
  $('#nHome').classList.toggle('on', S.view.v === 'home');
}
$('#tf').addEventListener('input', () => { S.filter = $('#tf').value; paintTree(); });
function go(v, push = true) {
  stopLive();
  S.view = v;
  if (push) { const h = hashOf(v); if (location.hash !== h) history.pushState(null, '', h); }
  $('#side').classList.remove('open');
  $('#content').textContent = ''; $('#content').className = ''; $('#scroll').className = ''; $('#tacts').textContent = '';
  paintTree();
  $('#scroll').scrollTop = 0;
  if (v.v === 'coll' && collBy(v.name)) return showColl(v);
  return showHome();
}
const hashOf = v => '#/' + (v.v === 'coll' ? 'c/' + encodeURIComponent(v.name) + (v.tab && v.tab !== 'docs' ? '/' + v.tab : '') : '');
function fromHash() {
  const p = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
  if (p[0] === 'c' && p[1]) return { v: 'coll', name: p[1], tab: p[2] || 'docs' };
  return { v: 'home' };
}
addEventListener('popstate', () => { if (S.meta) go(fromHash(), false); });
function crumbs(...parts) {
  const C = $('#crumbs'); C.textContent = '';
  [[S.meta.database, () => go({ v: 'home' })], ...parts].forEach(([t, fn], i) => { if (i) C.append(ico('chev')); C.append(el('button', { text: t, onclick: fn || null })); });
}
function head(icon, title, sub, acts) {
  return el('div', { class: 'th-h' },
    el('div', { style: 'min-width:0' }, el('h1', {}, el('div', { class: 'hb' }, ico(icon)), el('span', { text: title, style: 'font-family:var(--mono)' })),
      sub ? el('div', { class: 'sub' }, ...[].concat(sub)) : null),
    el('div', { class: 'sp' }), acts ? el('div', { class: 'hacts' }, ...acts) : null);
}
function accessChip(a) { const [icon, label, text] = ACCESS[a]; return el('span', { class: 'chip' + (a === 'private' ? ' mut' : a === 'public' || a === 'catalog' ? ' warn' : ''), title: say(text) }, ico(icon), el('span', { text: say(label) })); }

// ─── overview ───────────────────────────────────────────────────────────────
function showHome() {
  crumbs();
  const m = S.meta, B = el('div', { class: 'body' });
  if (isKey()) B.append(el('div', { class: 'statrow' },
    el('div', { class: 'stat' }, el('b', { text: fmtN(m.collections.length) }), el('span', { text: say('Collections') })),
    el('div', { class: 'stat' }, el('b', { text: fmtN(m.documents) }), el('span', { text: say('Documents') })),
    el('div', { class: 'stat' }, el('b', { text: human(m.bytes) }), el('span', { text: say('Data') })),
    el('div', { class: 'stat' }, el('b', { text: human(m.disk_bytes) }), el('span', { text: say('On disk') }))));
  if (m.copy_of) B.append(el('div', { class: 'allgood', style: 'margin-bottom:18px' }, ico('sync'), el('span', { text: say('A copy of %: it answers reads; writes are made there, not here.', m.copy_of) })));
  B.append(el('div', { class: 'h2' }, el('h3', { text: say('Collections') }), el('span', { class: 'cnt', text: m.collections.length })));
  if (!m.collections.length)
    B.append(el('div', { class: 'empty' }, ico('coll', 'big'), el('h3', { text: isKey() ? say('No collections yet') : say('Nothing here for you') }),
      el('p', { text: isKey() ? say('A collection is made by its first document, or named with its access in the --schema file.') : say('The schema opens no collection to this sign-in.') }),
      isKey() ? btn('plus', say('New document'), () => newDoc(null), 'pri') : null));
  const cards = el('div', { class: 'ccards' });
  for (const c of m.collections)
    cards.append(el('button', { class: 'ccard', onclick: () => go({ v: 'coll', name: c.name }) },
      el('div', { class: 't' }, el('div', { class: 'ci' }, ico('coll')), el('div', {}, el('b', { text: c.name }),
        el('small', { text: c.count != null ? say(c.count === 1 ? '% document' : '% documents', fmtN(c.count)) : say(ACCESS[c.access][2]) }))),
      el('div', { class: 'chips' }, accessChip(c.access), ...c.indexes.map(i => el('span', { class: 'chip' + (i.unique ? ' ok' : ''), title: say(i.unique ? 'Unique index' : 'Index') }, ico(i.unique ? 'key' : 'idx'), el('span', { text: i.field, style: 'font-family:var(--mono)' }))),
        c.ttl ? el('span', { class: 'chip', title: say('Documents go at the time this field names') }, ico('hour'), el('span', { text: c.ttl, style: 'font-family:var(--mono)' })) : null)));
  B.append(cards);
  if (isKey() && !m.copy_of) $('#tacts').append(btn('plus', say('New document'), () => newDoc(null), 'pri'));
  $('#content').append(head('coll', m.database, [el('span', { text: isKey() ? say('Signed in with the key %', m.who.name) : m.who.kind === 'user' ? say('Signed in as %', m.who.username || m.who.sub) : say('Not signed in: the public collections') })]), B);
}

// ─── a collection ───────────────────────────────────────────────────────────
function showColl(v) {
  const c = collBy(v.name), tab = v.tab || 'docs';
  crumbs([c.name]);
  $('#scroll').className = 'full'; $('#content').className = 'full';
  const sub = [accessChip(c.access)];
  if (c.count != null) sub.push(el('span', { class: 'ccount', text: say(c.count === 1 ? '% document' : '% documents', fmtN(c.count)) }));
  const tabs = el('div', { class: 'tabs' });
  for (const [id, icon, label] of [['docs', 'grid', 'Documents'], ['struct', 'idx', 'Structure']])
    tabs.append(el('button', { class: tab === id ? 'on' : '', onclick: () => go({ v: 'coll', name: c.name, tab: id }) }, ico(icon), el('span', { text: say(label) })));
  $('#content').append(head('coll', c.name, sub), tabs);
  if (tab === 'struct') return showStruct(c);
  showDocs(c);
}
function showStruct(c) {
  const B = el('div', { class: 'body', style: 'overflow:auto;flex:1' });
  const [icon, label, text] = ACCESS[c.access];
  B.append(el('div', { class: 'cols' },
    el('div', { class: 'panel' }, el('div', { class: 'ch' }, ico(icon), el('h3', { text: say('Who reaches it') })),
      el('div', { class: 'kv' }, el('div', { class: 'k', text: say('Access') }), el('div', { class: 'v' }, accessChip(c.access)),
        el('div', { class: 'k', text: say('Means') }), el('div', { class: 'v', text: say(text) }),
        el('div', { class: 'k', text: say('A key') }), el('div', { class: 'v', text: say('reads and writes every document') }),
        el('div', { class: 'k', text: say('Declared') }), el('div', { class: 'v', text: c.declared ? say('in the --schema file') : say('no: made by a document, so private') }))),
    el('div', { class: 'panel' }, el('div', { class: 'ch' }, ico('idx'), el('h3', { text: say('Indexes') })),
      c.indexes.length ? el('div', { class: 'kv' }, ...c.indexes.flatMap(i => [el('div', { class: 'k mono', text: i.field, style: 'font:12.5px var(--mono)' }),
        el('div', { class: 'v' }, el('span', { class: 'chip' + (i.unique ? ' ok' : '') , text: i.unique ? say('unique') : say('index') }))]))
        : el('div', { class: 'nothing', text: say('None: a query that names a field walks the collection.') }),
      c.ttl ? el('div', { class: 'row' }, el('div', { class: 'ic' }, ico('hour')), el('div', { class: 'tx' }, el('b', { text: say('Expiry') }),
        el('small', { text: say('A document goes at the time, in seconds since 1970, its field % names.', c.ttl) }))) : null)));
  B.append(el('p', { class: 'hint', style: 'margin-top:18px' }, document.createTextNode(say('Access, indexes and expiry are a line of the --schema file each, which the database reads again when it changes: ')),
    el('code', { text: c.name + ' ' + (c.access === 'private' ? 'private' : c.access) + (c.indexes.length ? ' ' + c.indexes.map(i => (i.unique ? 'unique:' : '') + i.field).join(' ') : '') + (c.ttl ? ' ttl:' + c.ttl : '') })));
  $('#content').append(B);
}

// A value as the grid shows it, coloured by its kind.
function cellNode(v) {
  if (v === undefined) return null;
  if (v === null) return el('span', { class: 'v-null', text: 'null' });
  if (typeof v === 'boolean') return v ? el('span', { class: 'v-bool t' }, ico('check'), el('span', { text: 'true' })) : el('span', { class: 'v-bool f' }, ico('close'), el('span', { text: 'false' }));
  if (Array.isArray(v)) return el('span', { class: 'v-arr' }, el('span', { class: 'v-cnt', text: '[' + v.length + ']' }), document.createTextNode(JSON.stringify(v).slice(0, 120)));
  if (typeof v === 'object') return el('span', { class: 'v-obj' }, el('span', { class: 'v-cnt', text: '{' + Object.keys(v).length + '}' }), document.createTextNode(JSON.stringify(v).slice(0, 120)));
  const s = String(v);
  return document.createTextNode(s.length > 200 ? s.slice(0, 200) + '…' : s);
}
// The filter's text read: JSON as the API takes it, or `field op value` joined by `and`.
function parseWhere(t) {
  t = t.trim();
  if (!t) return {};
  if (t.startsWith('{')) { const w = JSON.parse(t); if (typeof w !== 'object' || Array.isArray(w)) throw new Error(say('where is an object')); return w; }
  const OPS = { '=': 'eq', '==': 'eq', '!=': 'ne', '>': 'gt', '>=': 'gte', '<': 'lt', '<=': 'lte', '^=': 'prefix' };
  const w = {};
  for (const part of t.split(/\s+and\s+/i)) {
    const m = /^([A-Za-z0-9_.-]+)\s*(==|!=|>=|<=|\^=|=|>|<)\s*(.+)$/.exec(part.trim());
    if (!m) throw new Error(say('Write field = value, or a JSON object: %', part.trim()));
    let val = m[3].trim();
    try { val = JSON.parse(val); } catch (e) { val = val.replace(/^'(.*)'$/, '$1'); }
    const op = OPS[m[2]];
    if (op === 'eq' && !(m[1] in w)) w[m[1]] = val;
    else { const cur = w[m[1]]; w[m[1]] = Object.assign(cur && typeof cur === 'object' && !Array.isArray(cur) ? cur : cur !== undefined ? { eq: cur } : {}, { [op]: val }); }
  }
  return w;
}
function showDocs(c) {
  const key = 'db-q-' + S.meta.database + '-' + c.name;
  const q = S.q[c.name] || (S.q[c.name] = JSON.parse(store.get(key, '{}') || '{}'));
  q.limit = q.limit || 50; q.skip = q.skip || 0;
  const wi = el('input', { class: 'inp', spellcheck: 'false', value: q.text || '', placeholder: say('level >= 3 and name ^= A   ·   or {"level":{"gte":3}}') });
  const where = el('div', { class: 'where' }, el('b', { text: 'WHERE' }), wi);
  const liveb = btn('live', say('Live'), () => toggleLive(c, liveb), 'livebtn');
  const refb = btn('restore', say('Refresh'), () => load());
  // On a phone these two show their icon alone, so their name is given here as well.
  liveb.setAttribute('aria-label', say('Live')); liveb.title = say('Show changes as they happen');
  refb.setAttribute('aria-label', say('Refresh')); refb.title = say('Refresh');
  const bar = el('div', { class: 'bar' }, where, liveb, refb);
  if (canWrite(c)) bar.append(btn('plus', say('New document'), () => newDoc(c.name), 'pri'));
  const errb = el('div', { class: 'err-box', hidden: true });
  const grid = el('div', { class: 'dgw' });
  const pager = el('div', { class: 'pager' });
  $('#content').append(bar, errb, grid, pager);
  let docs = [], total = null, cols = [];
  const save = () => store.set(key, JSON.stringify({ text: q.text || '', sort: q.sort || '', limit: q.limit }));
  async function load(flashIds) {
    let w;
    try { w = parseWhere(q.text || ''); where.classList.remove('bad'); }
    catch (e) { where.classList.add('bad'); errb.hidden = false; errb.textContent = ''; errb.append(el('b', { text: say('filter') }), document.createTextNode(e.message)); return; }
    const body = { where: w, limit: q.limit, skip: q.skip };
    if (q.sort) body.sort = q.sort;
    try {
      const [r, n] = await Promise.all([api('POST', cpath(c.name, '_query'), body), api('POST', cpath(c.name, '_query'), { where: w, count: true }).catch(() => null)]);
      docs = r.j.docs || []; total = n ? n.j.count : null;
      errb.hidden = true;
    } catch (e) {
      docs = []; total = null;
      errb.hidden = false; errb.textContent = ''; errb.append(el('b', { text: e.code || e.status }), document.createTextNode(e.message));
    }
    const now = collBy(c.name), cc = $('.ccount');
    if (cc && now && now.count != null) cc.textContent = say(now.count === 1 ? '% document' : '% documents', fmtN(now.count));
    paint(flashIds);
  }
  function paint(flashIds) {
    const keys = new Map();
    for (const d of docs) for (const k of Object.keys(d)) if (!['_id', '_v', '_owner'].includes(k)) keys.set(k, (keys.get(k) || 0) + 1);
    cols = ['_id', ...[...keys.keys()].sort((a, b) => keys.get(b) - keys.get(a) || a.localeCompare(b)).slice(0, 40), '_owner', '_v'];
    grid.textContent = '';
    if (!docs.length) {
      grid.append(el('div', { class: 'empty' }, ico(q.text ? 'search' : 'coll', 'big'), el('h3', { text: q.text ? say('No document matches') : say('No documents yet') }),
        canWrite(c) && !q.text ? btn('plus', say('New document'), () => newDoc(c.name), 'pri') : null));
    } else {
      const sortIco = k => q.sort === k ? ico('up') : q.sort === '-' + k ? ico('down') : null;
      const thead = el('tr', {}, ...cols.map(k => el('th', {}, el('div', { class: 'hd' + (k.startsWith('_') ? ' sys' : ''), title: say('Sort by %', k),
        onclick: () => { q.sort = q.sort === k ? '-' + k : q.sort === '-' + k ? '' : k; q.skip = 0; save(); load(); } }, el('span', { text: k }), sortIco(k)))), el('th', { class: 'fill' }));
      const tb = el('tbody');
      for (const d of docs) {
        const tr = el('tr', { class: flashIds && flashIds.has(d._id) ? 'new' : '', onclick: () => openDoc(c, d._id, load) });
        for (const k of cols) {
          const v = d[k];
          tr.append(el('td', { class: k === '_id' ? 'id' : k.startsWith('_') ? 'sys' : typeof v === 'number' ? 'num' : v === undefined ? 'none' : '' }, cellNode(v)));
        }
        tr.append(el('td', { class: 'fill' }));
        tb.append(tr);
      }
      grid.append(el('table', { class: 'dg' }, el('thead', {}, thead), tb));
    }
    pager.textContent = '';
    const from = docs.length ? q.skip + 1 : 0, to = q.skip + docs.length;
    const lim = el('select', { class: 'inp', 'aria-label': say('Per page'), onchange: () => { q.limit = +lim.value; q.skip = 0; save(); load(); } },
      ...[25, 50, 100, 250, 1000].map(n => el('option', { value: n, text: say('% per page', n), selected: n === q.limit })));
    pager.append(el('span', { text: total != null ? say('% matching', fmtN(total)) : '' }), el('span', { class: 'sp' }), lim,
      ibtn('left', say('Previous page'), () => { q.skip = Math.max(0, q.skip - q.limit); load(); }),
      el('span', { class: 'pg', text: from ? fmtN(from) + '–' + fmtN(to) : '0' }),
      ibtn('chev', say('Next page'), () => { if (docs.length === q.limit) { q.skip += q.limit; load(); } }));
    pager.querySelectorAll('.ib')[0].disabled = q.skip === 0;
    pager.querySelectorAll('.ib')[1].disabled = docs.length < q.limit || (total != null && to >= total);
  }
  let t0;
  wi.addEventListener('input', () => { clearTimeout(t0); t0 = setTimeout(() => { q.text = wi.value; q.skip = 0; save(); load(); }, 350); });
  wi.addEventListener('keydown', e => { if (e.key === 'Enter') { clearTimeout(t0); q.text = wi.value; q.skip = 0; save(); load(); } });
  S.reload = load;
  load();
}

// ─── live changes ───────────────────────────────────────────────────────────
// The collection's feed read as a stream (an EventSource sends no Authorization): each change it tells is gathered,
// and the page shown again once the changes stop for a moment.
function stopLive() { if (S.live) { S.live.abort(); S.live = null; } }
async function toggleLive(c, b) {
  if (S.live) { stopLive(); b.classList.remove('on'); return; }
  const ctl = new AbortController(); S.live = ctl; b.classList.add('on');
  let changed = new Set(), t;
  try {
    const r = await fetch(cpath(c.name, '_feed'), { headers: headers({ Accept: 'text/event-stream' }), credentials: 'same-origin', signal: ctl.signal });
    if (!r.ok) { const j = await r.json().catch(() => null); throw new Error((j && j.message) || ('HTTP ' + r.status)); }
    const rd = r.body.getReader(), dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await rd.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const ev = buf.slice(0, i); buf = buf.slice(i + 2);
        const data = ev.split('\n').filter(l => l.startsWith('data:')).map(l => l.slice(5).trim()).join('\n');
        if (!data) continue;
        try { const j = JSON.parse(data); if (j.id) changed.add(j.id); } catch (e) {}
        clearTimeout(t);
        t = setTimeout(async () => { const ids = changed; changed = new Set(); await reloadMeta().catch(() => {}); if (S.reload) S.reload(ids); }, 250);
      }
    }
  } catch (e) { if (e.name !== 'AbortError') toast(e.message, 'bad', 5000); }
  if (S.live === ctl) { S.live = null; b.classList.remove('on'); }
}

// A footer button keeps its name when a phone shows its icon alone.
function named(box) { for (const b of box.querySelectorAll('.df .btn')) if (!b.hasAttribute('aria-label')) { b.setAttribute('aria-label', b.textContent); b.title = b.textContent; } }

// ─── a document ─────────────────────────────────────────────────────────────
const escH = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function hlJson(src) {
  return escH(src).replace(/("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)/g, (m, str, colon, kw, num) =>
    str ? (colon ? '<span class="t-prop">' + str + '</span>' + colon : '<span class="t-str">' + str + '</span>') : kw ? '<span class="t-kw">' + kw + '</span>' : '<span class="t-num">' + num + '</span>');
}
// A JSON editor: the text highlighted under a transparent textarea, its line numbers beside it, and what is wrong said.
function jsonEditor(text, readonly) {
  const gut = el('div', { class: 'gut' }), pre = el('pre'), ta = el('textarea', { spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', readonly: readonly || null, 'aria-label': 'JSON' });
  const err = el('div', { class: 'jerr ok' });
  ta.value = text;
  let bad = -1;
  const paint = () => {
    pre.innerHTML = hlJson(ta.value) + '\n ';
    const n = ta.value.split('\n').length; gut.textContent = '';
    for (let i = 1; i <= n; i++) gut.append(el('div', { class: i === bad ? 'bad' : '', text: i }));
    pre.scrollTop = ta.scrollTop; pre.scrollLeft = ta.scrollLeft; gut.scrollTop = ta.scrollTop;
  };
  const check = () => {
    try { const v = JSON.parse(ta.value); if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Error(say('A document is a JSON object')); bad = -1; err.className = 'jerr ok'; err.textContent = say('Valid JSON'); return v; }
    catch (e) {
      const m = /position (\d+)/.exec(e.message); bad = m ? ta.value.slice(0, +m[1]).split('\n').length : -1;
      err.className = 'jerr'; err.textContent = e.message; return undefined;
    }
    finally { paint(); }
  };
  ta.addEventListener('input', check);
  ta.addEventListener('scroll', () => { pre.scrollTop = ta.scrollTop; pre.scrollLeft = ta.scrollLeft; gut.scrollTop = ta.scrollTop; });
  ta.addEventListener('keydown', e => {
    if (e.key === 'Tab') { e.preventDefault(); ta.setRangeText('  ', ta.selectionStart, ta.selectionEnd, 'end'); check(); }
    else if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey) {
      const s = ta.selectionStart, ls = ta.value.lastIndexOf('\n', s - 1) + 1, ind = /^\s*/.exec(ta.value.slice(ls, s))[0];
      const open = /[{[]\s*$/.test(ta.value.slice(ls, s));
      e.preventDefault(); ta.setRangeText('\n' + ind + (open ? '  ' : ''), s, ta.selectionEnd, 'end'); check();
    }
  });
  check();
  return { node: el('div', {}, el('div', { class: 'jed' }, gut, el('div', { class: 'codew' }, pre, ta)), err), value: check,
    format: () => { const v = check(); if (v !== undefined) { ta.value = JSON.stringify(v, null, 2); check(); } }, ta };
}
// The fields the database keeps of its own, which a write does not carry.
const strip = d => { const o = Object.assign({}, d); delete o._id; delete o._v; delete o._owner; return o; };
async function openDoc(c, id, after) {
  let d, etag;
  try { const r = await api('GET', cpath(c.name, id)); d = r.j; etag = r.etag || d._v; }
  catch (e) { return fail(e); }
  const writable = canWrite(c);
  const ed = jsonEditor(JSON.stringify(strip(d), null, 2), !writable);
  const meta = el('div', { class: 'jmeta' }, el('span', { class: 'chip', title: '_id' }, ico('key'), el('span', { text: d._id })),
    el('span', { class: 'chip mut', title: say('The version: a save that started from an older one is refused') }, el('span', { text: 'v' + d._v })),
    d._owner ? el('span', { class: 'chip mut', title: say('The account that owns it') }, ico('user'), el('span', { text: d._owner })) : null);
  let L;
  const saveb = btn('save', say('Save'), async () => {
    const v = ed.value(); if (v === undefined) return;
    saveb.disabled = true;
    try {
      await api('PUT', cpath(c.name, id), v, { 'If-Match': '"' + etag + '"' });
      toast(say('Saved')); L.close(); after && after(new Set([id]));
    } catch (e) {
      if (e.status !== 412) fail(e);
      else if (await ask({ title: say('Changed meanwhile'), text: say('Someone saved % after you opened it. Load their version? What you typed here is lost.', id), ok: say('Load their version') })) {
        try {
          const r = await api('GET', cpath(c.name, id));
          d = r.j; etag = r.etag || d._v;
          ed.ta.value = JSON.stringify(strip(d), null, 2); ed.value();
          meta.children[1].lastChild.textContent = 'v' + d._v;
        } catch (x) { fail(x); }
      }
    } finally { saveb.disabled = false; }
  }, 'pri');
  const copyb = btn('copy', say('Copy'), () => { navigator.clipboard.writeText(JSON.stringify(d, null, 2)).then(() => toast(say('Copied'))); });
  const foot = [];
  if (writable) foot.push(btn('trash', say('Delete'), async () => {
    if (!(await ask({ title: say('Delete %?', id), text: say('The document goes from % for good.', c.name), ok: say('Delete'), danger: true }))) return;
    try { await api('DELETE', cpath(c.name, id), undefined, { 'If-Match': '"' + etag + '"' }); toast(say('Deleted')); L.close(); await reloadMeta(); after && after(); }
    catch (e) { fail(e); }
  }, 'badf'), el('span', { style: 'flex:1' }), copyb, btn('fmt', say('Format'), () => ed.format()), saveb);
  else foot.push(el('span', { class: 'chip mut', text: S.meta.copy_of ? say('A copy: read only') : say('Read only for you') }), el('span', { style: 'flex:1' }), copyb);
  L = modal(c.name + ' / ' + id, [meta, ed.node], foot, true);
  L.box.classList.add('xwide'); named(L.box);
  L.box.addEventListener('keydown', e => { if (e.key === 's' && (e.ctrlKey || e.metaKey) && writable) { e.preventDefault(); saveb.click(); } });
  setTimeout(() => ed.ta.focus(), 30);
}
function newDoc(collName) {
  const cname = el('input', { class: 'inp', spellcheck: 'false', value: collName || '', placeholder: 'characters', disabled: !!collName });
  const idi = el('input', { class: 'inp', spellcheck: 'false', placeholder: say('left empty: the database names it') });
  const ed = jsonEditor('{\n  \n}');
  let L;
  const go_ = async () => {
    const cn = cname.value.trim(), id = idi.value.trim(), v = ed.value();
    if (!/^[a-z][a-z0-9_-]{0,63}$/.test(cn)) { toast(say('A collection is 1 to 64 of a-z 0-9 _ -, a letter first'), 'bad'); return; }
    if (v === undefined) return;
    try {
      const r = id ? await api('PUT', cpath(cn, id), v, { 'If-None-Match': '*' }) : await api('POST', cpath(cn), v);
      toast(say('Made %', r.j._id)); L.close(); await reloadMeta();
      if (S.view.v === 'coll' && S.view.name === cn && S.reload) S.reload(new Set([r.j._id]));
      else go({ v: 'coll', name: cn });
    } catch (e) { fail(e.status === 412 ? new Error(say('A document % is there already', id)) : e); }
  };
  L = modal(say('New document'), [
    el('div', { class: 'two', style: 'display:grid;grid-template-columns:1fr 1fr;gap:0 12px' },
      el('div', { class: 'fv' }, el('label', { text: say('Collection') }), cname), el('div', { class: 'fv' }, el('label', { text: say('Id') }), idi)), ed.node],
    [btn(null, say('Cancel'), () => L.close()), btn('fmt', say('Format'), () => ed.format()), btn('save', say('Create'), go_, 'pri')], true);
  L.box.classList.add('xwide'); named(L.box);
  setTimeout(() => (collName ? ed.ta : cname).focus(), 30);
}

// ─── German ─────────────────────────────────────────────────────────────────
if (/^de\b/i.test(navigator.language || '')) { document.documentElement.lang = 'de'; Object.assign(SAY, {
  'Data': 'Daten', 'Overview': 'Übersicht', 'Collections': 'Collections', 'Documents': 'Dokumente', 'On disk': 'Auf der Platte', 'Structure': 'Struktur',
  'Browse and edit the documents of this database.': 'Die Dokumente dieser Datenbank ansehen und bearbeiten.', 'Sign in with %': 'Mit % anmelden',
  'or with a key': 'oder mit einem Key', 'Key': 'Key', 'The secret of a key of --keys': 'Das Geheimnis eines Keys aus --keys', 'Open with this key': 'Mit diesem Key öffnen',
  'Look at the public collections': 'Die öffentlichen Collections ansehen',
  'A key is kept in this tab only, and sent to this database alone. Closing the tab forgets it.': 'Ein Key bleibt nur in diesem Tab und geht nur an diese Datenbank. Schließt du den Tab, ist er vergessen.',
  'That is no key of this database.': 'Das ist kein Key dieser Datenbank.', 'The database no longer takes this sign-in.': 'Die Datenbank nimmt diese Anmeldung nicht mehr an.',
  'Key %': 'Key %', 'Signed in': 'Angemeldet', 'Guest': 'Gast', 'Sign in': 'Anmelden', 'Forget the key': 'Key vergessen', 'Sign out': 'Abmelden',
  'Nothing matches': 'Nichts passt', 'None yet': 'Noch keine', 'Private': 'Privat', 'Owner': 'Eigene', 'Shared': 'Geteilt', 'Public': 'Öffentlich', 'Catalog': 'Katalog',
  'Only a key reaches it.': 'Nur ein Key kommt heran.', 'A signed-in account reads and writes the documents it owns.': 'Ein angemeldetes Konto liest und schreibt seine eigenen Dokumente.',
  'A signed-in account reads every document and writes the ones it owns.': 'Ein angemeldetes Konto liest alle Dokumente und schreibt seine eigenen.',
  'Anybody reads; a signed-in account writes the ones it owns.': 'Jeder liest; ein angemeldetes Konto schreibt seine eigenen.', 'Anybody reads; only a key writes.': 'Jeder liest; nur ein Key schreibt.',
  'A copy of %: it answers reads; writes are made there, not here.': 'Eine Kopie von %: Sie beantwortet Lesezugriffe; geschrieben wird dort, nicht hier.',
  'No collections yet': 'Noch keine Collections', 'Nothing here for you': 'Hier ist nichts für dich',
  'A collection is made by its first document, or named with its access in the --schema file.': 'Eine Collection entsteht mit ihrem ersten Dokument oder wird mit ihrer Zugriffsart in der --schema-Datei genannt.',
  'The schema opens no collection to this sign-in.': 'Das Schema öffnet dieser Anmeldung keine Collection.', 'New document': 'Neues Dokument',
  '% document': '% Dokument', '% documents': '% Dokumente', 'Unique index': 'Eindeutiger Index', 'Index': 'Index',
  'Documents go at the time this field names': 'Dokumente verfallen zu der Zeit, die dieses Feld nennt', 'Signed in with the key %': 'Angemeldet mit dem Key %',
  'Signed in as %': 'Angemeldet als %', 'Not signed in: the public collections': 'Nicht angemeldet: die öffentlichen Collections',
  'Who reaches it': 'Wer herankommt', 'Access': 'Zugriff', 'Means': 'Bedeutet', 'A key': 'Ein Key', 'reads and writes every document': 'liest und schreibt jedes Dokument',
  'Declared': 'Deklariert', 'in the --schema file': 'in der --schema-Datei', 'no: made by a document, so private': 'nein: durch ein Dokument entstanden, also privat',
  'Indexes': 'Indizes', 'unique': 'eindeutig', 'index': 'Index', 'None: a query that names a field walks the collection.': 'Keine: Eine Abfrage über ein Feld läuft durch die ganze Collection.',
  'Expiry': 'Verfall', 'A document goes at the time, in seconds since 1970, its field % names.': 'Ein Dokument verfällt zu der Zeit (Sekunden seit 1970), die sein Feld % nennt.',
  'Access, indexes and expiry are a line of the --schema file each, which the database reads again when it changes: ': 'Zugriff, Indizes und Verfall stehen je Collection in einer Zeile der --schema-Datei, die die Datenbank bei Änderungen neu liest: ',
  'where is an object': 'where ist ein Objekt', 'Write field = value, or a JSON object: %': 'Schreibe Feld = Wert oder ein JSON-Objekt: %',
  'level >= 3 and name ^= A   ·   or {"level":{"gte":3}}': 'level >= 3 and name ^= A   ·   oder {"level":{"gte":3}}', 'Live': 'Live', 'Refresh': 'Neu laden',
  'filter': 'Filter', 'No document matches': 'Kein Dokument passt', 'No documents yet': 'Noch keine Dokumente', 'Sort by %': 'Nach % sortieren',
  'Per page': 'Pro Seite', '% per page': '% pro Seite', '% matching': '% passend', 'Previous page': 'Vorige Seite', 'Next page': 'Nächste Seite',
  'A document is a JSON object': 'Ein Dokument ist ein JSON-Objekt', 'Valid JSON': 'Gültiges JSON',
  'The version: a save that started from an older one is refused': 'Die Version: Speichern auf Basis einer älteren wird abgelehnt', 'The account that owns it': 'Das Konto, dem es gehört',
  'Save': 'Speichern', 'Saved': 'Gespeichert', 'Changed meanwhile': 'Inzwischen geändert', 'Someone saved % after you opened it. Load their version? What you typed here is lost.': 'Jemand hat % gespeichert, nachdem du es geöffnet hast. Die neue Version laden? Was du hier eingegeben hast, geht verloren.', 'Load their version': 'Neue Version laden',
  'Show changes as they happen': 'Änderungen zeigen, sobald sie geschehen',
  'Copy': 'Kopieren', 'Copied': 'Kopiert', 'Delete': 'Löschen', 'Delete %?': '% löschen?', 'The document goes from % for good.': 'Das Dokument verschwindet endgültig aus %.',
  'Deleted': 'Gelöscht', 'Format': 'Formatieren', 'A copy: read only': 'Eine Kopie: nur lesen', 'Read only for you': 'Für dich nur lesbar',
  'left empty: the database names it': 'leer: die Datenbank vergibt sie', 'A collection is 1 to 64 of a-z 0-9 _ -, a letter first': 'Eine Collection heißt 1 bis 64 Zeichen a-z 0-9 _ -, zuerst ein Buchstabe',
  'Made %': '% angelegt', 'A document % is there already': 'Ein Dokument % gibt es schon', 'Cancel': 'Abbrechen', 'Create': 'Anlegen', 'Collection': 'Collection', 'Id': 'ID',
}); }

// ─── start ──────────────────────────────────────────────────────────────────
(() => {
  $('#ltitle').textContent = say('Data');
  $('#tf').placeholder = say('Filter collections');
  SAY['Filter collections'] = SAY['Filter collections'] || (document.documentElement.lang === 'de' ? 'Collections filtern' : 'Filter collections');
  $('#tf').placeholder = say('Filter collections');
  $('#logo').onclick = () => go({ v: 'home' });
  $('#menuB').append(ico('menu')); $('#menuB').onclick = () => $('#side').classList.toggle('open');
  paintThemes();
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && layers.length) { e.preventDefault(); layers[layers.length - 1].esc(); } });
  begin();
})();
</script>
</body>
</html>)HTML";
