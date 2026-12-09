// The studio, whole: markup, its own style and script. The storage interface's stylesheet and helpers go in at
// /*STYLE*/ and /*KIT*/ (sql_studio.cpp), so it looks and behaves as they do.
constexpr std::string_view sql_studio_page = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#07080c">
<title>SQL Studio</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x2='1' y2='1'%3E%3Cstop stop-color='%23c084fc'/%3E%3Cstop offset='.55' stop-color='%23f472b6'/%3E%3Cstop offset='1' stop-color='%23fb923c'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='6' fill='url(%23g)'/%3E%3Cellipse cx='12' cy='7' rx='6' ry='2.3' fill='none' stroke='%23fff' stroke-width='1.8'/%3E%3Cpath d='M6 7v10c0 1.3 2.7 2.3 6 2.3s6-1 6-2.3V7M6 12c0 1.3 2.7 2.3 6 2.3s6-1 6-2.3' fill='none' stroke='%23fff' stroke-width='1.8'/%3E%3C/svg%3E">
<style>
/*STYLE*/
/* ── the studio's own ── */
/* ── the type system: one colour and one mark for each kind of value, the same in every view ── */
:root{--c-num:#fdba74;--c-text:#e5e7f0;--c-bool:#6ee7b7;--c-time:#7dd3fc;--c-json:#bef264;--c-uuid:#c4b5fd;--c-arr:#fda4af;--c-enum:#a5b4fc;--c-bin:#94a3b8;--c-fk:#f472b6}
.tb{display:inline-flex;align-items:center;gap:5px;height:20px;padding:0 7px 0 5px;border-radius:6px;font:600 11px/1 var(--mono);white-space:nowrap;
  color:var(--tc);background:color-mix(in srgb,var(--tc) 13%,transparent);border:1px solid color-mix(in srgb,var(--tc) 22%,transparent)}
.tb .g{display:inline-flex;align-items:center;justify-content:center;min-width:14px;font:800 10px/1 Inter,system-ui,sans-serif;letter-spacing:-.02em}
.tb .g .i{width:12px;height:12px;stroke-width:2.2}
.tb.k-num{--tc:var(--c-num)}.tb.k-text{--tc:var(--c-text)}.tb.k-bool{--tc:var(--c-bool)}.tb.k-time{--tc:var(--c-time)}.tb.k-json{--tc:var(--c-json)}
.tb.k-uuid{--tc:var(--c-uuid)}.tb.k-arr{--tc:var(--c-arr)}.tb.k-enum{--tc:var(--c-enum)}.tb.k-bin{--tc:var(--c-bin)}
.kb{display:inline-flex;align-items:center;gap:4px;height:20px;padding:0 7px;border-radius:6px;font:700 10.5px/1 Inter,system-ui,sans-serif;letter-spacing:.04em;white-space:nowrap}
.kb .i{width:12px;height:12px;stroke-width:2.3}
.kb.pk{color:var(--on);background:var(--grad);box-shadow:0 4px 12px -6px rgba(var(--glow),.9)}
.kb.fk{color:var(--c-fk);background:color-mix(in srgb,var(--c-fk) 14%,transparent);border:1px solid color-mix(in srgb,var(--c-fk) 30%,transparent)}
.kb.uq{color:var(--a1);background:rgba(var(--glow),.14);border:1px solid rgba(var(--glow),.3)}
.kb.nn{color:#cfd3e2;background:rgba(255,255,255,.08);border:1px solid var(--line2)}
.kb.id{color:#dfe3f0;background:rgba(255,255,255,.07);border:1px solid var(--line2);font-weight:600}
.kb.df{color:var(--mut);background:rgba(255,255,255,.05);border:1px solid var(--line);font-family:var(--mono);font-weight:500;letter-spacing:0;text-transform:none}
/* checkboxes in the page's own look */
input[type=checkbox]{appearance:none;-webkit-appearance:none;margin:0;width:17px;height:17px;flex:none;border-radius:5px;border:1.5px solid rgba(255,255,255,.28);background:rgba(255,255,255,.04);
  display:inline-grid;place-content:center;cursor:pointer;vertical-align:middle;transition:background .12s,border-color .12s}
input[type=checkbox]:hover{border-color:rgba(var(--glow),.8)}
input[type=checkbox]:checked{background:var(--a1);border-color:var(--a1)}
input[type=checkbox]::before{content:"";width:9px;height:9px;clip-path:polygon(14% 44%,0 65%,50% 100%,100% 16%,80% 0%,43% 62%);background:var(--on);transform:scale(0);transition:transform .1s}
input[type=checkbox]:checked::before{transform:scale(1)}
input[type=checkbox]:disabled{opacity:.35;cursor:default}
input[type=checkbox]:focus-visible{outline:2px solid rgba(var(--glow),.8);outline-offset:2px}

#side .dbsel{display:flex;gap:6px;padding:0 4px 8px}
#side .dbsel select{flex:1;min-width:0}
#side .flt{padding:4px 4px 2px}
#side .flt .inp{width:100%;height:34px;font-size:13px}
#tree{flex:1;min-height:0;overflow:auto;margin:0 -4px;padding:0 4px}
#tree .nav{padding:6px 10px;gap:10px;font-size:13.5px}
#tree .nav .i{width:17px;height:17px}
#tree .nav .n{margin-left:auto;font-size:11px;color:var(--dim);font-variant-numeric:tabular-nums}
#tree .nav.k-r .i{color:var(--a1)}#tree .nav.k-v .i{color:var(--c-time)}#tree .nav.k-S .i,#tree .nav.k-fn .i{color:var(--c-num)}
#tree .sh .cnt{font-weight:600;color:var(--dim);margin-left:6px;letter-spacing:0}
#tree .sh .ib{width:26px;height:26px;color:var(--mut);background:rgba(255,255,255,.05);border-radius:8px}#tree .sh .ib:hover{color:var(--fg);background:rgba(var(--glow),.2)}
#tree .more{display:flex;align-items:center;gap:6px;width:100%;padding:14px 10px 4px;text-align:left;white-space:nowrap;font-size:12px;font-weight:600;color:var(--dim)}
#tree .more .i{width:14px;height:14px;transition:transform .15s}#tree .more.open .i{transform:rotate(90deg)}#tree .more:hover{color:var(--mut)}
#tree .sh{padding:14px 10px 4px;display:flex;align-items:center;justify-content:space-between}
#tree .sh .ib .i{width:15px;height:15px}
#tree .none{padding:4px 10px;color:var(--dim);font-size:12.5px}
#side .foot{border-top:1px solid var(--line);margin-top:8px;padding-top:8px}
#top .acts{display:flex;gap:8px;align-items:center}
#content.full{padding:0;height:100%;display:flex;flex-direction:column}
#scroll.full{overflow:hidden}
.mono{font-family:var(--mono)}
.th-h{display:flex;align-items:flex-end;gap:16px;flex-wrap:wrap;padding:22px 24px 14px}
.th-h h1{margin:0;font-size:26px;font-weight:850;letter-spacing:-.02em;display:flex;align-items:center;gap:12px;min-width:0}
.th-h h1 .hb{width:38px;height:38px;border-radius:12px;display:flex;align-items:center;justify-content:center;background:var(--grad);color:var(--on);box-shadow:0 8px 22px -10px rgba(var(--glow),.9);flex:none}
.th-h h1 .hb .i{width:20px;height:20px;stroke-width:2.1}
.th-h h1 span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.th-h h1 small{font-size:14px;font-weight:500;color:var(--mut)}
.th-h .sub{color:var(--mut);font-size:13px;margin-top:4px}
.th-h .sp{flex:1}
.bar{display:flex;align-items:center;gap:8px;padding:0 24px 12px;flex-wrap:wrap}
.bar .sp{flex:1}
.bar .sbox .inp{width:300px;height:38px}
.bar .btn.on{background:rgba(var(--glow),.2);border-color:rgba(var(--glow),.55);color:#fff}
.bar .btn.on .i{color:var(--a1)}
.bar.wrow{padding-top:0}
.bar .where{flex:1;min-width:220px;position:relative}
.bar .where .inp{width:100%;font-family:var(--mono);font-size:13px;padding-left:66px}
.bar .where b{position:absolute;left:12px;top:50%;transform:translateY(-50%);font:600 11px var(--mono);letter-spacing:.08em;color:var(--a1);pointer-events:none}
.dgw{flex:1;min-height:0;overflow:auto;margin:0 24px;border:1px solid var(--line2);border-radius:12px;background:rgba(10,12,19,.72)}
.dg{border-collapse:separate;border-spacing:0;font-size:13px;width:100%}
.dg th{position:sticky;top:0;z-index:2;background:#131726;text-align:left;padding:0;border-bottom:1px solid var(--line2);border-right:1px solid var(--line);white-space:nowrap;font-weight:600;vertical-align:middle}
.dg th.fill,.dg td.fill{width:100%;border-right:0;padding:0}
.dg th .hd{display:flex;flex-direction:column;align-items:flex-start;gap:5px;padding:8px 12px 8px;cursor:pointer;user-select:none;min-width:90px}
.dg th .hd:hover{background:rgba(255,255,255,.04)}
.dg th .nm{display:flex;align-items:center;gap:6px;font-size:13px;color:var(--fg);line-height:18px}
.dg th .meta{display:flex;align-items:center;gap:5px}
.dg th .so{display:flex;color:var(--a1)}.dg th .so .i{width:14px;height:14px;stroke-width:2.4}
.dg th .so b{font:700 10px var(--mono);margin-left:1px}
.dg td{height:36px;padding:0 12px;border-bottom:1px solid var(--line);border-right:1px solid var(--line);white-space:nowrap;max-width:380px;overflow:hidden;text-overflow:ellipsis;
  font-family:var(--mono);font-size:12.5px;color:var(--c-text);vertical-align:middle}
.dg td.num{text-align:right;font-variant-numeric:tabular-nums;color:var(--c-num)}
.dg td.time{color:var(--c-time)}.dg td.json{color:var(--c-json)}.dg td.uuid{color:var(--c-uuid)}.dg td.bin{color:var(--c-bin)}
.dg td.ed{cursor:cell}
.dg td.ed:hover{background:rgba(255,255,255,.04)}
.dg td.sc,.dg th.sc{width:44px;min-width:44px;text-align:center;padding:0;position:sticky;left:0;z-index:1;background:#0f121c}
.dg th.sc{z-index:3;background:#131726}
.dg tr.sel td{background:rgba(var(--glow),.13)}
.dg tr.sel td.sc{background:#21183a}
.dg tbody tr:hover td{background-color:rgba(255,255,255,.025)}
.dg td.rn{color:var(--dim);text-align:right;font-size:11px;user-select:none;width:1%;padding:0 10px}
.dg th.rnh{width:1%}
.vnull{display:inline-flex;align-items:center;height:18px;padding:0 6px;border-radius:5px;border:1px dashed rgba(255,255,255,.18);color:var(--dim);font:italic 500 10.5px Inter,system-ui,sans-serif;letter-spacing:.04em}
.vbool{display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 9px 0 7px;border-radius:999px;font:600 11.5px Inter,system-ui,sans-serif}
.vbool .i{width:13px;height:13px;stroke-width:2.6}
.vbool.t{color:#04271a;background:var(--c-bool)}
.vbool.f{color:#c3c8d8;background:rgba(255,255,255,.08);border:1px solid var(--line2)}
.venum{display:inline-flex;align-items:center;height:22px;padding:0 9px;border-radius:999px;font:600 11.5px Inter,system-ui,sans-serif;color:var(--c-enum);background:color-mix(in srgb,var(--c-enum) 13%,transparent);border:1px solid color-mix(in srgb,var(--c-enum) 28%,transparent)}
.varr{display:inline-flex;gap:4px;align-items:center}
.varr span{display:inline-flex;align-items:center;height:20px;padding:0 7px;border-radius:6px;color:var(--c-arr);background:color-mix(in srgb,var(--c-arr) 12%,transparent);font-size:11.5px}
.varr .none{color:var(--dim);background:none;padding:0;font-style:italic}
.vfk{display:inline-flex;align-items:center;gap:6px;height:24px;padding:0 9px 0 8px;border-radius:7px;color:var(--c-fk);background:color-mix(in srgb,var(--c-fk) 11%,transparent);border:1px solid color-mix(in srgb,var(--c-fk) 26%,transparent);cursor:pointer;font-variant-numeric:tabular-nums}
.vfk .i{width:13px;height:13px;stroke-width:2.3}
.vfk:hover{background:color-mix(in srgb,var(--c-fk) 22%,transparent);color:#fff}
.dg td.fkc{text-align:left}
.cell-ed{position:fixed;z-index:70;display:flex;flex-direction:column;gap:6px;padding:8px;border-radius:12px;background:#161a27;border:1px solid var(--line2);box-shadow:var(--sh);min-width:260px}
.cell-ed textarea,.cell-ed .inp{font-family:var(--mono);font-size:12.5px;width:100%}
.cell-ed textarea{min-height:90px;resize:vertical;padding:8px 10px;border-radius:10px;background:rgba(255,255,255,.05);border:1px solid var(--line);outline:none;color:inherit}
.cell-ed .row{display:flex;gap:6px;align-items:center}
.cell-ed .row .sp{flex:1}
.cell-ed .btn{height:30px;padding:0 10px;font-size:12.5px}
.pager{display:flex;align-items:center;gap:10px;padding:10px 24px 14px;color:var(--mut);font-size:12.5px;flex-wrap:wrap;font-variant-numeric:tabular-nums}
.pager .pg{min-width:96px;text-align:center}
.pager .sp{flex:1}
.pager .inp{height:30px;font-size:12.5px}
.pager .ib{width:32px;height:32px}
.tabs{display:flex;gap:4px;padding:0 24px;border-bottom:1px solid var(--line);margin-bottom:14px}
.tabs button{padding:9px 14px;color:var(--mut);font-weight:600;font-size:13px;border-bottom:2px solid transparent;margin-bottom:-1px;display:flex;align-items:center;gap:8px}
.tabs button .i{width:16px;height:16px}
.tabs button:hover{color:var(--fg)}
.tabs button.on{color:var(--fg);border-bottom-color:var(--a1)}
.pane{flex:1;min-height:0;display:flex;flex-direction:column}
.pane.pad{overflow:auto;padding:0 24px 80px}
.st{width:100%;border-collapse:separate;border-spacing:0;font-size:13px;margin-bottom:26px}
.st th{font-size:11px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--dim);text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
.st td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
.st td.nm{font-weight:600;color:var(--fg)}
.st td.ty{font-family:var(--mono);font-size:12.5px;color:#82aaff}
.st td.df{font-family:var(--mono);font-size:12px;color:var(--mut);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.st td.ac{text-align:right;white-space:nowrap;width:1%}
.st td.ac .ib{width:30px;height:30px;opacity:.55}.st tr:hover td.ac .ib{opacity:1}
.st tr:hover td{background:rgba(255,255,255,.025)}
.h2{display:flex;align-items:center;gap:10px;margin:8px 0 6px}
.h2 h3{margin:0;font-size:15px;font-weight:750}
.h2 .sp{flex:1}
.h2{margin:18px 0 8px}
pre.code{margin:0;padding:16px 18px;border-radius:12px;background:#0b0d13;border:1px solid var(--line);font:12.5px/1.6 var(--mono);overflow:auto;white-space:pre-wrap;color:#d7dbe8}
.sqlprev{max-height:300px}
.dlg .fv .inp,.dlg .fv select.inp{width:100%}
.dlg .inl textarea.inp{flex:1}
.dlg textarea.inp{height:auto;min-height:96px;padding:10px 12px;font-family:var(--mono);font-size:12.5px;resize:vertical;width:100%}
.dlg .two{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.dlg .chk{display:flex;align-items:center;gap:8px;margin:6px 0;color:var(--mut);cursor:pointer}
.dlg .chk input{accent-color:var(--a1)}
.dlg .fv .lbl{display:flex;align-items:center;gap:8px}
.dlg .fv .lbl .ty{font:11px var(--mono);color:var(--dim);margin-left:auto}
.dlg .fv .inl{display:flex;gap:6px}.dlg .fv .inl .inp{flex:1}
.dlg .fv .inl .btn{height:38px}
.dlg.xwide{max-width:1120px}
.des{width:100%;border-collapse:separate;border-spacing:0 6px}
.des th{font-size:10.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--dim);text-align:left;padding:0 4px}
.des td{padding:0 4px;vertical-align:middle}
.des .inp{height:34px;font-size:13px;width:100%}
.des td.c{text-align:center;width:46px}
.des td.c input{accent-color:var(--a1);width:16px;height:16px}
.des td.x{width:36px}
.des td.x .ib{width:32px;height:32px}
.err-box{margin:0 24px 12px;padding:12px 14px;border-radius:12px;background:rgba(251,88,118,.09);border:1px solid rgba(251,88,118,.35);font-size:13px}
.err-box b{color:var(--bad);font-family:var(--mono);margin-right:8px}
.err-box .dt{color:var(--mut);margin-top:4px;white-space:pre-wrap}
/* structure */
.st td{height:46px}
.st td.nm{font-weight:650;font-size:13.5px}
.st td.keys{white-space:nowrap}.st td.keys .kb{margin-right:4px}
.st td.cmt{max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12.5px}
.st td.ac .btn.sm{opacity:.7}.st tr:hover td.ac .btn.sm{opacity:1}
.btn.sm{height:32px;padding:0 11px;font-size:12.5px;gap:.4rem;border-radius:9px}.btn.sm .i{width:16px;height:16px}
.dlg .df{align-items:center}
.tpick{display:flex;gap:6px;min-width:0}.tpick select{flex:1;min-width:0}.tpick input{flex:1;min-width:0}
.des td .tpick select{min-width:150px}
.des th{white-space:nowrap}.des th.c{text-align:center}
.des td.c{width:62px}
/* a row's fields */
.rowf{display:flex;flex-direction:column;gap:14px}
.rf{display:flex;flex-direction:column;gap:7px}
.rf .rh{display:flex;align-items:center;gap:6px;min-height:28px;flex-wrap:wrap}
.rf .rh b{font-size:13.5px;margin-right:4px}
.rf .rh .sp{flex:1}
.rf .rv{display:flex;gap:8px;align-items:stretch}
.rf .rv>.inp,.rf .rv>.inl,.rf .rv>textarea{flex:1;min-width:0}
.rf .rv textarea.inp{min-height:84px}
.rf .auto{flex:1;display:flex;align-items:center;height:38px;padding:0 12px;border-radius:10px;border:1px dashed var(--line2);color:var(--mut);font-size:12.5px}
.rf .cm{font-size:12px;color:var(--dim)}
.inl{display:flex;gap:8px;flex:1}.inl .inp{flex:1;min-width:0}
.seg.sm>button{padding:4px 10px;font-size:12px}
.seg.yn>button{display:inline-flex;align-items:center;gap:6px;padding:7px 14px}
.seg.yn>button .i{width:14px;height:14px;stroke-width:2.4}
.seg.yn>button.on.yes{background:var(--c-bool);color:#04271a}
.seg.yn>button.on.no{background:rgba(255,255,255,.16);color:var(--fg)}
/* SQL editor */
.sqled{display:flex;flex-direction:column;flex:1;min-height:0}
.sqled .edtool{display:flex;align-items:center;gap:8px;padding:12px 24px;flex-wrap:wrap}
.sqled .edtool .sp{flex:1}
.sqled .edtool .k{font-size:11.5px;color:var(--dim)}
.sqled .edbox{margin:0 24px;border:1px solid var(--line);border-radius:12px;overflow:hidden;display:flex;background:#0b0d13;height:38%;min-height:140px;resize:vertical;position:relative}
.sqled .gut{padding:12px 10px 12px 6px;min-width:44px;font-size:12.5px}
.sqled .gut div.bad{color:var(--bad);font-weight:700}
.sqled .codew pre,.sqled .codew textarea{padding:12px 16px;font-size:13px}
.sqled .res{flex:1;min-height:0;display:flex;flex-direction:column;margin-top:12px}
.sqled .res .tabs{margin-bottom:0}
.sqled .res .dgw{margin-top:12px}
.sqled .res .msg{padding:14px 24px;color:var(--mut);font-size:13px}
.sqled .runst{color:var(--mut);font-size:12.5px;padding:8px 24px}
.ac-list{position:fixed;z-index:75;min-width:220px;max-height:260px;overflow:auto;padding:4px;border-radius:10px;background:#171b28;border:1px solid var(--line2);box-shadow:var(--sh);font:12.5px var(--mono)}
.ac-list div{padding:5px 9px;border-radius:7px;display:flex;gap:10px;cursor:pointer;white-space:nowrap}
.ac-list div.on{background:rgba(var(--glow),.22)}
.ac-list div small{margin-left:auto;color:var(--dim);font-family:Inter,system-ui,sans-serif}
.hist{display:flex;flex-direction:column;gap:4px;max-height:60vh;overflow:auto}
.hist button{display:block;text-align:left;padding:8px 10px;border-radius:10px;font:12px/1.45 var(--mono);color:#cfd3e2;white-space:pre-wrap;max-height:84px;overflow:hidden;border:1px solid var(--line)}
.hist button:hover{background:rgba(255,255,255,.05);border-color:var(--line2)}
.hist small{display:block;font-family:Inter,system-ui,sans-serif;color:var(--dim);margin-bottom:3px}
/* overview */
.homev{padding:0 24px 80px}
#content.flat{padding:0}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.tcard{display:flex;flex-direction:column;gap:6px;padding:16px;border-radius:14px;background:rgba(18,21,31,.7);border:1px solid var(--line);cursor:pointer;text-align:left;transition:border-color .15s,transform .15s,background .15s}
.tcard:hover{border-color:rgba(var(--glow),.5);transform:translateY(-2px);background:rgba(24,28,42,.8)}
.tcard .t{display:flex;align-items:center;gap:10px;font-weight:700;font-size:14.5px}
.tcard .t .i{color:var(--a1);width:18px;height:18px}
.tcard .t span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tcard .m{font-size:12px;color:var(--mut);display:flex;gap:12px}
.tcard .cols{font:11.5px/1.5 var(--mono);color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.statrow{display:flex;gap:10px;flex-wrap:wrap;margin:0 0 22px}
.stat{padding:12px 16px;border-radius:12px;background:rgba(18,21,31,.7);border:1px solid var(--line);min-width:130px}
.stat b{display:block;font-size:20px;font-weight:800;letter-spacing:-.02em}
.stat span{font-size:12px;color:var(--mut)}
/* diagram */
.erd{flex:1;min-height:0;position:relative;overflow:hidden;margin:0 24px 16px;border:1px solid var(--line);border-radius:12px;background:radial-gradient(circle at 1px 1px,rgba(255,255,255,.07) 1px,transparent 0) 0 0/22px 22px,rgba(8,9,14,.6);cursor:grab}
.erd.drag{cursor:grabbing}
.erd .world{position:absolute;left:0;top:0;transform-origin:0 0}
.erd svg.links{position:absolute;left:0;top:0;overflow:visible;pointer-events:none}
.erd svg.links path{fill:none;stroke:rgba(var(--glow2),.65);stroke-width:1.6}
.erd svg.links circle{fill:var(--a2)}
.erd .box{position:absolute;min-width:190px;width:max-content;white-space:nowrap;border-radius:12px;background:#131725;border:1px solid var(--line2);box-shadow:0 14px 34px -16px rgba(0,0,0,.9);font-size:12px;user-select:none}
.erd .box.hot{border-color:var(--a1);box-shadow:0 0 0 1px var(--a1),0 14px 34px -16px rgba(var(--glow),.6)}
.erd .box .bh{display:flex;align-items:center;gap:8px;padding:8px 10px;border-bottom:1px solid var(--line);font-weight:700;font-size:13px;cursor:move;border-radius:12px 12px 0 0;background:linear-gradient(90deg,rgba(var(--glow),.18),transparent)}
.erd .box .bh .i{width:15px;height:15px;color:var(--a1)}
.erd .box .bc{display:flex;gap:8px;padding:4px 10px;font-family:var(--mono);font-size:11.5px}
.erd .box .bc:last-child{padding-bottom:8px}
.erd .box .bc .ty{margin-left:auto;color:var(--dim);padding-left:14px}
.erd .box .bc.pk{color:var(--a1)}
.erd .box .bc .ty.k-num{color:var(--c-num)}.erd .box .bc .ty.k-bool{color:var(--c-bool)}.erd .box .bc .ty.k-time{color:var(--c-time)}.erd .box .bc .ty.k-json{color:var(--c-json)}
.erd .box .bc .ty.k-uuid{color:var(--c-uuid)}.erd .box .bc .ty.k-arr{color:var(--c-arr)}.erd .box .bc .ty.k-enum{color:var(--c-enum)}.erd .box .bc .ty{opacity:.8}.erd .box .bc.fk{color:var(--a2)}
.erd .zoom{position:absolute;right:12px;bottom:12px;display:flex;gap:4px;z-index:3}
.erd .zoom .ib{background:rgba(20,23,34,.9);border:1px solid var(--line)}
@media (max-width:900px){.th-h{padding:16px}.bar,.pager,.tabs{padding-left:16px;padding-right:16px}.dgw,.sqled .edbox,.erd{margin-left:12px;margin-right:12px}.dlg .two{grid-template-columns:1fr}}
</style>
</head>
<body>
<div id="aurora"><i></i><i></i><i></i></div>
<div id="login" hidden>
  <div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>
  <form class="lcard" id="lf">
    <div class="logo"><div class="mk"><svg viewBox="0 0 24 24"><ellipse cx="12" cy="6.5" rx="6.5" ry="2.5"/><path d="M5.5 6.5v11c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5v-11M5.5 12c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5"/></svg></div>socketley</div>
    <h1 id="lh">SQL Studio</h1>
    <p class="mut" id="lsub">Sign in with an account of this database.</p>
    <label for="lu" id="llu">User</label><input class="inp" id="lu" autocomplete="username" required spellcheck="false" autocapitalize="off">
    <label for="lp" id="llp">Password</label><input class="inp" id="lp" type="password" autocomplete="current-password" required>
    <div class="err" id="le"></div>
    <button class="btn pri" id="lsb">Sign in</button>
  </form>
</div>
<div id="app" hidden>
  <aside id="side">
    <div class="logo" id="logo"><div class="mk"><svg viewBox="0 0 24 24"><ellipse cx="12" cy="6.5" rx="6.5" ry="2.5"/><path d="M5.5 6.5v11c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5v-11M5.5 12c0 1.4 2.9 2.5 6.5 2.5s6.5-1.1 6.5-2.5"/></svg></div>SQL Studio</div>
    <div class="dbsel"><select class="inp sm" id="dbs" aria-label="Database"></select><button class="ib" id="dbm"></button></div>
    <button class="nav" id="nSql"></button>
    <button class="nav" id="nErd"></button>
    <div class="flt"><input class="inp" id="tf" spellcheck="false"></div>
    <div id="tree"></div>
    <div class="foot">
      <div class="themes" id="themes"></div>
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
// ─── the studio ─────────────────────────────────────────────────────────────
Object.assign(P, {
  db: '<ellipse cx="12" cy="6" rx="7" ry="2.5"/><path d="M5 6v12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6"/><path d="M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5"/>',
  table: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><path d="M3.5 9.5h17M3.5 14.5h17M10 9.5v10"/>',
  view: '<path d="M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  seq: '<path d="M5 7h3M5 12h7M5 17h11"/><path d="M17 5l2 2-2 2"/>',
  fn: '<path d="M14.5 4.5c-2.5 0-3 1.5-3.4 4L9.5 19.5c-.4 2.5-1.2 3-3 3"/><path d="M7.5 11h7"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5 17 11"/>',
  arrowur: '<path d="M7 17 17 7M8.5 7H17v8.5"/>',
  tclock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  toggle: '<rect x="2.5" y="6.5" width="19" height="11" rx="5.5"/><circle cx="16" cy="12" r="2.8"/>',
  listic: '<path d="M9.5 6H20M9.5 12H20M9.5 18H20"/><path d="M4.5 6h.01M4.5 12h.01M4.5 18h.01" stroke-width="3"/>',
  filter: '<path d="M4 5h16l-6 7.5V19l-4-2v-4.5z"/>',
  link2: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
  run: '<path d="M7 4.5v15l12-7.5z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  up: '<path d="M12 19V5M6 11l6-6 6 6"/>', down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  erd: '<rect x="3" y="3.5" width="7" height="6" rx="1.5"/><rect x="14" y="14.5" width="7" height="6" rx="1.5"/><path d="M6.5 9.5v3.5a2 2 0 0 0 2 2H14"/>',
  schema: '<path d="M4 5h6v5H4zM14 5h6v5h-6zM9 15h6v5H9z"/><path d="M7 10v2.5h10V10M12 12.5V15"/>',
  cols: '<path d="M4 4h16v16H4zM9.5 4v16M14.5 4v16"/>',
  hist: '<path d="M3.5 12a8.5 8.5 0 1 0 2.5-6"/><path d="M3.5 4.5V9H8M12 7.5V12l3 2"/>',
  fmt: '<path d="M4 6h16M4 10h10M4 14h16M4 18h10"/>',
  import: '<path d="M12 4v11M7 10l5 5 5-5"/><path d="M5 19h14"/>',
  ddl: '<path d="M8 4H6a2 2 0 0 0-2 2v4l-1.5 2L4 14v4a2 2 0 0 0 2 2h2M16 4h2a2 2 0 0 1 2 2v4l1.5 2-1.5 2v4a2 2 0 0 1-2 2h-2"/>',
  idx: '<path d="M5 4h4M5 20h4M7 4v16M13 8h6M13 12h6M13 16h4"/>',
  minus: '<path d="M5 12h14"/>',
  fit: '<path d="M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5"/>',
});

const S = { me: null, db: store.get('sql-db', 'postgres'), dbs: [], cat: null, view: null, filter: '', busy: 0 };
const qi = s => /^[a-z_][a-z0-9_$]*$/.test(s) && !RESERVED.has(s) ? s : '"' + String(s).replace(/"/g, '""') + '"';
const ql = s => s == null ? 'NULL' : "'" + String(s).replace(/'/g, "''") + "'";
const qn = (schema, name) => (schema && schema !== 'public' ? qi(schema) + '.' : '') + qi(name);
// Postgres' long type names as one writes them.
const shortType = t => String(t || '').replace(/timestamp(\(\d+\))? without time zone/, 'timestamp$1').replace(/timestamp(\(\d+\))? with time zone/, 'timestamptz$1')
  .replace(/time(\(\d+\))? without time zone/, 'time$1').replace(/character varying/, 'varchar').replace(/^character\b/, 'char').replace(/double precision/, 'float8');
// ─── kinds of values: a colour and a mark for each, the same in every view ───
const ARRAY_OIDS = new Set([199, 1000, 1001, 1005, 1007, 1009, 1014, 1015, 1016, 1021, 1022, 1028, 1115, 1182, 1183, 1185, 1187, 1231, 1270, 2951, 3807]);
// From a column of the catalog ({cat, type, enums}) or of an answer ({type: oid, tname}).
function kindOf(c) {
  if (c.cat !== undefined) {
    if (c.enums || c.cat === 'E') return 'enum';
    if (c.cat === 'A') return 'arr';
    if (c.cat === 'N') return 'num';
    if (c.cat === 'B') return 'bool';
    if (c.cat === 'D' || c.cat === 'T') return 'time';
    if (/^jsonb?$/.test(c.type)) return 'json';
    if (c.type === 'uuid') return 'uuid';
    if (c.type === 'bytea') return 'bin';
    return 'text';
  }
  const o = c.type;
  if ([20, 21, 23, 26, 700, 701, 1700, 790].includes(o)) return 'num';
  if (o === 16) return 'bool';
  if ([1082, 1083, 1114, 1184, 1186, 1266].includes(o)) return 'time';
  if (o === 114 || o === 3802) return 'json';
  if (o === 2950) return 'uuid';
  if (o === 17) return 'bin';
  if (ARRAY_OIDS.has(o) || /^_/.test(c.tname || '')) return 'arr';
  return 'text';
}
const KIND_MARK = { num: '123', text: 'Aa', json: '{ }', uuid: 'ID', arr: '[ ]', bin: '01', bool: ['toggle'], time: ['tclock'], enum: ['listic'] };
const KIND_NAME = { num: 'Number', text: 'Text', json: 'JSON', uuid: 'UUID', arr: 'List', bin: 'Binary', bool: 'Yes/no', time: 'Date and time', enum: 'Choice' };
function typeBadge(kind, label) {
  const m = KIND_MARK[kind];
  return el('span', { class: 'tb k-' + kind, title: say(KIND_NAME[kind]) + ' · ' + label }, el('span', { class: 'g' }, Array.isArray(m) ? ico(m[0]) : m), el('span', { text: label }));
}
function keyBadge(kind, text, title) {
  return el('span', { class: 'kb ' + kind, title: title || '' }, kind === 'pk' ? ico('key') : kind === 'fk' ? ico('arrowur') : null, el('span', { text }));
}
// A Postgres array's elements at its top level, as text; null for one it cannot read.
function arrayItems(v) {
  if (!v || v[0] !== '{' || v[v.length - 1] !== '}') return null;
  const s = v.slice(1, -1), out = []; let cur = '', q = false, depth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) { if (ch === '\\') cur += s[++i]; else if (ch === '"') q = false; else cur += ch; continue; }
    if (ch === '"') q = true;
    else if (ch === '{') { depth++; cur += ch; }
    else if (ch === '}') { depth--; cur += ch; }
    else if (ch === ',' && !depth) { out.push(cur); cur = ''; }
    else cur += ch;
  }
  if (s.length) out.push(cur);
  return out;
}
// A value as the grid shows it: NULL, a yes or no, a choice, a list, or its text.
function valueNode(kind, v) {
  if (v == null) return el('span', { class: 'vnull', text: 'NULL' });
  if (kind === 'bool') return v === 't' || v === 'true' ? el('span', { class: 'vbool t' }, ico('check'), el('span', { text: 'true' })) : el('span', { class: 'vbool f' }, ico('close'), el('span', { text: 'false' }));
  if (kind === 'enum') return el('span', { class: 'venum', text: v });
  if (kind === 'arr') {
    const items = arrayItems(v);
    if (items) {
      if (!items.length) return el('span', { class: 'varr' }, el('span', { class: 'none', text: say('empty') }));
      return el('span', { class: 'varr' }, ...items.slice(0, 6).map(x => el('span', { text: x === 'NULL' ? 'NULL' : x.length > 30 ? x.slice(0, 30) + '…' : x })), items.length > 6 ? el('span', { text: '+' + (items.length - 6) }) : null);
    }
  }
  return document.createTextNode(v.length > 300 ? v.slice(0, 300) + '…' : v);
}
const fmtN = n => n == null || n < 0 ? '—' : Number(n).toLocaleString();
const RESERVED = new Set(('all analyse analyze and any array as asc asymmetric authorization binary both case cast check collate collation column concurrently constraint create cross current_catalog current_date current_role current_schema current_time current_timestamp current_user default deferrable desc distinct do else end except false fetch for foreign freeze from full grant group having ilike in initially inner intersect into is isnull join lateral leading left like limit localtime localtimestamp natural not notnull null offset on only or order outer overlaps placing primary references returning right select session_user similar some symmetric system_user table tablesample then to trailing true union unique user using variadic verbose when where window with').split(' '));

class SqlError extends Error {
  constructor(e) { super(e.message); this.sqlstate = e.sqlstate; this.detail = e.detail; this.hint = e.hint; this.position = e.position; }
}

async function api(path, body, quiet) {
  const r = await fetch('/_studio/' + path, body === undefined ? { credentials: 'same-origin' } :
    { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Studio': '1' }, body: JSON.stringify(body) });
  let j = null;
  try { j = await r.json(); } catch (e) {}
  if (r.status === 401 && path !== 'login') { showLogin(quiet ? '' : say('Your session ended; sign in again.')); throw new Error(say('Not signed in')); }
  if (!r.ok) throw new Error((j && j.message) || r.statusText || ('HTTP ' + r.status));
  return j;
}
// A query's whole answer; its error thrown as a SqlError unless `soft`.
async function run(sql, params, opts = {}) {
  S.busy++; busyMark();
  try {
    const j = await api('query', { db: opts.db || S.db, sql, params: params || undefined, limit: opts.limit, timeout_ms: opts.timeout });
    if (j.error && !opts.soft) throw new SqlError(j.error);
    return j;
  } finally { S.busy--; busyMark(); }
}
// The rows of the last result set, as objects by column name.
async function rows(sql, params, opts) {
  const j = await run(sql, params, opts);
  const rs = [...j.results].reverse().find(r => r.columns) || { columns: [], rows: [] };
  return rs.rows.map(r => Object.fromEntries(rs.columns.map((c, i) => [c.name, r[i]])));
}
function busyMark() { document.body.classList.toggle('busy', S.busy > 0); }
const sqlFail = e => {
  if (!(e instanceof SqlError)) return fail(e);
  toast((e.sqlstate ? e.sqlstate + ': ' : '') + e.message + (e.detail ? ' — ' + e.detail : ''), 'bad', 7000);
};

// ─── signing in ─────────────────────────────────────────────────────────────
function showLogin(msg) {
  $('#app').hidden = true; $('#login').hidden = false;
  $('#le').textContent = msg || '';
  setTimeout(() => ($('#lu').value ? $('#lp') : $('#lu')).focus(), 50);
}
$('#lf').addEventListener('submit', async e => {
  e.preventDefault();
  $('#le').textContent = ''; $('#lsb').disabled = true;
  try {
    S.me = await api('login', { user: $('#lu').value.trim(), password: $('#lp').value });
    $('#lp').value = '';
    store.set('sql-user', S.me.user);
    await enter();
  } catch (x) { $('#le').textContent = x.message; }
  finally { $('#lsb').disabled = false; }
});
async function signOut() {
  try { await api('logout', {}); } catch (e) {}
  S.me = null; S.cat = null;
  showLogin();
}

// ─── the catalog ────────────────────────────────────────────────────────────
const CAT_SQL = `SELECT n.nspname AS schema, c.relname AS name, c.relkind AS kind, c.oid::text AS oid,
  c.reltuples AS est, pg_total_relation_size(c.oid) AS bytes, obj_description(c.oid, 'pg_class') AS comment
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r','p','v','m','S','f') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%'
ORDER BY 1, 2`;
const COLS_SQL = `SELECT c.relname AS rel, n.nspname AS schema, a.attnum AS num, a.attname AS name, format_type(a.atttypid, a.atttypmod) AS type,
  a.atttypid::text AS typid, t.typcategory AS cat, t.typtype AS tt, a.attnotnull AS notnull, pg_get_expr(d.adbin, d.adrelid) AS def,
  a.attidentity AS ident, a.attgenerated AS gen, col_description(a.attrelid, a.attnum) AS comment,
  (SELECT string_agg(e.enumlabel, E'\\n' ORDER BY e.enumsortorder) FROM pg_enum e WHERE e.enumtypid = a.atttypid) AS enums
FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_type t ON t.oid = a.atttypid LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f')
  AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%'
ORDER BY 2, 1, 3`;
const CONS_SQL = `SELECT n.nspname AS schema, r.relname AS rel, c.conname AS name, c.contype AS type, pg_get_constraintdef(c.oid) AS def,
  (SELECT string_agg(a.attname, E'\\n' ORDER BY k.n) FROM unnest(c.conkey) WITH ORDINALITY k(attnum, n) JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) AS cols,
  fn.nspname AS fschema, f.relname AS frel,
  (SELECT string_agg(a.attname, E'\\n' ORDER BY k.n) FROM unnest(c.confkey) WITH ORDINALITY k(attnum, n) JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) AS fcols
FROM pg_constraint c JOIN pg_class r ON r.oid = c.conrelid JOIN pg_namespace n ON n.oid = r.relnamespace
LEFT JOIN pg_class f ON f.oid = c.confrelid LEFT JOIN pg_namespace fn ON fn.oid = f.relnamespace
WHERE c.contype IN ('p','f','u','c','x') AND n.nspname NOT IN ('pg_catalog','information_schema')
ORDER BY 1, 2, 4, 3`;
const IDX_SQL = `SELECT n.nspname AS schema, t.relname AS rel, ic.relname AS name, i.indisunique AS uniq, i.indisprimary AS prim,
  pg_get_indexdef(i.indexrelid) AS def, pg_relation_size(i.indexrelid) AS bytes
FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_class t ON t.oid = i.indrelid JOIN pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1, 2, 3`;
const FN_SQL = `SELECT n.nspname AS schema, p.proname AS name, pg_get_function_arguments(p.oid) AS args, pg_get_function_result(p.oid) AS result,
  p.prokind AS kind, p.oid::text AS oid
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname NOT IN ('pg_catalog','information_schema') ORDER BY 1, 2`;
const SCHEMA_SQL = `SELECT nspname AS name FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema') AND nspname NOT LIKE 'pg_toast%' AND nspname NOT LIKE 'pg_temp%' ORDER BY 1`;
const TYPE_SQL = `SELECT n.nspname AS schema, t.typname AS name, t.typtype AS tt,
  (SELECT string_agg(e.enumlabel, E'\\n' ORDER BY e.enumsortorder) FROM pg_enum e WHERE e.enumtypid = t.oid) AS enums
FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
WHERE t.typtype IN ('e','d') AND n.nspname NOT IN ('pg_catalog','information_schema') ORDER BY 1, 2`;

// Each query on its own, so one the server cannot answer costs its part of the tree, not the whole of it.
async function loadCatalog() {
  const part = async (sql, name) => { try { return await rows(sql); } catch (e) { console.warn(name, e); return []; } };
  const [rels, cols, cons, idx, fns, schemas, types] = await Promise.all([
    part(CAT_SQL, 'relations'), part(COLS_SQL, 'columns'), part(CONS_SQL, 'constraints'), part(IDX_SQL, 'indexes'),
    part(FN_SQL, 'functions'), part(SCHEMA_SQL, 'schemas'), part(TYPE_SQL, 'types')]);
  const key = (s, n) => s + '.' + n;
  const byKey = new Map();
  for (const r of rels) { r.cols = []; r.cons = []; r.idx = []; r.refs = []; byKey.set(key(r.schema, r.name), r); }
  for (const c of cols) { const r = byKey.get(key(c.schema, c.rel)); if (r) { c.notnull = c.notnull === 't'; r.cols.push(c); } }
  for (const c of cons) {
    const r = byKey.get(key(c.schema, c.rel)); if (!r) continue;
    c.cols = c.cols ? c.cols.split('\n') : []; c.fcols = c.fcols ? c.fcols.split('\n') : [];
    r.cons.push(c);
    if (c.type === 'f') { const f = byKey.get(key(c.fschema, c.frel)); if (f) f.refs.push({ from: r, con: c }); }
  }
  for (const i of idx) { const r = byKey.get(key(i.schema, i.rel)); if (r) { i.uniq = i.uniq === 't'; i.prim = i.prim === 't'; r.idx.push(i); } }
  for (const r of rels) {
    const pk = r.cons.find(c => c.type === 'p');
    r.pk = pk ? pk.cols : [];
    for (const c of r.cols) {
      c.pk = r.pk.includes(c.name);
      c.fk = r.cons.find(k => k.type === 'f' && k.cols.length === 1 && k.cols[0] === c.name) || null;
      c.uq = r.cons.some(k => k.type === 'u' && k.cols.length === 1 && k.cols[0] === c.name);
    }
  }
  S.cat = { rels, byKey, fns, schemas: schemas.map(s => s.name), types };
  paintTree();
}
const rel = (schema, name) => S.cat && S.cat.byKey.get(schema + '.' + name);

async function loadDbs() {
  try { S.dbs = (await rows(`SELECT datname AS name FROM pg_database WHERE NOT datistemplate ORDER BY 1`, null, { db: 'postgres' })).map(r => r.name); }
  catch (e) { S.dbs = [S.db]; }
  if (!S.dbs.includes(S.db)) S.db = S.dbs.includes('postgres') ? 'postgres' : S.dbs[0];
  const sel = $('#dbs'); sel.textContent = '';
  for (const d of S.dbs) sel.append(el('option', { value: d, text: d }));
  sel.value = S.db;
}
$('#dbs').addEventListener('change', async () => { S.db = $('#dbs').value; store.set('sql-db', S.db); await loadCatalog(); go({ v: 'home' }); });

// ─── the tree ───────────────────────────────────────────────────────────────
const KIND = { r: ['table', 'Tables'], p: ['table', 'Tables'], f: ['table', 'Tables'], v: ['view', 'Views'], m: ['view', 'Views'], S: ['seq', 'Sequences'] };
function paintTree() {
  const T = $('#tree'); T.textContent = '';
  if (!S.cat) return;
  const f = S.filter.toLowerCase();
  const many = S.cat.schemas.length > 1 || (S.cat.schemas[0] && S.cat.schemas[0] !== 'public');
  const match = n => !f || n.toLowerCase().includes(f);
  const item = (r, kcls) => {
    const on = S.view && S.view.v === 'rel' && S.view.schema === r.schema && S.view.name === r.name;
    return el('button', { class: 'nav ' + kcls + (on ? ' on' : ''), title: r.schema + '.' + r.name + (r.comment ? '\n' + r.comment : ''),
      onclick: () => go({ v: 'rel', schema: r.schema, name: r.name }),
      oncontextmenu: e => { e.preventDefault(); relMenu(r, { x: e.clientX, y: e.clientY }); } },
    ico(KIND[r.kind][0]), el('span', { text: many ? r.schema + '.' + r.name : r.name }),
    'rpf'.includes(r.kind) && r.est >= 0 ? el('span', { class: 'n', text: fmtN(r.est) }) : null);
  };
  const section = (title, list, add, addTitle, kcls) => {
    T.append(el('div', { class: 'sh' }, el('span', {}, document.createTextNode(say(title)), el('span', { class: 'cnt', text: list.length })),
      add ? ibtn('plus', addTitle, add) : null));
    if (!list.length) T.append(el('div', { class: 'none', text: f ? say('Nothing matches') : say('None yet') }));
    for (const r of list) T.append(item(r, kcls));
  };
  section('Tables', S.cat.rels.filter(r => 'rpf'.includes(r.kind) && match(r.name)), () => designTable(), say('New table'), 'k-r');
  section('Views', S.cat.rels.filter(r => 'vm'.includes(r.kind) && match(r.name)), () => newView(), say('New view'), 'k-v');
  // Sequences and functions are seldom what one looks for: folded away unless a filter finds them.
  const seqs = S.cat.rels.filter(r => r.kind === 'S' && match(r.name)), fns = S.cat.fns.filter(x => match(x.name));
  if (!seqs.length && !fns.length) return;
  const open = !!f || store.get('sql-tree-more', '') === '1';
  const more = el('button', { class: 'more' + (open ? ' open' : ''), onclick: () => { store.set('sql-tree-more', open ? '' : '1'); paintTree(); } },
    ico('chev'), el('span', { text: say('Sequences & functions') + ' · ' + (seqs.length + fns.length) }));
  T.append(more);
  if (!open) return;
  for (const r of seqs) T.append(item(r, 'k-S'));
  for (const x of fns) T.append(el('button', { class: 'nav k-fn', title: x.name + '(' + x.args + ')', onclick: () => showFunction(x) }, ico('fn'), el('span', { text: (many ? x.schema + '.' : '') + x.name + '()' })));
}
$('#tf').addEventListener('input', () => { S.filter = $('#tf').value; paintTree(); });

// ─── the shell: what is shown, and where in the address ─────────────────────
function go(v, push = true) {
  S.view = v;
  if (push) { const h = viewHash(v); if (location.hash !== h) history.pushState(null, '', h); }
  $('#side').classList.remove('open');
  document.querySelectorAll('.optlist,.ac-list').forEach(x => x.remove());
  $('#content').className = ''; $('#scroll').className = ''; $('#content').textContent = ''; $('#tacts').textContent = '';
  closeCellEd();
  paintTree();
  if (v.v === 'rel') return showRel(v);
  if (v.v === 'sql') return showSql(v);
  if (v.v === 'erd') return showErd();
  return showHome();
}
function viewHash(v) {
  const p = ['', encodeURIComponent(S.db)];
  if (v.v === 'rel') p.push('t', encodeURIComponent(v.schema), encodeURIComponent(v.name), v.tab || 'data');
  else if (v.v === 'sql') p.push('sql');
  else if (v.v === 'erd') p.push('erd');
  return '#' + p.join('/');
}
function fromHash() {
  const p = location.hash.slice(1).split('/').filter(Boolean).map(decodeURIComponent);
  if (p[0] && S.dbs.includes(p[0]) && p[0] !== S.db) return { db: p[0] };
  if (p[1] === 't' && p[3]) return { v: 'rel', schema: p[2], name: p[3], tab: p[4] || 'data' };
  if (p[1] === 'sql') return { v: 'sql' };
  if (p[1] === 'erd') return { v: 'erd' };
  return { v: 'home' };
}
addEventListener('popstate', async () => {
  if (!S.me) return;
  const v = fromHash();
  if (v.db) { S.db = v.db; $('#dbs').value = S.db; await loadCatalog(); return go(fromHash(), false); }
  go(v, false);
});
function crumbs(...parts) {
  const C = $('#crumbs'); C.textContent = '';
  const all = [[S.db, () => go({ v: 'home' })], ...parts];
  all.forEach(([t, fn], i) => { if (i) C.append(ico('chev')); C.append(el('button', { text: t, onclick: fn || null })); });
}
function head(icon, title, sub, small) {
  return el('div', { class: 'th-h' }, el('div', {},
    el('h1', {}, el('div', { class: 'hb' }, ico(icon)), el('span', { text: title }), small ? el('small', { text: small }) : null),
    sub ? el('div', { class: 'sub', text: sub }) : null), el('div', { class: 'sp' }));
}

// ─── home: the database at a glance ─────────────────────────────────────────
function showHome() {
  crumbs();
  $('#content').className = 'flat';
  const tables = S.cat.rels.filter(r => 'rpf'.includes(r.kind)), views = S.cat.rels.filter(r => 'vm'.includes(r.kind));
  const bytes = S.cat.rels.reduce((a, r) => a + (+r.bytes || 0), 0);
  $('#tacts').append(btn('code', say('SQL editor'), () => go({ v: 'sql' })), btn('plus', say('New table'), () => designTable(), 'pri'));
  const h = head('db', S.db, say('Signed in as % · Postgres %', S.me.user, S.me.version));
  if (S.me.super) h.querySelector('h1').append(keyBadge('uq', say('admin'), say('This account may do everything')));
  const ov = el('div', { class: 'homev' },
    el('div', { class: 'statrow' },
      el('div', { class: 'stat' }, el('b', { text: tables.length }), el('span', { text: say('Tables') })),
      el('div', { class: 'stat' }, el('b', { text: views.length }), el('span', { text: say('Views') })),
      el('div', { class: 'stat' }, el('b', { text: S.cat.fns.length }), el('span', { text: say('Functions') })),
      el('div', { class: 'stat' }, el('b', { text: human(bytes) }), el('span', { text: say('On disk') }))));
  if (!tables.length && !views.length) {
    ov.append(el('div', { class: 'empty' }, ico('table', 'big'), el('h3', { text: say('No tables yet') }),
      el('p', { text: say('Design one with its columns and keys, or write it in SQL.') }),
      el('div', { style: 'display:flex;gap:10px;justify-content:center;margin-top:16px' },
        btn('plus', say('New table'), () => designTable(), 'pri'), btn('code', say('SQL editor'), () => go({ v: 'sql' })))));
  } else {
    const cards = el('div', { class: 'cards' });
    for (const r of [...tables, ...views]) {
      cards.append(el('button', { class: 'tcard', onclick: () => go({ v: 'rel', schema: r.schema, name: r.name }) },
        el('div', { class: 't' }, ico(KIND[r.kind][0]), el('span', { text: (r.schema !== 'public' ? r.schema + '.' : '') + r.name })),
        el('div', { class: 'm' }, 'rpf'.includes(r.kind) ? (r.est >= 0 ? el('span', { text: say('% rows', fmtN(r.est)) }) : null) : el('span', { text: say('view') }), el('span', { text: human(r.bytes) })),
        el('div', { class: 'cols', text: r.cols.map(c => c.name).join(', ') })));
    }
    ov.append(cards);
  }
  $('#content').append(h, ov);
}

function relMenu(r, at) {
  const table = 'rpf'.includes(r.kind);
  popup(at, [
    { icon: 'table', label: say('Open'), fn: () => go({ v: 'rel', schema: r.schema, name: r.name }) },
    table ? { icon: 'cols', label: say('Structure'), fn: () => go({ v: 'rel', schema: r.schema, name: r.name, tab: 'struct' }) } : null,
    { icon: 'ddl', label: say('Definition'), fn: () => go({ v: 'rel', schema: r.schema, name: r.name, tab: 'ddl' }) },
    '-',
    { icon: 'edit', label: say('Rename'), fn: () => renameRel(r) },
    table ? { icon: 'restore', label: say('Empty (TRUNCATE)'), fn: () => truncateRel(r) } : null,
    { icon: 'trash', label: say('Drop'), bad: true, fn: () => dropRel(r) },
  ]);
}
// ─── a change shown as its SQL first ────────────────────────────────────────
// Every change the studio makes is SQL the user sees before it runs: the dialog shows it, and it runs as shown.
function confirmSql(title, sql, opts = {}) {
  return new Promise(res => {
    let done = false;
    const pre = el('pre', { class: 'code sqlprev' }); pre.innerHTML = hlSql(sql);
    const errb = el('div', { class: 'err' });
    const go = async () => {
      okb.disabled = true; errb.textContent = '';
      try { const j = await run(sql); done = true; L.close(); if (opts.after) await opts.after(j); res(j); }
      catch (e) { errb.textContent = (e.sqlstate ? e.sqlstate + ': ' : '') + e.message + (e.detail ? '\n' + e.detail : '') + (e.hint ? '\n' + say('Hint') + ': ' + e.hint : ''); okb.disabled = false; }
    };
    const okb = btn(opts.danger ? 'trash' : 'run', opts.ok || say('Run'), go, opts.danger ? 'badf' : 'pri');
    const L = modal(title, [opts.text ? el('p', { text: opts.text }) : null, pre, errb],
      [btn('copy', say('Copy'), () => { navigator.clipboard.writeText(sql); toast(say('Copied')); }), el('span', { style: 'flex:1' }),
       btn(null, say('Cancel'), () => L.close()), okb], true);
    L.onclose = () => { if (!done) res(null); };
    setTimeout(() => okb.focus(), 0);
  });
}
const refresh = async () => { await loadCatalog(); go(S.view, false); };

// ─── a table or view ────────────────────────────────────────────────────────
function showRel(v) {
  const r = rel(v.schema, v.name);
  if (!r) { crumbs([v.name]); $('#content').append(el('div', { class: 'empty' }, ico('table', 'big'), el('h3', { text: say('“%” is not here', v.name) }))); return; }
  const table = 'rpf'.includes(r.kind);
  const tab = v.tab || 'data';
  crumbs([(r.schema !== 'public' ? r.schema + '.' : '') + r.name, () => go({ v: 'rel', schema: r.schema, name: r.name })]);
  $('#scroll').className = 'full'; $('#content').className = 'full';
  $('#tacts').append(ibtn('more', say('More'), e => relMenu(r, e.currentTarget)));
  const tabs = el('div', { class: 'tabs' });
  const T = [['data', 'table', say('Data')], ['struct', 'cols', say('Structure')], ['ddl', 'ddl', say('Definition')]];
  for (const [id, ic, label] of T)
    tabs.append(el('button', { class: tab === id ? 'on' : '', onclick: () => go({ ...v, tab: id }) }, ico(ic), el('span', { text: label })));
  const kind = { r: say('table'), p: say('partitioned table'), f: say('foreign table'), v: say('view'), m: say('materialized view'), S: say('sequence') }[r.kind];
  const sub = [kind, table && r.est >= 0 ? say('~% rows', fmtN(r.est)) : null, human(r.bytes), r.comment].filter(Boolean).join(' · ');
  const pane = el('div', { class: 'pane' });
  $('#content').append(head(KIND[r.kind][0], r.name, sub, r.schema !== 'public' ? r.schema : ''), tabs, pane);
  if (r.kind === 'S') return showSequence(r, pane);
  if (tab === 'struct') return showStructure(r, pane);
  if (tab === 'ddl') return showDdl(r, pane);
  showData(r, pane, v);
}

// The value of a column as text the server reads back: what came, or what the editor made of it.
const isNum = c => c.cat === 'N';
const isBool = c => c.cat === 'B';
const isJson = c => /^jsonb?$/.test(c.type);
const isTime = c => c.cat === 'D';
const generated = c => c.ident === 'a' || c.gen === 's';

async function showData(r, pane, v) {
  const table = 'rpf'.includes(r.kind);
  const st = r._st || (r._st = { page: 0, size: +store.get('sql-page', 50), where: '', q: '', order: r.pk.length ? r.pk.map(c => [c, 'asc']) : [], sel: new Set() });
  st.sel.clear();
  // Rows are told apart by the primary key; a table without one by ctid, which the runtime keeps for exactly those.
  const byCtid = table && !r.pk.length;
  const ident = byCtid ? ['ctid'] : r.pk;
  const editable = table && ident.length > 0;
  // ── the bar: a search over every column, a filter in SQL for more, and what can be done ──
  const search = el('input', { class: 'inp', value: st.q, placeholder: say('Search in every column'), spellcheck: 'false' });
  const where = el('input', { class: 'inp', value: st.where, placeholder: say("e.g. created_at > now() - interval '7 days' AND active"), spellcheck: 'false' });
  const filterRow = el('div', { class: 'bar wrow', hidden: !st.where }, el('div', { class: 'where' }, el('b', { text: 'WHERE' }), where),
    btn('check', say('Apply'), () => { st.where = where.value.trim(); st.page = 0; load(); }), btn(null, say('Clear'), () => { where.value = ''; st.where = ''; st.page = 0; load(); }));
  const filterB = btn('filter', say('Filter'), () => { filterRow.hidden = !filterRow.hidden; if (!filterRow.hidden) where.focus(); });
  const delB = btn('trash', '', () => delSelected(), 'bad'); delB.hidden = true;
  const bar = el('div', { class: 'bar' },
    el('div', { class: 'search sbox' }, ico('search'), search), filterB,
    el('span', { class: 'sp' }), delB,
    btn('download', say('Export'), e => exportMenu(e.currentTarget)),
    table ? btn('upload', say('Import'), () => importCsv(r, load)) : null,
    ibtn('sync', say('Reload'), () => load()),
    table ? btn('plus', say('New row'), () => rowDialog(r, null, load), 'pri') : null);
  let t0; search.addEventListener('input', () => { clearTimeout(t0); t0 = setTimeout(() => { st.q = search.value.trim(); st.page = 0; load(); }, 250); });
  where.addEventListener('keydown', e => { if (e.key === 'Enter') { st.where = where.value.trim(); st.page = 0; load(); } });
  const errb = el('div');
  const wrap = el('div', { class: 'dgw' });
  const pager = el('div', { class: 'pager' });
  pane.append(bar, filterRow, errb, wrap, pager);
  let cols = [], data = [];
  const colOf = name => r.cols.find(c => c.name === name) || { name, type: '', cat: '' };

  function orderSql() { return st.order.length ? ' ORDER BY ' + st.order.map(([c, d]) => qi(c) + (d === 'desc' ? ' DESC' : '')).join(', ') : ''; }
  // FROM and WHERE, the search as $1 over every column that reads as text.
  function fromSql() {
    const conds = [], ps = [];
    if (st.where) conds.push('(' + st.where + ')');
    if (st.q) {
      ps.push('%' + st.q + '%');
      const cs = r.cols.filter(c => kindOf(c) !== 'bin');
      if (cs.length) conds.push('(' + cs.map(c => qi(c.name) + '::text ILIKE $1').join(' OR ') + ')');
    }
    return { sql: ' FROM ' + qn(r.schema, r.name) + (conds.length ? ' WHERE ' + conds.join(' AND ') : ''), ps };
  }
  async function load() {
    errb.textContent = '';
    filterB.classList.toggle('on', !!st.where);
    filterB.querySelector('span').textContent = st.where ? say('Filter on') : say('Filter');
    const f = fromSql();
    const sel = 'SELECT ' + (byCtid ? 'ctid, ' : '') + '*' + f.sql + orderSql() + ' LIMIT ' + st.size + ' OFFSET ' + st.page * st.size;
    try {
      const j = await run(sel, f.ps.length ? f.ps : null, { limit: st.size });
      const rs = j.results.find(x => x.columns);
      cols = rs.columns; data = rs.rows; st.sel.clear();
      paint();
      count();
    } catch (e) {
      errb.append(el('div', { class: 'err-box' }, el('b', { text: e.sqlstate || '' }), document.createTextNode(e.message),
        e.hint ? el('div', { class: 'dt', text: say('Hint') + ': ' + e.hint }) : null));
      wrap.textContent = ''; data = []; paintPager();
    }
  }
  async function count() {
    const f = fromSql();
    try { const [x] = await rows('SELECT count(*) AS n' + f.sql, f.ps.length ? f.ps : null); st.total = +x.n; }
    catch (e) { st.total = null; }
    paintPager();
  }
  function paintPager() {
    pager.textContent = '';
    const from = data.length ? st.page * st.size + 1 : 0, to = st.page * st.size + data.length;
    const pages = st.total != null ? Math.max(1, Math.ceil(st.total / st.size)) : null;
    const size = el('select', { class: 'inp sm' }, ...[25, 50, 100, 250, 500, 1000].map(n => el('option', { value: n, text: say('% per page', n), selected: n === st.size })));
    size.addEventListener('change', () => { st.size = +size.value; store.set('sql-page', st.size); st.page = 0; load(); });
    const prev = ibtn('left', say('Previous'), () => { st.page--; load(); }); prev.disabled = st.page === 0;
    const next = ibtn('chev', say('Next'), () => { st.page++; load(); }); next.disabled = pages != null ? st.page + 1 >= pages : data.length < st.size;
    pager.append(...[el('span', { class: 'cnt', text: st.total != null ? say('Rows %–% of %', fmtN(from), fmtN(to), fmtN(st.total)) : say('Rows %–%', fmtN(from), fmtN(to)) }),
      el('span', { class: 'sp' }), size, prev, el('span', { class: 'pg', text: pages ? say('Page % of %', st.page + 1, pages) : say('Page %', st.page + 1) }), next].filter(Boolean));
    delB.hidden = !st.sel.size;
    delB.querySelector('span').textContent = say('Delete %', st.sel.size);
  }
  function paint() {
    wrap.textContent = '';
    const shown = cols.map((c, i) => ({ c, i })).filter(x => !(byCtid && x.c.name === 'ctid' && x.i === 0));
    const tbl = el('table', { class: 'dg' });
    const hr = el('tr');
    if (editable) {
      const all = el('input', { type: 'checkbox', title: say('Select all on this page'), onchange: () => { data.forEach((_, i) => all.checked ? st.sel.add(i) : st.sel.delete(i)); paint(); paintPager(); } });
      all.checked = data.length > 0 && st.sel.size === data.length;
      hr.append(el('th', { class: 'sc' }, all));
    }
    for (const { c } of shown) {
      const m = colOf(c.name), o = st.order.find(x => x[0] === c.name), oi = st.order.indexOf(o);
      const kind = m.cat !== undefined && m.type ? kindOf(m) : kindOf(c);
      hr.append(el('th', {}, el('div', { class: 'hd', title: say('Sort by % (Shift adds a second order)', c.name), onclick: e => sortBy(c.name, e.shiftKey) },
        el('div', { class: 'nm' }, el('span', { text: c.name }),
          o ? el('span', { class: 'so' }, ico(o[1] === 'desc' ? 'down' : 'up'), st.order.length > 1 ? el('b', { text: oi + 1 }) : null) : null),
        el('div', { class: 'meta' }, typeBadge(kind, shortType(m.type) || c.tname),
          m.pk ? keyBadge('pk', 'PK', say('Primary key')) : null,
          m.fk ? keyBadge('fk', m.fk.frel, say('References %', m.fk.frel + '.' + m.fk.fcols[0])) : null))));
    }
    hr.append(el('th', { class: 'fill' }));
    const body = el('tbody');
    const kinds = shown.map(({ c }) => { const m = colOf(c.name); return m.cat !== undefined && m.type ? kindOf(m) : kindOf(c); });
    data.forEach((row, ri) => {
      const tr = el('tr', { class: st.sel.has(ri) ? 'sel' : '' });
      if (editable) {
        const cb = el('input', { type: 'checkbox', onchange: () => { cb.checked ? st.sel.add(ri) : st.sel.delete(ri); tr.className = cb.checked ? 'sel' : ''; paintPager(); } });
        cb.checked = st.sel.has(ri);
        tr.append(el('td', { class: 'sc' }, cb));
      }
      shown.forEach(({ c, i }, k) => {
        const m = colOf(c.name), val = row[i], kind = kinds[k];
        const cls = [m.fk && val != null ? 'fkc' : kind === 'num' ? 'num' : ['time', 'json', 'uuid', 'bin'].includes(kind) ? kind : '', editable && !generated(m) ? 'ed' : ''].join(' ');
        const td = el('td', { class: cls, title: val != null && val.length > 40 ? val.slice(0, 2000) : '' });
        if (m.fk && val != null) td.append(el('span', { class: 'vfk', title: say('Open the row of % it references', m.fk.frel), onclick: e => { e.stopPropagation(); followFk(m.fk, val); } }, el('span', { text: val }), ico('arrowur')));
        else td.append(valueNode(kind, val));
        if (editable && !generated(m)) td.addEventListener('dblclick', () => editCell(td, m, ri, i));
        tr.append(td);
      });
      tr.append(el('td', { class: 'fill' }));
      if (editable) tr.addEventListener('contextmenu', e => { e.preventDefault(); rowMenu(ri, { x: e.clientX, y: e.clientY }); });
      body.append(tr);
    });
    tbl.append(el('thead', {}, hr), body);
    wrap.append(tbl);
    if (!data.length) wrap.append(el('div', { class: 'empty' }, ico(st.where || st.q ? 'search' : 'table', 'big'), el('h3', { text: st.where || st.q ? say('No row matches') : say('No rows yet') }),
      !st.where && !st.q && table ? el('p', {}, btn('plus', say('Add the first row'), () => rowDialog(r, null, load), 'pri')) : null));
    else if (editable && !store.get('sql-tip-edit', '')) { toast(say('Double-click a cell to change it; right-click a row for more.'), 'spark', 6000); store.set('sql-tip-edit', '1'); }
  }
  function sortBy(name, add) {
    const o = st.order.find(x => x[0] === name);
    if (!add) st.order = o ? [[name, o[1] === 'asc' ? 'desc' : 'asc']] : [[name, 'asc']];
    else if (o) o[1] = o[1] === 'asc' ? 'desc' : 'asc';
    else st.order.push([name, 'asc']);
    st.page = 0; load();
  }
  // The row's key as a WHERE clause and its parameters, numbered from `from`.
  function keyOf(ri, from) {
    const row = data[ri], parts = [], ps = [];
    for (const k of ident) {
      const i = cols.findIndex(c => c.name === k);
      if (row[i] == null) { parts.push(qi(k) + ' IS NULL'); continue; }
      ps.push(row[i]); parts.push(qi(k) + ' = $' + (from + ps.length - 1));
    }
    return { where: parts.join(' AND '), ps };
  }
  function editCell(td, m, ri, i) {
    cellEditor(td, m, data[ri][i], async val => {
      const k = keyOf(ri, 2);
      const sql = 'UPDATE ' + qn(r.schema, r.name) + ' SET ' + qi(m.name) + ' = $1 WHERE ' + k.where + (byCtid ? '' : ' RETURNING *');
      try {
        const j = await run(sql, [val, ...k.ps]);
        const rs = j.results.find(x => x.columns);
        if (rs && rs.rows[0]) {
          cols.forEach((c, ci) => { const at = rs.columns.findIndex(x => x.name === c.name); if (at >= 0) data[ri][ci] = rs.rows[0][at]; });
          paint();
        } else if (byCtid) load();
        else data[ri][i] = val, paint();
        toast(say('Saved'));
      } catch (e) { sqlFail(e); }
    });
  }
  function rowMenu(ri, at) {
    popup(at, [
      { icon: 'edit', label: say('Edit row'), fn: () => rowDialog(r, Object.fromEntries(cols.map((c, i) => [c.name, data[ri][i]])), load, keyOf(ri, 1)) },
      { icon: 'copy', label: say('Duplicate'), fn: () => { const o = Object.fromEntries(cols.map((c, i) => [c.name, data[ri][i]])); for (const c of r.cols) if (c.pk || generated(c) || (c.def || '').startsWith('nextval(')) delete o[c.name]; delete o.ctid; rowDialog(r, o, load, null, true); } },
      { icon: 'code', label: say('Copy as INSERT'), fn: () => { const names = cols.filter(c => c.name !== 'ctid' || !byCtid); navigator.clipboard.writeText('INSERT INTO ' + qn(r.schema, r.name) + ' (' + names.map(c => qi(c.name)).join(', ') + ') VALUES (' + names.map(c => ql(data[ri][cols.indexOf(c)])).join(', ') + ');'); toast(say('Copied')); } },
      '-',
      { icon: 'trash', label: say('Delete row'), bad: true, fn: () => { st.sel = new Set([ri]); delSelected(); } },
    ]);
  }
  async function delSelected() {
    const list = [...st.sel];
    if (!list.length) return;
    const ps = [], ors = [];
    for (const ri of list) { const k = keyOf(ri, ps.length + 1); ps.push(...k.ps); ors.push('(' + k.where + ')'); }
    const sql = 'DELETE FROM ' + qn(r.schema, r.name) + ' WHERE ' + ors.join(' OR ');
    let shown = sql.replace(/\$(\d+)/g, (_, n) => ql(ps[n - 1]));
    if (!await ask({ title: say('Delete % rows?', list.length), text: shown.length > 600 ? shown.slice(0, 600) + '…' : shown, ok: say('Delete'), danger: true })) return;
    try { const j = await run(sql, ps); toast(j.results.map(x => x.tag).join(', ')); load(); }
    catch (e) { sqlFail(e); }
  }
  async function followFk(fk, val) {
    const target = rel(fk.fschema, fk.frel);
    if (!target) return;
    target._st = { page: 0, size: +store.get('sql-page', 50), where: qi(fk.fcols[0]) + ' = ' + ql(val), q: '', order: [], sel: new Set() };
    go({ v: 'rel', schema: fk.fschema, name: fk.frel });
  }
  function exportMenu(at) {
    const all = async fmt => {
      try {
        const f = fromSql();
        const j = await run('SELECT *' + f.sql + orderSql(), f.ps.length ? f.ps : null, { limit: 10000 });
        const rs = j.results.find(x => x.columns);
        if (rs.truncated) toast(say('The first 10,000 rows are exported'), 'spark');
        download(r.name, fmt, rs.columns, rs.rows);
      } catch (e) { sqlFail(e); }
    };
    const page = fmt => download(r.name, fmt, cols.filter(c => !(byCtid && c.name === 'ctid')), data.map(row => byCtid ? row.slice(1) : row));
    popup(at, [{ head: say('All rows that match') }, { icon: 'download', label: say('CSV (Excel, Numbers)'), fn: () => all('csv') }, { icon: 'download', label: 'JSON', fn: () => all('json') },
      { icon: 'code', label: say('SQL (INSERT statements)'), fn: () => all('sql') },
      { head: say('Only this page') }, { icon: 'download', label: 'CSV', fn: () => page('csv') }, { icon: 'download', label: 'JSON', fn: () => page('json') }]);
  }
  function download(name, fmt, cs, rs) {
    let text;
    if (fmt === 'csv') {
      const q = v => v == null ? '' : /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
      text = [cs.map(c => q(c.name)).join(','), ...rs.map(row => row.map(q).join(','))].join('\r\n') + '\r\n';
    } else if (fmt === 'json') {
      text = JSON.stringify(rs.map(row => Object.fromEntries(cs.map((c, i) => [c.name, row[i]]))), null, 2);
    } else {
      const head = 'INSERT INTO ' + qn(r.schema, r.name) + ' (' + cs.map(c => qi(c.name)).join(', ') + ') VALUES\n';
      text = rs.length ? head + rs.map(row => '  (' + row.map(ql).join(', ') + ')').join(',\n') + ';\n' : '';
    }
    const a = el('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: name + '.' + fmt });
    document.body.append(a); a.click(); a.remove();
  }
  await load();
}

// ─── a value in place ───────────────────────────────────────────────────────
let cellEd = null;
function closeCellEd() { if (cellEd) { cellEd.remove(); cellEd = null; } }
document.addEventListener('mousedown', e => { if (cellEd && !cellEd.contains(e.target) && !e.target.closest('.optlist')) closeCellEd(); });
function cellEditor(td, c, val, save) {
  closeCellEd();
  const big = isJson(c) || (val && (val.length > 60 || val.includes('\n'))) || c.cat === 'A';
  const inp = valueInput(c, val, big);
  const nul = el('label', { class: 'chk', style: 'margin:0;font-size:12.5px' }, el('input', { type: 'checkbox' }), el('span', { text: 'NULL' }));
  const nulb = nul.querySelector('input'); nulb.checked = val == null; nulb.disabled = c.notnull;
  const commit = () => { const v = nulb.checked ? null : inp.get(); if (v !== val) save(v); closeCellEd(); };
  const box = el('div', { class: 'cell-ed' }, inp.el,
    el('div', { class: 'row' }, nul, el('span', { class: 'mut', style: 'font-size:11.5px', text: c.type }), el('span', { class: 'sp' }),
      btn(null, say('Cancel'), closeCellEd), btn('check', say('Save'), commit, 'pri')));
  box.addEventListener('keydown', e => {
    if (e.key === 'Escape') { e.stopPropagation(); closeCellEd(); }
    if (e.key === 'Enter' && (!big || e.ctrlKey || e.metaKey)) { e.preventDefault(); commit(); }
  });
  document.body.append(box); cellEd = box;
  const rc = td.getBoundingClientRect();
  box.style.minWidth = Math.max(260, Math.min(rc.width, 560)) + 'px';
  if (big) box.style.width = '480px';
  const x = Math.min(rc.left, innerWidth - box.offsetWidth - 8), y = rc.bottom + box.offsetHeight + 8 > innerHeight ? rc.top - box.offsetHeight - 4 : rc.bottom + 4;
  box.style.left = Math.max(8, x) + 'px'; box.style.top = Math.max(8, y) + 'px';
  inp.focus();
}
// An input fit for a column's type: two buttons for yes or no, a list for a choice, a box for JSON and long text, a
// field else. { el, get(), set(v), focus() }; get() is the text the server reads.
function valueInput(c, val, big) {
  if (isBool(c)) {
    let v = val === 'f' || val === 'false' ? 'f' : 't';
    const yes = el('button', { type: 'button' }, ico('check'), el('span', { text: 'true' })), no = el('button', { type: 'button' }, ico('close'), el('span', { text: 'false' }));
    const paint = () => { yes.className = v === 't' ? 'on yes' : ''; no.className = v === 'f' ? 'on no' : ''; };
    yes.onclick = () => { v = 't'; paint(); }; no.onclick = () => { v = 'f'; paint(); };
    paint();
    const s = el('div', { class: 'seg yn' }, yes, no);
    return { el: s, get: () => v, set: x => { v = x === 'f' || x === 'false' ? 'f' : 't'; paint(); }, focus: () => (v === 't' ? yes : no).focus() };
  }
  if (c.enums) {
    const s = el('select', { class: 'inp' }, ...c.enums.split('\n').map(x => el('option', { value: x, text: x })));
    if (val != null) s.value = val;
    return { el: s, get: () => s.value, set: x => { s.value = x; }, focus: () => s.focus() };
  }
  if (big) {
    let text = val == null ? '' : val;
    if (isJson(c) && text) try { text = JSON.stringify(JSON.parse(text), null, 2); } catch (e) {}
    const t = el('textarea', { class: 'inp', spellcheck: 'false', placeholder: isJson(c) ? '{ "key": "value" }' : c.cat === 'A' ? '{one,two}' : '' }); t.value = text;
    return { el: t, get: () => t.value, set: x => { t.value = x; }, focus: () => t.focus() };
  }
  const i = el('input', { class: 'inp', value: val == null ? '' : val, spellcheck: 'false', placeholder: isNum(c) ? '0' : isTime(c) ? nowFor(c) : '' });
  if (isNum(c)) i.inputMode = 'decimal';
  const wrap = isTime(c) ? el('div', { class: 'inl' }, i, btn('tclock', say('Now'), () => { i.value = nowFor(c); i.focus(); })) : i;
  return { el: wrap, get: () => i.value, set: x => { i.value = x; }, focus: () => { i.focus(); i.select(); } };
}
function nowFor(c) {
  const d = new Date(), p = n => String(n).padStart(2, '0');
  const date = d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()), time = p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  if (/^date$/.test(c.type)) return date;
  if (/^time/.test(c.type)) return time;
  if (/with time zone/.test(c.type)) return d.toISOString().replace('T', ' ').replace('Z', '+00');
  return date + ' ' + time;
}

// ─── a whole row ────────────────────────────────────────────────────────────
// `vals` null: a new row; with `key` it edits that row; `dup` a new row filled from another. Each field says what goes
// in: a value, the column's own default (a new row's id, now()), or NULL, where the column takes it.
function rowDialog(r, vals, after, key, dup) {
  const isNew = !key;
  const fields = [];
  const box = el('div', { class: 'rowf' });
  for (const c of r.cols) {
    if (isNew && c.ident === 'a') continue;
    if (c.gen === 's') continue;
    const v = vals ? vals[c.name] : null;
    const auto = isNew && (c.def != null || c.ident === 'd');
    const counter = c.ident || /^nextval\(/.test(c.def || '');
    const inp = valueInput(c, v, isJson(c) || (v && v.length > 80) || c.cat === 'A');
    const modes = [['val', say('Value')]];
    if (auto) modes.unshift(['def', counter ? say('Automatic') : say('Default')]);
    if (!c.notnull) modes.push(['null', 'NULL']);
    let mode = auto && !dup ? 'def' : v == null && !c.notnull && vals ? 'null' : 'val';
    const seg = el('div', { class: 'seg sm' });
    const note = el('div', { class: 'auto' });
    const sync = () => {
      [...seg.children].forEach(b => b.className = b.dataset.m === mode ? 'on' : '');
      inp.el.hidden = mode !== 'val';
      note.hidden = mode === 'val';
      note.textContent = mode === 'null' ? say('Left empty (NULL)') : counter ? say('Given by the database: the next number') : say('The column’s default: %', c.def || '');
      if (pick) pick.hidden = mode !== 'val';
    };
    for (const [m, label] of modes) seg.append(el('button', { type: 'button', 'data-m': m, onclick: () => { mode = m; sync(); if (m === 'val') inp.focus(); } }, el('span', { text: label })));
    let pick = null;
    if (c.fk) pick = btn('search', say('Pick from %', c.fk.frel), () => pickFk(c.fk, x => { mode = 'val'; sync(); inp.set(x); }));
    const kind = kindOf(c);
    fields.push({ c, inp, get mode() { return mode; } });
    box.append(el('div', { class: 'rf' },
      el('div', { class: 'rh' }, el('b', { text: c.name }), typeBadge(kind, shortType(c.type)),
        c.pk ? keyBadge('pk', 'PK', say('Primary key')) : null, c.fk ? keyBadge('fk', c.fk.frel, say('References %', c.fk.frel + '.' + c.fk.fcols[0])) : null,
        c.notnull && !c.pk ? keyBadge('nn', say('required'), say('NOT NULL: it must have a value')) : null,
        el('span', { class: 'sp' }), modes.length > 1 ? seg : null),
      el('div', { class: 'rv' }, inp.el, note, pick),
      c.comment ? el('div', { class: 'cm', text: c.comment }) : null));
    sync();
  }
  const errb = el('div', { class: 'err' });
  const save = async () => {
    const names = [], ps = [];
    for (const f of fields) {
      if (f.mode === 'def') continue;
      const v = f.mode === 'null' ? null : f.inp.get();
      if (!isNew && vals && v === vals[f.c.name]) continue;
      names.push(f.c.name); ps.push(v);
    }
    let sql;
    if (isNew) sql = names.length ? 'INSERT INTO ' + qn(r.schema, r.name) + ' (' + names.map(qi).join(', ') + ') VALUES (' + names.map((_, i) => '$' + (i + 1)).join(', ') + ') RETURNING *'
      : 'INSERT INTO ' + qn(r.schema, r.name) + ' DEFAULT VALUES RETURNING *';
    else {
      if (!names.length) { L.close(); return; }
      const k = { where: key.where.replace(/\$(\d+)/g, (_, n) => '$' + (+n + names.length)), ps: key.ps };
      sql = 'UPDATE ' + qn(r.schema, r.name) + ' SET ' + names.map((n, i) => qi(n) + ' = $' + (i + 1)).join(', ') + ' WHERE ' + k.where;
      ps.push(...k.ps);
    }
    try { await run(sql, ps); L.close(); toast(isNew ? say('Row added') : say('Saved')); after && after(); }
    catch (e) { errb.textContent = (e.sqlstate ? e.sqlstate + ': ' : '') + e.message + (e.detail ? '\n' + e.detail : ''); }
  };
  const L = modal(isNew ? say('New row in %', r.name) : say('Edit row of %', r.name), [box, errb],
    [el('span', { class: 'mut', style: 'margin-right:auto;font-size:12px', text: say('Ctrl+Enter saves') }), btn(null, say('Cancel'), () => L.close()), btn('check', isNew ? say('Add row') : say('Save'), save, 'pri')], true);
  L.box.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) save(); });
  const first = fields.find(f => f.mode === 'val');
  if (first) setTimeout(() => first.inp.focus(), 0);
}

// A row of the table a foreign key points at: its key column and a column that names it, searched.
function pickFk(fk, take) {
  const t = rel(fk.fschema, fk.frel); if (!t) return;
  const keyc = fk.fcols[0];
  const label = (t.cols.find(c => c.name !== keyc && c.cat === 'S') || {}).name;
  const q = el('input', { class: 'inp', placeholder: say('Search'), spellcheck: 'false', style: 'width:100%' });
  const list = el('div', { class: 'hist', style: 'margin-top:10px' });
  const L = modal(say('Pick from %', fk.frel), [q, list]);
  const load = async () => {
    const term = q.value.trim();
    const cond = term ? ' WHERE ' + qi(keyc) + '::text ILIKE $1' + (label ? ' OR ' + qi(label) + '::text ILIKE $1' : '') : '';
    try {
      const rs = await rows('SELECT ' + qi(keyc) + ' AS k' + (label ? ', ' + qi(label) + ' AS l' : '') + ' FROM ' + qn(t.schema, t.name) + cond + ' ORDER BY 1 LIMIT 50', term ? ['%' + term + '%'] : null);
      list.textContent = '';
      for (const x of rs) list.append(el('button', { onclick: () => { L.close(); take(x.k); } }, el('small', { text: keyc + ' = ' + x.k }), document.createTextNode(x.l != null ? x.l : x.k)));
      if (!rs.length) list.append(el('div', { class: 'mut', text: say('Nothing matches') }));
    } catch (e) { sqlFail(e); }
  };
  let t0; q.addEventListener('input', () => { clearTimeout(t0); t0 = setTimeout(load, 200); });
  load(); setTimeout(() => q.focus(), 0);
}

// ─── import ─────────────────────────────────────────────────────────────────
function parseCsv(text) {
  const out = []; let row = [], f = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += ch; continue; }
    if (ch === '"') q = true;
    else if (ch === ',') { row.push(f); f = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(f); out.push(row); row = []; f = ''; }
    else f += ch;
  }
  if (f !== '' || row.length) { row.push(f); out.push(row); }
  return out.filter(r => r.length > 1 || r[0] !== '');
}
function importCsv(r, after) {
  const file = el('input', { type: 'file', accept: '.csv,text/csv' });
  file.addEventListener('change', async () => {
    const f = file.files[0]; if (!f) return;
    const all = parseCsv(await f.text());
    if (all.length < 2) return toast(say('The file holds no rows'), 'bad');
    const headr = all[0].map(h => h.trim());
    const known = headr.filter(h => r.cols.some(c => c.name === h));
    if (!known.length) return toast(say('No column of the file is one of %', r.name), 'bad');
    const data = all.slice(1);
    const empty = el('label', { class: 'chk' }, el('input', { type: 'checkbox', checked: true }), el('span', { text: say('An empty field is NULL') }));
    const L = modal(say('Import into %', r.name), [
      el('p', { text: say('% rows, columns: %', data.length, known.join(', ')) }),
      headr.length > known.length ? el('p', { class: 'mut', text: say('Left out, not columns of the table: %', headr.filter(h => !known.includes(h)).join(', ')) }) : null,
      empty, el('p', { class: 'mut', text: say('All rows go in one transaction: one that fails leaves the table as it was.') })],
      [btn(null, say('Cancel'), () => L.close()), btn('import', say('Import'), async () => {
        const nul = empty.querySelector('input').checked;
        const idx = known.map(h => headr.indexOf(h));
        const per = Math.max(1, Math.floor(1000 / known.length));
        const parts = ['BEGIN'];
        // Values written in, since a simple query of many statements takes no parameters.
        for (let i = 0; i < data.length; i += per)
          parts.push('INSERT INTO ' + qn(r.schema, r.name) + ' (' + known.map(qi).join(', ') + ') VALUES ' +
            data.slice(i, i + per).map(row => '(' + idx.map(j => { const v = row[j]; return v == null || (nul && v === '') ? 'NULL' : ql(v); }).join(', ') + ')').join(', '));
        parts.push('COMMIT');
        try {
          const j = await run(parts.join(';\n'), null, { timeout: 600000 });
          if (j.error) { await run('ROLLBACK', null, { soft: true }); throw new SqlError(j.error); }
          L.close(); toast(say('% rows imported', data.length)); after && after();
        } catch (e) { sqlFail(e); }
      }, 'pri')]);
  });
  file.click();
}
// ─── structure ──────────────────────────────────────────────────────────────
const ON_DEL = { a: 'NO ACTION', r: 'RESTRICT', c: 'CASCADE', n: 'SET NULL', d: 'SET DEFAULT' };

// Types by what they hold, each with the SQL it is; a type not in the list is written by hand.
const FRIENDLY = [
  ['Auto number (id)', 'bigint GENERATED ALWAYS AS IDENTITY', 'num'],
  ['Text', 'text', 'text'], ['Short text (up to 255)', 'varchar(255)', 'text'],
  ['Whole number', 'integer', 'num'], ['Large whole number', 'bigint', 'num'], ['Decimal number (money)', 'numeric(12,2)', 'num'], ['Floating point number', 'double precision', 'num'],
  ['Yes / no', 'boolean', 'bool'],
  ['Date and time', 'timestamptz', 'time'], ['Date', 'date', 'time'], ['Time of day', 'time', 'time'], ['Duration', 'interval', 'time'],
  ['JSON', 'jsonb', 'json'], ['UUID', 'uuid', 'uuid'], ['List of texts', 'text[]', 'arr'], ['List of numbers', 'integer[]', 'arr'], ['Binary data', 'bytea', 'bin'],
];
function typeInput(value) {
  const id = 'tl' + Math.random().toString(36).slice(2);
  const enums = S.cat ? S.cat.types.filter(t => t.tt === 'e').map(t => [say('Choice: %', t.name), (t.schema !== 'public' ? t.schema + '.' : '') + t.name, 'enum']) : [];
  const all = [...FRIENDLY.map(([l, t, k]) => [say(l), t, k]), ...enums];
  const s = el('select', { class: 'inp' }, ...all.map(([l, t]) => el('option', { value: t, text: l + '  ·  ' + t.replace(' GENERATED ALWAYS AS IDENTITY', '') })), el('option', { value: '*', text: say('Other type…') }));
  const own = el('input', { class: 'inp', list: id, spellcheck: 'false', placeholder: 'e.g. inet, smallint, char(2)' });
  const dl = el('datalist', { id }, ...TYPES.map(t => el('option', { value: t })));
  const known = all.some(x => x[1] === value);
  s.value = known ? value : '*';
  if (!known) own.value = value || '';
  const sync = () => { own.hidden = s.value !== '*'; };
  s.addEventListener('change', () => { sync(); if (s.value === '*') own.focus(); });
  sync();
  // .i: what other code listens to and reads, the type's SQL
  const i = { get value() { return s.value === '*' ? own.value.trim() : s.value; }, addEventListener: (e, f) => { s.addEventListener(e === 'input' ? 'change' : e, f); own.addEventListener('input', f); s.addEventListener('input', f); }, focus: () => s.focus() };
  return { el: el('span', { class: 'tpick' }, s, own, dl), i };
}
const TYPES = ['bigint', 'integer', 'smallint', 'numeric(12,2)', 'real', 'double precision', 'text', 'varchar(255)', 'char(1)', 'boolean',
  'timestamptz', 'timestamp', 'date', 'time', 'interval', 'uuid', 'jsonb', 'json', 'bytea', 'text[]', 'integer[]', 'inet', 'cidr', 'macaddr', 'money', 'smallserial', 'serial', 'bigserial'];

function showStructure(r, pane) {
  pane.className = 'pane pad';
  const table = 'rpf'.includes(r.kind);
  const T = qn(r.schema, r.name);
  // Columns
  const ch = el('div', { class: 'h2' }, el('h3', { text: say('Columns') }), el('span', { class: 'sp' }), table ? btn('plus', say('Column'), () => columnDialog(r, null), 'pri sm') : null);
  const ct = el('table', { class: 'st' }, el('thead', {}, el('tr', {}, ...[say('Column'), say('Type'), say('Keys and rules'), say('Default'), say('Comment'), ''].map(x => el('th', { text: x })))));
  const cb = el('tbody');
  for (const c of r.cols) {
    const def = c.ident === 'a' ? say('automatic number (always)') : c.ident === 'd' ? say('automatic number') : /^nextval\(/.test(c.def || '') ? say('automatic number') : c.def || '';
    cb.append(el('tr', { ondblclick: () => table && colMenu(r, c, { x: innerWidth / 2, y: innerHeight / 2 }) },
      el('td', { class: 'nm' }, c.name),
      el('td', {}, typeBadge(kindOf(c), shortType(c.type))),
      el('td', { class: 'keys' }, c.pk ? keyBadge('pk', 'PK', say('Primary key: identifies each row')) : null,
        c.fk ? keyBadge('fk', c.fk.frel + '.' + c.fk.fcols[0], say('References %', c.fk.frel + '.' + c.fk.fcols[0])) : null,
        c.uq ? keyBadge('uq', say('unique'), say('UNIQUE: no two rows have the same value')) : null,
        c.notnull && !c.pk ? keyBadge('nn', say('required'), say('NOT NULL: it must have a value')) : null),
      el('td', { class: 'df', title: c.def || '' }, def ? el('span', { class: /automatic/.test(def) || def !== c.def ? 'kb id' : 'kb df', text: def }) : null),
      el('td', { class: 'mut cmt', text: c.comment || '' }),
      el('td', { class: 'ac' }, table ? btn('edit', say('Change'), e => colMenu(r, c, e.currentTarget), 'sm') : null)));
  }
  ct.append(cb);
  pane.append(ch, ct);
  if (!table) return;
  // Constraints
  const ks = r.cons.filter(k => k.type !== 'n');
  const kh = el('div', { class: 'h2' }, el('h3', { text: say('Keys and constraints') }), el('span', { class: 'sp' }),
    btn('arrowur', say('Foreign key'), () => fkDialog(r), 'sm'), btn('plus', say('Unique / check'), () => consDialog(r), 'sm'));
  const kt = el('table', { class: 'st' }, el('thead', {}, el('tr', {}, ...[say('Name'), say('Kind'), say('Definition'), ''].map(x => el('th', { text: x })))));
  const kb = el('tbody');
  const KN = { p: ['pk', 'PRIMARY KEY'], f: ['fk', 'FOREIGN KEY'], u: ['uq', 'UNIQUE'], c: ['nn', 'CHECK'], x: ['nn', 'EXCLUDE'] };
  for (const k of ks)
    kb.append(el('tr', {}, el('td', { class: 'nm', text: k.name }), el('td', {}, keyBadge(KN[k.type][0], KN[k.type][1])),
      el('td', { class: 'df', text: k.def, title: k.def }),
      el('td', { class: 'ac' }, ibtn('trash', say('Drop'), () => confirmSql(say('Drop constraint %', k.name), 'ALTER TABLE ' + T + ' DROP CONSTRAINT ' + qi(k.name) + ';', { danger: true, ok: say('Drop'), after: refresh })))));
  if (!ks.length) kb.append(el('tr', {}, el('td', { colspan: 4, class: 'mut', text: say('None') })));
  kt.append(kb);
  // Indexes
  const ih = el('div', { class: 'h2' }, el('h3', { text: say('Indexes') }), el('span', { class: 'sp' }), btn('plus', say('Index'), () => indexDialog(r), 'sm'));
  const it = el('table', { class: 'st' }, el('thead', {}, el('tr', {}, ...[say('Name'), say('Definition'), say('Size'), ''].map(x => el('th', { text: x })))));
  const ib = el('tbody');
  for (const i of r.idx)
    ib.append(el('tr', {}, el('td', { class: 'nm', text: i.name }), el('td', { class: 'df', text: i.def.replace(/^CREATE (UNIQUE )?INDEX \S+ ON \S+ /, (m, u) => u ? 'UNIQUE ' : ''), title: i.def }),
      el('td', { class: 'mut', text: human(i.bytes) }),
      el('td', { class: 'ac' }, i.prim || r.cons.some(k => k.name === i.name) ? null : ibtn('trash', say('Drop'), () => confirmSql(say('Drop index %', i.name), 'DROP INDEX ' + qn(r.schema, i.name) + ';', { danger: true, ok: say('Drop'), after: refresh })))));
  if (!r.idx.length) ib.append(el('tr', {}, el('td', { colspan: 4, class: 'mut', text: say('None') })));
  it.append(ib);
  // Referenced by
  pane.append(kh, kt, ih, it);
  if (r.refs.length) {
    pane.append(el('div', { class: 'h2' }, el('h3', { text: say('Referenced by') })));
    const rt = el('table', { class: 'st' }); const rb = el('tbody');
    for (const x of r.refs) rb.append(el('tr', { style: 'cursor:pointer', onclick: () => go({ v: 'rel', schema: x.from.schema, name: x.from.name, tab: 'struct' }) },
      el('td', { class: 'nm', text: x.from.name + '.' + x.con.cols.join(', ') }), el('td', { class: 'df', text: x.con.def })));
    rt.append(rb); pane.append(rt);
  }
  // Comment
  pane.append(el('div', { class: 'h2' }, el('h3', { text: say('Comment') }), el('span', { class: 'sp' }),
    btn('edit', say('Edit'), async () => {
      const v = await ask({ title: say('Comment on %', r.name), input: say('What the table holds'), value: r.comment || '' });
      if (v === null) return;
      confirmSql(say('Comment'), 'COMMENT ON ' + ('vm'.includes(r.kind) ? 'VIEW ' : 'TABLE ') + T + ' IS ' + (v ? ql(v) : 'NULL') + ';', { after: refresh });
    })), el('p', { class: 'mut', text: r.comment || say('None') }));
}

function colMenu(r, c, at) {
  const T = 'ALTER TABLE ' + qn(r.schema, r.name);
  popup(at, [
    { icon: 'edit', label: say('Rename'), fn: async () => { const n = await ask({ title: say('Rename column %', c.name), input: say('New name'), value: c.name }); if (n && n !== c.name) confirmSql(say('Rename column'), T + ' RENAME COLUMN ' + qi(c.name) + ' TO ' + qi(n) + ';', { after: refresh }); } },
    { icon: 'code', label: say('Change type'), fn: () => changeType(r, c) },
    c.notnull ? { icon: 'check', label: say('Allow NULL'), fn: () => confirmSql(say('Allow NULL'), T + ' ALTER COLUMN ' + qi(c.name) + ' DROP NOT NULL;', { after: refresh }) }
      : { icon: 'check', label: say('Make NOT NULL'), fn: () => confirmSql(say('Make NOT NULL'), T + ' ALTER COLUMN ' + qi(c.name) + ' SET NOT NULL;', { after: refresh, text: say('Fails while a row holds NULL in it.') }) },
    { icon: 'gear', label: c.def ? say('Change default') : say('Set default'), fn: async () => {
      const v = await ask({ title: say('Default of %', c.name), input: say("an expression: 0, now(), 'text' — empty drops it"), value: c.def || '' });
      if (v === null) return;
      confirmSql(say('Default'), T + ' ALTER COLUMN ' + qi(c.name) + (v ? ' SET DEFAULT ' + v : ' DROP DEFAULT') + ';', { after: refresh });
    } },
    !c.uq && !c.pk ? { icon: 'key', label: say('Make unique'), fn: () => confirmSql(say('Unique'), T + ' ADD CONSTRAINT ' + qi(r.name + '_' + c.name + '_key') + ' UNIQUE (' + qi(c.name) + ');', { after: refresh }) } : null,
    !c.fk ? { icon: 'link2', label: say('Reference another table'), fn: () => fkDialog(r, c.name) } : null,
    { icon: 'text', label: say('Comment'), fn: async () => { const v = await ask({ title: say('Comment on %', c.name), input: say('What the column holds'), value: c.comment || '' }); if (v !== null) confirmSql(say('Comment'), 'COMMENT ON COLUMN ' + qn(r.schema, r.name) + '.' + qi(c.name) + ' IS ' + (v ? ql(v) : 'NULL') + ';', { after: refresh }); } },
    '-',
    { icon: 'trash', label: say('Drop column'), bad: true, fn: () => confirmSql(say('Drop column %', c.name), T + ' DROP COLUMN ' + qi(c.name) + ';', { danger: true, ok: say('Drop'), text: say('Its values are gone for good.'), after: refresh }) },
  ]);
}
function changeType(r, c) {
  const t = typeInput(c.type);
  const using = el('input', { class: 'inp', spellcheck: 'false', placeholder: qi(c.name) + '::' + say('type') });
  const prev = el('pre', { class: 'code sqlprev' });
  const sql = () => 'ALTER TABLE ' + qn(r.schema, r.name) + ' ALTER COLUMN ' + qi(c.name) + ' TYPE ' + (t.i.value.trim() || c.type) + (using.value.trim() ? ' USING ' + using.value.trim() : '') + ';';
  const upd = () => { prev.innerHTML = hlSql(sql()); };
  t.i.addEventListener('input', upd); using.addEventListener('input', upd); upd();
  const L = modal(say('Type of %', c.name), [el('div', { class: 'fv' }, el('span', { text: say('New type') }), t.el),
    el('div', { class: 'fv' }, el('span', { text: say('Convert with (optional)') }), using), prev],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Change'), () => { L.close(); confirmSql(say('Change type'), sql(), { after: refresh }); }, 'pri')]);
}

// A column, new: its name, type, null, default, key and reference, as one ALTER TABLE.
function columnDialog(r) {
  const name = el('input', { class: 'inp', spellcheck: 'false', placeholder: 'created_at' });
  const t = typeInput('text');
  const nn = el('input', { type: 'checkbox' }), uq = el('input', { type: 'checkbox' });
  const def = el('input', { class: 'inp', spellcheck: 'false', placeholder: "now(), 0, 'x'" });
  const ref = refSelect();
  const prev = el('pre', { class: 'code sqlprev' });
  const sql = () => 'ALTER TABLE ' + qn(r.schema, r.name) + ' ADD COLUMN ' + colSql({ name: name.value.trim() || 'new_column', type: t.i.value.trim() || 'text', nn: nn.checked, uq: uq.checked, def: def.value.trim(), ref: ref.value }) + ';';
  const upd = () => { prev.innerHTML = hlSql(sql()); };
  for (const x of [name, t.i, nn, uq, def, ref]) x.addEventListener('input', upd);
  upd();
  const L = modal(say('New column in %', r.name), [
    el('div', { class: 'two' }, el('div', { class: 'fv' }, el('span', { text: say('Name') }), name), el('div', { class: 'fv' }, el('span', { text: say('Type') }), t.el)),
    el('div', { class: 'two' }, el('div', { class: 'fv' }, el('span', { text: say('Default') }), def), el('div', { class: 'fv' }, el('span', { text: say('References') }), ref)),
    el('label', { class: 'chk' }, nn, el('span', { text: 'NOT NULL' })), el('label', { class: 'chk' }, uq, el('span', { text: 'UNIQUE' })), prev],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Add'), () => { L.close(); confirmSql(say('New column'), sql(), { after: refresh }); }, 'pri')]);
  setTimeout(() => name.focus(), 0);
}
// Every table's single-column key or unique column, to point a reference at.
function refSelect(value) {
  const s = el('select', { class: 'inp' }, el('option', { value: '', text: say('— nothing —') }));
  for (const t of S.cat.rels.filter(x => 'rp'.includes(x.kind)))
    for (const c of t.cols.filter(c => c.pk && t.pk.length === 1 || c.uq))
      s.append(el('option', { value: qn(t.schema, t.name) + '(' + qi(c.name) + ')', text: (t.schema !== 'public' ? t.schema + '.' : '') + t.name + '.' + c.name }));
  if (value) s.value = value;
  return s;
}
function colSql(c) {
  let s = qi(c.name) + ' ' + c.type;
  if (c.pk) s += ' PRIMARY KEY';
  if (c.nn && !c.pk) s += ' NOT NULL';
  if (c.uq && !c.pk) s += ' UNIQUE';
  if (c.def) s += ' DEFAULT ' + c.def;
  if (c.ref) s += ' REFERENCES ' + c.ref + (c.onDel && c.onDel !== 'NO ACTION' ? ' ON DELETE ' + c.onDel : '');
  return s;
}
function fkDialog(r, colName) {
  const col = el('select', { class: 'inp' }, ...r.cols.map(c => el('option', { value: c.name, text: c.name + '  (' + c.type + ')' })));
  if (colName) col.value = colName;
  const ref = refSelect();
  const del = el('select', { class: 'inp' }, ...Object.values(ON_DEL).map(x => el('option', { value: x, text: 'ON DELETE ' + x })));
  const prev = el('pre', { class: 'code sqlprev' });
  const sql = () => 'ALTER TABLE ' + qn(r.schema, r.name) + ' ADD CONSTRAINT ' + qi(r.name + '_' + col.value + '_fkey') + ' FOREIGN KEY (' + qi(col.value) + ') REFERENCES ' + (ref.value || '…') + (del.value !== 'NO ACTION' ? ' ON DELETE ' + del.value : '') + ';';
  const upd = () => { prev.innerHTML = hlSql(sql()); };
  for (const x of [col, ref, del]) x.addEventListener('change', upd);
  upd();
  const L = modal(say('Foreign key of %', r.name), [el('div', { class: 'fv' }, el('span', { text: say('Column') }), col),
    el('div', { class: 'fv' }, el('span', { text: say('References') }), ref), el('div', { class: 'fv' }, el('span', { text: say('When the referenced row is deleted') }), del), prev],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Add'), () => { if (!ref.value) return toast(say('Pick what it references'), 'bad'); L.close(); confirmSql(say('Foreign key'), sql(), { after: refresh }); }, 'pri')]);
}
function consDialog(r) {
  const kind = el('select', { class: 'inp' }, el('option', { value: 'u', text: 'UNIQUE' }), el('option', { value: 'c', text: 'CHECK' }));
  const cols = el('div', {}, ...r.cols.map(c => el('label', { class: 'chk' }, el('input', { type: 'checkbox', value: c.name }), el('span', { text: c.name }))));
  const expr = el('input', { class: 'inp', spellcheck: 'false', placeholder: 'price >= 0' });
  const ce = el('div', { class: 'fv', hidden: true }, el('span', { text: say('Condition') }), expr);
  const prev = el('pre', { class: 'code sqlprev' });
  const picked = () => [...cols.querySelectorAll('input:checked')].map(x => x.value);
  const sql = () => kind.value === 'u'
    ? 'ALTER TABLE ' + qn(r.schema, r.name) + ' ADD CONSTRAINT ' + qi(r.name + '_' + (picked().join('_') || 'x') + '_key') + ' UNIQUE (' + picked().map(qi).join(', ') + ');'
    : 'ALTER TABLE ' + qn(r.schema, r.name) + ' ADD CHECK (' + (expr.value.trim() || '…') + ');';
  const upd = () => { cols.hidden = kind.value !== 'u'; ce.hidden = kind.value === 'u'; prev.innerHTML = hlSql(sql()); };
  kind.addEventListener('change', upd); cols.addEventListener('change', upd); expr.addEventListener('input', upd); upd();
  const L = modal(say('Constraint on %', r.name), [el('div', { class: 'fv' }, el('span', { text: say('Kind') }), kind), cols, ce, prev],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Add'), () => { L.close(); confirmSql(say('Constraint'), sql(), { after: refresh }); }, 'pri')]);
}
function indexDialog(r) {
  const cols = el('div', {}, ...r.cols.map(c => el('label', { class: 'chk' }, el('input', { type: 'checkbox', value: c.name }), el('span', { text: c.name + '  ' }), el('span', { class: 'dim mono', text: c.type }))));
  const uq = el('input', { type: 'checkbox' });
  const method = el('select', { class: 'inp' }, ...['btree', 'hash', 'gin', 'gist', 'brin'].map(m => el('option', { value: m, text: m })));
  const name = el('input', { class: 'inp', spellcheck: 'false' });
  const prev = el('pre', { class: 'code sqlprev' });
  const picked = () => [...cols.querySelectorAll('input:checked')].map(x => x.value);
  let named = false;
  const sql = () => 'CREATE ' + (uq.checked ? 'UNIQUE ' : '') + 'INDEX ' + qi(name.value.trim() || 'idx') + ' ON ' + qn(r.schema, r.name) + (method.value !== 'btree' ? ' USING ' + method.value : '') + ' (' + picked().map(qi).join(', ') + ');';
  const upd = () => { if (!named) name.value = r.name + '_' + (picked().join('_') || 'x') + '_idx'; prev.innerHTML = hlSql(sql()); };
  name.addEventListener('input', () => { named = true; upd(); });
  for (const x of [cols, uq, method]) x.addEventListener('change', upd);
  upd();
  const L = modal(say('New index on %', r.name), [el('div', { class: 'fv' }, el('span', { text: say('Columns, in order') }), cols),
    el('div', { class: 'two' }, el('div', { class: 'fv' }, el('span', { text: say('Name') }), name), el('div', { class: 'fv' }, el('span', { text: say('Method') }), method)),
    el('label', { class: 'chk' }, uq, el('span', { text: 'UNIQUE' })), prev],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Create'), () => { if (!picked().length) return toast(say('Pick a column'), 'bad'); L.close(); confirmSql(say('New index'), sql(), { after: refresh }); }, 'pri')]);
}

// ─── a new table, designed ──────────────────────────────────────────────────
function designTable() {
  const schema = el('select', { class: 'inp' }, ...S.cat.schemas.map(s => el('option', { value: s, text: s })));
  schema.value = S.cat.schemas.includes('public') ? 'public' : S.cat.schemas[0];
  const name = el('input', { class: 'inp', spellcheck: 'false', placeholder: 'customers' });
  const body = el('tbody');
  const prev = el('pre', { class: 'code sqlprev' });
  const rowsOf = [];
  const addRow = c => {
    const t = typeInput(c.type);
    const x = { name: el('input', { class: 'inp', value: c.name || '', spellcheck: 'false', placeholder: say('column') }), t,
      pk: el('input', { type: 'checkbox', checked: !!c.pk }), nn: el('input', { type: 'checkbox', checked: !!c.nn }), uq: el('input', { type: 'checkbox', checked: !!c.uq }),
      def: el('input', { class: 'inp', value: c.def || '', spellcheck: 'false', placeholder: say('none') }), ref: refSelect(c.ref) };
    const tr = el('tr', {}, el('td', {}, x.name), el('td', {}, t.el), el('td', { class: 'c' }, x.pk), el('td', { class: 'c' }, x.nn), el('td', { class: 'c' }, x.uq),
      el('td', {}, x.def), el('td', {}, x.ref), el('td', { class: 'x' }, ibtn('close', say('Remove'), () => { tr.remove(); rowsOf.splice(rowsOf.indexOf(x), 1); upd(); })));
    for (const f of [x.name, t.i, x.pk, x.nn, x.uq, x.def, x.ref]) f.addEventListener('input', upd);
    rowsOf.push(x); body.append(tr); upd();
    return x;
  };
  const sql = () => {
    const cs = rowsOf.filter(x => x.name.value.trim());
    const pks = cs.filter(x => x.pk.checked);
    const lines = cs.map(x => '  ' + colSql({ name: x.name.value.trim(), type: x.t.i.value.trim() || 'text', pk: pks.length === 1 && x.pk.checked, nn: x.nn.checked || (pks.length > 1 && x.pk.checked), uq: x.uq.checked, def: x.def.value.trim(), ref: x.ref.value }));
    if (pks.length > 1) lines.push('  PRIMARY KEY (' + pks.map(x => qi(x.name.value.trim())).join(', ') + ')');
    return 'CREATE TABLE ' + qn(schema.value, name.value.trim() || 'new_table') + ' (\n' + lines.join(',\n') + '\n);';
  };
  function upd() { prev.innerHTML = hlSql(sql()); }
  name.addEventListener('input', upd); schema.addEventListener('change', upd);
  addRow({ name: 'id', type: 'bigint GENERATED ALWAYS AS IDENTITY', pk: true });
  addRow({ name: 'name', type: 'text', nn: true });
  addRow({ name: 'created_at', type: 'timestamptz', nn: true, def: 'now()' });
  const th = (t, title, c) => el('th', { text: t, title: title || '', class: c || '' });
  const grid = el('table', { class: 'des' }, el('thead', {}, el('tr', {}, th(say('Column')), th(say('Type')), th(say('Key'), say('PRIMARY KEY: identifies each row'), 'c'),
    th(say('Required'), 'NOT NULL', 'c'), th(say('Unique'), 'UNIQUE', 'c'), th(say('Default')), th(say('References'), 'FOREIGN KEY'), th(''))), body);
  const L = modal(say('New table'), [
    el('div', { class: 'two' }, el('div', { class: 'fv' }, el('span', { text: say('Name') }), name), el('div', { class: 'fv' }, el('span', { text: say('Schema') }), schema)),
    grid, el('div', { style: 'margin:6px 0 14px' }, btn('plus', say('Column'), () => addRow({ type: 'text' }).name.focus())), prev],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Create table'), () => {
      if (!name.value.trim()) { name.focus(); return toast(say('The table needs a name'), 'bad'); }
      const n = name.value.trim(), sc = schema.value;
      L.close(); confirmSql(say('New table'), sql(), { after: async () => { await loadCatalog(); go({ v: 'rel', schema: sc, name: n, tab: 'struct' }); } });
    }, 'pri')], true);
  L.box.classList.add('xwide');
  setTimeout(() => name.focus(), 0);
}

function newView() {
  const name = el('input', { class: 'inp', spellcheck: 'false', placeholder: 'active_customers' });
  const q = el('textarea', { class: 'inp', spellcheck: 'false', placeholder: 'SELECT … FROM …' });
  const L = modal(say('New view'), [el('div', { class: 'fv' }, el('span', { text: say('Name') }), name), el('div', { class: 'fv' }, el('span', { text: say('Query') }), q)],
    [btn(null, say('Cancel'), () => L.close()), btn('run', say('Create view'), () => {
      const n = name.value.trim(); if (!n || !q.value.trim()) return;
      L.close(); confirmSql(say('New view'), 'CREATE VIEW ' + qi(n) + ' AS\n' + q.value.trim().replace(/;\s*$/, '') + ';', { after: async () => { await loadCatalog(); go({ v: 'rel', schema: 'public', name: n }); } });
    }, 'pri')], true);
  setTimeout(() => name.focus(), 0);
}

async function renameRel(r) {
  const n = await ask({ title: say('Rename %', r.name), input: say('New name'), value: r.name });
  if (!n || n === r.name) return;
  const what = { v: 'VIEW', m: 'MATERIALIZED VIEW', S: 'SEQUENCE' }[r.kind] || 'TABLE';
  confirmSql(say('Rename'), 'ALTER ' + what + ' ' + qn(r.schema, r.name) + ' RENAME TO ' + qi(n) + ';', { after: async () => { await loadCatalog(); go({ v: 'rel', schema: r.schema, name: n }); } });
}
function truncateRel(r) {
  confirmSql(say('Empty %', r.name), 'TRUNCATE ' + qn(r.schema, r.name) + ' RESTART IDENTITY;', { danger: true, ok: say('Empty'), text: say('Every row of the table is deleted, and its counters start again at 1.'), after: refresh });
}
function dropRel(r) {
  const what = { v: 'VIEW', m: 'MATERIALIZED VIEW', S: 'SEQUENCE' }[r.kind] || 'TABLE';
  confirmSql(say('Drop %', r.name), 'DROP ' + what + ' ' + qn(r.schema, r.name) + ';', { danger: true, ok: say('Drop'), text: r.refs.length ? say('Other tables reference it (%): drop those keys first, or add CASCADE.', r.refs.map(x => x.from.name).join(', ')) : say('It is gone for good, with its data.'),
    after: async () => { await loadCatalog(); go({ v: 'home' }); } });
}

// ─── its definition ─────────────────────────────────────────────────────────
async function showDdl(r, pane) {
  pane.className = 'pane pad';
  let text;
  if ('vm'.includes(r.kind)) {
    try { const [x] = await rows('SELECT pg_get_viewdef($1::regclass, true) AS d', [qn(r.schema, r.name)]); text = 'CREATE ' + (r.kind === 'm' ? 'MATERIALIZED ' : '') + 'VIEW ' + qn(r.schema, r.name) + ' AS\n' + x.d; }
    catch (e) { text = '-- ' + e.message; }
  } else {
    const lines = r.cols.map(c => '  ' + qi(c.name) + ' ' + c.type + (c.ident === 'a' ? ' GENERATED ALWAYS AS IDENTITY' : c.ident === 'd' ? ' GENERATED BY DEFAULT AS IDENTITY' : '') +
      (c.notnull ? ' NOT NULL' : '') + (c.def && !c.ident ? ' DEFAULT ' + c.def : ''));
    for (const k of r.cons.filter(k => k.type !== 'n')) lines.push('  CONSTRAINT ' + qi(k.name) + ' ' + k.def);
    text = 'CREATE TABLE ' + qn(r.schema, r.name) + ' (\n' + lines.join(',\n') + '\n);\n';
    for (const i of r.idx.filter(i => !r.cons.some(k => k.name === i.name))) text += '\n' + i.def + ';';
    if (r.comment) text += '\nCOMMENT ON TABLE ' + qn(r.schema, r.name) + ' IS ' + ql(r.comment) + ';';
    for (const c of r.cols.filter(c => c.comment)) text += '\nCOMMENT ON COLUMN ' + qn(r.schema, r.name) + '.' + qi(c.name) + ' IS ' + ql(c.comment) + ';';
  }
  const pre = el('pre', { class: 'code' }); pre.innerHTML = hlSql(text.trim());
  pane.append(el('div', { class: 'h2' }, el('span', { class: 'sp' }), btn('copy', say('Copy'), () => { navigator.clipboard.writeText(text.trim()); toast(say('Copied')); }),
    btn('code', say('Open in the editor'), () => { store.set('sql-buf-' + S.db, text.trim() + '\n'); go({ v: 'sql' }); })), pre);
}
async function showSequence(r, pane) {
  pane.className = 'pane pad';
  try {
    const [x] = await rows('SELECT last_value, is_called FROM ' + qn(r.schema, r.name));
    pane.append(el('div', { class: 'statrow' }, el('div', { class: 'stat' }, el('b', { text: x.last_value }), el('span', { text: say(x.is_called === 't' ? 'Last value given' : 'Next value') }))),
      btn('edit', say('Set the next value'), async () => {
        const v = await ask({ title: say('Next value of %', r.name), input: '1000', value: String(+x.last_value + 1) });
        if (v) confirmSql(say('Sequence'), 'SELECT setval(' + ql(qn(r.schema, r.name)) + ', ' + (+v) + ', false);', { after: refresh });
      }));
  } catch (e) { pane.append(el('div', { class: 'err-box', text: e.message })); }
}
async function showFunction(f) {
  let def = '';
  try { const [x] = await rows('SELECT pg_get_functiondef($1::oid) AS d', [f.oid]); def = x.d; } catch (e) { def = '-- ' + e.message; }
  const pre = el('pre', { class: 'code', style: 'max-height:60vh' }); pre.innerHTML = hlSql(def || '');
  const L = modal(f.name + '(' + f.args + ')', [el('p', { text: say('Returns %', f.result || '—') }), pre],
    [btn('code', say('Open in the editor'), () => { L.close(); store.set('sql-buf-' + S.db, def + '\n'); go({ v: 'sql' }); }), btn(null, say('Close'), () => L.close())], true);
}

// ─── databases and schemas ──────────────────────────────────────────────────
function dbMenu(at) {
  popup(at, [
    { icon: 'plus', label: say('New database'), fn: async () => {
      const n = await ask({ title: say('New database'), input: 'shop' });
      if (n) confirmSql(say('New database'), 'CREATE DATABASE ' + qi(n) + ';', { after: async () => { S.db = n; store.set('sql-db', n); await loadDbs(); await loadCatalog(); go({ v: 'home' }); } });
    } },
    { icon: 'schema', label: say('New schema'), fn: async () => {
      const n = await ask({ title: say('New schema'), input: 'app' });
      if (n) confirmSql(say('New schema'), 'CREATE SCHEMA ' + qi(n) + ';', { after: refresh });
    } },
    { icon: 'sync', label: say('Reload'), fn: refresh },
    '-',
    { icon: 'trash', label: say('Drop database %', S.db), bad: true, fn: async () => {
      if (S.db === 'postgres') return toast(say('The postgres database stays'), 'bad');
      const n = await ask({ title: say('Drop database %?', S.db), text: say('Every table in it is gone for good. Type its name to go on.'), input: S.db, ok: say('Drop'), danger: true });
      if (n !== S.db) return;
      const gone = S.db; S.db = 'postgres';
      try { await run('DROP DATABASE ' + qi(gone) + ' WITH (FORCE)', null, { db: 'postgres' }); toast(say('Dropped %', gone)); }
      catch (e) { S.db = gone; return sqlFail(e); }
      store.set('sql-db', S.db); await loadDbs(); await loadCatalog(); go({ v: 'home' });
    } },
  ]);
}
// ─── SQL, highlighted ───────────────────────────────────────────────────────
const KW = new Set(('select from where and or not in is null as on join left right inner outer full cross natural using group by order having limit offset ' +
  'insert into values update set delete returning create table view index unique primary key foreign references default check constraint ' +
  'alter add drop column rename to type cascade restrict if exists begin commit rollback transaction savepoint release with recursive union all ' +
  'except intersect distinct case when then else end like ilike between asc desc nulls first last true false grant revoke on schema database ' +
  'sequence function procedure returns language trigger before after for each row execute explain analyze vacuum truncate comment ' +
  'materialized refresh generated always identity serial bigserial over partition window filter lateral any some array cast collate ' +
  'conflict do nothing do instead also coalesce nullif exists only temp temporary unlogged tablespace owner by enum domain extension ' +
  'integer int bigint smallint text varchar char boolean bool numeric decimal real double precision timestamp timestamptz date time interval uuid json jsonb bytea zone').split(' '));
const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function hlSql(src) {
  let out = '', i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i], rest = src.slice(i);
    let m;
    if (c === '-' && src[i + 1] === '-') { const e = src.indexOf('\n', i); const j = e < 0 ? n : e; out += '<span class="t-com">' + esc(src.slice(i, j)) + '</span>'; i = j; continue; }
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); const j = e < 0 ? n : e + 2; out += '<span class="t-com">' + esc(src.slice(i, j)) + '</span>'; i = j; continue; }
    if (c === "'") { let j = i + 1; while (j < n && !(src[j] === "'" && src[j + 1] !== "'")) j += src[j] === "'" ? 2 : 1; j = Math.min(n, j + 1); out += '<span class="t-str">' + esc(src.slice(i, j)) + '</span>'; i = j; continue; }
    if (c === '$' && (m = /^\$([A-Za-z_]\w*)?\$/.exec(rest))) { const e = src.indexOf(m[0], i + m[0].length); const j = e < 0 ? n : e + m[0].length; out += '<span class="t-str">' + esc(src.slice(i, j)) + '</span>'; i = j; continue; }
    if (c === '"') { const e = src.indexOf('"', i + 1); const j = e < 0 ? n : e + 1; out += '<span class="t-prop">' + esc(src.slice(i, j)) + '</span>'; i = j; continue; }
    if ((m = /^\d+(\.\d+)?([eE][-+]?\d+)?/.exec(rest)) && !/\w/.test(src[i - 1] || '')) { out += '<span class="t-num">' + m[0] + '</span>'; i += m[0].length; continue; }
    if ((m = /^\$\d+/.exec(rest))) { out += '<span class="t-attr">' + m[0] + '</span>'; i += m[0].length; continue; }
    if ((m = /^[A-Za-z_][\w$]*/.exec(rest))) {
      const w = m[0], lw = w.toLowerCase();
      if (KW.has(lw)) out += '<span class="t-kw">' + w + '</span>';
      else if (/^\s*\(/.test(src.slice(i + w.length))) out += '<span class="t-fn">' + w + '</span>';
      else out += esc(w);
      i += w.length; continue;
    }
    out += esc(c); i++;
  }
  return out;
}

// ─── the editor ─────────────────────────────────────────────────────────────
let curRun = null;
function showSql() {
  crumbs([say('SQL editor')]);
  $('#scroll').className = 'full'; $('#content').className = 'full';
  const key = 'sql-buf-' + S.db;
  const gut = el('div', { class: 'gut' });
  const pre = el('pre');
  const ta = el('textarea', { spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', 'aria-label': say('SQL') });
  ta.value = store.get(key, '-- ' + say('Ctrl+Enter runs everything, or what is selected.') + '\nSELECT now();\n');
  const code = el('div', { class: 'codew' }, pre, ta);
  const box = el('div', { class: 'edbox' }, gut, code);
  const runb = btn('run', say('Run'), () => go_(), 'pri');
  const stopb = btn('stop', say('Stop'), () => api('cancel', { db: S.db }).catch(() => {}));
  stopb.hidden = true;
  const tool = el('div', { class: 'edtool' }, runb, stopb, btn('fmt', say('Format'), () => { ta.value = formatSql(ta.value); paint(); save(); }),
    btn('hist', say('History'), () => history_()), el('span', { class: 'sp' }), el('span', { class: 'k', text: say('Ctrl+Enter run · Ctrl+Space complete') }));
  const res = el('div', { class: 'res' });
  $('#content').append(el('div', { class: 'sqled' }, tool, box, res));
  let errLine = -1;
  function paint() {
    pre.innerHTML = hlSql(ta.value) + '\n ';
    const lines = ta.value.split('\n').length;
    gut.textContent = '';
    for (let i = 1; i <= lines; i++) gut.append(el('div', { class: i === errLine ? 'bad' : '', text: i }));
    pre.scrollTop = ta.scrollTop; pre.scrollLeft = ta.scrollLeft; gut.scrollTop = ta.scrollTop;
  }
  let st0; const save = () => { clearTimeout(st0); st0 = setTimeout(() => store.set(key, ta.value), 300); };
  ta.addEventListener('input', () => { errLine = -1; paint(); save(); complete(false); });
  ta.addEventListener('scroll', () => { pre.scrollTop = ta.scrollTop; pre.scrollLeft = ta.scrollLeft; gut.scrollTop = ta.scrollTop; });
  ta.addEventListener('keydown', e => {
    if (acBox && acKey(e)) return;
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); go_(); return; }
    if (e.key === ' ' && e.ctrlKey) { e.preventDefault(); complete(true); return; }
    if (e.key === 'Tab') {
      e.preventDefault();
      const s = ta.selectionStart;
      ta.setRangeText('  ', s, ta.selectionEnd, 'end'); paint(); save();
    }
    if (e.key === 'Enter') {
      // The new line keeps the indent of the one it breaks.
      const s = ta.selectionStart, ls = ta.value.lastIndexOf('\n', s - 1) + 1;
      const ind = /^\s*/.exec(ta.value.slice(ls, s))[0];
      if (ind) { e.preventDefault(); ta.setRangeText('\n' + ind, s, ta.selectionEnd, 'end'); paint(); save(); }
    }
  });
  ta.addEventListener('blur', () => setTimeout(closeAc, 150));
  paint();
  setTimeout(() => ta.focus(), 0);

  async function go_() {
    const sel = ta.value.slice(ta.selectionStart, ta.selectionEnd);
    const text = sel.trim() ? sel : ta.value;
    const offset = sel.trim() ? ta.selectionStart : 0;
    if (!text.trim()) return;
    closeAc();
    runb.hidden = true; stopb.hidden = false;
    res.textContent = ''; res.append(el('div', { class: 'runst', text: say('Running…') }));
    const t0 = performance.now();
    let j;
    try { j = await run(text, null, { soft: true, limit: 5000, timeout: 600000 }); }
    catch (e) { res.textContent = ''; res.append(el('div', { class: 'err-box', text: e.message })); runb.hidden = false; stopb.hidden = true; return; }
    runb.hidden = false; stopb.hidden = true;
    pushHistory(text);
    showResults(res, j, performance.now() - t0);
    if (j.error && j.error.position) {
      const at = offset + j.error.position - 1;
      errLine = ta.value.slice(0, at).split('\n').length;
      paint();
      ta.focus(); ta.setSelectionRange(at, at);
    }
    // DDL changes what the tree shows.
    if (j.results.some(r => r.tag && /^(CREATE|ALTER|DROP|COMMENT|TRUNCATE)/.test(r.tag))) loadCatalog();
  }
  function history_() {
    const h = JSON.parse(store.get('sql-hist', '[]'));
    const list = el('div', { class: 'hist' });
    const L = modal(say('History'), [list], null, true);
    for (const x of h) list.append(el('button', { onclick: () => { ta.value = x.q; paint(); save(); L.close(); ta.focus(); } }, el('small', { text: new Date(x.at).toLocaleString() + ' · ' + x.db }), document.createTextNode(x.q)));
    if (!h.length) list.append(el('div', { class: 'mut', text: say('Nothing run yet') }));
  }

  // ── completion: keywords, tables and their columns ──
  let acBox = null, acItems = [], acOn = 0, acFrom = 0;
  function closeAc() { if (acBox) { acBox.remove(); acBox = null; } }
  function complete(forced) {
    const s = ta.selectionStart, before = ta.value.slice(0, s);
    const m = /([A-Za-z_][\w$]*)\.?([A-Za-z_][\w$]*)?$/.exec(before);
    let word = '', items = [];
    const dot = /([A-Za-z_][\w$]*)\.([A-Za-z_][\w$]*)?$/.exec(before);
    if (dot) {
      // After "x.": the columns of table x, or of the table aliased x in the statement.
      word = dot[2] || '';
      const alias = new RegExp('([A-Za-z_][\\w$]*)\\s+(?:AS\\s+)?' + dot[1] + '\\b', 'i').exec(ta.value);
      const t = S.cat.rels.find(r => r.name === dot[1]) || (alias && S.cat.rels.find(r => r.name === alias[1]));
      if (t) items = t.cols.map(c => [c.name, c.type]);
    } else if (m) {
      word = m[1];
      if (!forced && word.length < 2) return closeAc();
      const used = S.cat.rels.filter(r => new RegExp('\\b' + r.name + '\\b', 'i').test(ta.value));
      items = [...used.flatMap(r => r.cols.map(c => [c.name, r.name])), ...S.cat.rels.map(r => [r.name, KIND[r.kind] ? say(KIND[r.kind][0]) : '']),
        ...[...KW].map(k => [k.toUpperCase(), ''])];
    } else if (!forced) return closeAc();
    const lw = word.toLowerCase();
    const seen = new Set();
    acItems = items.filter(([w]) => w.toLowerCase().startsWith(lw) && w.toLowerCase() !== lw && !seen.has(w) && seen.add(w)).slice(0, 40);
    if (!acItems.length) return closeAc();
    acFrom = s - word.length; acOn = 0;
    if (!acBox) { acBox = el('div', { class: 'ac-list' }); document.body.append(acBox); }
    paintAc();
    // Below the caret: a mirror of the text up to it tells where that is.
    const rc = ta.getBoundingClientRect(), lines = before.split('\n');
    const lh = 13 * 1.65, cw = 7.8;
    const x = rc.left + 16 + lines[lines.length - 1].length * cw - ta.scrollLeft, y = rc.top + 12 + lines.length * lh - ta.scrollTop;
    acBox.style.left = Math.min(x, innerWidth - 260) + 'px'; acBox.style.top = Math.min(y + 4, innerHeight - 270) + 'px';
  }
  function paintAc() {
    acBox.textContent = '';
    acItems.forEach(([w, k], i) => acBox.append(el('div', { class: i === acOn ? 'on' : '', onmousedown: e => { e.preventDefault(); acOn = i; take(); } }, el('span', { text: w }), k ? el('small', { text: k }) : null)));
    acBox.children[acOn]?.scrollIntoView({ block: 'nearest' });
  }
  function take() {
    const [w] = acItems[acOn];
    ta.setRangeText(w, acFrom, ta.selectionStart, 'end');
    closeAc(); paint(); save(); ta.focus();
  }
  function acKey(e) {
    if (e.key === 'ArrowDown') { acOn = (acOn + 1) % acItems.length; paintAc(); e.preventDefault(); return true; }
    if (e.key === 'ArrowUp') { acOn = (acOn - 1 + acItems.length) % acItems.length; paintAc(); e.preventDefault(); return true; }
    if (e.key === 'Tab' || (e.key === 'Enter' && !e.ctrlKey && !e.metaKey)) { e.preventDefault(); take(); return true; }
    if (e.key === 'Escape') { closeAc(); e.preventDefault(); e.stopPropagation(); return true; }
    return false;
  }
}
// A column's type as the wire named it, or the database's own name for one it did not (an enum, a domain).
const TYPE_NAMES = new Map();
const typeLabel = c => c.tname.startsWith('oid:') ? TYPE_NAMES.get(c.type) || '…' : c.tname;
async function nameTypes(at, cols) {
  const want = [...new Set(cols.filter(c => c.tname.startsWith('oid:') && !TYPE_NAMES.has(c.type)).map(c => c.type))];
  if (want.length) {
    try { for (const x of await rows('SELECT oid::text AS o, format_type(oid, NULL) AS n FROM pg_type WHERE oid::text = ANY($1)', ['{' + want.join(',') + '}'])) TYPE_NAMES.set(+x.o, x.n); } catch (e) {}
    for (const o of want) if (!TYPE_NAMES.has(o)) TYPE_NAMES.set(o, 'oid ' + o);
  }
  at.querySelectorAll('[data-oid]').forEach(s => { const c = cols.find(c => c.type === +s.dataset.oid); if (c) s.textContent = typeLabel(c); });
}
function pushHistory(q) {
  const h = JSON.parse(store.get('sql-hist', '[]')).filter(x => x.q !== q);
  h.unshift({ q, db: S.db, at: Date.now() });
  store.set('sql-hist', JSON.stringify(h.slice(0, 100)));
}
// The answer of a run: a tab for each statement that returned rows, the tags of the rest, and the error where it stopped.
function showResults(res, j, ms) {
  res.textContent = '';
  const sets = j.results.filter(r => r.columns);
  const tags = j.results.map(r => r.tag).filter(t => t != null && t !== '');
  res.append(el('div', { class: 'runst', text: [tags.join(' · ') || (j.error ? say('Failed') : say('Done')), Math.round(ms) + ' ms'].join(' — ') }));
  if (j.error) {
    const e = j.error;
    res.append(el('div', { class: 'err-box' }, el('b', { text: e.sqlstate }), document.createTextNode(e.message),
      e.detail ? el('div', { class: 'dt', text: e.detail }) : null, e.hint ? el('div', { class: 'dt', text: say('Hint') + ': ' + e.hint }) : null,
      j.results.length ? el('div', { class: 'dt', text: say('Statements before it ran; in one run they are one transaction unless it says BEGIN/COMMIT itself, so they were rolled back.') }) : null));
  }
  if (!sets.length) return;
  const tabs = el('div', { class: 'tabs' });
  const body = el('div', { class: 'pane' });
  const show = i => {
    [...tabs.children].forEach((b, k) => b.className = k === i ? 'on' : '');
    body.textContent = '';
    const rs = sets[i];
    const wrap = el('div', { class: 'dgw' });
    const tbl = el('table', { class: 'dg' });
    const kinds = rs.columns.map(kindOf);
    tbl.append(el('thead', {}, el('tr', {}, el('th', { class: 'rnh' }),
      ...rs.columns.map((c, k) => el('th', {}, el('div', { class: 'hd' }, el('div', { class: 'nm' }, el('span', { text: c.name })),
        el('div', { class: 'meta' }, (() => { const b = typeBadge(kinds[k], typeLabel(c)); b.lastChild.dataset.oid = c.type; return b; })())))),
      el('th', { class: 'fill' }))));
    const tb = el('tbody');
    rs.rows.forEach((row, ri) => tb.append(el('tr', {}, el('td', { class: 'rn', text: ri + 1 }),
      ...row.map((v, k) => el('td', { class: kinds[k] === 'num' ? 'num' : ['time', 'json', 'uuid', 'bin'].includes(kinds[k]) ? kinds[k] : '', title: v && v.length > 40 ? v.slice(0, 2000) : '' }, valueNode(kinds[k], v))),
      el('td', { class: 'fill' }))));
    nameTypes(tbl, rs.columns);
    tbl.append(tb); wrap.append(tbl);
    body.append(wrap, el('div', { class: 'pager' }, el('span', { text: say('% rows', fmtN(rs.rows.length)) + (rs.truncated ? ' — ' + say('the first %; the rest is not shown', fmtN(rs.rows.length)) : '') }), el('span', { class: 'sp' }),
      btn('download', 'CSV', () => {
        const q = v => v == null ? '' : /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
        const text = [rs.columns.map(c => q(c.name)).join(','), ...rs.rows.map(r => r.map(q).join(','))].join('\r\n') + '\r\n';
        const a = el('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/csv' })), download: 'result.csv' }); document.body.append(a); a.click(); a.remove();
      })));
  };
  sets.forEach((rs, i) => tabs.append(el('button', { onclick: () => show(i) }, ico('table'), el('span', { text: say('Result %', i + 1) + ' (' + rs.rows.length + ')' }))));
  res.append(tabs, body);
  show(sets.length - 1);
}
// Keywords that start a clause on a line of their own, and everything else left as written.
function formatSql(s) {
  const clauses = /\s+(FROM|WHERE|GROUP BY|ORDER BY|HAVING|LIMIT|OFFSET|LEFT JOIN|RIGHT JOIN|INNER JOIN|FULL JOIN|CROSS JOIN|JOIN|UNION ALL|UNION|VALUES|SET|RETURNING|ON CONFLICT)\b/gi;
  return s.split(/(;\s*)/).map(part => {
    if (/^;\s*$/.test(part) || /^\s*--/.test(part) || /'|\$\$/.test(part)) return part;
    return part.replace(/\s+/g, ' ').trim().replace(clauses, (_, k) => '\n' + k.toUpperCase()).replace(/\b(AND|OR)\b/gi, (k) => '\n  ' + k.toUpperCase())
      .replace(/^(select|insert|update|delete|create|alter|drop|with)\b/i, k => k.toUpperCase());
  }).join('').replace(/;\s*(?=\S)/g, ';\n\n');
}
// ─── the diagram: tables and the keys between them ──────────────────────────
function showErd() {
  crumbs([say('Diagram')]);
  $('#scroll').className = 'full'; $('#content').className = 'full';
  const tables = S.cat.rels.filter(r => 'rpf'.includes(r.kind));
  const posKey = 'sql-erd-' + S.db;
  const pos = JSON.parse(store.get(posKey, '{}'));
  const erd = el('div', { class: 'erd' });
  const world = el('div', { class: 'world' });
  const svg = document.createElementNS(SVGNS, 'svg'); svg.setAttribute('class', 'links');
  world.append(svg); erd.append(world);
  $('#tacts').append(btn('plus', say('New table'), () => designTable()));
  $('#content').append(head('erd', say('Diagram'), say('% tables · drag a table by its title, the canvas to move, the wheel to zoom', tables.length)), erd);
  if (!tables.length) { erd.append(el('div', { class: 'empty' }, ico('erd', 'big'), el('h3', { text: say('No tables yet') }))); return; }
  const boxes = new Map();
  // Where a table has no place yet: a column for each step of references, the tables nothing references to the left,
  // so most lines run left to right.
  const depth = new Map();
  const level = (t, seen = new Set()) => {
    if (depth.has(t)) return depth.get(t);
    if (seen.has(t)) return 0;
    seen.add(t);
    let d = 0;
    for (const k of t.cons.filter(k => k.type === 'f')) { const f = rel(k.fschema, k.frel); if (f && f !== t) d = Math.max(d, level(f, seen) + 1); }
    depth.set(t, d); return d;
  };
  const order = [...tables].sort((a, b) => level(a) - level(b) || a.name.localeCompare(b.name));
  order.forEach((t, i) => {
    const k = t.schema + '.' + t.name;
    const p = pos[k] || { x: 40 + level(t) * 320, y: 40 };
    const b = el('div', { class: 'box' },
      el('div', { class: 'bh', ondblclick: () => go({ v: 'rel', schema: t.schema, name: t.name, tab: 'struct' }) }, ico('table'), el('span', { text: (t.schema !== 'public' ? t.schema + '.' : '') + t.name })),
      ...t.cols.map(c => el('div', { class: 'bc' + (c.pk ? ' pk' : c.fk ? ' fk' : '') }, c.pk ? ico('key') : null, el('span', { text: c.name }), el('span', { class: 'ty k-' + kindOf(c), text: shortType(c.type) }))));
    b.querySelectorAll('.bc .i').forEach(i => { i.style.width = '12px'; i.style.height = '12px'; });
    world.append(b);
    boxes.set(k, { b, t, p });
  });
  // Stacked under each other in their column once their heights are known.
  const cols = new Map();
  for (const [k, x] of boxes) if (!pos[k]) { const c = x.p.x; const y = cols.get(c) || 40; x.p.y = y; cols.set(c, y + x.b.offsetHeight + 40); }
  for (const x of boxes.values()) { x.b.style.left = x.p.x + 'px'; x.b.style.top = x.p.y + 'px'; }
  const rowY = (x, col) => { const i = x.t.cols.findIndex(c => c.name === col); const row = x.b.children[1 + Math.max(0, i)]; return x.p.y + (row ? row.offsetTop + row.offsetHeight / 2 : 18); };
  function links() {
    svg.textContent = '';
    for (const x of boxes.values())
      for (const k of x.t.cons.filter(k => k.type === 'f')) {
        const y = boxes.get(k.fschema + '.' + k.frel); if (!y) continue;
        const a = { y: rowY(x, k.cols[0]) }, b = { y: rowY(y, k.fcols[0]) };
        const aw = x.b.offsetWidth, bw = y.b.offsetWidth;
        // From the sides that face each other; boxes one above the other are joined on their left, bowed outwards.
        let d;
        if (y.p.x > x.p.x + aw) { a.x = x.p.x + aw; b.x = y.p.x; const k = Math.max(40, (b.x - a.x) / 2); d = `M${a.x} ${a.y} C${a.x + k} ${a.y} ${b.x - k} ${b.y} ${b.x} ${b.y}`; }
        else if (y.p.x + bw < x.p.x) { a.x = x.p.x; b.x = y.p.x + bw; const k = Math.max(40, (a.x - b.x) / 2); d = `M${a.x} ${a.y} C${a.x - k} ${a.y} ${b.x + k} ${b.y} ${b.x} ${b.y}`; }
        else { a.x = x.p.x; b.x = y.p.x; const k = 50 + Math.min(80, Math.abs(b.y - a.y) / 6); d = `M${a.x} ${a.y} C${a.x - k} ${a.y} ${b.x - k} ${b.y} ${b.x} ${b.y}`; }
        const path = document.createElementNS(SVGNS, 'path');
        path.setAttribute('d', d);
        const dot = document.createElementNS(SVGNS, 'circle'); dot.setAttribute('cx', b.x); dot.setAttribute('cy', b.y); dot.setAttribute('r', 3.5);
        svg.append(path, dot);
      }
  }
  links();
  // Moving: a box by its title, the world by the canvas; the wheel zooms where the pointer is.
  let view = JSON.parse(store.get(posKey + '-v', '{"x":0,"y":0,"z":1}'));
  const apply = () => { world.style.transform = `translate(${view.x}px,${view.y}px) scale(${view.z})`; };
  apply();
  let drag = null;
  erd.addEventListener('pointerdown', e => {
    const bh = e.target.closest('.bh');
    if (bh) { const x = [...boxes.values()].find(v => v.b.contains(bh)); drag = { box: x, sx: e.clientX, sy: e.clientY, ox: x.p.x, oy: x.p.y }; x.b.classList.add('hot'); }
    else drag = { sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y };
    erd.setPointerCapture(e.pointerId); erd.classList.add('drag');
  });
  erd.addEventListener('pointermove', e => {
    if (!drag) return;
    const dx = e.clientX - drag.sx, dy = e.clientY - drag.sy;
    if (drag.box) { drag.box.p.x = Math.round(drag.ox + dx / view.z); drag.box.p.y = Math.round(drag.oy + dy / view.z); drag.box.b.style.left = drag.box.p.x + 'px'; drag.box.b.style.top = drag.box.p.y + 'px'; links(); }
    else { view.x = drag.ox + dx; view.y = drag.oy + dy; apply(); }
  });
  const end = () => {
    if (!drag) return;
    if (drag.box) { drag.box.b.classList.remove('hot'); const all = {}; for (const [k, x] of boxes) all[k] = x.p; store.set(posKey, JSON.stringify(all)); }
    store.set(posKey + '-v', JSON.stringify(view));
    drag = null; erd.classList.remove('drag');
  };
  erd.addEventListener('pointerup', end); erd.addEventListener('pointercancel', end);
  const zoom = (f, cx, cy) => {
    const r = erd.getBoundingClientRect(); cx = cx ?? r.width / 2; cy = cy ?? r.height / 2;
    const z = Math.min(2.5, Math.max(.2, view.z * f)); const k = z / view.z;
    view.x = cx - (cx - view.x) * k; view.y = cy - (cy - view.y) * k; view.z = z; apply(); store.set(posKey + '-v', JSON.stringify(view));
  };
  erd.addEventListener('wheel', e => { e.preventDefault(); const r = erd.getBoundingClientRect(); zoom(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX - r.left, e.clientY - r.top); }, { passive: false });
  const fit = () => {
    const xs = [...boxes.values()];
    const minX = Math.min(...xs.map(x => x.p.x)), minY = Math.min(...xs.map(x => x.p.y));
    const maxX = Math.max(...xs.map(x => x.p.x + x.b.offsetWidth)), maxY = Math.max(...xs.map(x => x.p.y + x.b.offsetHeight));
    const r = erd.getBoundingClientRect();
    view.z = Math.min(1.2, Math.max(.2, Math.min((r.width - 60) / (maxX - minX), (r.height - 60) / (maxY - minY))));
    view.x = 30 - minX * view.z; view.y = 30 - minY * view.z; apply(); store.set(posKey + '-v', JSON.stringify(view));
  };
  erd.append(el('div', { class: 'zoom' }, ibtn('plus', say('Zoom in'), () => zoom(1.2)), ibtn('minus', say('Zoom out'), () => zoom(1 / 1.2)), ibtn('fit', say('Fit'), fit),
    ibtn('restore', say('Arrange again'), () => { store.set(posKey, '{}'); showErd_again(); })));
  if (!store.get(posKey + '-v', '')) fit();
}
function showErd_again() { go({ v: 'erd' }, false); }

// ─── German ─────────────────────────────────────────────────────────────────
if (/^de\b/i.test(navigator.language || '')) { document.documentElement.lang = 'de'; Object.assign(SAY, {
  'Sign in with an account of this database.': 'Melde dich mit einem Konto dieser Datenbank an.', 'User': 'Benutzer', 'Password': 'Passwort', 'Sign in': 'Anmelden',
  'Your session ended; sign in again.': 'Deine Sitzung ist abgelaufen; melde dich neu an.', 'Not signed in': 'Nicht angemeldet', 'Sign out': 'Abmelden',
  'Tables': 'Tabellen', 'Views': 'Views', 'Sequences': 'Sequenzen', 'Functions': 'Funktionen', 'New table': 'Neue Tabelle', 'New view': 'Neue View',
  'Nothing matches': 'Nichts gefunden', 'None yet': 'Noch keine', 'SQL editor': 'SQL-Editor', 'Diagram': 'Diagramm', 'Filter tables': 'Tabellen filtern',
  'Signed in as % · Postgres %': 'Angemeldet als % · Postgres %', 'admin': 'Admin', 'On disk': 'Auf der Platte', 'No tables yet': 'Noch keine Tabellen',
  'Design one with its columns and keys, or write it in SQL.': 'Entwirf eine mit Spalten und Schlüsseln, oder schreib sie in SQL.',
  '% rows': '% Zeilen', 'view': 'View', 'Open': 'Öffnen', 'Structure': 'Struktur', 'Definition': 'Definition', 'Rename': 'Umbenennen',
  'Empty (TRUNCATE)': 'Leeren (TRUNCATE)', 'Drop': 'Löschen', 'Run': 'Ausführen', 'Copy': 'Kopieren', 'Copied': 'Kopiert', 'Cancel': 'Abbrechen', 'Hint': 'Hinweis',
  '“%” is not here': '„%“ gibt es hier nicht', 'More': 'Mehr', 'Data': 'Daten', 'table': 'Tabelle', 'partitioned table': 'partitionierte Tabelle',
  'foreign table': 'Fremdtabelle', 'materialized view': 'materialisierte View', 'sequence': 'Sequenz', '~% rows': '~% Zeilen',
  "e.g. name ILIKE '%a%' AND id > 10": "z. B. name ILIKE '%a%' AND id > 10", 'Reload': 'Neu laden', 'Row': 'Zeile', 'Delete': 'Löschen', 'Export': 'Exportieren',
  'Import CSV': 'CSV importieren', '% per page': '% pro Seite', 'Previous': 'Zurück', 'Next': 'Weiter', 'Rows %–% of %': 'Zeilen %–% von %', 'Rows %–%': 'Zeilen %–%',
  '% selected': '% ausgewählt', 'Page % of %': 'Seite % von %', 'Page %': 'Seite %', 'Sort by %': 'Nach % sortieren', 'Primary key': 'Primärschlüssel',
  'References %': 'Verweist auf %', 'Open the row it references': 'Die Zeile öffnen, auf die es verweist', 'No row matches': 'Keine Zeile passt',
  'No rows yet': 'Noch keine Zeilen', 'Add the first row': 'Erste Zeile anlegen', 'Saved': 'Gespeichert', 'Edit row': 'Zeile bearbeiten', 'Duplicate': 'Duplizieren',
  'Copy as INSERT': 'Als INSERT kopieren', 'Delete row': 'Zeile löschen', 'Delete % rows?': '% Zeilen löschen?', 'This page': 'Diese Seite',
  'All rows (filtered)': 'Alle Zeilen (gefiltert)', 'The first 10,000 rows are exported': 'Die ersten 10.000 Zeilen werden exportiert', 'Now': 'Jetzt', 'Save': 'Speichern',
  'default': 'Standard', 'value': 'Wert', 'Pick': 'Auswählen', 'Row added': 'Zeile angelegt', 'New row in %': 'Neue Zeile in %', 'Edit row of %': 'Zeile von % bearbeiten',
  'Insert': 'Einfügen', 'Search': 'Suchen', 'Pick from %': 'Aus % auswählen', 'The file holds no rows': 'Die Datei enthält keine Zeilen',
  'No column of the file is one of %': 'Keine Spalte der Datei gehört zu %', 'An empty field is NULL': 'Ein leeres Feld ist NULL', 'Import into %': 'Import in %',
  '% rows, columns: %': '% Zeilen, Spalten: %', 'Left out, not columns of the table: %': 'Ausgelassen, keine Spalten der Tabelle: %',
  'All rows go in one transaction: one that fails leaves the table as it was.': 'Alle Zeilen in einer Transaktion: Scheitert eine, bleibt die Tabelle wie sie war.',
  'Import': 'Importieren', '% rows imported': '% Zeilen importiert', 'Columns': 'Spalten', 'Column': 'Spalte', 'Name': 'Name', 'Type': 'Typ', 'Default': 'Standardwert',
  'Keys': 'Schlüssel', 'Comment': 'Kommentar', 'Change': 'Ändern', 'Keys and constraints': 'Schlüssel und Constraints', 'Foreign key': 'Fremdschlüssel',
  'Unique / check': 'Unique / Check', 'Kind': 'Art', 'Drop constraint %': 'Constraint % löschen', 'None': 'Keine', 'Indexes': 'Indizes', 'Index': 'Index', 'Size': 'Größe',
  'Drop index %': 'Index % löschen', 'Referenced by': 'Referenziert von', 'Edit': 'Bearbeiten', 'Comment on %': 'Kommentar zu %', 'What the table holds': 'Was die Tabelle enthält',
  'Rename column %': 'Spalte % umbenennen', 'New name': 'Neuer Name', 'Rename column': 'Spalte umbenennen', 'Change type': 'Typ ändern', 'Allow NULL': 'NULL erlauben',
  'Make NOT NULL': 'NOT NULL setzen', 'Fails while a row holds NULL in it.': 'Scheitert, solange eine Zeile dort NULL hat.', 'Change default': 'Standardwert ändern',
  'Set default': 'Standardwert setzen', 'Default of %': 'Standardwert von %', "an expression: 0, now(), 'text' — empty drops it": "ein Ausdruck: 0, now(), 'text' — leer entfernt ihn",
  'Make unique': 'Eindeutig machen', 'Unique': 'Eindeutig', 'Reference another table': 'Auf eine andere Tabelle verweisen', 'What the column holds': 'Was die Spalte enthält',
  'Drop column': 'Spalte löschen', 'Drop column %': 'Spalte % löschen', 'Its values are gone for good.': 'Ihre Werte sind endgültig weg.', 'type': 'Typ', 'Type of %': 'Typ von %',
  'New type': 'Neuer Typ', 'Convert with (optional)': 'Umwandeln mit (optional)', 'New column in %': 'Neue Spalte in %', 'References': 'Verweist auf', 'Add': 'Hinzufügen',
  'New column': 'Neue Spalte', '— nothing —': '— nichts —', 'Foreign key of %': 'Fremdschlüssel von %', 'When the referenced row is deleted': 'Wenn die referenzierte Zeile gelöscht wird',
  'Pick what it references': 'Wähle, worauf er verweist', 'Constraint on %': 'Constraint auf %', 'Condition': 'Bedingung', 'Constraint': 'Constraint',
  'New index on %': 'Neuer Index auf %', 'Columns, in order': 'Spalten, in Reihenfolge', 'Method': 'Methode', 'Create': 'Anlegen', 'Pick a column': 'Wähle eine Spalte',
  'New index': 'Neuer Index', 'column': 'spalte', 'none': 'keiner', 'Remove': 'Entfernen', 'Schema': 'Schema', 'Create table': 'Tabelle anlegen',
  'The table needs a name': 'Die Tabelle braucht einen Namen', 'Query': 'Abfrage', 'Create view': 'View anlegen', 'Rename %': '% umbenennen', 'Empty %': '% leeren', 'Empty': 'Leeren',
  'Every row of the table is deleted, and its counters start again at 1.': 'Alle Zeilen werden gelöscht, und die Zähler beginnen wieder bei 1.', 'Drop %': '% löschen',
  'Other tables reference it (%): drop those keys first, or add CASCADE.': 'Andere Tabellen verweisen darauf (%): Lösch zuerst deren Schlüssel, oder ergänze CASCADE.',
  'It is gone for good, with its data.': 'Sie ist endgültig weg, mit ihren Daten.', 'Open in the editor': 'Im Editor öffnen', 'Last value given': 'Zuletzt vergeben',
  'Next value': 'Nächster Wert', 'Set the next value': 'Nächsten Wert setzen', 'Next value of %': 'Nächster Wert von %', 'Sequence': 'Sequenz', 'Returns %': 'Gibt % zurück',
  'Close': 'Schließen', 'New database': 'Neue Datenbank', 'New schema': 'Neues Schema', 'Drop database %': 'Datenbank % löschen', 'The postgres database stays': 'Die Datenbank postgres bleibt',
  'Drop database %?': 'Datenbank % löschen?', 'Every table in it is gone for good. Type its name to go on.': 'Alle Tabellen darin sind endgültig weg. Gib ihren Namen ein, um fortzufahren.',
  'Dropped %': '% gelöscht', 'Ctrl+Enter runs everything, or what is selected.': 'Strg+Enter führt alles aus, oder die Auswahl.', 'Stop': 'Stopp', 'Format': 'Formatieren',
  'History': 'Verlauf', 'Ctrl+Enter run · Ctrl+Space complete': 'Strg+Enter ausführen · Strg+Leertaste ergänzen', 'Running…': 'Läuft…', 'Nothing run yet': 'Noch nichts ausgeführt',
  'Failed': 'Fehlgeschlagen', 'Done': 'Fertig', 'Result %': 'Ergebnis %', 'the first %; the rest is not shown': 'die ersten %; der Rest wird nicht gezeigt',
  'Statements before it ran; in one run they are one transaction unless it says BEGIN/COMMIT itself, so they were rolled back.': 'Anweisungen davor liefen; in einem Lauf sind sie eine Transaktion, außer er sagt selbst BEGIN/COMMIT, also wurden sie zurückgerollt.',
  '% tables · drag a table by its title, the canvas to move, the wheel to zoom': '% Tabellen · Tabelle am Titel ziehen, Fläche zum Verschieben, Mausrad zum Zoomen',
  'Search in every column': 'In allen Spalten suchen', 'Filter': 'Filter', 'Filter on': 'Filter aktiv', 'Apply': 'Anwenden', 'Clear': 'Leeren',
  "e.g. created_at > now() - interval '7 days' AND active": "z. B. created_at > now() - interval '7 days' AND active",
  'New row': 'Neue Zeile', 'Import': 'Importieren', 'Delete %': '% löschen', 'Select all on this page': 'Alle auf dieser Seite auswählen',
  'Sort by % (Shift adds a second order)': 'Nach % sortieren (mit Shift als zweite Sortierung)', 'Open the row of % it references': 'Die Zeile in % öffnen, auf die verwiesen wird',
  'Double-click a cell to change it; right-click a row for more.': 'Doppelklick auf eine Zelle ändert sie; Rechtsklick auf eine Zeile zeigt mehr.',
  'All rows that match': 'Alle passenden Zeilen', 'CSV (Excel, Numbers)': 'CSV (Excel, Numbers)', 'SQL (INSERT statements)': 'SQL (INSERT-Anweisungen)', 'Only this page': 'Nur diese Seite',
  'Value': 'Wert', 'Automatic': 'Automatisch', 'Default': 'Standard', 'Left empty (NULL)': 'Bleibt leer (NULL)', 'Given by the database: the next number': 'Vergibt die Datenbank: die nächste Nummer',
  'The column’s default: %': 'Standardwert der Spalte: %', 'required': 'Pflicht', 'NOT NULL: it must have a value': 'NOT NULL: braucht einen Wert', 'Ctrl+Enter saves': 'Strg+Enter speichert',
  'Add row': 'Zeile anlegen', 'Number': 'Zahl', 'Text': 'Text', 'List': 'Liste', 'Binary': 'Binärdaten', 'Yes/no': 'Ja/Nein', 'Date and time': 'Datum und Uhrzeit', 'Choice': 'Auswahl',
  'empty': 'leer', 'Sequences & functions': 'Sequenzen & Funktionen', 'This account may do everything': 'Dieses Konto darf alles', 'Keys and rules': 'Schlüssel und Regeln',
  'automatic number (always)': 'automatische Nummer (immer)', 'automatic number': 'automatische Nummer', 'Primary key: identifies each row': 'Primärschlüssel: kennzeichnet jede Zeile',
  'unique': 'eindeutig', 'UNIQUE: no two rows have the same value': 'UNIQUE: keine zwei Zeilen mit demselben Wert', 'Key': 'Schlüssel', 'Required': 'Pflicht', 'Unique': 'Eindeutig',
  'PRIMARY KEY: identifies each row': 'PRIMARY KEY: kennzeichnet jede Zeile', 'Choice: %': 'Auswahl: %', 'Other type…': 'Anderer Typ…',
  'Auto number (id)': 'Automatische Nummer (ID)', 'Short text (up to 255)': 'Kurzer Text (bis 255)', 'Whole number': 'Ganzzahl', 'Large whole number': 'Große Ganzzahl',
  'Decimal number (money)': 'Dezimalzahl (Geld)', 'Floating point number': 'Kommazahl', 'Yes / no': 'Ja / Nein', 'Date': 'Datum', 'Time of day': 'Uhrzeit', 'Duration': 'Dauer',
  'List of texts': 'Liste von Texten', 'List of numbers': 'Liste von Zahlen', 'Binary data': 'Binärdaten', 'Pick from %': 'Aus % wählen',
  'Zoom in': 'Vergrößern', 'Zoom out': 'Verkleinern', 'Fit': 'Einpassen', 'Arrange again': 'Neu anordnen', 'Database': 'Datenbank', 'Databases': 'Datenbanken',
}); }

// ─── start ──────────────────────────────────────────────────────────────────
async function enter() {
  $('#login').hidden = true; $('#app').hidden = false;
  await loadDbs();
  const h = fromHash(); if (h.db) { S.db = h.db; $('#dbs').value = S.db; }
  await loadCatalog();
  go(fromHash(), false);
}
(async () => {
  $('#lsub').textContent = say('Sign in with an account of this database.');
  $('#llu').textContent = say('User'); $('#llp').textContent = say('Password'); $('#lsb').textContent = say('Sign in');
  $('#lu').value = store.get('sql-user', '');
  const nav = (id, icon, label, fn) => { const b = $(id); b.textContent = ''; b.append(ico(icon), el('span', { text: say(label) })); b.onclick = fn; };
  nav('#nSql', 'code', 'SQL editor', () => go({ v: 'sql' }));
  nav('#nErd', 'erd', 'Diagram', () => go({ v: 'erd' }));
  nav('#nOut', 'out', 'Sign out', signOut);
  $('#dbm').append(ico('more')); $('#dbm').title = say('Databases'); $('#dbm').onclick = e => dbMenu(e.currentTarget);
  $('#tf').placeholder = say('Filter tables');
  $('#logo').onclick = () => go({ v: 'home' });
  $('#menuB').append(ico('menu')); $('#menuB').onclick = () => $('#side').classList.toggle('open');
  paintThemes();
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && layers.length) { e.preventDefault(); layers[layers.length - 1].esc(); }
  });
  try { S.me = await api('me', undefined, true); await enter(); }
  catch (e) { if ($('#login').hidden) showLogin(); }
})();
</script>
</body>
</html>)HTML";
