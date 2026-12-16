// The daemon's dashboard, whole: markup, its own style and script. The storage interface's stylesheet and helpers go
// in at /*STYLE*/ and /*KIT*/ (dashboard.cpp), so the two look and behave as one.
constexpr std::string_view dashboard_page = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#07080c">
<title>socketley · daemon</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x2='1' y2='1'%3E%3Cstop stop-color='%23c084fc'/%3E%3Cstop offset='.55' stop-color='%23f472b6'/%3E%3Cstop offset='1' stop-color='%23fb923c'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='6' fill='url(%23g)'/%3E%3Cpath d='M4 12h3.5l2-5 4 10 2-5H20' fill='none' stroke='%23fff' stroke-width='1.9' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
/*STYLE*/
/* ── the dashboard's own ── */
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:14px;margin:6px 0 26px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:16px 16px 12px;position:relative;overflow:hidden}
.tile .k{font-size:12px;color:var(--mut);letter-spacing:.04em;text-transform:uppercase;display:flex;align-items:center;gap:6px}
.tile .v{font-size:26px;font-weight:700;margin-top:6px;font-variant-numeric:tabular-nums;letter-spacing:-.01em}
.tile .s{font-size:12.5px;color:var(--mut);margin-top:2px;font-variant-numeric:tabular-nums}
@media(min-width:900px){.tiles.t3{grid-template-columns:repeat(3,1fr)}}
.tile svg.spark{display:block;width:100%;height:42px;margin-top:8px}
.tile svg.spark path.l{fill:none;stroke:var(--a1);stroke-width:1.8}
.tile svg.spark path.l2{fill:none;stroke:var(--a2);stroke-width:1.6}
.tile .two{color:var(--a2)}
.tile svg.spark path.f{fill:url(#sg);stroke:none;opacity:.35}
.tile svg.spark line.x{stroke:var(--fg);stroke-width:1;opacity:.45;vector-effect:non-scaling-stroke}
.tile .tip{position:absolute;right:12px;top:12px;font-size:12px;background:rgba(0,0,0,.55);border:1px solid var(--line);border-radius:8px;padding:3px 9px;pointer-events:none;font-variant-numeric:tabular-nums;white-space:nowrap}
.tile .tip i{font-style:normal;color:var(--mut)}
.nav .cnt{margin-left:auto;font-size:11px;font-weight:700;min-width:20px;text-align:center;padding:1px 7px;border-radius:999px;background:var(--warn);color:#1a1300}
.nav .cnt.crit{background:var(--bad);color:#fff}
.fbar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;min-width:110px;margin-top:4px}
.fbar i{display:block;height:100%;background:var(--a1)}
.fbar i.hot{background:var(--bad)}
.chip{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:999px;padding:1px 8px;margin:0 4px 2px 0}
.chip.ready{border-color:var(--ok, #34d399)}
.kv.prose .v{font-family:inherit;font-size:13.5px}
.al{display:flex;gap:12px;align-items:flex-start;padding:12px 14px;border:1px solid var(--line);border-left:3px solid var(--warn);border-radius:12px;background:rgba(251,191,36,.06);margin-bottom:8px}
.al.critical{border-left-color:var(--bad);background:rgba(251,88,118,.07)}
.al .i{flex:none;color:var(--warn);margin-top:1px}.al.critical .i{color:var(--bad)}
.al b{display:block;font-size:14px}.al .d{font-size:12.5px;color:var(--mut);margin-top:3px;word-break:break-word}
.al .w{margin-left:auto;font-size:12px;color:var(--dim);white-space:nowrap}
.al.clear{border-left-color:var(--ok);background:rgba(52,211,153,.05)}.al.clear .i{color:var(--ok)}
.rng{display:inline-flex;margin-left:auto;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:rgba(255,255,255,.03)}
.rng button{background:none;border:0;color:var(--mut);font:inherit;font-size:12.5px;font-weight:600;padding:6px 12px;cursor:pointer}
.rng button.on{background:rgba(255,255,255,.1);color:var(--fg)}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block;flex:none}
.nav .dot{padding:0;margin:0 0 0 auto}
.dot.running{background:var(--ok);box-shadow:0 0 10px var(--ok)}.dot.stopped,.dot.created{background:var(--dim)}.dot.failed{background:var(--bad);box-shadow:0 0 10px var(--bad)}
/* The widths are the header's alone, so no value moves a column; a window too narrow for them scrolls the table. */
.rtw{overflow-x:auto}.rt{width:100%;table-layout:fixed;border-collapse:separate;border-spacing:0 4px}
.rt td{background:var(--panel);padding:6px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:13.5px;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.rt td:first-child{border-left:1px solid var(--line);border-radius:12px 0 0 12px}.rt td:last-child{border-right:1px solid var(--line);border-radius:0 12px 12px 0;overflow:visible;text-align:right}
.rt tr{cursor:pointer}.rt tr:hover td{background:var(--hov)}
.rt th{font-size:11.5px;color:var(--dim);text-transform:uppercase;letter-spacing:.06em;font-weight:600;text-align:left;padding:0 10px;white-space:nowrap}
/* One line a runtime: its type beside its name, the buttons a size smaller than elsewhere. */
.rt .nm{font-weight:600;display:inline}.rt .ty2{color:var(--mut)}.rt .ty{font-size:12px;color:var(--mut);display:inline;margin-left:8px}
.rt .btn.sm{width:28px;height:26px;padding:0;justify-content:center}.rt .btn.sm>span{display:none}.rt .acts{gap:6px;flex-wrap:nowrap}
.rt th.so{cursor:pointer;user-select:none}.rt th.so:hover,.rt th.on{color:var(--fg)}.rt th .ar{position:absolute;margin-left:4px}
.num{font-variant-numeric:tabular-nums}
.types{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.ty-card{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:16px;cursor:pointer;text-align:left;color:inherit;font:inherit;transition:border-color .15s,transform .15s}
.ty-card:hover{border-color:rgba(var(--glow),.6);transform:translateY(-2px)}
.ty-card b{display:flex;align-items:center;gap:8px;font-size:15px}.ty-card p{margin:6px 0 0;font-size:12.5px;color:var(--mut)}
.form{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px 14px}
.fld2{display:flex;flex-direction:column;gap:5px;font-size:12.5px}
.fld2>span{color:var(--mut);display:flex;gap:6px;align-items:center}
.fld2 .h{font-size:11.5px;color:var(--dim);line-height:1.35}
.fsec{margin:18px 0 8px;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--mut);display:flex;align-items:center;gap:8px;cursor:pointer;user-select:none}
.fsec::after{content:"";flex:1;border-top:1px solid var(--line)}
.sw{position:relative;width:38px;height:22px;flex:none}.sw input{opacity:0;width:0;height:0}
.sw i{position:absolute;inset:0;border-radius:11px;background:rgba(255,255,255,.12);transition:background .15s;cursor:pointer}
.sw i::after{content:"";position:absolute;left:3px;top:3px;width:16px;height:16px;border-radius:50%;background:#fff;transition:transform .15s}
.sw input:checked+i{background:var(--grad)}.sw input:checked+i::after{transform:translateX(16px)}
.swrow{display:flex;align-items:center;gap:10px;min-height:38px}
.cmd{font-family:var(--mono);font-size:12.5px;background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:10px;padding:10px 12px;white-space:pre-wrap;word-break:break-all;color:var(--mut)}
.kv{display:grid;grid-template-columns:minmax(150px,max-content) 1fr;gap:6px 18px;font-size:13px}
.kv .k{color:var(--mut)}.kv .v{font-family:var(--mono);word-break:break-all}
pre.out{font-family:var(--mono);font-size:12.5px;background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:10px;padding:12px;white-space:pre-wrap;max-height:340px;overflow:auto;margin:0}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:16px 18px;margin-bottom:18px}
.panel h3{margin:0 0 12px;font-size:14px;display:flex;align-items:center;gap:8px}
.acts{display:flex;gap:8px;flex-wrap:wrap}
.filters{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 6px}
.filters button{border:1px solid var(--line);background:transparent;color:var(--mut);border-radius:20px;padding:5px 12px;font:inherit;font-size:12.5px;cursor:pointer}
.filters button.on{background:var(--grad);color:var(--on);border-color:transparent}
.log{font-family:var(--mono);font-size:12.3px;line-height:1.55;background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:12px;padding:10px 0;overflow:auto;max-height:calc(100vh - 240px);min-height:200px}
.log div{padding:0 14px;white-space:pre-wrap;word-break:break-word}
.log div:hover{background:rgba(255,255,255,.04)}
.log .warn{color:var(--warn)}.log .error{color:var(--bad)}.log .debug{color:var(--dim)}
.log .rt{color:var(--a1);margin-right:8px}
.log.short{max-height:320px}
.why{font-size:12px;color:var(--bad);margin-top:3px;max-width:520px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(165px,1fr));gap:8px}
.st{background:rgba(255,255,255,.035);border:1px solid var(--line);border-radius:10px;padding:8px 11px;min-width:0}
.st b{display:block;font-size:15px;font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.st span{display:block;font-size:11.5px;color:var(--mut);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.st.zero b{color:var(--dim)}.st.bad b{color:var(--bad)}
.sgh{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);margin:14px 0 7px}.sgh:first-child{margin-top:0}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px}
.chips span{font-size:12px;border:1px solid var(--line);border-radius:20px;padding:3px 10px;color:var(--mut)}.chips b{color:var(--fg);font-weight:600}
.certs{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:14px;margin-bottom:26px}
.cert .nm2{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}
.cert .nm2 span{font-family:var(--mono);font-size:12px;background:rgba(255,255,255,.06);border:1px solid var(--line);border-radius:8px;padding:2px 8px}
.mtbl th{white-space:nowrap}
.ok2{color:var(--ok)}.warn2{color:var(--warn)}.bad2{color:var(--bad)}
.logbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 12px}
.logbar .inp{height:34px}
textarea.inp{height:auto;min-height:260px;padding:12px;font-family:var(--mono);font-size:12.5px;line-height:1.5;width:100%;resize:vertical}
/* ── the fleet: its topology, its nodes, a plan of cluster commands ── */
.fb-head{display:flex;align-items:flex-end;gap:16px;margin-bottom:14px;flex-wrap:wrap}
.fb-head .chips{margin:0}
.fb-sp{flex:1}
.fb-seg{display:inline-flex;padding:3px;border-radius:11px;background:rgba(255,255,255,.06);border:1px solid var(--line)}
.fb-seg button{padding:7px 14px;border-radius:8px;font-size:13px;font-weight:600;color:var(--mut);display:inline-flex;gap:7px;align-items:center}
.fb-seg button .i{width:15px;height:15px}
.fb-seg button.on{background:rgba(255,255,255,.12);color:var(--fg)}
.fb-tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-bottom:18px;overflow-x:auto}
.fb-tabs button{padding:11px 16px;font-weight:600;color:var(--mut);border-bottom:2px solid transparent;display:inline-flex;gap:8px;align-items:center;font-size:14px;white-space:nowrap}
.fb-tabs button .i{width:16px;height:16px}
.fb-tabs button.on{color:var(--fg);border-color:var(--a1)}
.fb-tabs .n{font-size:11px;background:rgba(255,255,255,.08);padding:1px 7px;border-radius:999px;color:var(--mut)}
.fb-grid{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:18px;align-items:start}
@media (max-width:1100px){.fb-grid{grid-template-columns:minmax(0,1fr)}.fb-ins{position:static}}
.fb-pal{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:10px 12px;border:1px dashed var(--line2);border-radius:12px;margin-bottom:14px}
.fb-pal .lab{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--dim);margin-right:6px}
.fb-pal button{display:inline-flex;align-items:center;gap:6px;padding:5px 10px 5px 7px;border-radius:9px;background:rgba(255,255,255,.05);border:1px solid var(--line);font-size:12.5px;color:var(--fg)}
.fb-pal button .i{width:15px;height:15px;color:var(--a1)}
.fb-pal button:hover{background:rgba(255,255,255,.1)}
.fb-cv{position:relative;border:1px solid var(--line);border-radius:var(--r);background:rgba(10,9,18,.45);padding:16px;margin-bottom:16px}
.fb-cv h3{font-size:11px;letter-spacing:.09em;text-transform:uppercase;color:var(--dim);margin:0 0 12px;display:flex;align-items:center;gap:10px;font-weight:700;flex-wrap:wrap}
.fb-cv h3 .leg{margin-left:auto;display:flex;gap:14px;text-transform:none;letter-spacing:0;font-weight:500;font-size:12px;color:var(--mut);flex-wrap:wrap}
.fb-cv h3 .leg span{display:inline-flex;align-items:center;gap:6px}
.fb-cv h3 .leg i{display:inline-block;width:22px;height:0;border-top:2px solid}
.fb-cv h3 .leg .i{width:13px;height:13px}
.fb-svcwrap{position:relative}
.fb-svc{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:30px 48px;position:relative;z-index:1}
.fb-svg{position:absolute;inset:0;pointer-events:none;z-index:0;overflow:visible;width:100%;height:100%}
.fb-rt{position:relative;border-radius:14px;padding:12px 12px 11px;background:var(--card);border:1px solid var(--line);cursor:pointer;transition:border-color .15s,transform .15s,opacity .15s;text-align:left;color:var(--fg)}
.fb-rt::before{content:"";position:absolute;left:0;top:12px;bottom:12px;width:3px;border-radius:0 3px 3px 0;background:var(--c)}
.fb-rt:hover{border-color:var(--line2);transform:translateY(-1px)}
.fb-rt.sel{border-color:rgba(var(--glow),.75);box-shadow:0 0 0 3px rgba(var(--glow),.18)}
.fb-rt.new{border-style:dashed;border-color:rgba(var(--glow),.6);background:rgba(var(--glow),.06)}
.fb-rt .top{display:flex;align-items:center;gap:9px}
.fb-rt .top>div:last-child{min-width:0}
.fb-rt .ic,.fb-ins .ic{width:30px;height:30px;border-radius:9px;display:flex;align-items:center;justify-content:center;background:rgba(255,255,255,.06);color:var(--c);flex:none}
.fb-rt .ic .i{width:17px;height:17px}
.fb-rt b{font:600 14px var(--mono)}
.fb-rt .ty{font-size:11px;color:var(--mut);margin-top:1px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.fb-rt .bot{display:flex;align-items:center;gap:6px;margin-top:10px;flex-wrap:wrap}
.fb-dots{display:flex;gap:3px;margin-right:2px}
.fb-dots i{width:9px;height:9px;border-radius:50%;background:var(--c)}
.fb-dots i.cu{background:transparent;border:1.5px solid var(--c)}
.fb-dots i.pl{background:transparent;border:1.5px dashed var(--c)}
.fb-mini{font-size:11px;padding:1px 7px;border-radius:999px;background:rgba(255,255,255,.07);color:var(--mut);display:inline-flex;align-items:center;gap:4px;white-space:nowrap}
.fb-mini .i{width:11px;height:11px}
.fb-mini.hot{background:rgba(251,146,60,.16);color:#fdba74}
.fb-mini.new{background:rgba(var(--glow),.18);color:var(--fg)}
.fb-mini.warn{background:rgba(251,191,36,.12);color:#fde68a}
.fb-elab{font:11px var(--mono);fill:var(--fg);paint-order:stroke;stroke:rgba(10,9,18,.9);stroke-width:4px;stroke-linejoin:round}
.fb-lanes{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}
.fb-lane{border-radius:14px;border:1px solid var(--line);background:var(--card);padding:12px;display:flex;flex-direction:column;gap:8px;min-width:0}
.fb-lane.down{border-color:rgba(248,113,113,.5)}
.fb-lane.ghost{border-style:dashed;background:transparent;align-items:center;justify-content:center;text-align:center;color:var(--mut);font-size:12.5px;gap:10px;cursor:pointer;min-height:120px}
.fb-lane .lh{display:flex;align-items:center;gap:8px}
.fb-lane .lh .i{width:17px;height:17px;color:var(--mut)}
.fb-lane .lh b{font:600 14.5px var(--mono);overflow:hidden;text-overflow:ellipsis}
.fb-lane .lh .st{margin-left:auto;width:8px;height:8px;border-radius:50%;background:var(--dim);flex:none}
.fb-lane .lh .st.up{background:#4ade80;box-shadow:0 0 10px #4ade80}
.fb-lane .lh .st.down{background:#f87171;box-shadow:0 0 10px #f87171}
.fb-lane .tags{display:flex;gap:5px;flex-wrap:wrap}
.fb-meter{font-size:11px;color:var(--mut);display:grid;grid-template-columns:30px 1fr auto;gap:8px;align-items:center}
.fb-meter .tr{height:6px;border-radius:99px;background:rgba(255,255,255,.07);position:relative;overflow:hidden}
.fb-meter .tr i{position:absolute;left:0;top:0;bottom:0;border-radius:99px;background:var(--grad)}
.fb-meter .tr i.hot{background:var(--bad)}
.fb-meter .tr u{position:absolute;top:-2px;bottom:-2px;width:2px;background:var(--fg);border-radius:2px;opacity:.85}
.fb-meter .v{font:11px var(--mono);color:var(--fg)}
.fb-reps{display:flex;flex-direction:column;gap:5px;margin-top:2px}
.fb-rep{display:flex;align-items:center;gap:8px;padding:6px 8px;border-radius:9px;background:rgba(255,255,255,.035);border:1px solid transparent;font:12.5px var(--mono);transition:opacity .15s,border-color .15s;cursor:pointer;color:var(--fg);text-align:left}
.fb-rep i.d{width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}
.fb-rep>span:nth-child(2){overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fb-rep .x{margin-left:auto;display:flex;gap:4px;align-items:center}
.fb-rep .x .i{width:13px;height:13px}
.fb-rep.new{border:1px dashed rgba(var(--glow),.55);background:rgba(var(--glow),.06)}
.fb-rep.new i.d{background:transparent;border:1.5px dashed var(--c)}
.fb-rep.gone{opacity:.55;text-decoration:line-through}
.fb-rep .star{color:#fde047}
.fb-rep .fl{color:#fb923c}
.fb-cvwrap.focus .fb-rep:not(.hl){opacity:.28}
.fb-cvwrap.focus .fb-rt:not(.hl){opacity:.4}
.fb-rep.hl{border-color:var(--c);background:rgba(255,255,255,.07)}
.fb-ins{position:sticky;top:0;border:1px solid var(--line);border-radius:var(--r);background:var(--card);overflow:hidden}
.fb-ins .ih{padding:16px 16px 12px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,rgba(var(--glow),.12),transparent)}
.fb-ins .ih .top{display:flex;align-items:center;gap:10px}
.fb-ins .ih b{font:700 17px var(--mono);word-break:break-all}
.fb-ins .ih .tags{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap}
.fb-sec{padding:14px 16px;border-bottom:1px solid var(--line)}
.fb-sec:last-child{border:0}
.fb-sec h4{margin:0 0 10px;font-size:11px;letter-spacing:.09em;text-transform:uppercase;color:var(--dim);display:flex;align-items:center;gap:8px}
.fb-sec h4 .flag{margin-left:auto;text-transform:none;letter-spacing:0;font:11px var(--mono);color:var(--mut)}
.fb-row{display:flex;align-items:center;gap:10px;font-size:13px;margin:7px 0;flex-wrap:wrap}
.fb-row .k{color:var(--mut);width:92px;flex:none;font-size:12.5px}
.fb-step{display:inline-flex;align-items:center;border:1px solid var(--line);border-radius:9px;overflow:hidden}
.fb-step button{width:28px;height:28px;color:var(--mut);font-size:16px}
.fb-step button:hover{color:var(--fg);background:rgba(255,255,255,.06)}
.fb-step span{min-width:30px;text-align:center;font:600 13px var(--mono)}
.fb-hint{font-size:12px;color:var(--mut);line-height:1.5;margin-top:8px}
.fb-cmd{font:12px/1.55 var(--mono);background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:10px;padding:10px 12px;white-space:pre-wrap;word-break:break-word}
.fb-warn{display:flex;gap:9px;align-items:flex-start;padding:9px 11px;border-radius:10px;background:rgba(251,191,36,.08);border:1px solid rgba(251,191,36,.25);font-size:12.5px;color:#fde68a;line-height:1.45;margin-top:10px}
.fb-warn .i{width:15px;height:15px;flex:none;margin-top:1px}
.fb-acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.fb-plan{border:1px solid rgba(var(--glow),.45);border-radius:var(--r);background:linear-gradient(180deg,rgba(var(--glow),.09),rgba(255,255,255,.02));padding:14px 16px;margin-bottom:16px}
.fb-plan .ph{display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap}
.fb-plan .ph b{font-size:15px}
.fb-plan .ph .n{font-size:11px;background:rgba(255,255,255,.1);padding:2px 8px;border-radius:999px}
.fb-pi{display:grid;grid-template-columns:26px minmax(0,1fr) auto;gap:10px;align-items:start;padding:10px 0;border-top:1px solid var(--line)}
.fb-pi .op{width:26px;height:26px;border-radius:8px;display:flex;align-items:center;justify-content:center;font:700 14px var(--mono)}
.fb-pi .op.add{background:rgba(74,222,128,.14);color:#86efac}
.fb-pi .op.chg{background:rgba(96,165,250,.14);color:#93c5fd}
.fb-pi .op.del{background:rgba(248,113,113,.14);color:#fca5a5}
.fb-pi .t{font-size:13.5px}
.fb-pi .t b{font-family:var(--mono)}
.fb-pi .s{font-size:12px;color:var(--mut);margin-top:3px}
.fb-pi code{display:block;margin-top:6px;font:11.5px var(--mono);background:rgba(0,0,0,.3);padding:6px 9px;border-radius:8px;white-space:pre-wrap;word-break:break-word}
.fb-pi .r{font-size:12px;display:flex;align-items:center;gap:6px;white-space:nowrap}
.fb-pi .r.ok{color:#86efac}.fb-pi .r.no{color:#fde68a}
.fb-pi .r .i{width:14px;height:14px}
.fb-pf{display:flex;gap:10px;align-items:center;padding-top:12px;border-top:1px solid var(--line);flex-wrap:wrap}
.fb-form{display:grid;grid-template-columns:110px minmax(0,1fr);gap:10px 12px;align-items:center}
.fb-form label{font-size:12.5px;color:var(--mut)}
.fb-form .inp{width:100%}
.fb-form .mono{font-family:var(--mono);font-size:12.5px}
.fb-opts{display:flex;flex-wrap:wrap;gap:5px;max-height:150px;overflow:auto;grid-column:1/-1}
.fb-opts button{font:11.5px var(--mono);padding:3px 8px;border-radius:7px;border:1px solid var(--line);color:var(--mut)}
.fb-opts button:hover{color:var(--fg);border-color:var(--line2)}
.fb-picks{display:flex;flex-wrap:wrap;gap:6px}
.fb-pf .btn:disabled{opacity:.45;cursor:default}
.fb-picks label{display:inline-flex;gap:5px;align-items:center;font:12px var(--mono);padding:4px 9px;border-radius:8px;border:1px solid var(--line);color:var(--fg);cursor:pointer}
</style>
</head>
<body>
<svg width="0" height="0" style="position:absolute"><defs><linearGradient id="sg" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="var(--a1)"/><stop offset="1" stop-color="var(--a1)" stop-opacity="0"/></linearGradient></defs></svg>
<div id="aurora"><i></i><i></i><i></i></div>
<div id="login" hidden>
  <div class="orb o1"></div><div class="orb o2"></div><div class="orb o3"></div>
  <form class="lcard" id="lf">
    <div class="logo"><div class="mk"><svg viewBox="0 0 24 24"><path d="M4 12h3.5l2-5 4 10 2-5H20" stroke-linecap="round" stroke-linejoin="round"/></svg></div>socketley</div>
    <h1>Daemon</h1>
    <p class="mut" id="lsub">Sign in with an admin's access key.</p>
    <a class="btn pri" id="lidp" hidden>Sign in with your account</a>
    <div class="or" id="lor" hidden>or with an access key</div>
    <label for="lk">Access key</label><input class="inp" id="lk" autocomplete="username" required spellcheck="false">
    <label for="ls">Secret</label><input class="inp" id="ls" type="password" autocomplete="current-password" required>
    <div class="err" id="le"></div>
    <button class="btn pri" id="lsb">Sign in</button>
  </form>
</div>
<div id="app" hidden>
  <aside id="side">
    <div class="logo"><div class="mk"><svg viewBox="0 0 24 24"><path d="M4 12h3.5l2-5 4 10 2-5H20" stroke-linecap="round" stroke-linejoin="round"/></svg></div>socketley</div>
    <button class="nav" id="nOver"></button>
    <button class="nav" id="nRts"></button>
    <button class="nav" id="nNew"></button>
    <button class="nav" id="nLogs"></button>
    <button class="nav" id="nDom"></button>
    <button class="nav" id="nFleet"></button>
    <button class="nav" id="nAl"></button>
    <div class="sh">Runtimes</div>
    <div id="rlist"></div>
    <div class="themes" id="themes"></div>
    <button class="nav" id="nOut"></button>
  </aside>
  <div id="main">
    <div id="top">
      <button class="ib" id="menuB"></button>
      <nav class="crumbs" id="crumbs"></nav>
      <div class="search" id="srch"><input class="inp" id="q" placeholder="Filter runtimes" spellcheck="false"></div>
      <button class="btn pri" id="bNew"></button>
    </div>
    <div id="scroll"><div id="content"></div></div>
  </div>
</div>
<div id="toasts"></div>
<script>
'use strict';
/*KIT*/
// ─── the dashboard ──────────────────────────────────────────────────────────
Object.assign(P, {
  pulse: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
  bell: '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2.2 2.2 0 0 0 4 0"/>',
  lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>',
  server: '<rect x="3.5" y="4" width="17" height="6.5" rx="1.8"/><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.8"/><path d="M7 7.2h.01M7 16.8h.01"/>',
  client: '<path d="M4 17V7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10"/><path d="M2 19h20"/>',
  proxy: '<circle cx="5" cy="12" r="2.2"/><circle cx="19" cy="6" r="2.2"/><circle cx="19" cy="18" r="2.2"/><path d="M7.2 12h4M11.2 12l5.8-5.2M11.2 12l5.8 5.2"/>',
  cache: '<path d="M13 3 4 14h7l-1 7 9-11h-7z"/>',
  storage: '<ellipse cx="12" cy="5.5" rx="8" ry="2.8"/><path d="M4 5.5v13c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8v-13M4 12c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8"/>',
  dns: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.5 2.6 3.6 5.4 3.6 8.5s-1.1 5.9-3.6 8.5c-2.5-2.6-3.6-5.4-3.6-8.5S9.5 6.1 12 3.5z"/>',
  play: '<path d="M7 5.5v13l11-6.5z"/>', stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  restart: '<path d="M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5"/>', edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>',
  idp: '<rect x="5" y="10.5" width="14" height="9.5" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><path d="M12 14.5v2"/>',
  db: '<rect x="4" y="4" width="16" height="16" rx="2.5"/><path d="M4 9.5h16M4 15h16M9.5 9.5V20"/>',
  mqtt: '<circle cx="12" cy="12" r="2"/><path d="M8.5 15.5a5 5 0 0 1 0-7M15.5 8.5a5 5 0 0 1 0 7M5.5 18.5a9.2 9.2 0 0 1 0-13M18.5 5.5a9.2 9.2 0 0 1 0 13"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
  tunnel: '<path d="M3.5 20v-8a8.5 8.5 0 0 1 17 0v8"/><path d="M8.5 20v-7a3.5 3.5 0 0 1 7 0v7"/><path d="M2.5 20h19"/>',
  metrics: '<path d="M3.5 20.5h17"/><path d="M5 16.5l4.5-5 3.5 3 6-7.5"/><circle cx="19" cy="7" r="1.3"/>',
  stream: '<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="18" cy="18" r="1.6"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M16 16l5 5"/>',
  mesh: '<circle cx="5.5" cy="6" r="2"/><circle cx="18.5" cy="6" r="2"/><circle cx="12" cy="18.5" r="2"/><path d="M7.5 6h9M6.6 7.8l4.3 8.9M17.4 7.8l-4.3 8.9"/>',
  sql: '<ellipse cx="12" cy="6" rx="7" ry="2.5"/><path d="M5 6v12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6"/><path d="M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5"/>',
  shield: '<path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
  web: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M3 9h18M6.5 6.8h.01M9 6.8h.01"/><path d="M7.5 13h9M7.5 16h5.5"/>',
  mcp: '<path d="M8 4v4M16 4v4"/><rect x="5.5" y="8" width="13" height="6" rx="2"/><path d="M12 14v6"/>',
  sync: '<path d="M4 11a8 8 0 0 1 13.7-5.6L20 7.5"/><path d="M20 13a8 8 0 0 1-13.7 5.6L4 16.5"/><path d="M20 3.5V7.5h-4M4 20.5v-4h4"/>',
  open: '<path d="M14 3.5h6.5V10"/><path d="M20.5 3.5 11 13"/><path d="M17.5 14v5.2a1.3 1.3 0 0 1-1.3 1.3H4.8a1.3 1.3 0 0 1-1.3-1.3V7.8a1.3 1.3 0 0 1 1.3-1.3H10"/>',
  gauge: '<path d="M12 14l4-4"/><path d="M4.5 18a9 9 0 1 1 15 0"/>', cpu: '<rect x="7" y="7" width="10" height="10" rx="1.5"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/>'
});
const TYPES = {
  server: ['server', 'Server', 'TCP, UDP or WebSocket: messages, static files, scripts.'],
  client: ['client', 'Client', 'Connects to a server and relays what it hears.'],
  proxy: ['proxy', 'Proxy', 'HTTP or TCP to backends, the entrance, auth and redirects.'],
  cache: ['cache', 'Cache', 'A key-value store that speaks Redis, persistent and sharded.'],
  storage: ['storage', 'Storage', 'S3-compatible object storage with this interface.'],
  dns: ['dns', 'DNS', 'An authoritative name server, with an entrance on 443.'],
  sync: ['sync', 'Sync', 'Carries a directory to a storage as its files change.'],
  idp: ['idp', 'Sign-in', 'One sign-in, with a storage\'s users, for apps and for routes behind a proxy.'],
  db: ['db', 'Database', 'JSON documents for apps, each owned by an account of the sign-in.'],
  mqtt: ['mqtt', 'MQTT', 'A broker for devices, apps and browsers, whose sessions wait for clients that went away.'],
  mail: ['mail', 'Mail', 'A mail server for its domains and users: SMTP, a spool, DKIM, mailboxes in a storage, IMAP.'],
  tunnel: ['tunnel', 'Tunnel', 'Reaches a machine with no public address: an edge here, or an agent that dials one.'],
  metrics: ['metrics', 'Metrics', 'Every figure of this daemon and the endpoints it scrapes, kept for years and read by PromQL, as Grafana reads a Prometheus.'],
  mcp: ['mcp', 'MCP', 'A Model Context Protocol server: an AI client is offered the tools its script declares.'],
  web: ['web', 'Web', 'A site of files for browsers: its pages, their caching and compression, a new release seen at once.'],
  stream: ['stream', 'Stream', 'A durable event log in topics on disk that Kafka clients and tools write and read unchanged.'],
  search: ['search', 'Search', 'Full-text search with typos, filters and facets over the Meilisearch API, for the apps that use one.'],
  mesh: ['mesh', 'Mesh', 'A private WireGuard network of your machines and devices: a coordination they join, or a node that is one.'],
  sql: ['sql', 'SQL', 'A SQL database of its own that psql, the Postgres drivers and the ORMs on them speak to as to Postgres.'],
  shield: ['shield', 'Shield', 'Bans the addresses that guess passwords, knock on trap ports or are on a block list, at every runtime and before the kernel with XDP.']
};
const ARRAYS = new Set(['backends', 'upstreams']);
const TUNNEL_AGENT = new Set(['--to', '--join', '--offer']);
const TUNNEL_EDGE = new Set(['-p', '--bind', '--domain', '--forward', '--idp', '--idp-audience']);
const MESH_NODE = new Set(['--to', '--join', '--hostname', '--interface', '--mtu', '--tags', '--hub', '--no-dns']);
const MESH_CONTROL = new Set(['--bind', '--domain', '--idp', '--idp-audience', '--prefixes', '--key-expiry', '--device-approval', '--acl', '--stun']);
const HEALTH = ['', 'tcp', 'http'];
// Durations as the flags take them and seconds as the configuration keeps them; sizes alike in bytes.
const toSec = v => { const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w)?$/i.exec(String(v).trim()); if (!m) return null; const n = +m[1], u = (m[2] || 's').toLowerCase(); return Math.round(n * { ms: .001, s: 1, m: 60, h: 3600, d: 86400, w: 604800 }[u]); };
const fromSec = s => { s = +s; if (!s) return '0'; for (const [u, n] of [['w', 604800], ['d', 86400], ['h', 3600], ['m', 60]]) if (s % n === 0) return s / n + u; return s + 's'; };
const toBytes = v => { const m = /^(\d+(?:\.\d+)?)\s*([kmgt])?b?$/i.exec(String(v).trim()); if (!m) return null; return Math.round(+m[1] * Math.pow(1024, ' kmgt'.indexOf((m[2] || ' ').toLowerCase()))); };
const fromBytes = b => { b = +b; for (const [u, n] of [['T', 2 ** 40], ['G', 2 ** 30], ['M', 2 ** 20], ['K', 1024]]) if (b >= n && b % n === 0) return b / n + u; return String(b); };
// Whole bytes: a rate is two counters' difference over the time between two polls, and its fractions mean nothing.
const rate = n => human(Math.round(+n || 0)) + '/s';
// A size to a tenth of its unit past 100, finer than `human`, for the hover over a gauge drawn to a tenth of its value.
// The decimals and the unit chosen by the figure as rounded, as human does, so 999.96 KB is 1.00 MB, not 1000.0 KB.
const exact = n => { n = +n || 0; if (n < 999.5) return Math.round(n) + ' B'; const u = ['KB', 'MB', 'GB', 'TB', 'PB']; let i = -1; do { n /= 1000; i++; } while (n >= 999.95 && i < u.length - 1); return n.toFixed(n >= 99.995 ? 1 : 2) + ' ' + u[i]; };
const count = n => { n = +n || 0; return n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(0) + 'k' : String(Math.round(n)); };
const ago = s => { s = Math.floor(s); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? d + 'd ' + h + 'h' : h ? h + 'h ' + m + 'm' : m + 'm ' + (s % 60) + 's'; };

let problemsAt = 0;
// Each runtime's latest warning or error, from the log: what a failed one says about why.
const why = {};
async function problems() {
  try {
    const d = await (await must(await api('GET', '/api/logs?level=warn&max=1000'))).json();
    for (const l of d.lines) {
      const m = l.rt || (/'([^']+)'/.exec(l.text) || [])[1];
      if (m) why[m] = l;
    }
  } catch (e) {}
}
let me = null, schema = null, view = { at: 'over' }, rts = [], meta = {}, over = null, timer = 0, filterType = '';
// The daemon's version when this page first asked, so a page left open across an update loads the new one.
let servedVersion = '';
// The daemon's rates now, from the last two polls.
const cur = { msg: 0, bin: 0, bout: 0, cpu: 0 };
// The daemon's history of the chosen range, by runtime and '' for the daemon, as /api/history gives it.
const RANGES = [[900, '15m'], [3600, '1h'], [21600, '6h'], [86400, '24h'], [604800, '7d'], [2592000, '30d'], [31536000, '1y']];
let range = +localStorage.getItem('skl_range') || 900, hover = null;
const series = {};
let alerts = { active: [], recent: [], webhook: false };
const prev = { t: 0, msg: 0, bin: 0, bout: 0, cpu: 0, per: {} };

async function api(method, url, body) {
  const r = await fetch(url, { method, headers: { 'X-Socketley-Dashboard': '1', 'Content-Type': 'application/json' }, body: body == null ? undefined : JSON.stringify(body), credentials: 'same-origin' });
  if (r.status === 401) { signedOut(); throw new Error('Your session ended: sign in again'); }
  return r;
}
async function must(r) { if (!r.ok) { let t = ''; try { t = (await r.text()).trim(); } catch (e) {} throw new Error(t.slice(0, 300) || r.status + ' ' + r.statusText); } return r; }
// One CLI command through the daemon, its output and exit status.
async function run(...args) {
  const r = await (await must(await api('POST', '/api/run', { args }))).json();
  return r;
}
async function act(args, ok) {
  try {
    const r = await run(...args);
    if (r.code) { toast((r.out || 'Failed').trim().split('\n').slice(0, 3).join(' '), 'bad', 7000); return false; }
    if (ok) toast(ok);
    return true;
  } catch (e) { fail(e); return false; }
}

// ─── signing in ─────────────────────────────────────────────────────────────
function signedOut() { me = null; clearTimeout(timer); $('#app').hidden = true; $('#login').hidden = false; while (layers.length) layers[layers.length - 1].close(); }
async function signOut() {
  try { await fetch('/api/session', { method: 'DELETE' }); } catch (e) {}
  // An admin the identity provider signed in is signed out there, for every application it signed in.
  if (me && me.idp_logout) { location.href = me.idp_logout; return; }
  signedOut();
}
$('#lf').addEventListener('submit', async ev => {
  ev.preventDefault();
  const basic = 'Basic ' + btoa(unescape(encodeURIComponent($('#lk').value.trim() + ':' + $('#ls').value)));
  let r;
  try { r = await fetch('/api/session', { method: 'POST', headers: { 'Authorization': basic, 'X-Socketley-Dashboard': '1' } }); }
  catch (e) { $('#le').textContent = 'The daemon cannot be reached.'; return; }
  if (r.status === 401) { $('#le').textContent = 'That is no admin’s access key and secret.'; return; }
  if (r.status === 429) { $('#le').textContent = 'Too many failed sign-ins from here; try again in ' + Math.ceil((+r.headers.get('Retry-After') || 900) / 60) + ' min.'; return; }
  if (!r.ok) { $('#le').textContent = (await r.text()).trim() || 'Signing in failed: ' + r.status; return; }
  me = await r.json(); $('#ls').value = ''; $('#le').textContent = '';
  start();
});

// ─── navigation ─────────────────────────────────────────────────────────────
function go(h) { location.hash = h; }
function route() {
  const h = location.hash.replace(/^#\/?/, '');
  if (h.startsWith('runtime/')) view = { at: 'rt', name: decodeURIComponent(h.slice(8)) };
  else if (h === 'runtimes') view = { at: 'rts' };
  else if (h.startsWith('logs')) view = { at: 'logs', runtime: decodeURIComponent(h.slice(5)) };
  else if (h === 'domains') view = { at: 'dom' };
  else if (h === 'fleet') view = { at: 'fleet' };
  else if (h === 'alerts') view = { at: 'al' };
  else if (h.startsWith('new')) view = { at: 'new', type: decodeURIComponent(h.slice(4)) || '' };
  else view = { at: 'over' };
  while (layers.length) layers[layers.length - 1].close();
  $('#side').classList.remove('open');
  const sc = $('#scroll'); if (sc) sc.scrollTop = 0;
  hover = null;
  render(true);
  if (over && (view.at === 'over' || view.at === 'rt')) loadSeries(view.at === 'rt' ? view.name : '');
}
window.addEventListener('hashchange', () => { if (me) route(); });

function side() {
  const nav = (b, icon, label, on, fn) => { b.textContent = ''; b.append(ico(icon), el('span', { text: label })); b.classList.toggle('on', on); b.onclick = fn; };
  nav($('#nOver'), 'pulse', 'Overview', view.at === 'over', () => go('#/'));
  nav($('#nRts'), 'server', 'Runtimes', view.at === 'rts', () => go('#/runtimes'));
  nav($('#nNew'), 'plus', 'New runtime', view.at === 'new', () => go('#/new'));
  nav($('#nLogs'), 'text', 'Logs', view.at === 'logs', () => go('#/logs'));
  nav($('#nDom'), 'dns', 'Domains', view.at === 'dom', () => go('#/domains'));
  nav($('#nFleet'), 'server', 'Fleet', view.at === 'fleet', () => go('#/fleet'));
  nav($('#nAl'), 'bell', 'Alerts', view.at === 'al', () => go('#/alerts'));
  if (alerts.active.length) $('#nAl').append(el('span', { class: 'cnt' + (alerts.active.some(a => a.level === 'critical') ? ' crit' : ''), text: String(alerts.active.length) }));
  nav($('#nOut'), 'out', me && me.user ? 'Sign out · ' + me.user : 'Sign out', false, signOut);
  $('#nNew').hidden = !(me && me.user);
  paintThemes();
  const L = $('#rlist'); L.textContent = '';
  for (const r of rts.slice().sort((a, b) => a.name.localeCompare(b.name)))
    L.append(el('button', { class: 'nav' + (view.at === 'rt' && view.name === r.name ? ' on' : ''), onclick: () => go('#/runtime/' + encodeURIComponent(r.name)), oncontextmenu: e => rtMenu(r, e) },
      ico(r.type), el('span', { text: r.name, title: r.name + ' · ' + r.type }), el('span', { class: 'dot ' + r.state, title: r.state })));
  if (!rts.length) L.append(el('div', { class: 'dim', style: 'padding:6px 12px;font-size:13px', text: 'No runtimes yet' }));
}
function crumbs(parts) {
  const c = $('#crumbs'); c.textContent = '';
  c.append(el('button', { text: 'Daemon', onclick: () => go('#/') }));
  for (const [t, h] of parts) c.append(ico('chev'), el('button', { text: t, onclick: () => h && go(h) }));
  const b = $('#bNew'); b.textContent = ''; b.append(ico('plus'), el('span', { text: 'New runtime' })); b.onclick = () => go('#/new'); b.hidden = !(me && me.user);
  $('#srch').hidden = view.at !== 'rts';
}

// ─── figures ────────────────────────────────────────────────────────────────
async function poll() {
  clearTimeout(timer);
  // A tab nobody looks at asks for nothing, and asks at once when it is looked at again.
  if (document.hidden) return;
  try {
    const lv = await (await must(await api('GET', '/api/live'))).json();
    const o = lv.overview, r = lv.runtimes;
    if (servedVersion && o.version && o.version !== servedVersion) { location.reload(); return; }
    servedVersion = servedVersion || o.version || '';
    alerts = lv.alerts || alerts;
    const now = Date.now() / 1000, dt = prev.t ? now - prev.t : 0;
    if (dt > 0) {
      cur.msg = Math.max(0, (o.messages_total - prev.msg) / dt); cur.bin = Math.max(0, (o.bytes_in - prev.bin) / dt); cur.bout = Math.max(0, (o.bytes_out - prev.bout) / dt);
      cur.cpu = Math.max(0, 100 * (o.cpu_seconds - prev.cpu) / dt / (o.cpus || 1));
      for (const x of r) {
        const p = prev.per[x.name]; x.msg_s = p ? Math.max(0, (x.messages_total - p.m) / dt) : 0; x.in_s = p ? Math.max(0, (x.bytes_in - p.i) / dt) : 0; x.out_s = p ? Math.max(0, (x.bytes_out - p.o) / dt) : 0; x.cpu_p = p ? Math.max(0, 100 * (x.cpu_seconds - p.c) / dt) : 0;
      }
    }
    prev.t = now; prev.msg = o.messages_total; prev.bin = o.bytes_in; prev.bout = o.bytes_out; prev.cpu = o.cpu_seconds;
    prev.per = Object.fromEntries(r.map(x => [x.name, { m: x.messages_total, i: x.bytes_in, o: x.bytes_out, c: x.cpu_seconds }]));
    over = o; rts = r;
    if (now - problemsAt > 6) { problemsAt = now; problems(); }
    loadHosts();
    if (view.at === 'over' || view.at === 'rt') loadSeries(view.at === 'rt' ? view.name : '');
    render(false);
  } catch (e) { if (me) toast(e.message, 'bad'); }
  if (me) timer = setTimeout(poll, 2000);
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && me) poll(); });
// The names an entrance sends to each runtime, read seldom: routes change with a configuration, not with the figures.
let hosts = {}, hostsAt = 0;
// A wildcard stands for every host under it and names no page of its own, so it opens nothing.
function hostsOf(d) {
  const m = {};
  for (const e of d.entrances || []) for (const r of e.routes || []) {
    if (r.name.startsWith('*.')) continue;
    for (const t of r.to || []) if (t.runtime && !(m[t.runtime] || []).includes(r.name)) (m[t.runtime] = m[t.runtime] || []).push(r.name);
  }
  return m;
}
async function loadHosts() {
  if (Date.now() - hostsAt < 30000) return;
  hostsAt = Date.now();
  try {
    hosts = hostsOf(await (await must(await api('GET', '/api/edge'))).json());
    render(false);
  } catch (e) {}
}
// A link out of the dashboard to where `name` is served, or null when no entrance sends anything there.
function openLink(name, small) {
  const h = (hosts[name] || [])[0];
  if (!h) return null;
  const a = el('a', { class: 'btn' + (small ? ' sm' : ''), href: 'https://' + h + '/', target: '_blank', rel: 'noopener',
    title: 'Open https://' + h + '/' + ((hosts[name] || []).length > 1 ? ', one of ' + hosts[name].length + ' names' : '') });
  a.append(ico('open'), el('span', { text: small ? 'Open' : 'Open ' + h }));
  a.onclick = e => e.stopPropagation();
  return a;
}
// The owners, groups and ages `ls` knows, which the figures do not carry.
async function loadMeta() {
  try { const r = await run('ls', '--json'); if (!r.code) for (const x of JSON.parse(r.out)) meta[x.name] = x; } catch (e) {}
}
// One runtime's history, or the daemon's for '', asked again once the daemon has taken a new point.
async function loadSeries(name) {
  const had = series[name];
  if (had && had.range === range && Date.now() - had.at < 10000) return;
  if (had && had.loading) return;
  series[name] = Object.assign(had || {}, { loading: true });
  // What the page holds is added to: the buckets after its last, and the few before it, which may have filled since.
  const old = had && had.range === range && had.d ? had.d : null, pts = Math.max(10, Math.min(180, range / 10));
  const keys = ['conn', 'msg', 'in', 'out', 'cpu', 'rss', 'dmem'];
  try {
    const d = await (await must(await api('GET', '/api/history?runtime=' + encodeURIComponent(name) + '&range=' + range + '&points=' + pts +
      (old ? '&since=' + (old.from + old.step * old.msg.length) : '')))).json();
    let got = d.from ? d : null;
    if (old && got && got.step === old.step && got.from >= old.from) {
      const m = Object.assign({}, old);
      for (const k of keys) m[k] = (old[k] || old.msg.map(() => null)).slice();
      for (let j = 0; j < got.msg.length; j++) {
        const i = (got.from - m.from) / m.step + j;
        for (const k of keys) m[k][i] = got[k] ? got[k][j] : null;
      }
      const over = m.msg.length - pts;
      if (over > 0) { for (const k of keys) m[k] = m[k].slice(over); m.from += over * m.step; }
      got = m;
    }
    series[name] = { at: Date.now(), range, d: got || old };
    render(false);
  } catch (e) { series[name] = { at: Date.now(), range, d: old }; }
}
function rangePick() {
  return el('div', { class: 'rng' }, ...RANGES.map(([v, t]) => el('button', { class: v === range ? 'on' : '', text: t, title: 'The last ' + t,
    onclick: () => { range = v; localStorage.setItem('skl_range', v); for (const k in series) delete series[k]; render(false); loadSeries(view.at === 'rt' ? view.name : ''); } })));
}
// A line of `name`'s history: `key`'s values, a rate drawn from zero and a gauge (`span`) between its least and
// greatest value, `fmt` saying a value for the hover; null while there is none.
function line(name, key, fmt, span, scale) {
  const h = series[name];
  if (!h || !h.d || !h.d[key]) return null;
  const vals = h.d[key].map(v => v === null ? null : v * (scale || 1));
  return { vals, from: h.d.from, step: h.d.step, fmt, span };
}
// `ln` with a second line, `key2`, drawn on its scale in the second accent; `say` writes its value at the pointer
// into the tile's `.two`, which names it in that accent.
function line2(ln, name, key2, say) {
  const h = series[name];
  if (!ln || !h.d[key2] || !h.d[key2].some(v => v !== null)) return ln;
  return Object.assign(ln, { vals2: h.d[key2], say });
}
function spark(ln) {
  const s = document.createElementNS(SVGNS, 'svg'); s.setAttribute('class', 'spark'); s.setAttribute('viewBox', '0 0 100 30'); s.setAttribute('preserveAspectRatio', 'none');
  const vals = ln.vals, n = vals.length, some = vals.concat(ln.vals2 || []).filter(v => v !== null);
  if (vals.filter(v => v !== null).length < 2) return s;
  // A gauge spans at least a tenth of its greatest value, so a change of a few hundred kilobytes in 116 MB stays flat.
  const mx = Math.max(...some), mn = Math.min(...some), want = Math.max(mx - mn, mx * 0.1);
  const lo = ln.span ? Math.max(0, mn - (want - (mx - mn)) / 2) : 0, top = ln.span ? Math.max(want, mx - lo) : mx;
  const y = v => top ? 28 - ((v - lo) / top) * 26 : ln.span ? 15 : 28;
  // A stretch without points is a gap in the line, not a fall to zero.
  const path = vs => {
    let d = '', f = '', run = [];
    const flush = () => {
      if (!run.length) return;
      const seg = run.map(([i, v], j) => (j ? 'L' : 'M') + (i / (n - 1) * 100).toFixed(2) + ' ' + y(v).toFixed(2)).join('');
      d += seg; f += seg + 'L' + (run[run.length - 1][0] / (n - 1) * 100).toFixed(2) + ' 30L' + (run[0][0] / (n - 1) * 100).toFixed(2) + ' 30Z';
      run = [];
    };
    vs.forEach((v, i) => { if (v === null || v === undefined) flush(); else run.push([i, v]); });
    flush();
    return [d, f];
  };
  const [d, f] = path(vals);
  s.innerHTML = '<path class="f" d="' + f + '"/><path class="l" d="' + d + '"/>' + (ln.vals2 ? '<path class="l2" d="' + path(ln.vals2)[0] + '"/>' : '');
  return s;
}
// The time under the pointer: the hour for a day or less, the day beside it for longer ranges.
const hhmm = t => range > 86400 ? new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
function tile(icon, k, v, s, ln) {
  const T = el('div', { class: 'tile' }, el('div', { class: 'k' }, ico(icon), el('span', { text: k })), el('div', { class: 'v', text: v }),
    s ? typeof s === 'string' ? el('div', { class: 's', text: s }) : el('div', { class: 's' }, s) : null);
  if (!ln) return T;
  const S = spark(ln);
  T.append(S);
  // The value under the pointer, kept across the redraw every poll makes.
  const show = x => {
    T.querySelector('.tip')?.remove(); S.querySelector('line')?.remove();
    const n = ln.vals.length;
    // The point nearest the pointer, on either side.
    const i = Math.round(x * (n - 1));
    let at = -1;
    for (let d = 0; d < n && at < 0; d++) at = ln.vals[i - d] != null ? i - d : ln.vals[i + d] != null ? i + d : -1;
    if (at < 0) return;
    const L = document.createElementNS(SVGNS, 'line'); const px = (at / (n - 1) * 100).toFixed(2);
    L.setAttribute('class', 'x'); L.setAttribute('x1', px); L.setAttribute('x2', px); L.setAttribute('y1', 0); L.setAttribute('y2', 30); S.append(L);
    T.append(el('div', { class: 'tip' }, ln.fmt(ln.vals[at]) + ' ', el('i', { text: hhmm(ln.from + (at + 0.5) * ln.step) })));
    if (two && ln.vals2) two.textContent = ln.vals2[at] != null ? ln.say(ln.vals2[at]) : now2;
  };
  const two = T.querySelector('.two'), now2 = two ? two.textContent : '';
  T.onmousemove = e => { const r = S.getBoundingClientRect(); hover = { k, x: Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)) }; show(hover.x); };
  T.onmouseleave = () => { hover = null; T.querySelector('.tip')?.remove(); S.querySelector('line')?.remove(); if (two) two.textContent = now2; };
  if (hover && hover.k === k) show(hover.x);
  return T;
}

// ─── views ──────────────────────────────────────────────────────────────────
function render(full) {
  side();
  if (view.at === 'over') return overview();
  if (view.at === 'rts') return runtimes();
  if (view.at === 'rt') return detail(full);
  if (view.at === 'new' && full) return create();
  if (view.at === 'logs' && full) return logsView();
  if (view.at === 'dom' && full) return domains();
  if (view.at === 'fleet' && full) return fleet();
  if (view.at === 'al') return alertsView();
}
function overview() {
  crumbs([]);
  const C = $('#content'); C.textContent = '';
  if (!over) { C.append(el('div', { class: 'spin' })); return; }
  const running = rts.filter(r => r.state === 'running').length, failed = rts.filter(r => r.state === 'failed').length;
  const cpus = over.cpus || 1, pct = v => v.toFixed(1) + ' %';
  if (alerts.active.length) C.append(el('section', { class: 'sec' }, ...alerts.active.slice(0, 4).map(a => alertRow(a)),
    alerts.active.length > 4 ? el('button', { class: 'btn sm', onclick: () => go('#/alerts') }, el('span', { text: 'All ' + alerts.active.length + ' alerts' })) : null));
  C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('pulse')), el('span', { text: 'Daemon' }), el('span', { class: 'n', text: 'v' + over.version + ' · up ' + ago(over.uptime_seconds) }), rangePick())),
    el('div', { class: 'tiles' },
      tile('server', 'Runtimes', running + ' / ' + over.runtimes_total, failed ? failed + ' failed' : running === over.runtimes_total ? 'all running' : (over.runtimes_total - running) + ' stopped'),
      tile('users', 'Connections', count(over.connections_active), count(over.connections_total) + ' since start', line('', 'conn', count)),
      tile('send', 'Messages', count(cur.msg) + '/s', count(over.messages_total) + ' since start', line('', 'msg', v => count(v) + '/s')),
      tile('download', 'In', rate(cur.bin), human(over.bytes_in) + ' since start', line('', 'in', rate)),
      tile('upload', 'Out', rate(cur.bout), human(over.bytes_out) + ' since start', line('', 'out', rate)),
      tile('cpu', 'CPU', pct(cur.cpu), cpus + ' CPUs · ' + over.processes + ' processes', line('', 'cpu', pct, false, 1 / cpus)),
      tile('gauge', 'Memory', human(over.memory_bytes), over.daemon_memory_bytes === undefined ? 'held, daemon and workers'
        : el('span', {}, 'held, ', el('span', { class: 'two', text: 'daemon ' + human(over.daemon_memory_bytes) })),
        line2(line('', 'rss', exact, true), '', 'dmem', d => 'daemon ' + exact(d)))));
  C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('server')), el('span', { text: 'Runtimes' }), el('span', { class: 'n', text: String(rts.length) }))), table(rts));
}
function runtimes() {
  crumbs([['Runtimes', '#/runtimes']]);
  const C = $('#content'); C.textContent = '';
  const q = $('#q').value.trim().toLowerCase();
  const types = [...new Set(rts.map(r => r.type))].sort();
  C.append(el('div', { class: 'filters' }, el('button', { class: filterType ? '' : 'on', text: 'All', onclick: () => { filterType = ''; runtimes(); } }),
    ...types.map(t => el('button', { class: filterType === t ? 'on' : '', text: (TYPES[t] || [t, t])[1], onclick: () => { filterType = t; runtimes(); } }))));
  C.append(table(rts.filter(r => (!filterType || r.type === filterType) && (!q || r.name.toLowerCase().includes(q) || r.type.includes(q)))));
}
$('#q').addEventListener('input', () => runtimes());
// What may be done to `r`, for its buttons and its menu alike; `full` ones are not offered in a table's row.
function actions(r) {
  const n = r.name;
  if (!me || !me.user) return [];
  const on = r.state === 'running';
  return [
    on ? { icon: 'stop', label: 'Stop', fn: async () => { if (await act(['stop', n], n + ' stopped')) poll(); } }
       : { icon: 'play', label: 'Start', pri: true, fn: async () => { if (await act(['start', n], n + ' started')) poll(); } },
    // One command and not a stop and a start: the runtime being restarted may be the entrance this page is
    // reached through, and then the stop arrives and the start never does.
    on ? { icon: 'restart', label: 'Restart', fn: async () => { if (await act(['restart', n], n + ' restarted')) poll(); } } : null,
    { icon: 'restart', label: 'Reload Lua', full: true, fn: async () => { await act(['reload-lua', n], 'Lua of ' + n + ' reloaded'); } },
    // An edge's agents and shares, known to be an edge once its configuration has been read.
    r.type === 'tunnel' && shown && shown.name === n && shown.conf && shown.conf.mode !== 'agent'
      ? { icon: 'users', label: 'Agents', full: true, fn: () => tunnelDlg(r) } : null,
    // A coordination's network, or a node's peers, once its configuration says which it is.
    r.type === 'mesh' && on && shown && shown.name === n && shown.conf
      ? { icon: 'mesh', label: shown.conf.mode === 'node' ? 'Peers' : 'Network', full: true, fn: () => meshDlg(r, shown.conf.mode === 'node') } : null,
    r.type === 'stream' && on ? { icon: 'stream', label: 'Topics', full: true, fn: () => streamDlg(r, 'topics') } : null,
    r.type === 'stream' && on ? { icon: 'users', label: 'Groups', full: true, fn: () => streamDlg(r, 'groups') } : null,
    r.type === 'stream' && on ? { icon: 'stream', label: 'ACLs', full: true, fn: () => streamText(r, ['acl', 'list'], 'Access rules of ' + r.name, 'No rule: without --acl a signed-in client reads, writes and makes topics, and only admins administer.') } : null,
    r.type === 'stream' && on ? { icon: 'stream', label: 'Routes', full: true, fn: () => streamText(r, ['routes'], 'Routes of ' + r.name, 'No --routes rule.') } : null,
    // P3: where tiered storage, the mirrors and the share groups stand, and the cluster's nodes.
    r.type === 'stream' && on ? { icon: 'stream', label: 'Tier', full: true, fn: () => streamText(r, ['tier', 'status'], 'Tiered storage of ' + r.name, 'No topic is tiered: --storage names the bucket, remote.storage.enable=true a topic.') } : null,
    r.type === 'stream' && on ? { icon: 'stream', label: 'Mirrors', full: true, fn: () => streamText(r, ['mirror', 'list'], 'Mirrors of ' + r.name, 'No mirror: --replicate names the sources, mirror add makes one.') } : null,
    r.type === 'stream' && on ? { icon: 'users', label: 'Share groups', full: true, fn: () => streamText(r, ['share-groups'], 'Share groups of ' + r.name, 'No share group.') } : null,
    r.type === 'stream' && on ? { icon: 'stream', label: 'Nodes', full: true, fn: () => streamText(r, ['nodes'], 'Nodes of ' + r.name, 'One node: --nodes makes a cluster.') } : null,
    r.type === 'storage' && on ? { icon: 'users', label: 'Drives', full: true, fn: () => drivesDlg(r) } : null,
    r.type === 'sql' && on ? { icon: 'sql', label: 'Sessions', full: true, fn: () => sqlDlg(r) } : null,
    r.type === 'dns' && on && shown && shown.name === n && shown.conf && (shown.conf.recursion || shown.conf.forward)
      ? { icon: 'dns', label: 'Resolver', full: true, fn: () => resolverDlg(r) } : null,
    { icon: 'edit', label: 'Edit', full: true, fn: () => editDlg(r) },
    { icon: 'trash', label: 'Remove', full: true, bad: true, fn: async () => {
      if (!await ask({ title: 'Remove ' + n + '?', text: 'It stops and is gone, with its configuration. Its data (a storage directory, a cache file) stays where it is.', ok: 'Remove', danger: true })) return;
      if (await act(['remove', n], n + ' removed')) { delete meta[n]; go('#/runtimes'); poll(); }
    } }
  ].filter(Boolean);
}
function controls(r, small) {
  const cls = small ? 'sm' : '';
  return actions(r).filter(x => !small || !x.full).map(x => btn(x.icon, x.label, e => { e && e.stopPropagation(); x.fn(); },
    cls + (x.pri ? ' pri' : '') + (x.bad ? ' bad' : '')));
}
// The runtime's actions at the pointer, as its page offers them, with where it is served first.
function rtMenu(r, ev) {
  ev.preventDefault();
  const h = (hosts[r.name] || [])[0];
  const acts = actions(r);
  const list = [h ? { icon: 'open', label: 'Open ' + h, fn: () => window.open('https://' + h + '/', '_blank', 'noopener') } : null,
    h && acts.length ? '-' : null, ...acts].filter(Boolean);
  if (list.length) popup({ x: ev.clientX, y: ev.clientY }, list);
}
// The column the runtimes are sorted by and its direction, by name (the running ones first) until a header is clicked.
let rtSort = (() => { try { return JSON.parse(localStorage.getItem('skl_sort')) || { k: 'name', d: 1 }; } catch (e) { return { k: 'name', d: 1 }; } })();
const typeName = r => (TYPES[r.type] || [r.type, r.type])[1];
function sorted(list) {
  const { k, d } = rtSort, byName = (a, b) => a.name.localeCompare(b.name);
  const val = r => k === 'type' ? typeName(r) : k === 'io' ? (r.in_s || 0) + (r.out_s || 0) : +r[k] || 0;
  return list.slice().sort(k === 'name' ? (a, b) => (a.state !== 'running') - (b.state !== 'running') || d * byName(a, b)
    : (a, b) => { const x = val(a), y = val(b); return d * (typeof x === 'string' ? x.localeCompare(y) : x - y) || byName(a, b); });
}
function table(list) {
  if (!list.length) return el('div', { class: 'empty' }, el('div', { class: 'big' }, ico('server')), el('h3', { text: 'No runtimes here' }), el('div', { text: 'Make one with New runtime.' }));
  const T = el('table', { class: 'rt' });
  // Every column has a width its longest value fits; the room left over is shared by those widths. A figure sorts biggest first.
  T.append(el('tr', {}, ...[['', 30], ['Runtime', 160, 'name', 1], ['Type', 96, 'type', 1], ['Port', 66, 'port', 1], ['Connections', 124, 'connections', -1],
    ['Messages', 100, 'msg_s', -1], ['In / out', 180, 'io', -1], ['CPU', 88, 'cpu_p', -1], ['Memory', 92, 'memory_bytes', -1], ['', 120]]
    .map(([t, w, k, first]) => !k ? el('th', { text: t, style: 'width:' + w + 'px' })
      : el('th', { class: 'so' + (rtSort.k === k ? ' on' : ''), style: 'width:' + w + 'px', title: 'Sort by ' + t.toLowerCase(),
          onclick: () => { rtSort = rtSort.k === k ? { k, d: -rtSort.d } : { k, d: first }; localStorage.setItem('skl_sort', JSON.stringify(rtSort)); render(false); } },
          t, rtSort.k === k ? el('span', { class: 'ar', text: rtSort.d > 0 ? '↑' : '↓' }) : null))));
  for (const r of sorted(list)) {
    const m = meta[r.name] || {};
    const note = [m.group ? '@' + m.group : '', m.owner && m.owner !== '-' ? 'of ' + m.owner : '', r.state !== 'running' ? r.state : '',
                  m.restarts ? m.restarts + ' restart' + (m.restarts === 1 ? '' : 's') : ''].filter(Boolean).join(' · ');
    const acts = [openLink(r.name, true), ...controls(r, true)].filter(Boolean);
    for (const b of acts) if (!b.title) b.title = b.textContent;
    T.append(el('tr', { onclick: () => go('#/runtime/' + encodeURIComponent(r.name)) },
      el('td', {}, el('span', { class: 'dot ' + r.state, title: r.state })),
      el('td', { title: r.name + (note ? ' · ' + note : '') }, el('div', { class: 'nm', text: r.name }), note ? el('div', { class: 'ty', text: note }) : null,
        r.state === 'failed' && why[r.name] ? el('div', { class: 'why', title: why[r.name].text, text: clean(why[r.name].text) }) : null),
      el('td', { class: 'ty2', text: typeName(r) }),
      el('td', { class: 'num', text: r.port ? String(r.port) : '—' }),
      el('td', { class: 'num', text: count(r.connections) }),
      el('td', { class: 'num', text: count(r.msg_s || 0) + '/s' }),
      el('td', { class: 'num', text: rate(r.in_s || 0) + ' · ' + rate(r.out_s || 0) }),
      el('td', { class: 'num', text: (r.cpu_p || 0).toFixed(1) + ' %' }),
      // What the runtime holds, every shard of it, a shared page by its share; the files it maps are only in the hover.
      el('td', { class: 'num', title: r.state !== 'running' ? '' : [r.mapped_bytes ? '+ ' + human(r.mapped_bytes) + ' of files mapped (the binary, data files), which the kernel drops when it needs the room' : '',
                 r.processes > 1 ? human(r.rss_bytes || 0) + ' resident over ' + r.processes + ' shards' : ''].filter(Boolean).join('\n'),
                 text: r.state === 'running' ? human(r.memory_bytes || 0) : '—' }),
      el('td', {}, el('div', { class: 'acts', style: 'justify-content:flex-end' }, ...acts))));
  }
  return el('div', { class: 'rtw' }, T);
}

// ─── one runtime ────────────────────────────────────────────────────────────
let shown = null;
async function detail(full) {
  const r = rts.find(x => x.name === view.name);
  crumbs([['Runtimes', '#/runtimes'], [view.name, null]]);
  const C = $('#content');
  if (!r) { if (full) { C.textContent = ''; C.append(el('p', { class: 'mut', text: 'No runtime ' + view.name + '.' })); } return; }
  if (full || !shown || shown.name !== r.name) {
    shown = { name: r.name, conf: null };
    C.textContent = '';
    C.append(el('div', { id: 'dHead' }), el('div', { class: 'tiles t3', id: 'dTiles' }),
      el('div', { class: 'panel' }, el('h3', {}, ico('edit'), el('span', { text: 'Configuration' })), el('div', { id: 'dConf', class: 'kv' })),
      el('div', { class: 'panel' }, el('h3', {}, ico('text'), el('span', { text: 'Log' }), el('span', { style: 'flex:1' }), btn(null, 'Open full log', () => go('#/logs/' + encodeURIComponent(r.name)), 'sm')), el('div', { class: 'log short', id: 'dLog' })),
      el('div', { class: 'panel' }, el('h3', {}, ico('info'), el('span', { text: 'Stats' })), el('div', { id: 'dStats' })));
    shown.logNext = 0;
    if (me && me.user) {
      const mine = shown;
      run('show', r.name).then(x => { if (shown === mine && !x.code) { try { shown.conf = JSON.parse(x.out); } catch (e) {} paintConf(); } });
      statsText(r.name);
    }
  }
  const t = TYPES[r.type] || [r.type, r.type];
  const H = $('#dHead'); H.textContent = '';
  H.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico(t[0])), el('span', { text: r.name }), el('span', { class: 'n' }, el('span', { class: 'dot ' + r.state }), ' ' + r.state + ' · ' + t[1] + (r.port ? ' · port ' + r.port : '')))),
    el('div', { class: 'acts', style: 'margin:-4px 0 18px' }, openLink(r.name), ...controls(r, false), rangePick()));
  const D = $('#dTiles'); D.textContent = '';
  const n = r.name, pct = v => v.toFixed(1) + ' %';
  D.append(tile('users', 'Connections', count(r.connections), count(r.connections_total) + ' since start', line(n, 'conn', count)),
    tile('send', 'Messages', count(r.msg_s || 0) + '/s', count(r.messages_total) + ' since start', line(n, 'msg', v => count(v) + '/s')),
    tile('download', 'In', rate(r.in_s || 0), human(r.bytes_in) + ' since start', line(n, 'in', rate)),
    tile('upload', 'Out', rate(r.out_s || 0), human(r.bytes_out) + ' since start', line(n, 'out', rate)),
    tile('cpu', 'CPU', pct(r.cpu_p || 0), r.processes + ' process' + (r.processes === 1 ? '' : 'es'), line(n, 'cpu', pct)),
    tile('gauge', 'Memory', human(r.memory_bytes), 'held, every shard' + (r.mapped_bytes ? ' · ' + human(r.mapped_bytes) + ' files mapped' : ''), line(n, 'rss', exact, true)));
  if (!full && shown.stamp && Date.now() - shown.stamp > 5000) statsText(r.name);
  tailInto($('#dLog'), shown, r.name, 300);
  if (r.state === 'failed' && why[r.name]) H.append(el('div', { id: 'dWhy', class: 'panel', style: 'border-color:rgba(251,88,118,.4)' }, el('h3', {}, ico('info'), el('span', { text: 'Why it failed' })), el('div', { class: 'kv' }, el('div', { class: 'k', text: new Date(why[r.name].at).toLocaleString() }), el('div', { class: 'v', text: clean(why[r.name].text) }))));
}
// A line without its clock and tag, which the view says by itself.
const clean = t => t.replace(/^\[\d\d:\d\d:\d\d\] \[[A-Z]+\] /, '');
function logLine(l, withRt) {
  const t = new Date(l.at);
  // A worker's line names its runtime, which the view says already.
  const text = l.rt ? clean(l.text).replace(/^\w+ '[^']*'( shard \d+)?: /, '') : clean(l.text);
  return el('div', { class: l.lv }, el('span', { class: 'dim', text: t.toLocaleTimeString() + ' ' }), withRt && l.rt ? el('span', { class: 'rt', text: l.rt }) : null, el('span', { text }));
}
// New lines into `box`, from where `st.logNext` says; kept to `keep`, following the bottom unless scrolled away.
// What strangers on the internet cause on any open port: failed TLS handshakes, connections that never finished
// one, and request heads that stopped arriving.
const NOISE = /inbound handshakes? failed in the last|did not finish a TLS handshake within|answered 408 to \d+ connection/;
async function tailInto(box, st, runtime, keep, level, text, quiet) {
  if (!box || st.logBusy) return;
  st.logBusy = true;
  const gen = st.gen || 0;
  try {
    const d = await (await must(await api('GET', '/api/logs?since=' + (st.logNext || 0) + '&max=' + (st.logNext ? 500 : keep) + (runtime ? '&runtime=' + encodeURIComponent(runtime) : '') + (level ? '&level=' + level : '')))).json();
    // A filter changed meanwhile, so these lines are of the old one.
    if ((st.gen || 0) !== gen) { st.logBusy = false; return; }
    st.logNext = d.next;
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    const q = (text || '').toLowerCase();
    for (const l of d.lines) if ((!q || l.text.toLowerCase().includes(q)) && !(quiet && NOISE.test(l.text))) box.append(logLine(l, !runtime));
    while (box.childElementCount > keep) box.firstElementChild.remove();
    if (!box.childElementCount) box.append(el('div', { class: 'dim', text: 'Nothing logged yet.' }));
    else if (box.firstElementChild.classList.contains('dim') && box.firstElementChild.textContent === 'Nothing logged yet.' && box.childElementCount > 1) box.firstElementChild.remove();
    if (atBottom) box.scrollTop = box.scrollHeight;
  } catch (e) {}
  st.logBusy = false;
}

// ─── domains ────────────────────────────────────────────────────────────────
const daysOf = s => Math.floor(s / 86400);
// One alert: what, why, since when -- or, in the history, when it was raised or cleared -- and its runtime's page a
// click away.
function alertRow(a, ev) {
  const R = el('div', { class: 'al ' + (ev && !ev.raised ? 'clear' : a.level) }, ico(ev && !ev.raised ? 'check' : 'bell'),
    el('div', { style: 'min-width:0' }, el('b', { text: a.title + (ev ? ev.raised ? ' — raised' : ' — cleared' : '') }), a.detail && !(ev && !ev.raised) ? el('div', { class: 'd', text: clean(a.detail) }) : null),
    el('span', { class: 'w', text: ev ? new Date(ev.at * 1000).toLocaleString() : 'since ' + ago(Date.now() / 1000 - a.since) }));
  if (a.runtime && rts.some(r => r.name === a.runtime)) { R.style.cursor = 'pointer'; R.onclick = () => go('#/runtime/' + encodeURIComponent(a.runtime)); }
  return R;
}
function alertsView() {
  crumbs([['Alerts', null]]);
  const C = $('#content'); C.textContent = '';
  const test = async () => {
    try {
      const r = await api('POST', '/api/alerts/test', {});
      if (r.ok) toast('Sent: look for it where the hook posts.', 'check'); else toast(await r.text(), 'bad');
    } catch (e) { fail(e); }
  };
  C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('bell')), el('span', { text: 'Alerts' }), el('span', { class: 'n', text: String(alerts.active.length) })),
    alerts.active.length ? el('div', {}, ...alerts.active.map(a => alertRow(a))) : el('p', { class: 'mut', text: 'Nothing is wrong.' })));
  C.append(el('div', { class: 'panel' }, el('h3', {}, ico('info'), el('span', { text: 'What is watched' })),
    el('div', { class: 'kv prose' },
      el('div', { class: 'k', text: 'Runtimes' }), el('div', { class: 'v', text: 'one that failed, and one started again three times within the hour' }),
      el('div', { class: 'k', text: 'Certificates' }), el('div', { class: 'v', text: 'one that ends within two weeks, critical within three days' }),
      el('div', { class: 'k', text: 'Space' }), el('div', { class: 'v', text: 'a storage runtime’s disk, the state directory’s and the host’s memory at 90 %, critical at 95 %' }),
      el('div', { class: 'k', text: 'Limits' }), el('div', { class: 'v', text: 'a storage runtime at 90 % of --max-bytes, a cache that refuses writes at 90 % of its --maxmemory' }),
      el('div', { class: 'k', text: 'Git' }), el('div', { class: 'v', text: 'a repository whose last pull failed' }),
      el('div', { class: 'k', text: 'Webhook' }), el('div', { class: 'v' }, alerts.webhook ? 'set: each alert raised and cleared is posted to it' : 'none: set daemon.alert_webhook to a Discord, Slack, Telegram or any JSON hook',
        alerts.webhook && me && me.user ? el('div', { style: 'margin-top:8px' }, btn('send', 'Send a test', test, 'sm')) : null))));
  if (alerts.recent.length) C.append(el('section', { class: 'sec', style: 'margin-top:22px' }, el('h2', {}, el('span', { class: 'hb' }, ico('text')), el('span', { text: 'Recently' })),
    ...alerts.recent.slice(0, 30).map(e => alertRow(e.alert, e))));
}
// ─── the fleet ──────────────────────────────────────────────────────────────
// The fleet as the node serving this page has applied its log. In build mode a plan of the cluster commands the CLI
// sends: `cluster plan` checks it on the daemon, and it is applied as those commands, one after the other.
const FB = { mode: 'view', tab: 'topo', sel: null, plan: [], check: null, checking: 0, data: null };
try { FB.mode = localStorage.getItem('skl_fleet_mode') === 'build' ? 'build' : 'view'; } catch (e) {}
const FB_COL = ['#67e8f9', '#60a5fa', '#f472b6', '#34d399', '#fb923c', '#a78bfa', '#c084fc', '#fbbf24', '#f87171', '#4ade80', '#38bdf8', '#e879f9'];
const fbCol = n => FB_COL[[...n].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7) % FB_COL.length];
const fbMem = b => b >= 1073741824 ? (b / 1073741824).toFixed(b % 1073741824 ? 1 : 0) + 'G' : Math.round(b / 1048576) + 'M';
const fbCores = m => (m / 1000).toFixed(m % 1000 ? (m % 100 ? 2 : 1) : 0);
// A word as the daemon's cluster verbs take it (quote_arg), and as a shell takes it in a script.
const fbQa = w => String(w).replace(/[%\x00-\x20\x7f]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'));
const fbSh = w => /^[A-Za-z0-9_@%+=:,.\/{}-]+$/.test(w) ? w : "'" + String(w).replace(/'/g, "'\\''") + "'";
const fbLine = words => 'socketley cluster ' + words.map(fbSh).join(' ');
// A line of flags as a shell splits it: quotes keep a space inside a word.
function fbWords(line) {
  const out = []; let cur = null, q = null;
  for (const ch of line) {
    if (q) { if (ch === q) q = null; else cur += ch; }
    else if (ch === '"' || ch === "'") { q = ch; cur = cur || ''; }
    else if (/\s/.test(ch)) { if (cur !== null) { out.push(cur); cur = null; } }
    else cur = (cur || '') + ch;
  }
  if (cur !== null) out.push(cur);
  return out;
}
const fbLabel = n => String(n).replace(/[^A-Za-z0-9_.-]/g, '_');
// What --replicas says of a runtime, as cluster create takes it.
const fbCount = r => r.every ? 'all' : r.range ? r.range[0] + '..' + r.range[1] : String(r.replicas);
// The words of cluster create for a runtime as it is, its secrets as *** (which an edit keeps as they were).
function fbSpec(r) {
  const w = [...r.args, '--replicas', fbCount(r)];
  if (r.on.length) w.push('--on', r.on.join(','));
  if (r.spread) w.push('--spread', 'zone');
  if (r.near) w.push('--near', r.near);
  return w;
}
// What one runtime's flags connect it to: another runtime of the fleet named in a value, and --near.
function fbEdges(f) {
  const names = new Set(f.runtimes.map(r => r.name)), out = [], seen = new Set();
  const add = (a, b, label, kind) => { const k = a + '|' + b + '|' + label; if (a !== b && names.has(b) && !seen.has(k)) { seen.add(k); out.push([a, b, label, kind]); } };
  for (const r of f.runtimes) {
    const a = r.args;
    for (let i = 0; i < a.length; i++) {
      if (!a[i].startsWith('-')) continue;
      const eq = a[i].indexOf('=');
      const flag = eq > 0 ? a[i].slice(0, eq) : a[i];
      const val = eq > 0 ? a[i].slice(eq + 1) : (i + 1 < a.length && !a[i + 1].startsWith('-') ? a[i + 1] : '');
      for (let v of val.split(',')) {
        v = v.trim();
        const at = v.startsWith('@');
        const target = (at ? v.slice(1) : v).split('/')[0];
        if (!target || (!at && !names.has(target))) continue;
        const kind = flag === '--backend' || at ? 'traffic' : flag === '--idp' ? 'auth' : flag === '--storage' ? 'off' : 'uses';
        add(r.name, target, at ? '@' + target : flag, kind);
      }
    }
    if (r.near) add(r.name, r.near, '--near', 'near');
  }
  return out;
}
// A button that may be off, as the plan's are while there is nothing to check or apply.
const fbBtn = (n, label, fn, cls, off) => { const b = btn(n, label, fn, cls); b.disabled = !!off; return b; };
const FB_ECOL = { traffic: '#67e8f9', auth: '#fdba74', off: '#c084fc', uses: '#93c5fd', near: '#9ca3af' };

async function fleet() {
  crumbs([['Fleet', '#/fleet']]);
  const C = $('#content');
  let f;
  try { f = await (await must(await api('GET', '/api/fleet'))).json(); } catch (e) { C.textContent = ''; C.append(el('p', { class: 'mut', text: e.message })); return; }
  if (view.at !== 'fleet') return;
  FB.data = f;
  fbPaint();
  clearTimeout(fleet.t);
  fleet.t = setTimeout(() => { if (view.at === 'fleet') fleet(); }, 3000);
}

function fbPaint() {
  const f = FB.data, C = $('#content');
  if (!f) return;
  const keep = $('#scroll') ? $('#scroll').scrollTop : 0;
  C.textContent = '';
  if (!f.enabled) { C.append(el('p', { class: 'mut', text: 'This daemon is no node of a fleet: start it with --raft-listen and --raft-init, or --raft-join on the others.' })); return; }
  const may = !!(me && me.user);
  const build = may && FB.mode === 'build';
  if (FB.sel && !f.runtimes.some(r => r.name === FB.sel)) FB.sel = null;
  const up = f.nodes.filter(n => n.state === 'up').length, leading = f.role === 'leader';
  const replicas = f.runtimes.reduce((a, r) => a + r.nodes.length, 0);
  C.append(el('div', { class: 'fb-head' },
    el('div', { class: 'chips' },
      el('span', {}, el('b', { text: String(f.nodes.length) }), document.createTextNode(f.nodes.length === 1 ? ' node' : ' nodes'),
        document.createTextNode(leading ? (up === f.nodes.length ? ' · all up' : ' · ' + (f.nodes.length - up) + ' down') : '')),
      el('span', {}, document.createTextNode('leader '), el('b', { text: f.leader || 'none' })),
      el('span', {}, el('b', { text: String(f.runtimes.length) }), document.createTextNode(' runtimes · '), el('b', { text: String(replicas) }), document.createTextNode(' replicas'))),
    el('span', { class: 'fb-sp' }),
    may ? el('div', { class: 'fb-seg' },
      el('button', { class: build ? '' : 'on', onclick: () => fbMode('view') }, ico('eye'), el('span', { text: 'View' })),
      el('button', { class: build ? 'on' : '', onclick: () => fbMode('build') }, ico('edit'), el('span', { text: 'Build' }))) : null));
  const tab = (k, icon, label, n) => el('button', { class: FB.tab === k ? 'on' : '', onclick: () => { FB.tab = k; fbPaint(); } }, ico(icon), el('span', { text: label }), n != null ? el('span', { class: 'n', text: String(n) }) : null);
  C.append(el('div', { class: 'fb-tabs' }, tab('topo', 'grid', 'Topology'), tab('nodes', 'server', 'Nodes', f.nodes.length), tab('events', 'text', 'Events', f.events.length)));
  if (FB.tab === 'nodes') fbNodes(C, f, may);
  else if (FB.tab === 'events') fbEvents(C, f);
  else fbTopo(C, f, build);
  if ($('#scroll')) $('#scroll').scrollTop = keep;
}
function fbMode(m) {
  FB.mode = m;
  try { localStorage.setItem('skl_fleet_mode', m); } catch (e) {}
  fbPaint();
}

// Where each planned item would put its runtime, by name, from the last check.
function fbPlanned() {
  const by = {};
  if (FB.check && FB.check.runtimes) for (const r of FB.check.runtimes) by[r.name] = r;
  return by;
}

function fbTopo(C, f, build) {
  const planned = build ? fbPlanned() : {};
  const left = el('div', { class: 'fb-cvwrap' });
  if (build && schema) left.append(el('div', { class: 'fb-pal' }, el('span', { class: 'lab', text: 'Add' }),
    ...schema.types.map(t => el('button', { title: (TYPES[t] || [])[2] || t, onclick: () => fbForm({ type: t }) }, ico(t), el('span', { text: t })))));
  // Runtimes a plan creates are drawn too, dashed, from the check's answer.
  const rows = f.runtimes.map(r => ({ r, fresh: false }));
  if (build) for (const it of FB.plan) if (it.words[0] === 'create' && !f.runtimes.some(r => r.name === it.words[2]))
    rows.push({ r: { name: it.words[2], type: it.words[1], class: 'planned', args: [], nodes: [], on: [], replicas: 0 }, fresh: true });
  const edges = fbEdges(f);
  const svc = el('div', { class: 'fb-svc' }, ...rows.map(x => fbCard(x.r, x.fresh, planned[x.r.name])));
  const svg = document.createElementNS(SVGNS, 'svg'); svg.setAttribute('class', 'fb-svg');
  const leg = (kind, label, dash) => el('span', {}, el('i', { style: 'border-top:2px ' + (dash || 'solid') + ' ' + FB_ECOL[kind] }), el('span', { text: label }));
  left.append(el('div', { class: 'fb-cv' },
    el('h3', {}, el('span', { text: 'Runtimes and what their flags connect' }), el('span', { class: 'leg' },
      leg('traffic', 'traffic'), leg('auth', 'sign-in'), leg('off', 'offload', 'dashed'), leg('uses', 'uses'), leg('near', 'near', 'dotted'))),
    rows.length ? el('div', { class: 'fb-svcwrap' }, svc, svg)
      : el('p', { class: 'mut', text: build ? 'No fleet runtime yet: pick a type above.' : 'No fleet runtime yet: socketley cluster create <type> <name> ... --replicas N' }),
    edges.length || !rows.length ? null : el('div', { class: 'fb-hint', text: 'Only what a flag names is drawn: a script that reaches a cache is not.' })));
  const lanes = el('div', { class: 'fb-lanes' }, ...f.nodes.map(n => fbLane(n, f, planned)));
  if (build) lanes.append(el('div', { class: 'fb-lane ghost', onclick: () => fbJoin(f) }, ico('plus'), el('div', { text: 'Add a machine' }),
    el('div', { style: 'font:11px var(--mono);color:var(--dim)', text: 'shows the command it runs' })));
  left.append(el('div', { class: 'fb-cv' }, el('h3', {}, el('span', { text: 'Where the replicas run' }), el('span', { class: 'leg' },
      el('span', {}, el('span', { class: 'star', style: 'color:#fde047;display:inline-flex' }, ico('spark')), el('span', { text: 'primary' })),
      el('span', {}, el('span', { style: 'color:#fb923c;display:inline-flex' }, ico('fire')), el('span', { text: 'at its limit' })),
      build ? el('span', {}, el('span', { class: 'fb-mini new', text: 'planned' }), el('span', { text: 'after the plan' })) : null)), lanes));
  if (build) left.append(fbPlan(f));
  C.append(el('div', { class: 'fb-grid' }, left, fbInspector(f, build)));
  requestAnimationFrame(() => fbDraw(edges));
}

function fbCard(r, fresh, pl) {
  const dots = fresh ? (pl ? pl.after : []).map(() => el('i', { class: 'pl' })) : r.nodes.map(x => el('i', { class: x.ready ? '' : 'cu' }));
  const tight = (r.tight || []).length;
  const scaled = pl && !fresh && !pl.removed && pl.after.length !== pl.before.length ? pl.before.length + ' → ' + pl.after.length : '';
  return el('button', { class: 'fb-rt' + (fresh ? ' new' : '') + (FB.sel === r.name ? ' sel' : ''), style: '--c:' + fbCol(r.name), 'data-k': r.name,
      onclick: () => { if (!fresh) { FB.sel = FB.sel === r.name ? null : r.name; fbPaint(); } }, onmouseenter: () => fbFocus(r.name), onmouseleave: () => fbFocus(null) },
    el('div', { class: 'top' }, el('div', { class: 'ic' }, ico(r.type)), el('div', {}, el('b', { text: r.name }), el('div', { class: 'ty', text: r.type + ' · ' + r['class'] }))),
    el('div', { class: 'bot' }, el('span', { class: 'fb-dots' }, ...dots),
      fresh ? el('span', { class: 'fb-mini new', text: 'new' })
        : el('span', { class: 'fb-mini', text: r.every ? 'on every node' : r.replicas + (r.range ? ' (' + r.range[0] + '–' + r.range[1] + ')' : '') + (r.replicas === 1 ? ' replica' : ' replicas') }),
      scaled ? el('span', { class: 'fb-mini new', text: scaled }) : null,
      pl && pl.removed ? el('span', { class: 'fb-mini warn', text: 'removed' }) : null,
      pl && pl.edited ? el('span', { class: 'fb-mini new', text: 'new flags' }) : null,
      (r.stale || []).length ? el('span', { class: 'fb-mini warn', title: 'Replicas still on the flags before the last edit', text: 'old flags on ' + r.stale.length }) : null,
      tight ? el('span', { class: 'fb-mini hot', title: 'Runs at its --memory or --cpu on ' + r.tight.join(', ') }, ico('fire'), el('span', { text: 'tight' })) : null,
      r.note ? el('span', { class: 'fb-mini warn', title: r.note, text: 'unplaced' }) : null));
}

function fbLane(n, f, planned) {
  const mine = f.runtimes.filter(r => r.nodes.some(x => x.name === n.name));
  const reps = mine.map(r => {
    const x = r.nodes.find(y => y.name === n.name), pl = planned[r.name];
    const goes = pl && !pl.after.includes(n.name), leaves = pl && pl.leaving.includes(n.name);
    return el('button', { class: 'fb-rep' + (goes ? ' gone' : ''), style: '--c:' + fbCol(r.name), 'data-k': r.name, onclick: () => { FB.sel = r.name; fbPaint(); } },
      el('i', { class: 'd' }), el('span', { text: r.name }),
      el('span', { class: 'x' },
        r.primary === n.name ? el('span', { class: 'star', title: 'primary' }, ico('spark')) : null,
        (r.tight || []).includes(n.name) ? el('span', { class: 'fl', title: 'runs at its --memory or --cpu' }, ico('fire')) : null,
        (r.stale || []).includes(n.name) ? el('span', { class: 'fb-mini warn', title: 'still on the flags before the last edit', text: 'old flags' }) : null,
        !x.ready ? el('span', { class: 'fb-mini', text: 'starting' }) : null,
        leaves ? el('span', { class: 'fb-mini warn', text: 'leaves' }) : null));
  });
  // What the plan adds here, from the check.
  for (const [name, pl] of Object.entries(planned))
    if (pl.after.includes(n.name) && !pl.before.includes(n.name))
      reps.push(el('div', { class: 'fb-rep new', style: '--c:' + fbCol(name), 'data-k': name }, el('i', { class: 'd' }), el('span', { text: name }),
        el('span', { class: 'x' }, el('span', { class: 'fb-mini new', text: 'planned' }))));
  const meter = (lab, pl, giv, used, fmt) => {
    const p = giv ? Math.min(100, pl * 100 / giv) : 0, u = giv ? Math.min(100, used * 100 / giv) : 0;
    return el('div', { class: 'fb-meter', title: 'planned ' + fmt(pl) + (giv ? ' of ' + fmt(giv) + ' given' : '') + (used ? ', uses ' + fmt(used) : '') },
      el('span', { text: lab }),
      el('div', { class: 'tr' }, el('i', { class: p > 90 ? 'hot' : '', style: 'width:' + p.toFixed(1) + '%' }), used ? el('u', { style: 'left:' + u.toFixed(1) + '%' }) : null),
      el('span', { class: 'v', text: fmt(pl) + '/' + (giv ? fmt(giv) : '?') }));
  };
  const st = n.state === 'up' ? 'up' : n.state === 'down' ? 'down' : '';
  return el('div', { class: 'fb-lane' + (st === 'down' ? ' down' : '') },
    el('div', { class: 'lh' }, ico('server'), el('b', { text: n.name, title: n.addr || n.name }), el('span', { class: 'st ' + st, title: n.state + (n.heard_ms != null ? ', heard ' + n.heard_ms + ' ms ago' : '') })),
    el('div', { class: 'tags' }, n.leader ? el('span', { class: 'fb-mini new', text: 'leader' }) : null, n.zone ? el('span', { class: 'fb-mini', text: 'zone ' + n.zone }) : null,
      n.self ? el('span', { class: 'fb-mini', text: 'this page' }) : null, n.version ? el('span', { class: 'fb-mini', text: n.version }) : null,
      n.drain ? el('span', { class: 'fb-mini warn', text: n.replicas ? 'draining' : 'drained' }) : null),
    meter('RAM', n.planned_ram, n.ram, n.used_ram, fbMem), meter('CPU', n.planned_cpu, n.cpu, n.used_cpu, fbCores),
    el('div', { class: 'fb-reps' }, ...(reps.length ? reps : [el('div', { class: 'mut', style: 'font-size:12px', text: 'no replica' })])));
}

function fbDraw(edges) {
  const host = $('.fb-svcwrap'), svg = $('.fb-svg');
  if (!host || !svg) return;
  const hb = host.getBoundingClientRect();
  svg.textContent = '';
  const defs = document.createElementNS(SVGNS, 'defs');
  for (const [k, c] of Object.entries(FB_ECOL)) {
    const m = document.createElementNS(SVGNS, 'marker');
    for (const [a, v] of [['id', 'fbar-' + k], ['viewBox', '0 0 10 10'], ['refX', '8'], ['refY', '5'], ['markerWidth', '7'], ['markerHeight', '7'], ['orient', 'auto-start-reverse']]) m.setAttribute(a, v);
    const p = document.createElementNS(SVGNS, 'path'); p.setAttribute('d', 'M0,0 L10,5 L0,10 z'); p.setAttribute('fill', c);
    m.append(p); defs.append(m);
  }
  svg.append(defs);
  for (const [a, b, lab, kind] of edges) {
    const ea = host.querySelector('[data-k="' + CSS.escape(a) + '"]'), eb = host.querySelector('[data-k="' + CSS.escape(b) + '"]');
    if (!ea || !eb) continue;
    const A = ea.getBoundingClientRect(), B = eb.getBoundingClientRect();
    const flat = Math.abs(A.top - B.top) < 4, back = A.left > B.left, up = A.top > B.top;
    let x1, y1, x2, y2;
    if (flat) { x1 = (back ? A.left : A.right) - hb.left; y1 = A.top + A.height / 2 - hb.top; x2 = (back ? B.right + 6 : B.left - 6) - hb.left; y2 = B.top + B.height / 2 - hb.top; }
    else { x1 = A.left + A.width / 2 - hb.left; y1 = (up ? A.top : A.bottom) - hb.top; x2 = B.left + B.width / 2 - hb.left; y2 = (up ? B.bottom + 6 : B.top - 6) - hb.top; }
    const p = document.createElementNS(SVGNS, 'path');
    p.setAttribute('d', flat ? `M${x1},${y1} L${x2},${y2}` : `M${x1},${y1} C${x1},${(y1 + y2) / 2} ${x2},${(y1 + y2) / 2} ${x2},${y2}`);
    p.setAttribute('fill', 'none'); p.setAttribute('stroke', FB_ECOL[kind]); p.setAttribute('stroke-width', kind === 'near' ? '1.5' : '2');
    if (kind === 'near') p.setAttribute('stroke-dasharray', '2 5');
    if (kind === 'off') p.setAttribute('stroke-dasharray', '9 5');
    p.setAttribute('marker-end', 'url(#fbar-' + kind + ')');
    svg.append(p);
    const t = document.createElementNS(SVGNS, 'text');
    t.setAttribute('x', flat ? (x1 + x2) / 2 : x1 + 8); t.setAttribute('y', flat ? y1 - 7 : (y1 + y2) / 2 + 4);
    t.setAttribute('text-anchor', flat ? 'middle' : 'start'); t.setAttribute('class', 'fb-elab'); t.textContent = lab;
    svg.append(t);
  }
}
window.addEventListener('resize', () => { if (view.at === 'fleet' && FB.data && FB.tab === 'topo') requestAnimationFrame(() => fbDraw(fbEdges(FB.data))); });

function fbFocus(k) {
  const w = $('.fb-cvwrap');
  if (!w) return;
  w.classList.toggle('focus', !!k);
  for (const x of w.querySelectorAll('[data-k]')) x.classList.toggle('hl', x.dataset.k === k);
}

function fbInspector(f, build) {
  const r = f.runtimes.find(x => x.name === FB.sel);
  if (!r) return el('aside', { class: 'fb-ins' }, el('div', { class: 'fb-sec' }, el('h4', { text: 'Runtime' }),
    el('p', { class: 'mut', style: 'font-size:13px;margin:0', text: f.runtimes.length ? 'Pick a runtime to see its flags, where it may run and what it is doing.' : 'Nothing to show yet.' }),
    build ? el('div', { class: 'fb-hint', text: 'Every change goes into the plan first; the plan is checked by the leader’s own placement and applied as the commands it lists.' }) : null));
  const ready = r.nodes.filter(x => x.ready).length;
  const I = el('aside', { class: 'fb-ins', style: '--c:' + fbCol(r.name) });
  I.append(el('div', { class: 'ih' },
    el('div', { class: 'top' }, el('div', { class: 'ic' }, ico(r.type)), el('div', { style: 'min-width:0' }, el('b', { text: r.name }), el('div', { class: 'mut', style: 'font-size:12.5px', text: r.type + ' · ' + r['class'] })),
      el('span', { style: 'flex:1' }), ibtn('close', 'Close', () => { FB.sel = null; fbPaint(); })),
    el('div', { class: 'tags' }, el('span', { class: 'fb-mini', text: ready + ' of ' + r.nodes.length + ' ready' }), el('span', { class: 'fb-mini', text: fbMem(r.ram) + ' · ' + fbCores(r.cpu) + ' CPU each' }),
      r.primary ? el('span', { class: 'fb-mini' }, ico('spark'), el('span', { text: 'primary ' + r.primary })) : null)));
  const count = r.every ? 'one on every node' : String(r.replicas);
  const rep = el('div', { class: 'fb-sec' }, el('h4', {}, el('span', { text: 'Replicas' }), el('span', { class: 'flag', text: '--replicas ' + fbCount(r) })));
  if (build && !r.every) {
    const cur = fbPending(r.name, 'scale');
    const n = cur ? +cur.words[2] : r.replicas;
    const lo = r.range ? r.range[0] : 1, hi = r.range ? r.range[1] : 64;
    const set = v => { v = Math.max(lo, Math.min(hi, v)); fbDrop(r.name, 'scale'); if (v !== r.replicas) fbAdd({ words: ['scale', r.name, String(v)] }); else fbChanged(); };
    rep.append(el('div', { class: 'fb-row' }, el('span', { class: 'k', text: 'Count' }),
      el('span', { class: 'fb-step' }, el('button', { text: '−', onclick: () => set(n - 1) }), el('span', { text: String(n) }), el('button', { text: '+', onclick: () => set(n + 1) })),
      r.range ? el('span', { class: 'mut', style: 'font-size:12px', text: 'the leader scales it within ' + r.range[0] + '–' + r.range[1] }) : null));
  }
  else rep.append(el('div', { class: 'fb-row' }, el('span', { class: 'k', text: 'Count' }), el('span', { text: count + (r.range ? ', scaled by the leader within ' + r.range[0] + '–' + r.range[1] : '') })));
  rep.append(el('div', { class: 'fb-row' }, el('span', { class: 'k', text: 'Running on' }),
    el('span', {}, ...(r.nodes.length ? r.nodes.map(x => el('span', { class: 'chip' + (x.ready ? ' ready' : ''), text: x.name + (r.primary === x.name ? ' ★' : '') + (x.ready ? '' : ' …') })) : [el('span', { class: 'mut', text: 'nowhere yet' })]))));
  if (r.note) rep.append(el('div', { class: 'fb-warn' }, ico('info'), el('span', { text: r.note })));
  if ((r.stale || []).length) rep.append(el('div', { class: 'fb-warn' }, ico('sync'), el('span', { text: 'Still on the flags before the last edit: ' + r.stale.join(', ') + '. Each is made again with the new ones once the one before is ready.' })));
  I.append(rep);
  I.append(el('div', { class: 'fb-sec' }, el('h4', { text: 'Placement' }),
    el('div', { class: 'fb-row' }, el('span', { class: 'k', text: 'Nodes' }), el('span', { class: 'mono', text: r.on.length ? r.on.join(', ') : 'any' })),
    el('div', { class: 'fb-row' }, el('span', { class: 'k', text: 'Over zones' }), el('span', { text: r.spread ? 'yes, --spread zone' : 'no' })),
    el('div', { class: 'fb-row' }, el('span', { class: 'k', text: 'Near' }), el('span', { class: 'mono', text: r.near || '—' })),
    el('div', { class: 'fb-hint', text: r['class'] === 'bound' ? 'Bound to the machine it runs on: it is never moved, only made on the nodes it may run on.'
      : r['class'] === 'data cluster' ? 'A new replica joins its own data cluster and catches up before it counts as ready.' : 'Stateless: a replica starts anywhere it fits.' })));
  const cmd = 'socketley cluster create ' + r.type + ' ' + r.name + ' ' + fbSpec(r).map(fbSh).join(' ');
  const sec = el('div', { class: 'fb-sec' }, el('h4', {}, el('span', { text: 'Command' }), el('span', { class: 'flag', text: 'secrets as ***' })), el('div', { class: 'fb-cmd', text: cmd }));
  const acts = el('div', { class: 'fb-acts' });
  if (r.type === 'stream' && r.nodes.some(x => x.name === f.self) && (r.args.includes('--storage') || r.args.some(a => a.startsWith('--storage='))))
    acts.append(btn('storage', 'Tiered storage', () => streamText(r, ['tier', 'status'], 'Tiered storage of ' + r.name, 'Nothing has been offloaded yet.'), 'sm'));
  if (build) {
    acts.append(btn('edit', 'Edit', () => fbForm({ edit: r }), 'sm'));
    acts.append(btn('trash', 'Remove', () => { fbDrop(r.name); fbAdd({ words: ['remove', r.name] }); }, 'sm'));
  }
  if (acts.childNodes.length) sec.append(acts);
  I.append(sec);
  return I;
}

// ─── the plan ───
const fbPending = (name, verb) => FB.plan.find(it => it.words[0] === verb && (verb === 'create' ? it.words[2] : it.words[1]) === name);
function fbNameOf(it) { return it.words[0] === 'create' ? it.words[2] : it.words[0] === 'rebalance' ? '' : it.words[1]; }
function fbDrop(name, verb) { FB.plan = FB.plan.filter(it => !(fbNameOf(it) === name && (!verb || it.words[0] === verb))); }
function fbAdd(it) { FB.plan.push(it); fbChanged(); }
function fbChanged() { FB.check = null; fbPaint(); fbCheck(); }
async function fbCheck() {
  const mine = ++FB.checking;
  if (!FB.plan.length) { FB.check = null; return; }
  const words = ['cluster-plan', '--json'];
  FB.plan.forEach((it, i) => { if (i) words.push(';'); words.push(...it.words.map(fbQa)); });
  try {
    const x = await run(...words);
    if (mine !== FB.checking) return;
    try { FB.check = JSON.parse(x.out); FB.check.at = Date.now(); } catch (e) { FB.check = { error: (x.out || 'The check failed').trim() }; }
  } catch (e) { if (mine === FB.checking) FB.check = { error: e.message }; }
  if (view.at === 'fleet') fbPaint();
}
function fbPlan(f) {
  const P = el('section', { class: 'fb-plan' });
  const c = FB.check, steps = c && c.steps ? c.steps : [], by = fbPlanned();
  const refused = steps.filter(s => !s.ok).length;
  P.append(el('div', { class: 'ph' }, ico('list'), el('b', { text: 'Plan' }),
    el('span', { class: 'n', text: FB.plan.length + (FB.plan.length === 1 ? ' change' : ' changes') + (refused ? ' · ' + refused + ' refused' : '') }), el('span', { style: 'flex:1' }),
    el('span', { class: 'mut', style: 'font-size:12px', text: !FB.plan.length ? '' : !c ? 'checking…' : c.error ? c.error : 'checked by the ' + (c.judged_by === 'leader' ? 'leader' : 'follower serving this page') })));
  if (!FB.plan.length) P.append(el('div', { class: 'mut', style: 'font-size:13px;padding:6px 0', text: 'Nothing planned. Add a runtime from the types above, or pick one and change it.' }));
  const ops = { create: ['+', 'add'], edit: ['~', 'chg'], scale: ['↕', 'chg'], remove: ['−', 'del'], rebalance: ['⇄', 'chg'], drain: ['↓', 'chg'], undrain: ['↑', 'chg'] };
  FB.plan.forEach((it, i) => {
    const s = steps[i], name = fbNameOf(it), pl = by[name];
    const [op, cls] = ops[it.words[0]] || ['?', 'chg'];
    const title = it.words[0] === 'create' ? ['Create ', el('b', { text: name }), ', a ' + it.words[1]]
      : it.words[0] === 'edit' ? ['New flags for ', el('b', { text: name })]
      : it.words[0] === 'scale' ? [el('b', { text: name }), ' to ' + it.words[2] + ' replicas']
      : it.words[0] === 'remove' ? ['Remove ', el('b', { text: name }), ' from every node']
      : it.words[0] === 'rebalance' ? ['Even the fleet out'] : [it.words[0] + ' ', el('b', { text: name })];
    let sub = '';
    if (s && !s.ok) sub = s.why;
    else if (pl && !pl.removed) sub = (pl.after.length ? 'placed on ' + pl.after.join(', ') : 'placed nowhere') + (pl.leaving.length ? '; leaves ' + pl.leaving.join(', ') + ' once replaced' : '') + (pl.why ? '. ' + pl.why : '');
    if (it.words[0] === 'edit' && s && s.ok) sub += (sub ? '. ' : '') + 'Its replicas are made again with the new flags one at a time, each once the one before is ready.';
    const ok = s ? s.ok && !(pl && pl.why) : null;
    P.append(el('div', { class: 'fb-pi' }, el('span', { class: 'op ' + cls, text: op }),
      el('div', {}, el('div', { class: 't' }, ...title), sub ? el('div', { class: 's', text: sub }) : null, el('code', { text: fbLine(it.words) })),
      el('div', { style: 'display:flex;flex-direction:column;align-items:flex-end;gap:6px' },
        ok == null ? el('span', { class: 'r', text: '…' }) : el('span', { class: 'r ' + (ok ? 'ok' : 'no') }, ico(ok ? 'check' : 'info'), el('span', { text: ok ? 'fits' : s && !s.ok ? 'refused' : 'short' })),
        ibtn('close', 'Take out of the plan', () => { FB.plan.splice(i, 1); fbChanged(); }))));
  });
  const script = () => FB.plan.map(it => fbLine(it.words)).join('\n') + '\n';
  P.append(el('div', { class: 'fb-pf' },
    fbBtn('copy', 'Copy as script', async () => { try { await navigator.clipboard.writeText(script()); toast('Copied: ' + FB.plan.length + ' commands'); } catch (e) { modal('The plan as a script', [el('pre', { class: 'fb-cmd', text: script() })]); } }, '', !FB.plan.length),
    fbBtn('eye', 'Check again', () => { FB.check = null; fbPaint(); fbCheck(); }, '', !FB.plan.length),
    fbBtn('sync', 'Rebalance', () => { fbDrop('', 'rebalance'); fbAdd({ words: ['rebalance'] }); }),
    el('span', { style: 'flex:1' }),
    FB.plan.length ? fbBtn('trash', 'Clear', () => { FB.plan = []; fbChanged(); }, 'sm') : null,
    fbBtn('play', 'Apply plan', fbApply, 'pri', !(FB.plan.length && c && !c.error && !refused))));
  return P;
}
async function fbApply() {
  if (!FB.plan.length) return;
  if (!await ask({ title: 'Apply ' + FB.plan.length + (FB.plan.length === 1 ? ' change?' : ' changes?'), text: 'Each runs as the command shown, through the leader, in this order; the first that is refused stops the rest.', ok: 'Apply' })) return;
  while (FB.plan.length) {
    const it = FB.plan[0], w = it.words;
    const args = w[0] === 'create' || w[0] === 'edit' ? ['cluster-' + w[0], ...w.slice(1).map(fbQa)] : w[0] === 'rebalance' ? ['cluster-rebalance'] : ['cluster-' + w[0], ...w.slice(1)];
    let x;
    try { x = await run(...args); } catch (e) { fail(e); break; }
    if (x.code) { toast(fbLine(w) + ': ' + (x.out || 'refused').trim().split('\n')[0], 'bad', 9000); break; }
    FB.plan.shift();
  }
  if (!FB.plan.length) toast('The plan is in the log; the leader places it now');
  FB.check = null;
  fleet();
  fbCheck();
}

// Create a fleet runtime or edit one: the flags as cluster create takes them, plus where it may run.
function fbForm({ type, edit }) {
  const f = FB.data, t = edit ? edit.type : type;
  const offered = schema ? schema.flags.filter(x => x.types.includes(t) && !x.hidden && x.flag !== '-s' && x.flag !== '--test') : [];
  const name = el('input', { class: 'inp mono', placeholder: 'name', spellcheck: 'false', value: edit ? edit.name : '' });
  if (edit) name.disabled = true;
  const flags = el('input', { class: 'inp mono', spellcheck: 'false', placeholder: '-p 8080', value: edit ? edit.args.map(fbSh).join(' ') : '' });
  const reps = el('input', { class: 'inp mono', spellcheck: 'false', placeholder: '1, all, or 2..4', value: edit ? fbCount(edit) : '1' });
  const on = new Set(edit ? edit.on : []);
  const picks = el('div', { class: 'fb-picks' }, ...f.nodes.map(n => {
    const cb = el('input', { type: 'checkbox' }); cb.checked = on.has(fbLabel(n.name));
    cb.onchange = () => cb.checked ? on.add(fbLabel(n.name)) : on.delete(fbLabel(n.name));
    return el('label', {}, cb, el('span', { text: n.name }));
  }));
  const spread = el('input', { type: 'checkbox' }); spread.checked = !!(edit && edit.spread);
  const zones = new Set(f.nodes.map(n => n.zone).filter(Boolean));
  const near = el('select', { class: 'inp' }, el('option', { value: '', text: '—' }), ...f.runtimes.filter(r => !edit || r.name !== edit.name).map(r => el('option', { value: r.name, text: r.name })));
  near.value = edit ? edit.near || '' : '';
  const opts = el('div', { class: 'fb-opts' }, ...offered.map(x => el('button', { title: x.label + ': ' + x.help, text: x.flag, onclick: () => {
    flags.value = (flags.value.trim() + ' ' + x.flag + (x.kind === 'switch' ? '' : ' ')).trimStart(); flags.focus(); } })));
  const err = el('div', { class: 'fb-warn', hidden: true });
  const body = el('div', { class: 'fb-form' },
    el('label', { text: 'Name' }), name,
    el('label', { text: 'Flags' }), flags,
    offered.length ? el('label', { text: 'Offered' }) : null, offered.length ? el('div', { style: 'min-width:0' }, opts) : null,
    el('label', { text: 'Replicas' }), reps,
    el('label', { text: 'Only on' }), f.nodes.length ? picks : el('span', { class: 'mut', text: 'no node yet' }),
    el('label', { text: 'Over zones' }), el('label', { style: 'display:flex;gap:6px;align-items:center;color:var(--fg)' }, spread, el('span', { text: zones.size ? '--spread zone, over ' + [...zones].join(', ') : '--spread zone (no node names a --raft-zone yet)' })),
    el('label', { text: 'Near' }), near,
    el('div', { style: 'grid-column:1/-1' }, err,
      edit ? el('div', { class: 'fb-hint', text: 'The whole set of flags, as cluster create takes them; a secret left as *** keeps its value. Each replica is made again with them, one at a time.' })
        : el('div', { class: 'fb-hint', text: 'Every node that runs a replica runs these flags; {node} stands for its name, {node.addr} for its address. A file a flag names must exist on each node.' })));
  const add = () => {
    const nm = name.value.trim(), w = fbWords(flags.value), rc = reps.value.trim() || '1';
    if (!edit && !nm) { err.hidden = false; err.textContent = 'A runtime needs a name.'; return; }
    if (!edit && f.runtimes.some(r => r.name === nm)) { err.hidden = false; err.textContent = nm + ' is a fleet runtime already: edit it instead.'; return; }
    const words = edit ? ['edit', edit.name] : ['create', t, nm];
    words.push(...w, '--replicas', rc);
    if (on.size) words.push('--on', [...on].join(','));
    if (spread.checked) words.push('--spread', 'zone');
    if (near.value) words.push('--near', near.value);
    if (edit && words.slice(2).join('\n') === fbSpec(edit).join('\n')) { D.close(); return; }
    fbDrop(edit ? edit.name : nm, edit ? 'edit' : 'create');
    D.close();
    fbAdd({ words });
  };
  const D = modal(edit ? 'Edit ' + edit.name : 'New fleet runtime: ' + t, [body], [el('span', { style: 'flex:1' }), btn(null, 'Cancel', () => D.close()), btn('plus', edit ? 'Put in the plan' : 'Add to the plan', add, 'pri')], true);
  setTimeout(() => (edit ? flags : name).focus(), 0);
}

// What a new machine runs to join: Raft over its mesh, or over its own address.
function fbJoin(f) {
  const lead = f.nodes.find(n => n.leader) || f.nodes[0] || {};
  const addr = lead.addr || '<address of ' + (lead.name || 'a node') + '>';
  const mesh = /^mesh:/.test(addr) || /^100\.|^fd/.test(addr);
  const port = (/:(\d+)$/.exec(addr) || [])[1] || '7946';
  const lines = [
    '# over the mesh, with no public address of its own:',
    'socketley daemon --raft-name <name> --raft-listen mesh:<its mesh node>:' + port + ' --raft-join ' + addr,
    '',
    '# or over its own address, with the certificates the others use:',
    'socketley daemon --raft-name <name> --raft-listen <its address>:' + port + ' --raft-join ' + addr + ' \\',
    '    --raft-cert <cert> --raft-key <key> --raft-ca <ca>',
    '',
    '# a rack, a site or a provider, for --spread zone:',
    '#   --raft-zone <zone>'
  ];
  const D = modal('Add a machine', [el('p', { class: 'mut', style: 'margin-top:0', text: 'The page does not make nodes: run this on the new machine, and it joins the fleet as a voter. ' + (mesh ? 'This fleet runs Raft over its mesh.' : '') }), el('pre', { class: 'fb-cmd', text: lines.join('\n') })],
    [el('span', { style: 'flex:1' }), btn('copy', 'Copy', async () => { try { await navigator.clipboard.writeText(lines.join('\n') + '\n'); toast('Copied'); } catch (e) {} }), btn(null, 'Close', () => D.close())], true);
}

function fbNodes(C, f, may) {
  const N = el('table', { class: 'mtbl', style: 'margin-bottom:26px' });
  const bar = (used, cap) => { const p = cap ? Math.min(100, used * 100 / cap) : 0; return el('div', { class: 'fbar' }, el('i', { class: p > 90 ? 'hot' : '', style: 'width:' + p.toFixed(1) + '%' })); };
  N.append(el('tr', {}, el('th', { text: 'Node' }), el('th', { text: 'Version' }), el('th', { text: 'State' }), el('th', { text: 'Memory planned / given' }), el('th', { text: 'CPU planned / given' }), el('th', { text: 'Replicas' }), el('th')));
  for (const n of f.nodes) {
    const state = n.state + (n.leader ? ' (leader)' : '') + (n.drain ? (n.replicas ? ', draining' : ', drained') : '') + (n.heard_ms != null ? ' · ' + n.heard_ms + ' ms ago' : '');
    N.append(el('tr', {}, el('td', { class: 'w' }, el('b', { text: n.name }), n.self ? el('span', { class: 'mut', text: ' this page' }) : null, n.zone ? el('div', { class: 'mut', style: 'font-size:12px', text: 'zone ' + n.zone }) : null),
      el('td', { class: 'mut', text: n.version || '?' }),
      el('td', { class: n.state === 'down' ? 'bad2' : n.drain ? 'warn2' : '', text: state }),
      el('td', {}, el('span', { class: 'num', text: fbMem(n.planned_ram) + ' / ' + (n.ram ? fbMem(n.ram) : '?') + (n.used_ram ? ' · uses ' + fbMem(n.used_ram) : '') }), bar(n.planned_ram, n.ram)),
      el('td', {}, el('span', { class: 'num', text: fbCores(n.planned_cpu) + ' / ' + (n.cpu ? fbCores(n.cpu) : '?') + (n.used_cpu ? ' · uses ' + fbCores(n.used_cpu) : '') }), bar(n.planned_cpu, n.cpu)),
      el('td', { class: 'num', text: String(n.replicas) }),
      el('td', { class: 'r' }, may ? (n.drain ? btn('play', 'Undrain', async () => { if (await act(['cluster-undrain', n.name], n.name + ' takes replicas again')) fleet(); }, 'sm')
                                             : btn('stop', 'Drain', async () => { if (await act(['cluster-drain', n.name], n.name + ' is being drained')) fleet(); }, 'sm')) : null)));
  }
  C.append(N);
  const R = el('table', { class: 'mtbl', style: 'margin-bottom:26px' });
  R.append(el('tr', {}, el('th', { text: 'Runtime' }), el('th', { text: 'Type' }), el('th', { text: 'Replicas' }), el('th', { text: 'Demand' }), el('th', { text: 'Where' })));
  for (const r of f.runtimes) {
    const where = r.nodes.map(x => el('span', { class: 'chip' + (x.ready ? ' ready' : ''), title: x.ready ? 'ready' : 'starting', text: x.name + (r.primary === x.name ? ' ★' : '') + (x.ready ? '' : ' …') }));
    R.append(el('tr', {}, el('td', { class: 'w' }, el('b', { text: r.name }), r.note ? el('div', { class: 'warn2', style: 'font-size:12px', text: r.note }) : null),
      el('td', { class: 'mut', text: r.type + ' · ' + r['class'] }),
      el('td', { class: 'num', text: (r.every ? 'all (' + r.replicas + ')' : String(r.replicas)) + (r.range ? ' in ' + r.range[0] + '..' + r.range[1] : '') + (r.on.length ? ' on ' + r.on.join(', ') : '') }),
      el('td', { class: 'num mut', text: fbMem(r.ram) + ' · ' + fbCores(r.cpu) }),
      el('td', {}, ...(where.length ? where : [el('span', { class: 'mut', text: 'nowhere yet' })]))));
  }
  if (!f.runtimes.length) R.append(el('tr', {}, el('td', { class: 'mut', colspan: '5', text: 'No fleet runtime yet: socketley cluster create <type> <name> ... --replicas N' })));
  C.append(R);
}

function fbEvents(C, f) {
  const E = el('div', { class: 'panel' });
  for (const e of f.events) E.append(el('div', { style: 'font-size:13px;padding:3px 0' }, el('span', { class: 'mut num', text: new Date(e.at * 1000).toLocaleTimeString() + '  ' }), el('span', { text: e.text })));
  if (!f.events.length) E.append(el('div', { class: 'mut', text: 'Nothing has moved since this daemon started.' }));
  C.append(E);
}
async function domains() {
  crumbs([['Domains', '#/domains']]);
  const C = $('#content'); C.textContent = '';
  let d;
  try { d = await (await must(await api('GET', '/api/edge'))).json(); } catch (e) { C.append(el('p', { class: 'mut', text: e.message })); return; }
  if (view.at !== 'dom') return;
  const rtLink = n => el('a', { href: '#/runtime/' + encodeURIComponent(n), text: n, style: 'color:var(--a1)' });
  // ── certificates
  C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('lock')), el('span', { text: 'Certificates' }), el('span', { class: 'n', text: String(d.certs.length) }))));
  const G = el('div', { class: 'certs' });
  for (const c of d.certs.sort((a, b) => (a.expires_in || 0) - (b.expires_in || 0))) {
    const days = daysOf(c.expires_in || 0);
    const state = c.missing ? ['bad2', 'no certificate yet'] : c.self_signed ? ['warn2', c.auto ? 'a placeholder, until the CA has issued one' : 'self-signed: browsers warn about it'] : days < 7 ? ['bad2', 'ends in ' + days + ' days'] : days < 30 ? ['warn2', 'ends in ' + days + ' days, renewal due'] : ['ok2', 'valid for ' + days + ' more days'];
    const failed = c.acme_log && /fail|error|refused|invalid/i.test(c.acme_log);
    G.append(el('div', { class: 'panel cert', style: 'margin:0' },
      el('h3', {}, ico('lock'), rtLink(c.runtime), el('span', { class: 'mut', style: 'font-weight:400;font-size:12.5px', text: c.issuer ? ' · ' + c.issuer : '' })),
      el('div', { class: state[0], style: 'font-size:13px;font-weight:600', text: state[1] }),
      el('div', { class: 'nm2' }, ...(c.names || []).map(n => el('span', { text: n }))),
      el('div', { class: 'mut', style: 'font-size:12px', text: c.auto ? 'Issued and renewed by itself' + (c.partial ? '; the wildcard waits for the zone to be delegated here' : '') : 'From ' + c.path }),
      failed ? el('div', { class: 'bad2', style: 'font-size:12px;margin-top:6px', text: 'Last attempt: ' + c.acme_log }) : null));
  }
  if (!d.certs.length) G.append(el('p', { class: 'mut', text: 'No runtime serves TLS.' }));
  C.append(G);
  // ── routes
  for (const e of d.entrances) {
    C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('proxy')), el('span', { text: 'Entrance ' }), rtLink(e.name), el('span', { class: 'n', text: e.zones.join(', ') || 'no zone' }))));
    const T = el('table', { class: 'mtbl', style: 'margin-bottom:26px' });
    T.append(el('tr', {}, el('th', { text: 'Name' }), el('th', { text: 'Goes to' })));
    for (const r of e.routes) T.append(el('tr', {}, el('td', { class: 'w', style: 'font-family:var(--mono)' },
      r.name.startsWith('*.') ? el('span', { text: r.name, title: 'A name for every host under it: there is no one page behind it.' })
        : el('a', { href: 'https://' + r.name + '/', target: '_blank', rel: 'noopener', text: r.name, style: 'color:var(--fg)' })),
      el('td', {}, ...r.to.flatMap((t, i) => [i ? ', ' : null, t.runtime ? rtLink(t.runtime) : el('span', { class: 'mut', text: t.address })]))));
    if (!e.routes.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: '2', text: 'No runtime has a name here yet: give one --domain.' })));
    C.append(T);
  }
  // ── zones
  if (d.zones.length) {
    C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('dns')), el('span', { text: 'Zones' }), el('span', { class: 'n', text: String(d.zones.length) }))));
    const T = el('table', { class: 'mtbl' });
    T.append(el('tr', {}, el('th', { text: 'Zone' }), el('th', { text: 'Served by' }), el('th', { text: 'Serial' }), el('th', { text: 'Checked from outside' }), el('th')));
    // Each runtime's self-check (socketley <ns> check, every 15 minutes): zone_check_<check>_<zone> lines of its stats.
    const checks = {};
    for (const n of [...new Set(d.zones.map(z => z.runtime))]) {
      let st; try { st = await run('stats', n); } catch (e) { continue; }
      for (const l of (st.out || '').split('\n')) {
        const m = /^zone_check_(delegation|ns|glue|ds|chain|serial|signatures)_(.+):(\d)$/.exec(l);
        if (m) (checks[m[2]] = checks[m[2]] || []).push([m[1], m[3] === '1']);
      }
    }
    if (view.at !== 'dom') return;
    const chipsOf = z => {
      const cs = checks[(z.origin || '').replace(/\.$/, '')];
      if (!cs) return el('span', { class: 'mut', style: 'font-size:12px', text: 'not checked yet' });
      return el('span', {}, ...cs.map(([c, ok]) => el('span', { class: ok ? 'ok2' : 'bad2', style: 'font-size:12px;margin-right:8px', title: ok ? c + ': good' : c + ': failing (socketley ' + z.runtime + ' check says why)', text: (ok ? '✓ ' : '✗ ') + c })));
    };
    for (const z of d.zones) T.append(el('tr', {}, el('td', { class: 'w' }, el('b', { text: z.origin || z.path }), z.error ? el('div', { class: 'bad2', style: 'font-size:12px', text: z.error }) : null),
      el('td', {}, rtLink(z.runtime)), el('td', { class: 'mut num', text: String(z.serial || '—') }), el('td', {}, chipsOf(z)),
      el('td', { class: 'r' }, me && me.user ? btn('edit', 'Edit records', () => zoneDlg(z), 'sm') : null)));
    C.append(T);
  }
}
// A zone file in an editor: checked by the daemon as its dns runtime reads it, the serial raised when it was not.
async function zoneDlg(z) {
  let text;
  try { text = await (await must(await api('GET', '/api/zone?runtime=' + encodeURIComponent(z.runtime) + '&path=' + encodeURIComponent(z.path)))).text(); } catch (e) { fail(e); return; }
  const ta = el('textarea', { class: 'inp', spellcheck: 'false', style: 'min-height:420px' }); ta.value = text;
  const err = el('div', { class: 'bad2', style: 'font-size:12.5px;min-height:18px;margin-top:6px' });
  const SOA = /(\bSOA\s+\S+\s+\S+\s+)(\d+)/;
  const save = async () => {
    let t = ta.value;
    const before = SOA.exec(text), now = SOA.exec(t);
    // An edit that left the serial alone gets the next one, or secondaries would never take it.
    if (t !== text && before && now && before[2] === now[2]) {
      const d = new Date(), stamp = +(d.getFullYear() + String(d.getMonth() + 1).padStart(2, '0') + String(d.getDate()).padStart(2, '0') + '00');
      t = t.replace(SOA, (m, a, n) => a + String(Math.max(+n + 1, stamp + 1)));
    }
    const r = await api('PUT', '/api/zone', { runtime: z.runtime, path: z.path, text: t });
    if (!r.ok) { err.textContent = (await r.text()).trim(); return; }
    toast((z.origin || 'The zone') + ' saved; served within a second'); L.close(); domains();
  };
  const L = modal('Records of ' + (z.origin || z.path), [el('p', { class: 'mut', style: 'font-size:12.5px;margin-top:0', text: 'RFC 1035 master format, as the dns runtime reads it. The names of runtimes need no line here: they are published by themselves. The serial is raised on save when you leave it as it was.' }), ta, err],
    [btn(null, 'Cancel', () => L.close()), btn(null, 'Save', save, 'pri')], true);
}

// ─── the log ────────────────────────────────────────────────────────────────
let logState = null;
function logsView() {
  crumbs([['Logs', '#/logs']].concat(view.runtime ? [[view.runtime, null]] : []));
  const C = $('#content'); C.textContent = '';
  const st = logState = { logNext: 0, paused: false };
  const rt = el('select', { class: 'inp' }, el('option', { value: '', text: 'All runtimes and the daemon' }), ...rts.map(r => r.name).sort().map(n => el('option', { value: n, text: n })));
  rt.value = view.runtime || '';
  const lv = el('select', { class: 'inp' }, el('option', { value: '', text: 'Every line' }), el('option', { value: 'warn', text: 'Warnings and errors' }), el('option', { value: 'error', text: 'Errors' }));
  const q = el('input', { class: 'inp', placeholder: 'Find in the log', spellcheck: 'false' });
  const quiet = el('input', { type: 'checkbox' }); quiet.checked = localStorage.getItem('skl-dash-quiet') !== '0';
  const quietRow = el('div', { class: 'swrow', title: 'Failed TLS handshakes, connections that never finished one and request heads that stopped arriving: what scanners cause on any open port' },
    el('label', { class: 'sw' }, quiet, el('i')), el('span', { class: 'h', text: 'Hide scanner noise' }));
  const box = el('div', { class: 'log' });
  const restart = () => { box.textContent = ''; st.logNext = 0; st.gen = (st.gen || 0) + 1; tick(); };
  rt.onchange = () => { view.runtime = rt.value; history.replaceState(null, '', '#/logs' + (rt.value ? '/' + encodeURIComponent(rt.value) : '')); restart(); };
  lv.onchange = restart; q.oninput = () => { clearTimeout(st.qt); st.qt = setTimeout(restart, 250); };
  quiet.onchange = () => { try { localStorage.setItem('skl-dash-quiet', quiet.checked ? '1' : '0'); } catch (e) {} restart(); };
  const pause = btn('stop', 'Pause', () => { st.paused = !st.paused; pause.querySelector('span').textContent = st.paused ? 'Follow' : 'Pause'; if (!st.paused) tick(); }, 'sm');
  C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('text')), el('span', { text: 'Log' }), el('span', { class: 'n', text: 'the daemon and every runtime, newest at the bottom' }))),
    el('div', { class: 'logbar' }, rt, lv, q, quietRow, pause), box);
  const tick = async () => {
    if (logState !== st || view.at !== 'logs') return;
    if (!st.paused && !document.hidden) await tailInto(box, st, rt.value, 2000, lv.value, q.value, quiet.checked);
    clearTimeout(st.t); st.t = setTimeout(tick, 2000);
  };
  tick();
}
async function statsText(name) {
  shown.stamp = Date.now();
  let x;
  try { x = await run('stats', name); } catch (e) { return; }
  const S = $('#dStats');
  if (!S || !shown || shown.name !== name) return;
  paintStats(S, x.out || '');
}
// `stats` read for the page: the text values, each counter once -- added over the shards as the metrics endpoint adds
// them, but for those every shard holds a whole copy of or counts for itself alone -- under the part of the runtime
// its prefix names, and each shard's own figures.
const COPY = /^(buckets|max_bytes|max_memory|tls|shards|mesh_links|peer_links)$/;
const PART = /^(shard|mesh|peer|journal|replication|tier|error|errors|tls|ws|lua|acme|git|hot|pool|zone|upstream|backend)$/;
function readStats(text) {
  const head = {}, shards = [];
  let cur = head;
  for (const line of text.split('\n')) {
    if (/^\[shard \d+\]$/.test(line.trim())) { cur = {}; shards.push(cur); continue; }
    const c = line.indexOf(':'); if (c < 1) continue;
    cur[line.slice(0, c)] = line.slice(c + 1);
  }
  const nums = new Map(), texts = new Map();
  const take = (k, v) => {
    if (!/^-?\d+(\.\d+)?$/.test(v)) { texts.set(k, v); return; }
    if (!nums.has(k)) nums.set(k, []);
    nums.get(k).push(+v);
  };
  // What the tiles above show already, what names the runtime and a setting the Configuration panel names are left
  // out, and a number that stands for a word is the word.
  const SHOWN = /^(name|type|port|connections|total_connections|total_messages|bytes_in|bytes_out|mode|eviction|shard_index)$/;
  const WORDS = { repl_role: ['', 'leader', 'follower'] };
  const own = /^shard_(connections|total_connections|total_messages|bytes_in|bytes_out)$/;
  for (const part of [head, ...shards])
    for (const [k, v] of Object.entries(part)) {
      if (SHOWN.test(k) || own.test(k) || (part !== head && head.hasOwnProperty(k))) continue;
      if (WORDS[k]) { if (WORDS[k][+v]) texts.set(k.replace('repl_', 'replication '), WORDS[k][+v]); }
      else if (k === 'pid' || k === 'shard_pids') texts.set(k === 'pid' ? k : 'pids', v);
      else take(k, v);
    }
  const counters = [...nums].map(([k, a]) => ({ k, v: COPY.test(k) ? Math.max(...a) : a.reduce((x, y) => x + y, 0), a }));
  // A counter goes under its prefix when two shown share it and the prefix names a part of the runtime, or three do.
  const pre = k => k.includes('_') ? k.slice(0, k.indexOf('_')) : '';
  const many = {};
  for (const x of counters) if (x.v) many[pre(x.k)] = (many[pre(x.k)] || 0) + 1;
  for (const x of counters) {
    const p = pre(x.k);
    x.group = p && many[p] >= 2 && (PART.test(p) || many[p] >= 3) ? p : '';
    x.label = (x.group ? x.k.slice(x.group.length + 1) : x.k).replace(/_/g, ' ');
    x.bad = !!x.v && (/^errors?$/.test(x.group) || /error|fail|drop|reject/.test(x.k));
  }
  return { texts: [...texts], counters, shards: shards.length > 1 ? shards : [] };
}
function paintStats(S, text) {
  const st = readStats(text);
  const fmt = (k, v) => /bytes|_size$|memory/.test(k) ? human(v) : v >= 1e5 ? count(v) : v.toLocaleString();
  S.textContent = '';
  if (st.texts.length) S.append(el('div', { class: 'chips' }, ...st.texts.map(([k, v]) => el('span', {}, k.replace(/_/g, ' ') + ' ', el('b', { text: v })))));
  const groups = new Map([['', []]]);
  const zeros = el('div', { class: 'sgrid', hidden: true, style: 'margin-top:8px' });
  let nz = 0;
  for (const x of st.counters) {
    const t = el('div', { class: 'st' + (!x.v ? ' zero' : x.bad ? ' bad' : ''), title: x.k + ': ' + x.v + (x.a.length > 1 ? ' (' + x.a.join(', ') + ')' : '') },
      el('b', { text: fmt(x.k, x.v) }), el('span', { text: x.label }));
    if (!x.v) { zeros.append(t); nz++; continue; }
    if (!groups.has(x.group)) groups.set(x.group, []);
    groups.get(x.group).push(t);
  }
  for (const [g, ts] of groups) {
    if (!ts.length) continue;
    if (groups.size > 1) S.append(el('div', { class: 'sgh', text: g ? { shard: 'shards', error: 'errors', hot: 'hot tier' }[g] || g : 'general' }));
    S.append(el('div', { class: 'sgrid' }, ...ts));
  }
  if (nz) S.append(el('div', { style: 'margin-top:10px' }, btn(null, 'Show ' + nz + ' at zero', e => { zeros.hidden = !zeros.hidden; e.currentTarget.querySelector('span').textContent = zeros.hidden ? 'Show ' + nz + ' at zero' : 'Hide those at zero'; }, 'sm')), zeros);
  if (st.shards.length) {
    const T = el('table', { class: 'mtbl', style: 'margin-top:16px' });
    T.append(el('tr', {}, ...['Shard', 'Connections', 'Since start', 'Messages', 'In', 'Out'].map(t => el('th', { text: t }))));
    st.shards.forEach((sh, i) => T.append(el('tr', {}, el('td', { text: String(sh.shard_index ?? i) }), el('td', { class: 'num', text: sh.shard_connections || '0' }), el('td', { class: 'num', text: count(+sh.shard_total_connections || 0) }),
      el('td', { class: 'num', text: count(+sh.shard_total_messages || 0) }), el('td', { class: 'num', text: human(+sh.shard_bytes_in || 0) }), el('td', { class: 'num', text: human(+sh.shard_bytes_out || 0) }))));
    S.append(T);
  }
}
function paintConf() {
  const K = $('#dConf'); if (!K || !shown.conf) return; K.textContent = '';
  const skip = new Set(['name', 'id', 'type', 'was_running']);
  for (const [k, v] of Object.entries(shown.conf)) {
    if (skip.has(k)) continue;
    // A size in bytes is shown as the size, the exact figure beside it.
    const sz = typeof v === 'number' && v >= 1024 && /memory|bytes|size/.test(k);
    K.append(el('div', { class: 'k', text: label(k) }), el('div', { class: 'v', text: Array.isArray(v) ? v.join(', ') : sz ? human(v) + ' (' + v + ')' : String(v) }));
  }
}
// A key's label: the flag's own where the schema has it.
function label(k) {
  if (schema) for (const f of schema.flags) if (f.key === k) return f.label;
  return k.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase());
}

// ─── editing ────────────────────────────────────────────────────────────────
// The runtime's settings as the form of its type shows them, filled with what `show` says; a save imports what changed.
async function editDlg(r) {
  let conf;
  try { const x = await run('show', r.name); if (x.code) throw new Error(x.out); conf = JSON.parse(x.out); } catch (e) { fail(e); return; }
  const running = r.state === 'running';
  const fields = form(r.type, conf, true, running);
  // Its name, which import changes with the rest; a running one is stopped for it and started under the new one.
  const nameIn = el('input', { class: 'inp', spellcheck: 'false', autocomplete: 'off' }); nameIn.value = r.name;
  const nameBox = el('div', { class: 'form', style: 'margin-bottom:4px' }, el('label', { class: 'fld2' },
    el('span', {}, el('b', { text: 'Name', style: 'font-weight:600;color:var(--fg)' }),
      running ? el('span', { class: 'chip', style: 'font-size:10.5px;margin-left:6px;padding:1px 7px', title: 'A running runtime is stopped to be renamed', text: 'restart' }) : null),
    nameIn, el('div', { class: 'h', text: 'Letters, digits, - _ and ., up to 128, not beginning with a dot.' })));
  let renamed = '';
  const LIVE = new Set(((schema && schema.start_only) || []).includes(r.type) ? [] : (schema && schema.live) || []);
  const raw = el('textarea', { class: 'inp', spellcheck: 'false' }); raw.value = JSON.stringify(conf, null, 2);
  const rawBox = el('div', { hidden: true }, el('p', { class: 'mut', style: 'font-size:12.5px', text: 'The whole configuration as import takes it. What a running runtime cannot change while it runs is refused: stop it first.' }), raw);
  let rawOn = false;
  const toggle = btn(null, 'JSON', () => { rawOn = !rawOn; rawBox.hidden = !rawOn; fields.box.hidden = nameBox.hidden = rawOn; toggle.querySelector('span').textContent = rawOn ? 'Form' : 'JSON'; }, '');
  // A renamed runtime is shown under its new name, its old one no longer there to show.
  const done = msg => {
    toast(renamed ? msg.replace(r.name, r.name + ' → ' + renamed) : msg); L.close();
    if (renamed && renamed !== r.name) { delete meta[r.name]; go('#/runtime/' + encodeURIComponent(renamed)); }
    poll(); if (view.at === 'rt' && !renamed) detail(true);
  };
  const doc = () => {
    let d;
    if (rawOn) { try { d = JSON.parse(raw.value); } catch (e) { toast('That is no JSON: ' + e.message, 'bad'); return null; } }
    else {
      d = fields.changes();
      const n = nameIn.value.trim();
      if (n !== r.name) {
        if (!/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/.test(n)) { toast('A name is letters, digits, - _ and ., up to 128, not beginning with a dot', 'bad'); return null; }
        d.name = n;
      }
    }
    renamed = typeof d.name === 'string' && d.name !== r.name ? d.name : '';
    return d;
  };
  // Stopped, saved and started again, for what a running runtime refuses or takes only at a start.
  const cycle = async d => {
    // The daemon stops it, saves and starts it again, so a page reached through the very runtime being restarted
    // cannot be cut off between the three -- which left an entrance proxy stopped and unchanged.
    const out = await run('import', r.name, '--restart', JSON.stringify(d));
    if (out.code) { toast('Not saved: ' + (out.out || '').trim(), 'bad', 9000); poll(); return; }
    done(r.name + ' saved and restarted');
  };
  const save = async restart => {
    const d = doc(); if (!d) return;
    if (!Object.keys(d).length) { L.close(); return; }
    if (restart && running) return cycle(d);
    const out = await run('import', r.name, JSON.stringify(d));
    if (!out.code) {
      const later = running ? Object.keys(d).filter(k => !LIVE.has(k)) : [];
      if (!later.length) return done(r.name + ' saved');
      // Saved, and some of it waits for a start: offered now rather than left to be found later.
      if (await ask({ title: 'Restart ' + r.name + ' now?', text: 'Saved. ' + later.join(', ') + (later.length === 1 ? ' takes' : ' take') + ' effect at the next start; a restart drops its connections.', ok: 'Restart now' })) {
        const b = await run('restart', r.name);
        if (b.code) { toast((b.out || 'Restart failed').trim(), 'bad', 7000); poll(); return; }
        return done(r.name + ' saved and restarted');
      }
      return done(r.name + ' saved; the rest at its next start');
    }
    const why = (out.out || 'Failed').trim();
    // What a running runtime may not change is offered as a stop, a save and a start.
    if (running && /while running|stop it first|stop, import, and start/.test(why)) {
      if (await ask({ title: 'Stop ' + r.name + ' to change this?', text: why.split('\n')[0] + '. It can be stopped, saved and started again now; its connections drop.', ok: 'Stop, save and start' })) return cycle(d);
      return;
    }
    toast(why.split('\n').slice(0, 3).join(' '), 'bad', 7000);
  };
  const L = modal('Edit ' + r.name, [el('p', { class: 'mut', style: 'font-size:12.5px;margin-top:0', text: running ? 'Only what you change is sent. Limits take effect at once; a field marked restart waits for the next start, which Save & restart does now.' : 'Only what you change is sent; it takes effect at the next start.' }), nameBox, fields.box, rawBox],
    [toggle, el('span', { style: 'flex:1' }), btn(null, 'Cancel', () => L.close()), running ? btn('restart', 'Save & restart', () => save(true), '') : null, btn(null, 'Save', () => save(false), 'pri')], true);
}

// ─── a stream's topics and groups ───────────────────────────────────────────
// What the CLI's `topics` and `groups` say, a row each, and a topic's or a group's own page of it on a click.
async function streamDlg(r, what) {
  const body = el('div');
  const L = modal((what === 'topics' ? 'Topics of ' : 'Consumer groups of ') + r.name, [body],
    [el('span', { style: 'flex:1' }), what === 'topics' ? btn(null, 'New topic…', () => newTopic(), '') : null,
     btn(null, 'Close', () => L.close())], true);
  const fields = line => { const [name, ...kv] = line.split(' '); const o = { name }; for (const p of kv) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i)] = p.slice(i + 1); else o.state = p; } return o; };
  const ms = v => { const n = +v; if (!(n >= 0)) return 'forever'; const d = n / 86400000; return d >= 1 ? (Math.round(d * 10) / 10) + ' d' : Math.round(n / 3600000) + ' h'; };
  const bytes = v => { let n = +v || 0, u = 0; while (n >= 1024 && u < 4) { n /= 1024; u++; } return (Math.round(n * 10) / 10) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][u]; };
  const KEEPS = [['1d', '1 day'], ['7d', '7 days'], ['30d', '30 days'], ['1y', '1 year'], ['forever', 'forever']];
  const keepSel = () => el('select', { class: 'inp' }, ...KEEPS.map(([v, t]) => el('option', { value: v, text: t })));
  const reopen = () => { L.close(); streamDlg(r, what); };
  // A topic's page: what `topic show` says, and its partitions grown or its retention changed.
  const alterTopic = name => {
    const parts = el('input', { class: 'inp', type: 'number', min: '1', placeholder: 'as they are' }), keep = keepSel();
    keep.prepend(el('option', { value: '', text: 'as it is', selected: true }));
    const M = modal('Change ' + name, [el('div', { class: 'form' },
      el('label', { class: 'fld2' }, el('span', { text: 'Partitions (only more)' }), parts),
      el('label', { class: 'fld2' }, el('span', { text: 'Keep records' }), keep))],
      [el('span', { style: 'flex:1' }), btn(null, 'Cancel', () => M.close()), btn(null, 'Change', async () => {
        const args = ['stream', r.name, 'topic', 'alter', name];
        if (parts.value) args.push('--partitions', parts.value);
        if (keep.value) args.push('--config', 'retention.ms=' + ({ '1d': 86400000, '7d': 604800000, '30d': 2592000000, '1y': 31536000000, forever: -1 })[keep.value]);
        if (await act(args, name + ' changed')) { M.close(); reopen(); }
      }, 'pri')], true);
  };
  // A group's offsets set back or on, shown first as kafka-consumer-groups.sh --reset-offsets shows them.
  const resetGroup = name => {
    const topic = el('input', { class: 'inp', placeholder: 'topic' }), to = el('input', { class: 'inp', placeholder: 'earliest, latest, an offset, 2026-11-01, 03:00, -1h' });
    const out = el('pre', { style: 'font-family:var(--mono);font-size:12px;white-space:pre-wrap;margin:8px 0 0' });
    const go = async exec => {
      const args = ['stream', r.name, 'group', 'reset', name, '--topic', topic.value.trim(), '--to', to.value.trim() || 'earliest'];
      if (exec) args.push('--execute');
      const x = await run(...args);
      out.textContent = (x.out || '').trim();
      if (exec && !x.code) toast(name + ' reset');
    };
    const M = modal('Reset ' + name, [el('div', { class: 'form' },
      el('label', { class: 'fld2' }, el('span', { text: 'Topic' }), topic),
      el('label', { class: 'fld2' }, el('span', { text: 'To' }), to)), out],
      [el('span', { style: 'flex:1' }), btn(null, 'Close', () => M.close()), btn(null, 'Dry run', () => go(false), ''),
       btn(null, 'Reset', () => go(true), 'pri')], true);
  };
  const detail = async (verb, name) => {
    const x = await run('stream', r.name, ...verb, name);
    const pre = el('pre', { style: 'font-family:var(--mono);font-size:12px;white-space:pre-wrap;margin:0', text: (x.out || '').trim() || 'Nothing to say.' });
    const more = verb[0] === 'topic' ? btn(null, 'Change…', () => { D.close(); alterTopic(name); }, '')
                                     : btn(null, 'Reset offsets…', () => { D.close(); resetGroup(name); }, '');
    const D = modal(name, [pre], [el('span', { style: 'flex:1' }), more, btn(null, 'Close', () => D.close())], true);
  };
  // A topic made here: its name, partitions and how long it keeps records.
  const newTopic = () => {
    const name = el('input', { class: 'inp', placeholder: 'orders' }), parts = el('input', { class: 'inp', type: 'number', min: '1', value: '1' });
    const keep = keepSel(), compact = el('input', { type: 'checkbox' });
    keep.value = '7d';
    const M = modal('New topic', [el('div', { class: 'form' },
      el('label', { class: 'fld2' }, el('span', { text: 'Name' }), name),
      el('label', { class: 'fld2' }, el('span', { text: 'Partitions' }), parts),
      el('label', { class: 'fld2' }, el('span', { text: 'Keep records' }), keep),
      el('label', { class: 'fld2' }, el('span', { text: 'Compact (keep the newest record of each key)' }), compact))],
      [el('span', { style: 'flex:1' }), btn(null, 'Cancel', () => M.close()), btn(null, 'Make', async () => {
        const args = ['stream', r.name, 'topic', 'create', name.value.trim(), '--partitions', parts.value || '1', '--keep', keep.value];
        if (compact.checked) args.push('--compact');
        if (await act(args, name.value.trim() + ' made')) { M.close(); reopen(); }
      }, 'pri')], true);
  };
  const x = await run('stream', r.name, what);
  const rows = x.code ? [] : (x.out || '').split('\n').filter(Boolean).map(fields);
  // Each group's lag from the stream's stats (group_lag.<group>/<topic>, group_lag_seconds.<group>/<topic>).
  const lagText = what === 'groups' ? ((await run('stats', r.name).catch(() => ({}))).out || '') : '';
  const T = el('table', { class: 'mtbl' });
  if (what === 'topics') {
    T.append(el('tr', {}, ...['Topic', 'Partitions', 'Size', 'Keeps'].map(t => el('th', { text: t }))));
    for (const t of rows)
      T.append(el('tr', { style: 'cursor:pointer', onclick: () => detail(['topic', 'show'], t.name) },
        el('td', { class: 'w' }, el('b', { text: t.name })), el('td', { text: t.partitions || '' }),
        el('td', { text: bytes(t.bytes) }), el('td', { text: ms(t['retention.ms']) })));
    if (!rows.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: '4', text: x.code ? (x.out || 'The topics could not be read').trim() : 'No topic yet: a client makes one with CreateTopics, or socketley ' + r.name + ' topic create <name>.' })));
  } else {
    T.append(el('tr', {}, ...['Group', 'State', 'Members', 'Generation', 'Lag'].map(t => el('th', { text: t }))));
    for (const g of rows) {
      const lag = groupLag(lagText, g.name);
      T.append(el('tr', { style: 'cursor:pointer', onclick: () => detail(['group', 'show'], g.name) },
        el('td', { class: 'w' }, el('b', { text: g.name })), el('td', { text: g.state || '' }),
        el('td', { text: g.members || '0' }), el('td', { text: g.generation || '' }),
        el('td', { text: lag ? lag.records + ' records, ' + lag.secs + ' s' : '' })));
    }
    if (!rows.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: '5', text: x.code ? (x.out || 'The groups could not be read').trim() : 'No consumer group has joined or committed yet.' })));
  }
  body.append(T);
}

// A consumer group's lag in a stream's stats text: the records behind summed over its topics and shards, and the
// longest time behind, in seconds; null when the stats name the group nowhere (it has committed nothing yet).
function groupLag(stats, group) {
  let records = 0, secs = 0, seen = false;
  for (const l of stats.split('\n')) {
    const m = /^group_lag(_seconds)?\.(.+)\/[^/:]+:(-?\d+)$/.exec(l);
    if (!m || m[2] !== group) continue;
    seen = true;
    if (m[1]) secs = Math.max(secs, +m[3]); else records += +m[3];
  }
  return seen ? { records, secs } : null;
}

// A stream verb's text, read only: its ACL rules, routes, tier, mirrors, share groups or nodes.
async function streamText(r, verb, title, empty) {
  const x = await run('stream', r.name, ...verb);
  const pre = el('pre', { style: 'font-family:var(--mono);font-size:12px;white-space:pre-wrap;margin:0', text: (x.out || '').trim() || empty });
  const D = modal(title, [pre], [el('span', { style: 'flex:1' }), btn(null, 'Close', () => D.close())], true);
}

// ─── a sql runtime's sessions ───────────────────────────────────────────────
// What socketley <sql> sessions, databases, locks, top and slow say, a tab each; the first line of each is its header.
async function sqlDlg(r) {
  const n = r.name, V = (...w) => run('verb', n, ...w);
  const body = el('div'), tabs = el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px' });
  const L = modal('Sessions of ' + n, [tabs, body], [el('span', { style: 'flex:1' }), btn(null, 'Close', () => L.close())], true);
  const grid = (x, empty, act) => {
    const lines = (x.out || '').split('\n').filter(Boolean).map(l => l.split('\t'));
    const T = el('table', { class: 'mtbl' });
    if (x.code || !lines.length) { T.append(el('tr', {}, el('td', { class: 'mut', text: x.code ? (x.out || 'Could not be read').trim() : empty }))); return T; }
    T.append(el('tr', {}, ...lines[0].map(h => el('th', { text: h })), ...(act ? [el('th')] : [])));
    for (const c of lines.slice(1)) T.append(el('tr', {}, ...c.map(v => el('td', { text: v })), ...(act ? [el('td', {}, act(c))] : [])));
    if (lines.length === 1) T.append(el('tr', {}, el('td', { class: 'mut', colspan: String(lines[0].length), text: empty })));
    return T;
  };
  const views = {
    async Sessions() {
      const end = c => btn('stop', 'End', async () => { await V('kill-session', c[0]); toast('Session ended'); views.Sessions(); }, 'sm');
      body.replaceChildren(grid(await V('sessions'), 'No client is connected.', end));
    },
    async Databases() {
      const ckpt = c => btn(null, 'Checkpoint', async () => { await V('checkpoint', c[0]); toast('Checkpoint started'); views.Databases(); }, 'sm');
      body.replaceChildren(grid(await V('databases'), 'No database is open.', ckpt));
    },
    async Locks() { body.replaceChildren(grid(await V('locks'), 'No lock is held.')); },
    async Statements() { body.replaceChildren(grid(await V('top', '50'), 'No statement has run yet.')); },
    async Slow() { body.replaceChildren(grid(await V('slow'), 'No statement took longer than --slow.')); },
  };
  for (const k of Object.keys(views)) tabs.append(btn(null, k, () => views[k](), 'sm'));
  views.Sessions();
}

// ─── a storage runtime's network drives ─────────────────────────────────────
// What socketley <storage> sessions, opens and shares say, a tab each; a session ended from its row.
async function drivesDlg(r) {
  const n = r.name, V = (...w) => run('verb', n, ...w, '--tsv');
  const body = el('div'), tabs = el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px' });
  const L = modal('Network drives of ' + n, [tabs, body], [el('span', { style: 'flex:1' }), btn(null, 'Close', () => L.close())], true);
  const rows = t => (t || '').split('\n').filter(Boolean).map(l => l.split('\t'));
  const table = (head, list, empty) => {
    const T = el('table', { class: 'mtbl' });
    T.append(el('tr', {}, ...head.map(h => el('th', { text: h }))));
    for (const cells of list) T.append(el('tr', {}, ...cells.map(c => c instanceof Node ? el('td', {}, c) : el('td', { text: c }))));
    if (!list.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: String(head.length), text: empty })));
    return T;
  };
  const views = {
    async Sessions() {
      const x = await V('sessions');
      body.replaceChildren(table(['Shard', 'Session', 'User', 'Address', 'Dialect', 'Security', 'Open', 'Since (UTC)', 'Device', ''],
        rows(x.out).map(c => [...c, btn('stop', 'Disconnect', async () => {
          if (!await ask({ title: 'Disconnect ' + c[2] + '?', text: 'The connection ends at once; a client that still has the password signs in again.', ok: 'Disconnect', danger: true })) return;
          const d = await run('verb', n, 'disconnect', c[1]); toast((d.out || 'Disconnected').trim()); views.Sessions();
        }, 'sm bad')]), x.code ? (x.out || 'The sessions could not be read').trim() : 'No one is signed in.'));
    },
    async Opens() {
      const x = await V('opens');
      body.replaceChildren(table(['Shard', 'Session', 'User', 'Share', 'Path', 'Mode', 'Lease'], rows(x.out), x.code ? (x.out || 'The open files could not be read').trim() : 'No file is open.'));
    },
    async Shares() {
      const x = await V('shares');
      body.replaceChildren(table(['Name', 'Bucket', 'Folder', 'Settings'], rows(x.out), x.code ? (x.out || 'The shares could not be read').trim() : 'No share.'));
    },
    // What protects the files: what clamd found or could not scan, changes a share's worm refused, reads held back,
    // sign-ins refused -- the audit's lines of those, newest last.
    async Events() {
      const x = await V('audit', '1000');
      const kinds = { virus: 'Virus found', unscanned: 'Not scanned', worm_refused: 'Frozen (worm)', refused: 'Read held back', signin_refused: 'Sign-in refused' };
      const list = rows(x.out).filter(c => kinds[c[1]]).map(c => [c[0], kinds[c[1]], c[3], c[5], c[6] === '-' ? '' : c[6], c[7], c[8] === '-' ? '' : c[8]]);
      body.replaceChildren(table(['Time (UTC)', 'Event', 'User', 'Address', 'Share', 'Path', 'Detail'], list.reverse(),
        x.code ? (x.out || 'The audit could not be read').trim() : 'Nothing found in a file, nothing refused.'));
    },
    async Audit() {
      const x = await V('audit', '300');
      body.replaceChildren(table(['Time (UTC)', 'Action', 'Result', 'User', 'Protocol', 'Address', 'Share', 'Path', 'Detail'], rows(x.out).reverse(),
        x.code ? (x.out || 'The audit could not be read').trim() : 'The audit is empty.'));
    },
    // The share file itself, checked whole by the runtime before it is written; it takes effect within a second.
    async 'Share file'() {
      const x = await run('verb', n, 'share-file');
      if (x.code || (x.out || '').startsWith('error')) { body.replaceChildren(el('div', { class: 'mut', text: (x.out || 'This storage has no --shares file').trim() })); return; }
      const ta = el('textarea', { class: 'inp', spellcheck: 'false', style: 'width:100%;min-height:22em;font-family:var(--mono);font-size:12px' });
      ta.value = x.out || '';
      const save = btn('check', 'Save', async () => {
        const r = await run('verb', n, 'share-file', '--set', ta.value);
        if (r.code || (r.out || '').startsWith('error')) toast((r.out || 'Not saved').trim(), 'bad', 10000);
        else toast('Saved; the shares change within a second');
      }, 'pri');
      body.replaceChildren(ta, el('div', { style: 'display:flex;gap:8px;margin-top:8px' }, save));
    },
  };
  const show = async k => {
    for (const b of tabs.children) b.classList.toggle('pri', b.dataset.k === k);
    body.replaceChildren();
    try { await views[k](); } catch (e) { fail(e); }
  };
  for (const k of Object.keys(views)) { const b = btn(null, k, () => show(k), 'sm'); b.dataset.k = k; tabs.append(b); }
  show('Sessions');
}

// ─── a resolver ─────────────────────────────────────────────────────────────
// What its verbs say (socketley <dns> lookup, top, log, lists, block, allow, pause, group, client, record, device),
// a tab each: the figures and the names asked most, the log as it comes with allow and block on every line, the
// lists, the policy and the devices, every change a line of the policy, in force at once.
async function resolverDlg(r) {
  const n = r.name, V = (...w) => run('verb', n, ...w);
  const body = el('div'), tabs = el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px' });
  let stopLog = null;
  const L = modal('Resolver ' + n, [tabs, body], [el('span', { style: 'flex:1' }), btn(null, 'Close', () => { if (stopLog) stopLog(); L.close(); })], true);
  const pre = t => el('pre', { style: 'font-family:var(--mono);font-size:12px;white-space:pre-wrap;margin:0;line-height:1.15', text: t });
  const said = async (words, ok) => { const x = await V(...words); if (x.code || (x.out || '').startsWith('error')) { toast((x.out || 'Failed').trim().split('\n')[0], 'bad', 8000); return null; } if (ok) toast(ok); return x.out || ''; };
  const rows = t => (t || '').split('\n').filter(Boolean).map(l => l.split('\t'));
  const table = (head, list, empty) => {
    const T = el('table', { class: 'mtbl' });
    T.append(el('tr', {}, ...head.map(h => el('th', { text: h }))));
    for (const cells of list) T.append(el('tr', {}, ...cells.map(c => c instanceof Node ? el('td', {}, c) : el('td', { text: c }))));
    if (!list.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: String(head.length), text: empty })));
    return T;
  };
  const input = (ph, w) => { const i = el('input', { class: 'inp', placeholder: ph, spellcheck: 'false', autocomplete: 'off' }); i.style.width = w || '14em'; return i; };
  const views = {
    async Overview() {
      const st = await run('stats', n), sum = k => (st.out || '').split('\n').filter(l => l.startsWith(k + ':')).reduce((a, l) => a + (+l.slice(k.length + 1) || 0), 0);
      const q = sum('resolver_queries'), pct = (a, b) => b ? Math.round(1000 * a / b) / 10 + ' %' : '-';
      const v = sum('validated_secure') + sum('validated_insecure') + sum('validated_bogus');
      body.append(el('div', { style: 'display:flex;gap:18px;flex-wrap:wrap;margin-bottom:14px' },
        ...[['Questions', String(q)], ['Blocked', pct(sum('blocked'), q)], ['From the cache', pct(sum('cache_hits'), sum('cache_hits') + sum('cache_misses'))],
            ['Validated secure', pct(sum('validated_secure'), v)], ['Answered here', String(sum('local_answers'))]]
          .map(([k, x]) => el('div', {}, el('div', { class: 'mut', text: k }), el('b', { style: 'font-size:20px', text: x })))));
      const top = async (flag, title) => {
        const t = rows(await said(['top', '--count', '10', ...(flag ? [flag] : [])]));
        body.append(el('h4', { text: title }), table(['Count', flag === '--clients' ? 'Client' : 'Name'], t.map(([c, k]) => [c, k]), 'Nothing asked yet.'));
      };
      await top('', 'Asked most'); await top('--blocked', 'Blocked most'); await top('--clients', 'Clients');
      body.append(el('div', { style: 'display:flex;gap:8px;margin-top:12px' },
        btn('stop', 'Pause blocking 5 min', () => said(['pause', '--for', '5m'], 'Blocking paused for 5 minutes')),
        btn('play', 'Block again', () => said(['pause', 'off'], 'Blocking again'))));
    },
    async Log() {
      const name = input('name, a glob: *.example.com'), only = el('input', { type: 'checkbox' });
      const T = el('table', { class: 'mtbl' });
      T.append(el('tr', {}, ...['Time', 'Client', 'Name', 'Type', 'Answer', 'How', ''].map(h => el('th', { text: h }))));
      body.append(el('div', { style: 'display:flex;gap:10px;align-items:center;margin-bottom:8px' }, name,
        el('label', {}, only, el('span', { text: ' blocked alone' }))), T);
      let after = Date.now() - 3600 * 1000, live = true;
      const field = (l, k) => { const m = l.match(new RegExp('(?:^| )' + k + '=(\\S*)')); return m ? m[1] : ''; };
      const one = async () => {
        if (!live) return;
        const w = ['log', '--after', String(after), '--limit', '200'];
        if (name.value.trim()) w.push('--name', name.value.trim());
        if (only.checked) w.push('--blocked');
        const x = await V(...w);
        for (const l of (x.out || '').split('\n').filter(Boolean)) {
          if (l.startsWith('# ')) { after = +l.slice(2) || after; continue; }
          const qn = field(l, 'q').replace(/\.$/, '');
          T.insertBefore(el('tr', {}, el('td', { text: l.slice(11, 19) }), el('td', { text: field(l, 'client') }), el('td', { class: 'w', text: qn }),
            el('td', { text: field(l, 't') }), el('td', { text: field(l, 'rc') }), el('td', { text: field(l, 'st') }),
            el('td', {}, btn(null, 'Allow', () => said(['allow', qn], qn + ' allowed'), 'sm'), btn(null, 'Allow 1h', () => said(['allow', qn, '--for', '1h'], qn + ' allowed for an hour'), 'sm'), btn(null, 'Block', () => said(['block', qn], qn + ' blocked'), 'sm bad'))),
            T.children[1] || null);
          while (T.children.length > 301) T.lastChild.remove();
        }
        if (live) setTimeout(one, 2000);
      };
      name.onchange = only.onchange = () => { while (T.children.length > 1) T.lastChild.remove(); after = Date.now() - 3600 * 1000; };
      stopLog = () => { live = false; };
      one();
    },
    async Lists() {
      const show = t => { body.replaceChildren(table(['List', 'Kind', 'Rules', 'Compiled', 'Fetched'], rows(t).map(c => [c[0], c[1], c[2] || '', (c[3] || '').replace('compiled ', ''), c[4] || '']), 'No --blocklist or --allowlist.'),
        el('div', { style: 'margin-top:10px' }, btn('restart', 'Fetch and compile now', async () => { toast('Fetching and compiling'); const u = await said(['lists', '--update']); if (u != null) show(u); }))); };
      show(await said(['lists']) || '');
    },
    async Policy() {
      const rule = (kind) => async () => { const nm = await ask({ title: (kind === 'block' ? 'Block' : 'Allow') + ' a name', text: 'The name and every name below it, for every client.', input: true }); if (nm) { await said([kind, nm], nm + (kind === 'block' ? ' blocked' : ' allowed')); views.Policy(); } };
      body.replaceChildren();
      for (const [kind, title] of [['block', 'Blocked by the policy'], ['allow', 'Allowed by the policy']]) {
        const t = rows(await said([kind]));
        body.append(el('h4', { text: title }), table(['Line', 'Rule', ''], t.map(([ln, txt]) => { const nm = (txt || '').split(' ')[1]; const g = ((txt || '').match(/group=(\S+)/) || [])[1];
          return [ln, txt, btn('trash', 'Remove', async () => { await said([kind, '--remove', nm, ...(g ? ['--group', g] : [])], nm + ' removed'); views.Policy(); }, 'sm')]; }), 'None.'),
          btn(null, kind === 'block' ? 'Block a name' : 'Allow a name', rule(kind), 'sm'));
      }
      for (const [w, title] of [['group', 'Groups'], ['client', 'Clients'], ['record', 'Names of its own']])
        body.append(el('h4', { text: title }), table(['Line', 'Says'], rows(await said([w, 'list'])), 'None.'));
    },
    async Devices() {
      const nm = input('phone'), grp = input('group (default)', '10em');
      const t = rows(await said(['device', 'list']));
      body.append(table(['Device', 'Group', ''], t.map(([d, g]) => [d, g, el('span', {},
        btn(null, 'Show', async () => { const o = await said(['device', 'show', d]); if (o) body.append(pre(o)); }, 'sm'),
        btn('trash', 'Remove', async () => { if (await said(['device', 'del', d], d + ' removed')) { body.replaceChildren(); views.Devices(); } }, 'sm'))]), 'No device yet.'),
        el('div', { style: 'display:flex;gap:8px;margin-top:10px' }, nm, grp, btn(null, 'Add device', async () => {
          if (!nm.value.trim()) return;
          const o = await said(['device', 'add', nm.value.trim(), ...(grp.value.trim() ? ['--group', grp.value.trim()] : [])], 'Device added');
          if (o) { body.replaceChildren(); await views.Devices(); body.append(pre(o)); }
        }, 'pri')));
    }
  };
  const open = async k => {
    if (stopLog) { stopLog(); stopLog = null; }
    for (const b of tabs.children) b.classList.toggle('pri', b.dataset.k === k);
    body.replaceChildren();
    try { await views[k](); } catch (e) { fail(e); }
  };
  for (const k of Object.keys(views)) { const b = btn(null, k, () => open(k), 'sm'); b.dataset.k = k; tabs.append(b); }
  open('Overview');
}

// ─── a tunnel edge's agents and shares ──────────────────────────────────────
// A service as list writes it: name[=auth] for HTTP, name:[address:]port for TCP, the same with /udp for UDP; an
// auth may hold a colon of its own, and a port never has an =.
const svcKind = s => s.includes('=') ? 'http' : s.endsWith('/udp') ? 'udp' : s.includes(':') ? 'tcp' : 'http';
function copyText(text, what) {
  const ok = () => toast(what + ' copied');
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(ok, () => toast('Copy it from the box', 'bad'));
  else toast('Copy it from the box', 'bad');
}
// The services of an agent, to invite one or to change them: HTTP, TCP and UDP, each a comma list.
function servicesForm(have) {
  const of = k => have.filter(x => svcKind(x) === k).map(x => k === 'udp' ? x.slice(0, -4) : x).join(', ');
  const field = (label, ph, help, v) => { const i = el('input', { class: 'inp', placeholder: ph, spellcheck: 'false', autocomplete: 'off' }); i.value = v;
    return [i, el('label', { class: 'fld2' }, el('span', {}, el('b', { text: label, style: 'font-weight:600;color:var(--fg)' })), i, el('div', { class: 'h', text: help }))]; };
  const [h, hb] = field('HTTP', 'home=idp:auth, nas', 'Reached at <name> beside the edge; =<auth> asks visitors for it, as a proxy’s --auth.', of('http'));
  const [t, tb] = field('TCP', 'mc:25565, nas:127.0.0.1:9000', 'A port on the edge each, on 127.0.0.1 alone for the edge’s own runtimes.', of('tcp'));
  const [u, ub] = field('UDP', 'bedrock:19132', 'A UDP port on the edge each, every visitor a flow of its own.', of('udp'));
  const words = () => { const w = []; for (const [f, i] of [['--http', h], ['--tcp', t], ['--udp', u]]) { const v = i.value.split(/[\s,]+/).filter(Boolean).join(','); if (v) w.push(f, v); } return w; };
  return { box: el('div', { class: 'form' }, hb, tb, ub), words, names: () => [h, t, u].flatMap(i => i.value.split(/[\s,]+/).filter(Boolean)).map(x => x.split(/[=:]/)[0]) };
}
// What an edge holds: its agents, with their services changed or the agent revoked, an invitation for a new one, and
// the ports people share at it now.
async function tunnelDlg(r) {
  // Where agents dial it: a name the entrance routes to it, else its own --domain, else for the person to fill in.
  const own = shown && shown.name === r.name && shown.conf ? String(shown.conf.domain || '').split(',').map(x => x.trim()).find(x => x.includes('.') && !x.startsWith('*')) : '';
  const edge = r.name, host = (hosts[edge] || [])[0] || own || '';
  // Services are named beside the edge, as the edge's routes name them; an edge named as a whole domain has none.
  const beside = host.split('.').length > 2 ? host.slice(host.indexOf('.')) : '';
  const body = el('div');
  const L = modal('Agents and shares of ' + edge, [body], [el('span', { style: 'flex:1' }), btn(null, 'Close', () => L.close())], true);
  const act = async (args, said) => { const x = await run('tunnel', edge, ...args); if (x.code || (x.out || '').startsWith('error')) { toast((x.out || 'Failed').trim(), 'bad', 8000); return null; } if (said) toast(said); return x.out || ''; };
  const editDlgFor = (name, have) => {
    const f = servicesForm(have);
    const D = modal('Services of ' + name, [el('p', { class: 'mut', style: 'font-size:12.5px;margin-top:0', text: 'What the edge serves for this agent; its key is kept, and what it offers at home is set where it runs.' }), f.box],
      [el('span', { style: 'flex:1' }), btn(null, 'Cancel', () => D.close()), btn(null, 'Save', async () => { if (await act(['set', name, ...f.words()], name + '’s services saved') !== null) { D.close(); paint(); } }, 'pri')], true);
  };
  const inviteDlg = () => {
    const name = el('input', { class: 'inp', placeholder: 'pi', spellcheck: 'false', autocomplete: 'off' });
    const f = servicesForm([]);
    const out = el('div');
    const D = modal('Invite an agent to ' + edge, [el('div', { class: 'form' }, el('label', { class: 'fld2' }, el('span', {}, el('b', { text: 'Name', style: 'font-weight:600;color:var(--fg)' })), name, el('div', { class: 'h', text: 'Lower-case letters, digits and -, as the machine is known.' }))), f.box, out],
      [el('span', { style: 'flex:1' }), btn(null, 'Close', () => D.close()), btn('plus', 'Invite', async () => {
        const n = name.value.trim(); if (!n) { toast('An agent needs a name', 'bad'); return; }
        const inv = (await act(['invite', n, ...f.words()]) || '').trim(); if (!inv) return;
        // What to run on the machine at home, its offers to be pointed at the ports the services are there.
        const cmd = 'socketley create tunnel ' + n + ' --mode agent --to https://' + (host || 'EDGE-ADDRESS') + ' --join ' + inv + ' --offer ' + f.names().map(x => x + '=127.0.0.1:PORT').join(',') + ' -s';
        const box = el('textarea', { class: 'inp', readonly: true, spellcheck: 'false', rows: '3', style: 'height:auto;min-height:0;font-family:var(--mono);font-size:12px' }); box.value = cmd;
        out.textContent = '';
        out.append(el('p', { class: 'mut', style: 'font-size:12.5px', text: 'Run this on the machine at home, each PORT the one the service listens on there; the invitation is used once and holds 24 hours.' }), box,
          el('div', { class: 'acts', style: 'margin-top:8px' }, btn('copy', 'Copy command', () => copyText(cmd, 'Command')), btn('copy', 'Copy invitation', () => copyText(inv, 'Invitation'))));
        paint();
      }, 'pri')], true);
  };
  const paint = async () => {
    const [a, s] = await Promise.all([run('tunnel', edge, 'list'), run('tunnel', edge, 'shares')]);
    body.textContent = '';
    body.append(el('div', { class: 'fsec', style: 'cursor:default' }, el('span', { text: 'Agents' })));
    const T = el('table', { class: 'mtbl' });
    T.append(el('tr', {}, ...['Agent', 'Services', ''].map(t => el('th', { text: t }))));
    const rows = a.code ? [] : (a.out || '').split('\n').filter(Boolean).map(l => l.split('\t'));
    for (const [name, state, svcs] of rows) {
      const have = (svcs || '').split(',').filter(Boolean);
      const chip = x => { const k = svcKind(x), n = x.split(/[=:]/)[0];
        return k === 'http' && beside ? el('a', { class: 'chip', href: 'https://' + n + beside + '/', target: '_blank', rel: 'noopener', title: x, text: 'http ' + n })
          : el('span', { class: 'chip', title: x, text: k + ' ' + (k === 'http' ? x : x.replace(/\/udp$/, '')) }); };
      T.append(el('tr', {}, el('td', {}, el('b', { text: name }), el('div', { class: state === 'joined' ? 'dim' : 'mut', style: 'font-size:12px', text: state })),
        el('td', { class: 'w' }, el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px' }, ...have.map(chip))),
        el('td', { style: 'white-space:nowrap' }, btn('edit', 'Services', () => editDlgFor(name, have), 'sm'), ' ',
          btn('trash', 'Revoke', async () => { if (!await ask({ title: 'Revoke ' + name + '?', text: 'Its link is cut at once and its services are served no more; it joins again only with a new invitation.', ok: 'Revoke', danger: true })) return; if (await act(['revoke', name], name + ' revoked') !== null) paint(); }, 'sm bad'))));
    }
    if (!rows.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: '3', text: a.code ? (a.out || 'The agents could not be read').trim() : 'No agent yet: invite one, or run socketley tunnel join on the machine at home.' })));
    body.append(T, el('div', { class: 'acts', style: 'margin:10px 0 4px' }, btn('plus', 'Invite an agent', inviteDlg, 'pri')));
    body.append(el('div', { class: 'fsec', style: 'cursor:default' }, el('span', { text: 'Shares' })));
    const S = el('table', { class: 'mtbl' });
    S.append(el('tr', {}, ...['Address', 'Who may visit', 'Shared by', 'Until'].map(t => el('th', { text: t }))));
    const shares = s.code ? [] : (s.out || '').split('\n').filter(Boolean).map(l => l.split('\t'));
    for (const [name, who, by, until] of shares)
      S.append(el('tr', {}, el('td', { class: 'w', style: 'font-family:var(--mono)' }, beside ? el('a', { href: 'https://' + name + beside + '/', target: '_blank', rel: 'noopener', text: name + beside, style: 'color:var(--fg)' }) : el('span', { text: name })),
        el('td', { text: who === 'public' ? 'everyone' : 'those signed in' }), el('td', { text: by }), el('td', { text: new Date(+until * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) })));
    if (!shares.length) S.append(el('tr', {}, el('td', { class: 'mut', colspan: '4', text: 'Nothing shared now; socketley tunnel share <edge> <port> shares a port of a machine, until Ctrl+C.' })));
    body.append(S);
  };
  paint();
}

// ─── a mesh: a coordination's nodes, keys, members and audit log, or a node's peers ─────────────────────────────
async function meshDlg(r, node) {
  const name = r.name, body = el('div');
  const fmt = v => { let n = +v || 0, u = 0; while (n >= 1024 && u < 4) { n /= 1024; u++; } return (Math.round(n * 10) / 10) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][u]; };
  const L = modal((node ? 'Peers of ' : 'Network of ') + name, [body], [el('span', { style: 'flex:1' }), btn(null, 'Close', () => L.close())], true);
  const act = async (args, said) => { const x = await run('mesh', name, ...args); if (x.code) { toast((x.out || 'Failed').trim(), 'bad', 8000); return null; } if (said) toast(said); return x.out || ''; };
  // A list as the verbs print it: a line of column names, then a row a line; a node's begins with lines after a #.
  const rows = out => (out || '').split('\n').filter(l => l && !l.startsWith('#')).slice(1).map(l => l.split('\t'));
  const table = (title, heads, list, none, row) => {
    body.append(el('div', { class: 'fsec', style: 'cursor:default' }, el('span', { text: title })));
    const T = el('table', { class: 'mtbl' });
    T.append(el('tr', {}, ...heads.map(t => el('th', { text: t }))));
    for (const x of list) T.append(row(x));
    if (!list.length) T.append(el('tr', {}, el('td', { class: 'mut', colspan: String(heads.length), text: none })));
    body.append(T);
  };
  // What is shown once and never again: a key, or a member's configuration with its private key.
  const once = (title, text, what, note) => {
    const box = el('textarea', { class: 'inp', readonly: true, spellcheck: 'false', rows: String(Math.min(16, text.split('\n').length + 1)), style: 'height:auto;min-height:0;font-family:var(--mono);font-size:12px;white-space:pre' }); box.value = text;
    const D = modal(title, [el('p', { class: 'mut', style: 'font-size:12.5px;margin-top:0', text: note }), box], [el('span', { style: 'flex:1' }), btn('copy', 'Copy', () => copyText(text, what)), btn(null, 'Close', () => D.close(), 'pri')], true);
  };
  const paint = async () => {
    if (node) {
      const p = await run('mesh', name, 'status');
      body.textContent = '';
      for (const l of (p.out || '').split('\n').filter(l => l.startsWith('#'))) body.append(el('div', { class: 'mut', style: 'font-size:12.5px', text: l.slice(2) }));
      table('Peers', ['Peer', 'Address', 'Reached', 'At', 'Handshake', 'In', 'Out'], p.code ? [] : rows(p.out), p.code ? (p.out || 'The peers could not be read').trim() : 'No peer yet.',
        ([n, a, path, at, hs, rx, tx]) => el('tr', {}, el('td', {}, el('b', { text: n })), el('td', { text: a, style: 'font-family:var(--mono)' }), el('td', { text: path }), el('td', { text: at, style: 'font-family:var(--mono)' }), el('td', { text: hs }), el('td', { text: fmt(+rx) }), el('td', { text: fmt(+tx) })));
      return;
    }
    const [n, k, m, a] = await Promise.all([run('mesh', name, 'nodes'), run('mesh', name, 'key', 'list'), run('mesh', name, 'member', 'list'), run('mesh', name, 'audit', '--since', '7d')]);
    body.textContent = '';
    // Nodes and members come in one list, a member's state saying whose hub carries it.
    const all = n.code ? [] : rows(n.out);
    table('Nodes', ['Node', 'Address', 'Whose', 'State', 'Key ends', 'Tags', ''], all.filter(x => !(x[4] || '').startsWith('member')), n.code ? (n.out || 'The nodes could not be read').trim() : 'No node yet: socketley mesh join on a machine, or a key from below.',
      ([id, nm, addr, user, state, exp, tags]) => el('tr', {}, el('td', {}, el('b', { text: nm })), el('td', { text: addr, style: 'font-family:var(--mono)' }), el('td', { text: user }),
        el('td', {}, el('span', { class: 'chip', text: state })), el('td', { text: exp }), el('td', { class: 'w', text: tags }),
        el('td', { style: 'white-space:nowrap' }, state === 'pending' ? btn(null, 'Approve', async () => { if (await act(['approve', nm], nm + ' approved') !== null) paint(); }, 'sm pri') : btn(null, 'Expire', async () => { if (await ask({ title: 'Expire ' + nm + '?', text: 'Its key ends now: it leaves the network until its person signs in again with socketley mesh login.', ok: 'Expire', danger: true }) && await act(['expire', nm], nm + ' expired') !== null) paint(); }, 'sm'), ' ',
          btn('trash', 'Forget', async () => { if (await ask({ title: 'Forget ' + nm + '?', text: 'It is no node of the network any more, and its address is held back for 30 days.', ok: 'Forget', danger: true }) && await act(['forget', nm], nm + ' forgotten') !== null) paint(); }, 'sm bad'))));
    table('Pre-auth keys', ['Key', 'More than once', 'Ends', 'Used', 'Tags', ''], k.code ? [] : rows(k.out), 'No key: a machine joins with one, or its person signs in with socketley mesh join.',
      ([id, reuse, exp, used, tags]) => el('tr', {}, el('td', { text: id, style: 'font-family:var(--mono)' }), el('td', { text: reuse }), el('td', { text: exp }), el('td', { text: used }), el('td', { class: 'w', text: tags }),
        el('td', {}, btn('trash', 'Revoke', async () => { if (await act(['key', 'revoke', id], 'Key revoked') !== null) paint(); }, 'sm bad'))));
    const reuse = el('input', { type: 'checkbox' }), tags = el('input', { class: 'inp', placeholder: 'tag:server', spellcheck: 'false', autocomplete: 'off', style: 'max-width:220px' });
    body.append(el('div', { class: 'acts', style: 'margin:10px 0 4px;align-items:center' }, btn('plus', 'New key', async () => {
      const t = tags.value.trim(), out = await act(['key', 'create', ...(reuse.checked ? ['--reusable'] : []), ...(t ? ['--tags', t] : [])]);
      if (out === null) return;
      once('A new pre-auth key', out.trim(), 'Key', 'Shown this once. On the machine: socketley mesh join <this coordination> --key <the key>.'); paint();
    }, 'pri'), el('label', { class: 'mut', style: 'font-size:12.5px;display:flex;gap:6px;align-items:center' }, reuse, 'for more than one machine'), tags));
    table('Members with a WireGuard app', ['Member', 'Address', 'Hub', 'Whose', 'Tags', ''], m.code ? [] : rows(m.out), 'No member: a phone or router with a WireGuard app joins through a node that is a hub (--hub).',
      ([nm, addr, hub, keep, user, tags]) => el('tr', {}, el('td', {}, el('b', { text: nm })), el('td', { text: addr, style: 'font-family:var(--mono)' }), el('td', { text: hub }), el('td', { text: user }), el('td', { class: 'w', text: tags }),
        el('td', {}, btn('trash', 'Remove', async () => { if (await ask({ title: 'Remove ' + nm + '?', text: 'Its hub drops it at once; its configuration works no more.', ok: 'Remove', danger: true }) && await act(['member', 'remove', nm], nm + ' removed') !== null) paint(); }, 'sm bad'))));
    const mname = el('input', { class: 'inp', placeholder: 'phone', spellcheck: 'false', autocomplete: 'off', style: 'max-width:220px' });
    const add = async fmt => { const nm = mname.value.trim(); if (!nm) { toast('A member needs a name', 'bad'); return; }
      const out = await act(['member', 'add', nm, '--format', fmt]); if (out === null) return;
      once(fmt === 'qr' ? 'Scan with the WireGuard app' : 'Configuration of ' + nm, out.replace(/\n+$/, ''), 'Configuration', 'Shown this once: it holds the member’s private key, which the coordination does not keep.'); mname.value = ''; paint(); };
    body.append(el('div', { class: 'acts', style: 'margin:10px 0 4px;align-items:center' }, mname, btn('plus', 'Add, as a file', () => add('conf'), 'pri'), btn('plus', 'Add, as a QR code', () => add('qr'))));
    const lines = a.code ? [] : (a.out || '').split('\n').filter(Boolean).map(l => { try { return JSON.parse(l); } catch (e) { return null; } }).filter(Boolean).reverse().slice(0, 50);
    table('The last week', ['When', 'What', 'Whom', 'By'], lines, 'Nothing was done to the network this week.',
      e => el('tr', {}, el('td', { text: new Date(e.at * 1000).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }), style: 'white-space:nowrap' }), el('td', { text: e.event }),
        el('td', { class: 'w', text: e.node || e.member || e.key || e.file || '' }), el('td', { text: e.by || '' })));
  };
  paint();
}

// The fields of `type`, sectioned as the schema says; `conf` fills them for an edit.
function form(type, conf, editing, running) {
  const box = el('div');
  // What a running runtime takes at once; the rest of an edit waits for its next start, and says so.
  const LIVE = new Set(((schema && schema.start_only) || []).includes(type) ? [] : (schema && schema.live) || []);
  const vals = new Map();
  const sections = new Map();
  // A tunnel being edited is an edge or an agent already, and the other's fields are ones it refuses.
  // A mesh runtime alike: a coordination or a node.
  const other = type === 'tunnel' && editing && conf ? (conf.mode === 'agent' ? TUNNEL_EDGE : TUNNEL_AGENT)
    : type === 'mesh' && editing && conf ? (conf.mode === 'node' ? MESH_CONTROL : MESH_NODE) : null;
  for (const f of schema.flags) {
    if (f.hidden || !f.types.includes(type)) continue;
    if (editing && (!f.key || f.flag === '-s')) continue;
    if (other && other.has(f.flag)) continue;
    if (!sections.has(f.section)) sections.set(f.section, []);
    sections.get(f.section).push(f);
  }
  const OPEN = new Set(['Basics', 'Network', TYPES[type] ? TYPES[type][1] : '', 'Server', 'Client', 'Proxy', 'Cache', 'Storage', 'DNS', 'Sync', 'Identity', 'MQTT', 'Metrics', 'MCP', 'Web', 'Stream', 'Search', 'Mesh']);
  // Basics first, then what only this type has, then what every type has.
  const COMMON = ['Basics', 'Network', 'TLS', 'Limits', 'Output'];
  const order = [...sections.keys()].sort((a, b) => (a === 'Basics' ? -1 : b === 'Basics' ? 1 : COMMON.includes(a) - COMMON.includes(b)));
  for (const sec of order) {
    const fs = sections.get(sec);
    const grid = el('div', { class: 'form' });
    let open = OPEN.has(sec) || (editing && fs.some(f => conf && conf[f.key] != null));
    const head = el('div', { class: 'fsec', onclick: () => { open = !open; grid.hidden = !open; head.firstChild.textContent = (open ? '▾ ' : '▸ ') + sec; } }, el('span', { text: (open ? '▾ ' : '▸ ') + sec }));
    grid.hidden = !open;
    for (const f of fs) {
      const key = f.key;
      let cur = conf && key ? conf[key] : undefined;
      if (f.flag === '--health-check' && typeof cur === 'number') cur = HEALTH[cur] || '';
      let input, get;
      if (f.kind === 'switch') {
        const c = el('input', { type: 'checkbox' }); c.checked = cur === true || (!editing && f.flag === '-s');
        input = el('div', { class: 'swrow' }, el('label', { class: 'sw' }, c, el('i')), el('span', { class: 'h', text: f.help }));
        get = () => c.checked;
      } else if (f.kind === 'choice') {
        const s = el('select', { class: 'inp' }, el('option', { value: '', text: '—' }), ...f.choices.split(',').map(c => el('option', { value: c, text: c })));
        s.value = cur == null ? '' : String(cur);
        input = s; get = () => s.value;
      } else {
        const i = el('input', { class: 'inp', placeholder: f.placeholder || '', spellcheck: 'false', autocomplete: 'off' });
        if (cur != null) i.value = Array.isArray(cur) ? cur.join(', ') : f.kind === 'duration' && typeof cur === 'number' ? fromSec(cur) : f.kind === 'size' && typeof cur === 'number' ? fromBytes(cur) : String(cur);
        if (f.kind === 'int') i.inputMode = 'numeric';
        input = i; get = () => i.value.trim();
      }
      const initial = get();
      vals.set(f, { get, initial, key });
      const later = editing && running && key && !LIVE.has(key);
      grid.append(el('label', { class: 'fld2', title: f.flag }, el('span', {}, el('b', { text: f.label, style: 'font-weight:600;color:var(--fg)' }), el('code', { class: 'dim', style: 'font-size:11px', text: f.flag }),
        later ? el('span', { class: 'chip', style: 'font-size:10.5px;margin-left:6px;padding:1px 7px', title: 'A running runtime takes this at its next start', text: key === 'lua_script' ? 'reload' : 'restart' }) : null), input, f.kind !== 'switch' ? el('div', { class: 'h', text: f.help }) : null));
    }
    box.append(head, grid);
  }
  return {
    box,
    // The CLI words of what was filled in, for a create.
    words() {
      const w = [];
      for (const [f, v] of vals) {
        const x = v.get();
        if (f.kind === 'switch') { if (x) w.push(f.flag); continue; }
        if (x === '' || x == null) continue;
        w.push(f.flag, f.kind === 'list' ? x.split(/[\s,]+/).filter(Boolean).join(',') : x);
      }
      return w;
    },
    // The configuration keys changed, as import takes them, for an edit.
    changes() {
      const d = {};
      for (const [f, v] of vals) {
        const x = v.get();
        if (x === v.initial || !v.key) continue;
        if (f.kind === 'switch') d[v.key] = x;
        else if (x === '') d[v.key] = f.kind === 'int' || f.kind === 'duration' || f.kind === 'size' ? 0 : ARRAYS.has(v.key) ? [] : '';
        else if (f.kind === 'int') d[v.key] = +x;
        else if (f.kind === 'duration') d[v.key] = toSec(x) ?? x;
        else if (f.kind === 'size') d[v.key] = toBytes(x) ?? x;
        else if (f.flag === '--health-check') d[v.key] = HEALTH.indexOf(x);
        else if (f.kind === 'list') { const a = x.split(/[\s,]+/).filter(Boolean); d[v.key] = ARRAYS.has(v.key) ? a : a.join(','); }
        else d[v.key] = x;
      }
      return d;
    }
  };
}

// ─── creating ───────────────────────────────────────────────────────────────
function create() {
  crumbs([['New runtime', '#/new']].concat(view.type ? [[(TYPES[view.type] || [0, view.type])[1], null]] : []));
  const C = $('#content'); C.textContent = '';
  if (!me || !me.user) { C.append(el('p', { class: 'mut', text: 'Sign in to make runtimes.' })); return; }
  if (!TYPES[view.type]) {
    C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico('plus')), el('span', { text: 'What should it be?' }))),
      el('div', { class: 'types' }, ...Object.entries(TYPES).map(([k, [i, n, d]]) => el('button', { class: 'ty-card', onclick: () => go('#/new/' + k) }, el('b', {}, ico(i), el('span', { text: n })), el('p', { text: d })))));
    return;
  }
  const type = view.type;
  const name = el('input', { class: 'inp', placeholder: 'my-' + type, spellcheck: 'false', autocomplete: 'off' });
  const f = form(type, null, false);
  const preview = el('div', { class: 'cmd' });
  const out = el('pre', { class: 'out', hidden: true });
  const paint = () => { preview.textContent = 'socketley create ' + type + ' ' + (name.value.trim() || '<name>') + ' ' + f.words().join(' '); };
  for (const n of [name, f.box]) { n.addEventListener('input', paint); n.addEventListener('change', paint); }
  const make = async () => {
    const n = name.value.trim();
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(n) || n.startsWith('.')) { toast('A name is letters, digits, - _ and ., up to 128.', 'bad'); name.focus(); return; }
    out.hidden = true;
    let r;
    try { r = await run('create', type, n, ...f.words()); } catch (e) { fail(e); return; }
    if (r.code) { out.hidden = false; out.textContent = r.out.trim() || 'Failed (' + r.code + ')'; out.scrollIntoView({ block: 'nearest' }); return; }
    toast(n + ' made');
    await loadMeta(); await poll();
    go('#/runtime/' + encodeURIComponent(n));
  };
  C.append(el('section', { class: 'sec' }, el('h2', {}, el('span', { class: 'hb' }, ico(TYPES[type][0])), el('span', { text: 'New ' + TYPES[type][1].toLowerCase() }), el('span', { class: 'n', text: TYPES[type][2] }))),
    el('div', { class: 'panel' }, el('label', { class: 'fld2', style: 'max-width:360px' }, el('span', {}, el('b', { text: 'Name', style: 'color:var(--fg)' })), name), f.box,
      el('div', { class: 'fsec', style: 'cursor:default' }, el('span', { text: 'Command' })), preview, out,
      el('div', { class: 'acts', style: 'margin-top:14px;justify-content:flex-end' }, btn(null, 'Cancel', () => go('#/new')), btn('plus', 'Create', make, 'pri'))));
  paint(); name.focus();
}

// ─── start ──────────────────────────────────────────────────────────────────
async function start() {
  $('#login').hidden = true; $('#app').hidden = false;
  $('#menuB').textContent = ''; $('#menuB').append(ico('menu')); $('#menuB').onclick = () => $('#side').classList.toggle('open');
  try { schema = await (await must(await api('GET', '/api/schema'))).json(); } catch (e) { fail(e); }
  if (me && me.user) loadMeta();
  route();
  poll();
}
(async () => {
  let s;
  try { s = await (await fetch('/api/session')).json(); } catch (e) { $('#login').hidden = false; return; }
  // Without credentials configured the page only shows, and says how to change that.
  if (!s.configured) { me = { user: null }; start(); toast('Read only: set daemon.dashboard_credentials to sign in and change runtimes.', 'spark', 9000); return; }
  if (s.user) { me = { user: s.user, idp_logout: s.idp_logout }; start(); return; }
  if (s.idp_login) { $('#lidp').href = s.idp_login; $('#lidp').hidden = $('#lor').hidden = false; $('#lsb').classList.remove('pri'); }
  $('#login').hidden = false; $('#lk').focus();
})();
</script>
</body>
</html>)HTML";
