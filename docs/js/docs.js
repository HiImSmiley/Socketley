'use strict';
// The documentation: reference.json is generated from man/socketley.1 and runtime_schema.cpp, bench.json from the
// benchmark runs, and content/*.html is the prose written for this site, which places the generated parts with
// <x-man>, <x-entry>, <x-flags>, <x-bench> and <x-cards>.

Object.assign(P, {
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
  client: '<rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2 19.5h20"/>',
  proxy: '<path d="M3 12h6l4-6h8M13 18h8M9 12l4 6"/><path d="m18 3 3 3-3 3M18 15l3 3-3 3"/>',
  cache: '<path d="M13 2.5 4.5 14H11l-1 7.5L18.5 10H12z"/>',
  db: '<path d="M8 3H7a2 2 0 0 0-2 2v4a2 2 0 0 1-2 2 2 2 0 0 1 2 2v4a2 2 0 0 0 2 2h1M16 3h1a2 2 0 0 1 2 2v4a2 2 0 0 0 2 2 2 2 0 0 0-2 2v4a2 2 0 0 1-2 2h-1"/>',
  dns: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  idp: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16.5 6.5l3 3M14.5 8.5l2 2"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
  mqtt: '<circle cx="12" cy="12" r="2"/><path d="M16.2 7.8a6 6 0 0 1 0 8.4M7.8 16.2a6 6 0 0 1 0-8.4M19 5a10 10 0 0 1 0 14M5 19A10 10 0 0 1 5 5"/>',
  metrics: '<path d="M3 3v18h18"/><path d="m7 15 4-4 3 3 5-6"/>',
  tunnel: '<path d="M3 20v-9a9 9 0 0 1 18 0v9"/><path d="M7.5 20v-8a4.5 4.5 0 0 1 9 0v8M2 20h20"/>',
  mcp: '<rect x="4" y="6" width="16" height="12" rx="3"/><path d="M9 11h.01M15 11h.01M9.5 14.5h5M12 6V3.5M8 21h8"/>',
  mesh: '<circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="12" cy="19" r="2"/><path d="M7 6h10M6 8l5 9M18 8l-5 9"/>',
  stream: '<path d="M4 6h12M4 12h16M4 18h9"/><path d="m17 15 3 3-3 3"/>',
  storage: '<ellipse cx="12" cy="5.5" rx="8" ry="2.8"/><path d="M4 5.5v13c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8v-13M4 12c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8"/>',
  web: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01M8 13h8M8 16.5h5"/>',
  term: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
  book: '<path d="M4 4.5A2.5 2.5 0 0 1 6.5 2H20v17H6.5A2.5 2.5 0 0 0 4 21.5z"/><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/>',
  rocket: '<path d="M5 15c-1.5 1.5-2 5-2 5s3.5-.5 5-2M9 15l-3-3c1-4 5-9 12-9 0 7-5 11-9 12z"/><circle cx="15" cy="9" r="1.5"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
  nodes: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M11 7.3 6.3 15.7M13 7.3l4.7 8.4M7.5 18h9"/>',
  bars: '<path d="M5 20V11M10.5 20V5M16 20v-6M21.5 20H2.5"/>',
  pkg: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/>',
  sql: '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.6"/><path d="M4.5 5.5v6c0 1.4 3.4 2.6 7.5 2.6s7.5-1.2 7.5-2.6v-6"/><path d="M4.5 11.5v7c0 1.4 3.4 2.6 7.5 2.6"/><path d="M15 17h6M15 20h4"/>',
  flow: '<rect x="3" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="16" width="7" height="5" rx="1.5"/><path d="M6.5 8v4.5a2 2 0 0 0 2 2h9V16"/><path d="m15 12.5 2.5 2 2.5-2"/>',
});

const RT = [
  ['cache', 'In-memory store on the Redis protocol: strings, lists, sets, hashes, sorted sets, streams, pub/sub', 'Redis, Valkey'],
  ['client', 'Dials a server and holds the connection: TCP, UDP or a unix socket, over TLS, reconnecting', 'Go, Node.js, Python asyncio, tcpkali, socat'],
  ['db', 'JSON documents owned by accounts, over HTTP, with indexes, queries, replicas and backups', 'MongoDB, PocketBase'],
  ['dns', 'Name server for your zones and a resolver for your network: DNSSEC, blocklists, DNS over TLS and HTTPS', 'NSD, Knot'],
  ['idp', 'OpenID Connect provider with its own accounts, second factors, app passwords and SSH certificates', 'Keycloak'],
  ['mail', 'Mail server: SMTP, submission, IMAP, POP3, JMAP and webmail, mailboxes in a storage', 'Postfix and Dovecot'],
  ['mcp', 'A Model Context Protocol server: the tools, resources and prompts its script declares, for AI clients', 'the MCP Python and TypeScript SDKs'],
  ['mesh', 'A private WireGuard network of your machines and devices, through NAT, with rules, routes and relays', 'Tailscale, Headscale, NetBird'],
  ['metrics', 'Time series for years, answered with PromQL over the Prometheus API, with alert rules and logs', 'Prometheus, VictoriaMetrics'],
  ['mqtt', 'MQTT 3.1, 3.1.1 and 5.0 broker on TCP, TLS and WebSocket, with sessions and rules', 'Mosquitto'],
  ['proxy', 'HTTP and TCP reverse proxy: routes by name and path, health checks, retries, mTLS, FastCGI', 'HAProxy, nginx'],
  ['search', 'Full-text, faceted, geo and vector search over the Meilisearch, Elasticsearch and Typesense APIs', 'Meilisearch, Elasticsearch, Typesense'],
  ['server', 'TCP, UDP, WebSocket and HTTP on one port, answered by Lua or by a built-in path', 'Node.js (ws, uWebSockets.js), Go, nginx'],
  ['sql', 'A SQL database that Postgres and MySQL clients, drivers and ORMs connect to as to their own server', 'PostgreSQL'],
  ['storage', 'S3 object storage over a directory, with versioning, replication, a web drive and git', 'MinIO'],
  ['stream', 'Durable event log on the Kafka protocol: topics, groups, transactions, a cluster, tiered storage, NATS and AMQP', 'Kafka, Redpanda'],
  ['sync', 'One job that carries a directory to a storage, from it, or both ways', 'rclone, mc'],
  ['tunnel', 'Makes a machine without an address of its own reachable through an edge it dials', 'frp'],
  ['web', 'Website of files for browsers, with .lua pages and PHP through php-fpm; caching and compression built in', 'nginx'],
];
const RTI = Object.fromEntries(RT.map(r => [r[0], r]));
// The guide page of a benchmark set that is about no runtime type.
const GUIDE_OF = { fleet: 'cluster' };
const OWN_TITLE = { fleet: 'Cluster (several daemons)' };
const OWN_LEAD = { fleet: 'What a cluster of three daemons does when a node fails, during an update, under attack and when placing runtimes. Nothing else does this the same way, so these are socketley\'s own figures, not a comparison.' };
// Why a runtime has no comparison on the benchmarks page.
const NOBENCH = {
};

const NAV = [
  ['Start', [['', 'Overview', 'home'], ['install', 'Install', 'download'], ['tour', 'Ten-minute tour', 'rocket'], ['concepts', 'Concepts', 'layers'], ['how', 'How it works', 'flow'], ['man', 'Manual', 'book']]],
  ['Performance', [['bench', 'Benchmarks', 'bars']]],
  ['Runtimes', RT.map(r => ['rt/' + r[0], r[0], r[0]])],
  ['Guides', [['lua', 'Lua scripting', 'code'], ['deploy', 'Deployment', 'shield'], ['operate', 'Operating it', 'eye'], ['cluster', 'Cluster', 'nodes'], ['sdk', 'SDK: C, C++, Rust, Node', 'pkg'], ['examples', 'Examples', 'folder']]],
  ['Reference', [['cli', 'CLI', 'term'], ['env', 'Environment & files', 'gear']]],
];
// Pages reached from another page rather than the sidebar: every flag at once from the CLI page, a runtime's guide
// from its own page.
const OFFNAV = [['flags', 'All flags', 'list']];
const TITLES = Object.fromEntries([...NAV.flatMap(g => g[1]), ...OFFNAV].map(([h, t]) => [h, t]));
// A guide that belongs to one runtime, shown as a tab of its page: [tab id, tab title, content page].
const RT_GUIDES = { search: [['elasticsearch', 'From Elasticsearch', 'elasticsearch']] };

let REF = null, BENCH = null;
const SEC = new Map();      // section id -> section
const FRAG = new Map();     // section id -> parsed DocumentFragment of its html
const PAGE = new Map();     // content path -> html

const KEEP = new Set(['MCP', 'QUIC', 'ACME', 'DNSSEC', 'OIDC', 'JWT', 'SSH', 'SMTP', 'IMAP', 'POP3', 'JMAP', 'MQTT', 'DNS', 'IDP', 'DB', 'SQL', 'TLS', 'SDK', 'C++', 'IPC', 'JSON', 'HTTP', 'RESP', 'S3', 'CLI', 'API', 'CORS', 'IAM', 'SSE', 'UDP', 'TCP', 'MTLS']);
// The man page's section titles are capitals; on the page they read as a sentence with their acronyms kept.
const acro = w => KEEP.has(w.toUpperCase().replace(/[^A-Z0-9+]/g, '')) || /^[A-Z]+\/\d/.test(w.toUpperCase());
const nice = t => {
  const caps = t === t.toUpperCase();
  return !caps ? t : t.split(' ').map((w, i) => acro(w) ? w : w === 'LUA' ? 'Lua' : i ? w.toLowerCase() : w[0] + w.slice(1).toLowerCase()).join(' ');
};
// A help text's `code` as code, and an example's " - item" runs as lines.
function rich(text) {
  const f = document.createDocumentFragment();
  String(text).split(/(`[^`]+`)/).forEach(part => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) return f.append(el('code', { text: part.slice(1, -1) }));
    // a flag named in the text is not broken after its hyphens
    part.split(/((?<![\w-])--?[a-z][a-z0-9-]*)/).forEach((x, i) => f.append(i % 2 ? el('span', { class: 'nw2', text: x }) : x));
  });
  return f;
}
// Where a value's placeholder may break: after its commas, bars, brackets and slashes, never inside a word.
const brk = t => t.replace(/([,|\]\/=:])/g, '$1\u200b');
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = (v, unit) => {
  if (v == null) return '–';
  if (unit === 'µs' || unit === 'ms' || unit === 's') return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + unit;
  if (unit === 'B' || unit === 'MB' || unit === 'KB') return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ' + unit;
  const a = Math.abs(v);
  const n = a >= 1e9 ? (v / 1e9).toFixed(2) + ' G' : a >= 1e6 ? (v / 1e6).toFixed(2) + ' M' : a >= 1e4 ? (v / 1e3).toFixed(0) + ' K' : a >= 1e3 ? (v / 1e3).toFixed(1) + ' K' : v.toFixed(a >= 100 ? 0 : 1);
  return n + (unit ? ' ' + unit.replace(/^ops\/s$/, '/s') : '');
};

async function getJSON(u) { const r = await fetch(u); if (!r.ok) throw new Error(u + ': ' + r.status); return r.json(); }
async function content(p) {
  if (PAGE.has(p)) return PAGE.get(p);
  // A fetch that fails (as during a deploy) is tried again once and never remembered as an empty page.
  for (let k = 0; k < 2; k++) {
    try {
      const r = await fetch('content/' + p + '.html', { cache: k ? 'reload' : 'default' });
      if (r.ok) { const h = await r.text(); PAGE.set(p, h); return h; }
      if (r.status === 404) return '';
    } catch (e) {}
    await new Promise(res => setTimeout(res, 400));
  }
  throw new Error('This page could not be loaded; reload to try again.');
}

// ─── the man page ──────────────────────────────────────────────────────────────────────────────────────────────────
const TITLE2SEC = new Map();
function frag(id) {
  if (!FRAG.has(id)) {
    const t = document.createElement('template');
    t.innerHTML = SEC.get(id)?.html || '';
    FRAG.set(id, t.content);
  }
  return FRAG.get(id);
}
// Bold section names in the text become links to the section, as a reader of the man page would look them up.
function linkify(root) {
  for (const b of root.querySelectorAll('b')) {
    const t = b.textContent.trim().replace(/\s+/g, ' ');
    const sid = TITLE2SEC.get(t);
    if (sid && !b.closest('a,code')) {
      const a = el('a', { href: '#/man/' + sid }); b.replaceWith(a); a.append(b);
    }
  }
  for (const p of root.querySelectorAll('pre.code')) addCopy(p);
  nowrapFlags(root);
  return root;
}
// A short flag is not broken after its hyphens.
function nowrapFlags(root) {
  for (const c of root.querySelectorAll('code,b')) if (c.textContent.length < 32 && /^-/.test(c.textContent.trim())) c.classList.add('nw');
  // A long path breaks after a slash, not inside a name; <wbr> marks where, and is not copied with the text.
  for (const c of root.querySelectorAll('td code, li code, p code')) {
    if (c.children.length || c.textContent.length < 22 || !c.textContent.includes('/')) continue;
    const parts = c.textContent.split(/(?<=\/)/);
    c.textContent = '';
    parts.forEach((x, i) => { if (i) c.append(document.createElement('wbr')); c.append(x); });
    c.classList.add('pth');
  }
}
function addCopy(p) {
  if (p.querySelector('.cp')) return;
  const b = el('button', { class: 'ib cp', title: 'Copy', 'aria-label': 'Copy', onclick: e => {
    e.stopPropagation();
    navigator.clipboard?.writeText(p.innerText.replace(/\n?$/, '')).then(() => toast('Copied'), fail);
  } }, ico('copy'));
  p.append(b);
}
function manBody(id, full) {
  const d = el('div', { class: 'man' });
  d.append(frag(id).cloneNode(true));
  if (!full) fold1(d, id);
  return linkify(d);
}
// An entry's first sentence, cut at a clause if it runs long: what a row says before it is opened.
function firstLine(t) {
  t = t.replace(/\s+/g, ' ').trim();
  const one = x => (x.match(/^(.+?[.!?])(?=\s+[A-Z(]|$)/) || [, x])[1];
  let s = one(t);
  if (s.length < 30 && t.length > s.length) s += ' ' + one(t.slice(s.length).trim());
  if (s.length > 150) {
    const c = s.slice(0, 150);
    const k = Math.max(c.lastIndexOf('; '), c.lastIndexOf(': '), c.lastIndexOf(' — '), c.lastIndexOf(', '));
    s = (k > 60 ? c.slice(0, k) : c.slice(0, c.lastIndexOf(' '))).replace(/[\s,;:—(]+$/, '') + ' …';
  }
  return s;
}
// What a row names an entry by: its synopsis up to the first optional part, at most a few words.
function shortTerm(t) {
  let s = t.replace(/\s+/g, ' ').split(/ \[| \/ | \| /)[0].replace(/(?<!\.)[.,]$/, '');
  if (s.length > 42) s = s.slice(0, s.lastIndexOf(' ', 40) > 10 ? s.lastIndexOf(' ', 40) : 40).replace(/[,\s]+$/, '') + ' …';
  return s;
}
function openEnt(n) {
  if (!n?.classList.contains('c')) return;
  n.classList.add('open');
  n.querySelectorAll('details').forEach(d => d.open = true);
}
// Each entry of a section becomes one row: name and first sentence; a click opens the whole entry in place.
// Entries the manual calls test hooks or aids go together at the end, folded.
function fold1(d, sid) {
  const meta = new Map((SEC.get(sid)?.entries || []).map(e => [sid + '/' + e.id, e]));
  const tests = [];
  for (const n of d.querySelectorAll('.ent')) {
    const e = meta.get(n.id);
    if (!e) continue;
    const st = shortTerm(e.term);
    const head = el('div', { class: 'er', role: 'button', tabindex: '0', 'aria-expanded': 'false' },
      el('code', { class: 'tm', text: st }), el('span', { class: 'fs', text: firstLine(e.summary) }), ico('chev', 'chev'));
    const flip = () => {
      if (n.classList.contains('open')) n.classList.remove('open'); else openEnt(n);
      head.setAttribute('aria-expanded', n.classList.contains('open'));
    };
    head.onclick = ev => { if (!ev.target.closest('a')) flip(); };
    head.onkeydown = ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); flip(); } };
    n.prepend(head);
    n.classList.add('c');
    if (st === e.term.replace(/\s+/g, ' ').replace(/(?<!\.)[.,]$/, '')) n.classList.add('same');
    if (/^A test (hook|aid)\b/.test(e.summary)) tests.push(n);
  }
  if (tests.length) {
    const box = el('details', { class: 'tests' }, el('summary', {}, ico('chev'), el('span', { text: 'For socketley\'s own tests' }), el('span', { class: 'n', text: tests.length + ' entries' })));
    for (const n of tests) box.append(n);
    d.append(box);
  }
}
// Opens or closes every entry under root; the button says which it will do next.
function expandAll(root) {
  const b = el('button', { class: 'btn sm xa' }, el('span', { text: 'Open all' }));
  b.onclick = () => {
    const open = b.textContent === 'Open all';
    for (const n of root.querySelectorAll('.ent.c')) open ? openEnt(n) : n.classList.remove('open');
    for (const t of root.querySelectorAll('details.tests')) t.open = open;
    b.firstChild.textContent = open ? 'Close all' : 'Open all';
  };
  return b;
}
function entryNode(ref) {
  const [sid] = ref.split('/');
  const n = frag(sid).querySelector('[id="' + CSS.escape(ref) + '"]');
  if (!n) return null;
  const d = el('div', { class: 'man' });
  const c = n.cloneNode(true);
  c.querySelector('details')?.setAttribute('open', '');
  d.append(c);
  return linkify(d);
}
function subsOf(id) { return REF.sections.filter(s => s.parent === id && s.level === 2); }
function foldSec(s, open) {
  const n = s.entries.length;
  const d = el('details', { class: 'msec', id: 'sec:' + s.id },
    el('summary', {}, ico('chev'), el('span', { text: nice(s.title) }),
      el('span', { class: 'n', text: n ? n + (n === 1 ? ' entry' : ' entries') : Math.max(1, Math.round(s.words / 220)) + ' min read' })));
  if (open) d.open = true;
  let filled = false;
  const fill = () => { if (!filled) { filled = true; d.append(manBody(s.id)); } };
  d.addEventListener('toggle', () => d.open && fill());
  if (open) fill();
  return d;
}

// ─── flags ─────────────────────────────────────────────────────────────────────────────────────────────────────────
const LETTER = { server: 'S', client: 'C', proxy: 'P', cache: 'K', storage: 'T', dns: 'D', sync: 'Y', idp: 'I', db: 'B', mqtt: 'M', mail: 'E', tunnel: 'U', metrics: 'R', mcp: 'X', web: 'W', search: 'H', stream: 'L', mesh: 'N', sql: 'Q' };
// One flag a row: the flag with what it takes, then what it is; a click opens its entry in the manual beneath.
function flagRow(f, rt, opts = {}) {
  const ref = rt ? f.ref[rt] : (Object.values(f.ref).find(Boolean) || '');
  // What it takes, as the manual's entry names it (-p port), else the kind of value.
  const [sid, eid] = (ref || '').split('/');
  const term = eid ? (SEC.get(sid)?.entries.find(e => e.id === eid)?.term || '') : '';
  const arg = term.startsWith(f.flag + ' ') ? term.slice(f.flag.length + 1).split(' / ')[0] : '';
  const takes = f.kind === 'switch' ? '' : (arg || f.kind);
  const tr = el('tr', { class: 'f', id: 'flag:' + (rt || 'all') + ':' + f.flag, 'data-q': (f.flag + ' ' + f.aliases.join(' ') + ' ' + f.label + ' ' + f.help + ' ' + f.group).toLowerCase() },
    el('td', { class: 'fl' }, el('code', { text: f.flag }), takes && !f.choices.length ? el('span', { class: 'ph2', text: brk(takes) }) : null,
      f.aliases.length ? el('span', { class: 'al', text: f.aliases.join(', ') }) : null),
    el('td', { class: 'tx' }, ico('chev', 'chev'), el('span', { class: 'lb', text: f.label }), el('span', { class: 'hp' }, ' — ', rich(f.help)),
      f.choices.length ? el('div', { class: 'ch' }, f.choices.map(c => el('span', { text: c }))) : null),
    opts.matrix ? el('td', { class: 'mx' }, el('div', { class: 'tmx' }, RT.map(([t]) => el('i', { class: f.types.includes(t) ? 'on' : '', title: t, text: LETTER[t] })))) : null);
  let x = null;
  tr.onclick = () => {
    if (x) { x.remove(); x = null; tr.classList.remove('open'); return; }
    const n = ref ? entryNode(ref) : null;
    x = el('tr', { class: 'x' }, el('td', { colspan: opts.matrix ? 3 : 2 },
      n || el('p', { class: 'mut', text: 'No entry of its own in the manual.' }),
      ref ? el('p', { class: 'src' }, el('a', { href: '#/man/' + ref, text: 'In the manual: ' + nice(SEC.get(ref.split('/')[0])?.title || '') + ' →' })) : null));
    tr.after(x); tr.classList.add('open');
  };
  return tr;
}
function flagTable(rt, opts = {}) {
  const rows = REF.flags.filter(f => !f.hidden && (!rt || f.types.includes(rt)));
  const box = el('div', {});
  const q = el('input', { class: 'inp', placeholder: 'Filter flags', 'aria-label': 'Filter flags', spellcheck: 'false' });
  const cnt = el('span', { class: 'n' });
  box.append(el('div', { class: 'fbar' }, q, cnt));
  const groups = [];
  for (const f of rows) { let g = groups.find(g => g[0] === f.group); if (!g) groups.push(g = [f.group, []]); g[1].push(f); }
  const parts = [];
  for (const [g, fs] of groups) {
    const h = el('div', { class: 'fgrp', text: g });
    const t = el('table', { class: 'ftbl' }, el('tbody', {}, fs.map(f => flagRow(f, rt, opts))));
    parts.push([h, t]); box.append(h, t);
  }
  const apply = () => {
    const s = q.value.trim().toLowerCase(); let n = 0;
    for (const [h, t] of parts) {
      let any = 0;
      for (const tr of t.querySelectorAll('tr.f')) { const on = !s || tr.dataset.q.includes(s); tr.hidden = !on; if (tr.nextSibling?.classList?.contains('x')) tr.nextSibling.hidden = !on; any += on; }
      h.hidden = t.hidden = !any; n += any;
    }
    cnt.textContent = s ? n + ' of ' + rows.length : rows.length + ' flags';
  };
  q.oninput = apply; apply();
  box.filter = v => { q.value = v; apply(); };
  return box;
}

// ─── benchmarks ────────────────────────────────────────────────────────────────────────────────────────────────────
// A server's name without its versions or what is in brackets: "Postfix 3.10.6 + Dovecot 2.4.2" is Postfix + Dovecot.
const short = a => a.replace(/ \([^)]*\)/g, '').replace(/ (v?\d+\.\d[\w.+~-]*|\d{4}-\d\d-\d\d)/g, '').trim();
function benchSet(s) {
  const arms = s.arms;
  // CPU beside every rate, unless every rate of the set cost the same: then it is said once, above the table.
  const cpus = s.rows.flatMap(r => r.cpu || []).filter(v => v != null);
  const oneCpu = cpus.length && cpus.every(v => v.toFixed(2) === cpus[0].toFixed(2)) ? cpus[0] : null;
  const head = el('tr', {}, el('th', { text: '' }), arms.map(a => el('th', { text: short(a) })),
    arms.slice(1).map(a => el('th', { text: 'vs ' + short(a) })));
  const body = s.rows.map(r => el('tr', {}, el('td', { text: r.name }),
    arms.map((a, k) => el('td', { class: k ? '' : 'us', 'data-l': short(a) }, el('div', { class: 'v', text: fmt(r.v[k], r.unit || s.unit) }),
      r.cpu?.[k] != null && oneCpu == null ? el('div', { class: 'cpu', text: r.cpu[k].toFixed(2) + ' cores' }) : null)),
    arms.slice(1).map((a, k) => {
      const q = r.r?.[k];
      if (!q) return el('td', { text: '–' });
      const cls = q[1] > 1 ? 'up' : q[2] < 1 ? 'dn' : 'eq';
      return el('td', { class: 'rt ' + cls, 'data-l': 'vs ' + short(arms[k + 1]), title: 'From ' + q[1].toFixed(2) + '× to ' + q[2].toFixed(2) + '× across the passes' }, q[0].toFixed(2) + '×', el('span', { class: 'ci', text: q[1].toFixed(2) + '–' + q[2].toFixed(2) }));
    })));
  // With two or more servers to compare against, the same table stacked: one line a server under each row, its
  // ratio beside it. It is the form a card falls back to when the wide table would not fit.
  const vsCell = q => {
    if (!q) return el('td', { text: '–' });
    const cls = q[1] > 1 ? 'up' : q[2] < 1 ? 'dn' : 'eq';
    return el('td', { class: 'rt ' + cls, title: 'From ' + q[1].toFixed(2) + '× to ' + q[2].toFixed(2) + '× across the passes' }, q[0].toFixed(2) + '×', el('span', { class: 'ci', text: q[1].toFixed(2) + '–' + q[2].toFixed(2) }));
  };
  const valCell = (r, k, cls) => el('td', { class: cls }, el('div', { class: 'v', text: fmt(r.v[k], r.unit || s.unit) }),
    r.cpu?.[k] != null && oneCpu == null ? el('div', { class: 'cpu', text: r.cpu[k].toFixed(2) + ' cores' }) : null);
  const n = arms.length - 1;
  const stk = n > 1 ? el('div', { class: 'mtw s2' }, el('table', { class: 'btbl stk' },
    el('thead', {}, el('tr', {}, el('th', { text: '' }), el('th', { text: short(arms[0]) }), el('th', { class: 'ag', colspan: '3', text: 'compared with' }))),
    el('tbody', {}, s.rows.flatMap((r, i) => arms.slice(1).map((a, k) => el('tr', { class: (k < n - 1 ? 'in' : '') + (i === s.rows.length - 1 ? ' end' : '') },
      k ? null : el('td', { rowspan: String(n), text: r.name }),
      k ? null : Object.assign(valCell(r, 0, 'us'), { rowSpan: n }),
      el('td', { class: 'arm', text: short(a) }), valCell(r, k + 1, ''), vsCell(r.r?.[k]))))))) : null;
  const meta = [arms.slice(1).join(', '), oneCpu != null ? 'each on ' + (+oneCpu.toFixed(2) === 1 ? 'one core' : oneCpu.toFixed(2) + ' cores') : '', s.passes ? s.passes + ' passes' : '', s.date, s.commit ? 'socketley ' + s.commit : ''].filter(Boolean);
  const notes = el('details', { class: 'bn' }, el('summary', { text: 'How it was measured' }),
    el('p', { text: [s.tool, s.pin].filter(Boolean).join('; ') + '.' }));
  if (s.note) { const p = el('p'); p.innerHTML = s.note; notes.append(p); }
  // The same rows for a narrow card: one grid for the whole set, so every column lines up; a line a server.
  const comp = el('div', { class: 'bcomp' }, s.rows.flatMap((r, i) => [el('div', { class: 'bn2' + (i ? '' : ' first'), text: r.name }),
    ...arms.flatMap((a, k) => {
      const q = k ? r.r?.[k - 1] : null;
      const cls = q ? (q[1] > 1 ? 'up' : q[2] < 1 ? 'dn' : 'eq') : '';
      return [el('span', { class: 'a' + (k ? '' : ' us'), text: short(a) }),
        el('span', { class: 'v' + (k ? '' : ' us'), text: fmt(r.v[k], r.unit || s.unit) }),
        el('span', { class: 'q ' + cls, text: q ? q[0].toFixed(2) + '×' : '' }),
        el('span', { class: 'ci', text: q ? q[1].toFixed(2) + '–' + q[2].toFixed(2) : '' })];
    })]));
  // A set of socketley's own figures alone, with nothing run beside it: a list of measurements, not a comparison.
  if (arms.length === 1) {
    const own = el('div', { class: 'bset own', id: 'bench:' + s.id }, el('h3', {}, el('span', { text: s.title })),
      el('div', { class: 'meta', text: ['measured on socketley alone, nothing to compare with', s.passes ? (s.passes === 1 ? 'one pass' : s.passes + ' passes') : '', s.date].filter(Boolean).join(' · ') }),
      el('div', { class: 'ownl' }, s.rows.map(r => el('div', { class: 'or' }, el('span', { class: 'n', text: r.name }), el('span', { class: 'v', text: fmt(r.v[0], r.unit || s.unit) })))),
      s.caveat ? el('p', { class: 'cav', text: '⚠ ' + s.caveat[0].toUpperCase() + s.caveat.slice(1) + '.' }) : null, notes);
    return own;
  }
  const card = el('div', { class: 'bset' + (arms.length > 2 ? ' a3' : ''), id: 'bench:' + s.id },
    el('h3', {}, el('span', { text: s.title })),
    el('div', { class: 'meta', text: meta.join(' · ') }),
    el('div', { class: 'mtw s1' }, el('table', { class: 'btbl' + (arms.length > 2 ? ' a3' : '') }, el('thead', {}, head), el('tbody', {}, body))), stk, comp,
    s.caveat ? el('p', { class: 'cav', text: '⚠ ' + s.caveat[0].toUpperCase() + s.caveat.slice(1) + '.' }) : null,
    notes);
  FIT?.observe(card);
  return card;
}
// A card shows the wide table while it fits, else the stacked one while that fits, else the compact rows.
const over = m => m.scrollWidth > m.clientWidth + 1;
const FIT = typeof ResizeObserver === 'function' ? new ResizeObserver(es => {
  for (const { target: b } of es) {
    const w = b.querySelector('.mtw.s1'), t = b.querySelector('.mtw.s2');
    b.classList.remove('stk', 'cmp');
    if (!over(w)) continue;
    if (t) { b.classList.add('stk'); if (!over(t)) continue; }
    b.classList.add('cmp');
  }
}) : null;
function benchLegend(page) {
  return el('div', { class: 'legend' },
    el('div', { class: 'lx' }, el('b', { text: '×' }), ' is how many times better socketley did: more per second, or less time, memory or CPU. Above 1× it is ahead.'),
    el('span', {}, el('i', { class: 'dot', style: 'background:var(--ok)' }), 'ahead in every pass'),
    el('span', {}, el('i', { class: 'dot', style: 'background:var(--mut)' }), 'no clear difference'),
    el('span', {}, el('i', { class: 'dot', style: 'background:var(--bad)' }), 'behind in every pass'),
    page ? el('span', {}, el('b', { class: 'warn2', text: '⚠' }), 'read its note before quoting it') : null);
}
function benchFor(rt, legend = true) {
  const sets = (BENCH?.sets || []).filter(s => !rt || s.runtime === rt);
  const box = el('div', {});
  if (!sets.length) {
    box.append(el('div', { class: 'bnone', text: NOBENCH[rt] || (RTI[rt]?.[2] ? 'Not measured on the current build yet. The comparison planned is against ' + RTI[rt][2] + '.' : 'No comparison is published for this runtime.') }));
    return box;
  }
  // The legend explains ratios, which a set of socketley's own figures alone does not have.
  if (legend && sets.some(s => s.arms.length > 1)) box.append(benchLegend());
  for (const s of sets) box.append(benchSet(s));
  return box;
}

// ─── pages ─────────────────────────────────────────────────────────────────────────────────────────────────────────
async function place(root) {
  for (const x of root.querySelectorAll('x-man')) {
    const id = x.getAttribute('s'), s = SEC.get(id);
    if (!s) { x.replaceWith(el('p', { class: 'bad2', text: 'missing section ' + id })); continue; }
    const out = el('div', {});
    if (x.hasAttribute('fold')) out.append(foldSec(s, x.hasAttribute('open')));
    else if (!x.hasAttribute('subs-only')) out.append(manBody(id));
    if (x.hasAttribute('subs') || x.hasAttribute('subs-only')) for (const c of subsOf(id)) out.append(foldSec(c, false));
    // general: the entries about one runtime type left out, as each type's CLI tab lists them.
    if (x.hasAttribute('general')) {
      const types = new Set([...RT.map(r => r[0]), 'edge', 'login', 'ssh-cert', 'search-reindex', 'server,']);
      const meta = new Map((s.entries || []).map(e => [id + '/' + e.id, e]));
      for (const n of [...out.querySelectorAll('.ent')]) {
        const e = meta.get(n.id);
        if (e && types.has(e.term.split(/\s/)[0])) n.remove();
      }
    }
    x.replaceWith(out);
  }
  for (const x of root.querySelectorAll('x-entry')) x.replaceWith(entryNode(x.getAttribute('e')) || el('p', { class: 'bad2', text: 'missing entry ' + x.getAttribute('e') }));
  for (const x of root.querySelectorAll('x-flags')) x.replaceWith(flagTable(x.getAttribute('rt') || '', { matrix: !x.getAttribute('rt') }));
  for (const x of root.querySelectorAll('x-bench')) x.replaceWith(benchFor(x.getAttribute('rt') || ''));
  for (const x of root.querySelectorAll('x-cards')) x.replaceWith(rtCards());
  for (const x of root.querySelectorAll('x-rtcli')) x.replaceWith(el('div', { class: 'cards' }, RT.map(([id]) => {
    // A cache's data commands (get, set, ...) are its own too, though they come from another list.
    const n = (REF.cli?.verbs || []).filter(v => v.type === id).length + (REF.cli?.types || []).filter(v => v.type === id).length +
      (id === 'cache' ? (REF.cli?.cache || []).length : 0);
    return el('a', { class: 'tcard', href: '#/rt/' + id + '/cli' }, el('b', {}, el('span', { class: 'hb' }, ico(id)), id),
      el('p', { text: n ? n + (n === 1 ? ' command' : ' commands') : 'only the commands every runtime has' }));
  })));
  for (const x of root.querySelectorAll('x-glance')) x.replaceWith(glance());
  for (const x of root.querySelectorAll('x-index')) {
    const sid = x.getAttribute('s');
    const top = (SEC.get(sid)?.entries || []).filter(e => x.hasAttribute('all') || !/^(-|type$|name$|port$|path$)/.test(e.term));
    const seen = new Set();
    x.replaceWith(el('div', { class: 'chips' }, top.filter(e => { const k = e.term.split(' ')[0].replace(/\(.*$/, '()').replace(/,$/, ''); if (seen.has(k)) return false; seen.add(k); return true; }).map(e => el('a', { href: '#/man/' + sid + '/' + e.id, title: e.summary, onclick: ev => {
      const n = document.getElementById(sid + '/' + e.id);
      if (n) { ev.preventDefault(); openEnt(n); n.scrollIntoView({ block: 'start' }); n.classList.add('hl'); }
    } }, el('span', {}, el('b', { text: e.term.split(' ')[0].replace(/\(.*$/, '()').replace(/,$/, '').slice(0, 40) }))))));
  }
  for (const p of root.querySelectorAll('pre.code')) addCopy(p);
  nowrapFlags(root);
  // A table of three or more columns stacks on a phone: each cell on a line of its own, named by its column.
  for (const t of root.querySelectorAll('table.kv')) {
    const head = [...(t.querySelector('tr')?.children || [])].map(c => c.textContent.trim());
    if (head.length < 3) continue;
    t.classList.add('kv3');
    for (const tr of [...t.querySelectorAll('tr')].slice(1)) [...tr.children].forEach((c, i) => c.dataset.l = head[i] || '');
  }
}
// One row of each runtime's benchmarks, the one its set names as its headline, chosen before the numbers were in.
function glance(caption = true) {
  const tiles = el('div', { class: 'tiles' }), shown = new Set();
  for (const s of [...(BENCH?.sets || [])].sort((x, y) => x.runtime.localeCompare(y.runtime))) {
    // One tile a runtime, and only against another server: socketley against itself is no headline.
    if (s.headline == null || shown.has(s.runtime) || /^socketley/.test(s.arms[1] || '')) continue;
    shown.add(s.runtime);
    const r = s.rows[s.headline], q = r?.r?.[0];
    if (!q) continue;
    tiles.append(el('a', { class: 'tile', href: '#/rt/' + s.runtime + '/benchmarks', title: r.name + (s.caveat ? ' — ' + s.caveat : '') },
      el('div', { class: 'k' }, s.runtime, s.caveat ? el('span', { class: 'warn', text: '⚠' }) : null),
      el('div', { class: 'v ' + (q[1] > 1 ? 'ok2' : q[2] < 1 ? 'bad2' : 'eq2') }, q[0].toFixed(1) + '×'),
      el('div', { class: 's', text: 'vs ' + short(s.arms[1]) })));
  }
  if (!tiles.children.length) return el('p', { class: 'mut', text: 'Benchmarks are being measured.' });
  return caption ? el('div', {}, tiles, el('p', { class: 'src', text: '× is how many times better socketley did than the server named; ⚠ marks a result with a caveat in its notes.' })) : tiles;
}
function rtCards() {
  return el('div', { class: 'cards' }, RT.map(([id, d, vs]) => el('a', { class: 'tcard', href: '#/rt/' + id },
    el('b', {}, el('span', { class: 'hb' }, ico(id)), id), el('p', { text: d }), vs ? el('div', { class: 'ref', text: 'vs ' + vs }) : null)));
}
// The head of a page: what part it belongs to, its title, one line on what it holds, and a few facts.
function pageHead(kick, title, lead, chips = [], icon, acts) {
  return el('header', { class: 'ph' }, el('div', { class: 'kick', text: kick }),
    el('h1', {}, icon ? el('span', { class: 'hb' }, ico(icon)) : null, title),
    lead ? el('p', { class: 'lead', text: lead }) : null,
    chips.length ? el('div', { class: 'stats' }, chips.map(c => el('span', { class: 'chip' }, el('span', { text: c })))) : null,
    acts || null);
}
function prose(h) { const d = el('div', { class: 'prose' }); d.innerHTML = h; return d; }
const slug = t => t.toLowerCase().replace(/<[^>]+>/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
// The text of a page beside its contents: every h2 and h3 of it, the one in view marked as the page scrolls.
function article(C, main, opts = {}) {
  const heads = [...main.querySelectorAll(opts.heads || '.prose>h2,.prose>h3,h2.h2')].filter(h => !h.closest('.ftbl,.bset,details'));
  const wrap = el('div', { class: 'page' }, main);
  if (heads.length >= (opts.min || 3)) {
    const toc = el('nav', { class: 'toc' }, el('div', { class: 't', text: 'On this page' }));
    for (const h of heads) {
      if (!h.id) h.id = 'h-' + slug(h.textContent);
      toc.append(el('a', { href: '#', class: h.tagName === 'H3' ? 'l3' : '', 'data-for': h.id, text: h.textContent.trim(),
        onclick: e => { e.preventDefault(); h.scrollIntoView({ block: 'start', behavior: 'smooth' }); } }));
    }
    wrap.classList.add('wtoc'); wrap.append(toc);
    spy(heads, toc);
  }
  C.append(wrap);
  return wrap;
}
let SPY = null;
function spy(heads, toc) {
  const S = $('#scroll');
  if (SPY) S.removeEventListener('scroll', SPY);
  SPY = () => {
    const top = S.getBoundingClientRect().top + 90;
    let cur = heads[0];
    for (const h of heads) if (h.getBoundingClientRect().top <= top) cur = h;
    for (const a of toc.querySelectorAll('a')) a.classList.toggle('on', a.dataset.for === cur.id);
  };
  S.addEventListener('scroll', SPY, { passive: true });
  requestAnimationFrame(SPY);
}

async function pageHome(C) {
  const nflags = REF.flags.filter(f => !f.hidden).length;
  C.append(pageHead('Documentation', 'socketley', 'One Linux daemon and CLI that runs your servers, proxies, caches, storage, databases, DNS, sign-in, MQTT, mail, metrics, tunnels and MCP — each a runtime made with one command.',
    [...(REF.version ? ['version ' + REF.version] : []), RT.length + ' runtime types', nflags + ' flags', 'io_uring', 'Lua scripting', 'Linux'], null,
    el('div', { class: 'acts' }, el('a', { class: 'btn pri', href: '#/install' }, el('span', { text: 'Install' })),
      el('a', { class: 'btn', href: '#/tour' }, el('span', { text: 'Ten-minute tour' })),
      el('a', { class: 'btn', href: '#/concepts' }, el('span', { text: 'Concepts' })))));
  const main = el('div', { class: 'main' }, prose(await content('home')));
  await place(main);
  article(C, main, { min: 99 });
}
async function pageContent(C, name, title, kick, sub, icon) {
  C.append(pageHead(kick, title, sub, [], icon));
  const main = el('div', { class: 'main' }, prose(await content(name)));
  await place(main);
  article(C, main);
}
const TABS = [['overview', 'Overview'], ['start', 'Start'], ['cli', 'CLI'], ['lua', 'Lua'], ['flags', 'Flags'], ['benchmarks', 'Benchmarks'], ['more', 'In depth']];
// Whether a runtime type takes a script of callbacks (--lua), from the flags it has.
const scripted = rt => REF.flags.some(f => f.flag === '--lua' && f.types.includes(rt));
async function pageRuntime(C, rt, tab) {
  const r = RTI[rt]; if (!r) return notFound(C);
  const flags = REF.flags.filter(f => !f.hidden && f.types.includes(rt));
  const sets = (BENCH?.sets || []).filter(s => s.runtime === rt);
  const top = REF.sections.find(s => s.id === rt + '-flags');
  const subs = top ? subsOf(top.id) : [];
  const verbs = (REF.cli?.verbs || []).filter(v => v.type === rt), tcmds = (REF.cli?.types || []).filter(v => v.type === rt);
  const guides = RT_GUIDES[rt] || [];
  // A tab is shown only where it has something: no benchmarks tab for a runtime nothing was measured against.
  const page = splitStart(await content('rt/' + rt) || '');
  const tabs = [...TABS.filter(([id]) => id === 'overview' || (id === 'start' && page.start) || id === 'cli' || id === 'flags' || (id === 'lua' && (scripted(rt) || luaNames(rt).length || LUA_PART[rt])) ||
    (id === 'benchmarks' && sets.length) || (id === 'more' && subs.length)), ...guides.map(([id, t]) => [id, t])];
  if (tab === 'manual') tab = 'more';
  if (!tabs.some(t => t[0] === tab)) tab = 'overview';
  C.append(pageHead('Runtime', rt, r[1] + '.', [], rt));
  const ncli = verbs.length + tcmds.length + (rt === 'cache' ? (REF.cli?.cache || []).length : 0);
  C.append(el('nav', { class: 'tabs' }, tabs.map(([id, t]) => el('a', { href: '#/rt/' + rt + (id === 'overview' ? '' : '/' + id), class: id === tab ? 'on' : '' },
    t, id === 'flags' ? el('span', { class: 'n', text: flags.length }) : id === 'cli' && ncli ? el('span', { class: 'n', text: ncli }) : null))));
  const main = el('div', { class: 'main' });
  const whole = top ? el('p', { class: 'src' }, el('a', { href: '#/man/' + top.id, text: 'The whole ' + nice(top.title) + ' section of the manual →' })) : null;
  const guide = guides.find(g => g[0] === tab);
  if (tab === 'overview') {
    main.append(prose(page.overview));
    if (page.start) main.append(el('p', { class: 'next' }, el('a', { class: 'btn pri', href: '#/rt/' + rt + '/start' }, el('span', { text: 'Set one up →' }))));
  } else if (tab === 'start') {
    main.append(prose(page.start));
    if (!sets.length && NOBENCH[rt]) main.append(el('p', { class: 'src', text: 'No benchmark: ' + NOBENCH[rt][0].toLowerCase() + NOBENCH[rt].slice(1) }));
  } else if (tab === 'cli') {
    main.append(cliTab(rt, verbs, tcmds));
  } else if (tab === 'lua') {
    main.append(luaTab(rt));
  } else if (tab === 'flags') {
    main.append(el('p', { class: 'sub' }, 'Every flag ' + an(rt) + ' ' + rt + ' takes, grouped as in the dashboard\'s create form: give them to ', el('code', { text: 'socketley create ' + rt + ' <name>' }), ' or change them later with ', el('code', { text: 'socketley edit <name>' }), '. Click one for its full entry in the manual.'), el('x-flags', { rt }), whole);
  } else if (tab === 'benchmarks') {
    main.append(el('p', { class: 'sub' }, 'Against ' + r[2] + ', on one machine, in one run. ', el('a', { href: '#/bench', text: 'How every benchmark is made →' })), el('x-bench', { rt }));
  } else if (guide) {
    main.append(prose(await content(guide[2]) || ''));
  } else {
    main.append(el('p', { class: 'sub', text: 'Topics from the manual\'s ' + nice(top.title) + ' section, beyond the flags.' }));
    for (const c of subs) main.append(foldSec(c, false));
    main.append(whole);
  }
  await place(main);
  article(C, main, tab === 'cli' || tab === 'lua' ? { heads: 'h2.h2' } : {});
}

// A runtime's page holds its overview and, in <section class="start">, how to set one up, which is a tab of its own.
// A page without that section has its setup as the commands right after its lead, before its first heading.
function splitStart(html) {
  const t = document.createElement('template'); t.innerHTML = html;
  const f = t.content;
  const sec = f.querySelector('section.start');
  const out = d => { const w = document.createElement('div'); w.append(d); return w.innerHTML; };
  if (sec) { const start = document.createDocumentFragment(); start.append(...sec.childNodes); sec.remove(); return { overview: out(f), start: out(start) }; }
  const start = document.createDocumentFragment();
  for (let n = f.firstElementChild; n && n.tagName !== 'H2';) {
    const next = n.nextElementSibling;
    if (!n.classList.contains('lead')) start.append(n);
    n = next;
  }
  return start.childNodes.length ? { overview: out(f), start: out(start) } : { overview: html, start: '' };
}

// ─── a runtime's commands ──────────────────────────────────────────────────────────────────────────────────────────
// A command as it is typed: the program, then what is named, then what the user fills in, each set apart.
function cmdLine(parts) {
  const code = el('code', { class: 'cmd' });
  for (const [t, cls] of parts) code.append(cls ? el('span', { class: cls, text: t }) : document.createTextNode(t));
  return code;
}
function usageParts(u) {
  // <placeholder> in italics, [optional] dimmed, the rest as typed.
  const out = [];
  for (const piece of u.split(/(<[^>]+>|\[|\]|\|)/)) {
    if (!piece) continue;
    if (/^<.+>$/.test(piece)) out.push([piece.slice(1, -1), 'ph']);
    else if (piece === '[' || piece === ']' || piece === '|') out.push([piece, 'op']);
    else out.push([piece, '']);
  }
  return out;
}
function cmdRow(head, usage, about, ref, id) {
  const row = el('div', { class: 'cmdr', id }, el('div', { class: 'cl' }, cmdLine([...head, ...usageParts(usage)])),
    el('p', { class: 'ab' }, rich(about)));
  if (ref) {
    let open = null;
    const more = el('button', { class: 'more2' }, el('span', { text: 'Details' }), ico('chev'));
    more.onclick = () => {
      if (open) { open.remove(); open = null; more.classList.remove('on'); return; }
      open = el('div', { class: 'cx' }, entryNode(ref) || el('p', { class: 'mut', text: 'No entry of its own in the manual.' }),
        el('p', { class: 'src' }, el('a', { href: '#/man/' + ref, text: 'In the manual →' })));
      row.append(open); more.classList.add('on');
    };
    row.querySelector('.ab').append(' ', more);
  }
  return row;
}
// The name a runtime of this type has in the examples: "mysql" would say the wrong protocol for a PostgreSQL server.
// "an idp", "an mcp", "an mqtt": the names said as letters that start with a vowel sound.
const an = rt => (['idp', 'mcp', 'mqtt'].includes(rt) ? 'an' : 'a');
const An = rt => (an(rt) === 'an' ? 'An' : 'A');
function exampleName(rt) { return { sql: 'pg', stream: 'events', search: 'search' }[rt] || 'my' + rt; }
function cliTab(rt, verbs, tcmds) {
  const box = el('div', { class: 'clitab' });
  const NAME = exampleName(rt);
  box.append(el('p', { class: 'sub' }, 'What you type to work with ' + an(rt) + ' ' + rt + ' runtime. ', el('span', { class: 'ph' }, 'name'),
    ' stands for the name you gave it with ', el('code', { text: 'create' }), ' (below: ', el('code', { text: NAME }), '). ',
    el('code', { text: 'socketley ' + NAME + ' help' }), ' prints the same list in the terminal.'));
  box.append(el('h2', { class: 'h2', text: 'Make one' }),
    cmdRow([['socketley ', 'pg'], ['create ', ''], [rt + ' ', 'ty']], '<name> [flags] [-s]', 'Makes ' + an(rt) + ' ' + rt + ' runtime of that name with the flags given (see the Flags tab); -s starts it at once. Its settings stay across restarts of the daemon.', 'commands/create-type-name'));
  if (tcmds.length) {
    box.append(el('h2', { class: 'h2', text: 'For any ' + rt }), el('p', { class: 'sub', text: 'Commands of the ' + rt + ' type itself: no runtime has to exist, and most work without the daemon.' }));
    for (const c of tcmds) box.append(cmdRow([['socketley ', 'pg'], [rt + ' ', 'ty']], c.usage, c.about, c.ref, 'cmd-' + c.usage.split(' ')[0]));
  }
  if (verbs.length) {
    const q = el('input', { class: 'inp', placeholder: 'Filter commands', 'aria-label': 'Filter commands', spellcheck: 'false' });
    const list = el('div', { class: 'cmds' });
    for (const v of verbs) {
      const r = cmdRow([['socketley ', 'pg'], ['name', 'nm'], [' ', '']], v.usage, v.about, v.ref, 'verb-' + v.verb);
      r.dataset.q = (v.verb + ' ' + v.usage + ' ' + v.about).toLowerCase();
      list.append(r);
    }
    q.oninput = () => { const t = q.value.trim().toLowerCase(); for (const r of list.children) r.hidden = !!t && !r.dataset.q.includes(t); };
    box.append(el('h2', { class: 'h2', text: 'Commands of ' + an(rt) + ' ' + rt + ' runtime' }),
      el('p', { class: 'sub', text: 'Each is sent to the running runtime named first, and answered by it.' }),
      verbs.length > 8 ? el('div', { class: 'fbar' }, q) : null, list);
  }
  if (rt === 'cache') {
    box.append(el('h2', { class: 'h2', text: 'Reading and writing keys' }),
      el('p', { class: 'sub' }, 'A cache also takes its data commands straight from the command line, as ', el('code', { text: 'socketley mycache set greeting hello' }), ' and ', el('code', { text: 'socketley mycache get greeting' }), ':'),
      el('div', { class: 'chips' }, (REF.cli?.cache || []).map(w => el('span', {}, el('b', { text: w })))),
      el('p', { class: 'src' }, el('a', { href: '#/man/cache-flags', text: 'Every command and what it answers, in the manual →' })));
  }
  box.append(el('h2', { class: 'h2', text: 'Every runtime' }),
    el('p', { class: 'sub' }, 'These work the same on ' + an(rt) + ' ' + rt + ' as on any other runtime: ', el('code', { text: 'socketley ' + NAME + ' stop' }), ', or by the command first, ', el('code', { text: 'socketley stop ' + NAME }), '.'),
    el('div', { class: 'chips' }, (REF.cli?.lifecycle || []).map(w => el('a', { href: '#/cli' }, el('span', {}, el('b', { text: w }))))));
  return box;
}

// ─── a runtime's Lua ───────────────────────────────────────────────────────────────────────────────────────────────
// What Lua does with each type, said once here: [signature, what it does]. `cb` are the callbacks of a --lua script of
// that type; `fn` the functions any runtime's script calls on one of that type; `sec` the part of the manual that says
// it in full. Callbacks every type shares (on_start, on_tick, ...) are listed from the manual below them.
const LUA_RT = {
  server: { sec: 'server-flags', cb: [
    ['on_message(msg)', 'A line a client sent; with it defined, the built-in broadcast stops and the script decides who gets what.'],
    ['on_client_message(client_id, msg)', 'The same, with the sender\'s id; answer with self.send(client_id, ...).'],
    ['on_messages(chunk, id) / on_client_messages(client_id, chunk)', 'Every complete line of one read in one call, for throughput.'],
    ['on_connect(client_id) / on_disconnect(client_id)', 'A client came or went.'],
    ['on_auth(client_id) -> bool', 'Admit or refuse a client right after it connects; an error refuses.'],
    ['on_master_auth(client_id, password) -> bool', 'In master mode: whether this client becomes the master.'],
    ['on_websocket(client_id, headers)', 'A WebSocket upgrade finished; headers has cookie, origin, protocol and authorization.'],
    ['on_http_request(req) -> table', 'An HTTP request on the same port; answer with { status, headers, body }.'],
    ['on_http_body(client_id, chunk, remaining)', 'A large request body piece by piece.'],
    ['on_upstream(conn_id, data) / on_upstream_connect / on_upstream_disconnect', 'Messages and state of the upstreams given with -u.'],
    ['on_writable(client_id) / on_upstream_writable(conn_id)', 'A connection\'s write queue fell below self.watermark(): go on sending.'],
    ['routes', 'A table (not a function) declaring the paths and methods this server answers, published to the proxies in front.'],
  ] },
  client: { sec: 'client-flags', cb: [
    ['on_message(msg, id)', 'A line the server sent, on connection id (1 unless --connections).'],
    ['on_messages(chunk, id)', 'Every complete line of one read in one call.'],
    ['on_read(view, id)', 'The same bytes as a view of the read buffer, with no string made: view:len(), byte(), find(), sub(), lines().'],
    ['on_connect(id) / on_disconnect(id)', 'The connection came up or went down (it reconnects by itself).'],
    ['on_send(msg)', 'A message is being sent.'],
    ['on_writable(id)', 'The write queue fell below self.watermark(): go on sending.'],
  ] },
  proxy: { sec: 'proxy-flags', cb: [
    ['on_route(method, path, backend_path) -> index', 'With --strategy lua: which backend (0-based) gets the request.'],
    ['filters', 'An array of functions each request passes through: answer it, set or remove headers, or let it go on. See below.'],
    ['on_proxy_request(client_id, data) -> string | nil', 'Every chunk from a client to a backend, to change or drop.'],
    ['on_proxy_response(client_id, data) -> string | nil', 'Every chunk from a backend to a client, to change or drop.'],
  ] },
  cache: { sec: 'cache-flags.database-backend', cb: [
    ['on_miss(key) -> value [, ttl_seconds]', 'GET found nothing: fetch the value (from a database, say) and the cache keeps and answers it.'],
    ['on_write(key, value, ttl)', 'A key was set: write it through to your database.'],
    ['on_delete(key)', 'A key was deleted.'],
    ['on_expire(key)', 'A key\'s time ran out.'],
  ] },
  storage: { sec: 'storage-flags.lua', cb: [
    ['on_request(req) -> nil | true | false | string | table', 'Every request after sign-in and the bucket policy: refuse it, answer it yourself, or let it through.'],
    ['on_put(bucket, key, meta)', 'An object was stored (a put, a copy, a finished multipart upload).'],
    ['on_delete(bucket, key)', 'An object was removed.'],
    ['on_session(s) -> bool', 'A network drive (SMB) client signed in: let the session go on or refuse it.'],
    ['on_file(f) -> bool', 'A network drive is about to open or make a file or folder: allow or deny.'],
  ], fsec: 'storage-flags.socketley-storage', fn: [
    ['socketley.storage.get(runtime, bucket, key) / head(...)', 'Read an object, or only its metadata.'],
    ['socketley.storage.put(runtime, bucket, key, body [, opts])', 'Store an object.'],
    ['socketley.storage.delete(runtime, bucket, key)', 'Remove an object.'],
    ['socketley.storage.list(runtime, bucket [, opts])', 'List a bucket\'s keys.'],
    ['socketley.storage.versions(...) / restore(...)', 'An object\'s versions, and bringing an old one back.'],
    ['socketley.storage.sessions(runtime) / disconnect(runtime, who)', 'The network drives\' sessions, and ending one.'],
  ] },
  dns: { sec: 'dns-flags.a-resolver-s-script', cb: [
    ['on_query(q) -> nil | table', 'Before a question is answered: answer it yourself, block it or let it go on. q has name, type, client and proto.'],
    ['on_answer(q, a) -> nil | table', 'After: change or replace the answer a (rcode, records, secure, source).'],
  ], fn: [
    ['socketley.dns.resolve(name, type [, fn])', 'From any script: look a name up and get the records, the rcode and whether DNSSEC validated it.'],
    ['socketley.dns.block / allow / record / flush / device / top(runtime, ...)', 'From any script: change a resolver\'s policy as its CLI commands do.'],
  ] },
  db: { sec: 'db-flags', fn: [
    ['socketley.db.get(runtime, collection, id)', 'One document, or nil.'],
    ['socketley.db.put(runtime, collection, id, doc [, {["if"] = version}])', 'Write a document whole, optionally only if it is still at that version.'],
    ['socketley.db.patch(runtime, collection, id, changes)', 'Change fields of a document (set, inc, push...).'],
    ['socketley.db.insert(runtime, collection, doc)', 'A new document with a new id.'],
    ['socketley.db.delete(runtime, collection, id)', 'Remove a document.'],
    ['socketley.db.query(runtime, collection, query)', 'Documents that match, sorted and limited.'],
    ['socketley.db.tx(runtime, ops)', 'Several writes in one transaction: all or none.'],
  ] },
  mqtt: { sec: 'mqtt-flags', cb: [
    ['on_auth(c) -> bool', 'Last word on a sign-in: c has id, username, password, certificate and whether the credentials checked out.'],
    ['on_publish(client, msg) -> bool | table', 'A message is about to be published: refuse it, change its topic or payload, or let it go.'],
    ['on_subscribe(client, filter, qos) -> bool', 'Allow or refuse a subscription.'],
    ['on_connect(client) / on_disconnect(client, why)', 'A client came or went.'],
  ], fn: [
    ['socketley.mqtt.publish(runtime, topic, payload [, {qos=, retain=}])', 'From any script: publish a message as the broker\'s own.'],
  ] },
  mail: { sec: 'mail-flags', cb: [
    ['on_rcpt(r, default) -> bool | nil', 'Accept or refuse each recipient (r.to, r.from, r.peer); one no mailbox has becomes the script\'s.'],
    ['on_message(m)', 'A message for a recipient the script accepted: m has from, to, subject, size and the message.'],
  ], fn: [
    ['socketley.mail.send(runtime, {to=, subject=, text=, ...})', 'From any script: write and queue a message.'],
  ] },
  mcp: { sec: 'mcp-flags', cb: [
    ['mcp.tool{ name, description, input, handler }', 'Declares a tool the AI client may call; handler(args, who) answers it.'],
    ['mcp.resource{ uri, mime, read }', 'Declares a resource the client may read.'],
    ['mcp.prompt{ name, arguments, get }', 'Declares a prompt template.'],
  ] },
  search: { sec: 'search-flags', cb: [
    ['on_index(index, doc) -> doc | nil', 'A document about to be indexed: change it, or drop it with nil.'],
    ['on_search(index, query, who) -> query | nil', 'A search about to run: add a filter (who may see what), or keep it.'],
    ['on_results(index, query, r) -> r | nil', 'The answer about to be sent: change it, or keep it.'],
    ['on_task(task)', 'A task (indexing, settings) finished.'],
  ], fn: [
    ['socketley.search.search(runtime, index, params)', 'Search an index, with the Meilisearch API\'s parameters.'],
    ['socketley.search.add / update(runtime, index, docs [, opts])', 'Add or change documents.'],
    ['socketley.search.delete / get(runtime, index, ids)', 'Remove or fetch documents by id.'],
    ['socketley.search.facet_search / multi / settings / task(...)', 'Facet values, several searches at once, an index\'s settings, a task\'s state.'],
    ['socketley.search.live(runtime, index, id, field, value)', 'Flip a live field (online, say) without indexing the document again.'],
  ] },
  stream: { sec: 'stream-flags', cb: [
    ['on_auth(principal, mechanism, peer) -> bool', 'Last word on a sign-in its credentials allowed.'],
    ['on_topic(event, topic)', 'A topic was created, altered or deleted.'],
    ['on_group(event, group)', 'A consumer group rebalanced, became empty, migrated or died.'],
    ['on_lag(group, topic, partition, lag, lag_ms)', 'A group fell further behind than the limit set.'],
    ['on_partition("offline", topic, partition)', 'A partition went offline.'],
  ], fn: [
    ['socketley.stream.produce(runtime, topic, value [, {key=, headers=}])', 'Write a record; answers its partition and offset once it is durable.'],
    ['socketley.stream.produce_batch(runtime, topic, records)', 'Write several records at once.'],
    ['socketley.stream.read(runtime, topic, partition, offset [, {max=}])', 'Read records from an offset.'],
    ['socketley.stream.subscribe(runtime, topic, opts, fn) / unsubscribe(id)', 'Have fn called with new records as a group member; return false to get them again.'],
    ['socketley.stream.commit / lag(runtime, group, ...)', 'Commit a group\'s offset; how far a group is behind.'],
    ['socketley.stream.topics / topic / create_topic / delete_topic(runtime, ...)', 'List, inspect, make and remove topics.'],
  ] },
  sql: { sec: 'sql-flags', cb: [
    ['on_query(q) -> nil | false | table', 'Every statement before it runs: let it pass (nil), refuse it (false), or set a timeout, logging or a refusal. q has text, kind, tables, user, db and app.'],
    ['on_connect(c) -> bool', 'A connection arrived (c.address, c.tls): turn it away or let it in.'],
    ['on_auth(user, method, c) -> bool', 'The last word on a sign-in.'],
  ], fn: [
    ['socketley.sql.query(runtime, sql [, params] [, {db=, user=}])', 'From any script: run a statement and get { rows, columns, count, command }, or nil and the SQLSTATE.'],
    ['socketley.sql.exec(runtime, sql [, params] [, opts])', 'The same for a statement whose rows you do not need.'],
    ['socketley.sql.batch(runtime, { {sql, params}, ... })', 'Several statements in one transaction.'],
    ['socketley.sql.notify(runtime, channel, payload)', 'NOTIFY a channel, which LISTENing clients receive.'],
  ] },
  // socketley/runtime/mesh/mesh_lua.h and shared/lua/lua_mesh_api.cpp: the manual does not list them yet.
  mesh: { cb: [
    ['on_mesh_register(node) -> true | false | "pending" | nil', 'A coordination\'s: a machine asks to join (node has hostname, user, tags, address). true lets it in, false refuses it, "pending" holds it for an admin, nil leaves it to --device-approval and its key. A hook that raises refuses; one that waits holds the node pending.'],
    ['on_mesh_node(name, event)', 'A coordination\'s: a node came online or went offline, or was approved, expired or removed.'],
    ['on_mesh_policy(ok, error)', 'A coordination\'s: the access rules were taken, or refused and why.'],
    ['on_mesh_peer(name, event)', 'A node\'s: a peer became direct or relayed, came up or went down.'],
  ], fn: [
    ['socketley.mesh.nodes(runtime) / peers(runtime)', 'A coordination\'s nodes, or a node\'s peers, as rows keyed by the CLI\'s column names.'],
    ['socketley.mesh.whois(runtime, address) / show(runtime, node)', 'Which node and user an address belongs to; one node in full.'],
    ['socketley.mesh.approve / expire / forget(runtime, node)', 'An admin\'s verbs, taken only from the coordination\'s own script.'],
    ['socketley.mesh.rename(runtime, node, name) / tag(runtime, node, tags)', 'Rename or tag a node; the coordination\'s own script only.'],
    ['socketley.mesh.member_add(runtime, name [, {hub=, public_key=, keepalive=, tags=, user=}])', 'Add a static member, a device that runs plain WireGuard (a phone, a router), peered with one hub; the coordination\'s own script only.'],
  ] },
};
const LUA_PART = { web: ['lua-configuration.lua-pages', 'Lua pages'], proxy: ['lua-configuration.proxy-filter-chain', 'The filter chain'] };
// What a create needs before its --lua, as each runtime's Start tab makes one: most types refuse to start without
// a port, a directory or who may connect.
const LUA_EX = {
  server: '-p 9000', client: '-t 127.0.0.1:9000', proxy: '-p 8080 --backend 127.0.0.1:9000', cache: '-p 6379',
  storage: '-p 9100 --dir /srv/objects --credentials /etc/socketley/storage.creds', mqtt: '--users /etc/socketley/mqtt.users',
  mail: '--mail-domain example.com', mcp: '-p 9600 --keys /etc/socketley/mcp.keys', dns: '--recursion lan',
  search: '-p 7700 --keys /etc/socketley/search.keys', stream: '-p 9092 --users /etc/socketley/stream.users',
  mesh: '--mode control -p 9460', sql: '--users /etc/socketley/pg.users',
  idp: '-p 9400 --issuer https://auth.example.com', db: '-p 9500 --keys /etc/socketley/db.keys', metrics: '-p 9090',
  tunnel: '--mode edge -p 9450', sync: '--dir /srv/photos --storage files/photos --credentials /etc/socketley/sync.creds',
};
const EVERY_CB = ['on_start', 'on_stop', 'on_tick', 'on_cluster_join', 'on_cluster_leave', 'on_group_change'];
function luaRow(sig, text) {
  return el('div', { class: 'cmdr' }, el('div', { class: 'cl' }, el('code', { class: 'cmd lua', text: sig })), el('p', { class: 'ab' }, rich(text)));
}
function luaTab(rt) {
  const box = el('div', { class: 'clitab' });
  const L = LUA_RT[rt] || {};
  const more = id => id ? el('p', { class: 'src' }, el('a', { href: '#/man/' + id, text: 'Every detail in the manual: ' + nice(SEC.get(id)?.title || '') + ' →' })) : null;
  if (scripted(rt)) {
    box.append(el('p', { class: 'sub' }, 'Give ' + an(rt) + ' ' + rt + ' a script with ', el('code', { text: '--lua /path/script.lua' }), '. It defines the functions below as globals; the runtime calls each one as that thing happens, and keeps its built-in behaviour where you define none. ',
      el('a', { href: '#/lua', text: 'How a script runs, and what it may not do →' })));
    const pre = el('pre', { class: 'code' }); pre.textContent = '-- socketley create ' + rt + ' ' + exampleName(rt) + (LUA_EX[rt] ? ' ' + LUA_EX[rt] : '') + ' --lua /etc/socketley/' + rt + '.lua -s\nfunction on_start()\n  socketley.log("' + rt + ' started")\nend';
    box.append(pre);
  } else if (L.fn || LUA_PART[rt]) {
    box.append(el('p', { class: 'sub', text: An(rt) + ' ' + rt + ' runtime runs no script of its own, but Lua reaches it here:' }));
  }
  if (L.cb) {
    box.append(el('h2', { class: 'h2', text: rt === 'mcp' ? 'What a script declares' : 'Callbacks of ' + an(rt) + ' ' + rt }));
    for (const [sig, t] of L.cb) box.append(luaRow(sig, t));
    box.append(more(L.sec));
  }
  if (LUA_PART[rt]) { const [sid, title] = LUA_PART[rt]; box.append(el('h2', { class: 'h2', text: title }), manBody(sid, true)); }
  if (L.fn) {
    box.append(el('h2', { class: 'h2', text: 'Using ' + an(rt) + ' ' + rt + ' from any script' }),
      el('p', { class: 'sub', text: 'Any runtime\'s script (and a web runtime\'s .lua page) can call these on ' + an(rt) + ' ' + rt + ' runtime of the same daemon, by its name. In a callback that may wait they wait for the answer; elsewhere pass a function last to get it.' }));
    for (const [sig, t] of L.fn) box.append(luaRow(sig, t));
    box.append(more(L.fsec || L.sec));
  }
  if (scripted(rt)) {
    const cbSec = SEC.get('lua-configuration.available-callbacks');
    const every = (cbSec?.entries || []).filter(e => EVERY_CB.includes(e.term.split(/[\s(]/)[0]));
    box.append(el('h2', { class: 'h2', text: 'In every script' }),
      el('p', { class: 'sub' }, 'Every runtime with a script also has these, and can call ', el('a', { href: '#/man/lua-configuration.global-functions', text: 'socketley.log, timers, JSON, HTTP and the other runtimes →' })));
    for (const e of every) box.append(luaRow(e.term, firstLine(e.summary)));
  }
  return box;
}
const luaNames = rt => (LUA_RT[rt] ? [1] : []);
async function pageFlags(C) {
  C.append(pageHead('Reference', 'All flags', 'Every flag of every runtime type. The letters show which types take it; click a flag for its entry in the manual.'));
  C.append(el('div', { class: 'legend' }, RT.map(([t]) => el('span', {}, el('b', { text: LETTER[t] }), t))));
  C.append(el('x-flags', {}));
  await place(C);
}
async function pageMan(C, sid, eid) {
  if (!sid) {
    C.append(pageHead('Reference', 'Manual', 'socketley(1), the manual page, by section. Generated from man/socketley.1' + (REF.version ? ' of socketley ' + REF.version : '') + ' on ' + REF.date + '.'));
    const lists = [['Runtime flags', s => /-flags$/.test(s.id)], ['Everything else', s => !/-flags$/.test(s.id)]];
    for (const [title, want] of lists) {
    const list = el('div', { class: 'cards' });
    C.append(el('h2', { class: 'h2', text: title }), list);
    for (const s of REF.sections.filter(s => s.level === 1 && want(s))) {
      const subs = subsOf(s.id);
      list.append(el('a', { class: 'tcard', href: '#/man/' + s.id }, el('b', { text: nice(s.title) }),
        el('p', { text: (s.entries.length ? s.entries.length + ' entries · ' : '') + (subs.length ? subs.length + (subs.length === 1 ? ' topic · ' : ' topics · ') : '') + Math.max(1, Math.round((s.words + subs.reduce((a, c) => a + c.words, 0)) / 220)) + ' min read' })));
    }
    }
    return;
  }
  const s = SEC.get(sid); if (!s) return notFound(C);
  const parent = s.parent && s.parent !== s.id ? SEC.get(s.parent) : null;
  C.append(pageHead(parent ? nice(parent.title) : 'Manual', nice(s.title), ''));
  const main = el('div', { class: 'main' });
  main.append(manBody(sid));
  for (const c of subsOf(sid)) main.append(el('h2', { class: 'h2', id: 'sec:' + c.id }, nice(c.title)), manBody(c.id));
  await place(main);
  if (main.querySelector('.ent.c')) main.prepend(el('div', { class: 'xbar' }, expandAll(main)));
  article(C, main, { heads: 'h2.h2', min: 2 });
  if (eid) setTimeout(() => {
    const n = document.getElementById(sid + '/' + eid);
    if (n) { n.classList.add('hl'); n.closest('details.tests')?.setAttribute('open', ''); openEnt(n); n.scrollIntoView({ block: 'start' }); }
  }, 0);
}
async function pageBench(C, rt) {
  if (rt) { location.replace('#/rt/' + rt + '/benchmarks'); return; }
  C.append(pageHead('Performance', 'Benchmarks', 'Each runtime against what people run instead, on one machine, in one run. Every rate carries the CPU it cost.',
    BENCH?.box ? [BENCH.box.cpu, BENCH.box.vcpus + ' vCPUs', BENCH.box.os] : []));
  const main = el('div', { class: 'main' });
  const text = prose(await content('bench'));
  const intro = text.querySelector('p');
  if (intro) main.append(el('div', { class: 'prose' }, intro));
  main.append(el('h2', { class: 'h2', text: 'At a glance' }), glance(false), benchLegend(true));
  const done = [...new Set((BENCH?.sets || []).map(s => s.runtime))];
  for (const [t] of RT) {
    if (!done.includes(t)) continue;
    main.append(el('h2', { class: 'h2', id: 'b-' + t }, el('a', { href: '#/rt/' + t, class: 'hl2', text: t })), benchFor(t, false));
  }
  // Sets of no runtime type, the fleet's: under their name, linked to the guide that explains them.
  for (const t of done.filter(t => !RT.some(r => r[0] === t)))
    main.append(el('h2', { class: 'h2', id: 'b-' + t }, el('a', { href: '#/' + (GUIDE_OF[t] || t), class: 'hl2', text: OWN_TITLE[t] || t })),
      OWN_LEAD[t] ? el('p', { class: 'sub', text: OWN_LEAD[t] }) : null, benchFor(t, false));
  const left = RT.filter(r => !done.includes(r[0]));
  if (left.length) main.append(el('h2', { class: 'h2', text: 'Without a comparison' }), el('ul', { class: 'prose' }, left.map(r => el('li', {}, el('b', { text: r[0] }), ': ' + (NOBENCH[r[0]] || 'not measured on the current build yet.')))));
  for (const h of text.querySelectorAll('h2')) h.classList.add('h2');
  main.append(text);
  await place(main);
  article(C, main, { heads: 'h2.h2' });
}
const REPO = 'https://github.com/HiImSmiley/Socketley/blob/main/';
async function pageExamples(C) {
  C.append(pageHead('Guide', 'Examples', 'Every script and program in the repository\'s examples/, sdk/examples/, sdk/rust/examples/ and sdk/node/examples/, with what it does. Each runs as its first lines say.', [REF.examples.length + ' files']));
  const groups = new Map();
  for (const e of REF.examples) {
    const dir = e.path.split('/').slice(0, -1).join('/');
    if (!groups.has(dir)) groups.set(dir, []);
    groups.get(dir).push(e);
  }
  const q = el('input', { class: 'inp', placeholder: 'Filter examples', 'aria-label': 'Filter examples', spellcheck: 'false' });
  C.append(el('div', { class: 'fbar' }, q));
  const blocks = [];
  const order = d => ['examples/basic', 'examples/lua', 'examples/cache', 'examples/advanced'].indexOf(d) + 1 || (d.startsWith('sdk/') ? 10 : 9);
  for (const [dir, es] of [...groups].sort((a, b) => order(a[0]) - order(b[0]) || a[0].localeCompare(b[0]))) {
    const t = el('table', { class: 'ftbl ex' }, el('tbody', {}, es.map(e => el('tr', { 'data-q': (e.path + ' ' + e.title + ' ' + e.summary).toLowerCase() },
      el('td', { class: 'fl' }, el('a', { href: REPO + e.path, target: '_blank', rel: 'noopener', class: 'ln' }, el('code', { text: e.path.split('/').pop() }))),
      el('td', {}, el('div', { class: 'lb' }, rich(e.title || '')), e.summary ? el('div', { class: 'hp' }, ...e.summary.split(/\s+-\s+(?=[A-Z])/).map((x, i) => i ? el('div', { class: 'li' }, '• ', rich(x)) : rich(x))) : null)))));
    const h = el('div', { class: 'fgrp', text: dir.replace(/^examples\//, '').replace(/^sdk\/examples$/, 'C++ SDK').replace(/^sdk\/rust\/examples$/, 'Rust SDK').replace(/^sdk\/node\/examples$/, 'Node SDK').replace(/^examples$/, 'Other') });
    blocks.push([h, t]); C.append(h, t);
  }
  q.oninput = () => {
    const s = q.value.trim().toLowerCase();
    for (const [h, t] of blocks) { let n = 0; for (const tr of t.rows) { tr.hidden = !!s && !tr.dataset.q.includes(s); n += !tr.hidden; } h.hidden = t.hidden = !n; }
  };
}
function notFound(C) { C.append(el('div', { class: 'empty' }, ico('search', 'big'), el('h3', { text: 'Nothing here' }), el('p', {}, el('a', { href: '#/', class: 'ln', text: 'Back to the overview' })))); }

const CONTENT = {
  install: ['Install', 'Start', 'The install script, a Debian package or a build from source; the daemon then runs as a systemd service, and socketley update brings the next release.'],
  tour: ['Ten-minute tour', 'Start', 'Make a server, a cache and a proxy, script one of them, and look at all three.'],
  concepts: ['Concepts', 'Start', 'The daemon, its runtimes and the few rules every one of them follows.'],
  how: ['How it works', 'Start', 'What happens, and where, from the command you type to the answer a client gets.'],
  lua: ['Lua scripting', 'Guide', 'Callbacks per message, connection and request, the runtime methods a script calls, and what a script may not do.'],
  deploy: ['Deployment', 'Guide', 'Running socketley on a machine that matters: the service, permissions, TLS, state, backups and limits.'],
  operate: ['Operating it', 'Guide', 'Is it running, where the log is, why a runtime failed, and what blocks it.'],
  cluster: ['Cluster', 'Guide', 'Daemons on several machines that see each other\'s runtimes, and the opt-in Raft mode.'],
  elasticsearch: ['Moving from Elasticsearch', 'Guide', 'Pointing an application, a log shipper or Grafana at a search runtime: what carries over, what differs, and how the data moves.'],
  sdk: ['SDK: C, C++, Rust, Node', 'Guide', 'Any runtime inside your own program, with or without a daemon, from C, C++, Rust or Node; or a daemon controlled from one.'],
  cli: ['CLI', 'Reference', 'Every command socketley takes, with its options.'],
  env: ['Environment & files', 'Reference', 'The variables the daemon and the CLI read, and where everything lives on disk.'],
};

// ─── routing ───────────────────────────────────────────────────────────────────────────────────────────────────────
async function route() {
  // The overview is the empty route; #/home and #/index name it as well, as a link written by hand would.
  const h = decodeURIComponent(location.hash.replace(/^#\/?/, '')).replace(/^(home|index)(\.html)?$/, '');
  const parts = h.split('/');
  const C = $('#content'); C.textContent = '';
  $('#side').classList.remove('open');
  const key = parts[0] === 'rt' ? 'rt/' + parts[1] : parts[0];
  for (const b of document.querySelectorAll('#side .nav[data-h]')) b.classList.toggle('on', b.dataset.h === key);
  const crumbs = $('#crumbs'); crumbs.textContent = '';
  crumbs.append(el('button', { onclick: () => go('') }, 'socketley'));
  if (key) { crumbs.append(ico('chev')); crumbs.append(el('button', { onclick: () => go(key) }, TITLES[key] || parts[parts.length > 1 ? 1 : 0])); }
  document.title = (TITLES[key] || (parts[0] === 'man' && nice(SEC.get(parts[1])?.title || '')) || 'Documentation') + ' · socketley';
  try {
    if (!key) await pageHome(C);
    else if (parts[0] === 'rt') await pageRuntime(C, parts[1], parts[2] === 'flag' ? 'flags' : parts[2]);
    else if (parts[0] === 'flags') await pageFlags(C);
    else if (parts[0] === 'man') await pageMan(C, parts[1], parts.slice(2).join('/'));
    else if (parts[0] === 'bench') await pageBench(C, parts[1]);
    else if (parts[0] === 'examples') await pageExamples(C);
    else if (CONTENT[parts[0]]) await pageContent(C, parts[0], ...CONTENT[parts[0]]);
    else notFound(C);
  } catch (e) { C.append(el('p', { class: 'bad2', text: String(e) })); }
  // A sub-path names a place on the page: a section, a flag, a subsection of the manual.
  const S = $('#scroll');
  if (parts[0] === 'rt' && parts[2] === 'flag') {
    const tr = document.getElementById('flag:' + parts[1] + ':' + parts.slice(3).join('/'));
    S.scrollTop = 0;
    if (tr) { tr.click(); tr.scrollIntoView({ block: 'center' }); }
  } else if (parts[0] !== 'man' || !parts[2]) S.scrollTop = 0;
}
function go(h) { location.hash = '#/' + h; }

// ─── search ────────────────────────────────────────────────────────────────────────────────────────────────────────
let INDEX = [];
// What each kind of hit is called and in what order the groups come.
const KINDS = [['page', 'Pages'], ['cmd', 'Commands'], ['flag', 'Flags'], ['lua', 'Lua'], ['manual', 'Manual'], ['example', 'Examples']];
function buildIndex() {
  INDEX = [];
  for (const [h, t] of [...NAV.flatMap(g => g[1]), ...OFFNAV]) INDEX.push({ k: 'page', t, d: CONTENT[h]?.[2] || RTI[t]?.[1] || '', h: '#/' + h });
  for (const [rt, gs] of Object.entries(RT_GUIDES)) for (const [id, t] of gs) INDEX.push({ k: 'page', t, d: CONTENT[id]?.[2] || '', w: rt, h: '#/rt/' + rt + '/' + id });
  // One hit per flag name: the types that take it beside it, each a link of its own.
  const byFlag = new Map();
  for (const f of REF.flags) {
    if (f.hidden) continue;
    if (!byFlag.has(f.flag)) byFlag.set(f.flag, { k: 'flag', t: f.flag, a: f.aliases, d: f.label, more: [], types: [] });
    const x = byFlag.get(f.flag);
    x.more.push(f.help);
    for (const t of f.types) if (!x.types.includes(t)) x.types.push(t);
    if (f.ref) x.ref = { ...x.ref, ...f.ref };
  }
  for (const x of byFlag.values()) {
    x.d = x.d + ' — ' + x.more[0]; delete x.more;
    x.w = x.types.length > 5 ? x.types.length + ' runtimes' : x.types.join(', ');
    // One type: its row on that runtime's page. Several: the manual's entry most of them share.
    x.h = '#/rt/' + x.types[0] + '/flag/' + x.t;
    if (x.types.length > 1 && x.ref) {
      const n = new Map();
      for (const r of Object.values(x.ref)) n.set(r, (n.get(r) || 0) + 1);
      x.h = '#/man/' + [...n].sort((a, b) => b[1] - a[1])[0][0];
    }
    delete x.ref;
    x.links = x.types.length > 1 && x.types.length <= 5 ? x.types.map(t => [t, '#/rt/' + t + '/flag/' + x.t]) : null;
    INDEX.push(x);
  }
  for (const v of REF.cli?.verbs || []) INDEX.push({ k: 'cmd', t: v.verb, d: v.about, w: v.type, h: '#/rt/' + v.type + '/cli', q: v.usage });
  for (const v of REF.cli?.types || []) INDEX.push({ k: 'cmd', t: v.type + ' ' + v.usage.split(' ')[0], d: v.about, w: v.type, h: '#/rt/' + v.type + '/cli' });
  for (const e of SEC.get('commands')?.entries || []) if (!/^(-|type$|name$|port$|path$)/.test(e.term)) INDEX.push({ k: 'cmd', t: shortTerm(e.term), d: firstLine(e.summary), h: '#/man/commands/' + e.id });
  for (const [rt, L] of Object.entries(LUA_RT)) for (const [sig, t] of [...(L.cb || []), ...(L.fn || [])]) INDEX.push({ k: 'lua', t: sig.split(/[\s(]/)[0], d: t, w: rt, h: '#/rt/' + rt + '/lua' });
  for (const e of SEC.get('lua-configuration.available-callbacks')?.entries || []) if (EVERY_CB.includes(e.term.split(/[\s(]/)[0])) INDEX.push({ k: 'lua', t: e.term.split(/[\s(]/)[0], d: firstLine(e.summary), w: 'every script', h: '#/man/lua-configuration.available-callbacks/' + e.id });
  for (const e of SEC.get('lua-configuration.global-functions')?.entries || []) INDEX.push({ k: 'lua', t: e.term.split(/[\s(]/)[0], d: firstLine(e.summary || ''), w: 'every script', h: '#/man/lua-configuration.global-functions/' + e.id });
  for (const e of REF.examples || []) INDEX.push({ k: 'example', t: e.path.split('/').pop(), d: e.title, h: REPO + e.path });
  for (const s of REF.sections) {
    if (['name', 'synopsis', 'see-also', 'bugs', 'authors'].includes(s.id)) continue;
    INDEX.push({ k: 'manual', t: nice(s.title), d: s.parent && s.parent !== s.id ? 'in ' + nice(SEC.get(s.parent)?.title) : 'a section of the manual', h: '#/man/' + s.id });
  }
}
function search(q) {
  q = q.trim().toLowerCase(); if (!q) return [];
  const out = [], seen = new Set();
  for (const it of INDEX) {
    const t = it.t.toLowerCase(); let s = 0;
    if (t === q || it.a?.includes(q)) s = 200;
    else if (t.startsWith(q) || t.replace(/^--?/, '').startsWith(q)) s = 120;
    else if (t.includes(q)) s = 70;
    else if (it.w && it.w.toLowerCase() === q) s = 40;
    else if ((it.d && it.d.toLowerCase().includes(q)) || (it.q && it.q.toLowerCase().includes(q))) s = 20;
    if (!s) continue;
    // The same name twice in one group says nothing new: the better hit stays.
    const key = it.k + '|' + it.t + '|' + (it.w || '');
    if (seen.has(key)) continue;
    seen.add(key);
    if (it.k === 'page') s += 30; else if (it.k === 'cmd' || it.k === 'flag') s += 15;
    out.push([s - Math.min(it.t.length, 60) / 100, it]);
  }
  const top = out.sort((a, b) => b[0] - a[0]).slice(0, 48).map(x => x[1]);
  // Each group shows its best few, the groups in a fixed order.
  const groups = [];
  for (const [k, title] of KINDS) {
    const g = top.filter(it => it.k === k).slice(0, k === 'manual' ? 4 : 6);
    if (g.length) groups.push([title, g]);
  }
  return groups;
}
function setupSearch() {
  const q = $('#q'), box = $('#srch');
  let res = null, cur = 0, hits = [];
  const close = () => { res?.remove(); res = null; };
  const paint = () => {
    close();
    const groups = search(q.value);
    hits = groups.flatMap(g => g[1]);
    if (!q.value.trim()) return;
    res = el('div', { id: 'sres' });
    if (!hits.length) res.append(el('div', { class: 'none', text: 'Nothing matches “' + q.value + '”.' }));
    let i = 0;
    for (const [title, g] of groups) {
      res.append(el('div', { class: 'sg', text: title }));
      for (const it of g) {
        const n = i++;
        res.append(el('a', { href: it.h, class: 'hit' + (n === cur ? ' cur' : ''), onclick: () => { close(); q.blur(); } },
          el('div', { class: 'l1' }, el('span', { class: 't', text: it.t }),
            it.links ? el('span', { class: 'ws' }, it.links.map(([t, h]) => el('span', { class: 'w', text: t, onclick: e => { e.preventDefault(); e.stopPropagation(); location.hash = h; close(); q.blur(); } })))
              : it.w ? el('span', { class: 'w', text: it.w }) : null),
          it.d ? el('div', { class: 'd', text: it.d }) : null));
      }
    }
    box.append(res);
  };
  q.oninput = () => { cur = 0; paint(); };
  q.onkeydown = e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); cur = Math.max(0, Math.min(hits.length - 1, cur + (e.key === 'ArrowDown' ? 1 : -1))); paint(); res?.querySelector('.cur')?.scrollIntoView({ block: 'nearest' }); }
    else if (e.key === 'Enter' && hits[cur]) { location.hash = hits[cur].h; close(); q.blur(); }
    else if (e.key === 'Escape') { close(); q.blur(); }
  };
  q.onfocus = () => q.value && paint();
  document.addEventListener('click', e => { if (!box.contains(e.target)) close(); });
  document.addEventListener('keydown', e => {
    if ((e.key === '/' || (e.key === 'k' && (e.ctrlKey || e.metaKey))) && document.activeElement !== q) { e.preventDefault(); q.focus(); q.select(); }
  });
}

// ─── start ─────────────────────────────────────────────────────────────────────────────────────────────────────────
function sidebar() {
  const S = $('#side'); S.textContent = '';
  S.append(el('div', { class: 'logo', tabindex: '0', onclick: () => go('') },
    el('div', { class: 'mk' }, (() => { const s = ico('spark'); s.innerHTML = '<path d="M4 12h3.5l2-5 4 10 2-5H20"/>'; return s; })()), 'socketley'));
  for (const [g, items] of NAV) {
    S.append(el('div', { class: 'sh', text: g }));
    for (const [h, t, i] of items) S.append(el('a', { class: 'nav', href: '#/' + h, 'data-h': h, style: 'text-decoration:none' }, ico(i), el('span', { text: t })));
  }
  S.append(el('div', { style: 'flex:1' }), el('div', { class: 'themes', id: 'themes' }));
  paintThemes();
}
async function start() {
  try { const t = localStorage.getItem('skl-theme'); if (t) document.documentElement.dataset.theme = t; } catch (e) {}
  sidebar();
  $('#menuB').append(ico('menu')); $('#menuB').onclick = () => $('#side').classList.toggle('open');
  $('#srch').prepend(ico('search'));
  try {
    [REF, BENCH] = await Promise.all([getJSON('data/reference.json'), getJSON('data/bench.json').catch(() => null)]);
  } catch (e) { $('#content').append(el('p', { class: 'bad2', text: 'The reference could not be loaded: ' + e.message })); return; }
  for (const s of REF.sections) { SEC.set(s.id, s); if (s.level === 1) TITLE2SEC.set(s.title, s.id); }
  buildIndex(); setupSearch();
  addEventListener('hashchange', route);
  route();
}
start();
