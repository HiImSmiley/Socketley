#!/usr/bin/env bash
# Integration test: the daemon's dashboard.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   the schema   every flag a create parser in flag_handlers.cpp takes is in
#                the dashboard's schema (or an alias of one), for its type
#   the page     served with the storage interface's style and helpers in it,
#                and a script that parses
#   slow peers   peers trickling their requests hold up no scrape or page
#   signing in   an admin's key and secret make a session; another user's, a
#                wrong secret and none do not; five failures bar the address;
#                over HTTPS the cookie is __Host-skl_dash and only it is read;
#                two admins' sessions sent together let neither in
#   reading      figures and the schema need a session, a local scraper's
#                /metrics does not, a proxy's does
#   commands     need a session and the page's header, take only the
#                dashboard's verbs and no word with a space, and create, show,
#                import, stop, start and remove a runtime as the CLI would
#   the log      a worker's lines come through the daemon named by runtime,
#                its stderr still gets them, and a reader asks for what is new
#   stream P3    a stream's Tier, Mirrors, Share groups and Nodes panels run
#                its tier, mirror, share-groups and nodes verbs, the CLI's text
#   sql          a sql runtime's Sessions, Databases and Locks tabs run its sessions, databases and locks verbs
#                and get each one's header; its Checkpoint button runs checkpoint
#   domains      the entrance's routes, a certificate's names and days, a zone
#                read, edited (served at once), refused when it does not parse
#                or is no dns runtime's, and only from the page
#   no creds     without dashboard_credentials it reads the figures, not the
#                log or a zone, and changes nothing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/../../socketley/daemon/flag_handlers.cpp"
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: ${2:0:300}" ;; esac; }

daemon_isolate dash
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1950))
M=$P
trap 'daemon_stop' EXIT

echo "=== Integration: the daemon's dashboard ==="

ADMIN="AKIADASHTESTADMIN000:dashtestadminsecretdashtestadminsecret00"
BOB="AKIADASHTESTBOB00000:dashtestbobsecretdashtestbobsecretdashte"
OPS="AKIADASHTESTOPS00000:dashtestopssecretdashtestopssecretdashte"
printf '[admin]\nadmin = true\n%s\n[ops]\nadmin = true\n%s\n[bob]\n%s\n' "$ADMIN" "$OPS" "$BOB" > "$T/creds"
cat > "$T/daemon.lua" <<EOF
daemon = { metrics_port = $M, dashboard_credentials = "$T/creds" }
EOF
export SOCKETLEY_CONFIG="$T/daemon.lua"
daemon_start "$BIN"
U="http://127.0.0.1:$M"
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/" && break; sleep 0.1; done
code() { curl -s -o /dev/null -w '%{http_code}' -m 10 "$@"; }

# ─── the schema ─────────────────────────────────────────────────────────────
curl -s -X POST -c "$T/jar" -u "$ADMIN" "$U/api/session" >/dev/null
curl -s -b "$T/jar" "$U/api/schema" > "$T/schema.json"
# Which edits a running runtime takes at once, for the edit form to mark the rest.
expect "the schema names what a running runtime takes at once" \
    "$(python3 -c 'import json,sys; l=json.load(open(sys.argv[1])).get("live",[]); print("max_connections" in l, "port" in l)' "$T/schema.json")" "True False"
missing=$(python3 - "$SRC" "$T/schema.json" <<'PY'
import json, re, sys
src, schema = open(sys.argv[1]).read(), json.load(open(sys.argv[2]))
known = {}
for f in schema["flags"]:
    names = [f["flag"]] + [a for a in f.get("aliases", "").split(",") if a]
    for n in names:
        known.setdefault(n, set()).update(f["types"])
# The create parsers, each one's cases.
parsers = {"parse_common_flags": None, "parse_shared_flags": None, "parse_server_shared_flags": "server",
           "parse_client_shared_flags": "client", "parse_proxy_shared_flags": "proxy", "parse_server_flags": "server", "parse_client_flags": "client",
           "parse_proxy_gate_flag": "proxy", "parse_proxy_flags": "proxy", "parse_cache_flags": "cache",
           "parse_dns_flags": "dns", "parse_storage_flags": "storage", "parse_sync_flags": "sync",
           "parse_idp_flags": "idp", "parse_db_flags": "db", "parse_mqtt_flags": "mqtt", "parse_mail_flags": "mail",
           "parse_tunnel_flags": "tunnel", "parse_metrics_flags": "metrics", "parse_mcp_flags": "mcp",
           "parse_web_flags": "web", "parse_stream_flags": "stream", "parse_search_flags": "search",
           "parse_mesh_flags": "mesh", "parse_sql_flags": "sql", "parse_shield_flags": "shield"}
out = []
for fn, ty in parsers.items():
    m = re.search(r"\n(?:static )?int " + fn + r"\(.*?\n\}\n", src, re.S)
    if not m:
        out.append("no " + fn); continue
    for flag in set(re.findall(r'case fnv1a\("(-[^"]*)"\)', m.group(0))):
        if flag not in known:
            out.append(flag + " (" + fn + ")")
        elif ty and ty not in known[flag]:
            out.append(flag + " not offered for " + ty)
# A flag is one row per type: a second row of it, as --receive's stale one was, is a second field on the page.
seen = {}
for f in schema["flags"]:
    for t in f["types"]:
        if (f["flag"], t) in seen:
            out.append(f["flag"] + " twice for " + t)
        seen[(f["flag"], t)] = True
print(" ".join(sorted(out)) or "none")
PY
)
# "none" is said, never left empty: a schema that did not load fails python, and an empty answer passed for parity.
expect "every flag a create parser takes is in the dashboard's schema, for its type" "$missing" "none"
# The key each row names is one a runtime's state is written under, per type: the page reads and writes by it alone.
keys=$(python3 - "$HERE/../../socketley/shared/persist/state_persistence.cpp" "$T/schema.json" <<'PY'
import json, re, sys
src = open(sys.argv[1]).read()
# The fields written by name, and the arrays written as a quoted key ahead of their bracket.
written = set(re.findall(r'append_[a-z]+_field\("([a-z0-9_]+)"', src)) | set(re.findall(r'\\"([a-z0-9_]+)\\": \[', src))
flags = json.load(open(sys.argv[2]))["flags"]
key = {(f["flag"], t): f.get("key") for f in flags for t in f["types"]}
out = sorted({f["key"] for f in flags if f.get("key") and f["key"] not in written})
print(" ".join(out) or "none", key[("--cache", "server")], key[("--cache", "db")], key[("--replicate", "cache")],
      key[("--replicate", "db")], key[("--mode", "cache")], key[("--mode", "server")], key[("--every", "sync")],
      key[("--to", "tunnel")], key[("-p", "tunnel")])
PY
)
expect "every key the schema names is one a runtime's state holds, and each type's own" \
    "$keys" "none cache_name cache replicate_target replicate cache_mode mode every to port"
# An edit sends what changed through import, which takes ACME's names and address as the flags do, or refuses them.
"$BIN" create server acmeedit -p $((P+9)) >/dev/null 2>&1
got=$("$BIN" import acmeedit '{"acme_domains":"edit.example.test","acme_email":"ops@example.test"}' 2>&1; echo "rc=$?")
expect "an edit's ACME names and address are taken" \
    "$got $("$BIN" show acmeedit | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("acme_domains"), d.get("acme_email"), d.get("tls"))')" \
    "rc=0 edit.example.test ops@example.test True"
has "and a name no certificate is issued for is refused" "$("$BIN" import acmeedit '{"acme_domains":"192.0.2.7"}' 2>&1; echo "rc=$?")" "rc=1"
"$BIN" remove acmeedit >/dev/null 2>&1

# ─── the page ───────────────────────────────────────────────────────────────
curl -s "$U/" > "$T/page.html"
has "the page is served with the storage interface's style" "$(cat "$T/page.html")" "#aurora"
has "and its dialogs" "$(cat "$T/page.html")" "function modal("
# The edit dialog renames as import does, the name sent with what else changed.
has "the edit dialog has the runtime's name to change" "$(cat "$T/page.html")" "d.name = n;"
# The runtimes table says what each one costs the machine, beside its CPU.
has "the runtimes table has a memory column" "$(cat "$T/page.html")" "['Memory', "
has "a stream's group table has a lag column" "$(cat "$T/page.html")" "'Members', 'Generation', 'Lag'"
has "filled from what the runtime costs, not its shards' resident memory added up" "$(cat "$T/page.html")" "human(r.memory_bytes"
# The runtimes table has the type in a column of its own, and a click on a header sorts by it.
has "the runtimes table has a type column" "$(cat "$T/page.html")" "['Type', 96, 'type', 1]"
has "and sorts by the header clicked, kept for the next visit" "$(cat "$T/page.html")" "localStorage.setItem('skl_sort'"
# A page left open across an update loads the new one, not the old script against the new daemon.
has "the page reloads when the daemon's version changes" "$(cat "$T/page.html")" "o.version !== servedVersion) { location.reload()"
if command -v node >/dev/null 2>&1; then
    python3 -c "import re,sys; open(sys.argv[2],'w').write(re.search(r'<script>(.*)</script>', open(sys.argv[1]).read(), re.S).group(1))" "$T/page.html" "$T/page.js"
    node --check "$T/page.js" 2>"$T/node.err" && ok "its script parses" || bad "its script parses" "$(head -5 "$T/node.err")"
    # The stats panel's reading of a sharded runtime's text, run as the page has it.
    python3 -c "
import re,sys; s=open(sys.argv[1]).read()
print('\n'.join(re.search(r'^const %s = .*$' % n, s, re.M).group(0) for n in ('COPY', 'PART')))
print(re.search(r'^function readStats\(.*?^}$', s, re.M | re.S).group(0))" "$T/page.js" > "$T/read.js"
    cat >> "$T/read.js" <<'EOF'
const st = readStats('name:s\ntype:storage\nport:1\nconnections:0\nbytes_in:9\ncpus:max\n'
  + '[shard 0]\nshard_connections:0\nshard_bytes_in:4\nshard_index:0\nbuckets:3\nobjects:5\nmax_bytes:0\nerror_NoSuchKey:2\nshard_commits_sent:1\nshard_commits_served:1\nmesh_links:1\n'
  + '[shard 1]\nshard_connections:0\nshard_bytes_in:5\nshard_index:1\nbuckets:3\nobjects:5\nmax_bytes:0\nerror_NoSuchKey:0\nshard_commits_sent:2\nshard_commits_served:0\nmesh_links:1\nshards:2\nshard_pids:7,8\n');
const c = Object.fromEntries(st.counters.map(x => [x.k, x]));
console.log([c.objects.v, c.buckets.v, c.mesh_links.v, c.max_bytes.v, c.shard_commits_sent.v, c.shard_commits_sent.group, c.shard_commits_sent.label,
  c.error_NoSuchKey.bad, 'bytes_in' in c, 'shard_bytes_in' in c, 'shard_index' in c, st.shards.length, st.texts.map(t => t.join('=')).join(' ')].join('|'));
EOF
    expect "the stats panel adds a counter over the shards, takes a whole copy once, folds nothing the tiles show, and groups by part" \
        "$(node "$T/read.js" 2>&1)" "10|3|1|0|3|shard|commits sent|true|false|false|false|2|cpus=max pids=7,8"
    # A size is three digits in the unit its rounded figure falls in: no 100.0 KB, no 1000 KB, no 1000.0 KB.
    python3 -c "
import re,sys; s=open(sys.argv[1]).read()
print('\n'.join(re.search(r'^const %s = .*$' % n, s, re.M).group(0) for n in ('human', 'exact')))" "$T/page.js" > "$T/human.js"
    echo "console.log([0, 999, 999.7, 1000, 9999, 99999, 123456, 999999, 1.5e9].map(human).join('|') + ' ' + [999.7, 99999, 999960, 12345].map(exact).join('|'))" >> "$T/human.js"
    expect "sizes keep three digits in the unit their rounded figure falls in" "$(node "$T/human.js" 2>&1)" \
        "0 B|999 B|1.00 KB|1.00 KB|10.0 KB|100 KB|123 KB|1.00 MB|1.50 GB 1.00 KB|100.0 KB|1.00 MB|12.35 KB"
    # A stream's group table: each group's lag from the stream's stats, its records summed over topics and shards and
    # its time the longest; none for a group the stats do not name.
    python3 -c "
import re,sys; print(re.search(r'^function groupLag\(.*?^}$', open(sys.argv[1]).read(), re.M | re.S).group(0))" "$T/page.js" > "$T/lag.js"
    cat >> "$T/lag.js" <<'EOF'
const st = 'name:s\n[shard 0]\ngroup_lag.g1/t:8\ngroup_lag_seconds.g1/t:4\ngroup_lag.g2/t:1\n'
  + '[shard 1]\ngroup_lag.g1/u:5\ngroup_lag_seconds.g1/u:9\ngroup_lag_seconds.g2/t:0\n';
const a = groupLag(st, 'g1'), b = groupLag(st, 'g2'), c = groupLag(st, 'g3');
console.log([a.records, a.secs, b.records, b.secs, c].join('|'));
EOF
    expect "a stream's group table reads each group's lag from its stats: records summed, the longest time, none unnamed" \
        "$(node "$T/lag.js" 2>&1)" "13|9|1|0|"
    # The names each runtime is opened by, read from an entrance's routes as the page reads them.
    python3 -c "
import re,sys; print(re.search(r'^function hostsOf\(.*?^}$', open(sys.argv[1]).read(), re.M | re.S).group(0))" "$T/page.js" > "$T/hosts.js"
    cat >> "$T/hosts.js" <<'EOF'
const h = hostsOf({ entrances: [{ name: 'ns-proxy', routes: [
  { name: '*.storage.example', to: [{ address: '127.0.0.1:1', runtime: 'ui' }] },
  { name: 'storage.example', to: [{ address: '127.0.0.1:1', runtime: 'ui' }] },
  { name: 'files.example', to: [{ address: '127.0.0.1:1', runtime: 'ui' }] },
  { name: 'gone.example', to: [{ address: '10.0.0.9:80', runtime: '' }] }] }] });
console.log(JSON.stringify(h));
EOF
    expect "a runtime is opened by the names an entrance sends it, never by a wildcard or an address of no runtime" \
        "$(node "$T/hosts.js" 2>&1)" '{"ui":["storage.example","files.example"]}'
fi

# ─── a slow peer ────────────────────────────────────────────────────────────
# Peers that trickle their requests a byte a second hold only their own connections, not the scraper's.
python3 - "$M" <<'PY' &
import socket, sys, time
socks = []
for _ in range(8):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    s.sendall(b"G")
    socks.append(s)
end = time.time() + 25
while time.time() < end:
    for s in socks:
        try:
            s.sendall(b"E")
        except Exception:
            pass
    time.sleep(1)
PY
TRICKLE=$!
sleep 0.5
expect "a scrape is answered while eight peers trickle" "$(code -m 4 "$U/metrics")" 200
expect "and so is the page" "$(code -m 4 "$U/")" 200
kill $TRICKLE 2>/dev/null; wait $TRICKLE 2>/dev/null

# ─── signing in ─────────────────────────────────────────────────────────────
expect "figures need a session" "$(code "$U/api/runtimes")" 401
expect "so does the schema" "$(code "$U/api/schema")" 401
expect "a local scraper's /metrics does not" "$(code "$U/metrics")" 200
expect "a proxy's does" "$(code -H 'Via: 1.1 entrance' "$U/metrics")" 401
# A tunnel hands its TCP visitors to a service of this machine from 127.0.0.2, with no Via.
expect "and so does a tunnel's visitor, from 127.0.0.2" "$(code --interface 127.0.0.2 "$U/metrics")" 401
expect "an admin signs in" "$(code -X POST -c "$T/jar" -u "$ADMIN" "$U/api/session")" 200
has "as an HttpOnly, SameSite=Strict cookie" "$(grep -c skl_dash "$T/jar") $(curl -s -D - -o /dev/null -X POST -u "$ADMIN" "$U/api/session" | tr -d '\r' | grep -i '^set-cookie')" "HttpOnly; SameSite=Strict"
expect "and reads the figures" "$(code -b "$T/jar" "$U/api/runtimes")" 200
expect "and is named as the credentials file names it, not by the key" \
    "$(curl -s -X POST -u "$ADMIN" "$U/api/session")" '{"user":"admin"}'
expect "another user does not sign in" "$(code -X POST -u "$BOB" "$U/api/session")" 401
expect "nor a wrong secret" "$(code -X POST -u "${ADMIN%%:*}:wrong" "$U/api/session")" 401
for _ in 1 2 3 4 5; do code -X POST -H 'X-Forwarded-For: 10.9.9.9' -H 'Via: 1.1 e' -u "${ADMIN%%:*}:guess" "$U/api/session" >/dev/null; done
expect "an address that keeps failing is barred, the right secret too" \
    "$(code -X POST -H 'X-Forwarded-For: 10.9.9.9' -H 'Via: 1.1 e' -u "$ADMIN" "$U/api/session")" 429
expect "while another is not" "$(code -X POST -H 'X-Forwarded-For: 10.9.9.8' -H 'Via: 1.1 e' -u "$ADMIN" "$U/api/session")" 200
# Only the entrance on 127.0.0.1 names the client, and only by an address: a peer elsewhere is barred by its own.
raw_session() {
    python3 - "$M" "$1" "$2" "$3" <<'PY'
import base64, socket, sys
port, source, xff, cred = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
s = socket.create_connection(("127.0.0.1", port), timeout=10, source_address=(source, 0))
s.sendall(("POST /api/session HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic " + base64.b64encode(cred.encode()).decode() +
           "\r\nX-Forwarded-For: " + xff.replace("|", "\n") + "\r\nContent-Length: 0\r\n\r\n").encode())
got = b""
while True:
    b = s.recv(4096)
    if not b:
        break
    got += b
print(got.split(b" ")[1].decode() if got.startswith(b"HTTP/1.1 ") else "none")
PY
}
for i in 1 2 3 4 5 6; do raw_session 127.0.0.2 "198.51.100.$i" "${ADMIN%%:*}:guess" >/dev/null; done
expect "a peer other than the entrance is barred by its own address, whatever client it names" \
    "$(raw_session 127.0.0.2 198.51.100.99 "$ADMIN")" 429
expect "a hop that is no address is not taken as the client" \
    "$(raw_session 127.0.0.1 'not-an-address' "${ADMIN%%:*}:guess") $(grep -c 'refused from not-an-address' "$SOCKETLEY_DLOG")" "401 0"
expect "and a field with a bare LF is refused, so it writes no line of its choosing" \
    "$(raw_session 127.0.0.1 '203.0.113.5|[12:00:00] [WARN] dashboard: forged line' "${ADMIN%%:*}:guess") $(grep -c '^\[12:00:00\] \[WARN\] dashboard: forged line' "$SOCKETLEY_DLOG")" "400 0"
expect "a forged cookie is no session" "$(code -b 'skl_dash=AKIADASHTESTADMIN000.9999999999.00' "$U/api/runtimes")" 401
# A browser sends one cookie of a name per domain it was set for, so a forged one beside the real one must not win.
dash=$(awk '$6 == "skl_dash" {print $7}' "$T/jar")
forged='skl_dash=AKIADASHTESTADMIN000.9999999999.00'
expect "a forged cookie sent after the real one does not shut the session out" \
    "$(code -b "skl_dash=$dash; $forged" "$U/api/runtimes")" 200
expect "nor one sent before it" "$(code -b "$forged; skl_dash=$dash" "$U/api/runtimes")" 200
# Two admins' sessions sent together are one planted beside the other (a sibling host can set a skl_dash at a longer
# path, which the browser sends first): neither is taken, in either order; two of one admin's still are.
odash=$(curl -s -D - -o /dev/null -X POST -u "$OPS" "$U/api/session" | tr -d '\r' | sed -n 's/^[Ss]et-[Cc]ookie: skl_dash=\([^;]*\);.*/\1/p')
expect "another admin signs in" "$(code -b "skl_dash=$odash" "$U/api/runtimes")" 200
expect "two admins' sessions sent together let neither in" \
    "$(code -b "skl_dash=$odash; skl_dash=$dash" "$U/api/runtimes") $(code -b "skl_dash=$dash; skl_dash=$odash" "$U/api/runtimes")" "401 401"
dash2=$(curl -s -D - -o /dev/null -X POST -u "$ADMIN" "$U/api/session" | tr -d '\r' | sed -n 's/^[Ss]et-[Cc]ookie: skl_dash=\([^;]*\);.*/\1/p')
expect "while two sessions of one admin do" "$(code -b "skl_dash=$dash2; skl_dash=$dash" "$U/api/runtimes")" 200
# Over HTTPS, as an entrance says it, the cookie is __Host-skl_dash: Secure, of this host alone, and the only one read.
HS='X-Forwarded-Proto: https'
hc=$(curl -s -D - -o /dev/null -X POST -H "$HS" -u "$ADMIN" "$U/api/session" | tr -d '\r' | grep -i '^set-cookie')
hdash=$(printf '%s' "$hc" | sed -n 's/^[Ss]et-[Cc]ookie: __Host-skl_dash=\([^;]*\);.*/\1/p')
expect "over HTTPS the session is __Host-skl_dash, Secure, at / and of no domain" \
    "$([ -n "$hdash" ] && echo named) $(printf '%s' "$hc" | grep -c '; Path=/;.*; Secure$') $(printf '%s' "$hc" | grep -ci 'domain=')" "named 1 0"
expect "which reads the figures there" "$(code -H "$HS" -b "__Host-skl_dash=$hdash" "$U/api/runtimes")" 200
expect "where a skl_dash, which a sibling host can set, is not read" "$(code -H "$HS" -b "skl_dash=$dash" "$U/api/runtimes")" 401
ohdash=$(curl -s -D - -o /dev/null -X POST -H "$HS" -u "$OPS" "$U/api/session" | tr -d '\r' | sed -n 's/^[Ss]et-[Cc]ookie: __Host-skl_dash=\([^;]*\);.*/\1/p')
expect "and two admins' __Host- sessions let neither in" \
    "$(code -H "$HS" -b "__Host-skl_dash=$ohdash; __Host-skl_dash=$hdash" "$U/api/runtimes")" 401
out=$(curl -s -D - -o /dev/null -X DELETE -H "$HS" -b "__Host-skl_dash=$hdash" "$U/api/session" | tr -d '\r')
expect "signing out over HTTPS ends that session, clearing both names" \
    "$(printf '%s' "$out" | grep -c '^Set-Cookie: __Host-skl_dash=; Path=/; Max-Age=0') $(printf '%s' "$out" | grep -c '^Set-Cookie: skl_dash=; Path=/; Max-Age=0') $(code -H "$HS" -b "__Host-skl_dash=$hdash" "$U/api/runtimes")" "1 1 401"

# ─── commands ───────────────────────────────────────────────────────────────
run() { curl -s -m 30 -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -H 'Content-Type: application/json' -d "$1" "$U/api/run"; }
j() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" 2>/dev/null; }
expect "a command needs the page's header" "$(code -b "$T/jar" -d '{"args":["ls"]}' "$U/api/run")" 403
expect "and a session" "$(code -H 'X-Socketley-Dashboard: 1' -d '{"args":["ls"]}' "$U/api/run")" 401
expect "a verb that is not the dashboard's is refused" "$(code -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -d '{"args":["daemon-stop"]}' "$U/api/run")" 403
# A tunnel edge's agents are managed from its page: invited, listed with their services, and revoked.
run "{\"args\":[\"create\",\"tunnel\",\"dedge\",\"--mode\",\"edge\",\"-p\",\"$((P+6))\",\"-s\"]}" >/dev/null
expect "the page invites an agent to an edge" "$(run '{"args":["tunnel","dedge","invite","pi","--http","home","--udp","bedrock:19132"]}' | j "d['out'].startswith('pi.')")" True
expect "and lists it with its services" "$(run '{"args":["tunnel","dedge","list"]}' | j "d['out'].strip()")" "$(printf 'pi\tinvited\thome,bedrock:19132/udp')"
expect "and the ports shared there, none yet" "$(run '{"args":["tunnel","dedge","shares"]}' | j "repr(d['out'])")" "''"
expect "and revokes it" "$(run '{"args":["tunnel","dedge","revoke","pi"]}' | j "d['code']")" 0
has "the page has the edge's Agents dialog" "$(curl -s "$U/")" "function tunnelDlg("
run '{"args":["remove","dedge"]}' >/dev/null
# A resolver's verbs are the page's too: its Resolver dialog runs them as `verb <name> ...`.
run "{\"args\":[\"create\",\"dns\",\"dres\",\"-p\",\"$((P+7))\",\"--bind\",\"127.0.0.1\",\"--forward\",\"127.0.0.1:9\",\"--no-logs\",\"-s\"]}" >/dev/null
for _ in $(seq 1 30); do [ "$(run '{"args":["verb","dres","lists"]}' | j "d['code']")" = 0 ] && break; sleep 0.2; done
expect "the page blocks a name through a resolver's verb" "$(run '{"args":["verb","dres","block","ads.example"]}' | j "d['code']")" 0
expect "and lists the rule" "$(run '{"args":["verb","dres","block"]}' | j "'deny ads.example' in d['out']")" True
expect "a resolver's refusal comes back with its words" "$(run '{"args":["verb","dres","frobnicate"]}' | j "d['code'] != 0 and 'no verb' in d['out']")" True
has "the page has the Resolver dialog" "$(curl -s "$U/")" "async function resolverDlg("
run '{"args":["remove","dres"]}' >/dev/null
# A sql runtime's tabs -- Sessions, Databases, Locks, its Checkpoint button -- run `verb <name> ...` as the page does.
run "{\"args\":[\"create\",\"sql\",\"dsql\",\"-p\",\"$((P+10))\",\"--anonymous\",\"--dir\",\"$T/dsql\",\"--fsync\",\"never\",\"-s\"]}" >/dev/null
for _ in $(seq 1 50); do [ "$(run '{"args":["verb","dsql","databases"]}' | j "d['code']")" = 0 ] && break; sleep 0.2; done
expect "the page's Databases tab lists postgres under its header" "$(run '{"args":["verb","dsql","databases"]}' | j "[l.split('\t')[0] for l in d['out'].splitlines()][0] + ' ' + str([l.split('\t')[0] for l in d['out'].splitlines()[1:]].count('postgres'))")" "database 1"
expect "its Sessions tab answers under a header" "$(run '{"args":["verb","dsql","sessions"]}' | j "d['code'] == 0 and len(d['out'].splitlines()) >= 1")" True
expect "its Locks tab answers under a header" "$(run '{"args":["verb","dsql","locks"]}' | j "d['code'] == 0 and len(d['out'].splitlines()) >= 1")" True
expect "its Checkpoint button runs one" "$(run '{"args":["verb","dsql","checkpoint","postgres"]}' | j "d['code']")" 0
has "the page has the sql tabs" "$(curl -s "$U/")" "async Databases()"
run '{"args":["remove","dsql"]}' >/dev/null
# A stream's P3 panels -- Tier, Mirrors, Share groups, Nodes -- each show one verb's text, read only, through
# `stream <name> <verb>`: the page names the verb, and what the page's command answers is the CLI's text.
run "{\"args\":[\"create\",\"stream\",\"dstr\",\"-p\",\"$((P+8))\",\"--anonymous\",\"-s\"]}" >/dev/null
for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$((P+8)) " && break; sleep 0.1; done
page=$(curl -s "$U/")
for panel in "Tier|'tier', 'status'" "Mirrors|'mirror', 'list'" "Share groups|'share-groups'" "Nodes|'nodes'"; do
    label=${panel%%|*}; words=${panel#*|}
    has "the page has a stream's $label panel, running its verb" "$page" "label: '$label', full: true, fn: () => streamText(r, [$words]"
    args=$(tr -d "' " <<<"$words" | tr ',' ' ')
    json=$(python3 -c 'import json,sys; print(json.dumps({"args": ["stream", "dstr"] + sys.argv[1:]}))' $args)
    got=$(run "$json" | j "d['out'].strip()")
    want=$("$BIN" stream dstr $args 2>&1)
    if [ -n "$got" ] && [ "$got" = "$want" ]; then ok "and the $label panel's command answers the CLI's text"
    else bad "and the $label panel's command answers the CLI's text" "page '${got:0:200}' cli '${want:0:200}'"; fi
done
has "the panels' dialog shows a verb's text read only" "$page" "async function streamText(r, verb, title, empty)"
run '{"args":["remove","dstr"]}' >/dev/null
expect "a word with a tab is refused" "$(code -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -d '{"args":["create","server","a\tb"]}' "$U/api/run")" 400
# A space travels inside its word, so the daemon judges the one name and makes neither half of it.
expect "a word with a space arrives as one" \
    "$(run '{"args":["create","server","a b"]}' | j "d['code'] != 0 and 'a b' in d['out']") $("$BIN" ls 2>/dev/null | grep -cE '^ *(a|b) ')" "True 0"
expect "a runtime is made, started" "$(run "{\"args\":[\"create\",\"server\",\"web\",\"-p\",\"$((P+1))\",\"-s\"]}" | j "d['code']")" 0
for _ in $(seq 1 30); do [ "$(curl -s -b "$T/jar" "$U/api/runtimes" | j "[r['state'] for r in d if r['name']=='web'][0]")" = running ] && break; sleep 0.2; done
expect "and runs" "$(curl -s -b "$T/jar" "$U/api/runtimes" | j "[r['state'] for r in d if r['name']=='web'][0]")" running
expect "a refusal comes back with the daemon's words" "$(run '{"args":["create","server","web"]}' | j "d['code'] != 0 and 'already' in d['out']")" True
expect "show gives its configuration" "$(run '{"args":["show","web"]}' | j "json.loads(d['out'])['port']")" "$((P+1))"
expect "import changes it" "$(run '{"args":["import","web","{\"max_connections\": 77}"]}' | j "d['code']") $(run '{"args":["show","web"]}' | j "json.loads(d['out'])['max_connections']")" "0 77"
expect "stop stops it" "$(run '{"args":["stop","web"]}' | j "d['code']") $("$BIN" ls 2>/dev/null | grep -c ' web .*Stopped')" "0 1"
expect "start starts it" "$(run '{"args":["start","web"]}' | j "d['code']")" 0
expect "and remove removes it" "$(run '{"args":["remove","web"]}' | j "d['code']") $("$BIN" ls 2>/dev/null | grep -c ' web ')" "0 0"
# A command is logged without its secrets: the value after a flag that holds one, and an import's document.
run "{\"args\":[\"create\",\"server\",\"pw\",\"-p\",\"$((P+3))\",\"--mode\",\"master\",\"--master-pw\",\"dashtopsecretpw\"]}" >/dev/null
run '{"args":["import","pw","{\"master_pw\": \"dashothersecret\"}"]}' >/dev/null
sleep 0.5
expect "the dashboard's log of a command keeps no password" \
    "$(grep -c 'dashtopsecretpw\|dashothersecret' "$SOCKETLEY_DLOG") $(grep -c 'ran create server pw .*--master-pw \*\*\*' "$SOCKETLEY_DLOG")" "0 1"
run '{"args":["remove","pw"]}' >/dev/null
# A mail relay's password, inline in its URL, is kept out of the log as show keeps it out.
run '{"args":["create","mail","mrelay","--relay","smtps://relayuser:dashrelaysecret@smtp.example.net:465"]}' >/dev/null
run '{"args":["edit","mrelay","--relay=smtps://relayuser:dashrelaysecret@smtp.example.net:465"]}' >/dev/null
sleep 0.5
expect "the dashboard's log of a relay keeps its host and user and no password" \
    "$(grep 'dashboard: ' "$SOCKETLEY_DLOG" | grep -c dashrelaysecret) $(grep -c 'ran create mail mrelay --relay smtps://relayuser:\*\*\*@smtp.example.net:465' "$SOCKETLEY_DLOG") $(grep -c 'ran edit mrelay --relay=smtps://relayuser:\*\*\*@smtp.example.net:465' "$SOCKETLEY_DLOG")" "0 1 1"
# An agent's invitation, a node's key and a stream account's password are secrets as well (audit full-4d 3).
run "{\"args\":[\"create\",\"tunnel\",\"tj\",\"--mode\",\"agent\",\"--to\",\"https://127.0.0.1:1\",\"--join\",\"tj.dashjoinsecretinvitation\",\"--offer\",\"web=127.0.0.1:1\"]}" >/dev/null
run '{"args":["stream","nosuchstream","user","set","bob","dashstreamaccountpw"]}' >/dev/null
run '{"args":["stream","nosuchstream","user","add","bob","dashstreamaccountpw"]}' >/dev/null
expect "an invitation after --join and a stream account's password are not in the log" \
    "$(grep -c 'dashjoinsecretinvitation\|dashstreamaccountpw' "$SOCKETLEY_DLOG") $(grep -c 'ran create tunnel tj .*--join \*\*\*' "$SOCKETLEY_DLOG") $(grep -c 'ran stream nosuchstream user [a-z]* bob \*\*\*' "$SOCKETLEY_DLOG")" "0 1 2"
run '{"args":["remove","mrelay"]}' >/dev/null
# ─── the log ────────────────────────────────────────────────────────────────
run "{\"args\":[\"create\",\"storage\",\"loud\",\"-p\",\"$((P+2))\",\"--dir\",\"$T/loud\",\"--anonymous\",\"-s\"]}" >/dev/null
logs() { curl -s -b "$T/jar" "$U/api/logs?$1"; }
got=""
for _ in $(seq 1 30); do got=$(logs "runtime=loud" | j "any(l['rt']=='loud' for l in d['lines'])"); [ "$got" = True ] && break; sleep 0.2; done
expect "a worker's lines reach the daemon's log, named by their runtime" "$got" True
expect "and its stderr still gets them" "$(grep -q "storage 'loud'" "$SOCKETLEY_DLOG" && echo yes)" yes
expect "the daemon's own lines are there too" "$(logs "max=2000" | j "any(l['rt']=='' and 'daemon started' in l['text'] for l in d['lines'])")" True
n=$(logs "max=1" | j "d['next']")
# A command after the mark logs a line, so the filters below are judged on lines rather than on an empty list.
run '{"args":["stop","loud"]}' >/dev/null
expect "a reader asks for what is new" "$(logs "since=$n" | j "len(d['lines']) > 0 and all(l['seq'] > $n for l in d['lines'])")" True
# The refused sign-ins above logged warnings, and the level is a floor.
expect "and filters by level" "$(logs "level=warn&max=2000" | j "len(d['lines']) > 0 and all(l['lv'] in ('warn','error') for l in d['lines'])")" True
expect "the log needs a session" "$(code "$U/api/logs")" 401

# ─── domains ────────────────────────────────────────────────────────────────
command -v openssl >/dev/null 2>&1 && openssl req -x509 -newkey rsa:2048 -nodes -days 20 -subj /CN=example.com \
    -addext "subjectAltName=DNS:*.example.com,DNS:example.com" -keyout "$T/e.key" -out "$T/e.pem" >/dev/null 2>&1
run "{\"args\":[\"create\",\"proxy\",\"web\",\"-p\",\"$((P+3))\",\"--tls\",\"--cert\",\"$T/e.pem\",\"--key\",\"$T/e.key\",\"-s\"]}" >/dev/null
run "{\"args\":[\"create\",\"dns\",\"ns\",\"-p\",\"$((P+4))\",\"--zone\",\"example.com\",\"--proxy\",\"web\",\"--publish\",\"192.0.2.7\",\"-s\"]}" >/dev/null
run "{\"args\":[\"create\",\"server\",\"site\",\"-p\",\"$((P+5))\",\"--domain\",\"site\",\"--http\",\"$T\",\"-s\"]}" >/dev/null
edge() { curl -s -b "$T/jar" "$U/api/edge"; }
got=""
for _ in $(seq 1 30); do got=$(edge | j "[r['to'][0]['runtime'] for e in d['entrances'] if e['name']=='web' for r in e['routes'] if r['name']=='site.example.com']"); [ "$got" = "['site']" ] && break; sleep 0.2; done
expect "the entrance's routes name the runtime each goes to" "$got" "['site']"
expect "a certificate says its names and how long it has" \
    "$(edge | j "[(sorted(c['names']), 19 <= c['expires_in'] // 86400 <= 20) for c in d['certs'] if c['runtime']=='web']")" "[(['*.example.com', 'example.com'], True)]"
zpath=$(edge | j "[z['path'] for z in d['zones'] if z['runtime']=='ns'][0]")
expect "a zone is listed with its origin" "$(edge | j "[z['origin'] for z in d['zones'] if z['runtime']=='ns'][0]")" "example.com."
zone_text=$(curl -s -b "$T/jar" -G --data-urlencode "runtime=ns" --data-urlencode "path=$zpath" "$U/api/zone")
has "and read whole" "$zone_text" "SOA"
put() { curl -s -o "$T/put.out" -w '%{http_code}' -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -X PUT --data-binary "$1" "$U/api/zone"; }
# The mode the zone had, which the dns runtime's group may read it by, is the one it keeps.
chmod 640 "$zpath"
body=$(python3 -c 'import json,sys; t=sys.argv[3].replace("hostmaster 2026","hostmaster 2027") + "\nhello TXT \"from the dashboard\"\n"; print(json.dumps({"runtime":sys.argv[1],"path":sys.argv[2],"text":t}))' ns "$zpath" "$zone_text")
expect "an edit is written" "$(put "$body")" 204
for _ in $(seq 1 30); do got=$(dig @127.0.0.1 -p $((P+4)) +short hello.example.com TXT 2>/dev/null); [ -n "$got" ] && break; sleep 0.2; done
expect "and served" "$got" '"from the dashboard"'
expect "and keeps the mode it had" "$(stat -c %a "$zpath")" 640
bad=$(python3 -c 'import json,sys; print(json.dumps({"runtime":"ns","path":sys.argv[1],"text":sys.argv[2]+"\nbroken A 999.1.1.1\n"}))' "$zpath" "$zone_text")
expect "a zone that does not parse is refused" "$(put "$bad")" 400
has "saying where" "$(cat "$T/put.out")" "999.1.1.1"
expect "and the file is as it was" "$(grep -c '999.1.1.1' "$zpath")" 0
# A zone past the 1 MiB a request used to be held to, under the 4 MiB a zone may be, is written; a request past what
# any zone needs is answered 413 rather than dropped without a word.
python3 -c 'import json,sys; t=sys.argv[2]+"\n"+"".join("big%d TXT \"%s\"\n" % (i, "z"*180) for i in range(8000)); print(json.dumps({"runtime":"ns","path":sys.argv[1],"text":t}))' "$zpath" "$zone_text" > "$T/big.json"
expect "a zone of $(wc -c < "$T/big.json") bytes is written" "$(put @"$T/big.json")" 204
for _ in $(seq 1 30); do got=$(dig @127.0.0.1 -p $((P+4)) +short big7999.example.com TXT 2>/dev/null); [ -n "$got" ] && break; sleep 0.2; done
expect "and its last record served" "${got:0:4}" '"zzz'
head -c $((10 << 20)) /dev/zero | tr '\0' x > "$T/huge"
expect "a request larger than any zone is answered 413" \
    "$(curl -s -o /dev/null -w '%{http_code}' -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -X PUT --data-binary @"$T/huge" "$U/api/zone")" 413
expect "a file no dns runtime serves is none of the page's" \
    "$(put "$(python3 -c 'import json; print(json.dumps({"runtime":"ns","path":"/etc/passwd","text":"x"}))')")" 404
expect "and a change needs the page's header" "$(curl -s -o /dev/null -w '%{http_code}' -b "$T/jar" -X PUT --data-binary "$body" "$U/api/zone")" 403

# The page itself, gzipped to a browser that takes it and the same page inflated.
plain_sha=$(curl -s "$U/" | sha256sum | cut -c1-16)
gz_hdr=$(curl -s -D - -o "$T/page.gz" -H 'Accept-Encoding: gzip' "$U/" | tr -d '\r' | grep -ci '^content-encoding: gzip')
expect "the page goes gzipped to a browser that takes it, and inflates to itself" \
    "$gz_hdr $(gunzip -c "$T/page.gz" 2>/dev/null | sha256sum | cut -c1-16) $(( $(wc -c < "$T/page.gz") * 2 < $(curl -s "$U/" | wc -c) ))" "1 $plain_sha 1"

# Signing out ends the session at the daemon, so a copy of its cookie is no session either.
saved=$(awk '$6 == "skl_dash" {print $7}' "$T/jar")
expect "signing out ends the session" "$(code -X DELETE -b "$T/jar" -c "$T/jar" "$U/api/session") $(code -b "$T/jar" "$U/api/runtimes")" "204 401"
expect "and a copy of its cookie kept from before" "$(code -b "skl_dash=$saved" "$U/api/runtimes")" 401
# A key whose secret changes, or that leaves the file, ends the sessions it made.
code -X POST -c "$T/jar2" -u "$ADMIN" "$U/api/session" >/dev/null
expect "a fresh session reads" "$(code -b "$T/jar2" "$U/api/runtimes")" 200
printf '[admin]\nadmin = true\n%s:dashtestrotatedsecretdashtestrotatedsecret\n[bob]\n%s\n' "${ADMIN%%:*}" "$BOB" > "$T/creds.new"
mv "$T/creds.new" "$T/creds"
sleep 1.2
expect "until its key is given another secret" "$(code -b "$T/jar2" "$U/api/runtimes")" 401

# ─── without credentials ────────────────────────────────────────────────────
daemon_stop
daemon_isolate dash2
cat > "$SOCKETLEY_TMPD/daemon.lua" <<EOF
daemon = { metrics_port = $M }
EOF
export SOCKETLEY_CONFIG="$SOCKETLEY_TMPD/daemon.lua"
daemon_start "$BIN"
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/" && break; sleep 0.1; done
expect "without credentials the figures are read as before" "$(code "$U/api/runtimes")" 200
# 403 and not 401, which would send the read-only page to a sign-in it cannot make.
expect "but not the log, which is no figure" "$(code "$U/api/logs")" 403
expect "nor a zone's text" "$(code -G --data-urlencode "runtime=ns" --data-urlencode "path=/etc/hostname" "$U/api/zone")" 403
expect "and nobody signs in" "$(code -X POST -u "$ADMIN" "$U/api/session")" 403
expect "or changes anything" "$(code -H 'X-Socketley-Dashboard: 1' -d '{"args":["ls"]}' "$U/api/run")" 403

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
