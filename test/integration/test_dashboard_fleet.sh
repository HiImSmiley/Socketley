#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# The dashboard of any node shows the whole fleet: its nodes with what they
# give and what is planned on them, its runtimes with where their replicas are
# and whether they are ready, and what happened lately -- read from the Raft
# state of the node that serves the page.  A drain from the page goes over the
# daemon's control socket as the CLI's does.  Three daemons, the page on one.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  reading      /api/fleet without a session, or missing a node or a replica
#  ready        a replica the page calls ready before its port answers, or never
#  command      a drain from the page that does not reach the cluster, or one
#               taken without the page's own header
#  events       a move or a drain the events do not list
#  page         a page without its Fleet view
set -euo pipefail
# grep -q stops reading at its first match, and under pipefail the writer it cut off fails the pipe: this one reads on.
has() { grep "$@" > /dev/null; }

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-dashfleet-XXXXXX)
daemon_watch "$T"
PB=$((SL_PORT_BASE + 1860))
M=$((PB + 30))
NODES=()

echo "=== Integration: the fleet on the dashboard ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
check() { if eval "$1"; then ok; else bad "$2"; fi; }

cleanup() {
    set +e
    local n
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

ADMIN="AKIADASHFLEETADMIN00:dashfleetadminsecretdashfleetadminsec00"
printf '[admin]\nadmin = true\n%s\n' "$ADMIN" > "$T/creds"
printf 'daemon = { metrics_port = %s, dashboard_credentials = "%s" }\n' "$M" "$T/creds" > "$T/daemon.lua"

SOCKETLEY_CONFIG="$T/daemon.lua" node_start a --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name a
node_start b --raft-listen 127.0.0.2:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b
node_start c --raft-listen 127.0.0.3:$((PB+2)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name c
check 'wait_for 30 "[ \"\$(voters a)\" = 3 ] && [ \"\$(voters c)\" = 3 ]"' "the three nodes never became voters"

U="http://127.0.0.1:$M"
for _ in $(seq 1 50); do curl -s -o /dev/null "$U/" && break; sleep 0.1; done
fleet() { curl -s -m 5 -b "$T/jar" --compressed "$U/api/fleet"; }
# One question of the page's JSON, f, answered by a Python expression.
ask_fleet() { fleet | python3 -c 'import json,sys; f=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" 2>/dev/null; }
given()   { ask_fleet '" ".join(sorted(n["name"] for n in f["nodes"] if n["ram"] > 0))'; }
versions(){ ask_fleet '" ".join(sorted(set(n["version"] for n in f["nodes"])))'; }
ready_of(){ ask_fleet 'sum(1 for r in f["runtimes"] if r["name"] == "'"$1"'" for x in r["nodes"] if x["ready"])'; }
where_of(){ ask_fleet '" ".join(x["name"] for r in f["runtimes"] if r["name"] == "'"$1"'" for x in r["nodes"])'; }
empty()   { ask_fleet 'any(n["drain"] and n["replicas"] == 0 for n in f["nodes"] if n["name"] == "'"$1"'")'; }
events()  { ask_fleet '"\n".join(e["text"] for e in f["events"])'; }

if [ "$(curl -s -o /dev/null -w "%{http_code}" -m 5 "$U/api/fleet")" = 401 ]; then ok; else bad "/api/fleet answered without a session"; fi
curl -s -m 5 -X POST -c "$T/jar" -u "$ADMIN" "$U/api/session" >/dev/null
if wait_for 15 '[ "$(given)" = "a b c" ]'; then ok; else bad "the page does not show the three nodes with what they give: $(fleet | head -c 400)"; fi
v=$("$BIN" --version | head -1)
if [ "$(versions)" = "$v" ]; then ok; else bad "the nodes' versions are '$(versions)', not $v"; fi

mkdir -p "$T/www"; echo hi > "$T/www/a.txt"
as b cluster create server svc -p $((PB+10)) --bind "{node.addr}" --http "$T/www" --replicas 2
if wait_for 20 '[ "$(ready_of svc)" = 2 ]'; then ok; else bad "svc's two replicas are not shown ready: $(ask_fleet 'f["runtimes"]')"; fi
if events | has "svc placed on"; then ok; else bad "the events do not list svc's placement: $(events)"; fi
# Ready means its port answers, on the node's own address.
for n in $(where_of svc); do
    addr=127.0.0.$(( $(printf '%d' "'$n") - 96 ))
    if curl -s -m 2 "http://$addr:$((PB+10))/a.txt" | has hi; then ok; else bad "the page calls svc on $n ready, and $addr:$((PB+10)) does not answer"; fi
done

# ─── a drain from the page ──────────────────────────────────────────────────
target=$(where_of svc | awk '{ print $1 }')
body="{\"args\":[\"cluster-drain\",\"$target\"]}"
if [ "$(curl -s -o /dev/null -w "%{http_code}" -m 5 -b "$T/jar" -X POST -d "$body" "$U/api/run")" = 403 ]; then ok; else bad "a drain without the page's header was taken"; fi
out=$(curl -s -m 5 -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -X POST -d "$body" "$U/api/run")
if grep -q '"code":0' <<<"$out"; then ok; else bad "the page's drain of $target was refused: $out"; fi
if wait_for 20 '[ "$(empty "$target")" = True ]'; then ok; else bad "the page does not show $target drained and empty: $(ask_fleet 'f["nodes"]')"; fi
if events | has "$target drained"; then ok; else bad "the events do not list the drain: $(events)"; fi
if as c cluster nodes | grep -E "^$target " | has drained; then ok; else bad "the drain from the page did not reach the cluster: $(as c cluster nodes)"; fi

# ─── the page ───────────────────────────────────────────────────────────────
page=$(curl -s -m 5 --compressed "$U/")
if grep -q 'id="nFleet"' <<<"$page" && grep -q "/api/fleet" <<<"$page"; then ok; else bad "the page has no Fleet view"; fi

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
