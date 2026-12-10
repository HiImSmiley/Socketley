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
#  flags        /api/fleet without a runtime's flags, --spread, --near, its
#               range or a node's zone, which the topology draws from
#  secret       a --master-pw or --secret-key value anywhere in /api/fleet
#  build        cluster-create from the page not in the log as the CLI's is,
#               or taken without the session or the page's own header
#  plan         cluster plan predicting other nodes than the leader then
#               uses, proposing anything, or passing a flag create refuses
#  edit         cluster edit that leaves a replica on its old flags, loses a
#               secret sent back as ***, or is not applied when the CLI returns
#  dry run      rebalance --dry-run that moves something
#  page         a page without its Fleet view or its builder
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
node_start c --raft-listen 127.0.0.3:$((PB+2)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name c --raft-zone z2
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

# ─── the flags the topology draws from, and the secrets it never shows ───────
SECRET=VaultPwNeverInTheFleetJson7
as a cluster create server vault -p $((PB+12)) --bind "{node.addr}" --mode master --master-pw "$SECRET" --replicas 1..2 --near svc --spread zone
if wait_for 15 '[ "$(where_of vault)" != "" ]'; then ok; else bad "vault was never placed: $(ask_fleet 'f["runtimes"]')"; fi
spec=$(ask_fleet '[(r["args"], r["range"], r["near"], r["spread"]) for r in f["runtimes"] if r["name"] == "vault"]')
if [ "$spec" = "[(['-p', '$((PB+12))', '--bind', '{node.addr}', '--mode', 'master', '--master-pw', '***'], [1, 2], 'svc', True)]" ]; then ok; else bad "vault's flags in /api/fleet are $spec"; fi
if fleet | has "$SECRET"; then bad "the --master-pw value is in /api/fleet"; else ok; fi
if [ "$(ask_fleet '[n["zone"] for n in f["nodes"] if n["name"] == "c"][0]')" = z2 ]; then ok; else bad "c's --raft-zone is not in /api/fleet: $(ask_fleet 'f["nodes"]')"; fi

# ─── a plan from the page, and the same commands applied from it ────────────
run_page() { curl -s -m 20 -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -X POST -d "$1" "$U/api/run"; }
out_of() { python3 -c 'import json,sys; print(json.load(sys.stdin)["out"])'; }
plan_body="{\"args\":[\"cluster-plan\",\"--json\",\"create\",\"server\",\"duo\",\"-p\",\"$((PB+14))\",\"--bind\",\"{node.addr}\",\"--replicas\",\"2\",\"--on\",\"a,c\",\";\",\"create\",\"server\",\"bad\",\"--nope\"]}"
plan=$(run_page "$plan_body" | out_of)
said=$(python3 -c 'import json,sys; p=json.loads(sys.argv[1]); print([s["ok"] for s in p["steps"]], [sorted(r["after"]) for r in p["runtimes"] if r["name"] == "duo"])' "$plan" 2>/dev/null)
if [ "$said" = "[True, False] [['a', 'c']]" ]; then ok; else bad "cluster plan said $said: $plan"; fi
if python3 -c 'import json,sys; p=json.loads(sys.argv[1]); sys.exit(0 if "unknown flag" in p["steps"][1]["why"] else 1)' "$plan" 2>/dev/null; then ok; else bad "the plan did not say why --nope is refused: $plan"; fi
if as b cluster placement | has '^duo '; then bad "cluster plan proposed duo"; else ok; fi

create_body="{\"args\":[\"cluster-create\",\"server\",\"duo\",\"-p\",\"$((PB+14))\",\"--bind\",\"{node.addr}\",\"--replicas\",\"2\",\"--on\",\"a,c\"]}"
if [ "$(curl -s -o /dev/null -w "%{http_code}" -m 5 -b "$T/jar" -X POST -d "$create_body" "$U/api/run")" = 403 ]; then ok; else bad "a cluster-create without the page's header was taken"; fi
if [ "$(curl -s -o /dev/null -w "%{http_code}" -m 5 -H 'X-Socketley-Dashboard: 1' -X POST -d "$create_body" "$U/api/run")" = 401 ]; then ok; else bad "a cluster-create without a session was taken"; fi
out=$(run_page "$create_body")
if grep -q '"code":0' <<<"$out"; then ok; else bad "the page's cluster-create was refused: $out"; fi
if wait_for 20 '[ "$(ready_of duo)" = 2 ]'; then ok; else bad "duo from the page never ran two replicas: $(ask_fleet 'f["runtimes"]')"; fi
sorted_words() { tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//'; }
if [ "$(where_of duo | sorted_words)" = "a c" ]; then ok; else bad "duo runs on $(where_of duo), and cluster plan said a c"; fi
if [ "$(as c cluster placement | awk '$1 == "duo" && NF >= 7 { print $6, $7 }' | sorted_words)" = "a c" ]; then ok; else bad "the page's duo is not in c's log: $(as c cluster placement)"; fi

# ─── an edit, replica by replica ────────────────────────────────────────────
old_svc=$((PB+10)); new_svc=$((PB+11))
out=$(run_page "{\"args\":[\"cluster-edit\",\"svc\",\"-p\",\"$new_svc\",\"--bind\",\"{node.addr}\",\"--http\",\"$T/www\",\"--replicas\",\"2\"]}")
if grep -q '"code":0' <<<"$out" && grep -q 'one at a time' <<<"$out"; then ok; else bad "the page's cluster-edit of svc was refused or said nothing of its replicas: $out"; fi
answers() { local n=$1 port=$2; curl -s -m 2 "http://127.0.0.$(( $(printf '%d' "'$n") - 96 )):$port/a.txt" | has hi; }
both_new() { local n; for n in $(where_of svc); do answers "$n" $new_svc || return 1; done; [ "$(ready_of svc)" = 2 ] && [ "$(ask_fleet '[r.get("stale") for r in f["runtimes"] if r["name"] == "svc"][0]')" = None ]; }
if wait_for 30 both_new; then ok; else bad "svc's replicas are not all on port $new_svc: $(ask_fleet 'f["runtimes"]')"; fi
for n in $(where_of svc); do if answers "$n" $old_svc; then bad "svc on $n still answers on its old port"; else ok; fi; done
if [ "$(events | grep -c 'svc on .* takes the new flags')" = 2 ]; then ok; else bad "the events do not list two refreshes of svc: $(events)"; fi

# The CLI's edit is applied when it returns, and a secret sent back as *** keeps its value.
if as c cluster edit vault -p $((PB+13)) --bind "{node.addr}" --mode master --master-pw '***' --near svc --spread zone >/dev/null; then ok; else bad "cluster edit of vault was refused"; fi
if as c cluster placement >/dev/null && [ "$(as c cluster edit vault -p $((PB+13)) --bind '{node.addr}' --mode master --master-pw '***' --near svc --spread zone 2>&1)" = "vault already runs with these flags" ]; then ok; else bad "the edit was not applied on c when the CLI returned"; fi
if [ "$(ask_fleet '[r["range"] for r in f["runtimes"] if r["name"] == "vault"][0]')" = "[1, 2]" ]; then ok; else bad "an edit without --replicas lost vault's range"; fi
vnode=$(where_of vault | awk '{ print $1 }')
# Read once the replica runs on the edit's port, so the old one, which had the secret anyway, proves nothing.
if wait_for 30 'as "$vnode" show vault 2>/dev/null | has -E "\"port\": ?$((PB+13))\b"'; then ok; else bad "vault was not made again on its new port: $(as "$vnode" show vault 2>&1 | grep -E 'port|master')"; fi
if as "$vnode" show vault 2>/dev/null | has "\"master_pw\": \"$SECRET\""; then ok; else bad "vault's --master-pw did not survive the edit as ***: $(as "$vnode" show vault 2>&1 | grep -i master)"; fi
if fleet | has "$SECRET"; then bad "the --master-pw value is in /api/fleet after the edit"; else ok; fi

# ─── the CLI's plan and rebalance --dry-run ─────────────────────────────────
out=$(as a cluster plan scale duo 1 \; remove vault 2>&1)
if grep -q '^ok *cluster scale duo 1' <<<"$out" && grep -q '^vault: removed' <<<"$out"; then ok; else bad "cluster plan from the CLI said: $out"; fi
if as a cluster rebalance --dry-run >/dev/null; then ok; else bad "rebalance --dry-run failed"; fi
sleep 1
if [ "$(events | grep -c 'moves off')" = 0 ]; then ok; else bad "rebalance --dry-run moved something: $(events)"; fi
as a cluster remove duo >/dev/null
as a cluster remove vault >/dev/null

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
if grep -q "'Topology'" <<<"$page" && grep -q "cluster-plan" <<<"$page" && grep -q "Apply plan" <<<"$page"; then ok; else bad "the page has no builder"; fi

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
