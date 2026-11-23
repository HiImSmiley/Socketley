#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The verbs a stream's own shards and nodes send each other are refused from any other runtime of the daemon (B.90):
# another runtime's script reaches a stream through the request channel (socketley.cache.command names any runtime
# and sends its bytes as they are), and the channel stamps who asks. A web runtime's .lua page sends the stream the
# command marker and a verb.
#
# What each part would catch:
#   * another runtime writing a transaction's markers, releasing a partition, forging a lease or overwriting a share
#     group's state (the gate taken out of stream_run::command)
#   * a stream's public verbs refused to another runtime as well (the gate too wide)
#   * a topic made by another runtime through a node that does not lead the controller: the node forwarded the
#     command as its own (the node link's) instead of judging the runtime that asked (B.90, a P2 defect)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's internal verbs refused from another runtime ==="
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }
daemon_isolate streaminternalverbs
T=$SOCKETLEY_TMPD
PS=$((SL_PORT_BASE + 1650))
PW=$((SL_PORT_BASE + 1651))
trap 'daemon_stop' EXIT
W="$T/site"; mkdir -p "$W"
# The verb's number from the query, the stream's command marker before it and zeros after (the gate answers before
# the arguments are read).
cat > "$W/verb.lua" <<'EOF'
local v, err = socketley.cache.command("s", "\2skl-stream\n" .. string.char(tonumber(req.get.v)) .. string.rep("\0", 64))
echo(tostring(v or err))
EOF
# topic_create of a name, as the CLI encodes it (little-endian lengths), to the runtime the query names.
cat > "$W/topic.lua" <<'EOF'
local function le32(n) return string.char(n % 256, math.floor(n / 256) % 256, math.floor(n / 65536) % 256, math.floor(n / 16777216) % 256) end
local name = req.get.name
local v, err = socketley.cache.command(req.get.rt, "\2skl-stream\n" .. string.char(2) .. le32(#name) .. name .. le32(1) .. le32(0))
echo(tostring(v or err))
EOF
echo 'echo("quick")' > "$W/quick.lua"
daemon_start "$BIN"
"$BIN" create stream s -p "$PS" --shards 1 --anonymous --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create web w -p "$PW" --root "$W" --lua-pages -s >/dev/null 2>&1 || bad "a site with pages is made" ""
for _ in $(seq 1 50); do [ "$(curl -s "http://127.0.0.1:$PW/quick.lua")" = quick ] && break; sleep 0.1; done
"$BIN" s topic create orders --partitions 1 >/dev/null 2>&1

verb() { curl -s --max-time 10 "http://127.0.0.1:$PW/verb.lua?v=$1"; }
for v in "48 txn_marker" "38 partition_release" "45 lease" "53 share_state_write"; do
    set -- $v
    out=$(verb "$1")
    grep -q "may not send" <<<"$out" && ok || bad "another runtime sending $2 ($1) is refused" "$out"
done
out=$(verb 1)
grep -q "orders" <<<"$out" && ok || bad "and a public verb (topics) is answered it all the same" "$out"
out=$(curl -s --max-time 10 "http://127.0.0.1:$PW/topic.lua?rt=s&name=made-by-w")
grep -q "may not change the topics" <<<"$out" && ok || bad "another runtime without an --acl for it makes no topic" "$out"

# A cluster of three: the same asked of a node that does not lead the controller is judged there, not forwarded.
B=$((SL_PORT_BASE + 1653))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); NA=$((B + 3)); NB=$((B + 4)); NC=$((B + 5))
for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\nnode c 127.0.0.1:%s 127.0.0.1:%s\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      echo "voters a b c"; echo "key cluster internalverbssecretinternalverbs01"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "r$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --anonymous --dir "$T/$n" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" ra nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
cn=$("$BIN" ra nodes 2>/dev/null | awk '$8=="controller" {print $1}' | head -1)
fol=""; for n in a b c; do [ "$n" != "$cn" ] && { fol=$n; break; }; done
out=$(curl -s --max-time 30 "http://127.0.0.1:$PW/topic.lua?rt=r$fol&name=forged")
grep -q "may not change the topics" <<<"$out" && ok \
    || bad "asked of node $fol, which does not lead the controller ($cn does), another runtime makes no topic" "$out"
sleep 1
! "$BIN" "r$cn" topics 2>/dev/null | grep -qw forged && ok || bad "and the controller has none of that name" "$("$BIN" "r$cn" topics 2>&1)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
