#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Another runtime of the daemon asks a stream as itself, stamped by the request channel, and is judged as such (B.90):
# a web runtime's .lua page makes a topic through socketley.stream.create_topic, refused without an --acl that grants
# it, at the node it asked and at one that does not lead the controller alike. The verbs a stream's own shards and
# nodes send each other are no script's to send at all since socketley.cache.command reaches caches alone; the gate
# that refuses them to another runtime is test_stream's ("a stream's internal verbs are taken from ...").
#
# What each part would catch:
#   * a topic made by another runtime that no --acl allows
#   * a topic made by another runtime through a node that does not lead the controller: the node forwarded the
#     command as its own (the node link's) instead of judging the runtime that asked (B.90, a P2 defect)
#   * a stream's public verbs refused to another runtime (the topics it lists)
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
# A topic of the query's name made at the runtime the query names, through the script API.
cat > "$W/topic.lua" <<'EOF'
local v, err = socketley.stream.create_topic(req.get.rt, req.get.name)
echo(tostring(v or err))
EOF
# The topics of the runtime the query names, a public verb.
cat > "$W/topics.lua" <<'EOF'
local v, err = socketley.stream.topics(req.get.rt)
-- A table of name -> partitions.
if type(v) == "table" then local names = {} for name in pairs(v) do names[#names + 1] = name end echo(table.concat(names, " ")) else echo(tostring(v or err)) end
EOF
echo 'echo("quick")' > "$W/quick.lua"
daemon_start "$BIN"
"$BIN" create stream s -p "$PS" --shards 1 --anonymous --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create web w -p "$PW" --root "$W" --lua-pages -s >/dev/null 2>&1 || bad "a site with pages is made" ""
for _ in $(seq 1 50); do [ "$(curl -s "http://127.0.0.1:$PW/quick.lua")" = quick ] && break; sleep 0.1; done
"$BIN" s topic create orders --partitions 1 >/dev/null 2>&1

out=$(curl -s --max-time 10 "http://127.0.0.1:$PW/topics.lua?rt=s")
grep -q "orders" <<<"$out" && ok || bad "another runtime is answered a public verb (topics)" "$out"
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
