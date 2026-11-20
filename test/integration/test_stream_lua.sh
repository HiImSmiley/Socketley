#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# socketley.stream from another runtime's script: subscribe, commit, lag, read of a compressed batch, unsubscribe.
#
# What each part would catch:
#   * a subscription that misses a record, gives one twice, or never sees what is written after it began waiting
#   * a function's false not giving its records again, or giving them again for ever
#   * a group's position not committed, so a stopped and started runtime, or a reloaded script, starts over
#   * a subscription that still calls its function after the runtime stopped, or twice after a reload
#   * commit and lag not reaching the shard that keeps the group, or lag without the partition's end
#   * a read of a gzip batch from a script given nothing
#   * unsubscribe that does not end it, a topic that does not exist taken quietly, a bad call taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: socketley.stream from a script ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamlua
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1960))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ev -p "$P" --anonymous --dir "$T/data" --shards 2 -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create orders --partitions 2 >/dev/null 2>&1 && ok || bad "topic orders is made" ""
"$BIN" ev topic create packed >/dev/null 2>&1 && ok || bad "topic packed is made" ""
for i in 1 2 3 4 5 6; do
    "$BIN" ev produce orders --partition $((i % 2)) "o$i" >/dev/null 2>&1 || bad "o$i is produced" ""
done
timeout 30 python3 - "$P" "$HERE" <<'PY' && ok || bad "a gzip batch is produced to packed" ""
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
# Each shard is a broker on port+1+shard, and the one that leads partition 0 takes it.
for shard_port in (port + 1, port + 2):
    _, e, _ = k.produce(k.Conn(shard_port), "packed", 0, k.batch([(None, b"gz%d" % i, []) for i in range(3)], codec=1), v=7)
    if e == 0:
        sys.exit(0)
sys.exit(1)
PY

# Lines the scripts logged, and a wait for a count of them.
logged() { grep -cE "\[lua[^]]*\] $1" "$SOCKETLEY_DLOG" 2>/dev/null || true; }
wait_logged() {
    local pat=$1 want=$2 secs=${3:-15}
    for _ in $(seq 1 $((secs * 10))); do
        [ "$(logged "$pat")" -ge "$want" ] && return 0
        sleep 0.1
    done
    return 1
}

cat > "$T/sub.lua" <<'LUA'
local retried = false
socketley.stream.subscribe("ev", "orders", { group = "g1", from = "earliest", batch = 10 }, function(recs, p, t)
    for _, r in ipairs(recs) do
        if r.value == "o3" and not retried then
            retried = true
            socketley.log("retry o3")
            return false
        end
    end
    for _, r in ipairs(recs) do
        socketley.log("got " .. t .. " " .. p .. " " .. string.format("%d", r.offset) .. " " .. r.value)
    end
    return true
end)
LUA
"$BIN" create server lr -p $((P + 10)) --lua "$T/sub.lua" -s >/dev/null 2>&1 && ok || bad "the subscribing runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"

wait_logged "got orders" 6 && ok || bad "the subscription is given all six" "$(grep -E '\[lua' "$SOCKETLEY_DLOG" | tail -8)"
for i in 1 2 3 4 5 6; do
    [ "$(logged "got orders $((i % 2)) [0-9]+ o$i\$")" = 1 ] || bad "o$i is given once, from its partition" "$(logged "got orders [01] [0-9]+ o$i\$")"
done
ok
[ "$(logged 'retry o3')" = 1 ] && ok || bad "false gives the records again, once here" "$(logged 'retry o3')"
lag_zero() {
    for _ in $(seq 1 100); do
        out=$("$BIN" ev lag g1 2>&1)
        grep -q "^g1 orders/0 committed $1 end $1 lag 0$" <<<"$out" && grep -q "^g1 orders/1 committed $2 end $2 lag 0$" <<<"$out" \
            && return 0
        sleep 0.1
    done
    return 1
}
lag_zero 3 3 && ok || bad "the group committed what it was given" "$out"

# Waiting at the end, it is given what comes next.
"$BIN" ev produce orders --partition 1 o7 >/dev/null 2>&1
wait_logged "got orders 1 3 o7\$" 1 8 && ok || bad "a record written while it waits is given" "$(grep -E '\[lua' "$SOCKETLEY_DLOG" | tail -3)"

# Stopped, it is given nothing; started, it goes on from its commit and gives nothing twice.
lag_zero 3 4 || bad "o7's commit is in" "$out"
"$BIN" stop lr >/dev/null 2>&1
"$BIN" ev produce orders --partition 0 o8 >/dev/null 2>&1
sleep 2
[ "$(logged 'got orders 0 3 o8$')" = 0 ] && ok || bad "a stopped runtime's subscription calls nothing" "$(logged 'got orders 0 3 o8$')"
"$BIN" start lr >/dev/null 2>&1
wait_logged "got orders 0 3 o8\$" 1 10 && ok || bad "started again, it is given what came while it was stopped" "$(grep -E '\[lua' "$SOCKETLEY_DLOG" | tail -3)"
sleep 1
[ "$(logged 'got orders')" = 8 ] && ok || bad "nothing it was given before is given again" "$(logged 'got orders')"

# A reloaded script subscribes anew; the old subscription is gone, so each record is given once.
"$BIN" reload-lua lr >/dev/null 2>&1 && ok || bad "reload-lua" ""
sleep 1
"$BIN" ev produce orders --partition 1 o9 >/dev/null 2>&1
wait_logged "got orders 1 4 o9\$" 1 10 && ok || bad "after a reload it is given what comes next" "$(grep -E '\[lua' "$SOCKETLEY_DLOG" | tail -3)"
sleep 1
[ "$(logged 'got orders 1 4 o9$')" = 1 ] && [ "$(logged 'got orders')" = 9 ] && ok \
    || bad "after a reload each record is given once" "$(logged 'got orders 1 4 o9$') of o9, $(logged 'got orders') in all"

cat > "$T/calls.lua" <<'LUA'
-- Both partitions, which the two shards lead one each, so one end is always asked of the shard without the group.
socketley.stream.commit("ev", "g2", "orders", 0, 2, function(done, why)
    socketley.log("commit " .. tostring(done) .. " " .. tostring(why))
    socketley.stream.commit("ev", "g2", "orders", 1, 1, function()
        socketley.stream.lag("ev", "g2", function(l, why2)
            for p = 0, 1 do
                local e = l and l.g2 and l.g2.orders and l.g2.orders[p]
                socketley.log("lag " .. p .. " " .. (e and string.format("%d %s %s", e.committed, tostring(e["end"]),
                    tostring(e.lag)) or tostring(why2)))
            end
        end)
    end)
end)
socketley.stream.read("ev", "packed", 0, 0, { max = 10 }, function(got, why)
    socketley.log("packed " .. (got and (#got.records .. " " .. got.records[1].value .. " " .. got.records[3].value) or tostring(why)))
end)
local id = socketley.stream.subscribe("ev", "orders", { group = "g3", from = "earliest" }, function()
    socketley.log("g3 got")
    return true
end)
socketley.log("unsubscribed " .. tostring(socketley.stream.unsubscribe(id)) .. " " .. tostring(socketley.stream.unsubscribe(id)))
socketley.stream.subscribe("ev", "nosuch", nil, function() return true end)
local x, why = socketley.stream.subscribe("ev")
socketley.log("refused " .. tostring(x) .. " " .. tostring(why))
LUA
"$BIN" create server lc -p $((P + 11)) --lua "$T/calls.lua" -s >/dev/null 2>&1 && ok || bad "the calling runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_logged 'commit true nil' 1 && ok || bad "commit answers true" "$(grep -E '\[lua[^]]*lc' "$SOCKETLEY_DLOG" | tail -5)"
wait_logged 'lag 0 2 4 2$' 1 && wait_logged 'lag 1 1 5 4$' 1 && ok \
    || bad "lag gives each partition's commit, end and lag, the end from the shard that leads it" "$(grep -E '\] lag ' "$SOCKETLEY_DLOG" | tail -2)"
wait_logged 'packed 3 gz0 gz2$' 1 && ok || bad "a script reads a gzip batch's records" "$(grep -E '\] packed ' "$SOCKETLEY_DLOG" | tail -2)"
[ "$(logged 'unsubscribed true false')" = 1 ] && ok || bad "unsubscribe ends it, once" "$(grep -E '\] unsubscribed' "$SOCKETLEY_DLOG")"
grep -q 'socketley.stream.subscribe(ev, nosuch) ends: topic nosuch does not exist' "$SOCKETLEY_DLOG" && ok \
    || bad "a topic that does not exist ends the subscription, said in the log" "$(grep -E 'nosuch' "$SOCKETLEY_DLOG" | tail -2)"
[ "$(logged 'refused nil usage: socketley.stream.subscribe')" = 1 ] && ok || bad "a bad call is refused with its usage" "$(grep -E '\] refused' "$SOCKETLEY_DLOG")"
sleep 2
[ "$(logged 'g3 got')" = 0 ] && ok || bad "an ended subscription calls nothing" "$(logged 'g3 got')"
out=$("$BIN" ev lag g3 2>&1)
[ -z "$out" ] && ok || bad "an ended subscription committed nothing" "$out"
out=$("$BIN" ev lag g2 2>&1)
grep -q '^g2 orders/0 committed 2 end 4 lag 2$' <<<"$out" && grep -q '^g2 orders/1 committed 1 end 5 lag 4$' <<<"$out" && ok \
    || bad "the CLI sees the script's commits" "$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
