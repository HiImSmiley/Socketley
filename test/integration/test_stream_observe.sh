#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# What an operator watches a stream with: consumer lag in `stats` and `ps --json` (a group coordinated on one shard of
# three, its partitions led by the others), the stream's labelled metric families on the daemon's /metrics, and lag in
# time with lag.alert.ms -- the stream.lag event and the script's on_lag, once until the group catches up.
#
# What each part would catch:
#   * lag counted only for partitions the coordinating shard leads, or summed twice across shards
#   * a stream block in ps --json missing, or on a runtime that is no stream
#   * a family missing from /metrics, a label not decoded (a group named with ':' and '/'), auth failures uncounted
#   * a lag alert never raised, raised on every gather, or never cleared
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's lag, metrics and lag alerts ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
unset SOCKETLEY_CONFIG
daemon_isolate streamobserve
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1950))
MPORT=$((SL_PORT_BASE + 1959))
HOOK=$((SL_PORT_BASE + 1958))
SINK_PID=""
trap '[ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null; daemon_stop' EXIT
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$MPORT" > "$HOME/.config/socketley/config.lua"
python3 - "$HOOK" "$T/hook.log" <<'PY' &
import http.server, sys
port, path = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open(path, "ab") as f:
            f.write(body.replace(b"\n", b" ") + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
SINK_PID=$!
: > "$T/hook.log"
daemon_start "$BIN"
printf 'hook http://127.0.0.1:%s/lag\n' "$HOOK" > "$T/targets"
cat > "$T/s.lua" <<'LUA'
function on_lag(group, topic, partition, lag, lag_ms)
    socketley.log("on_lag " .. group .. " " .. topic .. " " .. partition .. " " .. lag)
end
LUA
printf 'pencil\n' | "$BIN" stream passwd "$T/users" alice >/dev/null 2>&1
"$BIN" create stream s -p "$P" --shards 3 --anonymous --users "$T/users" --lua "$T/s.lua" --notify-targets "$T/targets" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of three shards with a script and targets is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create cache c -p $((P + 7)) -s >/dev/null 2>&1 || bad "a cache beside it is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" $((P + 1)) $((P + 2)) $((P + 3)); do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create orders --partitions 6 >/dev/null 2>&1
for i in $(seq 0 5); do seq 1 100 | "$BIN" s produce orders --partition "$i" >/dev/null 2>&1; done

# A group commits 40 of each partition's 100: a lag of 360 over six partitions led by three shards.
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
for g in ("g", "shop:eu/1"):
    e, node, host, cport = k.find_coordinator(k.Conn(port), g)
    c = k.Conn(cport)
    errs = [k.offset_commit(c, g, -1, "", "orders", p, 40) for p in range(6)]
    check("group %s commits 40 on each partition at its coordinator" % g, all(x == 0 for x in errs), errs)
print("end")
PY
)
lag=""
for _ in $(seq 1 120); do
    lag=$("$BIN" stats s 2>/dev/null | awk -F: '$1=="consumer_lag_sum" {s += $2} END {print s+0}')
    [ "$lag" = 720 ] && break
    sleep 0.1
done
# Each of the two groups is behind 60 on each of six partitions; any other count is a partition missed or counted twice.
[ "$lag" = 720 ] && ok || bad "stats sums the lag of both groups over every shard's partitions once" "$lag (want 720)"
max=$("$BIN" stats s 2>/dev/null | awk -F: '$1=="consumer_lag_max" {if ($2 > m) m = $2} END {print m+0}')
[ "$max" = 60 ] && ok || bad "consumer_lag_max is one partition's 60" "$max"
ps=$("$BIN" ps --json 2>&1)
python3 - "$ps" <<'PY' && ok || bad "ps --json carries a stream block for the stream only" "$(head -c 600 <<<"$ps")"
import json, sys
rows = json.loads(sys.argv[1])
s = [r for r in rows if r.get("name") == "s"][0]
st = s["stream"]
assert st["topics"] >= 1 and st["partitions"] >= 6 and st["groups"] == 2 and st["consumer_lag"] == 720 and st["consumer_lag_max"] == 60, st
assert all("stream" not in r for r in rows if r.get("type") != "stream"), rows
PY

get() { printf 'GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' "$1" | timeout 8 nc 127.0.0.1 "$MPORT" 2>/dev/null; }
# A wrong SCRAM password counted by mechanism.
python3 - "$P" "$HERE" >/dev/null 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
try:
    k.sign_in_scram(k.Conn(port), "alice", "wrong", "SCRAM-SHA-512")
except Exception:
    pass
PY
m=""
for _ in $(seq 1 60); do
    m=$(get /metrics)
    grep -q 'socketley_stream_group_lag{.*group="shop:eu/1"' <<<"$m" && break
    sleep 0.5
done
for fam in 'socketley_stream_requests_total{name="s",api="FindCoordinator"}' 'socketley_stream_requests_total{name="s",api="OffsetCommit"}' \
           'socketley_stream_topic_size_bytes{name="s",topic="orders"}' 'socketley_stream_group_lag{name="s",group="g",topic="orders"}' \
           'socketley_stream_group_lag{name="s",group="shop:eu/1",topic="orders"}' 'socketley_stream_consumer_lag{name="s"}' \
           'socketley_stream_connections{name="s"}' 'socketley_stream_fetch_sessions{name="s"}' 'socketley_stream_disk_free_bytes{name="s"}' \
           'socketley_stream_group_lag_seconds{name="s",group="g",topic="orders"}'; do
    grep -qF "$fam" <<<"$m" && ok || bad "/metrics has $fam" "$(grep -F "${fam%%\{*}" <<<"$m" | head -3)"
done
v=$(grep -F 'socketley_stream_group_lag{name="s",group="g",topic="orders"}' <<<"$m" | awk '{print $2}')
[ "$v" = 360 ] && ok || bad "group g's lag on orders is 360 in /metrics" "$v"
for _ in $(seq 1 30); do grep -qE '^socketley_stream_auth_failed_total\{name="s",mechanism="SCRAM-SHA-512"\} [1-9]' <<<"$m" && break; sleep 0.5; m=$(get /metrics); done
grep -qE '^socketley_stream_auth_failed_total\{name="s",mechanism="SCRAM-SHA-512"\} [1-9]' <<<"$m" && ok \
    || bad "a wrong SCRAM-SHA-512 sign-in is counted by mechanism" "$(grep auth_failed <<<"$m")"
grep -q 'socketley_stream_' <<<"$(get /metrics | grep 'name="c"')" && bad "the cache has no stream families" "" || ok

# lag.alert.ms: the group is a minute behind once its oldest unread record is older than 2 s.
"$BIN" s topic alter orders --config lag.alert.ms=2000 >/dev/null 2>&1
for _ in $(seq 1 200); do grep -q '"event":"stream.lag"' "$T/hook.log" && break; sleep 0.1; done
sleep 6
n=$(grep -c '"event":"stream.lag"' "$T/hook.log")
# Two groups behind on six partitions: one event each, not one per gather.
[ "$n" = 12 ] && ok || bad "stream.lag is sent once per lagging group and partition" "$n: $(head -c 400 "$T/hook.log")"
python3 - "$T/hook.log" <<'PY' && ok || bad "a stream.lag event names group, topic, partition, lag and lag_ms" "$(head -2 "$T/hook.log")"
import json, sys
ev = [json.loads(l) for l in open(sys.argv[1]) if '"stream.lag"' in l]
e = ev[0]
assert e["topic"] == "orders" and e["group"] in ("g", "shop:eu/1") and e["lag"] == 60 and e["lag_ms"] >= 2000 and 0 <= e["partition"] < 6, e
PY
n=$(grep -c 'on_lag .* orders .* 60' "$SOCKETLEY_DLOG")
[ "$n" = 12 ] && ok || bad "the script's on_lag is called once for each" "$n: $(grep on_lag "$SOCKETLEY_DLOG" | head -3)"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
