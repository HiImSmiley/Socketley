#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a metrics runtime taking StatsD and DogStatsD on --statsd's UDP port, sent by the real clients
# (Python's `statsd` and Datadog's `datadog` where STATSD_PYTHON can import them, else the same lines by hand), the
# values read back through the Prometheus API and compared.
#
# What each part would catch:
#   * a counter that is not its running total, a sample rate not counted, a gauge's +/- read as a value
#   * a timer not in seconds, a histogram whose buckets do not add up, a set counting a value twice
#   * DogStatsD tags that are not labels, or two orders of them two series
#   * a broken line that takes the datagram, or the runtime, down with it, and is not counted
#   * a port on one family alone: without --bind both loopbacks take StatsD, with --bind ::1 that address alone
#   * a flag that is not kept, not taken by an edit, or not in the man page and the help
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
PY=${STATSD_PYTHON:-python3}

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { if grep -qE -- "$3" <<<"$2"; then ok; else bad "$1" "no /$3/ in: $(printf '%s' "$2" | head -c 400)"; fi; }
expect() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: StatsD into a metrics runtime ==="
daemon_isolate metricsstatsd
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 470))
PA=$((B+0)); PS=$((B+1)); PS2=$((B+2)); PA6=$((B+3)); PS6=$((B+4))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"
S() { "$BIN" "$@"; }

# The value of an instant query, the first series' if several, or "none" (as while the runtime restarts).
V() {
    curl -s --data-urlencode "query=$1" "http://127.0.0.1:$PA/api/v1/query" |
        python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "none")' 2>/dev/null ||
        echo none
}
# Polls until the query's value is $2, for at most ten seconds.
until_value() { local i; for i in $(seq 1 100); do [ "$(V "$1")" = "$2" ] && return 0; sleep 0.1; done; return 1; }
stat_of() { S stats m 2>/dev/null | awk -F: -v k="$1" '$1==k {print $2}'; }

# ── the flag ────────────────────────────────────────────────────────────────
out=$(S create metrics bad --statsd 0 2>&1); code=$?
expect "--statsd 0 is refused" "$code" 1
has "its refusal says what it takes" "$out" '--statsd requires a port from 1 to 65535, such as 8125'
out=$(S create metrics bad --statsd 70000 2>&1)
has "--statsd past 65535 is refused" "$out" '--statsd requires a port'
expect "the man page has it" "$(grep -c -- '\\-\\-statsd' "$(dirname "$0")/../../man/socketley.1" | awk '{print ($1>0)}')" 1
expect "the help has it" "$(grep -c -- '--statsd' "$(dirname "$0")/../../man/socketley-help.sh" | awk '{print ($1>0)}')" 1

expect "a runtime with --statsd starts" "$(S create metrics m -p "$PA" --statsd "$PS" --every 1s --no-local -s >/dev/null 2>&1; echo $?)" 0
has "its UDP port is listed" "$(S show m 2>&1)" "udp:$PS|$PS"

# ── what the real clients send ──────────────────────────────────────────────
"$PY" - "$PS" > "$T/clients" <<'PY'
import socket, sys
port = int(sys.argv[1])
raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def send(*lines): raw.sendto("\n".join(lines).encode(), ("127.0.0.1", port))
try:
    import statsd
    c = statsd.StatsClient("127.0.0.1", port)
    c.incr("api.hits"); c.incr("api.hits", 4)
    c.gauge("temp", 10); c.gauge("temp", 5, delta=True); c.gauge("temp", -3, delta=True)
    c.timing("lat", 120); c.timing("lat", 2000)
    # One datagram, so the set's values land in one interval.
    with c.pipeline() as p:
        p.set("users", "alice"); p.set("users", "bob"); p.set("users", "alice"); p.timing("lat", 50)
    print("statsd", statsd.__version__)
except ImportError:
    send("api.hits:1|c"); send("api.hits:4|c")
    send("temp:10|g"); send("temp:+5|g"); send("temp:-3|g")
    send("lat:120|ms"); send("lat:2000|ms")
    send("users:alice|s", "users:bob|s", "users:alice|s", "lat:50|ms")
    print("raw statsd")
try:
    from datadog.dogstatsd import DogStatsd
    d = DogStatsd(host="127.0.0.1", port=port, disable_telemetry=True, disable_buffering=True)
    d.increment("dd.req", tags=["route:/a", "code:200"])
    d.increment("dd.req", 2, tags=["code:200", "route:/a"])
    d.distribution("dd.size", 5, tags=["env:test"])
    d.histogram("dd.hist", 0.3)
    d.gauge("dd.g", 7, tags=["bare"])
    import datadog
    print("datadog", datadog.__version__)
except ImportError:
    send("dd.req:1|c|#route:/a,code:200"); send("dd.req:2|c|#code:200,route:/a")
    send("dd.size:5|d|#env:test"); send("dd.hist:0.3|h"); send("dd.g:7|g|#bare")
    print("raw dogstatsd")
# What neither client sends: a rate, several values, and lines that are none around good ones.
send("raw.rated:1|c|@0.1", "raw.multi:1:2:3|ms")
send("ok.after:1|c", "garbage", "bad:x|c", "bad:1|zz", "ok.after:1|c")
PY
echo "  clients: $(tr '\n' ' ' < "$T/clients")"

# The last line sent lands last, so its value says every interval before it is written.
until_value 'api_hits' 5 || true
until_value 'ok_after' 2 || true
expect "a counter is its running total" "$(V api_hits)" 5
expect "a gauge's +5 and -3 change it" "$(V temp)" 12
expect "a timer is a histogram in seconds" "$(V 'lat_bucket{le="0.25"}')" 2
expect "2000ms lies in le=2.5" "$(V 'lat_bucket{le="2.5"}')" 3
expect "+Inf is its count" "$(V 'lat_bucket{le="+Inf"}')" 3
expect "its count" "$(V lat_count)" 3
expect "its sum" "$(V 'round(lat_sum * 1000)')" 2170
expect "a set counts each value once" "$(V 'max_over_time(users[5m])')" 2
expect "DogStatsD tags are labels, either order one series" "$(V 'dd_req{route="/a",code="200"}')" 3
expect "a distribution is a histogram, not scaled" "$(V 'dd_size_bucket{le="5",env="test"}')" 1
expect "a histogram's sum" "$(V 'dd_hist_sum')" 0.3
expect "a tag without a value is dropped" "$(V 'dd_g')" 7
expect "a sample rate of 0.1 counts ten" "$(V raw_rated)" 10
expect "several values of one timer" "$(V raw_multi_count)" 3
expect "good lines around broken ones are taken" "$(V ok_after)" 2
expect "broken lines make no series" "$(V 'count(bad)')" none
expect "the broken lines are counted" "$(stat_of statsd_refused)" 3
expect "and in the runtime's own metrics" "$(curl -s "http://127.0.0.1:$PA/metrics" | awk '$1 ~ /^socketley_metrics_statsd_refused_total/ {print $2}')" 3
expect "a counter's type is kept" "$(curl -s "http://127.0.0.1:$PA/api/v1/metadata?metric=api_hits" | grep -o '"type":"counter"')" '"type":"counter"'

# A counter keeps counting at the next interval.
"$PY" -c "import socket,sys; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'api.hits:10|c', ('127.0.0.1', int(sys.argv[1])))" "$PS"
until_value 'api_hits' 15 || true
expect "the next interval adds to it" "$(V api_hits)" 15

# ── both families, as the API listens ───────────────────────────────────────
# One datagram a family, each from a socket of that family.
send_to() { "$PY" -c 'import socket,sys; f=socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET; socket.socket(f,socket.SOCK_DGRAM).sendto(sys.argv[3].encode(), (sys.argv[1], int(sys.argv[2])))' "$@"; }
send_to ::1 "$PS" 'fam.six:1|c'
send_to 127.0.0.1 "$PS" 'fam.four:1|c'
until_value 'fam_six' 1 || true
expect "a datagram over ::1 arrives" "$(V fam_six)" 1
expect "a datagram over 127.0.0.1 arrives" "$(V fam_four)" 1
# With --bind ::1 the runtime listens there alone, its API as well.
expect "a runtime with --bind ::1 starts" "$(S create metrics m6 -p "$PA6" --statsd "$PS6" --bind ::1 --every 1s --no-local -s >/dev/null 2>&1; echo $?)" 0
V6() { curl -s -g --data-urlencode "query=$1" "http://[::1]:$PA6/api/v1/query" |
        python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "none")' 2>/dev/null || echo none; }
send_to 127.0.0.1 "$PS6" 'bound.four:1|c'
send_to ::1 "$PS6" 'bound.six:1|c'
for i in $(seq 1 100); do [ "$(V6 bound_six)" = 1 ] && break; sleep 0.1; done
expect "--bind ::1 takes a datagram over ::1" "$(V6 bound_six)" 1
expect "and none over 127.0.0.1" "$(V6 bound_four)" none
S stop m6 >/dev/null 2>&1; S remove m6 >/dev/null 2>&1

# ── the runtime outlives what any sender writes ─────────────────────────────
"$PY" - "$PS" <<'PY'
import os, random, socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
random.seed(7)
for i in range(3000):
    n = random.randrange(0, 1400)
    b = bytes(random.choice(b"ab:|#@,.\n-+0123456789cgmshdTe\xff\xc3 ") for _ in range(n))
    s.sendto(b, ("127.0.0.1", port))
s.sendto(b"alive:1|c", ("127.0.0.1", port))
PY
until_value 'alive' 1 || true
expect "random bytes leave it running and taking lines" "$(V alive)" 1
has "it is still up" "$(S ls 2>&1)" '\bm +metrics .*Up'

# ── the flag kept, and taken by an edit ─────────────────────────────────────
STATE_DIR=$(sed -n 's/.*state directory: \(.*\)$/\1/p' "$SOCKETLEY_DLOG" | tail -1)
has "the flag is kept in the state" "$(cat "$STATE_DIR/m.json" 2>&1)" "\"statsd\": *$PS($|[,}])"
out=$(S edit m --statsd "$PS2" 2>&1); code=$?
expect "an edit of a running one is refused" "$code" 1
S stop m >/dev/null 2>&1
expect "an edit of a stopped one is taken" "$(S edit m --statsd "$PS2" >/dev/null 2>&1; echo $?)" 0
S start m >/dev/null 2>&1
"$PY" -c "import socket,sys; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'moved:4|g', ('127.0.0.1', int(sys.argv[1])))" "$PS2"
until_value 'moved' 4 || true
expect "the edited port takes lines" "$(V moved)" 4
expect "a counter's last value outlives a restart" "$(V 'max_over_time(api_hits[5m])')" 15

# ── --rate-limit holds a sender ─────────────────────────────────────────────
S stop m >/dev/null 2>&1
S edit m --rate-limit 5 >/dev/null 2>&1
S start m >/dev/null 2>&1
"$PY" - "$PS2" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(200):
    s.sendto(b"flood:1|c", ("127.0.0.1", int(sys.argv[1])))
PY
sleep 1.5
L=$(stat_of statsd_limited)
has "datagrams past --rate-limit are dropped and counted" "${L:-0}" '^[1-9][0-9]*$'

echo "  passed: $PASS, failed: $FAIL"
[ "$FAIL" -eq 0 ]
