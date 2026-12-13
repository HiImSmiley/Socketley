#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime with --receive and --logs takes Loki's push, as JSON and as Snappy protobuf, from a sender with a
# key, and keeps each stream's labels.
#
# What each part would catch:
#   * a body promtail, Alloy or Vector sends that the decoder does not take
#   * a stream's labels lost, so its lines are found only under the daemon's own
#   * a push without a key taken, or one with too many labels or a line from long ago kept
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: Loki's push into --logs ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate metricspush
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1265)); PN=$((SL_PORT_BASE + 1266))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"

KEY=pushsecretpushsecret0001
printf 'sender %s\n' "$KEY" > "$T/keys"
chmod 600 "$T/keys"
"$BIN" create metrics m -p "$P" --every 1s --logs --receive --keys "$T/keys" -s >/dev/null 2>&1 && ok ||
    bad "the runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create metrics nologs -p "$PN" --every 1s --receive --keys "$T/keys" -s >/dev/null 2>&1
for port in "$P" "$PN"; do
    for _ in $(seq 1 100); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "http://127.0.0.1:$port/api/v1/labels")" = 200 ] && break
        sleep 0.1
    done
done

cat > "$T/push.py" <<'PY'
import json, struct, sys, time, urllib.request, urllib.error
port, key, kind = sys.argv[1], sys.argv[2], sys.argv[3]
now = time.time_ns()
def varint(n):
    o = b""
    while True:
        b = n & 0x7f; n >>= 7
        if n: o += bytes([b | 0x80])
        else: return o + bytes([b])
def ld(f, b): return bytes([(f << 3) | 2]) + varint(len(b)) + b
def vi(f, n): return bytes([f << 3]) + varint(n)
h = {}
if kind == "proto":
    def entry(ns, line): return ld(2, ld(1, vi(1, ns // 10**9) + vi(2, ns % 10**9)) + ld(2, line.encode()))
    stream = ld(1, b'{app="proto", env="prod"}') + entry(now, "proto line one") + entry(now + 1000, "proto line two")
    req = ld(1, stream)
    body = varint(len(req)) + bytes([0xFC]) + struct.pack("<I", len(req) - 1) + req
    h["Content-Type"] = "application/x-protobuf"
else:
    streams = {
        "json": [{"stream": {"app": "json", "level": "warn"}, "values": [[str(now), "json line one"], [str(now + 1), "json line two"]]}],
        "old": [{"stream": {"app": "old"}, "values": [[str(now - 400 * 86400 * 10**9), "a line from last year"]]}],
        "wide": [{"stream": dict(("l%03d" % i, "v") for i in range(100)), "values": [[str(now), "a wide line"]]}],
    }[kind]
    body = json.dumps({"streams": streams}).encode()
    h["Content-Type"] = "application/json"
if key != "-": h["Authorization"] = "Bearer " + key
try:
    print(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%s/loki/api/v1/push" % port, data=body, method="POST", headers=h), timeout=20).status)
except urllib.error.HTTPError as e:
    print(e.code)
PY
push() { python3 "$T/push.py" "$1" "$2" "$3"; }
expect "a JSON push with the key is taken" "$(push "$P" "$KEY" json)" 204
expect "a protobuf push with the key is taken" "$(push "$P" "$KEY" proto)" 204
expect "a push without a key is refused" "$(push "$P" - json)" 401
expect "a runtime without --logs has no push" "$(push "$PN" "$KEY" json)" 404
push "$P" "$KEY" old >/dev/null
push "$P" "$KEY" wide >/dev/null

got() { "$BIN" metrics m logs "$1" --since 1h --limit 100 2>/dev/null; }
for _ in $(seq 1 30); do got '{app="proto"}' | grep -q 'two' && break; sleep 0.1; done
expect "a JSON stream's lines are found by its labels" "$(got '{app="json", level="warn"}' | tr '\n' '|')" "json line one|json line two|"
expect "a protobuf stream's lines are found by its labels" "$(got '{app="proto", env="prod"}' | tr '\n' '|')" "proto line one|proto line two|"
[ "$(got '{app="json"}' | wc -l)" = 2 ] && ok || bad "a pushed line is kept once" ""
"$BIN" metrics m logs '{app="old"}' --since 1000d 2>/dev/null | grep -q . && bad "a line older than --logs-keep is refused" "" || ok
got '{l000="v"}' | grep -q . && bad "a stream of 100 labels is refused" "" || ok
st=$("$BIN" stats m 2>/dev/null)
expect "the pushed lines are counted" "$(sed -n 's/^log_pushed:\([0-9]*\)$/\1/p' <<<"$st")" 4
expect "the refused lines are counted" "$(sed -n 's/^log_push_refused:\([0-9]*\)$/\1/p' <<<"$st")" 2

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
