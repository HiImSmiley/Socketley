#!/usr/bin/env bash
# Integration test: the socketley_quic_* series, one family each for every runtime type with a QUIC endpoint, written
# under one head in /metrics.
#
#   series     a storage runtime's and a proxy's HTTP/3 and a dns runtime's --doq, each asked once by aioquic, show
#              a connection, a finished handshake and bytes each way under their own name, and the round trip of the
#              connection once it has ended
#   one head   socketley_quic_connections_total and the rest carry three runtime types' series under one HELP and one
#              TYPE, as the strict reader of lib_exposition_check.py and promtool (where installed, or $PROMTOOL) take
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

echo "=== Integration: the socketley_quic_* series ==="
for tool in openssl curl python3; do command -v "$tool" >/dev/null 2>&1 || skip "$tool is not available"; done
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || skip "the python aioquic library 1.0 or later is not installed (pip install aioquic)"
daemon_isolate quicmetrics
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 1890))
PM=$B; PS=$((B+1)); PX=$((B+2)); PD=$((B+4)); PQ=$((B+5))
unset SOCKETLEY_CONFIG
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"
cleanup() {
    for r in st px ns; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1

"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous --tls --cert "$T/cert.pem" --key "$T/key.pem" \
    --shards 1 -s >/dev/null 2>&1
# An entrance, the proxy that offers HTTP/3, whose request finds no route and is answered all the same: under
# --no-name-check, since a name it does not route is otherwise turned away at the hello.
"$BIN" create proxy px -p "$PX" --tls --cert "$T/cert.pem" --key "$T/key.pem" --no-name-check -s >/dev/null 2>&1
"$BIN" create dns ns -p "$PD" --bind 127.0.0.1 --recursion local --forward 127.0.0.99 --doq "$PQ" --tls \
    --cert "$T/cert.pem" --key "$T/key.pem" --shards 1 -s >/dev/null 2>&1
# Each answering over TCP and listening over UDP, since HTTP/3's socket may open a moment after the TCP listener.
for p in "$PS" "$PX"; do
    for _ in $(seq 1 100); do [ "$(curl -s -m 5 -k -o /dev/null -w '%{http_code}' "https://localhost:$p/")" != 000 ] && break; sleep 0.1; done
    for _ in $(seq 1 100); do ss -Hlun "sport = :$p" | grep -q . && break; sleep 0.1; done
done
for _ in $(seq 1 100); do ss -Hlun "sport = :$PQ" | grep -q . && break; sleep 0.1; done

# One HTTP/3 request each to the storage runtime and the proxy, and one DoQ question.
python3 "$HERE/lib_storage_http3_edge.py" peer "$PS" "$T/cert.pem" >/dev/null 2>&1
python3 "$HERE/lib_storage_http3_edge.py" peer "$PX" "$T/cert.pem" >/dev/null 2>&1
python3 - "$PQ" "$T/cert.pem" <<'PY' >/dev/null 2>&1
import asyncio, struct, sys
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["doq"], server_name="localhost")
    cfg.load_verify_locations(sys.argv[2])
    async with connect("127.0.0.1", int(sys.argv[1]), configuration=cfg, wait_connected=True) as c:
        q = c._quic
        m = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
        sid = q.get_next_available_stream_id()
        q.send_stream_data(sid, struct.pack("!H", len(m)) + m, end_stream=True)
        c.transmit()
        await asyncio.sleep(0.5)
asyncio.run(main())
PY

get() { curl -s -m 8 "http://127.0.0.1:$PM/metrics"; }
val() { awk -v n="$1" '$1==n {print $2; exit}' <<<"$M"; }
# Until each connection has ended on the server's side, which is when its round trip is kept.
M=""
for _ in $(seq 1 60); do
    M=$(get)
    [ "${M:+x}" ] && [ "$(val 'socketley_quic_rtt_seconds_count{name="st"}')" = 1 ] &&
        [ "$(val 'socketley_quic_rtt_seconds_count{name="px"}')" = 1 ] &&
        [ "$(val 'socketley_quic_rtt_seconds_count{name="ns"}')" = 1 ] && break
    sleep 0.5
done
for n in st px ns; do
    c=$(val "socketley_quic_connections_total{name=\"$n\"}"); h=$(val "socketley_quic_handshakes_total{name=\"$n\"}")
    rx=$(val "socketley_quic_received_bytes_total{name=\"$n\"}"); tx=$(val "socketley_quic_sent_bytes_total{name=\"$n\"}")
    if [ "${c:-0}" = 1 ] && [ "${h:-0}" = 1 ] && [ "${rx:-0}" -gt 0 ] && [ "${tx:-0}" -gt 0 ]; then
        ok "$n: a connection, a handshake and bytes each way ($rx in, $tx out)"
    else
        bad "$n: a connection, a handshake and bytes each way" "connections ${c:-none}, handshakes ${h:-none}, in ${rx:-none}, out ${tx:-none}"
    fi
    r=$(val "socketley_quic_rtt_seconds_count{name=\"$n\"}")
    if [ "${r:-0}" = 1 ]; then ok "$n: the connection's round trip, once it ended"; else bad "$n: its round trip" "count ${r:-none}"; fi
done
heads=$(grep -c '^# HELP socketley_quic_connections_total ' <<<"$M")
series=$(grep -c '^socketley_quic_connections_total{' <<<"$M")
if [ "$heads" = 1 ] && [ "$series" = 3 ]; then ok "three runtime types' connections under one head"
else bad "three runtime types' connections under one head" "$heads heads, $series series"; fi
out=$(python3 "$HERE/lib_exposition_check.py" <<<"$M")
case "$out" in ok\ *) ok "the whole scrape as a strict reader takes it" ;; *) bad "the scrape as a strict reader takes it" "$(head -3 <<<"$out")" ;; esac
PT=${PROMTOOL:-$(command -v promtool || true)}
if [ -n "$PT" ] && [ -x "$PT" ]; then
    if out=$("$PT" check metrics <<<"$M" 2>&1) || ! grep -qiE 'error|duplicate|second (HELP|TYPE)' <<<"$out"; then
        ok "and as promtool check metrics takes it"
    else bad "promtool check metrics takes the scrape" "$(grep -iE 'error|duplicate|second' <<<"$out" | head -3)"; fi
else
    echo "  SKIP: promtool is not installed; the strict reader above stands for it"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
