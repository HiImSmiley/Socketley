#!/usr/bin/env bash
# Integration test: SOCKETLEY_QUIC_CC and SOCKETLEY_QUIC_RETRY_AFTER set every QUIC endpoint, the storage names they
# replace are still read, and a QUIC endpoint's messages name its runtime.
#
#   retry       SOCKETLEY_QUIC_RETRY_AFTER=0 sends every client a Retry, counted in h3_retries, and the client is
#               served; SOCKETLEY_STORAGE_HTTP3_RETRY_AFTER=0 alone does the same; with neither (64) none is sent.
#               One Retry goes out for each tokenless Initial datagram, and a ClientHello with a post-quantum key
#               share (aioquic 1.9, browsers) fills two, so a client may be counted twice
#   cc          SOCKETLEY_QUIC_CC=fast, no controller, is said in the log under the runtime's name, not "storage:"
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate quicset
P1=$((SL_PORT_BASE+1885))
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

cleanup() {
    "$BIN" stop qs >/dev/null 2>&1 || true
    "$BIN" remove qs >/dev/null 2>&1 || true
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: the QUIC settings ==="
for tool in openssl curl python3; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool is not available"
done
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || skip "the python aioquic library 1.0 or later is not installed (pip install aioquic)"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1

sum() { "$BIN" stats qs 2>/dev/null | awk -F: -v k="$1" '$1==k {s+=$2} END {print s+0}'; }
# A daemon with the environment given, a storage runtime on it, one HTTP/3 request; prints "<status> <retries>", the
# retries read from a snapshot that has seen the connection, as "retried" for one or more.
served() {
    local kv
    for kv in "$@"; do export "$kv"; done
    daemon_start "$BIN"
    "$BIN" create storage qs -p "$P1" --dir "$T/data" --anonymous --tls --cert "$T/cert.pem" --key "$T/key.pem" \
        --shards 1 -s >/dev/null 2>&1
    for _ in $(seq 1 100); do [ "$(sum h3)" -ge 1 ] && break; sleep 0.1; done
    local st
    st=$(python3 "$HERE/lib_storage_http3_edge.py" peer "$P1" "$T/cert.pem" 2>/dev/null | awk '{print $NF}')
    for _ in $(seq 1 100); do [ "$(sum h3_conns)" -ge 1 ] && break; sleep 0.1; done
    local rt; rt=$(sum h3_retries)
    [ "$rt" -ge 1 ] && rt=retried
    echo "${st:-none} $rt"
    "$BIN" stop qs >/dev/null 2>&1; "$BIN" remove qs >/dev/null 2>&1
    # Its directory kept, the certificate in it, for the next daemon.
    SOCKETLEY_KEEP_TMPD=1 daemon_stop >/dev/null 2>&1
    for kv in "$@"; do unset "${kv%%=*}"; done
}

expect "SOCKETLEY_QUIC_RETRY_AFTER=0: the client is sent a Retry, and served" "$(served SOCKETLEY_QUIC_RETRY_AFTER=0)" "200 retried"
expect "SOCKETLEY_STORAGE_HTTP3_RETRY_AFTER=0 alone, the older name: the same" \
    "$(served SOCKETLEY_STORAGE_HTTP3_RETRY_AFTER=0)" "200 retried"
expect "with neither, 64: served without one" "$(served)" "200 0"
served SOCKETLEY_QUIC_CC=fast >/dev/null
if grep -q "storage qs: SOCKETLEY_QUIC_CC is none of bbr, cubic, reno; bbr is used" "$SOCKETLEY_DLOG" 2>/dev/null; then
    ok "SOCKETLEY_QUIC_CC=fast is said in the log under the runtime's name"
else
    bad "SOCKETLEY_QUIC_CC=fast is said in the log under the runtime's name" "$(grep -a 'QUIC_CC\|HTTP3_CC' "$SOCKETLEY_DLOG" | tail -2)"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
