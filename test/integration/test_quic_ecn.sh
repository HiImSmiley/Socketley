#!/usr/bin/env bash
# Integration test: a QUIC endpoint reads the ECN bits of each datagram and marks its own (RFC 9000 13.4), over IPv4
# and IPv6.
#
#   read      a client whose every datagram is marked ECT(0) is told so: the server's ACKs are ACK_ECN frames that count
#             them, which an endpoint that did not read the TOS byte never sends
#   marked    the server sends datagrams marked ECT(0) while it validates the path, which it would not mark at all
# lib_quic_ecn_relay.py sits between aioquic and a storage runtime's HTTP/3, marking the client's datagrams and reading
# the server's.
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

echo "=== Integration: ECN on QUIC ==="
for tool in openssl python3; do command -v "$tool" >/dev/null 2>&1 || skip "$tool is not available"; done
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || skip "the python aioquic library 1.0 or later is not installed (pip install aioquic)"
daemon_isolate quicecn
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1899))
unset SOCKETLEY_CONFIG
cleanup() { "$BIN" stop st >/dev/null 2>&1; "$BIN" remove st >/dev/null 2>&1; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" >/dev/null 2>&1
"$BIN" create storage st -p "$P" --dir "$T/data" --anonymous --tls --cert "$T/cert.pem" --key "$T/key.pem" \
    --shards 1 -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(ss -Hlun "sport = :$P" | wc -l)" -ge 2 ] && break; sleep 0.1; done

for fam in 4 6; do
    read -r status marked all frames ect0 <<<"$(python3 "$HERE/lib_quic_ecn_relay.py" "$P" "$T/cert.pem" "$fam" 2>/dev/null | tail -1)"
    if [ "${status:-none}" = 200 ] && [ "${frames:-0}" -ge 1 ] && [ "${ect0:-0}" -ge 1 ]; then
        ok "IPv$fam: the client's ECT(0) datagrams counted in the server's ACKs ($frames ACK_ECN frames, up to $ect0)"
    else
        bad "IPv$fam: the client's ECT(0) datagrams counted in the server's ACKs" \
            "status ${status:-none}, ${frames:-0} ACK_ECN frames, ECT(0) ${ect0:-0}"
    fi
    if [ "${marked:-0}" -ge 1 ]; then ok "IPv$fam: the server marks its own datagrams ($marked of $all)"
    else bad "IPv$fam: the server marks its own datagrams" "${marked:-0} of ${all:-0}"; fi
done

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
