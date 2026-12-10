#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a TLS 1.3 server picks AES-128-GCM where the client offers it, sends one session ticket a
# handshake, and still serves a client that offers only another suite and resumes one that kept its ticket.
#
# What each part would catch:
#   * OpenSSL's default order, AES-256 first, which costs a handshake and every record more
#   * two tickets a handshake, each a seal and a record nobody reads
#   * a suite list that leaves a client out, or a ticket that no longer resumes
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: TLS 1.3 takes AES-128-GCM first and sends one ticket ==="
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
daemon_isolate tlsone
P=$((SL_PORT_BASE + 2490))
unset SOCKETLEY_CONFIG
W=$(mktemp -d)
trap 'daemon_stop; rm -rf "$W"' EXIT
mkdir -p "$W/www"
echo hello > "$W/www/index.html"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=127.0.0.1 \
    -keyout "$W/k.pem" -out "$W/c.pem" >/dev/null 2>&1
daemon_start "$BIN"
"$BIN" create server t1 -p "$P" --http "$W/www" --tls --cert "$W/c.pem" --key "$W/k.pem" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltnH "( sport = :$P )" | grep -q . && break; sleep 0.1; done

# One request over a fresh connection, its answer read so the tickets sent after the handshake are too.
ask() {
    printf 'GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' |
        timeout 10 openssl s_client -connect "127.0.0.1:$P" -servername 127.0.0.1 -tls1_3 -ign_eof "$@" 2>&1
}

out=$(ask -sess_out "$W/sess")
suite=$(printf '%s\n' "$out" | sed -n 's/.*Cipher is \(TLS_[A-Z0-9_]*\).*/\1/p' | head -1)
[ "$suite" = TLS_AES_128_GCM_SHA256 ] && ok || bad "a client offering OpenSSL's defaults gets AES-128-GCM" "got '$suite'"
tickets=$(printf '%s\n' "$out" | grep -c 'Post-Handshake New Session Ticket arrived')
[ "$tickets" = 1 ] && ok || bad "one session ticket a handshake" "got $tickets"
printf '%s\n' "$out" | grep -q '^hello' && ok || bad "the answer comes back" "$(printf '%s\n' "$out" | tail -3)"

out=$(ask -ciphersuites TLS_AES_256_GCM_SHA384)
suite=$(printf '%s\n' "$out" | sed -n 's/.*Cipher is \(TLS_[A-Z0-9_]*\).*/\1/p' | head -1)
[ "$suite" = TLS_AES_256_GCM_SHA384 ] && ok || bad "a client offering AES-256 alone is served with it" "got '$suite'"
out=$(ask -ciphersuites TLS_CHACHA20_POLY1305_SHA256)
suite=$(printf '%s\n' "$out" | sed -n 's/.*Cipher is \(TLS_[A-Z0-9_]*\).*/\1/p' | head -1)
[ "$suite" = TLS_CHACHA20_POLY1305_SHA256 ] && ok || bad "a client offering ChaCha20 alone is served with it" "got '$suite'"

out=$(ask -sess_in "$W/sess")
printf '%s\n' "$out" | grep -q '^Reused, TLSv1.3' && ok || bad "the one ticket resumes" "$(printf '%s\n' "$out" | grep -m1 -E '^(New|Reused)')"

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
