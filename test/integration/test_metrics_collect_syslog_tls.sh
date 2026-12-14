#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime under --tls: its API speaks HTTPS, a syslog+tls:// line (RFC 5425) takes counted and line-framed
# messages in TLS with the runtime's certificate, and --ca asks every sender for one of its own, a journal's upload too.
#
# What each part would catch:
#   * --tls refused on a metrics runtime, or its API left in cleartext under it
#   * a syslog+tls:// port that speaks cleartext, or frames read out of records not yet opened
#   * a syslog+tls:// line taken without --tls, which would listen with no certificate to present
#   * --ca not asked of a sender, so anyone who reaches the port writes the log
#   * systemd-journal-upload's client certificate not what lets it in over HTTPS
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_certs.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: syslog over TLS and the API in HTTPS on a metrics runtime ==="
for c in openssl curl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; exit 0; }
done
openssl s_client -help 2>&1 | grep -q -- '-no_ign_eof' || { echo "  SKIP: this openssl s_client has no -no_ign_eof"; exit 0; }
# Found before daemon_isolate, which moves $HOME.
UPLOAD=${SYSTEMD_JOURNAL_UPLOAD:-}
for u in /usr/lib/systemd/systemd-journal-upload "$HOME/socketley-perf/metrics/collect/pkg/root/usr/lib/systemd/systemd-journal-upload"; do
    [ -z "$UPLOAD" ] && [ -x "$u" ] && UPLOAD=$u
done
daemon_isolate metricssyslogtls
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1267)); S=$((SL_PORT_BASE + 1268)); P2=$((SL_PORT_BASE + 1269)); S2=$((SL_PORT_BASE + 1271))
PB=$((SL_PORT_BASE + 1276))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT

# A CA, the runtime's certificate for 127.0.0.1, and a sender's.
C=$T/certs; mkdir -p "$C"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=logs-ca \
    -keyout "$C/ca.key" -out "$C/ca.pem" >/dev/null 2>&1
for who in srv cli; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$who" \
        -keyout "$C/$who.key" -out "$C/$who.csr" >/dev/null 2>&1
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$C/$who.ext"
    openssl x509 -req -in "$C/$who.csr" -CA "$C/ca.pem" -CAkey "$C/ca.key" -CAcreateserial -days 2 \
        -extfile "$C/$who.ext" -out "$C/$who.pem" >/dev/null 2>&1
done
[ -s "$C/srv.pem" ] && [ -s "$C/cli.pem" ] || { echo "  SKIP: openssl made no certificates"; exit 0; }
daemon_start "$BIN"

got() { "$BIN" metrics "$1" logs "$2" --since 1h --limit 1000 2>/dev/null; }
# The bytes of stdin sent in TLS to a port, then the connection closed.
send() {
    local port=$1; shift
    timeout 10 openssl s_client -connect "127.0.0.1:$port" -quiet -no_ign_eof -CAfile "$C/ca.pem" \
        -verify_return_error "$@" >> "$T/s_client.log" 2>&1
}
listening() { for _ in $(seq 1 50); do ss -ltnH "sport = :$1" 2>/dev/null | grep -q . && return 0; sleep 0.1; done; return 1; }

# Without --tls a syslog+tls:// line has no certificate to present, and the runtime says what to give it.
printf 'sec syslog+tls://127.0.0.1:%s\n' "$S" > "$T/scrape"
"$BIN" create metrics bare -p "$PB" --logs --scrape "$T/scrape" >/dev/null 2>&1
out=$("$BIN" start bare 2>&1)
{ echo "$out"; cat "$SOCKETLEY_DLOG"; } | grep -q 'presents the runtime.s certificate: give it --tls' && ok ||
    bad "syslog+tls:// without --tls is refused, naming --tls --cert --key" "$out"
ss -ltnH "sport = :$S" 2>/dev/null | grep -q . && bad "the refused line binds nothing" "$(ss -ltn "sport = :$S")" || ok
"$BIN" remove bare >/dev/null 2>&1

"$BIN" create metrics m -p "$P" --every 1s --logs --receive --tls --cert "$C/srv.pem" --key "$C/srv.key" \
    --scrape "$T/scrape" -s >/dev/null 2>&1 && ok || bad "a metrics runtime takes --tls --cert --key" "$(tail -3 "$SOCKETLEY_DLOG")"
listening "$S"; listening "$P"

code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$C/ca.pem" "https://127.0.0.1:$P/-/ready")
[ "$code" = 200 ] && ok || bad "the API answers over HTTPS under --tls" "code $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$P/-/ready")
[ "$code" != 200 ] && ok || bad "the API answers no cleartext under --tls" "code $code"

m1='<13>1 2026-12-14T10:00:00Z tlsbox tlsapp 7 - - counted over tls'
printf '%d %s' "${#m1}" "$m1" | send "$S"
printf '<14>Dec 14 10:00:00 tlsbox tlsapp: line over tls\n<14>Dec 14 10:00:01 tlsbox tlsapp: second line over tls\n' | send "$S"
# Cleartext to the TLS port is no handshake, and none of it is a line.
python3 - "$S" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"<14>Dec 14 10:00:00 tlsbox tlsapp: cleartext to tls\n")
s.settimeout(2)
try:
    s.recv(100)
except OSError:
    pass
s.close()
PY
for _ in $(seq 1 50); do [ "$(got m '{job="sec"}' | wc -l)" -ge 3 ] && break; sleep 0.1; done
got m '{job="sec"}' > "$T/sec"
for want in "counted over tls" "line over tls" "second line over tls"; do
    [ "$(grep -cx "$want" "$T/sec")" = 1 ] && ok ||
        bad "'$want' is collected once over TLS" "$(cat "$T/sec"; tail -5 "$T/s_client.log")"
done
[ "$(got m '{job="sec", hostname="tlsbox", syslog_identifier="tlsapp"}' | wc -l)" = 3 ] && ok ||
    bad "the lines over TLS carry their hostname and identifier" "$(got m '{hostname="tlsbox"}')"
grep -q 'cleartext to tls' "$T/sec" && bad "cleartext to the TLS port is no line" "$(cat "$T/sec")" || ok

# --ca: a sender presents a certificate the CA signed, or nothing it sends is taken; on the API's port as well.
printf 'sec2 syslog+tls://127.0.0.1:%s\n' "$S2" > "$T/scrape2"
"$BIN" create metrics m2 -p "$P2" --every 1s --logs --receive --tls --cert "$C/srv.pem" --key "$C/srv.key" \
    --ca "$C/ca.pem" --scrape "$T/scrape2" -s >/dev/null 2>&1 && ok || bad "--ca is taken on a metrics runtime" "$(tail -3 "$SOCKETLEY_DLOG")"
listening "$S2"; listening "$P2"
printf '<14>Dec 14 10:00:00 anon app: without a certificate\n' | send "$S2"
printf '<14>Dec 14 10:00:00 signed app: with a certificate\n' | send "$S2" -cert "$C/cli.pem" -key "$C/cli.key"
for _ in $(seq 1 50); do got m2 '{job="sec2"}' | grep -q 'with a certificate' && break; sleep 0.1; done
got m2 '{job="sec2"}' | grep -q 'with a certificate$' && ok || bad "a sender with a certificate of --ca is taken" "$(got m2 '{job="sec2"}')"
got m2 '{job="sec2"}' | grep -q 'without a certificate' && bad "a sender without a certificate is refused" "$(got m2 '{job="sec2"}')" || ok
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$C/ca.pem" "https://127.0.0.1:$P2/-/ready")
[ "$code" != 200 ] && ok || bad "the API asks for a certificate of --ca too" "code $code"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$C/ca.pem" --cert "$C/cli.pem" --key "$C/cli.key" \
    "https://127.0.0.1:$P2/-/ready")
[ "$code" = 200 ] && ok || bad "the API answers a client with a certificate of --ca" "code $code"

# systemd-journal-upload over HTTPS, its --key and --cert what the handshake asks for.
tag="tlsup$$"
python3 - "$tag" > "$T/export" <<'PY'
import sys, time
t = int(time.time() * 1e6)
for i in range(3):
    sys.stdout.write("__REALTIME_TIMESTAMP=%d\nSYSLOG_IDENTIFIER=%s\nPRIORITY=4\n_HOSTNAME=far\nMESSAGE=uploaded %d\n\n" % (t + i, sys.argv[1], i))
PY
if [ -n "$UPLOAD" ]; then
    timeout 30 "$UPLOAD" --url="https://127.0.0.1:$P2" --key="$C/cli.key" --cert="$C/cli.pem" --trust="$C/ca.pem" \
        "$T/export" > "$T/up.out" 2>&1 && ok || bad "systemd-journal-upload sends over HTTPS with its certificate" "$(tail -3 "$T/up.out")"
else
    echo "  (systemd-journal-upload not found; its export sent with curl)"
    curl -s -o /dev/null -w '%{http_code}' --cacert "$C/ca.pem" --cert "$C/cli.pem" --key "$C/cli.key" \
        -H 'Content-Type: application/vnd.fdo.journal' --data-binary @"$T/export" "https://127.0.0.1:$P2/upload" |
        grep -qx 202 && ok || bad "an upload with a certificate of --ca is taken" ""
fi
[ "$(got m2 "{job=\"journal-upload\", syslog_identifier=\"$tag\", hostname=\"far\", priority=\"warning\"}" | wc -l)" = 3 ] && ok ||
    bad "the uploaded entries are kept with their labels" "$(got m2 "{syslog_identifier=\"$tag\"}")"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$C/ca.pem" -H 'Content-Type: application/vnd.fdo.journal' \
    --data-binary @"$T/export" "https://127.0.0.1:$P2/upload")
[ "$code" != 202 ] && ok || bad "an upload without a certificate is refused in the handshake" "code $code"

kill -0 "$SOCKETLEY_DPID" 2>/dev/null && ok || bad "the daemon is still running" ""

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
