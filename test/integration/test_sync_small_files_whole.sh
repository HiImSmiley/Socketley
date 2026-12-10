#!/usr/bin/env bash
# suite: isolated -- a daemon, socket and port window of its own, so it runs beside the others
# Integration test: a sync carries every small file whole, plain and over TLS, at each size around where it stops
# sending a file by sendfile and sends it in the request's own write instead.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a small file's bytes read into the head at the wrong place or length: an object one byte short, zero-filled,
#     or carrying the head's tail, at 0, 1, 4 KiB, the 8 KiB edge and just past it
#   * the same over TLS, where the bytes go through the record layer with the head
#   * a file reached through a link inside --dir, or below a deep folder, no longer opened: the walk by name that
#     only those need was dropped with the one-call open of a plain path
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate syncsmall
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1985))
PT=$((SL_PORT_BASE+1986))
trap 'daemon_stop' EXIT

echo "=== Integration: a sync carries small files whole, plain and over TLS ==="

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" \
    -keyout "$T/k.pem" -out "$T/c.pem" 2>/dev/null
export SSL_CERT_FILE="$T/c.pem"
daemon_start "$BIN"
KEY=AKIASYNCSMALLFILES00
SEC=syncsmallfilessecretsyncsmall000
"$BIN" create storage box -p "$P" --bind 127.0.0.1 --dir "$T/stg" --access-key "$KEY" --secret-key "$SEC" -s >/dev/null 2>&1
"$BIN" create storage tbox -p "$PT" --dir "$T/stgt" --tls --cert "$T/c.pem" --key "$T/k.pem" \
    --access-key "$KEY" --secret-key "$SEC" -s >/dev/null 2>&1
S() { curl -s -m 30 --cacert "$T/c.pem" --user "$KEY:$SEC" --aws-sigv4 'aws:amz:us-east-1:s3' "$@"; }
for _ in $(seq 1 50); do S -o /dev/null "http://127.0.0.1:$P/" && S -o /dev/null "https://localhost:$PT/" && break; sleep 0.1; done
S -o /dev/null -X PUT "http://127.0.0.1:$P/plain"
S -o /dev/null -X PUT "https://localhost:$PT/tls"
printf 'access_key = %s\nsecret_key = %s\n' "$KEY" "$SEC" > "$T/creds"
chmod 600 "$T/creds"

SIZES="0 1 100 4095 4096 8191 8192 8193 20000 65536"
DEEP=$(python3 -c 'print("/".join(["d"] * 40))')
mkdir -p "$T/src/in" "$T/src/$DEEP"
for n in $SIZES; do head -c "$n" /dev/urandom > "$T/src/f$n.bin"; done
head -c 3000 /dev/urandom > "$T/src/in/target"
ln -s in/target "$T/src/link"
head -c 5000 /dev/urandom > "$T/src/$DEEP/deep.bin"
WANT=$(( $(echo $SIZES | wc -w) + 3 ))

"$BIN" create sync up --dir "$T/src" --storage "127.0.0.1:$P/plain" --credentials "$T/creds" --mode out --every never -s \
    >/dev/null 2>&1
"$BIN" create sync tup --dir "$T/src" --storage "https://localhost:$PT/tls" --credentials "$T/creds" --mode out \
    --every never -s >/dev/null 2>&1
st() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p"; }
for _ in $(seq 1 120); do
    [ "$(st up carried)" = "$WANT" ] && [ "$(st tup carried)" = "$WANT" ] && break
    sleep 0.25
done
expect "every file is carried to the plain target" "$(st up carried) $(st up failures)" "$WANT 0"
expect "and to the TLS one" "$(st tup carried) $(st tup failures)" "$WANT 0"

same() { S "$1" | cmp -s - "$2" && echo same || echo "differs ($(S "$1" | wc -c) bytes for $(wc -c < "$2"))"; }
for n in $SIZES; do
    expect "plain: $n bytes arrive as they are here" "$(same "http://127.0.0.1:$P/plain/f$n.bin" "$T/src/f$n.bin")" same
    expect "TLS: $n bytes arrive as they are here" "$(same "https://localhost:$PT/tls/f$n.bin" "$T/src/f$n.bin")" same
done
expect "a link inside --dir is carried as what it names" "$(same "http://127.0.0.1:$P/plain/link" "$T/src/in/target")" same
expect "a file forty folders down is carried" "$(same "http://127.0.0.1:$P/plain/$DEEP/deep.bin" "$T/src/$DEEP/deep.bin")" same

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
