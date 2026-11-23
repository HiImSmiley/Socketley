#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# --principal-rules (Kafka's ssl.principal.mapping.rules): a client certificate's subject turned into its principal
# by the first rule that matches it whole, $1 put in and lower-cased, DEFAULT the whole subject, no match nobody --
# each seen by what the ACL lets the principal do with kcat over mutual TLS.
#
# What each part would catch:
#   * a rule matched in part (a prefix), its group put in wrong, or its case not folded
#   * DEFAULT not the whole RFC 2253 subject
#   * a subject no rule matches signed in anyway (as its CN, the behaviour without rules)
#   * a rule file that does not read accepted at create
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: --principal-rules over mutual TLS ==="
command -v openssl >/dev/null 2>&1 && command -v kcat >/dev/null 2>&1 || { echo "  SKIP: openssl and kcat are required"; exit 0; }
daemon_isolate streamprincipal
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1840))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
cd "$T" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test-ca -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
    -CA ca.pem -CAkey ca.key -keyout srv.key -out srv.pem >/dev/null 2>&1
client() {  # <file stem> <subject>
    openssl req -newkey rsa:2048 -nodes -subj "$2" -keyout "$1.key" -out "$1.csr" >/dev/null 2>&1
    openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -out "$1.pem" >/dev/null 2>&1
}
client alice "/O=X/OU=eng/CN=Alice"
client bob "/O=X/OU=ops/CN=Bob"
# Alice by the rule -> User:alice; Bob by DEFAULT -> his whole subject.
cat > acl <<'EOF'
allow User:alice all topic:eng
allow User:alice all cluster
allow User:CN=Bob,OU=ops,O=X all topic:ops
allow User:CN=Bob,OU=ops,O=X all cluster
EOF
RULES='RULE:^CN=([^,]+),OU=eng,O=X$/$1/L,DEFAULT'
"$BIN" create stream s -p "$P" --tls --cert "$T/srv.pem" --key "$T/srv.key" --ca "$T/ca.pem" --acl "$T/acl" \
    --principal-rules "$RULES" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "a stream with --principal-rules is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create eng >/dev/null 2>&1; "$BIN" s topic create ops >/dev/null 2>&1
put() {  # <stem> <topic> <value>
    echo "$3" | timeout 20 kcat -P -b "127.0.0.1:$P" -t "$2" -X security.protocol=ssl -X ssl.ca.location="$T/ca.pem" \
        -X ssl.certificate.location="$T/$1.pem" -X ssl.key.location="$T/$1.key" -X message.timeout.ms=5000 2>/dev/null
}
has() { "$BIN" s consume "$1" --from earliest --count 100 2>/dev/null | grep -qx "$2"; }
put alice eng a1; has eng a1 && ok || bad "Alice is User:alice (the rule, lower-cased): her write to eng is taken" ""
put alice ops a2; has ops a2 && bad "and nothing else: her write to ops is refused" "taken" || ok
put bob ops b1; has ops b1 && ok || bad "Bob is his whole subject by DEFAULT: his write to ops is taken" ""
put bob eng b2; has eng b2 && bad "and his write to eng is refused" "taken" || ok

# Only the rule: Bob matches nothing and is nobody.
"$BIN" stop s >/dev/null 2>&1
"$BIN" edit s --principal-rules 'RULE:^CN=([^,]+),OU=eng,O=X$/$1/L' >/dev/null 2>&1
"$BIN" start s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
put bob ops b3; has ops b3 && bad "without DEFAULT a subject no rule matches signs nobody in" "taken" || ok
put alice eng a3; has eng a3 && ok || bad "and Alice still signs in by the rule" ""
out=$("$BIN" create stream bad -p $((P + 10)) --tls --cert "$T/srv.pem" --key "$T/srv.key" --ca "$T/ca.pem" --anonymous \
      --principal-rules 'RULE:(unclosed/$1/' -s 2>&1); rc=$?
st=$("$BIN" stream bad topics 2>&1)
{ [ $rc != 0 ] || grep -q 'not running' <<<"$st"; } && ok || bad "a rule that does not read refuses the stream" "rc=$rc $out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
