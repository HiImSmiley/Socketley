#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's delegation tokens (P4, KIP-48) as kafka-delegation-tokens.sh makes and uses them: a token made by an
# admin over PLAIN signs a job in by SCRAM with tokenauth=true as the token's owner, is described, renewed and
# expired, makes no token of its own, and signs nobody in once expired; tokens survive a restart.
#
# What each part would catch:
#   * CreateDelegationToken not answered as the CLI reads it (no id and HMAC printed)
#   * a SCRAM sign-in with tokenauth=true checked against the user table instead of the token, or not at all
#   * a describe for the current user (an empty owner list) answered with nothing
#   * a token-signed connection allowed to make a token (Kafka's DELEGATION_TOKEN_REQUEST_NOT_ALLOWED)
#   * an expired token still signing in, or a token lost over a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream's delegation tokens ==="
[ -x "$KAFKA_HOME/bin/kafka-delegation-tokens.sh" ] && command -v java >/dev/null 2>&1 \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamtokens
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1730))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream ks -p "$P" --keys "$T/keys" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
B=127.0.0.1:$P
cat > "$T/admin.properties" <<EOF
security.protocol=SASL_PLAINTEXT
sasl.mechanism=PLAIN
sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username="ops" password="opsadminkey0123456789";
EOF
tok() { "$KAFKA_HOME/bin/kafka-delegation-tokens.sh" --bootstrap-server "$B" "$@" 2>&1; }
out=$(tok --command-config "$T/admin.properties" --create --max-life-time-period -1)
tid=$(awk '/^[A-Za-z0-9_-]{22} / {print $1; exit}' <<<"$out")
hmac=$(awk '/^[A-Za-z0-9_-]{22} / {print $2; exit}' <<<"$out")
[ -n "$tid" ] && [ -n "$hmac" ] && grep -q 'User:ops' <<<"$out" && ok || bad "a token is made for its requester" "$out"
cat > "$T/token.properties" <<EOF
security.protocol=SASL_PLAINTEXT
sasl.mechanism=SCRAM-SHA-512
sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="$tid" password="$hmac" tokenauth="true";
EOF
"$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "$B" --command-config "$T/token.properties" --create --topic bytoken \
    --partitions 1 >/dev/null 2>&1
"$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "$B" --command-config "$T/token.properties" --list 2>/dev/null \
    | grep -qx bytoken && ok || bad "the token signs in by SCRAM-SHA-512 and acts as its owner (an admin's create)" ""
sed 's/password="[^"]*"/password="wrongwrongwrong"/' "$T/token.properties" > "$T/wrong.properties"
out=$("$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "$B" --command-config "$T/wrong.properties" --list \
      --request-timeout-ms 5000 2>&1)
! grep -qx bytoken <<<"$out" && ok || bad "a wrong HMAC signs nobody in" "$out"
out=$(tok --command-config "$T/admin.properties" --describe)
grep -q "$tid" <<<"$out" && ok || bad "describe for the current user lists the token" "$out"
out=$(tok --command-config "$T/token.properties" --create --max-life-time-period -1)
! grep -qE '^[A-Za-z0-9_-]{22} ' <<<"$out" && ok || bad "a connection a token signed in makes no token" "$out"
"$BIN" stop ks >/dev/null 2>&1; "$BIN" start ks >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "$B" --command-config "$T/token.properties" --list 2>/dev/null \
    | grep -qx bytoken && ok || bad "the token signs in after a restart" ""
out=$(tok --command-config "$T/admin.properties" --renew --renew-time-period 3600000 --hmac "$hmac")
grep -qiE 'renewed|expiry' <<<"$out" && ok || bad "the owner renews it" "$out"
out=$(tok --command-config "$T/admin.properties" --expire --expiry-time-period -1 --hmac "$hmac")
out=$("$KAFKA_HOME/bin/kafka-topics.sh" --bootstrap-server "$B" --command-config "$T/token.properties" --list \
      --request-timeout-ms 5000 2>&1)
! grep -qx bytoken <<<"$out" && ok || bad "an expired token signs nobody in" "$out"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
