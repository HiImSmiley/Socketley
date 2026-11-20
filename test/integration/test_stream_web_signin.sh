#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream's --web signs in as db, mcp and metrics do: wrong passwords and keys counted per client (ten in fifteen
# minutes bar it), a --keys key as Bearer or Basic, and behind the entrance an ACL rule naming an address judged by the
# client the entrance names, not by the entrance's 127.0.0.1 (R12-S5, S14, S7).
#
# What each part would catch:
#   * unbounded password guessing through the entrance, never a 429
#   * a key of --keys not taken, or a wrong one taken
#   * an ACL rule for an address matching every request because they all come from the entrance
#   * without --acl, a topic deleted over --web by anyone but an admin account
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: --web sign-ins are barred after failures, keys taken, ACL hosts the forwarded client ==="
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }
daemon_isolate streamwebsign
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1890))
W=$((SL_PORT_BASE + 1891))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'pencil\n' | "$BIN" mqtt-passwd "$T/users" shop >/dev/null 2>&1 || bad "shop's line is written" ""
printf 'annpassword\n' | "$BIN" mqtt-passwd "$T/users" ann >/dev/null 2>&1 || bad "ann's line is written" ""
printf 'svc  webservicekey012345678\n' > "$T/keys"; chmod 600 "$T/keys"
cat > "$T/acl" <<'RULES'
allow  User:shop  all   topic:*
allow  User:svc   read  topic:t   10.1.2.3
allow  User:ann   read  topic:t   127.0.0.1
RULES
"$BIN" create stream wb -p "$P" --users "$T/users" --keys "$T/keys" --acl "$T/acl" --web "$W" --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$W"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" wb topic create t --partitions 1 >/dev/null 2>&1

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
# The key as Bearer, and as Basic name:secret; a wrong one refused.
[ "$(code -H 'Authorization: Bearer webservicekey012345678' -H 'X-Forwarded-For: 10.1.2.3' "http://127.0.0.1:$W/topics/t")" = 200 ] && ok \
    || bad "a --keys key as Bearer reads, from the address its rule names" ""
[ "$(code -u svc:webservicekey012345678 -H 'X-Forwarded-For: 10.1.2.3' "http://127.0.0.1:$W/topics/t")" = 200 ] && ok \
    || bad "and as Basic name:secret" ""
# The rule names 10.1.2.3: the entrance's forwarded client is what it is judged by. A topic one may not read is not
# found, as --web answers any other.
[ "$(code -H 'Authorization: Bearer webservicekey012345678' -H 'X-Forwarded-For: 10.9.9.9' "http://127.0.0.1:$W/topics/t")" = 404 ] && ok \
    || bad "the same key from another forwarded client is refused by the rule's address" ""
# ann's rule names 127.0.0.1, this machine: through the entrance a client elsewhere is not this machine.
[ "$(code -u ann:annpassword -H 'X-Forwarded-For: 10.9.9.9' "http://127.0.0.1:$W/topics/t")" = 404 ] && ok \
    || bad "a rule naming 127.0.0.1 does not let in a client the entrance forwards from elsewhere" ""
[ "$(code -u ann:annpassword "http://127.0.0.1:$W/topics/t")" = 200 ] && ok \
    || bad "and does let in a client of this machine itself" ""
# Ten wrong passwords from one forwarded client, then it is barred; another client is not.
for i in $(seq 1 10); do code -u shop:wrong$i -H 'X-Forwarded-For: 10.5.5.5' "http://127.0.0.1:$W/topics" >/dev/null; done
[ "$(code -u shop:pencil -H 'X-Forwarded-For: 10.5.5.5' "http://127.0.0.1:$W/topics")" = 429 ] && ok \
    || bad "after ten wrong passwords the client is barred, the right one too (429)" ""
[ "$(code -u shop:pencil -H 'X-Forwarded-For: 10.6.6.6' "http://127.0.0.1:$W/topics")" = 200 ] && ok \
    || bad "another client still signs in" ""
for i in $(seq 1 10); do code -H "Authorization: Bearer wrongkey$i" -H 'X-Forwarded-For: 10.7.7.7' "http://127.0.0.1:$W/topics" >/dev/null; done
[ "$(code -H 'Authorization: Bearer webservicekey012345678' -H 'X-Forwarded-For: 10.7.7.7' "http://127.0.0.1:$W/topics")" = 429 ] && ok \
    || bad "ten wrong keys bar a client too" ""

# Without --acl, deleting a topic is an admin account's, over --web as over Kafka.
P2=$((SL_PORT_BASE + 1892)); W2=$((SL_PORT_BASE + 1893))
printf 'ops  webopskey0123456789abcd admin\n' > "$T/keys2"; chmod 600 "$T/keys2"
"$BIN" create stream open -p "$P2" --anonymous --keys "$T/keys2" --web "$W2" --dir "$T/d2" -s >/dev/null 2>&1 \
    || bad "a stream without --acl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P2" "$W2"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" open topic create gone --partitions 1 >/dev/null 2>&1
cid=$(curl -s "http://127.0.0.1:$W2/v3/clusters" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0]["cluster_id"])' 2>/dev/null)
[ "$(code -X DELETE "http://127.0.0.1:$W2/v3/clusters/$cid/topics/gone")" = 403 ] && ok \
    || bad "an anonymous DELETE of a topic over --web is refused without --acl" "cluster $cid"
c2=$(code -X DELETE -H 'Authorization: Bearer webopskey0123456789abcd' "http://127.0.0.1:$W2/v3/clusters/$cid/topics/gone")
case "$c2" in 200|204) ok ;; *) bad "an admin key's DELETE of the topic is taken" "$c2" ;; esac

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
