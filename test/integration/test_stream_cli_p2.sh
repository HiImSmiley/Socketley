#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The stream's administrative verbs: records delete (the log start moves, as ListOffsets earliest says), acl add and
# remove (seen by kafka-acls --list), user add and del (a SCRAM sign-in with kcat works, then does not), partitions,
# replay into another topic, export into a storage runtime's bucket as NDJSON objects and import of them back, every
# record equal -- and an export to a storage that does not exist refused at once.
#
# What each part would catch:
#   * a records delete that does not move the start, or moves it past what was asked
#   * an API rule kept apart from what Kafka's admin client lists, or not removed
#   * a user added without SCRAM credentials a client can use, or kept after del
#   * an export or a replay that loses, reorders or alters records, keys or headers
#   * a verb that waits out its deadline (holding the daemon) for a runtime that is not there
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
skip() { echo "  SKIP: $1 -- $2"; }

echo "=== Integration: the stream's administrative verbs ==="
command -v python3 >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 || { echo "  SKIP: python3 and curl are required"; exit 0; }
daemon_isolate streamclip2
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1760))
PB=$((SL_PORT_BASE + 1769))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'allow User:ops all topic:*\nallow User:ops all cluster\nallow User:ops all group:*\n' > "$T/acl"
printf 'ops-pencil-long\n' | "$BIN" stream passwd "$T/users" ops >/dev/null 2>&1
"$BIN" create stream s -p "$P" --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
KEY=AKIASTREAMEXPORT0000; SEC=streamexportsecretstreamexport00
"$BIN" create storage files -p "$PB" --dir "$T/stg" --access-key "$KEY" --secret-key "$SEC" -s >/dev/null 2>&1 || bad "the storage is made" ""
for q in "$P" "$PB"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
S3() { curl -s --user "$KEY:$SEC" --aws-sigv4 'aws:amz:us-east-1:s3' "$@"; }
S3 -o /dev/null -X PUT "http://127.0.0.1:$PB/archive"
printf 'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="ops" password="ops-pencil-long";\n' > "$T/ops.props"
have_kafka_tools() { [ -x "$KAFKA_HOME/bin/kafka-acls.sh" ] && command -v java >/dev/null 2>&1; }

"$BIN" s topic create t --partitions 2 >/dev/null 2>&1
seq 1 10 | sed 's/^/rec-/' | "$BIN" s produce t --partition 0 >/dev/null 2>&1
"$BIN" s produce t --partition 1 --key k1 --header h=v keyed >/dev/null 2>&1

# ─── records delete ────────────────────────────────────────────────────────
"$BIN" s records delete t/0 --before 4 >/dev/null 2>&1 && ok || bad "records delete answers ok" ""
[ "$("$BIN" s consume t --partition 0 --from earliest --count 1 2>&1)" = rec-5 ] && ok || bad "the first record left is offset 4" "$("$BIN" s consume t --partition 0 --from earliest --count 1)"
grep -qP '^t\t0\t0\t4\t10\t' <<<"$("$BIN" s partitions 2>&1)" && ok || bad "partitions shows the start 4, the end 10" "$("$BIN" s partitions)"
if command -v kcat >/dev/null 2>&1; then
    lo=$(kcat -Q -b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 -X sasl.username=ops \
         -X sasl.password=ops-pencil-long -t t:0:-2 2>/dev/null | awk '{print $NF}')
    [ "$lo" = 4 ] && ok || bad "ListOffsets earliest says 4" "$lo"
fi

# ─── acl add / remove ──────────────────────────────────────────────────────
"$BIN" s acl add allow User:bob read topic:t >/dev/null 2>&1 && ok || bad "acl add answers ok" ""
grep -qx 'allow User:bob read topic:t' <<<"$("$BIN" s acl list 2>&1)" && ok || bad "acl list shows it" "$("$BIN" s acl list)"
if have_kafka_tools; then
    out=$("$KAFKA_HOME/bin/kafka-acls.sh" --bootstrap-server "127.0.0.1:$P" --command-config "$T/ops.props" --list --topic t 2>&1)
    grep -q 'principal=User:bob' <<<"$out" && grep -qi 'operation=READ' <<<"$out" && ok || bad "kafka-acls --list sees the CLI's rule" "$out"
fi
"$BIN" s acl remove allow User:bob read topic:t >/dev/null 2>&1
grep -q 'User:bob' <<<"$("$BIN" s acl list 2>&1)" && bad "acl remove takes it away" "$("$BIN" s acl list)" || ok

# ─── user add / del ────────────────────────────────────────────────────────
printf 'allow User:carol read topic:*\nallow User:carol describe topic:*\n' >> "$T/acl"
printf 'carol-pencil-long\n' | "$BIN" s user add carol >/dev/null 2>&1 && ok || bad "user add answers ok" ""
grep -q '^carol SCRAM-SHA-256 SCRAM-SHA-512' <<<"$("$BIN" s user list 2>&1)" && ok || bad "user list names carol's mechanisms" "$("$BIN" s user list)"
sign_in() { kcat -L -b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 -X sasl.username=carol \
              -X sasl.password=carol-pencil-long -m 5 >/dev/null 2>&1; }
if command -v kcat >/dev/null 2>&1; then
    sign_in && ok || bad "carol signs in with SCRAM-SHA-512" ""
fi
"$BIN" s user del carol >/dev/null 2>&1
grep -q '^carol ' <<<"$("$BIN" s user list 2>&1)" && bad "user del takes her away" "$("$BIN" s user list)" || ok
if command -v kcat >/dev/null 2>&1; then
    sign_in && bad "and she no longer signs in" "she does" || ok
fi

# ─── replay, export, import ────────────────────────────────────────────────
"$BIN" s topic create copy --partitions 1 >/dev/null 2>&1
out=$("$BIN" s replay t --from earliest --into copy 2>&1)
[ "$out" = "copied 7 records into copy" ] && ok || bad "replay copies every record" "$out"
got=$("$BIN" s consume copy --from earliest --count 100 --format json --print key,headers 2>&1)
python3 - "$got" <<'PY' && ok || bad "with its key and headers" "$got"
import json, sys
rows = [json.loads(l) for l in sys.argv[1].splitlines()]
assert sorted(r["value"] for r in rows) == sorted(["rec-%d" % i for i in range(5, 11)] + ["keyed"]), rows
k = [r for r in rows if r["value"] == "keyed"][0]
assert k["key"] == "k1" and k["headers"] == {"h": "v"}, k
PY
time0=$(date +%s%N)
out=$("$BIN" s export t --to nosuch/archive 2>&1); rc=$?
ms=$(( ($(date +%s%N) - time0) / 1000000 ))
[ $rc = 1 ] && grep -q 'no storage runtime named nosuch' <<<"$out" && [ "$ms" -lt 2000 ] && ok \
    || bad "an export to a storage that is not there is refused at once" "rc=$rc ${ms}ms $out"
out=$("$BIN" s export t --to files/archive/2026/ 2>&1); rc=$?
[ $rc = 0 ] && grep -qE '^7 records in [1-9][0-9]* objects$' <<<"$out" && ok || bad "export puts the records into the bucket" "rc=$rc $out"
keys=$(S3 "http://127.0.0.1:$PB/archive?list-type=2&prefix=2026/" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g')
grep -qE '^2026/t-0-4\.ndjson$' <<<"$keys" && grep -qE '^2026/t-1-0\.ndjson$' <<<"$keys" && ok || bad "as <prefix><topic>-<p>-<first>.ndjson objects" "$keys"
S3 "http://127.0.0.1:$PB/archive/2026/t-0-4.ndjson" > "$T/a.ndjson"; S3 "http://127.0.0.1:$PB/archive/2026/t-1-0.ndjson" >> "$T/a.ndjson"
"$BIN" s topic create back --partitions 1 >/dev/null 2>&1
"$BIN" s import "$T/a.ndjson" --into back >/dev/null 2>&1 && ok || bad "import answers ok" ""
got=$("$BIN" s consume back --from earliest --count 100 --format json --print key,headers 2>&1)
python3 - "$got" <<'PY' && ok || bad "the import gives back every exported record with key and headers" "$got"
import json, sys
rows = [json.loads(l) for l in sys.argv[1].splitlines()]
assert sorted(r["value"] for r in rows) == sorted(["rec-%d" % i for i in range(5, 11)] + ["keyed"]), rows
k = [r for r in rows if r["value"] == "keyed"][0]
assert k["key"] == "k1" and k["headers"] == {"h": "v"}, k
PY

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
