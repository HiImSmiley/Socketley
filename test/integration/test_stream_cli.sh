#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The stream's verbs as an operator types them: produce from an argument, from stdin lines and from JSON lines; consume
# by position, time, range and group; follow and tail; topic alter; group reset, delete; acl list; verify -- each
# answer read and compared, and where a Kafka tool sees the same state (kcat, kafka-consumer-groups), checked there too.
#
# What each part would catch:
#   * a verb on a stream that does not exist or is stopped answered with anything but which of the two it is
#   * stdin lines lost, merged or reordered, a JSON line's key or headers dropped on the way to the log
#   * --from/--to/--count reading past or short of what was asked; a time position not found by the time index
#   * --group not committing what it printed, or committing while Kafka members hold the group
#   * a reset's dry run that commits, or an --execute that does not reach what kafka-consumer-groups reads
#   * --follow or tail not stopping at --count / --to, or failing on ^C
#   * verify passing a flipped byte in a sealed segment, or failing a good log
#   * topic alter not growing partitions or setting a key as Kafka's tools read it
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

echo "=== Integration: the stream's CLI verbs ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
daemon_isolate streamcli
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1830))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
KCAT=$(command -v kcat || true)
KCG="$KAFKA_HOME/bin/kafka-consumer-groups.sh"
KCONF="$KAFKA_HOME/bin/kafka-configs.sh"
have_kafka_tools() { [ -x "$KCG" ] && command -v java >/dev/null 2>&1; }

printf 'allow User:alice read topic:orders\ndeny User:bob write topic:*\n' > "$T/acl"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream sa -p $((P + 10)) --anonymous --acl "$T/acl" --dir "$T/da" -s >/dev/null 2>&1 && ok || bad "a stream with --acl is made" ""
"$BIN" create stream off -p $((P + 20)) --anonymous --dir "$T/do" >/dev/null 2>&1 || bad "a stopped stream is made" ""
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

# ─── which runtime ─────────────────────────────────────────────────────────
out=$("$BIN" stream nope topics 2>&1); rc=$?
[ $rc = 1 ] && [ "$out" = "no stream runtime named nope" ] && ok || bad "a verb on no such stream names that" "rc=$rc $out"
out=$("$BIN" stream off topics 2>&1); rc=$?
[ $rc = 1 ] && [ "$out" = "runtime is not running: off" ] && ok || bad "a verb on a stopped stream says it is not running" "rc=$rc $out"
out=$("$BIN" create cache c -p $((P + 30)) >/dev/null 2>&1; "$BIN" stream c topics 2>&1); rc=$?
[ $rc = 1 ] && [ "$out" = "no stream runtime named c" ] && ok || bad "a verb on a cache by the stream's name is refused" "rc=$rc $out"

# ─── produce ───────────────────────────────────────────────────────────────
"$BIN" s topic create t --partitions 1 >/dev/null 2>&1 || bad "topic t is made" ""
"$BIN" s produce t --key k0 --header src=cli first >/dev/null 2>&1 && ok || bad "a record from an argument is taken" ""
seq 1 1000 | sed 's/^/line-/' | "$BIN" s produce t >/dev/null 2>&1 && ok || bad "1000 stdin lines are taken" ""
printf '%s\n' '{"key":"jk","value":"jv","headers":{"h1":"a","h2":"b"}}' '{"value":"no-key"}' \
    | "$BIN" s produce t --format json >/dev/null 2>&1 && ok || bad "JSON lines are taken" ""
out=$("$BIN" s consume t --from earliest --count 5000 2>&1)
want=$( { echo first; seq 1 1000 | sed 's/^/line-/'; echo jv; echo no-key; } )
[ "$out" = "$want" ] && ok || bad "consume reads every record back in order, the stdin lines one record each" \
    "$(diff <(echo "$want") <(echo "$out") | head -5)"
if [ -n "$KCAT" ]; then
    n=$("$KCAT" -C -b "127.0.0.1:$P" -t t -o beginning -e -q 2>/dev/null | grep -c .)
    [ "$n" = 1003 ] && ok || bad "kcat counts the same 1003 records" "$n"
    j=$("$KCAT" -C -b "127.0.0.1:$P" -t t -p 0 -o 1001 -c 1 -e -q -f '%k|%s|%h\n' 2>/dev/null)
    [ "$j" = "jk|jv|h1=a,h2=b" ] && ok || bad "kcat reads the JSON line's key, value and both headers" "$j"
    j=$("$KCAT" -C -b "127.0.0.1:$P" -t t -p 0 -o 0 -c 1 -e -q -f '%k|%s|%h\n' 2>/dev/null)
    [ "$j" = "k0|first|src=cli" ] && ok || bad "kcat reads the argument record's --key and --header" "$j"
else
    skip "kcat reading the CLI's records" "kcat is not installed"
fi

# ─── consume: positions, ranges, json ──────────────────────────────────────
out=$("$BIN" s consume t --from 1001 --format json --print key,headers,offset,time 2>&1)
python3 - "$out" <<'PY' && ok || bad "--format json --print gives offset, time, key and headers" "$out"
import json, sys, time
rows = [json.loads(l) for l in sys.argv[1].splitlines()]
assert [r["offset"] for r in rows] == [1001, 1002], rows
assert rows[0]["key"] == "jk" and rows[0]["headers"] == {"h1": "a", "h2": "b"} and rows[0]["value"] == "jv", rows[0]
assert abs(rows[0]["timestamp"] / 1000 - time.time()) < 600, rows[0]
PY
out=$("$BIN" s consume t --from 10 --to 13 2>&1)
[ "$out" = "$(printf 'line-10\nline-11\nline-12')" ] && ok || bad "--from 10 --to 13 reads offsets 10, 11 and 12" "$out"
out=$("$BIN" s consume t --from earliest --count 3 2>&1)
[ "$out" = "$(printf 'first\nline-1\nline-2')" ] && ok || bad "--count 3 stops after three" "$out"
out=$("$BIN" s consume t --from -1h --count 1 2>&1)
[ "$out" = "first" ] && ok || bad "--from -1h starts at the first record of the last hour" "$out"
out=$("$BIN" s consume t --from "$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M)Z" --count 1 2>&1)
[ -z "$out" ] && ok || bad "--from an hour ahead finds nothing" "$out"
out=$("$BIN" s consume t --from 2020-01-01 --count 1 2>&1)
[ "$out" = "first" ] && ok || bad "--from a day long past starts at the first record" "$out"
out=$("$BIN" s consume t --from garbage 2>&1); rc=$?
[ $rc = 1 ] && grep -q -- '--from requires' <<<"$out" && ok || bad "--from garbage is refused naming the forms" "rc=$rc $out"

# A value holding a NUL and a transaction's marker between records: every record comes, the marker never.
"$BIN" s topic create bin >/dev/null 2>&1
"$BIN" s produce bin before >/dev/null 2>&1
python3 - "$P" "$HERE" <<'PY' >/dev/null 2>&1
import sys; sys.path.insert(0, sys.argv[2]); import lib_kafka as k
k.produce(k.Conn(int(sys.argv[1])), "bin", 0, k.batch([(None, b"a\x00b", [])]))
PY
if python3 -c 'import confluent_kafka' 2>/dev/null; then
    python3 - "$P" <<'PY' >/dev/null 2>&1
import sys, confluent_kafka as ck
p = ck.Producer({"bootstrap.servers": "127.0.0.1:" + sys.argv[1], "transactional.id": "cli-txn"})
p.init_transactions(20); p.begin_transaction(); p.produce("bin", b"in-txn", partition=0); p.commit_transaction(20)
PY
fi
"$BIN" s produce bin after >/dev/null 2>&1
out=$("$BIN" s consume bin --from earliest --count 100 2>&1)
want=$'before\na\xef\xbf\xbdb\nafter'
python3 -c 'import confluent_kafka' 2>/dev/null && want=$'before\na\xef\xbf\xbdb\nin-txn\nafter'
[ "$out" = "$want" ] && ok || bad "raw consume gives every record, a NUL as U+FFFD, no transaction marker" "$(od -c <<<"$out" | head -5)"
n=$("$BIN" s consume bin --from earliest --count 100 --format json 2>&1 | grep -c '"value":"a\\u0000b"')
[ "$n" = 1 ] && ok || bad "json keeps the NUL" "$("$BIN" s consume bin --from earliest --format json)"

# ─── --group, reset, delete ────────────────────────────────────────────────
out=$("$BIN" s consume t --from earliest --group g --count 5 2>&1)
[ "$(grep -c . <<<"$out")" = 5 ] && ok || bad "--group prints five" "$out"
out=$("$BIN" s lag g 2>&1)
grep -q '^g t/0 committed 5 end 1003 lag 998' <<<"$out" && ok || bad "--group commits what it printed" "$out"
out=$("$BIN" s consume t --group g --count 2 2>&1)
[ "$out" = "$(printf 'line-5\nline-6')" ] && ok || bad "--group goes on at the committed offset" "$out"
if have_kafka_tools; then
    d=$("$KCG" --bootstrap-server "127.0.0.1:$P" --describe --group g 2>/dev/null | awk '$2=="t" && $3=="0" {print $4, $5, $6}')
    [ "$d" = "7 1003 996" ] && ok || bad "kafka-consumer-groups reads the CLI's commit" "$d"
else
    skip "kafka-consumer-groups reading the CLI's commit" "no Kafka tools at $KAFKA_HOME"
fi
out=$("$BIN" s group reset g --topic t --to 2 2>&1)
grep -qP '^t\t0\t7\t2$' <<<"$out" && grep -q 'nothing changed' <<<"$out" && ok || bad "a reset's dry run shows CURRENT 7, NEW 2" "$out"
grep -q '^g t/0 committed 7 ' <<<"$("$BIN" s lag g 2>&1)" && ok || bad "and changes nothing" "$("$BIN" s lag g 2>&1)"
"$BIN" s group reset g --topic t --to earliest --execute >/dev/null 2>&1
grep -q '^g t/0 committed 0 end 1003 lag 1003' <<<"$("$BIN" s lag g 2>&1)" && ok || bad "--execute commits the plan" "$("$BIN" s lag g 2>&1)"
"$BIN" s group reset g --topic t --shift 10 --execute >/dev/null 2>&1
grep -q '^g t/0 committed 10 ' <<<"$("$BIN" s lag g 2>&1)" && ok || bad "--shift 10 moves it ten on" "$("$BIN" s lag g 2>&1)"
"$BIN" s group reset g --topic t --to latest --execute >/dev/null 2>&1
grep -q '^g t/0 committed 1003 end 1003 lag 0' <<<"$("$BIN" s lag g 2>&1)" && ok || bad "--to latest moves it to the end" "$("$BIN" s lag g 2>&1)"
if have_kafka_tools; then
    d=$("$KCG" --bootstrap-server "127.0.0.1:$P" --describe --group g 2>/dev/null | awk '$2=="t" && $3=="0" {print $4}')
    [ "$d" = 1003 ] && ok || bad "kafka-consumer-groups reads the reset" "$d"
fi
"$BIN" s group delete g >/dev/null 2>&1 && ok || bad "group delete answers ok" ""
[ -z "$("$BIN" s groups 2>&1 | grep '^g ')" ] && ok || bad "the deleted group is gone" "$("$BIN" s groups 2>&1)"
[ -z "$("$BIN" s lag g 2>&1)" ] && ok || bad "and so are its offsets" "$("$BIN" s lag g 2>&1)"

# A Kafka member in the group: the CLI neither commits for it nor deletes it.
if [ -n "$KCAT" ]; then
    "$KCAT" -b "127.0.0.1:$P" -G gk t -o beginning -q -X session.timeout.ms=60000 >/dev/null 2>&1 &
    KP=$!
    for _ in $(seq 1 100); do "$BIN" s groups 2>/dev/null | grep -q '^gk Stable' && break; sleep 0.1; done
    out=$("$BIN" s consume t --group gk --count 1 2>&1); rc=$?
    [ $rc = 1 ] && grep -qi 'member' <<<"$out" && ok || bad "--group of a group with Kafka members is refused" "rc=$rc $out"
    out=$("$BIN" s group delete gk 2>&1); rc=$?
    [ $rc = 1 ] && grep -qi 'member' <<<"$out" && ok || bad "group delete of a group with members is refused" "rc=$rc $out"
    kill "$KP" 2>/dev/null; wait "$KP" 2>/dev/null
else
    skip "the CLI against a group with Kafka members" "kcat is not installed"
fi

# ─── follow and tail ───────────────────────────────────────────────────────
( sleep 1.5; "$BIN" s produce t --key k late1 >/dev/null 2>&1; "$BIN" s produce t late2 >/dev/null 2>&1 ) &
out=$(timeout 15 "$BIN" s consume t --from latest --follow --count 2 2>&1); rc=$?
[ $rc = 0 ] && [ "$out" = "$(printf 'late1\nlate2')" ] && ok || bad "--follow prints what comes and stops at --count" "rc=$rc $out"
( sleep 1.5; "$BIN" s produce t late3 >/dev/null 2>&1 ) &
out=$(timeout 15 "$BIN" s tail t --count 1 2>&1); rc=$?
[ $rc = 0 ] && [ "$out" = late3 ] && ok || bad "tail prints the next record and stops at --count" "rc=$rc $out"
( sleep 1.5; "$BIN" s produce t late4 >/dev/null 2>&1; "$BIN" s produce t late5 >/dev/null 2>&1 ) &
out=$(timeout 15 "$BIN" s consume t --from 1004 --to 1007 --follow 2>&1); rc=$?
[ $rc = 0 ] && [ "$out" = "$(printf 'late2\nlate3\nlate4')" ] && ok || bad "--follow --to stops at the offset once reached" "rc=$rc $out"
timeout --preserve-status -s INT 2 "$BIN" s tail t >/dev/null 2>&1; rc=$?
[ $rc = 0 ] && ok || bad "tail ends on ^C with exit 0" "rc=$rc"

# ─── topic alter ───────────────────────────────────────────────────────────
"$BIN" s topic alter t --partitions 3 --config retention.ms=86400000 >/dev/null 2>&1 && ok || bad "topic alter answers ok" ""
grep -q '^t partitions=3 .*retention.ms=86400000' <<<"$("$BIN" s topics 2>&1)" && ok || bad "topics shows three partitions and the key" "$("$BIN" s topics)"
out=$("$BIN" s topic alter t --partitions 2 2>&1); rc=$?
[ $rc = 1 ] && ok || bad "fewer partitions are refused" "rc=$rc $out"
"$BIN" s topic alter t --config retention.ms= >/dev/null 2>&1
grep -q 'retention.ms=86400000' <<<"$("$BIN" s topics 2>&1)" && bad "--config key= removes the key" "$("$BIN" s topics)" || ok
if have_kafka_tools; then
    "$BIN" s topic alter t --config cleanup.policy=compact >/dev/null 2>&1
    d=$("$KCONF" --bootstrap-server "127.0.0.1:$P" --describe --entity-type topics --entity-name t 2>/dev/null)
    grep -q 'cleanup.policy=compact' <<<"$d" && ok || bad "kafka-configs reads the altered key" "$d"
fi

# ─── acl list ──────────────────────────────────────────────────────────────
out=$("$BIN" sa acl list 2>&1)
[ "$out" = "$(cat "$T/acl")" ] && ok || bad "acl list gives the file's rules as written" "$out"

# ─── verify ────────────────────────────────────────────────────────────────
"$BIN" s topic create v --config segment.bytes=4096 >/dev/null 2>&1
seq 1 300 | sed 's/$/-0123456789012345678901234567890123456789/' | "$BIN" s produce v >/dev/null 2>&1
out=$("$BIN" s verify v 2>&1); rc=$?
[ $rc = 0 ] && grep -qE '^checked [1-9][0-9]* sealed segments, [0-9]+ batches, every CRC good$' <<<"$out" && ok \
    || bad "verify of a good log passes, naming what it read" "rc=$rc $out"
seg=$(ls "$T"/d/v-0/*.log | head -1)
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[200]^=0xff; open(p,"wb").write(b)' "$seg"
out=$("$BIN" s verify 2>&1); rc=$?
[ $rc = 1 ] && grep -q "^v/0 $seg: the batch at offset 1 fails its CRC" <<<"$out" && ok \
    || bad "verify finds the flipped byte and names its batch and file" "rc=$rc $out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
