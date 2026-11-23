#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# --topics: a file of declared topics made at start, followed when it changes (grow, settings, delete), a bad file
# refused at start and kept out at runtime, and a restart that changes nothing -- read back with the stream's own
# `topics` and with Kafka's kafka-topics.sh and kafka-configs.sh.
#
# What each part would catch:
#   * a declared topic not made at start, or with other partitions or retention than the file says
#   * a change to the file not followed within a few seconds, or followed by shrinking a topic
#   * a topic dropped because its line went away (only `delete` lets it go)
#   * a bad line taking effect in part, or a bad file at start not refusing the start with its line number
#   * a restart that makes, grows or deletes anything when the file did not change
#   * the broker's own topics (__*, socketley.*) declarable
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

echo "=== Integration: a stream's --topics file ==="
daemon_isolate streamtopicsfile
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1850))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
KT="$KAFKA_HOME/bin/kafka-topics.sh"
KC="$KAFKA_HOME/bin/kafka-configs.sh"
have_kafka_tools() { [ -x "$KT" ] && command -v java >/dev/null 2>&1; }
# topic_line <name>: the stream's `topics` line of that topic, or nothing.
topic_line() { "$BIN" s topics 2>/dev/null | grep "^$1 "; }
# settings <name>: the topic's settings as `topic show` lists them, one key=value a line.
settings() { "$BIN" s topic show "$1" 2>/dev/null | sed -n 's/^  \([a-z.]*=.*\)/\1/p'; }
# until_line <name> <regex>: waits up to 5 s for the topic's line to match.
until_line() { for _ in $(seq 1 50); do topic_line "$1" | grep -qE "$2" && return 0; sleep 0.1; done; return 1; }

F=$T/stream.topics
cat > "$F" <<'EOF'
# the shop's topics
topic orders partitions=6 keep=1y
topic audit keep=forever compact
topic hooks inbox=hmac header=X-Hub-Signature-256 secret=s3cr3t-of-the-hook
EOF
"$BIN" create stream s -p "$P" --anonymous --topics "$F" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "a stream with --topics is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

until_line orders 'partitions=6 .*retention.ms=31536000000' && ok || bad "orders is made at start with 6 partitions and keep=1y" "$(topic_line orders)"
until_line audit 'retention.ms=-1' && settings audit | grep -qx 'cleanup.policy=compact' && ok \
    || bad "audit is made compacted and kept forever" "$(settings audit)"
settings hooks | grep -qx 'inbox=hmac' && settings hooks | grep -qx 'inbox.header=X-Hub-Signature-256' && ok \
    || bad "an inbox line's short keys become inbox.* settings" "$(settings hooks)"
if have_kafka_tools; then
    d=$("$KT" --bootstrap-server "127.0.0.1:$P" --describe --topic orders 2>/dev/null)
    grep -q 'PartitionCount: 6' <<<"$d" && grep -q 'retention.ms=31536000000' <<<"$d" && ok \
        || bad "kafka-topics --describe reads orders as declared" "$d"
else
    skip "kafka-topics reading the declared topics" "no Kafka tools at $KAFKA_HOME"
fi

# Grow and set: within a few seconds, without a restart.
id_before=$(topic_line orders | grep -o 'id=[^ ]*')
sed -i 's/^topic orders partitions=6 keep=1y$/topic orders partitions=8 keep=30d max.message.bytes=2000000/' "$F"
until_line orders 'partitions=8 .*retention.ms=2592000000' && ok || bad "a changed file grows orders and changes its retention" "$(topic_line orders)"
settings orders | grep -qx 'max.message.bytes=2000000' && ok || bad "and sets a Kafka key the file names" "$(settings orders)"
[ "$(topic_line orders | grep -o 'id=[^ ]*')" = "$id_before" ] && ok || bad "the topic is the same topic (its id kept)" "$id_before / $(topic_line orders)"

# Fewer partitions: left as it is, with a warning.
sed -i 's/partitions=8/partitions=2/' "$F"
for _ in $(seq 1 50); do grep -q 'orders has 8 partitions, more than the 2 declared' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep -q 'orders has 8 partitions, more than the 2 declared' "$SOCKETLEY_DLOG" && ok || bad "fewer declared partitions are warned of" "$(grep -i orders "$SOCKETLEY_DLOG" | tail -3)"
topic_line orders | grep -q 'partitions=8 ' && ok || bad "and the topic keeps its 8" "$(topic_line orders)"

# A line gone is not a topic gone; `delete` is.
sed -i '/^topic audit/d' "$F"
sleep 2
[ -n "$(topic_line audit)" ] && ok || bad "a topic whose line went away stays" "it is gone"
echo 'topic audit delete' >> "$F"
for _ in $(seq 1 50); do [ -z "$(topic_line audit)" ] && break; sleep 0.1; done
[ -z "$(topic_line audit)" ] && ok || bad "a delete line deletes the topic" "$(topic_line audit)"

# A bad file at runtime changes nothing, and says which line.
cp "$F" "$T/good.topics"
cat >> "$F" <<'EOF'
topic newer partitions=3
topic broken partitions=zero
EOF
for _ in $(seq 1 50); do grep -q 'line 6: partitions is a count' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
grep 'line 6: partitions is a count' "$SOCKETLEY_DLOG" | grep -q 'the topics stay as they are' && ok || bad "a bad line at runtime is logged with its number" "$(tail -3 "$SOCKETLEY_DLOG")"
sleep 1
[ -z "$(topic_line newer)" ] && ok || bad "and the file's good lines are not applied either" "$(topic_line newer)"
cp "$T/good.topics" "$F"

for bad_line in 'topic __consumer_offsets partitions=3' 'topic socketley.audit' 'topic x nosuch.key=1' 'topic y delete keep=1d' 'stream x'; do
    printf 'topic ok1\n%s\n' "$bad_line" > "$T/bad.topics"
    out=$("$BIN" create stream b -p $((P + 40)) --anonymous --topics "$T/bad.topics" --dir "$T/b" -s 2>&1); rc=$?
    st=$("$BIN" ls 2>/dev/null | awk '$1=="b" || $2=="b"' )
    if [ $rc != 0 ] || ! "$BIN" b topics >/dev/null 2>&1; then
        grep -q -- 'line 2' <<<"$out$(tail -5 "$SOCKETLEY_DLOG")" && ok || bad "a start with '$bad_line' is refused naming line 2" "$out $(tail -2 "$SOCKETLEY_DLOG")"
    else
        bad "a start with '$bad_line' is refused" "it started: $("$BIN" b topics 2>&1)"
    fi
    "$BIN" stop b >/dev/null 2>&1; "$BIN" remove b >/dev/null 2>&1; rm -rf "$T/b"
done
(cd "$T" && "$BIN" create stream rel -p $((P + 50)) --anonymous --topics relative.topics >/dev/null 2>&1)
grep -q "\"topics\": *\"$T/relative.topics\"" <<<"$("$BIN" show rel 2>&1)" && ok || bad "a relative --topics is kept as the absolute path it names" "$("$BIN" show rel | grep topics)"
"$BIN" remove rel >/dev/null 2>&1

# A restart with the file unchanged changes nothing.
before=$("$BIN" s topics 2>&1 | grep -v '^settled' | sed 's/ bytes=[0-9]*//')
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
sleep 1
after=$("$BIN" s topics 2>&1 | grep -v '^settled' | sed 's/ bytes=[0-9]*//')
[ "$before" = "$after" ] && ok || bad "a restart with the same file changes nothing" "$(diff <(echo "$before") <(echo "$after"))"
if have_kafka_tools; then
    d=$("$KC" --bootstrap-server "127.0.0.1:$P" --describe --entity-type topics --entity-name orders 2>/dev/null)
    grep -q 'retention.ms=2592000000' <<<"$d" && grep -q 'max.message.bytes=2000000' <<<"$d" && ok \
        || bad "kafka-configs reads the file's settings after the restart" "$d"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
