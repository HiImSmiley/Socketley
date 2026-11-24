#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A Streams group's topology names internal topics with settings of their own, and the stream makes the ones that are
# missing (KIP-1071). Those settings are a client's, so they are judged as a client's CreateTopics is (R13-S13): the
# settings that name an address, a file or a secret of the operator's (source, source.key, inbox.*, mirror.*) are
# refused, and no topic is made with them; a topology with Kafka's own settings (cleanup.policy) is taken and its
# changelog made with them. StreamsGroupHeartbeat v0 spoken raw, so the topology says exactly what a client could.
#
# What it would catch:
#   * a member making a topic that follows an address it names (source=...) with a key read from a file it names
#     (source.key=...): the stream dialling out with any file of the daemon's as the bearer
#   * an inbox secret or a mirror set by a client through a topology, where CreateTopics refuses them
#   * a topology's ordinary settings not applied to the topic made for it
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

echo "=== Integration: a Streams topology's internal topics, made with a client's settings only ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamtopology
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1790))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" s topic create words --partitions 2 >/dev/null 2>&1
printf 'a file of the operator'"'"'s\n' > "$T/secret-file"

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$T" 2>&1 <<'PY'
import sys, time, uuid
port, T = int(sys.argv[1]), sys.argv[3]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
c = k.Conn(port)
def heartbeat(group, changelog, configs):
    """A first StreamsGroupHeartbeat v0 whose topology has one subtopology reading `words`, with a changelog topic of
    the given settings. Answers (error code, message)."""
    w = k.W(True)
    w.string(group).string(str(uuid.uuid4())).i32(0).i32(0).string(None).string(None).i32(30000)
    w.i8(1)                                  # Topology, present
    w.i32(1)                                 #   Epoch
    w.count(1)                               #   Subtopologies
    w.string("0")                            #     SubtopologyId
    w.count(1); w.string("words")            #     SourceTopics
    w.count(0)                               #     SourceTopicRegex
    w.count(1)                               #     StateChangelogTopics: one TopicInfo
    w.string(changelog).i32(2).i16(1)
    w.count(len(configs))
    for key, value in configs:
        w.string(key).string(value).tags()
    w.tags()
    w.count(0)                               #     RepartitionSinkTopics
    w.count(0)                               #     RepartitionSourceTopics
    w.count(0)                               #     CopartitionGroups
    w.tags()                                 #   the subtopology's tags
    w.tags()                                 # the topology's tags
    w.count(-1); w.count(-1); w.count(-1)    # ActiveTasks, StandbyTasks, WarmupTasks: null
    w.string(str(uuid.uuid4()))              # ProcessId
    w.i8(-1)                                 # UserEndpoint: null
    w.count(-1); w.count(-1); w.count(-1)    # ClientTags, TaskOffsets, TaskEndOffsets: null
    w.i8(0)                                  # ShutdownApplication
    w.tags()
    r = c.call(88, 0, w.b, flexible=True)
    r.i32()
    return r.i16(), r.string()
# Kafka's own settings: taken, the changelog made with them.
e, msg = heartbeat("plain", "plain-store-changelog", [("cleanup.policy", "compact")])
check("a topology whose changelog says cleanup.policy=compact is taken", e == 0, (e, msg))
_, topics = k.metadata(c, None, 1)
made = False
for _ in range(40):
    _, topics = k.metadata(c, None, 1)
    if "plain-store-changelog" in topics:
        made = True
        break
    time.sleep(0.25)
check("and its changelog is made", made, sorted(topics))
# The operator's settings: refused, nothing made.
cases = [
    ("a source with a key read from a file", "cdc-store-changelog",
     [("source", "https://198.51.100.7/c/orders"), ("source.collection", "orders"), ("source.key", T + "/secret-file")]),
    ("an inbox with its secret", "inbox-store-changelog", [("inbox", "standard"), ("inbox.secret", "whsec_AAAA")]),
    ("a mirror of another cluster", "mirror-store-changelog", [("mirror", "198.51.100.7:9092/words")]),
]
for what, name, configs in cases:
    e, msg = heartbeat("bad-" + name, name, configs)
    check("a topology naming %s for its changelog is refused" % what, e != 0, (e, msg))
time.sleep(1.5)
_, topics = k.metadata(c, None, 1)
for what, name, configs in cases:
    check("and no topic %s is made" % name, name not in topics, sorted(topics))
print("end")
PY
)

# What the stream itself says of the topic made, and that none of the refused ones holds an operator's setting.
show=$("$BIN" s topic show plain-store-changelog 2>&1)
grep 'cleanup.policy' <<<"$show" | grep -q compact && ok \
    || bad "the changelog made keeps cleanup.policy=compact" "$show"
for t in cdc-store-changelog inbox-store-changelog mirror-store-changelog; do
    out=$("$BIN" s topic show "$t" 2>&1)
    # Not made at all is as good; the answer that says so names the topic, which is no setting.
    grep -q "no topic named $t" <<<"$out" && { ok; continue; }
    grep -qE 'source|inbox|mirror' <<<"$out" && bad "no topic $t with an operator's setting" "$out" || ok
done

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
