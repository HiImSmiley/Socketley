#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# ApiVersions from a stream and from a real Kafka 4.4 broker, compared API by API (§13 P1): every API Kafka's broker
# offers on its client port the stream offers, with the same version range. Where the stream is meant to differ the
# API is named below with its reason (MEANT); where it is known to lag Kafka's newest version, the stream's newest is
# pinned (KNOWN, a follow-up of stream_P80), reported, not failed. Any other difference is a FAIL naming the API and
# both ranges: a range wider than Kafka's, a KNOWN one that moved, a new gap.
#
# What it would catch:
#   * an API a client of Kafka 4.4 may use that the stream does not offer (the client fails or falls back)
#   * a version range narrower than Kafka's (a client pinned to Kafka's newest version is refused) or wider (a version
#     offered that the stream does not decode as Kafka does)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_kafka.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: ApiVersions against Kafka 4.4's ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamapiversions
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1805))
PK=$((SL_PORT_BASE + 1808))
trap 'kafka_stop; daemon_stop' EXIT
daemon_start "$BIN"
kafka_start "$PK" || { echo "  SKIP: the Kafka broker did not start (KAFKA_HOME, java)"; exit 0; }
"$BIN" create stream s -p "$P" --anonymous --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
# The APIs' names as Kafka's own tool gives them, for those the stream's table does not know.
timeout 90 "$KAFKA_HOME/bin/kafka-broker-api-versions.sh" --bootstrap-server "127.0.0.1:$PK" > "$T/kafka-apis.txt" 2>/dev/null

tally_to_end < <(timeout 60 python3 -u - "$P" "$PK" "$HERE" "$T/kafka-apis.txt" 2>&1 <<'PY'
import sys
p, pk = int(sys.argv[1]), int(sys.argv[2]); sys.path.insert(0, sys.argv[3])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:900]))
# v3 with a client software name Kafka's broker takes (KIP-511: letters, digits, '-' and '.'), which lib_kafka's
# "lib_kafka" is not: Kafka answers that INVALID_REQUEST.
def api_versions(c):
    w = k.W(True)
    w.string("socketley-test").string("1.0").tags()
    r = c.call(18, 3, w.b, flexible=True, response_header_flexible=False)
    r.flex = True
    err = r.i16()
    keys = r.array(lambda: (r.i16(), r.i16(), r.i16(), r.tags())[:3])
    return err, {key: (lo, hi) for key, lo, hi in keys}
es, s = api_versions(k.Conn(p))
ek, kk = api_versions(k.Conn(pk))
check("both answer ApiVersions v3", es == 0 and ek == 0, (es, ek))
names = {}
try:
    import re, os
    hdr = open(os.path.join(sys.argv[3], "../../socketley/runtime/stream/kafka/kafka_messages.h")).read()
    for key, name in re.findall(r'\{(\d+), "(\w+)", -?\d+, -?\d+, -?\d+\}', hdr):
        names[int(key)] = name
except OSError:
    pass
try:
    for name, key in re.findall(r"(\w+)\((\d+)\):", open(sys.argv[4]).read()):
        names.setdefault(int(key), name)
except OSError:
    pass
def n(key):
    return "%s(%d)" % (names.get(key, "?"), key)
# Where the stream is meant to differ from Kafka's broker, and why.
MEANT = {
    64: "UnregisterBroker: the stream's nodes are changed by `nodes remove` and --nodes, not through the Kafka API",
    80: "AddRaftVoter: the voters likewise, by `nodes` and --nodes",
    81: "RemoveRaftVoter: likewise",
    83: "InitializeShareGroupState: between a share partition's leader and the share coordinator, internal here",
    84: "ReadShareGroupState: likewise",
    85: "WriteShareGroupState: likewise",
    86: "DeleteShareGroupState: likewise",
    87: "ReadShareGroupStateSummary: likewise",
    94: "UnregisterController: controller-only, the stream's voters are its nodes",
}
# APIs Kafka 4.4's broker offers that the stream does not yet: reported, not failed (a follow-up of stream_P80).
KNOWN_MISSING = {
    93: "StreamsGroupTopologyDescriptionUpdate (KIP-1071's follow-up, sent by Kafka Streams clients)",
}
# Produce's v0-2 are the old message formats (magic 0 and 1), refused on purpose: only the minimum differs.
MEANT_MIN = {0: 3}
# Known to lag Kafka 4.4's newest version: the stream's newest, pinned. A client negotiates down to it; each newer
# version is semantics of its own, a follow-up of stream_P80, not a codec's change alone.
KNOWN = {0: 12, 1: 12, 2: 9, 3: 12, 8: 9, 9: 9, 10: 4, 15: 5, 18: 4, 22: 4, 24: 3, 28: 5, 35: 4, 42: 2, 60: 1}
missing = sorted(key for key in kk if key not in s and key not in MEANT and key not in KNOWN_MISSING)
print("# known missing (KNOWN_MISSING): " + ", ".join("%s %s" % (n(key), kk[key]) for key in sorted(KNOWN_MISSING) if key in kk and key not in s))
came = sorted(key for key in KNOWN_MISSING if key in s)
check("each KNOWN_MISSING API still missing (else it comes out of the list)", not came, ", ".join(n(key) for key in came))
check("every API Kafka's broker offers, the stream offers", not missing,
      ", ".join("%s %s" % (n(key), kk[key]) for key in missing))
def low_ok(key):
    return s[key][0] <= kk[key][0] or MEANT_MIN.get(key) == s[key][0]
def high_ok(key):
    return s[key][1] >= kk[key][1] or KNOWN.get(key) == s[key][1]
narrower = sorted(key for key in kk if key in s and key not in MEANT and not (low_ok(key) and high_ok(key)))
check("none in a narrower range than Kafka's", not narrower,
      ", ".join("%s stream %s Kafka %s" % (n(key), s[key], kk[key]) for key in narrower))
wider = sorted(key for key in kk if key in s and key not in MEANT and (s[key][0] < kk[key][0] or s[key][1] > kk[key][1]))
check("none in a wider range than Kafka's", not wider,
      ", ".join("%s stream %s Kafka %s" % (n(key), s[key], kk[key]) for key in wider))
print("# known to lag Kafka's newest version (KNOWN): " + ", ".join("%s stream %s Kafka %s" % (n(key), s[key], kk[key])
      for key in sorted(KNOWN) if key in s and key in kk and s[key][1] < kk[key][1]))
stale = sorted(key for key in KNOWN if key in s and key in kk and s[key][1] >= kk[key][1])
check("each KNOWN lag still a lag (else it comes out of KNOWN)", not stale, ", ".join(n(key) for key in stale))
extra = sorted(key for key in s if key not in kk and key not in MEANT)
print("# offered by the stream alone (Kafka's broker offers them on its controller, or the stream implements more): " +
      ", ".join("%s %s" % (n(key), s[key]) for key in extra))
print("end")
PY
)

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
