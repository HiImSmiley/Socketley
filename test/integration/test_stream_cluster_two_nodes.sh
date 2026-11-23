#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Two nodes, one controller voter (P2, `nodes promote`): a (the voter) and b (a learner), a topic on both with
# acks=all. a is killed; b, with no voter left, changes no topic. `nodes promote` on b is refused while a lives and
# while b's nodes file still names a the voter; with `voters b` in it and a gone it makes b the controller's only
# voter, b leads its partitions, takes records and topics, and keeps every record a acknowledged. a, started again
# with the same edited file, joins as a learner (its old controller state moved aside) and is back in the in-sync sets.
#
# What each part would catch:
#   * promote taken while the voter lives, or with a nodes file that a restart would undo
#   * a learner changing metadata with no voter
#   * b promoted but not leading, or leading without the records a acknowledged on both
#   * the old voter, back, founding a second controller of its own (two leaders) instead of following b
#   * the old voter's replicas never back in the in-sync sets
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: two nodes, the voter lost, the other promoted ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamtwonodes
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1690))
CA=$B; CB=$((B + 1)); NA=$((B + 2)); NB=$((B + 3))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
nodes_file() {   # self voter
    { echo "self $1"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\n' "$CA" "$NA" "$CB" "$NB"
      echo "voters $2"; echo "key cluster twonodestestsecrettwonodestest0123"; } > "$T/$1.nodes"
    chmod 600 "$T/$1.nodes"
}
nodes_file a a; nodes_file b a
"$BIN" create stream ta -p "$CA" --nodes "$T/a.nodes" --shards 1 --replicas 2 --anonymous --dir "$T/a" -s \
    >/dev/null 2>&1 && ok || bad "node a is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream tb -p "$CB" --nodes "$T/b.nodes" --shards 1 --replicas 2 --anonymous --dir "$T/b" -s \
    >/dev/null 2>&1 && ok || bad "node b is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 120); do "$BIN" tb nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" ta topic create t --partitions 2 >/dev/null 2>&1 && ok || bad "a topic of two partitions on two replicas" ""
under() { local n out=""; for n in "$@"; do out+=$("$BIN" "$n" partitions --under-replicated 2>/dev/null | grep -v '^TOPIC' | grep -P '^t\t'); done; printf '%s' "$out"; }
# Both partitions of t listed on the node, each with two in sync.
whole() { [ "$("$BIN" "$1" partitions 2>/dev/null | awk -F'\t' '$1=="t" && split($11, i, ",") == 2' | wc -l)" = 2 ]; }
insync() { local n; for n in "$@"; do whole "$n" || return 1; done; [ -z "$(under "$@")" ]; }
topics_of() { "$BIN" "$1" topics 2>/dev/null | awk '{print $1}'; }
for _ in $(seq 1 120); do insync ta tb && break; sleep 0.5; done
insync ta tb && ok || bad "the topic comes in sync on both" "$("$BIN" ta partitions 2>&1 | grep -P '^t\t')"

# 200 records with acks=all on each partition, through either node; every acknowledged one noted.
produce() {   # bootstrap-port... -> number acknowledged, appended to $T/acked
    timeout 60 python3 - "$HERE" "$T/acked" "$1" "$@" <<'PY'
import sys, time; sys.path.insert(0, sys.argv[1])
import lib_kafka as k
out, tag, ports = open(sys.argv[2], "a"), sys.argv[3], [int(p) for p in sys.argv[4:]]
def leader_conn(part):
    for _ in range(60):
        for p in ports:
            try:
                brokers, topics = k.metadata(k.Conn(p, timeout=5), ["t"])
                for pi, pe, leader in topics.get("t", (1, []))[1]:
                    if pi == part and pe == 0:
                        for bid, host, port in brokers:
                            if bid == leader:
                                return k.Conn(port, timeout=5)
            except Exception:
                pass
        time.sleep(0.5)
    return None
n = 0
for part in (0, 1):
    c = leader_conn(part)
    for i in range(0, 200, 20):
        vals = [b"%s-p%d-%d" % (tag.encode(), part, i + j) for j in range(20)]
        # As a client does: a retriable answer (or a lost connection) asked again of the leader as it is now, for
        # up to 30 s. An answer lost after its append may write a batch twice; only answered offsets are noted.
        deadline, e = time.time() + 30, -1
        while time.time() < deadline:
            try:
                _, e, base = k.produce(c, "t", part, k.batch([(None, v, []) for v in vals]), acks=-1)
            except Exception as x:
                e = -1
            if e == 0 or e not in (-1, 3, 5, 6, 7, 19, 20):
                break
            time.sleep(0.5)
            c = leader_conn(part)
        if e == 0:
            for j, v in enumerate(vals):
                out.write("%d %d %s\n" % (part, base + j, v.decode()))
            n += 20
        else:
            print("produce p%d at %d: error %d" % (part, i, e), file=sys.stderr)
out.flush()
print(n)
PY
}
n1=$(produce "$CA" "$CB")
[ "$n1" = 400 ] && ok || bad "400 records acknowledged with acks=all while both live" "${n1:-none}"

# Promote refused while a lives: first with the file unedited, then with it edited.
out=$("$BIN" tb nodes promote 2>&1)
grep -q "must name this node the only voter" <<<"$out" && ok || bad "promote refused with the file still naming a" "$out"
nodes_file b b
out=$("$BIN" tb nodes promote 2>&1)
grep -q "leads the controller" <<<"$out" && ok || bad "promote refused while a leads the controller" "$out"
"$BIN" tb nodes 2>/dev/null | grep -qE '^a\b.*controller' && ok || bad "a still leads the controller after the refusals" "$("$BIN" tb nodes 2>&1)"

# a killed and kept down.
pids=$("$BIN" stats ta 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' ')
for p in $pids; do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
"$BIN" stop ta >/dev/null 2>&1
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ":$CA " || break; sleep 0.25; done
! ss -ltn 2>/dev/null | grep -q ":$CA " && ok || bad "a is gone" "its port still listens"

# With no voter, b changes no topic.
t0=$(date +%s)
out=$(timeout 30 "$BIN" tb topic create nope --partitions 1 2>&1)
[ $(( $(date +%s) - t0 )) -le 5 ] && ok || bad "a topic asked of b with its controller gone is refused at once" "$out"
! topics_of tb | grep -qx nope && ok || bad "b, a learner with no voter, makes no topic" "$out"

out=$("$BIN" tb nodes promote 2>&1)
rc=$?
[ "$rc" = 0 ] && ! grep -qi "error\|refus\|must\|leads the" <<<"$out" && ok || bad "promote on b with a gone and voters b" "$out"
for _ in $(seq 1 120); do "$BIN" tb nodes 2>/dev/null | grep -qE '^b\b.*controller' && break; sleep 0.25; done
"$BIN" tb nodes 2>/dev/null | grep -qE '^b\b.*controller' && ok || bad "b leads the controller" "$("$BIN" tb nodes 2>&1)"
for _ in $(seq 1 120); do [ "$("$BIN" tb partitions 2>/dev/null | awk -F'\t' '$1=="t" && $8=="leader"' | wc -l)" = 2 ] && break; sleep 0.5; done
[ "$("$BIN" tb partitions 2>/dev/null | awk -F'\t' '$1=="t" && $8=="leader"' | wc -l)" = 2 ] && ok \
    || bad "b leads both partitions of t" "$("$BIN" tb partitions 2>&1 | head -4)"
"$BIN" tb topic create made-on-b --partitions 1 >/dev/null 2>&1
for _ in $(seq 1 40); do topics_of tb | grep -qx made-on-b && break; sleep 0.25; done
topics_of tb | grep -qx made-on-b && ok || bad "b makes a topic as the controller" "$("$BIN" tb topics 2>&1)"
n2=$(produce "$CB")
[ -n "$n2" ] && [ "$n2" -gt 0 ] && ok || bad "b takes records with a gone" "${n2:-none}"

# Every acknowledged record is on b, at its offset.
check_acked() {   # port of the leader
    timeout 60 python3 - "$HERE" "$T/acked" "$1" <<'PY'
import sys; sys.path.insert(0, sys.argv[1])
import lib_kafka as k
want = {}
for line in open(sys.argv[2]):
    p, off, v = line.split()
    want[(int(p), int(off))] = v.encode()
c = k.Conn(int(sys.argv[3]), timeout=5)
have = {}
for p in (0, 1):
    off = 0
    while True:
        err, part = k.fetch(c, "t", p, off)
        if err or part[1] != 0:
            break
        batches = k.read_batches(part[4])
        if not batches:
            break
        for base, last, recs in batches:
            for off_r, key, value, headers in recs:
                have[(p, off_r)] = value
        off = batches[-1][1] + 1
missing = [kv for kv in want if have.get(kv) != want[kv]]
print("%d %d" % (len(want), len(missing)))
PY
}
read -r nw nm <<<"$(check_acked "$CB")"
[ "${nm:-x}" = 0 ] && [ "${nw:-0}" -ge 400 ] && ok || bad "every record acknowledged is on b at its offset" "acked ${nw:-?}, missing ${nm:-?}"

# a back with the edited file: a learner following b, its old controller state aside, in sync again.
nodes_file a b
"$BIN" start ta >/dev/null 2>&1
for _ in $(seq 1 120); do insync ta tb && "$BIN" ta nodes 2>/dev/null | grep -qE '^b\b.*controller' && break; sleep 0.5; done
insync ta tb && ok || bad "a back in both partitions' in-sync sets" "$(under ta tb)"
"$BIN" ta nodes 2>/dev/null | grep -qE '^b\b.*controller' && ! "$BIN" ta nodes 2>/dev/null | grep -qE '^a\b.*controller' && ok \
    || bad "a follows b's controller, no second one" "$("$BIN" ta nodes 2>&1)"
# <state>/stream/ta/meta/controller.before-demote-<t>, under this daemon's own state directory.
find "$T" -path '*/ta/meta/controller.before-demote-*' -maxdepth 9 2>/dev/null | grep -q . && ok \
    || bad "a's old controller state moved aside" "$(find "$T" -path '*/ta/meta/*' -maxdepth 9 2>/dev/null | head -5)"
topics_of ta | grep -qx made-on-b && ok || bad "a learns the topic made while it was gone" "$("$BIN" ta topics 2>&1)"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
