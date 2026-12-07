#!/usr/bin/env bash
# suite: isolated -- its own daemons, sockets, state directories and port window, so it runs beside the others
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
# test_raft proves the core in a simulation where messages are function calls
# and the disk is a vector.  This file proves the host: real daemons, a real
# TCP transport, a real WAL fsynced through io_uring, real kill -9.  Raft mode
# is opt-in (`socketley daemon --raft-listen ...`) and experimental; nothing
# here touches a daemon started without it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#  refusals        a --raft-* command line that runs in cleartext without
#                  --raft-insecure, founds and joins at once, advertises a
#                  wildcard, or starts with no state and no --raft-init/--join
#  three nodes     a joiner that never becomes a member, a learner never
#                  promoted, two nodes that disagree about the leader, a
#                  cluster whose commit index never converges
#  learner first   a joiner added straight as a voter, skipping the learner
#                  stage that lets it catch up without counting in a quorum
#  kill -9 leader  no new leader within the bound (elections, check-quorum,
#                  elapsed-time ticks), or the dead leader's id still named
#  restart         a WAL that recovers nothing (the log is empty after a
#                  restart), a node id that changes across restarts, a
#                  restarted node that cannot rejoin as a follower
#  snapshot join   compaction every 4 entries, so the fourth node can only
#                  catch up through InstallSnapshot, and its membership book
#                  arrives in the snapshot
#  graceful stop   a SIGTERM'd leader that does not hand over (the successor
#                  would then have waited out an election timeout and run a
#                  pre-vote, which TimeoutNow skips)
#  mutual TLS      a cluster that does not form over mTLS, a node whose
#                  certificate names someone else admitted, a certificate
#                  from another CA admitted
#
# Not covered here: network partitions.  They need netns or iptables, which
# need root; test/docker is where they belong (design note, M2).  Disk fault
# injection is not covered either.
set -euo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_raft.sh"

PASS=0; FAIL=0; TOTAL=0
T=$(mktemp -d /tmp/socketley-raft-XXXXXX)
daemon_watch "$T"   # its processes go with it if it is killed
PB=$((SL_PORT_BASE + 1700))
NODES=()

echo "=== Integration: Raft between daemons (experimental, opt-in) ==="

ok()   { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad()  { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL: $*"; }
check() { if eval "$1"; then ok; else bad "$2"; fi; }

cleanup() {
    set +e
    local n
    for n in "${NODES[@]}"; do
        kill -9 "$(cat "$T/$n.pid" 2>/dev/null)" 2>/dev/null
        daemon_sweep "$(sock "$n")"
    done
    if [ -n "${SOCKETLEY_KEEP_TMPD:-}" ]; then echo "  kept: $T" >&2; else rm -rf "$T"; fi
}
trap cleanup EXIT

# ─── refusals ───────────────────────────────────────────────────────────────
refuse() {
    local want=$1 needle=$2; shift 2
    local out rc=0
    mkdir -p "$T/refuse/home"
    out=$(HOME="$T/refuse/home" SOCKETLEY_SOCKET="$T/refuse.sock" timeout 10 "$BIN" daemon "$@" 2>&1) || rc=$?
    daemon_sweep "$T/refuse.sock"
    if [ "$rc" = "$want" ] && grep -q -- "$needle" <<<"$out"; then ok
    else bad "daemon $* exited $rc (wanted $want) saying: $out"; fi
}
refuse 1 "mutual TLS"      --raft-listen 127.0.0.1:$PB --raft-init
refuse 1 "give one of"     --raft-listen 127.0.0.1:$PB --raft-init --raft-join 127.0.0.1:$((PB+1)) --raft-insecure
refuse 1 "wildcard"        --raft-listen 0.0.0.0:$PB --raft-init --raft-insecure
refuse 1 "need --raft-listen" --raft-init
refuse 1 "numeric"         --raft-listen localhost:$PB --raft-init --raft-insecure
refuse 2 "no Raft state"   --raft-listen 127.0.0.1:$PB --raft-insecure

# ─── three nodes form a cluster, each joiner a learner first ───────────────
node_start a --raft-listen 127.0.0.1:$PB --raft-init --raft-insecure --raft-name a
node_start b --raft-listen 127.0.0.1:$((PB+1)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b
node_start c --raft-listen 127.0.0.1:$((PB+2)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name c

formed() { [ "$(voters a)" = 3 ] && [ "$(voters b)" = 3 ] && [ "$(voters c)" = 3 ] \
           && [ -n "$(leader a)" ] && [ "$(leader a)" = "$(leader b)" ] && [ "$(leader b)" = "$(leader c)" ]; }
check 'wait_for 20 formed' "three daemons did not agree on three voters and one leader within 20 s"

L=$(leader_of a b c || true)
check '[ -n "$L" ]' "no node reports itself leader"
leaders=0
for n in a b c; do [ "$(role "$n")" = leader ] && leaders=$((leaders+1)); done
check '[ "$leaders" = 1 ]' "$leaders nodes report themselves leader"
check 'grep -q "adding .*(b) as a learner" "$T/a.log" && grep -q "adding .*(c) as a learner" "$T/a.log"' \
      "the founder did not add the joiners as learners"
check 'grep -qE "membership at [0-9]+: voters [0-9a-f]+\(a\); learners" "$T/a.log"' \
      "no committed membership ever held a learner"
check 'grep -q "promoting .*(b) to voter" "$T/a.log" && grep -q "promoting .*(c) to voter" "$T/a.log"' \
      "a learner was never promoted"
# Said once, by the second's check, as what b is then: a learner if its promotion is still to come.
check 'wait_for 15 "grep -qE \"joined the cluster as a (voter|learner)\" $T/b.log"' "b never said it had joined"
# And a joiner says it was made a voter, as the leader says it made it one.
check 'wait_for 15 "grep -q \"promoted to voter at [0-9]*, as .*(b)\" $T/b.log && grep -q \"promoted to voter at [0-9]*, as .*(c)\" $T/c.log"' \
      "a joiner never logged its own promotion to voter"
converged() { local x; x=$(field a commit); [ -n "$x" ] && [ "$x" = "$(field b commit)" ] && [ "$x" = "$(field c commit)" ]; }
check 'wait_for 20 converged' "the three commit indexes did not converge"
check '[ "$(HOME=$T/a/home SOCKETLEY_SOCKET=$(sock a) "$BIN" cluster raft-status >/dev/null 2>&1; echo $?)" = 0 ]' \
      "raft-status did not exit 0 on a healthy cluster"
check 'status a | grep -q "cleartext (--raft-insecure)"' "status does not say the transport is cleartext"

# ─── two nodes cannot share a name, because {node} would name both alike ────
# The label is what is compared and test_cluster_state covers that; this is a name that is simply taken.
node_start dup --raft-listen 127.0.0.1:$((PB+7)) --raft-join 127.0.0.1:$PB --raft-insecure --raft-name b
refused() { [ "$(role dup)" = stopped ] && status dup | grep -q "^error: .*already node .* at 127.0.0.1:$((PB+1))"; }
check 'wait_for 15 refused' "a node joining under the name of an existing member was not refused with a message naming it"
check 'grep -q "already node .* at 127.0.0.1:$((PB+1))" "$T/dup.log"' "the refusal is not in the joiner's log"
check 'grep -q "refused .* (b): --raft-name b is already node" "$T/a.log"' "the leader did not log the refusal"
check '[ "$(voters a)" = 3 ]' "the refused node changed the membership"
kill -9 "$(cat "$T/dup.pid")" 2>/dev/null || true; daemon_sweep "$(sock dup)"

# ─── {node} is a node's own name before the log holds its record ────────────
# A spec's flags are dry-run with the node's own name, and a founder's record is in the log only once it has been elected: `-p 5{node}` is a
# port for a node named 8 and nonsense for its hex id, so the dry run in that first second says "invalid port number" if the name is not known.
# The CLI sends a create refused for want of a leader again until the founder is elected: the first one's dry run had
# passed, or it would have said "invalid port" at once.
node_start 8 --raft-listen 127.0.0.1:$((PB + 21)) --raft-init --raft-insecure --raft-name 8
check '[ "$(role 8)" != leader ]' "the founder was already the leader, so this checks nothing about the first second"
out=$(as 8 cluster create server own -p "5{node}" --replicas 1 2>&1) && rc=0 || rc=$?
check '! grep -q "invalid port" <<<"$out"' "a founder named 8 before its record is in the log refused -p 5{node}: exit $rc, said: $out"
check '[ "$rc" = 0 ] && [ -z "$out" ]' "the create sent again for want of a leader did not go through once the founder was elected: exit $rc, said: $out"
kill -9 "$(cat "$T/8.pid")" 2>/dev/null || true; daemon_sweep "$(sock 8)"

# ─── a declaration passed on to a leader that loses its place is sent again ──
# A follower passes `cluster undrain` to the leader it knows; frozen the moment after, that leader holds it unsent while
# the other two elect, so only a copy the CLI sends again lands, and it must while the old leader is still frozen.
F1=""; F2=""
for n in a b c; do [ "$n" != "$L" ] && { [ -z "$F1" ] && F1=$n || F2=$n; }; done
drained_on() { as "$1" cluster nodes 2>/dev/null | grep -qiE "^$2 .*drain"; }
check 'as "$F1" cluster drain "$F2" >/dev/null 2>&1 && wait_for 10 "drained_on $F1 $F2"' "$F2 was not drained"
kill -STOP "$(cat "$T/$L.pid")"
t0=$(mono_ns)
out=$(as "$F1" cluster undrain "$F2" 2>&1) && rc=0 || rc=$?
check '[ "$rc" = 0 ] && ! drained_on "$F1" "$F2"' \
      "an undrain from $F1 passed to the frozen leader $L: exit $rc after $(ms_since "$t0") ms, said: $out; $(as "$F1" cluster nodes 2>&1 | grep -iE "^$F2 ")"
kill -CONT "$(cat "$T/$L.pid")"
check 'wait_for 20 formed' "the three did not agree on one leader again after $L was let go"
L=$(leader_of a b c || true)

# ─── kill -9 the leader: a new one within the bound ────────────────────────
old_id=$(myid "$L")
old_term=$(field "$L" term)
survivors=()
for n in a b c; do [ "$n" != "$L" ] && survivors+=("$n"); done
kill -9 "$(cat "$T/$L.pid")"
wait "$(cat "$T/$L.pid")" 2>/dev/null || true
t0=$(mono_ns)
new_leader() { local n; n=$(leader_of "${survivors[@]}") || return 1; [ "$(myid "$n")" != "$old_id" ]; }
if wait_for 10 new_leader; then
    ms=$(( ($(mono_ns) - t0) / 1000000 ))
    ok
    echo "  new leader $(leader_of "${survivors[@]}") elected ${ms} ms after kill -9 of $L"
else
    bad "no new leader among ${survivors[*]} within 10 s of kill -9 of the leader $L"
fi
L2=$(leader_of "${survivors[@]}" || true)
check '[ -n "$L2" ] && [ "$(field "$L2" term)" -gt "$old_term" ]' "the new leader's term is not above $old_term"
# Heard within one election timeout: a follower whose WAL fsync is still out sends nothing, so it is waited for.
check '[ -n "$L2" ] && wait_for 10 "saw \"^quorum: *reachable \\(2 of 3\" status $L2"' "the survivors do not report a reachable quorum"

# ─── restart it: same id, log recovered, a follower of the new leader ──────
case $L in a) port=$PB;; b) port=$((PB+1));; c) port=$((PB+2));; esac
node_start "$L" --raft-listen 127.0.0.1:$port --raft-insecure --raft-name "$L"
recovered=$(grep -oE 'snapshot [0-9]+ and [0-9]+ entries recovered' "$T/$L.log" | tail -1 || true)
snap_at=$(awk '{print $2}' <<<"$recovered"); entries=$(awk '{print $4}' <<<"$recovered")
check '[ -n "$recovered" ] && [ $((snap_at + entries)) -gt 0 ]' "the restarted node recovered nothing from its WAL ($recovered)"
check '[ "$(myid "$L")" = "$old_id" ]' "the restarted node has a different id"
rejoined() { [ "$(role "$L")" = follower ] && [ "$(leader "$L")" = "$(myid "$L2")" ]; }
check 'wait_for 20 rejoined' "the restarted node did not follow the new leader within 20 s"
check 'wait_for 20 "[ \"\$(field $L commit)\" = \"\$(field $L2 commit)\" ]"' "the restarted node's commit did not catch up"

# ─── a fourth node joins through a snapshot and is promoted ────────────────
node_start d --raft-listen 127.0.0.1:$((PB+3)) --raft-join 127.0.0.1:$((PB+1)) --raft-insecure --raft-name d
four() { [ "$(voters "$L2")" = 4 ] && [ "$(voters d)" = 4 ] && [ "$(role d)" = follower ]; }
check 'wait_for 20 four' "the fourth node did not become a voter within 20 s"
check 'grep -q "installed a snapshot at" "$T/d.log"' "the fourth node caught up without a snapshot though the leader compacts every 4 entries"
# Asked of every node's log: an election since $L2 took the lead may have put the join in another's hands.
check 'cat "$T"/[abc].log | grep -q "adding .*(d) as a learner" && cat "$T"/[abc].log | grep -q "promoting .*(d) to voter"' \
      "d was not added as a learner and then promoted"
check 'wait_for 15 "grep -q \"promoted to voter at [0-9]*, as .*(d)\" $T/d.log"' "d, which joined through a snapshot, never logged its promotion"
check 'status d | grep -q "voters:.*(a).*" && status d | grep -q "(b)" && status d | grep -q "(c)"' \
      "d's membership book, which arrives in the snapshot, lacks a member's name"

# ─── graceful stop: the leader hands over ───────────────────────────────────
# The leader now, which an election under load may have made another than $L2.
check 'wait_for 15 "L2=\$(leader_of a b c d)"' "no leader among a b c d before the graceful stop"
term_before=$(field "$L2" term)
rest=()
for n in a b c d; do [ "$n" != "$L2" ] && rest+=("$n"); done
kill -TERM "$(cat "$T/$L2.pid")"
wait "$(cat "$T/$L2.pid")" 2>/dev/null || true
check 'grep -q "leadership handed over to" "$T/$L2.log"' "the stopping leader did not hand over"
L3=""
check 'wait_for 15 "L3=\$(leader_of ${rest[*]})"' "no leader among ${rest[*]} after the handover"
check '[ -n "$L3" ] && [ "$(field "$L3" term)" = $((term_before + 1)) ]' \
      "the successor's term is not exactly one above the old leader's"
# TimeoutNow skips pre-vote, so a successor that went through one was elected by timeout, not handed the lead.
check '[ -n "$L3" ] && ! grep -q "term $term_before: this node is pre-candidate" "$T/$L3.log"' \
      "the successor ran a pre-vote: it was elected after a timeout rather than handed leadership"

# ─── mutual TLS ─────────────────────────────────────────────────────────────
for n in "${NODES[@]}"; do kill -9 "$(cat "$T/$n.pid")" 2>/dev/null || true; daemon_sweep "$(sock "$n")"; done

if ! command -v openssl >/dev/null 2>&1; then
    echo "  SKIP: mutual TLS (no openssl CLI to make certificates)"
else
    C="$T/certs"; mkdir -p "$C"
    mkcert() {  # name ca-prefix
        openssl req -newkey rsa:2048 -nodes -keyout "$C/$1-key.pem" -out "$C/$1.csr" -subj "/CN=$1" >/dev/null 2>&1
        printf 'subjectAltName=DNS:%s,IP:127.0.0.1\n' "$1" >"$C/$1.ext"
        openssl x509 -req -in "$C/$1.csr" -days 2 -CA "$C/$2.pem" -CAkey "$C/$2-key.pem" -CAcreateserial \
            -extfile "$C/$1.ext" -out "$C/$1.pem" >/dev/null 2>&1
    }
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$C/ca-key.pem" -out "$C/ca.pem" \
        -subj "/CN=socketley-raft-test-ca" >/dev/null 2>&1 || true
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$C/rogue-key.pem" -out "$C/rogue.pem" \
        -subj "/CN=someone-else" >/dev/null 2>&1 || true
    for n in t1 t2 t3; do mkcert "$n" ca || true; done
    mkcert t9 rogue || true
    if [ ! -s "$C/t3.pem" ] || [ ! -s "$C/t9.pem" ]; then
        echo "  SKIP: mutual TLS (openssl could not make the certificates)"
    else
        tls() { echo --raft-cert "$C/$1.pem" --raft-key "$C/$1-key.pem" --raft-ca "$C/ca.pem" --raft-name "$1"; }
        # shellcheck disable=SC2046
        node_start t1 --raft-listen 127.0.0.1:$((PB+10)) --raft-init $(tls t1)
        # shellcheck disable=SC2046
        node_start t2 --raft-listen 127.0.0.1:$((PB+11)) --raft-join 127.0.0.1:$((PB+10)) $(tls t2)
        # shellcheck disable=SC2046
        node_start t3 --raft-listen 127.0.0.1:$((PB+12)) --raft-join 127.0.0.1:$((PB+10)) $(tls t3)
        tformed() { [ "$(voters t1)" = 3 ] && [ "$(voters t3)" = 3 ] && [ -n "$(leader t2)" ]; }
        check 'wait_for 20 tformed' "three daemons did not form a cluster over mutual TLS within 20 s"
        check 'status t2 | grep -q "mutual TLS"' "status does not say the transport is mutual TLS"

        # A CA-signed certificate for t2, presented by a node calling itself t4.
        node_start t4 --raft-listen 127.0.0.1:$((PB+13)) --raft-join 127.0.0.1:$((PB+10)) \
            --raft-cert "$C/t2.pem" --raft-key "$C/t2-key.pem" --raft-ca "$C/ca.pem" --raft-name t4
        # A certificate from another CA.
        node_start t9 --raft-listen 127.0.0.1:$((PB+14)) --raft-join 127.0.0.1:$((PB+10)) \
            --raft-cert "$C/t9.pem" --raft-key "$C/t9-key.pem" --raft-ca "$C/ca.pem" --raft-name t9
        sleep 4
        check '[ "$(voters t1)" = 3 ] && ! status t1 | grep -qE "\((t4|t9)\)"' "an impostor was admitted to the cluster"
        check 'grep -q "certificate does not name t4" "$T/t1.log"' "t4's mismatched certificate was not the stated reason"
        check '[ "$(role t4)" != leader ] && [ "$(voters t4)" = 0 ]' "t4 believes it is a member"
        check '[ "$(voters t9)" = 0 ]' "t9, signed by another CA, believes it is a member"
    fi
fi

# ─── a joiner restarted says its promotion once, though it applies its log again ──
# Compaction is put off, so the log the restart applies again holds the membership that promoted it.
RAFT_COMPACT_EVERY=100000 node_start p1 --raft-listen 127.0.0.1:$((PB+30)) --raft-init --raft-insecure --raft-name p1
RAFT_COMPACT_EVERY=100000 node_start p2 --raft-listen 127.0.0.1:$((PB+31)) --raft-join 127.0.0.1:$((PB+30)) --raft-insecure --raft-name p2
check 'wait_for 20 "grep -q \"promoted to voter\" $T/p2.log"' "p2 never logged its promotion to voter"
kill -9 "$(cat "$T/p2.pid")"; wait "$(cat "$T/p2.pid")" 2>/dev/null || true
RAFT_COMPACT_EVERY=100000 node_start p2 --raft-listen 127.0.0.1:$((PB+31)) --raft-insecure --raft-name p2
replayed() { [ "$(sed -n '/entries recovered/h; //!H; ${x;p}' "$T/p2.log" | grep -c "membership at")" -ge 2 ]; }
check 'wait_for 10 replayed' "the restarted p2 did not apply its memberships again, so the next check measures nothing"
check '[ "$(grep -c "promoted to voter" "$T/p2.log")" = 1 ]' "p2 logged its promotion again from its own log after a restart"

echo "  SKIP: network partitions (netns/iptables need root; they belong in test/docker)"
echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
