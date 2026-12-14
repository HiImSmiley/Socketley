#!/usr/bin/env bash
# Integration test: a shard set inside the daemon's CPU set gives each shard's
# loop a CPU of its own, and leaves the helper threads the whole set.
#
# Four shards floating over four CPUs made 0.89x the round trips of four pinned
# one to a CPU (six interleaved passes, five of them the same way), because the
# scheduler stacks two loops on a core while another idles.  A loop pinned
# alone must not take its helpers with it: threads inherit the creating thread's
# mask, and a scrypt or a gzip thread on the loop's own core is the loop's time.
#
#   distinct CPUs   a server and an idp of two shards each land on four CPUs, not on
#                   the first two twice -- the second set starts after the first
#   stats           `stats` says the CPU each shard runs on, not the set
#   helpers         a worker's own threads keep the daemon's whole set, and the
#                   idp counts them for the CPUs it has and not for its loop's one:
#                   a hasher for each of the four slots the shards share, homed in
#                   one shard each, so a shard whose sign-ins wait hashes on the core
#                   of one that has none
#   one shard       a runtime of one shard keeps the set as before
#   shard 0 apart   two more sets of four, which wrap round the four CPUs, put their shard 0 where no other set's
#                   is: mail's and storage's shard 0 on one CPU made mail's SMTP 0.68x of one shard
#   CPUs freed      once those and the idp are removed, a new set of two takes the CPUs they left, not the CPUs of
#                   the server still running: a placement that never forgets a set wrapped onto it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check(){ [[ "$2" == "$3" ]] && ok "$1 ($2)" || bad "$1: expected '$3', got '$2'"; }

if [ "$(nproc)" -lt 4 ]; then
    echo "  SKIP: four CPUs needed"
    exit 0
fi

daemon_isolate shardcpus
export SOCKETLEY_CPUS=0-3
daemon_start "$BIN"
unset SOCKETLEY_CPUS

cleanup() {
    for n in pa pb pc pd pe pf; do "$BIN" stop $n >/dev/null 2>&1 || true; done
    sleep 0.2
    for n in pa pb pc pd pe pf; do "$BIN" remove $n >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

# The CPUs a thread may run on, as the kernel says.
allowed() { awk '/^Cpus_allowed_list:/ {print $2}' "/proc/$1/task/$2/status" 2>/dev/null; }

"$BIN" create server pa -p $((SL_PORT_BASE+1410)) --shards 2 -s >/dev/null 2>&1
# An idp, because its password hashing is a pool of threads a shard starts at
# its first sign-in, four a shard here: one for each of the four CPUs.
PB=$((SL_PORT_BASE+1411))
"$BIN" create idp pb -p $PB --issuer "http://127.0.0.1:$PB" --shards 2 -s >/dev/null 2>&1
"$BIN" create server pc -p $((SL_PORT_BASE+1412)) -s >/dev/null 2>&1
sleep 1.5
# Until both idp shards have had a sign-in, since the kernel picks the shard and a pool starts at its first: the
# threads of every worker other than its loop, counted until there are eight or forty sign-ins have gone.  With the
# right password, because five wrong ones from one address bar it at every shard, and five tries all land on one
# shard one time in sixteen.
"$BIN" idp-user pb add hasher --password hasher-password-1 >/dev/null 2>&1 || bad "an account to sign in as is made"
helper_threads() {
    local w n=0
    for w in $(pgrep -P "$SOCKETLEY_DPID" -x socketley); do n=$((n + $(cat /proc/$w/task/*/comm 2>/dev/null | grep -cx idp-hasher || true))); done
    echo "$n"
}
for _ in $(seq 1 40); do
    curl -s -o /dev/null -d 'username=hasher&password=hasher-password-1&rd=/' "http://127.0.0.1:$PB/login"
    [ "$(helper_threads)" -ge 4 ] && break
    sleep 0.1
done
sleep 0.5

LOOPS=()
HELPERS_WIDE=0; HELPERS=0; HASHERS=0; SINGLE=""
# TSan starts a thread of its own in every process before the worker pins its loop, so it keeps the loop's mask.
SANITIZER_THREADS=0
for w in $(pgrep -P "$SOCKETLEY_DPID" -x socketley); do
    [ "$(build_kind)" = tsan ] && SANITIZER_THREADS=$((SANITIZER_THREADS+1))
    loop=$(allowed "$w" "$w")
    for t in /proc/$w/task/*; do
        t=${t##*/}
        [ "$t" = "$w" ] && continue
        comm=$(cat /proc/$w/task/$t/comm 2>/dev/null || true)
        # io_uring's own workers, which the kernel keeps inside the mask their loop asked for, and no call widens.
        case "$comm" in iou-*) continue ;; esac
        HELPERS=$((HELPERS+1))
        [ "$comm" = idp-hasher ] && HASHERS=$((HASHERS+1))
        [ "$(allowed "$w" "$t")" = "0-3" ] && HELPERS_WIDE=$((HELPERS_WIDE+1))
    done
    case "$loop" in
        *-*|*,*) SINGLE="$SINGLE $loop" ;;
        *)       LOOPS+=("$loop") ;;
    esac
done

check "four shard loops are each on one CPU" "${#LOOPS[@]}" "4"
check "and on four different ones" "$(printf '%s\n' "${LOOPS[@]}" | sort -u | tr '\n' ' ')" "0 1 2 3 "
check "the one-shard runtime keeps the whole set" "${SINGLE# }" "0-3"
[ "$HELPERS" -gt 0 ] || bad "a worker has helper threads to look at"
check "every helper thread of a worker keeps the whole set" "$HELPERS_WIDE of $HELPERS" "$((HELPERS - SANITIZER_THREADS)) of $HELPERS"
check "and the idp's two shards hash in a thread for each of the four slots" "$HASHERS" "4"
# Two of the four loops' CPUs, each its own: which two follows the topology (one thread of every core first), so on a
# machine whose siblings are numbered side by side the first set takes 0 and 2.
PA_CPUS=$("$BIN" stats pa 2>&1 | awk -F: '/^cpus:/ {gsub(/ /, "", $2); print $2}' | sort -u)
PA_IN=0
for c in $PA_CPUS; do printf '%s\n' "${LOOPS[@]}" | grep -qx "$c" && PA_IN=$((PA_IN + 1)); done
check "stats names each shard's CPU" "$(echo $PA_CPUS | wc -w) of them loops: $PA_IN" "2 of them loops: 2"

# The CPU of a runtime's shard 0, as its stats say.
shard0_cpu() { "$BIN" stats "$1" 2>&1 | awk '/^\[shard / {s = $2} /^cpus:/ && s == "0]" {sub(/^cpus: */, ""); print; exit}'; }
"$BIN" create server pd -p $((SL_PORT_BASE+1413)) --shards 4 -s >/dev/null 2>&1
"$BIN" create server pe -p $((SL_PORT_BASE+1414)) --shards 4 -s >/dev/null 2>&1
sleep 1.5
ZEROS="$(shard0_cpu pa) $(shard0_cpu pb) $(shard0_cpu pd) $(shard0_cpu pe)"
check "four sets' shard 0 are on four CPUs" "$(printf '%s\n' $ZEROS | sort -u | wc -l) of: $ZEROS" "4 of: $ZEROS"

# The idp and the two wrapped sets removed, a new set of two runs on the CPUs they left, beside no shard of pa.
for n in pb pd pe; do "$BIN" stop $n >/dev/null 2>&1 || true; done
sleep 0.5
for n in pb pd pe; do "$BIN" remove $n >/dev/null 2>&1 || true; done
"$BIN" create server pf -p $((SL_PORT_BASE+1415)) --shards 2 -s >/dev/null 2>&1
sleep 1.5
PF_CPUS=$("$BIN" stats pf 2>&1 | awk -F: '/^cpus:/ {gsub(/ /, "", $2); print $2}' | sort -u)
SHARED=0
for c in $PF_CPUS; do printf '%s\n' $PA_CPUS | grep -qx "$c" && SHARED=$((SHARED + 1)); done
check "a set made after others went takes the CPUs they left" "$(echo $PF_CPUS | wc -w) CPUs, $SHARED of them pa's" \
    "2 CPUs, 0 of them pa's"

echo
echo "shard cpus: PASS=$PASS FAIL=$FAIL"
[[ $FAIL -eq 0 ]]
