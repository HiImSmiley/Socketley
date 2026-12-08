#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A node that restarts leads nothing until it has caught up with the controller's metadata: three nodes (stream
# runtimes of this daemon on loopback, one shard each), a topic whose partitions a leads some of, then b's and c's
# workers paused (the controller out of reach) and a's worker killed and started again. Its own copy of the metadata
# still says it leads; it must not act on it, as a Kafka broker stays fenced until it has caught up.
#
# What each part would catch:
#   * a restarted node leading (taking writes, coordinating groups) on a stale copy of the metadata: seen by the Jepsen
#     queue workload as acknowledged records lost and offsets holding two values after every node was killed, the one
#     restarted behind having led on its old view
#   * a node that caught up never leading again
#   * a node paused past its fence and let go on acting on its old roles (partitions, groups, transactions) before
#     it has caught up
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a restarted node leads nothing until it has caught up with the controller ==="
command -v ss >/dev/null 2>&1 || { echo "  SKIP: ss is required"; exit 0; }
daemon_isolate streamclusterrestart
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1653))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); NA=$((B + 3)); NB=$((B + 4)); NC=$((B + 5))
# The worker listening on a port (one shard: one worker a runtime).
worker() { ss -Hltnp "sport = :$1" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2; }
PAUSED=""
trap 'for p in $PAUSED; do kill -CONT "$p" 2>/dev/null; done; daemon_stop' EXIT
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\nnode c 127.0.0.1:%s 127.0.0.1:%s\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      echo "voters a b c"; echo "key cluster restarttestsecretrestarttestsecret01"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
    eval port=\$C$(echo $n | tr a-z A-Z)
    "$BIN" create stream "r$n" -p "$port" --nodes "$T/$n.nodes" --shards 1 --replicas 3 --anonymous --dir "$T/$n" -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for _ in $(seq 1 120); do "$BIN" ra nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
# A controller just elected may not have heard from all three brokers yet: it is asked again until it has.
made=""; for _ in $(seq 1 240); do
    out=$("$BIN" ra topic create t --partitions 6 2>&1) && { made=yes; break; }
    case "$out" in *xist*) made=yes; break ;; esac; sleep 0.25
done
[ -n "$made" ] || bad "a topic of six partitions" "$out"
leads_a() { "$BIN" ra partitions 2>/dev/null | awk -F'\t' '$1=="t" && $8=="leader"' | wc -l; }
for _ in $(seq 1 120); do [ "$(leads_a)" -ge 1 ] && break; sleep 0.25; done
before=$(leads_a)
[ "$before" -ge 1 ] && ok || bad "a leads some of the topic's partitions" "$before"

# The controller out of a's reach: b's and c's workers stopped where they stand.
pb=$(worker "$CB"); pc=$(worker "$CC"); pa=$(worker "$CA")
[ -n "$pb" ] && [ -n "$pc" ] && [ -n "$pa" ] && ok || bad "the three workers are found" "a=$pa b=$pb c=$pc"
kill -STOP $pb $pc; PAUSED="$pb $pc"
# a killed and started again: by the daemon, or by hand.
kill -9 "$pa"
for _ in $(seq 1 40); do n=$(worker "$CA"); [ -n "$n" ] && [ "$n" != "$pa" ] && break; sleep 0.25; done
[ -n "$(worker "$CA")" ] && [ "$(worker "$CA")" != "$pa" ] || "$BIN" start ra >/dev/null 2>&1
for _ in $(seq 1 40); do "$BIN" ra partitions 2>/dev/null | grep -q '^t' && break; sleep 0.25; done
sleep 3
stale=$(leads_a)
[ "$stale" = 0 ] && ok || bad "restarted out of the controller's reach, a leads none of what its own copy gives it" \
    "it leads $stale: $("$BIN" ra partitions 2>/dev/null | awk -F'\t' '$1=="t" {print $2":"$8}' | tr '\n' ' ')"

# The controller back: a catches up and acts on the metadata as it now is, leading exactly the partitions it names a
# (broker 0) the leader of (perhaps none: a was gone long enough to be fenced) and following the rest.
kill -CONT $pb $pc; PAUSED=""
agrees() { "$BIN" ra partitions 2>/dev/null | awk -F'\t' '$1=="t" { n++; if ($9 < 0 || (($9 == 0) != ($8 == "leader"))) bad++ }
                                                     END { exit !(n == 6 && bad == 0) }'; }
for _ in $(seq 1 160); do agrees && break; sleep 0.25; done
agrees && ok || bad "once caught up, it leads what the metadata gives it and follows the rest" \
    "$("$BIN" ra partitions 2>/dev/null | awk -F'\t' '$1=="t" {print $2, $8, $9}' | tr '\n' ';')"

# Paused, not restarted: a, leading again (the preferred leaders given back), stopped long enough to be fenced, its
# partitions led elsewhere; then b and c stopped and a let go on. Its lease lapsed and its copy is behind: it lets its
# roles go (groups' and transactions' coordinators among them) until it has caught up, not acting on the old ones.
"$BIN" ra elect >/dev/null 2>&1
for _ in $(seq 1 120); do [ "$(leads_a)" -ge 1 ] && break; sleep 0.25; done
[ "$(leads_a)" -ge 1 ] && ok || bad "a leads again once the preferred leaders are given back" "$(leads_a)"
pa=$(worker "$CA"); pb=$(worker "$CB"); pc=$(worker "$CC")
led_by_a_at_b() { "$BIN" rb partitions 2>/dev/null | awk -F'\t' '$1=="t" && $9==0' | wc -l; }
# b must have applied the election first: under load its copy can still be the one before it, where a leads nothing,
# and "led elsewhere" would then hold before a was ever stopped, letting a go on within its lease.
for _ in $(seq 1 160); do [ "$(led_by_a_at_b)" -ge 1 ] && break; sleep 0.25; done
[ "$(led_by_a_at_b)" -ge 1 ] && ok || bad "b's copy names a the leader of some partitions too" "$(led_by_a_at_b)"
kill -STOP "$pa"; PAUSED="$pa"; stopped_at=$SECONDS
for _ in $(seq 1 160); do [ "$(led_by_a_at_b)" = 0 ] && break; sleep 0.25; done
[ "$(led_by_a_at_b)" = 0 ] && ok || bad "with a stopped, its partitions are led elsewhere" "$(led_by_a_at_b) still a's at b"
kill -STOP $pb $pc; PAUSED="$pa $pb $pc"
kill -CONT "$pa"; PAUSED="$pb $pc"
sleep 2
stale=$(leads_a)
[ "$stale" = 0 ] && ok || bad "let go on out of the controller's reach, a acts on none of its old roles" \
    "it leads $stale after a stop of $(( SECONDS - stopped_at - 2 )) s (its lease is 7 s): $("$BIN" ra partitions 2>/dev/null | awk -F'\t' '$1=="t" {print $2":"$8}' | tr '\n' ' ')"
kill -CONT $pb $pc; PAUSED=""
for _ in $(seq 1 160); do agrees && break; sleep 0.25; done
agrees && ok || bad "and once caught up it acts on the metadata as it now is" \
    "$("$BIN" ra partitions 2>/dev/null | awk -F'\t' '$1=="t" {print $2, $8, $9}' | tr '\n' ';')"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
