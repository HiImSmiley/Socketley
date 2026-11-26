#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a task acknowledged is on the disk -- a power cut, not a kill.  The index directory lies on a
# dm-flakey device over a small sparse loop image (lib_power_cut.sh); after the writes the device drops every write
# from then on, the processes are killed and the filesystem unmounted (what was only in the page cache is gone, as in
# a power cut), then the device is mounted again and the runtime started on it.  A kill -9 cannot show a missing
# sync -- the page cache outlives the process -- this can.  Three cases, one device each:
#   --fsync always    every acknowledged write and an acknowledged update are there;
#   --fsync interval  the writes older than the interval (5 s) are there, and what is there has no hole: at most the
#                     last window is missing, nothing before it;
#   --fsync never     what a stop synced is there, and what is there of the writes after it has no hole.
# Needs sudo without a password and dm-flakey; skipped without them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a task reported succeeded before the journal's sync reached the disk (an fdatasync skipped or answered early)
#   * an update acknowledged before the cut found with its old value after it
#   * a journal whose tail the cut tore stopping the start
#   * --fsync interval not syncing within its interval, or losing a write older than the last window
#   * a replay that keeps a later write and drops an earlier one (a hole)
#   * a stop under --fsync never that does not sync what it answered
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
. "$HERE/lib_power_cut.sh"

echo "=== Integration: acknowledged writes survive a power cut ==="
pc_need || exit 0

daemon_isolate search_power_cut
T="$SOCKETLEY_TMPD"
cleanup() {
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
search_keys "$T/keys"

# write <port> <id> <value>: one document, waited for; prints its id when it succeeded.
write() {
    local t
    t=$(api "$1" POST /indexes/r/documents --data "[{\"id\":$2,\"v\":\"$3\"}]" | task_of)
    [ -n "$t" ] && [ "$(wait_task "$1" "$t")" = succeeded ] && echo "$2"
}
# found <port> <first> <last>: the ids of that range there now, in order.
found() {
    local i out=""
    for i in $(seq "$2" "$3"); do
        [ "$(api "$1" GET "/indexes/r/documents/$i" -o /dev/null -w '%{http_code}')" = 200 ] && out="$out $i"
    done
    echo "${out# }"
}
# prefix_of <ids> <first> <last>: whether the ids are first..k for some k (none too) -- no hole.
prefix_of() {
    local want="" i
    for i in $(seq "$2" "$3"); do want="$want $i"; done
    want=${want# }
    [ -z "$1" ] && return 0
    case "$want " in "$1 "*) return 0 ;; esac
    return 1
}
# start_on <name> <port> <fsync>: a fresh daemon and runtime <name> on the device's directory.
start_on() {
    rm -f "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
    "$BIN" create search "$1" -p "$2" --keys "$T/keys" --dir "${PC_MNT[$1]}/s" --fsync "$3" -s >/dev/null 2>&1 ||
        bad "create $1" "$(tail -3 "$SOCKETLEY_DLOG")"
    wait_health "$2"
}
# the_cut <name> <port>: the device drops every write, the daemon and the worker are killed, the filesystem
# unmounted; then mounted again as the disk holds it and the runtime started on it.
the_cut() {
    pc_cut "$1" || bad "$1: drop writes" "dmsetup"
    local wpid
    wpid=$(ss -ltnpH "sport = :$2" | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "$SOCKETLEY_DPID" | head -1)
    kill -9 "$SOCKETLEY_DPID" 2>/dev/null; [ -n "$wpid" ] && kill -9 "$wpid" 2>/dev/null
    wait "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "$SOCKETLEY_SOCKET"
    pc_unmount "$1" || bad "$1: unmount" "the mount stayed busy"
    pc_restore "$1" || bad "$1: mount again" "the device did not mount after the cut"
    rm -f "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
    for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$2/health" && break; "$BIN" start "$1" >/dev/null 2>&1; sleep 0.2; done
}
# The daemon of a case let go before the next: its runtime stopped as a stop does.
end_case() { kill "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null; daemon_sweep "$SOCKETLEY_SOCKET"; }

# ── --fsync always: every acknowledged write ────────────────────────────────
P=$((SL_PORT_BASE+1936))
pc_make always "$T/always" || { bad "always: device" "dm-flakey"; exit 1; }
start_on always "$P" always
write "$P" 0 base >/dev/null; sync   # the index made and settled, so what the cut takes is the writes after
acked=$(for n in $(seq 1 30); do write "$P" "$n" "one $n"; done | tr '\n' ' '); acked=${acked% }
[ -n "$(write "$P" 30 changed)" ] || bad "always: the update acknowledged" "not succeeded"
the_cut always "$P"
same "always: the runtime starts on the disk after the cut" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/health")" "200"
same "always: the writes acknowledged" "$(echo "$acked" | wc -w)" "30"
same "always: every acknowledged document is there after the power cut" "$(found "$P" 1 30)" "$acked"
same "always: an update acknowledged before the cut is the value found" "$(api "$P" GET /indexes/r/documents/30 | jq_py 'print(d.get("v"))')" "changed"
end_case

# ── --fsync interval: at most the last window missing ───────────────────────
P=$((SL_PORT_BASE+1937))
pc_make interval "$T/interval" || { bad "interval: device" "dm-flakey"; exit 1; }
start_on interval "$P" interval
write "$P" 0 base >/dev/null; sync
early=$(for n in $(seq 1 15); do write "$P" "$n" "early $n"; done | wc -l)
sleep 7   # past the interval: synced by its tick
late=$(for n in $(seq 16 30); do write "$P" "$n" "late $n"; done | wc -l)
the_cut interval "$P"
same "interval: the runtime starts on the disk after the cut" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/health")" "200"
got=$(found "$P" 1 30)
same "interval: the writes acknowledged" "$early $late" "15 15"
same "interval: every write older than the interval is there" "$(found "$P" 1 15)" "$(seq -s ' ' 1 15)"
if prefix_of "$got" 1 30; then ok "interval: what is there has no hole ($(echo "$got" | wc -w) of 30)"; else bad "interval: what is there has no hole" "$got"; fi
end_case

# ── --fsync never: what a stop synced, then no hole ─────────────────────────
P=$((SL_PORT_BASE+1938))
pc_make never "$T/never" || { bad "never: device" "dm-flakey"; exit 1; }
start_on never "$P" never
write "$P" 0 base >/dev/null; sync
first=$(for n in $(seq 1 10); do write "$P" "$n" "first $n"; done | wc -l)
# A stop syncs what --fsync never answered before the disk had it.
"$BIN" stop never >/dev/null 2>&1
"$BIN" start never >/dev/null 2>&1; wait_health "$P"
for n in $(seq 11 20); do write "$P" "$n" "second $n" >/dev/null; done
the_cut never "$P"
same "never: the runtime starts on the disk after the cut" "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/health")" "200"
got=$(found "$P" 1 20)
same "never: the writes before the stop acknowledged" "$first" "10"
same "never: what the stop synced is there" "$(found "$P" 1 10)" "$(seq -s ' ' 1 10)"
if prefix_of "$got" 1 20; then ok "never: what is there has no hole ($(echo "$got" | wc -w) of 20)"; else bad "never: what is there has no hole" "$got"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 12 ] || exit 1
