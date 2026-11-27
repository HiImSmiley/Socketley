#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory on a device of its own, and port window
# Integration test: an account an idp acknowledged is there after a power cut.
#
# The accounts are a journal made durable by a group sync (shared/persist/durable_journal): `idp-user add` answers
# once its record is on the disk. The state directory lies on a dm-flakey device (lib_power_cut.sh) that drops every
# write from the cut on; the processes are killed, the filesystem comes back as the disk held it.
#
# It holds what the journal promised and shows no defect: on the tree before 645fd0a9f (the journal taking a refused
# change out again) it is green as well, 5 of 5. What that fix is about is test_idp_full_disk.sh, red there.
#
#   acknowledged   every account whose `add` answered before the cut is an account after it, with its password
#   the runtime    comes back from its state on the disk and takes a new account
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_power_cut.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: an idp's acknowledged accounts survive a power cut ==="
pc_need || { echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate idp_power_cut
unset SOCKETLEY_CONFIG
P=$((SL_PORT_BASE + 1969))
cleanup() {
    [ -n "${SOCKETLEY_DPID:-}" ] && kill -9 "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "${SOCKETLEY_SOCKET:-}"
    pc_cleanup
    daemon_stop
}
trap cleanup EXIT
pc_make acc "$HOME" || { bad "the device" "dm-flakey"; exit 1; }
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/jwks")" != 000 ] && return 0; "$BIN" start auth >/dev/null 2>&1; sleep 0.2; done; return 1; }

daemon_start "$BIN"
"$BIN" create idp auth -p "$P" --issuer "http://127.0.0.1:$P" -s >/dev/null 2>&1 || { bad "the idp" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
up
"$BIN" idp-user auth add base --password basepassword1 >/dev/null 2>&1
sync   # the runtime's state and the first account settled, so what the cut takes is the accounts after
acked=""
for n in $(seq 1 25); do
    "$BIN" idp-user auth add "u$n" --password "password-of-u$n" >/dev/null 2>&1 && acked="$acked u$n"
done
acked=${acked# }
expect "twenty-five accounts are acknowledged" "$(echo "$acked" | wc -w)" "25"

pc_cut acc || bad "drop writes" "dmsetup"
kill -9 "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null
daemon_sweep "$SOCKETLEY_SOCKET"
pc_unmount acc || bad "unmount" "the mount stayed busy"
pc_restore acc || bad "mount again" "the device did not mount after the cut"
rm -f "$SOCKETLEY_SOCKET"
daemon_start "$BIN"
if up; then ok "the runtime comes back on the disk after the cut"; else bad "the runtime comes back on the disk after the cut" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
found=""
for n in $(seq 1 25); do "$BIN" idp-user auth show "u$n" >/dev/null 2>&1 && found="$found u$n"; done
expect "every acknowledged account is there after the power cut" "${found# }" "$acked"
expect "and the one before them" "$("$BIN" idp-user auth show base >/dev/null 2>&1 && echo yes || echo no)" "yes"
"$BIN" idp-user auth add later --password laterpassword1 >/dev/null 2>&1
expect "and it takes a new account" "$("$BIN" idp-user auth show later >/dev/null 2>&1 && echo yes || echo no)" "yes"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
