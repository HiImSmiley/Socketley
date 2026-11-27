#!/usr/bin/env bash
# suite: isolated -- its own user and mount namespace, daemon, socket and state directory
# Integration test: an account change an idp refuses because its disk is full stays refused.
#
# The accounts are a journal (durable_journal). A change whose records could not be written was answered "could not
# be written" and not applied -- and its records stayed in the journal's buffer, a part of them in the file already.
# The next change that could be written took them along, and the next start replayed them: the account refused on a
# full disk was there after a restart, a deletion refused had happened, a password refused was the password.
#
# The accounts directory is a tmpfs of 256 KiB in a mount namespace of its own, filled with a file.
#
#   refused    with the disk full, `idp-user add bob` is refused and bob is no account
#   stays so   once there is room again another account is made, and after a restart of the runtime bob is still
#              no account, the other one is, and the ones made before are as they were
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_MNTNS:-}" ]; then
    echo "=== Integration: an idp's refused account change on a full disk stays refused ==="
    unshare -rm true 2>/dev/null || { echo "  SKIP: no user and mount namespace of its own here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    SL_IN_MNTNS=1 BIN="$BIN" exec timeout 300 unshare -rm bash "$0" "$@"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate idp_full_disk
unset SOCKETLEY_CONFIG
P=$((SL_PORT_BASE + 1966))
D=""
trap '"$BIN" stop auth >/dev/null 2>&1; daemon_stop; [ -n "$D" ] && umount "$D" 2>/dev/null' EXIT
daemon_start "$BIN"
"$BIN" create idp auth -p "$P" --issuer "http://127.0.0.1:$P" -s >/dev/null 2>&1 || { echo "  FATAL: no idp"; exit 2; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/jwks")" != 000 ] && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1 || { echo "  FATAL: no account could be made"; exit 2; }
J=$(find "$SOCKETLEY_TMPD" -name accounts.journal | head -1)
[ -n "$J" ] || { echo "  FATAL: no accounts.journal under $SOCKETLEY_TMPD"; exit 2; }
D=$(dirname "$J")

# The accounts on a disk of their own, 256 KiB.
"$BIN" stop auth >/dev/null 2>&1
cp -a "$D" "$D.keep"
mount -t tmpfs -o size=256k,mode=700 tmpfs "$D" || { echo "  SKIP: no tmpfs can be mounted here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
cp -a "$D.keep/." "$D/"
"$BIN" start auth >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/jwks")" != 000 ] && break; sleep 0.1; done
has_user() { "$BIN" idp-user auth show "$1" >/dev/null 2>&1 && echo yes || echo no; }
expect "the account made before is there on the small disk" "$(has_user alice)" "yes"

# Accounts until the journal's last page has little room left, so the next record does not fit what is allocated.
for i in $(seq 1 60); do
    [ $(( 4096 - $(stat -c %s "$J") % 4096 )) -lt 100 ] && break
    "$BIN" idp-user auth add "pad$i" --password "padpassword$i" >/dev/null 2>&1
done
dd if=/dev/zero of="$D/filler" bs=4096 >/dev/null 2>&1
out=$("$BIN" idp-user auth add bob --password bobpassword12 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then ok "with the disk full, an account is refused"; else bad "with the disk full, an account is refused" "rc 0: $out"; fi
expect "and is no account" "$(has_user bob)" "no"

rm -f "$D/filler"
out=$("$BIN" idp-user auth add carol --password carolpassword1 2>&1); rc=$?
expect "with room again, another account is made" "$rc" "0"
"$BIN" stop auth >/dev/null 2>&1
"$BIN" start auth >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/jwks")" != 000 ] && break; sleep 0.1; done
expect "after a restart the refused account is still none" "$(has_user bob)" "no"
expect "the one made after it is there" "$(has_user carol)" "yes"
expect "and the first one too" "$(has_user alice)" "yes"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
