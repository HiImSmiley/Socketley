#!/usr/bin/env bash
# suite: isolated -- its own user and mount namespace, state directory and files
# Integration test: `restore` as root, for a daemon that runs as another user, fills no directory of root's.
#
# The roots a restore writes below are named by the archive's own manifest, held only to a list of system paths. Run
# as root, an archive from elsewhere wrote into any directory outside that list: /var/lib/cloud/scripts/per-boot,
# which cloud-init runs as root at the next boot, a service's programs under /opt, a container's files. Now, outside
# this machine's state and config, it writes only where the daemon's user owns the directory or the restore made it;
# a root that is not there yet is made in a top-level data directory or on a disk of its own.
#
# In a user namespace of two users (lib_userns_two.sh): uid 0 stands for root, uid 1 for the daemon's user, who owns
# the state directory.
#
#   owned      a root the daemon's user owns is restored
#   root's     a root that is root's and was there is left, and said
#   inside     a root to be made inside a directory of root's is left, and said
#   a disk     a root to be made on a disk of its own (a mount point) is restored
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_USERNS:-}" ]; then
    echo "=== Integration: restore as root leaves root's directories to the system ==="
    command -v newuidmap >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 || {
        echo "  SKIP: newuidmap and python3 are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    SL_IN_USERNS=1 BIN="$BIN" timeout 300 "$HERE/lib_userns_two.sh" unshare -m bash "$0" "$@"
    rc=$?
    if [ "$rc" = 3 ] || [ "$rc" = 4 ]; then
        echo "  SKIP: this user has no subordinate ids to map a second user from"; echo "  Results: 0/0 passed (0 failed)"; exit 0
    fi
    exit "$rc"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate restore_roots
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
trap 'umount "$T/disk" 2>/dev/null; daemon_stop' EXIT
# The state directory as a daemon made it, then the daemon's user's.
daemon_start "$BIN"
kill "$SOCKETLEY_DPID"; wait "$SOCKETLEY_DPID" 2>/dev/null; SOCKETLEY_DPID=""; rm -f "$SOCKETLEY_SOCKET"
STATE=$(find "$T/home" -type d -name 'runtimes*' | head -1)
[ -n "$STATE" ] || { echo "  FATAL: no state directory under $T/home"; exit 2; }
chown -R 1:1 "$STATE"
mkdir -p "$T/owned" "$T/sys" "$T/inside" "$T/disk"
chown 1:1 "$T/owned"
mount -t tmpfs -o size=1m tmpfs "$T/disk" || { echo "  SKIP: no tmpfs can be mounted here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

python3 - "$T/a.tar.gz" "$T" <<'PY'
import io, json, sys, tarfile
T = sys.argv[2]
t = tarfile.open(sys.argv[1], "w:gz")
def add(name, data, mode=0o644):
    i = tarfile.TarInfo(name); i.size = len(data); i.mode = mode; t.addfile(i, io.BytesIO(data))
add("socketley-backup/manifest.json", json.dumps({"format": 1, "state_dir": T + "/nowhere", "host": "elsewhere", "created": "then",
    "roots": [T + "/owned", T + "/sys", T + "/inside/new", T + "/disk/data"]}).encode())
add(T.lstrip("/") + "/owned/kept", b"a runtime's file\n")
add(T.lstrip("/") + "/sys/per-boot.sh", b"#!/bin/sh\nid > /tmp/ran-as-root\n", 0o755)
add(T.lstrip("/") + "/inside/new/x", b"made inside what is root's\n")
add(T.lstrip("/") + "/disk/data/y", b"on a disk of its own\n")
t.close()
PY
out=$("$BIN" restore "$T/a.tar.gz" 2>&1); rc=$?
expect "the archive is restored" "$rc" "0"
expect "a root the daemon's user owns is written" "$(cat "$T/owned/kept" 2>/dev/null)" "a runtime's file"
expect "a root that is root's and was there is left" "$([ -e "$T/sys/per-boot.sh" ] && echo written || echo left)" "left"
case "$out" in *"not restored: $T/sys/per-boot.sh, in a directory of root's that was there before"*) ok "and said" ;; *) bad "and said" "$out" ;; esac
expect "a root to be made inside a directory of root's is left" "$([ -e "$T/inside/new/x" ] && echo written || echo left)" "left"
expect "a root to be made on a disk of its own is written" "$(cat "$T/disk/data/y" 2>/dev/null)" "on a disk of its own"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
