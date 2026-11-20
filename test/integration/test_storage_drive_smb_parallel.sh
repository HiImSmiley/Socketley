#!/usr/bin/env bash
# Integration test: sixteen writers through one kernel mount -- one SMB connection -- of a drive that syncs every
# change (--fsync always): their requests are answered side by side, not one after another, so the syncs of one
# client are no other's to wait for, and every file is there whole afterwards.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a connection that answers one frame before it reads the next: every
#     create waits for every other's syncs (15 creates/s for 16 writers where
#     several hundred are had), the floor of 100/s missed
#   * frames answered side by side that mix their answers up: a file with
#     another's bytes, or one missing, or a remove that leaves one behind
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, sixteen writers on one connection under --fsync always ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbpar
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start smbpar --fsync always
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
sudo -n mount -t cifs "//127.0.0.1/fotos" "$MNT" \
    -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,actimeo=0,nobrl" \
    >"$T/mount.out" 2>&1 || { grep -qi 'no such device' "$T/mount.out" && { echo "  SKIP: no cifs"; exit 0; }
                              FAIL=1; echo "  FAIL [mount]: $(cat "$T/mount.out")"; drive_done; exit 1; }

N=20
t0=$(date +%s%N)
# The writers' own pids, waited for alone: the daemon is a background child of this shell too.
pids=()
for w in $(seq 1 16); do
    ( mkdir -p "$MNT/w$w"; for i in $(seq 1 $N); do printf 'writer %s file %s' "$w" "$i" > "$MNT/w$w/f$i"; done ) &
    pids+=($!)
done
wait "${pids[@]}"
t1=$(date +%s%N)
rate=$(( 16 * N * 1000000000 / (t1 - t0) ))
echo "  $(( 16 * N )) creates by 16 writers: ${rate}/s"
check "sixteen writers on one connection are answered side by side (over 100 creates/s)" \
    "$([ "$rate" -gt 100 ] && echo yes)" yes
# A file is the store's once its writer's client closes it, which under a lease it does a second late, or once it
# is a second quiet: each is waited for up to 5 s.
bad=0
for w in $(seq 1 16); do for i in $(seq 1 $N); do
    ok=""
    for _ in $(seq 1 50); do
        [ "$(s3 "$ANN" "$U/fotos/w$w/f$i")" = "writer $w file $i" ] && { ok=1; break; }
        sleep 0.1
    done
    [ -n "$ok" ] || bad=$((bad+1))
done; done
check "and every file is there with its own bytes" "$bad" 0
pids=()
for w in $(seq 1 16); do rm -rf "$MNT/w$w" & pids+=($!); done
wait "${pids[@]}"
check "and every one is gone after the removes" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=w" | grep -c '<Key>')" 0

drive_done
