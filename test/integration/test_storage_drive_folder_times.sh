#!/usr/bin/env bash
# Integration test: a folder's modify and change time follow the names in it -- a file made, removed, or renamed over
# another -- as a local file system's do (xfstests generic/309 over cifs), and a second NFS client sees a file another
# made in a folder it listed before, without a remount. Four shards: a folder's names land on any of them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a folder's time kept at its marker's making whatever is made, removed or renamed in it (generic/309's
#     "mtime not updated" / "ctime not updated")
#   * a write of a file's bytes moving its folder's time (a local file system's does not)
#   * a second NFS client listing the folder as it cached it, the new file missing until a remount
#   * the share's root, which has no marker, kept at its bucket's making
#   * a folder's time back at its marker's making after a restart: the moment not written into the marker, by the
#     sweep within a second or by the stop
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a folder's times follow its names ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate foldtimes
MNTS=()
cleanup() {
    for m in "${MNTS[@]}"; do sudo -n umount -f -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1935))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = smb, nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start foldtimes --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares" --shards 4
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
newmnt() { local m; m=$(mktemp -d "$SOCKETLEY_TMPD/mnt-XXXXXX"); echo "$m"; }
C=$(newmnt); MNTS+=("$C")
sudo -n mount -t cifs //127.0.0.1/fotos "$C" -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,noperm,actimeo=0" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount cifs]: $(cat "$T/mount.out")"; exit 1; }
A=$(newmnt); MNTS+=("$A"); B=$(newmnt); MNTS+=("$B")
for m in "$A" "$B"; do
    sudo -n mount -t nfs4 127.0.0.1:/fotos "$m" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,nosharecache" \
        >"$T/mount.out" 2>&1 || { echo "  FAIL [mount nfs]: $(cat "$T/mount.out")"; exit 1; }
done

# generic/309 as it goes: a folder with a file, a file beside it renamed over that one.
sudo -n mkdir "$C/d"
sudo -n touch "$C/d/f" "$C/top"
m1=$(sudo -n stat -c %Y "$C/d"); c1=$(sudo -n stat -c %Z "$C/d"); r1=$(sudo -n stat -c %Y "$C")
sleep 1.2
sudo -n mv "$C/top" "$C/d/f"
m2=$(sudo -n stat -c %Y "$C/d"); c2=$(sudo -n stat -c %Z "$C/d"); r2=$(sudo -n stat -c %Y "$C")
check "a file renamed over another in a folder moves the folder's modify time" "$([ "$m2" -gt "$m1" ] && echo later || echo "same ($m1 $m2)")" later
check "and its change time" "$([ "$c2" -gt "$c1" ] && echo later || echo "same ($c1 $c2)")" later
check "and the root's, which the file left" "$([ "$r2" -gt "$r1" ] && echo later || echo "same ($r1 $r2)")" later

sleep 1.2
m3=$(sudo -n stat -c %Y "$C/d")
sudo -n sh -c "echo more >> '$C/d/f'"; sudo -n sync -f "$C/d/f" 2>/dev/null; sleep 0.5
check "a write of a file's bytes leaves its folder's time" "$(sudo -n stat -c %Y "$C/d")" "$m3"

sleep 1.2
sudo -n rm "$C/d/f"
check "a file removed moves its folder's time" "$([ "$(sudo -n stat -c %Y "$C/d")" -gt "$m3" ] && echo later || echo same)" later

# The time outlives a restart: in the folder's marker, written by the sweep within a second, or by the stop. Read
# through a new SMB connection each time (smbclient allinfo): cifs answers a stat of a folder it holds a lease of
# from what it cached.
ftime() {
    local t
    t=$(smbclient //127.0.0.1/fotos -p "$PS" -U "$KA%$SA" -m SMB3 -c "allinfo $1" 2>/dev/null | sed -n 's/^write_time: *//p' | head -1)
    [ -n "$t" ] && date -d "$t" +%s
}
for when in sweep stop; do
    sudo -n mkdir "$C/kept-$when"
    sleep 1.2
    before=$(ftime "kept-$when")
    sleep 1.2
    sudo -n touch "$C/kept-$when/new"
    after=$(ftime "kept-$when")
    [ "$when" = sweep ] && sleep 1.5
    "$BIN" stop foldtimes >/dev/null 2>&1
    "$BIN" start foldtimes >/dev/null 2>&1
    for _ in $(seq 1 100); do smbclient -L 127.0.0.1 -p "$PS" -U "$KA%$SA" -m SMB3 2>/dev/null | grep -q fotos && break; sleep 0.2; done
    got=""
    for _ in $(seq 1 30); do got=$(ftime "kept-$when") && [ -n "$got" ] && break; sleep 0.5; done
    check "a folder's time after a name in it changed outlives a restart (written by the $when)" \
        "$([ "${after:-0}" -gt "${before:-0}" ] && [ "${got:-0}" -ge "$after" ] && echo kept || echo "before $before after $after restarted ${got:-none}")" kept
done

# Two NFS clients: B lists the folder, A makes a file in it, B lists it again.
sudo -n mkdir "$A/shared"
sudo -n ls "$B/shared" >/dev/null
for i in 1 2 3 4 5 6; do sudo -n touch "$A/shared/from-a-$i"; done
sleep 1
check "a second NFS client sees the files another made in a folder it listed, without a remount" \
    "$(sudo -n ls "$B/shared" | grep -c '^from-a-')" 6
drive_done
