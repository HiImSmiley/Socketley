#!/usr/bin/env bash
# Integration test: the same smbclient steps against the drive and against a real Samba smbd on the same tree, the
# answers compared one by one -- listings, attributes and the error each step ends with.
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# What a client shows is the server's answer: the attribute letters, which entries a folder lists, the NT status a
# refused step ends with, which a script or an application matches. Written from MS-SMB2 and MS-FSCC each of those
# is a reading; so smbd -- the server most Linux clients were tested against -- answers the same steps on a share of
# the same files, on a port of this file's own, and the outputs are compared. Only what is a clock or the disk differs
# by right: a time of today (a time of 1970 is kept, as that is a time the server did not know), the free space, the
# transfer rate, and the order of a listing, which smbd gives in the order of its directory.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a step refused where smbd does it, or the other way, or refused with another status: a missing file, a folder
#     not empty, a name taken by a rename, a read-only file deleted, a path that is not there
#   * a name found by its case where smbd finds it, or not
#   * attributes other than smbd's: archive on a new file, read-only and hidden as setmode sets and clears them
#   * a listing with an entry more or less, or a folder with no time (1970) where smbd has one
#   * bytes read back other than written
# Known and kept apart (not compared): the alternate (8.3) name, which smbd makes and the drive does not; previous
# versions (@GMT), which the drive keeps of every object and this smbd has none of -- smbclient 4.23 says so of smbd
# ("NT_STATUS_INVALID_DEVICE_REQUEST getting shadow copy data"), 4.19 kept quiet.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, the same steps as Samba's smbd ==="
SMBD="${SMBD:-$(command -v smbd || echo /usr/sbin/smbd)}"
[ -x "$SMBD" ] || { echo "  SKIP: smbd is not installed (samba)"; exit 0; }
SMBPASSWD="${SMBPASSWD:-$(command -v smbpasswd)}"
[ -n "$SMBPASSWD" ] || { echo "  SKIP: smbpasswd is not installed"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
sudo -n true 2>/dev/null </dev/null || { echo "  SKIP: smbd runs as root here, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbvssamba
SMBD_PID=""
SMBDIR=""
cleanup() {
    if [ -n "$SMBD_PID" ]; then
        # sudo reads nothing: a test run from a terminal waited on it here.
        sudo -n kill "$SMBD_PID" 2>/dev/null </dev/null
        for _ in $(seq 1 50); do sudo -n kill -0 "$SMBD_PID" 2>/dev/null </dev/null || break; sleep 0.1; done
        sudo -n kill -9 "$SMBD_PID" 2>/dev/null </dev/null
    fi
    # smbd's lock and log files are root's: removed as root, so daemon_stop can remove the rest.
    [ -n "$SMBDIR" ] && sudo -n rm -rf "$SMBDIR" </dev/null
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start vssmb
PSB=$((SL_PORT_BASE + 1941))
ME=$(id -un)
SMBDIR="$T/samba"
mkdir -p "$SMBDIR/share" "$SMBDIR/priv" "$SMBDIR/lock" "$SMBDIR/state" "$SMBDIR/cache" "$SMBDIR/run" "$SMBDIR/log"
cat > "$SMBDIR/smb.conf" <<CONF
[global]
smb ports = $PSB
interfaces = 127.0.0.1
bind interfaces only = yes
private dir = $SMBDIR/priv
lock directory = $SMBDIR/lock
state directory = $SMBDIR/state
cache directory = $SMBDIR/cache
pid directory = $SMBDIR/run
log file = $SMBDIR/log/%m.log
passdb backend = tdbsam:$SMBDIR/priv/passdb.tdb
disable netbios = yes
load printers = no
printing = bsd
printcap name = /dev/null
disable spoolss = yes
[fotos]
path = $SMBDIR/share
read only = no
force user = $ME
CONF
printf '%s\n%s\n' "$SA" "$SA" | sudo -n "$SMBPASSWD" -c "$SMBDIR/smb.conf" -a -s "$ME" >/dev/null 2>&1
# A daemon of its own (-D), so sudo returns at once: a sudo left waiting on smbd beside the test, in its process
# group, held the test's end. It is root's, so it is ended by the pid it writes, with sudo.
sudo -n "$SMBD" -D -s "$SMBDIR/smb.conf" -d 0 > "$SMBDIR/smbd.out" 2>&1 < /dev/null
for _ in $(seq 1 100); do [ -s "$SMBDIR/run/smbd.pid" ] && break; sleep 0.1; done
SMBD_PID=$(cat "$SMBDIR/run/smbd.pid" 2>/dev/null)
up=""
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PSB") 2>/dev/null && { up=1; break; }; sleep 0.1; done
[ -n "$up" ] || { echo "  FAIL [smbd]: it did not listen on $PSB: $(tail -3 "$SMBDIR/smbd.out")"; exit 1; }

# The same tree on both: a folder with two files, made as each server's own files are.
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c 70000 /dev/urandom > "$T/b.bin"
echo 'seeded' > "$T/a.txt"
mkdir -p "$SMBDIR/share/seed"
cp "$T/a.txt" "$T/b.bin" "$SMBDIR/share/seed/"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/a.txt" "$U/fotos/seed/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/b.bin" "$U/fotos/seed/b.bin"
echo hello > "$T/one.txt"

# What a step answers, without what differs by right; listing lines sorted.
norm() {
    # allinfo's previous versions (@GMT-...), the drive's and not this smbd's, to the end of the step.
    awk '/^@GMT-/ {skip = 1} !skip' | sed -E -e 's/[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} 20[0-9]{2}( [A-Z]{3,5})?/DATE/g' \
           -e 's/ \(([0-9.]+|inf) [A-Za-z]+\/s(ec)?\) \(average [^)]*\)//' -e "s#$T/##g" \
        | grep -vE 'blocks of size|^altname:|getting alt name|getting shadow copy data|^\s*$' \
        | LC_ALL=C sort
}
ours()  { (cd "$T" && smbclient //127.0.0.1/fotos -p "$PS"  -U "${KA}%${SA}" -m SMB3_11 -c "$1" 2>&1) | norm; }
samba() { (cd "$T" && smbclient //127.0.0.1/fotos -p "$PSB" -U "${ME}%${SA}" -m SMB3_11 -c "$1" 2>&1) | norm; }
step() {
    local o s
    o=$(ours "$2"); s=$(samba "$2")
    if [ "$o" = "$s" ]; then PASS=$((PASS + 1)); else
        FAIL=$((FAIL + 1)); echo "  FAIL [$1]: the drive and smbd answer differently"
        diff <(echo "$s") <(echo "$o") | sed 's/^/      /' | head -20; fi
}

step "the share's root, listed"                         "ls"
# The seeded files are each server's own: an S3 object is archived (A), a file smbd did not write is not (N).
names() { awk '{print $1, $(NF-1)}'; }
check "the seeded folder lists the same names and sizes" "$(ours 'ls seed/*' | names)" "$(samba 'ls seed/*' | names)"
step "mkdir, a folder in it, the listing"               "mkdir sub; mkdir sub\\deep; ls; ls sub/*"
step "put, its listing"                                 "put one.txt one.txt; ls one.txt"
step "a file that is not there"                         "get missing.txt x.txt"
step "a path that is not there"                         "cd nothere"
step "a file found by another case"                     "get ONE.TXT got.txt"
step "rename into a folder"                             "rename one.txt sub\\two.txt; ls sub/*"
step "rename onto a name a folder has"                  "rename sub\\two.txt sub\\deep"
step "rmdir of a folder that is not empty"              "rmdir sub"
step "read-only set, the attributes"                    "setmode sub\\two.txt +r; allinfo sub\\two.txt"
step "a read-only file deleted"                         "del sub\\two.txt"
step "hidden set, read-only cleared, the attributes"    "setmode sub\\two.txt +h-r; allinfo sub\\two.txt"
step "and listed"                                       "ls sub/*"
step "deleted, the folders removed, the root listed"    "setmode sub\\two.txt -h; del sub\\two.txt; rmdir sub\\deep; rmdir sub; ls"
step "a seeded file read back"                          "get seed\\b.bin b.back"
check "and its bytes are the seeded ones" "$(sha "$T/b.back")" "$(sha "$T/b.bin")"
drive_done
