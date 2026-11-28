#!/usr/bin/env bash
# Integration test: a storage whose commits are synced (--fsync always) answers an SFTP client's CLOSE and its SETSTAT
# of the times once they are on the disk, through one sync made for many (persist::group_sync, a syncfs) instead of
# each file's own fsyncs (rclone's upload: OPEN, WRITE, CLOSE, SETSTAT; F1's 10,000 small files). After a crash
# (the worker killed) every file a put was answered for is there, whole, with the time it was given. With LAZYFS_DIR
# the store is on LazyFS, which drops at the crash whatever was not synced.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a close or a SETSTAT still syncing its own file (fsyncs counted), or answered without a sync at all
#   * a file answered and then lost by the crash, or its time
#   * on FUSE, whose syncfs may sync nothing, the group taken all the same
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SFTP drive, closes and SETSTATs share their syncs under --fsync always ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's client is not installed"; exit 0; }
LZ="${LAZYFS_DIR:-}"
daemon_isolate sftpgrp
T="$SOCKETLEY_TMPD"
LZPID=""
kill_all() { local p; for p in /proc/[0-9]*; do [ "$p/exe" -ef "$BIN" ] && grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "$p/environ" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done; }
cleanup() {
    kill_all
    [ -n "$LZPID" ] && { fusermount3 -uz "$T/lzmnt" 2>/dev/null; kill "$LZPID" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
D="$T/d"
if [ -n "$LZ" ] && [ -x "$LZ/build/lazyfs" ]; then
    mkdir -p "$T/lzroot" "$T/lzmnt"
    printf '[faults]\nfifo_path="%s"\nfifo_path_completed="%s"\n[cache]\napply_eviction=false\n[cache.simple]\ncustom_size="512mb"\nblocks_per_page=1\n[filesystem]\nlog_all_operations=false\nlogfile=""\n' \
        "$T/faults.fifo" "$T/faults.done" > "$T/lazyfs.toml"
    (cd "$T" && exec env -u SOCKETLEY_SOCKET "$LZ/build/lazyfs" "$T/lzmnt" --config-path lazyfs.toml -o modules=subdir \
        -o subdir="$T/lzroot" -f) > "$T/lazyfs.log" 2>&1 &
    LZPID=$!
    for _ in $(seq 1 100); do grep -q " $T/lzmnt fuse" /proc/mounts && [ -p "$T/faults.fifo" ] && break; sleep 0.1; done
    grep -q " $T/lzmnt fuse" /proc/mounts || { echo "  FAIL [LazyFS mounts]: $(tail -3 "$T/lazyfs.log")"; exit 1; }
    mkdir -p "$T/lzmnt/d"; D="$T/lzmnt/d"
fi
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1995)); PF=$((SL_PORT_BASE + 1996)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/id"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/id.pub")" > "$T/creds"
"$BIN" create storage sftpgrp -p "$P1" --dir "$D" --credentials "$T/creds" --sftp "127.0.0.1:$PF" --fsync always \
    --shards 2 -s > "$T/create" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$KA:$SA" -o /dev/null -X PUT "$U/fotos"
for _ in $(seq 1 60); do echo "ls -1 /" | sftp -q -P "$PF" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o IdentitiesOnly=yes -i "$T/id" -b - ann@127.0.0.1 2>/dev/null | grep -qx fotos && break; sleep 0.5; done
stat_of() { "$BIN" stats sftpgrp 2>/dev/null | sed -n "s/^$1://p" | awk '{s += $1} END {print s + 0}'; }
mkdir -p "$T/src"; for i in $(seq 1 20); do printf 'file %02d of twenty\n' "$i" > "$T/src/f$i"; touch -d "2020-01-02 03:04:05" "$T/src/f$i"; done
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o IdentitiesOnly=yes -i "$T/id")
# put -p: the times kept, with a SETSTAT of the file after its upload, as rclone does.
{ for i in $(seq 1 20); do echo "put -p $T/src/f$i /fotos/f$i"; done; } > "$T/batch"
f0=$(stat_of fsyncs); g0=$(stat_of names_syncs)
sftp -q -P "$PF" "${O[@]}" -b "$T/batch" ann@127.0.0.1 > "$T/put.out" 2>&1
check "twenty puts with their times are answered" "$?" 0
if [ -z "$LZPID" ]; then
    check "no close or SETSTAT syncs its own file (fsyncs counted)" "$(( $(stat_of fsyncs) - f0 < 20 ? 1 : 0 ))" 1
    check "they wait for group syncs instead" "$(( $(stat_of names_syncs) - g0 > 0 ? 1 : 0 ))" 1
else
    # FUSE (LazyFS 0.3.1) takes syncfs as nothing: there each file syncs its own, and no group sync is made.
    check "on FUSE each close syncs its own file" "$(( $(stat_of fsyncs) - f0 >= 20 ? 1 : 0 ))" 1
    check "and no group sync stands in for it" "$(( $(stat_of names_syncs) - g0 ))" 0
fi

# The worker killed at once: what was answered is on the disk.
kill_all
sleep 0.3
[ -n "$LZPID" ] && { echo "lazyfs::clear-cache" > "$T/faults.fifo"; timeout 10 head -n 1 "$T/faults.done" >/dev/null; }
daemon_start "$BIN"
"$BIN" start sftpgrp >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
whole=0
for i in $(seq 1 20); do [ "$(s3 "$KA:$SA" "$U/fotos/f$i")" = "$(cat "$T/src/f$i")" ] && whole=$((whole + 1)); done
check "after the crash every answered file is there and whole" "$whole" 20
check "and keeps the time its SETSTAT gave it" "$(echo "ls -l /fotos/f7" | sftp -q -P "$PF" "${O[@]}" -b - ann@127.0.0.1 2>/dev/null | grep -c 'Jan  2  2020')" 1
[ -n "$LZPID" ] && echo "    | (on LazyFS: what was not synced was dropped at the crash)"
drive_done
