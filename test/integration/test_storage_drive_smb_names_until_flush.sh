#!/usr/bin/env bash
# Integration test: an SMB client's CREATE of an empty file, delete-on-close and rename are durable at its FLUSH, as
# SMB promises, and so is an EA set on a file (xfstests generic/417 sets one on each), answered before their syncs, which one group sync (syncfs) makes for all of them -- at the FLUSH,
# or 5 ms after the first (the group-commit window) (xfstests generic/417 over cifs: 200 files made and unlinked took longer than its 3 s, each one
# synced before its answer). --fsync always keeps them synced before the answer. And a crash: the worker killed
# (kill -9) after a CREATE no FLUSH followed leaves a store that starts and lists, the file there or not; after a
# FLUSH the file is there. With LAZYFS_DIR the store is on LazyFS and what was not synced is dropped at the crash.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a CREATE's close, a delete-on-close or a rename still synced before its answer (fsyncs counted)
#   * an EA's header change still synced before its answer, or not in the header then
#   * a FLUSH after them answered without the group sync (names_syncs not moving)
#   * --fsync always taking the new way
#   * a crash before the FLUSH leaving a store that does not start or list, or a file half there
#   * a file made and FLUSHed not there after the crash
#   * on FUSE, whose syncfs may sync nothing (LazyFS), the names left to a group all the same
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, names made durable at the client's FLUSH ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
LZ="${LAZYFS_DIR:-}"
daemon_isolate smbnames
T="$SOCKETLEY_TMPD"
LZPID=""
kill_all() { local p; for p in /proc/[0-9]*; do [ "$p/exe" -ef "$BIN" ] && grep -qz "SOCKETLEY_SOCKET=$SOCKETLEY_SOCKET" "$p/environ" 2>/dev/null && kill -9 "${p#/proc/}" 2>/dev/null; done; }
cleanup() {
    kill_all
    [ -n "$LZPID" ] && { fusermount3 -uz "$T/lzmnt" 2>/dev/null; kill "$LZPID" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
if [ -n "$LZ" ] && [ -x "$LZ/build/lazyfs" ]; then
    mkdir -p "$T/lzroot" "$T/lzmnt"
    printf '[faults]\nfifo_path="%s"\nfifo_path_completed="%s"\n[cache]\napply_eviction=false\n[cache.simple]\ncustom_size="512mb"\nblocks_per_page=1\n[filesystem]\nlog_all_operations=false\nlogfile=""\n' \
        "$T/faults.fifo" "$T/faults.done" > "$T/lazyfs.toml"
    (cd "$T" && exec env -u SOCKETLEY_SOCKET "$LZ/build/lazyfs" "$T/lzmnt" --config-path lazyfs.toml -o modules=subdir \
        -o subdir="$T/lzroot" -f) > "$T/lazyfs.log" 2>&1 &
    LZPID=$!
    for _ in $(seq 1 100); do grep -q " $T/lzmnt fuse" /proc/mounts && [ -p "$T/faults.fifo" ] && break; sleep 0.1; done
    grep -q " $T/lzmnt fuse" /proc/mounts || { echo "  FAIL [LazyFS mounts]: $(tail -3 "$T/lazyfs.log")"; exit 1; }
    mkdir -p "$T/lzmnt/d"; ln -s "$T/lzmnt/d" "$T/d"
fi
daemon_start "$BIN"
drive_start smbnames --shards 1
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export PS KA SA HERE BIN
stat_of() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | awk '{s += $1} END {print s + 0}'; }

ops() {
    "$PY" - "$1" "$2" <<'PYTHON'
import os, struct, sys
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition, CreateOptions
d = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos")
tag, what = sys.argv[1], sys.argv[2]
if what == "names":
    for i in range(10):
        o, _ = d.open("%s-%d" % (tag, i), access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
        o.close()
    for i in range(5):
        r, _ = d.open("%s-%d" % (tag, i), access=ops.DELETE)
        n = ("%s-moved-%d" % (tag, i)).encode("utf-16-le")
        d.set_info(r, 1, 10, struct.pack("<B7xQI", 0, 0, len(n)) + n)
        r.close()
    for i in range(5, 10):
        r, _ = d.open("%s-%d" % (tag, i), access=ops.DELETE,
                      options=CreateOptions.FILE_NON_DIRECTORY_FILE | CreateOptions.FILE_DELETE_ON_CLOSE)
        r.close()
elif what == "eas":
    for i in range(5):
        o, _ = d.open("%s-moved-%d" % (tag, i), access=ops.READ | ops.WRITE)
        n = b"k%d" % i
        d.set_info(o, 1, 15, struct.pack("<IBBH", 0, 0, len(n), 2) + n + b"\0" + b"v%d" % i)
        o.close()
elif what == "flush":
    o, _ = d.open("%s-flush" % tag, access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
    o.close()
    f, _ = d.open("%s-moved-0" % tag, access=ops.READ | ops.WRITE)
    f.flush()
    f.close()
elif what == "made":
    o, _ = d.open(tag, access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
    o.close()
elif what == "made_flushed":
    o, _ = d.open(tag, access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_CREATE)
    o.flush()
    o.close()
print("done")
PYTHON
}

if [ -z "$LZPID" ]; then
    # ── the default: twenty names changed, none synced before its answer; a FLUSH waits for the group sync ──
    f0=$(stat_of smbnames fsyncs); u0=$(stat_of smbnames names_unsynced)
    ops a names >/dev/null
    f1=$(stat_of smbnames fsyncs); u1=$(stat_of smbnames names_unsynced)
    check "ten CREATEs closed, five renames and five delete-on-closes: no fsync before their answers" "$((f1 - f0))" 0
    check "each of them left its syncs to the group (names_unsynced)" "$(( u1 - u0 >= 20 ? 1 : 0 ))" 1
    check "and they are what they became" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=a-" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g' | tr '\n' ' ')" \
        "a-moved-0 a-moved-1 a-moved-2 a-moved-3 a-moved-4 "
    f0=$(stat_of smbnames fsyncs); u0=$(stat_of smbnames names_unsynced)
    ops a eas >/dev/null
    check "five EAs set: no fsync before their answers" "$(( $(stat_of smbnames fsyncs) - f0 ))" 0
    check "each left its sync to the group" "$(( $(stat_of smbnames names_unsynced) - u0 >= 5 ? 1 : 0 ))" 1
    check "and the header has it" "$(s3 "$ANN" -I "$U/fotos/a-moved-3" | tr -d '\r' | sed -n 's/^x-amz-meta-k3: //Ip')" v3
    s0=$(stat_of smbnames names_syncs)
    ops a flush >/dev/null
    check "a FLUSH after them waits for a group sync" "$(( $(stat_of smbnames names_syncs) > s0 ? 1 : 0 ))" 1
    sleep 1
    s1=$(stat_of smbnames names_syncs)
    ops b names >/dev/null
    # Begun 5 ms after the first change; done once the syncfs is, which a busy disk takes its time over: within 0.9 s,
    # short of the second a sweep would take.
    got=0
    for _ in $(seq 1 9); do sleep 0.1; [ "$(stat_of smbnames names_syncs)" -gt "$s1" ] && { got=1; break; }; done
    check "and without a FLUSH the group-commit window makes one, short of a second" "$got" 1
else
    # FUSE (LazyFS 0.3.1) takes syncfs as nothing: there the names are synced before their answers, as with
    # --fsync always, and no group stands in for them.
    f0=$(stat_of smbnames fsyncs); u0=$(stat_of smbnames names_unsynced)
    ops a names >/dev/null
    check "on FUSE each name is synced before its answer" "$(( $(stat_of smbnames fsyncs) - f0 >= 20 ? 1 : 0 ))" 1
fi

# ── a crash after a CREATE with no FLUSH, and after one with a FLUSH ──
crash() {
    kill_all
    sleep 0.3
    [ -n "$LZPID" ] && { echo "lazyfs::clear-cache" > "$T/faults.fifo"; timeout 10 head -n 1 "$T/faults.done" >/dev/null; }
    daemon_start "$BIN"
    "$BIN" start smbnames >/dev/null 2>&1
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
}
ops unflushed made >/dev/null
crash
code=$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/unflushed")
check "after a crash with no FLUSH the store starts and lists" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos?list-type=2")" 200
check "and the file made is there or not, whole either way" "$(case $code in 200|404) echo whole;; *) echo "$code";; esac)" whole
ops flushed made_flushed >/dev/null
crash
check "after a crash following a FLUSH the file made is there" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/flushed")" 200
[ -n "$LZPID" ] && echo "    | (on LazyFS: what was not synced was dropped at each crash)"

# ── --fsync always: each synced before its answer, as before ──
"$BIN" stop smbnames >/dev/null 2>&1
"$BIN" remove smbnames >/dev/null 2>&1
drive_start smbalways --shards 1 --fsync always
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
f2=$(stat_of smbalways fsyncs)
ops c names >/dev/null
check "with --fsync always each is synced before its answer, as before" "$(( $(stat_of smbalways fsyncs) - f2 >= 20 ? 1 : 0 ))" 1
f3=$(stat_of smbalways fsyncs)
ops c eas >/dev/null
check "and so is each EA" "$(( $(stat_of smbalways fsyncs) - f3 >= 5 ? 1 : 0 ))" 1
drive_done
