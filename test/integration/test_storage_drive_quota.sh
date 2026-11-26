#!/usr/bin/env bash
# Integration test: the bounds of what a user's drive may hold, as an SMB client sees them (MS-FSCC 2.5.4
# FileFsFullSizeInformation, asked by smbprotocol's stat_volume): a user's `max_bytes` in the credentials file is the
# volume's size and what the user's buckets hold is taken from its free space; a file that would pass it is refused
# as a full disk when it is saved and nothing of it is kept; a bucket's own quota (?quota) below it makes the volume
# smaller again, and is held the same way; a quota taken away gives the room back.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the volume the disk's, not the user's bound: a total of the disk's size, a client copying into a full share
#   * the bytes held not counted: free space that stays the whole bound after a file is saved
#   * a save past the bound taken, or kept in part: bytes of the file there after STATUS_DISK_FULL
#   * the bucket's quota not the tighter limit: the volume still the user's size, a file past the quota saved
#   * a quota taken away still held: the room not given back
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a user's max_bytes and a bucket's quota as the volume's bounds ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: a Python with smbprotocol is needed (SMB_PYTHON)"; exit 0; }
daemon_isolate drquota
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
M=1048576
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932))
U="http://127.0.0.1:$P1"
# ann owns her bucket and may hold 4 MiB over all of them; the admin key sets quotas.
printf '[ann]\n%s:%s\nmax_bytes = 4M\n[root]\n%s:%s\nadmin = true\n' "$KA" "$SA" "$KC" "$SC" > "$T/creds"
"$BIN" create storage drquota -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" -s > "$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c $((M + M / 2)) /dev/urandom > "$T/a"     # 1.5 MiB
head -c $((3 * M)) /dev/urandom > "$T/b"         # 3 MiB
head -c $((M / 2)) /dev/urandom > "$T/c"         # 0.5 MiB
cat > "$T/q.py" <<'PY'
import os, sys, smbclient
kw = dict(username=os.environ["KA"], password=os.environ["SA"], port=int(os.environ["PS"]), connection_timeout=10)
root = r"\\127.0.0.1\fotos"
what = sys.argv[1]
if what == "vol":
    v = smbclient.stat_volume(root, **kw)
    print(v.total_size, v.caller_available_size)
else:
    src, name = sys.argv[2], sys.argv[3]
    try:
        with smbclient.open_file(root + "\\" + name, mode="wb", **kw) as f:
            f.write(open(src, "rb").read())
        print("ok")
    except Exception as e:
        status = getattr(e, "ntstatus", None) or getattr(e, "status", None)
        print("%08x" % status if status else type(e).__name__)
PY
export KA SA PS
vol() { "$PY" "$T/q.py" vol 2>&1 | tail -1; }
put() { "$PY" "$T/q.py" put "$1" "$2" 2>&1 | tail -1; }
DISK_FULL=c000007f
# A file made at its CREATE is there, as on any disk; a save refused keeps none of its bytes.
bytes_of() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r' | awk -F': ' 'tolower($1) == "content-length" {print $2}'; }
# The use a limit is held against reaches the volume within a moment.
settle() { local want=$1 _; for _ in $(seq 1 50); do [ "$(vol | cut -d' ' -f2)" = "$want" ] && return 0; sleep 0.1; done; return 1; }

check "the volume is ann's max_bytes" "$(vol | cut -d' ' -f1)" $((4 * M))
check "all of it free" "$(vol | cut -d' ' -f2)" $((4 * M))
check "a 1.5 MiB file is saved" "$(put "$T/a" a.bin)" ok
settle $((4 * M - M - M / 2))
check "and takes its room" "$(vol | cut -d' ' -f2)" $((4 * M - M - M / 2))
check "a 3 MiB file past what is left is refused as a full disk" "$(put "$T/b" b.bin)" "$DISK_FULL"
check "and none of its bytes are kept" "$(bytes_of b.bin)" 0
check "a 0.5 MiB one that fits is saved" "$(put "$T/c" c.bin)" ok

# The bucket's own quota, 3 MiB, below ann's 4: the tighter of the two.
s3 "$CID" -o /dev/null -X PUT --data "<BucketQuota><MaxBytes>$((3 * M))</MaxBytes></BucketQuota>" "$U/fotos?quota"
settle $((3 * M - 2 * M))
check "a bucket's quota below it is the volume's size" "$(vol | cut -d' ' -f1)" $((3 * M))
check "and its free space what the bucket does not hold" "$(vol | cut -d' ' -f2)" $((M))
check "a 1.5 MiB file past the bucket's quota is refused" "$(put "$T/a" a2.bin)" "$DISK_FULL"
check "and none of its bytes kept" "$(bytes_of a2.bin)" 0
s3 "$CID" -o /dev/null -X DELETE "$U/fotos?quota"
settle $((2 * M))
check "the quota taken away, the user's bound is the volume again" "$(vol)" "$((4 * M)) $((2 * M))"
check "and the 1.5 MiB file fits" "$(put "$T/a" a2.bin)" ok
drive_done
