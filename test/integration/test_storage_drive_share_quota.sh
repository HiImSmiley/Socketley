#!/usr/bin/env bash
# Integration test: `quota = <size>` in a share file -- the share is a volume of that size to an SMB client (its
# total, and free what its folder does not hold yet, counted over both shards and with what S3 put there), a file
# that would take the folder past it is refused as a full disk when it is saved, and the folder's count follows the
# drive's own saves and removals at once: an overwrite that shrinks a file or a removal makes room, one that grows it
# takes room. A share beside it without a quota is not held to it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the quota not checked at a commit: a file past it saved
#   * the count left at what the last listing found (30 s) instead of following the saves: the second file past the
#     quota taken, the room an overwrite freed not given
#   * a removal's room given back only when the folder is next counted (30 s): the file after it refused
#   * the folder counted on one shard alone, or without what S3 put there
#   * the volume's size and free space the disk's, not the share's
#   * the quota of one share held against a share beside it
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a share's quota = ==="
daemon_isolate drsharequota
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<'SHARES'
[klein]
bucket = fotos
prefix = klein/
write = *
quota = 4M
[frei]
bucket = fotos
prefix = frei/
write = *
SHARES
drive_start drsharequota --shares "$T/shares" --shards 2
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
M=$((1 << 20))
head -c $M /dev/urandom > "$T/one"
head -c $((M + M / 2)) /dev/urandom > "$T/big"
head -c $((M / 2)) /dev/urandom > "$T/half"
head -c $((M + M / 4)) /dev/urandom > "$T/more"
head -c $((M * 3 / 4)) /dev/urandom > "$T/threeq"
# Two files put over S3 before the drive saw the folder, on whichever shards their keys fall: 2 MiB of the 4.
s3 "$ANN" -o /dev/null -T "$T/one" "$U/fotos/klein/a.bin"
s3 "$ANN" -o /dev/null -T "$T/one" "$U/fotos/klein/sub/b.bin"

# One client, as Windows is one: a Python process has one ClientGuid, so all its connections are served by one
# shard, the one whose count of the folder its saves keep current. Each step prints "name value".
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
out=$("$PY" - "$KB" "$SB" "$PS" "$T" <<'PYTHON' 2>&1
import sys, time, hashlib, smbclient
user, pw, port, t = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
kw = {"port": port}
smbclient.register_session("127.0.0.1", username=user, password=pw, **kw)
def path(share, name=""):
    return "\\\\127.0.0.1\\" + share + ("\\" + name if name else "")
def space(step):
    v = smbclient.stat_volume(path("klein"), **kw)
    print("%s %d %d" % (step, v.total_size, v.caller_available_size))
def put(step, share, local, name):
    data = open(t + "/" + local, "rb").read()
    try:
        with smbclient.open_file(path(share, name), mode="wb", share_access="rwd", **kw) as f:
            f.write(data)
        print("%s ok" % step)
    except Exception as e:
        st = getattr(e, "status", None) or getattr(e, "ntstatus", None)
        print("%s %s" % (step, "0x%08x" % st if isinstance(st, int) else type(e).__name__))
space("start")
put("c", "klein", "one", "c.bin")
space("after_c")
put("d", "klein", "big", "d.bin")
put("frei", "frei", "big", "d.bin")
put("a_smaller", "klein", "half", "a.bin")
space("after_a")
put("d_again", "klein", "more", "d.bin")
put("a_larger", "klein", "threeq", "a.bin")
space("full")
put("c_larger", "klein", "big", "c.bin")
with smbclient.open_file(path("klein", "c.bin"), mode="rb", share_access="rwd", **kw) as f:
    print("c_after %s" % hashlib.sha256(f.read()).hexdigest())
smbclient.remove(path("klein", "c.bin"), **kw)
# The removal is the CLOSE's, carried out as the CLOSE is answered: a moment, not the 30 s of a new count.
for _ in range(20):
    if smbclient.stat_volume(path("klein"), **kw).caller_available_size > 0:
        break
    time.sleep(0.1)
space("after_rm")
put("e", "klein", "one", "e.bin")
PYTHON
)
grep -q Traceback <<<"$out" && { echo "  FAIL [python]: $out" | head -20; FAIL=$((FAIL+1)); }
v() { sed -n "s/^$1 //p" <<<"$out"; }
size_of() {   # the object's size over S3, or its status when there is none
    local h
    h=$(s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r')
    grep -q '^HTTP/[0-9.]* 200' <<<"$h" || { sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' <<<"$h"; return; }
    awk -F': ' 'tolower($1) == "content-length" {print $2}' <<<"$h"
}
DISK_FULL=0xc000007f
check "the share is a volume of its quota" "$(v start | cut -d' ' -f1)" $((4 * M))
check "free what its folder does not hold, S3's files on both shards counted" "$(v start | cut -d' ' -f2)" $((2 * M))
check "a 1 MiB file fits" "$(v c)" ok
check "and its bytes take the room at once" "$(v after_c | cut -d' ' -f2)" $((1 * M))
check "a 1.5 MiB file past the quota is refused as a full disk" "$(v d)" "$DISK_FULL"
check "the share beside it, without a quota, takes it" "$(v frei)" ok
check "byte for byte" "$(s3 "$ANN" "$U/fotos/frei/d.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big")"
# An overwrite that shrinks a file gives its room back: 2.5 MiB held, 1.5 free.
check "a file overwritten smaller" "$(v a_smaller)" ok
check "makes the room it no longer takes" "$(v after_a | cut -d' ' -f2)" $((M * 3 / 2))
check "into which a 1.25 MiB file now fits" "$(v d_again)" ok
check "saved whole" "$(size_of klein/d.bin)" $((M + M / 4))
# One that grows it takes room: a.bin from 0.5 to 0.75 MiB fills the 4 exactly; c.bin from 1 to 1.5 is past it.
check "a file overwritten larger up to the quota is saved" "$(v a_larger)" ok
check "and the volume is full" "$(v full | cut -d' ' -f2)" 0
check "a file overwritten larger past it is refused" "$(v c_larger)" "$DISK_FULL"
check "and keeps the bytes it had" "$(v c_after)" "$(sha "$T/one")"
check "a file removed gives its room back at once" "$(v after_rm | cut -d' ' -f2)" $((1 * M))
check "and a file that fits in it is saved" "$(v e)" ok
# A shard tells the daemon its counts a moment after they move.
refused() { "$BIN" stats drsharequota 2>/dev/null | sed -n 's/^share_commits_quota:\([0-9]*\)$/\1/p' | awk '{ s += $1 } END { print s + 0 }'; }
for _ in $(seq 1 30); do [ "$(refused)" = 2 ] && break; sleep 0.2; done
check "the refusals are counted" "$(refused)" 2
drive_done
