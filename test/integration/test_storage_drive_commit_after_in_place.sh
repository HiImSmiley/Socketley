#!/usr/bin/env bash
# Integration test: a commit made in place is the file's last commit to the commit after it -- not another client's
# change. One open over NFS writes a file through three commits (each fsync is one): most of it (a rename commit), a
# few bytes (a commit in place), and most of it again (a rename commit, which asks whether the key is still its last
# commit) -- on two shards, where a COMMIT is a commit. The file must end as written, with no conflict copy beside it. The fio test of reads while commits land (test_storage_drive_smb_read_while_committed.sh) found it as zero
# blocks: from 494f0431e every commit after one in place went beside the file, which kept a commit of it made midway.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the commit in place not recorded as the staging's last commit (conflicted() comparing the key with the commit
#     before it): "f.bin (conflict ...)" in the bucket, f.bin without its last bytes
#   * the same after a truncation (a shrunk file's next commit is a rename commit): a conflict copy beside g.bin
#   * the commits not made as named (no commit in place at all): the store's counter of commits in place unchanged
#   * a commit streamed as a put (a bucket that seals its objects) not recorded either: the next commit's quota judged
#     as if the key held nothing, the whole file counted again -- its fsync refused (EDQUOT) in a share the file fits
#     in twice over
#   * an NFS COMMIT answering ok for a commit the store refused (the share's quota): the client's fsync of a file past
#     the quota succeeding while its bytes are never kept
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a commit in place is the file's last commit to the next ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs sudo -n"; exit 0; }
daemon_isolate drinplace
MNT=""
cleanup() { [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PN=$((SL_PORT_BASE + 1951))
printf '[fotos]\nbucket = fotos\nfrom   = 127.0.0.0/8\nsquash = %s\n' "$KA" > "$T/shares"
printf '[sealed]\nbucket = sealed\nfrom   = 127.0.0.0/8\nsquash = %s\nquota  = 7M\n' "$KA" >> "$T/shares"
head -c 32 /dev/urandom > "$T/sse.key"; chmod 600 "$T/sse.key"
# Two shards: with one, an NFS COMMIT makes the bytes durable without a version (ada085e0f, durable_defers), and the
# open would have one commit, its CLOSE; with more, every COMMIT is a commit, which this test needs three of.
drive_start drinplace --nfs "127.0.0.1:$PN" --shares "$T/shares" --sse-key-file "$T/sse.key" --shards 2
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c $((3 << 20)) /dev/urandom > "$T/base"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/base" "$U/fotos/f.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/base" "$U/fotos/g.bin"
MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
sudo -n mount -t nfs4 127.0.0.1:/fotos "$MNT" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=600,actimeo=0" > "$T/mount.out" 2>&1 ||
    { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
# A counter summed over the shards, each of which says its own.
counter() { "$BIN" stats drinplace 2>/dev/null | awk -F: -v k="$1" '$1 == k {n += $2} END {print n + 0}'; }
in_place() { counter share_commits_in_place; }
before=$(in_place)
# One open, three commits: 2 MiB of 3 (a rename commit), 4 KiB (in place), 2 MiB again (a rename commit).
# And g.bin: the same two, then a truncation (SETATTR size), which a commit in place never follows (a rename commit).
sudo -n python3 - "$MNT" "$T" "$T/base" <<'PY'
import os, sys
mnt, out, base_path = sys.argv[1:4]
def run(name, last):
    want = bytearray(open(base_path, "rb").read())
    def put(f, off, data):
        os.pwrite(f, data, off)
        want[off:off + len(data)] = data
    f = os.open(os.path.join(mnt, name), os.O_RDWR)
    put(f, 0, os.urandom(2 << 20)); os.fsync(f)
    put(f, 2621440, os.urandom(4096)); os.fsync(f)
    if last == "write":
        put(f, 1048576, os.urandom(2 << 20))
    else:
        os.ftruncate(f, 2621440 + 1024)
        del want[2621440 + 1024:]
    os.fsync(f)
    os.close(f)
    open(os.path.join(out, name + ".want"), "wb").write(bytes(want))
run("f.bin", "write")
run("g.bin", "truncate")
PY
sudo -n chown "$(id -u)" "$T/f.bin.want" "$T/g.bin.want"
sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
sleep 1
after=$(in_place)
# (A binary that counts them says a commit was made in place.)
[ -n "$after" ] && check "a commit was made in place (share_commits_in_place)" "$([ "$after" -gt "${before:-0}" ] && echo yes)" yes
check "no conflict copy beside either file" "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -o '<Key>[^<]*</Key>' | tr '\n' ' ')" "<Key>f.bin</Key> <Key>g.bin</Key> "
check "f.bin is every byte written" "$(s3 "$ANN" "$U/fotos/f.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/f.bin.want")"
check "and g.bin, truncated after its commit in place" "$(s3 "$ANN" "$U/fotos/g.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/g.bin.want")"

# A bucket that seals every object commits a drive's file by streaming it as a put. One open, three commits of the
# 3 MiB file in a share of 7 MiB: each is the file's last to the next, so none of them grows the share.
s3 "$ANN" -o /dev/null -X PUT "$U/sealed"
s3 "$ANN" -o /dev/null -X PUT --data '<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>' "$U/sealed?encryption"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/base" "$U/sealed/s.bin"
streamed() { counter share_commits_stream; }
s_before=$(streamed)
MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
sudo -n mount -t nfs4 127.0.0.1:/sealed "$MNT" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=600,actimeo=0" > "$T/mount.out" 2>&1 ||
    { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
sudo -n python3 - "$MNT" "$T" "$T/base" > "$T/sealed.out" 2>&1 <<'PY'
import os, sys
mnt, out, base_path = sys.argv[1:4]
want = bytearray(open(base_path, "rb").read())
f = os.open(os.path.join(mnt, "s.bin"), os.O_RDWR)
said = []
for i in range(3):
    data = os.urandom(1 << 20)
    os.pwrite(f, data, i << 20)
    want[i << 20:(i + 1) << 20] = data
    try:
        os.fsync(f)
        said.append("ok")
    except OSError as e:
        said.append(os.strerror(e.errno))
open(os.path.join(out, "s.bin.want"), "wb").write(bytes(want))
print("fsyncs " + " ".join(said))
# Then past the share's quota: 8 MiB in 7. The commit is refused, and the client's fsync says so.
os.pwrite(f, os.urandom(5 << 20), 3 << 20)
try:
    os.fsync(f)
    print("over quota ok")
except OSError as e:
    print("over quota " + os.strerror(e.errno))
try:
    os.close(f)
except OSError:
    pass
PY
sudo -n chown "$(id -u)" "$T/s.bin.want"
sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
sleep 1
s_after=$(streamed)
[ -n "$s_after" ] && check "the sealed file's commits were streamed as puts (share_commits_stream)" "$([ "$s_after" -gt "${s_before:-0}" ] && echo yes)" yes
check "every commit of the sealed file in its 7 MiB share was taken" "$(grep '^fsyncs' "$T/sealed.out")" "fsyncs ok ok ok"
check "a commit past the share's quota fails the client's fsync (EDQUOT), not lost behind an ok" "$(grep '^over quota' "$T/sealed.out")" "over quota Disk quota exceeded"
check "and the sealed file is every byte its commits took" "$(s3 "$ANN" "$U/sealed/s.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/s.bin.want")"
check "with no conflict copy beside it" "$(s3 "$ANN" "$U/sealed?list-type=2" | grep -o '<Key>[^<]*</Key>' | tr '\n' ' ')" "<Key>s.bin</Key> "
drive_done
