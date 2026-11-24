#!/usr/bin/env bash
# Integration test: a commit made in place is the file's last commit to the commit after it -- not another client's
# change. One open over NFS writes a file through three commits (each fsync is one): most of it (a rename commit), a
# few bytes (a commit in place), and most of it again (a rename commit, which asks whether the key is still its last
# commit). The file must end as written, with no conflict copy beside it. The fio test of reads while commits land (test_storage_drive_smb_read_while_committed.sh) found it as zero
# blocks: from 494f0431e every commit after one in place went beside the file, which kept a commit of it made midway.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the commit in place not recorded as the staging's last commit (conflicted() comparing the key with the commit
#     before it): "f.bin (conflict ...)" in the bucket, f.bin without its last bytes
#   * the same after a truncation (a shrunk file's next commit is a rename commit): a conflict copy beside g.bin
#   * the commits not made as named (no commit in place at all): the store's counter of commits in place unchanged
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
drive_start drinplace --nfs "127.0.0.1:$PN" --shares "$T/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c $((3 << 20)) /dev/urandom > "$T/base"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/base" "$U/fotos/f.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/base" "$U/fotos/g.bin"
MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
sudo -n mount -t nfs4 127.0.0.1:/fotos "$MNT" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=600,actimeo=0" > "$T/mount.out" 2>&1 ||
    { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
in_place() { "$BIN" stats drinplace 2>/dev/null | sed -n 's/^share_commits_in_place[: =]*\([0-9]*\).*/\1/p' | head -1; }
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
drive_done
