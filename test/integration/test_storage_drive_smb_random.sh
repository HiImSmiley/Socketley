#!/usr/bin/env bash
# Integration test: 4 KiB writes and reads at random places of a 256 MiB file that is already an object, sixteen
# at a time, through a kernel mount: answered at a disk's pace, the store writing what was written and not the file
# again, every read the bytes written so far, and S3 reading exactly the file the writes made once it is closed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a write after a commit that copies the object into a new staging before
#     it lands, one staging for each of the frames in flight: a few a second
#     where thousands are had (the floor is 1000 a second; 8 on 091248ecc),
#     and the worker writing the whole file again for each (4.3 GB for 180 KB;
#     the bound is three times what was written, for a commit in place meanwhile;
#     write_bytes, which a file system in memory does not count: skipped there)
#   * a staging that reads its unwritten ranges from the wrong place: a read
#     that is not the model's bytes; or a commit that leaves them out: S3's
#     bytes not the file's
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, random 4 KiB writes and reads, 16 deep, in a 256 MiB object ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbrand
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start smbrand --fsync interval
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
MNT=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
sudo -n mount -t cifs "//127.0.0.1/fotos" "$MNT" \
    -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,actimeo=0,nobrl" \
    >"$T/mount.out" 2>&1 || { grep -qi 'no such device' "$T/mount.out" && { echo "  SKIP: no cifs"; exit 0; }
                              FAIL=1; echo "  FAIL [mount]: $(cat "$T/mount.out")"; drive_done; exit 1; }
WORKER=$(ss -ltnpH "sport = :$PS" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
[ -n "$WORKER" ] || { echo "  FAIL [worker]: no process listens on $PS"; exit 1; }

# The file made first, and waited for until S3 reads it, so the writes after are writes into a committed object.
python3 - "$MNT/rand.bin" "$T/model.bin" <<'PYTHON'
import os, sys
chunk = os.urandom(1 << 20)
with open(sys.argv[1], "wb") as f, open(sys.argv[2], "wb") as m:
    for _ in range(256):
        f.write(chunk)
        m.write(chunk)
PYTHON
want=$(drive_etag "$T/model.bin")
for _ in $(seq 1 300); do
    [ "$(s3 "$ANN" -I "$U/fotos/rand.bin" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: "\(.*\)"/\1/p')" = "$want" ] && break
    sleep 0.1
done
# Then sixteen threads, as a queue 16 deep, each writing 4 KiB and reading 4 KiB at random places of its own blocks
# for 10 s, the writes kept in a model the reads are held to.
out=$(python3 - "$MNT/rand.bin" "$T/model.bin" "/proc/$WORKER/io" <<'PYTHON'
import os, random, sys, threading, time
path, model, io = sys.argv[1], sys.argv[2], sys.argv[3]
size, block, depth = 256 << 20, 4096, 16
def wrote():
    for line in open(io):
        if line.startswith("write_bytes:"):
            return int(line.split()[1])
fd = os.open(path, os.O_RDWR)
md = os.open(model, os.O_RDWR)
done, wrong = [0] * depth, [0] * depth
def run(i):
    rng = random.Random(7 + i)
    while time.monotonic() - t0 < 10:
        off = (rng.randrange(size // block // depth) * depth + i) * block
        data = rng.randbytes(block)
        os.pwrite(fd, data, off)
        os.pwrite(md, data, off)
        off = (rng.randrange(size // block // depth) * depth + i) * block
        if os.pread(fd, block, off) != os.pread(md, block, off):
            wrong[i] += 1
        done[i] += 1
before = wrote()
t0 = time.monotonic()
threads = [threading.Thread(target=run, args=(i,)) for i in range(depth)]
for t in threads: t.start()
for t in threads: t.join()
took = time.monotonic() - t0
after = wrote()
t1 = time.monotonic()
os.close(fd)
os.close(md)
n = sum(done)
print("iops %d" % (2 * n / took))
print("wrote %d of %d" % (after - before, n * block))
print("wrong %d" % sum(wrong))
print("close %.1f" % (time.monotonic() - t1))
PYTHON
)
echo "$out" | sed 's/^/  /'
iops=$(echo "$out" | sed -n 's/^iops //p')
read -r got _ was <<<"$(echo "$out" | sed -n 's/^wrote //p')"
check "4 KiB writes and reads in a committed file are answered at over 1000 a second" "$([ "${iops:-0}" -ge 1000 ] && echo yes)" yes
check "and every read is the bytes the writes so far made" "$(echo "$out" | sed -n 's/^wrong //p')" 0
if [ "$(stat -f -c %T "$T")" = tmpfs ]; then
    echo "  SKIP (2 checks): $T is tmpfs, whose writes no block device counts in write_bytes"
else
    # A client that stalls a second has its file committed meanwhile, in place, which writes the changes twice more.
    check "and the worker writes less than three times what was written meanwhile" \
        "$([ -n "$got" ] && [ "$got" -lt $(( 3 * was + 8388608 )) ] && echo yes)" yes
    # And the process measured is the one that writes, or the bound above says nothing: the writes reach its staging
    # file, overlapping ones once.
    check "and at least half of it" "$([ -n "$got" ] && [ "$got" -ge $(( was / 2 )) ] && echo yes)" yes
fi
settled=""
for _ in $(seq 1 60); do
    [ "$(s3 "$ANN" "$U/fotos/rand.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/model.bin")" ] && { settled=yes; break; }
    sleep 0.5
done
check "once closed, S3 reads exactly the file the writes made" "$settled" yes

drive_done
