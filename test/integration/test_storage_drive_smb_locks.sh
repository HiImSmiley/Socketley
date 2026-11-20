#!/usr/bin/env bash
# Integration test: SMB byte-range locks over a drive of four shards, between clients that land on whichever shard
# the kernel gives them: a lock held on one is met by reads, writes and locks on every other, a lock that waits is
# granted once the holder lets go, and a client that vanishes while it holds one lets it go.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a lock that another connection's read or write inside it does not meet
#     (FILE_LOCK_CONFLICT), on its shard or another
#   * a read or write beside the range that a lock refuses all the same
#   * a lock over another's that is granted (LOCK_NOT_GRANTED), or a shared
#     lock that lets its own holder write
#   * a lock that waits and is never granted once the holder unlocks, or one
#     granted while the holder still has it, signed or sealed as it was asked
#   * a holder killed with -9 whose locks outlive its connection
#   * the Linux kernel client's fcntl locks over two mounts (two connections)
#     that do not exclude each other
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB byte-range locks over four shards ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smblocks
M1=""; M2=""
cleanup() {
    for m in "$M1" "$M2"; do [ -n "$m" ] && { sudo -n umount -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; }; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start smblocks --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c 4096 /dev/zero | tr '\0' 'd' > "$T/db.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/db.bin" "$U/fotos/db.bin"

cat > "$T/smbl.py" <<'PYTHON'
import os, sys, threading, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import (Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel,
                              SMB2LockElement, LockFlags)
from smbprotocol.exceptions import SMBResponseException

# Every other connection is sealed, so an answer that comes late is sealed as its request was.
made = [0]
def tree():
    made[0] += 1
    c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
    c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=made[0] % 2 == 0)
    s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\fotos")
    t.connect()
    return t

RW = (FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.FILE_WRITE_DATA |
      FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES)
def opened(t):
    o = Open(t, "db.bin")
    o.create(ImpersonationLevel.Impersonation, RW, 0x80, 7, CreateDisposition.FILE_OPEN,
             CreateOptions.FILE_NON_DIRECTORY_FILE)
    return o

def el(off, length, flags):
    e = SMB2LockElement()
    e["offset"] = off
    e["length"] = length
    e["flags"] = flags
    return e
EX, SH, FI, UN = (LockFlags.SMB2_LOCKFLAG_EXCLUSIVE_LOCK, LockFlags.SMB2_LOCKFLAG_SHARED_LOCK,
                  LockFlags.SMB2_LOCKFLAG_FAIL_IMMEDIATELY, LockFlags.SMB2_LOCKFLAG_UNLOCK)

def st(fn):
    try:
        fn()
        return "ok"
    except SMBResponseException as e:
        return "%08x" % e.status

# A lock that waits, in a thread of its own: what it came to and when.
def waiter(o, off, length):
    out = {}
    def run():
        out["status"] = st(lambda: o.lock([el(off, length, EX)]))
        out["at"] = time.monotonic()
    th = threading.Thread(target=run, daemon=True)
    th.start()
    return th, out

if sys.argv[1] == "hold":
    # A client that takes a lock and then sleeps until it is killed.
    o = opened(tree())
    o.lock([el(1000, 100, EX | FI)])
    print("locked", flush=True)
    time.sleep(600)
    sys.exit(0)

holder = opened(tree())
print("lock", st(lambda: holder.lock([el(0, 100, EX | FI)])))
others = [opened(tree()) for _ in range(12)]
print("read-in", " ".join(st(lambda o=o: o.read(10, 10)) for o in others))
print("read-beside", " ".join(st(lambda o=o: o.read(100, 10)) for o in others))
print("write-in", " ".join(st(lambda o=o: o.write(b"x", 99)) for o in others))
print("write-beside", " ".join(st(lambda o=o: o.write(b"x", 100)) for o in others))
print("lock-over", " ".join(st(lambda o=o: o.lock([el(50, 1, SH | FI)])) for o in others))
print("holder-writes", st(lambda: holder.write(b"h", 0)))
print("unlock", st(lambda: holder.lock([el(0, 100, UN)])), st(lambda: holder.lock([el(0, 100, UN)])))
print("read-after", " ".join(st(lambda o=o: o.read(10, 10)) for o in others))

# A shared lock: every other reads, nobody writes, the holder neither.
print("shared", st(lambda: holder.lock([el(200, 10, SH | FI)])), st(lambda: holder.write(b"h", 200)),
      st(lambda: others[0].read(200, 10)), st(lambda: others[0].write(b"o", 205)))
holder.lock([el(200, 10, UN)])

# Six waits in turn, each on a connection of its own: pending while the holder has the range, granted once it unlocks.
waits = []
for o in others[:6]:
    holder.lock([el(300, 10, EX | FI)])
    th, out = waiter(o, 300, 10)
    time.sleep(0.4)
    pending = th.is_alive()
    t0 = time.monotonic()
    holder.lock([el(300, 10, UN)])
    th.join(10)
    waits.append("%s/%s/%s" % ("waited" if pending else "early", out.get("status"),
                               "fast" if "at" in out and out["at"] - t0 < 2.5 else "slow"))
    o.lock([el(300, 10, UN)])
print("waits", " ".join(waits))

# A holder killed with -9: its locks go with its connection, and the waiter's is granted.
import subprocess, signal
child = subprocess.Popen([sys.executable, sys.argv[0], "hold"], stdout=subprocess.PIPE, text=True)
print("child", child.stdout.readline().strip())
print("held-by-child", st(lambda: others[7].lock([el(1000, 1, EX | FI)])))
th, out = waiter(others[8], 1000, 100)
time.sleep(0.4)
pending = th.is_alive()
t0 = time.monotonic()
os.kill(child.pid, signal.SIGKILL)
child.wait()
th.join(10)
print("after-kill", "waited" if pending else "early", out.get("status"),
      "fast" if "at" in out and out["at"] - t0 < 2.5 else "slow")
PYTHON

out=$(PS=$PS KA=$KA SA=$SA timeout 120 "$PY" "$T/smbl.py" main 2>&1)
line() { echo "$out" | sed -n "s/^$1 //p"; }
twelve() { printf "$1 %.0s" $(seq 1 12) | sed 's/ $//'; }
check "a client locks a range" "$(line lock)" ok
check "and twelve others' reads inside it meet it" "$(line read-in)" "$(twelve c0000054)"
check "their reads beside it do not" "$(line read-beside)" "$(twelve ok)"
check "their writes inside it meet it" "$(line write-in)" "$(twelve c0000054)"
check "their writes beside it do not" "$(line write-beside)" "$(twelve ok)"
check "their locks over it are not granted" "$(line lock-over)" "$(twelve c0000055)"
check "the holder writes its own exclusive range" "$(line holder-writes)" ok
check "an unlock frees it once, a second finds nothing locked" "$(line unlock)" "ok c000007e"
check "and every other reads it after" "$(line read-after)" "$(twelve ok)"
check "a shared lock: its holder may not write, another reads and may not write" "$(line shared)" \
    "ok c0000054 ok c0000054"
check "a lock that waits is pending, then granted within 2.5 s of the unlock, on six connections" "$(line waits)" \
    "$(printf 'waited/ok/fast %.0s' $(seq 1 6) | sed 's/ $//')"
check "a holder in another process locks" "$(line child)" locked
check "and holds its lock against another connection" "$(line held-by-child)" c0000055
check "and kill -9 lets it go: the waiter is granted" "$(line after-kill)" "waited ok fast"
[ "$FAIL" -eq 0 ] || echo "$out" | tail -8

# ── the kernel's client: fcntl locks through two mounts, two connections ────
if ! command -v mount.cifs >/dev/null 2>&1 || ! sudo -n true 2>/dev/null; then
    echo "  SKIP (part): mounting needs mount.cifs and root through sudo -n"
else
    M1=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
    M2=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
    opts="port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,actimeo=0,nosharesock"
    if sudo -n mount -t cifs "//127.0.0.1/fotos" "$M1" -o "$opts" >"$T/m1.out" 2>&1 &&
       sudo -n mount -t cifs "//127.0.0.1/fotos" "$M2" -o "$opts" >"$T/m2.out" 2>&1; then
        kout=$(timeout 60 python3 - "$M1/db.bin" "$M2/db.bin" 2>&1 <<'PYTHON'
import fcntl, os, sys, threading, time
a = os.open(sys.argv[1], os.O_RDWR)
b = os.open(sys.argv[2], os.O_RDWR)
def tried(fn):
    try:
        fn()
        return "ok"
    except OSError as e:
        return "errno%d" % e.errno
fcntl.lockf(a, fcntl.LOCK_EX | fcntl.LOCK_NB, 100, 0)
print("other", tried(lambda: fcntl.lockf(b, fcntl.LOCK_EX | fcntl.LOCK_NB, 10, 50)))
print("beside", tried(lambda: fcntl.lockf(b, fcntl.LOCK_EX | fcntl.LOCK_NB, 10, 200)))
print("read", tried(lambda: os.pread(b, 10, 20)))
done = {}
def wait():
    fcntl.lockf(b, fcntl.LOCK_EX, 10, 50)
    done["at"] = time.monotonic()
th = threading.Thread(target=wait, daemon=True)
th.start()
time.sleep(0.5)
pending = th.is_alive()
t0 = time.monotonic()
fcntl.lockf(a, fcntl.LOCK_UN, 100, 0)
th.join(15)
print("wait", "waited" if pending else "early", "granted" if "at" in done else "never")
PYTHON
)
        kl() { echo "$kout" | sed -n "s/^$1 //p"; }
        # The kernel gives EACCES for a lock the server does not grant.
check "a lock through one mount refuses the other mount's over it" "$(kl other)" errno13
        check "and not one beside it" "$(kl beside)" ok
        check "the other mount's read inside it meets it" "$(kl read)" errno13
        check "a blocking fcntl lock through the other mount is granted once the first unlocks" "$(kl wait)" \
            "waited granted"
        [ "$FAIL" -eq 0 ] || echo "$kout" | tail -5
    else
        if grep -qi 'no such device\|unknown filesystem' "$T/m1.out"; then
            echo "  SKIP (part): the kernel has no cifs"
        else
            FAIL=$((FAIL+1)); echo "  FAIL [mount]: $(cat "$T/m1.out" "$T/m2.out" 2>/dev/null)"
        fi
    fi
fi

drive_done
