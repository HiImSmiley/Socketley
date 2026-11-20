#!/usr/bin/env bash
# Integration test: what a signed-in SMB client may make the server hold and do is bounded (audit R12-H8, H9, H10).
# A LOCK of more than 64 ranges is refused at once instead of holding the worker's loop while it walks every lock the
# key holds (another client's ECHO is answered meanwhile), a key's 4,097th lock and a session's 16,385th open are refused, an unsigned CANCEL leaves a signed session's waiting
# lock waiting, and a VALIDATE_NEGOTIATE_INFO that differs from what was negotiated ends the connection unanswered.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no bound on a LOCK's elements below the shard message's 4,096 nor on a
#     key's 65,536 locks: sixteen LOCKs of 4,096 ranges taken, each walking
#     every lock held, and every read and write of the key after them walks
#     65,536 (before the fix); the 4,097th lock of a key taken
#   * no bound on opens: the 16,385th CREATE answered 0x0
#   * CANCEL acted on before the signature: the unsigned one ends the wait
#     with STATUS_CANCELLED
#   * a VALIDATE_NEGOTIATE mismatch answered ACCESS_DENIED and the connection
#     kept, as before the fix; or every one ending it: the matching one too
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, what a signed-in session may hold ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
"$PY" -c 'from cryptography.hazmat.primitives.cmac import CMAC' 2>/dev/null || { echo "  SKIP: no cryptography"; exit 0; }
daemon_isolate smbbounds
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbbounds
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'locked' "$U/fotos/db.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'locked' "$U/fotos/db2.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'waits' "$U/fotos/w.bin"
export KA SA PS
out=$("$PY" - <<'PYTHON'
import hashlib, hmac, os, socket, struct, time
import spnego
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms
port = int(os.environ["PS"])
def hdr(cmd, mid, sid=0, tid=0, flags=0, aid=None, charge=0):
    if aid is None:
        return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, charge, 0, cmd, 64, flags, 0, mid, 0, tid, sid, b"\0" * 16)
    return b"\xfeSMB" + struct.pack("<HHIHHIIQQQ16s", 64, charge, 0, cmd, 64, flags | 2, 0, mid, aid, sid, b"\0" * 16)
def kdf(key, label, ctx):
    return hmac.new(key, struct.pack(">I", 1) + label + b"\0" + ctx + struct.pack(">I", 128), hashlib.sha256).digest()[:16]
class Conn:
    def __init__(self, dialect=0x0210):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.s.settimeout(20)
        self.dialect, self.mid, self.sid, self.tid, self.key = dialect, 0, 0, 0, None
    def send(self, m):
        self.s.sendall(struct.pack(">I", len(m)) + m)
    def recv(self, timeout=20):
        self.s.settimeout(timeout)
        try:
            n = b""
            while len(n) < 4:
                c = self.s.recv(4 - len(n))
                if not c:
                    return None
                n += c
            ln = struct.unpack(">I", n)[0]
            d = b""
            while len(d) < ln:
                c = self.s.recv(ln - len(d))
                if not c:
                    return None
                d += c
            return d
        except socket.timeout:
            return b"timeout"
        except ConnectionResetError:
            return None
    def sign(self, m):
        m = bytearray(m)
        m[16] |= 0x08
        m[48:64] = b"\0" * 16
        if self.dialect >= 0x0300:
            c = CMAC(algorithms.AES(self.key))
            c.update(bytes(m))
            m[48:64] = c.finalize()
        else:
            m[48:64] = hmac.new(self.key, bytes(m), hashlib.sha256).digest()[:16]
        return bytes(m)
    def call(self, cmd, body, signed=True, **kw):
        m = hdr(cmd, self.mid, self.sid, self.tid, **kw) + body
        self.mid += max(kw.get("charge", 0), 1)
        self.send(self.sign(m) if signed else m)
    def answer(self, timeout=20):
        while True:
            a = self.recv(timeout)
            if a is None or a == b"timeout" or not (struct.unpack("<I", a[8:12])[0] == 0x103 and
                                                    struct.unpack("<I", a[16:20])[0] & 2):
                return a
    def sign_in(self):
        self.send(hdr(0, 0) + struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 4, b"G" * 16, 0) + struct.pack("<H", self.dialect))
        self.recv()
        self.mid = 1
        ctx = spnego.client(os.environ["KA"], os.environ["SA"], protocol="ntlm")
        def setup(tok):
            self.send(hdr(1, self.mid, self.sid) + struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(tok), 0) + tok)
            self.mid += 1
            a = self.recv()
            self.sid = struct.unpack("<Q", a[40:48])[0]
            off, ln = struct.unpack("<HH", a[68:72])
            return a[off:off + ln]
        setup(ctx.step(setup(ctx.step())))
        k = ctx.session_key
        self.key = kdf(k, b"SMB2AESCMAC\0", b"SmbSign\0") if self.dialect >= 0x0300 else k
        p = "\\\\127.0.0.1\\fotos".encode("utf-16le")
        self.call(3, struct.pack("<HHHH", 9, 0, 72, len(p)) + p)
        self.tid = struct.unpack("<I", self.recv()[36:40])[0]
    def create(self, name):
        n = name.encode("utf-16le")
        self.call(5, struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x12019f, 0x80, 7, 1, 0, 120, len(n), 0, 0) + n)
        a = self.answer()
        return struct.unpack("<I", a[8:12])[0], a[128:144]
def st(a):
    return "closed" if a is None else "timeout" if a == b"timeout" else "%#x" % struct.unpack("<I", a[8:12])[0]
def lock_body(fid, ranges, flags):
    b = struct.pack("<HHI16s", 48, len(ranges), 0, fid)
    return b + b"".join(struct.pack("<QQII", o, l, flags, 0) for o, l in ranges)

a = Conn(); a.sign_in()
e = Conn(); e.sign_in()
s, fid = a.create("db.bin")
# Sixteen LOCKs of 4,096 shared ranges each, and an ECHO from another connection while they are taken.
t0 = time.monotonic()
for r in range(16):
    a.call(10, lock_body(fid, [((r * 4096 + i) * 2, 1) for i in range(4096)], 1 | 0x10))
e.call(13, struct.pack("<HH", 4, 0))
ea = e.answer(120)
echo = time.monotonic() - t0
got = {}
for r in range(16):
    k = st(a.answer(120))
    got[k] = got.get(k, 0) + 1
print("lock4096 " + " ".join("%s:%d" % kv for kv in sorted(got.items())))
print("echo %s %.2f" % (st(ea), echo))
# A key holds 4,096 locks: 64 LOCKs of 64 ranges, then one more range.
s, f2 = a.create("db2.bin")
got = {}
for r in range(64):
    a.call(10, lock_body(f2, [((r * 64 + i) * 2, 1) for i in range(64)], 1 | 0x10))
    k = st(a.answer())
    got[k] = got.get(k, 0) + 1
a.call(10, lock_body(f2, [(1 << 30, 1)], 1 | 0x10))
print("lock64 " + " ".join("%s:%d" % kv for kv in sorted(got.items())) + " then " + st(a.answer()))
# Opens: 16,384 per session, the first one among them.
got = {}
for i in range(1, 16385):
    s, _ = a.create("db.bin")
    got[s] = got.get(s, 0) + 1
print("opens " + " ".join("%#x:%d" % kv for kv in sorted(got.items())))
# An unsigned CANCEL of a waiting lock: the wait goes on; the signed one ends it.
b = Conn(); b.sign_in()
s, fa = b.create("w.bin")
c = Conn(); c.sign_in()
s, fc = c.create("w.bin")
b.call(10, lock_body(fa, [(1 << 40, 1)], 2 | 0x10))
b.answer()
c.call(10, lock_body(fc, [(1 << 40, 1)], 2))
interim = c.recv()
aid = struct.unpack("<Q", interim[32:40])[0]
c.call(12, struct.pack("<HH", 4, 0), signed=False, aid=aid)
print("unsigned-cancel %s" % st(c.recv(2)))
c.call(12, struct.pack("<HH", 4, 0), aid=aid)
print("signed-cancel %s" % st(c.recv(5)))
# VALIDATE_NEGOTIATE_INFO, over 3.0: as negotiated, then changed.
def validate(caps):
    d = Conn(0x0300); d.sign_in()
    inp = struct.pack("<I16sHHH", caps, b"G" * 16, 1, 1, 0x0300)
    body = struct.pack("<HHI16sIIIIIIII", 57, 0, 0x00140204, b"\xff" * 16, 120, len(inp), 0, 0, 0, 24, 1, 0) + inp
    d.call(11, body)
    return st(d.recv(5))
print("validate-same %s" % validate(4))
print("validate-changed %s" % validate(0))
PYTHON
)
echo "$out" | sed 's/^/  /'
v() { echo "$out" | sed -n "s/^$1 //p"; }
check "a LOCK of 4,096 ranges is refused, each of sixteen" "$(v lock4096)" "0xc000009a:16"
check "and another client's ECHO meanwhile is answered within 0.5 s (0.14 s on 654fb614e)" \
    "$(v echo | awk '{ print ($1 == "0x0" && $2 < 0.5) ? "yes" : "no: " $0 }')" yes
check "a key takes 4,096 locks in LOCKs of 64, and no more" "$(v lock64)" "0x0:64 then 0xc000009a"
check "a session opens 16,384 files and no more (two were open)" "$(v opens)" "0x0:16382 0xc000009a:2"
check "an unsigned CANCEL leaves the lock waiting" "$(v unsigned-cancel)" timeout
check "a signed one ends it" "$(v signed-cancel)" 0xc0000120
check "a VALIDATE_NEGOTIATE as negotiated is answered" "$(v validate-same)" 0x0
check "one that differs ends the connection unanswered" "$(v validate-changed)" closed
check "and the drive serves smbclient afterwards" "$(smb "$ANN" fotos SMB3_11 'ls' | grep -c 'db.bin')" 1
drive_done
