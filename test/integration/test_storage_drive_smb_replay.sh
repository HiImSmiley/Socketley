#!/usr/bin/env bash
# Integration test: a signed SMB request cannot be played again (audit R12-H4). A recorded signed TREE_CONNECT sent a
# second time, one signed with a message id already used, and one with an id far past every credit granted each end
# the connection, as MS-SMB2 3.3.5.2.3 has it; an id skipped within the window is still taken; and a READ of
# 128 KiB that pays one credit is INVALID_PARAMETER while one that pays two is read (3.3.5.2.5).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no sequence window: the replayed frame answered 0x0 with a second tree
#     (before the fix), the old and the far message ids answered too
#   * a window that takes ids only in order: the skipped id refused
#   * no charge check, or one that counts the message's header: the 128 KiB
#     READ with one credit read, or the one with two refused
#   * smbclient's own conversation broken by the window or the grants
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, replayed and out-of-window requests ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbreplay
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbreplay
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c 200000 /dev/urandom > "$T/big"
s3 "$ANN" -o /dev/null -T "$T/big" "$U/fotos/big.bin"
export KA SA PS
out=$("$PY" - <<'PYTHON'
import hashlib, hmac, os, socket, struct
import spnego
port = int(os.environ["PS"])
def hdr(cmd, mid, sid=0, tid=0, charge=0, credits=64):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, charge, 0, cmd, credits, 0, 0, mid, 0, tid, sid, b"\0" * 16)
class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.s.settimeout(10)
        self.mid = 0
        self.key = None
        self.sid = 0
        self.tid = 0
    def raw(self, m):
        self.s.sendall(struct.pack(">I", len(m)) + m)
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
    def signed(self, cmd, body, mid=None, charge=0):
        m = bytearray(hdr(cmd, self.mid if mid is None else mid, self.sid, self.tid, charge) + body)
        if mid is None:
            self.mid += max(charge, 1)
        m[16] |= 0x08
        m[48:64] = hmac.new(self.key, bytes(m), hashlib.sha256).digest()[:16]
        return bytes(m)
    def sign_in(self):
        self.raw(hdr(0, 0) + struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 4, b"G" * 16, 0) + struct.pack("<H", 0x0210))
        self.mid = 1
        ctx = spnego.client(os.environ["KA"], os.environ["SA"], protocol="ntlm")
        def setup(tok):
            a = self.raw(hdr(1, self.mid, self.sid) + struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(tok), 0) + tok)
            self.mid += 1
            self.sid = struct.unpack("<Q", a[40:48])[0]
            off, ln = struct.unpack("<HH", a[68:72])
            return struct.unpack("<I", a[8:12])[0], a[off:off + ln]
        st, ch = setup(ctx.step())
        st, _ = setup(ctx.step(ch))
        self.key = ctx.session_key
        return st
def status(a):
    return "closed" if a is None else "%#x" % struct.unpack("<I", a[8:12])[0]
def tree_body():
    p = ("\\\\127.0.0.1\\fotos").encode("utf-16le")
    return struct.pack("<HHHH", 9, 0, 72, len(p)) + p
c = Conn()
print("signin %#x" % c.sign_in())
tc = c.signed(3, tree_body())
a = c.raw(tc)
print("tree %s" % status(a))
c.tid = struct.unpack("<I", a[36:40])[0]
# CREATE big.bin, at an id three past the next, then READs at the skipped one and after.
name = "big.bin".encode("utf-16le")
create = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x120089, 0x80, 7, 1, 0, 120, len(name), 0, 0) + name
skipped = c.mid
a = c.raw(c.signed(5, create, mid=skipped + 3))
print("create-ahead %s" % status(a))
fid = a[64 + 64:64 + 80]
def read(n, mid, charge):
    body = struct.pack("<HBBIQ16sIIIHHB", 49, 0, 0, n, 0, fid, 0, 0, 0, 0, 0, 0)
    a = c.raw(c.signed(8, body, mid=mid, charge=charge))
    return status(a), (len(a) - 80 if a is not None and status(a) == "0x0" else 0)
print("skipped %s" % read(100, skipped, 0)[0])
print("charge1 %s" % read(131072, skipped + 4, 0)[0])
st, n = read(131072, skipped + 5, 2)
print("charge2 %s %d" % (st, n))
# The recorded TREE_CONNECT again.
print("replay %s" % status(c.raw(tc)))
d = Conn()
d.sign_in()
d.raw(d.signed(13, struct.pack("<HH", 4, 0)))
print("old %s" % status(d.raw(d.signed(13, struct.pack("<HH", 4, 0), mid=1))))
e = Conn()
e.sign_in()
print("far %s" % status(e.raw(e.signed(13, struct.pack("<HH", 4, 0), mid=10 ** 15))))
PYTHON
)
echo "$out" | sed 's/^/  /'
v() { echo "$out" | sed -n "s/^$1 //p"; }
check "the client signs in and connects the share" "$(v signin) $(v tree)" "0x0 0x0"
check "an id skipped within the window is taken later" "$(v create-ahead) $(v skipped)" "0x0 0x0"
check "a 128 KiB READ paying one credit is INVALID_PARAMETER" "$(v charge1)" 0xc000000d
check "and paying two it reads 128 KiB" "$(v charge2)" "0x0 131072"
check "the same signed TREE_CONNECT again ends the connection" "$(v replay)" closed
check "a message id already used ends it" "$(v old)" closed
check "an id far past every credit granted ends it" "$(v far)" closed
check "smbclient's own conversation goes on" "$(smb "$ANN" fotos SMB3_11 'get big.bin /dev/null' | grep -c 'getting file')" 1
check "and over 2.1" "$(smb "$ANN" fotos SMB2_10 'ls' | grep -c 'big.bin')" 1
drive_done
