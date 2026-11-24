#!/usr/bin/env bash
# Integration test: what a client that has not signed in may make the SMB server hold is bounded (audit R12-H1).
# One connection that floods SESSION_SETUP with NTLM NEGOTIATEs of 65,000 bytes, 6,000 of them, leaves the storage
# worker within a few MiB of where it was, each refused or the oldest unfinished sign-in given up; a connection that
# never negotiates is closed after the sign-in time; and a client that signs in afterwards is served as before.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a session kept for every NEGOTIATE, never capped nor expired, each with
#     its client's blob: the worker grows by hundreds of MiB (19 to 506 MB
#     before the fix)
#   * a NEGOTIATE of any size taken in and kept
#   * a connection that sends nothing held for good
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, what a sign-in not yet made may hold ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbsignin
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbsignin
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
WORKER=$(ss -ltnpH "sport = :$PS" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
[ -n "$WORKER" ] || { echo "  FAIL [worker]: no process listens on $PS"; exit 1; }
rss() { sed -n 's/^VmRSS:\s*\([0-9]*\).*/\1/p' "/proc/$WORKER/status"; }
export PS

before=$(rss)
out=$(python3 - <<'PYTHON'
import os, socket, struct, time
port = int(os.environ["PS"])
def hdr(cmd, mid, sid=0, nxt=0):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, cmd, 64, 0, nxt, mid, 0, 0, sid, b"\0" * 16)
class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.mid = 0
    def send(self, raw):
        self.s.sendall(struct.pack(">I", len(raw)) + raw)
    def recv(self):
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
    def negotiate(self):
        body = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, b"G" * 16, 0) + struct.pack("<H", 0x0210)
        self.send(hdr(0, self.mid) + body)
        self.mid += 1
        return self.recv()
def ntlm_negotiate(size):
    # NTLMSSP\0, type 1, flags, then padding as far as `size`.
    m = b"NTLMSSP\0" + struct.pack("<II", 1, 0x62088215) + b"\0" * 16
    return m + b"\0" * max(0, size - len(m))
def setup(blob):
    return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(blob), 0) + blob
def status(m):
    return struct.unpack("<I", m[8:12])[0]
c = Conn()
c.negotiate()
part = setup(ntlm_negotiate(65000))
for f in range(50):
    msgs = []
    for i in range(120):
        pad = (-(64 + len(part))) % 8
        last = i == 119
        nxt = 0 if last else 64 + len(part) + pad
        msgs.append(hdr(1, c.mid, nxt=nxt) + part + (b"" if last else b"\0" * pad))
        c.mid += 1
    c.send(b"".join(msgs))
    if c.recv() is None:
        break
# One the size a client sends is answered with a challenge; the large one was refused.
c2 = Conn()
c2.negotiate()
c2.send(hdr(1, c2.mid) + setup(ntlm_negotiate(65000)))
print("large %#x" % status(c2.recv()))
c3 = Conn()
c3.negotiate()
c3.send(hdr(1, c3.mid) + setup(ntlm_negotiate(40)))
print("small %#x" % status(c3.recv()))
# A connection that never negotiates.
q = socket.create_connection(("127.0.0.1", port))
q.settimeout(20)
t0 = time.monotonic()
try:
    got = q.recv(1)
except socket.timeout:
    got = None
print("silent %s" % ("closed in %d s" % (time.monotonic() - t0) if got == b"" else "kept open"))
PYTHON
)
after=$(rss)
echo "$out" | sed 's/^/  /'
echo "  worker RSS ${before} kB -> ${after} kB"
check "6,000 NEGOTIATEs of 65,000 bytes on one connection leave the worker within 64 MiB" \
    "$([ -n "$before" ] && [ -n "$after" ] && [ $(( after - before )) -lt 65536 ] && echo yes)" yes
check "a NEGOTIATE larger than any client sends is refused" "$(echo "$out" | sed -n 's/^large //p')" 0xc000006d
check "one of a client's size is answered with a challenge" "$(echo "$out" | sed -n 's/^small //p')" 0xc0000016
check "a connection that never negotiates is closed within 15 s" \
    "$(echo "$out" | sed -n 's/^silent closed in \([0-9]*\) s/\1/p' | awk '{ print ($1 <= 15) ? "yes" : "no" }')" yes
check "and a client signs in and lists afterwards" "$(smb "$ANN" fotos SMB3_11 'ls' | grep -c 'blocks')" 1

# Sign-ins begun and finished with real NTLM: of five begun on one connection the oldest is given up, the newest
# goes through; one finished after the sign-in time is refused, one finished at once is not. A sign-in given up is a
# session the server no longer has: its AUTHENTICATE is USER_SESSION_DELETED (MS-SMB2 3.3.5.5, as Windows and Samba
# answer), not taken into a new session.
PY=$(drive_python)
if [ -n "$PY" ]; then
    export KA SA
    out=$("$PY" - <<'PYTHON'
import os, socket, struct, time
import spnego
port = int(os.environ["PS"])
def hdr(cmd, mid, sid=0):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, cmd, 64, 0, 0, mid, 0, 0, sid, b"\0" * 16)
class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.mid = 0
    def call(self, cmd, body, sid=0):
        raw = hdr(cmd, self.mid, sid) + body
        self.mid += 1
        self.s.sendall(struct.pack(">I", len(raw)) + raw)
        n = b""
        while len(n) < 4:
            n += self.s.recv(4 - len(n))
        ln = struct.unpack(">I", n)[0]
        d = b""
        while len(d) < ln:
            d += self.s.recv(ln - len(d))
        return d
    def negotiate(self):
        self.call(0, struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, b"G" * 16, 0) + struct.pack("<H", 0x0210))
    def setup(self, token, sid=0):
        a = self.call(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token, sid)
        st = struct.unpack("<I", a[8:12])[0]
        new_sid = struct.unpack("<Q", a[40:48])[0]
        off, ln = struct.unpack("<HH", a[64 + 4:64 + 8])
        return st, new_sid, a[off:off + ln]
def begin(c):
    ctx = spnego.client(os.environ["KA"], os.environ["SA"], protocol="ntlm")
    st, sid, challenge = c.setup(ctx.step())
    return ctx, sid, challenge
def finish(c, ctx, sid, challenge):
    return c.setup(ctx.step(challenge), sid)[0]
c = Conn()
c.negotiate()
begun = [begin(c) for _ in range(5)]
print("oldest %#x" % finish(c, *begun[0]))
print("newest %#x" % finish(c, *begun[4]))
c2 = Conn()
c2.negotiate()
late = begin(c2)
time.sleep(11.5)
print("late %#x" % finish(c2, *late))
c3 = Conn()
c3.negotiate()
print("prompt %#x" % finish(c3, *begin(c3)))
PYTHON
)
    echo "$out" | sed 's/^/  /'
    check "of five sign-ins begun on one connection the oldest is given up" "$(echo "$out" | sed -n 's/^oldest //p')" 0xc0000203
    check "and the newest goes through" "$(echo "$out" | sed -n 's/^newest //p')" 0x0
    check "a sign-in finished after its time is refused" "$(echo "$out" | sed -n 's/^late //p')" 0xc0000203
    check "and one finished at once is not" "$(echo "$out" | sed -n 's/^prompt //p')" 0x0
fi

drive_done
