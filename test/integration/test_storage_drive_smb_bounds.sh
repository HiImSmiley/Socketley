#!/usr/bin/env bash
# Integration test: what an SMB client may make the storage hold or work at, before it signs in and after. A
# connection that negotiated and never signed in was let send a frame of 8 MiB and stay for two hours; a pipe's
# answers nobody read grew without end; and a listing's pattern of DOS_STARs cost each name of the folder millions of
# steps, on the loop every client of the shard is served by.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a frame longer than a sign-in's taken before any session: the connection still open after 200 KiB of one
#   * a pipe that keeps every answer: 20,000 WRITEs of NetShareEnumAll all taken, none answered PIPE_BUSY
#   * the refusal breaking the pipe: the share list not read after it
#   * a pattern matched in name squared steps: the listing of 300 long names by a pattern of '<' taking seconds, a
#     request of another client waiting behind it
#   * the matcher changed for patterns a client sends: `ls *.txt` and `ls <"*`-style listings giving other names
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, what a client may make it hold or work at ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbbounds
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbbounds
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/notes.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/readme"
# 300 names of 207 letters, which the pattern below is matched against.
long=$(printf 'a%.0s' $(seq 1 200))
seq 1 300 | xargs -P 16 -I{} curl -s -m 60 -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -X PUT \
    --data-binary x "$U/fotos/long$long{}"
check "the folder has its 300 long names" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=long" | grep -o '<Key>' | wc -l)" 300

export PS KA SA U HERE
"$PY" - > "$T/bounds.out" 2>&1 <<'PYTHON'
import os, socket, struct, sys, time, uuid
sys.path.insert(0, os.environ["HERE"])
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.file_info import FileInformationClass
from smbprotocol.open import (CreateDisposition, CreateOptions, ImpersonationLevel, Open, SMB2ReadRequest,
                              SMB2ReadResponse)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

PORT = int(os.environ["PS"])

# ── a frame before any session ──
c = Connection(uuid.uuid4(), "127.0.0.1", PORT)
c.connect()
sock = c.transport._sock
closed = False
sent = 0
try:
    # The frame's length first: a server that takes no such frame here ends the connection on it.
    sock.sendall(struct.pack(">I", 0x7fffff))
    chunk = b"\0" * 65536
    for _ in range(4):
        time.sleep(0.3)
        sock.sendall(chunk)
        sent += len(chunk)
except OSError:
    closed = True
print("unsigned frame of 8 MiB: %s after %d KiB" % ("closed" if closed else "still open", sent // 1024), flush=True)

def signed_in(share):
    c = Connection(uuid.uuid4(), "127.0.0.1", PORT)
    c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
    s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\%s" % share)
    t.connect()
    return c, s, t

# ── a pipe written and never read ──
def pdu(kind, body):
    return b"\x05\x00" + bytes([kind]) + b"\x03\x10\0\0\0" + struct.pack("<HHI", 16 + len(body), 0, 1) + body
bind = pdu(11, struct.pack("<HHI", 4280, 4280, 0) + b"\x01\0\0\0" + struct.pack("<H", 0) + b"\x01\0" +
           bytes.fromhex("c84f324b7016d30112785a47bf6ee188") + struct.pack("<I", 3) +
           bytes.fromhex("045d888aeb1cc9119fe808002b104860") + struct.pack("<I", 2))
stub = b"\0" * 4 + b"\x01\0\0\0\x01\0\0\0"
ask = pdu(0, struct.pack("<IHH", len(stub), 0, 15) + stub)
c, s, t = signed_in("IPC$")
p = Open(t, "srvsvc")
p.create(ImpersonationLevel.Impersonation, 0x0012019f, 0, 7, CreateDisposition.FILE_OPEN, 0)
p.write(bind, 0)
taken, status = 0, 0
for _ in range(20000):
    try:
        p.write(ask, 0)
        taken += 1
    except SMBResponseException as e:
        status = e.status
        break
print("pipe: %d writes taken, then %08x" % (taken, status), flush=True)
def pipe_read(n):
    # BUFFER_OVERFLOW (0x80000005) carries the bytes that fit, more waiting behind them.
    q = SMB2ReadRequest()
    q["length"], q["offset"], q["file_id"], q["padding"] = n, 0, p.file_id, b"\x50"
    sent_q = c.send(q, s.session_id, t.tree_connect_id)
    try:
        h = c.receive(sent_q)
    except SMBResponseException as e:
        if e.status != 0x80000005:
            raise
        h = e.header
    a = SMB2ReadResponse()
    a.unpack(h["data"].get_value())
    return a["buffer"].get_value()
# Until a read brings less than it asked for: one of an empty pipe would wait for the next answer.
got = b""
for _ in range(64):
    more = pipe_read(65536)
    got += more
    if len(more) < 65536:
        break
print("pipe: read %s the share list" % ("with" if "fotos".encode("utf-16-le") in got else "without"), flush=True)
try:
    p.write(ask, 0)
    print("pipe: takes a request again", flush=True)
except SMBResponseException as e:
    print("pipe: still %08x" % e.status, flush=True)

# ── a listing by a pattern of DOS_STARs, and another client's request beside it ──
import subprocess, threading
c, s, t = signed_in("fotos")
d = Open(t, "")
d.create(ImpersonationLevel.Impersonation, 0x00100081, 0x10, 7, CreateDisposition.FILE_OPEN,
         CreateOptions.FILE_DIRECTORY_FILE)
def listing(pattern):
    try:
        return [e["file_name"].get_value().decode("utf-16-le")
                for e in d.query_directory(pattern, FileInformationClass.FILE_NAMES_INFORMATION, flags=1)]
    except SMBResponseException as e:
        return "%08x" % e.status
print("ls: %s" % [listing(x) for x in ("*.txt", "<.txt", "r*", ">>>>>>", "READ??", 'readme"')], flush=True)
beside = []
def other():
    for _ in range(20):
        t0 = time.monotonic()
        subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "30", os.environ["U"] + "/"], check=False)
        beside.append(time.monotonic() - t0)
        time.sleep(0.05)
th = threading.Thread(target=other)
th.start()
t0 = time.monotonic()
hostile = listing("<" * 254 + "\x01")
took = time.monotonic() - t0
th.join()
print("hostile listing: %s in %.2f s, the slowest request beside it %.2f s" % (hostile, took, max(beside)), flush=True)
PYTHON
sed 's/^/  /' "$T/bounds.out" | cut -c1-200
check "a frame of 8 MiB before any session ends the connection" \
    "$(grep -c '^unsigned frame of 8 MiB: closed' "$T/bounds.out")" 1
# STATUS_PIPE_BUSY 0xc00000ae
check "a pipe written and never read is PIPE_BUSY before 20,000 answers are kept" \
    "$(awk '/^pipe: [0-9]+ writes taken, then c00000ae/ && $2 + 0 < 20000 {print "yes"}' "$T/bounds.out")" yes
check "its answers are read, the share list among them" "$(grep -c '^pipe: read with the share list' "$T/bounds.out")" 1
check "and it takes a request again" "$(grep -c '^pipe: takes a request again' "$T/bounds.out")" 1
check "a client's own patterns list what they did (*.txt, <.txt, r*, six DOS_QM, READ??, readme and DOS_DOT)" \
    "$(grep '^ls:' "$T/bounds.out")" "ls: [['notes.txt'], ['notes.txt'], ['readme'], ['readme'], ['readme'], ['readme']]"
# STATUS_NO_SUCH_FILE 0xc000000f: no name matches.
check "a pattern of 254 DOS_STARs over 300 long names is answered at once" \
    "$(awk '/^hostile listing: c000000f in/ && $5 + 0 < 1.0 {print "yes"}' "$T/bounds.out")" yes
check "and nobody else waits on it" "$(awk '/^hostile listing/ && $(NF-1) + 0 < 1.0 {print "yes"}' "$T/bounds.out")" yes
drive_done
