#!/usr/bin/env bash
# Integration test: a drive's connection that does not sign in ends after a minute. An SMB connection that had
# negotiated, and an FTP control connection that had been greeted, stayed for as long as the idle timeout the drives
# are held to (two hours for SMB, fifteen minutes for FTP, each NOOP beginning them again), each holding one of the
# listener's places: 1,024 of them a shard and no client with a password was served.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no bound but the idle timeout: the SMB connection without a session, or the FTP one without a sign-in, still
#     open after 75 seconds
#   * an FTP connection kept by a NOOP or a new USER every few seconds
#   * the bound taking sessions: a signed-in SMB session or FTP session ended with them
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a connection that does not sign in ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate unsigned
trap 'daemon_stop' EXIT
daemon_start "$BIN"
PF=$((SL_PORT_BASE + 1934))
drive_start unsigned --ftp "127.0.0.1:$PF"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/a.txt"

export PS PF KA SA
"$PY" - > "$T/deadline.out" 2>&1 <<'PYTHON'
import os, socket, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.open import CreateDisposition, CreateOptions, ImpersonationLevel, Open
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

def ftp(sign_in=False):
    s = socket.create_connection(("127.0.0.1", int(os.environ["PF"])), timeout=10)
    f = s.makefile("rwb", buffering=0)
    f.readline()
    if sign_in:
        for line in ("USER " + os.environ["KA"], "PASS " + os.environ["SA"]):
            f.write((line + "\r\n").encode())
            f.readline()
    return s, f

def ftp_alive(f, verb):
    try:
        f.write((verb + "\r\n").encode())
        line = f.readline()
        return bool(line) and not line.startswith(b"421")
    except OSError:
        return False

# Negotiated and no more; signed in; and the same three over FTP, one of them kept busy.
bare = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"])); bare.connect()
held = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"])); held.connect()
hs = Session(held, os.environ["KA"], os.environ["SA"], require_encryption=False); hs.connect()
ht = TreeConnect(hs, r"\\127.0.0.1\fotos"); ht.connect()
quiet_s, quiet = ftp()
busy_s, busy = ftp()
in_s, signed = ftp(True)
start = time.monotonic()
kept = True
while time.monotonic() - start < 75:
    time.sleep(5)
    kept = ftp_alive(busy, "USER somebody" if int(time.monotonic() - start) % 10 < 5 else "NOOP") and kept
def smb_alive(c, sid=0):
    try:
        c.echo(sid=sid)
        return True
    except Exception:
        return False
print("smb without a session: %s" % ("open" if smb_alive(bare) else "closed"))
print("smb signed in: %s" % ("open" if smb_alive(held, hs.session_id) else "closed"))
print("ftp not signed in, quiet: %s" % ("open" if ftp_alive(quiet, "NOOP") else "closed"))
print("ftp not signed in, sending USER and NOOP: %s" % ("open" if kept and ftp_alive(busy, "NOOP") else "closed"))
print("ftp signed in: %s" % ("open" if ftp_alive(signed, "NOOP") else "closed"))
PYTHON
sed 's/^/  /' "$T/deadline.out" | head -8
check "an SMB connection that never signed in is closed within 75 s" "$(grep -c '^smb without a session: closed' "$T/deadline.out")" 1
check "a signed-in SMB session is not" "$(grep -c '^smb signed in: open' "$T/deadline.out")" 1
check "an FTP connection that never signed in is closed" "$(grep -c '^ftp not signed in, quiet: closed' "$T/deadline.out")" 1
check "one that keeps sending USER and NOOP too" "$(grep -c '^ftp not signed in, sending USER and NOOP: closed' "$T/deadline.out")" 1
check "a signed-in FTP session is not" "$(grep -c '^ftp signed in: open' "$T/deadline.out")" 1
drive_done
