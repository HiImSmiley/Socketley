#!/usr/bin/env bash
# Integration test: SMB passwords cannot be guessed without limit (audit R12-H5). Wrong passwords from one address,
# each on a connection of its own and spread over both shards, are answered LOGON_FAILURE ten times and then
# ACCOUNT_LOCKED_OUT, the right one too, while another user's right password from elsewhere is not; and a peer on an
# address of the Internet is closed before it negotiates, while one on a private network is answered.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no count at all: 2,000 wrong passwords all LOGON_FAILURE and the right
#     one let in at once (before the fix)
#   * a count per shard: a client spreading its connections over two shards
#     gets twenty tries, not ten
#   * a count that a held sign-in does not give back, or that bars every
#     address: a right password from 127.0.0.2 refused
#   * the address of the Internet answered NEGOTIATE, or a private one refused
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, password guessing and public peers ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }

if [ "${1:-}" = "--public" ]; then
    # Inside a network namespace of its own: 8.8.8.8 and 10.9.9.9 are this machine's, so a client can come from each.
    ip link set lo up && ip addr add 8.8.8.8/32 dev lo && ip addr add 10.9.9.9/32 dev lo || exit 3
    daemon_isolate smbpublic
    trap 'daemon_stop' EXIT
    daemon_start "$BIN"
    T="$SOCKETLEY_TMPD"; P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932))
    printf '[ann]\n%s\n' "$KA:$SA" > "$T/creds"
    "$BIN" create storage pub -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "$PS" -s >/dev/null 2>&1 || exit 3
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/10.9.9.9/$PS") 2>/dev/null && break; sleep 0.1; done
    export PS
    python3 - <<'PYTHON'
import os, socket, struct
port = int(os.environ["PS"])
def ask(addr):
    s = socket.socket()
    s.bind((addr, 0))
    s.settimeout(5)
    try:
        s.connect((addr, port))
        body = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, b"G" * 16, 0) + struct.pack("<H", 0x0210)
        raw = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"\0" * 16) + body
        s.sendall(struct.pack(">I", len(raw)) + raw)
        got = s.recv(4)
        return "answered" if len(got) == 4 else "closed"
    except (ConnectionResetError, BrokenPipeError):
        return "closed"
    except socket.timeout:
        return "silent"
print("public %s" % ask("8.8.8.8"))
print("private %s" % ask("10.9.9.9"))
PYTHON
    grep -c 'SMB refused a connection from 8.8.8.8' "$SOCKETLEY_DLOG" | sed 's/^/logged /'
    exit 0
fi

daemon_isolate smbguess
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbguess --shards 2
export KA SA KB SB PS
out=$("$PY" - <<'PYTHON'
import os, socket, struct, subprocess
import spnego
port = int(os.environ["PS"])
def hdr(cmd, mid, sid=0):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, cmd, 64, 0, 0, mid, 0, 0, sid, b"\0" * 16)
class Conn:
    def __init__(self, src="127.0.0.1"):
        self.s = socket.socket()
        self.s.bind((src, 0))
        self.s.connect(("127.0.0.1", port))
        self.mid = 0
        # A client of its own: every connection of one ClientGuid is served by one shard, so each its own to spread.
        self.guid = os.urandom(16)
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
    def setup(self, token, sid=0):
        a = self.call(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token, sid)
        off, ln = struct.unpack("<HH", a[64 + 4:64 + 8])
        return struct.unpack("<I", a[8:12])[0], struct.unpack("<Q", a[40:48])[0], a[off:off + ln]
    def sign_in(self, user, password):
        self.call(0, struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, self.guid, 0) + struct.pack("<H", 0x0210))
        ctx = spnego.client(user, password, protocol="ntlm")
        st, sid, challenge = self.setup(ctx.step())
        return self.setup(ctx.step(challenge), sid)[0]
held, said = [], []
for i in range(14):
    c = Conn()
    said.append("%#x" % c.sign_in(os.environ["KA"], "wrong-password-%02d-wrong-password" % i))
    held.append(c)
pids = subprocess.run(["ss", "-tnpH", "state", "established", "( sport = :%d )" % port],
                      capture_output=True, text=True).stdout
print("shards %d" % len(set(p.split(",")[0] for p in pids.split("pid=")[1:])))
print("wrong " + " ".join(said))
print("right %#x" % Conn().sign_in(os.environ["KA"], os.environ["SA"]))
print("elsewhere %#x" % Conn("127.0.0.2").sign_in(os.environ["KB"], os.environ["SB"]))
PYTHON
)
echo "$out" | sed 's/^/  /'
wrong=$(echo "$out" | sed -n 's/^wrong //p')
check "the fourteen connections landed on both shards" "$(echo "$out" | sed -n 's/^shards //p')" 2
check "ten wrong passwords are LOGON_FAILURE" "$(echo "$wrong" | tr ' ' '\n' | grep -c '^0xc000006d$')" 10
check "and the four after them ACCOUNT_LOCKED_OUT" "$(echo "$wrong" | tr ' ' '\n' | sed -n '11,14p' | sort -u)" 0xc0000234
check "the right password from that address is refused too" "$(echo "$out" | sed -n 's/^right //p')" 0xc0000234
check "while another address signs in" "$(echo "$out" | sed -n 's/^elsewhere //p')" 0x0

if unshare -rn true 2>/dev/null; then
    pub=$(unshare -rn env BIN="$BIN" bash "$0" --public 2>&1)
    echo "$pub" | sed 's/^/  /'
    check "a peer on the Internet is closed before it negotiates" "$(echo "$pub" | sed -n 's/^public //p')" closed
    check "one on a private network is answered" "$(echo "$pub" | sed -n 's/^private //p')" answered
    check "and the log says why, once" "$(echo "$pub" | sed -n 's/^logged //p')" 1
else
    echo "  SKIP [public peers]: no network namespace can be made here"
fi

drive_done
