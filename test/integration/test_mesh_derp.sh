#!/usr/bin/env bash
# suite: isolated -- its own user and network namespace, a daemon, socket and port window
# Integration test: a mesh relay's DERP front, driven by two DERP clients written here from Tailscale's protocol
# (mesh_stub.py's NaCl box, nothing of the runtime's own code), with no derper or derpprobe needed.
#
#   the coordination and the relay rl on 127.0.0.1; stubs a and b registered as nodes under node keys the clients hold
#
# What each check would catch:
#   * an upgrade not answered as Tailscale's client reads it: no 101, no Derp-Public-Key, a server key frame without
#     the magic or under another key, a server info the client cannot open with that key
#   * a key that is no node of the network taken as a client
#   * a packet not carried, carried to the wrong client, under the wrong sender, cut, or out of order; either way
#   * a ping not answered with its own bytes, a packet for a key nobody holds not answered with peer gone
#   * a client cut off without a word (RST) still counted, its packets lost without peer gone, or the relay stopping
#     for the other client; the client not let back in under its key
#   * a second connection under one key not taking over from the first
#   * a node the coordination forgets still carried for as a DERP client
#   * a packet over 64 KiB taken
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a mesh relay's DERP front between two clients ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: a mesh relay's DERP front between two clients ==="
python3 -c 'import cryptography' 2>/dev/null || { echo "  SKIP: python3 with cryptography is required"; exit 0; }
ip link set lo up

daemon_isolate meshderp2
PC=$((SL_PORT_BASE + 1926)); PR=$((SL_PORT_BASE + 1927))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT

daemon_start "$BIN"
"$BIN" create mesh home --mode control -p "$PC" --stun 0 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :$PC" | grep -q LISTEN'
KR=$("$BIN" home key create 2>&1)
K=$("$BIN" home key create --reusable 2>&1)
"$BIN" create mesh rl --mode relay --to "http://127.0.0.1:$PC" --join "$KR" --hostname rl -p "$PR" --bind 127.0.0.1 -s >/dev/null 2>&1
check "the relay joins its coordination" 'until_ok 100 "\"\$BIN\" home relays 2>/dev/null | grep -q rl"' "$("$BIN" home relays 2>&1)"
until_ok 50 'ss -ltn "sport = :$PR" | grep -q LISTEN'

# The driver prints one line per check, "ok <what>" or "bad <what>: <seen>".
out=$(cd "$HERE" && BIN="$BIN" timeout 120 python3 - "$PC" "$PR" "$K" <<'PY' 2>&1
import os, socket, struct, subprocess, sys, time
import mesh_stub
from mesh_stub import raw
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

pc, pr, cred = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
BIN = os.environ["BIN"]
MAGIC = b"DERP\xf0\x9f\x94\x91"


def say(good, what, seen=""):
    print(("ok %s" % what) if good else ("bad %s: %s" % (what, seen)), flush=True)


def stat(name):
    for line in subprocess.run([BIN, "stats", "rl"], capture_output=True, text=True).stdout.splitlines():
        if line.startswith(name + ":"):
            return int(line.split(":", 1)[1].split()[0])
    return -1


def until(f, wait=5.0):
    end = time.monotonic() + wait
    while time.monotonic() < end:
        if f():
            return True
        time.sleep(0.05)
    return f()


class Derp:
    """A DERP client as Tailscale's speaks the protocol: the upgrade, the server's key, its info boxed to it."""

    def __init__(self, priv, info=b'{"version":2,"CanAckPings":true}'):
        self.priv, self.pub, self.buf = priv, raw(priv.public_key()), b""
        self.s = socket.create_connection(("127.0.0.1", pr), timeout=5)
        self.s.sendall(b"GET /derp HTTP/1.1\r\nHost: derp.test\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
        while b"\r\n\r\n" not in self.buf:
            d = self.s.recv(65536)
            if not d:
                break
            self.buf += d
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        lines = head.decode(errors="replace").split("\r\n")
        self.status = int(lines[0].split()[1]) if len(lines[0].split()) > 1 else 0
        self.header_key = b""
        for line in lines[1:]:
            k, _, v = line.partition(":")
            if k.strip().lower() == "derp-public-key":
                self.header_key = bytes.fromhex(v.strip())
        t, p = self.frame()
        self.magic_ok = t == 1 and p[:8] == MAGIC and len(p) == 40
        self.server = p[8:40] if self.magic_ok else b""
        nonce = os.urandom(24)
        self.send(2, self.pub + nonce + mesh_stub.nacl_box(priv, self.server, nonce, info))
        t, p = self.frame()
        self.info = mesh_stub.nacl_box_open(priv, self.server, p[:24], p[24:]) if t == 3 else None
        self.admitted = t == 3

    def send(self, t, payload):
        self.s.sendall(struct.pack(">BI", t, len(payload)) + payload)

    def frame(self, wait=3.0):
        """The next frame other than a keep-alive: (type, payload), (0, b"") on a timeout, (-1, b"") at the end."""
        end = time.monotonic() + wait
        while True:
            while len(self.buf) >= 5:
                t, n = struct.unpack(">BI", self.buf[:5])
                if len(self.buf) < 5 + n:
                    break
                p, self.buf = self.buf[5:5 + n], self.buf[5 + n:]
                if t != 6:
                    return t, p
            left = end - time.monotonic()
            if left <= 0:
                return 0, b""
            self.s.settimeout(left)
            try:
                d = self.s.recv(1 << 20)
            except socket.timeout:
                return 0, b""
            except OSError:
                return -1, b""
            if not d:
                return -1, b""
            self.buf += d

    def packet(self, to, data):
        self.send(4, to + data)

    def abort(self):
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.s.close()


ka, kb, kc = X25519PrivateKey.generate(), X25519PrivateKey.generate(), X25519PrivateKey.generate()
stubs = []
for name, k in (("a", ka), ("b", kb)):
    st = mesh_stub.MeshStub("127.0.0.1", pc, cred)
    status, head = st.register(hostname=name, node_key=raw(k.public_key()))
    say(status == 101, "node %s registers at the coordination under a key its DERP client holds" % name, head)
    stubs.append(st)
say(until(lambda: stat("members") >= 2, 10), "the relay is told both nodes", "members %d" % stat("members"))

# A key of no node: the server's key comes, the client's info is refused and the connection closed.
c = Derp(kc)
say(c.status == 101 and not c.admitted and c.frame()[0] == -1 and stat("derp_refused") >= 1,
    "a client under a key that is no node is refused", "status %d admitted %s refused %d" % (c.status, c.admitted, stat("derp_refused")))

a, b = Derp(ka), Derp(kb)
say(a.status == 101 and len(a.header_key) == 32, "the upgrade is answered 101 with the relay's key", "status %d" % a.status)
say(a.magic_ok and a.server == a.header_key, "the first frame is the magic and the same key", a.server.hex())
say(a.info is not None and b'"version":2' in a.info and b.info is not None,
    "both clients open the server's info with that key, and it says version 2", repr(a.info))
say(until(lambda: stat("derp_clients") == 2), "the relay counts two DERP clients", "derp_clients %d" % stat("derp_clients"))

sizes = [1, 1200, 9000, 65536]


def carried(src, dst, label):
    payloads = [os.urandom(n) for n in sizes]
    for p in payloads:
        src.packet(dst.pub, p)
    got = [dst.frame() for _ in payloads]
    good = all(t == 5 and p[:32] == src.pub and p[32:] == want for (t, p), want in zip(got, payloads))
    say(good, "%s: %s bytes arrive whole, in order, from the sender's key" % (label, "/".join(map(str, sizes))),
        [(t, len(p), p[:32] == src.pub) for t, p in got])


carried(a, b, "a to b")
carried(b, a, "b to a")
before = stat("derp_packets")
say(before >= 2 * len(sizes), "and the relay counts them", "derp_packets %d" % before)

a.send(18, b"12345678")
t, p = a.frame()
say(t == 19 and p == b"12345678", "a ping is answered with a pong of its bytes", (t, p))

nobody = os.urandom(32)
a.packet(nobody, b"x")
t, p = a.frame()
say(t == 8 and p == nobody + b"\x01", "a packet for a key nobody holds is answered peer gone, not here", (t, p.hex()))

# b is cut off without a word.
b.abort()
say(until(lambda: stat("derp_clients") == 1), "b cut off with a reset leaves one DERP client", "derp_clients %d" % stat("derp_clients"))
a.packet(b.pub, b"lost")
t, p = a.frame()
say(t == 8 and p == b.pub + b"\x01", "a packet for b, gone, is answered peer gone", (t, p.hex()))
a.send(18, b"stillup!")
t, p = a.frame()
say(t == 19 and p == b"stillup!", "and the relay still answers a", (t, p))

b = Derp(kb)
say(b.admitted and until(lambda: stat("derp_clients") == 2), "b comes back under its key", "derp_clients %d" % stat("derp_clients"))
carried(a, b, "a to b again")

# A second connection under b's key takes over; the first is closed.
b2 = Derp(kb)
t, _ = b.frame()
say(b2.admitted and t == -1, "a second connection under b's key takes over and the first is closed", "admitted %s, first %d" % (b2.admitted, t))
kb_pub = raw(kb.public_key())
a.packet(kb_pub, b"to the new one")
t, p = b2.frame()
say(t == 5 and p == a.pub + b"to the new one", "and b's packets go to it", (t, p[32:]))

# A packet over 64 KiB breaks the protocol: that client's connection ends, the other's does not.
a.packet(kb_pub, bytes(65537))
t, _ = a.frame()
say(t == -1, "a packet over 64 KiB closes its sender's connection", t)
a = Derp(ka)

# The coordination forgets b: the relay carries for it no longer and lets it in no more.
subprocess.run([BIN, "home", "forget", "b"], capture_output=True)
t, _ = b2.frame(wait=10)
say(t == -1, "a node forgotten is cut off as a DERP client", t)
again = Derp(kb)
say(not again.admitted, "and not let back in", again.admitted)
a.packet(kb_pub, b"x")
t, p = a.frame()
say(t == 8, "and a packet for it is answered peer gone", (t, p.hex()))
for st in stubs:
    st.close()
PY
)
while IFS= read -r line; do
    case "$line" in
        "ok "*) ok ;;
        "bad "*) w=${line#bad }; bad "${w%%: *}" "${w#*: }" ;;
        *) [ -n "$line" ] && bad "the driver" "$line" ;;
    esac
done <<< "$out"
check "the driver ran every check" '[ "$(grep -c "^ok \|^bad " <<< "$out")" -eq 24 ]' "$(grep -c "^ok \|^bad " <<< "$out") checks"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
