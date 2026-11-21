#!/usr/bin/env bash
# Integration test: a burst of CREATEs larger than a shard's table of requests awaiting an answer waits for room
# instead of failing. 1,000 SMB connections to a 4-shard runtime each create a file of their own under a lease at
# once; each create asks shard 0's table of opens and commits at its key's owner, so the shards' requests to one another
# far outrun the table, which SOCKETLEY_REQUEST_PARKED_MAX lowers to 64 here (4,096 in a runtime: 10,000 clients at once
# reached it on the laptop). Every create is answered success, no client's lease is broken (no two share a file), and
# every file is there afterwards.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a request refused as overloaded answered as a failure: creates answered
#     UNEXPECTED_IO_ERROR or INSUFFICIENT_RESOURCES (before the fix)
#   * a refused request left waiting with nothing to wake it: the burst never
#     finishes within the test's 120 s
#   * a drive's own commit taken for another's change when the owner's note of
#     it reached shard 0 after the commit was over: the creator's own lease
#     broken, and the burst held 35 s for an acknowledgment (1 run in 12 before)
#   * a shard serving its peers' requests with its whole table, so the requests
#     it makes to answer them find no room (and its peers', full of their own,
#     none for its answers'): requests given up on after 30 s, the listing after
#     the burst held 30 to 120 s (1 run in 3 before)
#   * creates answered success that made nothing: files missing from the listing
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a burst of creates past the shards' request table ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
# Read by the workers the daemon starts, so it is set before the daemon is.
export SOCKETLEY_REQUEST_PARKED_MAX=64
daemon_isolate smbburst
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbburst --shards 4 --max-connections 4000
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary '' "$U/fotos/burst/"
export KA SA PS
out=$(timeout 120 "$PY" - 2>&1 <<'PYTHON'
import asyncio, hashlib, hmac, os, struct
import spnego
port, N = int(os.environ["PS"]), 1000
breaks = [0]
def hdr(cmd, mid, sid=0, tid=0):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, cmd, 64, 0, 0, mid, 0, tid, sid, b"\0" * 16)
class C:
    def __init__(self, i):
        self.i, self.mid, self.sid, self.tid, self.key, self.waiters = i, 0, 0, 0, None, {}
    async def connect(self):
        self.r, self.w = await asyncio.open_connection("127.0.0.1", port)
        asyncio.ensure_future(self.read_loop())
    async def read_loop(self):
        try:
            while True:
                n = await self.r.readexactly(4)
                m = await self.r.readexactly(struct.unpack(">I", n)[0])
                st, flags = struct.unpack("<I", m[8:12])[0], struct.unpack("<I", m[16:20])[0]
                if st == 0x103 and flags & 2:
                    continue
                if struct.unpack("<H", m[12:14])[0] == 18 and m[24:32] == b"\xff" * 8:
                    breaks[0] += 1
                    continue
                f = self.waiters.pop(struct.unpack("<Q", m[24:32])[0], None)
                if f and not f.done():
                    f.set_result(m)
        except (asyncio.IncompleteReadError, ConnectionError):
            for f in self.waiters.values():
                if not f.done():
                    f.set_exception(ConnectionError("closed"))
    async def call(self, cmd, body, signed=True):
        mid = self.mid
        self.mid += 1
        f = asyncio.get_running_loop().create_future()
        self.waiters[mid] = f
        m = bytearray(hdr(cmd, mid, self.sid, self.tid) + body)
        if signed and self.key:
            m[16] |= 8
            m[48:64] = hmac.new(self.key, bytes(m), hashlib.sha256).digest()[:16]
        self.w.write(struct.pack(">I", len(m)) + bytes(m))
        return await f
    async def sign_in(self):
        await self.call(0, struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 4, os.urandom(16), 0) + struct.pack("<H", 0x0210), False)
        ctx = spnego.client(os.environ["KA"], os.environ["SA"], protocol="ntlm")
        async def setup(tok):
            r = await self.call(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(tok), 0) + tok, False)
            self.sid = struct.unpack("<Q", r[40:48])[0]
            off, ln = struct.unpack("<HH", r[68:72])
            return r[off:off + ln]
        await setup(ctx.step(await setup(ctx.step())))
        self.key = ctx.session_key
        p = "\\\\127.0.0.1\\fotos".encode("utf-16le")
        r = await self.call(3, struct.pack("<HHHH", 9, 0, 72, len(p)) + p)
        self.tid = struct.unpack("<I", r[36:40])[0]
    async def create(self):
        n = ("burst\\f%d.bin" % self.i).encode("utf-16le")
        data = os.urandom(16) + struct.pack("<IIQ", 7, 0, 0)
        ctx = struct.pack("<IHHHHI", 0, 16, 4, 0, 24, len(data)) + b"RqLs" + b"\0" * 4 + data
        pad = (8 - (120 + len(n)) % 8) % 8
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0xff, 2, 0, 0, 0x12019f, 0x80, 7, 3, 0x40, 120, len(n),
                           120 + len(n) + pad, len(ctx)) + n + b"\0" * pad + ctx
        return struct.unpack("<I", (await self.call(5, body))[8:12])[0]
async def main():
    cs = [C(i) for i in range(N)]
    sem = asyncio.Semaphore(8)
    async def up(c):
        async with sem:
            await c.connect()
            await c.sign_in()
    await asyncio.gather(*(up(c) for c in cs))
    got = await asyncio.gather(*(c.create() for c in cs), return_exceptions=True)
    st = {}
    for g in got:
        k = ("%#x" % g) if isinstance(g, int) else type(g).__name__
        st[k] = st.get(k, 0) + 1
    print("creates " + " ".join("%s:%d" % kv for kv in sorted(st.items())))
    await asyncio.sleep(1)
    print("breaks %d" % breaks[0])
asyncio.run(main())
PYTHON
)
echo "$out" | sed 's/^/  /'
check "every one of 1,000 simultaneous creates is answered success" "$(echo "$out" | sed -n 's/^creates //p')" "0x0:1000"
check "no client's lease is broken, since no two open the same file" "$(echo "$out" | sed -n 's/^breaks //p')" 0
listing=$(s3 "$ANN" "$U/fotos?list-type=2&prefix=burst/f&max-keys=1000")
files=$(echo "$listing" | grep -o "<Key>burst/f[0-9]*\.bin</Key>" | wc -l)
[ "$files" = 1000 ] || echo "$listing" | head -c 600
check "and all 1,000 files are there" "$files" 1000
check "no request between the shards waited out the channel's 30 s deadline" \
    "$(grep -c 'given up on after' "$SOCKETLEY_DLOG")" 0
grep "refused as overloaded\|overloaded\|given up" "$SOCKETLEY_DLOG" | sed "s/^/  log: /" | sort | uniq -c | head -8
check "the shards' request tables did overflow (the burst reached the bound)" \
    "$([ "$(grep -c 'refused as overloaded' "$SOCKETLEY_DLOG")" -gt 0 ] && echo yes)" yes
drive_done
