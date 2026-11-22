#!/usr/bin/env bash
# Integration test: a WebDAV MOVE renames in the store -- a folder of 10,000 files and a 1 GiB file, over four
# shards, without a byte copied.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a folder MOVE that copies and deletes, as it did: the workers' disk writes
#     (/proc/<pid>/io, every shard) are measured against the bytes moved
#   * a folder over the copy's 256 MiB bound refused, as it was (500)
#   * a key lost or doubled in the move, on any shard: every key is listed under
#     the new folder and none under the old
#   * the large file read back with other bytes than it was written with
#   * a file MOVE that leaves its old name, or Overwrite: F not honoured
#   * a versioned bucket's MOVE broken by the rename it cannot use: it copies
#   * a restart that does not find the moved keys where they were moved to
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
export BIN
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
exec 2>&1

echo "=== Integration: storage WebDAV MOVE renames without copying ==="
command -v python3 >/dev/null 2>&1 || { echo "  FAIL: python3 is required"; exit 1; }
daemon_isolate stgdavmv
D="$SOCKETLEY_TMPD"
. "$HERE/lib_disk.sh"
DISK=$(disk_dir "$D")
SOCK="$D/mv.sock"
cleanup() {
    "$BIN" stop mv >/dev/null 2>&1 || true
    sleep 0.3
    "$BIN" remove mv >/dev/null 2>&1 || true
    daemon_stop
    disk_dir_done "$DISK"
}
trap cleanup EXIT
daemon_start "$BIN"

"$BIN" create storage mv --listen "unix:$SOCK" --dir "$DISK/objects" --anonymous --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL [create]: the runtime was not created"; exit 1; }
node_pid() { ss -lxpn 2>/dev/null | grep -F "$1 " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1; }
up() { for _ in $(seq 1 150); do [ "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$1" http://x/)" = 200 ] && return 0; sleep 0.1; done; return 1; }
NODES=(); PIDS=()
for i in 0 1 2 3; do
    up "$D/mv#$i.sock" || { echo "  FAIL [shard $i comes up]: no answer"; exit 1; }
    NODES+=("$D/mv#$i.sock")
    PIDS+=("$(node_pid "$D/mv#$i.sock")")
done

python3 - "$DISK/objects" "${NODES[*]}" "${PIDS[*]}" <<'PY'
import hashlib, http.client, os, socket, sys, threading, time
sys.path.insert(0, os.environ.get("HERE", os.path.dirname(os.path.abspath(sys.argv[0]))))
data, nodes, pids = sys.argv[1], sys.argv[2].split(), [int(p) for p in sys.argv[3].split()]
MiB = 1 << 20
passed = failed = 0
def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print("  FAIL [%s]: %s" % (name, detail), flush=True)
class UnixConn(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=300)
        self.path = path
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)
def req(node, method, path, body=None, headers=None, conn=None):
    c = conn or UnixConn(node)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    out = r.read()
    if conn is None:
        c.close()
    return r.status, out
def write_bytes():
    total = 0
    for p in pids:
        with open("/proc/%d/io" % p) as f:
            for line in f:
                if line.startswith("write_bytes:"):
                    total += int(line.split()[1])
    return total
def keys(prefix):
    out, token = [], None
    while True:
        q = "/bkt?list-type=2&prefix=%s" % prefix + ("&continuation-token=%s" % token if token else "")
        s, body = req(nodes[1], "GET", q)
        t = body.decode()
        out += [k.split("<")[0] for k in t.split("<Key>")[1:]]
        if "<IsTruncated>true" not in t:
            return out
        token = t.split("<NextContinuationToken>")[1].split("<")[0]

check("a bucket is made", req(nodes[0], "PUT", "/bkt")[0] == 200)
N = 10000
def fill(lo, hi):
    c = UnixConn(nodes[lo % len(nodes)])
    for i in range(lo, hi):
        s, _ = req(None, "PUT", "/bkt/src/f%05d.txt" % i, body=("file %d\n" % i).encode(), conn=c)
        if s != 200:
            raise RuntimeError("put %d: %d" % (i, s))
    c.close()
ts = [threading.Thread(target=fill, args=(t * N // 8, (t + 1) * N // 8)) for t in range(8)]
[t.start() for t in ts]
[t.join() for t in ts]
big = os.urandom(MiB) * 1024
want = hashlib.md5(big).hexdigest()
check("a 1 GiB file is put", req(nodes[2], "PUT", "/bkt/src/big.bin", body=big)[0] == 200)
del big
check("the folder holds them all", len(keys("src/")) == N + 1, len(keys("src/")))

before = write_bytes()
t0 = time.monotonic()
s, body = req(nodes[3], "MOVE", "/~dav/bkt/src/", headers={"Destination": "http://x/~dav/bkt/dst/"})
took = time.monotonic() - t0
wrote = write_bytes() - before
print("  info: a folder of %d files and 1 GiB moved in %.2f s, the workers wrote %.1f MiB" % (N + 1, took, wrote / MiB))
check("a folder MOVE over the copy's bound is 201", s == 201, (s, body[:200]))
check("and copies none of its bytes (%.1f MiB written, at most 256 of the 1 GiB a copy writes)" % (wrote / MiB), wrote < 256 * MiB, wrote)
moved = keys("dst/")
check("every key is under the new folder", len(moved) == N + 1 and len(set(moved)) == N + 1, len(moved))
check("and none under the old", keys("src/") == [], keys("src/")[:5])
h = hashlib.md5()
c = UnixConn(nodes[0])
c.request("GET", "/bkt/dst/big.bin")
r = c.getresponse()
while True:
    chunk = r.read(8 * MiB)
    if not chunk:
        break
    h.update(chunk)
c.close()
check("the large file reads back as it was written", r.status == 200 and h.hexdigest() == want, (r.status, h.hexdigest()))
check("a small one too", req(nodes[1], "GET", "/bkt/dst/f04242.txt") == (200, b"file 4242\n"))

# One file, by name, onto a free name and onto a taken one.
check("a file MOVE is 201", req(nodes[0], "MOVE", "/~dav/bkt/dst/f00001.txt",
                               headers={"Destination": "http://x/~dav/bkt/renamed.txt"})[0] == 201)
check("which reads under the new name", req(nodes[2], "GET", "/bkt/renamed.txt") == (200, b"file 1\n"))
check("and not the old", req(nodes[3], "GET", "/bkt/dst/f00001.txt")[0] == 404)
check("a MOVE with Overwrite: F onto a file is 412", req(nodes[1], "MOVE", "/~dav/bkt/dst/f00002.txt",
      headers={"Destination": "http://x/~dav/bkt/renamed.txt", "Overwrite": "F"})[0] == 412)
check("which leaves both", req(nodes[0], "GET", "/bkt/dst/f00002.txt")[0] == 200 and
      req(nodes[0], "GET", "/bkt/renamed.txt") == (200, b"file 1\n"))
check("without it, the file is replaced", req(nodes[1], "MOVE", "/~dav/bkt/dst/f00002.txt",
      headers={"Destination": "http://x/~dav/bkt/renamed.txt"})[0] == 201 and
      req(nodes[2], "GET", "/bkt/renamed.txt") == (200, b"file 2\n"))

# A bucket that keeps versions cannot rename in place and copies, as before.
req(nodes[0], "PUT", "/ver")
req(nodes[0], "PUT", "/ver?versioning", body=b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
req(nodes[1], "PUT", "/ver/a/one.txt", body=b"one")
check("a MOVE in a versioned bucket is 201", req(nodes[2], "MOVE", "/~dav/ver/a/one.txt",
      headers={"Destination": "http://x/~dav/ver/bkt/one.txt"})[0] == 201)
check("and moves it", req(nodes[3], "GET", "/ver/bkt/one.txt") == (200, b"one") and req(nodes[0], "GET", "/ver/a/one.txt")[0] == 404)
print("  %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
rc=$?

# The keys are where they were moved to after a restart too.
t1=$(date +%s%N); "$BIN" stop mv >/dev/null 2>&1; echo "  dbg stop $(( ($(date +%s%N)-t1)/1000000 )) ms"; sleep 0.5; t1=$(date +%s%N); "$BIN" start mv >/dev/null 2>&1; echo "  dbg start $(( ($(date +%s%N)-t1)/1000000 )) ms"
up "$D/mv#0.sock" || { echo "  FAIL [restart]: no answer"; exit 1; }
full=$(curl -s -i --unix-socket "$D/mv#1.sock" "http://x/bkt/renamed.txt"); echo "  dbg GET: $(echo "$full" | tr '\r\n' '  ' | cut -c1-600)"
got=$(curl -s --unix-socket "$D/mv#1.sock" "http://x/bkt/renamed.txt")
[ "$got" = "file 2" ] || { echo "  FAIL [a moved file after a restart]: got '$got'"; rc=1;
  for k in 0 1 2 3; do echo "  dbg again via $k: $(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$D/mv#$k.sock" http://x/bkt/renamed.txt)"; done
  echo "  dbg list: $(curl -s --unix-socket "$D/mv#0.sock" "http://x/bkt?list-type=2&prefix=renamed" | tr -d '\n' | cut -c1-400)"
  echo "  dbg files: $(grep -rl --include='*' -a 'renamed.txt' "$DISK/objects/bkt" 2>/dev/null | head -5 | tr '\n' ' ')"; }
n=$(curl -s --unix-socket "$D/mv#2.sock" "http://x/bkt?list-type=2&prefix=dst/&max-keys=1000" | grep -o '<KeyCount>[0-9]*' | cut -d'>' -f2)
[ "$n" = 1000 ] || { echo "  FAIL [the moved folder after a restart]: a page of $n keys"; rc=1; }
grep -aE "storage:|clean|recovered|rename" "$SOCKETLEY_DLOG" | grep -v "^\s*$" | tail -40 | sed 's/^/  dlog: /'
[ "$rc" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$rc"
