#!/usr/bin/env bash
# Integration test: plain pipelined GETs and SETs answer byte for byte as every other command path answers them
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# A run of plain GETs and SETs over RESP is answered by a lane of its own, past
# the general parser and dispatch, while nothing a GET or SET has to answer to
# is in force (a transaction, tracking, a watch, a script, a hook, a follower).
# It frames the commands itself, writes the replies straight into the buffer
# and hands anything it does not take back to the general path, so each of
# those seams is asked here, the replies compared with what the command means.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a bulk header or body written wrong for some value length (0-9, 10-99,
#     the 16-byte copy of a short value) or a key with CR LF or NUL in it
#   * a verb spelled in mixed case not taken, or taken as the wrong one
#   * a command cut by the read at any byte answered early, twice or never
#   * WRONGTYPE, a miss and a value large enough to be sent from the store
#     answered other than the general path answers them
#   * the replies past the room the lane took at first lost or cut off
#   * a SET inside MULTI run at once instead of queued, or a GET after EXEC
#     reading the value from before it
#   * the look-ahead of a keyspace past the caches answering a key's neighbour
#   * on four shards: a key another shard owns answered out of order, twice or
#     not at all, a local reply overtaking a crossing one, a sibling serving a
#     crossed GET or SET other than its own client would be served
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"
exec 2>&1

echo "=== Integration: plain pipelined GET and SET, the fast lane and its seams ==="
daemon_isolate fastlane
P=$((SL_PORT_BASE + 2496))
P4=$((SL_PORT_BASE + 2497))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create cache fl -p "$P" -s >/dev/null 2>&1 || { echo "  FAIL: the cache was not created"; echo "  Results: 0/1 passed (1 failed)"; exit 1; }
"$BIN" create cache fl4 -p "$P4" --shards 4 -s >/dev/null 2>&1 || { echo "  FAIL: the sharded cache was not created"; echo "  Results: 0/1 passed (1 failed)"; exit 1; }
ready_resp 127.0.0.1 "$P" >/dev/null 2>&1 || { echo "  FAIL: the cache never answered PING"; echo "  Results: 0/1 passed (1 failed)"; exit 1; }
ready_resp 127.0.0.1 "$P4" >/dev/null 2>&1 || { echo "  FAIL: the sharded cache never answered PING"; echo "  Results: 0/1 passed (1 failed)"; exit 1; }

FAILS=0
for spec in "$P 1" "$P4 4"; do
set -- $spec
echo "  -- $2 shard(s)"
python3 - "$1" "$2" <<'PY'
import random, socket, sys, time

port = int(sys.argv[1])
shards = int(sys.argv[2])
random.seed(7)
PASS = FAIL = 0


def check(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  PASS: {name}")
    else:
        FAIL += 1
        i = next((k for k in range(min(len(got), len(want))) if got[k] != want[k]), min(len(got), len(want)))
        print(f"  FAIL [{name}]: {len(got)} bytes, want {len(want)}; first difference at {i}: "
              f"got {got[max(0, i - 20):i + 40]!r}, want {want[max(0, i - 20):i + 40]!r}")


def cmd(*args, case=None):
    parts = [a if isinstance(a, bytes) else str(a).encode() for a in args]
    if case:
        parts[0] = case
    out = b"*%d\r\n" % len(parts)
    for p in parts:
        out += b"$%d\r\n%s\r\n" % (len(p), p)
    return out


def bulk(v):
    return b"$-1\r\n" if v is None else b"$%d\r\n%s\r\n" % (len(v), v)


OK = b"+OK\r\n"
WRONG = b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"


def conn():
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(10)
    return s


def exchange(s, chunks, want_len):
    for c in chunks:
        s.sendall(c)
        if len(chunks) > 1:
            time.sleep(0.002)
    got = b""
    while len(got) < want_len:
        try:
            r = s.recv(1 << 20)
        except socket.timeout:
            break
        if not r:
            break
        got += r
    return got


s = conn()

# 1. Every short value length and the edges of the header's digits and of the 16-byte copy, one pipeline.
req, want = b"", b""
for n in list(range(0, 41)) + [99, 100, 101, 999, 1000, 4096]:
    k = b"len:%d" % n
    v = bytes(random.randrange(256) for _ in range(n))
    req += cmd("SET", k, v) + cmd("GET", k)
    want += OK + bulk(v)
check("values of every short length come back as written", exchange(s, [req], len(want)), want)

# 2. Verbs in every case, keys with CR LF, NUL and nothing in them.
req, want = b"", b""
for i, (sv, gv) in enumerate([(b"set", b"get"), (b"SeT", b"gEt"), (b"sET", b"Get")]):
    for k in [b"a\r\nb", b"\x00\x01", b"", b"k%d" % i]:
        v = b"v-%d-%r" % (i, k)
        req += cmd("SET", k, v, case=sv) + cmd("GET", k, case=gv)
        want += OK + bulk(v)
check("verbs in any case and keys with CR LF or NUL", exchange(s, [req], len(want)), want)

# 3. A pipeline cut at every byte: each command answered once, in order.
base = cmd("SET", "cut", "12345678901234567") + cmd("GET", "cut") + cmd("GET", "cut:missing") + cmd("SET", "cut", "x")
want_cut = OK + bulk(b"12345678901234567") + bulk(None) + OK
bad = []
for at in range(1, len(base)):
    got = exchange(s, [base[:at], base[at:]], len(want_cut))
    if got != want_cut:
        bad.append(at)
check("a pipeline cut at every byte answers the same", bad, [])

# 4. A miss, another type's key, and a SET over another type, as the general path answers them.
req = cmd("DEL", "lst") + cmd("LPUSH", "lst", "x") + cmd("GET", "lst") + cmd("GET", "never:set") + cmd("SET", "lst", "s") + cmd("GET", "lst")
got = exchange(s, [req], 1)
time.sleep(0.2)
s.settimeout(0.5)
try:
    got += s.recv(1 << 16)
except socket.timeout:
    pass
s.settimeout(10)
lines = got
want_head = b":0\r\n:1\r\n" + WRONG + bulk(None)
check("a list read by GET is WRONGTYPE, a missing key nil", lines[:len(want_head)], want_head)
rest = lines[len(want_head):]
check("a SET over a list answers as the general SET does, and GET agrees",
      rest in (OK + bulk(b"s"), WRONG + WRONG), True)

# 5. A value sent from the store, between plain ones.
big = bytes(random.randrange(256) for _ in range(70000))
req = cmd("SET", "big", big) + cmd("GET", "small:a") + cmd("GET", "big") + cmd("SET", "small:a", "1") + cmd("GET", "small:a")
want = OK + bulk(None) + bulk(big) + OK + bulk(b"1")
check("a value sent from the store keeps its place in the pipeline", exchange(s, [req], len(want)), want)

# 6. Replies past the room taken at first and past the 1 MiB flush.
val = bytes(random.randrange(256) for _ in range(20000))
req = cmd("SET", "wide", val) + cmd("GET", "wide") * 80
want = OK + bulk(val) * 80
check("80 replies of 20 KB in one read arrive whole", exchange(s, [req], len(want)), want)

# 7. MULTI in the middle of plain commands, where one shard owns every key a transaction may name.
if shards == 1:
  req = (cmd("SET", "m", "1") + cmd("MULTI") + cmd("SET", "m", "2") + cmd("GET", "m") + cmd("EXEC")
       + cmd("GET", "m") + cmd("SET", "m", "3") + cmd("GET", "m"))
  want = OK + OK + b"+QUEUED\r\n" * 2 + b"*2\r\n" + OK + bulk(b"2") + bulk(b"2") + OK + bulk(b"3")
  check("a transaction between plain commands queues and runs in order", exchange(s, [req], len(want)), want)
else:
  req = cmd("SET", "m", "3")
  check("a plain SET on four shards", exchange(s, [req], 5), OK)

# 8. A keyspace past 64 Ki slots on every shard, where the lane looks eight commands ahead.
N = 40000 if shards == 1 else 140000
keys = [b"ahead:%06d" % i for i in range(N)]
vals = [b"%d" % (i * 7919 % 100003) for i in range(N)]
req = b"".join(cmd("SET", k, v) for k, v in zip(keys, vals))
check(f"{N:,} pipelined SETs answer +OK each", exchange(s, [req], 5 * N), OK * N)
order = list(range(N))
random.shuffle(order)
req = b"".join(cmd("GET", keys[i]) + (cmd("GET", b"ahead:none:%d" % i) if i % 97 == 0 else b"") for i in order)
want = b"".join(bulk(vals[i]) + (bulk(None) if i % 97 == 0 else b"") for i in order)
check(f"{N:,} pipelined GETs in random order read their own keys", exchange(s, [req], len(want)), want)

# 9. Another connection sees what this one wrote.
t = conn()
check("a second connection reads the writes", exchange(t, [cmd("GET", "m") + cmd("GET", keys[123])], 7 + len(bulk(vals[123]))),
      bulk(b"3") + bulk(vals[123]))

print(f"  {shards} shard(s): {PASS}/{PASS + FAIL} passed ({FAIL} failed)")
sys.exit(1 if FAIL else 0)
PY
[ $? -eq 0 ] || FAILS=$((FAILS + 1))
done
[ "$FAILS" -eq 0 ] || echo "  FAILED"
exit "$FAILS"
