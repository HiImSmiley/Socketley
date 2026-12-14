#!/usr/bin/env bash
# Integration test: RESP3 (HELLO 3) answers what redis-server 8 answers, on the wire and through redis-py protocol=3
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# node-redis 5, Lettuce, redis-py with protocol=3 and client-side caching speak
# RESP3, where a reply's type is part of its meaning: HGETALL is a map and
# SMEMBERS a set, ZSCORE a double, a miss `_`, a published message a push.  A
# client decodes by that type -- a dict, a set, a float -- so an array where
# Redis sends a map is a different answer, not the same one in other bytes.
# The same commands go to a redis-server of this file's own under HELLO 3 and
# to the cache, and the typed replies are compared one by one.  What differs
# by right is masked: HELLO's server, version and id, the text of INFO and
# CLIENT INFO/LIST (their type and format are compared), and COMMAND's table,
# which is this cache's own.  The system redis on 6379 is never touched.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * HELLO 3 refused (NOPROTO, as before), or answered without being taken:
#     the next reply still RESP2; its AUTH and SETNAME, and the errors of a
#     bad version, a bad option, a name with a space and a user not there
#   * a reply in RESP2's shape on a RESP3 connection: an array for a map, a
#     set or a double, `$-1`/`*-1` for `_`, a flat score list for pairs
#   * a reply reshaped that Redis leaves alone (ZRANGE, HKEYS, LRANGE)
#   * EXEC's replies left RESP2 inside the transaction's array
#   * a published message, a pattern message or a (un)subscribe confirmation
#     sent as an array where RESP3 sends a push
#   * a blocked pop's timeout or a woken XREAD in RESP2's shape
#   * CLIENT TRACKING: a push missing, doubled or sent where Redis sends none --
#     a key told twice before it is read again, a refused write, NOLOOP's own
#     writes, a BCAST prefix, OPTIN/OPTOUT with CACHING (in a MULTI too), a
#     flush or an expiry; TRACKINGINFO's flags and its errors' texts
#   * what redis-py makes of each: a dict, a set, a float, a list of pairs
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: RESP3 replies against a real redis-server ==="
if ! command -v redis-server >/dev/null 2>&1 || ! python3 -c 'import redis' 2>/dev/null; then
    echo "  SKIP: redis-server and python3 with redis-py are required"
    echo "  Results: 0/0 passed (0 failed)"
    exit 0
fi
if [ "$(redis-server --version | sed 's/.*v=\([0-9]*\).*/\1/')" -lt 7 ]; then
    echo "  SKIP: redis-server 7 or later is required (RESP3 as Redis 8 answers it)"
    echo "  Results: 0/0 passed (0 failed)"
    exit 0
fi

daemon_isolate resp3diff
RP=$((SL_PORT_BASE + 1650))       # the private redis-server
P=$((SL_PORT_BASE + 1652))
RDIR=$SOCKETLEY_TMPD/redis
mkdir -p "$RDIR"
cleanup() {
    [ -f "$RDIR/redis.pid" ] && kill "$(cat "$RDIR/redis.pid")" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT

redis-server --port "$RP" --bind 127.0.0.1 --save "" --appendonly no --daemonize yes \
             --dir "$RDIR" --pidfile "$RDIR/redis.pid" --logfile "$RDIR/redis.log" >/dev/null
daemon_start "$BIN"
"$BIN" create cache r3diff -p "$P" -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    redis-cli -p "$P" ping 2>/dev/null | grep -q PONG && redis-cli -p "$RP" ping 2>/dev/null | grep -q PONG && break
    sleep 0.1
done
echo "  against $(redis-server --version | awk '{print $3}')"

OUT=$(timeout 300 python3 - "$RP" "$P" <<'PYEOF'
import socket, sys, threading, time
import redis

RP, P = int(sys.argv[1]), int(sys.argv[2])
passed = failed = 0
def check(name, a, b):
    global passed, failed
    if a == b: passed += 1
    else:
        failed += 1
        print('  FAIL [%s] | redis: %r | socketley: %r' % (name, a, b))

class Conn:
    """A raw connection whose replies keep their RESP type: (type, value)."""
    def __init__(self, port):
        self.s = socket.create_connection(('127.0.0.1', port), timeout=10); self.buf = b''
    def send(self, *args):
        p = b'*%d\r\n' % len(args)
        for a in args:
            a = a if isinstance(a, bytes) else str(a).encode()
            p += b'$%d\r\n%s\r\n' % (len(a), a)
        self.s.sendall(p)
    def _fill(self):
        d = self.s.recv(65536)
        if not d: raise EOFError
        self.buf += d
    def _line(self):
        while b'\r\n' not in self.buf: self._fill()
        i = self.buf.index(b'\r\n'); l = self.buf[:i]; self.buf = self.buf[i + 2:]; return l
    def _take(self, n):
        while len(self.buf) < n + 2: self._fill()
        d = self.buf[:n]; self.buf = self.buf[n + 2:]; return d.decode('latin1')
    def reply(self):
        l = self._line(); t, r = chr(l[0]), l[1:].decode('latin1')
        if t in '+-:,#(_': return (t, r)
        if t in '$=!':
            n = int(r); return (t, None) if n < 0 else (t, self._take(n))
        if t in '*~>':
            n = int(r); return (t, None) if n < 0 else (t, [self.reply() for _ in range(n)])
        if t in '%|':
            return (t, [(self.reply(), self.reply()) for _ in range(int(r))])
        raise ValueError(l)
    def cmd(self, *args): self.send(*args); return self.reply()

def no_tree(r):
    """radix-tree-nodes counts Redis's tree, which the cache's blocks are not; a time in ms is a clock."""
    t, v = r
    # Fields XINFO gained after Redis 8.0 (idempotent producers, XNACK) are dropped on both sides for an older reference.
    later = ('idmp-duration', 'idmp-maxsize', 'pids-tracked', 'iids-tracked', 'iids-added', 'iids-duplicates', 'nacked-count')
    # A consumer's idle and inactive are milliseconds since it was seen, a clock a loaded box moves by one; -1 stays.
    clock = lambda k, x: k in (('$', 'idle'), ('$', 'inactive')) and x[0] == ':' and x[1] != '-1'
    if t == '%': return ('%', [(k, ('<t>', '') if k == ('$', 'radix-tree-nodes') else ('<ms>', '') if clock(k, x)
                                else no_tree(x)) for k, x in v if not (k[0] == '$' and k[1] in later)])
    if t in '*~>' and v is not None: return (t, [no_tree(e) for e in v])
    if t == ':' and len(v) >= 13: return (':', '<ms>')
    return r

def masked(r, probe):
    """What may differ by right, made the same on both sides."""
    r = no_tree(r)
    t, v = r
    head = probe.split()[0].upper()
    if t == '=': return ('=', v[:4])                       # the format, not INFO's or CLIENT's text
    if head == 'HELLO' and t == '%':
        return ('%', [(k, v2 if k[1] == 'proto' else (v2[0], '<v>')) for k, v2 in v])
    if head == 'HELLO' and t == '*' and v:
        return ('*', [e if i % 2 == 0 or v[i - 1][1] == 'proto' else (e[0], '<v>') for i, e in enumerate(v)])
    if head == 'CLIENT' and probe.split()[1].upper() == 'ID': return (t, '<id>')
    # XPENDING's extended entries: [id, consumer, idle ms, deliveries], the idle a clock.
    if head == 'XPENDING' and t == '*' and v and all(e[0] == '*' and v and len(e[1]) == 4 for e in v):
        return ('*', [('*', [e[1][0], e[1][1], (':', '<idle>'), e[1][3]]) for e in v])
    return r

def pair():
    a, b = Conn(RP), Conn(P)
    return a, b

# ─── 1. The handshake ──────────────────────────────────────────────────────
a, b = pair()
for probe in ['HELLO', 'HELLO 4', 'HELLO x', 'HELLO 3 BOGUS', 'HELLO 3 AUTH default', 'HELLO 3 AUTH bob x',
              'HELLO 3 SETNAME a\x20b', 'AUTH x', 'AUTH default x', 'AUTH bob x', 'CLIENT GETNAME',
              'HELLO 3 AUTH default anything SETNAME nm', 'CLIENT GETNAME', 'HGETALL nokey', 'GET nokey',
              'CLIENT SETNAME', 'CLIENT SETNAME ok2', 'CLIENT GETNAME', 'HELLO 2', 'GET nokey', 'HELLO 3',
              'RESET', 'GET nokey', 'CLIENT GETNAME']:
    args = probe.split(' ')
    if probe == 'HELLO 3 SETNAME a\x20b': args = ['HELLO', '3', 'SETNAME', 'a b']
    check('handshake ' + probe, masked(a.cmd(*args), probe), masked(b.cmd(*args), probe))

# ─── 2. Each reply's type ──────────────────────────────────────────────────
H = ['HSET h f v g w']; S = ['SADD s a']; Z = ['ZADD z 1 a 2.5 b 3 c']; L = ['RPUSH l a b c']
X = ['XADD x 1-1 a 1', 'XADD x 2-1 a 2', 'XGROUP CREATE x g 0', 'XREADGROUP GROUP g c COUNT 1 STREAMS x >']
cases = [
    ([], 'GET k'), (['SET k v'], 'GET k'), ([], 'MGET a b'), ([], 'INCRBYFLOAT n 1.5'), ([], 'TTL k'),
    (['SET k v'], 'KEYS *'), (['SET k v'], 'SCAN 0'), ([], 'RANDOMKEY'), ([], 'DBSIZE'), ([], 'EXISTS a b'),
    (L, 'LRANGE l 0 -1'), (L, 'LPOP l 2'), ([], 'LPOP nol'), ([], 'LINDEX l 9'), (L, 'BLPOP l 0'),
    (S, 'SMEMBERS s'), (S, 'SINTER s s'), (S, 'SUNION s s'), (S, 'SDIFF s q'), (S, 'SPOP s 1'), (S, 'SPOP s'),
    (S, 'SISMEMBER s a'), (S, 'SMISMEMBER s a q'), (S, 'SRANDMEMBER s 2'), (S, 'SSCAN s 0'), ([], 'SMEMBERS q'),
    (H, 'HGETALL h'), ([], 'HGETALL q'), (H, 'HKEYS h'), (H, 'HVALS h'), (H, 'HMGET h f q'), (H, 'HGET h q'),
    (H, 'HSCAN h 0'),
    (Z, 'ZSCORE z b'), (Z, 'ZSCORE z q'), (Z, 'ZINCRBY z 1 a'), (Z, 'ZADD z INCR 2 a'), (Z, 'ZADD z 9 d'),
    (Z, 'ZRANGE z 0 -1'), (Z, 'ZRANGE z 0 -1 WITHSCORES'), (Z, 'ZREVRANGE z 0 -1 WITHSCORES'),
    (Z, 'ZRANGEBYSCORE z 0 9 WITHSCORES'), (Z, 'ZREVRANGEBYSCORE z 9 0 WITHSCORES'), (Z, 'ZPOPMIN z'),
    (Z, 'ZPOPMIN z 2'), (Z, 'ZPOPMAX z'), (Z, 'ZPOPMAX z 2'), ([], 'ZPOPMIN q'), (Z, 'ZRANK z b'), (Z, 'ZSCAN z 0'),
    (X, 'XRANGE x - +'), (X, 'XREAD STREAMS x 0'), ([], 'XREAD STREAMS q 0'), (X, 'XREADGROUP GROUP g d STREAMS x 0'),
    (X, 'XPENDING x g'), (X, 'XPENDING x g - + 10'), (X, 'XINFO STREAM x'), (X, 'XINFO STREAM x FULL'),
    (X, 'XINFO GROUPS x'), (X, 'XINFO CONSUMERS x g'), (X, 'XCLAIM x g d 0 1-1'), (X, 'XAUTOCLAIM x g d 0 0'),
    ([], 'CONFIG GET maxmemory'), ([], 'PING'), ([], 'ECHO hi'), ([], 'INFO server'), ([], 'CLIENT INFO'),
    ([], 'EVAL return.1 0'),
]
a, b = pair(); a.cmd('HELLO', '3'); b.cmd('HELLO', '3')
for setup, probe in cases:
    out = []
    for c in (a, b):
        c.cmd('FLUSHALL')
        for s in setup: c.cmd(*s.split())
        out.append(masked(c.cmd(*probe.split()), probe))
    check(probe, out[0], out[1])

# ─── 3. A transaction's replies, each in its own type ──────────────────────
for c in (a, b):
    c.cmd('FLUSHALL'); c.cmd('HSET', 'h', 'f', 'v'); c.cmd('SADD', 's', 'a'); c.cmd('ZADD', 'z', '1.5', 'a')
got = []
for c in (a, b):
    for w in ['MULTI', 'HGETALL h', 'SMEMBERS s', 'ZSCORE z a', 'GET nokey', 'ZRANGE z 0 -1 WITHSCORES']:
        c.cmd(*w.split())
    got.append(c.cmd('EXEC'))
check('EXEC', got[0], got[1])
got = []
for c in (a, b):
    w = Conn(c.s.getpeername()[1]); w.cmd('HELLO', '3')
    w.cmd('WATCH', 'h'); c.cmd('HSET', 'h', 'f', 'x'); w.cmd('MULTI'); w.cmd('GET', 'h')
    got.append(w.cmd('EXEC'))
check('an EXEC a WATCH aborted', got[0], got[1])

# ─── 4. Pub/Sub as pushes ──────────────────────────────────────────────────
got = {'redis': [], 'socketley': []}
for name, port in (('redis', RP), ('socketley', P)):
    sub = Conn(port); sub.cmd('HELLO', '3')
    sub.send('SUBSCRIBE', 'ch', 'ch2'); got[name] += [sub.reply(), sub.reply()]
    sub.send('PSUBSCRIBE', 'c*'); got[name].append(sub.reply())
    pub = Conn(port); pub.cmd('PUBLISH', 'ch', 'hello')
    got[name] += sorted([sub.reply(), sub.reply()])
    sub.send('PING'); got[name].append(sub.reply())
    sub.send('UNSUBSCRIBE', 'ch'); got[name].append(sub.reply())
    sub.send('PUNSUBSCRIBE'); got[name].append(sub.reply())
    sub.send('UNSUBSCRIBE'); got[name].append(sub.reply())
    sub.send('UNSUBSCRIBE'); got[name].append(sub.reply())
for i, (x, y) in enumerate(zip(got['redis'], got['socketley'])):
    check('pubsub %d' % i, x, y)
check('pubsub frames', len(got['redis']), len(got['socketley']))

# ─── 5. Readers that wait ──────────────────────────────────────────────────
got = []
for port in (RP, P):
    c = Conn(port); c.cmd('HELLO', '3'); c.cmd('DEL', 'bl', 'bx')
    got.append(c.cmd('BLPOP', 'bl', '0.1'))
    c.send('XREAD', 'BLOCK', '5000', 'STREAMS', 'bx', '$'); time.sleep(0.2)
    Conn(port).cmd('XADD', 'bx', '1-1', 'a', 'b')
    got.append(c.reply())
check('a pop that times out', got[0], got[2])
check('a woken XREAD', got[1], got[3])

# ─── 6. CLIENT TRACKING and its invalidation pushes ────────────────────────
import select
def pending(c, t=0.3):
    out = []
    end = time.time() + t
    while time.time() < end:
        if c.buf:
            out.append(c.reply()); continue
        r, _, _ = select.select([c.s], [], [], 0.05)
        if r:
            d = c.s.recv(65536)
            if not d: break
            c.buf += d
    return out
tracking = [
    ('default', [('w', 'SET k v'), ('t', 'CLIENT TRACKING on'), ('t', 'GET k'), ('w', 'SET k v2'), ('w', 'SET k v3'),
                 ('t', 'GET k'), ('w', 'DEL k'), ('t', 'MGET k a'), ('w', 'MSET k 1 a 2'), ('t', 'HGETALL h'),
                 ('w', 'HSET h f v'), ('t', 'SMEMBERS s'), ('w', 'SADD s x'), ('t', 'GET n'), ('w', 'INCR n')]),
    ('a refused write', [('t', 'CLIENT TRACKING on'), ('t', 'GET l'), ('w', 'RPUSH l a'), ('t', 'LRANGE l 0 -1'),
                         ('w', 'INCR l')]),
    ('expire', [('w', 'SET e 1'), ('t', 'CLIENT TRACKING on'), ('t', 'GET e'), ('w', 'PEXPIRE e 50'), ('t', 'GET e')]),
    ('flush', [('t', 'CLIENT TRACKING on'), ('t', 'GET k'), ('w', 'FLUSHALL')]),
    ('own write, noloop', [('t', 'CLIENT TRACKING on NOLOOP'), ('t', 'GET k'), ('t', 'SET k 1'), ('t', 'GET k'),
                           ('w', 'SET k 2')]),
    ('own write', [('t', 'CLIENT TRACKING on'), ('t', 'GET k'), ('t', 'SET k 1')]),
    ('bcast', [('t', 'CLIENT TRACKING on BCAST PREFIX a: PREFIX b'), ('w', 'SET a:1 x'), ('w', 'SET c 1'),
               ('w', 'SET bb 1'), ('w', 'MSET a:2 1 b 2 z 3'), ('t', 'CLIENT TRACKINGINFO'), ('w', 'FLUSHALL')]),
    ('bcast all', [('t', 'CLIENT TRACKING on BCAST'), ('w', 'SET x 1'), ('w', 'DEL x'), ('t', 'CLIENT TRACKINGINFO')]),
    ('optin', [('t', 'CLIENT TRACKING on OPTIN'), ('t', 'GET a'), ('w', 'SET a 1'), ('t', 'CLIENT CACHING yes'),
               ('t', 'GET b'), ('t', 'GET c'), ('w', 'SET b 1'), ('w', 'SET c 1'), ('t', 'CLIENT TRACKINGINFO')]),
    ('optin in a transaction', [('t', 'CLIENT TRACKING on OPTIN'), ('t', 'CLIENT CACHING yes'), ('t', 'MULTI'),
                                ('t', 'GET a'), ('t', 'GET b'), ('t', 'EXEC'), ('w', 'SET a 1'), ('w', 'SET b 1')]),
    ('optout', [('t', 'CLIENT TRACKING on OPTOUT'), ('t', 'CLIENT CACHING no'), ('t', 'GET a'), ('t', 'GET b'),
                ('w', 'SET a 1'), ('w', 'SET b 1'), ('t', 'CLIENT TRACKINGINFO')]),
    ('errors', [('t', 'CLIENT CACHING yes'), ('t', 'CLIENT TRACKING on PREFIX a'),
                ('t', 'CLIENT TRACKING on OPTIN OPTOUT'), ('t', 'CLIENT TRACKING on BCAST OPTIN'),
                ('t', 'CLIENT TRACKING maybe'), ('t', 'CLIENT TRACKING on BOGUS'), ('t', 'CLIENT TRACKINGINFO'),
                ('t', 'CLIENT GETREDIR'), ('t', 'CLIENT TRACKING on'), ('t', 'CLIENT GETREDIR'),
                ('t', 'CLIENT TRACKING on BCAST'), ('t', 'CLIENT TRACKING on OPTIN'), ('t', 'CLIENT CACHING yes'),
                ('t', 'CLIENT TRACKING off'), ('t', 'CLIENT TRACKING on BCAST PREFIX ab PREFIX a'),
                ('t', 'CLIENT TRACKING on BCAST PREFIX ab'), ('t', 'CLIENT TRACKING on BCAST PREFIX a'),
                ('t', 'CLIENT TRACKINGINFO'), ('t', 'CLIENT TRACKING off'), ('t', 'CLIENT TRACKINGINFO')]),
]
for name, steps in tracking:
    seen = []
    for port in (RP, P):
        w, t = Conn(port), Conn(port)
        w.cmd('HELLO', '3'); t.cmd('HELLO', '3'); w.cmd('FLUSHALL'); pending(t, 0.1)
        log = []
        for who, a in steps:
            c = t if who == 't' else w
            log.append((who, a, c.cmd(*a.split())))
            log.append(('push', pending(t, 0.15)))
        seen.append(log)
    for i, (x, y) in enumerate(zip(seen[0], seen[1])):
        check('tracking %s %d %s' % (name, i, x[1] if len(x) == 3 else 'pushes'), x, y)
got = []
for port in (RP, P):
    r2, w = Conn(port), Conn(port)
    got.append((r2.cmd('CLIENT', 'TRACKING', 'on'), r2.cmd('GET', 'k'), w.cmd('SET', 'k', 'z'), pending(r2)))
check('tracking on RESP2 without REDIRECT: nothing is sent', got[0], got[1])

# ─── 7. What redis-py protocol=3 makes of them ─────────────────────────────
r = [redis.Redis(port=p, protocol=3, decode_responses=True) for p in (RP, P)]
for x in r:
    try:
        x.flushall(); x.hset('h', mapping={'f': 'v', 'g': 'w'}); x.sadd('s', 'a', 'b'); x.zadd('z', {'a': 1, 'b': 2.5})
        x.xadd('x', {'a': '1'}, id='1-1'); x.xgroup_create('x', 'g', id='0')
    except Exception as e:
        check('redis-py connects with protocol=3', 'connected', '%s: %s' % (type(e).__name__, e))
for name, f in [('hgetall', lambda x: x.hgetall('h')), ('smembers', lambda x: x.smembers('s')),
                ('zscore', lambda x: x.zscore('z', 'b')), ('zincrby', lambda x: x.zincrby('z', 1, 'a')),
                ('zrange withscores', lambda x: x.zrange('z', 0, -1, withscores=True)),
                ('zpopmax', lambda x: x.zpopmax('z')), ('config get', lambda x: x.config_get('maxmemory')),
                ('xread', lambda x: x.xread({'x': '0'})), ('xinfo groups', lambda x: x.xinfo_groups('x')),
                ('hgetall miss', lambda x: x.hgetall('q')), ('get miss', lambda x: x.get('q'))]:
    vals = []
    for x in r:
        try:
            v = f(x)
            if name == 'xinfo groups':
                v = [{k: g[k] for k in ('name', 'consumers', 'pending', 'last-delivered-id')} for g in v]
            vals.append((type(v).__name__, v))
        except Exception as e:
            vals.append(('raised', '%s: %s' % (type(e).__name__, e)))
    check('redis-py ' + name, vals[0], vals[1])
msgs = []
for x in r:
    try:
        ps = x.pubsub(); ps.subscribe('ch'); ps.get_message(timeout=1)
        x.publish('ch', 'm1'); msgs.append(ps.get_message(timeout=1)); ps.close()
    except Exception as e:
        msgs.append('raised %s' % type(e).__name__)
check('redis-py pubsub message', msgs[0], msgs[1])
print('RESULT %d %d' % (passed, failed))
PYEOF
)
echo "$OUT" | grep -v '^RESULT'
read -r _ PASS FAIL <<<"$(grep '^RESULT' <<<"$OUT")"
PASS=${PASS:-0}; FAIL=${FAIL:-1}
echo ""
echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
