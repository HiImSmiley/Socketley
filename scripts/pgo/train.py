#!/usr/bin/env python3
# The training of a profile-feedback build: train.py <binary> <dir> <seconds per runtime> <port base>, run by train.sh.
# Every path a user can make their main work, each with a weight like the one it has in use, and only as much load as
# the paths that exist only under load need (pipelines, several completions a turn, a full send buffer, shard crossings);
# a refusal now and then, since its share orders the branches of the functions it shares. The holdout rows of the
# benchmark table (cache ZRANGE, server ws at 4 KiB, sql's TPC-B transaction) stay out, so they say what users get.
# The clients are the tests' own (lib_sql_pg, lib_mqtt, lib_kafka) and the standard library's.
import http.client, json, os, random, re, smtplib, socket, ssl, struct, subprocess, sys, threading, time, traceback

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'test', 'integration'))
import lib_kafka as kf      # noqa: E402
import lib_mqtt as mq       # noqa: E402
import lib_sql_pg as pg     # noqa: E402

# train.py --parts names the parts, for a build that trains each into a profile of its own.
PARTS = sys.argv[1:] == ['--parts']
BIN, T, SECS, PB = ('', '', 0.0, 0) if PARTS else (sys.argv[1], sys.argv[2], float(sys.argv[3]), int(sys.argv[4]))
CERT, KEY = os.path.join(T, 'cert.pem'), os.path.join(T, 'key.pem')
R = random.Random(20261211)
TLS = ssl.create_default_context()
TLS.check_hostname = False
TLS.verify_mode = ssl.CERT_NONE
failed = []
seen = {}     # (part, answer) -> count, printed at the end so a part that only met refusals shows


def saw(part, answer):
    seen[(part, answer)] = seen.get((part, answer), 0) + 1


def cli(*args, stdin=None):
    r = subprocess.run([BIN, *args], input=stdin, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(' '.join(args[:3]) + ': ' + (r.stdout + r.stderr).strip()[-300:])
    return r.stdout


def wait_port(p, secs=30):
    end = time.time() + secs
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', p), 0.5).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f'port {p} never answered')


def create(kind, name, port, *flags):
    try:
        cli('create', kind, name, '-p', str(port), *flags, '-s')
    except RuntimeError as e:
        with open(os.path.join(T, 'daemon.log'), errors='replace') as f:
            raise RuntimeError(str(e)[:120] + ' | ' + ' / '.join(f.read().strip().splitlines()[-3:])[-400:])
    wait_port(port)


def size():
    """A payload length as traffic has them: mostly small, some medium, a few large."""
    x = R.random()
    return R.randint(1, 64) if x < 0.5 else R.randint(65, 2000) if x < 0.85 else R.randint(2001, 32768) if x < 0.98 \
        else R.randint(32769, 300000)


def blob(n):
    return (b'abcdefghijklmnopqrstuvwxyz0123456789' * (n // 36 + 1))[:n]


def for_a_while(fn, threads=4, secs=None):
    """fn(index, deadline) on `threads` threads until the deadline; an exception is counted, not fatal."""
    end = time.time() + (secs or SECS)

    def run(i):
        try:
            fn(i, end)
        except Exception:
            failed.append(f'{fn.__name__}[{i}]: ' + traceback.format_exc(limit=2).strip().splitlines()[-1])
    ts = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


# ── cache: every command family, RESP pipelines of 1 to 200, the text protocol, pub/sub, blocking pops ─────────────
def resp(*a):
    out = b'*%d\r\n' % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b'$%d\r\n%s\r\n' % (len(x), x)
    return out


def read_reply(f):
    """One reply; its kind ('-' for an error)."""
    line = f.readline()
    t = line[:1]
    if not line:
        raise RuntimeError('cache closed')
    if t == b'$':
        ln = int(line[1:])
        if ln >= 0:
            f.read(ln + 2)
    elif t in (b'*', b'%', b'~', b'>'):
        m = int(line[1:])
        for _ in range(max(m, 0) * (2 if t == b'%' else 1)):
            read_reply(f)
    return t


KEYS = 20000


def k(prefix, n=KEYS):
    return b'%s%d' % (prefix, R.randrange(n))


def val():
    return blob(min(size(), 8192))


def tagged(prefix, n, count):
    """Keys of one command under one hash tag, as users of a sharded cache write them."""
    tag = R.randrange(64)
    return [b'{g%d}%s%d' % (tag, prefix, R.randrange(n)) for _ in range(count)]


# (family, weight, a command): the weights follow what caches mostly serve -- strings and hashes first, the rest each
# with a share of its own; ZRANGE and ZREVRANGE stay out, a benchmark row checks them untrained.
CACHE_MIX = [
    ('strings', 30, lambda: R.choice((
        lambda: resp('GET', k(b's')), lambda: resp('GET', k(b's')), lambda: resp('SET', k(b's'), val()),
        lambda: resp('SET', k(b's'), val(), 'EX', R.randint(1, 300)), lambda: resp('SET', k(b's'), val(), 'NX'),
        lambda: resp('SETEX', k(b's'), R.randint(1, 300), val()), lambda: resp('GETSET', k(b's'), val()),
        lambda: resp('GETDEL', k(b's')), lambda: resp('APPEND', k(b's'), blob(R.randint(1, 64))),
        lambda: resp('STRLEN', k(b's')), lambda: resp('GETRANGE', k(b's'), 0, R.randint(0, 100)),
        lambda: resp('SETRANGE', k(b's'), R.randint(0, 50), b'xy'), lambda: resp('INCR', k(b'n', 500)),
        lambda: resp('DECR', k(b'n', 500)), lambda: resp('INCRBY', k(b'n', 500), R.randint(-9, 9)),
        lambda: resp('INCRBYFLOAT', k(b'f', 200), '1.5'), lambda: resp('SETNX', k(b's'), val()),
        lambda: resp('MGET', *tagged(b's', 300, R.randint(2, 30))),
        lambda: resp('MSET', *[x for key in tagged(b's', 300, R.randint(1, 10)) for x in (key, val())])))()),
    ('keys', 8, lambda: R.choice((
        lambda: resp('DEL', k(b's')), lambda: resp('UNLINK', k(b's')), lambda: resp('EXISTS', *tagged(b's', 300, 2)),
        lambda: resp('TYPE', k(b'h', 2000)), lambda: resp('EXPIRE', k(b's'), R.randint(1, 300)),
        lambda: resp('PEXPIRE', k(b's'), R.randint(100, 300000)), lambda: resp('TTL', k(b's')), lambda: resp('PTTL', k(b's')),
        lambda: resp('PERSIST', k(b's')), lambda: resp('TOUCH', k(b's')), lambda: resp('SET', *tagged(b'r', 50, 1), b'v'), lambda: resp('RENAME', *tagged(b's', 300, 2)),
        lambda: resp('COPY', *tagged(b's', 300, 2), 'REPLACE'), lambda: resp('SCAN', R.randrange(1000), 'COUNT', 50),
        lambda: resp('SCAN', 0, 'MATCH', 'h1*', 'COUNT', 100), lambda: resp('EXPIRETIME', k(b's')),
        lambda: resp('RANDOMKEY'), lambda: resp('DBSIZE')))()),
    ('hashes', 16, lambda: R.choice((
        lambda: resp('HSET', k(b'h', 2000), k(b'f', 40), val()),
        lambda: resp('HSET', k(b'h', 2000), *[x for j in range(R.randint(2, 8)) for x in (b'f%d' % j, blob(R.randint(1, 100)))]),
        lambda: resp('HGET', k(b'h', 2000), k(b'f', 40)), lambda: resp('HMGET', k(b'h', 2000), b'f1', b'f2', b'f3'),
        lambda: resp('HGETALL', k(b'h', 2000)), lambda: resp('HDEL', k(b'h', 2000), k(b'f', 40)),
        lambda: resp('HINCRBY', k(b'h', 2000), b'cnt', 1), lambda: resp('HEXISTS', k(b'h', 2000), k(b'f', 40)),
        lambda: resp('HLEN', k(b'h', 2000)), lambda: resp('HKEYS', k(b'h', 2000)), lambda: resp('HVALS', k(b'h', 2000)),
        lambda: resp('HSETNX', k(b'h', 2000), k(b'f', 40), b'v'), lambda: resp('HSTRLEN', k(b'h', 2000), b'f1'),
        lambda: resp('HSCAN', k(b'h', 2000), 0)))()),
    ('lists', 12, lambda: R.choice((
        lambda: resp('LPUSH', k(b'l', 300), *[val() for _ in range(R.randint(1, 5))]),
        lambda: resp('RPUSH', k(b'l', 300), val()), lambda: resp('LPOP', k(b'l', 300)), lambda: resp('RPOP', k(b'l', 300)),
        lambda: resp('LLEN', k(b'l', 300)), lambda: resp('LRANGE', k(b'l', 300), 0, R.randint(0, 100)),
        lambda: resp('LINDEX', k(b'l', 300), R.randint(-5, 5)), lambda: resp('LSET', k(b'l', 300), 0, b'x'),
        lambda: resp('LREM', k(b'l', 300), 1, b'x'), lambda: resp('LTRIM', k(b'l', 300), 0, 200),
        lambda: resp('LINSERT', k(b'l', 300), 'BEFORE', b'x', b'y'),
        lambda: resp('LMOVE', *tagged(b'L', 20, 2), 'LEFT', 'RIGHT'), lambda: resp('RPUSH', *tagged(b'L', 20, 1), val()), lambda: resp('RPOPLPUSH', *tagged(b'L', 20, 2))))()),
    ('sets', 10, lambda: R.choice((
        lambda: resp('SADD', k(b'S', 500), *[k(b'm', 2000) for _ in range(R.randint(1, 6))]),
        lambda: resp('SREM', k(b'S', 500), k(b'm', 2000)), lambda: resp('SISMEMBER', k(b'S', 500), k(b'm', 2000)),
        lambda: resp('SMISMEMBER', k(b'S', 500), k(b'm', 2000), k(b'm', 2000)), lambda: resp('SCARD', k(b'S', 500)),
        lambda: resp('SMEMBERS', k(b'S', 500)), lambda: resp('SRANDMEMBER', k(b'S', 500), 3), lambda: resp('SPOP', k(b'S', 500)),
        lambda: resp('SADD', *tagged(b'S', 20, 1), *[k(b'm', 50) for _ in range(5)]), lambda: resp('SINTER', *tagged(b'S', 20, 2)), lambda: resp('SUNION', *tagged(b'S', 20, 2)),
        lambda: resp('SDIFF', *tagged(b'S', 20, 2)), lambda: resp('SINTERSTORE', *tagged(b'S', 20, 3)),
        lambda: resp('SMOVE', *tagged(b'S', 20, 2), k(b'm', 50)), lambda: resp('SSCAN', k(b'S', 500), 0)))()),
    ('zsets', 10, lambda: R.choice((
        lambda: resp('ZADD', k(b'z', 200), *[x for _ in range(R.randint(1, 5)) for x in (R.randrange(10 ** 6), k(b'm', 5000))]),
        lambda: resp('ZADD', k(b'z', 200), 'XX', 'CH', R.randrange(10 ** 6), k(b'm', 5000)),
        lambda: resp('ZINCRBY', k(b'z', 200), 2, k(b'm', 5000)), lambda: resp('ZSCORE', k(b'z', 200), k(b'm', 5000)),
        lambda: resp('ZREM', k(b'z', 200), k(b'm', 5000)), lambda: resp('ZCARD', k(b'z', 200)),
        lambda: resp('ZCOUNT', k(b'z', 200), 0, R.randrange(10 ** 6)), lambda: resp('ZRANK', k(b'z', 200), k(b'm', 5000)),
        lambda: resp('ZREVRANK', k(b'z', 200), k(b'm', 5000)),
        lambda: resp('ZRANGEBYSCORE', k(b'z', 200), R.randrange(10 ** 6), '+inf', 'LIMIT', 0, R.randint(1, 20)),
        lambda: resp('ZREVRANGEBYSCORE', k(b'z', 200), '+inf', '-inf', 'WITHSCORES', 'LIMIT', 0, 10),
        lambda: resp('ZPOPMIN', k(b'z', 200)), lambda: resp('ZPOPMAX', k(b'z', 200)),
        lambda: resp('ZREMRANGEBYSCORE', k(b'z', 200), 0, R.randrange(1000)), lambda: resp('ZSCAN', k(b'z', 200), 0)))()),
    # One sorted set grown large, a leaderboard: its tree is many levels deep where the small sets above stay one leaf.
    ('board', 3, lambda: R.choice((
        lambda: resp('ZADD', b'board', R.randrange(10 ** 9), k(b'p', 100000)),
        lambda: resp('ZINCRBY', b'board', R.randint(1, 50), k(b'p', 100000)),
        lambda: resp('ZSCORE', b'board', k(b'p', 100000)), lambda: resp('ZRANK', b'board', k(b'p', 100000)),
        lambda: resp('ZREVRANK', b'board', k(b'p', 100000)), lambda: resp('ZREM', b'board', k(b'p', 100000))))()),
    ('streams', 6, lambda: R.choice((
        lambda: resp('XADD', k(b'x', 20), '*', 'f', val(), 'g', b'1'), lambda: resp('XADD', k(b'x', 20), 'MAXLEN', '~', 1000, '*', 'f', b'v'),
        lambda: resp('XLEN', k(b'x', 20)), lambda: resp('XRANGE', k(b'x', 20), '-', '+', 'COUNT', R.randint(1, 50)),
        lambda: resp('XREVRANGE', k(b'x', 20), '+', '-', 'COUNT', 10),
        lambda: resp('XREAD', 'COUNT', 20, 'STREAMS', k(b'x', 20), '0-0'),
        lambda: resp('XREADGROUP', 'GROUP', 'g', 'c%d' % R.randrange(3), 'COUNT', 10, 'STREAMS', b'x%d' % R.randrange(20), '>'),
        lambda: resp('XACK', b'x%d' % R.randrange(20), 'g', '0-1'), lambda: resp('XPENDING', b'x%d' % R.randrange(20), 'g'),
        lambda: resp('XTRIM', k(b'x', 20), 'MAXLEN', 2000), lambda: resp('XINFO', 'STREAM', k(b'x', 20))))()),
    ('server', 3, lambda: R.choice((
        lambda: resp('PING'), lambda: resp('ECHO', b'hi'), lambda: resp('INFO', 'keyspace'), lambda: resp('PUBLISH', k(b'ch', 10), val()),
        lambda: resp('EVAL', "return redis.call('GET', KEYS[1])", 1, k(b's')),
        lambda: resp('EVAL', "redis.call('INCR', KEYS[1]) return redis.call('GET', KEYS[1])", 1, k(b'n', 500))))()),
    ('errors', 0.3, lambda: R.choice((
        lambda: resp('LPUSH', k(b'h', 2000), b'x'), lambda: resp('NOSUCHCMD', b'x'), lambda: resp('GET'),
        lambda: resp('INCR', b's1')))()),
]
CACHE_W = [w for _, w, _ in CACHE_MIX]


def cache_client(i, end):
    s = socket.create_connection(('127.0.0.1', PB + (0 if i % 2 else 20)))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    f = s.makefile('rb')
    while time.time() < end:
        depth = R.choice((1, 1, 1, 2, 4, 16, 50, 100, 200))
        fams, out = [], []
        for fam, _, gen in R.choices(CACHE_MIX, CACHE_W, k=depth):
            fams.append(fam)
            out.append(gen())
        if R.random() < 0.02:       # a transaction around the batch
            out = [resp('MULTI')] + out + [resp('EXEC')]
            fams = ['multi'] + fams + ['multi']
        s.sendall(b''.join(out))
        for fam in fams:
            saw('cache ' + fam, 'error' if read_reply(f) == b'-' else 'ok')
    s.close()


def cache_side(i, end):
    """Pub/sub subscribers, a blocking pop answered by a push, WATCH around a write: one each."""
    s = socket.create_connection(('127.0.0.1', PB))
    f = s.makefile('rb')
    if i == 0:
        s.sendall(resp('SUBSCRIBE', *[b'ch%d' % j for j in range(10)]) + resp('PSUBSCRIBE', b'ch*'))
        s.settimeout(0.5)
        while time.time() < end:
            try:
                read_reply(f)
                saw('cache pubsub', 'message')
            except (socket.timeout, OSError):
                pass
    else:
        p = socket.create_connection(('127.0.0.1', PB))
        pf = p.makefile('rb')
        while time.time() < end:
            if i == 1:
                s.sendall(resp('BLPOP', b'bl%d' % R.randrange(4), '0.2'))
                p.sendall(resp('RPUSH', b'bl%d' % R.randrange(4), val()))
                read_reply(pf)
                read_reply(f)
                saw('cache blocking', 'ok')
            else:
                key = k(b'w', 50)
                s.sendall(resp('WATCH', key) + resp('GET', key) + resp('MULTI') + resp('SET', key, val()) + resp('EXEC'))
                for _ in range(5):
                    read_reply(f)
                saw('cache watch', 'ok')
        p.close()
    s.close()


def cache_text(i, end):
    s = socket.create_connection(('127.0.0.1', PB))
    f = s.makefile('rb')
    while time.time() < end:
        n = R.randrange(5000)
        s.sendall(b'set t%d %s\nget t%d\n' % (n, blob(R.randint(1, 200)), R.randrange(5000)))
        f.readline()
        f.readline()
        saw('cache text', 'ok')
    s.close()


def train_cache():
    create('cache', 'c', PB + 0)
    create('cache', 'c2', PB + 20, '--shards', '2')
    for port in (PB, PB + 20):
        s = socket.create_connection(('127.0.0.1', port))
        f = s.makefile('rb')
        for j in range(20):
            s.sendall(resp('XGROUP', 'CREATE', b'x%d' % j, 'g', '0', 'MKSTREAM'))
            read_reply(f)
        s.close()
    # The leaderboard starts with the players it has, a pipeline at a time, as a game loads its scores.
    for port in (PB, PB + 20):
        s = socket.create_connection(('127.0.0.1', port))
        f = s.makefile('rb')
        for j in range(0, 40000, 500):
            s.sendall(b''.join(resp('ZADD', b'board', R.randrange(10 ** 9), b'p%d' % (j + m)) for m in range(500)))
            for _ in range(500):
                read_reply(f)
        s.close()
    side = threading.Thread(target=lambda: for_a_while(cache_side, 3))
    side.start()
    for_a_while(cache_client, 6)
    side.join()
    for_a_while(cache_text, 1, SECS / 3)


# ── server: static files over HTTP/1.1 and TLS, a Lua handler, WebSocket and TCP echo ────────────────────────────────
def http_session(port, paths, end, tls=False, keep=True, extra=None):
    while time.time() < end:
        c = (http.client.HTTPSConnection('127.0.0.1', port, context=TLS, timeout=10) if tls
             else http.client.HTTPConnection('127.0.0.1', port, timeout=10))
        for _ in range(R.randint(1, 60) if keep else 1):
            if time.time() >= end:
                break
            p = R.choice(paths)
            h = {'Accept-Encoding': R.choice(('gzip', 'br, gzip', 'identity'))}
            x = R.random()
            if x < 0.08:
                h['Range'] = 'bytes=%d-%d' % (R.randint(0, 50), R.randint(51, 500))
            elif x < 0.14:
                h['If-None-Match'] = '"nope"'
            if extra:
                h.update(extra)
            meth = 'HEAD' if R.random() < 0.05 else 'GET'
            c.request(meth, p if R.random() > 0.03 else '/missing-%d' % R.randrange(9), headers=h)
            r = c.getresponse()
            r.read()
            saw('http %d' % port, r.status)
        c.close()


def ws_open(port, tls=False):
    s = socket.create_connection(('127.0.0.1', port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if tls:
        s = TLS.wrap_socket(s, server_hostname='localhost')
    s.sendall(b'GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
              b'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n')
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = s.recv(4096)
        if not d:
            raise RuntimeError('ws handshake closed')
        buf += d
    return s, buf.split(b'\r\n\r\n', 1)[1]


def ws_frame(payload, op=1):
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack('>H', n)
                                    if n < 65536 else bytes([0x80 | 127]) + struct.pack('>Q', n))
    return head + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload))


def ws_read(s, buf, n_frames):
    def need(k):
        nonlocal buf
        while len(buf) < k:
            d = s.recv(65536)
            if not d:
                raise RuntimeError('ws closed')
            buf += d
    for _ in range(n_frames):
        need(2)
        ln, at = buf[1] & 127, 2
        if ln == 126:
            need(4)
            ln, at = struct.unpack('>H', buf[2:4])[0], 4
        elif ln == 127:
            need(10)
            ln, at = struct.unpack('>Q', buf[2:10])[0], 10
        need(at + ln)
        buf = buf[at + ln:]
    return buf


def ws_size():
    # 4 KiB and its neighbourhood stay out: a benchmark row of their own checks a size the training never sent.
    n = size()
    return n if not 3000 <= n <= 6000 else n // 3


def ws_client(port, tls):
    def fn(i, end):
        s, buf = ws_open(port, tls)
        while time.time() < end:
            depth = R.choice((1, 1, 4, 16, 32))
            s.sendall(b''.join(ws_frame(blob(min(ws_size(), 60000)), R.choice((1, 2))) for _ in range(depth)))
            buf = ws_read(s, buf, depth)
        s.sendall(ws_frame(b'\x03\xe8', 8))
        s.close()
    fn.__name__ = 'ws%s' % ('s' if tls else '')
    return fn


def tcp_echo(i, end):
    s = socket.create_connection(('127.0.0.1', PB + 180))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    while time.time() < end:
        depth = R.choice((1, 1, 8, 32))
        msgs = [blob(R.randint(1, 1500)).replace(b'\n', b'') + b'\n' for _ in range(depth)]
        out = b''.join(msgs)
        s.sendall(out)
        got = 0
        while got < len(out):
            d = s.recv(65536)
            if not d:
                return
            got += len(d)
    s.close()


def room_client(i, end):
    s, buf = ws_open(PB + 190)
    s.settimeout(0.2)
    while time.time() < end:
        if i == 0:
            s.sendall(ws_frame(blob(R.randint(5, 400))))
        try:
            d = s.recv(65536)
            if not d:
                return
        except socket.timeout:
            pass
        time.sleep(0.002 if i == 0 else 0)
    s.close()


def make_site():
    site = os.path.join(T, 'www')
    os.makedirs(os.path.join(site, 'img'), exist_ok=True)
    files = []
    for n in (120, 900, 3500, 20000, 140000, 900000):
        p = '/f%d.%s' % (n, R.choice(('html', 'txt', 'js', 'css', 'json')))
        with open(site + p, 'wb') as f:
            f.write(blob(n))
        files.append(p)
    with open(os.path.join(site, 'img', 'a.png'), 'wb') as f:
        f.write(os.urandom(30000))
    files.append('/img/a.png')
    with open(os.path.join(site, 'index.html'), 'wb') as f:
        f.write(b'<html><body>socketley</body></html>')
    files.append('/')
    with open(os.path.join(T, 'h.lua'), 'w') as f:
        f.write('local n = 0\nfunction on_http_request(req)\n  n = n + 1\n'
                '  if req.path == "/json" then return { status = 200, headers = { ["Content-Type"] = "application/json" },'
                ' body = "{\\"n\\":" .. n .. "}" } end\n'
                '  return { status = 200, body = "hello " .. (req.path or "") }\nend\n')
    with open(os.path.join(T, 'echo.lua'), 'w') as f:
        f.write('function on_client_message(id, msg) self.send(id, msg) return true end\n')
    return files


def train_server(files):
    site = os.path.join(T, 'www')
    create('server', 'web', PB + 100, '--http', site, '--http-cache', '--shards', '2')
    create('server', 'webs', PB + 140, '--http', site, '--tls', '--cert', CERT, '--key', KEY)
    create('server', 'lua', PB + 150, '--lua', os.path.join(T, 'h.lua'))
    create('server', 'echo', PB + 160, '--lua', os.path.join(T, 'echo.lua'))
    create('server', 'echos', PB + 170, '--lua', os.path.join(T, 'echo.lua'), '--tls', '--cert', CERT, '--key', KEY)
    create('server', 'tcp', PB + 180, '--send-to', 'sender')
    create('server', 'room', PB + 190)
    for_a_while(lambda i, e: http_session(PB + 100, files, e, keep=i != 3), 4)
    for_a_while(lambda i, e: http_session(PB + 140, files, e, tls=True, keep=i != 1), 2, SECS / 2)
    for_a_while(lambda i, e: http_session(PB + 150, ['/', '/json', '/a/b?c=d'], e), 3, SECS / 2)
    for_a_while(ws_client(PB + 160, False), 4)
    for_a_while(ws_client(PB + 170, True), 2, SECS / 2)
    for_a_while(tcp_echo, 4, SECS / 2)
    for_a_while(room_client, 8, SECS / 2)


# ── proxy: HTTP to a server, plain and TLS in front, and TCP ────────────────────────────────────────────────────────
def train_proxy(files, alone):
    if alone:
        create('server', 'web', PB + 100, '--http', os.path.join(T, 'www'), '--http-cache', '--shards', '2')
        create('server', 'tcp', PB + 180, '--send-to', 'sender')
    create('proxy', 'px', PB + 1000, '--backend', f'127.0.0.1:{PB + 100}')
    create('proxy', 'pxs', PB + 1020, '--backend', f'127.0.0.1:{PB + 100}', '--tls', '--cert', CERT, '--key', KEY)
    create('proxy', 'pxt', PB + 1040, '--backend', f'127.0.0.1:{PB + 180}', '--protocol', 'tcp')
    # A proxy serves its backend under /<its name>/.
    for_a_while(lambda i, e: http_session(PB + 1000, ['/px' + p for p in files], e, keep=i != 2, extra={'X-Request-Id': str(i)}), 4)
    for_a_while(lambda i, e: http_session(PB + 1020, ['/pxs' + p for p in files], e, tls=True), 2, SECS / 2)

    def via_tcp(i, end):
        s = socket.create_connection(('127.0.0.1', PB + 1040))
        while time.time() < end:
            m = blob(R.randint(1, 3000)).replace(b'\n', b'') + b'\n'
            s.sendall(m)
            got = 0
            while got < len(m):
                d = s.recv(65536)
                if not d:
                    return
                got += len(d)
        s.close()
    for_a_while(via_tcp, 2, SECS / 2)


# ── mqtt: 3.1.1 and 5, QoS 0/1/2, wildcards, retained messages, fan-in and fan-out ──────────────────────────────────
def train_mqtt():
    create('mqtt', 'mq', PB + 300, '--anonymous', '--shards', '2')
    stop = threading.Event()
    subs = []
    for j in range(12):
        c = mq.connected(PB + 300, 'sub%d' % j, version=R.choice((4, 5)))
        c.subscribe(('dev/%d/+' % (j % 4), R.choice((0, 1))), ('all/#', 0), ('tele/+/state', R.choice((0, 1, 2))))
        subs.append(c)

    def drain(c):
        while not stop.is_set():
            try:
                c.read(0.2)
                c.inbox.clear()
            except Exception:
                return
    ds = [threading.Thread(target=drain, args=(c,)) for c in subs]
    for t in ds:
        t.start()

    def pub(i, end):
        c = mq.connected(PB + 300, 'pub%d' % i, version=4 if i % 2 else 5)
        n = 0
        while time.time() < end:
            q = R.choice((0, 0, 0, 1, 1, 2))
            topic = R.choice(('dev/%d/temp' % R.randrange(4), 'all/x/%d' % R.randrange(30), 'tele/%d/state' % R.randrange(50),
                              'other/%d' % R.randrange(100)))
            c.publish(topic, blob(min(size(), 20000)), qos=q, retain=R.random() < 0.03, wait=q > 0)
            n += 1
            if n % 500 == 0:
                c.ping()
        c.disconnect()
    # A client that waits on its own QoS 1 delivery before the next publish, on a broker of one shard: the local
    # route, the delivery's PUBACK coming back in, and a loop that goes quiet between messages.
    create('mqtt', 'mq1', PB + 301, '--anonymous')

    def echo(i, end):
        c = mq.connected(PB + 301, 'echo%d' % i, version=4 if i % 2 else 5)
        c.subscribe(('rt/%d' % i, 1))
        while time.time() < end:
            c.publish('rt/%d' % i, blob(64), qos=1, wait=True)
            while not c.inbox:
                p = c.read(1.0)
                if p is None:
                    raise mq.Closed('no delivery')
                c._dispatch(p)
            c.inbox.clear()
            saw('mqtt echo', 'ok')
        c.disconnect()

    def both(i, end):
        (pub if i < 6 else echo)(i - 6 if i >= 6 else i, end)
    both.__name__ = 'pub/echo'
    for_a_while(both, 8)
    stop.set()
    for t in ds:
        t.join()
    for c in subs:
        try:
            c.disconnect()
        except Exception:
            pass


# ── db: documents over HTTP, keyed, with queries ────────────────────────────────────────────────────────────────────
def train_db():
    with open(os.path.join(T, 'dbkeys'), 'w') as f:
        f.write('backend trainingsecret0123456789\n')
    os.chmod(os.path.join(T, 'dbkeys'), 0o600)
    with open(os.path.join(T, 'dbschema'), 'w') as f:
        f.write('items private level unique:sku\nposts shared\nscores public score\n')
    os.makedirs(os.path.join(T, 'dbdir'), exist_ok=True)
    create('db', 'd', PB + 200, '--keys', os.path.join(T, 'dbkeys'), '--schema', os.path.join(T, 'dbschema'), '--shards', '2')
    H = {'Authorization': 'Bearer trainingsecret0123456789', 'Content-Type': 'application/json'}
    # The documents a reader finds, written first; each write is durable before its answer, so few.
    c = http.client.HTTPConnection('127.0.0.1', PB + 200, timeout=10)
    for col in ('items', 'posts', 'scores'):
        for n in range(200):
            c.request('PUT', '/c/%s/d%d' % (col, n), json.dumps({'sku': 's%d' % n, 'level': n % 50, 'score': n % 97, 'text': 'seed'}),
                      headers=H)
            c.getresponse().read()
    c.close()

    def fn(i, end):
        c = http.client.HTTPConnection('127.0.0.1', PB + 200, timeout=10)
        while time.time() < end:
            col = R.choice(('items', 'posts', 'scores'))
            k = R.randrange(200)
            x = R.random()
            if x < 0.35:
                c.request('GET', '/c/%s/d%d' % (col, k), headers=H)
            elif x < 0.65:
                doc = {'sku': 's%d' % k, 'level': R.randrange(50), 'score': R.random() * 100, 'text': 'x' * R.randint(1, 900),
                       'tags': ['a', 'b'][:R.randint(0, 2)]}
                c.request('PUT', '/c/%s/d%d' % (col, k), json.dumps(doc), headers=H)
            elif x < 0.75:
                c.request('PATCH', '/c/%s/d%d' % (col, k), json.dumps({'inc': {'level': 1}}), headers=H)
            elif x < 0.85:
                q = {'where': {'level': {'gte': R.randrange(50)}}, 'sort': R.choice(('-level', 'level')), 'limit': R.randint(1, 50)}
                c.request('POST', '/c/items/_query', json.dumps(q), headers=H)
            elif x < 0.92:
                c.request('POST', '/c/%s' % col, json.dumps({'level': 1, 'text': 'new'}), headers=H)
            else:
                c.request('DELETE', '/c/%s/d%d' % (col, k), headers=H)
            r = c.getresponse()
            r.read()
            saw('db', r.status)
        c.close()
    for_a_while(fn, 6)


# ── sql: the Postgres protocol, simple and extended; DML, DDL, joins, aggregates, every index kind, PL/pgSQL ───────────
SQL_SETUP = [
    "CREATE TABLE acct (id int PRIMARY KEY, owner text NOT NULL, balance numeric(12,2) DEFAULT 0, "
    "opened timestamptz DEFAULT now(), tags text[], meta jsonb, region char(2), active boolean DEFAULT true)",
    "INSERT INTO acct SELECT g, 'user' || (g % 997), (g % 1000) * 1.5, '2024-01-01'::timestamptz + g * interval '7 minutes', "
    "ARRAY['t' || (g % 7), 't' || (g % 3)], jsonb_build_object('k', g % 13, 's', 'v' || g, 'n', jsonb_build_array(g % 5, g % 11)), "
    "(ARRAY['de','us','fr','jp'])[1 + g % 4], g % 9 <> 0 FROM generate_series(1, 30000) g",
    "CREATE INDEX acct_owner ON acct (owner)",
    "CREATE INDEX acct_opened ON acct (opened)",
    "CREATE INDEX acct_tags ON acct USING gin (tags)",
    "CREATE INDEX acct_meta ON acct USING gin (meta jsonb_path_ops)",
    "CREATE INDEX acct_region ON acct USING hash (region)",
    "CREATE INDEX acct_rich ON acct (balance) WHERE balance > 1000",
    "CREATE INDEX acct_lower ON acct (lower(owner))",
    "CREATE TABLE item (sku text PRIMARY KEY, title text, price int, stock int, words text[])",
    "INSERT INTO item SELECT 'sku' || g, 'item number ' || g, g % 500, g % 40, "
    "ARRAY[(ARRAY['red','blue','green','large','small'])[1 + g % 5], (ARRAY['wood','steel','glass'])[1 + g % 3]] "
    "FROM generate_series(1, 5000) g",
    "CREATE INDEX item_words ON item USING gin (words)",
    "CREATE INDEX item_price ON item (price, stock)",
    "CREATE TABLE orders (id bigserial PRIMARY KEY, acct int REFERENCES acct, sku text, qty int, at timestamptz DEFAULT now())",
    "CREATE INDEX orders_acct ON orders (acct)",
    "CREATE TABLE room (id int, during tstzrange, at point)",
    "INSERT INTO room SELECT g % 50, tstzrange('2025-01-01'::timestamptz + g * interval '1 hour', "
    "'2025-01-01'::timestamptz + (g + 2) * interval '1 hour'), point(g % 100, g / 100) FROM generate_series(1, 8000) g",
    "CREATE INDEX room_during ON room USING gist (during)",
    "CREATE INDEX room_at ON room USING gist (at)",
    # A booking table's exclusion constraint, as calendars and reservations use it: btree_gist's = beside &&.
    "CREATE EXTENSION IF NOT EXISTS btree_gist",
    "CREATE TABLE slot (desk int, during tstzrange, EXCLUDE USING gist (desk WITH =, during WITH &&))",
    "CREATE FUNCTION near(a int, b int) RETURNS bool LANGUAGE lua IMMUTABLE AS 'return math.abs(a - b) < 3'",
    "CREATE TABLE audit (at timestamptz DEFAULT now(), what text, n int)",
    "CREATE VIEW rich AS SELECT id, owner, balance FROM acct WHERE balance > 1200",
    "CREATE MATERIALIZED VIEW per_region AS SELECT region, count(*) n, sum(balance) s FROM acct GROUP BY region",
    "CREATE FUNCTION fee(b numeric) RETURNS numeric LANGUAGE plpgsql IMMUTABLE AS $$ "
    "BEGIN IF b > 1000 THEN RETURN b * 0.01; ELSIF b > 100 THEN RETURN 1; END IF; RETURN 0; END $$",
    "CREATE FUNCTION total(a int) RETURNS bigint LANGUAGE sql STABLE AS 'SELECT coalesce(sum(qty), 0) FROM orders WHERE acct = a'",
    "CREATE FUNCTION top_of(r text, n int) RETURNS TABLE (rid int, bal numeric) LANGUAGE plpgsql AS $$ BEGIN "
    "RETURN QUERY SELECT a.id, a.balance FROM acct a WHERE a.region = r ORDER BY a.balance DESC LIMIT n; END $$",
    "CREATE FUNCTION safe_div(a int, b int) RETURNS int LANGUAGE plpgsql AS $$ BEGIN "
    "IF b = 0 THEN RETURN NULL; END IF; RETURN a / b; END $$",
    "CREATE FUNCTION audit_order() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
    "INSERT INTO audit (what, n) VALUES (TG_OP || ' ' || NEW.sku, NEW.qty); RETURN NEW; END $$",
    "CREATE TRIGGER orders_audit AFTER INSERT ON orders FOR EACH ROW EXECUTE FUNCTION audit_order()",
    "CREATE PROCEDURE restock(n int) LANGUAGE plpgsql AS $$ BEGIN "
    "UPDATE item SET stock = stock + n WHERE stock < 5; COMMIT; DELETE FROM audit WHERE at < now() - interval '1 hour'; END $$",
    "ANALYZE",
]


def sql_mix():
    a = R.randint(1, 30000)
    reg = R.choice(('de', 'us', 'fr', 'jp'))
    return [
        # (family, weight, [statements as (sql, params or None)])
        ('point read', 20, [("SELECT owner, balance, opened FROM acct WHERE id = %d" % a, None)]),
        ('point read', 18, [("SELECT owner, balance, opened FROM acct WHERE id = $1", [str(a).encode()])]),
        ('index scan', 6, [("SELECT id, balance FROM acct WHERE owner = $1 ORDER BY id LIMIT 20", [b'user%d' % (a % 997)])]),
        ('index scan', 3, [("SELECT id FROM acct WHERE lower(owner) = 'user%d' AND active" % (a % 997), None)]),
        ('index scan', 2, [("SELECT count(*) FROM acct WHERE balance > %d" % R.randint(1001, 1490), None)]),
        ('range scan', 4, [("SELECT sku, title, price FROM item WHERE price BETWEEN %d AND %d ORDER BY price DESC LIMIT %d"
                            % (a % 400, a % 400 + 20, R.randint(1, 30)), None)]),
        ('range scan', 2, [("SELECT count(*) FROM acct WHERE opened BETWEEN '2024-02-01' AND '2024-02-0%d'" % R.randint(2, 9), None)]),
        ('gin', 3, [("SELECT count(*) FROM acct WHERE tags @> ARRAY['t%d']" % R.randrange(7), None)]),
        ('gin', 2, [("SELECT id FROM acct WHERE meta @> '{\"k\": %d}' LIMIT 10" % R.randrange(13), None)]),
        ('gin', 2, [("SELECT sku FROM item WHERE words && ARRAY['%s', '%s'] LIMIT 20"
                     % (R.choice(('red', 'blue', 'green', 'large', 'small')), R.choice(('wood', 'steel'))), None)]),
        ('hash', 2, [("SELECT count(*) FROM acct WHERE region = '%s'" % reg, None)]),
        ('gist', 2, [("SELECT count(*) FROM room WHERE during && tstzrange('2025-01-%02d', '2025-01-%02d')"
                      % (R.randint(1, 20), R.randint(21, 28)), None)]),
        ('gist', 1, [("SELECT id FROM room ORDER BY at <-> point(%d, %d) LIMIT 5" % (R.randrange(100), R.randrange(80)), None)]),
        ('aggregate', 4, [("SELECT owner, count(*), sum(balance), avg(balance), max(opened) FROM acct WHERE id < %d "
                           "GROUP BY owner ORDER BY 2 DESC LIMIT 5" % R.randint(100, 5000), None)]),
        ('aggregate', 2, [("SELECT region, active, count(*), string_agg(DISTINCT owner, ',' ORDER BY owner) FILTER (WHERE id < 50) "
                           "FROM acct GROUP BY ROLLUP (region, active)", None)]),
        ('aggregate', 1, [("SELECT min(balance), bool_and(active), array_agg(id ORDER BY id DESC), count(DISTINCT region) "
                           "FROM acct WHERE id BETWEEN %d AND %d" % (a, a + 40), None)]),
        ('join', 4, [("SELECT a.id, o.sku, o.qty, i.title FROM acct a JOIN orders o ON o.acct = a.id "
                      "JOIN item i ON i.sku = o.sku WHERE a.id = %d" % a, None)]),
        ('join', 2, [("SELECT a.region, count(o.id) FROM acct a LEFT JOIN orders o ON o.acct = a.id WHERE a.id < %d "
                      "GROUP BY a.region" % R.randint(200, 3000), None)]),
        ('join', 1, [("SELECT i.sku FROM item i WHERE EXISTS (SELECT 1 FROM orders o WHERE o.sku = i.sku) AND i.price < %d "
                      "LIMIT 10" % R.randint(10, 400), None)]),
        ('subquery', 2, [("SELECT id, balance FROM acct WHERE balance > (SELECT avg(balance) FROM acct WHERE region = '%s') "
                          "AND id < 2000 LIMIT 10" % reg, None)]),
        ('window', 2, [("WITH t AS (SELECT owner, balance, row_number() OVER (PARTITION BY owner ORDER BY balance DESC) r, "
                        "sum(balance) OVER (ORDER BY id ROWS BETWEEN 3 PRECEDING AND CURRENT ROW) s FROM acct WHERE id < %d) "
                        "SELECT owner, balance, s FROM t WHERE r = 1 LIMIT 10" % R.randint(200, 2000), None)]),
        ('set ops', 1, [("SELECT owner FROM acct WHERE id < 50 UNION SELECT title FROM item WHERE price < 3 "
                         "EXCEPT SELECT 'user1' ORDER BY 1 LIMIT 20", None)]),
        ('expressions', 3, [("SELECT meta->>'s', meta->'n'->1, tags[1], upper(owner) || '-' || lpad(id::text, 8, '0'), "
                             "CASE WHEN balance > 500 THEN 'hi' ELSE 'lo' END, date_trunc('day', opened), "
                             "extract(dow FROM opened), round(balance * 1.07, 2), coalesce(region, '??'), "
                             "regexp_replace(owner, '[0-9]+', '#'), to_char(opened, 'YYYY-MM-DD') "
                             "FROM acct WHERE id BETWEEN %d AND %d" % (a, a + R.randint(0, 50)), None)]),
        ('view', 2, [("SELECT count(*) FROM rich WHERE owner LIKE 'user1%'", None)]),
        ('view', 1, [("SELECT * FROM per_region ORDER BY s DESC", None)]),
        ('function', 3, [("SELECT fee(balance), total(id), safe_div(id, id %% 3) FROM acct WHERE id = %d" % a, None)]),
        ('function', 1, [("SELECT * FROM top_of('%s', %d)" % (reg, R.randint(1, 20)), None)]),
        ('update', 6, [("BEGIN", None), ("UPDATE acct SET balance = balance + $1 WHERE id = $2", [b'%d.25' % R.randint(-50, 50), str(a).encode()]),
                       ("INSERT INTO orders (acct, sku, qty) VALUES ($1, $2, $3) RETURNING id",
                        [str(a).encode(), b'sku%d' % R.randint(1, 5000), str(R.randint(1, 9)).encode()]),
                       ("COMMIT" if R.random() < 0.97 else "ROLLBACK", None)]),
        ('update', 2, [("UPDATE item SET stock = stock - 1 WHERE sku = 'sku%d' AND stock > 0" % R.randint(1, 5000), None)]),
        ('upsert', 2, [("INSERT INTO item (sku, title, price, stock) VALUES ('sku%d', 'up', %d, 1) ON CONFLICT (sku) "
                        "DO UPDATE SET stock = item.stock + 1, price = EXCLUDED.price" % (R.randint(1, 6000), R.randint(1, 500)), None)]),
        ('delete', 1, [("DELETE FROM orders WHERE id IN (SELECT id FROM orders WHERE acct = %d LIMIT 3)" % a, None)]),
        ('insert', 2, [("INSERT INTO room VALUES (%d, tstzrange(now(), now() + interval '1 hour'), point(%d, %d))"
                        % (R.randrange(50), R.randrange(100), R.randrange(80)), None)]),
        ('exclude insert', 2, [("INSERT INTO slot VALUES (%d, tstzrange('2025-01-01'::timestamptz + %d * interval '1 minute', "
                                "'2025-01-01'::timestamptz + %d * interval '1 minute'))%s"
                                % (R.randrange(200), m, m + R.randint(5, 90), R.choice(('', ' ON CONFLICT DO NOTHING'))), None)
                               for m in [R.randrange(500000)]]),
        ('range agg', 0.5, [("SELECT range_agg(during) FROM room WHERE id = %d" % R.randrange(50), None)]),
        ('lua function', 1, [("SELECT count(*) FROM orders WHERE acct = %d AND near(qty, %d)" % (a, R.randint(1, 9)), None)]),
        ('pl block', 1, [("DO $$ DECLARE s bigint := 0; r record; BEGIN FOR i IN 1..%d LOOP s := s + i %% 7; END LOOP; "
                          "FOR r IN SELECT id, balance FROM acct WHERE id < 20 LOOP s := s + r.id; END LOOP; "
                          "IF s < 0 THEN RAISE NOTICE 'neg %%', s; END IF; END $$" % R.randint(10, 3000), None)]),
        ('pl block', 1, [("DO $$ DECLARE n int := 0; t text := ''; BEGIN WHILE n < %d LOOP n := n + 1; "
                          "CONTINUE WHEN n %% 3 = 0; t := t || n::text; EXIT WHEN length(t) > 200; END LOOP; "
                          "PERFORM count(*) FROM acct WHERE id < n; END $$" % R.randint(5, 400), None)]),
        ('procedure', 0.3, [("CALL restock(%d)" % R.randint(1, 5), None)]),
        ('ddl', 0.5, [("CREATE TEMP TABLE IF NOT EXISTS scratch (a int, b text)", None),
                      ("INSERT INTO scratch SELECT g, 'x' || g FROM generate_series(1, %d) g" % R.randint(1, 500), None),
                      ("CREATE INDEX IF NOT EXISTS scratch_a ON scratch (a)", None),
                      ("ALTER TABLE scratch ADD COLUMN IF NOT EXISTS c int DEFAULT 7", None),
                      ("SELECT count(*), sum(c) FROM scratch WHERE a < 100", None), ("DROP TABLE scratch", None)]),
        ('ddl', 0.1, [("REFRESH MATERIALIZED VIEW per_region", None)]),
        ('maintenance', 0.1, [("VACUUM ANALYZE orders", None)]),
        ('session', 0.5, [("SET work_mem = '%dMB'" % R.randint(4, 64), None), ("SHOW work_mem", None), ("RESET work_mem", None)]),
        ('explain', 0.3, [("EXPLAIN SELECT * FROM acct WHERE id = %d" % a, None)]),
        ('errors', 0.3, [(R.choice(("INSERT INTO acct (id, owner) VALUES (%d, 'dup')" % a, "SELECT 1 / (id - id) FROM acct WHERE id = %d" % a,
                                    "SELECT * FROM no_such_table", "SELEC 1")), None)]),
    ]


def train_sql():
    users = os.path.join(T, 'sqlusers')
    subprocess.run([BIN, 'stream', 'passwd', users, 'train'], input='trainpw\n', text=True, capture_output=True, check=True)
    with open(users) as f:
        lines = [ln.rstrip('\n') + (' admin' if ln.startswith('train:') else '') for ln in f]
    with open(users, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    os.chmod(users, 0o600)
    os.makedirs(os.path.join(T, 'sql'), exist_ok=True)
    create('sql', 'db', PB + 400, '--users', users, '--dir', os.path.join(T, 'sql'), '--shards', '2')
    for _ in range(100):
        c = pg.Raw(PB + 400, 'train', 'trainpw', 'postgres')
        if c.refused is None:
            break
        time.sleep(0.2)
    for q in SQL_SETUP:
        _, err = c.query(q)
        saw('sql setup', err or 'ok')
        if err:
            failed.append(f'sql setup {err}: {q[:70]}')
    # COPY, as a load does it.
    err = c.copy_in("COPY orders (acct, sku, qty) FROM STDIN",
                    [''.join('%d\tsku%d\t%d\n' % (R.randint(1, 30000), R.randint(1, 5000), R.randint(1, 9)) for _ in range(2000)).encode()
                     for _ in range(5)])
    saw('sql copy', err or 'ok')
    c.close()

    def fn(i, end):
        c = pg.Raw(PB + 400, 'train', 'trainpw', 'postgres')
        while time.time() < end:
            mix = sql_mix()
            fam, _, stmts = R.choices(mix, [w for _, w, _ in mix])[0]
            for q, params in stmts:
                _, err = c.query(q) if params is None else c.extended(q, params, binary_results=R.random() < 0.3)
                saw('sql ' + fam, err or 'ok')
        c.close()
    for_a_while(fn, 8, SECS * 2)


# ── stream: the Kafka protocol, batches of mixed sizes in and out ───────────────────────────────────────────────────
def train_stream():
    os.makedirs(os.path.join(T, 'stream'), exist_ok=True)
    create('stream', 'st', PB + 500, '--anonymous', '--dir', os.path.join(T, 'stream'), '--shards', '2')
    c = kf.Conn(PB + 500)
    kf.api_versions(c)
    kf.create_topics(c, 'events', partitions=3)
    # Small segments, so the training rolls them and retention drops the old ones.
    kf.create_topics(c, 'logs', partitions=3, configs=(('segment.bytes', '1048576'), ('retention.bytes', '4194304')))
    c.close()

    def fn(i, end):
        c = kf.Conn(PB + 500)
        kf.metadata(c, ['events', 'logs'])
        offs = {}
        while time.time() < end:
            t, p = R.choice(('events', 'logs')), R.randrange(3)
            x = R.random()
            if x < 0.55 or i < 3:
                n = R.choice((1, 1, 5, 20, 100))
                # A batch under the 1 MB a broker takes by default.
                recs = [(b'k%d' % R.randrange(1000) if R.random() < 0.7 else None, blob(min(size(), 900000 // n)),
                         [(b'h', b'v')] if R.random() < 0.2 else []) for _ in range(n)]
                kf.produce(c, t, p, kf.batch(recs), acks=R.choice((1, -1)))
                saw('stream produce', 'ok')
            elif x < 0.85:
                o = offs.get((t, p), 0)
                r = kf.fetch(c, t, p, o, max_bytes=R.choice((4096, 65536, 1 << 20)), max_wait=R.choice((0, 0, 50)))
                offs[(t, p)] = o + R.randint(1, 50)
                if r is None:
                    offs[(t, p)] = 0
                saw('stream fetch', 'ok')
            elif x < 0.93:
                kf.offset_commit(c, 'trainers', -1, '', t, p, offs.get((t, p), 0))
                kf.offset_fetch(c, 'trainers', t, p)
                saw('stream offsets', 'ok')
            elif x < 0.98:
                kf.list_offsets(c, t, p, R.choice((-1, -2)))
                saw('stream list offsets', 'ok')
            else:
                kf.metadata(c, None)
                saw('stream metadata', 'ok')
        c.close()
    for_a_while(fn, 6)


# ── storage: S3 without signing -- objects from bytes to megabytes, multipart, listings, versions, copies ────────────
def s3(c, method, path, body=None, headers=None, fam='object'):
    c.request(method, path, body, headers or {})
    r = c.getresponse()
    data = r.read()
    saw('storage ' + fam, r.status)
    return r.status, data


def train_storage():
    os.makedirs(os.path.join(T, 'objects'), exist_ok=True)
    create('storage', 'obj', PB + 600, '--dir', os.path.join(T, 'objects'), '--anonymous', '--shards', '2')
    c = http.client.HTTPConnection('127.0.0.1', PB + 600, timeout=30)
    for b in ('media', 'backup', 'kept'):
        s3(c, 'PUT', '/' + b, fam='bucket')
    s3(c, 'PUT', '/kept?versioning', b'<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>', fam='bucket')
    # The objects a reader finds, written first.
    for b in ('media', 'backup', 'kept'):
        for n in range(0, 300, 2):
            s3(c, 'PUT', '/%s/dir%d/obj%d' % (b, n % 5, n // 5), blob(R.randint(10, 5000)), fam='seed')
    c.close()

    def multipart(c, b, key):
        st, data = s3(c, 'POST', '/%s/%s?uploads' % (b, key), fam='multipart')
        m = re.search(rb'<UploadId>([^<]+)</UploadId>', data)
        if not m:
            return
        up = m.group(1).decode()
        etags = []
        for n in range(1, R.randint(2, 4)):
            c.request('PUT', '/%s/%s?partNumber=%d&uploadId=%s' % (b, key, n, up), blob(5 * 1024 * 1024 if R.random() < 0.3 else 5 << 20))
            r = c.getresponse()
            r.read()
            saw('storage multipart', r.status)
            etags.append(r.getheader('ETag'))
        if R.random() < 0.1:
            s3(c, 'DELETE', '/%s/%s?uploadId=%s' % (b, key, up), fam='multipart')
            return
        xml = '<CompleteMultipartUpload>%s</CompleteMultipartUpload>' % ''.join(
            '<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>' % (n + 1, e) for n, e in enumerate(etags))
        s3(c, 'POST', '/%s/%s?uploadId=%s' % (b, key, up), xml.encode(), fam='multipart')

    def fn(i, end):
        c = http.client.HTTPConnection('127.0.0.1', PB + 600, timeout=60)
        while time.time() < end:
            b = R.choice(('media', 'backup', 'kept'))
            key = 'dir%d/obj%d' % (R.randrange(5), R.randrange(60))
            x = R.random()
            if x < 0.30:
                s3(c, 'PUT', '/%s/%s' % (b, key), blob(size() * R.choice((1, 1, 4))),
                   {'Content-Type': R.choice(('application/octet-stream', 'image/png', 'text/plain')),
                    **({'x-amz-meta-owner': 'train'} if R.random() < 0.2 else {})})
            elif x < 0.60:
                s3(c, 'GET', '/%s/%s' % (b, key), headers={'Range': 'bytes=0-%d' % R.randint(0, 9999)} if R.random() < 0.15 else {})
            elif x < 0.66:
                s3(c, 'HEAD', '/%s/%s' % (b, key))
            elif x < 0.76:
                q = R.choice(('list-type=2&prefix=dir%d/&max-keys=%d' % (R.randrange(5), R.randint(5, 200)),
                              'list-type=2&delimiter=/', 'list-type=2&start-after=dir2/obj1&max-keys=50', 'prefix=dir1/&marker=dir1/obj2'))
                s3(c, 'GET', '/%s?%s' % (b, q), fam='list')
            elif x < 0.79:
                s3(c, 'GET', '/kept?versions&prefix=dir%d/' % R.randrange(5), fam='versions')
            elif x < 0.82:
                s3(c, 'PUT', '/%s/copy%d' % (b, R.randrange(100)), headers={'x-amz-copy-source': '/%s/%s' % (b, key)}, fam='copy')
            elif x < 0.84:
                s3(c, 'PUT', '/%s/%s?tagging' % (b, key),
                   b'<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>', fam='tagging')
            elif x < 0.85 and i < 2:
                multipart(c, b, 'big/%d' % R.randrange(20))
            elif x < 0.87:
                s3(c, 'POST', '/%s?delete' % b, ('<Delete>%s</Delete>' % ''.join(
                    '<Object><Key>dir%d/obj%d</Key></Object>' % (R.randrange(5), R.randrange(400)) for _ in range(5))).encode(),
                   fam='delete')
            elif x < 0.995:
                s3(c, 'DELETE', '/%s/%s' % (b, key), fam='delete')
            else:
                s3(c, 'GET', '/nosuchbucket/x', fam='errors')
        c.close()
    for_a_while(fn, 6)


# ── web: a site of pages and assets ──────────────────────────────────────────────────────────────────────────────────
def train_web(files):
    create('web', 'site', PB + 700, '--root', os.path.join(T, 'www'))
    for_a_while(lambda i, e: http_session(PB + 700, files, e, keep=i != 2), 4)


# ── search: an index written in batches, then queried with filters and sorting ──────────────────────────────────────
def train_search():
    with open(os.path.join(T, 'skeys'), 'w') as f:
        f.write('admin trainingSearchKey0123 admin\n')
    os.chmod(os.path.join(T, 'skeys'), 0o600)
    os.makedirs(os.path.join(T, 'search'), exist_ok=True)
    create('search', 'se', PB + 800, '--keys', os.path.join(T, 'skeys'), '--dir', os.path.join(T, 'search'), '--shards', '2')
    H = {'Authorization': 'Bearer trainingSearchKey0123', 'Content-Type': 'application/json'}
    words = ('socket runtime kernel cache proxy queue stream index search shard replica page block disk network packet '
             'latency throughput server client token session').split()
    c = http.client.HTTPConnection('127.0.0.1', PB + 800, timeout=30)
    c.request('PATCH', '/indexes/docs/settings', json.dumps({'filterableAttributes': ['kind', 'year'], 'sortableAttributes': ['year']}),
              headers=H)
    c.getresponse().read()
    for b in range(10):
        docs = [{'id': b * 500 + j, 'title': ' '.join(R.choice(words) for _ in range(R.randint(2, 6))),
                 'body': ' '.join(R.choice(words) for _ in range(R.randint(10, 200))), 'kind': R.choice(('a', 'b', 'c')),
                 'year': R.randint(1990, 2026)} for j in range(500)]
        c.request('POST', '/indexes/docs/documents', json.dumps(docs), headers=H)
        c.getresponse().read()
    c.close()
    time.sleep(1)

    def fn(i, end):
        c = http.client.HTTPConnection('127.0.0.1', PB + 800, timeout=30)
        while time.time() < end:
            q = {'q': ' '.join(R.choice(words) for _ in range(R.randint(1, 3))), 'limit': R.randint(1, 40)}
            if R.random() < 0.3:
                q['filter'] = 'kind = %s AND year > %d' % (R.choice('abc'), R.randint(1990, 2020))
            if R.random() < 0.2:
                q['sort'] = ['year:desc']
            if R.random() < 0.05:
                q['q'] = q['q'][:-1] + 'x'    # a typo
            c.request('POST', '/indexes/docs/search', json.dumps(q), headers=H)
            r = c.getresponse()
            r.read()
            saw('search', r.status)
        c.close()
    for_a_while(fn, 4)


# ── mail: SMTP in from strangers and by submission, IMAP and POP3 for its users (through an idp runtime) ──────────────
def train_mail():
    users = os.path.join(T, 'mailusers')
    with open(os.path.join(T, 'clients'), 'w') as f:
        f.write('spa - http://localhost:5173/cb\n')
    create('idp', 'auth', PB + 920, '--clients', os.path.join(T, 'clients'), '--issuer', 'http://127.0.0.1:%d' % (PB + 920))
    create('storage', 'mailst', PB + 940, '--dir', os.path.join(T, 'mailstore'), '--anonymous')
    for u in ('alice', 'bob'):
        cli('idp-user', 'auth', 'add', u, '--password', u + 'password1', '--email', u + '@example.test')
    with open(os.path.join(T, 'aliases'), 'w') as f:
        f.write('info@example.test alice@example.test\n')
    create('mail', 'm', PB + 900, '--mail-domain', 'example.test', '--idp', 'auth', '--storage', 'mailst/mail',
           '--aliases', os.path.join(T, 'aliases'), '--tls', '--cert', CERT, '--key', KEY, '--submission', str(PB + 950),
           '--imap', str(PB + 960), '--pop3', str(PB + 970), '--shards', '2')
    for p in (950, 960, 970):
        wait_port(PB + p)

    def message(frm, to):
        return ('From: %s\r\nTo: %s\r\nSubject: note %d\r\nDate: Thu, 11 Dec 2026 03:00:00 +0100\r\n'
                'Message-ID: <%d@client.test>\r\nContent-Type: text/plain\r\n\r\n%s\r\n') % (
            frm, to, R.randrange(999), R.randrange(10 ** 9), 'line of text\r\n' * R.randint(1, 400))

    def smtp(i, end):
        while time.time() < end:
            sub = i % 2 == 0
            s = smtplib.SMTP('127.0.0.1', PB + (950 if sub else 900), timeout=20)
            s.ehlo('client.test')
            s.starttls(context=TLS)
            s.ehlo('client.test')
            if sub:
                s.login('alice', 'alicepassword1')
            for _ in range(R.randint(1, 20)):
                to = R.choices(('alice@example.test', 'bob@example.test', 'info@example.test', 'nobody@example.test',
                                'carol@remote.test'), (30, 30, 10, 1, 5 if sub else 0))[0]
                frm = 'alice@example.test' if sub else 'dave@sender.test'
                try:
                    s.sendmail(frm, [to], message(frm, to))
                    saw('mail smtp', 'sent')
                except smtplib.SMTPException as e:
                    saw('mail smtp', type(e).__name__)
                    s.rset()
            s.quit()

    def imap(i, end):
        import imaplib
        # A mail client keeps its session: one sign-in, then a few hundred commands on the messages that are there.
        while time.time() < end:
            m = imaplib.IMAP4('127.0.0.1', PB + 960)
            m.starttls(TLS)
            m.login('bob' if i else 'alice', ('bob' if i else 'alice') + 'password1')
            try:
                m.create('Archive')
            except imaplib.IMAP4.error:
                pass
            n = int(m.select('INBOX')[1][0] or 0)
            for _ in range(R.randint(100, 400)):
                if time.time() >= end:
                    break
                x = R.random()
                one, few = str(R.randint(1, max(n, 1))), '1:%d' % R.randint(1, max(min(n, 20), 1))
                try:
                    if x < 0.15 or not n:
                        r = m.select('INBOX')
                        n = int(r[1][0] or 0)
                    elif x < 0.4:
                        r = m.fetch(few, '(FLAGS RFC822.SIZE ENVELOPE)')
                    elif x < 0.55:
                        r = m.fetch(one, '(BODY.PEEK[])')
                    elif x < 0.65:
                        r = m.search(None, R.choice(('ALL', 'UNSEEN', 'SUBJECT note', 'FROM alice')))
                    elif x < 0.75:
                        r = m.store(one, '+FLAGS', '(\\Seen)')
                    elif x < 0.82:
                        r = m.status('INBOX', '(MESSAGES UNSEEN UIDNEXT)')
                    elif x < 0.88:
                        r = m.list()
                    elif x < 0.93:
                        r = m.uid('FETCH', '1:*', '(UID FLAGS)')
                    elif x < 0.97:
                        r = m.copy(one, 'Archive')
                    elif x < 0.99 and n > 30:
                        m.store(one, '+FLAGS', '(\\Deleted)')
                        r = m.expunge()
                        n -= 1
                    else:
                        r = m.fetch(one, '(BODY.PEEK[TEXT]<0.512>)')
                    saw('mail imap', r[0])
                except imaplib.IMAP4.error:
                    saw('mail imap', 'NO')
            m.logout()

    def pop3(i, end):
        import poplib
        while time.time() < end:
            p = poplib.POP3('127.0.0.1', PB + 970, timeout=20)
            p.stls(TLS)
            p.user('bob')
            p.pass_('bobpassword1')
            n, _ = p.stat()
            saw('mail pop3', 'stat')
            p.list()
            for j in range(1, min(n, R.randint(5, 40)) + 1):
                try:
                    p.retr(j) if R.random() < 0.7 else p.top(j, 5)
                    saw('mail pop3', 'retr')
                except poplib.error_proto:
                    saw('mail pop3', 'ERR')
                if R.random() < 0.2:
                    p.dele(j)
            p.quit()

    for_a_while(smtp, 3, SECS / 2)
    # Read more than sent, as mail is: four IMAP clients beside one submitting and one fetching by POP3.
    for_a_while(lambda i, e: (smtp if i == 0 else pop3 if i == 1 else imap)(i % 2, e), 6, SECS)


# ── client: the client runtime's own connections, a Lua script driving each, to the echo server and the cache ────────
def train_client():
    with open(os.path.join(T, 'cl_echo.lua'), 'w') as f:
        f.write('local n = 0\nlocal function line() n = n + 1; return string.rep("e", 20 + n % 1400) .. "\\n" end\n'
                'function on_connect() self.send(line()) end\nfunction on_message(msg) self.send(line()) end\n')
    with open(os.path.join(T, 'cl_resp.lua'), 'w') as f:
        f.write('local D = 16\nlocal B = string.rep("*2\\r\\n$4\\r\\nINCR\\r\\n$6\\r\\nctr:cl\\r\\n", D)\nlocal got = {}\n'
                'function on_connect() self.send(B) end\nfunction on_read(v, id)\n  local n = got[id] or 0\n'
                '  for i in v:lines() do n = n + 1; if n == D then n = 0; self.send(B) end end\n  got[id] = n\nend\n')
    with open(os.path.join(T, 'cl_pump.lua'), 'w') as f:
        f.write('local L = string.rep("s", 4095) .. "\\n"\nlocal function pump()\n  local wm = self.watermark()\n'
                '  while self.pending() < wm do if not self.send(L) then return end end\nend\n'
                'function on_connect() pump() end\nfunction on_writable() pump() end\n')
    with open(os.path.join(T, 'cl_pump64.lua'), 'w') as f:
        f.write('local L = string.rep("t", 63) .. "\\n"\nlocal function pump()\n  local wm = self.watermark()\n'
                '  while self.pending() < wm do if not self.send(L) then return end end\nend\n'
                'function on_connect() pump() end\nfunction on_writable() pump() end\n')
    with open(os.path.join(T, 'cl_peer.lua'), 'w') as f:
        f.write('function on_client_message(id, msg) self.send(id, msg) return true end\n')
    # The part trains alone, so it starts its clients' peers: an echo server, the same over TLS, a cache, a TLS sink.
    create('server', 'clpeer', PB + 1111, '--lua', os.path.join(T, 'cl_peer.lua'))
    create('server', 'clpeers', PB + 1112, '--lua', os.path.join(T, 'cl_peer.lua'), '--tls', '--cert', CERT, '--key', KEY)
    create('cache', 'clcache', PB + 1113)
    create('server', 'clsink', PB + 1114, '--tls', '--cert', CERT, '--key', KEY)
    sink = socket.socket()
    sink.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sink.bind(('127.0.0.1', PB + 1110))
    sink.listen(64)

    def drain(end):
        sink.settimeout(0.5)
        conns = []
        while time.time() < end:
            try:
                c, _ = sink.accept()
                c.setblocking(False)
                conns.append(c)
            except socket.timeout:
                pass
            for c in conns:
                try:
                    while c.recv(1 << 20):
                        pass
                except (BlockingIOError, OSError):
                    pass
        for c in conns:
            c.close()
    end = time.time() + SECS
    th = threading.Thread(target=drain, args=(end,))
    th.start()
    cli('create', 'client', 'cle', '-t', f'127.0.0.1:{PB + 1111}', '--lua', os.path.join(T, 'cl_echo.lua'),
        '--connections', '8', '-s')
    cli('create', 'client', 'clr', '-t', f'127.0.0.1:{PB + 1113}', '--lua', os.path.join(T, 'cl_resp.lua'),
        '--connections', '8', '-s')
    cli('create', 'client', 'clp', '-t', f'127.0.0.1:{PB + 1110}', '--lua', os.path.join(T, 'cl_pump.lua'), '-s')
    # The same over TLS: lines back and forth, and small lines pumped out.
    cli('create', 'client', 'cls', '-t', f'127.0.0.1:{PB + 1112}', '--tls', '--ca', CERT, '--lua',
        os.path.join(T, 'cl_echo.lua'), '--connections', '4', '-s')
    cli('create', 'client', 'clt', '-t', f'127.0.0.1:{PB + 1114}', '--tls', '--ca', CERT, '--lua',
        os.path.join(T, 'cl_pump64.lua'), '-s')
    # One that finds no one listening, as a client runtime meets a peer that is down.
    cli('create', 'client', 'cld', '-t', '127.0.0.1:9', '-s')
    th.join()
    for n in ('cle', 'clr', 'clp', 'cls', 'clt', 'cld', 'clpeer', 'clpeers', 'clcache', 'clsink'):
        cli('stop', n)
    saw('client', 'ran')
    sink.close()


# ── dns: an authoritative zone over UDP and TCP, names that are and are not there, EDNS, several types ───────────────
def dns_query(name, qtype, qid, edns):
    q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    q += b''.join(bytes([len(p)]) + p for p in name.encode().split(b'.') if p) + b'\x00' + struct.pack('>HH', qtype, 1)
    if edns:
        q += b'\x00' + struct.pack('>HHIH', 41, 4096, 0, 0)
    return q


DNS_NAMES = 3000


def train_dns():
    zone = ['$ORIGIN example.test.', '$TTL 3600',
            '@ IN SOA ns1.example.test. hostmaster.example.test. 2026121101 7200 3600 1209600 3600',
            '@ IN NS ns1.example.test.', 'ns1 IN A 192.0.2.1', '@ IN A 192.0.2.10', '@ IN AAAA 2001:db8::10',
            '@ IN MX 10 mail.example.test.', 'mail IN A 192.0.2.25', '@ IN TXT "v=spf1 mx -all"',
            'www IN CNAME example.test.', '*.wild IN A 192.0.2.99', '_sip._tcp IN SRV 10 5 5060 mail.example.test.']
    zone += [f'h{i} IN A 10.0.{i >> 8 & 255}.{i & 255}' for i in range(DNS_NAMES)]
    zone += [f'h{i} IN AAAA 2001:db8::{i:x}' for i in range(0, DNS_NAMES, 3)]
    with open(os.path.join(T, 'example.test.zone'), 'w') as f:
        f.write('\n'.join(zone) + '\n')
    create_udp = PB + 1120
    cli('create', 'dns', 'ns', '-p', str(create_udp), '--bind', '127.0.0.1', '--zone', os.path.join(T, 'example.test.zone'),
        '--proxy', 'none', '--rrl', '0', '-s')
    time.sleep(0.5)
    kinds = [(1, 50), (28, 15), (15, 5), (16, 5), (5, 3), (6, 2), (33, 2), (2, 2), (255, 1)]

    def name():
        x = R.random()
        if x < 0.8:
            return f'h{R.randrange(DNS_NAMES)}.example.test'
        if x < 0.9:
            return R.choice(('example.test', 'www.example.test', 'mail.example.test', f'a{R.randrange(99)}.wild.example.test',
                             '_sip._tcp.example.test'))
        if x < 0.98:
            return f'x{R.randrange(10 ** 6)}.example.test'
        return f'h{R.randrange(9)}.other.test'

    def qtype():
        return R.choices([t for t, _ in kinds], [w for _, w in kinds])[0]

    def udp(i, end):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        qid = i << 12
        while time.time() < end:
            burst = R.choice((1, 1, 4, 16))
            for _ in range(burst):
                qid = (qid + 1) & 0xffff
                s.sendto(dns_query(name(), qtype(), qid, R.random() < 0.6), ('127.0.0.1', create_udp))
            for _ in range(burst):
                try:
                    d = s.recv(4096)
                    saw('dns udp', d[3] & 15 if len(d) > 3 else 'short')
                except socket.timeout:
                    saw('dns udp', 'timeout')
                    break
        s.close()

    def tcp(i, end):
        while time.time() < end:
            s = socket.create_connection(('127.0.0.1', create_udp), 5)
            f = s.makefile('rb')
            for _ in range(R.randint(1, 40)):
                q = dns_query(name(), qtype(), R.randrange(65536), True)
                s.sendall(struct.pack('>H', len(q)) + q)
                n = struct.unpack('>H', f.read(2))[0]
                d = f.read(n)
                saw('dns tcp', d[3] & 15 if len(d) > 3 else 'short')
            s.close()
    # Under load the answers come in batches: queries sent back to back, then the answers drained, as a load generator
    # with many outstanding does.
    def flood(i, end):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        qs = [dns_query(f'h{R.randrange(DNS_NAMES)}.example.test', 1 if R.random() < 0.9 else 28, (i << 14 | j) & 0xffff,
                        R.random() < 0.6) for j in range(256)]
        while time.time() < end:
            n = R.choice((32, 64, 128))
            at = R.randrange(256 - n)
            for q in qs[at:at + n]:
                s.sendto(q, ('127.0.0.1', create_udp))
            got = 0
            for _ in range(n):
                try:
                    s.recv(4096)
                    got += 1
                except socket.timeout:
                    saw('dns flood', 'timeout')
                    break
            saw('dns flood', 'whole' if got == n else 'short')
        s.close()
    for_a_while(lambda i, e: (udp if i < 3 else tcp if i < 4 else flood)(i, e), 6)
    # A malformed question now and then: the parser's refusals.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for j in range(50):
        s.sendto(os.urandom(R.randint(1, 40)), ('127.0.0.1', create_udp))
    s.close()


# ── idp: sign-in through the code flow (PKCE and a confidential client), token, refresh, userinfo, discovery, JWKS ──
def train_idp():
    import base64, hashlib, urllib.parse
    ip = PB + 1130
    with open(os.path.join(T, 'idp_clients'), 'w') as f:
        f.write('wiki wikisecret0123456789 http://127.0.0.1:9/cb\nspa - http://127.0.0.1:9/cb\n')
    create('idp', 'sso', ip, '--clients', os.path.join(T, 'idp_clients'), '--issuer', f'http://127.0.0.1:{ip}', '--shards', '2')
    for u in range(20):
        cli('idp-user', 'sso', 'add', f'user{u}', '--password', f'password-user{u}', '--email', f'user{u}@example.test')
    cb = 'http://127.0.0.1:9/cb'
    basic = {'Authorization': 'Basic ' + base64.b64encode(b'wiki:wikisecret0123456789').decode()}

    def call(c, method, path, form=None, headers=None):
        h = dict(headers or {})
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read()
        saw('idp ' + path.split('?')[0], r.status)
        return r.status, data, r

    cookies = {}

    def session(i, end):
        c = http.client.HTTPConnection('127.0.0.1', ip, timeout=20)
        while time.time() < end:
            u = R.randrange(5) + 5 * i
            pkce = R.random() < 0.5
            verifier = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b'=').decode()
            q = dict(client_id='spa' if pkce else 'wiki', redirect_uri=cb, response_type='code', scope='openid profile email',
                     state=str(R.randrange(10 ** 9)), nonce=str(R.randrange(10 ** 9)))
            if pkce:
                q.update(code_challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode(),
                         code_challenge_method='S256')
            if u in cookies and R.random() < 0.97:
                st, _, r = call(c, 'GET', '/authorize?' + urllib.parse.urlencode(q), headers={'Cookie': cookies[u]})
            else:
                call(c, 'GET', '/authorize?' + urllib.parse.urlencode(q))
                pw = f'password-user{u}' if R.random() < 0.9 or u not in cookies else 'wrong-password'
                st, _, r = call(c, 'POST', '/authorize', dict(q, username=f'user{u}', password=pw))
                if st == 302:
                    cookies[u] = (r.getheader('Set-Cookie') or '').split(';')[0]
            loc = r.getheader('Location') or ''
            code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(loc).query)).get('code')
            if not code:
                continue
            f = dict(grant_type='authorization_code', code=code, redirect_uri=cb)
            if pkce:
                f.update(client_id='spa', code_verifier=verifier)
            st, body, _ = call(c, 'POST', '/token', f, None if pkce else basic)
            if st != 200:
                continue
            tok = json.loads(body)
            for _ in range(R.randint(1, 6)):
                x = R.random()
                if x < 0.5:
                    call(c, 'GET', '/userinfo', headers={'Authorization': 'Bearer ' + tok.get('access_token', '')})
                elif x < 0.75 and tok.get('refresh_token'):
                    f = dict(grant_type='refresh_token', refresh_token=tok['refresh_token'])
                    if pkce:
                        f['client_id'] = 'spa'
                    st, body, _ = call(c, 'POST', '/token', f, None if pkce else basic)
                    if st == 200:
                        tok = json.loads(body)
                elif x < 0.9:
                    call(c, 'GET', '/jwks')
                else:
                    call(c, 'GET', '/.well-known/openid-configuration')
        c.close()
    for_a_while(session, 4)


# ── mcp: JSON-RPC over HTTP, the session's opening, tools, resources and prompts, and a refusal now and then ─────────
def train_mcp():
    mp = PB + 1140
    with open(os.path.join(T, 'mcp.lua'), 'w') as f:
        f.write('local big = string.rep("x", 16384)\n'
                'mcp.tool{ name = "add", description = "The sum of two integers.", read_only = true,\n'
                '  input = { type = "object", properties = { a = { type = "integer" }, b = { type = "integer" } }, required = { "a", "b" } },\n'
                '  output = { type = "object", properties = { result = { type = "integer" } }, required = { "result" } },\n'
                '  handler = function(args) return { structured = { result = args.a + args.b } } end }\n'
                'mcp.tool{ name = "text16k", description = "16 KiB of text.", read_only = true, input = \'{"type":"object","properties":{}}\',\n'
                '  handler = function() return big end }\n'
                'mcp.tool{ name = "fail", description = "Always fails.", input = \'{"type":"object","properties":{}}\',\n'
                '  handler = function() error("no") end }\n'
                'mcp.resource{ uri = "train://info", name = "info", mime = "text/plain", read = function() return "info " .. os.time() end }\n'
                'mcp.prompt{ name = "summarize", arguments = { { name = "topic", required = true } },\n'
                '  get = function(args) return "Summarize " .. args.topic .. "." end }\n')
    create('mcp', 'tools', mp, '--anonymous', '--lua', os.path.join(T, 'mcp.lua'))
    hdr = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
    calls = [
        (30, lambda n: {'method': 'tools/call', 'params': {'name': 'add', 'arguments': {'a': n, 'b': n * 3}}}),
        (10, lambda n: {'method': 'tools/call', 'params': {'name': 'text16k', 'arguments': {}}}),
        (10, lambda n: {'method': 'tools/list'}),
        (10, lambda n: {'method': 'resources/list'}),
        (10, lambda n: {'method': 'resources/read', 'params': {'uri': 'train://info'}}),
        (5, lambda n: {'method': 'prompts/list'}),
        (5, lambda n: {'method': 'prompts/get', 'params': {'name': 'summarize', 'arguments': {'topic': 't%d' % n}}}),
        (5, lambda n: {'method': 'ping'}),
        (2, lambda n: {'method': 'tools/call', 'params': {'name': 'add', 'arguments': {'a': 'x'}}}),
        (2, lambda n: {'method': 'tools/call', 'params': {'name': 'fail', 'arguments': {}}}),
        (1, lambda n: {'method': 'no/such'}),
    ]

    def rpc(c, body):
        c.request('POST', '/mcp', body, hdr)
        r = c.getresponse()
        r.read()
        saw('mcp', r.status)

    def client(i, end):
        c = http.client.HTTPConnection('127.0.0.1', mp, timeout=20)
        n = 0
        while time.time() < end:
            rpc(c, json.dumps({'jsonrpc': '2.0', 'id': 0, 'method': 'initialize', 'params': {
                'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'train', 'version': '1'}}}))
            rpc(c, json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}))
            for _ in range(R.randint(1, 30)):
                n += 1
                m = R.choices([f for _, f in calls], [w for w, _ in calls])[0](n)
                rpc(c, json.dumps(dict(m, jsonrpc='2.0', id=n)))
            if R.random() < 0.05:
                rpc(c, b'{"jsonrpc":"2.0",')
                c.close()
                c = http.client.HTTPConnection('127.0.0.1', mp, timeout=20)
        c.close()
    for_a_while(client, 4)


# ── metrics: targets scraped each second, the PromQL API over them, and the resolver's query log through LogQL ──────
def train_metrics():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import urllib.parse
    ep, mp = PB + 1150, PB + 1160

    class Exporter(BaseHTTPRequestHandler):
        def do_GET(self):
            i = int(self.path.rsplit('/', 1)[1])
            t = int(time.time())
            lines = ['# HELP train_requests_total Requests.', '# TYPE train_requests_total counter']
            for j in range(40):
                lines.append(f'train_requests_total{{path="/p{j}",code="{200 if j % 5 else 500}"}} {t * (j % 7 + 1) + i}')
            lines += ['# TYPE train_latency_seconds histogram']
            for le in ('0.01', '0.1', '1', '+Inf'):
                lines.append(f'train_latency_seconds_bucket{{le="{le}"}} {t % 1000 + len(le)}')
            lines += [f'train_latency_seconds_sum {t % 97}.5', f'train_latency_seconds_count {t % 1000 + 4}',
                      f'train_up{{target="{i}"}} 1']
            b = ('\n'.join(lines) + '\n').encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; version=0.0.4')
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(('127.0.0.1', ep), Exporter)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with open(os.path.join(T, 'targets'), 'w') as f:
        f.write(''.join(f't{i} http://127.0.0.1:{ep}/m/{i}\n' for i in range(30)))
    with open(os.path.join(T, 'mkeys'), 'w') as f:
        f.write('train trainsecret0123456789\n')
    create('metrics', 'mx', mp, '--scrape', os.path.join(T, 'targets'), '--every', '1s', '--logs', '--keys',
           os.path.join(T, 'mkeys'))
    auth = {'Authorization': 'Bearer trainsecret0123456789'}
    queries = ['train_up', 'sum(rate(train_requests_total[30s]))', 'sum by (code) (rate(train_requests_total[1m]))',
               'histogram_quantile(0.9, sum by (le) (rate(train_latency_seconds_bucket[1m])))',
               'topk(3, train_requests_total)', 'count({__name__=~"train_.*"})', 'up', 'nosuch_metric', 'sum(']
    logq = ['{job="socketley-dns"}', '{job="socketley-dns"} |= "example"', 'sum(count_over_time({job="socketley-dns"}[1m]))']

    def reader(i, end):
        c = http.client.HTTPConnection('127.0.0.1', mp, timeout=20)
        while time.time() < end:
            now = time.time()
            x = R.random()
            if x < 0.4:
                p = '/api/v1/query?' + urllib.parse.urlencode({'query': R.choice(queries)})
            elif x < 0.7:
                p = '/api/v1/query_range?' + urllib.parse.urlencode({'query': R.choice(queries), 'start': now - 60,
                                                                      'end': now, 'step': R.choice((1, 5, 15))})
            elif x < 0.8:
                p = R.choice(('/api/v1/labels', '/api/v1/label/__name__/values', '/api/v1/series?match[]=train_up',
                              '/metrics'))
            else:
                p = '/loki/api/v1/' + R.choice(('query', 'query_range')) + '?' + urllib.parse.urlencode(
                    {'query': R.choice(logq), 'start': int((now - 60) * 1e9), 'end': int(now * 1e9)})
            c.request('GET', p, headers=auth if R.random() < 0.97 else {})
            r = c.getresponse()
            r.read()
            saw('metrics ' + p.split('?')[0], r.status)
            time.sleep(0.01)
        c.close()
    time.sleep(2)
    for_a_while(reader, 3)
    srv.shutdown()


# ── tunnel: an edge and an agent signed in through the idp, TCP services offered through it, echo and bulk ───────────
def train_tunnel():
    import socketserver
    te, tt, tb, es = PB + 1170, PB + 1171, PB + 1172, PB + 1173

    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            while True:
                d = self.request.recv(65536)
                if not d:
                    return
                self.request.sendall(d)

    class Srv(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True
    srv = Srv(('127.0.0.1', es), Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with open(os.path.join(T, 'tun_clients'), 'w') as f:
        f.write('socketley - device ssh\n')
    ip = PB + 1174
    create('idp', 'tauth', ip, '--clients', os.path.join(T, 'tun_clients'), '--issuer', f'http://127.0.0.1:{ip}')
    create('tunnel', 'edge', te, '--mode', 'edge', '--idp', 'tauth')
    inv = cli('tunnel', 'edge', 'invite', 'tagent', '--tcp', f'echo:{tt},bulk:{tb}').strip().splitlines()[-1]
    cli('create', 'tunnel', 'tagent', '--mode', 'agent', '--to', f'http://127.0.0.1:{te}', '--join', inv,
        '--offer', f'echo=127.0.0.1:{es},bulk=127.0.0.1:{es}', '-s')
    wait_port(tt)
    wait_port(tb)

    def echo(i, end):
        while time.time() < end:
            s = socket.create_connection(('127.0.0.1', tt if i % 2 else tb), 10)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for _ in range(R.randint(1, 200)):
                m = blob(size() if i % 2 else R.randint(65536, 1 << 20))
                s.sendall(m)
                got = 0
                while got < len(m):
                    d = s.recv(1 << 20)
                    if not d:
                        break
                    got += len(d)
            saw('tunnel', 'echoed')
            s.close()
    for_a_while(echo, 4)
    srv.shutdown()


# ── sync: a directory carried to a storage and one carried back, files written, changed and removed meanwhile ────────
def train_sync():
    import hashlib, hmac
    sp = PB + 1180
    ak, sk = 'AKIATRAINSYNC0000000', 'trainsyncsecret0123456789trainsy'
    os.makedirs(os.path.join(T, 'syncstore'), exist_ok=True)
    create('storage', 'box', sp, '--dir', os.path.join(T, 'syncstore'), '--access-key', ak, '--secret-key', sk)

    def put_bucket(b):
        amz = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
        day = amz[:8]
        ph = hashlib.sha256(b'').hexdigest()
        host = f'127.0.0.1:{sp}'
        can = f'PUT\n/{b}\n\nhost:{host}\nx-amz-content-sha256:{ph}\nx-amz-date:{amz}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}'
        scope = f'{day}/us-east-1/s3/aws4_request'
        sts = f'AWS4-HMAC-SHA256\n{amz}\n{scope}\n' + hashlib.sha256(can.encode()).hexdigest()
        key = ('AWS4' + sk).encode()
        for m in (day, 'us-east-1', 's3', 'aws4_request'):
            key = hmac.new(key, m.encode(), hashlib.sha256).digest()
        sig = hmac.new(key, sts.encode(), hashlib.sha256).hexdigest()
        c = http.client.HTTPConnection('127.0.0.1', sp, timeout=20)
        c.request('PUT', f'/{b}', None, {'Host': host, 'x-amz-content-sha256': ph, 'x-amz-date': amz,
                  'Authorization': f'AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}'})
        r = c.getresponse()
        r.read()
        saw('sync bucket', r.status)
        c.close()
    put_bucket('docs')
    with open(os.path.join(T, 'synccreds'), 'w') as f:
        f.write(f'access_key = {ak}\nsecret_key = {sk}\n')
    os.chmod(os.path.join(T, 'synccreds'), 0o600)
    src, back = os.path.join(T, 'syncsrc'), os.path.join(T, 'syncback')
    for d in (src, back):
        os.makedirs(d, exist_ok=True)

    def write_some(n):
        for _ in range(n):
            sub = os.path.join(src, 'd%d' % R.randrange(8))
            os.makedirs(sub, exist_ok=True)
            p = os.path.join(sub, 'f%d.%s' % (R.randrange(300), R.choice(('txt', 'jpg', 'bin', 'tmp'))))
            x = R.random()
            if x < 0.8:
                with open(p, 'wb') as f:
                    f.write(blob(min(size(), 200000)))
            elif os.path.exists(p):
                os.remove(p)
    write_some(300)
    cli('create', 'sync', 'up', '--dir', src, '--storage', 'box/docs', '--credentials', os.path.join(T, 'synccreds'),
        '--mode', 'out', '--every', '2s', '-s')
    cli('create', 'sync', 'down', '--dir', back, '--storage', 'box/docs', '--credentials', os.path.join(T, 'synccreds'),
        '--mode', 'in', '--every', '2s', '-s')
    end = time.time() + SECS
    while time.time() < end:
        write_some(R.randint(5, 40))
        time.sleep(0.3)
    time.sleep(2)
    saw('sync', 'ran')


# ── NaCl's crypto_box in python alone (X25519, HSalsa20, XSalsa20-Poly1305), for a DERP client's hello ─────────────
P25519 = 2 ** 255 - 19


def x25519(k, u):
    """RFC 7748's scalar multiplication on Curve25519, 32 bytes in and out."""
    k = bytearray(k)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    n, x1 = int.from_bytes(k, 'little'), int.from_bytes(u, 'little') & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        b = (n >> t) & 1
        swap ^= b
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = b
        a, aa = x2 + z2, (x2 + z2) ** 2
        bb_, bb = x2 - z2, (x2 - z2) ** 2
        e, c, d = aa - bb, x3 + z3, x3 - z3
        da, cb = d * a, c * bb_
        x3, z3 = (da + cb) ** 2 % P25519, x1 * (da - cb) ** 2 % P25519
        x2, z2 = aa * bb % P25519, e * (aa + 121665 * e) % P25519
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, 'little')


def poly1305(key, msg):
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s, acc, p = int.from_bytes(key[16:], 'little'), 0, (1 << 130) - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b'\x01', 'little')) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')


def _salsa20(words, add):
    x = list(words)

    def qr(a, b, c, d):
        for dst, p, q, r in ((b, a, d, 7), (c, b, a, 9), (d, c, b, 13), (a, d, c, 18)):
            v = (x[p] + x[q]) & 0xffffffff
            x[dst] ^= ((v << r) & 0xffffffff) | (v >> (32 - r))
    for _ in range(10):
        qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)  # noqa: E702
        qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)  # noqa: E702
    return [(a + b) & 0xffffffff for a, b in zip(x, words)] if add else x


def _salsa_words(key, mid):
    k, m, c = struct.unpack('<8I', key), struct.unpack('<4I', mid), struct.unpack('<4I', b'expand 32-byte k')
    return [c[0], k[0], k[1], k[2], k[3], c[1], m[0], m[1], m[2], m[3], c[2], k[4], k[5], k[6], k[7], c[3]]


def _hsalsa20(key, nonce16):
    x = _salsa20(_salsa_words(key, nonce16), False)
    return struct.pack('<8I', x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9])


def nacl_box(private, their_public, nonce24, plain):
    shared = _hsalsa20(x25519(private, their_public), bytes(16))
    sub = _hsalsa20(shared, nonce24[:16])
    stream = b''
    for block in range((32 + len(plain) + 63) // 64):
        stream += struct.pack('<16I', *_salsa20(_salsa_words(sub, nonce24[16:] + struct.pack('<Q', block)), True))
    sealed = bytes(a ^ b for a, b in zip(plain, stream[32:]))
    return poly1305(stream[:32], sealed) + sealed


class Derp:
    """A DERP client of version 2 over TLS: the server's key, this client's hello in a box, then packets."""

    def __init__(self, port):
        self.priv = os.urandom(32)
        self.pub = x25519(self.priv, (9).to_bytes(32, 'little'))
        raw = socket.create_connection(('127.0.0.1', port), 10)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.s = TLS.wrap_socket(raw, server_hostname='localhost')
        self.s.sendall(b'GET /derp HTTP/1.1\r\nHost: relay\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n')
        self.f = self.s.makefile('rb')
        while self.f.readline() not in (b'\r\n', b''):
            pass
        t, p = self.frame()
        if t != 1 or not p.startswith(b'DERP\xf0\x9f\x94\x91'):
            raise RuntimeError('derp: no server key')
        nonce = os.urandom(24)
        box = nacl_box(self.priv, p[8:40], nonce, b'{"version":2,"CanAckPings":true}')
        self.send(2, self.pub + nonce + box)

    def send(self, t, payload):
        self.s.sendall(struct.pack('>BI', t, len(payload)) + payload)

    def frame(self):
        h = self.f.read(5)
        if len(h) < 5:
            raise RuntimeError('derp: closed')
        t, n = struct.unpack('>BI', h)
        return t, self.f.read(n)


def train_mesh_relay(rp):
    def pair(i, end):
        a, b = Derp(rp), Derp(rp)
        for c in (a, b):
            c.s.settimeout(2)
        while time.time() < end:
            depth = R.choice((1, 4, 16))
            for _ in range(depth):
                a.send(4, b.pub + blob(R.choice((64, 200, 1280, R.randint(1, 1400)))))
            if R.random() < 0.05:
                a.send(0x12, os.urandom(8))
            if R.random() < 0.02:
                a.send(4, os.urandom(32) + blob(64))
            got = 0
            while got < depth:
                t, p = b.frame()
                saw('mesh derp', t)
                got += t == 5
            a, b = b, a
        for c in (a, b):
            c.s.close()
    for_a_while(pair, 4)

# ── mesh: a control server, its keys, a relay joined to it, and DERP clients in pairs through the relay ──────────────────────────────
def train_mesh():
    cp, rp = PB + 1190, PB + 1191
    create('mesh', 'home', cp, '--mode', 'control', '--bind', '127.0.0.1', '--stun', '0')
    kr = cli('home', 'key', 'create').strip().split()[-1]
    create('mesh', 'relay', rp, '--mode', 'relay', '--to', f'http://127.0.0.1:{cp}', '--join', kr, '--bind', '127.0.0.1',
           '--tls', '--cert', CERT, '--key', KEY)
    for _ in range(20):
        cli('home', 'key', 'create')
    train_mesh_relay(rp)
    c = http.client.HTTPConnection('127.0.0.1', cp, timeout=10)
    for p in ('/', '/key', '/derpmap', '/machine/register', '/nope'):
        c.request('GET', p)
        r = c.getresponse()
        r.read()
        saw('mesh ' + p, r.status)
    c.close()


STEPS = [('cache', train_cache), ('server', None), ('proxy', None), ('client', train_client), ('mqtt', train_mqtt),
         ('db', train_db), ('sql', train_sql), ('stream', train_stream), ('storage', train_storage), ('web', None),
         ('search', train_search), ('mail', train_mail), ('dns', train_dns), ('idp', train_idp), ('mcp', train_mcp),
         ('metrics', train_metrics), ('tunnel', train_tunnel), ('sync', train_sync), ('mesh', train_mesh)]
if PARTS:
    print(' '.join(name for name, _ in STEPS))
    sys.exit(0)
only = set(filter(None, os.environ.get('PGO_ONLY', '').split(',')))
files = None
for name, fn in STEPS:
    if only and name not in only:
        continue
    t0 = time.time()
    try:
        if name in ('server', 'proxy', 'web'):
            files = files or make_site()
        if name == 'server':
            train_server(files)
        elif name == 'proxy':
            # Alone it starts the backends the server part would have started.
            train_proxy(files, bool(only) and 'server' not in only)
        elif name == 'web':
            train_web(files)
        else:
            fn()
        print(f'trained {name} {time.time() - t0:.1f}s', flush=True)
    except Exception:
        failed.append(name + ': ' + traceback.format_exc(limit=3).strip().splitlines()[-1])
        print(f'trained {name}: failed', flush=True)
for (part, answer), n in sorted(seen.items(), key=str):
    print(f'  {part}: {answer} x{n}')
for f in failed:
    print('  ' + f[:300])
# A part that failed leaves its paths cold, which partial training keeps as they are: the build goes on.
sys.exit(0)
