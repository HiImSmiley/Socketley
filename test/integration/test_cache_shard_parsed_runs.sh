#!/usr/bin/env bash
# Integration test: a sharded cache answers a pipeline of every kind of single-key command byte for byte as one
# shard does, with the replies of its crossings spliced back in order.
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# A RESP client's single-key commands for keys a sibling owns go to it as a run: the parsed arguments of every such
# command of the read, one frame per sibling, and the sibling's replies spliced back between the local ones where
# each command stood.  What can go wrong is order and bytes: a reply spliced at the wrong place, a run that stays
# open past a command answered in a slot of its own (MGET, PING, an error) so later replies overtake it, or an
# argument cut at the wrong length.  None of that changes a count, so the four-shard cache's replies are compared
# byte for byte with a one-shard cache's to the same pipeline.
#
# ─── WHAT EACH ASSERTION CATCHES ────────────────────────────────────────────
#
#   same replies      any reply out of place or changed: a run left open across MGET, a wrong splice position, a
#                     wrong argument length, a reply of the wrong command
#   crossings made    a build that never crosses would pass the first trivially: the four-shard cache's relayed
#                     count must have grown by most of the pipeline
#   a second client   two connections whose pipelines interleave on the owner keep their own replies
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

daemon_isolate cacheparsedruns

P4=$((SL_PORT_BASE+1755))
# Seven above, clear of the four-shard cache's shard ports.
P1=$((SL_PORT_BASE+1762))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() {
    TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1))
    echo "  FAIL [$1]: $2"
    local line; for line in "${@:3}"; do echo "        $line"; done
}
WORK=$(mktemp -d)
cleanup() {
    for n in runs4 runs1; do "$BIN" stop "$n" >/dev/null 2>&1 || true; done
    sleep 0.4
    for n in runs4 runs1; do "$BIN" remove "$n" >/dev/null 2>&1 || true; done
    daemon_stop
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== Integration: a sharded cache's parsed runs answer as one shard does ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 not available"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_start "$BIN"
"$BIN" create cache runs4 -p "$P4" --shards 4 -s >/dev/null 2>&1 || { echo "  FATAL: the four-shard cache was refused"; exit 2; }
"$BIN" create cache runs1 -p "$P1" -s >/dev/null 2>&1 || { echo "  FATAL: the one-shard cache was refused"; exit 2; }

ready() {
    local port=$1 want=$2 i
    for i in $(seq 1 80); do
        [ "$(ss -ltnH 2>/dev/null | awk -v p=":$port" '{ n = split($4, a, ":"); if (":" a[n] == p) c++ } END { print c+0 }')" -ge "$want" ] \
            && python3 - "$port" <<'PY' 2>/dev/null && return 0
import socket, sys
s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=2)
s.sendall(b'*1\r\n$4\r\nPING\r\n'); sys.exit(0 if s.recv(100).startswith(b'+PONG') else 1)
PY
        sleep 0.25
    done
    return 1
}
ready "$P4" 4 || { echo "  FATAL: the four-shard cache never answered"; exit 2; }
ready "$P1" 1 || { echo "  FATAL: the one-shard cache never answered"; exit 2; }
# A sibling's level arrives with its link's first frame, so the first crossings may still go the old way.
sleep 0.5

relayed() {
    "$BIN" stats runs4 2>/dev/null | awk -F: '/^relayed_commands:/ { s += $2 } END { print s+0 }'
}
before=$(relayed)

cat > "$WORK/drive.py" <<'PY'
import random, socket, sys, threading

def cmd(*a):
    out = [b'*%d\r\n' % len(a)]
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out.append(b'$%d\r\n%s\r\n' % (len(x), x))
    return b''.join(out)

def pipeline(seed, n):
    r = random.Random(seed)
    keys = [b'k%d:%d' % (seed, i) for i in range(160)]
    cmds = []
    for i in range(n):
        k = r.choice(keys)
        v = bytes([97 + i % 26]) * r.choice((1, 7, 40, 300, 5000))
        c = r.randrange(26)
        if   c == 0:  cmds.append(cmd('SET', k, v))
        elif c == 1:  cmds.append(cmd('GET', k))
        elif c == 2:  cmds.append(cmd('INCR', b'n' + k))
        elif c == 3:  cmds.append(cmd('SADD', b's' + k, 'm%d' % r.randrange(50), 'x'))
        elif c == 4:  cmds.append(cmd('SCARD', b's' + k))
        elif c == 5:  cmds.append(cmd('SISMEMBER', b's' + k, 'm%d' % r.randrange(50)))
        elif c == 6:  cmds.append(cmd('HSET', b'h' + k, 'f%d' % r.randrange(9), v))
        elif c == 7:  cmds.append(cmd('HGET', b'h' + k, 'f%d' % r.randrange(9)))
        elif c == 8:  cmds.append(cmd('LPUSH', b'l' + k, v, 'b'))
        elif c == 9:  cmds.append(cmd('LRANGE', b'l' + k, 0, 3))
        elif c == 10: cmds.append(cmd('RPOP', b'l' + k))
        elif c == 11: cmds.append(cmd('ZADD', b'z' + k, r.randrange(100), 'm%d' % r.randrange(20)))
        elif c == 12: cmds.append(cmd('ZSCORE', b'z' + k, 'm%d' % r.randrange(20)))
        elif c == 13: cmds.append(cmd('LPUSH', k, 'wrongtype'))
        elif c == 14: cmds.append(cmd('MGET', r.choice(keys), r.choice(keys), r.choice(keys)))
        elif c == 15: cmds.append(cmd('PING'))
        elif c == 16: cmds.append(cmd('APPEND', b'a' + k, v))
        elif c == 17: cmds.append(cmd('STRLEN', b'a' + k))
        elif c == 18: cmds.append(cmd('DEL', k))
        elif c == 19: cmds.append(cmd('EXISTS', k))
        elif c == 20: cmds.append(cmd('NOSUCHCOMMAND', k))
        elif c == 21: cmds.append(cmd('GET'))
        elif c == 22: cmds.append(cmd('HINCRBY', b'h' + k, 'c', 3))
        elif c == 23: cmds.append(cmd('SET', k, v, 'EX', 1000))
        elif c == 24: cmds.append(cmd('TYPE', k))
        else:         cmds.append(cmd('SREM', b's' + k, 'm%d' % r.randrange(50)))
    return cmds

def replies(buf, n):
    # Counts n whole RESP replies, returning where the n-th ends or -1.
    pos = 0
    def one(p):
        if p >= len(buf): return -1
        e = buf.find(b'\r\n', p)
        if e < 0: return -1
        t, body = buf[p:p+1], buf[p+1:e]
        if t in b'+-:': return e + 2
        if t == b'$':
            l = int(body)
            if l < 0: return e + 2
            return e + 2 + l + 2 if len(buf) >= e + 2 + l + 2 else -1
        if t == b'*':
            l = int(body); q = e + 2
            for _ in range(max(l, 0)):
                q = one(q)
                if q < 0: return -1
            return q
        raise ValueError(buf[p:p+40])
    for _ in range(n):
        pos = one(pos)
        if pos < 0: return -1
    return pos

def run(port, seed, n, out):
    cmds = pipeline(seed, n)
    s = socket.create_connection(('127.0.0.1', port), timeout=30)
    blob = b''.join(cmds)
    def send():
        for i in range(0, len(blob), 65536):
            s.sendall(blob[i:i + 65536])
    t = threading.Thread(target=send); t.start()
    got = b''
    while replies(got, n) < 0:
        d = s.recv(1 << 20)
        if not d: break
        got += d
    t.join(); s.close()
    out[seed] = got

port = int(sys.argv[1]); n = int(sys.argv[2]); seeds = [int(x) for x in sys.argv[3].split(',')]
out = {}
ts = [threading.Thread(target=run, args=(port, sd, n, out)) for sd in seeds]
for t in ts: t.start()
for t in ts: t.join()
for sd in seeds:
    open(sys.argv[4] + '.%d' % sd, 'wb').write(out.get(sd, b''))
PY

timeout 120 python3 "$WORK/drive.py" "$P1" 20000 1 "$WORK/one"
timeout 120 python3 "$WORK/drive.py" "$P4" 20000 1 "$WORK/four"
if [ -s "$WORK/one.1" ] && cmp -s "$WORK/one.1" "$WORK/four.1"; then
    ok "20,000 mixed single-key commands in one pipeline: the same $(wc -c < "$WORK/one.1") bytes of replies as one shard"
else
    bad "same replies" "the four-shard cache answered differently" \
        "one shard: $(wc -c < "$WORK/one.1") bytes, four: $(wc -c < "$WORK/four.1") bytes" \
        "first difference: $(cmp "$WORK/one.1" "$WORK/four.1" 2>&1 | head -1)"
fi

after=$(relayed)
if [ $((after - before)) -ge 10000 ]; then
    ok "the pipeline crossed: $((after - before)) commands relayed to sibling shards"
else
    bad "crossings made" "only $((after - before)) commands relayed, expected most of 20,000 to cross"
fi

# Two clients at once, each with keys of its own, so their replies cannot be told apart by content alone.
timeout 120 python3 "$WORK/drive.py" "$P1" 8000 2,3 "$WORK/one"
timeout 120 python3 "$WORK/drive.py" "$P4" 8000 2,3 "$WORK/four"
if [ -s "$WORK/one.2" ] && cmp -s "$WORK/one.2" "$WORK/four.2" && cmp -s "$WORK/one.3" "$WORK/four.3"; then
    ok "two clients at once: each one's replies as one shard answers them"
else
    bad "a second client" "replies differ" "$(cmp "$WORK/one.2" "$WORK/four.2" 2>&1 | head -1)" \
        "$(cmp "$WORK/one.3" "$WORK/four.3" 2>&1 | head -1)"
fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
