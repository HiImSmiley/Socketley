#!/usr/bin/env bash
# Integration test: a sharded cache takes a game's load of its scores -- streams made first, then pipelines of
# ZADD, SADD, HSET or LPUSH on one key a sibling owns -- and answers every command, on two shards and on four.
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# A command for a key a sibling owns is appended to the turn's frame for that sibling, and the frame's string grows
# with resize_and_overwrite.  libstdc++ 12, which the release packages are built with, hands that call's operation
# the capacity the string grew to instead of the size asked for; parsed_append returned what it was handed, so each
# growth left the frame as long as its new capacity with the tail never written, the next append grew it again, and
# the shard holding the connection appended for ever, its memory climbing into swap while the client waited.  It
# shows only once a sibling's level is known while the frame's string is still small, which is what the streams made
# first bring about: the links' first frames arrive with them, and the pipeline that follows is the first to grow
# the frame.  The PGO training's cache step ran exactly that and hung on --shards 2.
#
# ─── WHAT EACH ASSERTION CATCHES ────────────────────────────────────────────
#
#   every reply arrives    the frame grown past what was written: the connection's shard never answers again
#   every reply is right   a crossing whose arguments arrived cut or shifted answers an error or the wrong count
#   the key holds it all   a run the owner took only part of: fewer members, fields or elements than were sent
#   it crossed             a connection on the owner itself proves nothing, so a cache is driven until one crossed
#                          at least a batch (the load hand-off then moves it to the owner)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

daemon_isolate cachehotkeypipe

PORT=$((SL_PORT_BASE+141))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() {
    TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1))
    echo "  FAIL [$1]: $2"
    local line; for line in "${@:3}"; do echo "        $line"; done
}
WORK=$(mktemp -d)
NAME=""
drop() {
    [ -n "$NAME" ] || return 0
    "$BIN" stop "$NAME" >/dev/null 2>&1 || true
    "$BIN" remove "$NAME" >/dev/null 2>&1 || true
    NAME=""
    # A shard that hung is ended only at its exit bound, and the next cache needs its port.
    local i
    for i in $(seq 1 120); do
        [ "$(ss -ltnH 2>/dev/null | awk -v p=":$PORT" '{ n = split($4, a, ":"); if (":" a[n] == p) c++ } END { print c+0 }')" = 0 ] && return 0
        sleep 0.25
    done
}
cleanup() { drop; daemon_stop; rm -rf "$WORK"; }
trap cleanup EXIT

echo "=== Integration: a sharded cache takes pipelines on one hot key, streams made first ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 not available"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_start "$BIN"

cat > "$WORK/drive.py" <<'PY'
import socket, subprocess, sys

bin_, name, port, verb = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
BATCHES, PER = 80, 500

def cmd(*a):
    out = [b'*%d\r\n' % len(a)]
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out.append(b'$%d\r\n%s\r\n' % (len(x), x))
    return b''.join(out)

def reply(f):
    line = f.readline()
    if not line:
        raise RuntimeError('the connection closed')
    if line[:1] == b'$' and int(line[1:]) >= 0:
        f.read(int(line[1:]) + 2)
    return line.rstrip(b'\r\n')

def relayed():
    out = subprocess.run([bin_, 'stats', name], capture_output=True, text=True).stdout
    return sum(int(l.split(':', 1)[1]) for l in out.splitlines() if l.startswith('relayed_commands:'))

key = b'board'
make = {
    'zadd':  lambda i: cmd('ZADD', key, (i * 7919) % 1000003, b'p%d' % i),
    'sadd':  lambda i: cmd('SADD', key, b'p%d' % i),
    'hset':  lambda i: cmd('HSET', key, b'p%d' % i, (i * 7919) % 1000003),
    'lpush': lambda i: cmd('LPUSH', key, b'p%d' % i),
}[verb]
count = {'zadd': 'ZCARD', 'sadd': 'SCARD', 'hset': 'HLEN', 'lpush': 'LLEN'}[verb]

pushed = 0
for attempt in range(16):
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
    f = s.makefile('rb')
    for j in range(20):
        s.sendall(cmd('XGROUP', 'CREATE', b'x%d:%d' % (attempt, j), 'g', '0', 'MKSTREAM'))
        r = reply(f)
        if r != b'+OK':
            print('xgroup', j, r.decode(errors='replace')); sys.exit(1)
    before = relayed()
    b = m = -1
    try:
        for b in range(BATCHES):
            s.sendall(b''.join(make(b * PER + m) for m in range(PER)))
            for m in range(PER):
                r = reply(f)
                if verb == 'lpush':
                    good = r.startswith(b':')
                else:
                    good = r in (b':1', b':0') if attempt else r == b':1'
                if not good:
                    print('reply', b * PER + m, r.decode(errors='replace')); sys.exit(1)
    except (socket.timeout, TimeoutError):
        print('hung after batch', b, 'reply', m); sys.exit(3)
    if verb == 'lpush':
        pushed += BATCHES * PER
    s.sendall(cmd(count, key))
    n = int(reply(f)[1:])
    want = pushed if verb == 'lpush' else BATCHES * PER
    if n != want:
        print('count', n, 'want', want); sys.exit(1)
    s.close()
    moved = relayed() - before
    if moved >= PER:
        print('connection %d relayed %d' % (attempt + 1, moved)); sys.exit(0)
print('no connection of 16 crossed'); sys.exit(2)
PY

for SH in 2 4; do
    for VERB in zadd sadd hset lpush; do
        NAME="hk$SH$VERB"
        "$BIN" create cache "$NAME" -p "$PORT" --shards "$SH" -s >/dev/null 2>&1 \
            || { bad "$VERB on $SH shards" "the cache was refused"; NAME=""; continue; }
        ready=0
        for i in $(seq 1 80); do
            [ "$(ss -ltnH 2>/dev/null | awk -v p=":$PORT" '{ n = split($4, a, ":"); if (":" a[n] == p) c++ } END { print c+0 }')" -ge "$SH" ] \
                && { ready=1; break; }
            sleep 0.25
        done
        [ "$ready" = 1 ] || { bad "$VERB on $SH shards" "the cache never listened"; drop; continue; }
        # The links' first frames carry each sibling's level, so the pipeline below meets the parsed runs.
        sleep 0.5
        out=$(timeout 120 python3 "$WORK/drive.py" "$BIN" "$NAME" "$PORT" "$VERB" 2>&1)
        rc=$?
        if [ "$rc" = 0 ]; then
            ok "$VERB: 80 x 500 on one key across $SH shards answered and counted ($out)"
        else
            bad "$VERB on $SH shards" "rc $rc" "$out"
        fi
        drop
    done
done

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" = 0 ]
