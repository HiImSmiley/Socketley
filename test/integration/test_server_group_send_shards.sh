#!/usr/bin/env bash
# Integration test: under --shards, self.group_send reaches the group's members on every shard, in order, and
# counts them.
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# A group lives in each shard's own table, because a connection belongs to one shard.  group_send used to read only
# that table, so on a server with --shards 4 a room's message reached the members the sender's shard held -- about a
# quarter of them, with no error and a count that looked plausible.  Measured before the fix: a room of 100 joined
# receivers, 27 reached by its first message.
#
# ─── WHAT EACH ASSERTION CATCHES ────────────────────────────────────────────
#
#   every member, in order   a group_send that stays on its shard; a sibling delivering out of order
#   on several shards        a test whose members all landed on one shard would prove nothing
#   the count                the sum of every shard's members, which group_send answers
#   a member that left       is reached by nothing after it left, on whichever shard it was
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

daemon_isolate groupshards

P=$((SL_PORT_BASE+1766))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() {
    TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1))
    echo "  FAIL [$1]: $2"
    local line; for line in "${@:3}"; do echo "        $line"; done
}
WORK=$(mktemp -d)
cleanup() { "$BIN" stop room >/dev/null 2>&1 || true; daemon_stop; rm -rf "$WORK"; }
trap cleanup EXIT

echo "=== Integration: group_send under --shards reaches every shard's members ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 not available"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

cat > "$WORK/room.lua" <<'LUA'
function on_client_message(id, msg)
    if msg == "join" then
        self.join_group(id, "room")
        self.send(id, "joined")
    elseif msg == "leave" then
        self.leave_group(id, "room")
        self.send(id, "left")
    elseif msg == "count" then
        self.send(id, "n:" .. self.group_send("room", "probe"))
    else
        self.group_send("room", msg)
    end
    return true
end
LUA

daemon_start "$BIN"
"$BIN" create server room -p "$P" --bind 127.0.0.1 --shards 4 --lua "$WORK/room.lua" -s >/dev/null 2>&1 \
    || { echo "  FATAL: the four-shard server was refused"; exit 2; }
for _ in $(seq 1 100); do
    [ "$(ss -ltnH 2>/dev/null | awk -v p=":$P" '{ n = split($4, a, ":"); if (":" a[n] == p) c++ } END { print c+0 }')" -ge 4 ] && break
    sleep 0.1
done

timeout 120 python3 - "$P" "$BIN" > "$WORK/out" <<'PY'
import functools, socket, subprocess, sys, time
print = functools.partial(print, flush=True)
port, binary = int(sys.argv[1]), sys.argv[2]
M, N = 64, 2000

def conn():
    s = socket.create_connection(('127.0.0.1', port), 10); s.settimeout(20); return s

def read_line(s, buf):
    while b'\n' not in buf[0]:
        d = s.recv(65536)
        if not d: raise EOFError
        buf[0] += d
    l, buf[0] = buf[0].split(b'\n', 1)
    return l

members = [conn() for _ in range(M)]
bufs = [[b''] for _ in range(M)]
for s in members: s.sendall(b'join\n')
for s, b in zip(members, bufs): assert read_line(s, b) == b'joined'

# Which shards hold the members, from the runtime's per-shard figures.
st = subprocess.run([binary, 'stats', 'room'], capture_output=True, text=True).stdout
held = [int(l.split(':')[1]) for l in st.splitlines() if l.startswith('shard_connections:')]
print('shards_with_members', sum(1 for c in held if c > 0))

sender = conn(); sb = [b'']
# The count arrives with the siblings' notes, so it is asked until it settles.
n = -1
for _ in range(50):
    sender.sendall(b'count\n'); n = int(read_line(sender, sb).split(b':')[1])
    if n == M: break
    time.sleep(0.1)
print('count', n)
sender.sendall(b''.join(b'm:%06d\n' % i for i in range(N)))
leaver = members[0]
leaver.sendall(b'leave\n')
good = 0
bad = []
wait = 3
for i, (s, b) in enumerate(zip(members, bufs)):
    if i == 0:
        continue
    # Seconds, not the connect's twenty: a member that is never reached must not hold the rest past the timeout.
    s.settimeout(wait)
    got = []
    try:
        while len(got) < N:
            l = read_line(s, b)
            if l == b'probe': continue
            got.append(l)
    except (EOFError, socket.timeout):
        pass
    if got == [b'm:%06d' % j for j in range(N)]: good += 1
    else:
        bad.append((i, len(got), got[:2]))
        wait = 0.3
print('in_order', good, M - 1)
for x in bad[:3]: print('bad', x)

# After the leave is answered, the leaver hears nothing more.
while True:
    try:
        l = read_line(leaver, bufs[0])
    except (EOFError, socket.timeout):
        l = None
    if l is None or l == b'left': break
sender.sendall(b'after\n')
time.sleep(0.5)
leaver.settimeout(0.5)
try:
    extra = leaver.recv(65536)
except socket.timeout:
    extra = b''
print('leaver_after', 1 if b'after' in extra else 0)
others = 0
for s, b in zip(members[1:], bufs[1:]):
    try:
        if read_line(s, b) == b'after': others += 1
    except (EOFError, socket.timeout):
        pass
print('others_after', others, M - 1)
PY

v() { awk -v k="$1" '$1 == k { print $2 }' "$WORK/out"; }
w() { awk -v k="$1" '$1 == k { print $3 }' "$WORK/out"; }
spread=$(v shards_with_members)
if [ "${spread:-0}" -ge 2 ]; then ok "the 64 members landed on $spread shards"
else bad "on several shards" "members on ${spread:-?} shard(s); the test proves nothing about crossing" "$(cat "$WORK/out")"; fi
if [ "$(v count)" = "64" ]; then ok "group_send counts the members of every shard: 64"
else bad "the count" "group_send answered $(v count), not 64" "$(cat "$WORK/out")"; fi
if [ "$(v in_order)" = "63" ]; then ok "2,000 messages reached all 63 staying members, each in order"
else bad "every member, in order" "$(v in_order) of 63 members got every message in order" "$(grep '^bad' "$WORK/out")"; fi
if [ "$(v leaver_after)" = "0" ] && [ "$(v others_after)" = "63" ]; then ok "after a leave: the leaver hears nothing, the 63 others the next message"
else bad "a member that left" "leaver got it: $(v leaver_after), others: $(v others_after) of 63"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
