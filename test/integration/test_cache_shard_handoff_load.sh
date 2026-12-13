#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a sharded cache's handoff weighs the shards' load, so one hot key does not put every client on one
# core, and connections whose keys are spread over the shards still all move home.
#
# The handoff gives a connection to the shard that owns its keys.  When every connection names the same key, that is
# every connection on one shard: it parses, runs and answers everything while the others idle.  So a connection does
# not move into a shard much busier than its own, and a shard too busy to keep up gives connections of its own keys
# to an idle sibling, which reads and answers them and crosses only the commands.
#
# What each assertion would catch:
#   * hot key, answers right      a connection handed back and forth losing or reordering a reply under load
#   * hot key, spread             the old rule: every connection on the owner (the most any one shard holds is all of
#                                 them), or a refusal without the shed, which leaves the first rush on the owner
#   * hot key, shed > 0           no shard ever gave a connection away
#   * hot key, settled            a move that ignores the owner's load: the connections it gave away come back to it
#                                 once their dwell ends and are given away again, for as long as the load lasts
#   * own keys, relayed < 10%     a load rule that also holds back the moves that pay: with every shard busy alike,
#                                 each connection must still end where its keys are, and its commands stop crossing
#   * own keys, no shed           a shard shedding connections of its own keys while its siblings are as busy as it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

echo "=== Integration: a sharded cache's handoff weighs the shards' load ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v ss >/dev/null 2>&1 || { echo "  SKIP: ss is required"; exit 0; }
[ "$(nproc)" -ge 6 ] || { echo "  SKIP: four shards and their clients need six cores"; exit 0; }

P=$((SL_PORT_BASE + 1476))
CLIENT=$(mktemp /tmp/skl-hoload-XXXXXX.py)
trap 'rm -f "$CLIENT"; daemon_stop' EXIT

cat > "$CLIENT" <<'PY'
# client.py port mode secs procs conns: mode fill-<tag>... | hot | own.  Prints wrong replies and commands answered.
import multiprocessing, selectors, socket, sys, time

port, mode = int(sys.argv[1]), sys.argv[2]
SHARDS, ELEMS, DEPTH = 4, 20000, 16

def crc16(b):
    crc = 0
    for x in b:
        crc ^= x << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc

def owner(tag):
    return (crc16(tag.encode()) % 16384) * SHARDS // 16384

def tags(per):
    out, i = [], 0
    for s in range(SHARDS):
        got = 0
        while got < per:
            t = 'o%d' % i
            i += 1
            if owner(t) == s:
                out.append(t)
                got += 1
    return out

def resp(*a):
    out = b'*%d\r\n' % len(a)
    for x in a:
        x = x.encode() if isinstance(x, str) else x
        out += b'$%d\r\n%s\r\n' % (len(x), x)
    return out

def fill(key):
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    for base in range(0, ELEMS, 1000):
        s.sendall(resp('RPUSH', key, *['e%d' % j for j in range(base, base + 1000)]))
        b = b''
        while not b.endswith(b'\r\n'):
            b += s.recv(64)
    s.close()

def load(keys, secs, out):
    # Each connection keeps DEPTH scans of a long list in flight, each scanning it whole for a value it does not hold.
    sel, conns, wrong, done = selectors.DefaultSelector(), [], 0, 0
    reply = b':0\r\n' * DEPTH
    for key in keys:
        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        s.setblocking(False)
        msg = resp('LREM', key, '0', 'absent') * DEPTH
        conns.append([s, msg, b''])
        sel.register(s, selectors.EVENT_READ, conns[-1])
        s.sendall(msg)
    end = time.time() + secs
    while time.time() < end:
        for k, _ in sel.select(0.5):
            c = k.data
            d = c[0].recv(65536)
            if not d:
                wrong += 1
                sel.unregister(c[0])
                continue
            c[2] += d
            if len(c[2]) >= len(reply):
                wrong += c[2][:len(reply)] != reply
                c[2] = c[2][len(reply):]
                done += DEPTH
                c[0].sendall(c[1])
    out.put((wrong, done))

if mode == 'fill-hot':
    fill('{hot}:l')
    sys.exit(0)
if mode == 'fill-own':
    for t in tags(2):
        fill('{%s}:l' % t)
    sys.exit(0)
secs, procs, conns = float(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
keys = ['{hot}:l'] * (procs * conns) if mode == 'hot' else ['{%s}:l' % t for t in tags(2) for _ in range(conns)]
mp = multiprocessing.get_context('fork')
q, ps = mp.Queue(), []
for i in range(procs):
    p = mp.Process(target=load, args=(keys[i * conns:(i + 1) * conns], secs, q))
    p.start()
    ps.append(p)
res = [q.get() for _ in ps]
for p in ps:
    p.join()
print(sum(r[0] for r in res), sum(r[1] for r in res))
PY

figure() { "$BIN" stats hl 2>/dev/null | awk -F: -v f="$1" '$1==f {s+=$2; n++} END{print (n ? s+0 : "absent")}'; }
# The client connections each worker holds on the port, most first.
spread() { ss -tnpH state established "( sport = :$P )" 2>/dev/null | grep -o 'pid=[0-9]*' | sort | uniq -c | sort -rn | awk '{printf "%s ", $1}'; }

daemon_isolate cachehoload
unset SOCKETLEY_CACHE_HANDOFF
daemon_start "$BIN"
"$BIN" create cache hl -p "$P" --shards 4 --no-cluster -s >/dev/null 2>&1 || bad "a cache of four shards is made"
for _ in $(seq 1 80); do
    python3 -c "import socket;s=socket.create_connection(('127.0.0.1',$P),timeout=1);s.sendall(b'*1\r\n\$4\r\nPING\r\n');s.recv(64)" 2>/dev/null && break
    sleep 0.25
done

# ─── one hot key: 64 connections scanning the same list ───────────────────────
timeout 60 python3 -I "$CLIENT" "$P" fill-hot || bad "the hot list is filled"
SHED0=$(figure handoff_shed)
python3 -I "$CLIENT" "$P" hot 6 4 16 > "$CLIENT.hot" 2>&1 &
LOADER=$!
sleep 2
MOVES0=$(figure handoff_out)
sleep 3.5
SPREAD=$(spread)
MOVES1=$(figure handoff_out)
wait "$LOADER"
read -r WRONG DONE < <(tail -1 "$CLIENT.hot"); rm -f "$CLIENT.hot"
if [ "${WRONG:-x}" = "0" ] && [ "${DONE:-0}" -gt 0 ]; then
    ok "one hot key: every reply right ($DONE commands)"
else
    bad "one hot key: replies: wrong=${WRONG:-?} answered=${DONE:-?}"
fi
read -r MOST _ <<< "$SPREAD"
if [ -n "${MOST:-}" ] && [ "$MOST" -le 32 ]; then
    ok "one hot key: no shard holds most of the 64 connections (per shard: $SPREAD)"
else
    bad "one hot key: one shard holds most of the 64 connections (per shard: ${SPREAD:-none})"
fi
SHED=$(figure handoff_shed)
if [[ "$SHED" =~ ^[0-9]+$ ]] && [[ "$SHED0" =~ ^[0-9]+$ ]] && [ "$SHED" -gt "$SHED0" ]; then
    ok "one hot key: the busy owner gave connections away ($((SHED - SHED0)))"
else
    bad "one hot key: the busy owner gave no connection away (handoff_shed $SHED0 -> $SHED)"
fi

if [[ "$MOVES0" =~ ^[0-9]+$ ]] && [[ "$MOVES1" =~ ^[0-9]+$ ]] && [ $((MOVES1 - MOVES0)) -le 8 ]; then
    ok "one hot key: once settled the connections stay put ($((MOVES1 - MOVES0)) moves in the last 3.5 s)"
else
    bad "one hot key: connections still move once settled (handoff_out $MOVES0 -> $MOVES1)"
fi

# ─── keys of their own: 16 connections per shard, each on a list its shard owns ─
timeout 60 python3 -I "$CLIENT" "$P" fill-own || bad "the lists of their own are filled"
python3 -I "$CLIENT" "$P" own 6 8 8 > "$CLIENT.own" 2>&1 &
LOADER=$!
sleep 3
SHED0=$(figure handoff_shed); C0=$(figure shared_port_commands); R0=$(figure relayed_commands)
sleep 2
C1=$(figure shared_port_commands); R1=$(figure relayed_commands); SHED1=$(figure handoff_shed)
wait "$LOADER"
read -r WRONG DONE < <(tail -1 "$CLIENT.own"); rm -f "$CLIENT.own"
if [ "${WRONG:-x}" = "0" ] && [ "${DONE:-0}" -gt 0 ]; then
    ok "keys of their own: every reply right ($DONE commands)"
else
    bad "keys of their own: replies: wrong=${WRONG:-?} answered=${DONE:-?}"
fi
CMDS=$((C1 - C0)); REL=$((R1 - R0))
if [ "$CMDS" -gt 0 ] && [ $((REL * 10)) -lt "$CMDS" ]; then
    ok "keys of their own: each connection serves at home once settled ($REL of $CMDS relayed)"
else
    bad "keys of their own: $REL of $CMDS commands still crossed once settled"
fi
if [ "$SHED1" = "$SHED0" ]; then
    ok "keys of their own: no shard sheds while all are alike busy"
else
    bad "keys of their own: $((SHED1 - SHED0)) connections shed while all shards were busy"
fi

"$BIN" stop hl >/dev/null 2>&1; sleep 0.3; "$BIN" remove hl >/dev/null 2>&1
echo "  Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
