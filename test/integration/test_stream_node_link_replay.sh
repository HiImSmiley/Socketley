#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A cluster's node link in cleartext (a private network): a greeting read off the wire once opens no link of its
# own later. Node b reaches node a through a relay that keeps what b sent; the test then calls a itself, sends those
# bytes again and, as the node it now would be, a CreateTopics for an administrator.
#
# What it would catch:
#   * a greeting that proves the key but not the link it was made for: whoever reads one becomes that node, with
#     Raft messages, metadata records and Kafka requests under any principal at its word
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a node link's greeting replayed ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamlinkreplay
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1860))
CA=$B; CB=$((B + 1)); NA=$((B + 2)); NB=$((B + 3)); RELAY=$((B + 4))
RELAY_PID=""
trap '[ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"

# The relay b calls instead of a's node port: both ways passed on, what b sent first kept in $T/said.
python3 -u - "$RELAY" "$NA" "$T/said" <<'PY' &
import socket, sys, threading
relay, real, said = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", relay)); s.listen(16)
kept = threading.Lock()
def pump(a, b, keep):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            if keep:
                with kept:
                    with open(said, "ab") as f:
                        f.write(d)
            b.sendall(d)
    except OSError:
        pass
    for x in (a, b):
        try:
            x.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
first = True
while True:
    c, _ = s.accept()
    try:
        u = socket.create_connection(("127.0.0.1", real), timeout=5)
    except OSError:
        c.close()
        continue
    # Only the first link's bytes are kept: one greeting, as an observer would have it.
    threading.Thread(target=pump, args=(c, u, first), daemon=True).start()
    threading.Thread(target=pump, args=(u, c, False), daemon=True).start()
    first = False
PY
RELAY_PID=$!
for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$RELAY " && break; sleep 0.1; done

nodes_file() {   # self, a's node port as this node dials it
    { echo "self $1"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\n' "$CA" "$2" "$CB" "$NB"
      echo "voters a"; echo "key cluster linkreplaytestsecretlinkreplay0123"; } > "$T/$1.nodes"
    chmod 600 "$T/$1.nodes"
}
nodes_file a "$NA"; nodes_file b "$RELAY"
printf 'ops linkreplayopskey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create stream la -p "$CA" --nodes "$T/a.nodes" --shards 1 --keys "$T/keys" --dir "$T/a" -s \
    >/dev/null 2>&1 && ok || bad "node a is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream lb -p "$CB" --nodes "$T/b.nodes" --shards 1 --keys "$T/keys" --dir "$T/b" -s \
    >/dev/null 2>&1 && ok || bad "node b is made, calling a through the relay" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 120); do "$BIN" lb nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
"$BIN" la topic create honest >/dev/null 2>&1
topics_of() { "$BIN" "$1" topics 2>/dev/null | awk '{print $1}'; }
for _ in $(seq 1 60); do topics_of lb | grep -qx honest && break; sleep 0.25; done
topics_of lb | grep -qx honest && ok || bad "b, linked to a through the relay, learns of a topic made at a" "$(topics_of lb | tr '\n' ' ')"
[ -s "$T/said" ] && ok || bad "the relay kept what b sent" ""

tally_to_end < <(timeout 60 python3 -u - "$NA" "$T/said" "$HERE" 2>&1 <<'PY'
import socket, struct, sys, time
port, said = int(sys.argv[1]), sys.argv[2]; sys.path.insert(0, sys.argv[3])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
raw = open(said, "rb").read()
# b's first frame, the greeting: a marker byte, a length of four bytes (the low one first), 'H' and its body.
n = struct.unpack_from("<I", raw, 1)[0]
greeting = raw[:5 + n]
check("what b sent first is a greeting", raw[0] == 0 and raw[5:6] == b"H" and n < 256, (raw[:6], n))
def frame(payload):
    return b"\x00" + struct.pack("<I", len(payload)) + payload
# CreateTopics v4 for the topic `replayed`, as a's node would run it for an administrator of b's.
w = k.W()
w.count(1).string("replayed").i32(1).i16(-1).count(0).count(0).i32(10000).i8(0)
request = struct.pack(">hhi", 19, 4, 7) + struct.pack(">h", 6) + b"replay" + bytes(w.b)
principal = b"User:ops"
ask = struct.pack("<Q", 1) + struct.pack("<I", len(principal)) + principal + b"\x01" + struct.pack("<I", len(request)) + request
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.settimeout(1.5)
try:
    s.sendall(greeting + frame(b"K" + ask))
    time.sleep(1.5)
    s.recv(4096)
except OSError:
    pass
s.close()
print("end")
PY
)
sleep 1
topics_of la | grep -qx replayed && bad "a greeting sent again makes nobody a node" "the topic 'replayed' was made at its word" || ok
topics_of la | grep -qx honest && ok || bad "node a still answers" "$(topics_of la | tr '\n' ' ')"
"$BIN" la topic create after >/dev/null 2>&1
for _ in $(seq 1 60); do topics_of lb | grep -qx after && break; sleep 0.25; done
topics_of lb | grep -qx after && ok || bad "b's own link goes on" "$(topics_of lb | tr '\n' ' ')"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
