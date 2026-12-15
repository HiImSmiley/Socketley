#!/usr/bin/env bash
# Integration test: Redis 8 pub/sub introspection and shard channels (PUBSUB CHANNELS, NUMSUB, NUMPAT, SHARDCHANNELS, SHARDNUMSUB, HELP; SSUBSCRIBE, SUNSUBSCRIBE, SPUBLISH)
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A shard channel's message reaching its subscribers as an smessage and nobody else, the counts PUBSUB gives, a RESP2
#   subscriber refused what Redis refuses it, a subscriber that leaves leaving nothing behind; and on --shards 4 the
#   counts taken over every shard, a message reaching a subscriber on any shard, and shard channels of two slots
#   refused as Redis Cluster refuses them.  A BCAST tracker told a command's keys once per prefix, as Redis tells them.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8pubsub

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: Redis 8 pub/sub introspection and shard channels ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2438))
FP=$((SL_PORT_BASE + 2439))
PS=$((SL_PORT_BASE + 2440))
# One reply as redis-cli prints it, its lines joined by '|' (an error's trailing blank line dropped).
J()  { local o; o=$("$@" 2>&1); printf '%s\n' "$o" | paste -sd'|'; }
R()  { J redis-cli -p "$P" "$@"; }
RS() { J redis-cli -p "$PS" "$@"; }
FR() { J redis-cli -p "$FP" "$@"; }
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

"$BIN" create cache r8pubsub -p "$P" --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- 1. the reference's answers, line by line ---"
eq 'PUBSUB HELP' "$(R PUBSUB HELP)" 'PUBSUB <subcommand> [<arg> [value] [opt] ...]. Subcommands are:|CHANNELS [<pattern>]|    Return the currently active channels matching a <pattern> (default: '"'"'*'"'"').|NUMPAT|    Return number of subscriptions to patterns.|NUMSUB [<channel> ...]|    Return the number of subscribers for the specified channels, excluding|    pattern subscriptions(default: no channels).|SHARDCHANNELS [<pattern>]|    Return the currently active shard level channels matching a <pattern> (default: '"'"'*'"'"').|SHARDNUMSUB [<shardchannel> ...]|    Return the number of subscribers for the specified shard level channel(s)|HELP|    Print this help.'
eq PUBSUB "$(R PUBSUB)" 'ERR wrong number of arguments for '"'"'pubsub'"'"' command'
eq 'PUBSUB FOO' "$(R PUBSUB FOO)" 'ERR unknown subcommand '"'"'FOO'"'"'. Try PUBSUB HELP.'
eq 'PUBSUB NUMPAT x' "$(R PUBSUB NUMPAT x)" 'ERR wrong number of arguments for '"'"'pubsub|numpat'"'"' command'
eq 'PUBSUB CHANNELS a b' "$(R PUBSUB CHANNELS a b)" 'ERR unknown subcommand or wrong number of arguments for '"'"'CHANNELS'"'"'. Try PUBSUB HELP.'
eq 'PUBSUB NUMSUB a b' "$(R PUBSUB NUMSUB a b)" 'a|0|b|0'
eq 'PUBSUB SHARDNUMSUB a' "$(R PUBSUB SHARDNUMSUB a)" 'a|0'
eq 'PUBSUB NUMPAT' "$(R PUBSUB NUMPAT)" 0
eq 'SPUBLISH ch msg' "$(R SPUBLISH ch msg)" 0
eq 'SPUBLISH ch' "$(R SPUBLISH ch)" 'ERR wrong number of arguments for '"'"'spublish'"'"' command'
eq SSUBSCRIBE "$(R SSUBSCRIBE)" 'ERR wrong number of arguments for '"'"'ssubscribe'"'"' command'

echo "--- 2. subscribers ---"
redis-cli -p "$P" ssubscribe '{c}a' '{c}b' > "$WORK/s1" 2>&1 & S1=$!
redis-cli -p "$P" subscribe '{c}a' > "$WORK/s2" 2>&1 & S2=$!
for _ in $(seq 1 50); do [ "$(R pubsub shardnumsub '{c}b')" = "{c}b|1" ] && break; sleep 0.1; done
eq "SHARDNUMSUB counts the shard subscriber" "$(R pubsub shardnumsub '{c}a' '{c}b' '{c}z')" "{c}a|1|{c}b|1|{c}z|0"
eq "NUMSUB counts the plain one apart" "$(R pubsub numsub '{c}a')" "{c}a|1"
eq "SHARDCHANNELS" "$(redis-cli -p "$P" pubsub shardchannels | sort | paste -sd'|')" "{c}a|{c}b"
eq "SHARDCHANNELS with a pattern" "$(R pubsub shardchannels '*b')" "{c}b"
eq "SPUBLISH reaches the shard subscriber only" "$(R spublish '{c}a' hello)" "1"
eq "PUBLISH reaches the plain one only" "$(R publish '{c}a' plain)" "1"
sleep 0.3
eq "the shard subscriber saw its confirmations and the smessage" "$(paste -sd'|' "$WORK/s1")" "ssubscribe|{c}a|1|ssubscribe|{c}b|2|smessage|{c}a|hello"
eq "the plain subscriber saw the message" "$(paste -sd'|' "$WORK/s2")" "subscribe|{c}a|1|message|{c}a|plain"
kill $S1 $S2 2>/dev/null; wait $S1 $S2 2>/dev/null
for _ in $(seq 1 50); do [ "$(R pubsub shardnumsub '{c}a')" = "{c}a|0" ] && break; sleep 0.1; done
eq "a subscriber that left leaves nothing" "$(R pubsub shardnumsub '{c}a')|$(R pubsub shardchannels)" "{c}a|0|"

echo "--- 3. a RESP2 subscriber may still send only the pub/sub verbs ---"
# Raw RESP on one connection, since redis-cli waits for messages once it has subscribed.
OUT=$(python3 - "$P" <<'PY'
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"*2\r\n$10\r\nSSUBSCRIBE\r\n$1\r\nx\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"
          b"*1\r\n$12\r\nSUNSUBSCRIBE\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")
s.settimeout(2)
got = b""
while got.count(b"\r\n") < 14:
    d = s.recv(65536)
    if not d: break
    got += d
print(got.decode().replace("\r\n", "|"))
PY
)
eq "GET is refused while subscribed, and answered after" "$OUT" "*3|\$10|ssubscribe|\$1|x|:1|-ERR Can't execute 'get': only (P|S)SUBSCRIBE / (P|S)UNSUBSCRIBE / PING / QUIT / RESET are allowed in this context|*3|\$12|sunsubscribe|\$1|x|:0|\$-1|"

echo "--- 4. --shards 4 ---"
"$BIN" create cache r8pubsubs -p "$PS" --shards 4 -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
for i in 1 2 3 4 5 6; do redis-cli -p "$PS" ssubscribe '{d}x' > "$WORK/t$i" 2>&1 & eval "T$i=\$!"; done
redis-cli -p "$PS" psubscribe 'p*' > "$WORK/t7" 2>&1 & T7=$!
redis-cli -p "$PS" psubscribe 'p*' > "$WORK/t8" 2>&1 & T8=$!
for _ in $(seq 1 50); do [ "$(RS pubsub shardnumsub '{d}x')" = "{d}x|6" ] && break; sleep 0.1; done
eq "SHARDNUMSUB adds every shard's subscribers" "$(RS pubsub shardnumsub '{d}x')" "{d}x|6"
eq "SHARDCHANNELS names a channel once" "$(RS pubsub shardchannels)" "{d}x"
eq "NUMPAT counts a pattern once" "$(RS pubsub numpat)" "1"
eq "SPUBLISH reaches subscribers on every shard" "$(RS spublish '{d}x' hi)" "6"
eq "SSUBSCRIBE over two slots is refused" "$(timeout 2 redis-cli -p "$PS" ssubscribe '{a}x' '{b}y' 2>&1 | head -1 | cut -c1-9)" "CROSSSLOT"
kill $T1 $T2 $T3 $T4 $T5 $T6 $T7 $T8 2>/dev/null; wait $T1 $T2 $T3 $T4 $T5 $T6 $T7 $T8 2>/dev/null

# A subscribed RESP2 client's PING is answered as Redis 8.12.2 answers it, an array of "pong" and the argument or an
# empty string; RESP3 and an unsubscribed client get the plain reply.  Bytes as they came, so the shape is what is seen.
subping() {
    python3 - "$1" "$2" <<'PY'
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
hello = b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n" if sys.argv[2] == "3" else b""
s.sendall(hello + b"*2\r\n$9\r\nSUBSCRIBE\r\n$2\r\nsp\r\n*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nPING\r\n$3\r\nfoo\r\n"
          b"*2\r\n$11\r\nUNSUBSCRIBE\r\n$2\r\nsp\r\n*1\r\n$4\r\nPING\r\n")
buf, end = b"", time.time() + 2
while time.time() < end:
    s.settimeout(0.3)
    try:
        d = s.recv(65536)
    except socket.timeout:
        if buf: break
        continue
    if not d: break
    buf += d
tail = buf.split(b"sp\r\n:1\r\n", 1)[-1]
print(repr(tail)[2:-1])
PY
}
for port in "$P" "$PS"; do
    eq "a subscribed RESP2 PING (port $port)" "$(subping "$port" 2)" \
       '*2\r\n$4\r\npong\r\n$0\r\n\r\n*2\r\n$4\r\npong\r\n$3\r\nfoo\r\n*3\r\n$11\r\nunsubscribe\r\n$2\r\nsp\r\n:0\r\n+PONG\r\n'
    eq "a subscribed RESP3 PING (port $port)" "$(subping "$port" 3)" \
       '+PONG\r\n$3\r\nfoo\r\n>3\r\n$11\r\nunsubscribe\r\n$2\r\nsp\r\n:0\r\n+PONG\r\n'
done

# A BCAST tracker hears of one command's keys once per prefix, every key under it in one message, as Redis 8 sends them
# before it sleeps; and a NOLOOP one does not hear of its own write.
bcast() {
    python3 - "$1" <<'PY'
import socket, sys, time
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x.encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
def take(s, wait=0.4):
    buf, end = b"", time.time() + 2
    while time.time() < end:
        s.settimeout(wait)
        try:
            d = s.recv(65536)
        except socket.timeout:
            if buf: break
            continue
        if not d: break
        buf += d
    return buf
port = int(sys.argv[1])
t = socket.create_connection(("127.0.0.1", port))
t.sendall(enc("HELLO", "3") + enc("CLIENT", "TRACKING", "on", "BCAST", "PREFIX", "tb:", "PREFIX", "tc:", "NOLOOP"))
take(t)
w = socket.create_connection(("127.0.0.1", port))
w.sendall(enc("MSET", "tb:{x}2", "1", "tb:{x}1", "1", "tc:{x}1", "1", "td:{x}1", "1"))
take(w)
a = take(t)
t.sendall(enc("SET", "tb:{x}3", "1"))
b = take(t)
w.sendall(enc("SET", "tb:{x}4", "1"))
take(w)
c = take(t)
print(repr(a + b"|" + b + b"|" + c)[2:-1])
PY
}
# Sharded, CLIENT TRACKING is refused (a key is written in another shard's process), so only the single process.
for port in "$P"; do
    eq "BCAST tells a command's keys once per prefix (port $port)" "$(bcast "$port")" \
       '>2\r\n$10\r\ninvalidate\r\n*2\r\n$7\r\ntb:{x}1\r\n$7\r\ntb:{x}2\r\n>2\r\n$10\r\ninvalidate\r\n*1\r\n$7\r\ntc:{x}1\r\n|+OK\r\n|>2\r\n$10\r\ninvalidate\r\n*1\r\n$7\r\ntb:{x}4\r\n'
done

# Inside EXEC every deadline is judged at its start, so a key set to expire in 1 ms is still read after a 100 ms sleep;
# its expiry, which has no writer, then reaches a NOLOOP tracker, which does not hear of the key it wrote itself.
lazyexp() {
    python3 - "$1" <<'PY'
import socket, sys, time
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x.encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
t = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
t.sendall(enc("HELLO", "3") + enc("CLIENT", "TRACKING", "on", "BCAST", "NOLOOP"))
time.sleep(0.3); t.recv(65536)
t.sendall(enc("MULTI") + enc("SET", "le{t}", "v", "PX", "1") + enc("SET", "leother{t}", "v") + enc("DEBUG", "SLEEP", "0.1")
          + enc("GET", "le{t}") + enc("EXEC"))
buf, end = b"", time.time() + 3
while time.time() < end:
    t.settimeout(1.0)
    try:
        d = t.recv(65536)
    except socket.timeout:
        if buf: break
        continue
    if not d: break
    buf += d
print(repr(buf.split(b"+QUEUED\r\n")[-1])[2:-1])
PY
}
eq "EXEC reads on its start's clock, and the expiry reaches a NOLOOP tracker" "$(lazyexp "$P")" \
   '*4\r\n+OK\r\n+OK\r\n+OK\r\n$1\r\nv\r\n>2\r\n$10\r\ninvalidate\r\n*1\r\n$5\r\nle{t}\r\n'

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
