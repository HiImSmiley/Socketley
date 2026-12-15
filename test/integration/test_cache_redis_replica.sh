#!/usr/bin/env bash
# Integration test: SYNC and PSYNC -- a link that follows the cache as a Redis replica
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   SYNC answers the dataset as an RDB file whose CRC-64 holds, then every write's effect as Redis 8.12 propagates it:
#   relative deadlines made absolute (SET PXAT, PEXPIREAT), GETSET and INCRBYFLOAT as SET, GETDEL and a past deadline as
#   DEL or UNLINK by the lazyfree switch, SPOP and the blocking and multi-key pops as what they popped, BZMOVE and
#   BLMOVEM as the ZMOVE and LMOVEM EXACTLY they were, a transaction's or a script's effects inside MULTI and EXEC (one
#   alone outside them, none at all for a write that changed nothing), a blocked pop a later push serves as its own unit
#   after the push, PUBLISH, an expired key's or field's deletion at once, and SELECT before the first.  A real
#   redis-server made a replica of the cache loads the file and follows the writes.  A sharded cache refuses SYNC, and
#   SYNC, PSYNC and SAVE inside MULTI are refused while queueing and abort the EXEC.  Beside it: INFO's expired_keys
#   counts a key found expired by a read, and PEXPIRETIME answers exactly the PEXPIREAT that set it.
#
#   The expected stream was read from redis-server 8.12.2 attached the same way, with every unix-ms time as <ms>.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate rreplica

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
RP=$((SL_PORT_BASE + 2547))
cleanup() { redis-cli -p "$RP" shutdown nosave >/dev/null 2>&1; rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: SYNC and PSYNC, the cache as a Redis primary ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "  FAIL: python3 required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2540))
PS=$((SL_PORT_BASE + 2541))
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
"$BIN" create cache rrep -p "$P" --resp -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create cache rreps -p "$PS" --shards 4 --resp -s >/dev/null 2>&1 || bad "create --shards 4" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
for _ in $(seq 1 80); do
    [ "$(ss -ltn 2>/dev/null | awk -v a=$((PS+1)) -v d=$((PS+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
    sleep 0.2
done
up "$PS" || { echo "  FAIL: the sharded cache never answered"; exit 1; }

# A link attached as the Redis suite's attach_to_replication_stream does, printing the RDB's verdict and what it heard.
cat > "$WORK/replstream.py" <<'PY'
# replstream.py <port> < blocks: each block's "pre" lines run first, then a link attaches with SYNC, the other lines
# run, and what the link heard is printed with every recent unix-ms time as <ms>; blocks are separated by "---".
import re, shlex, socket, sys, time

def crc64(b):
    crc = 0
    for x in b:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ (0x95AC9329AC4BC9B5 if crc & 1 else 0)
    return crc

class Link:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port)); self.s.settimeout(3); self.b = b""
    def fill(self):
        d = self.s.recv(65536)
        if not d: raise EOFError
        self.b += d
    def line(self):
        while b"\r\n" not in self.b: self.fill()
        l, _, self.b = self.b.partition(b"\r\n"); return l
    def take(self, n):
        while len(self.b) < n: self.fill()
        r, self.b = self.b[:n], self.b[n:]; return r
    def reply(self):
        l = self.line(); t = l[:1]
        if t == b"$":
            n = int(l[1:]); return None if n < 0 else self.take(n + 2)[:-2].decode(errors="replace")
        if t == b"*":
            return [self.reply() for _ in range(max(int(l[1:]), 0))]
        return l.decode(errors="replace")
    def cmd(self, args):
        o = b"*%d\r\n" % len(args)
        for a in args:
            a = a.encode(); o += b"$%d\r\n%s\r\n" % (len(a), a)
        self.s.sendall(o); return self.reply()

port = int(sys.argv[1])
c = Link(port)
for blk in sys.stdin.read().split("\n---\n"):
    lines = [l for l in blk.splitlines() if l.strip()]
    for l in lines:
        if l.startswith("pre "): c.cmd(shlex.split(l[4:]))
    r = Link(port)
    r.s.sendall(b"SYNC\r\n")
    head = r.line().lstrip(b"\n")
    while head == b"": head = r.line().lstrip(b"\n")
    if not head.startswith(b"$"):
        print("ATTACH " + head.decode()); print("---"); continue
    rdb = r.take(int(head[1:]))
    good = rdb[:5] == b"REDIS" and rdb[-9] == 0xFF and int.from_bytes(rdb[-8:], "little") == crc64(rdb[:-8])
    print("RDB " + ("checksum holds" if good else "BAD"))
    bg, waiting = None, 0
    for l in lines:
        if l.startswith("pre "): continue
        if l.startswith("sleep "): time.sleep(float(l[6:])); continue
        if l.startswith("bg "):
            # A command that blocks, sent on a link of its own and answered when a later line wakes it.
            bg = bg or Link(port)
            a = shlex.split(l[3:]); o = b"*%d\r\n" % len(a)
            for x in a: o += b"$%d\r\n%s\r\n" % (len(x), x.encode())
            bg.s.sendall(o); waiting += 1; time.sleep(0.15); continue
        c.cmd(shlex.split(l))
    for _ in range(waiting): bg.reply()
    time.sleep(0.3)
    r.s.settimeout(0.3)
    try:
        while True:
            v = r.reply()
            print(re.sub(r"\b1[0-9]{12}\b", "<ms>", " ".join(v) if isinstance(v, list) else v))
    except (socket.timeout, EOFError):
        pass
    r.s.close()
    print("---")
PY

# ─── the stream, block by block, against redis-server 8.12.2's ─────────────
cat > "$WORK/cases" <<'IN'
pre flushall
pre set bar x
pre rpush l0 a b
pre sadd s0 a b
pre hset h0 f v
pre zadd z0 1 a
pre set t0 v EX 1000
set foo bar
set foo bar EX 100
set foo bar PX 100000 GET
set foo bar KEEPTTL GET
setex foo 100 v
psetex foo 100000 v
getset foo w
expire foo 100
pexpire foo 100000 NX
expireat foo 4000000000
pexpireat foo 4000000000000
getex foo EX 100
getex foo PERSIST
getex foo
getdel foo
del nosuchkey
del bar
incrbyfloat f 1.5
set foo bar PXAT 1
set k v EXAT 4000000000
getex k EXAT 4000000001
getex k PXAT 4000000002123
expireat k 4000000003 GT
expire k -1
---
pre flushall
multi
set a 1
get a
set b 2
exec
multi
set c 3
exec
multi
get a
exec
multi
del nosuchkey
exec
publish ch msg
---
pre flushall
pre sadd s a
pre rpush l x y z
pre zadd z 1 a 2 b
spop s
blpop l 0
brpop l 0
lmpop 1 l LEFT COUNT 5
zmpop 1 z MIN COUNT 1
bzpopmax z 0
---
pre flushall
eval "redis.call('set','x','1') redis.call('set','y','2') return 1" 0
eval "redis.call('set','x','1') return 1" 0
eval "return redis.call('get','x')" 0
---
pre flushall
pre set k v PX 200
sleep 0.4
get k
---
pre flushall
pre set foo foo
pre set bar bar
set foo foo PXAT 1
config set lazyfree-lazy-server-del yes
set bar bar PXAT 1
config set lazyfree-lazy-server-del no
---
pre flushall
msetex 2 a 1 b 2 XX EX 100
msetex 2 a 1 b 2 EX 100
increx n BYINT 5
increx n BYINT 1 EX 100
increx n BYINT 1 EX 100 ENX
increx n BYINT 1 PERSIST
---
pre flushall
pre hset h f v
pre hpexpire h 100 FIELDS 1 f
sleep 0.3
hget h f
---
pre flushall
bg blpop l 0
rpush l x
bg blmove src dst LEFT RIGHT 0
rpush src x
bg bzpopmin z 0
zadd z 1 m
bg blmpop 0 1 l2 RIGHT COUNT 2
rpush l2 a b c
---
pre flushall
xadd s1 * f v
xadd s1 5-* f v
xadd s1 9-1 f v
xadd s2 NOMKSTREAM * f v
xadd s1 MAXLEN ~ 1 9000000000000-* f v
xadd s1 MAXLEN = 2 9000000000000-* f v
xadd s1 MINID ~ 0-1 9000000000001-* f v
xadd s1 MAXLEN ~ 2 LIMIT 10 9000000000001-* f v
xtrim s1 MAXLEN 1
xtrim s1 MAXLEN 5
xadd s4 IDMP p1 i1 * f v
xadd s4 IDMP p1 i1 * f v
xadd s5 IDMPAUTO p2 * f v
xadd s5 IDMPAUTO p2 * f v
---
pre flushall
pre config set stream-node-max-entries 5
xadd s3 1-1 f v
xadd s3 2-1 f v
xadd s3 3-1 f v
xadd s3 4-1 f v
xadd s3 5-1 f v
xadd s3 6-1 f v
xadd s3 7-1 f v
xadd s3 8-1 f v
xadd s3 9-1 f v
xadd s3 10-1 f v
xadd s3 11-1 f v
xadd s3 12-1 f v
xtrim s3 MAXLEN ~ 6
xtrim s3 MAXLEN ~ 6
xtrim s3 MINID ~ 11-0
xadd s3 MINID ~ 12-0 13-* f v
xadd s3 MAXLEN ~ 1 ACKED 13-* f v
xadd s3 MAXLEN ~ 1 13-* f v
---
pre flushall
pre config set stream-node-max-entries 100
pre hset h a 1 b 2 c 3
hexpire h 100 fields 2 a nosuch
hpexpire h 100000 fields 1 b
hexpireat h 4000000000 fields 1 c
hpexpireat h 4000000000123 NX fields 1 c
hpersist h fields 1 a
hsetex h EX 100 fields 1 d 4
hsetex h PX 100000 fields 2 e 5 f 6
hsetex h EXAT 4000000000 fields 1 g 7
hsetex h KEEPTTL fields 1 d 44
hsetex h fields 1 i 9
hgetex h EX 100 fields 1 b
hgetex h PXAT 4000000000123 fields 1 b
hgetex h PERSIST fields 1 b
hgetex h fields 1 b
hgetdel h fields 1 e
hexpire h 0 fields 1 c
hpexpire h 100000 fields 1 nosuch
hincrbyfloat h n 1.5
hincrbyfloat h n 0.25
hsetex h PXAT 1 fields 1 old 1
---
pre flushall
pre sadd s a b c
sexpire s 100 members 2 a nosuch
spexpire s 100000 members 1 b
sexpireat s 4000000000 members 1 c
spersist s members 1 a
saddex s EX 100 members 1 d
saddex s PX 100000 members 2 e f
saddex s EXAT 4000000000 members 1 g
saddex s KEEPTTL members 1 d
saddex s members 1 h
sexpire s 0 members 1 c
---
pre flushall
xadd s 1-1 a 1
xadd s 2-1 b 2
xadd s 3-1 c 3
xgroup create s g 0
xreadgroup group g c1 count 1 streams s >
xreadgroup group g c1 streams s >
xreadgroup group g c2 streams s >
xreadgroup group g c1 streams s 0
xadd s 4-1 d 4
xreadgroup group g c3 noack streams s >
xclaim s g c2 0 1-1
xclaim s g c4 0 2-1 JUSTID
xclaim s g c7 0 9-9
xautoclaim s g c5 0 0-0 COUNT 10
xdel s 3-1
xautoclaim s g c6 0 0-0
xack s g 1-1
xgroup setid s g 0
xgroup createconsumer s g c8
xgroup delconsumer s g c8
del s
---
pre flushall
pre set b x
bitfield b set u8 0 255 get u8 0
bitfield b overflow fail incrby u8 0 10 incrby u4 8 1
bitfield b overflow sat incrby u8 0 10
bitfield b get u8 0
bitfield b overflow fail incrby u8 0 300
bitfield_ro b get u8 0
setbit b 100 1
setrange b 2 zz
append b q
---
pre flushall
pre zadd src 1 a 2 b 3 c
pre rpush ls 1 2 3 4 5
bzmove src dst MAX 0 COUNT 2
bzmove src dst MIN 0
zmove src dst MIN
blmovem ls ld left right 0 count 2 bulk
blmovem ls ld right left 0 exactly 2 obo
blmovem ls ld left left 0
IN
cat > "$WORK/gold" <<'GOLD'
RDB checksum holds
SELECT 0
set foo bar
set foo bar PXAT <ms>
SET foo bar PXAT <ms>
set foo bar KEEPTTL
SET foo v PXAT <ms>
SET foo v PXAT <ms>
SET foo w
PEXPIREAT foo <ms>
PEXPIREAT foo 4000000000000
pexpireat foo 4000000000000
PEXPIREAT foo <ms>
PERSIST foo
DEL foo
del bar
SET f 1.5 KEEPTTL
set k v PXAT 4000000000000
PEXPIREAT k 4000000001000
PEXPIREAT k 4000000002123
PEXPIREAT k 4000000003000 GT
DEL k
---
RDB checksum holds
MULTI
SELECT 0
set a 1
set b 2
EXEC
set c 3
publish ch msg
---
RDB checksum holds
SELECT 0
SREM s a
LPOP l
RPOP l
LPOP l 1
ZPOPMIN z 1
ZPOPMAX z
---
RDB checksum holds
MULTI
SELECT 0
set x 1
set y 2
EXEC
set x 1
---
RDB checksum holds
SELECT 0
DEL k
---
RDB checksum holds
SELECT 0
DEL foo
UNLINK bar
---
RDB checksum holds
SELECT 0
msetex 2 a 1 b 2 PXAT <ms>
SET n 5 KEEPTTL
SET n 6 PXAT <ms>
SET n 7 KEEPTTL
SET n 8
---
RDB checksum holds
SELECT 0
HDEL h f
---
RDB checksum holds
SELECT 0
rpush l x
LPOP l
rpush src x
LMOVE src dst LEFT RIGHT
zadd z 1 m
ZPOPMIN z
rpush l2 a b c
RPOP l2 2
---
RDB checksum holds
SELECT 0
xadd s1 <ms>-0 f v
xadd s1 MAXLEN = 2 9000000000000-0 f v
xadd s1 MAXLEN = 2 9000000000000-1 f v
xadd s1 MINID = 9000000000000-0 9000000000001-0 f v
xadd s1 MAXLEN = 4 LIMIT 10 9000000000001-1 f v
xtrim s1 MAXLEN 1
xadd s4 IDMP p1 i1 <ms>-0 f v
xadd s4 IDMP p1 i1 * f v
xadd s5 IDMPAUTO p2 <ms>-0 f v
xadd s5 IDMPAUTO p2 * f v
---
RDB checksum holds
SELECT 0
xadd s3 1-1 f v
xadd s3 2-1 f v
xadd s3 3-1 f v
xadd s3 4-1 f v
xadd s3 5-1 f v
xadd s3 6-1 f v
xadd s3 7-1 f v
xadd s3 8-1 f v
xadd s3 9-1 f v
xadd s3 10-1 f v
xadd s3 11-1 f v
xadd s3 12-1 f v
xtrim s3 MAXLEN = 7
xtrim s3 MINID = 10-2
xadd s3 MINID = 11-1 13-0 f v
xadd s3 MAXLEN = 1 ACKED 13-1 f v
xadd s3 MAXLEN = 2 13-2 f v
---
RDB checksum holds
SELECT 0
HPEXPIREAT h <ms> fields 1 a
HPEXPIREAT h <ms> fields 1 b
HPEXPIREAT h 4000000000000 fields 1 c
hpersist h fields 1 a
hsetex h PXAT <ms> fields 1 d 4
hsetex h PXAT <ms> fields 2 e 5 f 6
hsetex h PXAT 4000000000000 fields 1 g 7
hsetex h KEEPTTL fields 1 d 44
hsetex h fields 1 i 9
HPEXPIREAT h <ms> FIELDS 1 b
HPEXPIREAT h 4000000000123 FIELDS 1 b
HPERSIST h FIELDS 1 b
HDEL h e
HDEL h c
HSETEX h KEEPTTL FIELDS 1 n 1.5
HSETEX h KEEPTTL FIELDS 1 n 1.75
HDEL h old
---
RDB checksum holds
SELECT 0
SPEXPIREAT s <ms> members 1 a
SPEXPIREAT s <ms> members 1 b
SPEXPIREAT s 4000000000000 members 1 c
spersist s members 1 a
saddex s PXAT <ms> members 1 d
saddex s PXAT <ms> members 2 e f
saddex s PXAT 4000000000000 members 1 g
saddex s members 1 h
SREM s c
---
RDB checksum holds
SELECT 0
xadd s 1-1 a 1
xadd s 2-1 b 2
xadd s 3-1 c 3
xgroup create s g 0
MULTI
XCLAIM s g c1 0 1-1 TIME <ms> RETRYCOUNT 1 FORCE JUSTID LASTID 0-0
XGROUP SETID s g 1-1 ENTRIESREAD 1
EXEC
MULTI
XCLAIM s g c1 0 2-1 TIME <ms> RETRYCOUNT 1 FORCE JUSTID LASTID 1-1
XCLAIM s g c1 0 3-1 TIME <ms> RETRYCOUNT 1 FORCE JUSTID LASTID 1-1
XGROUP SETID s g 3-1 ENTRIESREAD 3
EXEC
XGROUP CREATECONSUMER s g c2
xadd s 4-1 d 4
MULTI
XGROUP SETID s g 4-1 ENTRIESREAD 4
XGROUP CREATECONSUMER s g c3
EXEC
XCLAIM s g c2 0 1-1 TIME <ms> RETRYCOUNT 3 FORCE JUSTID LASTID 4-1
XCLAIM s g c4 0 2-1 TIME <ms> RETRYCOUNT 2 FORCE JUSTID LASTID 4-1
XGROUP CREATECONSUMER s g c7
MULTI
XCLAIM s g c5 0 1-1 TIME <ms> RETRYCOUNT 4 FORCE JUSTID LASTID 4-1
XCLAIM s g c5 0 2-1 TIME <ms> RETRYCOUNT 3 FORCE JUSTID LASTID 4-1
XCLAIM s g c5 0 3-1 TIME <ms> RETRYCOUNT 3 FORCE JUSTID LASTID 4-1
EXEC
xdel s 3-1
MULTI
XCLAIM s g c6 0 1-1 TIME <ms> RETRYCOUNT 5 FORCE JUSTID LASTID 4-1
XCLAIM s g c6 0 2-1 TIME <ms> RETRYCOUNT 4 FORCE JUSTID LASTID 4-1
XCLAIM s g c5 0 3-1 TIME <ms> RETRYCOUNT 3 FORCE JUSTID LASTID 4-1
EXEC
xack s g 1-1
xgroup setid s g 0
xgroup createconsumer s g c8
xgroup delconsumer s g c8
del s
---
RDB checksum holds
SELECT 0
bitfield b set u8 0 255 get u8 0
bitfield b overflow fail incrby u8 0 10 incrby u4 8 1
setbit b 100 1
setrange b 2 zz
append b q
---
RDB checksum holds
SELECT 0
ZMOVE src dst MAX COUNT 2
ZMOVE src dst MIN
LMOVEM ls ld left right EXACTLY 2 BULK
LMOVEM ls ld right left EXACTLY 2 OBO
LMOVEM ls ld left left EXACTLY 1 BULK
---
GOLD
python3 "$WORK/replstream.py" "$P" < "$WORK/cases" > "$WORK/got" 2>&1
n=0; blk=1
while IFS= read -r want; do
    n=$((n+1))
    got=$(sed -n "${n}p" "$WORK/got")
    eq "block $blk line $n" "$got" "$want"
    [ "$want" = "---" ] && blk=$((blk+1))
done < "$WORK/gold"
eq "nothing past the expected stream" "$(sed -n "$((n+1)),\$p" "$WORK/got" | paste -sd'|')" ""

# ─── PSYNC, REPLCONF and INFO ──────────────────────────────────────────────
# The first line a raw link hears for the commands given (redis-cli would turn itself into a replica on SYNC).
raw() {
    printf "$2" | timeout 3 python3 -c '
import socket,sys
s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(sys.stdin.buffer.read()); s.settimeout(1)
b=b""
try:
    while True:
        d=s.recv(4096)
        if not d: break
        b+=d
except Exception: pass
print(b.split(b"\r\n")[int(sys.argv[2])].decode(errors="replace"))' "$1" "${3:-0}"
}
r=$(raw "$P" 'PSYNC ? -1\r\n')
case "$r" in "+FULLRESYNC "????????????????????????????????????????" "*) ok "PSYNC answers FULLRESYNC with a 40-hex id" ;;
    *) bad "PSYNC" "expected +FULLRESYNC <replid> <offset>" "got: $r" ;; esac
eq "REPLCONF listening-port"   "$(redis-cli -p "$P" replconf listening-port 6380 2>&1)" "OK"
eq "REPLCONF capa twice"       "$(redis-cli -p "$P" replconf capa eof capa psync2 2>&1)" "OK"
eq "REPLCONF odd count"        "$(redis-cli -p "$P" replconf listening-port 2>&1)" "ERR syntax error"
eq "REPLCONF unknown option"   "$(redis-cli -p "$P" replconf nope 1 2>&1)" "ERR Unrecognized REPLCONF option: nope"
eq "SYNC inside MULTI"         "$(raw "$P" 'MULTI\r\nSYNC\r\nDISCARD\r\n' 1)" "-ERR Command not allowed inside a transaction"
r=$(raw "$PS" 'SYNC\r\n')
case "$r" in -ERR*) ok "a sharded cache refuses SYNC" ;; *) bad "shards" "expected an error" "got: ${r:0:80}" ;; esac

eq "SAVE inside MULTI aborts EXEC" "$(raw "$P" 'MULTI\r\nSAVE\r\nEXEC\r\n' 2)" \
                                 "-EXECABORT Transaction discarded because of previous errors."

# ─── expired_keys counts a lazy expiry; PEXPIRETIME is the PEXPIREAT ─────
redis-cli -p "$P" flushall >/dev/null
redis-cli -p "$P" debug set-active-expire 0 >/dev/null
ek() { redis-cli -p "$P" info stats | tr -d '\r' | sed -n 's/^expired_keys://p'; }
b=$(ek); redis-cli -p "$P" set ek v PX 50 >/dev/null; sleep 0.2
eq "an expired key read is nil"      "$(redis-cli -p "$P" get ek)" ""
eq "and counted in expired_keys"     "$(ek)" "$((b + 1))"
redis-cli -p "$P" debug set-active-expire 1 >/dev/null
miss=0
for i in $(seq 1 200); do
    at=$((4000000000000 + i * 7))
    redis-cli -p "$P" set n1x v PXAT "$at" >/dev/null
    [ "$(redis-cli -p "$P" pexpiretime n1x)" = "$at" ] || miss=$((miss + 1))
    redis-cli -p "$P" pexpireat n1x "$((at + 1))" >/dev/null
    [ "$(redis-cli -p "$P" pexpiretime n1x)" = "$((at + 1))" ] || miss=$((miss + 1))
done
eq "PEXPIRETIME is the deadline SET PXAT and PEXPIREAT set, 400 times" "$miss" "0"

# ─── a real redis-server follows the cache ─────────────────────────────────
# The forms for a field's and a member's deadline are 8.12's, so an older redis-server refuses the file as it would 8.12's own.
RS=${REDIS_SERVER:-redis-server}
RSV=$("$RS" --version 2>/dev/null | sed -n 's/.* v=\([0-9]*\)\.\([0-9]*\)\..*/\1 \2/p')
if [ -n "$RSV" ] && read -r rmaj rmin <<<"$RSV" && [ "$rmaj" -gt 8 -o \( "$rmaj" -eq 8 -a "$rmin" -ge 12 \) ]; then
    redis-cli -p "$P" flushall >/dev/null
    redis-cli -p "$P" set s1 hello >/dev/null
    redis-cli -p "$P" set n1 12345 >/dev/null
    redis-cli -p "$P" set big "$(head -c 20000 /dev/zero | tr '\0' x)" >/dev/null
    redis-cli -p "$P" set t1 v EX 1000 >/dev/null
    redis-cli -p "$P" rpush l1 a b c >/dev/null
    redis-cli -p "$P" sadd st1 x y >/dev/null
    redis-cli -p "$P" hset h1 f1 v1 f2 v2 >/dev/null
    redis-cli -p "$P" zadd z1 1.5 a -2 b >/dev/null
    # A field and a member with a deadline of their own, which only Redis's own forms for them carry.
    redis-cli -p "$P" hset hf a 1 b 2 >/dev/null
    redis-cli -p "$P" hexpire hf 1000 fields 1 b >/dev/null
    redis-cli -p "$P" sadd sm a b >/dev/null
    redis-cli -p "$P" sexpire sm 1000 members 1 b >/dev/null
    mkdir -p "$WORK/r"
    "$RS" --port "$RP" --dir "$WORK/r" --save '' --appendonly no --daemonize yes --logfile "$WORK/r/log" \
        --replicaof 127.0.0.1 "$P" >/dev/null 2>&1
    for _ in $(seq 1 100); do
        redis-cli -p "$RP" info replication 2>/dev/null | grep -q "master_link_status:up" && break; sleep 0.1
    done
    eq "the replica's link is up"     "$(redis-cli -p "$RP" info replication | tr -d '\r' | grep master_link_status)" \
                                      "master_link_status:up"
    eq "INFO counts the replica"      "$(redis-cli -p "$P" info replication | tr -d '\r' | grep connected_slaves)" \
                                      "connected_slaves:1"
    eq "it loaded every key"          "$(redis-cli -p "$RP" dbsize)" "10"
    eq "a string"                     "$(redis-cli -p "$RP" get s1)" "hello"
    eq "an integer"                   "$(redis-cli -p "$RP" get n1)" "12345"
    eq "a 20000-byte value"           "$(redis-cli -p "$RP" strlen big)" "20000"
    t=$(redis-cli -p "$RP" ttl t1); [ "$t" -gt 990 ] 2>/dev/null && ok "its deadline" || bad "ttl" "expected > 990" "got $t"
    eq "a list"                       "$(redis-cli -p "$RP" lrange l1 0 -1 | paste -sd,)" "a,b,c"
    eq "a set"                        "$(redis-cli -p "$RP" smembers st1 | sort | paste -sd,)" "x,y"
    eq "a hash"                       "$(redis-cli -p "$RP" hgetall h1 | paste -sd,)" "f1,v1,f2,v2"
    eq "a sorted set"                 "$(redis-cli -p "$RP" zrange z1 0 -1 withscores | paste -sd,)" "b,-2,a,1.5"
    t=$(redis-cli -p "$RP" httl hf fields 2 a b | paste -sd,)
    case "$t" in -1,99[0-9]|-1,1000) ok "a hash field's deadline" ;; *) bad "httl" "expected -1,~1000" "got $t" ;; esac
    t=$(redis-cli -p "$RP" sttl sm members 2 a b | paste -sd,)
    case "$t" in -1,99[0-9]|-1,1000) ok "a set member's deadline" ;; *) bad "sttl" "expected -1,~1000" "got $t" ;; esac
    eq "beside the others"            "$(redis-cli -p "$RP" hmget hf a b | paste -sd,)|$(redis-cli -p "$RP" smembers sm | sort | paste -sd,)" \
                                      "1,2|a,b"
    redis-cli -p "$P" set w1 after >/dev/null
    redis-cli -p "$P" del s1 >/dev/null
    redis-cli -p "$P" expire n1 500 >/dev/null
    redis-cli -p "$P" eval "redis.call('lpush','l1','z') redis.call('hdel','h1','f1') return 1" 0 >/dev/null
    for _ in $(seq 1 50); do [ "$(redis-cli -p "$RP" get w1)" = "after" ] && break; sleep 0.1; done
    sleep 0.2
    eq "a write after the sync"       "$(redis-cli -p "$RP" get w1)" "after"
    eq "a DEL"                        "$(redis-cli -p "$RP" exists s1)" "0"
    t=$(redis-cli -p "$RP" ttl n1); [ "$t" -gt 490 ] 2>/dev/null && ok "an EXPIRE" || bad "expire" "expected > 490" "got $t"
    eq "a script's effects"           "$(redis-cli -p "$RP" lrange l1 0 -1 | paste -sd,)|$(redis-cli -p "$RP" hkeys h1)" \
                                      "z,a,b,c|f2"
    redis-cli -p "$RP" shutdown nosave >/dev/null 2>&1
else
    echo "  (no redis-server 8.12 or later (${RSV:-none}; REDIS_SERVER names one) — the replica arm did not run)"
fi

echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
