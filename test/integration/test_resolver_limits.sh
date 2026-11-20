#!/usr/bin/env bash
# Integration test: who a resolver answers, how much, and in what order over TCP.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   scopes       --recursion local answers this machine alone; lan also its private networks (10/8, 172.16/12) and
#                not a public source; a list of blocks the clients in them alone
#   open         --recursion wider than /8 or every address at once refused at create; a stranger is REFUSED, for an
#                ANY and for a question that would make a large answer alike, and the refusal is no larger than the
#                question, so a forged source gains nothing; a client's own ANY is answered small (RFC 8482)
#   rate         --rate-limit per client: one source past its allowance dropped over UDP, another source answered
#                meanwhile; over TCP the surplus answered REFUSED with EDE 18; the allowance back after a rest
#   order        many questions pipelined on one TCP connection: answers from the cache go out while a slow one is
#                still being asked, each under its own ID, and the slow one comes last, whole
#
# Sources are addresses of the namespace's lo (lib_lab_dns.sh): 127.0.0.x, 10.9.0.1, 172.16.5.1, 192.168.7.1, and
# 8.8.8.8 for a stranger, so nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: the resolver's limits ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

for a in 10.9.0.1 172.16.5.1 192.168.7.1 8.8.8.8 127.0.0.50; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_limits
T="$SOCKETLEY_TMPD"
RS="loc lan net rl wide"
FAKE=""
cleanup() {
    [ -n "$FAKE" ] && kill "$FAKE" 2>/dev/null
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# A forwarder that takes half a second over each answer, for the TCP order below.
FAKEDNS_ADDR=127.0.0.50 python3 "$HERE/lib_fake_dns.py" 5353 500 normal x.slow.lab=198.18.7.7 &
FAKE=$!

up() { "$BIN" create dns "$1" -p 53 --bind "$2" "${@:3}" -s >/dev/null 2>&1; lab_wait "$2" 53 || { echo "  FATAL: $1 never bound"; exit 2; }; }
up loc 127.0.0.1 --recursion local --forward slow.lab=127.0.0.50:5353
up lan 127.0.0.2 --recursion lan
up net 127.0.0.3 --recursion 192.168.7.0/24
# Its clients below are 127.0.0.x apart from one another, which lan does not take for this machine: named as a block.
up rl 127.0.0.4 --recursion lan,127.0.0.0/24 --rate-limit 5

# rcode of a question to $1 from source $2
rc() { dig +tries=1 +time=4 -b "$2" @"$1" "${3:-www.example.lab}" "${4:-A}" 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }

# ── scopes ──────────────────────────────────────────────────────────────────
expect "local: this machine is answered" "$(rc 127.0.0.1 127.0.0.1)" NOERROR
expect "local: a private network is not" "$(rc 127.0.0.1 10.9.0.1)" REFUSED
expect "lan: this machine is answered" "$(rc 127.0.0.2 127.0.0.1)" NOERROR
expect "lan: 10/8 is answered" "$(rc 127.0.0.2 10.9.0.1)" NOERROR
expect "lan: 172.16/12 is answered" "$(rc 127.0.0.2 172.16.5.1)" NOERROR
expect "lan: a public source is not" "$(rc 127.0.0.2 8.8.8.8)" REFUSED
expect "a block: a client in it is answered" "$(rc 127.0.0.3 192.168.7.1)" NOERROR
expect "a block: a private network outside it is not" "$(rc 127.0.0.3 10.9.0.1)" REFUSED
expect "a block: nor this machine, which it does not name" "$(rc 127.0.0.3 127.0.0.1)" REFUSED

# ── an open resolver ────────────────────────────────────────────────────────
for w in 0.0.0.0/0 ::/0 0.0.0.0/4 all; do
    out=$("$BIN" create dns wide -p 5399 --bind 127.0.0.9 --recursion "$w" 2>&1); code=$?
    "$BIN" remove wide >/dev/null 2>&1
    if [ "$code" -ne 0 ] && [ -n "$out" ]; then ok "--recursion $w is refused at create"; else
        bad "--recursion $w is refused at create" "rc $code: $out"; fi
done
sizes() { python3 - "$@" <<'PY'
import socket, struct, sys
to, src, name, qtype = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
q = struct.pack("!HHHHHH", 0x5151, 0x0100, 1, 0, 0, 1)
q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
q += b"\0" + struct.pack("!HHIH", 41, 4096, 0, 0)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(4)
s.sendto(q, (to, 53))
try:
    m, _ = s.recvfrom(65535)
    print(len(q), len(m), m[3] & 0x0F, struct.unpack("!H", m[6:8])[0], (m[2] >> 1) & 1)
except socket.timeout:
    print(len(q), 0, -1, 0, 0)
PY
}
read -r ql al rcode an tc <<<"$(sizes 127.0.0.2 8.8.8.8 example.lab 255)"
expect "a stranger's ANY is REFUSED" "$rcode $an" "5 0"
if [ "$al" -le "$ql" ]; then ok "and the refusal is no larger than the question ($al <= $ql)"; else
    bad "and the refusal is no larger than the question" "$al > $ql"; fi
read -r ql al rcode an tc <<<"$(sizes 127.0.0.2 8.8.8.8 big.example.lab 16)"
expect "a stranger's question for forty TXT records is REFUSED" "$rcode $an" "5 0"
if [ "$al" -le "$ql" ]; then ok "and amplifies nothing ($al <= $ql)"; else bad "and amplifies nothing" "$al > $ql"; fi
read -r ql al rcode an tc <<<"$(sizes 127.0.0.2 10.9.0.1 big.example.lab 16)"
if [ "$rcode" = 0 ] && [ "$tc" = 1 ]; then ok "the same question from a client is answered, truncated for TCP"; else
    bad "the same question from a client is answered, truncated for TCP" "rcode $rcode tc $tc, $al bytes"; fi
expect "and over TCP it is whole" \
    "$(dig +tries=1 +time=4 -b 10.9.0.1 @127.0.0.2 +tcp big.example.lab TXT +noall +answer | grep -c 'record number')" 40
read -r ql al rcode an tc <<<"$(sizes 127.0.0.2 10.9.0.1 example.lab 255)"
if [ "$rcode" = 0 ] && [ "$al" -le 512 ]; then ok "a client's ANY is answered small, RFC 8482 ($al bytes)"; else
    bad "a client's ANY is answered small, RFC 8482" "rcode $rcode, $al bytes"; fi

# ── rate ────────────────────────────────────────────────────────────────────
rc 127.0.0.4 127.0.0.10 >/dev/null   # into the cache, from a source the counts below do not use
out=$(python3 - <<'PY'
import socket, struct, time
def query(i, name="www.example.lab", edns=False):
    q = struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 1 if edns else 0) + b"".join(
        bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    # EDNS, so a refusal has where to say why.
    return q + (b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b"")
def send(src, n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(0.1)
    for i in range(n):
        s.sendto(query(i + 1), ("127.0.0.4", 53))
    return s
def count(*socks):
    got, end = [0] * len(socks), time.time() + 1.0
    while time.time() < end:
        for k, s in enumerate(socks):
            try:
                s.recvfrom(4096); got[k] += 1
            except socket.timeout:
                pass
    return got
def burst(src, n):
    return count(send(src, n))[0]
# Thirty from one client and, at once, three from another, which has an allowance of its own.
limited, other = count(send("127.0.0.9", 30), send("127.0.0.11", 3))
# TCP: ten pipelined on one connection from a third source.
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM); t.bind(("127.0.0.12", 0)); t.settimeout(3)
t.connect(("127.0.0.4", 53))
t.sendall(b"".join(struct.pack("!H", len(query(i, edns=True))) + query(i, edns=True) for i in range(1, 11)))
buf, answers = b"", []
end = time.time() + 3
while len(answers) < 10 and time.time() < end:
    try:
        d = t.recv(65536)
    except socket.timeout:
        break
    if not d:
        break
    buf += d
    while len(buf) >= 2 and len(buf) >= 2 + struct.unpack("!H", buf[:2])[0]:
        n = struct.unpack("!H", buf[:2])[0]; answers.append(buf[2:2 + n]); buf = buf[2 + n:]
ok = sum(1 for m in answers if m[3] & 0x0F == 0)
refused = sum(1 for m in answers if m[3] & 0x0F == 5)
def ede_of(m):
    # The info code of the EDE option in the OPT record, which is the message's last record here.
    at = 12
    while m[at]:
        at += 1 + m[at]
    at += 5
    for _ in range(sum(struct.unpack("!HHH", m[6:12]))):
        while m[at] and m[at] < 0xC0:
            at += 1 + m[at]
        at += 2 if m[at] >= 0xC0 else 1
        rtype, rlen = struct.unpack("!H", m[at:at + 2])[0], struct.unpack("!H", m[at + 8:at + 10])[0]
        rd = m[at + 10:at + 10 + rlen]
        at += 10 + rlen
        o = 0
        while rtype == 41 and o + 4 <= len(rd):
            code, olen = struct.unpack("!HH", rd[o:o + 4])
            if code == 15:
                return struct.unpack("!H", rd[o + 4:o + 6])[0]
            o += 4 + olen
    return -1
ede18 = sum(1 for m in answers if m[3] & 0x0F == 5 and ede_of(m) == 18)
time.sleep(1.2)
after = burst("127.0.0.9", 1)
print(limited, other, len(answers), ok, refused, ede18, after)
PY
)
read -r limited other tanswers tok trefused tede after <<<"$out"
expect "one client's burst of thirty over UDP: five answered, the rest dropped" "$limited" 5
expect "another client meanwhile is answered" "$other" 3
expect "over TCP every question is answered" "$tanswers" 10
expect "five within the allowance" "$tok" 5
expect "the rest REFUSED" "$trefused" 5
expect "each with EDE 18 (prohibited)" "$tede" 5
expect "after a rest the first client is answered again" "$after" 1

# ── order over TCP ──────────────────────────────────────────────────────────
rc 127.0.0.1 127.0.0.1 >/dev/null
out=$(python3 - <<'PY'
import socket, struct, time
def query(i, name):
    return struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
qs = [query(1, "x.slow.lab")] + [query(i, "www.example.lab") for i in range(2, 21)]
t = socket.create_connection(("127.0.0.1", 53), 5); t.settimeout(5)
t0 = time.time()
t.sendall(b"".join(struct.pack("!H", len(q)) + q for q in qs))
buf, got = b"", []
while len(got) < len(qs):
    try:
        d = t.recv(65536)
    except socket.timeout:
        break
    if not d:
        break
    buf += d
    while len(buf) >= 2 and len(buf) >= 2 + struct.unpack("!H", buf[:2])[0]:
        n = struct.unpack("!H", buf[:2])[0]; m = buf[2:2 + n]; buf = buf[2 + n:]
        got.append((struct.unpack("!H", m[:2])[0], m, time.time() - t0))
ids = [g[0] for g in got]
fast = [g[2] for g in got if g[0] != 1]
slow = [g for g in got if g[0] == 1]
addr = socket.inet_ntoa(slow[0][1][-4:]) if slow else "-"
print(len(got), int(sorted(ids) == list(range(1, 21))), ids.index(1) if 1 in ids else -1,
      int(bool(fast) and max(fast) < 0.4), addr, int(all(g[1][-4:] == bytes([198, 18, 0, 1]) for g in got if g[0] != 1)))
PY
)
read -r n allids slowat fastfirst addr right <<<"$out"
expect "twenty pipelined questions, twenty answers" "$n" 20
expect "each under its own ID, once" "$allids" 1
expect "the slow one comes last" "$slowat" 19
expect "the cached ones go out before the slow one is answered" "$fastfirst" 1
expect "the slow one is answered whole" "$addr" 198.18.7.7
expect "and every cached one with its own record" "$right" 1

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
