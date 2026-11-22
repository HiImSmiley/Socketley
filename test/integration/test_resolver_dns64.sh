#!/usr/bin/env bash
# Integration test: --dns64 (RFC 6147, RFC 6052), ipv4only.arpa (RFC 7050), a group's aaaa=off, and ECS for the zones
# a policy names (RFC 7871).
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   embed     192.0.2.33 under each prefix length RFC 6052 2.4 lists, the u octet (bits 64-71) left zero
#   which     a name with an AAAA of its own keeps it; one with only a mapped AAAA (::ffff:0:0/96) is synthesized; a
#             CNAME to an A-only name keeps its CNAME and gets the AAAA; CD asks for the real answer (NODATA);
#             dns64-exclude names are not synthesized; the second ask (from the cache path) is the same
#   arpa      ipv4only.arpa answers 192.0.0.170/171, and its AAAA under the prefix, or NODATA without --dns64
#   aaaa=off  a group's AAAA questions answered empty
#   ecs       a zone the policy names is asked with a public client's /24; a private client's question carries none;
#             two public clients of different /24s both reach the authority (no shared cache)
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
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

echo "=== Integration: DNS64, ipv4only.arpa, aaaa=off, ECS ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_dns64
T="$SOCKETLEY_TMPD"
RS="d32 d40 d48 d56 d64 d96 dwk plain legacy ecs"
ECS_PID=""
cleanup() {
    [ -n "$ECS_PID" ] && kill "$ECS_PID" 2>/dev/null
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

export LAB_EXAMPLE_EXTRA='v4only IN A 192.0.2.33
mapped IN A 192.0.2.5
mapped IN AAAA ::ffff:192.0.2.5
cn IN CNAME v4only
skip IN A 192.0.2.44'
# cdn.lab: a server of the test's own that writes down the ECS option of every question it is asked.
export LAB_TLD_EXTRA='cdn IN NS ns.cdn
ns.cdn IN A 127.0.0.44'
ip addr add 127.0.0.44/32 dev lo 2>/dev/null
# Clients with public addresses, which is who ECS is for (the documentation blocks are not public; these exist only
# inside the test's network namespace).
ip addr add 11.1.1.10/32 dev lo 2>/dev/null
ip addr add 12.2.2.10/32 dev lo 2>/dev/null

python3 - "$T/ecs.log" >/dev/null 2>&1 <<'PY' &
import socket, struct, sys
log = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.44", 53))
while True:
    m, peer = s.recvfrom(4096)
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
    off = 12
    while m[off]: off += 1 + m[off]
    qend = off + 5
    qtype = struct.unpack(">H", m[off + 1:off + 3])[0]
    ecs = "none"
    at = qend
    for _ in range(ar):
        while m[at]: at += 1 + m[at]
        at += 1
        t, cls, ttl, rdlen = struct.unpack(">HHIH", m[at:at + 10]); at += 10
        if t == 41:
            o = at
            while o < at + rdlen:
                code, ln = struct.unpack(">HH", m[o:o + 4])
                if code == 8:
                    fam, src, scope = struct.unpack(">HBB", m[o + 4:o + 8])
                    addr = m[o + 8:o + 4 + ln] + bytes(4)
                    ecs = "%d.%d.%d.0/%d" % (addr[0], addr[1], addr[2], src) if fam == 1 else "v6/%d" % src
                o += 4 + ln
        at += rdlen
    labels, o = [], 12
    while m[o]:
        labels.append(m[o + 1:o + 1 + m[o]].decode(errors="replace").lower()); o += 1 + m[o]
    with open(log, "a") as f:
        f.write("%s %d %s\n" % (".".join(labels), qtype, ecs))
    # The question back, with A 192.0.2.99 for an A and nothing more, no OPT: the scope says nothing.
    a = m[:2] + struct.pack(">HHHHH", 0x8400, 1, 1 if qtype == 1 else 0, 0, 0) + m[12:qend]
    if qtype == 1:
        a += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 99])
    s.sendto(a, peer)
PY
ECS_PID=$!

q() { dig +tries=1 +time=5 @127.0.0.1 -p "$1" "${@:2}" +short 2>/dev/null; }

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# ── embed: RFC 6052 2.4's table ─────────────────────────────────────────────
port=5340
declare -A want=(
    [d32]="2001:db8::/32 2001:db8:c000:221::"
    [d40]="2001:db8:100::/40 2001:db8:1c0:2:21::"
    [d48]="2001:db8:122::/48 2001:db8:122:c000:2:2100::"
    [d56]="2001:db8:122:300::/56 2001:db8:122:3c0:0:221::"
    [d64]="2001:db8:122:344::/64 2001:db8:122:344:c0:2:2100:0"
    [d96]="2001:db8:122:344::/96 2001:db8:122:344::c000:221"
)
for r in d32 d40 d48 d56 d64 d96; do
    port=$((port + 1))
    read -r prefix addr <<<"${want[$r]}"
    "$BIN" create dns "$r" -p "$port" --bind 127.0.0.1 --recursion local --dns64 "$prefix" -s >/dev/null 2>&1
    lab_wait 127.0.0.1 "$port" || { bad "$r came up" "$(tail -3 "$SOCKETLEY_DLOG")"; continue; }
    expect "192.0.2.33 under $prefix" "$(q "$port" v4only.example.lab AAAA)" "$addr"
done

# ── which names: the well-known prefix ──────────────────────────────────────
printf 'dns64-exclude skip.example.lab\n' > "$T/wk.policy"
"$BIN" create dns dwk -p 5350 --bind 127.0.0.1 --recursion local --dns64 --policy "$T/wk.policy" -s >/dev/null 2>&1
lab_wait 127.0.0.1 5350 || { echo "  FATAL: dwk never bound"; exit 2; }
expect "--dns64 alone is 64:ff9b::/96" "$(q 5350 v4only.example.lab AAAA)" "64:ff9b::c000:221"
expect "the second ask, from the cache path, the same" "$(q 5350 v4only.example.lab AAAA)" "64:ff9b::c000:221"
expect "a name's own AAAA is kept" "$(q 5350 www.example.lab AAAA)" "2001:db8::1"
expect "a mapped AAAA is no AAAA: synthesized" "$(q 5350 mapped.example.lab AAAA)" "64:ff9b::c000:205"
expect "a CNAME to an A-only name keeps the CNAME" "$(q 5350 cn.example.lab AAAA | head -1)" "v4only.example.lab."
expect "and gets the AAAA" "$(q 5350 cn.example.lab AAAA | tail -1)" "64:ff9b::c000:221"
expect "CD asks for the real answer: none" "$(q 5350 v4only.example.lab AAAA +cd)" ""
expect "dns64-exclude: none" "$(q 5350 skip.example.lab AAAA)" ""
# A worker publishes its figures every quarter second.
sleep 1
atleast=$("$BIN" stats dwk 2>/dev/null | awk -F: '$1=="dns64_synthesized"{s+=$2} END{print s+0}'; )
if [ "${atleast:-0}" -ge 3 ]; then ok "counted as dns64_synthesized"; else bad "counted as dns64_synthesized" "${atleast:-}"; fi

# ── ipv4only.arpa ───────────────────────────────────────────────────────────
expect "ipv4only.arpa A" "$(q 5350 ipv4only.arpa A | sort | tr '\n' ' ')" "192.0.0.170 192.0.0.171 "
expect "ipv4only.arpa AAAA under the prefix" "$(q 5350 ipv4only.arpa AAAA | sort | tr '\n' ' ')" \
    "64:ff9b::c000:aa 64:ff9b::c000:ab "
"$BIN" create dns plain -p 5351 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 5351
expect "without --dns64, ipv4only.arpa has no AAAA" "$(q 5351 ipv4only.arpa AAAA)" ""
expect "and no AAAA is made" "$(q 5351 v4only.example.lab AAAA)" ""

# ── aaaa=off ────────────────────────────────────────────────────────────────
printf 'group legacy aaaa=off\nclient 127.0.0.0/8 legacy\n' > "$T/legacy.policy"
"$BIN" create dns legacy -p 5352 --bind 127.0.0.1 --recursion local --policy "$T/legacy.policy" -s >/dev/null 2>&1
lab_wait 127.0.0.1 5352
expect "a group with aaaa=off gets no AAAA" "$(q 5352 www.example.lab AAAA)" ""
has "and NOERROR" "$(dig +tries=1 +time=5 @127.0.0.1 -p 5352 www.example.lab AAAA 2>/dev/null)" "status: NOERROR"
expect "its A as before" "$(q 5352 www.example.lab A)" "198.18.0.1"

# ── ECS ─────────────────────────────────────────────────────────────────────
printf 'ecs cdn.lab\n' > "$T/ecs.policy"
"$BIN" create dns ecs -p 53 --bind 127.0.0.1 --recursion 127.0.0.0/8,11.1.1.0/24,12.2.2.0/24 \
    --policy "$T/ecs.policy" -s >/dev/null 2>&1
lab_wait 127.0.0.1 53
dig +tries=1 +time=5 -b 11.1.1.10 @127.0.0.1 img.cdn.lab A +short >/dev/null 2>&1
dig +tries=1 +time=5 -b 12.2.2.10 @127.0.0.1 img.cdn.lab A +short >/dev/null 2>&1
dig +tries=1 +time=5 -b 127.0.0.1 @127.0.0.1 local.cdn.lab A +short >/dev/null 2>&1
log=$(cat "$T/ecs.log" 2>/dev/null)
has "a public client's /24 goes to the zone's server" "$log" "img.cdn.lab 1 11.1.1.0/24"
has "another's /24 is asked for again, not taken from a cache" "$log" "img.cdn.lab 1 12.2.2.0/24"
has "a private client's question carries none" "$log" "local.cdn.lab 1 none"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
