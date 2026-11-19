#!/usr/bin/env bash
# Integration test: the clients people use get what they ask for from a dns runtime resolving for them: dig over
# UDP and TCP, glibc's getaddrinfo through /etc/resolv.conf (getent), and a raw client setting EDNS sizes and DO.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   types      A, AAAA, a CNAME chain of three, MX, TXT, SRV, PTR, each with the answer the zone holds
#   size       an answer of 40 TXT records: truncated over UDP within the size the client offers (512 without
#              EDNS, the client's own below 1232), whole over TCP, and whole when dig retries it over TCP itself;
#              one of 900 bytes truncated without EDNS and whole within 1232
#   glibc      getent ahostsv4/ahostsv6 through the namespace's /etc/resolv.conf, an alias and a name that is not there
#   DO         a client with DO on an unsigned zone gets no RRSIG and no AD, and its EDNS is answered with EDNS
#
# Everything is asked of a namespace of the test's own (lib_lab_dns.sh): nothing goes to the internet.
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
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: the resolver's clients ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_clients
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
# Made before the lab, so it iterates from the root rather than asking the machine's own zones directly.
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
lab_resolv_conf || { echo "  SKIP: /etc/resolv.conf could not be bound in the namespace"; exit 0; }

q() { dig +tries=1 +time=5 @127.0.0.1 "$@" 2>&1; }

# ── types ───────────────────────────────────────────────────────────────────
expect "A" "$(q +short www.example.lab A)" "198.18.0.1"
expect "AAAA" "$(q +short www.example.lab AAAA)" "2001:db8::1"
expect "a chain of three aliases ends in the address" "$(q +short chain1.example.lab A | tail -1)" "198.18.0.1"
expect "and every link is in the answer" "$(q chain1.example.lab A +noall +answer | grep -c CNAME)" 3
expect "an alias into another zone is followed" "$(q +short far.example.lab A | tail -1)" "198.18.1.7"
expect "MX" "$(q +short example.lab MX)" "10 mail.example.lab."
expect "TXT" "$(q +short example.lab TXT)" '"v=spf1 -all"'
expect "SRV" "$(q +short _sip._tcp.example.lab SRV)" "10 60 5060 sip.example.lab."
expect "PTR, from a reverse zone whose server has no glue" "$(q +short -x 198.18.0.1)" "www.example.lab."
has "a name that is not there is NXDOMAIN" "$(q nope.example.lab A)" "status: NXDOMAIN"
has "a type a name lacks is NOERROR" "$(q mail.example.lab AAAA)" "status: NOERROR"

# ── size ────────────────────────────────────────────────────────────────────
out=$(q +ignore +bufsize=1232 big.example.lab TXT)
has "forty TXT records do not fit UDP: TC" "$out" " tc"
expect "and nothing past the question is sent" "$(printf '%s\n' "$out" | grep -c 'record number')" 0
expect "dig retries over TCP and gets them all" "$(q big.example.lab TXT +noall +answer | grep -c 'record number')" 40
expect "over TCP from the start, all forty" "$(q +tcp big.example.lab TXT +noall +answer | grep -c 'record number')" 40
size_of() { python3 - "$@" <<'PY'
import socket, struct, sys
name, qtype, edns = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
q = struct.pack("!HHHHHH", 0x7777, 0x0100, 1, 0, 0, 1 if edns else 0)
q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
if edns:
    q += b"\0" + struct.pack("!HHIH", 41, edns, 0x8000 if len(sys.argv) > 4 else 0, 0)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(q, ("127.0.0.1", 53))
m, _ = s.recvfrom(65535)
an, ar = struct.unpack("!H", m[6:8])[0], struct.unpack("!H", m[10:12])[0]
print(len(m), (m[2] >> 1) & 1, an, ar, (m[3] >> 5) & 1)
PY
}
read -r len tc an ar ad <<<"$(size_of big.example.lab 16 0)"
if [ "$len" -le 512 ] && [ "$tc" = 1 ]; then ok "without EDNS the answer stays within 512 bytes, truncated"; else
    bad "without EDNS the answer stays within 512 bytes, truncated" "len $len tc $tc"; fi
expect "and carries no OPT" "$ar" 0
read -r len tc an ar ad <<<"$(size_of big.example.lab 16 800)"
if [ "$len" -le 800 ] && [ "$tc" = 1 ]; then ok "an EDNS size of 800 is kept to"; else bad "an EDNS size of 800 is kept to" "len $len tc $tc"; fi
expect "and is answered with an OPT" "$ar" 1
read -r len tc an ar ad <<<"$(size_of big.example.lab 16 65000)"
if [ "$len" -le 1232 ]; then ok "an offer above 1232 is held to 1232, a size that needs no fragments"; else
    bad "an offer above 1232 is held to 1232, a size that needs no fragments" "len $len"; fi
read -r len tc an ar ad <<<"$(size_of mid.example.lab 16 0)"
if [ "$tc" = 1 ] && [ "$len" -le 512 ]; then ok "an answer of 900 bytes without EDNS: truncated to 512"; else
    bad "an answer of 900 bytes without EDNS: truncated to 512" "len $len tc $tc"; fi
read -r len tc an ar ad <<<"$(size_of mid.example.lab 16 1232)"
expect "and with an EDNS size of 1232, whole" "$tc $an" "0 12"
read -r len tc an ar ad <<<"$(size_of www.example.lab 1 1232)"
expect "a small answer fits whole" "$tc $an" "0 1"

# ── glibc ───────────────────────────────────────────────────────────────────
expect "getaddrinfo for IPv4 through /etc/resolv.conf" "$(getent ahostsv4 www.example.lab | awk 'NR==1{print $1}')" "198.18.0.1"
expect "and for IPv6" "$(getent ahostsv6 www.example.lab | awk 'NR==1{print $1}')" "2001:db8::1"
expect "an alias resolves to its target's address" "$(getent ahostsv4 alias.example.lab | awk 'NR==1{print $1}')" "198.18.0.1"
getent hosts nope.example.lab >/dev/null; expect "a name that is not there is not found" "$?" 2

# ── DO ──────────────────────────────────────────────────────────────────────
out=$(q +dnssec www.example.lab A)
has "a client with DO is answered" "$out" "198.18.0.1"
lacks "an unsigned zone gives no RRSIG" "$out" "RRSIG"
lacks "and no AD" "$out" " ad;"
has "and its EDNS is answered with EDNS, DO given back" "$out" "flags: do;"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
