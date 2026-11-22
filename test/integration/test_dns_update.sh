#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an authoritative dns runtime takes RFC 2136 UPDATE signed with TSIG (RFC 8945) from its --keys, as
# nsupdate and an ACME client's rfc2136 provider send it; and its answers carry cookies and Extended DNS Errors.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   challenge  a key adds and deletes _acme-challenge TXT records, answered at once, on every shard
#   admin      a key without admin is refused anything else (an A record); an admin key adds and deletes one
#   refused    unsigned: REFUSED; a key the runtime has not: NOTAUTH (BADKEY); a wrong secret: NOTAUTH (BADSIG);
#              a name outside the zone: NOTZONE; a prerequisite: REFUSED
#   cookies    a client cookie answered with a 16-byte server cookie, the same for the same client within a second;
#              no OPT asked, none answered
#   ede        a name of no zone here REFUSED with EDE 20; AXFR over UDP REFUSED with EDE 18; CHAOS class REFUSED
#              with EDE 21; over UDP a refusal no larger than its question, the EDE left out where it would be
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: UPDATE with TSIG, cookies and EDE of an authoritative runtime ==="
for c in dig nsupdate; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required (bind9-dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate dns_update
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1980))
cleanup() { "$BIN" stop ns >/dev/null 2>&1; "$BIN" remove ns >/dev/null 2>&1; daemon_stop; }
trap cleanup EXIT

cat > "$T/example.zone" <<'EOF'
$ORIGIN example.test.
$TTL 300
@    IN SOA ns1 hostmaster ( 1 1800 900 604800 60 )
     IN NS  ns1
ns1  IN A   127.0.0.1
www  IN A   192.0.2.1
EOF
ACME=acmeacmeacmeacmeacmeacmeacmeacme
ADMIN=adminadminadminadminadminadmin12
printf 'acme %s\nboss %s admin\n' "$ACME" "$ADMIN" > "$T/keys"
chmod 600 "$T/keys"
b64() { printf %s "$1" | base64 -w0; }

daemon_start "$BIN"
"$BIN" create dns ns -p "$P" --bind 127.0.0.1 --zone "$T/example.zone" --keys "$T/keys" --shards 2 --proxy none \
    --rrl 0 -s >/dev/null 2>&1
for _ in $(seq 1 50); do dig +tries=1 +time=1 @127.0.0.1 -p "$P" example.test SOA +short 2>/dev/null | grep -q ns1 && break; sleep 0.1; done

q() { dig +tries=1 +time=3 @127.0.0.1 -p "$P" "$@" +short 2>/dev/null; }
upd() { local key=$1; shift; printf 'server 127.0.0.1 %s\nzone example.test\n%s\nsend\n' "$P" "$*" | \
    nsupdate ${key:+-y "$key"} 2>&1; }
until_q() { local want=$1 i; shift; for i in $(seq 1 20); do [ "$(q "$@")" = "$want" ] && return 0; sleep 0.1; done; return 1; }

# ── challenge ───────────────────────────────────────────────────────────────
out=$(upd "hmac-sha256:acme:$(b64 "$ACME")" "update add _acme-challenge.www.example.test. 60 TXT token-1")
lacks "a challenge added with the acme key" "$out" "failed"
if until_q '"token-1"' _acme-challenge.www.example.test TXT; then ok "answered at once"; else
    bad "answered at once" "$(q _acme-challenge.www.example.test TXT)"; fi
n=0; for _ in $(seq 1 20); do [ "$(q _acme-challenge.www.example.test TXT)" = '"token-1"' ] && n=$((n+1)); done
expect "by every shard" "$n" "20"
out=$(upd "hmac-sha512:acme:$(b64 "$ACME")" "update delete _acme-challenge.www.example.test. TXT \"token-1\"")
lacks "deleted again, over HMAC-SHA512" "$out" "failed"
if until_q '' _acme-challenge.www.example.test TXT; then ok "and gone"; else bad "and gone" "$(q _acme-challenge.www.example.test TXT)"; fi

# ── admin ───────────────────────────────────────────────────────────────────
has "an A record with the acme key: REFUSED" \
    "$(upd "hmac-sha256:acme:$(b64 "$ACME")" "update add api.example.test. 300 A 192.0.2.7")" "REFUSED"
expect "nothing added" "$(q api.example.test A)" ""
out=$(upd "hmac-sha256:boss:$(b64 "$ADMIN")" "update add api.example.test. 300 A 192.0.2.7")
lacks "an admin key adds it" "$out" "failed"
if until_q 192.0.2.7 api.example.test A; then ok "answered"; else bad "answered" "$(q api.example.test A)"; fi
upd "hmac-sha256:boss:$(b64 "$ADMIN")" "update delete api.example.test. A" >/dev/null
if until_q '' api.example.test A; then ok "an admin deletes it"; else bad "an admin deletes it" "$(q api.example.test A)"; fi

# ── refused ─────────────────────────────────────────────────────────────────
has "unsigned: REFUSED" "$(upd "" "update add _acme-challenge.example.test. 60 TXT x")" "REFUSED"
has "a key it has not: NOTAUTH" "$(upd "hmac-sha256:stranger:$(b64 "$ACME")" "update add _acme-challenge.example.test. 60 TXT x")" \
    "NOTAUTH"
has "a wrong secret: NOTAUTH" "$(upd "hmac-sha256:acme:$(b64 "wrongwrongwrongwrongwrongwrong12")" \
    "update add _acme-challenge.example.test. 60 TXT x")" "NOTAUTH"
has "outside the zone: NOTZONE" "$(upd "hmac-sha256:acme:$(b64 "$ACME")" \
    "update add _acme-challenge.other.test. 60 TXT x")" "NOTZONE"
has "a prerequisite: REFUSED" "$(upd "hmac-sha256:acme:$(b64 "$ACME")" "prereq nxdomain _acme-challenge.example.test.
update add _acme-challenge.example.test. 60 TXT x")" "REFUSED"
n=$("$BIN" stats ns 2>/dev/null | awk -F: '$1=="updates"{s+=$2} END{print s+0}')
if [ "$n" -ge 4 ]; then ok "updates counted"; else bad "updates counted" "$n"; fi

# ── cookies ─────────────────────────────────────────────────────────────────
c1=$(dig +tries=1 +time=3 @127.0.0.1 -p "$P" example.test SOA +cookie=0102030405060708 2>/dev/null | awk '/COOKIE:/{print $3}')
c2=$(dig +tries=1 +time=3 @127.0.0.1 -p "$P" example.test SOA +cookie=0102030405060708 2>/dev/null | awk '/COOKIE:/{print $3}')
expect "the client cookie echoed with a 16-byte server cookie" "${#c1}" "48"
case "$c1" in 0102030405060708*) ok "the client's own first";; *) bad "the client's own first" "$c1";; esac
expect "the same within a second for the same client" "${c2:0:24}" "${c1:0:24}"
lacks "no OPT asked, none answered" "$(dig +tries=1 +time=3 +noedns @127.0.0.1 -p "$P" example.test SOA 2>/dev/null)" "OPT PSEUDOSECTION"

# ── EDE ─────────────────────────────────────────────────────────────────────
# Over TCP, where an answer may be larger than its question; over UDP a refusal never is (below).
r=$(dig +tries=1 +time=3 +tcp @127.0.0.1 -p "$P" other.org A 2>/dev/null)
has "a name of no zone here: REFUSED" "$r" "status: REFUSED"
has "with EDE 20" "$r" "EDE: 20"
# dig takes AXFR over TCP whatever it is told: the question over UDP by hand, with an OPT for the EDE to ride in.
# A question padded (RFC 7830) so a refusal with its EDE is still no larger than it; then one not padded.
udp_axfr() { python3 - "$P" "$1" <<'PY'
import socket, struct, sys
pad = int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
q = struct.pack(">HHHHHH", 7, 0, 1, 0, 0, 1) + b"\x07example\x04test\x00" + struct.pack(">HH", 252, 1)
opt = struct.pack(">HH", 12, pad) + bytes(pad) if pad else b""
q += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, len(opt)) + opt
s.sendto(q, ("127.0.0.1", int(sys.argv[1])))
m = s.recv(4096)
rc = m[3] & 0xF
ede = None
i = m.find(struct.pack(">H", 15))
while i != -1:
    if i + 6 <= len(m) and struct.unpack(">H", m[i + 2:i + 4])[0] >= 2:
        ede = struct.unpack(">H", m[i + 4:i + 6])[0]; break
    i = m.find(struct.pack(">H", 15), i + 1)
print(rc, ede, len(m) <= len(q))
PY
}
expect "AXFR over UDP, padded: REFUSED with EDE 18, no larger than the question" "$(udp_axfr 64)" "5 18 True"
expect "not padded: REFUSED without the EDE, still no larger" "$(udp_axfr 0)" "5 None True"
r=$(dig +tries=1 +time=3 +tcp @127.0.0.1 -p "$P" -c CH version.bind TXT 2>/dev/null)
has "CHAOS: REFUSED" "$r" "status: REFUSED"
has "with EDE 21" "$r" "EDE: 21"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
