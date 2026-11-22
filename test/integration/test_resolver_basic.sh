#!/usr/bin/env bash
# Integration test: a dns runtime with --recursion or --forward resolves names outside its zones for the clients
# they name.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   iterate     from a root of our own (dns runtimes on 127.0.0.x serving ., lab. and example.lab.) down to an
#               address, an alias followed, NXDOMAIN and NODATA, over UDP and over TCP
#   cache       the second question answered from the cache, its TTL counted down
#   forward     --forward to a nameserver of the test's own, asked with RD
#   names       localhost and the names RFC 6761 keeps answered here, never asked of anyone
#   lists       a blocklist's name answered 0.0.0.0 with EDE 15, an allowlist winning, CNAME-cloaking caught,
#               Firefox's canary answered NXDOMAIN
#   who         a client outside --recursion refused; --recursion wider than /8 refused at create
#   zones       a runtime's own zone answered by itself, not from upstream
#
# Skipped when dig is not installed.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_basic
P=$((SL_PORT_BASE+1730))       # every lab server, each on an address of its own
R=$((SL_PORT_BASE+1731))       # the resolver
F=$((SL_PORT_BASE+1732))       # the forwarder
FAKE=$((SL_PORT_BASE+1733))    # the test's nameserver
OWN=$((SL_PORT_BASE+1734))     # a resolver with a zone of its own
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

RUNTIMES="rootns labns exns rs fw own wide"
cleanup() {
    [ -n "${FAKE_PID:-}" ] && kill "$FAKE_PID" 2>/dev/null
    for r in $RUNTIMES; do "$BIN" stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.2
    for r in $RUNTIMES; do "$BIN" remove "$r" >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: the resolver ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"
command -v python3 >/dev/null 2>&1 || skip "python3 is not installed"

cat > "$T/root.zone" <<'EOF'
$ORIGIN .
$TTL 86400
@          IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )
           IN NS  a.root.lab.
lab.       IN NS  ns.lab.
ns.lab.    IN A   127.0.0.21
EOF
cat > "$T/lab.zone" <<'EOF'
$ORIGIN lab.
$TTL 3600
@            IN SOA ns hostmaster ( 1 1800 900 604800 300 )
             IN NS  ns
ns           IN A   127.0.0.21
a.root       IN A   127.0.0.20
example      IN NS  ns1.example
ns1.example  IN A   127.0.0.22
EOF
cat > "$T/example.zone" <<'EOF'
$ORIGIN example.lab.
$TTL 600
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
           IN NS  ns1
ns1        IN A   127.0.0.22
www        IN A   192.0.2.1
alias      IN CNAME www
tracker    IN CNAME ads.example.lab.
ads        IN A   192.0.2.66
fine       IN A   192.0.2.77
EOF
cat > "$T/own.zone" <<'EOF'
$ORIGIN own.lab.
$TTL 60
@          IN SOA ns hostmaster ( 1 1800 900 604800 60 )
           IN NS  ns
ns         IN A   127.0.0.1
www        IN A   198.51.100.9
EOF
printf '0.0.0.0 ads.example.lab\n||fine.example.lab^\n' > "$T/block.txt"
printf 'fine.example.lab\n' > "$T/allow.txt"

python3 "$HERE/lib_fake_dns.py" "$FAKE" 0 normal far.example=203.0.113.5 &
FAKE_PID=$!

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.20:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
# The lab's zones are unsigned; validation of a signed lab is test_resolver_dnssec's.
export SOCKETLEY_DNS_TRUST_ANCHOR=none
daemon_start "$BIN"

wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }

# ── who may ask ─────────────────────────────────────────────────────────────
has "--recursion wider than /8 is refused at create" \
    "$("$BIN" create dns wide -p "$R" --recursion 10.0.0.0/7 -s 2>&1)" "wider than /8"
"$BIN" remove wide >/dev/null 2>&1
has "--recursion of everyone is refused" "$("$BIN" create dns wide -p "$R" --recursion all -s 2>&1)" "--recursion"
"$BIN" remove wide >/dev/null 2>&1

# The resolver is made before the lab, so it iterates from the root rather than asking the machine's zones directly.
"$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion local --blocklist "$T/block.txt" \
    --allowlist "$T/allow.txt" -s >/dev/null 2>&1
wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver never bound"; exit 2; }
"$BIN" create dns rootns -p "$P" --bind 127.0.0.20 --zone "$T/root.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns labns -p "$P" --bind 127.0.0.21 --zone "$T/lab.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns exns -p "$P" --bind 127.0.0.22 --zone "$T/example.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
for a in 127.0.0.20 127.0.0.21 127.0.0.22; do wait_port "$a" "$P" || { echo "  FATAL: $a never bound"; exit 2; }; done
# The lists are compiled off the loop; a second is plenty for two lines.
sleep 1.5

q() { dig +tries=1 +time=5 @127.0.0.1 -p "$R" "$@" 2>&1; }

# ── iterate ─────────────────────────────────────────────────────────────────
expect "an address from the root down" "$(q +short www.example.lab A)" "192.0.2.1"
out=$(q alias.example.lab A)
has "an alias followed to its address" "$out" "192.0.2.1"
has "the alias is in the answer" "$out" "CNAME"
has "a name that does not exist is NXDOMAIN" "$(q missing.example.lab A)" "status: NXDOMAIN"
out=$(q www.example.lab AAAA)
has "a name without the type is NOERROR" "$out" "status: NOERROR"
has "and has no answer" "$out" "ANSWER: 0"
expect "over TCP the same" "$(q +tcp +short www.example.lab A)" "192.0.2.1"
has "recursion is available" "$(q www.example.lab A)" " ra"

# ── cache ───────────────────────────────────────────────────────────────────
before=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="cache_hits"{print $2}')
sleep 1.2
ttl=$(q www.example.lab A +noall +answer | awk '{print $2; exit}')
after=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="cache_hits"{print $2}')
if [ -n "$before" ] && [ -n "$after" ] && [ "$after" -gt "$before" ]; then ok "the second question is a cache hit"; else
    bad "the second question is a cache hit" "cache_hits $before -> $after"; fi
if [ -n "$ttl" ] && [ "$ttl" -lt 600 ] && [ "$ttl" -gt 500 ]; then ok "its TTL is counted down"; else
    bad "its TTL is counted down" "ttl '$ttl'"; fi

# ── the query log ───────────────────────────────────────────────────────────
sleep 1.5
# The query log is a segment log (queries-<shard>), its records' text uncompressed in the batches.
logf=$(find "$HOME" -path '*rs.resolver/queries-0/*' -name '*.log' 2>/dev/null | head -1)
if [ -n "$logf" ] && grep -aq 'q=www.example.lab. t=1 rc=NOERROR st=hit' "$logf"; then ok "a cache hit is in the query log"
else bad "a cache hit is in the query log" "file '$logf'"; fi
if [ -n "$logf" ] && grep -aq 'q=missing.example.lab. t=1 rc=NXDOMAIN st=miss' "$logf"; then ok "a resolved NXDOMAIN is in it"
else bad "a resolved NXDOMAIN is in it" "file '$logf'"; fi
if [ -n "$logf" ] && [ "$(stat -c %a "$(dirname "$logf")")" = "700" ]; then ok "its directory is this user's alone"
else bad "its directory is this user's alone" "$(stat -c %a "$(dirname "$logf")" 2>&1)"; fi

# ── the mailbox ─────────────────────────────────────────────────────────────
box="$SOCKETLEY_SOCKET.rt/rs.resolver/resolve-0.sock"
mail_answer=$(python3 - "$box" <<'PY' 2>&1
import socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind("")   # the kernel's autobind, as dns_client does
s.settimeout(5)
name = b"".join(bytes([len(l)]) + l for l in b"www.example.lab".split(b".")) + b"\0"
s.sendto(struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1), sys.argv[1])
m = s.recv(65535)
print("id=%04x rcode=%d an=%d last=%s" % (struct.unpack("!H", m[:2])[0], m[3] & 15, struct.unpack("!H", m[6:8])[0],
                                          ".".join(str(b) for b in m[-4:])))
PY
)
case "$mail_answer" in "id=4242 rcode=0 an=1 last=192.0.2.1") ok "the mailbox answers this user's question" ;;
    *) bad "the mailbox answers this user's question" "socket '$box': $mail_answer" ;; esac

# ── names answered here ─────────────────────────────────────────────────────
expect "localhost is 127.0.0.1" "$(q +short localhost A)" "127.0.0.1"
expect "localhost is ::1" "$(q +short foo.localhost AAAA)" "::1"
has "invalid is NXDOMAIN" "$(q x.invalid A)" "status: NXDOMAIN"
has "a private reverse zone is NXDOMAIN" "$(q -x 192.168.1.1)" "status: NXDOMAIN"
upstream_before=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="upstream_queries"{print $2}')
q x.test A >/dev/null
q y.onion A >/dev/null
upstream_after=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="upstream_queries"{print $2}')
expect "special names never go upstream" "$upstream_after" "$upstream_before"

# ── lists ───────────────────────────────────────────────────────────────────
out=$(q ads.example.lab A)
has "a listed name is answered 0.0.0.0" "$out" "0.0.0.0"
has "with EDE 15" "$out" "EDE: 15"
expect "an allowlist wins over a block" "$(q +short fine.example.lab A)" "192.0.2.77"
expect "a tracker behind an alias is blocked as the alias" "$(q +short tracker.example.lab A)" "0.0.0.0"
has "the canary says this network filters" "$(q use-application-dns.net A)" "status: NXDOMAIN"

# ── who ─────────────────────────────────────────────────────────────────────
"$BIN" create dns fw -p "$F" --bind 127.0.0.1 --recursion 10.9.9.0/24 --forward "127.0.0.1:$FAKE" -s >/dev/null 2>&1
wait_port 127.0.0.1 "$F" || { echo "  FATAL: the forwarder never bound"; exit 2; }
has "a client outside --recursion is refused" "$(dig +tries=1 +time=3 @127.0.0.1 -p "$F" far.example A 2>&1)" \
    "status: REFUSED"
"$BIN" stop fw >/dev/null 2>&1
"$BIN" edit fw --recursion local >/dev/null 2>&1
"$BIN" start fw >/dev/null 2>&1
wait_port 127.0.0.1 "$F" || { echo "  FATAL: the forwarder never came back"; exit 2; }
expect "a forwarder's answer is taken" "$(dig +tries=1 +time=5 +short @127.0.0.1 -p "$F" far.example A 2>&1)" \
    "203.0.113.5"

# ── own zones ───────────────────────────────────────────────────────────────
"$BIN" create dns own -p "$OWN" --bind 127.0.0.1 --zone "$T/own.zone" --recursion local --proxy none -s \
    >/dev/null 2>&1
wait_port 127.0.0.1 "$OWN" || { echo "  FATAL: own never bound"; exit 2; }
out=$(dig +tries=1 +time=3 @127.0.0.1 -p "$OWN" www.own.lab A 2>&1)
has "its own zone answered by itself" "$out" "198.51.100.9"
has "authoritatively" "$out" " aa"
expect "and the rest resolved" "$(dig +tries=1 +time=5 +short @127.0.0.1 -p "$OWN" www.example.lab A 2>&1)" "192.0.2.1"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
