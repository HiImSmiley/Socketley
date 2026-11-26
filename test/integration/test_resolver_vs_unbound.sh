#!/usr/bin/env bash
# Integration test: the resolver against a real Unbound, the same questions to both over the same signed lab.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   answers      for every question of the list -- secure and insecure names, MX, TXT, SRV, AAAA, a CNAME chain and
#                one into another zone, a wildcard, a PTR, NXDOMAIN, NODATA, an answer too big for UDP -- the rcode,
#                the answer's RRsets (owner, type, data; TTLs aside) and the AD bit are Unbound's
#   EDE          where Unbound gives an Extended DNS Error, the resolver gives one too
#   forwarding   the resolver forwarding to Unbound over DoT (tls://addr#name) and over DoH on HTTP/2
#                (https://addr/dns-query#name), Unbound's certificate checked by name: the same answers, AD carried
#
# Unbound runs beside the resolver in the lab's namespaces, its root hints the lab's root, its trust anchor the
# lab's, and it may ask loopback (do-not-query-localhost: no). SKIP without `unbound` (package unbound).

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

echo "=== Integration: the resolver against Unbound ==="
for c in dig unbound openssl; do
    command -v "$c" >/dev/null 2>&1 || {
        echo "  SKIP: $c is required (package ${c/dig/bind9-dnsutils})"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
ip addr add 127.0.0.5/32 dev lo 2>/dev/null

daemon_isolate resolver_vs_unbound
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs fdot fdoh $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs fdot fdoh $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
export SOCKETLEY_DNS_UPSTREAM_CA="$T/ca.pem"
lab_env
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the signed lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }

# Unbound's certificate, for its DoT and DoH, from a CA of the test's.
cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=unbound.lab" -keyout ub.key -out ub.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:unbound.lab\n' > ub.ext
openssl x509 -req -in ub.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ub.ext -out ub.pem >/dev/null 2>&1
cd - >/dev/null || exit 2

printf '. 3600 IN NS a.root.lab.\na.root.lab. 3600 IN A 127.0.0.40\n' > "$T/hints"
cat > "$T/unbound.conf" <<EOF
server:
    interface: 127.0.0.5@53
    interface: 127.0.0.5@853
    interface: 127.0.0.5@443
    port: 53
    tls-port: 853
    https-port: 443
    tls-service-key: "$T/ub.key"
    tls-service-pem: "$T/ub.pem"
    do-ip6: no
    do-daemonize: no
    username: ""
    chroot: ""
    pidfile: ""
    directory: "$T"
    use-syslog: no
    logfile: "$T/unbound.log"
    verbosity: 1
    access-control: 127.0.0.0/8 allow
    do-not-query-localhost: no
    root-hints: "$T/hints"
    trust-anchor-file: "$T/anchor"
    module-config: "validator iterator"
    ede: yes
    val-log-level: 2
    harden-referral-path: no
    target-fetch-policy: "0 0 0 0 0"
EOF
# A copy in $T, since the AppArmor profile Ubuntu binds to /usr/sbin/unbound may not read a config under /tmp.
cp "$(command -v unbound)" "$T/unbound"
"$T/unbound" -d -c "$T/unbound.conf" > "$T/unbound.out" 2>&1 &
PIDS+=($!)
lab_wait 127.0.0.5 53 || { echo "  FATAL: unbound never bound: $(tail -3 "$T/unbound.out" "$T/unbound.log" 2>/dev/null)"; exit 2; }

# What two answers are compared on: the rcode, the AD bit, the answer section's records less their TTLs, sorted; and
# the EDE code when there is one.
seen() {   # <server> <name> <type>
    local out rc ad ede rrs
    out=$(dig -b 127.0.0.1 +tries=1 +time=12 +dnssec +nocookie @"$1" "$2" "$3" 2>&1)
    rc=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out" | head -1)
    ad=$(grep -q 'flags:[^;]* ad[ ;]' <<<"$out" && echo AD || echo -)
    ede=$(sed -n 's/.*EDE: \([0-9]*\).*/\1/p' <<<"$out" | head -1)
    rrs=$(dig -b 127.0.0.1 +tries=1 +time=12 +noall +answer @"$1" "$2" "$3" 2>/dev/null | awk '{ $2 = ""; print }' | sort | tr '\n' '|')
    printf '%s %s %s\t%s' "$rc" "$ad" "${ede:--}" "$rrs"
}

compare() {   # <name> <type>
    local a b
    a=$(seen 127.0.0.1 "$1" "$2")
    b=$(seen 127.0.0.5 "$1" "$2")
    if [ -z "${a%% *}" ]; then bad "$1 $2" "no answer from the resolver"; return; fi
    local ra=${a%%$'\t'*} rb=${b%%$'\t'*}
    # EDE is the resolver's to give where Unbound gives none; compared only where Unbound has one.
    local ca=${ra% *} cb=${rb% *} ea=${ra##* } eb=${rb##* }
    if [ "$ca" != "$cb" ] || [ "${a#*$'\t'}" != "${b#*$'\t'}" ]; then
        bad "$1 $2: as Unbound answers" "resolver '$a' -- Unbound '$b'"
    elif [ "$eb" != - ] && [ "$ea" = - ]; then
        bad "$1 $2: an Extended DNS Error where Unbound gives one" "resolver '$a' -- Unbound '$b'"
    else
        ok "$1 $2: $ca as Unbound"
    fi
}

while read -r n t; do
    [ -n "$n" ] && compare "$n" "$t"
done <<'EOF'
www.example.lab A
www.example.lab AAAA
example.lab MX
example.lab TXT
example.lab NS
_sip._tcp.example.lab SRV
alias.example.lab A
chain1.example.lab A
far.example.lab A
a.many.example.lab A
nope.example.lab A
www.example.lab MX
big.example.lab TXT
www.other.lab A
nope.other.lab A
1.0.18.198.in-addr.arpa PTR
lab NS
nope.lab A
EOF

# ── the resolver forwarding to Unbound over DoT and DoH ─────────────────────
"$BIN" create dns fdot -p 53 --bind 127.0.0.6 --recursion local --forward "tls://127.0.0.5#unbound.lab" -s >/dev/null 2>&1
"$BIN" create dns fdoh -p 53 --bind 127.0.0.7 --recursion local --forward "https://127.0.0.5/dns-query#unbound.lab" -s \
    >/dev/null 2>&1
for a in 6 7; do lab_wait "127.0.0.$a" 53 || bad "the forwarding resolver on 127.0.0.$a binds" "-"; done
for at in 127.0.0.6:DoT 127.0.0.7:DoH; do
    a=${at%%:*} how=${at#*:}
    for nt in "www.example.lab A" "nope.example.lab A" "www.other.lab A"; do
        set -- $nt
        x=$(seen "$a" "$1" "$2"); y=$(seen 127.0.0.5 "$1" "$2")
        if [ "${x%%$'\t'*}" = "${y%%$'\t'*}" ] && [ "${x#*$'\t'}" = "${y#*$'\t'}" ]; then ok "forwarded over $how: $1 $2 as Unbound answers it"
        else bad "forwarded over $how: $1 $2 as Unbound answers it" "resolver '$x' -- Unbound '$y'"; fi
    done
done

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
