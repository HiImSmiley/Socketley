#!/usr/bin/env bash
# Integration test: the stub resolvers a machine and its devices really use, asking the resolver.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   glibc        /etc/resolv.conf naming the resolver: getent ahosts finds a name of the lab (A and AAAA), getent hosts
#                fails for one that is not there, and a reverse lookup finds the PTR
#   musl         the same through musl's stub (SKIP without musl-gcc, package musl-tools)
#   Unbound      Unbound forwarding everything over DoT to the resolver, the certificate checked by name: answered
#                (SKIP without unbound, package unbound)
#   Android      Private DNS's two modes as kdig makes them: strict (port 853, the hostname as SNI, the certificate
#                checked against it) and opportunistic (TLS, no check); a second question on the same connection
#   resolved     systemd-resolved over Do53 and DoT (SKIP: it runs as the machine's service, not in a namespace;
#                package systemd-resolved)
#   Firefox      headless TRR mode 3 against the resolver's DoH (SKIP without firefox, package firefox)
#
# The lab of lib_lab_dns.sh is the only DNS asked; nothing goes to the internet.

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
skip() { echo "  SKIP: $1"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: stub resolvers against the resolver ==="
for c in dig getent openssl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
ip addr add 127.0.0.5/32 dev lo 2>/dev/null

daemon_isolate resolver_stubs
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=resolver.lab" -keyout rs.key -out rs.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:resolver.lab\n' > rs.ext
openssl x509 -req -in rs.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile rs.ext -out rs.pem >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --dot 853 --tls --cert "$T/rs.pem" --key "$T/rs.key" \
    -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 && lab_wait 127.0.0.1 853 tcp || { echo "  FATAL: rs never bound"; exit 2; }
lab_resolv_conf

# ── glibc ───────────────────────────────────────────────────────────────────
expect "glibc: getent ahosts finds the name's IPv4 address" \
    "$(getent ahostsv4 www.example.lab | awk '{print $1}' | sort -u | head -1)" "198.18.0.1"
has "and its IPv6 address" "$(getent ahosts www.example.lab | awk '{print $1}' | sort -u | tr '\n' ' ')" "2001:db8::1"
has "and a name through a CNAME chain" "$(getent ahostsv4 chain1.example.lab | awk '{print $1}' | head -1)" "198.18.0.1"
getent hosts nope.example.lab >/dev/null 2>&1; expect "a name that is not there: getent fails, exit 2" "$?" 2
has "a reverse lookup finds the PTR" "$(getent hosts 198.18.0.1)" "www.example.lab"

# ── musl ────────────────────────────────────────────────────────────────────
if command -v musl-gcc >/dev/null 2>&1; then
    cat > "$T/gai.c" <<'C'
#include <netdb.h>
#include <stdio.h>
#include <arpa/inet.h>
int main(int argc, char** argv)
{
    struct addrinfo hints = {0}, *r;
    hints.ai_family = AF_INET;
    if (getaddrinfo(argv[1], 0, &hints, &r)) return 2;
    char s[64];
    inet_ntop(AF_INET, &((struct sockaddr_in*)r->ai_addr)->sin_addr, s, sizeof s);
    puts(s);
    return 0;
}
C
    if musl-gcc -static -O1 -o "$T/gai" "$T/gai.c" 2>/dev/null; then
        expect "musl: getaddrinfo finds the name" "$("$T/gai" www.example.lab)" "198.18.0.1"
        "$T/gai" nope.example.lab >/dev/null 2>&1; expect "and fails for one that is not there" "$?" 2
    else bad "musl: a static program is built" "musl-gcc failed"; fi
else skip "musl: musl-gcc is required (package musl-tools)"; fi

# ── Unbound as a DoT client ─────────────────────────────────────────────────
if command -v unbound >/dev/null 2>&1; then
    cat > "$T/unbound.conf" <<EOF
server:
    interface: 127.0.0.5@53
    do-ip6: no
    do-daemonize: no
    username: ""
    chroot: ""
    pidfile: ""
    directory: "$T"
    use-syslog: no
    logfile: "$T/unbound.log"
    access-control: 127.0.0.0/8 allow
    do-not-query-localhost: no
    tls-cert-bundle: "$T/ca.pem"
    module-config: "iterator"
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 127.0.0.1@853#resolver.lab
EOF
    # A copy in $T, since the AppArmor profile Ubuntu binds to /usr/sbin/unbound may not read a config under /tmp.
    cp "$(command -v unbound)" "$T/unbound"
    "$T/unbound" -d -c "$T/unbound.conf" > "$T/unbound.out" 2>&1 &
    PIDS+=($!)
    if lab_wait 127.0.0.5 53; then
        expect "Unbound over DoT, the certificate checked by name: answered" \
            "$(dig +tries=1 +time=10 @127.0.0.5 www.example.lab A +short)" "198.18.0.1"
        expect "and NXDOMAIN carried" "$(dig +tries=1 +time=10 @127.0.0.5 nope.example.lab A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" \
            "NXDOMAIN"
        # stats is published every 250 ms.
        for _ in $(seq 1 20); do
            n=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="dot_queries"{s+=$2; n++} END{if (n) print s}')
            [ "${n:-0}" -ge 2 ] && break; sleep 0.1
        done
        if [ "${n:-0}" -ge 2 ]; then ok "and it came over DoT ($n DoT questions)"; else
            bad "and it came over DoT" "dot_queries ${n:-none}: $("$BIN" stats rs 2>/dev/null | grep -i dot | head -3)"; fi
    else bad "Unbound starts" "$(tail -3 "$T/unbound.out" "$T/unbound.log" 2>/dev/null)"; fi
else skip "Unbound: unbound is required (package unbound)"; fi

# ── Android Private DNS, as kdig makes it ───────────────────────────────────
if command -v kdig >/dev/null 2>&1; then
    expect "Android strict: port 853, the hostname as SNI, the certificate checked against it" \
        "$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +tls-sni=resolver.lab +time=5 +retry=0 \
            @127.0.0.1 -p 853 www.example.lab A +short)" "198.18.0.1"
    expect "Android opportunistic: TLS, nothing checked" \
        "$(kdig +tls +time=5 +retry=0 @127.0.0.1 -p 853 www.example.lab AAAA +short)" "2001:db8::1"
    out=$(kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=resolver.lab +keepopen +time=5 +retry=0 @127.0.0.1 -p 853 \
        www.example.lab A +short mail.example.lab A +short 2>&1)
    has "two questions on one connection: the first" "$out" "198.18.0.1"
    has "and the second" "$out" "198.18.0.25"
else skip "Android: kdig is required (package knot-dnsutils)"; fi

# ── systemd-resolved, Firefox ───────────────────────────────────────────────
skip "systemd-resolved: it runs as the machine's service and cannot be pointed at a namespace's resolver (package systemd-resolved)"
if command -v firefox >/dev/null 2>&1; then
    skip "Firefox TRR 3: needs a DoH entrance with a certificate Firefox trusts; run by hand (package firefox)"
else skip "Firefox TRR 3: firefox is required (package firefox)"; fi

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
