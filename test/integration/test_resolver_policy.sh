#!/usr/bin/env bash
# Integration test: a resolver's policy file (--policy): groups of clients, the names it answers itself, views of
# them for some clients (split horizon over a zone a dns runtime of this machine serves), and how each group is
# logged.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   records    A, AAAA, TXT and CNAME records of its own, a wildcard, the PTR an address's record gives, a type a held
#              name lacks NODATA, home.arpa's names answered from it though home.arpa is otherwise a name of none
#   hosts      a hosts file's lines are records too
#   views      a record with clients= answered to those clients alone; everyone else gets the authority's answer
#              (split horizon against the lab's example.lab)
#   groups     a client block names a group, the longest block wins; a group's block-answer is its clients'
#   logs       log=hash writes a keyed hash for the address, the same all day; log=none writes no line
#   reload     an edited file is in force within seconds; one that does not read is said with its line and the
#              policy before it stays
#
# Sources are addresses of the namespace's lo: 127.0.0.1 (default), 10.9.0.1 and 10.9.0.2 (lan), 10.9.0.3 (kids).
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

echo "=== Integration: the resolver's policy ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
for a in 10.9.0.1 10.9.0.2 10.9.0.3; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_policy
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
printf '||ads.example.lab^\n' > "$T/ads.txt"
printf '192.168.1.40 printer.home.arpa printer\n' > "$T/hosts"
cat > "$T/home.policy" <<'EOF'
# who
group lan log=hash
group kids block-answer=nxdomain log=none
client 10.9.0.0/24 lan
client 10.9.0.3 kids
# names of its own
record nas.home.arpa A 192.168.1.10
record nas.home.arpa AAAA fd00::10
record nas.home.arpa TXT "the attic"
record files.home.arpa CNAME nas.home.arpa
record *.dev.home.arpa A 192.168.1.60 ttl=30
hosts hosts
# split horizon: inside, www.example.lab is the box under the stairs
record www.example.lab A 192.168.1.80 clients=lan,kids
# rewrites
rewrite old.example.lab www.example.lab
rewrite *.kidsonly.lab 198.18.0.99 group=kids
rewrite search.lab www.other.lab group=kids
EOF
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion lan --blocklist "$T/ads.txt" --policy "$T/home.policy" -s \
    >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 1.5
q() { local src=$1; shift; dig +tries=1 +time=6 -b "$src" @127.0.0.1 "$@" 2>&1; }
a() { q "$1" +short "$2" "${3:-A}" | tail -1; }

# ── records ─────────────────────────────────────────────────────────────────
expect "an A record of its own" "$(a 127.0.0.1 nas.home.arpa)" "192.168.1.10"
expect "its AAAA" "$(a 127.0.0.1 nas.home.arpa AAAA)" "fd00::10"
expect "its TXT" "$(a 127.0.0.1 nas.home.arpa TXT)" '"the attic"'
expect "a CNAME" "$(q 127.0.0.1 +short files.home.arpa A | head -1)" "nas.home.arpa."
expect "a wildcard, for any name below it" "$(a 127.0.0.1 x.dev.home.arpa)" "192.168.1.60"
expect "with its own TTL" "$(q 127.0.0.1 x.dev.home.arpa A +noall +answer | awk '{print $2}')" 30
expect "the PTR an address's record gives" "$(q 127.0.0.1 +short -x 192.168.1.10)" "nas.home.arpa."
out=$(q 127.0.0.1 nas.home.arpa MX)
has "a type a held name lacks: NOERROR" "$out" "status: NOERROR"
has "with no answer (NODATA)" "$out" "ANSWER: 0"
has "home.arpa's other names are still names of none" "$(q 127.0.0.1 other.home.arpa A)" "status: NXDOMAIN"

# ── hosts ───────────────────────────────────────────────────────────────────
expect "a hosts file's line is a record" "$(a 127.0.0.1 printer.home.arpa)" "192.168.1.40"
expect "and its PTR" "$(q 127.0.0.1 +short -x 192.168.1.40)" "printer.home.arpa."

# ── views ───────────────────────────────────────────────────────────────────
expect "split horizon: a lan client is given the inside address" "$(a 10.9.0.1 www.example.lab)" "192.168.1.80"
expect "this machine, which clients= does not name, the authority's" "$(a 127.0.0.1 www.example.lab)" "198.18.0.1"
expect "for them a type the policy does not hold is NODATA" "$(a 10.9.0.1 www.example.lab AAAA)" ""

# ── groups ──────────────────────────────────────────────────────────────────
expect "default: a listed name answered 0.0.0.0" "$(a 127.0.0.1 ads.example.lab)" "0.0.0.0"
has "kids, the longest block: their block-answer, NXDOMAIN" "$(q 10.9.0.3 ads.example.lab A)" "status: NXDOMAIN"
expect "lan, the wider block: the runtime's" "$(a 10.9.0.2 ads.example.lab)" "0.0.0.0"

# ── rewrites ────────────────────────────────────────────────────────────────
out=$(q 127.0.0.1 old.example.lab A +noall +answer)
has "rewrite to a name: the alias" "$out" "CNAME	www.example.lab."
has "and the target's answer after it" "$out" "198.18.0.1"
has "an alias's AAAA: the target's" "$(q 127.0.0.1 +short old.example.lab AAAA)" "2001:db8::1"
expect "rewrite to an address, the group's: its clients given it" "$(a 10.9.0.3 x.kidsonly.lab)" "198.18.0.99"
has "the others what the names have" "$(q 127.0.0.1 x.kidsonly.lab A)" "status: NXDOMAIN"
has "a group's rewrite to a name: the group's alias" "$(q 10.9.0.3 search.lab A +noall +answer)" "CNAME	www.other.lab."
has "with its answer" "$(q 10.9.0.3 +short search.lab A)" "198.18.1.7"
has "and not the others'" "$(q 127.0.0.1 search.lab A)" "status: NXDOMAIN"

# ── logs ────────────────────────────────────────────────────────────────────
q 10.9.0.1 mail.example.lab A >/dev/null
q 10.9.0.1 mail.example.lab AAAA >/dev/null
q 10.9.0.3 kidsname.example.lab A >/dev/null
q 127.0.0.1 plain.example.lab A >/dev/null
# The log is written in the order asked: once the last question's line is there, so are the others'.
lines=""; for _ in $(seq 1 150); do
    logf=$(find "$HOME" -path '*rs.resolver/queries-0/*' -name '*.log' | head -1)
    lines=$(grep -ao 'client=[^ ]* proto=[a-z]* q=[^ ]*' "$logf" 2>/dev/null)
    grep -q 'q=plain.example.lab.' <<<"$lines" && break; sleep 0.1
done
lan_lines=$(grep 'q=mail.example.lab.' <<<"$lines")
has "log=hash: the address not in the line" "$(grep -c 'client=10.9.0.1' <<<"$lan_lines")" "0"
expect "a hash in its place" "$(grep -c 'client=h:[0-9a-f]\{16\} ' <<<"$lan_lines")" 2
expect "the same for the same client" "$(awk '{print $1}' <<<"$lan_lines" | sort -u | wc -l)" 1
expect "log=none: no line for the kids" "$(grep -c 'kidsname' <<<"$lines")" 0
has "the default group: the address" "$lines" "client=127.0.0.1 proto=udp q=plain.example.lab."
key=$(find "$(dirname "$(dirname "$logf")")" -maxdepth 1 -name 'logkey-*' | head -1)
expect "the day's key a file of this user's alone" "$(stat -c %a "$key" 2>/dev/null)" 600

# ── reload ──────────────────────────────────────────────────────────────────
printf 'record nas.home.arpa A 192.168.1.11\n' > "$T/home.policy.new" && mv "$T/home.policy.new" "$T/home.policy"
got=""
for _ in $(seq 1 40); do got=$(a 127.0.0.1 nas.home.arpa); [ "$got" = 192.168.1.11 ] && break; sleep 0.25; done
expect "an edited policy in force within seconds" "$got" "192.168.1.11"
printf 'record nas.home.arpa A 192.168.1.12\nrecord bad.home.arpa A not-an-address\n' > "$T/home.policy.new" && \
    mv "$T/home.policy.new" "$T/home.policy"
said=""
for _ in $(seq 1 40); do said=$(grep 'home.policy, line 2' "$SOCKETLEY_DLOG"); [ -n "$said" ] && break; sleep 0.25; done
has "one that does not read is said with its line" "$said" "not-an-address"
expect "and the policy before it stays" "$(a 127.0.0.1 nas.home.arpa)" "192.168.1.11"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
