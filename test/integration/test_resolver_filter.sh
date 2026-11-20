#!/usr/bin/env bash
# Integration test: a resolver's block and allow lists, as a client of it sees them.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   formats      a hosts file (the name itself), a list of domains (the name itself, *.name below it) and Adblock
#                syntax (||name^ the name and below, @@ an exception), each blocking what it says and nothing more
#   neighbours   names that only resemble a listed one (notads, ads-free) and a listed name's parent are not blocked
#   allow        an allowlist's name, and an @@ exception, win over a block that reaches them
#   CNAME        a name whose alias leads to a listed one is blocked as itself, on the way in and from the cache
#   answers      every --block-answer: null (0.0.0.0, ::, no records for another type), nxdomain, nodata, refused,
#                an address (its own type) -- each with EDE 15 naming the list and line
#   reload       a list edited while the runtime runs is in force within seconds, the old one until then
#   shards       with --shards 4 every shard blocks alike, the lists compiled once by shard 0 and read by the rest
#   canary       use-application-dns.net NXDOMAIN while a list is in place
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

echo "=== Integration: the resolver's lists ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_filter
T="$SOCKETLEY_TMPD"
RS="rs bnx bnd brf baddr sh"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

printf '# a hosts file\n0.0.0.0 plain.example.lab\n127.0.0.1 host1.example.lab localhost\n' > "$T/hosts.txt"
printf '# domains\ntracker.example.lab\n*.wild.example.lab\n' > "$T/domains.txt"
printf '! adblock\n||ads.example.lab^\n@@||fine.ads.example.lab^\n' > "$T/adblock.txt"
printf 'host1.example.lab\n' > "$T/allow.txt"
LISTS="$T/hosts.txt,$T/domains.txt,$T/adblock.txt"
make_rs() { "$BIN" create dns "$1" -p 53 --bind "$2" --recursion local --blocklist "$LISTS" --allowlist "$T/allow.txt" \
                "${@:3}" -s >/dev/null 2>&1; lab_wait "$2" 53 || { echo "  FATAL: $1 never bound"; exit 2; }; }
make_rs rs 127.0.0.1
make_rs bnx 127.0.0.2 --block-answer nxdomain
make_rs bnd 127.0.0.3 --block-answer nodata
make_rs brf 127.0.0.4 --block-answer refused
make_rs baddr 127.0.0.5 --block-answer 198.18.9.9
sleep 1.5   # compiled off the loop

q() { dig +tries=1 +time=5 @"${AT:-127.0.0.1}" "$@" 2>&1; }
a() { q +short "$1" "${2:-A}" | tail -1; }

# ── formats and what each reaches ───────────────────────────────────────────
expect "a hosts line blocks its name" "$(a plain.example.lab)" "0.0.0.0"
expect "and not a name below it" "$(a x.plain.example.lab)" "198.18.0.75"
expect "a domain line blocks its name" "$(a tracker.example.lab)" "0.0.0.0"
expect "*.name blocks below it" "$(a x.wild.example.lab)" "0.0.0.0"
expect "and not the name itself" "$(a wild.example.lab)" "198.18.0.72"
expect "||name^ blocks the name" "$(a ads.example.lab)" "0.0.0.0"
expect "and its subdomains" "$(a sub.ads.example.lab)" "0.0.0.0"
expect "and theirs" "$(a deep.sub.ads.example.lab)" "0.0.0.0"
expect "a name only resembling it is not blocked" "$(a notads.example.lab)" "198.18.0.69"
expect "nor one that ends like it" "$(a ads-free.example.lab)" "198.18.0.70"
expect "nor the listed name's parent" "$(a www.example.lab)" "198.18.0.1"
expect "an @@ exception wins over the block above it" "$(a fine.ads.example.lab)" "198.18.0.76"
expect "an allowlist's name wins over a hosts line" "$(a host1.example.lab)" "198.18.0.77"
expect "AAAA of a blocked name is ::" "$(a ads.example.lab AAAA)" "::"
out=$(q ads.example.lab MX)
has "another type of a blocked name has no records" "$out" "ANSWER: 0"
out=$(q ads.example.lab A)
has "a blocked answer says why: EDE 15" "$out" "EDE: 15"
has "naming the list and line" "$out" "adblock.txt line 2"

# ── an alias that leads to a listed name ────────────────────────────────────
expect "an alias of a listed name is blocked as itself" "$(a cloak.example.lab)" "0.0.0.0"
expect "and again, from the cache" "$(a cloak.example.lab)" "0.0.0.0"

# ── every answer ────────────────────────────────────────────────────────────
has "nxdomain" "$(AT=127.0.0.2 q ads.example.lab A)" "status: NXDOMAIN"
out=$(AT=127.0.0.3 q ads.example.lab A)
has "nodata: NOERROR" "$out" "status: NOERROR"
has "with no answer" "$out" "ANSWER: 0"
has "refused" "$(AT=127.0.0.4 q ads.example.lab A)" "status: REFUSED"
expect "an address for its own type" "$(AT=127.0.0.5 a ads.example.lab A)" "198.18.9.9"
has "and no records for the other" "$(AT=127.0.0.5 q ads.example.lab AAAA)" "ANSWER: 0"
has "each says EDE 15" "$(AT=127.0.0.4 q ads.example.lab A)" "EDE: 15"
expect "a name not listed is answered by them all" "$(AT=127.0.0.4 a www.example.lab)" "198.18.0.1"

# ── a list edited while it runs ─────────────────────────────────────────────
expect "before the edit, host2 is answered" "$(a host2.example.lab)" "198.18.0.78"
printf '0.0.0.0 plain.example.lab\n0.0.0.0 host2.example.lab\n127.0.0.1 host1.example.lab localhost\n' > "$T/hosts.txt.new"
mv "$T/hosts.txt.new" "$T/hosts.txt"
got=""
for _ in $(seq 1 50); do got=$(a host2.example.lab); [ "$got" = "0.0.0.0" ] && break; sleep 0.2; done
expect "within seconds of the edit it is blocked" "$got" "0.0.0.0"
expect "and what was blocked before still is" "$(a plain.example.lab)" "0.0.0.0"

# ── shards ──────────────────────────────────────────────────────────────────
# Four shards: shard 0 compiles the lists and the others read its image, so every shard blocks alike and the lists
# are compiled once for all of them.
"$BIN" create dns sh -p 53 --bind 127.0.0.6 --shards 4 --recursion local --blocklist "$LISTS" -s >/dev/null 2>&1
lab_wait 127.0.0.6 53 || { echo "  FATAL: sh never bound"; exit 2; }
sum_of() { "$BIN" stats sh 2>/dev/null | awk -F: -v k="$1" '$1==k {s+=$2} END {print s+0}'; }
blocked_all() { local n=0 i; for i in $(seq 1 24); do [ "$(AT=127.0.0.6 a "$1")" = 0.0.0.0 ] && n=$((n+1)); done; echo $n; }
for _ in $(seq 1 40); do [ "$(blocked_all ads.example.lab)" = 24 ] && break; sleep 0.25; done
expect "four shards: a listed name blocked by every one of them (24 questions)" "$(blocked_all ads.example.lab)" 24
for _ in $(seq 1 20); do [ "$(sum_of list_compiles)" -ge 1 ] && break; sleep 0.25; done
expect "the lists compiled once for all four" "$(sum_of list_compiles)" 1
printf 'tracker.example.lab\n*.wild.example.lab\nnotads.example.lab\n' > "$T/domains.txt.new" && mv "$T/domains.txt.new" "$T/domains.txt"
got=0
for _ in $(seq 1 40); do got=$(blocked_all notads.example.lab); [ "$got" = 24 ] && break; sleep 0.25; done
expect "a list edited: every shard blocks the new name within seconds" "$got" 24
for _ in $(seq 1 20); do [ "$(sum_of list_compiles)" -ge 2 ] && break; sleep 0.25; done
expect "compiled once more, not once a shard" "$(sum_of list_compiles)" 2

# ── the canary ──────────────────────────────────────────────────────────────
has "use-application-dns.net says this network filters" "$(q use-application-dns.net A)" "status: NXDOMAIN"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
