#!/usr/bin/env bash
# Integration test: a resolver answers ANY itself with RFC 8482's one small record, as the authoritative side does,
# and never asks upstream for it.
#
#   answered   ANY over UDP and over TCP is NOERROR with one HINFO "RFC8482" -- where it was resolved as a type,
#              matched nothing in the authority's answer, and came back empty
#   upstream   the authority is asked nothing for it
#   kept       nothing is kept for it: the name's A is resolved and answered afterwards as ever
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_any
P=$((SL_PORT_BASE+1740))
R=$((SL_PORT_BASE+1741))
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

RUNTIMES="rootns labns exns rs"
cleanup() {
    for r in $RUNTIMES; do "$BIN" stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.2
    for r in $RUNTIMES; do "$BIN" remove "$r" >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: ANY is answered small, by the resolver itself ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.30:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
export SOCKETLEY_DNS_TRUST_ANCHOR=none
daemon_start "$BIN"
wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }

printf '$ORIGIN example.lab.\n$TTL 600\n@ IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )\n  IN NS ns1\nns1 IN A 127.0.0.32\nwww IN A 192.0.2.1\nwww IN TXT "hello"\n' > "$T/example.zone"
printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.31\nexample IN NS ns1.example\nns1.example IN A 127.0.0.32\n' > "$T/lab.zone"
printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n  IN NS a.root.lab.\nlab. IN NS ns.lab.\nns.lab. IN A 127.0.0.31\n' > "$T/root.zone"
"$BIN" create dns exns -p "$P" --bind 127.0.0.32 --zone "$T/example.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns labns -p "$P" --bind 127.0.0.31 --zone "$T/lab.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns rootns -p "$P" --bind 127.0.0.30 --zone "$T/root.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
for a in 127.0.0.30 127.0.0.31 127.0.0.32; do wait_port "$a" "$P" || { echo "  FATAL: $a did not bind"; exit 2; }; done
"$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver did not bind"; exit 2; }

# The authority's count of messages, once its worker's figures have stopped moving (they reach stats on a tick).
asked() {
    local a b=-1 i
    for i in $(seq 1 30); do
        a=$("$BIN" stats exns 2>/dev/null | sed -n 's/^total_messages:\([0-9]*\)$/\1/p')
        [ "$a" = "$b" ] && { echo "$a"; return; }
        b=$a; sleep 1.1
    done
    echo "${a:-none}"
}
# "<status> <answer count> <records>" of a question; "tcp" as $3 asks over TCP.
ask() {
    local out
    out=$(dig +tries=1 +time=5 ${3:+"+tcp"} @127.0.0.1 -p "$R" "$1" "$2" 2>&1)
    echo "$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out") $(sed -n 's/.*ANSWER: \([0-9]*\),.*/\1/p' <<<"$out")" \
         "$(awk '/ANSWER SECTION/{f=1;next} f&&NF==0{f=0} f{$1=$2=""; print}' <<<"$out" | tr -s ' ' | sed 's/^ //')"
}

before=$(asked)
expect "ANY over UDP: NOERROR, one HINFO \"RFC8482\"" "$(ask www.example.lab ANY)" 'NOERROR 1 IN HINFO "RFC8482" ""'
expect "ANY over TCP: the same" "$(ask www.example.lab ANY tcp)" 'NOERROR 1 IN HINFO "RFC8482" ""'
expect "a name the zone does not hold, asked ANY: the same" "$(ask none.example.lab ANY)" 'NOERROR 1 IN HINFO "RFC8482" ""'
expect "the authority is asked nothing for them" "$(( $(asked) - before ))" 0
expect "and the name's A is answered as ever afterwards" "$(ask www.example.lab A)" "NOERROR 1 IN A 192.0.2.1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
