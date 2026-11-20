#!/usr/bin/env bash
# Integration test: an answer larger than a UDP reply can hold is truncated, and kept, however large it is.
#
# big.example.lab holds 60 TXT records of 200 bytes, 12.8 KB, past the 4096-byte buffer a UDP question is answered
# into (and far past the 1232 bytes it may be sent in).
#
#   udp        asked over UDP it is NOERROR with TC and no records, so the client asks again over TCP -- not an empty
#              NOERROR without TC, which tells the client the name has no TXT records
#   tcp        asked over TCP it is the 60 records
#   kept       twenty more over UDP are each TC, and cost the authority no question: the kept answer, too large for
#              UDP, is found as too large, not as a miss resolved again
#   small      an answer that fits is given whole over UDP
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_large_answer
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

echo "=== Integration: a large answer is truncated over UDP, and kept ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.30:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
export SOCKETLEY_DNS_TRUST_ANCHOR=none
daemon_start "$BIN"
wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }

{
    printf '$ORIGIN example.lab.\n$TTL 600\n@ IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )\n  IN NS ns1\n'
    printf 'ns1 IN A 127.0.0.32\nwww IN A 192.0.2.1\nwww IN TXT "hello"\n'
    for i in $(seq 1 60); do printf 'big IN TXT "%0200d"\n' "$i"; done
} > "$T/example.zone"
printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.31\nexample IN NS ns1.example\nns1.example IN A 127.0.0.32\n' > "$T/lab.zone"
printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n  IN NS a.root.lab.\nlab. IN NS ns.lab.\nns.lab. IN A 127.0.0.31\n' > "$T/root.zone"
"$BIN" create dns exns -p "$P" --bind 127.0.0.32 --zone "$T/example.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns labns -p "$P" --bind 127.0.0.31 --zone "$T/lab.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns rootns -p "$P" --bind 127.0.0.30 --zone "$T/root.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
for a in 127.0.0.30 127.0.0.31 127.0.0.32; do wait_port "$a" "$P" || { echo "  FATAL: $a did not bind"; exit 2; }; done
"$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver did not bind"; exit 2; }

# "<status> <tc|-> <answers>" of a question over UDP (with a buffer the client says it has, and no retry over TCP),
# or over TCP with "tcp".
ask() {
    local out st tc an
    if [ "${2:-}" = tcp ]; then out=$(dig +tries=1 +time=5 +tcp @127.0.0.1 -p "$R" "$1" TXT 2>&1)
    else out=$(dig +tries=1 +time=5 +bufsize=65000 +ignore @127.0.0.1 -p "$R" "$1" TXT 2>&1); fi
    st=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out")
    tc=-; grep -q 'flags:[a-z ]* tc[ ;]' <<<"$out" && tc=tc
    an=$(sed -n 's/.*ANSWER: \([0-9]*\),.*/\1/p' <<<"$out")
    echo "${st:-none} $tc ${an:-none}"
}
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

expect "over UDP, an answer of 12.8 KB is truncated, so the client asks over TCP" "$(ask big.example.lab)" "NOERROR tc 0"
expect "over TCP it is the 60 records" "$(ask big.example.lab tcp)" "NOERROR - 60"
before=$(asked)
tcs=0; for i in $(seq 1 20); do [ "$(ask big.example.lab)" = "NOERROR tc 0" ] && tcs=$((tcs+1)); done
expect "twenty more over UDP are each truncated" "$tcs" 20
after=$(asked)
expect "and cost the authority no question, the kept answer found as too large and not as a miss" \
    "$((after - before))" 0
expect "an answer that fits is whole over UDP" "$(ask www.example.lab)" "NOERROR - 1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
