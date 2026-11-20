#!/usr/bin/env bash
# Integration test: --recursion local, lan and a policy view's local mean this machine as 127.0.0.1 and ::1, not every
# address of 127/8.
#
# A tunnel hands its visitors from the internet to a service here from 127.0.0.2 (tunnel_run.cpp), so a resolver that
# took all of 127/8 for this machine answered strangers: the same as the stream runtime's S2. Each resolver is asked
# from 127.0.0.1 and from 127.0.0.2, which every loopback interface holds.
#
#   local      --recursion local answers 127.0.0.1 and refuses 127.0.0.2
#   lan        --recursion lan, the same
#   named      --recursion local,127.0.0.2/32 answers 127.0.0.2, which is how it is admitted on purpose
#   view       a policy record with clients=local is given to 127.0.0.1, and 127.0.0.2 (admitted by its block) is given
#              the zone's own answer
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_local_machine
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

echo "=== Integration: local is 127.0.0.1 and ::1, not a tunnel's visitors ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.30:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
export SOCKETLEY_DNS_TRUST_ANCHOR=none
daemon_start "$BIN"
wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }

printf '$ORIGIN example.lab.\n$TTL 600\n@ IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )\n  IN NS ns1\nns1 IN A 127.0.0.32\nwww IN A 192.0.2.1\n' > "$T/example.zone"
printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.31\nexample IN NS ns1.example\nns1.example IN A 127.0.0.32\n' > "$T/lab.zone"
printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n  IN NS a.root.lab.\nlab. IN NS ns.lab.\nns.lab. IN A 127.0.0.31\n' > "$T/root.zone"
"$BIN" create dns exns -p "$P" --bind 127.0.0.32 --zone "$T/example.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns labns -p "$P" --bind 127.0.0.31 --zone "$T/lab.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns rootns -p "$P" --bind 127.0.0.30 --zone "$T/root.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
for a in 127.0.0.30 127.0.0.31 127.0.0.32; do wait_port "$a" "$P" || { echo "  FATAL: $a did not bind"; exit 2; }; done
printf 'record www.example.lab A 10.9.9.9 clients=local\n' > "$T/view.policy"

# resolver <--recursion value> [flags...]: the resolver made afresh with it.
resolver() {
    "$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1
    "$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion "$@" -s >/dev/null 2>&1
    wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver did not bind ($*)"; exit 2; }
}
# "<status> <address>" of www.example.lab asked from source address $1.
from() {
    local out st an
    out=$(dig +tries=1 +time=5 -b "$1" @127.0.0.1 -p "$R" www.example.lab A 2>&1)
    st=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out")
    an=$(awk '/ANSWER SECTION/{f=1;next} f&&NF==0{f=0} f{print $NF}' <<<"$out" | head -1)
    echo "${st:-none} ${an:--}"
}

resolver local
expect "--recursion local answers 127.0.0.1" "$(from 127.0.0.1)" "NOERROR 192.0.2.1"
expect "and refuses 127.0.0.2, where a tunnel's visitors come from" "$(from 127.0.0.2)" "REFUSED -"
resolver lan
expect "--recursion lan answers 127.0.0.1" "$(from 127.0.0.1)" "NOERROR 192.0.2.1"
expect "and refuses 127.0.0.2" "$(from 127.0.0.2)" "REFUSED -"
resolver local,127.0.0.2/32 --policy "$T/view.policy"
expect "named as a block, 127.0.0.2 is answered" "$(from 127.0.0.2)" "NOERROR 192.0.2.1"
expect "a record for clients=local is given to 127.0.0.1" "$(from 127.0.0.1)" "NOERROR 10.9.9.9"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
