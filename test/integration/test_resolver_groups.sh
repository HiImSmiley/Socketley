#!/usr/bin/env bash
# Integration test: what a policy group changes for its clients -- a forwarder of its own, rebinding protection with
# `private` names, AAAA off -- and clients known by their MAC address through the kernel's neighbour table.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   forward    a group's forward= answers its clients from that server; others get the real answer; neither taken from
#              the other's cache, asked in both orders
#   rebinding  block-rebinding: a name answered with a non-public address is withheld (NOERROR, EDE 17) and counted;
#              a `private` name is answered; a client of another group is answered
#   mac        `client <mac> <group>`: a client whose address the neighbour table maps to that MAC is in the group, under
#              any address; another MAC is not
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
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

echo "=== Integration: policy groups and MAC clients ==="
for c in dig python3 ip; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_groups
T="$SOCKETLEY_TMPD"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# The kids' forwarder: every name it knows a marker address.
ip addr add 127.0.0.55/32 dev lo 2>/dev/null
FAKEDNS_ADDR=127.0.0.55 python3 "$HERE/lib_fake_dns.py" 53 0 normal mail.example.lab=192.0.2.200 \
    sip.example.lab=192.0.2.201 >/dev/null 2>&1 &
PIDS+=($!)
# pub.'s server: a name of it answered with a private address, and another the policy names private.
ip addr add 127.0.0.56/32 dev lo 2>/dev/null
FAKEDNS_ADDR=127.0.0.56 python3 "$HERE/lib_fake_dns.py" 53 0 normal router.pub=192.168.1.1 www.pub=192.168.1.2 \
    >/dev/null 2>&1 &
PIDS+=($!)
export LAB_ROOT_EXTRA=$'pub. IN NS ns.pub.\nns.pub. IN A 127.0.0.56'
# Clients: a kid by address, a tablet by MAC under two addresses, someone else by a MAC of no group.
for a in 10.250.0.40 10.250.0.41 10.250.0.77 10.250.0.78 10.250.0.79; do ip addr add "$a/32" dev lo 2>/dev/null; done
mac_ok=1
ip neigh replace 10.250.0.77 lladdr 3c:22:fb:12:34:56 dev lab0 nud permanent 2>/dev/null || mac_ok=0
ip neigh replace 10.250.0.78 lladdr 3c:22:fb:12:34:56 dev lab0 nud permanent 2>/dev/null || mac_ok=0
ip neigh replace 10.250.0.79 lladdr 3c:22:fb:99:99:99 dev lab0 nud permanent 2>/dev/null || mac_ok=0

cat > "$T/p.policy" <<'EOF'
group kids forward=127.0.0.55
group guard block-rebinding
group tablet
client 10.250.0.40 kids
client 10.250.0.41 guard
client 3c:22:fb:12:34:56 tablet
private www.pub
deny ads.example.lab group=tablet
EOF

q() { local from=$1; shift; dig +tries=1 +time=5 -b "$from" @127.0.0.1 "$@" +short 2>/dev/null | tail -1; }
full() { local from=$1; shift; dig +tries=1 +time=5 -b "$from" @127.0.0.1 "$@" 2>/dev/null; }

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion 127.0.0.0/8,10.250.0.0/24 --policy "$T/p.policy" -s \
    >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 1

# ── forward= ────────────────────────────────────────────────────────────────
expect "a kid's question goes to the group's forwarder" "$(q 10.250.0.40 mail.example.lab A)" "192.0.2.200"
expect "another client gets the real answer, not the kid's" "$(q 127.0.0.1 mail.example.lab A)" "198.18.0.25"
expect "the other order: the real answer first" "$(q 127.0.0.1 sip.example.lab A)" "198.18.0.60"
expect "and the kid still the forwarder's" "$(q 10.250.0.40 sip.example.lab A)" "192.0.2.201"

# ── rebinding ───────────────────────────────────────────────────────────────
# Asked under pub., which the root delegates to a server of no runtime here: the lab's own zones are this machine's,
# which may answer privately, and were exempt from the check once the resolver had read them.
r=$(full 10.250.0.41 router.pub A)
has "block-rebinding withholds a private answer" "$r" "status: NOERROR"
has "with EDE 17" "$r" "EDE: 17"
expect "and no address" "$(q 10.250.0.41 router.pub A)" ""
expect "a private name is answered" "$(q 10.250.0.41 www.pub A)" "192.168.1.2"
expect "a client of no such group is answered" "$(q 127.0.0.1 router.pub A)" "192.168.1.1"
# A worker publishes its figures every quarter second.
sleep 1
n=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="rebinding_withheld"{s+=$2} END{print s+0}'; )
if [ "${n:-0}" -ge 1 ]; then ok "counted as rebinding_withheld"; else bad "counted as rebinding_withheld" "${n:-}"; fi

# ── MAC ─────────────────────────────────────────────────────────────────────
if [ "$mac_ok" = 1 ]; then
    sleep 11   # the neighbour table is read every ten seconds
    expect "the tablet by its MAC: its group's block" "$(q 10.250.0.77 ads.example.lab A)" "0.0.0.0"
    expect "under another address, the same MAC: still" "$(q 10.250.0.78 ads.example.lab A)" "0.0.0.0"
    expect "another MAC: answered" "$(q 10.250.0.79 ads.example.lab A)" "198.18.0.66"
else
    echo "  SKIP: the namespace takes no neighbour entries"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
