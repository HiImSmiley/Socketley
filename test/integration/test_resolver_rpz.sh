#!/usr/bin/env bash
# Integration test: a Response Policy Zone as a list source (rpz://), transferred by AXFR signed with TSIG from the
# runtime's --keys, and each of its actions as a client sees it.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   transfer  `lists` says the zone was transferred with its serial and rules; the primary saw a signed request
#   actions   CNAME . NXDOMAIN; CNAME *. NODATA; rpz-passthru lets a name another list blocks through; rpz-drop no
#             answer; rpz-tcp-only an empty truncated answer over UDP and the answer over TCP; rpz-ip an answer holding
#             the address NXDOMAIN
#   trust     local data (an A record) blocks with the block answer from a feed the policy does not trust, and answers
#             with its address from one it does
#   key       a wrong secret: the transfer fails, `lists` says so, and the rules before stay in force; an answer
#             signed with another secret than the request's (a forger on the path) is not taken either
#   refresh   a new serial transferred again after the SOA's refresh
#
# Everything is asked of the lab of lib_lab_dns.sh; the primary is lib_rpz_primary.py (dnspython).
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

echo "=== Integration: RPZ feeds by AXFR with TSIG ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
python3 -c 'import dns.tsig' 2>/dev/null || { echo "  SKIP: dnspython is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_rpz
T="$SOCKETLEY_TMPD"
RS="rs trusting wrongkey forged"
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

SECRET=rpzsecretrpzsecretrpzsecret12345
printf 'feed %s\n' "$SECRET" > "$T/keys"
printf 'feed wrongwrongwrongwrongwrong1234\n' > "$T/wrong.keys"
chmod 600 "$T/keys" "$T/wrong.keys"
zone() {
    cat > "$T/rpz.zone" <<EOF
\$ORIGIN rpz.lab.
\$TTL 60
@                            IN SOA ns hostmaster ( $1 60 60 604800 60 )
                             IN NS  ns
ns                           IN A   127.0.0.60
ads.example.lab              IN CNAME .
*.many.example.lab           IN CNAME *.
tracker.example.lab          IN CNAME rpz-passthru.
host1.example.lab            IN CNAME rpz-drop.
host2.example.lab            IN CNAME rpz-tcp-only.
plain.example.lab            IN A   192.0.2.80
32.1.0.18.198.rpz-ip         IN CNAME .
$2
EOF
}
zone 1 ""
ip addr add 127.0.0.60/32 dev lo 2>/dev/null
python3 "$HERE/lib_rpz_primary.py" "$T/rpz.zone" 127.0.0.60 5300 feed "$SECRET" > "$T/primary.err" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do [ -e "$T/rpz.zone.ready" ] && break; sleep 0.1; done

q() { local p=$1; shift; dig +tries=1 +time=3 @127.0.0.1 -p "$p" "$@" +short 2>/dev/null | tail -1; }
rc() { local p=$1; shift; dig +tries=1 +time=3 @127.0.0.1 -p "$p" "$@" 2>/dev/null | awk '/status:/{gsub(",","",$6); print $6}'; }
# Until the feed's rules are compiled in (a second or two after its transfer): `lists` names the count.
until_rules() { local r=$1 n=$2 i; for i in $(seq 1 ${3:-60}); do "$BIN" "$r" lists 2>/dev/null | grep -q "^rpz://[^	]*	block	$n rules" && return 0; sleep 1; done; return 1; }

lab_env
export SOCKETLEY_DNS_LIST_REFRESH=60
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
SRC="rpz://127.0.0.60:5300/rpz.lab?key=feed"
printf '||tracker.example.lab^\n' > "$T/other.txt"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --keys "$T/keys" --blocklist "$SRC,$T/other.txt" \
    --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
until_rules rs 10
l=$("$BIN" rs lists 2>/dev/null)
has "the zone transferred" "$l" "transferred, serial 1"
has "the primary saw a signed request" "$(cat "$T/rpz.zone.log" 2>/dev/null)" "ok 1"

# ── actions ─────────────────────────────────────────────────────────────────
expect "CNAME .: NXDOMAIN" "$(rc 53 ads.example.lab A)" "NXDOMAIN"
expect "CNAME *.: NODATA" "$(rc 53 x.many.example.lab A)" "NOERROR"
expect "with no answer" "$(q 53 x.many.example.lab A)" ""
expect "rpz-passthru lets through what another list blocks" "$(q 53 tracker.example.lab A)" "198.18.0.71"
has "rpz-drop: no answer at all" "$(dig +tries=1 +time=2 @127.0.0.1 host1.example.lab A 2>&1)" "timed out"
r=$(dig +tries=1 +time=3 +notcp +ignore @127.0.0.1 host2.example.lab A 2>/dev/null)
has "rpz-tcp-only: truncated over UDP" "$r" " tc"
expect "and answered over TCP" "$(dig +tries=1 +time=3 +tcp @127.0.0.1 host2.example.lab A +short 2>/dev/null)" "198.18.0.78"
expect "rpz-ip: an answer holding 198.18.0.1 is NXDOMAIN" "$(rc 53 www.example.lab A)" "NXDOMAIN"

# ── trust ───────────────────────────────────────────────────────────────────
expect "local data from an untrusted feed: the block answer" "$(q 53 plain.example.lab A)" "0.0.0.0"
printf 'trust %s\n' "$SRC" > "$T/trust.policy"
"$BIN" create dns trusting -p 5330 --bind 127.0.0.1 --recursion local --keys "$T/keys" --blocklist "$SRC" \
    --policy "$T/trust.policy" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5330
until_rules trusting 10
expect "from a trusted one, its address" "$(q 5330 plain.example.lab A)" "192.0.2.80"

# ── a wrong key ─────────────────────────────────────────────────────────────
"$BIN" create dns wrongkey -p 5331 --bind 127.0.0.1 --recursion local --keys "$T/wrong.keys" --blocklist "$SRC" \
    --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5331
sleep 3
l=$("$BIN" wrongkey lists 2>/dev/null)
case "$l" in *transferred*) bad "a wrong secret transfers nothing" "$l" ;; *) ok "a wrong secret transfers nothing" ;; esac
has "and the primary refused it" "$(cat "$T/rpz.zone.log")" "refused"
expect "nothing blocked by it" "$(q 5331 ads.example.lab A)" "198.18.0.66"
# The right key asked, the answer signed with another: the client's MAC check is what refuses it.
python3 "$HERE/lib_rpz_primary.py" "$T/forged.zone" 127.0.0.60 5301 feed "$SECRET" wrongwrongwrongwrongwrong1234 \
    > "$T/forged.err" 2>&1 &
PIDS+=($!)
cp "$T/rpz.zone" "$T/forged.zone"
for _ in $(seq 1 50); do [ -e "$T/forged.zone.ready" ] && break; sleep 0.1; done
"$BIN" create dns forged -p 5332 --bind 127.0.0.1 --recursion local --keys "$T/keys" \
    --blocklist "rpz://127.0.0.60:5301/rpz.lab?key=feed" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5332
sleep 3
has "the forging primary answered the signed request" "$(cat "$T/forged.zone.log" 2>/dev/null)" "ok "
l=$("$BIN" forged lists 2>/dev/null)
case "$l" in *transferred*) bad "an answer signed with another secret transfers nothing" "$l" ;;
    *) ok "an answer signed with another secret transfers nothing" ;; esac
expect "nothing blocked by the forged answer" "$(q 5332 ads.example.lab A)" "198.18.0.66"

# ── refresh ─────────────────────────────────────────────────────────────────
zone 2 "mail.example.lab IN CNAME ."
until_rules rs 11 120
has "a new serial transferred after the refresh" "$("$BIN" rs lists 2>/dev/null)" "transferred, serial 2"
expect "its new rule in force" "$(rc 53 mail.example.lab A)" "NXDOMAIN"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
