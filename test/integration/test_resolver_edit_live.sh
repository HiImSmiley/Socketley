#!/usr/bin/env bash
# Integration test: `socketley edit` of a running resolver takes effect without a restart, on every shard; what was
# blocked is counted by list and by group.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   lists     --blocklist given a second list: a name of it blocked within seconds; --allowlist lets one through
#   answer    --block-answer nxdomain: the next blocked name NXDOMAIN
#   policy    --policy another file: its records in force
#   keep      --logs-keep taken (stats say so) without a restart
#   rate      --rate-limit 5: past five a second from one client, dropped and counted
#   restart   a flag that is not live (--dot) refused with the --restart hint; the worker's pid unchanged by the rest
#   shards    with --shards 2 both shards follow (many questions, every one blocked)
#   counted   blocked_list_<list>, blocked_list_policy, blocked_group_<group> in stats, and the by-list and by-group
#             series on /metrics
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

echo "=== Integration: a running resolver edited ==="
for c in dig curl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_edit_live
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
PM=9466
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$PM" > "$HOME/.config/socketley/config.lua"

st() { "$BIN" stats rs 2>/dev/null | awk -F: -v k="$1" '$1==k{print $2}'; }
q() { dig +tries=1 +time=5 @127.0.0.1 "$@" +short 2>/dev/null | tail -1; }
rc() { dig +tries=1 +time=5 @127.0.0.1 "$@" 2>/dev/null | awk '/status:/{gsub(",","",$6); print $6}'; }
# Until `name` answers `want`, a few seconds at most.
until_q() { local want=$1 i; shift; for i in $(seq 1 40); do [ "$(q "$@")" = "$want" ] && return 0; sleep 0.25; done; return 1; }
# The daemon's workers, every runtime's: a restart of rs would change the set.
wpid() { pgrep -P "$SOCKETLEY_DPID" 2>/dev/null | sort -n | tr '\n' ' '; }

printf '||ads.example.lab^\n' > "$T/ads.txt"
printf '||tracker.example.lab^\n' > "$T/more.txt"
printf '||plain.example.lab^\n' > "$T/allow.txt"
printf 'group kids\nclient 127.0.0.0/8 kids\nrecord one.home.arpa A 192.168.7.1\ndeny wild.example.lab\n' > "$T/a.policy"
printf 'group kids\nclient 127.0.0.0/8 kids\nrecord two.home.arpa A 192.168.7.2\n' > "$T/b.policy"
printf '||plain.example.lab^\n' >> "$T/ads.txt"

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 2 --blocklist "$T/ads.txt" \
    --policy "$T/a.policy" -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
sleep 1.5
pid0=$(wpid)

expect "a listed name is blocked" "$(q ads.example.lab A)" "0.0.0.0"
expect "an unlisted one answers" "$(q tracker.example.lab A)" "198.18.0.71"
expect "the policy's record" "$(q one.home.arpa A)" "192.168.7.1"
expect "the policy's block" "$(q wild.example.lab A)" "0.0.0.0"

# ── lists ───────────────────────────────────────────────────────────────────
out=$("$BIN" edit rs --blocklist "$T/ads.txt,$T/more.txt" 2>&1); code=$?
expect "--blocklist taken while running" "$code" "0"
if until_q 0.0.0.0 tracker.example.lab A; then ok "the second list's name blocked without a restart"; else
    bad "the second list's name blocked without a restart" "$(q tracker.example.lab A)"; fi
"$BIN" edit rs --allowlist "$T/allow.txt" >/dev/null 2>&1
if until_q 198.18.0.74 plain.example.lab A; then ok "--allowlist lets a listed name through"; else
    bad "--allowlist lets a listed name through" "$(q plain.example.lab A)"; fi

# ── block answer ────────────────────────────────────────────────────────────
"$BIN" edit rs --block-answer nxdomain >/dev/null 2>&1
for _ in $(seq 1 40); do [ "$(rc ads.example.lab A)" = NXDOMAIN ] && break; sleep 0.25; done
expect "--block-answer nxdomain in force" "$(rc ads.example.lab A)" "NXDOMAIN"
# Every question, whichever shard takes it.
n=0; for i in $(seq 1 40); do [ "$(rc ads.example.lab A)" = NXDOMAIN ] && n=$((n+1)); done
expect "on both shards" "$n" "40"

# ── policy ──────────────────────────────────────────────────────────────────
"$BIN" edit rs --policy "$T/b.policy" >/dev/null 2>&1
if until_q 192.168.7.2 two.home.arpa A; then ok "the new policy's record"; else bad "the new policy's record" "$(q two.home.arpa A)"; fi
expect "the old one's gone" "$(rc one.home.arpa A)" "NXDOMAIN"

# ── logs keep ───────────────────────────────────────────────────────────────
expect "--logs-keep taken while running" "$("$BIN" edit rs --logs-keep 2d >/dev/null 2>&1; echo $?)" "0"

# ── rate limit ──────────────────────────────────────────────────────────────
"$BIN" edit rs --rate-limit 5 >/dev/null 2>&1
sleep 1.5
# Sixty questions within a second from one socket, which one shard takes: past five of them, nothing comes back.
answered=$(python3 - <<'PY'
import socket, struct, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("127.0.0.1", 53))
q = lambda i: struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + b"\x03www\x07example\x03lab\x00\x00\x01\x00\x01"
for i in range(60):
    s.send(q(i))
s.settimeout(1.5)
got = 0
try:
    while True:
        s.recv(4096); got += 1
except Exception:
    pass
print(got)
PY
)
if [ "${answered:-60}" -lt 60 ] && [ "${answered:-0}" -ge 1 ]; then ok "--rate-limit 5 drops what is past it ($answered of 60)"; else
    bad "--rate-limit 5 drops what is past it" "$answered of 60 answered"; fi
lim=$("$BIN" stats rs 2>/dev/null | awk -F: '$1=="rate_limited"{s+=$2} END{print s+0}')
if [ "${lim:-0}" -ge 1 ]; then ok "counted as rate_limited"; else bad "counted as rate_limited" "${lim:-}"; fi
"$BIN" edit rs --rate-limit 0 >/dev/null 2>&1
sleep 1.5

# ── restart flags ───────────────────────────────────────────────────────────
out=$("$BIN" edit rs --dot 853 2>&1); code=$?
expect "--dot while running is refused" "$code" "1"
has "with the --restart hint" "$out" "--restart"
expect "no worker restarted" "$(wpid)" "$pid0"

# ── counted ─────────────────────────────────────────────────────────────────
s=$("$BIN" stats rs 2>/dev/null)
has "blocked by ads.txt" "$s" "blocked_list_ads.txt:"
has "blocked by more.txt" "$s" "blocked_list_more.txt:"
has "blocked by the group kids" "$s" "blocked_group_kids:"
m=$(curl -s -m 8 "http://127.0.0.1:$PM/metrics")
has "the by-list series" "$m" 'socketley_dns_blocked_by_list_total{name="rs",list="more.txt"}'
has "the by-group series" "$m" 'socketley_dns_blocked_by_group_total{name="rs",group="kids"}'

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
