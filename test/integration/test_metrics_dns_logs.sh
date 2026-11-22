#!/usr/bin/env bash
# Integration test: a metrics runtime's --logs reads the resolvers' query logs as a LogQL source of their own
# (job="socketley-dns", name=<resolver>), beside the daemon's lines.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   streams   query_range for {job="socketley-dns"} gives the resolver's questions under its name
#   filter    |= keeps the blocked ones alone
#   metric    count_over_time over the source counts the questions
#   labels    the job's values include socketley-dns, and name's the resolver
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
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: ${2:0:400}" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: ${2:0:400}" ;; *) ok "$1" ;; esac; }

echo "=== Integration: the resolvers' query logs in metrics' LogQL ==="
for c in dig curl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate metrics_dns_logs
T="$SOCKETLEY_TMPD"
P=9467
cleanup() {
    for r in rs m $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs m $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
L() { curl -s -m 10 --data-urlencode "query=$2" "${@:3}" "http://127.0.0.1:$P/loki/api/v1/$1"; }

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
printf '||ads.example.lab^\n' > "$T/ads.txt"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --blocklist "$T/ads.txt" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound"; exit 2; }
"$BIN" create metrics m -p "$P" --every 1s --logs -s >/dev/null 2>&1
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$P/metrics" && break; sleep 0.1; done
sleep 1
for n in www mail ads sip; do dig +tries=1 +time=4 @127.0.0.1 "$n.example.lab" A +short >/dev/null 2>&1; done
sleep 2.5

R=""
for _ in $(seq 1 20); do R=$(L query_range '{job="socketley-dns"}'); case "$R" in *sip.example.lab*) break ;; esac; sleep 0.5; done
has "query_range gives the resolver's questions" "$R" "q=www.example.lab."
has "under job socketley-dns and the resolver's name" "$R" '"job":"socketley-dns"'
has "named" "$R" '"name":"rs"'
F=$(L query_range '{job="socketley-dns",name="rs"} |= "st=blocked"')
has "a filter keeps the blocked one" "$F" "q=ads.example.lab."
lacks "and not the others" "$F" "q=www.example.lab."
C=$(L query 'sum(count_over_time({job="socketley-dns"}[5m]))')
has "count_over_time counts the questions" "$C" '"resultType":"vector"'
n=$(grep -o '"value":\[[0-9.]*,"[0-9]*"\]' <<<"$C" | grep -o ',"[0-9]*"' | tr -dc 0-9)
if [ "${n:-0}" -ge 4 ] 2>/dev/null; then ok "four or more of them ($n)"; else bad "four or more of them" "${C:0:300}"; fi
has "the job's values include socketley-dns" "$(curl -s "http://127.0.0.1:$P/loki/api/v1/label/job/values")" '"socketley-dns"'
has "and name's the resolver" "$(curl -s "http://127.0.0.1:$P/loki/api/v1/label/name/values")" '"rs"'

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
