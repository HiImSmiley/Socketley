#!/usr/bin/env bash
# Integration test: the DNS records an idp's KDC gives a dns runtime of its realm's zone (RFC 4120 7.2.3) -- the
# _kerberos SRV over UDP and TCP and the realm's TXT -- follow the idp: answered while it runs, still answered under
# its new name once it is renamed, and gone once it is removed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the KDC not giving its records: no SRV or TXT for the realm's domain
#   * a rename leaving them under the old name, which the next start of anything named so takes over or removes
#   * a removal leaving them: a zone that sends Kerberos clients to a KDC that is gone
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

echo "=== Integration: an idp's Kerberos records in a dns runtime's zone, through a rename and a removal ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed"; exit 0; }
daemon_isolate idpkrbdns
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1981)); PK=$((SL_PORT_BASE + 1982)); PD=$((SL_PORT_BASE + 1983))
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create dns ns -p "$PD" --zone example.com --publish 192.0.2.10 --proxy none -s >/dev/null 2>&1
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" --domain example.com \
    --kerberos "$PK" -s > "$T/idp.out" 2>&1 || { echo "  FAIL [create idp]: $(cat "$T/idp.out")"; exit 1; }
q() { dig +short +time=2 +tries=1 -p "$PD" @127.0.0.1 "$@" 2>/dev/null; }
# all <what>: the three records as one line, or what of them is there.
all() { echo "$(q _kerberos._udp.example.com SRV) | $(q _kerberos._tcp.example.com SRV) | $(q _kerberos.example.com TXT)"; }
WANT="0 0 $PK example.com. | 0 0 $PK example.com. | \"EXAMPLE.COM\""
wait_all() { local _; for _ in $(seq 1 50); do [ "$(all)" = "$1" ] && return 0; sleep 0.2; done; return 1; }
wait_all "$WANT"
check "the zone names the KDC over UDP and TCP, and the realm" "$(all)" "$WANT"

# Renamed (stopped, its document imported under the new name): the records stay, now the new name's.
"$BIN" stop auth >/dev/null 2>&1
"$BIN" show auth 2>/dev/null | sed 's/"name": "auth"/"name": "kdc"/' > "$T/auth.json"
"$BIN" import auth < "$T/auth.json" > "$T/import.out" 2>&1
check "the idp is renamed" "$("$BIN" ls 2>/dev/null | grep -cw kdc)" 1
sleep 1
check "and the zone still names its KDC" "$(all)" "$WANT"
# The daemon's state directory holds the records each runtime gave (.dns/records-<name>).
recs() { find "$T" -path '*/.dns/records-*' -name "records-$1" | wc -l; }
check "now as the new name's records, none left under the old" "$(recs kdc) $(recs auth)" "1 0"

"$BIN" remove kdc > "$T/remove.out" 2>&1
wait_all " |  | "
check "once it is removed, the zone names no KDC and no realm" "$(all)" " |  | "
check "and no file of its records is left under either name" "$(recs kdc) $(recs auth)" "0 0"
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
