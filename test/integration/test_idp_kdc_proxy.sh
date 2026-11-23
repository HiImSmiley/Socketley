#!/usr/bin/env bash
# Integration test: an idp's KDC proxy (MS-KKDCP) at POST /KdcProxy. A Kerberos message wrapped in a
# KDC-PROXY-MESSAGE goes to the idp's KDC (on shard 0 whichever shard took the HTTP request) and its answer comes back
# wrapped the same way, as application/kerberos: an AS-REQ gets the same KRB-ERROR through the proxy as over the
# KDC's own TCP port. A message for another realm, and one that is no KDC-PROXY-MESSAGE, are refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the proxy not reaching the KDC (another shard's request lost), or its
#     answer not framed as MS-KKDCP has it
#   * a different answer through the proxy than over TCP
#   * the proxy relaying for a realm it does not serve, or taking garbage
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: idp, the KDC proxy (MS-KKDCP) ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is needed"; exit 0; }
daemon_isolate kdcproxy
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1978)); KP=$((SL_PORT_BASE + 1979))
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
printf 'wiki wikisecret http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$P" --clients "$T/clients" --issuer "http://127.0.0.1:$P" --domain example.test \
    --kerberos "$KP" --shards 2 -s >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$P/jwks" && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$KP") 2>/dev/null && break; sleep 0.1; done
"$BIN" idp-user auth add ann --password "annpassword123" >/dev/null 2>&1

# Several times, so the HTTP requests land on both shards and the KDC is shard 0's.
for i in 1 2 3 4; do
    o=$(python3 "$HERE/lib_kdc_proxy.py" "$KP" "http://127.0.0.1:$P/KdcProxy" EXAMPLE.TEST ann 2>&1)
    tcp=$(sed -n 's/^tcp //p' <<<"$o")
    # ann has no Kerberos keys (no drive password): C_PRINCIPAL_UNKNOWN, a KRB-ERROR either way.
    check "round $i: over TCP the KDC answers with a KRB-ERROR" "$tcp" "error 6"
    check "round $i: the proxy gives the same answer" "$(sed -n 's/^proxy //p' <<<"$o")" "$tcp"
done
check "the answer is application/kerberos" "$(sed -n 's/^proxy_type //p' <<<"$o")" "application/kerberos"
check "a message for another realm is refused" "$(sed -n 's/^elsewhere //p' <<<"$o")" 400
check "and one that is no KDC-PROXY-MESSAGE" "$(sed -n 's/^garbage //p' <<<"$o")" 400
grep -q Traceback <<<"$o" && { echo "  FAIL [python]: $o"; FAIL=$((FAIL+1)); }

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
