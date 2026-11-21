#!/usr/bin/env bash
# Integration test: a resolver's DoH believes X-Forwarded-For only from a process of this user (the entrance), root or
# the daemon's account, not from any local user who connects to 127.0.0.1.
#
# The DoH port listens on 127.0.0.1, where every user of the machine may connect; the field names the client, and the
# client's group decides its views and rules. The test runs in a user namespace of two users (lib_userns_two.sh: uid 0
# is this user, uid 1 another). secret.lab is 10.6.6.6 for the group kids (10.9.0.0/24) and 10.0.0.1, the zone's,
# for everyone else.
#
#   this user    a request claiming 10.9.0.1 is answered as kids: 10.6.6.6
#   another      the same request from uid 1 is answered as itself, 127.0.0.1: 10.0.0.1, never the kids' record
#   answered     and uid 1 is answered at all (open.lab), so the check above is not a refusal
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_USERNS:-}" ]; then
    echo "=== Integration: DoH believes X-Forwarded-For from its own user alone ==="
    command -v newuidmap >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 || {
        echo "  SKIP: newuidmap, setpriv and python3 are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    SL_IN_USERNS=1 BIN="$BIN" timeout 600 "$HERE/lib_userns_two.sh" bash "$0" "$@"
    rc=$?
    if [ "$rc" = 3 ] || [ "$rc" = 4 ]; then
        echo "  SKIP: this user has no subordinate ids to map a second user from"; echo "  Results: 0/0 passed (0 failed)"; exit 0
    fi
    exit "$rc"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate doh_forwarded_trust
P=$((SL_PORT_BASE + 1981)); D=$((SL_PORT_BASE + 1982)); A=$((SL_PORT_BASE + 1983)); T="$SOCKETLEY_TMPD"
unset SOCKETLEY_CONFIG
# Nothing is asked of the internet: lab. is another runtime's, which rs forwards to, and the root is nobody.
export SOCKETLEY_DNS_TRUST_ANCHOR=none SOCKETLEY_DNS_ROOT_HINTS=127.0.0.1:9
trap 'for r in rs auth; do "$BIN" stop $r >/dev/null 2>&1; "$BIN" remove $r >/dev/null 2>&1; done; daemon_stop' EXIT
daemon_start "$BIN"
printf '$ORIGIN lab.\n$TTL 300\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.1\nsecret IN A 10.0.0.1\nopen IN A 10.1.1.1\n' > "$T/lab.zone"
printf 'group kids\nclient 10.9.0.0/24 kids\nrecord secret.lab A 10.6.6.6 clients=kids\n' > "$T/view.policy"
"$BIN" create dns auth -p "$A" --bind 127.0.0.1 --zone "$T/lab.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns rs -p "$P" --bind 127.0.0.1 --recursion local,10.9.0.0/24 --forward "lab=ns://127.0.0.1:$A" \
    --policy "$T/view.policy" --doh "$D" --proxy none -s >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$D " && break; sleep 0.1; done
ss -ltn 2>/dev/null | grep -q "127.0.0.1:$D " || { echo "  FATAL: no DoH port at $D"; exit 2; }
chmod o+rx "$T" 2>/dev/null

# The A of <name> over DoH from this process, claiming X-Forwarded-For <addr>: the address, or what went wrong.
ask() { python3 - "$D" "$1" "$2" <<'PY' 2>&1
import base64, struct, sys, urllib.request
port, name, xff = sys.argv[1], sys.argv[2], sys.argv[3]
q = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) \
    + b"\0" + struct.pack("!HH", 1, 1)
url = "http://127.0.0.1:%s/dns-query?dns=%s" % (port, base64.urlsafe_b64encode(q).rstrip(b"=").decode())
try:
    m = urllib.request.urlopen(urllib.request.Request(url, headers={"X-Forwarded-For": xff}), timeout=5).read()
except Exception as e:
    print("error:", e); sys.exit()
print(".".join(str(b) for b in m[-4:]) if struct.unpack("!H", m[6:8])[0] else "rcode=%d" % (m[3] & 15))
PY
}
expect "this user's request claiming 10.9.0.1 is answered as the group kids" "$(ask secret.lab 10.9.0.1)" "10.6.6.6"
other() { setpriv --reuid=1 --regid=1 --clear-groups bash -c "$(declare -f ask); D=$D; ask $1 $2"; }
expect "another user's request claiming 10.9.0.1 is answered as itself, not given the kids' record" \
    "$(other secret.lab 10.9.0.1)" "10.0.0.1"
expect "and that user is answered at all" "$(other open.lab 10.9.0.1)" "10.1.1.1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
