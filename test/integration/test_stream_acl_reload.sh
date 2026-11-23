#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The --acl file's decisions, cached a principal, operation, resource and peer: a rule naming a host lets that host
# only, the same principal from another address refused before and after (the cache keyed by the peer too); a rule
# added to the file lets within a few seconds, and taken out refuses again as soon (the cache cleared each time the
# file is read anew). Raw Produce v9 over SCRAM, from 127.0.0.1 and 127.0.0.2.
#
# What each part would catch:
#   * a decision cached without the peer's address, so one host's allow or deny answers another
#   * a changed --acl file not taken in, or taken in with the old decisions still cached
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: --acl decisions, by host, and a changed file ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamaclreload
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1750))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'bob-pencil-long\n' | "$BIN" stream passwd "$T/users" bob >/dev/null 2>&1
printf 'allow User:bob write topic:a\nallow User:bob write topic:h 127.0.0.2/32\n' > "$T/acl"
"$BIN" create stream s -p "$P" --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
for t in a b h; do "$BIN" s topic create "$t" >/dev/null 2>&1; done
put() {  # <source address> <topic>: the error code of a raw produce as bob
    timeout 20 python3 - "$P" "$HERE" "$1" "$2" <<'PY' 2>&1
import sys; sys.path.insert(0, sys.argv[2]); import lib_kafka as k
c = k.Conn(int(sys.argv[1]), source=sys.argv[3])
e = k.sign_in_scram(c, "bob", "bob-pencil-long", "SCRAM-SHA-512")
print(k.produce(c, sys.argv[4], 0, k.batch([(b"k", b"v", [])]), v=9)[1] if e[0] == 0 else "signin %s" % (e,))
PY
}
[ "$(put 127.0.0.1 a)" = 0 ] && ok || bad "bob writes a, a rule for any host" "$(put 127.0.0.1 a)"
[ "$(put 127.0.0.1 h)" = 29 ] && ok || bad "bob from 127.0.0.1 may not write h, a rule for 127.0.0.2 only" "$(put 127.0.0.1 h)"
[ "$(put 127.0.0.2 h)" = 0 ] && ok || bad "bob from 127.0.0.2 writes h, the refusal of 127.0.0.1 not cached for it" "$(put 127.0.0.2 h)"
[ "$(put 127.0.0.1 h)" = 29 ] && ok || bad "and 127.0.0.1 is still refused, the allow of 127.0.0.2 not cached for it" "$(put 127.0.0.1 h)"

[ "$(put 127.0.0.1 b)" = 29 ] && ok || bad "bob may not write b while no rule names it" "$(put 127.0.0.1 b)"
printf 'allow User:bob write topic:b\n' >> "$T/acl"
allowed_b() { [ "$(put 127.0.0.1 b)" = 0 ]; }
for _ in $(seq 1 20); do allowed_b && break; sleep 0.3; done
allowed_b && ok || bad "a rule added to the file lets bob write b within a few seconds" "$(put 127.0.0.1 b)"
printf 'allow User:bob write topic:a\nallow User:bob write topic:h 127.0.0.2/32\n' > "$T/acl.new" && mv "$T/acl.new" "$T/acl"
refused_b() { [ "$(put 127.0.0.1 b)" = 29 ]; }
for _ in $(seq 1 20); do refused_b && break; sleep 0.3; done
refused_b && ok || bad "taken out again, b is refused as soon (no decision of the old file kept)" "$(put 127.0.0.1 b)"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
