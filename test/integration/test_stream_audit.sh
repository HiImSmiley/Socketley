#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# socketley.audit: every administrative request a record naming its principal and action, a refused one with
# allowed:false, the CLI's changes as Runtime:socketley, one record per request on a stream of three shards, and no
# record about the audit topic itself -- read from the topic by kcat and by the stream's own consume.
#
# What each part would catch:
#   * an administrative act with no record, or one recorded under another principal
#   * a refusal not recorded
#   * a request recorded once per shard it touched instead of once
#   * the audit's own writes recorded (a record per second about itself, without end)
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

echo "=== Integration: socketley.audit ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate streamaudit
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1830))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'shop-pencil-long\n' | "$BIN" stream passwd "$T/users" shop >/dev/null 2>&1
printf 'clerk-pencil-long\n' | "$BIN" stream passwd "$T/users" clerk >/dev/null 2>&1
printf 'allow User:shop all topic:*\nallow User:shop all cluster\nallow User:clerk read topic:*\nallow User:clerk describe topic:*\n' > "$T/acl"
"$BIN" create stream s -p "$P" --shards 3 --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream of three shards with an ACL is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" $((P + 1)) $((P + 2)) $((P + 3)); do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create cli-made --partitions 3 >/dev/null 2>&1

tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" 2>&1 <<'PY'
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:300]))
shop = k.Conn(port); e = k.sign_in_scram(shop, "shop", "shop-pencil-long", "SCRAM-SHA-512")
check("shop signs in", e[0] == 0, e)
r = k.create_topics(shop, "orders", 6)
check("shop makes orders", r and r[0][1] == 0, r)
clerk = k.Conn(port + 2); e = k.sign_in_scram(clerk, "clerk", "clerk-pencil-long", "SCRAM-SHA-512")
r = k.create_topics(clerk, "sneaky", 1)
check("clerk may not make a topic", r and r[0][1] != 0, r)
print("end")
PY
)
sleep 3
recs=$("$BIN" s consume socketley.audit --from earliest --count 1000 2>&1)
python3 - "$recs" <<'PY' && ok || bad "the records say who did what, refusals with allowed:false" "$(head -c 1500 <<<"$recs")"
import json, sys
rows = [json.loads(l) for l in sys.argv[1].splitlines() if l.strip()]
by = lambda **kw: [r for r in rows if all(r.get(k) == v for k, v in kw.items())]
made = by(principal="User:shop", action="request.CreateTopics")
assert len(made) == 1 and made[0]["allowed"] is True, ("one CreateTopics of shop", made)
refused = [r for r in rows if r.get("principal") == "User:clerk" and r.get("allowed") is False]
assert refused, ("clerk's refusal", rows)
cli = [r for r in rows if r.get("principal") == "Runtime:socketley" and "cli-made" in r.get("resource", "")]
assert cli, ("the CLI's create as Runtime:socketley", rows)
assert not [r for r in rows if "socketley.audit" in r.get("resource", "")], ("records about the audit itself", rows)
for r in rows:
    assert {"time", "principal", "action", "resource", "allowed", "shard"} <= set(r), r
PY
n1=$("$BIN" s consume socketley.audit --from earliest --count 1000 2>/dev/null | grep -c .)
sleep 4
n2=$("$BIN" s consume socketley.audit --from earliest --count 1000 2>/dev/null | grep -c .)
[ "$n1" = "$n2" ] && ok || bad "a quiet stream writes nothing more to its audit" "$n1 -> $n2"
if command -v kcat >/dev/null 2>&1; then
    n=$(kcat -C -b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 -X sasl.username=shop \
          -X sasl.password=shop-pencil-long -t socketley.audit -o beginning -e -q 2>/dev/null | grep -c '"action"')
    [ "$n" = "$n2" ] && ok || bad "kcat reads the same records" "$n of $n2"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
