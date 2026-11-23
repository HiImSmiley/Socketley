#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream cluster's controller as Kafka's own tool describes it (DescribeQuorum, B.80): three nodes (three stream
# runtimes of this daemon on loopback, one shard each), `kafka-metadata-quorum.sh describe --status` and
# `--replication` against any of them.
#
# What each part would catch:
#   * no leader named, or one that is not a voter
#   * a voter count other than the nodes file's three, or observers where there are none
#   * a voter's log end missing from --replication, or the leader's behind a follower's
#   * an answer only the controller's own node gives
#   * a node port open on every address of the machine although the runtime was bound to one (--bind)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a stream cluster's controller as kafka-metadata-quorum.sh describes it ==="
[ -x "$KAFKA_HOME/bin/kafka-metadata-quorum.sh" ] && command -v java >/dev/null 2>&1 \
    || { echo "  SKIP: Kafka's tools (KAFKA_HOME) and java are required"; exit 0; }
daemon_isolate streamquorum
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1685))
CA=$B; CB=$((B + 1)); CC=$((B + 2)); NA=$((B + 3)); NB=$((B + 4)); NC=$((B + 5))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
# An admin key: describing the controller is the cluster's (DESCRIBE on the cluster), not an anonymous client's.
printf 'ops quorumopskey0123456789abcd admin\n' > "$T/keys"; chmod 600 "$T/keys"
cat > "$T/client.properties" <<'EOF2'
security.protocol=SASL_PLAINTEXT
sasl.mechanism=PLAIN
sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required username="ops" password="quorumopskey0123456789abcd";
EOF2
for n in a b c; do
    { echo "self $n"
      printf 'node a 127.0.0.1:%s 127.0.0.1:%s\nnode b 127.0.0.1:%s 127.0.0.1:%s\nnode c 127.0.0.1:%s 127.0.0.1:%s\n' \
          "$CA" "$NA" "$CB" "$NB" "$CC" "$NC"
      echo "voters a b c"; echo "key cluster quorumtestsecretquorumtestsecret01"; } > "$T/$n.nodes"
    chmod 600 "$T/$n.nodes"
done
"$BIN" create stream qa -p "$CA" --bind 127.0.0.1 --nodes "$T/a.nodes" --shards 1 --keys "$T/keys" --dir "$T/a" -s >/dev/null 2>&1 || bad "node a" ""
"$BIN" create stream qb -p "$CB" --nodes "$T/b.nodes" --shards 1 --keys "$T/keys" --dir "$T/b" -s >/dev/null 2>&1 || bad "node b" ""
"$BIN" create stream qc -p "$CC" --nodes "$T/c.nodes" --shards 1 --keys "$T/keys" --dir "$T/c" -s >/dev/null 2>&1 || bad "node c" ""
for _ in $(seq 1 120); do "$BIN" qa nodes 2>/dev/null | grep -q controller && break; sleep 0.25; done
# Node a is bound to 127.0.0.1: its node port listens there alone, as its Kafka port does; b's on every address.
la=$(ss -Hltn "sport = :$NA" 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' ')
[ "$la" = "127.0.0.1:$NA " ] && ok || bad "under --bind the node port listens on that address alone" "$la"
lb=$(ss -Hltn "sport = :$NB" 2>/dev/null | awk '{print $4}' | sort -u | tr '\n' ' ')
grep -qE '(0\.0\.0\.0|\*|\[::\]):'"$NB" <<<"$lb" && ok || bad "and without it on every address" "$lb"

st=$("$KAFKA_HOME/bin/kafka-metadata-quorum.sh" --bootstrap-server "127.0.0.1:$CB" --command-config "$T/client.properties" describe --status 2>&1)
leader=$(sed -n 's/^LeaderId: *//p' <<<"$st")
voters=$(sed -n 's/^CurrentVoters: *//p' <<<"$st")
[ -n "$leader" ] && [ "$leader" -ge 0 ] 2>/dev/null && ok || bad "--status names a leader" "$st"
nv=$(grep -o '"id": *[0-9]*\|[0-9][0-9]*' <<<"$voters" | grep -c .)
grep -q "$leader" <<<"$voters" && ok || bad "the leader is a voter" "$st"
python3 - "$voters" <<'PY' && ok || bad "three voters, the nodes file's" "$voters"
import re, sys
ids = re.findall(r'"id"\s*:\s*(\d+)', sys.argv[1]) or re.findall(r'\d+', sys.argv[1])
sys.exit(0 if len(set(ids)) == 3 else 1)
PY
obs=$(sed -n 's/^CurrentObservers: *//p' <<<"$st")
[ "$obs" = "[]" ] && ok || bad "and no observers" "$obs"
grep -q '^HighWatermark: *[0-9]' <<<"$st" && ok || bad "a high watermark" "$st"

rep=$("$KAFKA_HOME/bin/kafka-metadata-quorum.sh" --bootstrap-server "127.0.0.1:$CC" --command-config "$T/client.properties" describe --replication 2>&1)
lines=$(grep -cE '^[0-9]+ ' <<<"$rep")
[ "$lines" = 3 ] && ok || bad "--replication lists the three voters" "$rep"
grep -qE "^[0-9]+ .*Leader" <<<"$rep" && ok || bad "one of them as the leader" "$rep"
python3 - "$rep" <<'PY' && ok || bad "the leader's log end is at least every follower's" "$rep"
import sys
rows = [l.split() for l in sys.argv[1].splitlines() if l[:1].isdigit()]
lead = [int(r[2]) for r in rows if "Leader" in r]
others = [int(r[2]) for r in rows if "Leader" not in r and r[2].lstrip("-").isdigit()]
sys.exit(0 if lead and all(o <= lead[0] for o in others) else 1)
PY

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
