#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# suite: host -- its containers are on the host's network, which a network namespace of its own cannot reach
# Integration test: the applications the guide "Moving from Elasticsearch" names, against a search runtime's
# Elasticsearch API, each in its own container on the host's network -- Fluent Bit's and Vector's `elasticsearch`
# outputs writing log records, elasticdump copying an index's mapping and data to another, Grafana's Elasticsearch
# data source passing its health check and its query.  Each part is skipped without docker or its image.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a log shipper's bulk refused or half taken (its version probe, its templates, its _bulk lines)
#   * scroll or _bulk shaped so elasticdump stops or copies otherwise
#   * the info, _mapping or _msearch answers Grafana reads differing from what it expects
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v docker >/dev/null 2>&1 || { echo "  SKIP: docker is required"; exit 0; }
FLUENT=fluent/fluent-bit:3.2; VECTOR=timberio/vector:0.43.1-debian; NODE=node:20-bookworm-slim; GRAFANA=grafana/grafana:11.4.0
have() { docker image inspect "$1" >/dev/null 2>&1; }

daemon_isolate search_es_apps
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1940))
GP=$((SL_PORT_BASE+1941))
TAG="skl-es-apps-$$"
trap 'docker ps -aq --filter "label=$TAG" | xargs -r docker rm -f >/dev/null 2>&1; daemon_stop' EXIT

echo "=== Integration: Fluent Bit, Vector, elasticdump and Grafana against the ES API ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
count() { curl -s -u "admin:$SKEY" "http://127.0.0.1:$P/$1/_count" | jq_py 'print(d.get("count", 0))'; }
waitcount() { local n=0; for _ in $(seq 1 ${3:-150}); do n=$(count "$1"); [ "${n:-0}" -ge "$2" ] && break; sleep 0.2; done; echo "${n:-0}"; }
run() { docker run -d --label "$TAG" --network host "$@" >/dev/null 2>&1; }

if have "$FLUENT"; then
    cat > "$T/fluent.conf" <<EOF
[INPUT]
    Name dummy
    Dummy {"message":"fluent says hello","level":"info"}
    Samples 20
[OUTPUT]
    Name es
    Match *
    Host 127.0.0.1
    Port $P
    Index fluent
    HTTP_User admin
    HTTP_Passwd $SKEY
    Suppress_Type_Name On
EOF
    run -v "$T/fluent.conf:/fluent-bit/etc/fluent-bit.conf:ro" "$FLUENT"
    same "Fluent Bit's es output writes every record" "$(waitcount fluent 20)" "20"
    same "and they are searchable" "$(curl -s -u "admin:$SKEY" "http://127.0.0.1:$P/fluent/_search?q=hello&size=0" | jq_py 'print(d["hits"]["total"]["value"])')" "20"
else
    echo "  SKIP: $FLUENT"
fi

if have "$VECTOR"; then
    cat > "$T/vector.yaml" <<EOF
sources:
  gen:
    type: demo_logs
    format: json
    count: 25
sinks:
  es:
    type: elasticsearch
    inputs: [gen]
    endpoints: ["http://127.0.0.1:$P"]
    bulk:
      index: vector
    auth:
      strategy: basic
      user: admin
      password: $SKEY
    api_version: v8
EOF
    run -v "$T/vector.yaml:/etc/vector/vector.yaml:ro" "$VECTOR" --config /etc/vector/vector.yaml
    same "Vector's elasticsearch sink writes every event" "$(waitcount vector 25)" "25"
else
    echo "  SKIP: $VECTOR"
fi

if have "$NODE"; then
    curl -s -u "admin:$SKEY" -X PUT "http://127.0.0.1:$P/src" -H 'Content-Type: application/json' \
        --data '{"mappings":{"properties":{"message":{"type":"text"},"n":{"type":"long"}}}}' >/dev/null
    python3 -c "
import json
for i in range(300): print(json.dumps({'index':{'_index':'src','_id':str(i)}})); print(json.dumps({'message':'line %d' % i,'n':i}))" > "$T/bulk"
    curl -s -u "admin:$SKEY" -X POST "http://127.0.0.1:$P/_bulk?refresh=wait_for" -H 'Content-Type: application/x-ndjson' --data-binary @"$T/bulk" >/dev/null
    U="http://admin:$SKEY@127.0.0.1:$P"
    docker run --rm --label "$TAG" --network host -e npm_config_cache=/tmp/npm "$NODE" sh -c \
        "npx -y elasticdump@6.110.0 --input=$U/src --output=$U/dst --type=mapping >/dev/null 2>&1 && npx -y elasticdump@6.110.0 --input=$U/src --output=$U/dst --type=data --limit=100 >/dev/null 2>&1" \
        >/dev/null 2>&1
    same "elasticdump copies an index's mapping and every document" "$(waitcount dst 300 50) $(curl -s -u "admin:$SKEY" "http://127.0.0.1:$P/dst/_mapping" | jq_py 'print(d["dst"]["mappings"]["properties"]["n"]["type"])')" "300 long"
else
    echo "  SKIP: $NODE"
fi

if have "$GRAFANA"; then
    run -e GF_SERVER_HTTP_PORT="$GP" -e GF_SECURITY_ADMIN_PASSWORD=grafanatest "$GRAFANA"
    G="http://admin:grafanatest@127.0.0.1:$GP"
    # Ready when its database is: before that the port answers, and a data source posted then is lost.  Its first start
    # migrates its database, which beside a parallel suite took minutes.
    gh=""; g0=$SECONDS
    for _ in $(seq 1 600); do gh=$(curl -sf "$G/api/health" 2>/dev/null); grep -q '"database": *"ok"' <<<"$gh" && break; sleep 0.5; done
    grep -q '"database": *"ok"' <<<"$gh" && ok "Grafana is ready within five minutes" || bad "Grafana is ready within five minutes" \
        "after $((SECONDS - g0)) s its health says '$gh'; $(docker logs --tail 5 "$(docker ps -q --filter label="$TAG" --filter ancestor="$GRAFANA" | head -1)" 2>&1 | tr '\n' '|' | cut -c1-400)"
    curl -s -u "admin:$SKEY" -X PUT "http://127.0.0.1:$P/metrics-1" -H 'Content-Type: application/json' \
        --data '{"mappings":{"properties":{"@timestamp":{"type":"date"},"v":{"type":"long"}}}}' >/dev/null
    curl -s -u "admin:$SKEY" -X POST "http://127.0.0.1:$P/metrics-1/_doc?refresh=wait_for" -H 'Content-Type: application/json' \
        --data "{\"@timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"v\":7}" >/dev/null
    for _ in $(seq 1 60); do
        ds=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$G/api/datasources" -H 'Content-Type: application/json' --data "{\"name\":\"skl\",\"uid\":\"skl\",\"type\":\"elasticsearch\",\"access\":\"proxy\",\"url\":\"http://127.0.0.1:$P\",\"basicAuth\":true,\"basicAuthUser\":\"admin\",\"secureJsonData\":{\"basicAuthPassword\":\"$SKEY\"},\"jsonData\":{\"index\":\"metrics-*\",\"timeField\":\"@timestamp\"}}")
        [ "$ds" = 200 ] || [ "$ds" = 409 ] && break; sleep 0.5
    done
    hl=""; for _ in $(seq 1 60); do
        hl=$(curl -s "$G/api/datasources/uid/skl/health" | jq_py 'print(d.get("status") or d.get("message"))'); [ "$hl" = OK ] && break; sleep 0.5
    done
    same "Grafana's Elasticsearch data source passes its health check" "$hl" "OK"
    now=$(date +%s)000
    same "and its query counts the document" "$(curl -s -X POST "$G/api/ds/query" -H 'Content-Type: application/json' --data "{\"from\":\"$((now-3600000))\",\"to\":\"$((now+60000))\",\"queries\":[{\"refId\":\"A\",\"datasource\":{\"uid\":\"skl\"},\"query\":\"*\",\"metrics\":[{\"type\":\"count\",\"id\":\"1\"}],\"bucketAggs\":[{\"type\":\"date_histogram\",\"id\":\"2\",\"field\":\"@timestamp\",\"settings\":{\"interval\":\"auto\"}}],\"timeField\":\"@timestamp\"}]}" | jq_py 'print(int(sum(v for v in d["results"]["A"]["frames"][0]["data"]["values"][1] if v)))')" "1"
else
    echo "  SKIP: $GRAFANA"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
