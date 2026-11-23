#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the search runtime's security points of plan 9.2 and 9.3, each beside the case it must still
# take -- tenant tokens only HMAC-signed and not past exp, keys of 16 characters at least, Elasticsearch's Basic
# authentication only from this machine, the depth bounds of filters, ES queries, aggregations and JSON, no query
# text in the log, and the state files readable by the runtime alone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a tenant token signed with "none" or meant for an RSA key taken, or one past its exp
#   * a --keys secret shorter than 16 characters taken
#   * a Basic password taken from another machine (over plain HTTP), or refused from this one
#   * a filter, an ES query, an aggregation or a JSON body nested past its bound read (a stack the asker chooses)
#   * a histogram whose interval is small for its field's spread making buckets without bound (CPU and memory)
#   * a search's words written to the daemon's log
#   * a task log or key file others may read
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_security
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1955))
trap daemon_stop EXIT

echo "=== Integration: tokens, keys, Basic, depths, the log ==="
daemon_start "$BIN"
printf 'admin short12345 admin\n' > "$T/short"
same "a key shorter than 16 characters is refused" "$("$BIN" create search bad -p $((P+1)) --keys "$T/short" --dir "$T/bad" -s >/dev/null 2>&1; echo $?)" "1"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/d/settings --data '{"filterableAttributes":["owner"]}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":1,"t":"doc open","owner":"x"},{"id":2,"t":"doc two","owner":"y"}]' | task_of)" >/dev/null
KS=$(api "$P" POST /keys --data '{"name":"s","actions":["search"],"indexes":["d"],"expiresAt":null}' | jq_py 'print(d["key"])')
US=$(api "$P" GET /keys | jq_py 'print([k["uid"] for k in d["results"] if k.get("name") == "s"][0])')
tok() { python3 -c "
import base64,hmac,hashlib,json,sys,time
b=lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
alg,exp=sys.argv[3],sys.argv[4]
body={'apiKeyUid':sys.argv[2],'searchRules':['*']}
if exp: body['exp']=int(time.time())+int(exp)
h=b({'alg':alg,'typ':'JWT'}); p=b(body)
s=b'' if alg in ('none','RS256') else hmac.new(sys.argv[1].encode(),(h+'.'+p).encode(),hashlib.sha256).digest()
print(h+'.'+p+'.'+base64.urlsafe_b64encode(s).rstrip(b'=').decode())" "$KS" "$US" "$1" "${2:-}"; }
DOC='{"q":"doc"}'
code() { curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -H 'Content-Type: application/json' "http://127.0.0.1:$P/indexes/d/search" --data "${2:-$DOC}"; }
same "a tenant token signed HS256 is taken" "$(code "$(tok HS256)")" "200"
same "one signed with none is refused" "$(code "$(tok none)")" "403"
same "one meant for an RSA key is refused" "$(code "$(tok RS256)")" "403"
same "one past its exp is refused, one before it taken" "$(code "$(tok HS256 -60)") $(code "$(tok HS256 60)")" "403 200"

same "ES Basic from another address is refused over plain HTTP" "$(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.2 -u "admin:$SKEY" "http://127.0.0.1:$P/_cluster/health")" "401"
same "and taken from this machine" "$(curl -s -o /dev/null -w '%{http_code}' -u "admin:$SKEY" "http://127.0.0.1:$P/_cluster/health")" "200"

nest() { python3 -c "import sys; n=int(sys.argv[1]); print('{\"q\":\"\",\"filter\":\"' + '('*n + 'owner = x' + ')'*n + '\"}')" "$1"; }
same "a filter 30 deep is read, one 40 deep refused" "$(code "$SKEY" "$(nest 30)") $(code "$SKEY" "$(nest 40)")" "200 400"
esq() { python3 -c "
import json,sys
q={'match_all':{}}
for _ in range(int(sys.argv[1])): q={'bool':{'must':q}}
print(json.dumps({'query':q}))" "$1"; }
es() { curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P/d/_search" --data "$1"; }
same "an ES query 19 bools deep is read, one 21 deep refused" "$(es "$(esq 19)") $(es "$(esq 21)")" "200 400"
aggs() { python3 -c "
import json,sys
a={'terms':{'field':'owner'}}
for _ in range(int(sys.argv[1])): a={'terms':{'field':'owner'},'aggs':{'x':a}}
print(json.dumps({'size':0,'aggs':{'x':a}}))" "$1"; }
same "aggregations 4 deep are read, 6 deep refused" "$(es "$(aggs 3)") $(es "$(aggs 5)")" "200 400"
curl -s -o /dev/null -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/x-ndjson' "http://127.0.0.1:$P/_bulk?refresh=true" \
    --data-binary $'{"index":{"_index":"wide","_id":"1"}}\n{"n":0}\n{"index":{"_index":"wide","_id":"2"}}\n{"n":1000000000}\n'
hist() { curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P/wide/_search" --data "{\"size\":0,\"aggs\":{\"h\":{\"histogram\":{\"field\":\"n\",\"interval\":$1,\"min_doc_count\":0}}}}"; }
same "an aggregation past 65,536 buckets is refused, a coarser one answered" "$(hist 1) $(hist 100000000)" "400 200"
same "a JSON body nested 70 deep is refused" "$(code "$SKEY" "$(python3 -c "print('{\"q\":\"doc\",\"x\":' + '['*70 + ']'*70 + '}')")")" "400"

code "$SKEY" '{"q":"wordnobodyelseknows"}' >/dev/null
sleep 0.3
same "a search's words are in no log" "$(grep -c wordnobodyelseknows "$SOCKETLEY_DLOG")" "0"
same "the task log and the keys are the runtime's alone" "$(stat -c %a "$T/s/tasks.log" "$T/s/keys.json" | tr '\n' ' ')" "600 600 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 14 ] || exit 1
