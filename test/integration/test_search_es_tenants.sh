#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a tenant token's searchRules filter and an idp token's x-socketley-tenantFilter hold on the
# Elasticsearch API as they do on the Meilisearch API -- a tenant reads its own documents through _search, _count,
# _msearch and an aggregation, and never another tenant's, each beside the Meilisearch search that already held.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the ES API reading a tenant token's index with no filter: every tenant's documents in a match_all
#   * the same for _count, _msearch and a terms aggregation, which do not go through _search's body
#   * an idp token's tenantFilter left out on ES, so one account reads every account's documents
#   * a filter the token's rule names but that does not hold on ES as on Meilisearch (the positive counterparts)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate search_es_tenants
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE+1981)); P=$((SL_PORT_BASE+1982))
trap daemon_stop EXIT

echo "=== Integration: tenant and idp tokens on the ES API ==="
daemon_start "$BIN"
printf 'wiki wikisecret http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 \
    || bad "create idp" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add anna --password annapassword1 >/dev/null
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/orders/settings --data '{"filterableAttributes":["tenant_id","owner"],"x-socketley-tenantFilter":"owner = {username}"}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST "/indexes/orders/documents?primaryKey=id" --data '[{"id":1,"t":"order","tenant_id":42,"owner":"anna"},{"id":2,"t":"order","tenant_id":7,"owner":"bob"},{"id":3,"t":"order","tenant_id":7,"owner":"carl"}]' | task_of)" >/dev/null

KS=$(api "$P" POST /keys --data '{"name":"t","actions":["search"],"indexes":["orders"],"expiresAt":null}' | jq_py 'print(d["key"])')
US=$(api "$P" GET /keys | jq_py 'print([k["uid"] for k in d["results"] if k.get("name") == "t"][0])')
TT=$(python3 -c "
import base64,hmac,hashlib,json,sys
b=lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
h=b({'alg':'HS256','typ':'JWT'}); p=b({'apiKeyUid':sys.argv[2],'searchRules':{'orders':{'filter':'tenant_id = 42'}}})
print(h+'.'+p+'.'+base64.urlsafe_b64encode(hmac.new(sys.argv[1].encode(),(h+'.'+p).encode(),hashlib.sha256).digest()).rstrip(b'=').decode())" "$KS" "$US")
IT=$(python3 - "$PI" <<'PY'
import base64, json, sys, urllib.error, urllib.parse, urllib.request
I, CB = "http://127.0.0.1:%s" % sys.argv[1], "http://127.0.0.1:9/cb"
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NR)
def req(url, data, headers):
    try:
        with op.open(urllib.request.Request(url, data=data, method="POST", headers=headers)) as r: return r.read().decode(), r.headers
    except urllib.error.HTTPError as e: return e.read().decode(), e.headers
form = dict(client_id="wiki", redirect_uri=CB, response_type="code", scope="openid profile", state="x", username="anna", password="annapassword1")
_, h = req(I + "/authorize", urllib.parse.urlencode(form).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query)).get("code")
body, _ = req(I + "/token", urllib.parse.urlencode(dict(grant_type="authorization_code", code=code, redirect_uri=CB)).encode(),
              {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + base64.b64encode(b"wiki:wikisecret").decode()})
print(json.loads(body)["access_token"])
PY
)
as() { local k=$1 m=$2 p=$3; shift 3; curl -s -X "$m" -H "Authorization: Bearer $k" -H 'Content-Type: application/json' "http://127.0.0.1:$P$p" "$@"; }
es_ids() { jq_py 'print(",".join(sorted(str(h["_source"]["id"]) for h in d["hits"]["hits"])) or "none")'; }

for who in tenant idp; do
    k=$TT; [ "$who" = idp ] && k=$IT
    same "the $who token's Meilisearch search finds its own" "$(as "$k" POST /indexes/orders/search --data '{"q":""}' | hit_ids)" "1"
    same "its ES _search of everything finds its own and no other tenant's" "$(as "$k" POST /orders/_search --data '{"query":{"match_all":{}},"size":100}' | es_ids)" "1"
    same "its ES _count counts its own" "$(as "$k" POST /orders/_count --data '{"query":{"match_all":{}}}' | jq_py 'print(d["count"])')" "1"
    same "its ES _msearch finds its own" "$(printf '{"index":"orders"}\n{"query":{"match_all":{}}}\n' | as "$k" POST /_msearch -H 'Content-Type: application/x-ndjson' --data-binary @- | jq_py 'print(d["responses"][0]["hits"]["total"]["value"])')" "1"
    same "a terms aggregation shows no other tenant's value" "$(as "$k" POST /orders/_search --data '{"size":0,"aggs":{"t":{"terms":{"field":"tenant_id"}}}}' | jq_py 'print(sorted(b["key"] for b in d["aggregations"]["t"]["buckets"]))')" "[42]"
done
same "the master key reads every tenant on ES" "$(api "$P" POST /orders/_search --data '{"query":{"match_all":{}}}' | es_ids)" "1,2,3"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
