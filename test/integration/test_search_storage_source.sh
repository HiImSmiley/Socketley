#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an index following a storage bucket's names (`--search s` on a storage of two shards,
# source=storage://st/<bucket> in the search runtime's --schema): every shard's names copied and their changes
# followed, and the storage's rights carried along -- an account of the idp finds a bucket's files only where the
# storage lets it list the bucket, never one a policy keeps it from reading, and counts no more than the bucket's
# rights let in; a way of searching that checks no hit finds none; a search runtime the storage does not name is
# given nothing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a shard's names not copied, or a copy's end deleting another shard's
#   * an addition or a deletion in the bucket not reaching the index
#   * a bucket the account may not list found, or counted in estimatedTotalHits
#   * an object a Deny keeps from the account counted in estimatedTotalHits or in a facet's distribution
#   * an object a Deny keeps from the account answered among its hits
#   * a multi-search with an idp token finding the bucket's files unchecked
#   * a search runtime --search does not name given the names
#   * an account of the search runtime's idp taken for the storage's user of the same name, when their idps differ
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

daemon_isolate search_storage_source
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE+1980)); PST=$((SL_PORT_BASE+1981)); P=$((SL_PORT_BASE+1982)); P2=$((SL_PORT_BASE+1983))
U="http://127.0.0.1:$PST"
trap daemon_stop EXIT

echo "=== Integration: an index following a storage bucket's names ==="
daemon_start "$BIN"
printf 'wiki wikisecret http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 \
    || bad "create idp" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add anna --password annapassword1 >/dev/null
"$BIN" idp-user auth add bob --password bobpassword12 >/dev/null
cat > "$T/creds" <<EOF
[anna]
AKIASRCANNA00000000A:srcannasecretsrcannasecretsrcanna000000
[bob]
AKIASRCBOB000000000B:srcbobsecretsrcbobsecretsrcbobsecret000
EOF
A="AKIASRCANNA00000000A:srcannasecretsrcannasecretsrcanna000000"
B="AKIASRCBOB000000000B:srcbobsecretsrcbobsecretsrcbobsecret000"
"$BIN" create storage st -p "$PST" --dir "$T/st" --credentials "$T/creds" --idp auth --search s --shards 2 -s >/dev/null 2>&1 \
    || bad "create storage" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3() { local who=$1; shift; curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" -o /dev/null -w '%{http_code}' "$@"; }
s3 "$A" -X PUT "$U/lib" >/dev/null
s3 "$A" -X PUT "$U/lib?policy" -d '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/bob"},"Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::lib","arn:aws:s3:::lib/*"]},{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam:::user/bob"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::lib/plan/plan-secret.pdf"}]}' >/dev/null
for i in 0 1 2 3 4 5 6 7; do s3 "$A" -X PUT -H 'Content-Type: text/plain' --data-binary x "$U/lib/plan/plan-$i.txt" >/dev/null; done
s3 "$A" -X PUT -H 'Content-Type: application/pdf' --data-binary x "$U/lib/plan/plan-secret.pdf" >/dev/null
s3 "$B" -X PUT "$U/bobs" >/dev/null
s3 "$B" -X PUT -H 'Content-Type: text/plain' --data-binary x "$U/bobs/bob-plan.txt" >/dev/null

search_keys "$T/keys"
printf 'files shared search=name,key filter=type source=storage://st/lib\nbobfiles shared search=name source=storage://st/bobs\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create search other -p "$P2" --keys "$T/keys" --dir "$T/o" --schema "$T/schema" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create the other search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"; wait_health "$P2"

cat > "$T/q.py" <<'PY'
import base64, json, sys, urllib.error, urllib.parse, urllib.request
I, S, index, q = "http://127.0.0.1:%s" % sys.argv[1], "http://127.0.0.1:%s" % sys.argv[2], sys.argv[3], sys.argv[4]
multi = len(sys.argv) > 5
CB = "http://127.0.0.1:9/cb"
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NR)
def req(url, m, data=None, headers=None):
    try:
        with op.open(urllib.request.Request(url, data=data, method=m, headers=headers or {})) as r: return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e: return e.code, e.read().decode(), e.headers
def token(user, pw):
    form = dict(client_id="wiki", redirect_uri=CB, response_type="code", scope="openid profile", state="x", username=user, password=pw)
    st, body, h = req(I + "/authorize", "POST", urllib.parse.urlencode(form).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query)).get("code")
    st, body, _ = req(I + "/token", "POST", urllib.parse.urlencode(dict(grant_type="authorization_code", code=code, redirect_uri=CB)).encode(),
                      {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + base64.b64encode(b"wiki:wikisecret").decode()})
    return json.loads(body)["access_token"]
out = []
import os
for u, p in [x.split(":") for x in os.environ.get("USERS", "anna:annapassword1,bob:bobpassword12").split(",")]:
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + token(u, p)}
    if multi:
        st, body, _ = req(S + "/multi-search", "POST", json.dumps({"queries": [{"indexUid": index, "q": q, "limit": 50}]}).encode(), h)
        try: d = json.loads(body)["results"][0]
        except Exception: out.append("%s %s" % (st, body[:120])); continue
    else:
        st, body, _ = req(S + "/indexes/%s/search" % index, "POST", json.dumps({"q": q, "limit": 50, "facets": ["type"] if index == "files" else []}).encode(), h)
        try: d = json.loads(body)
        except Exception: out.append("%s %s" % (st, body[:120])); continue
    if "hits" not in d: out.append("%s %s" % (st, body[:120])); continue
    pdfs = d.get("facetDistribution", {}).get("type", {}).get("pdf", 0)
    out.append("%d %d" % (len(d["hits"]), d.get("estimatedTotalHits", -1)) + ("" if multi else " %d " % pdfs + ",".join(sorted(x["name"] for x in d["hits"] if x["name"].startswith("plan-s")))))
print(" | ".join(out))
PY
seen() { python3 "$T/q.py" "$PI" "$P" "$@"; }

same "every shard's names are copied" "$(wait_docs "$P" files 9 150) $(wait_docs "$P" bobfiles 1 150)" "9 1"
same "each shard's documents under its own ids" \
    "$(api "$P" POST /indexes/files/documents/fetch --data '{"limit":100}' | jq_py 'print(" ".join(sorted({r["id"].split("-")[0] for r in d["results"]})))')" "0 1"
same "with the name, folder and type a file has" \
    "$(api "$P" POST /indexes/files/search --data '{"q":"plan-secret"}' | jq_py 'h=d["hits"][0]; print(h["key"], h["name"], h["folder"], h["type"])')" \
    "plan/plan-secret.pdf plan-secret.pdf plan/ pdf"
# anna owns lib and finds all 9; bob lists it but a Deny keeps plan-secret.pdf from him: 8 hits, and neither the
# total nor the facet of its type counts the object he may not read.
same "an account finds what the storage lets it read, and neither finds nor counts an object a policy denies it" \
    "$(seen files plan)" "9 9 1 plan-secret.pdf | 8 8 0 "
same "a bucket the account may not list is neither found nor counted" "$(seen bobfiles plan)" "0 0 0  | 1 1 0 "
same "a multi-search, which checks no hit, finds none of a storage's files with an idp token" \
    "$(seen files plan multi)" "0 0 | 0 0"

s3 "$A" -X PUT -H 'Content-Type: text/plain' --data-binary x "$U/lib/plan/plan-new.txt" >/dev/null
s3 "$A" -X DELETE "$U/lib/plan/plan-0.txt" >/dev/null
got=""; for _ in $(seq 1 100); do got=$(api "$P" POST /indexes/files/search --data '{"q":"plan","limit":50}' | jq_py 'print(" ".join(sorted(h["name"] for h in d["hits"] if h["name"] in ("plan-new.txt","plan-0.txt"))))'); [ "$got" = plan-new.txt ] && break; sleep 0.1; done
same "an addition and a deletion in the bucket are followed" "$got" "plan-new.txt"

same "a search runtime the storage does not name is given nothing" \
    "$(api "$P2" GET /indexes/files/stats | jq_py 'print(d.get("numberOfDocuments"))')" "0"

# A storage and the search runtime it names signing accounts in through different idps: `anna` of the search's idp is
# not the storage's anna, whose bucket this is.
PI2=$((SL_PORT_BASE+1984)); PST2=$((SL_PORT_BASE+1985)); P3=$((SL_PORT_BASE+1986))
"$BIN" create idp auth2 -p "$PI2" --clients "$T/clients" --issuer "http://127.0.0.1:$PI2" -s >/dev/null 2>&1 \
    || bad "create the second idp" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI2/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth2 add anna --password otherpassword1 >/dev/null
"$BIN" create storage st2 -p "$PST2" --dir "$T/st2" --credentials "$T/creds" --idp auth --search s2 -s >/dev/null 2>&1 \
    || bad "create the second storage" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PST2/")" != 000 ] && break; sleep 0.1; done
s3 "$A" -X PUT "http://127.0.0.1:$PST2/own" >/dev/null
s3 "$A" -X PUT -H 'Content-Type: text/plain' --data-binary x "http://127.0.0.1:$PST2/own/plan-own.txt" >/dev/null
printf 'own shared search=name,key source=storage://st2/own\n' > "$T/schema2"
"$BIN" create search s2 -p "$P3" --keys "$T/keys" --dir "$T/s2" --schema "$T/schema2" --idp auth2 --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create the second search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P3"
wait_docs "$P3" own 1 150 >/dev/null
same "an account of another idp than the storage's finds nothing by its namesake's rights" \
    "$(wait_docs "$P3" own 1) $(USERS=anna:otherpassword1 python3 "$T/q.py" "$PI2" "$P3" own plan)" "1 0 0 0 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
