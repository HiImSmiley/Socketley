#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a search runtime's Lua callbacks cannot widen what an asker may see (plan 9.5) -- on_search taking
# the filter away or asking for another's documents, with a key whose _acl tokens hold some documents back and with a
# tenant token whose rule is a filter; on_results sees only the hits the asker may see.  Each beside its positive
# counterpart, the master key.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the rights applied before on_search, so a callback that sets the filter sets them aside
#   * a tenant token's rule filter replaced by the callback's filter instead of joined to it
#   * on_results handed hits the rights then take away (its script would have seen them)
#   * a test that passes on a callback that never ran (the master key's answer shows it did)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_lua_rights
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1951))
trap daemon_stop EXIT

echo "=== Integration: Lua callbacks and the asker's rights ==="
daemon_start "$BIN"
search_keys "$T/keys"
cat > "$T/s.lua" <<'LUA'
function on_search(i, q, who)
  -- Takes every filter away, or asks for alice's own documents by name.
  if q.q == "mine" then q.filter = "owner = alice" else q.filter = nil end
  q.q = ""
  return q
end
function on_results(i, q, r)
  local seen = {}
  for _, h in ipairs(r.hits or {}) do seen[#seen + 1] = tostring(h.id) end
  socketley.log("on_results saw [" .. table.concat(seen, ",") .. "]")
  return r
end
LUA
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --lua "$T/s.lua" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
wait_task "$P" "$(api "$P" PATCH /indexes/d/settings --data '{"filterableAttributes":["owner"]}' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" POST /indexes/d/documents --data '[{"id":1,"t":"open","owner":"none"},{"id":2,"t":"of alice","owner":"alice","_acl":["k:alice"]},{"id":3,"t":"of acme","owner":"acme"},{"id":4,"t":"of acme too","owner":"acme","_acl":["k:alice"]}]' | task_of)" >/dev/null
KB=$(api "$P" POST /keys --data '{"name":"bob","actions":["search"],"indexes":["d"],"expiresAt":null}' | jq_py 'print(d["key"])')
UID_B=$(api "$P" GET /keys | jq_py 'print([k["uid"] for k in d["results"] if k.get("name") == "bob"][0])')
as() { curl -s -X POST -H "Authorization: Bearer $1" -H 'Content-Type: application/json' "http://127.0.0.1:$P/indexes/d/search" --data "$2"; }
ids() { jq_py 'print(",".join(sorted(str(h["id"]) for h in d.get("hits", []))))'; }
saw() { grep -o 'on_results saw \[[^]]*\]' "$SOCKETLEY_DLOG" | tail -1; }

same "the master key: on_search ran and took the filter away" "$(as "$SKEY" '{"q":"x","filter":"owner = none"}' | ids)" "1,2,3,4"
same "a key without the token: the filter taken away shows nothing it may not see" "$(as "$KB" '{"q":"x","filter":"owner = none"}' | ids)" "1,3"
sleep 0.2
same "on_results saw only those hits" "$(saw)" "on_results saw [1,3]"
same "a filter naming another's documents finds none of them" "$(as "$KB" '{"q":"mine"}' | ids)" ""
same "while the master key finds them so" "$(as "$SKEY" '{"q":"mine"}' | ids)" "2"

# A tenant token whose rule is a filter: the callback's filter is joined to it, never in its place.
TOK=$(python3 -c "
import base64,hmac,hashlib,json,sys
b=lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
h=b({'alg':'HS256','typ':'JWT'}); p=b({'apiKeyUid':sys.argv[2],'searchRules':{'d':{'filter':'owner = acme'}}})
s=base64.urlsafe_b64encode(hmac.new(sys.argv[1].encode(),(h+'.'+p).encode(),hashlib.sha256).digest()).rstrip(b'=').decode()
print(h+'.'+p+'.'+s)" "$KB" "$UID_B")
same "a tenant token's rule holds though the callback took the filter away" "$(as "$TOK" '{"q":"x"}' | ids)" "3"
same "and the key's tokens beside it" "$(as "$TOK" '{"q":"mine"}' | ids)" ""

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
