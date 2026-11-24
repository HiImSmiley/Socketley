#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: idp people search -- GET /users for a signed-in account (prefix, typo, the account's own name
# first), the fields a user and an admin see, an account that hid itself, the rate limit, Lua's find_users, and the
# storage share dialog's suggestions through the idp.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a search without a token answered
#   * a prefix or a one-letter typo not finding the account, or an exact username not first
#   * a user shown another's email, or found by it; an admin not shown email and hidden
#   * an account that hid itself shown to a user
#   * no limit on how often one account searches
#   * socketley.idp.find_users not answering its callback
#   * the share dialog's ?q not asking the idp
#   * an idp started without --search-builtin answering a people search
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate idp_user_search
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE+1950)); PS=$((SL_PORT_BASE+1951)); PST=$((SL_PORT_BASE+1952)); PN=$((SL_PORT_BASE+1953))
trap daemon_stop EXIT

echo "=== Integration: finding people in an idp ==="
daemon_start "$BIN"
printf 'wiki wikisecret http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth --search-builtin -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
for _ in $(seq 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PI/jwks)" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add anna --password annapassword1 --name "Anna Schmidt" --email anna@example.com >/dev/null
"$BIN" idp-user auth add andrea --password andreapassword1 --name "Andrea Mueller" --email andrea@example.com >/dev/null
"$BIN" idp-user auth add bob --password bobpassword12 --name "Bob Anderson" --email bob@example.com --groups admins >/dev/null
"$BIN" idp-user auth add hide --password hidepassword1 --name "Hidden Annie" >/dev/null
"$BIN" idp-user auth set hide people_hidden=1 >/dev/null 2>&1
cat > "$T/q.py" <<'PY'
import sys, json, urllib.request, urllib.parse
I = "http://127.0.0.1:%s" % sys.argv[1]; CB = "http://127.0.0.1:9/cb"
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NR)
def req(m, p, form=None, headers=None):
    h = dict(headers or {}); data = urllib.parse.urlencode(form).encode() if form is not None else None
    if data is not None: h["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        with op.open(urllib.request.Request(I + p, data=data, method=m, headers=h)) as r: return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e: return e.code, e.read().decode(), e.headers
import base64
def token(user, pw):
    auth = dict(client_id="wiki", redirect_uri=CB, response_type="code", scope="openid profile", state="x")
    st, body, h = req("POST", "/authorize", dict(auth, username=user, password=pw))
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query)).get("code")
    st, body, _ = req("POST", "/token", dict(grant_type="authorization_code", code=code, redirect_uri=CB),
                      {"Authorization": "Basic " + base64.b64encode(b"wiki:wikisecret").decode()})
    return json.loads(body)["access_token"]
def users(tok, q, **kw):
    st, body, _ = req("GET", "/users?" + urllib.parse.urlencode(dict(q=q, **kw)), headers={"Authorization": "Bearer " + tok} if tok else None)
    try: return st, json.loads(body).get("users")
    except Exception: return st, body[:80]
if len(sys.argv) > 2:
    st, body, _ = req("GET", "/users?q=an", headers={"Authorization": "Bearer " + token("anna", "annapassword1")})
    print(st, json.loads(body).get("error"))
    sys.exit(0)
ta, tb = token("anna", "annapassword1"), token("bob", "bobpassword12")
print("no token", users(None, "an")[0])
print("a", sorted(u["username"] for u in users(ta, "a")[1]))
print("an", sorted(u["username"] for u in users(ta, "an")[1]))
print("andera (typo)", [u["username"] for u in users(ta, "andera")[1]])
print("anna exact first", [u["username"] for u in users(ta, "anna")[1]][:2])
print("user fields", sorted(users(ta, "bob")[1][0].keys()))
print("by email as user", [u["username"] for u in users(ta, "example")[1]])
print("admin sees", sorted((u["username"], u.get("hidden")) for u in users(tb, "an")[1]), sorted(users(tb, "bob")[1][0].keys()))
codes = [users(ta, "x")[0] for _ in range(70)]
print("rate", codes.count(429) > 0)
PY
out=$(python3 "$T/q.py" "$PI")
line() { echo "$out" | grep "^$1" | head -1; }
same "no token, no answer" "$(line 'no token')" "no token 401"
same "a prefix of one letter" "$(line 'a ')" "a ['andrea', 'anna', 'bob']"
same "a prefix" "$(line 'an ')" "an ['andrea', 'anna', 'bob']"
same "a typo" "$(line 'andera')" "andera (typo) ['andrea', 'bob']"
same "an exact username first" "$(line 'anna exact')" "anna exact first ['anna']"
same "a user sees no email" "$(line 'user fields')" "user fields ['name', 'sub', 'username']"
same "and finds no one by an email" "$(line 'by email')" "by email as user []"
same "an admin sees email, hidden and disabled, and the hidden account" "$(line 'admin sees')" "admin sees [('andrea', False), ('anna', False), ('bob', False), ('hide', True)] ['disabled', 'email', 'hidden', 'name', 'sub', 'username']"
same "searches are limited" "$(line rate)" "rate True"
cat > "$T/s.lua" <<'LUA'
socketley.idp.find_users("auth", "andr", {limit = 5}, function(users, err)
  local names = {}
  for _, u in ipairs(users or {}) do names[#names + 1] = u.username .. (u.email and ("<" .. u.email .. ">") or "") end
  socketley.log("lua find_users: " .. table.concat(names, ",") .. " " .. tostring(err))
end)
LUA
"$BIN" create server s -p "$PS" --lua "$T/s.lua" -s >/dev/null 2>&1
got=""; for _ in $(seq 1 50); do got=$(grep -ho "lua find_users: .*" "$SOCKETLEY_DLOG" | head -1); [ -n "$got" ] && break; sleep 0.1; done
same "Lua's find_users answers its callback" "$got" "lua find_users: andrea<andrea@example.com> nil"
printf '[root]\nadmin = true\nAKIAPEOPLEROOT000000:peoplerootsecretpeoplerootsecretpeople0\n' > "$T/creds"
"$BIN" create storage st -p "$PST" --dir "$T/st" --credentials "$T/creds" --idp auth -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PST/")" != 000 ] && break; sleep 0.1; done
same "the share dialog suggests people through the idp" "$(curl -s -u AKIAPEOPLEROOT000000:peoplerootsecretpeoplerootsecretpeople0 -H 'X-Socketley-UI: 1' "http://127.0.0.1:$PST/~ui/users?q=an" | jq_py 'print(sorted(u["id"] for u in d["users"]))')" "['andrea', 'anna', 'bob']"
# The default is no people search: an idp started without --search-builtin answers none, to a signed-in account too.
"$BIN" create idp plain -p "$PN" --clients "$T/clients" --issuer "http://127.0.0.1:$PN" -s >/dev/null 2>&1
for _ in $(seq 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PN/jwks)" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user plain add anna --password annapassword1 --name "Anna Schmidt" >/dev/null
same "an idp without --search-builtin keeps no people search" "$(python3 "$T/q.py" "$PN" plain)" "404 not_found"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 12 ] || exit 1
