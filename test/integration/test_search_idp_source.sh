#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an index following an idp's accounts (`--search s` on the idp, source=idp://auth/users in the
# search runtime's --schema): the accounts copied with what the provider shows, its rights carried along -- a user's
# token finds no account the provider hides from it, an admin's finds them --, the changes followed, a search runtime
# the idp does not name given nothing, and a restart of both copying anew without an account removed meanwhile.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the accounts not copied, or the e-mail sent where the provider shows it to admins alone
#   * a hidden or disabled account found by a user's token through the search runtime
#   * an admin's token not finding them (g:admins not held)
#   * a change, a hiding or a removal in the idp not reaching the index
#   * a search runtime --search does not name given the accounts
#   * a restart's change numbers read as the earlier run's, so a removed account stays found
#   * a signed-in account not online, or a search runtime started again filtering by the copy's offline
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

daemon_isolate search_idp_source
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE+1975)); P=$((SL_PORT_BASE+1976)); P2=$((SL_PORT_BASE+1977))
trap daemon_stop EXIT

echo "=== Integration: an index following an idp's accounts ==="
daemon_start "$BIN"
printf 'wiki wikisecret http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" --search s -s >/dev/null 2>&1 \
    || bad "create idp" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add anna --password annapassword1 --name "Anna Schmidt" --email anna@example.com >/dev/null
"$BIN" idp-user auth add bob --password bobpassword12 --name "Bob Anderson" --email bob@example.com --groups admins >/dev/null
"$BIN" idp-user auth add hide --password hidepassword1 --name "Hidden Annie" >/dev/null
"$BIN" idp-user auth set hide people_hidden=1 >/dev/null 2>&1
"$BIN" idp-user auth add dis --password dispassword12 --name "Dis Abled" >/dev/null
"$BIN" idp-user auth set dis disabled=1 >/dev/null 2>&1
search_keys "$T/keys"
printf 'people shared search=username,name filter=hidden live=online source=idp://auth/users\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create search other -p "$P2" --keys "$T/keys" --dir "$T/o" --schema "$T/schema" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create the other search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"; wait_health "$P2"

cat > "$T/q.py" <<'PY'
import base64, json, sys, urllib.error, urllib.parse, urllib.request
I, S = "http://127.0.0.1:%s" % sys.argv[1], "http://127.0.0.1:%s" % sys.argv[2]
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
def found(tok, q=""):
    st, body, _ = req(S + "/indexes/people/search", "POST", json.dumps({"q": q, "limit": 50}).encode(),
                      {"Content-Type": "application/json", "Authorization": "Bearer " + tok})
    try: return sorted(h["username"] for h in json.loads(body)["hits"])
    except Exception: return "%s %s" % (st, body[:120])
print(" | ".join(str(found(token(u, p))) for u, p in (("anna", "annapassword1"), ("bob", "bobpassword12"))))
PY
seen() { python3 "$T/q.py" "$PI" "$P"; }

same "the accounts are copied" "$(wait_docs "$P" people 4 150)" "4"
same "with what the provider shows, and no e-mail" \
    "$(api "$P" POST /indexes/people/search --data '{"q":"bob"}' | jq_py 'h=d["hits"][0]; print(sorted(k for k in h if not k.startswith("_")))')" \
    "['disabled', 'hidden', 'id', 'name', 'online', 'picture', 'username']"
same "a user finds no hidden or disabled account through the search runtime, an admin finds them" "$(seen)" \
    "['anna', 'bob'] | ['anna', 'bob', 'dis', 'hide']"

"$BIN" idp-user auth set anna name="Anna Neumann" >/dev/null 2>&1
got=""; for _ in $(seq 1 100); do got=$(api "$P" POST /indexes/people/search --data '{"q":"neumann"}' | jq_py 'print(",".join(h["username"] for h in d["hits"]))'); [ "$got" = anna ] && break; sleep 0.1; done
same "a change is followed" "$got" "anna"
"$BIN" idp-user auth set anna people_hidden=1 >/dev/null 2>&1
got=""; for _ in $(seq 1 100); do got=$(seen); [ "$got" = "['bob'] | ['anna', 'bob', 'dis', 'hide']" ] && break; sleep 0.1; done
same "an account that hides itself is no longer found by a user" "$got" "['bob'] | ['anna', 'bob', 'dis', 'hide']"
"$BIN" idp-user auth remove dis >/dev/null 2>&1
same "a removal is followed" "$(wait_docs "$P" people 3 150)" "3"

# Presence: anna and bob signed in above, after their accounts were copied offline; bob's text was not sent since.
online_now() { api "$P" POST /indexes/people/search --data '{"q":"","filter":"online = true","limit":50}' | jq_py 'print(sorted(h["username"] for h in d["hits"]))'; }
got=""; for _ in $(seq 1 100); do got=$(online_now); [ "$got" = "['anna', 'bob']" ] && break; sleep 0.1; done
same "an account signed in is online, a live value its text is not sent again for" "$got" "['anna', 'bob']"
# A restart of the search runtime while they are online: the idp sends every presence first, and the first search
# after it waits for that rather than read the copy's offline.
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "after a restart the first search filters by the idp's sessions" "$(online_now)" "['anna', 'bob']"

same "a search runtime the idp does not name is given nothing" \
    "$(api "$P2" GET /indexes/people/stats | jq_py 'print(d.get("numberOfDocuments"))') $("$BIN" stats auth 2>/dev/null | grep -c '^feed_calls:')" "0 1"

# A restart numbers the changes anew, above the earlier run's, and keeps no history from before it: the index is
# copied again, and an account removed while the search runtime was stopped is gone from it by the copy's end.
"$BIN" stop s >/dev/null 2>&1
"$BIN" idp-user auth remove hide >/dev/null 2>&1
daemon_restart
"$BIN" start s >/dev/null 2>&1
wait_health "$P"
same "after a restart of both, the copy holds the accounts as they are" "$(wait_docs "$P" people 2 150)" "2"
same "and the rights still hold" "$(seen)" "['bob'] | ['anna', 'bob']"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
