#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: the sql runtime's studio on --web -- its page, signing in with an account of --users, and the SQL
# a browser runs through it, which acts with that account's rights and with nothing this machine's own connections
# get. Skipped without psql.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the page not served whole (the kit's markers left in it), or without its CSP and frame refusal
#   * an ETag that never answers 304, or a gzip body served to a client that did not ask
#   * a call answered without a session; a wrong password or an unknown account let in
#   * the session cookie readable by script (no HttpOnly), sent cross-site (no SameSite=Strict), or behind TLS without
#     Secure and the __Host- prefix
#   * a POST another site's page could make: no X-Studio header, or an Origin that is not this host
#   * several statements answered as one set, their tags lost, a parameter not bound, an error without its position
#   * the studio's connection taken as this machine's own: an account without admin reaching the console, or
#     --anonymous trusting the studio, so any password signs in (the runtime trusts local connections without one)
#   * a session that outlives its account's password changed in --users, or its own sign-out
#   * failed sign-ins never barred: the eleventh from one address is answered 429
#   * the connection not named as the studio's in pg_stat_activity
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_studio
T="$SOCKETLEY_TMPD"
WEB=$((SL_PORT_BASE + 1981))
WEB2=$((SL_PORT_BASE + 1983))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the sql studio ==="
sql_users "$T/users" admin admin-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
sql_users "$T/users" bob bob-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
mkdir -p "$T/s1" "$T/s2"

daemon_start "$BIN"
"$BIN" create sql st --listen "unix:$T/s1" --users "$T/users" --web "$WEB" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --web starts"
# The same accounts, and --anonymous: this machine's own connections need no password there.
"$BIN" create sql an -p $((SL_PORT_BASE + 1985)) --listen "unix:$T/s2" --users "$T/users" --anonymous --web "$WEB2" -s >/dev/null 2>&1
ok "$?" 0 "and one with --anonymous"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$WEB/" && curl -s -o /dev/null "http://127.0.0.1:$WEB2/" && break; sleep 0.1; done

# The control for the --anonymous case: psql on its socket signs in with no password at all.
ok "$(PGPASSWORD= timeout 20 "$(pg_tool psql)" -XAtq -h "$T/s2" -p $((SL_PORT_BASE + 1985)) -U bob -d postgres -c "SELECT 'in'" 2>&1)" "in" \
   "control: under --anonymous this machine's psql signs in without a password"

python3 - "$WEB" "$WEB2" "$T" "$BIN" > "$T/out" 2>"$T/py.err" <<'PY'
import gzip, http.client, json, os, subprocess, sys, time
web, web2, tmp, binary = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]

def call(port, method, path, body=None, cookie=None, headers=None):
    h = {"Host": "127.0.0.1:%d" % port}
    if body is not None:
        h["Content-Type"] = "application/json"
        h["X-Studio"] = "1"
    if cookie:
        h["Cookie"] = cookie
    h.update(headers or {})
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request(method, path, body=None if body is None else json.dumps(body), headers=h)
    r = c.getresponse()
    data = r.read()
    hs = {k.lower(): v for k, v in r.getheaders()}
    cookies = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
    try:
        j = json.loads(data)
    except Exception:
        j = None
    return r.status, hs, data, j, cookies

def say(got, want, what):
    print("RESULT\t%s\t%s\t%s" % (json.dumps(got), json.dumps(want), what))

def login(port, user, pw, headers=None):
    s, hs, _, j, cookies = call(port, "POST", "/_studio/login", {"user": user, "password": pw}, headers=headers)
    cookie = cookies[0].split(";")[0] if cookies else None
    return s, j, cookie, cookies

# ── the page ──
s, hs, data, _, _ = call(web, "GET", "/")
say(s, 200, "the page is served at /")
say(b"/*KIT*/" not in data and b"/*STYLE*/" not in data and b"function el(" in data, True, "with the kit's stylesheet and helpers in it")
say("script-src 'sha256-" in hs.get("content-security-policy", "") and hs.get("x-frame-options") == "DENY", True,
    "its CSP lets its one script run by hash, and no page may frame it")
s, hs, data, _, _ = call(web, "GET", "/", headers={"Accept-Encoding": "gzip"})
say((hs.get("content-encoding"), b"SQL Studio" in gzip.decompress(data)), ["gzip", True], "gzipped for a client that takes it")
s, _, _, _, _ = call(web, "GET", "/", headers={"Accept-Encoding": "gzip", "If-None-Match": hs.get("etag", "")})
say(s, 304, "and 304 for the ETag it has")

# ── signing in ──
s, _, _, j, _ = call(web, "GET", "/_studio/me")
say(s, 401, "no call is answered without a session")
s, j, _, _ = login(web, "admin", "wrong")
say((s, j and j.get("error")), [401, "refused"], "a wrong password is refused")
s, j, _, _ = login(web, "nobody", "x")
say(s, 401, "and an account --users does not have")
s, j, admin, cookies = login(web, "admin", "admin-pw")
say((s, j.get("user"), j.get("super")), [200, "admin", True], "the right password signs in, as an admin")
attrs = cookies[0] if cookies else ""
say(("HttpOnly" in attrs, "SameSite=Strict" in attrs, "Secure" in attrs, attrs.startswith("sl_sql=")), [True, True, False, True],
    "its cookie: HttpOnly, SameSite=Strict, not Secure over plain HTTP")
s, j, _, cookies = login(web, "admin", "admin-pw", headers={"X-Forwarded-Proto": "https"})
attrs = cookies[0] if cookies else ""
say((attrs.startswith("__Host-sl_sql="), "Secure" in attrs), [True, True], "behind the entrance's TLS: __Host- and Secure")
s, _, _, j, _ = call(web, "GET", "/_studio/me", cookie=admin)
say((s, j.get("user")), [200, "admin"], "the session answers /me")

# ── a call another site could make ──
c = http.client.HTTPConnection("127.0.0.1", web, timeout=30)
c.request("POST", "/_studio/query", body=json.dumps({"sql": "SELECT 1"}), headers={"Content-Type": "application/json", "Cookie": admin})
r = c.getresponse(); r.read()
say(r.status, 403, "a POST without X-Studio is refused")
s, _, _, _, _ = call(web, "POST", "/_studio/query", {"sql": "SELECT 1"}, cookie=admin, headers={"Origin": "http://evil.example"})
say(s, 403, "and one from another origin")

# ── SQL ──
def q(port, cookie, sql, params=None, db=None, limit=None):
    b = {"sql": sql}
    if params is not None: b["params"] = params
    if db: b["db"] = db
    if limit: b["limit"] = limit
    s, _, _, j, _ = call(port, "POST", "/_studio/query", b, cookie=cookie)
    return s, j

s, j = q(web, admin, "CREATE TABLE t (id int PRIMARY KEY, n text); INSERT INTO t VALUES (1, 'a'), (2, NULL); SELECT * FROM t ORDER BY id")
say([r["tag"] for r in j["results"]], ["CREATE TABLE", "INSERT 0 2", "SELECT 2"], "several statements: a set each, with its tag")
say(j["results"][2]["rows"], [["1", "a"], ["2", None]], "rows as text, NULL as null")
say([c["name"] for c in j["results"][2]["columns"]], ["id", "n"], "and the columns named")
s, j = q(web, admin, "SELECT n FROM t WHERE id = $1", ["1"])
say(j["results"][0]["rows"], [["a"]], "a parameter is bound")
s, j = q(web, admin, "SELECT 1;\nSELEC 2")
say((j["ok"], j["error"]["sqlstate"], j["error"]["position"]), [False, "42601", 11], "an error with its SQLSTATE and position")
s, j = q(web, admin, "SELECT generate_series(1, 50)", limit=7)
say((len(j["results"][0]["rows"]), j["results"][0]["truncated"], j["results"][0]["tag"]), [7, True, "SELECT 50"], "a limit cuts the rows and says so")

# ── rights: the account's, never this machine's ──
s, j, bob, _ = login(web, "bob", "bob-pw")
say((s, j.get("super")), [200, False], "an account without admin signs in")
s, j = q(web, bob, "CREATE DATABASE bobs")
say(j["error"] and j["error"]["sqlstate"], "42501", "and may not create a database")
s, j = q(web, bob, "SHOW SESSIONS", db="socketley")
say(j["error"] and j["error"]["sqlstate"], "42501", "nor use the console, which a local connection may")
s, j = q(web, admin, "SELECT application_name FROM pg_stat_activity WHERE application_name = 'socketley studio' LIMIT 1")
say(j["results"][0]["rows"], [["socketley studio"]], "the studio's connection is named so in pg_stat_activity")
s, j, _, _ = login(web2, "bob", "not-bobs-password")
say(s, 401, "under --anonymous the studio is no local connection: a wrong password is refused")
s, j, _, _ = login(web2, "bob", "bob-pw")
say(s, 200, "and the right one signs in")

# ── a session ends with its password and its sign-out ──
p = subprocess.run([binary, "sql", "passwd", tmp + "/users", "bob"], input="bob-new\n", text=True, capture_output=True)
gone = None
for _ in range(100):
    s, _ = q(web, bob, "SELECT 1")
    if s == 401:
        gone = 401
        break
    time.sleep(0.2)
say(gone, 401, "a session ends once its account's password changed in --users")
s, j, bob2, _ = login(web, "bob", "bob-new")
say(s, 200, "and the new password signs in")
s, _, _, _, _ = call(web, "POST", "/_studio/logout", {}, cookie=bob2)
say(s, 200, "signing out")
s, _ = q(web, bob2, "SELECT 1")
say(s, 401, "leaves the cookie no session, even kept and sent again")

# ── failed sign-ins barred ──
statuses = [login(web, "admin", "wrong-%d" % i, headers={"X-Forwarded-For": "203.0.113.7"})[0] for i in range(11)]
say((statuses[:10].count(401), statuses[10]), [10, 429], "ten failed sign-ins from one address bar the eleventh")
s, _, _, _ = login(web, "admin", "admin-pw", headers={"X-Forwarded-For": "198.51.100.9"})
say(s, 200, "another address is not barred")
PY
grep $'^RESULT\t' "$T/out" | cut -f2- > "$T/results"
while IFS=$'\t' read -r got want what; do ok "$got" "$want" "$what"; done < "$T/results"
[ -s "$T/py.err" ] && { echo "  python said:"; sed 's/^/    /' "$T/py.err" | head -20; }
ok "$(grep -c . "$T/results")" 32 "every check of the studio ran"

echo ""
echo "Results: $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
