#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: psql signs in to a sql runtime with --idp by OAUTHBEARER (plan sqldb_P61 6.2, P2), as libpq 18
# does: the runtime names its idp's discovery document, libpq-oauth runs the device flow against the idp runtime,
# a person allows the code, and psql hands the access token over.  The session's roles follow the account's idp
# groups, the idp's admins are superusers, a --users name takes a token as its password, and a session ends when the
# idp no longer holds its sign-in.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * OAUTHBEARER not offered to a name with no password here, or offered beside SCRAM (libpq takes SCRAM then)
#   * the discovery answer not what libpq follows, the token not checked against the idp, the session another name
#   * an unknown name answered otherwise than a known one, so the answer tells who exists
#   * a token offered over a connection that is neither TLS nor this machine's
#   * idp groups not acting as memberships of the catalog roles of their names, or followed only at sign-in
#   * an idp admin not a superuser, or anyone else one
#   * a token not taken as the password of a --users name, or a token of another account taken for it
#   * a session left open after its account was disabled, or the runtime brought down by ending it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

echo "=== Integration: psql signs in to sql by OAUTHBEARER through an idp runtime ==="
PSQL=$(psql_bin)
[ -n "$PSQL" ] || { echo "  SKIP: no psql"; exit 0; }
ver=$("$PSQL" --version | sed -E 's/.* ([0-9]+).*/\1/')
[ "${ver:-0}" -ge 18 ] || { echo "  SKIP: psql $ver has no OAuth"; exit 0; }
# libpq loads libpq-oauth-NN.so by name, so the library path finds it as it finds libpq itself.
oauth_lib() {
    local d
    for d in ${LD_LIBRARY_PATH:+${LD_LIBRARY_PATH//:/ }} /usr/lib/*/ /usr/lib/ /usr/local/lib/; do
        compgen -G "$d/libpq-oauth*.so*" >/dev/null && return 0
    done
    return 1
}
oauth_lib || { echo "  SKIP: no libpq-oauth"; exit 0; }
# A non-loopback address of this machine, where a connection is not private without TLS.
EXT=$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}')
[ -n "$EXT" ] || { echo "  FAIL: this machine has no non-loopback IPv4 address to test from"; exit 1; }

daemon_isolate sqldb_oauth
T="$SOCKETLEY_TMPD"
PS=$((SL_PORT_BASE + 2070)); PI=$((SL_PORT_BASE + 2071))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got $(printf %q "$2"), want $(printf %q "$3")"; fi; }
has()  { case "$2" in *"$3"*) ok "$1";; *) bad "$1" "$(printf %q "$2") lacks $(printf %q "$3")";; esac; }
trap 'exec 3>&- 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"

printf 'cli - device\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create idp: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 --groups analysts >/dev/null 2>&1 || { echo "  FATAL: alice"; exit 2; }
"$BIN" idp-user auth add carol --password carolpassword1 --groups admins >/dev/null 2>&1 || { echo "  FATAL: carol"; exit 2; }
"$BIN" idp-user auth add bob --password bobpassword12 >/dev/null 2>&1 || { echo "  FATAL: bob"; exit 2; }

sql_users "$T/users" app app-pw --admin && sql_users "$T/users" bob bob-pw || { echo "  FATAL: users"; exit 2; }
# bob's line without its SCRAM fields: a password the runtime checks itself, which a token stands in for.
sed -i -E '/^bob:/s/ scram-sha-(256|512)=[^ ]*//g' "$T/users"; chmod 600 "$T/users"
"$BIN" create sql db -p "$PS" --bind 0.0.0.0 --users "$T/users" --dir "$T/db" --idp auth --idp-audience cli -s >/dev/null 2>&1 \
    || { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$PS" || { echo "  FATAL: sql does not answer"; exit 2; }
A() { sql_psql "$PS" app app-pw postgres "$@"; }
A "CREATE ROLE analysts; CREATE TABLE t (n int); INSERT INTO t VALUES (1), (2); CREATE TABLE t2 (n int); GRANT SELECT ON t TO analysts" >/dev/null

# The idp's side of the device flow a person does in a browser: sign in, allow the code.
allow() {
    python3 - "$PI" "$1" "$2" "$3" <<'PY'
import sys, urllib.request, urllib.parse
port, user, pw, code = sys.argv[1:]
I = "http://127.0.0.1:%s" % port
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)
def post(path, form, cookie=None):
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie: h["Cookie"] = cookie
    r = urllib.request.Request(I + path, data=urllib.parse.urlencode(form).encode(), method="POST", headers=h)
    try:
        with op.open(r) as resp: return resp.status, resp.read().decode(), resp.headers
    except urllib.error.HTTPError as e: return e.code, e.read().decode(), e.headers
st, _, h = post("/login", {"username": user, "password": pw, "rd": "/device"})
cookie = (h.get("Set-Cookie") or "").split(";")[0]
st, body, _ = post("/device", {"user_code": code, "action": "allow"}, cookie)
print("allowed" if st == 200 and "signed in" in body else "refused %s %s" % (st, body[:200]))
PY
}
# An access token for `user` by the device flow, as `socketley login` gets one.
token_of() {
    python3 - "$PI" "$1" "$2" <<'PY'
import sys, json, time, urllib.request, urllib.parse, subprocess
port, user, pw = sys.argv[1:]
I = "http://127.0.0.1:%s" % port
def post(path, form):
    r = urllib.request.Request(I + path, data=urllib.parse.urlencode(form).encode(), method="POST",
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(r) as resp: return json.loads(resp.read())
    except urllib.error.HTTPError as e: return json.loads(e.read())
a = post("/device_authorization", {"client_id": "cli", "scope": "openid"})
subprocess.run(["bash", "-c", 'allow "$@" >/dev/null', "x", user, pw, a["user_code"]], check=False)
for _ in range(20):
    time.sleep(a.get("interval", 5) + 0.5)
    r = post("/token", {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "cli",
                        "device_code": a["device_code"]})
    if "access_token" in r:
        print(r["access_token"]); break
PY
}
export -f allow; export PI

OAUTH="oauth_issuer=http://127.0.0.1:$PI oauth_client_id=cli sslmode=disable dbname=postgres"
# psql signing in as `user` by OAUTHBEARER, its script on fd 3 and its pid in SESSION; the device code it prints is
# allowed as `pw`, and whether it was in $T/allowed.  Run in this shell, not in a $(...), which would keep fd 3.
open_session() {
    local user=$1 pw=$2 log=$3 code=""
    rm -f "$T/in.$user"; mkfifo "$T/in.$user"
    PGOAUTHDEBUG=UNSAFE PGCONNECT_TIMEOUT=60 "$PSQL" -XAtq -v ON_ERROR_STOP=0 \
        "host=127.0.0.1 port=$PS user=$user $OAUTH" < "$T/in.$user" > "$log" 2>&1 &
    SESSION=$!
    exec 3> "$T/in.$user"
    for _ in $(seq 1 100); do
        code=$(sed -nE 's/.*enter the code: ([A-Z]{4}-[A-Z]{4}).*/\1/p' "$log" | head -1)
        [ -n "$code" ] && break; sleep 0.1
    done
    [ -n "$code" ] || { echo "no device code: $(cat "$log")" > "$T/allowed"; return 1; }
    allow "$user" "$pw" "$code" > "$T/allowed"
}
# A statement on the open session and its answer, up to a marker it prints after it.
said() {
    local log=$1 sql=$2 m="mark$RANDOM$RANDOM" before
    before=$(wc -l < "$log")
    printf '%s;\nSELECT '"'"'%s'"'"';\n' "$sql" "$m" >&3
    for _ in $(seq 1 300); do grep -q "$m" "$log" && break; grep -q "FATAL\|server closed" "$log" && break; sleep 0.1; done
    # PGOAUTHDEBUG=UNSAFE, which an http issuer needs, also writes libcurl's and libpq's trace there.
    tail -n +"$((before + 1))" "$log" | grep -v -e "$m" -e '^\[lib' | sed -E 's/^psql:<stdin>:[0-9]+: //'
}

# ─── an idp account signs in, its groups are its roles ──────────────────────
L="$T/alice.log"
open_session alice alicepassword1 "$L"
same "psql runs the device flow and the code is allowed" "$(cat "$T/allowed")" "allowed"
same "the session is the account's" "$(said "$L" "SELECT current_user, session_user")" "alice|alice"
same "its idp group is a role it holds" "$(said "$L" "SELECT n FROM t ORDER BY n; SELECT pg_has_role('analysts', 'MEMBER')")" $'1\n2\nt'
has "and no more than its group holds" "$(said "$L" "SELECT * FROM t2")" "permission denied for table t2"
has "an account outside admins is no superuser" "$(said "$L" "SHOW is_superuser; CREATE ROLE x")" $'off\nERROR:  permission denied to create role'
"$BIN" idp-user auth set alice groups=sales >/dev/null 2>&1
for _ in $(seq 1 40); do case "$(said "$L" "SELECT count(*) FROM t")" in *denied*) break;; esac; sleep 0.1; done
has "a group taken away at the idp is gone from the open session" "$(said "$L" "SELECT count(*) FROM t")" "permission denied for table t"
"$BIN" idp-user auth disable alice >/dev/null 2>&1
sleep 2.5
has "a disabled account's session ends" "$(said "$L" "SELECT 1")$(cat "$L")" "FATAL:  the idp no longer holds the sign-in of \"alice\""
exec 3>&-; wait "$SESSION"
same "the runtime goes on serving" "$(A "SELECT 1")" "1"

# ─── an admin, a --users name with a token, the refusals ────────────────────
L="$T/carol.log"
open_session carol carolpassword1 "$L"
same "an admin's device code is allowed" "$(cat "$T/allowed")" "allowed"
same "the idp's admins are superusers" "$(said "$L" "SHOW is_superuser; CREATE ROLE made_by_carol; SELECT 'made'")" $'on\nmade'
exec 3>&-; wait "$SESSION"

TOK=$(token_of bob bobpassword12)
[ -n "$TOK" ] || bad "a token for bob" "none"
same "a token is the password of the --users name of its account" \
    "$(PGPASSWORD=$TOK PGCONNECT_TIMEOUT=5 timeout 30 "$PSQL" -XAtq "host=127.0.0.1 port=$PS user=bob dbname=postgres sslmode=disable" -c 'SELECT current_user' 2>&1)" "bob"
has "and its own password still is" "$(sql_psql "$PS" bob bob-pw postgres 'SELECT current_user')" "bob"
has "a token of another account is not" \
    "$(PGPASSWORD=$TOK PGCONNECT_TIMEOUT=5 timeout 30 "$PSQL" -XAtq "host=127.0.0.1 port=$PS user=app dbname=postgres sslmode=disable" -c 'SELECT 1' 2>&1)" \
    "password authentication failed"
# Without oauth_issuer libpq names what the server asked for: OAUTHBEARER, for a stranger as for alice.
no_issuer() { PGCONNECT_TIMEOUT=5 timeout 30 "$PSQL" -XAtq "host=$2 port=$PS user=$1 dbname=postgres sslmode=disable" -c 'SELECT 1' 2>&1 | sed 's/.*: //'; }
same "an unknown name meets the same OAUTHBEARER as an account" "$(no_issuer nobody 127.0.0.1)" "$(no_issuer carol 127.0.0.1)"
has "which is OAuth" "$(no_issuer nobody 127.0.0.1)" "OAuth"
has "a token is not asked for over a connection anyone could read" \
    "$(PGOAUTHDEBUG=UNSAFE PGCONNECT_TIMEOUT=5 timeout 30 "$PSQL" -XAtq "host=$EXT port=$PS user=carol $OAUTH" -c 'SELECT 1' 2>&1)" \
    "OAUTHBEARER sends a bearer token: connect over TLS"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 16 ] || exit 1
