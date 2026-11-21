#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The idp's client credentials grant (RFC 6749 4.4): a confidential client marked `service` signs in as itself and is
# given an access token whose subject is client:<id>, which only a runtime that takes service tokens takes.
#
# What each part would catch:
#   * the discovery document not naming client_credentials, so a client library never asks for it
#   * a token given for a wrong secret, to a public client, or to a client its line does not allow it
#   * a token that is not ES256 under the provider's JWKS, not at+jwt, or whose sub, aud, client_id, scope or expiry
#     are not what the client asked for; a refresh token or an id token beside it
#   * a resource the provider does not serve taken as the token's audience
#   * guessed secrets at the grant never barring the address
#   * a runtime that takes account tokens (mqtt with --idp-audience) taking a service token as an account's
#   * a shard of a provider of four answering otherwise than the provider of one
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: the idp's client credentials grant ==="
python3 -c 'import jwt' 2>/dev/null || { echo "  SKIP: python module jwt (PyJWT) is not installed"; exit 0; }
daemon_isolate idpcc
T=$SOCKETLEY_TMPD
P1=$((SL_PORT_BASE + 1960))
P4=$((SL_PORT_BASE + 1961))
PM=$((SL_PORT_BASE + 1962))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

cat > "$T/clients" <<EOF
svc svcsecret service
web websecret http://127.0.0.1:9/cb
pub - service
EOF
"$BIN" create idp one -p "$P1" --clients "$T/clients" --issuer "http://127.0.0.1:$P1" -s >/dev/null 2>&1 \
    && ok || bad "an idp of one shard is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create idp four -p "$P4" --clients "$T/clients" --issuer "http://127.0.0.1:$P4" --shards 4 -s >/dev/null 2>&1 \
    && ok || bad "an idp of four shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$P1" "$P4"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p/jwks")" = 200 ] && break; sleep 0.1; done
done
"$BIN" create mqtt m -p "$PM" --idp one --idp-audience svc -s >/dev/null 2>&1 \
    && ok || bad "an mqtt runtime taking the idp's tokens for svc is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$PM " && break; sleep 0.1; done

for p in "$P1" "$P4"; do
tally < <(PYTHONPATH="$HERE" timeout 120 python3 - "$p" "$PM" "$([ "$p" = "$P1" ] && echo one || echo four)" 2>&1 <<'PY'
import base64, json, sys, time, urllib.error, urllib.parse, urllib.request
import jwt
port, pm, name = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
I = "http://127.0.0.1:%d" % port
def check(what, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ": " + what + ("" if cond else " -- " + str(detail)))
def post(form, basic=None):
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if basic:
        h["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
    r = urllib.request.Request(I + "/token", data=urllib.parse.urlencode(form).encode(), method="POST", headers=h)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, {"raw": body.decode()}

disc = json.loads(urllib.request.urlopen(I + "/.well-known/openid-configuration").read())
check("the discovery document names client_credentials", "client_credentials" in disc["grant_types_supported"],
      disc["grant_types_supported"])

st, tok = post({"grant_type": "client_credentials", "scope": "kafka produce"}, basic="svc:svcsecret")
check("a service client with its secret in Basic is given a Bearer token for an hour, alone, none of the scope it asked",
      st == 200 and tok.get("token_type") == "Bearer" and tok.get("expires_in") == 3600 and
      "refresh_token" not in tok and "id_token" not in tok and tok.get("scope") == "", (st, tok))
st2, tok2 = post({"grant_type": "client_credentials", "client_id": "svc", "client_secret": "svcsecret"})
check("and with it in the form", st2 == 200 and tok2.get("access_token"), (st2, tok2))

keys = jwt.PyJWKClient(I + "/jwks")
at = tok.get("access_token", "")
try:
    head = jwt.get_unverified_header(at)
    c = jwt.decode(at, keys.get_signing_key_from_jwt(at).key, algorithms=["ES256"], audience="svc", issuer=I)
    good = (head.get("typ"), c["sub"], c["aud"], c["client_id"], c["scope"], c["exp"] - c["iat"], c["admin"]) == \
           ("at+jwt", "client:svc", "svc", "svc", "", 3600, False)
    detail = (head, c)
except Exception as e:
    good, detail = False, repr(e)
check("the token verifies under the provider's keys: at+jwt, sub client:svc, aud and client_id svc, no scope (R12-S12), "
      "an hour", good, detail)

st, e = post({"grant_type": "client_credentials"}, basic="svc:wrong")
check("a wrong secret is 401 invalid_client", (st, e.get("error")) == (401, "invalid_client"), (st, e))
st, e = post({"grant_type": "client_credentials"}, basic="nobody:x")
check("an unknown client is 401 invalid_client", (st, e.get("error")) == (401, "invalid_client"), (st, e))
st, e = post({"grant_type": "client_credentials", "client_id": "pub"})
check("a public client is 400 unauthorized_client", (st, e.get("error")) == (400, "unauthorized_client"), (st, e))
st, e = post({"grant_type": "client_credentials"}, basic="web:websecret")
check("a client its line does not mark service is 400 unauthorized_client, naming the word",
      (st, e.get("error")) == (400, "unauthorized_client") and "service" in e.get("error_description", ""), (st, e))
st, e = post({"grant_type": "client_credentials", "resource": "https://elsewhere.example/api"}, basic="svc:svcsecret")
check("a resource the provider does not serve is 400 invalid_target", (st, e.get("error")) == (400, "invalid_target"),
      (st, e))

if name == "one":
    from lib_mqtt import Client
    m = Client(pm, version=5)
    try:
        code = m.connect("svc1", username="client:svc", password=at)[1]
    finally:
        m.close()
    check("an mqtt runtime that takes svc's account tokens refuses its service token", code == 0x86, code)

# Guessed secrets bar the address, the right one too, until the bar has passed.
codes = [post({"grant_type": "client_credentials"}, basic="svc:guess%d" % i)[0] for i in range(6)]
st, e = post({"grant_type": "client_credentials"}, basic="svc:svcsecret")
# The wrong secret asked above is the first of the five.
check("five wrong secrets bar the address: the next try, with the right secret, is 429",
      codes[:4] == [401] * 4 and codes[4] == 429 and st == 429, (codes, st, e))
PY
)
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
