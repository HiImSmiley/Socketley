#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an idp keeps a bounded number of authorization codes for one account, each of a bounded size.
# A signed-in account that asks /authorize in a loop was given a code every time, each kept a minute with the scope,
# nonce and challenge of its request, up to the 16 KiB of a head: 5000 requests a second filled the worker.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a 65th code given to an account that has exchanged none of its 64
#   * the refusal shown as a page instead of sent to the application as OAuth's temporarily_unavailable
#   * an exchanged code still counted, so an account that signs in to many applications is refused
#   * another account refused because one filled its own share
#   * a scope, a nonce or a code challenge of kilobytes kept with a code
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate idp_codes
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE+1990))
trap daemon_stop EXIT

echo "=== Integration: an idp's authorization codes are bounded per account ==="
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
"$BIN" idp-user auth add bob --password bobpassword123 >/dev/null 2>&1

tally < <(python3 - "$PI" <<'PY'
import base64, hashlib, json, os, sys, traceback, urllib.parse, urllib.request
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
I = "http://127.0.0.1:" + sys.argv[1]; CB = "http://localhost:5173/cb"
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:500]))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)
def at(method, path, form=None, headers=None):
    h = dict(headers or {}); data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        with op.open(urllib.request.Request(I + path, data=data, method=method, headers=h), timeout=15) as r:
            return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers
def loc(h): return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query))
v = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
def ask(**more):
    return dict(dict(client_id="spa", redirect_uri=CB, response_type="code", scope="openid", state="s1",
                     code_challenge=ch, code_challenge_method="S256"), **more)
def sign_in(user, password):
    st, _, h = at("POST", "/authorize", dict(ask(), username=user, password=password))
    cookie = "; ".join(c.split(";")[0] for c in h.get_all("Set-Cookie") or [])
    return cookie, loc(h).get("code")
def again(cookie, **more):
    st, body, h = at("GET", "/authorize?" + urllib.parse.urlencode(ask(**more)), headers={"Cookie": cookie})
    return st, loc(h), h.get("Location", "")
def exchange(code):
    st, body, _ = at("POST", "/token", dict(grant_type="authorization_code", code=code, redirect_uri=CB, client_id="spa", code_verifier=v))
    return st

alice, first = sign_in("alice", "alicepassword1")
say("a sign-in gives a code and a session", bool(first) and bool(alice), (first, alice))
# The session asks again and again, as a page that reloads does, and exchanges nothing.
got = [again(alice) for _ in range(79)]
codes = [first] + [g[1].get("code") for g in got if g[1].get("code")]
refused = [g for g in got if not g[1].get("code")]
say("an account holds 64 codes it has not exchanged, and no more", len(codes) == 64 and len(refused) == 16, (len(codes), len(refused)))
last = refused[-1] if refused else (0, {}, "")
say("the application is told, at its own address, to come back later",
    last[0] == 302 and last[2].startswith(CB + "?") and last[1].get("error") == "temporarily_unavailable" and last[1].get("state") == "s1", last)
bob, bob_code = sign_in("bob", "bobpassword123")
say("another account signs in beside it", bool(bob_code), bob_code)
say("a code exchanged is one held no longer", exchange(codes[0]) == 200 and bool(again(alice)[1].get("code")), "")
say("and the next past the bound is refused again", again(alice)[1].get("error") == "temporarily_unavailable", "")
# What a code carries is kept with it, so its length is held where it comes in.
for name, value in (("scope", "openid " + "x" * 2000), ("nonce", "n" * 300), ("code_challenge", "c" * 200)):
    st, q, where = again(bob, **{name: value})
    say("a %s of %d bytes is refused" % (name, len(value)), st == 302 and q.get("error") == "invalid_request" and not q.get("code"), (st, where[:200]))
st, q, _ = again(bob, scope="openid profile", nonce="n" * 64)
say("and an ordinary request of that account is given its code", bool(q.get("code")), q)
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 10 ] || exit 1
