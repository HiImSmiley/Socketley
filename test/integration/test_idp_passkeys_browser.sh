#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Passkeys in a real browser: a headless Chrome with a virtual authenticator (DevTools WebAuthn domain) runs the idp's
# own pages and their script -- adds a passkey on the account page, signs out, signs in without a name and with one,
# takes the passkey as the second step after the password, signs in at the dashboard through the idp, and removes it.
#
# What each part would catch:
#   * the page's script blocked by the page's own CSP, or reading the options or writing the answer wrongly, so no
#     browser could make or use a passkey
#   * a browser's real clientDataJSON, authenticator data or signature (DER ES256) not taken by the checks
#   * a passkey made without a resident key, so a sign-in without a name finds none
#   * the name field's conditional request (autofill, Conditional UI) not made, or its answer not taken
#   * the name field's form not handing a name to the passkey page, or that page not asking at once
#   * the second step's page not offering the passkey
#   * a sign-in by passkey not taken by a runtime that signs in through the idp (the dashboard)
#   * a passkey removed on the account page still signing in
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
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/jwks")" = 200 ] && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: passkeys in a headless Chrome with a virtual authenticator ==="
CHROME=$(python3 -c "import sys; sys.path.insert(0, '$HERE'); import lib_cdp; print(lib_cdp.find_chrome() or '')")
[ -n "$CHROME" ] || { echo "  SKIP: no headless Chrome (chrome-headless-shell, chromium or SOCKETLEY_TEST_CHROME)"; exit 0; }
daemon_isolate idppkbrowser
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 2071))
PM=$((SL_PORT_BASE + 2072))
cat > "$T/daemon.lua" <<EOF
daemon = { metrics_port = $PM, dashboard_idp = "auth" }
EOF
export SOCKETLEY_CONFIG="$T/daemon.lua"
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create idp auth -p "$PI" --issuer "http://localhost:$PI" -s >/dev/null 2>&1 \
    && ok || bad "the idp is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PI" || bad "and answers" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" idp-user auth add alice --password alicepassword12 --groups admins >/dev/null 2>&1 && ok || bad "alice is made" "rc $?"

export HERE
tally_to_end < <(timeout 240 python3 - "$PI" "$PM" "$CHROME" 2>&1 <<'PY'
import sys, os, json, time
sys.path.insert(0, os.environ["HERE"])
from lib_cdp import Chrome
pi, pm, chrome_path = sys.argv[1:4]
I = "http://localhost:%s" % pi
M = "http://localhost:%s" % pm

def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))

def go(p, url):
    p.call("Page.navigate", url=url)
    time.sleep(0.2)
    p.wait("document.readyState === 'complete'")

def fill(p, sel, value):
    p.js("document.querySelector(%s).value = %s" % (json.dumps(sel), json.dumps(value)))

def click(p, sel):
    # A real click, so the page's script runs with a user's gesture.
    if not p.wait("!!document.querySelector(%s)" % json.dumps(sel), 5):
        raise RuntimeError("no %s at %s: %s" % (sel, p.url(), p.js("document.body.innerText")[:300]))
    box = p.js("(() => { const r = document.querySelector(%s).getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()" % json.dumps(sel))
    for t in ("mousePressed", "mouseReleased"):
        p.call("Input.dispatchMouseEvent", type=t, x=box[0], y=box[1], button="left", clickCount=1)

def at(p, path_prefix, seconds=15):
    return p.wait("location.href.startsWith(%s) && document.readyState === 'complete'" % json.dumps(path_prefix), seconds)

def signed_out(p):
    # A form, as the provider's pages allow no fetch.
    go(p, I + "/account")
    p.js("(() => { const f = document.createElement('form'); f.method = 'post'; f.action = '/logout'; document.body.append(f); f.submit(); })()")
    time.sleep(0.3)
    p.wait("document.readyState === 'complete' && !location.href.includes('/account')")

with Chrome(chrome_path) as c:
    p = c.page()
    p.call("Page.enable")
    p.call("WebAuthn.enable", enableUI=False)
    auth = p.call("WebAuthn.addVirtualAuthenticator", options={
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True})["authenticatorId"]

    # Signed in with the password, a passkey is added on the account page.
    go(p, I + "/login?rd=/account")
    check("the sign-in page offers a passkey", p.js("!!document.getElementById('pkb') && !document.getElementById('pkb').hidden"), True)
    check("its user field suggests passkeys", p.js("document.getElementById('u').autocomplete"), "username webauthn")
    fill(p, "#u", "alice")
    fill(p, "#p", "alicepassword12")
    p.js("document.getElementById('lf').submit()")
    check("alice signs in with her password", bool(at(p, I + "/account")), True)
    fill(p, "#pkn", "Laptop")
    fill(p, "#pkp", "alicepassword12")
    p.js("document.getElementById('pkn').form.submit()")
    p.wait("!!document.getElementById('pkb')")
    click(p, "#pkb")
    check("the browser makes a passkey and the page takes it",
          bool(p.wait("document.body.innerText.includes('The passkey Laptop was added.')")), True)
    creds = p.call("WebAuthn.getCredentials", authenticatorId=auth)["credentials"]
    check("one, kept on the authenticator as a discoverable credential", [x["isResidentCredential"] for x in creds], [True])
    count_before = creds[0]["signCount"] if creds else 0

    # Signed out, then in by the name field's suggestions (Conditional UI): the virtual authenticator, present at
    # once, answers the page's conditional request as a person picking the passkey from the list would.
    signed_out(p)
    go(p, I + "/login?rd=/account")
    check("the name field's passkey suggestion signs in (Conditional UI)", bool(at(p, I + "/account")), True)
    check("as alice", p.js("document.body.innerText.includes('alice')"), True)
    creds = p.call("WebAuthn.getCredentials", authenticatorId=auth)["credentials"]
    check("and its counter moved on", creds[0]["signCount"] > count_before, True)

    # From here the browser offers no suggestions, so the button's own request is the one answered.
    p.call("Page.addScriptToEvaluateOnNewDocument",
           source="if (window.PublicKeyCredential) PublicKeyCredential.isConditionalMediationAvailable = async () => false;")
    signed_out(p)
    go(p, I + "/login?rd=/account")
    click(p, "#pkb")
    check("the button signs in without a name, by the browser's choice of passkey", bool(at(p, I + "/account")), True)

    # With a name: the field's name goes to the passkey page, which asks at once.
    signed_out(p)
    go(p, I + "/login?rd=/account")
    fill(p, "#u", "alice")
    click(p, "#pkb")
    check("a passkey signs in with a name", bool(at(p, I + "/account")), True)

    # The passkey as the second step after the password.
    p.js("document.querySelector('input[name=do][value=second-on]').form.querySelector('#pks').value = 'alicepassword12'")
    p.js("document.querySelector('input[name=do][value=second-on]').form.submit()")
    check("the passkey is asked for after the password",
          bool(p.wait("document.body.innerText.includes('A passkey is asked for after your password.')")), True)
    signed_out(p)
    go(p, I + "/login?rd=/account")
    fill(p, "#u", "alice")
    fill(p, "#p", "alicepassword12")
    p.js("document.getElementById('lf').submit()")
    check("after the password the page asks for the passkey and signs in", bool(at(p, I + "/account", 20)), True)

    # The dashboard, a runtime signing in through the idp: its sign-in, then the session it takes.
    signed_out(p)
    go(p, M + "/")
    login = p.js("fetch('/api/session').then(r => r.json()).then(s => s.idp_login || '')", await_promise=True)
    check("the dashboard offers the idp's sign-in", login.startswith(I), True)
    go(p, login)
    p.wait("!!document.getElementById('pkb')")
    click(p, "#pkb")
    p.wait("location.href.startsWith(%s)" % json.dumps(M), 20)
    who = p.js("fetch('/api/session').then(r => r.json()).then(s => s.user || '')", await_promise=True)
    check("a passkey signs alice in at the dashboard", who, "alice")

    # The step off again, and the passkey removed: it signs in no more.
    go(p, I + "/account")
    p.js("document.querySelector('input[name=do][value=second-off]').form.querySelector('#pks').value = 'alicepassword12'")
    p.js("document.querySelector('input[name=do][value=second-off]').form.submit()")
    p.wait("document.body.innerText.includes('Only your password is asked for.')")
    p.js("document.querySelector('button[value=remove]').click()")
    check("the passkey is removed", bool(p.wait("document.body.innerText.includes('Removed.')")), True)
    signed_out(p)
    go(p, I + "/login?rd=/account")
    click(p, "#pkb")
    time.sleep(1.5)
    p.wait("document.readyState === 'complete'")
    check("and signs in no more", (p.url().startswith(I + "/account"), p.js("document.body.innerText.includes('That passkey does not sign in here.')")), (False, True))
    p.call("WebAuthn.removeVirtualAuthenticator", authenticatorId=auth)
    p.close()
    check("every tab opened is closed", len(c.pages), 0)
print("end")
PY
)

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
