#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Signing in through another provider in a real browser: a headless Chrome opens the dashboard, is sent to the idp's
# sign-in page, presses "Sign in with Google" (a mock OpenID provider, lib_upstream_mock.py), follows the provider's
# redirect back, and lands signed in at the dashboard; then links GitHub on the account page, and signs in with it.
#
# What each part would catch:
#   * the sign-in page's provider buttons blocked by its CSP or posting where nothing begins a flow
#   * the provider buttons losing what the sign-in carries (the dashboard's return address), so it ends elsewhere
#   * the flow's cookie not sent on the provider's way back, so a browser's answer is always refused
#     (SameSite=Strict is NOT caught: Chrome sends it along a redirect chain a same-site page began)
#   * the session made by a provider's sign-in not taken by a runtime that signs in through the idp (the dashboard)
#   * the account page's link form not reaching the provider, or its answer not linking
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/jwks")" = 200 ] && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: signing in through another provider in a headless Chrome ==="
CHROME=$(python3 -c "import sys; sys.path.insert(0, '$HERE'); import lib_cdp; print(lib_cdp.find_chrome() or '')")
[ -n "$CHROME" ] || { echo "  SKIP: no headless Chrome (chrome-headless-shell, chromium or SOCKETLEY_TEST_CHROME)"; exit 0; }
python3 -c 'import cryptography, jwt' 2>/dev/null || { echo "  SKIP: python3 has no cryptography or jwt module"; exit 0; }
daemon_isolate idpupbrowser
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 2101))
PD=$((SL_PORT_BASE + 2102))
PU=$((SL_PORT_BASE + 2103))
cat > "$T/daemon.lua" <<EOF
daemon = { metrics_port = $PD, dashboard_idp = "auth" }
EOF
export SOCKETLEY_CONFIG="$T/daemon.lua"
MOCK_PID=""
trap '[ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null; daemon_stop' EXIT
python3 "$HERE/lib_upstream_mock.py" "$PU" >"$T/mock.log" 2>&1 &
MOCK_PID=$!
ready_tcp 127.0.0.1 "$PU" || bad "the mock provider listens" "$(cat "$T/mock.log")"
daemon_start "$BIN"
ready_tcp 127.0.0.1 "$PD" || bad "the dashboard listens" "$(tail -3 "$SOCKETLEY_DLOG")"

"$BIN" create idp auth -p "$PI" --issuer "http://localhost:$PI" -s >/dev/null 2>&1 \
    && ok || bad "the idp is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PI" || bad "and answers" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" idp-user auth add alice --password alicepassword12 --groups admins --email alice@remote.test >/dev/null 2>&1 \
    && ok || bad "alice is made" "rc $?"
"$BIN" idp-user auth set alice email_verified=1 >/dev/null 2>&1 && ok || bad "her address is confirmed" "-"
printf 'oidc-secret\n' > "$T/g.secret"
printf 'github-secret\n' > "$T/gh.secret"
"$BIN" auth provider add google --issuer "http://127.0.0.1:$PU/oidc" --client-id gclient --secret-file "$T/g.secret" </dev/null >/dev/null 2>&1 \
    && ok || bad "google is set up" "-"
"$BIN" auth provider add github --issuer "http://127.0.0.1:$PU/github" --client-id ghclient --secret-file "$T/gh.secret" </dev/null >/dev/null 2>&1 \
    && ok || bad "github is set up" "-"

export HERE
tally_to_end < <(timeout 240 python3 - "$PI" "$PD" "$PU" "$CHROME" 2>&1 <<'PY'
import sys, os, json, time, urllib.parse, http.client
sys.path.insert(0, os.environ["HERE"])
from lib_cdp import Chrome
pi, pd, pu, chrome_path = sys.argv[1:5]
I = "http://localhost:%s" % pi
D = "http://localhost:%s" % pd

def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))

def mock(**kv):
    c = http.client.HTTPConnection("127.0.0.1", int(pu), timeout=10)
    c.request("POST", "/control", urllib.parse.urlencode({"json": json.dumps(kv)}), {"Content-Type": "application/x-www-form-urlencoded"})
    c.getresponse().read()
    c.close()

def go(p, url):
    p.call("Page.navigate", url=url)
    time.sleep(0.2)
    p.wait("document.readyState === 'complete'")

def click(p, sel):
    if not p.wait("!!document.querySelector(%s)" % json.dumps(sel), 5):
        raise RuntimeError("no %s at %s: %s" % (sel, p.url(), p.js("document.body.innerText")[:300]))
    box = p.js("(() => { const e = document.querySelector(%s); e.scrollIntoView({block: 'center'}); const r = e.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()" % json.dumps(sel))
    for t in ("mousePressed", "mouseReleased"):
        p.call("Input.dispatchMouseEvent", type=t, x=box[0], y=box[1], button="left", clickCount=1)

with Chrome(chrome_path) as c:
    p = c.page()
    p.call("Page.enable")
    mock(sub="g-alice", email="alice@remote.test", email_verified=True, fault="")
    go(p, D + "/")
    # The dashboard's own script may already be on its way to the sign-in; its session is asked for beside it.
    c2 = http.client.HTTPConnection("127.0.0.1", int(pd), timeout=10)
    c2.request("GET", "/api/session", headers={"Host": "localhost:%s" % pd})
    login = json.loads(c2.getresponse().read()).get("idp_login") or ""
    c2.close()
    check("the dashboard offers the idp's sign-in", login.startswith(I), True)
    go(p, login)
    check("the sign-in page offers google", p.js("document.body.innerText.includes('Sign in with Google')"), True)
    click(p, "form.up button")
    p.wait("location.href.startsWith(%s) && document.readyState === 'complete'" % json.dumps(D), 20)
    who = p.js("fetch('/api/session').then(r => r.json()).then(s => s.user || '')", await_promise=True)
    check("google signs alice in at the dashboard", who, "alice")

    # GitHub linked on the account page, after her password.
    mock(sub="777", email="", username="alice-gh", fault="")
    go(p, I + "/account")
    check("her account page lists google", p.js("document.body.innerText.includes('Google: alice@remote.test')"), True)
    p.js("(() => { for (const f of document.querySelectorAll('form')) { const v = f.querySelector('input[name=provider]'); "
         "const d = f.querySelector('input[name=do]'); if (v && d && v.value === 'github' && d.value === 'link') { "
         "f.querySelector('input[name=password]').value = 'alicepassword12'; f.submit(); } } })()")
    p.wait("location.href.startsWith(%s) && document.body.innerText.includes('GitHub:')" % json.dumps(I + "/account"), 20)
    check("github is linked", p.js("document.body.innerText.includes('GitHub: 777')"), True)
    p.js("(() => { const f = document.createElement('form'); f.method = 'post'; f.action = '/logout'; document.body.append(f); f.submit(); })()")
    time.sleep(0.5)
    go(p, I + "/login?rd=/account")
    p.js("(() => { for (const b of document.querySelectorAll('form.up button')) if (b.innerText.includes('GitHub')) b.click(); })()")
    p.wait("location.href.startsWith(%s) && document.readyState === 'complete'" % json.dumps(I + "/account"), 20)
    check("and signs her in", p.js("document.body.innerText.includes('Signed in as alice')"), True)
    p.close()
    check("every tab opened is closed", len(c.pages), 0)
print("end")
PY
)

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
