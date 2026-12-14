#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Signing in through another provider at an idp runtime of two shards, against mock providers (lib_upstream_mock.py):
# an OpenID provider as Google's, Apple's form_post, GitHub's and Discord's OAuth, Steam's OpenID 2.0, and a code
# mailed through a real mail runtime to an SMTP sink.
#
# What each part would catch:
#   * a person's provider id not finding the account it made, or a second account made for them
#   * an account linked by an address the provider does not vouch for (unverified, or Steam's none), or one the
#     account never confirmed
#   * a no-signup provider making an account all the same
#   * a link made without proving again, or a provider id linked to two accounts, or the last way in unlinked
#   * an ID token taken with another sign-in's nonce, another audience, another issuer, a bad signature, an unknown
#     key, past its expiry, or issued long ago; a state of no flow; one answer taken twice; an answer finished in
#     another browser; a return address off the provider's domain
#   * a key the provider rotated in not fetched
#   * a proof again (prompt=login, a fresh auth_time) not asked of an account without a password, or an old one taken;
#     a passkey added without it
#   * a mailed code taken twice, or wrong three times, or mailed without bound, or the page telling who has an account
#   * a secret written to the runtime's configuration or a log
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

echo "=== Integration: signing in through other providers at the idp ==="
python3 -c 'import cryptography, jwt' 2>/dev/null || { echo "  SKIP: python3 has no cryptography or jwt module"; exit 0; }
daemon_isolate idpupstream
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 2081))
PM=$((SL_PORT_BASE + 2082))
SINK=$((SL_PORT_BASE + 2083))
NS=$((SL_PORT_BASE + 2084))
PX=$((SL_PORT_BASE + 2085))
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    daemon_stop
}
trap cleanup EXIT

# Apple's .p8 key, whose public half the mock checks the client secret with.
python3 - "$T" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
k = ec.generate_private_key(ec.SECP256R1())
open(sys.argv[1] + "/apple.p8", "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(sys.argv[1] + "/apple.pub", "wb").write(k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
PY
python3 "$HERE/lib_upstream_mock.py" "$PM" "$T/apple.pub" >"$T/mock.log" 2>&1 &
PIDS+=($!)
# The mail runtime's way out: remote.test's exchanger is the sink on this machine.
python3 "$HERE/lib_fake_dns.py" "$NS" 0 normal remote.test=MX:10:mx.remote.test mx.remote.test=127.0.0.1 >/dev/null 2>&1 &
PIDS+=($!)
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_MAIL_MX_PORT="$SINK" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1
mkdir -p "$T/sink"
python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/sink" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.1 "$SINK" || bad "the sink listens" "-"
ready_tcp 127.0.0.1 "$PM" || bad "the mock providers listen" "$(cat "$T/mock.log")"
daemon_start "$BIN"

"$BIN" create mail mx -p "$PX" --mail-domain example.test --no-reply -s >/dev/null 2>&1 \
    && ok || bad "a mail runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
cat > "$T/clients" <<EOF
wiki wikisecret http://127.0.0.1:9/cb
EOF
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://localhost:$PI" --shards 2 -s >/dev/null 2>&1 \
    && ok || bad "an idp runtime of two shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PI" || bad "and answers" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" idp-user auth add alice --password alicepassword12 --email alice@remote.test >/dev/null 2>&1 && ok || bad "alice is made" "-"
"$BIN" idp-user auth set alice email_verified=1 >/dev/null 2>&1 && ok || bad "her address is confirmed" "-"
"$BIN" idp-user auth add bob --password bobpassword12 --email bob@remote.test >/dev/null 2>&1 && ok || bad "bob is made" "-"
# An address an admin gives is vouched for; bob's is taken back to unconfirmed, as one he typed himself would be.
"$BIN" idp-user auth set bob email_verified= >/dev/null 2>&1 && ok || bad "his address is unconfirmed" "-"
"$BIN" idp-user auth add carol --password carolpassword12 --email carol@remote.test >/dev/null 2>&1 && ok || bad "carol is made" "-"
"$BIN" idp-user auth set carol email_verified=1 >/dev/null 2>&1 && ok || bad "her address is confirmed" "-"

M="http://127.0.0.1:$PM"
printf 'oidc-secret\n' > "$T/oidc.secret"
printf 'github-secret\n' > "$T/github.secret"
printf 'discord-secret\n' > "$T/discord.secret"
add() { out=$("$BIN" auth provider add "$@" </dev/null 2>&1) && ok || bad "provider add $1" "$out"; }
add google --issuer "$M/oidc" --client-id gclient --secret-file "$T/oidc.secret"
add github --issuer "$M/github" --client-id ghclient --secret-file "$T/github.secret"
add discord --issuer "$M/discord" --client-id dclient --secret-file "$T/discord.secret" no-signup
add steam --issuer "$M/steam"
add apple --issuer "$M/apple" --client-id com.example.web --team-id TEAM123456 --key-id KEY1234567 --key-file "$T/apple.p8"
add email --mail mx
add oidc:corp --issuer "$M/oidc" --client-id corp --secret-file "$T/oidc.secret" no-signup

ls_out=$("$BIN" auth provider ls 2>&1)
case "$ls_out" in *"google"*"on"*"http://localhost:$PI/callback/google"*) ok ;; *) bad "ls shows google on, with its redirect URL" "$ls_out" ;; esac
case "$ls_out" in *"discord"*"sign-in only"*) ok ;; *) bad "ls shows discord as sign-in only" "$ls_out" ;; esac
# The secrets stay in the providers file, of the daemon's user alone.
pf=$(find "$HOME" -name auth.providers -path '*/idp/*' 2>/dev/null | head -1)
SD=$(dirname "$(dirname "$pf")")
[ "$(stat -c %a "$pf" 2>/dev/null)" = 600 ] && ok || bad "the providers file is 0600" "$(ls -l "$pf" 2>&1)"
if grep -rq "oidc-secret\|github-secret" "$SD" --include='*.json' 2>/dev/null || "$BIN" show auth 2>&1 | grep -q "oidc-secret"; then
    bad "no secret in the runtime's configuration" "found"
else ok; fi

tally_to_end < <(timeout 300 env HERE="$HERE" python3 - "$PI" "$PM" "$T" "$BIN" 2>&1 <<'PY'

import sys, os, json, re, time, glob, html, subprocess, http.client, urllib.parse
sys.path.insert(0, os.environ["HERE"])
from lib_webauthn import Authenticator, Browser, options, hidden, ES256
pi, pm, tmpd, binary = sys.argv[1:5]
ORIGIN = "http://localhost:%s" % pi
MOCK = "http://127.0.0.1:%s" % pm

def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))

def cli(*a):
    r = subprocess.run([binary] + list(a), capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()

def mock(**kv):
    c = http.client.HTTPConnection("127.0.0.1", int(pm), timeout=10)
    if kv:
        c.request("POST", "/control", urllib.parse.urlencode({"json": json.dumps(kv)}),
                  {"Content-Type": "application/x-www-form-urlencoded"})
    else:
        c.request("GET", "/control")
    out = json.loads(c.getresponse().read())
    c.close()
    return out

def person(sub, email="", verified=True, name="", username="", fault=""):
    mock(sub=sub, email=email, email_verified=verified, name=name, username=username, fault=fault)

n = [0]
def browser():
    n[0] += 1
    b = Browser(pi)
    orig = b.req
    ip = "203.0.113.%d" % n[0]
    def req(method, path, form=None, headers=None):
        h = {"X-Forwarded-For": ip}
        h.update(headers or {})
        return orig(method, path, form, h)
    b.req = req
    return b

def at_mock(loc):
    u = urllib.parse.urlsplit(loc)
    c = http.client.HTTPConnection("127.0.0.1", int(pm), timeout=10)
    c.request("GET", u.path + ("?" + u.query if u.query else ""))
    r = c.getresponse()
    data = r.read().decode()
    c.close()
    return r.status, data, r.getheader("Location")

def back(b, loc, data=None):
    """The provider's way back to the idp: a redirect followed, or Apple's page posted from its own site."""
    cross = {"Sec-Fetch-Site": "cross-site", "Origin": MOCK}
    if data is not None:
        action = html.unescape(re.search(r'action="([^"]*)"', data).group(1))
        fields = {html.unescape(k): html.unescape(v) for k, v in re.findall(r'name="([^"]*)" value="([^"]*)"', data)}
        u = urllib.parse.urlsplit(action)
        return b.req("POST", u.path, fields, cross)
    u = urllib.parse.urlsplit(loc)
    return b.req("GET", u.path + "?" + u.query, None, cross)

def begin(b, provider, rd="/account", path="/login", extra=None):
    form = {"rd": rd, "provider": provider}
    form.update(extra or {})
    return b.post(path, form)

def through(b, provider, rd="/account", finish=None):
    """A sign-in through `provider` from the button to the idp's answer: (status, body, headers, the callback's)."""
    st, body, h = begin(b, provider, rd)
    if st != 302 or not h.get("location", "").startswith(MOCK):
        return st, body, h, None
    mst, mdata, mloc = at_mock(h["location"])
    if mst == 200:
        return back(finish or b, None, mdata) + (mdata,)
    return back(finish or b, mloc) + (mloc,)

def who(b):
    st, body, _ = b.get("/account")
    m = re.search(r"Signed in as <b>([^<]*)</b>", body)
    return m.group(1) if st == 200 and m else None

def accounts():
    return len([l for l in cli("idp-user", "auth", "list").splitlines() if l.strip()])

# ── Signing up and in through an OpenID provider ──
base = accounts()
person("g-new", "newbie@remote.test", True, "New Bie", "newbie")
b = browser()
st, body, h, _ = through(b, "google")
check("a sign-in through google answers with the page asked for", (st, h.get("location")), (302, "/account"))
seen = mock()["seen"]["oidc"]
check("it asked with PKCE S256, a nonce and a state", (seen.get("code_challenge_method"), bool(seen.get("nonce")),
      bool(seen.get("state")), seen.get("scope")), ("S256", True, True, "openid email profile"))
made = who(b)
check("a new account is made and signed in", made is not None and made not in ("alice", "bob", "carol"), True)
check("one account more", accounts(), base + 1)
show = cli("idp-user", "auth", "show", made or "-")
check("it is linked to the provider's id, its address confirmed", ("link.google: g-new" in show, "email_verified: 1" in show,
      "password:" in show), (True, True, False))
b2 = browser()
through(b2, "google")
check("the same person again finds the same account", (who(b2), accounts()), (made, base + 1))

# ── Linked by an address both confirmed ──
person("g-alice", "alice@remote.test", True)
b = browser()
through(b, "google")
check("a verified address alice confirmed signs in as alice", who(b), "alice")
check("and links her", "link.google: g-alice" in cli("idp-user", "auth", "show", "alice"), True)
# bob never confirmed his address, so a provider vouching for it links nothing, and google makes another account.
person("g-bob", "bob@remote.test", True)
b = browser()
through(b, "google")
check("an address bob never confirmed does not sign in as bob", who(b) not in (None, "bob"), True)
# An address the provider does not vouch for links nothing; discord is no-signup, so it is refused.
person("80351110224678001", "carol@remote.test", False)
b = browser()
st, body, h, _ = through(b, "discord")
check("an unverified address does not link carol", (st, who(b)), (403, None))
person("80351110224678002", "nobody@remote.test", True)
st, body, h, _ = through(browser(), "discord")
check("a no-signup provider makes no account", (st, "No account here signs in" in body), (403, True))
person("80351110224678001", "carol@remote.test", True)
b = browser()
through(b, "discord")
check("a verified address carol confirmed signs her in through discord", who(b), "carol")
person("76561197960435530")
b = browser()
st, body, h, _ = through(b, "steam")
check("steam signs up, confirmed by steam", (st, mock()["counts"]["check"] >= 1, who(b) is not None), (302, True, True))
steam_user = who(b)
check("and never by an address", "email" not in cli("idp-user", "auth", "show", steam_user or "-"), True)
person("76561197960435531", fault="steam_forged")
st, body, h, _ = through(browser(), "steam")
check("an assertion steam did not make is refused", st, 401)

# ── Apple: the answer posted from its own site ──
person("a-1", "x1@privaterelay.appleid.com", True, "Ada Lovelace")
b = browser()
st, body, h, page = through(b, "apple")
check("apple's form_post signs in", (st, h.get("location"), "response_mode" in json.dumps(mock()["seen"]["apple"])), (302, "/account", True))
check("with the name it posts once", "name: Ada Lovelace" in cli("idp-user", "auth", "show", who(b) or "-"), True)

# ── GitHub, linked by hand ──
bob = browser()
st, _, _ = bob.post("/login", {"rd": "/account", "username": "bob", "password": "bobpassword12"})
check("bob signs in with his password", st, 302)
person("4242", "bob@remote.test", True, username="bobby")
st, body, h = bob.post("/account/provider", {"do": "link", "provider": "github", "password": "wrong-password"})
check("a link is not begun without the password again", (st, "location" in h), (401, False))
st, body, h = bob.post("/account/provider", {"do": "link", "provider": "github", "password": "bobpassword12"})
check("with it, bob is sent to github", (st, h.get("location", "").startswith(MOCK + "/github/login/oauth/authorize")), (302, True))
mst, _, mloc = at_mock(h["location"])
st, body, h = back(bob, mloc)
check("and back, github is linked", (st, h.get("location"), "link.github: 4242" in cli("idp-user", "auth", "show", "bob")),
      (303, "/account", True))
st, body, _ = bob.get("/account")
check("his account page lists it", "GitHub: bob@remote.test" in body, True)
b = browser()
through(b, "github")
check("github signs bob in now", who(b), "bob")
alice = browser()
alice.post("/login", {"rd": "/account", "username": "alice", "password": "alicepassword12"})
st, body, h = alice.post("/account/provider", {"do": "link", "provider": "github", "password": "alicepassword12"})
mst, _, mloc = at_mock(h["location"])
st, body, h = back(alice, mloc)
check("bob's github account is not linked to alice too", (st, "linked to another account" in body), (409, True))
st, body, _ = bob.post("/account/provider", {"do": "unlink", "provider": "github"})
check("bob unlinks github", (st, "link.github" in cli("idp-user", "auth", "show", "bob")), (200, False))
newbie = browser()
person("g-new", "newbie@remote.test", True)
through(newbie, "google")
st, body, _ = newbie.post("/account/provider", {"do": "unlink", "provider": "google"})
check("the last way into an account is not unlinked", (st, "only way to sign in" in body), (400, True))

# ── What an ID token must be ──
for fault, name in [("nonce", "another sign-in's nonce"), ("aud", "another audience"), ("iss", "another issuer"),
                    ("sig", "a signature of another key"), ("kid", "a key the provider does not have"),
                    ("expired", "an expired token"), ("iat_old", "a token issued an hour ago")]:
    person("g-alice", "alice@remote.test", True, fault=fault)
    b = browser()
    st, body, h, _ = through(b, "google")
    check("a token with %s is refused" % name, (st, who(b)), (401, None))
person("g-alice", "alice@remote.test", True, fault="state")
st, body, h, _ = through(browser(), "google")
check("a state of no sign-in is refused", st, 400)
person("g-alice", "alice@remote.test", True)
b = browser()
st, body, h = begin(b, "google")
mst, _, mloc = at_mock(h["location"])
st, _, _ = back(b, mloc)
check("an answer is taken", st, 302)
st, body, _ = back(browser(), mloc)
check("and taken once only", st, 400)
b = browser()
st, body, h = begin(b, "google")
mst, _, mloc = at_mock(h["location"])
st, body, _ = back(browser(), mloc)
check("an answer finished in another browser is refused", (st, "another browser" in body), (400, True))
u = urllib.parse.urlsplit(mloc)
st, body, _ = b.req("GET", "/callback/github?" + u.query)
check("a google answer at github's address is refused", st, 400)
st, body, h = begin(browser(), "google", rd="https://evil.example/x")
check("a return address off the provider's domain is refused", st, 400)
# Each shard has just been shown a kid the provider does not have, and fetches the key it rotated in all the same.
for _ in range(4):
    person("g-alice", "alice@remote.test", True, fault="kid")
    through(browser(), "google")
before = mock()["counts"]["jwks"]
mock(rotate=True)
person("g-alice", "alice@remote.test", True)
signed = []
for _ in range(6):
    b = browser()
    through(b, "google")
    signed.append(who(b))
check("a key the provider rotated in is fetched, after a made-up kid too", (signed, mock()["counts"]["jwks"] > before),
      (["alice"] * 6, True))

# ── An account without a password: proved again by a fresh sign-in ──
person("g-new", "newbie@remote.test", True)
st, body, _ = newbie.get("/account")
check("its account page asks to confirm with google", "Confirm with Google" in body, True)
phone = Authenticator(ES256, be=True, bs=True, counting=False)
st, page, _ = newbie.post("/account/passkey", {"do": "begin", "name": "Phone"})
check("no passkey is begun before it confirms", (st, options(page)), (401, None))
person("g-new", "newbie@remote.test", True, fault="auth_time_old")
st, body, h = newbie.post("/account/provider", {"do": "prove", "provider": "google"})
mst, _, mloc = at_mock(h["location"])
seen = mock()["seen"]["oidc"]
check("the proof asks for the password there again", (seen.get("prompt"), seen.get("max_age")), ("login", "0"))
st, body, h = back(newbie, mloc)
check("a sign-in there an hour old proves nothing", st, 401)
person("g-new", "newbie@remote.test", True)
st, body, h = newbie.post("/account/provider", {"do": "prove", "provider": "google"})
mst, _, mloc = at_mock(h["location"])
st, body, h = back(newbie, mloc)
check("a fresh one does", (st, h.get("location")), (303, "/account"))
st, page, _ = newbie.post("/account/passkey", {"do": "begin", "name": "Phone"})
opts = options(page)
check("then a passkey is begun", opts is not None, True)
if opts:
    form = hidden(page)
    form.update(phone.create(opts, ORIGIN))
    st, body, _ = newbie.post("/account/passkey", form)
    check("and added", (st, "The passkey Phone was added." in body), (200, True))
st, body, _ = newbie.post("/account/password", {"new": "a long new password 1"})
check("and a password set without a current one", st, 200)
check("which signs in", browser().post("/login", {"rd": "/account", "username": made, "password": "a long new password 1"})[0], 302)
other = browser()
through(other, "google")
st, page, _ = other.post("/account/passkey", {"do": "begin", "name": "Key", "password": "a long new password 1"})
check("a proof is the session's: another session still gives the password", options(page) is not None, True)

# ── A code by e-mail, through the mail runtime ──
def mails_to(addr):
    out = []
    for f in sorted(glob.glob(tmpd + "/sink/*")):
        t = open(f, errors="replace").read()
        if "rcpt " + addr in t:
            out.append(t)
    return out

def code_of(addr, k):
    for _ in range(100):
        m = mails_to(addr)
        if len(m) >= k:
            found = re.search(r"\n    (\d{6})\n", m[k - 1].replace("\r\n", "\n"))
            return found.group(1) if found else None
        time.sleep(0.1)
    return None

b = browser()
st, page, h = b.post("/login", {"rd": "/account", "provider": "email", "email": "carol@remote.test"})
state = re.search(r'name="state" value="([^"]*)"', page)
check("a code is asked for carol", (st, state is not None), (200, True))
code = code_of("carol@remote.test", 1)
check("and mailed to her through the mail runtime", code is not None, True)
st, page2, _ = b.post("/callback/email", {"state": state.group(1), "code": "000000" if code != "000000" else "111111"})
check("a wrong code is refused, the sign-in kept", (st, "not the one we mailed" in page2), (401, True))
state2 = re.search(r'name="state" value="([^"]*)"', page2).group(1)
st, body, h = b.post("/callback/email", {"state": state2, "code": code})
check("the right one signs carol in", (st, who(b)), (302, "carol"))
st, body, h = b.post("/callback/email", {"state": state2, "code": code})
check("and is taken once", st, 400)
b = browser()
st, page, h = b.post("/login", {"rd": "/account", "provider": "email", "email": "dora@remote.test"})
code = code_of("dora@remote.test", 1)
st2 = re.search(r'name="state" value="([^"]*)"', page).group(1)
st, body, h = b.get("/callback/email?state=%s&code=%s" % (urllib.parse.quote(st2), code))
check("the mail's link signs up a new address", (st, who(b) is not None), (302, True))
check("whose address is confirmed", "email_verified: 1" in cli("idp-user", "auth", "show", who(b) or "-"), True)
b = browser()
st, page, h = b.post("/login", {"rd": "/account", "provider": "email", "email": "erin@remote.test"})
code = code_of("erin@remote.test", 1)
s = re.search(r'name="state" value="([^"]*)"', page).group(1)
for i in range(3):
    st, page, _ = b.post("/callback/email", {"state": s, "code": "%06d" % ((int(code) + 1 + i) % 1000000)})
    m = re.search(r'name="state" value="([^"]*)"', page)
    s = m.group(1) if m else s
check("three wrong codes end it", (st, "too many times" in page), (401, True))
st, page, _ = b.post("/callback/email", {"state": s, "code": code})
check("and the right one comes too late", st, 400)
sts = [browser().post("/login", {"rd": "/account", "provider": "email", "email": "fay@remote.test"})[0] for _ in range(7)]
check("an address is mailed five codes in a quarter of an hour", sts, [200] * 5 + [429] * 2)
ask = lambda a: re.sub(r'value="[^"]*"', "", browser().post("/login", {"rd": "/account", "provider": "email", "email": a})[1].replace(a, "X"))
check("the page tells nobody whether an address has an account", ask("alice@remote.test") == ask("zed@remote.test"), True)

# ── Off, and gone from the page ──
print("ok" if "Sign in with Google" in browser().get("/login?rd=/account")[1] else "bad the sign-in page offers google")
out = cli("auth", "provider", "disable", "google")
st, page, _ = browser().get("/login?rd=/account")
check("disabled, the page offers it no more", ("Sign in with Google" in page, "Sign in with GitHub" in page), (False, True))
st, body, h = begin(browser(), "google")
check("and it signs in no more", st, 400)
cli("auth", "provider", "enable", "google")
st, page, _ = browser().get("/login?rd=/account")
check("enabled again, it is back", "Sign in with Google" in page, True)
print("end")
PY
)

log=$(cat "$SOCKETLEY_DLOG" 2>/dev/null; find "$SD" -name '*.log' -exec cat {} + 2>/dev/null)
case "$log" in *oidc-secret*|*github-secret*|*discord-secret*) bad "no secret in a log" "found" ;; *) ok ;; esac
for f in "$T"/sink/*; do
    c=$(grep -oE '^    [0-9]{6}$' "$f" | tr -d ' ' | head -1)
    [ -n "$c" ] && case "$log" in *"$c"*) bad "no mailed code in a log" "$c" ;; esac
done
ok

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
