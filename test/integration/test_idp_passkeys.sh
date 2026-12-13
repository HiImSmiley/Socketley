#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Passkeys (WebAuthn) at an idp runtime of two shards, made and used by a software authenticator (lib_webauthn.py)
# that answers as a browser's would: registered on the account page, then signing in without a name, with one, and
# as the second step after a password; renamed, removed, and taken away by the admin.
#
# What each part would catch:
#   * an answer signed for another origin, or another RP ID, taken
#   * one challenge answered twice, or answered after its five minutes (the daemon's clock moved on by a preload)
#   * a counter that went back, or stood still, as a copied authenticator's does, taken
#   * a signature that does not hold, or a credential the account never registered, or another account's, taken
#   * an answer posted from another browser than the one the page was shown to, taken
#   * a ceremony of one shard not found when its answer reaches the other
#   * a name that is nobody's told apart from one that is someone's by the ids the page offers
#   * the last passkey of a second step taken away, which would turn the step off without the password
#   * the admin's removal not reaching the account, or a disabled account keeping its passkeys
#   * a session signed in by passkey not taken by a proxy that signs in through the idp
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

echo "=== Integration: passkeys at the idp, made and used by a software authenticator ==="
python3 -c 'import cryptography' 2>/dev/null || { echo "  SKIP: python3 has no cryptography module"; exit 0; }
daemon_isolate idppasskeys
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 2061))
PG=$((SL_PORT_BASE + 2062))
trap 'daemon_stop' EXIT

# The daemon's wall clock, moved on by the seconds a file holds, so a challenge's five minutes pass in a moment.
SHIFT_SO=""
printf '%-31s\n' 0 > "$T/clock"
cat > "$T/shift.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
static const volatile char* at;
static int (*real)(clockid_t, struct timespec*);
static long shift(void)
{
    if (!at)
    {
        const char* p = getenv("SL_CLOCK_SHIFT");
        int fd = p ? open(p, O_RDONLY) : -1;
        if (fd < 0)
            return 0;
        void* m = mmap(0, 32, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (m == MAP_FAILED)
            return 0;
        at = m;
    }
    char b[33];
    for (int i = 0; i < 32; i++)
        b[i] = at[i];
    b[32] = 0;
    return strtol(b, 0, 10);
}
int clock_gettime(clockid_t id, struct timespec* ts)
{
    if (!real)
        real = (int (*)(clockid_t, struct timespec*))dlsym(RTLD_NEXT, "clock_gettime");
    int r = real(id, ts);
    if (r == 0 && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE))
        ts->tv_sec += shift();
    return r;
}
C
if cc -shared -fPIC -O2 -o "$T/shift.so" "$T/shift.c" -ldl 2>"$T/cc.err"; then
    SHIFT_SO="$T/shift.so"
    SL_CLOCK_SHIFT="$T/clock" LD_PRELOAD="$SHIFT_SO" daemon_start "$BIN"
else
    echo "  (no C compiler: the expired challenge is not checked)"
    daemon_start "$BIN"
fi

cat > "$T/clients" <<EOF
wiki wikisecret http://127.0.0.1:9/cb
EOF
# localhost, as an address cannot be an RP ID.
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://localhost:$PI" --shards 2 -s >/dev/null 2>&1 \
    && ok || bad "an idp runtime of two shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PI" || bad "and answers" "$(tail -3 "$SOCKETLEY_DLOG")"
for u in alice bob dave erin; do
    "$BIN" idp-user auth add "$u" --password "${u}password12" >/dev/null 2>&1 && ok || bad "the account $u is made" "rc $?"
done
"$BIN" create proxy gate -p "$PG" --backend "127.0.0.1:9" --auth idp:auth -s >/dev/null 2>&1 \
    && ok || bad "a proxy signing in through the idp is made" "$(tail -3 "$SOCKETLEY_DLOG")"

run() {
    timeout 240 python3 - "$PI" "$1" "$T" "$PG" "$BIN" "${SHIFT_SO:+1}" 2>&1 <<'PY'
import sys, os, json, time, subprocess, re, pickle
sys.path.insert(0, os.environ["HERE"])
from lib_webauthn import Authenticator, Browser, options, hidden, b64u, ES256, EDDSA, RS256
import http.client
pi, phase, tmpd, pg, binary, can_shift = sys.argv[1:7]
ORIGIN = "http://localhost:%s" % pi
state_file = tmpd + "/pk.pickle"
S = pickle.load(open(state_file, "rb")) if os.path.exists(state_file) else {}

def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))

def cli(*a):
    r = subprocess.run([binary, "idp-user", "auth"] + list(a), capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()

def shift(sec):
    with open(tmpd + "/clock", "r+") as f:
        f.write(("%-31d" % sec) + "\n")

def browser(ip):
    b = Browser(pi)
    b.ip = ip
    orig = b.req
    def req(method, path, form=None, headers=None):
        h = {"X-Forwarded-For": ip}
        h.update(headers or {})
        return orig(method, path, form, h)
    b.req = req
    return b

def signed_in(user, ip, pw=None):
    b = browser(ip)
    st, _, h = b.post("/login", {"rd": "/account", "username": user, "password": pw or user + "password12"})
    return b if st == 302 else None

def account(b):
    st, body, _ = b.get("/account")
    return st, body

def passkey_keys(body):
    """The passkeys an account page lists, by name: the field each form names."""
    return {n: k for k, n in re.findall(r'name="key" value="([^"]*)"><input class="inp" type="text" name="name" value="([^"]*)"', body)}

def register(b, auth, name, proof, alg=None, **broken):
    """The page of adding a passkey, then the answer of `auth` to it: (status, body, options)."""
    st, page, _ = b.post("/account/passkey", dict({"do": "begin", "name": name}, **proof))
    opts = options(page)
    if opts is None:
        return st, page, None
    form = hidden(page)
    form.update(auth.create(opts, ORIGIN, alg=alg, **broken))
    st, body, _ = b.post("/account/passkey", form)
    return st, body, opts

def login_options(b, path="/login?rd=/account"):
    st, page, _ = b.get(path)
    return page, options(page)

def answer(b, page, opts, auth, **kw):
    form = hidden(page)
    form.update(auth.get(opts, ORIGIN, **kw))
    st, body, h = b.post("/login", form)
    return st, body, h

def session_of(b):
    return "; ".join("%s=%s" % kv for kv in b.jar.items() if not kv[0].endswith("_pk"))

def gate(cookie):
    c = http.client.HTTPConnection("127.0.0.1", int(pg), timeout=10)
    c.request("GET", "/gate/x", headers={"Accept": "application/json", "Cookie": cookie})
    st = c.getresponse().status
    c.close()
    return st

if phase == "made":
    b = signed_in("alice", "198.51.100.1")
    check("alice signs in with her password", b is not None, True)
    st, body = account(b)
    check("her account page offers passkeys", "Add a passkey" in body, True)
    phone = Authenticator(ES256, be=True, bs=True, counting=False)
    st, body, opts = register(b, phone, "Phone", {"password": "wrong-password"})
    check("a passkey is not begun without the password again", (st, opts), (401, None))
    st, body, opts = register(b, phone, "Phone", {"password": "alicepassword12"})
    pk = opts["publicKey"]
    check("its options ask for no attestation", pk["attestation"], "none")
    check("and offer ES256, EdDSA and RS256", [p["alg"] for p in pk["pubKeyCredParams"]], [-7, -8, -257])
    check("a discoverable passkey preferred, the user verified preferred",
          (pk["authenticatorSelection"]["residentKey"], pk["authenticatorSelection"]["userVerification"]),
          ("preferred", "preferred"))
    check("for the RP ID of the issuer's host", pk["rp"]["id"], "localhost")
    check("an ES256 passkey is made", (st, "The passkey Phone was added." in body), (200, True))
    key = Authenticator(EDDSA, uv=False)
    st, body, _ = register(b, key, "Key", {"password": "alicepassword12"})
    check("an EdDSA one beside it", (st, "The passkey Key was added." in body), (200, True))
    laptop = Authenticator(RS256)
    st, body, opts = register(b, laptop, "Laptop", {"password": "alicepassword12"})
    check("and an RS256 one", (st, "The passkey Laptop was added." in body), (200, True))
    check("each made one excluded from the next", len(opts["publicKey"]["excludeCredentials"]), 2)
    check("the page lists all three", sorted(passkey_keys(body)), ["Key", "Laptop", "Phone"])
    st, body, _ = register(b, laptop, "Phone", {"password": "alicepassword12"})
    check("a second of one name is refused", "A passkey of that name is there already." in body, True)
    # alice's laptop's credential again, at alice's account and at erin's: neither takes it.
    import lib_webauthn as W, hashlib, struct
    old = laptop.creds[0]
    erin = signed_in("erin", "198.51.100.3")
    for who, sess, pw in (("alice", b, "alicepassword12"), ("erin", erin, "erinpassword12")):
        st, page, _ = sess.post("/account/passkey", {"do": "begin", "name": "Again", "password": pw})
        form = hidden(page)
        ans = laptop.create(options(page), ORIGIN)
        laptop.creds.pop()
        ad = (hashlib.sha256(b"localhost").digest() + bytes([0x45]) + struct.pack(">I", 0) + bytes(16) +
              struct.pack(">H", len(old.id)) + old.id + old.cose())
        ans["pk_att"] = W.b64u(W.cbor({"fmt": "none", "attStmt": {}, "authData": ad}))
        form.update(ans)
        st, body, _ = sess.post("/account/passkey", form)
        check("a credential registered already is not registered again at %s's account" % who,
              (st, "Again" in passkey_keys(body)), (400, False))
    # Registration answers with a defect each, every one refused.
    for name, broken in (("wrong origin", {"origin": "http://evil.example"}), ("wrong RP ID", {"rp_id": "evil.example"}),
                         ("type of a sign-in", {"typ": "webauthn.get"}), ("no user present", {"up": False})):
        a = Authenticator(ES256)
        st, page, _ = b.post("/account/passkey", {"do": "begin", "name": "Bad", "password": "alicepassword12"})
        o = options(page)
        form = hidden(page)
        origin = broken.pop("origin", ORIGIN)
        form.update(a.create(o, origin, **broken))
        st, body, _ = b.post("/account/passkey", form)
        check("a registration of %s is refused" % name, (st, "Bad" in passkey_keys(body)), (400, False))
    # A registration begun in one session, answered in another of the same account, is not taken.
    b2 = signed_in("alice", "198.51.100.2")
    st, page, _ = b.post("/account/passkey", {"do": "begin", "name": "Other", "password": "alicepassword12"})
    form = hidden(page)
    form.update(Authenticator().create(options(page), ORIGIN))
    st, body, _ = b2.post("/account/passkey", form)
    check("a registration answered in another session is refused", (st, "Other" in passkey_keys(body)), (400, False))
    S.update(phone=phone, key=key, laptop=laptop)

elif phase == "sign_in":
    phone, key, laptop = S["phone"], S["key"], S["laptop"]
    # Without a name: the page's options allow any passkey, and the answer names the account by its user handle.
    crossed = 0
    for i in range(6):
        b = browser("198.51.100.10")
        page, opts = login_options(b)
        if i == 0:
            check("the sign-in page offers a passkey to its name field", 'autocomplete="username webauthn"' in page, True)
            check("with a challenge for any of the RP's passkeys", ("allowCredentials" in opts["publicKey"], opts["conditional"]), (False, True))
        st, body, h = answer(b, page, opts, phone)
        if st != 302:
            check("a passkey signs in without a name (%d)" % i, (st, body[:200]), (302, ""))
            break
    else:
        check("a passkey signs in without a name, six times over both shards", True, True)
    check("to where the sign-in was to go", h.get("location"), "/account")
    st, body = account(b)
    check("as alice", (st, "alice" in body), (200, True))
    check("a proxy signing in through the idp takes that session", gate(session_of(b)), 502)
    # With a name: the page offers that account's passkeys alone.
    b = browser("198.51.100.11")
    page, _ = login_options(b)
    st, page, _ = b.post("/login", {"rd": "/account", "username": "alice", "password": "", "passkey": "1"})
    opts = options(page)
    check("a name given for a passkey is answered with its passkeys", (st, len(opts["publicKey"]["allowCredentials"])), (200, 3))
    check("none of them with its transports, which a name that is nobody's has none of",
          any("transports" in c for c in opts["publicKey"]["allowCredentials"]), False)
    st, body, h = answer(b, page, opts, laptop)
    check("and the RS256 one signs in", (st, h.get("location")), (302, "/account"))
    b = browser("198.51.100.11")
    login_options(b)
    st, page, _ = b.post("/login", {"rd": "/account", "username": "alice", "password": "", "passkey": "1"})
    st, body, h = answer(b, page, options(page), key)
    check("and the EdDSA one, its user not verified", (st, h.get("location")), (302, "/account"))
    # A name that is nobody's: ids as for one passkey or two, the same each time, so it tells nobody the name is free.
    seen = []
    for _ in range(2):
        b = browser("198.51.100.12")
        login_options(b)
        st, page, _ = b.post("/login", {"rd": "/account", "username": "nobody", "password": "", "passkey": "1"})
        seen.append((st, [c["id"] for c in options(page)["publicKey"]["allowCredentials"]]))
    check("a name that is nobody's is offered one or two ids, the same each time", (seen[0][0], len(seen[0][1]) in (1, 2), seen[0] == seen[1]), (200, True, True))
    b = browser("198.51.100.13")
    login_options(b)
    st, page, _ = b.post("/login", {"rd": "/account", "username": "bob", "password": "", "passkey": "1"})
    check("and so is a name without passkeys", (st, len(options(page)["publicKey"]["allowCredentials"]) in (1, 2)), (200, True))
    S["alice_session"] = session_of(b)

elif phase == "second":
    # bob: a password, then a passkey as the second step.
    b = signed_in("bob", "198.51.100.20")
    bk = Authenticator(ES256, uv=True)
    st, body, _ = register(b, bk, "Phone", {"password": "bobpassword12"})
    check("bob adds a passkey", "The passkey Phone was added." in body, True)
    st, body, _ = b.post("/account/passkey", {"do": "second-on", "password": "wrong-password"})
    check("the passkey as second step is not turned on without the password", st, 401)
    st, body, _ = b.post("/account/passkey", {"do": "second-on", "password": "bobpassword12"})
    check("and is turned on with it", "A passkey is asked for after your password." in body, True)
    keys = passkey_keys(body)
    st, body, _ = b.post("/account/passkey", {"do": "remove", "key": keys["Phone"], "name": "Phone"})
    check("its last passkey is not removed while the step is on", (st, "Phone" in passkey_keys(body)), (400, True))
    b = browser("198.51.100.21")
    login_options(b)
    st, page, _ = b.post("/login", {"rd": "/account", "username": "bob", "password": "bobpassword12"})
    check("his password alone does not sign him in", (st, "pending" in page, 'name="code"' in page), (200, True, False))
    opts = options(page)
    check("the step offers his passkey, asked for at once", (len(opts["publicKey"]["allowCredentials"]), opts["auto"]), (1, True))
    st, body, h = answer(b, page, opts, S["phone"], cred=S["phone"].creds[0])
    check("alice's passkey is not his second step", st, 401)
    st, page, _ = b.post("/login", {"rd": "/account", "username": "bob", "password": "bobpassword12"})
    opts = options(page)
    st, body, h = answer(b, page, opts, bk, uv=False)
    check("his own takes the step with his user only present, the password being the other factor", st, 302)
    b = browser("198.51.100.21")
    login_options(b)
    st, page, _ = b.post("/login", {"rd": "/account", "username": "bob", "password": "bobpassword12"})
    form = hidden(page)
    ans = bk.get(options(page), ORIGIN)
    form.update(ans)
    st, body, h = b.post("/login", form)
    check("his passkey is his second step", (st, h.get("location")), (302, "/account"))
    st, body, h = b.post("/login", form)
    check("which signs in once", st == 302, False)
    # Without a name, his passkey must have verified him, as it stands for both steps.
    b = browser("198.51.100.22")
    page, opts = login_options(b)
    st, body, h = answer(b, page, opts, bk, uv=False)
    check("without a name his passkey signs in only with his user verified", st, 401)
    page, opts = login_options(b)
    st, body, h = answer(b, page, opts, bk)
    check("and with it does", st, 302)
    st, body, _ = b.post("/account/passkey", {"do": "second-off", "password": "bobpassword12"})
    check("the step is turned off with the password", "Only your password is asked for." in body, True)
    S["bk"] = bk

elif phase == "manage":
    b = signed_in("alice", "198.51.100.30")
    st, body = account(b)
    keys = passkey_keys(body)
    st, body, _ = b.post("/account/passkey", {"do": "rename", "key": keys["Phone"], "name": "Work phone"})
    check("a passkey is renamed", sorted(passkey_keys(body)), ["Key", "Laptop", "Work phone"])
    st, body, _ = b.post("/account/passkey", {"do": "rename", "key": keys["Key"], "name": "Laptop"})
    check("not to another's name", (st, sorted(passkey_keys(body))), (400, ["Key", "Laptop", "Work phone"]))
    st, body, _ = b.post("/account/passkey", {"do": "remove", "key": keys["Laptop"]})
    check("a passkey is removed", sorted(passkey_keys(body)), ["Key", "Work phone"])
    b2 = browser("198.51.100.31")
    page, opts = login_options(b2)
    st, _, _ = answer(b2, page, opts, S["laptop"])
    check("and signs in no more", st, 401)
    out = cli("passkey", "alice", "list")
    check("the admin lists her passkeys", (out.count("\n") + 1, "Work phone\tES256\tsynced" in out, "Key\tEdDSA\tthis device" in out), (2, True, True))
    check("the admin removes one by name", cli("passkey", "alice", "remove", "Key"), "ok")
    check("a name she has none of is told", cli("passkey", "alice", "remove", "Key").startswith("error:"), True)
    b2 = browser("198.51.100.31")
    page, opts = login_options(b2)
    st, _, _ = answer(b2, page, opts, S["key"])
    check("and the one removed signs in no more", st, 401)
    check("idp-user set writes no passkey", cli("set", "alice", "passkey.00112233445566778899aabbccddeeff=1").startswith("error:"), True)
    check("nor turns the passkey step on", cli("set", "alice", "passkey_second=1").startswith("error:"), True)
    check("bob's passkeys all go at once", cli("passkey", "bob", "remove-all"), "ok")
    check("and none is left", cli("passkey", "bob", "list"), "")
    # A disabled account loses its passkeys, which do not come back with it.
    cli("disable", "alice")
    out = cli("passkey", "alice", "list")
    cli("enable", "alice")
    check("a disabled account keeps no passkey", out, "")

elif phase == "negative":
    # dave and erin, each with a passkey; every defect of a sign-in from its own address, so none bars another.
    dk = Authenticator(ES256)
    ek = Authenticator(ES256)
    for user, a in (("dave", dk), ("erin", ek)):
        b = signed_in(user, "203.0.113.%d" % (1 if user == "dave" else 2))
        st, body, _ = register(b, a, "Phone", {"password": user + "password12"})
        check("%s adds a passkey" % user, "The passkey Phone was added." in body, True)
    def attempt(n, auth, who="dave", **kw):
        b = browser("192.0.2.%d" % n)
        page, opts = login_options(b)
        return answer(b, page, opts, auth, **kw)[0]
    check("a sound answer signs in", attempt(1, dk), 302)
    b = browser("192.0.2.3")
    page, opts = login_options(b)
    form = hidden(page)
    form.update(dk.get(opts, "http://evil.example"))
    check("an answer signed for another origin is refused", b.post("/login", form)[0], 401)
    check("one signed for another RP ID is refused", attempt(4, dk, rp_id="evil.example"), 401)
    check("one whose signature does not hold is refused", attempt(5, dk, break_sig=True), 401)
    check("one of the type a registration has is refused", attempt(6, ek, typ="webauthn.create"), 401)
    check("one without the user present is refused", attempt(7, ek, up=False), 401)
    stranger = Authenticator(ES256)
    stranger.create({"publicKey": {"rp": {"id": "localhost"}, "user": {"id": b64u(b"x" * 16)}, "challenge": "AA"},
                     "ceremony": "x"}, ORIGIN)
    check("a credential nobody registered is refused", attempt(8, stranger), 401)
    # erin's credential, its user handle made to be dave's id.
    dave_id = cli("show", "dave").split("id: ")[1].split()[0] if "id: " in cli("show", "dave") else ""
    check("another account's credential under this one's user handle is refused",
          attempt(9, ek, user=dave_id.encode() if dave_id else dk.creds[0].user_handle), 401)
    # The counter: dave's authenticator counts, so a count gone back, or standing still, is a copy signing.
    check("a counter moved on signs in", attempt(10, dk, count=50), 302)
    check("a counter gone back is refused", attempt(11, dk, count=20), 401)
    check("one standing still is refused", attempt(12, dk, count=50), 401)
    check("one moved on again signs in", attempt(13, dk, count=51), 302)
    # One challenge, answered twice.
    b = browser("192.0.2.14")
    page, opts = login_options(b)
    form = hidden(page)
    form.update(dk.get(opts, ORIGIN))
    first = b.post("/login", form)[0]
    form.update(dk.get(opts, ORIGIN))
    check("a challenge answered once signs in once", (first, b.post("/login", form)[0]), (302, 401))
    # An answer posted from another browser than the one shown the challenge.
    b = browser("192.0.2.15")
    page, opts = login_options(b)
    form = hidden(page)
    form.update(dk.get(opts, ORIGIN))
    other = browser("192.0.2.15")
    other.get("/login")
    check("an answer posted from another browser is refused", other.post("/login", form)[0], 401)
    # A challenge past its five minutes.
    if can_shift:
        b = browser("192.0.2.16")
        page, opts = login_options(b)
        shift(301)
        time.sleep(1.2)
        form = hidden(page)
        form.update(dk.get(opts, ORIGIN))
        late = b.post("/login", form)[0]
        shift(0)
        time.sleep(1.2)
        b = browser("192.0.2.17")
        page, opts = login_options(b)
        shift(290)
        time.sleep(1.2)
        form = hidden(page)
        form.update(dk.get(opts, ORIGIN))
        inside = b.post("/login", form)[0]
        shift(0)
        check("a challenge answered past its five minutes is refused, one inside them is not", (late, inside), (401, 302))
    else:
        print("SKIP the expired challenge: no clock to move")
    # --user-verification: then a passkey that did not verify its user signs in nowhere.
    cli_out = subprocess.run([binary, "edit", "auth", "--user-verification"], capture_output=True, text=True)
    check("--user-verification is set while it runs", cli_out.returncode, 0)
    time.sleep(0.5)
    b = browser("192.0.2.18")
    page, opts = login_options(b)
    check("and the page asks for the user verified", opts["publicKey"]["userVerification"], "required")
    check("a passkey that did not verify its user is refused", answer(b, page, opts, ek, uv=False)[0], 401)
    b = browser("192.0.2.19")
    page, opts = login_options(b)
    check("one that did signs in", answer(b, page, opts, ek)[0], 302)

pickle.dump(S, open(state_file, "wb"))
print("end")
PY
}

export HERE
tally_to_end < <(run made)
tally_to_end < <(run sign_in)
tally_to_end < <(run second)
tally_to_end < <(run manage)
tally_to_end < <(run negative)

s=$(sleep 0.6; "$BIN" stats auth 2>/dev/null)
n=$(echo "$s" | awk -F: '$1 == "passkey_sign_ins" { n += $2 } END { print n + 0 }')
[ "$n" -ge 10 ] && ok || bad "the sign-ins by passkey are counted" "passkey_sign_ins $n"
grep -q 'signed with counter 20 after 50' "$SOCKETLEY_DLOG" && ok || bad "a counter gone back is logged" "$(grep -c passkey "$SOCKETLEY_DLOG")"

# The passkeys and the setting outlive a restart.
"$BIN" stop auth >/dev/null 2>&1; "$BIN" start auth >/dev/null 2>&1; up "$PI"
out=$("$BIN" idp-user auth passkey dave list 2>&1)
case "$out" in Phone*) ok ;; *) bad "dave's passkey outlives a restart" "$out" ;; esac
"$BIN" show auth 2>/dev/null | grep -q 'user_verification' && ok || bad "and so does --user-verification" "$("$BIN" show auth 2>&1 | head -20)"

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
