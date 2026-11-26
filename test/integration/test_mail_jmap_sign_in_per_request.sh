#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: on a mail runtime's HTTP ports each request is its own sign-in. Behind the entrance one backend
# connection carries the requests of many clients, so what one request's account was let do is no part of the next.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a --users account, on a connection an idp account used before it, shown that account's address as its own
#   * and sending as that address by EmailSubmission/set, signed with the domain's DKIM key
#   * the --users account refused its own address after it
#   * a JMAP event stream opened with a bearer token or the webmail's cookie going on after its account is disabled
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

daemon_isolate mail_per_request
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1980)); JM=$((SL_PORT_BASE+1981)); PI=$((SL_PORT_BASE+1982)); PS=$((SL_PORT_BASE+1983))
W=$((SL_PORT_BASE+1984))
trap daemon_stop EXIT

echo "=== Integration: a mail runtime's HTTP request signs in for itself alone ==="
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email ceo@example.test >/dev/null 2>&1
"$BIN" idp-user auth add erin --password erinpassword12 --email erin@example.test >/dev/null 2>&1
printf 'svcpassword12\n' | "$BIN" mqtt-passwd "$T/users" svc >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --idp-audience spa --users "$T/users" \
    --storage st/mail --jmap "$JM" --web "$W" -s >/dev/null 2>&1
for p in "$JM" "$W"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p/.well-known/jmap")" != 000 ] && break; sleep 0.1; done
done

tally < <(python3 - "$JM" "$W" "$PI" "$BIN" <<'PY'
import base64, hashlib, http.client, json, os, socket, subprocess, sys, time, traceback, urllib.parse, urllib.request
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
jm, web, idp, binary = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
def basic(user, pw): return "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()
ALICE, SVC = basic("alice", "alicepassword1"), basic("svc", "svcpassword12")
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:700]))
    sys.stdout.flush()

# One connection, as the entrance keeps one to its backend, and each request with the credentials of its own client.
def ask(c, method, path, auth, body=None):
    h = {"Authorization": auth, "X-Forwarded-Proto": "https"}
    if body is not None:
        body = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse(); data = r.read()
    return r.status, data
USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"]
def api(c, auth, *calls):
    st, data = ask(c, "POST", "/jmap/api", auth, {"using": USING, "methodCalls": [list(x) for x in calls]})
    if st != 200: return {"_status": st, "_body": data.decode(errors="replace")}
    out = {}
    for name, args, cid in json.loads(data)["methodResponses"]:
        out.setdefault(cid, []).append((name, args))
    return out
def account(c, auth):
    st, data = ask(c, "GET", "/.well-known/jmap", auth)
    return json.loads(data).get("primaryAccounts", {}).get("urn:ietf:params:jmap:mail") if st == 200 else None

w = http.client.HTTPConnection("127.0.0.1", web, timeout=20)
st, data = ask(w, "GET", "/~mail/session", ALICE)
say("the idp account's session names its address", st == 200 and json.loads(data).get("address") == "ceo@example.test", (st, data[:200]))
st, data = ask(w, "GET", "/~mail/session", SVC)
say("a --users account on the same connection is shown its own address, not the one before it",
    st == 200 and json.loads(data).get("address") == "svc@example.test", (st, data[:200]))

c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
a_acct = account(c, ALICE)
r = api(c, ALICE, ["Mailbox/get", {"accountId": a_acct, "ids": None}, "m"])
say("the idp account reads its mailboxes", "m" in r, r)
s_acct = account(c, SVC)
r = api(c, SVC, ["Mailbox/get", {"accountId": s_acct, "ids": None}, "m"])
boxes = {b["role"] or b["name"]: b for b in r.get("m", [("", {"list": []})])[0][1]["list"]}
say("the --users account reads its own", "drafts" in boxes, r)
def submit(sender):
    # The idp account's request goes first each time, so the connection last carried it.
    api(c, ALICE, ["Mailbox/get", {"accountId": a_acct, "ids": None}, "m"])
    r = api(c, SVC, ["Email/set", {"accountId": s_acct, "create": {"d": {
                "mailboxIds": {boxes["drafts"]["id"]: True}, "keywords": {"$draft": True},
                "from": [{"email": sender}], "to": [{"email": "bob@remote.test"}],
                "subject": "from " + sender, "textBody": [{"partId": "t", "type": "text/plain"}],
                "bodyValues": {"t": {"value": "sent over a shared connection"}}}}}, "d"],
            ["EmailSubmission/set", {"accountId": s_acct, "create": {"s": {"identityId": "i0", "emailId": "#d"}}}, "sub"])
    return r.get("sub", [("", {})])[0][1], r
got, r = submit("ceo@example.test")
say("the --users account does not send as the idp account's address",
    got.get("notCreated", {}).get("s", {}).get("type") == "forbiddenFrom" and not got.get("created"), r)
got, r = submit("svc@example.test")
say("and sends as its own", bool((got.get("created") or {}).get("s")), r)

# A stream a token or a cookie opened ends with its account, as one a password opened does.
I = "http://127.0.0.1:" + idp
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)
def post(path, form):
    q = urllib.request.Request(I + path, data=urllib.parse.urlencode(form).encode(), method="POST",
                               headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with op.open(q) as resp: return resp.status, resp.read().decode(), resp.headers
    except urllib.error.HTTPError as e: return e.code, e.read().decode(), e.headers
cb = "http://localhost:5173/cb"
v = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
st, _, h = post("/authorize", dict(client_id="spa", redirect_uri=cb, response_type="code", scope="openid", state="s",
                code_challenge=ch, code_challenge_method="S256", username="erin", password="erinpassword12"))
code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query)).get("code")
st, body, _ = post("/token", dict(grant_type="authorization_code", code=code, redirect_uri=cb, client_id="spa", code_verifier=v))
token = json.loads(body).get("access_token", "") if st == 200 else ""
say("the provider gives an access token", bool(token), (st, body[:200]))
es = socket.create_connection(("127.0.0.1", jm), timeout=10)
es.sendall(("GET /jmap/eventsource?types=*&ping=0 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n\r\n" % token).encode())
head = b""
while b"\r\n\r\n" not in head:
    piece = es.recv(4096)
    if not piece: break
    head += piece
say("an event stream opens with the token", head.startswith(b"HTTP/1.1 200"), head[:120])
subprocess.run([binary, "idp-user", "auth", "disable", "erin"], capture_output=True)
ended = False; end = time.time() + 12
es.settimeout(1)
while time.time() < end and not ended:
    try:
        ended = es.recv(4096) == b""
    except socket.timeout:
        pass
    except OSError:
        ended = True
say("and ends once its account is disabled", ended)
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
