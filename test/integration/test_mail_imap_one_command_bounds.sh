#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what one IMAP command of a signed-in account may cost the worker every account shares, and in
# what order a line of commands is answered.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a FETCH that names THREADID answered after the commands sent behind it, in whatever state they left: with a
#     second FETCH waiting on the storage and an UNSELECT behind it the worker fell on a folder no longer selected
#   * a FETCH of one part 200 times undoing its encoding 200 times and holding 200 copies of it in one line
#   * that FETCH answered short or with other bytes because its line goes a piece at a time now
#   * SETACL taking entries without end, each a line of the index and of the list every LIST reads
#   * NOTIFY taking a million mailbox names, each held against every folder at every poll
#   * a keyword JMAP set with a line end or a parenthesis in it told to an IMAP client as it is
#   * APPEND into another's folder setting flags its ACL gives no right to
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_imap_bounds
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1976)); IM=$((SL_PORT_BASE+1977)); PI=$((SL_PORT_BASE+1978)); PS=$((SL_PORT_BASE+1979))
JM=$((SL_PORT_BASE+1980))
trap daemon_stop EXIT

echo "=== Integration: what one IMAP command may cost, and the order of a line of them ==="
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" idp-user auth add bob --password bobpassword123 --email bob@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --jmap "$JM" -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$JM/.well-known/jmap")" != 000 ] && break; sleep 0.1; done
W=$(ss -ltnpH "( sport = :$IM )" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)

tally < <(python3 - "$IM" "$JM" "$PS" "$T" "${W:-0}" "$BIN" <<'PY'
import base64, glob, hashlib, http.client, json, os, re, socket, subprocess, sys, time, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
im, jm, ps, tmp, worker = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5])
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400])); sys.stdout.flush()
class Imap:
    def __init__(self, user, password):
        self.s = socket.create_connection(("127.0.0.1", im), timeout=60); self.f = self.s.makefile("rb"); self.f.readline(); self.n = 0
        self.login = self.cmd(b"LOGIN %s %s" % (user, password))[-1]
    def tag(self):
        self.n += 1; return b"a%d" % self.n
    def until(self, tag):
        lines = []
        while True:
            l = self.f.readline()
            if not l: lines.append(b"<closed>"); return lines
            # A literal's bytes are read as they are, so a line inside one is not taken for an answer.
            m = re.search(rb"\{(\d+)\}\r\n$", l)
            while m:
                l += self.f.read(int(m.group(1))); rest = self.f.readline(); l += rest
                m = re.search(rb"\{(\d+)\}\r\n$", rest)
            lines.append(l)
            if l.startswith(tag + b" "): return lines
    def cmd(self, line, literal=None):
        t = self.tag()
        if literal is None:
            self.s.sendall(t + b" " + line + b"\r\n")
        else:
            self.s.sendall(t + b" " + line + b" {%d+}\r\n" % len(literal) + literal + b"\r\n")
        return self.until(t)
def status(lines): return lines[-1].split(b" ")[1].decode() if lines and lines[-1].count(b" ") else "?"
def hwm():
    try:
        for l in open("/proc/%d/status" % worker):
            if l.startswith("VmHWM:"): return int(l.split()[1]) // 1024
    except OSError: pass
    return -1

a = Imap(b"alice", b"alicepassword1")
say("alice signs in", a.login.split(b" ")[1] == b"OK", a.login)
small = b"From: x@example.test\r\nTo: alice@example.test\r\nSubject: small\r\nMessage-ID: <small@example.test>\r\n\r\nsmall body\r\n"
say("a message is appended", status(a.cmd(b"APPEND INBOX", small)) == "OK")

# ─── a line of commands is answered in its order ────────────────────────────
# A message whose conversation the index does not know: one another program put into the bucket, as a listing takes
# it up, here written into the index's journal as a listing writes it.
old = b"From: y@example.test\r\nTo: alice@example.test\r\nSubject: old\r\nMessage-ID: <old@example.test>\r\n\r\n" + b"old body line\r\n" * 2000
c = http.client.HTTPConnection("127.0.0.1", ps, timeout=20)
c.request("PUT", "/mail/alice/INBOX/old-one.eml", body=old); r = c.getresponse(); r.read()
say("an object is put into the mailbox's bucket", r.status == 200, r.status)
logs = [os.path.join(d, "alice.log") for d, _, fs in os.walk(tmp) if d.endswith("/mail/m.imap") and "alice.log" in fs]
say("the index's journal is where it is looked for", len(logs) == 1, logs)
# A runtime of one shard is the only writer of its index, which reads a journal written beside it at its start.
subprocess.run([sys.argv[6], "stop", "m"], capture_output=True)
if logs:
    with open(logs[0], "ab") as j:
        j.write(b"A 1000 0 %d %d 50 INBOX\talice/INBOX/old-one.eml\n" % (len(old), int(time.time() * 1000)))
subprocess.run([sys.argv[6], "start", "m"], capture_output=True)
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", im), timeout=1).close()
        break
    except OSError:
        time.sleep(0.1)
held = re.search(r"pid=(\d+)", subprocess.run(["ss", "-ltnpH", "( sport = :%d )" % im], capture_output=True, text=True).stdout)
worker = int(held.group(1)) if held else 0
b = Imap(b"alice", b"alicepassword1")
sel = b.cmd(b"SELECT INBOX")
say("the folder holds both messages", any(l.startswith(b"* 2 EXISTS") for l in sel), sel[:6])
b.s.sendall(b"p1 UID FETCH 1000 (UID THREADID)\r\np2 UID FETCH 1:* (UID BODY.PEEK[])\r\np3 UNSELECT\r\np4 NOOP\r\n")
got = {}
order = []
b.s.settimeout(15)
for t in (b"p1", b"p2", b"p3", b"p4"):
    try:
        ls = b.until(t)
    except OSError:
        ls = [b"<no answer in 15 s>"]
    got[t] = ls
    if not ls[-1].startswith(t): break
    order.append(t)
say("each command of the line is answered, in the order they were sent", order == [b"p1", b"p2", b"p3", b"p4"] and
    all(status(got[t]) == "OK" for t in order), [(t, got[t][-1][:60]) for t in got])
say("the first's answer names the conversation", any(b"THREADID (T" in l for l in got.get(b"p1", [])), got.get(b"p1", [])[:2])
say("the second's holds both messages whole", sum(1 for l in got.get(b"p2", []) if b"BODY[] {" in l) == 2, [l[:50] for l in got.get(b"p2", [])])
try:
    again = Imap(b"alice", b"alicepassword1")
    say("and the worker still answers a new connection", again.login.split(b" ")[1] == b"OK", again.login)
except OSError as e:
    say("and the worker still answers a new connection", False, e)
    time.sleep(3)

# ─── one part asked for 200 times ───────────────────────────────────────────
part = os.urandom(3_000_000)
enc = base64.encodebytes(part).replace(b"\n", b"\r\n")
big = (b"From: z@example.test\r\nTo: alice@example.test\r\nSubject: big\r\nMIME-Version: 1.0\r\n"
       b"Content-Type: multipart/mixed; boundary=\"bb\"\r\n\r\n--bb\r\nContent-Type: application/octet-stream\r\n"
       b"Content-Transfer-Encoding: base64\r\n\r\n" + enc + b"--bb--\r\n")
x = Imap(b"alice", b"alicepassword1")
ap = x.cmd(b"APPEND INBOX", big)
say("a message with a part of 3 MB is appended", status(ap) == "OK", ap[-1][:100])
uid = int(re.search(rb"APPENDUID \d+ (\d+)", ap[-1]).group(1)) if status(ap) == "OK" else 0
x.cmd(b"SELECT INBOX")
before = hwm()
t0 = time.time()
x.s.sendall(b"f1 UID FETCH %d (" % uid + b" ".join([b"BINARY.PEEK[1]"] * 200) + b")\r\n")
# The answer is read as it comes and not kept: 200 literals of the part.
n, same, want = 0, True, hashlib.sha256(part).digest()
head = x.f.readline()
buf = head
while True:
    m = re.search(rb"BINARY\[1\] ~?\{(\d+)\}\r\n$", buf)
    if not m: break
    data = x.f.read(int(m.group(1))); n += 1
    same = same and hashlib.sha256(data).digest() == want
    buf = b""
    # What follows a literal: the next item's name and size, or the line's end.
    while not buf.endswith(b"}\r\n") and not buf.endswith(b")\r\n"):
        ch = x.f.read(1)
        if not ch: break
        buf += ch
tail = x.until(b"f1")
took = time.time() - t0
after = hwm()
say("a part asked for 200 times in one FETCH is answered 200 times, each the part", n == 200 and same and status(tail) == "OK", (n, same, tail[-1][:80]))
say("and the worker held no 200 copies of it for that", worker > 0 and 0 <= after - before < 256, "the worker's peak grew from %d MB to %d MB" % (before, after))
print("ok the figures: 200 x 3 MB in %.1f s, the worker's peak %d -> %d MB" % (took, before, after), file=sys.stderr)

# ─── SETACL has a bound ─────────────────────────────────────────────────────
x.cmd(b"CREATE Shared")
firsts = [status(x.cmd(b"SETACL Shared u%d lr" % i)) for i in range(1000)]
say("a user's folders take a thousand ACL entries", firsts.count("OK") == 1000, firsts.count("OK"))
over = x.cmd(b"SETACL Shared onemore lr")
say("and no more", status(over) == "NO" and b"[LIMIT]" in over[-1], over[-1])
say("an entry there may still be changed", status(x.cmd(b"SETACL Shared u5 lrs")) == "OK")
say("and one taken away makes room for another", status(x.cmd(b"DELETEACL Shared u7")) == "OK" and status(x.cmd(b"SETACL Shared onemore lr")) == "OK")

# ─── NOTIFY has bounds ──────────────────────────────────────────────────────
names = lambda k: b" ".join(b"n%d" % i for i in range(k))
say("NOTIFY takes a thousand mailbox names", status(x.cmd(b"NOTIFY SET (MAILBOXES (" + names(1000) + b") (MessageNew MessageExpunge))")) == "OK")
over = x.cmd(b"NOTIFY SET (MAILBOXES (" + names(1001) + b") (MessageNew MessageExpunge))")
say("and not one more", status(over) == "NO" and b"[LIMIT]" in over[-1], over[-1][:120])
over = x.cmd(b"NOTIFY SET " + b" ".join([b"(MAILBOXES INBOX (MessageNew MessageExpunge))"] * 65))
say("nor 65 filters", status(over) == "NO" and b"[LIMIT]" in over[-1], over[-1][:120])
x.cmd(b"NOTIFY NONE")

# ─── a keyword is an atom whoever sets it ───────────────────────────────────
auth = "Basic " + base64.b64encode(b"alice:alicepassword1").decode()
j = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
j.request("GET", "/.well-known/jmap", headers={"Authorization": auth}); r = j.getresponse()
acct = json.loads(r.read()).get("primaryAccounts", {}).get("urn:ietf:params:jmap:mail")
def call(method, args):
    body = {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [[method, dict(args, accountId=acct), "c"]]}
    j.request("POST", "/jmap/api", body=json.dumps(body).encode(), headers={"Authorization": auth, "Content-Type": "application/json"})
    r = j.getresponse(); return json.loads(r.read())["methodResponses"][0][1]
ids = call("Email/query", {"filter": {"subject": "small"}}).get("ids", [])
say("JMAP finds the small message", len(ids) == 1, ids)
if ids:
    call("Email/set", {"update": {ids[0]: {"keywords": {"kept": True, "cr\r\nlf": True, "a\r\n* BYE gone": True, "odd)word": True, "ta\tb": True}}}})
fl = x.cmd(b"UID FETCH 1 (FLAGS)")
say("IMAP is told the keyword that is one", any(b"kept" in l for l in fl), fl)
say("and no line a keyword brought, nor a parenthesis of one", len(fl) == 2 and not any(b"BYE" in l.upper() or b"odd" in l or b"\t" in l for l in fl), fl)

# ─── APPEND into another's folder ───────────────────────────────────────────
x.cmd(b"DELETEACL Shared u8")
say("bob is given the right to insert, and no other to change", status(x.cmd(b"SETACL Shared bob lri")) == "OK")
bob = Imap(b"bob", b"bobpassword123")
ap = bob.cmd(b'APPEND "Other Users/alice/Shared" (\\Seen \\Flagged $work)', small)
say("bob appends to alice's folder", status(ap) == "OK", ap[-1][:120])
x.cmd(b"SELECT Shared")
fl = x.cmd(b"FETCH 1 (FLAGS)")
say("with none of the flags he has no right to set", any(b"FLAGS ()" in l for l in fl), fl)
x.cmd(b"SELECT INBOX")
say("the session answers to its end", status(x.cmd(b"NOOP")) == "OK")
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 26 ] || exit 1
