#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a mail folder's name has a length. It is written with every line of the index that names one of
# its messages and begins the storage key of each, and it had none: CREATE with the name as a literal took megabytes
# of one, a thousand times an account, into the worker every account shares.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a folder made with a name of 100 KB, by IMAP's CREATE or JMAP's Mailbox/set
#   * a level of a name over 255 bytes, or a whole name over 512, taken
#   * a folder renamed to a name it could not have been made with, or a folder under it carried to one
#   * a name of ordinary length, with levels, refused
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

daemon_isolate mail_folder_names
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1985)); IM=$((SL_PORT_BASE+1986)); PI=$((SL_PORT_BASE+1987)); PS=$((SL_PORT_BASE+1988))
JM=$((SL_PORT_BASE+1989))
trap daemon_stop EXIT

echo "=== Integration: a mail folder's name has a length ==="
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --jmap "$JM" -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$JM/.well-known/jmap")" != 000 ] && break; sleep 0.1; done

tally < <(python3 - "$IM" "$JM" <<'PY'
import base64, http.client, json, socket, sys, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
im, jm = int(sys.argv[1]), int(sys.argv[2])
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:300])); sys.stdout.flush()
s = socket.create_connection(("127.0.0.1", im), timeout=20); f = s.makefile("rb"); f.readline()
n = [0]
def cmd(line, literal=None):
    n[0] += 1; tag = b"a%d" % n[0]
    if literal is None:
        s.sendall(tag + b" " + line + b"\r\n")
    else:
        # LITERAL+ is not asked for: the name follows the server's go-ahead, or its refusal is the answer.
        s.sendall(tag + b" " + line + b" {%d}\r\n" % len(literal))
        first = f.readline()
        if not first.startswith(b"+"):
            return first.decode(errors="replace").strip()
        s.sendall(literal + b"\r\n")
    while True:
        l = f.readline()
        if not l or l.startswith(tag + b" "):
            return l.decode(errors="replace").strip()
def status(reply): return reply.split(" ")[1] if " " in reply else reply
say("alice signs in", status(cmd(b"LOGIN alice alicepassword1")) == "OK")
say("a folder of ordinary levels is made", status(cmd(b"CREATE Projects/2026/Invoices")) == "OK")
big = b"x" * 100_000
say("a name of 100 KB, sent as a literal, makes no folder", status(cmd(b"CREATE", big)) == "NO")
say("nor does a level of 256 bytes", status(cmd(b"CREATE Projects/" + b"l" * 256)) == "NO")
say("a level of 255 does", status(cmd(b"CREATE Projects/" + b"l" * 255)) == "OK")
deep = b"/".join([b"d" * 100] * 5)
say("a whole name of 512 bytes is the longest taken", status(cmd(b"CREATE " + deep + b"/" + b"e" * 7)) == "OK" and
    status(cmd(b"CREATE " + deep + b"/" + b"f" * 8)) == "NO")
say("a folder is not renamed to a name it could not have been made with",
    status(cmd(b"RENAME Projects/2026/Invoices", big)) == "NO" and status(cmd(b"RENAME Projects/2026/Invoices " + b"r" * 600)) == "NO")
# Projects/2026/Invoices under a new name of 500 bytes would be 513 and more: nothing of Projects moves.
say("nor is a folder under it carried to one", status(cmd(b"RENAME Projects " + b"p" * 250 + b"/" + b"q" * 249)) == "NO")
listed = []
s.sendall(b"z1 LIST \"\" \"*\"\r\n")
while True:
    l = f.readline()
    if not l or l.startswith(b"z1 "): break
    listed.append(len(l))
say("and every folder there is has a name within the bound", listed and max(listed) < 600 and status(cmd(b"SELECT Projects/2026/Invoices")) == "OK", listed[-5:])
# JMAP makes folders too.
auth = "Basic " + base64.b64encode(b"alice:alicepassword1").decode()
c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
c.request("GET", "/.well-known/jmap", headers={"Authorization": auth}); r = c.getresponse()
acct = json.loads(r.read()).get("primaryAccounts", {}).get("urn:ietf:params:jmap:mail")
def mailbox(name):
    body = {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/set", {"accountId": acct, "create": {"m": {"name": name, "parentId": None}}}, "c"]]}
    c.request("POST", "/jmap/api", body=json.dumps(body).encode(), headers={"Authorization": auth, "Content-Type": "application/json"})
    r = c.getresponse(); d = json.loads(r.read())
    return d["methodResponses"][0][1]
say("JMAP makes a folder of an ordinary name", bool(mailbox("Reading").get("created")), "")
got = mailbox("j" * 100_000)
say("and none with a name of 100 KB", not got.get("created") and bool(got.get("notCreated")), str(got)[:200])
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
