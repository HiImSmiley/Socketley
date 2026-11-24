#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: JMAP SearchSnippet/get (RFC 8621 5) answers each Email's subject and a preview of its text with what
# the filter looks for marked <mark>, escaped as HTML, the preview cut to 255 bytes around the first mark.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * snippets left null although the filter's words are there, or a subject marked for a body filter
#   * the text not escaped as HTML around the marks, or a mark that changes the case as written
#   * a preview longer than 255 bytes, or cut away from where the word stands
#   * a word under NOT marked, or an id that is no Email not said in notFound
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_jmap_snippet
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1995))
JM=$((SL_PORT_BASE+1996))
PI=$((SL_PORT_BASE+1997))
PS=$((SL_PORT_BASE+1998))
trap daemon_stop EXIT

echo "=== Integration: JMAP SearchSnippet/get ==="

daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m --search-builtin -p "$P" --mail-domain example.test --idp auth --storage st/mail --jmap "$JM" -s >/dev/null 2>&1
for p in "$P" "$JM"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -3 "$SOCKETLEY_DLOG")"; done

cat > "$T/t.py" <<'PY'
import base64, http.client, json, smtplib, sys, time
smtp, jm = int(sys.argv[1]), int(sys.argv[2])
s = smtplib.SMTP("127.0.0.1", smtp); s.ehlo("x")
def send(n, subject, body):
    s.sendmail("carol@else.test", ["alice@example.test"],
        "From: Carol <carol@else.test>\r\nTo: alice@example.test\r\nSubject: %s\r\nMessage-ID: <m%d@else.test>\r\n"
        "Date: Tue, 20 Oct 2026 10:00:00 +0200\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n"
        % (subject, n, body))
send(1, "Meeting notes", "the QUARTERLY figures are attached")
send(2, "Fish & chips <now>", "lunch at noon")
send(3, "Long letter", ("filler words go on and on " * 40) + "the needle stands here " + ("more words after it " * 40))
s.quit()
AUTH = "Basic " + base64.b64encode(b"alice:alicepassword1").decode()
USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]
def call(calls):
    c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
    c.request("POST", "/jmap/api", json.dumps({"using": USING, "methodCalls": calls}).encode(),
              {"Authorization": AUTH, "Content-Type": "application/json"})
    r = c.getresponse(); d = json.loads(r.read()); c.close()
    return d["methodResponses"]
c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
c.request("GET", "/.well-known/jmap", headers={"Authorization": AUTH})
acct = json.loads(c.getresponse().read())["primaryAccounts"]["urn:ietf:params:jmap:mail"]
ids = []
for _ in range(100):
    ids = call([["Email/query", {"accountId": acct}, "q"]])[0][1]["ids"]
    if len(ids) >= 3:
        break
    time.sleep(0.1)
by_subject = {}
for e in call([["Email/get", {"accountId": acct, "ids": ids, "properties": ["subject"]}, "g"]])[0][1]["list"]:
    by_subject[e["subject"]] = e["id"]
meeting, fish, letter = by_subject["Meeting notes"], by_subject["Fish & chips <now>"], by_subject["Long letter"]
def snip(flt, *which):
    r = call([["SearchSnippet/get", {"accountId": acct, "filter": flt, "emailIds": list(which)}, "s"]])[0][1]
    return {x["emailId"]: (x["subject"], x["preview"]) for x in r["list"]}, r["notFound"]
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r want %r" % (got, want)))
got, _ = snip({"body": "quarterly"}, meeting)
check("a body filter marks the preview, as written, and leaves the subject null",
      got[meeting], (None, "the <mark>QUARTERLY</mark> figures are attached"))
got, _ = snip({"subject": "meeting"}, meeting)
check("a subject filter marks the subject and leaves the preview null", got[meeting], ("<mark>Meeting</mark> notes", None))
got, _ = snip({"text": "notes"}, meeting)
check("a text filter marks the subject where it stands there", got[meeting][0], "Meeting <mark>notes</mark>")
got, _ = snip({"text": "chips"}, fish)
check("the subject is escaped as HTML around the mark", got[fish][0], "Fish &amp; <mark>chips</mark> &lt;now&gt;")
got, _ = snip({"body": "needle"}, letter)
pv = got[letter][1] or ""
plain = pv.replace("<mark>", "").replace("</mark>", "")
check("a long preview is cut to 255 bytes, around the mark", (len(plain.encode()) <= 255, "<mark>needle</mark>" in pv,
      plain.startswith("filler") or plain.startswith("and") or plain.startswith("on") or plain.startswith("go") or
      plain.startswith("words")), (True, True, True))
got, _ = snip({"operator": "AND", "conditions": [{"body": "figures"}, {"operator": "NOT", "conditions": [{"body": "attached"}]}]}, meeting)
check("a word under NOT is not marked", got[meeting][1], "the QUARTERLY <mark>figures</mark> are attached")
got, missing = snip({"body": "x"}, "Mnosuchemail")
check("an id that is no Email is in notFound", (got, missing), ({}, ["Mnosuchemail"]))
got, _ = snip({}, meeting)
check("no filter marks nothing", got[meeting], (None, None))
PY
tally < <(python3 "$T/t.py" "$P" "$JM" 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 8 ] || exit 1
