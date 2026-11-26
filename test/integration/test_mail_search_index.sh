#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the per-user search index of mail.  The same mailbox is searched twice, IMAP SEARCH and JMAP
# Email/query alike: first with the index kept off (a test aid), every message read from the bucket as before; then,
# the daemon started again with it on, once the writing shard has filled the index in from the mailbox as it stood,
# every message judged on what the index kept.  Each answer must be the same, RELEVANCY's scores among them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a mailbox made before the index not filled in, or messages judged from the bucket still (no message judged)
#   * answers read wrongly by the test itself: ESEARCH, which imaplib keeps apart, taken for no answer
#   * a substring the trigram postings miss: a header's encoded word, a quoted-printable or base64 body as written and
#     as decoded, a string across the header's end, case folded, a needle of fewer than three bytes
#   * an attachment's text found, or a non-text part's
#   * FUZZY candidates narrower than what fuzzy_score finds, or scores that differ from the per-message path
#   * an answer the index gives without the kept text (runs of a field, FUZZY BODY's words, a NOT's complement) that
#     differs from the text: a header's runs in another's field, a run cut at a byte that is no separator
#   * a JMAP header condition across a fold missed, text/body/subject/from conditions answered otherwise
#   * a message expunged or added after the index was filled answered from what it was
#   * the shard that does not write the index never reading it, or reading it before its writer's newest segment
#   * a folded Subject searched as written, its CRLF between two words: SUBJECT, HEADER and TEXT miss it (Dovecot
#     finds it), with the index off and from the index's kept fields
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

daemon_isolate mail_search_index
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1980))
IM=$((SL_PORT_BASE+1981))
PI=$((SL_PORT_BASE+1982))
PS=$((SL_PORT_BASE+1983))
JM=$((SL_PORT_BASE+1984))
trap daemon_stop EXIT

echo "=== Integration: mail's per-user search index ==="

export SOCKETLEY_MAIL_SEARCH_INDEX=0
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m --search-builtin -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --jmap "$JM" \
    --shards 2 -s >/dev/null 2>&1
for p in "$P" "$IM" "$JM"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -3 "$SOCKETLEY_DLOG")"; done

cat > "$T/t.py" <<'PY'
import base64, http.client, imaplib, json, re, subprocess, sys, time
phase, im, jm, binary, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
def stat(name):
    o = subprocess.run([binary, "stats", "m"], capture_output=True, timeout=30).stdout.decode()
    return sum(int(l.split(":")[1]) for l in o.splitlines() if l.startswith(name + ":"))
def conn():
    M = imaplib.IMAP4("127.0.0.1", im); M.login("alice", "alicepassword1"); return M
CRLF = "\r\n"
def msg(n, head, body):
    return ("From: Carol <carol@else.test>\r\nMessage-ID: <m%d@else.test>\r\n" % n + head + CRLF + body).encode("latin-1")
CORPUS = [
    msg(1, "To: alice@example.test\r\nSubject: Quarterly report\r\nContent-Type: text/plain; charset=utf-8\r\n",
        "The figures for Q3 are attached below.\r\n"),
    msg(2, "To: alice@example.test\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe_aus_K=C3=B6ln?=\r\n"
           "Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n",
        "Caf=E9 au lait, bitte\r\n"),
    msg(3, "To: alice@example.test\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=XX\r\n",
        "--XX\r\nContent-Type: text/plain\r\n\r\nplease see the invoice\r\n"
        "--XX\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=a.csv\r\n\r\nsecretcolumn,1\r\n"
        "--XX\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi1wZGZtYWdpYw==\r\n"
        "--XX--\r\n"),
    msg(4, "To: a@x.test,\r\n\tbob@example.test\r\nSubject: Project\r\n Phoenix kickoff\r\n", "agenda follows\r\n"),
    msg(5, "To: alice@example.test\r\nSubject: map\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n",
        base64.b64encode(b"hidden treasure map").decode() + "\r\n"),
    msg(6, "To: alice@example.test\r\nSubject: alt\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=YY\r\n",
        "--YY\r\nContent-Type: text/plain\r\n\r\nBold statement\r\n--YY\r\nContent-Type: text/html\r\n\r\n"
        "<b>Bold</b> statement\r\n--YY--\r\n"),
    msg(7, "To: alice@example.test\r\nSubject: seam test\r\n", "Seamword starts the body\r\n"),
]
QUERIES = [
    ["BODY", "figures"], ["BODY", "FIGURES"], ["TEXT", "quarterly"], ["SUBJECT", "report"],
    ["CHARSET", "UTF-8", "SUBJECT", "Grüße"], ["CHARSET", "UTF-8", "BODY", "Café"], ["BODY", "Caf=E9"],
    ["BODY", "secretcolumn"], ["BODY", "pdfmagic"], ["BODY", "invoice"], ["TO", "bob@example.test"],
    ["SUBJECT", "Project Phoenix"], ["SUBJECT", "Phoenix"], ["BODY", "treasure"], ["BODY", "aGlkZGVu"],
    ["TEXT", "<b>Bold"], ["TEXT", "Bold"], ["BODY", "Q3"], ["BODY", "zzzz-nowhere"], ["OR", "BODY", "figures", "SUBJECT", "map"],
    ["NOT", "BODY", "statement"], ["FROM", "carol"], ["HEADER", "Message-ID", "m5@"], ["TEXT", "seam test"],
    ["FUZZY", "BODY", "figurs"], ["FUZZY", "SUBJECT", "quartrly"], ["FUZZY", "TEXT", "tresure"],
    ["FUZZY", "BODY", "cafe"], ["FUZZY", "TEXT", "phoenix kickof"], ["FUZZY", "HEADER", "Subject", "invoise"],
    ["FUZZY", "BODY", "secretcolum"], ["NOT", "FUZZY", "BODY", "statment"],
    # Answered by the runs of a kept field alone: a header's own field, case folded, one or two bytes, a complement.
    ["TEXT", "subject"], ["SUBJECT", "gr"], ["SUBJECT", "carol"], ["FROM", "ELSE"], ["TO", "bob"],
    ["HEADER", "SUBJECT", "phoenix"], ["HEADER", "X-None", "a"], ["CC", "carol"], ["NOT", "TEXT", "carol"],
    ["OR", "NOT", "SUBJECT", "map", "BODY", "lait"], ["TEXT", "Seamword"], ["BODY", "e"], ["TEXT", "m5"],
    ["OR", "BODY", "zzzz", "NOT", "SUBJECT", "e"],
    # FUZZY BODY from the index's words, its relevancy through OR and AND.
    ["FUZZY", "BODY", "figures attachd"], ["FUZZY", "BODY", "statment"], ["FUZZY", "BODY", "bitte"], ["FUZZY", "BODY", "vigures"], ["FUZZY", "BODY", "xtatement"],
    ["OR", "FUZZY", "BODY", "tresure", "SEEN"], ["OR", "FUZZY", "BODY", "tresure", "FUZZY", "BODY", "invoic"],
]
def ask(M, q):
    args = []
    lit = None
    for w in q:
        if any(ord(ch) > 127 for ch in w):
            lit = w.encode()
        else:
            args.append('"%s"' % w if (" " in w or "<" in w or w == "") else w)
    if lit is not None:
        M.literal = lit
    typ, data = M.uid("SEARCH", "RETURN", "(ALL RELEVANCY)" if q[0] in ("FUZZY", "NOT", "OR") else "(ALL)", *args)
    # RETURN is answered with ESEARCH, which imaplib keeps apart from SEARCH; its tag differs from search to search.
    _, es = M.response("ESEARCH")
    return typ + " " + re.sub(r'^\(TAG "[^"]*"\)\s*', "", b" ".join(d for d in (es or []) if d).decode())
def seam(M):
    # A needle that stands across the end of the header and the start of the body, given as a literal.
    M.literal = b"test\r\n\r\nSeamword"
    typ, data = M.uid("SEARCH", "TEXT")
    return typ + " " + b" ".join(d for d in data if d).decode()
AUTH = "Basic " + base64.b64encode(b"alice:alicepassword1").decode()
USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]
def call(calls):
    c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
    c.request("POST", "/jmap/api", json.dumps({"using": USING, "methodCalls": calls}).encode(),
              {"Authorization": AUTH, "Content-Type": "application/json"})
    r = c.getresponse(); d = json.loads(r.read()); c.close()
    return d["methodResponses"]
JFILTERS = [{"text": "treasure"}, {"body": "invoice"}, {"subject": "report"}, {"from": "carol"},
            {"subject": "Project Phoenix"}, {"to": "x.test, bob"}, {"header": ["Subject", "Phoenix"]},
            {"text": "secretcolumn"}, {"body": "Café"}, {"subject": "Grüße"},
            {"operator": "OR", "conditions": [{"body": "figures"}, {"text": "Seamword"}]},
            {"operator": "NOT", "conditions": [{"text": "statement"}]}]
def jmap_all(acct):
    out = []
    for f in JFILTERS:
        r = call([["Email/query", {"accountId": acct, "filter": f, "sort": [{"property": "subject"}]}, "q"]])[0]
        out.append(r[1].get("ids") if r[0] == "Email/query" else r)
    return out
def folded(M, how):
    # Message 4's Subject is folded between "Project" and "Phoenix": SUBJECT, HEADER and TEXT read it unfolded
    # (RFC 5322 2.2.3), as Dovecot does.
    M.select("Other")
    got = [ask(M, q) for q in (["SUBJECT", "Project Phoenix"], ["HEADER", "Subject", "Project Phoenix kickoff"],
                               ["TEXT", "Project Phoenix"])]
    M.select("INBOX")
    ok = all(re.sub(r"^OK (UID)?", "", g).strip() for g in got)
    print(("ok a folded Subject is searched unfolded, %s" % how) if ok else
          ("bad folded Subject, %s: %s" % (how, got)))
def battery(M, acct):
    return {"imap": [ask(M, q) for q in QUERIES] + [seam(M)], "jmap": jmap_all(acct)}
c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
c.request("GET", "/.well-known/jmap", headers={"Authorization": AUTH})
acct = json.loads(c.getresponse().read())["primaryAccounts"]["urn:ietf:params:jmap:mail"]
if phase == "a":
    M = conn()
    M.create("Other")
    for i, m in enumerate(CORPUS):
        M.append("INBOX" if i % 2 == 0 else "Other", None, None, m)
    M.select("INBOX")
    a = {"INBOX": battery(M, acct)}
    M.select("Other")
    a["Other"] = battery(M, acct)
    json.dump(a, open(out, "w"))
    folded(M, "the index off")
    found = sum(1 for f in a.values() for x in f["imap"] if re.sub(r"^OK (UID)?", "", x).strip())
    print("ok IMAP answers hold messages (%d of %d)" % (found, sum(len(f["imap"]) for f in a.values()))
          if found * 3 > sum(len(f["imap"]) for f in a.values()) else
          "bad IMAP answers: only %d hold a message" % found)
    print("ok the mailbox was searched with the index off: %d answers, %d messages judged by an index"
          % (len(a["INBOX"]["imap"]) * 2, stat("imap_search_judged"))
          if stat("imap_search_judged") == 0 else
          "bad index off: messages were judged by an index (%d)" % stat("imap_search_judged"))
    sys.exit(0)
a = json.load(open(out))
# The writing shard fills the index in from the mailbox made before it.
for _ in range(300):
    if stat("imap_search_indexed") >= len(CORPUS):
        break
    time.sleep(0.1)
n = stat("imap_search_indexed")
print("ok the mailbox made before the index was filled in (%d messages)" % n if n >= len(CORPUS) else
      "bad filled in: %d of %d messages indexed" % (n, len(CORPUS)))
# Every connection lands on a shard of its own choosing; each asks until its shard reads the index, then once more.
same = True
diff = ""
for k in range(4):
    M = conn()
    for folder in ("INBOX", "Other"):
        M.select(folder)
        for _ in range(3):
            b = battery(M, acct)
            if b != a[folder]:
                same = False
                for x, y, q in zip(a[folder]["imap"], b["imap"], QUERIES + [["seam"]]):
                    if x != y and str(q) not in diff:
                        diff += "%s %s: %s, index %s; " % (folder, q, x, y)
                for x, y, f in zip(a[folder]["jmap"], b["jmap"], JFILTERS):
                    if x != y and str(f) not in diff:
                        diff += "%s %s: %s, index %s; " % (folder, f, x, y)
            time.sleep(0.4)
    M.logout()
M = conn()
folded(M, "from the index")
M.logout()
judged = stat("imap_search_judged")
print("ok every IMAP and JMAP answer is the same from the index as from the messages read" if same else
      "bad same answers: " + diff)
print("ok messages were judged on what the index kept (%d)" % judged if judged > 0 else
      "bad judged: no message was judged by the index")
# A message expunged and one added after the index was filled are answered as they are now.
M = conn()
M.select("INBOX")
typ, d = M.uid("SEARCH", "BODY", "figures")
M.uid("STORE", d[0].decode(), "+FLAGS", "(\\Deleted)")
M.expunge()
M.append("INBOX", None, None, msg(8, "To: alice@example.test\r\nSubject: late\r\n", "figures arrive late\r\n"))
time.sleep(0.5)
want = None
for _ in range(100):
    typ, d = M.uid("SEARCH", "BODY", "figures")
    got = d[0].decode().split()
    if len(got) == 1:
        want = got
        break
    time.sleep(0.1)
print("ok an expunged message is gone from the answer and a new one in it" if want else
      "bad after changes: BODY figures gave %s" % got)
for _ in range(100):
    if stat("imap_search_indexed") >= len(CORPUS) + 1:
        break
    time.sleep(0.1)
typ, d = M.uid("SEARCH", "BODY", "figures")
print("ok the new message is indexed and found from the index (%s)" % d[0].decode()
      if stat("imap_search_indexed") >= len(CORPUS) + 1 and len(d[0].split()) == 1 else
      "bad indexed after: %d messages indexed, BODY figures %s" % (stat("imap_search_indexed"), d))
PY

tally < <(python3 "$T/t.py" a "$IM" "$JM" "$BIN" "$T/a.json" 2>&1)

# The daemon again, the index on; the runtimes come back as they were.
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
daemon_sweep "$SOCKETLEY_SOCKET"
unset SOCKETLEY_MAIL_SEARCH_INDEX
daemon_start "$BIN"
for p in "$PS/" "$PI/jwks"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
for p in "$IM" "$JM"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens again" "$(tail -3 "$SOCKETLEY_DLOG")"; done

tally < <(python3 "$T/t.py" b "$IM" "$JM" "$BIN" "$T/a.json" 2>&1)

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
