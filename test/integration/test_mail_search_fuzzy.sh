#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: IMAP SEARCH=FUZZY (RFC 6203): FUZZY before a text key forgives its words typos as the search
# runtime does, and RETURN (RELEVANCY) scores what it finds; without FUZZY a search is as exact as it always was.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * SEARCH=FUZZY not announced, or FUZZY refused as a search key
#   * a word one typo (or one transposition) off not found under FUZZY, in a header, the body or the whole text
#   * a short word given a typo, or a different first letter not spending one, so FUZZY finds too much
#   * a search without FUZZY changed: it still looks for the string as written
#   * a word found only folded (an accent away) not found under FUZZY
#   * FUZZY not combining with NOT and OR, or a trigram filter ruling out what only a typo reaches
#   * RELEVANCY not given, or not lower for a typo than for the word as written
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

daemon_isolate mail_search_fuzzy
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1990))
IM=$((SL_PORT_BASE+1991))
PI=$((SL_PORT_BASE+1992))
PS=$((SL_PORT_BASE+1993))
trap daemon_stop EXIT

echo "=== Integration: IMAP SEARCH=FUZZY ==="

daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m --search-builtin -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" -s >/dev/null 2>&1
for p in "$P" "$IM"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -3 "$SOCKETLEY_DLOG")"; done

cat > "$T/t.py" <<'PY'
import imaplib, re, smtplib, sys, time
smtp, im = int(sys.argv[1]), int(sys.argv[2])
s = smtplib.SMTP("127.0.0.1", smtp); s.ehlo("x")
def send(n, subject, body):
    s.sendmail("carol@else.test", ["alice@example.test"],
        "From: Carol <carol@else.test>\r\nTo: alice@example.test\r\nSubject: %s\r\nMessage-ID: <m%d@else.test>\r\n"
        "Date: Tue, 20 Oct 2026 10:00:00 +0200\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n"
        % (subject, n, body))
send(1, "Your receipt for October", "Thanks for shopping with Contoso")
send(2, "Meeting notes", "the quarterly figures are attached")
send(3, "Receipts archive", "older ones are kept here")
send(4, "Cat pictures", "a cat on a car")
send(5, "=?utf-8?q?Gr=C3=BC=C3=9Fe_aus_K=C3=B6ln?=", "bis bald")
s.quit()
M = imaplib.IMAP4("127.0.0.1", im); M.login("alice", "alicepassword1")
for _ in range(100):
    M.select("INBOX")
    if int(M.select("INBOX")[1][0]) >= 5:
        break
    time.sleep(0.1)
# Delivery gives UIDs in the order the messages land, which is not the order they were sent: each UID is named by its
# message's Message-ID, m1 to m5, and results are compared by name.
names = {}
typ, data = M.uid("FETCH", "1:*", "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
for item in data:
    if isinstance(item, tuple):
        u = re.search(rb"UID (\d+)", item[0]).group(1).decode()
        names[u] = re.search(rb"<(m\d+)@", item[1]).group(1).decode()
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r want %r" % (got, want)))
def uids(*crit):
    typ, data = M.uid("SEARCH", *crit)
    return sorted(names.get(u, u) for u in data[0].decode().split()) if typ == "OK" else ["NO"]
def esearch(*crit):
    # imaplib hands back SEARCH's answer only; ESEARCH's stays among the untagged responses.
    M.untagged_responses.pop("ESEARCH", None)
    typ, data = M.uid("SEARCH", "RETURN", "(ALL RELEVANCY)", *crit)
    got = M.untagged_responses.pop("ESEARCH", [b""])[-1].decode() if typ == "OK" else "NO"
    # ALL's UIDs by name, in UID order, so that RELEVANCY's scores stay beside them.
    m = re.search(r"ALL (\S+) RELEVANCY \(([^)]*)\)", got)
    if not m:
        return got
    found = []
    for part in m.group(1).split(","):
        lo, _, hi = part.partition(":")
        found += [str(u) for u in range(int(lo), int(hi or lo) + 1)]
    return " ".join(names.get(u, u) + "=" + sc for u, sc in zip(found, m.group(2).split()))
caps = M.capability()[1][0].decode().split()
check("SEARCH=FUZZY is announced", "SEARCH=FUZZY" in caps, True)
check("without FUZZY a search is as exact as ever", uids("SUBJECT", "reciept"), [])
check("a transposition is forgiven in a header", uids("FUZZY", "SUBJECT", "reciept"), ["m1"])
check("a letter left out is forgiven in the body", uids("FUZZY", "BODY", "quartely"), ["m2"])
check("and in the whole text", uids("FUZZY", "TEXT", "contsoo"), ["m1"])
check("a word of fewer than five letters gets no typo", uids("FUZZY", "SUBJECT", "cap"), [])
check("but is found as written", uids("FUZZY", "SUBJECT", "cat"), ["m4"])
check("a last letter changed is one typo", uids("FUZZY", "SUBJECT", "meetinh"), ["m2"])
check("a first letter changed spends one more", uids("FUZZY", "SUBJECT", "neeting"), [])
check("a word an accent away is found folded", uids("FUZZY", "SUBJECT", "koln"), ["m5"])
check("without FUZZY it is not", uids("SUBJECT", "koln"), [])
check("FUZZY with NOT", uids("FUZZY", "SUBJECT", "reciept", "NOT", "FROM", "nobody"), ["m1"])
check("FUZZY under OR", uids("OR", "FUZZY", "SUBJECT", "reciept", "FUZZY", "SUBJECT", "meetinh"), ["m1", "m2"])
r = esearch("FUZZY", "SUBJECT", "receipt")
check("RELEVANCY 100 for the word as written, 75 for a word one typo from it", " ".join(sorted(r.split())), "m1=100 m3=75")
r = esearch("FUZZY", "SUBJECT", "reciept")
check("and less for a typo", r, "m1=75")
M.logout()
PY
tally < <(python3 "$T/t.py" "$P" "$IM" 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 15 ] || exit 1
