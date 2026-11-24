#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a mail runtime's per-user index switched on with --search-builtin, driven by an IMAP client
# (imaplib) -- without it, a mailbox is searched, sorted and threaded from its messages and no index is made; with
# it, the index fills in, takes the old filters' place (`<user>.fts` gone), and every answer is the same, Unicode
# needles folded alike (ß and ẞ, a decomposed accent, fullwidth letters, the Kelvin sign); the setting outlives the
# daemon; search-reindex makes the index again with the same answers.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a runtime without --search-builtin still making an index, or judging a message by one; the old --search on
#     or off taken
#   * an index that, switched on, does not fill in from the mailbox, or answers a SEARCH, SORT or THREAD otherwise
#   * a fold the index or the per-message path lacks: GRÜSSE not finding Grüße, strasse not Straße, café not its
#     decomposed form, abc not ＡＢＣ
#   * the old per-user filter file kept once the index holds the mailbox
#   * --search-builtin not kept over a daemon restart, or not taken by import
#   * a reindex that loses a message, answers otherwise, or is taken without --search-builtin
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_search_switch
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1960))
IM=$((SL_PORT_BASE+1961))
PI=$((SL_PORT_BASE+1962))
PS=$((SL_PORT_BASE+1963))
trap daemon_stop EXIT

echo "=== Integration: mail without and with --search-builtin, with an IMAP client ==="
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
same "--search takes on or off no more, a search runtime's name only" "$("$BIN" create mail bad -p $((P+10)) --mail-domain example.test --idp auth --storage st/bad --search off -s 2>&1 | grep -c 'takes no on or off') $("$BIN" create mail bad -p $((P+10)) --mail-domain example.test --idp auth --storage st/bad --search -s 2>&1 | grep -c 'requires the name of a search runtime')" "1 1"
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --shards 2 -s \
    >/dev/null 2>&1
ready_tcp 127.0.0.1 "$IM" || bad "port $IM listens" "$(tail -3 "$SOCKETLEY_DLOG")"

cat > "$T/t.py" <<'PY'
import imaplib, json, re, subprocess, sys, time
phase, im, binary, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
def stat(name):
    o = subprocess.run([binary, "stats", "m"], capture_output=True, timeout=30).stdout.decode()
    return sum(int(l.split(":")[1]) for l in o.splitlines() if l.startswith(name + ":"))
def conn():
    M = imaplib.IMAP4("127.0.0.1", im); M.login("alice", "alicepassword1"); M.select("INBOX"); return M
def msg(n, date, head, body):
    return ("From: %s <%s@else.test>\r\nTo: alice@example.test\r\nDate: %s\r\nMessage-ID: <m%d@else.test>\r\n"
            "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n%s\r\n%s\r\n"
            % ("Zed Carol Bob Anna Ute".split()[n - 1], "zcbau"[n - 1], date, n, head, body)).encode()
CORPUS = [
    msg(1, "Mon, 02 Nov 2026 10:00:00 +0000", "Subject: =?utf-8?q?Gr=C3=BC=C3=9Fe_aus_K=C3=B6ln?=\r\n",
        "Wir wohnen in der Straße am Ring."),
    msg(2, "Tue, 03 Nov 2026 10:00:00 +0000", "Subject: Café notes\r\n",
        "Le café au lait, fullwidth ＡＢＣ and the Kelvin K."),
    msg(3, "Wed, 04 Nov 2026 10:00:00 +0000", "Subject: STRASSE UND GRÜSSE\r\n", "ẞ capital sharp s."),
    msg(4, "Thu, 05 Nov 2026 10:00:00 +0000", "Subject: Re: Quarterly report\r\nIn-Reply-To: <m5@else.test>\r\n"
        "References: <m5@else.test>\r\n", "Café on the figures."),
    msg(5, "Sun, 01 Nov 2026 10:00:00 +0000", "Subject: Quarterly report\r\n", "The figures for Q3."),
]
NEEDLES = [["SUBJECT", "GRÜSSE"], ["BODY", "strasse"], ["TEXT", "STRASSE"], ["BODY", "SS CAPITAL"],
           ["BODY", "café"], ["BODY", "abc"], ["BODY", "kelvin k"], ["SUBJECT", "café"], ["BODY", "figures"],
           ["NOT", "BODY", "figures"], ["OR", "SUBJECT", "report", "BODY", "ring"]]
ORDERS = [("SORT", ["(SUBJECT)", "UTF-8", "ALL"]), ("SORT", ["(REVERSE DATE)", "UTF-8", "ALL"]),
          ("SORT", ["(FROM)", "UTF-8", "BODY", "figures"]), ("SORT", ["(REVERSE ARRIVAL SUBJECT)", "UTF-8", "ALL"]),
          ("THREAD", ["REFERENCES", "UTF-8", "ALL"]), ("THREAD", ["ORDEREDSUBJECT", "UTF-8", "ALL"])]
def search(M, q):
    args, lit = [], None
    for w in q:
        if any(ord(ch) > 127 for ch in w):
            lit = w.encode()
        else:
            args.append('"%s"' % w if " " in w else w)
    if lit is not None:
        M.literal = lit
        typ, data = M.uid("SEARCH", "CHARSET", "UTF-8", *args)
    else:
        typ, data = M.uid("SEARCH", *args)
    return typ + " " + " ".join(sorted(b" ".join(d for d in data if d).decode().split(), key=int))
def order(M, verb, args):
    typ, data = M.uid(verb, *args)
    return typ + " " + b" ".join(d for d in data if d).decode()
def battery():
    M = conn()
    b = {"search": [search(M, q) for q in NEEDLES], "order": [order(M, v, a) for v, a in ORDERS]}
    M.logout()
    return b
if phase == "fill":
    M = conn()
    for m in CORPUS:
        M.append("INBOX", None, None, m)
    M.logout()
    json.dump(battery(), open(out, "w"))
    a = json.load(open(out))
    want = {"SUBJECT GRÜSSE": "1 3", "BODY strasse": "1", "BODY SS CAPITAL": "3", "BODY café": "2 4", "BODY abc": "2",
            "BODY kelvin k": "2"}
    for q, ans in zip(NEEDLES, a["search"]):
        k = " ".join(q)
        if k in want:
            print("ok off: %s finds %s" % (k, want[k]) if ans == "OK " + want[k] else "bad off %s: %s" % (k, ans))
    print("ok off: no message judged by an index" if stat("imap_search_judged") == 0 else
          "bad off: %d messages judged by an index" % stat("imap_search_judged"))
    sys.exit(0)
a = json.load(open(out))
if phase == "on":
    for _ in range(300):
        if stat("imap_search_indexed") >= len(CORPUS):
            break
        time.sleep(0.1)
    n = stat("imap_search_indexed")
    print("ok on: the mailbox made before the index was filled in" if n >= len(CORPUS) else "bad on: %d indexed" % n)
# Each connection may land on either shard; each asks until its shard reads the index.
diff = ""
for _ in range(12):
    b = battery()
    # With the index on, asked until a shard has judged by it, as each connection may land on either.
    if b == a and (phase != "on" or stat("imap_search_judged") > 0):
        diff = ""
        break
    diff = "; ".join("%s: off %s, now %s" % (q, x, y) for q, x, y in zip(NEEDLES + ORDERS, a["search"] + a["order"],
                                                                          b["search"] + b["order"]) if x != y)
    time.sleep(0.5)
print("ok %s: every SEARCH, SORT and THREAD answers as with the index off" % phase if not diff else
      "bad %s same answers: %s" % (phase, diff))
if phase == "on":
    print("ok on: messages judged on what the index kept" if stat("imap_search_judged") > 0 else
          "bad on: no message judged by the index")
PY

tally < <(python3 "$T/t.py" fill "$IM" "$BIN" "$T/a.json")
same "off: no index is made" "$(find "$T" -name 'alice.search*' | wc -l)" "0"
# The filters a search made are written at the store's next tick.
for _ in $(seq 1 50); do [ -n "$(find "$T" -name 'alice.fts')" ] && break; sleep 0.2; done
same "off: the old filters are kept" "$(find "$T" -name 'alice.fts' | wc -l | awk '$1 > 0 {print "yes"}')" "yes"
same "a reindex is refused without --search-builtin" "$("$BIN" search-reindex m >/dev/null 2>&1; echo $?)" "1"
daemon_restart
ready_tcp 127.0.0.1 "$IM" || bad "port $IM listens after a restart" "$(tail -3 "$SOCKETLEY_DLOG")"
tally < <(python3 "$T/t.py" restart "$IM" "$BIN" "$T/a.json")
same "no index is kept over a daemon restart" "$("$BIN" show m 2>/dev/null | grep -c '"search_builtin"') $(find "$T" -name 'alice.search*' | wc -l)" "0 0"

# A mail runtime's own settings are changed by import, and read when it starts.
"$BIN" show m | python3 -c 'import json,sys; d=json.load(sys.stdin); d["search_builtin"]=True; print(json.dumps(d))' > "$T/m.json"
"$BIN" import m < "$T/m.json" >/dev/null 2>&1 || bad "import with search_builtin" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" stop m >/dev/null 2>&1; "$BIN" start m >/dev/null 2>&1
ready_tcp 127.0.0.1 "$IM" || bad "port $IM listens again" "$(tail -3 "$SOCKETLEY_DLOG")"
tally < <(python3 "$T/t.py" on "$IM" "$BIN" "$T/a.json")
same "on: an index per user" "$(find "$T" -name 'alice.search*' -type d | wc -l | awk '$1 > 0 {print "yes"}')" "yes"
for _ in $(seq 1 50); do [ "$(find "$T" -name 'alice.fts' | wc -l)" = 0 ] && break; sleep 0.2; done
same "on: the old filters are gone once the index holds the mailbox" "$(find "$T" -name 'alice.fts' | wc -l)" "0"

daemon_restart
ready_tcp 127.0.0.1 "$IM" || bad "port $IM listens after a daemon restart" "$(tail -3 "$SOCKETLEY_DLOG")"
same "--search-builtin is kept over a daemon restart" "$("$BIN" show m 2>/dev/null | grep -c '"search_builtin": *true')" "1"
tally < <(python3 "$T/t.py" restart "$IM" "$BIN" "$T/a.json")

same "search-reindex names the mailboxes it makes again" "$("$BIN" search-reindex m 2>&1 | grep -c 'to index again')" "1"
tally < <(python3 "$T/t.py" on "$IM" "$BIN" "$T/a.json")

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 24 ] || exit 1
