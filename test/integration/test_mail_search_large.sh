#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a message past the index's 64 MiB is indexed too (B10), after the small ones, and searched by an
# IMAP client (imaplib): a word deep inside it, a needle of two words across a separator, a word only a small message
# holds -- the same answers as with the index off.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a large message never indexed (the writer stalled behind it), or the small ones held back by it
#   * a word near its end missed, as if the text were cut where the stored document is
#   * a needle with a separator answered from the stub instead of the message
#   * an answer that differs from the per-message path's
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

daemon_isolate mail_search_large
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1975)); IM=$((SL_PORT_BASE+1976)); PI=$((SL_PORT_BASE+1977)); PS=$((SL_PORT_BASE+1978))
P2=$((SL_PORT_BASE+1979)); IM2=$((SL_PORT_BASE+1980))
trap daemon_stop EXIT

echo "=== Integration: a message past 64 MiB in the mail index ==="
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --max-size 100M -s >/dev/null 2>&1
"$BIN" create mail off -p "$P2" --mail-domain example.test --idp auth --storage st/off --imap "$IM2" --max-size 100M \
    --search off -s >/dev/null 2>&1
for p in "$IM" "$IM2"; do ready_tcp 127.0.0.1 "$p" || bad "port $p listens" "$(tail -3 "$SOCKETLEY_DLOG")"; done

cat > "$T/big.py" <<'PY'
import imaplib, random, subprocess, sys, time
on, off, binary = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def stat(rt, name):
    o = subprocess.run([binary, "stats", rt], capture_output=True, timeout=30).stdout.decode()
    return sum(int(l.split(":")[1]) for l in o.splitlines() if l.startswith(name + ":"))
random.seed(5)
vocab = ["lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing", "elit", "sed", "do", "eiusmod"]
lines = []
size = 0
while size < 70 * 1024 * 1024:
    line = " ".join(random.choice(vocab) for _ in range(14)) + "\r\n"
    lines.append(line)
    size += len(line)
lines.insert(len(lines) * 9 // 10, "the deepword zebrafinch sits here, quartz-lantern beside it\r\n")
big = ("From: Big <big@else.test>\r\nTo: alice@example.test\r\nSubject: a large one\r\nMessage-ID: <big@else.test>\r\n"
       "Content-Type: text/plain\r\n\r\n" + "".join(lines)).encode()
def small(n, body):
    return ("From: S <s@else.test>\r\nTo: alice@example.test\r\nSubject: small %d\r\nMessage-ID: <s%d@else.test>\r\n\r\n%s\r\n"
            % (n, n, body)).encode()
msgs = [small(1, "nothing here"), big, small(2, "only the small one holds smallword"), small(3, "zebrafinch too")]
NEEDLES = [["BODY", "zebrafinch"], ["BODY", "smallword"], ["BODY", "quartz-lantern"], ["BODY", "zebrafinch sits"],
           ["TEXT", "deepword"], ["BODY", "nowhere-at-all"]]
answers = {}
for port in (on, off):
    M = imaplib.IMAP4("127.0.0.1", port); M.login("alice", "alicepassword1")
    for m in msgs:
        M.append("INBOX", None, None, m)
    M.logout()
for _ in range(600):
    if stat("m", "imap_search_indexed") >= len(msgs):
        break
    time.sleep(0.2)
n = stat("m", "imap_search_indexed")
print("ok every message is indexed, the large one too" if n >= len(msgs) else "bad indexed: %d of %d" % (n, len(msgs)))
for port in (on, off):
    M = imaplib.IMAP4("127.0.0.1", port); M.login("alice", "alicepassword1"); M.select("INBOX")
    answers[port] = []
    for q in NEEDLES:
        typ, data = M.uid("SEARCH", *[('"%s"' % w if " " in w else w) for w in q])
        answers[port].append(" ".join(b" ".join(d for d in data if d).decode().split()))
    M.logout()
want = ["2 4", "3", "2", "2", "2", ""]
print("ok the index finds a word deep in it, a needle across a separator, the small ones' words"
      if answers[on] == want else "bad index answers: %s, want %s" % (answers[on], want))
print("ok and answers as reading every message does" if answers[on] == answers[off] else
      "bad on/off: on %s, off %s" % (answers[on], answers[off]))
print("ok messages were judged by the index" if stat("m", "imap_search_judged") > 0 else "bad judged: none by the index")
PY
tally < <(python3 "$T/big.py" "$IM" "$IM2" "$BIN" 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
