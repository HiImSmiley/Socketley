#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: JMAP Email/queryChanges over the index generation, and IMAP THREADID (RFC 8474) as a FETCH item
# and a SEARCH key.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * Email/query saying it cannot calculate changes, or queryChanges not naming the new message at its place
#   * a state it never gave answered with changes rather than cannotCalculateChanges
#   * a reply not in its thread's THREADID, or a message of another thread in it
#   * SEARCH THREADID not finding the thread's messages
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
. "$HERE/lib_search.sh"

daemon_isolate mail_jmap_querychanges
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1960)); JM=$((SL_PORT_BASE+1961)); PI=$((SL_PORT_BASE+1962)); PS=$((SL_PORT_BASE+1963)); IM=$((SL_PORT_BASE+1964))
trap daemon_stop EXIT

echo "=== Integration: Email/queryChanges and THREADID ==="
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done; done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m --search-builtin -p "$P" --mail-domain example.test --idp auth --storage st/mail --jmap "$JM" --imap "$IM" -s >/dev/null 2>&1
for p in "$P" "$JM" "$IM"; do ready_tcp 127.0.0.1 "$p" || bad "port $p" "not listening"; done
cat > "$T/q.py" <<'PY'
import base64, http.client, json, smtplib, sys, time, imaplib
smtp, jm, im = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
def send(n, subject, extra=""):
    s = smtplib.SMTP("127.0.0.1", smtp); s.ehlo("x")
    s.sendmail("carol@else.test", ["alice@example.test"],
        "From: Carol <carol@else.test>\r\nTo: alice@example.test\r\nSubject: %s\r\nMessage-ID: <m%d@else.test>\r\n%s"
        "Date: Tue, 20 Oct 2026 10:0%d:00 +0200\r\n\r\nbody %d\r\n" % (subject, n, extra, n, n)); s.quit()
AUTH = "Basic " + base64.b64encode(b"alice:alicepassword1").decode()
USING = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]
def call(calls):
    c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
    c.request("POST", "/jmap/api", json.dumps({"using": USING, "methodCalls": calls}).encode(), {"Authorization": AUTH, "Content-Type": "application/json"})
    d = json.loads(c.getresponse().read()); c.close(); return d["methodResponses"]
c = http.client.HTTPConnection("127.0.0.1", jm, timeout=20)
c.request("GET", "/.well-known/jmap", headers={"Authorization": AUTH})
acct = json.loads(c.getresponse().read())["primaryAccounts"]["urn:ietf:params:jmap:mail"]
# One after the other is in: two deliveries at once take their UIDs in the order they end, and the numbers below are
# the order they were sent in.
send(1, "alpha")
for _ in range(100):
    if len(call([["Email/query", {"accountId": acct}, "q"]])[0][1]["ids"]) >= 1: break
    time.sleep(0.1)
send(2, "beta")
for _ in range(100):
    r = call([["Email/query", {"accountId": acct, "sort": [{"property": "receivedAt", "isAscending": True}]}, "q"]])[0][1]
    if len(r["ids"]) >= 2: break
    time.sleep(0.1)
print("query", len(r["ids"]), "canCalc", r["canCalculateChanges"])
state, before = r["queryState"], r["ids"]
send(3, "Re: alpha", "In-Reply-To: <m1@else.test>\r\nReferences: <m1@else.test>\r\n")
for _ in range(100):
    if len(call([["Email/query", {"accountId": acct}, "q"]])[0][1]["ids"]) >= 3: break
    time.sleep(0.1)
ch = call([["Email/queryChanges", {"accountId": acct, "sort": [{"property": "receivedAt", "isAscending": True}], "sinceQueryState": state, "calculateTotal": True}, "c"]])[0]
print("queryChanges", ch[0], {k: ch[1].get(k) for k in ("removed", "total")}, [a["index"] for a in ch[1].get("added", [])])
print("unknown state", call([["Email/queryChanges", {"accountId": acct, "sinceQueryState": "nope"}, "c"]])[0][1])
m = imaplib.IMAP4("127.0.0.1", im); m.login("alice", "alicepassword1"); m.select("INBOX")
typ, data = m.fetch("1:3", "(UID THREADID)")
ids = [d.decode().split("THREADID (")[1].split(")")[0] for d in data]
print("threads", ids[0] == ids[2], ids[0] == ids[1])
tid = data[0].decode().split("THREADID (")[1].split(")")[0]
print("search", m.search(None, "THREADID", tid))
m.logout()
PY
out=$(python3 "$T/q.py" "$P" "$JM" "$IM")
line() { echo "$out" | grep "^$1" | head -1; }
same "Email/query can calculate changes" "$(line query)" "query 2 canCalc True"
same "queryChanges names the new message at its place" "$(line queryChanges)" "queryChanges Email/queryChanges {'removed': [], 'total': 3} [2]"
same "a state it never gave cannot be calculated" "$(line 'unknown state')" "unknown state {'type': 'cannotCalculateChanges'}"
same "a reply shares its thread's THREADID, another thread not" "$(line threads)" "threads True False"
same "SEARCH THREADID finds the thread" "$(line search)" "search ('OK', [b'1 3'])"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || exit 1
