#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: an index following a mail runtime's messages (`--search s` on a mail runtime of two shards,
# source=mail://m in the search runtime's --schema): the users' messages copied as an application shows them, a
# user's token finding its own mailbox and the folders shared with it and nothing else, a shared folder renamed found
# under its new name and not its old, IMAP SEARCH answering as without an index, a way of searching that holds no
# token finding nothing, and a search runtime the mail runtime does not name given nothing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a message not copied, or its subject, sender, folders or text missing from its document
#   * one user's message found by another, or a shared folder's not found by the one it is shared with
#   * a renamed folder's messages kept under its old token: found by the old name, or lost to the sharee
#   * IMAP SEARCH missing a message with --search naming a search runtime
#   * a multi-search with an idp token finding messages unchecked
#   * a search runtime --search does not name given the messages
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

daemon_isolate search_mail_source
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE+1985)); PS=$((SL_PORT_BASE+1986)); PM=$((SL_PORT_BASE+1987)); IM=$((SL_PORT_BASE+1988))
P=$((SL_PORT_BASE+1989)); P2=$((SL_PORT_BASE+1990))
trap daemon_stop EXIT

echo "=== Integration: an index following a mail runtime's messages ==="
daemon_start "$BIN"
printf 'wiki wikisecret http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 \
    || bad "create idp" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" idp-user auth add bob --password bobpassword12 --email bob@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$PM" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --shards 2 --search s -s \
    >/dev/null 2>&1 || bad "create mail" "$(tail -3 "$SOCKETLEY_DLOG")"
ready_tcp 127.0.0.1 "$IM" || bad "port $IM listens" "$(tail -3 "$SOCKETLEY_DLOG")"

cat > "$T/imap.py" <<'PY'
import imaplib, sys
im, step = int(sys.argv[1]), sys.argv[2]
def conn(u, p):
    M = imaplib.IMAP4("127.0.0.1", im); M.login(u, p); return M
def msg(subject, body):
    return ("From: Carol <carol@else.test>\r\nTo: x@example.test\r\nDate: Mon, 02 Nov 2026 10:00:00 +0000\r\n"
            "Subject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n" % (subject, body)).encode()
if step == "fill":
    a = conn("alice", "alicepassword1")
    a.append("INBOX", None, None, msg("Quarterly figures", "The figures for Q3 are in."))
    a.create("Team")
    a.append("Team", None, None, msg("Offsite plan", "The plan for the offsite in May."))
    print("ok SETACL Team bob lr" if a._simple_command("SETACL", "Team", "bob", "lr")[0] == "OK" else "bad SETACL: refused")
    b = conn("bob", "bobpassword12")
    b.append("INBOX", None, None, msg("Private note", "Only for bob: the plan is secret."))
elif step == "rename":
    a = conn("alice", "alicepassword1")
    print("ok RENAME Team Crew" if a.rename("Team", "Crew")[0] == "OK" else "bad RENAME: refused")
elif step == "search":
    a = conn("alice", "alicepassword1"); a.select("INBOX")
    typ, data = a.uid("SEARCH", "BODY", "igure")
    print("ok IMAP SEARCH finds a substring as without an index" if typ == "OK" and data[0].split() else "bad IMAP SEARCH: %r" % data)
PY
tally < <(python3 "$T/imap.py" "$IM" fill)

search_keys "$T/keys"
printf 'mails shared search=subject,body,from filter=folders,user source=mail://m\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create search other -p "$P2" --keys "$T/keys" --dir "$T/o" --schema "$T/schema" --idp auth --idp-audience wiki -s >/dev/null 2>&1 \
    || bad "create the other search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"; wait_health "$P2"

cat > "$T/q.py" <<'PY'
import base64, json, sys, urllib.error, urllib.parse, urllib.request
I, S, q, filt = "http://127.0.0.1:%s" % sys.argv[1], "http://127.0.0.1:%s" % sys.argv[2], sys.argv[3], sys.argv[4]
multi = len(sys.argv) > 5
CB = "http://127.0.0.1:9/cb"
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NR)
def req(url, m, data=None, headers=None):
    try:
        with op.open(urllib.request.Request(url, data=data, method=m, headers=headers or {})) as r: return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e: return e.code, e.read().decode(), e.headers
def token(user, pw):
    form = dict(client_id="wiki", redirect_uri=CB, response_type="code", scope="openid profile", state="x", username=user, password=pw)
    st, body, h = req(I + "/authorize", "POST", urllib.parse.urlencode(form).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query)).get("code")
    st, body, _ = req(I + "/token", "POST", urllib.parse.urlencode(dict(grant_type="authorization_code", code=code, redirect_uri=CB)).encode(),
                      {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + base64.b64encode(b"wiki:wikisecret").decode()})
    return json.loads(body)["access_token"]
out = []
for u, p in (("alice", "alicepassword1"), ("bob", "bobpassword12")):
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + token(u, p)}
    body = {"q": q, "limit": 50}
    if filt:
        body["filter"] = filt
    if multi:
        st, text, _ = req(S + "/multi-search", "POST", json.dumps({"queries": [dict(body, indexUid="mails")]}).encode(), h)
        d = json.loads(text)["results"][0] if st == 200 else {}
    else:
        st, text, _ = req(S + "/indexes/mails/search", "POST", json.dumps(body).encode(), h)
        d = json.loads(text) if st == 200 else {}
    out.append(str(sorted(x["subject"] for x in d["hits"])) if "hits" in d else "%s %s" % (st, text[:120]))
print(" | ".join(out))
PY
seen() { python3 "$T/q.py" "$PI" "$P" "$@"; }

same "the users' messages are copied" "$(wait_docs "$P" mails 3 600)" "3"
same "each as an application shows it" \
    "$(api "$P" POST /indexes/mails/search --data '{"q":"offsite"}' | jq_py 'h=d["hits"][0]; print(h["user"], h["folders"], h["subject"], h["from"], "offsite in May" in h["body"])')" \
    "alice ['Team'] Offsite plan Carol <carol@else.test> True"
same "a user finds its own mailbox and the folders shared with it, nothing of another's" \
    "$(seen "" "")" "['Offsite plan', 'Quarterly figures'] | ['Offsite plan', 'Private note']"
same "a word in another's mailbox finds nothing" "$(seen figures "")" "['Quarterly figures'] | []"

tally < <(python3 "$T/imap.py" "$IM" rename)
got=""; for _ in $(seq 1 150); do got=$(api "$P" POST /indexes/mails/search --data '{"q":"offsite"}' | jq_py 'print(d["hits"][0]["folders"] if d["hits"] else "")'); [ "$got" = "['Crew']" ] && break; sleep 0.1; done
same "a renamed folder's messages go again under its new name" "$got" "['Crew']"
# The tokens an account was given are kept 5 seconds: past them it is given the folder's new one.
sleep 6
same "the sharee finds them by the new name and not by the old" \
    "$(seen offsite "folders = Crew") / $(seen offsite "folders = Team")" "['Offsite plan'] | ['Offsite plan'] / [] | []"

tally < <(python3 "$T/imap.py" "$IM" search)
same "a multi-search, which holds no mailbox token, finds none of the messages with an idp token" "$(seen "" "" multi)" "[] | []"
same "a search runtime the mail runtime does not name is given nothing" \
    "$(api "$P2" GET /indexes/mails/stats | jq_py 'print(d.get("numberOfDocuments"))')" "0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
