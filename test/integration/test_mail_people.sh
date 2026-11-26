#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the webmail's recipients offered from the idp's people search as they are typed (GET
# /~mail/people?q=) -- a signed-in user sees the accounts the text finds, each with the address its mailbox has
# (username@the first domain), never a hidden or a disabled account nor an account's own e-mail; without a sign-in
# nothing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the people answered to a request that is not signed in
#   * a hidden or disabled account offered to a user
#   * the account's e-mail (the idp's, which only admins see) offered instead of the mailbox address
#   * a prefix or a display name not finding its account
#   * an account found by its private e-mail, which tells a user whose it is
#   * a user searching without the limit the idp's own /users keeps
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
. "$HERE/lib_search.sh"

daemon_isolate mail_people
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1970)); W=$((SL_PORT_BASE+1971)); PI=$((SL_PORT_BASE+1972)); PS=$((SL_PORT_BASE+1973))
trap daemon_stop EXIT

echo "=== Integration: the webmail's people completion ==="
daemon_start "$BIN"
"$BIN" create idp auth --search-builtin -p "$PI" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --name "Alice A" --email alice@private.test >/dev/null 2>&1
"$BIN" idp-user auth add anna --password annapassword1 --name "Anna Schmidt" --email anna@private.test >/dev/null 2>&1
"$BIN" idp-user auth add andrea --password andreapassword1 --name "Andrea Mueller" --email andrea@private.test >/dev/null 2>&1
"$BIN" idp-user auth add bob --password bobpassword12 --name "Bob Anderson" --email zebra77@private.test >/dev/null 2>&1
"$BIN" idp-user auth add annhide --password hidepassword1 --name "Hidden Ann" >/dev/null 2>&1
"$BIN" idp-user auth set annhide people_hidden=1 >/dev/null 2>&1
"$BIN" idp-user auth add anndis --password dispassword12 --name "Disabled Ann" >/dev/null 2>&1
"$BIN" idp-user auth disable anndis >/dev/null 2>&1
"$BIN" create mail m --search-builtin -p "$P" --mail-domain example.test --idp auth --storage st/mail --web "$W" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$W" || bad "port $W listens" "$(tail -3 "$SOCKETLEY_DLOG")"
people() { curl -s -H 'X-Forwarded-Proto: https' ${2:+-u "$2"} "http://127.0.0.1:$W/~mail/people?q=$1"; }
emails() { jq_py 'print(sorted(p["email"] for p in d.get("people", [])))'; }
same "a prefix finds its accounts, each with its mailbox address" "$(people an alice:alicepassword1 | emails)" "['andrea@example.test', 'anna@example.test', 'bob@example.test']"
same "a hidden or disabled account is never offered" "$(people ann alice:alicepassword1 | emails)" "['anna@example.test']"
same "an account's own e-mail is never offered" "$(people an alice:alicepassword1 | grep -c 'private.test')" "0"
same "a display name finds its account" "$(people schmidt alice:alicepassword1 | jq_py 'print([(p["name"], p["email"]) for p in d["people"]])')" "[('Anna Schmidt', 'anna@example.test')]"
same "an account is not found by its own e-mail, which only an admin searches by" "$(people zebra77 alice:alicepassword1 | emails)" "[]"
same "nor by a part of it" "$(people private alice:alicepassword1 | emails)" "[]"
# One account searches as often as the idp's own /users lets it, 60 times a minute, and bob's budget is his own.
for _ in $(seq 1 60); do people an alice:alicepassword1 >/dev/null; done
same "a user who searched too often is told to wait" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' -u alice:alicepassword1 "http://127.0.0.1:$W/~mail/people?q=an")" "429"
same "and another user is not" "$(people schmidt bob:bobpassword12 | emails)" "['anna@example.test']"
same "without a sign-in nothing is answered" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' "http://127.0.0.1:$W/~mail/people?q=an")" "401"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
