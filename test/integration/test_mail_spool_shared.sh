#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a mail runtime's spool shared through its storage runtime (--spool-shared), as a fleet that starts
# the runtime on another node needs it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a message told 250 with no copy in the store, so a node lost after the 250 loses the mail: with the store down
#     the message is refused 451 and not queued
#   * a message over a mebibyte copied whole in one request the store refuses, or cut short
#   * a runtime started with an empty spool (another node's) that does not deliver what the store holds: both
#     messages adopted, their sizes and senders as sent
#   * a runtime that adopts its own messages again after a restart, so one would be delivered twice
#   * a message dropped (delivered) on one node that another node, holding an older spool, delivers again: it is
#     known there, gone from the store, and dropped
#   * a replica that serves before it looked through the store: cluster_ready is 1 only after the look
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
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate mail_spool_shared
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2210))
PS=$((SL_PORT_BASE+2211))
NS=$((SL_PORT_BASE+2212))
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: a mail spool shared through storage ==="

# down.test's exchanger answers no connection, so its mail waits in the spool.
python3 "$HERE/lib_fake_dns.py" "$NS" 0 normal down.test=MX:10:mx.down.test mx.down.test=127.0.0.9 >/dev/null 2>&1 &
PIDS+=($!)
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1
daemon_start "$BIN"

"$BIN" create storage st -p "$PS" --bind 127.0.0.1 --dir "$T/data" --anonymous -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$PS" || bad "the storage runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"
printf 'box@example.test box\n' > "$T/aliases"
"$BIN" create mail s -p "$P" --mail-domain example.test --aliases "$T/aliases" --storage st --spool-shared -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"
stat_of() { "$BIN" stats s 2>/dev/null | sed -n "s/^$1://p"; }
wait_stat() { for _ in $(seq 1 100); do [ "$(stat_of "$1")" = "$2" ] && break; sleep 0.1; done; stat_of "$1"; }
queued() { "$BIN" mail s queue 2>/dev/null | awk -F'\t' '{print $2 " " $3}' | sort | tr '\n' ';'; }

send() {
    python3 - "$P" "$1" "$2" <<'PY'
import smtplib, sys
port, sender, size = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
body = ("Subject: shared\r\n\r\n" + ("y" * 76 + "\r\n") * (size // 78)).encode()
try:
    s = smtplib.SMTP("127.0.0.1", port, timeout=30); s.ehlo("client.test")
    s.sendmail(sender, ["frank@down.test"], body); s.quit(); print(250)
except smtplib.SMTPDataError as e:
    print(e.smtp_code)
except smtplib.SMTPResponseException as e:
    print(e.smtp_code)
PY
}

check "the runtime that looked through the store is ready" "$(wait_stat cluster_ready 1)" "1"
check "a small message is taken" "$(send small@client.test 2000)" "250"
check "and one over a mebibyte" "$(send large@client.test 1600000)" "250"
check "each has its copy in the store" "$(wait_stat mail_spool_copies 2)" "2"
before=$(queued)
[ "$(grep -o ';' <<<"$before" | wc -l)" = 2 ] && ok "both wait in the spool" || bad "both wait in the spool" "$before"

# ─── no copy, no 250 ────────────────────────────────────────────────────────
"$BIN" stop st >/dev/null 2>&1
code=$(send lost@client.test 2000)
[ "$code" != 250 ] && ok "a message the store cannot keep is refused ($code)" || bad "a message the store cannot keep is refused" "250"
check "and is not queued" "$(queued)" "$before"
"$BIN" start st >/dev/null 2>&1
ready_tcp 127.0.0.1 "$PS" || bad "the storage runtime is back" "$(tail -3 "$SOCKETLEY_DLOG")"

# ─── another node: an empty spool adopts what the store holds ──────────────
"$BIN" stop s >/dev/null 2>&1
SPOOL=$(find "$HOME/.local/share" -type d -path '*/mail/s/spool' 2>/dev/null | head -1)
# Without the spool's directory there is nothing to take away and put back: the steps below would act on "." instead.
if [ -z "$SPOOL" ] || [ ! -d "$SPOOL" ]; then
    bad "the runtime's state directory is found" "no */mail/s/spool under $HOME/.local/share"
    echo "=== Results: $PASS passed, $FAIL failed ==="
    exit 1
fi
STATE=$(dirname "$SPOOL")
ok "the runtime's state directory is found"
cp -a "$STATE" "$T/old-state"
rm -rf "$STATE"/spool "$STATE"/spool-shared
"$BIN" start s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime is back" "$(tail -3 "$SOCKETLEY_DLOG")"
check "both messages are adopted from the store" "$(wait_stat mail_spool_adopted 2)" "2"
check "as they were sent" "$(queued)" "$before"
check "and it is ready" "$(wait_stat cluster_ready 1)" "1"

# Its own again after a restart: nothing adopted twice.
"$BIN" stop s >/dev/null 2>&1
"$BIN" start s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime is back" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_stat cluster_ready 1 >/dev/null
check "a restart adopts nothing it holds" "$(stat_of mail_spool_adopted) $(queued)" "0 $before"

# ─── delivered on one node, dropped on the other ───────────────────────────
small=$("$BIN" mail s queue 2>/dev/null | awk -F'\t' '$3=="small@client.test" {print $1}')
"$BIN" mail s drop "$small" >/dev/null 2>&1
"$BIN" stop s >/dev/null 2>&1
rm -rf "$STATE"
cp -a "$T/old-state" "$STATE"
"$BIN" start s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime is back" "$(tail -3 "$SOCKETLEY_DLOG")"
check "the message delivered elsewhere is dropped here" "$(wait_stat mail_spool_dropped 1)" "1"
check "and the other one waits on" "$("$BIN" mail s queue 2>/dev/null | awk -F'\t' '{print $3}' | tr '\n' ' ')" "large@client.test "

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 14 ]
