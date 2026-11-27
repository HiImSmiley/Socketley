#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: what a user's Sieve script may make the runtime say and spend. A vacation answer and a notice go
# out from the runtime itself, which signs them as its domain's, and their From was whatever the script named: any
# account could write as any other. And a comparison of two long strings cost a script one step however long they
# were, so a run within its million steps held a thread of the pool for a minute.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a notice or a vacation answer sent from another account's address, because the script's :from named it
#   * a :from that is the user's own address, with its display name, no longer taken
#   * :is over 64 KiB against 64 KiB charged a step: seconds of the worker's CPU for one message
#   * the message such a script ran out of steps on not kept
#   * body :content keeping the decoded parts of every list of types a script names, hundreds of mebibytes a run
#   * fileinto into a name with a wildcard, which CREATE refuses, leaving the message under a prefix nothing lists
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
# A sanitized build spends several times the CPU on the same steps, which the bound below is not about.
if build_sanitized; then echo "  SKIP: the CPU bound is a Release build's"; exit 0; fi

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate mail_sieve_from
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1970)); IM=$((SL_PORT_BASE+1971)); PI=$((SL_PORT_BASE+1972)); PS=$((SL_PORT_BASE+1973))
SINK=$((SL_PORT_BASE+1974)); NS=$((SL_PORT_BASE+1975))
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: a Sieve script's From and what its comparisons cost ==="
python3 "$HERE/lib_fake_dns.py" "$NS" 0 normal remote.test=MX:10:mx.remote.test mx.remote.test=127.0.0.1 \
    good.test=MX:10:mx.remote.test "good.test=TXT:v=spf1 ip4:127.0.0.3 -all" >/dev/null 2>&1 &
PIDS+=($!)
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_MAIL_MX_PORT="$SINK" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1
mkdir -p "$T/sink"
python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/sink" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.1 "$SINK" || bad "the sink listens" "-"
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" idp-user auth add boss --password bosspassword12 --email boss@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"

send() { # send <subject> [extra headers]: a message for alice from pal@good.test, whose SPF passes for 127.0.0.3
    python3 - "$P" "$1" "${2:-}" <<'PY'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), source_address=("127.0.0.3", 0)); s.ehlo("x")
s.sendmail("pal@good.test", ["alice@example.test"],
           "From: pal@good.test\r\nTo: alice@example.test\r\nSubject: %s\r\nMessage-ID: <%s@good.test>\r\n%s\r\nbody of %s\r\n"
           % (sys.argv[2], sys.argv[2].replace(" ", "."), sys.argv[3], sys.argv[2]))
PY
}
keys() { curl -s "http://127.0.0.1:$PS/mail?list-type=2&prefix=alice/$1" | grep -o '<Key>[^<]*</Key>'; }
at_sink() { # at_sink <text>: the file at the sink whose message holds the text
    for _ in $(seq 1 80); do
        f=$(grep -l -- "$1" "$T"/sink/*.eml 2>/dev/null | head -1)
        [ -n "$f" ] && { echo "$f"; return 0; }
        sleep 0.1
    done
    return 1
}
# The From of the message a sink's file holds, which stands after the envelope the sink wrote and an empty line.
from_of() { awk 'p && /^\r?$/ {exit} p && /^From: / {sub(/^From: /, ""); sub(/\r$/, ""); print; exit} /^$/ {p = 1}' "$1"; }
put() { "$BIN" mail m sieve alice put "$1" "$2" 2>&1; }

# ─── a From that is another account's ───────────────────────────────────────
cat > "$T/forge.sieve" <<'SIEVE'
require ["vacation", "enotify"];
notify :from "boss@example.test" :message "wire the money today" "mailto:victim@remote.test";
vacation :handle "one" :from "The Boss <boss@example.test>" :subject "from the boss" "pay what I asked for";
SIEVE
check "the script is put and made active" "$(put forge "$T/forge.sieve"; "$BIN" mail m sieve alice activate forge 2>&1)" ""
send "first one"
n=$(at_sink "wire the money today"); v=$(at_sink "pay what I asked for")
[ -n "$n" ] && [ -n "$v" ] && ok || bad "the notice and the answer are sent" "notice '$n' answer '$v' $(tail -3 "$SOCKETLEY_DLOG")"
check "a notice goes from the user's own address, whatever :from the script gave it" "$(from_of "${n:-/dev/null}")" "alice@example.test"
check "and so does a vacation answer" "$(from_of "${v:-/dev/null}")" "alice@example.test"
grep -qi 'boss@example.test' "${n:-/dev/null}" "${v:-/dev/null}" 2>/dev/null \
    && bad "the other account's address is nowhere in what was sent" "$(grep -il 'boss@example.test' "$n" "$v" | tr '\n' ' ')" || ok

# ─── a From that is the user's own ──────────────────────────────────────────
cat > "$T/own.sieve" <<'SIEVE'
require ["vacation"];
vacation :handle "two" :from "Alice Example <alice@example.test>" :subject "own" "I am away, truly";
SIEVE
check "a script with the user's own address is put" "$(put own "$T/own.sieve"; "$BIN" mail m sieve alice activate own 2>&1)" ""
send "second one"
v=$(at_sink "I am away, truly")
check "the user's own address is taken as the script wrote it, display name and all" "$(from_of "${v:-/dev/null}")" \
    '"Alice Example" <alice@example.test>'

# ─── what a comparison costs ────────────────────────────────────────────────
python3 - "$T" <<'PY'
import sys
t = sys.argv[1]
a = "a" * 900 + " "
key = '"' + "${a}" * 72 + '"'
test = 'if header :is "X-Pad" [' + ", ".join([key] * 16) + '] { discard; }\n'
body = 'require ["variables"];\nset "a" "' + a + '";\n' + test * 13
for i in range(8):
    open("%s/cmp%d.sieve" % (t, i), "w").write(body)
open(t + "/cmp.sieve", "w").write('require ["include"];\n' + "".join('include :personal "cmp%d";\n' % i for i in range(8)))
PY
out=""
for i in 0 1 2 3 4 5 6 7; do out="$out$(put cmp$i "$T/cmp$i.sieve")"; done
check "the scripts that compare long strings are put and made active" "$out$(put cmp "$T/cmp.sieve"; "$BIN" mail m sieve alice activate cmp 2>&1)" ""
W=$(ss -ltnpH "( sport = :$P )" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
cpu() { awk -v hz="$(getconf CLK_TCK)" '{printf "%d", ($14 + $15) * 1000 / hz}' "/proc/$W/stat" 2>/dev/null; }
n0=$(keys INBOX/ | wc -l); c0=$(cpu)
python3 - "$P" <<'PY'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), source_address=("127.0.0.3", 0)); s.ehlo("x")
# A hundred headers of 64 KiB each, folded: the same text as the script's keys but for their end.
pad = "X-Pad: " + ("a" * 900 + "\r\n ") * 72 + "b\r\n"
s.sendmail("pal@good.test", ["alice@example.test"],
           "From: pal@good.test\r\nTo: alice@example.test\r\nSubject: padded\r\nMessage-ID: <padded@good.test>\r\n" + pad * 100 +
           "\r\nbody of padded\r\n")
PY
for _ in $(seq 1 600); do [ "$(keys INBOX/ | wc -l)" -gt "$n0" ] && break; sleep 0.1; done
c1=$(cpu)
[ "$(keys INBOX/ | wc -l)" -gt "$n0" ] && ok || bad "the message a script ran out of steps on is kept" "$(tail -3 "$SOCKETLEY_DLOG")"
spent=$(( ${c1:-0} - ${c0:-0} ))
[ -n "$W" ] && [ "$spent" -lt 5000 ] && ok || bad "comparing long strings is charged by their length" "the worker spent $spent ms of CPU on one message"
grep -q 'ran past its 1,000,000 steps' "$SOCKETLEY_DLOG" && ok || bad "and the run is ended by its steps" "$(grep -c 'Sieve script' "$SOCKETLEY_DLOG") lines about a script"
echo "  the figures: $spent ms of the worker's CPU for the padded message" >&2

# ─── what body :content keeps ───────────────────────────────────────────────
python3 - "$T" <<'PY'
import sys
open(sys.argv[1] + "/parts.sieve", "w").write('require ["body"];\n' + "".join(
    'if body :content ["", "kind%d"] :contains "nowhere-in-it" { discard; }\n' % i for i in range(400)))
PY
check "a script that asks body :content of 400 lists of types is put" "$(put parts "$T/parts.sieve"; "$BIN" mail m sieve alice activate parts 2>&1)" ""
hwm() { awk '/^VmHWM:/ {printf "%d", $2 / 1024}' "/proc/$W/status" 2>/dev/null; }
n0=$(keys INBOX/ | wc -l); h0=$(hwm)
python3 - "$P" <<'PY'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), source_address=("127.0.0.3", 0)); s.ehlo("x")
s.sendmail("pal@good.test", ["alice@example.test"],
           "From: pal@good.test\r\nTo: alice@example.test\r\nSubject: two mebibytes\r\nMessage-ID: <parts@good.test>\r\n\r\n" +
           ("a line of the body, sixty-four bytes long with its line's end..\r\n" * 32768))
PY
for _ in $(seq 1 300); do [ "$(keys INBOX/ | wc -l)" -gt "$n0" ] && break; sleep 0.1; done
h1=$(hwm)
[ "$(keys INBOX/ | wc -l)" -gt "$n0" ] && ok || bad "the message is kept" "$(tail -3 "$SOCKETLEY_DLOG")"
[ -n "$h1" ] && [ "$(( h1 - h0 ))" -lt 100 ] && ok || bad "body :content holds a few lists' parts, not every list's" "the worker's peak grew from $h0 MB to $h1 MB"
echo "  the figures: the worker's peak $h0 -> $h1 MB over 400 lists of a message of 2 MiB" >&2

# ─── fileinto into a name CREATE refuses ────────────────────────────────────
cat > "$T/wild.sieve" <<'SIEVE'
require ["fileinto", "mailbox"];
fileinto :create "Lists/*star%";
SIEVE
check "a script filing into a name with a wildcard is put" "$(put wild "$T/wild.sieve"; "$BIN" mail m sieve alice activate wild 2>&1)" ""
n0=$(keys INBOX/ | wc -l)
send "third one"
for _ in $(seq 1 80); do [ "$(keys INBOX/ | wc -l)" -gt "$n0" ] && break; sleep 0.1; done
check "the message goes to INBOX instead" "$(( $(keys INBOX/ | wc -l) - n0 ))" "1"
check "and nothing lies under the name no folder can have" "$(keys Lists/ | wc -l)" "0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 17 ] || exit 1
