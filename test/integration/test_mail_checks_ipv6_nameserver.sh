#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a mail runtime's SPF, DKIM and DMARC checks ask the loop's resolver, and a nameserver that
# SOCKETLEY_RESOLV_CONF gives as an IPv6 address is asked, by it and by the system's resolver behind it.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   the stub     the checks find a DMARC p=reject through a nameserver on [::1] alone, so the message is refused at
#                DATA; when they could not ask it they would find nothing and take the message
#   behind it    a nameserver on [::1] that answers every UDP question cut short and the whole answer over TCP: the
#                loop's resolver cannot say, the system's resolver asks it over TCP, and the message is refused as
#                well. It used to read only IPv4 nameservers from SOCKETLEY_RESOLV_CONF, and asked nobody.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: mail's checks over an IPv6 nameserver ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1", 0))' 2>/dev/null || {
    echo "  SKIP: no IPv6 loopback here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate mail_ipv6_ns
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1940))
SINK=$((SL_PORT_BASE+1941))
NS=$((SL_PORT_BASE+1942))
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    "$BIN" stop m >/dev/null 2>&1; "$BIN" remove m >/dev/null 2>&1
    daemon_stop
}
trap cleanup EXIT

# The records each phase needs, under names of their own so no answer is taken from a cache.
records=(
    "evil.test=TXT:v=spf1 -all" "_dmarc.evil.test=TXT:v=DMARC1; p=reject"
    "evil2.test=TXT:v=spf1 -all" "_dmarc.evil2.test=TXT:v=DMARC1; p=reject"
    remote.test=MX:10:mx.remote.test mx.remote.test=127.0.0.1
)
nameserver() {
    [ -n "${NSPID:-}" ] && { kill "$NSPID" 2>/dev/null; wait "$NSPID" 2>/dev/null; }
    FAKEDNS_ADDR=::1 python3 "$HERE/lib_fake_dns.py" "$NS" 0 "$1" "${records[@]}" >/dev/null 2>&1 &
    NSPID=$!; PIDS+=($NSPID)
    for _ in $(seq 1 100); do
        ss -Hlun "sport = :$NS" | grep -q . && ss -Hltn "sport = :$NS" | grep -q . && return 0
        sleep 0.05
    done
    return 1
}
nameserver normal || bad "the nameserver listens on [::1]" "-"
printf 'nameserver ::1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_MAIL_MX_PORT="$SINK" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1
mkdir -p "$T/sink"
python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/sink" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.1 "$SINK" || bad "the sink listens" "-"
daemon_start "$BIN"
printf 'team@example.test someone@remote.test\n' > "$T/aliases"
"$BIN" create mail m -p "$P" --mail-domain example.test --aliases "$T/aliases" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"

smtp() { python3 - "$P" "$1" <<'PY' 2>&1 | tail -1
import smtplib, sys
port, frm = int(sys.argv[1]), sys.argv[2]
msg = ("From: boss@%s\r\nTo: team@example.test\r\nSubject: wire money\r\n\r\nplease\r\n" % frm.split("@")[1]).encode()
s = smtplib.SMTP("127.0.0.1", port, source_address=("127.0.0.2", 0), timeout=30)
try:
    s.ehlo("client.test"); s.sendmail(frm, ["team@example.test"], msg); print("sent")
except smtplib.SMTPDataError as e:
    print("data %d" % e.smtp_code)
except smtplib.SMTPRecipientsRefused as e:
    print("rcpt %d" % list(e.recipients.values())[0][0])
PY
}

check "a DMARC reject found through a nameserver on [::1]: refused at DATA" "$(smtp boss@evil.test)" "data 550"
nameserver tcponly || bad "the nameserver listens again, answering whole over TCP alone" "-"
check "and through one that answers whole over TCP alone, by the system's resolver behind the loop's" \
    "$(smtp boss@evil2.test)" "data 550"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
