#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: on a machine without /usr/share/publicsuffix (Arch, Fedora without publicsuffix-list), mail's
# DMARC alignment uses the Public Suffix List built into the binary, not "every domain is its own organisation".
#
# A message From ops@mail.example.org, sent from an address example.org's SPF passes, with p=reject at
# _dmarc.mail.example.org: under any list mail.example.org and example.org are one organisation, so relaxed alignment
# holds and the message is taken. Without a list each name was its own, alignment was strict, and the message was
# refused at DATA: legitimate mail rejected or junked wherever the distribution does not ship the list.
#
# Where the machine has the file, the test runs in a user and mount namespace whose /usr/share/publicsuffix is an
# empty tmpfs; where it has none, as it is.
#
#   taken      the aligned message is taken
#   said       the log says the built-in list is in force, and that the system's is not there
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
SYS=/usr/share/publicsuffix/public_suffix_list.dat

if [ -z "${SL_IN_MOUNTNS:-}" ]; then
    echo "=== Integration: DMARC aligns by the built-in Public Suffix List where the system has none ==="
    if [ -e "$SYS" ]; then
        timeout 10 unshare -r -m true 2>/dev/null || {
            echo "  SKIP: the system has $SYS, and no user and mount namespace to hide it in"
            echo "  Results: 0/0 passed (0 failed)"; exit 0; }
        SL_IN_MOUNTNS=1 BIN="$BIN" exec timeout 600 unshare -r -m bash "$0" "$@"
    fi
    SL_IN_MOUNTNS=none
fi
if [ "$SL_IN_MOUNTNS" = 1 ]; then
    mount -t tmpfs tmpfs /usr/share/publicsuffix || { echo "  FATAL: /usr/share/publicsuffix could not be hidden"; exit 2; }
fi
[ -e "$SYS" ] && { echo "  FATAL: $SYS is still there"; exit 2; }

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate mail_builtin_psl
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1950))
SINK=$((SL_PORT_BASE+1951))
NS=$((SL_PORT_BASE+1952))
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    "$BIN" stop m >/dev/null 2>&1; "$BIN" remove m >/dev/null 2>&1
    daemon_stop
}
trap cleanup EXIT

python3 "$HERE/lib_fake_dns.py" "$NS" 0 normal remote.test=MX:10:mx.remote.test mx.remote.test=127.0.0.1 \
    "example.org=TXT:v=spf1 ip4:127.0.0.2 -all" "_dmarc.mail.example.org=TXT:v=DMARC1; p=reject" >/dev/null 2>&1 &
PIDS+=($!)
ready_udp() { for _ in $(seq 1 100); do ss -Hlun "sport = :$1" | grep -q . && return 0; sleep 0.05; done; return 1; }
ready_udp "$NS" || bad "the nameserver listens" "-"
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
unset SOCKETLEY_PUBLIC_SUFFIX_LIST SOCKETLEY_CONFIG
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_MAIL_MX_PORT="$SINK" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1
mkdir -p "$T/sink"
python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/sink" >/dev/null 2>&1 &
PIDS+=($!)
ready_tcp 127.0.0.1 "$SINK" || bad "the sink listens" "-"
daemon_start "$BIN"
printf 'team@example.test someone@remote.test\n' > "$T/aliases"
"$BIN" create mail m -p "$P" --mail-domain example.test --aliases "$T/aliases" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"

r=$(python3 - "$P" <<'PY' 2>&1 | tail -1
import smtplib, sys
msg = b"From: ops@mail.example.org\r\nTo: team@example.test\r\nSubject: nightly report\r\n\r\nall green\r\n"
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), source_address=("127.0.0.2", 0), timeout=30)
try:
    s.ehlo("client.test"); s.sendmail("bounce@example.org", ["team@example.test"], msg); print("sent")
except smtplib.SMTPDataError as e:
    print("data %d" % e.smtp_code)
PY
)
check "mail.example.org's From aligns with example.org's SPF, and the message is taken" "$r" "sent"
check "the log says the built-in list is in force, the system's not being there" \
    "$(grep -q "public suffix list: the one built in .* not being there" "$SOCKETLEY_DLOG" && echo said)" "said"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
