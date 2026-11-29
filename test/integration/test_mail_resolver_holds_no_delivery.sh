#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A mail runtime whose resolver does not answer still delivers to its own mailboxes at once: the check of its own name
# it makes as it starts waited out the resolver on the pool lane a delivery's files take, and held every delivery
# behind it for the five seconds of its budget.
#
# What each part would catch:
#   * a lookup that waits on a resolver put back on the pool's first lane, which a delivery's Sieve and index wait on
#   * a delivery to a mailbox of the runtime's own that asks a resolver at all
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a resolver that does not answer holds no delivery to a mailbox of the runtime ==="
daemon_isolate mail_resolver_holds
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1970))
PI=$((SL_PORT_BASE+1971))
PS=$((SL_PORT_BASE+1972))
NS=$((SL_PORT_BASE+1973))
SILENT=""
trap '[ -n "$SILENT" ] && kill "$SILENT" 2>/dev/null; daemon_stop' EXIT

# A nameserver that takes every question and answers none.
python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    s.recvfrom(4096)' "$NS" &
SILENT=$!
printf 'nameserver 127.0.0.1\noptions timeout:5 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"

daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the SMTP port listens" "$(tail -3 "$SOCKETLEY_DLOG")"

# Past the runtime's first tick, which starts the check of its own name, a message timed until the store lists it.
took=$(python3 - "$P" "$PS" <<'PY'
import smtplib, sys, time, urllib.request
smtp, storage = int(sys.argv[1]), int(sys.argv[2])
time.sleep(1.5)
def listed():
    url = "http://127.0.0.1:%d/mail?list-type=2&prefix=alice/INBOX/" % storage
    try:
        return b"<Key>alice/INBOX/" in urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        return False
for n in range(3):
    t0 = time.time()
    s = smtplib.SMTP("127.0.0.1", smtp, timeout=20)
    s.ehlo("x")
    s.sendmail("x@else.test", ["alice@example.test"], "From: x@else.test\r\nSubject: s%d\r\n\r\nhello\r\n" % n)
    s.quit()
    if n == 0:
        while not listed() and time.time() - t0 < 15:
            time.sleep(0.05)
        print("%.2f" % (time.time() - t0))
PY
)
if [ -z "$took" ]; then
    bad "a message to a mailbox here is stored at once" "the client printed nothing"
elif python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) < 2.0 else 1)' "$took"; then
    ok "a message to a mailbox here is stored at once (${took} s) while the check of its own name waits on the resolver"
else
    bad "a message to a mailbox here is stored at once" "it took ${took} s"
fi
# The other two as well, with the resolver still silent.
for _ in $(seq 1 100); do [ -z "$("$BIN" m queue 2>/dev/null)" ] && break; sleep 0.1; done
n=$(grep -c "to <alice@example.test>: delivered" "$SOCKETLEY_DLOG")
[ "$n" = 3 ] && ok "and so are the two after it" || bad "and so are the two after it" "$n delivered; $("$BIN" m queue 2>&1 | head -3)"

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
