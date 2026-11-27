#!/usr/bin/env bash
# suite: isolated -- its own user and mount namespace, daemon, socket and state directory
# Integration test: the events a storage owes survive a disk that was full for a while.
#
# What a runtime owes a webhook is kept in an outbox (shared/persist/outbox), appended to at an offset it counts
# itself. A write the disk refused, or took a part of, was passed over: the offset had moved on, so the file held a
# gap or half a record, and a start reads the file only up to the first record that does not read. Every event
# written after the disk had room again was in the file and never sent after a restart.
#
# The outbox's directory is a tmpfs of 64 KiB in a mount namespace of its own, filled with a file; the webhook is
# down until the storage has been stopped and started again.
#
#   after      an object put once the disk has room again has its event delivered after a restart
#   during     and so have the ones put while it was full, written again once it could be
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_MNTNS:-}" ]; then
    echo "=== Integration: a storage's owed events and a disk that was full ==="
    unshare -rm true 2>/dev/null || { echo "  SKIP: no user and mount namespace of its own here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    SL_IN_MNTNS=1 BIN="$BIN" exec timeout 300 unshare -rm bash "$0" "$@"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate notify_full_disk
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1967)); H=$((SL_PORT_BASE + 1968))
HOOK_PID=""
trap '[ -n "$HOOK_PID" ] && kill "$HOOK_PID" 2>/dev/null; "$BIN" stop nt >/dev/null 2>&1; daemon_stop; umount "$T/data/.notify" 2>/dev/null' EXIT
echo "hook http://127.0.0.1:$H/" > "$T/targets"
daemon_start "$BIN"
"$BIN" create storage nt -p "$P" --dir "$T/data" --anonymous --notify-targets "$T/targets" -s >/dev/null 2>&1 || { echo "  FATAL: no storage"; exit 2; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/")" != 000 ] && break; sleep 0.1; done
put() { curl -s -o /dev/null -w '%{http_code}' -X PUT "http://127.0.0.1:$P/$1" --data-binary "${2-x}"; }
expect "a bucket is made" "$(put bkt '')" "200"
expect "and told to send what is created to the webhook" "$(put 'bkt?notification' '<NotificationConfiguration><QueueConfiguration><Id>a</Id><Queue>arn:socketley:webhook:::hook</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration></NotificationConfiguration>')" "200"

# The outbox on a disk of its own, 64 KiB.
"$BIN" stop nt >/dev/null 2>&1
N="$T/data/.notify"
[ -d "$N" ] || { echo "  FATAL: no $N"; exit 2; }
cp -a "$N" "$N.keep"
mount -t tmpfs -o size=64k,mode=700 tmpfs "$N" || { echo "  SKIP: no tmpfs can be mounted here"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
cp -a "$N.keep/." "$N/"
"$BIN" start nt >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/")" != 000 ] && break; sleep 0.1; done

LONG=$(printf 'k%.0s' $(seq 1 700))
dd if=/dev/zero of="$N/filler" bs=4096 >/dev/null 2>&1
for i in 1 2 3 4 5 6 7 8; do put "bkt/during-$i-$LONG" >/dev/null; done
rm -f "$N/filler"
expect "an object is put once the disk has room again" "$(put bkt/after)" "200"
sleep 0.5
"$BIN" stop nt >/dev/null 2>&1

# The webhook comes up only now: what it gets, it gets from the outbox a start read.
python3 - "$H" "$T/got" <<'PY' &
import http.server, sys
out = open(sys.argv[2], "ab", buffering=0)
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        out.write(self.rfile.read(int(self.headers.get("Content-Length", 0))) + b"\n")
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
HOOK_PID=$!
for _ in $(seq 1 50); do curl -s -o /dev/null -X POST "http://127.0.0.1:$H/" -d '' && break; sleep 0.1; done
: > "$T/got"
"$BIN" start nt >/dev/null 2>&1
for _ in $(seq 1 100); do grep -q '"key":"after"' "$T/got" 2>/dev/null && break; sleep 0.1; done
sleep 1
expect "its event is delivered after a restart" "$(grep -c '"key":"after"' "$T/got")" "1"
expect "and so are the eight of the objects put while the disk was full" "$(grep -c '"key":"during-' "$T/got")" "8"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
