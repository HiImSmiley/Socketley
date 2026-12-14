#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime with --receive and --logs takes a journal as systemd-journal-remote does (POST /upload, the export
# format): what systemd-journal-upload sends from this machine's journal, a line with a line end in it whole, and an
# upload that goes on from its saved cursor without a line twice; and journalctl -o export through curl.
#
# What each part would catch:
#   * a chunked body (the uploader's) refused or held whole rather than read as it comes
#   * a binary field (a message with a line end) cut at its line end, or its length read wrong
#   * labels other than a journal: source's, so {unit=...} or {syslog_identifier=...} finds nothing
#   * an upload answered before its entries are stored, so the uploader's saved cursor runs ahead of the log
#   * a body that is no export format, or the wrong Content-Type, taken; one the uploader's key does not open taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a journal uploaded to /upload, as systemd-journal-remote takes it ==="
for c in curl python3 journalctl systemd-cat; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; exit 0; }
done
journalctl -q -n 1 >/dev/null 2>&1 || { echo "  SKIP: this user may not read the journal"; exit 0; }
UPLOAD=${SYSTEMD_JOURNAL_UPLOAD:-}
for u in /usr/lib/systemd/systemd-journal-upload "$HOME/socketley-perf/metrics/collect/pkg/root/usr/lib/systemd/systemd-journal-upload"; do
    [ -z "$UPLOAD" ] && [ -x "$u" ] && UPLOAD=$u
done
daemon_isolate metricsupload
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1272)); PK=$((SL_PORT_BASE + 1273))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create metrics m -p "$P" --every 1s --logs --receive -s >/dev/null 2>&1 && ok ||
    bad "the runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do ss -ltnH "sport = :$P" 2>/dev/null | grep -q . && break; sleep 0.1; done
got() { "$BIN" metrics m logs "$1" --since 1h --limit 5000 2>/dev/null; }
count() { got "$1" | wc -l; }

tag="upl$$"
# Lines into this machine's journal: systemd-cat's (the process alive long enough for journald to read its unit), and
# one message with a line end in it, which the export format carries as a binary field.
cursor=$(journalctl -q -n 1 -o export | sed -n 's/^__CURSOR=//p')
journal_lines() {
    { for i in $(seq "$1" "$2"); do echo "line $i of $tag"; done; sleep 0.5; } | systemd-cat -t "$tag" -p warning
}
journal_lines 1 200
python3 - "$tag" <<'PY'
import socket, struct, sys
msg = b"first half\nsecond half of " + sys.argv[1].encode()
d = b"MESSAGE\n" + struct.pack("<Q", len(msg)) + msg + b"\nSYSLOG_IDENTIFIER=" + sys.argv[1].encode() + b"\nPRIORITY=3\n"
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(d, "/run/systemd/journal/socket")
PY
for _ in $(seq 1 50); do [ "$(journalctl -q -t "$tag" | wc -l)" -ge 202 ] && break; sleep 0.1; done

if [ -n "$UPLOAD" ]; then
    echo "  (uploading with $UPLOAD)"
    # From after the cursor taken before the lines, its place saved for the next upload.
    timeout 60 "$UPLOAD" --url="http://127.0.0.1:$P" --after-cursor="$cursor" --save-state="$T/state" --follow=no \
        > "$T/up1.out" 2>&1 && ok || bad "systemd-journal-upload sends and is answered" "$(tail -3 "$T/up1.out")"
    [ "$(count "{job=\"journal-upload\", syslog_identifier=\"$tag\", priority=\"warning\"}")" = 200 ] && ok ||
        bad "the uploaded lines are each kept once, labelled" "$(count "{syslog_identifier=\"$tag\"}") of 200"
    got "{syslog_identifier=\"$tag\", priority=\"err\", level=\"error\"}" > "$T/bin"
    grep -q 'first half' "$T/bin" && grep -q "second half of $tag" "$T/bin" && ok ||
        bad "a message with a line end in it arrives whole" "$(cat "$T/bin")"
    got "{job=\"journal-upload\", syslog_identifier=\"$tag\", comm=\"cat\", hostname=\"$(hostname)\"}" | grep -q "line 7 of $tag" && ok ||
        bad "an entry's comm and hostname are labels, as a journal: source has them" ""
    [ -s "$T/state" ] && ok || bad "the uploader saved where it stood" ""
    # More lines, and the uploader goes on from its saved cursor: the first 200 are not sent again.
    journal_lines 201 250
    for _ in $(seq 1 50); do [ "$(journalctl -q -t "$tag" | wc -l)" -ge 252 ] && break; sleep 0.1; done
    timeout 60 "$UPLOAD" --url="http://127.0.0.1:$P" --save-state="$T/state" --follow=no > "$T/up2.out" 2>&1 && ok ||
        bad "a second upload goes on from the saved cursor" "$(tail -3 "$T/up2.out")"
    [ "$(count "{syslog_identifier=\"$tag\", priority=\"warning\"}")" = 250 ] && ok ||
        bad "the second upload adds the new lines and none twice" "$(count "{syslog_identifier=\"$tag\", priority=\"warning\"}") of 250"
else
    echo "  (systemd-journal-upload not found; journalctl -o export with curl in its place)"
fi

# journalctl -o export with curl, chunked (stdin) and with a length.
tag2="curl$$"
{ for i in $(seq 1 30); do echo "piped $i of $tag2"; done; sleep 0.5; } | systemd-cat -t "$tag2" -p info
for _ in $(seq 1 50); do [ "$(journalctl -q -t "$tag2" | wc -l)" -ge 30 ] && break; sleep 0.1; done
journalctl -q -t "$tag2" -o export > "$T/export"
code=$(journalctl -q -t "$tag2" -o export | curl -s -o /dev/null -w '%{http_code}' -H 'Transfer-Encoding: chunked' \
    -H 'Content-Type: application/vnd.fdo.journal' --data-binary @- "http://127.0.0.1:$P/upload")
[ "$code" = 202 ] && ok || bad "a chunked upload from journalctl -o export is answered 202" "code $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/vnd.fdo.journal' --data-binary @"$T/export" \
    "http://127.0.0.1:$P/upload")
[ "$code" = 202 ] && ok || bad "an upload with a Content-Length is answered 202" "code $code"
[ "$(count "{syslog_identifier=\"$tag2\", priority=\"info\"}")" = 60 ] && ok ||
    bad "both uploads' lines are kept" "$(count "{syslog_identifier=\"$tag2\"}") of 60"

# What is no upload is refused, and said why.
code=$(curl -s -o "$T/r1" -w '%{http_code}' -H 'Content-Type: text/plain' --data-binary @"$T/export" "http://127.0.0.1:$P/upload")
[ "$code" = 415 ] && ok || bad "another Content-Type is refused 415" "code $code $(cat "$T/r1")"
code=$(printf 'message=lower case\n\n' | curl -s -o "$T/r2" -w '%{http_code}' -H 'Content-Type: application/vnd.fdo.journal' \
    --data-binary @- "http://127.0.0.1:$P/upload")
[ "$code" = 400 ] && grep -q 'export format' "$T/r2" && ok || bad "a body in no export format is refused 400" "code $code $(cat "$T/r2")"
code=$(printf 'MESSAGE\n\x64\x00\x00\x00\x00\x00\x00\x00short' | curl -s -o "$T/r3" -w '%{http_code}' \
    -H 'Content-Type: application/vnd.fdo.journal' --data-binary @- "http://127.0.0.1:$P/upload")
[ "$code" = 400 ] && ok || bad "a body that ends inside a field is refused 400" "code $code $(cat "$T/r3")"
s=$("$BIN" stats m 2>/dev/null | sed -n 's/^log_uploaded:\([0-9]*\)$/\1/p')
[ "${s:-0}" -ge 60 ] && ok || bad "stats counts the uploaded lines" "log_uploaded '$s'"

# With --keys an upload is taken with a key, which the uploader sends from its URL.
printf 'uploader %s\n' "k$$secretkey0123456789" > "$T/keys"
"$BIN" create metrics mk -p "$PK" --logs --receive --keys "$T/keys" -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltnH "sport = :$PK" 2>/dev/null | grep -q . && break; sleep 0.1; done
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/vnd.fdo.journal' --data-binary @"$T/export" \
    "http://127.0.0.1:$PK/upload")
[ "$code" = 401 ] && ok || bad "an upload without a key is refused under --keys" "code $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/vnd.fdo.journal' --data-binary @"$T/export" \
    "http://uploader:k$$secretkey0123456789@127.0.0.1:$PK/upload")
[ "$code" = 202 ] && ok || bad "an upload with a key in its URL is taken" "code $code"

kill -0 "$SOCKETLEY_DPID" 2>/dev/null && ok || bad "the daemon is still running" ""

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
