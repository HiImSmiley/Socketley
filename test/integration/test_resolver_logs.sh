#!/usr/bin/env bash
# Integration test: a resolver's query log, as its owner reads it off the disk.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   --logs       on by default: a line for each question (client, proto, name, type, rcode, how) in a file of today,
#                each a whole record of metrics' format whose checksum holds; hit after miss, blocked, limited,
#                over TCP as tcp; a directory and file this user alone may read
#   torn         a file a crash cut short is cut back to its last whole record when the runtime starts again, and the
#                lines after it are read
#   --logs-keep  files of days wholly past the retention removed when the day's file opens, the ones within it and
#                files that are not a day's kept; a retention below an hour refused
#   --no-logs    no directory, no file, no line
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: the resolver's query log ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

daemon_isolate resolver_logs
T="$SOCKETLEY_TMPD"
RS="rs quiet short"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
printf '||ads.example.lab^\n' > "$T/ads.txt"

# The lines of a log directory's files, oldest first, each record checked; a bad record ends its file with "TORN".
lines() { python3 - "$1" <<'PY'
import os, struct, sys, zlib
def crc32c(b):
    c = 0xFFFFFFFF
    for x in b:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
    return c ^ 0xFFFFFFFF
d = sys.argv[1]
for f in sorted(n for n in os.listdir(d) if n.endswith(".log")):
    b = open(os.path.join(d, f), "rb").read(); at = 0
    while at + 8 <= len(b):
        n, c = struct.unpack("<II", b[at:at + 8])
        body = b[at + 8:at + 8 + n]
        if len(body) != n or crc32c(body) != c:
            print("TORN"); break
        rl = struct.unpack("<H", body[9:11])[0]
        print(body[11 + rl:].decode())
        at += 8 + n
PY
}
# Waits for the log of $1 to hold $2 lines or more, then prints them.
log_of() { local d i; for i in $(seq 1 40); do
        d=$(find "$HOME" -type d -path "*dns/$1.resolver/querylog-0" 2>/dev/null | head -1)
        [ -n "$d" ] && [ "$(lines "$d" | grep -vc TORN)" -ge "$2" ] && break; sleep 0.25; done
    [ -n "$d" ] && lines "$d"; }

today=$(( $(date -u +%s) / 86400 * 86400000 ))
day=86400000

# ── --logs, the default ─────────────────────────────────────────────────────
# 127.0.0.7, the second client below, is named: local is 127.0.0.1 and ::1 alone.
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local,127.0.0.7/32 --blocklist "$T/ads.txt" --rate-limit 3 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }
sleep 1.5
D=$(find "$HOME" -type d -path "*dns/rs.resolver/querylog-0" | head -1)
q() { dig +tries=1 +time=4 -b "${SRC:-127.0.0.1}" @127.0.0.1 "$@" >/dev/null 2>&1; }
q www.example.lab A
q www.example.lab A
q ads.example.lab A
q +tcp mail.example.lab A
python3 - <<'PY'
import socket, struct
q = struct.pack("!HHHHHH", 9, 0x0100, 1, 0, 0, 0) + b"\x03www\x07example\x03lab\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.7", 0))
for _ in range(6):
    s.sendto(q, ("127.0.0.1", 53))
PY
out=$(log_of rs 10)
expect "the log is kept in a directory of its own" "$([ -n "$D" ] && echo yes)" yes
expect "in a file of today, named by the day" "$(ls "$D" 2>/dev/null)" "$today.log"
lacks "every record whole, its checksum holding" "$out" TORN
has "a question resolved: a line naming client, proto, name, type, rcode and how" "$out" \
    "client=127.0.0.1 proto=udp q=www.example.lab. t=1 rc=NOERROR st=miss"
has "asked again: a hit" "$out" "q=www.example.lab. t=1 rc=NOERROR st=hit"
has "a blocked name: blocked" "$out" "q=ads.example.lab. t=1 rc=NOERROR st=blocked"
has "over TCP: tcp" "$out" "proto=tcp q=mail.example.lab."
expect "a client past its allowance: three answered" "$(printf '%s\n' "$out" | grep -c 'client=127.0.0.7 .*st=hit')" 3
expect "and the rest written as dropped" "$(printf '%s\n' "$out" | grep -c 'client=127.0.0.7 .*st=dropped')" 3
expect "the directory is this user's alone" "$(stat -c %a "$D")" 700
expect "and the file" "$(stat -c %a "$D/$today.log")" 600

# ── a file cut short ────────────────────────────────────────────────────────
before=$(lines "$D" | grep -vc TORN)
"$BIN" stop rs >/dev/null 2>&1
# Half of a record of 1000 bytes, longer than the lines written after it, so only a cut makes the file whole again.
{ printf '\xe8\x03\x00\x00\x01\x02\x03\x04'; head -c 600 /dev/zero | tr '\0' x; } >> "$D/$today.log"
expect "a torn tail reads as torn" "$(lines "$D" | tail -1)" TORN
# Days for the retention below: ten and three days back are past two days' keep, yesterday and two back within it.
for k in 10 3 2 1; do : > "$D/$((today - k * day)).log"; done
: > "$D/notes.txt"
"$BIN" edit rs --logs-keep 2d >/dev/null 2>&1
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never came back"; exit 2; }
q chain1.example.lab A
out=$(log_of rs $((before + 1)))
lacks "started again, the torn tail is cut back" "$out" TORN
has "and the line after it is read" "$out" "q=chain1.example.lab."
expect "with every line before it kept" "$(printf '%s\n' "$out" | grep -c 'client=')" $((before + 1))
# ── --logs-keep ─────────────────────────────────────────────────────────────
keep() { [ -e "$D/$((today - $1 * day)).log" ] && echo kept || echo removed; }
expect "a day ten days back, past two days' keep, is removed" "$(keep 10)" removed
expect "and three days back" "$(keep 3)" removed
expect "two days back is kept" "$(keep 2)" kept
expect "yesterday is kept" "$(keep 1)" kept
expect "a file that is not a day's is left alone" "$([ -e "$D/notes.txt" ] && echo kept)" kept
out=$("$BIN" create dns short -p 5398 --bind 127.0.0.8 --recursion local --logs-keep 30m 2>&1); code=$?
if [ "$code" -ne 0 ]; then ok "a retention below an hour is refused"; else bad "a retention below an hour is refused" "rc 0: $out"; fi

# ── --no-logs ───────────────────────────────────────────────────────────────
"$BIN" create dns quiet -p 53 --bind 127.0.0.2 --recursion local --no-logs -s >/dev/null 2>&1
lab_wait 127.0.0.2 53 || { echo "  FATAL: quiet never bound"; exit 2; }
dig +tries=1 +time=4 @127.0.0.2 www.example.lab A >/dev/null 2>&1
dig +tries=1 +time=4 @127.0.0.2 nope.example.lab A >/dev/null 2>&1
sleep 1.5
expect "--no-logs: no log directory" "$(find "$HOME" -path '*dns/quiet.resolver/querylog*' | wc -l)" 0
expect "and nothing of its questions anywhere in the state" \
    "$(grep -rl --binary-files=text 'nope.example' "$HOME" 2>/dev/null | wc -l)" 0

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
