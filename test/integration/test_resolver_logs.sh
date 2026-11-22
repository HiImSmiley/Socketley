#!/usr/bin/env bash
# Integration test: a resolver's query log, as its owner reads it off the disk.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   --logs       on by default: a line for each question (client, proto, name, type, rcode, how) in the runtime's segment
#                log (queries-<shard>, Kafka record batches whose CRC-32C holds, the runtime's name the key); hit after
#                miss, blocked, limited, over TCP as tcp; a directory and segments this user alone may read; the `log`
#                verb reads the same lines
#   torn         a segment a crash cut short is cut back to its last whole batch when the runtime starts again, and the
#                lines after it are read
#   --logs-keep  taken by a running resolver; a retention below an hour refused (retention by time itself is the
#                segment log's, held down by test_segment_log)
#   --no-logs    no directory, no segment, no line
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

# The lines of a log directory's segments, oldest first, each batch's CRC-32C checked; a bad batch ends its segment with
# "TORN". Kafka's record batch v2: offset, length, epoch, magic, crc, attributes ... records; each record's value is a line.
lines() { python3 - "$1" <<'PY'
import os, struct, sys
def crc32c(b):
    c = 0xFFFFFFFF
    for x in b:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
    return c ^ 0xFFFFFFFF
def varint(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1; v |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return (v >> 1) ^ -(v & 1), i
d = sys.argv[1]
for f in sorted(n for n in os.listdir(d) if n.endswith(".log")):
    b = open(os.path.join(d, f), "rb").read(); at = 0
    while at + 12 <= len(b):
        ln = struct.unpack(">i", b[at + 8:at + 12])[0]
        batch = b[at:at + 12 + ln]
        if ln < 49 or len(batch) != 12 + ln or batch[16] != 2 or \
                struct.unpack(">I", batch[17:21])[0] != crc32c(batch[21:]):
            print("TORN"); break
        n = struct.unpack(">i", batch[57:61])[0]; i = 61
        for _ in range(n):
            rl, i = varint(batch, i); end = i + rl
            i += 1
            _, i = varint(batch, i); _, i = varint(batch, i)
            kl, i = varint(batch, i); key = batch[i:i + kl] if kl > 0 else b""; i += max(kl, 0)
            vl, i = varint(batch, i); print(batch[i:i + vl].decode(errors="replace"))
            i = end
        at += 12 + ln
PY
}
# Waits for the log of $1 to hold $2 lines or more, then prints them.
log_of() { local d i; for i in $(seq 1 40); do
        d=$(find "$HOME" -type d -path "*dns/$1.resolver/queries-0" 2>/dev/null | head -1)
        [ -n "$d" ] && [ "$(lines "$d" | grep -vc TORN)" -ge "$2" ] && break; sleep 0.25; done
    [ -n "$d" ] && lines "$d"; }


# ── --logs, the default ─────────────────────────────────────────────────────
# 127.0.0.7, the second client below, is named: local is 127.0.0.1 and ::1 alone.
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local,127.0.0.7/32 --blocklist "$T/ads.txt" --rate-limit 3 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never bound"; exit 2; }
sleep 1.5
D=$(find "$HOME" -type d -path "*dns/rs.resolver/queries-0" | head -1)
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
# A segment is named by its first offset, twenty digits.
seg=$(ls "$D" 2>/dev/null | grep -E '^[0-9]{20}\.log$' | head -1)
expect "in a segment of its own, named by its first offset" "$seg" "00000000000000000000.log"
lacks "every record whole, its checksum holding" "$out" TORN
has "a question resolved: a line naming client, proto, name, type, rcode and how" "$out" \
    "client=127.0.0.1 proto=udp q=www.example.lab. t=1 rc=NOERROR st=miss"
has "asked again: a hit" "$out" "q=www.example.lab. t=1 rc=NOERROR st=hit"
has "a blocked name: blocked" "$out" "q=ads.example.lab. t=1 rc=NOERROR st=blocked"
has "over TCP: tcp" "$out" "proto=tcp q=mail.example.lab."
expect "a client past its allowance: three answered" "$(printf '%s\n' "$out" | grep -c 'client=127.0.0.7 .*st=hit')" 3
expect "and the rest written as dropped" "$(printf '%s\n' "$out" | grep -c 'client=127.0.0.7 .*st=dropped')" 3
expect "the directory is this user's alone" "$(stat -c %a "$D")" 700
expect "and the segment" "$(stat -c %a "$D/$seg")" 600
has "the log verb reads the same lines" "$("$BIN" rs log 2>/dev/null)" "q=ads.example.lab."

# ── a file cut short ────────────────────────────────────────────────────────
before=$(lines "$D" | grep -vc TORN)
"$BIN" stop rs >/dev/null 2>&1
# Half of a batch of 1000 bytes, longer than the lines written after it, so only a cut makes the segment whole again.
seg=$(ls "$D"/*.log | tail -1)
{ printf '\x00\x00\x00\x00\x00\x00\x00\x63\x00\x00\x03\xe8'; head -c 600 /dev/zero | tr '\0' x; } >> "$seg"
expect "a torn tail reads as torn" "$(lines "$D" | tail -1)" TORN
"$BIN" edit rs --logs-keep 2d >/dev/null 2>&1
"$BIN" start rs >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: rs never came back"; exit 2; }
q chain1.example.lab A
out=$(log_of rs $((before + 1)))
lacks "started again, the torn tail is cut back" "$out" TORN
has "and the line after it is read" "$out" "q=chain1.example.lab."
expect "with every line before it kept" "$(printf '%s\n' "$out" | grep -c 'client=')" $((before + 1))
# ── --logs-keep ─────────────────────────────────────────────────────────────
expect "--logs-keep taken by a running resolver" "$("$BIN" edit rs --logs-keep 3d >/dev/null 2>&1; echo $?)" 0
out=$("$BIN" create dns short -p 5398 --bind 127.0.0.8 --recursion local --logs-keep 30m 2>&1); code=$?
if [ "$code" -ne 0 ]; then ok "a retention below an hour is refused"; else bad "a retention below an hour is refused" "rc 0: $out"; fi

# ── --no-logs ───────────────────────────────────────────────────────────────
"$BIN" create dns quiet -p 53 --bind 127.0.0.2 --recursion local --no-logs -s >/dev/null 2>&1
lab_wait 127.0.0.2 53 || { echo "  FATAL: quiet never bound"; exit 2; }
dig +tries=1 +time=4 @127.0.0.2 www.example.lab A >/dev/null 2>&1
dig +tries=1 +time=4 @127.0.0.2 nope.example.lab A >/dev/null 2>&1
sleep 1.5
expect "--no-logs: no log directory" "$(find "$HOME" -path '*dns/quiet.resolver/queries*' | wc -l)" 0
expect "and nothing of its questions anywhere in the state" \
    "$(grep -rl --binary-files=text 'nope.example' "$HOME" 2>/dev/null | wc -l)" 0

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
