#!/usr/bin/env bash
# Integration test: a resolver's questions under way are bounded, so a flood of names at a slow zone does not take a
# socket each.
#
# silent.lab is forwarded to a server that reads every question and answers none; 600 random names under it are sent
# at once to a resolver whose pool is SOCKETLEY_DNS_MAX_JOBS=64.
#
#   refused    the questions past the pool are answered at once, SERVFAIL with EDE 14 (not ready), and counted as
#              jobs_refused -- where each waited out its upstream attempts
#   bounded    the worker's descriptors stay near the pool's size during the flood, not one more for each question
#   recovers   once the questions under way have given up, a name of a zone that answers is answered
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_jobs_bounded
P=$((SL_PORT_BASE+1740))
R=$((SL_PORT_BASE+1741))
S=$((SL_PORT_BASE+1742))
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
skip() { echo "  SKIP: $1"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

RUNTIMES="rootns labns exns rs"
SILENT=""
cleanup() {
    [ -n "$SILENT" ] && kill "$SILENT" 2>/dev/null
    for r in $RUNTIMES; do "$BIN" stop "$r" >/dev/null 2>&1 || true; done
    sleep 0.2
    for r in $RUNTIMES; do "$BIN" remove "$r" >/dev/null 2>&1 || true; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: questions under way are bounded ==="
command -v dig >/dev/null 2>&1 || skip "dig is not installed (dnsutils / bind9-dnsutils)"
command -v python3 >/dev/null 2>&1 || skip "python3 is required"

export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.30:$P"
export SOCKETLEY_DNS_UPSTREAM_PORT="$P"
export SOCKETLEY_DNS_TRUST_ANCHOR=none
export SOCKETLEY_DNS_MAX_JOBS=64
daemon_start "$BIN"
wait_port() { local a=$1 p=$2 i; for i in $(seq 1 100); do ss -lun 2>/dev/null | grep -q "$a:$p " && return 0; sleep 0.1; done; return 1; }

printf '$ORIGIN example.lab.\n$TTL 600\n@ IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )\n  IN NS ns1\nns1 IN A 127.0.0.32\nwww IN A 192.0.2.1\n' > "$T/example.zone"
printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.0.0.31\nexample IN NS ns1.example\nns1.example IN A 127.0.0.32\n' > "$T/lab.zone"
printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n  IN NS a.root.lab.\nlab. IN NS ns.lab.\nns.lab. IN A 127.0.0.31\n' > "$T/root.zone"
"$BIN" create dns exns -p "$P" --bind 127.0.0.32 --zone "$T/example.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns labns -p "$P" --bind 127.0.0.31 --zone "$T/lab.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
"$BIN" create dns rootns -p "$P" --bind 127.0.0.30 --zone "$T/root.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
for a in 127.0.0.30 127.0.0.31 127.0.0.32; do wait_port "$a" "$P" || { echo "  FATAL: $a did not bind"; exit 2; }; done
# A forwarder that takes every question and answers none.
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', $S))
while True: s.recvfrom(65535)
" & SILENT=$!
wait_port 127.0.0.1 "$S" || { echo "  FATAL: the silent forwarder did not bind"; exit 2; }
"$BIN" create dns rs -p "$R" --bind 127.0.0.1 --recursion local --forward "silent.lab=127.0.0.1:$S" --rrl 0 -s >/dev/null 2>&1
wait_port 127.0.0.1 "$R" || { echo "  FATAL: the resolver did not bind"; exit 2; }
worker=$(ss -Hlunp "sport = :$R" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
[ -n "$worker" ] || { echo "  FATAL: no worker holds port $R"; exit 2; }
fds_before=$(ls "/proc/$worker/fd" | wc -l)

# 600 names at once; the replies within half a second counted by rcode and EDE, and the worker's descriptors at their
# most while the questions are under way.
read -r servfail14 other peak <<<"$(python3 - "$R" "$worker" <<'PY'
import os, socket, struct, sys, time
port, worker = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
replies, peak_sending = [], []
def drain():
    # What has come back so far, read as it comes: a socket's buffer is net.core.rmem_max at most (212992 bytes by
    # default), which 536 replies at once overrun, so the replies are read while the questions go.
    s.setblocking(False)
    try:
        while True:
            replies.append(s.recv(4096))
    except BlockingIOError:
        pass
    s.setblocking(True)
for i in range(600):
    name = b"".join(bytes([len(l)]) + l for l in [os.urandom(6).hex().encode(), b"silent", b"lab"]) + b"\0"
    q = struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 1) + name + struct.pack("!HH", 1, 1)
    s.sendto(q + b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0), ("127.0.0.1", port))
    # The questions in bursts of 25, the replies read after each: the resolver answers a batch it read with one
    # batch of sends, and 536 refusals at once overrun a socket buffer of net.core.rmem_max (about 90 datagrams),
    # which lost up to 200 of them (RcvbufErrors). The 64 questions under way never end, so every burst past them
    # is still refused.
    drain()
    if i % 25 == 24:
        time.sleep(0.005)
        drain()
        peak_sending.append(len(os.listdir("/proc/%s/fd" % worker)))
def ede(m):
    # The info code of the EDE option of the message's OPT record, -1 when it has none.
    at = 12
    while m[at]:
        at += 1 + m[at]
    at += 5
    for _ in range(sum(struct.unpack("!HHH", m[6:12]))):
        while m[at] and m[at] < 0xC0:
            at += 1 + m[at]
        at += 2 if m[at] >= 0xC0 else 1
        rtype, rlen = struct.unpack("!H", m[at:at + 2])[0], struct.unpack("!H", m[at + 8:at + 10])[0]
        rd, at = m[at + 10:at + 10 + rlen], at + 10 + rlen
        o = 0
        while rtype == 41 and o + 4 <= len(rd):
            code, olen = struct.unpack("!HH", rd[o:o + 4])
            if code == 15:
                return struct.unpack("!H", rd[o + 4:o + 6])[0]
            o += 4 + olen
    return -1
servfail14 = other = 0
peak = max(peak_sending or [0])
s.settimeout(0.05)
end = time.time() + 0.5
while time.time() < end:
    peak = max(peak, len(os.listdir("/proc/%s/fd" % worker)))
    try:
        replies.append(s.recv(4096))
    except socket.timeout:
        continue
for m in replies:
    if m[3] & 15 == 2 and ede(m) == 14:
        servfail14 += 1
    else:
        other += 1
print(servfail14, other, peak)
PY
)"
if [ "${servfail14:-0}" -ge 500 ]; then ok "the questions past the pool answered at once, SERVFAIL with EDE 14 ($servfail14 of 600)"
else bad "the questions past the pool answered at once, SERVFAIL with EDE 14" "${servfail14:-0} of 600 within half a second, ${other:-0} other"; fi
grown=$(( ${peak:-0} - fds_before ))
if [ "$grown" -le 200 ]; then ok "the worker's descriptors stay near the pool's size ($fds_before, at most $peak)"
else bad "the worker's descriptors stay near the pool's size" "$fds_before before, $peak during the flood"; fi

# The figures reach stats on a tick: the count once it holds them all.
refused=0
for _ in $(seq 1 30); do
    refused=$("$BIN" stats rs 2>/dev/null | sed -n 's/^jobs_refused:\([0-9]*\)$/\1/p')
    [ "${refused:-0}" -ge "${servfail14:-1}" ] && break; sleep 0.5
done
if [ "${refused:-0}" -ge 500 ]; then ok "and counted as jobs_refused ($refused)"; else bad "counted as jobs_refused" "${refused:-none}"; fi

# Every question under way gives up within its budget; then the pool has room again.
sleep 11
expect "once they have given up, a name of a zone that answers is answered" \
    "$(dig +tries=1 +time=5 +short @127.0.0.1 -p "$R" www.example.lab A)" "192.0.2.1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
