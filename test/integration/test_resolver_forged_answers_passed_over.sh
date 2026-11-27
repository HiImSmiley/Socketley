#!/usr/bin/env bash
# Integration test: what a forger can put in front of an upstream server's answer does not become the answer.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# 1. The first datagram on a question's UDP socket ended the wait, whatever it was: one under another ID failed the
#    attempt while the server's answer was on its way, and two of them made the name SERVFAIL.
# 2. An answer whose question came back in other letter case than it went out in was taken over UDP and the server
#    noted as one that does not keep case: the forger who has the ID and the port but not the case was believed, and
#    the case never sent to that server again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a stray datagram ending the question: SERVFAIL for a name whose server answers 0.3 s after a forgery
#   * the strays not counted in `stats`
#   * the case-less forgery believed: its address answered instead of the one the server gives over TCP
#   * a server that really folds case no longer resolved: nothing for its name, or no `upstream_no_0x20` after it
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
export BIN
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_lab_dns.sh"

echo "=== Integration: a forged datagram is no upstream answer ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
lab_enter "$@"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate resolver_forged
T="$SOCKETLEY_TMPD"
STUB=""
cleanup() {
    [ -n "$STUB" ] && kill "$STUB" 2>/dev/null
    for r in it $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# forge.lab's one server, the test's own, at 127.2.0.1. By the first label of the name asked:
#   stray*  over UDP a datagram under another ID that says 6.6.6.6, then 0.3 s later the answer 192.0.2.7
#   case*   over UDP the question in lower case with 6.6.6.6 (the forger without the case); over TCP 192.0.2.8
#   lower*  the question in lower case over UDP and TCP alike, 192.0.2.9: a server that does not keep case
cat > "$T/forge.py" <<'PY'
import selectors, socket, struct, threading, time
A = ("127.2.0.1", 53)
def name_end(m):
    off = 12
    while m[off]: off += 1 + m[off]
    return off + 1
def answer(m, ip, qid=None, fold=False):
    end = name_end(m); q = m[12:end]; qtype = struct.unpack(">H", m[end:end + 2])[0]
    first = q[1:1 + q[0]].lower()
    if fold: q = q.lower()
    head = (m[:2] if qid is None else struct.pack(">H", qid))
    if qtype != 1 or not (first.startswith(b"stray") or first.startswith(b"case") or first.startswith(b"lower")):
        soa = b"\x05forge\x03lab\x00"
        rd = b"\x02ns\xc0\x0c" + b"\x04root\xc0\x0c" + struct.pack(">IIIII", 1, 60, 60, 60, 60)
        return head + struct.pack(">HHHHH", 0x8400, 1, 0, 1, 0) + q + m[end:end + 4] + soa + struct.pack(">HHIH", 6, 1, 60, len(rd)) + rd
    return head + struct.pack(">HHHHH", 0x8400, 1, 1, 0, 0) + q + m[end:end + 4] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
def first_of(m): return m[13:13 + m[12]].lower()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(A)
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(A); t.listen(64)
def tcp():
    while True:
        c, _ = t.accept()
        try:
            n = struct.unpack(">H", c.recv(2))[0]; m = b""
            while len(m) < n: m += c.recv(n - len(m))
            f = first_of(m)
            r = answer(m, "192.0.2.9", fold=True) if f.startswith(b"lower") else answer(m, "192.0.2.8")
            c.sendall(struct.pack(">H", len(r)) + r)
        except Exception: pass
        c.close()
threading.Thread(target=tcp, daemon=True).start()
print("bound", flush=True)
while True:
    m, a = u.recvfrom(4096)
    f = first_of(m); qid = struct.unpack(">H", m[:2])[0]
    if f.startswith(b"stray"):
        u.sendto(answer(m, "6.6.6.6", qid=qid ^ 0x5555), a)
        threading.Timer(0.3, lambda m=m, a=a: u.sendto(answer(m, "192.0.2.7"), a)).start()
    elif f.startswith(b"case"):
        u.sendto(answer(m, "6.6.6.6", fold=True), a)
    elif f.startswith(b"lower"):
        u.sendto(answer(m, "192.0.2.9", fold=True), a)
    else:
        u.sendto(answer(m, ""), a)
PY
python3 "$T/forge.py" > "$T/forge.out" 2>&1 & STUB=$!
for _ in $(seq 1 100); do grep -q bound "$T/forge.out" 2>/dev/null && break; sleep 0.1; done
grep -q bound "$T/forge.out" 2>/dev/null || { echo "  FATAL: the forging server never bound"; cat "$T/forge.out"; exit 2; }

export LAB_OTHER_EXTRA='* IN A 192.0.2.1'
export LAB_TLD_EXTRA=$'forge IN NS n.forge\nn.forge IN A 127.2.0.1'
lab_env
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the lab did not come up"; "$BIN" ps 2>&1 | head -8; tail -5 "$SOCKETLEY_DLOG"; exit 2; }
"$BIN" create dns it -p 5300 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1 || bad "a resolver is made" "$(tail -3 "$SOCKETLEY_DLOG")"
lab_wait 127.0.0.1 5300
stat() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{print $2}'; }
ask() { dig +tries=1 +time=6 @127.0.0.1 -p 5300 "$1" A 2>/dev/null | awk '/status:/{sub(/,/,"",$6); s=$6} $4=="A"{a=$5} END{print s, a}'; }

got=$(ask first.other.lab)
[ "$got" = "NOERROR 192.0.2.1" ] && ok "the resolver answers a name of the lab" || bad "the resolver answers a name of the lab" "${got:-<nothing>}"

# ── a datagram under another ID ─────────────────────────────────────────────
got=$(ask stray-one.forge.lab)
[ "$got" = "NOERROR 192.0.2.7" ] && ok "a datagram under another ID is passed over and the server's answer taken" \
    || bad "a datagram under another ID is passed over and the server's answer taken" "${got:-<nothing>}"
strays=$(stat it upstream_strays)
[ "${strays:-0}" -ge 1 ] && ok "and counted (upstream_strays $strays)" || bad "and counted" "upstream_strays ${strays:-<none>}"

# ── the question back in other case ─────────────────────────────────────────
got=$(ask case-one.forge.lab)
[ "$got" = "NOERROR 192.0.2.8" ] && ok "an answer in other case over UDP is asked again over TCP, whose answer stands" \
    || bad "an answer in other case over UDP is asked again over TCP, whose answer stands" "${got:-<nothing>}"
got=$(ask lower-one.forge.lab)
[ "$got" = "NOERROR 192.0.2.9" ] && ok "a server that folds case over TCP too is still resolved" \
    || bad "a server that folds case over TCP too is still resolved" "${got:-<nothing>}"
nc=$(stat it upstream_no_0x20)
[ "${nc:-0}" -ge 1 ] && ok "and noted as one (upstream_no_0x20 $nc)" || bad "and noted as one" "upstream_no_0x20 ${nc:-<none>}"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 6 ] || exit 1
