#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream with --tls hands a connection's send key to the kernel for a large fetch, and then sends the segment
# files by sendfile, which the kernel encrypts; what the client reads is the records, whole, before and after.
#
# What each part would catch:
#   * a file span sent by sendfile before the kernel holds the key (the client reads plaintext and fails)
#   * the key put on the socket before the records written ahead of its mark were sent (the TLS stream breaks)
#   * a fetch after the switch, or an answer of OpenSSL's own, that the connection no longer carries
#   * a small fetch that pays for the switch, or a large one that never makes it (no byte goes by sendfile)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's large fetch over TLS is encrypted by the kernel ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required to make the certificate"; exit 0; }
[ -r /proc/net/tls_stat ] || { echo "  SKIP: the kernel has no TLS layer here (modprobe tls)"; exit 0; }
export PATH="$COMPAT:$PATH"
daemon_isolate streamktls
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1990))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=127.0.0.1 \
    -addext 'subjectAltName=IP:127.0.0.1' -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
"$BIN" create stream kt -p "$P" --anonymous --tls --cert "$T/c.pem" --key "$T/k.pem" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "the TLS stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" kt topic create big >/dev/null 2>&1 && "$BIN" kt topic create small >/dev/null 2>&1 && ok || bad "the topics are made" ""

zero_copy() { "$BIN" stats kt 2>/dev/null | sed -n 's/.*zero_copy_bytes[^0-9]*\([0-9]*\).*/\1/p' | head -1; }

tally < <(timeout 120 python3 - "$P" "$HERE" "$T/c.pem" "$BIN" 2>&1 <<'PY'
import sys, ssl, subprocess, hashlib
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2]); ca = sys.argv[3]; BIN = sys.argv[4]
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
def zero_copy():
    out = subprocess.run([BIN, "stats", "kt"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if line.startswith("zero_copy_bytes:"):
            return int(line.split(":")[1])
    return -1
ctx = ssl.create_default_context(cafile=ca)
def conn():
    return k.Conn(port, tls=ctx)
c = conn()
# Records of 60 KB, 64 of them, so one fetch is near 4 MB of the segment file.
want = []
for i in range(64):
    v = (b"%04d:" % i) + hashlib.sha256(b"%d" % i).digest() * 1875
    want.append(v)
    _, e, _ = k.produce(c, "big", 0, k.batch([(b"k%d" % i, v, [])]))
    if e:
        check("a large record is produced over TLS", False, e)
        break
_, e, _ = k.produce(c, "small", 0, k.batch([(b"s", b"tiny", [])]))
check("the records are produced over TLS", e == 0, e)

before = zero_copy()
s = conn()
err, part = k.fetch(s, "small", 0, 0)
got = [r[2] for b in k.read_batches(part[4]) for r in b[2]]
check("a small fetch over TLS reads its record", got == [b"tiny"], got)
check("and goes through memory: nothing by sendfile", zero_copy() == before, (before, zero_copy()))

# One connection: a large fetch that switches, then fetches after it on the same connection.
got = []
off = 0
rounds = 0
while off < 64 and rounds < 200:
    rounds += 1
    err, part = k.fetch(s, "big", 0, off, max_bytes=8 << 20)
    bs = k.read_batches(part[4])
    if not bs:
        break
    for b in bs:
        got += [r[2] for r in b[2]]
        off = b[1] + 1
check("every large record reads back whole over TLS, CRC checked", got == want, (len(got), len(want)))
moved = zero_copy() - before
check("the segment's bytes went by sendfile under the kernel's key", moved > (1 << 20), moved)
err, part = k.fetch(s, "small", 0, 0)
got = [r[2] for b in k.read_batches(part[4]) for r in b[2]]
check("the connection goes on after the switch", got == [b"tiny"], got)
PY
)

# librdkafka over TLS reads the whole topic, the large fetches through the kernel.
if command -v kcat >/dev/null 2>&1; then
    n=$(timeout 60 kcat -b "127.0.0.1:$P" -X security.protocol=SSL -X ssl.ca.location="$T/c.pem" -t big -C -p 0 \
        -o beginning -e -q -f '%o %S\n' -X fetch.max.bytes=8388608 -X max.partition.fetch.bytes=8388608 2>"$T/kc.err" \
        | awk '$2 == 60005' | wc -l)
    [ "$n" = 64 ] && ok || bad "kcat reads all 64 records over TLS, each its whole length" "$n $(head -3 "$T/kc.err")"
else
    echo "  SKIP: kcat is not installed; the librdkafka arm did not run"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
