#!/usr/bin/env bash
# Integration test: a device's id is a credential, and no log holds it.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
# The id comes in the path of a DoH request (/dns-query/<id>) and as the first label of a DoT or DoQ client's SNI. It
# is asked every way a client sends it -- DoH through the entrance over HTTP/1.1, HTTP/2 and HTTP/3, DoH to the
# runtime directly, a path past the id, a method DoH refuses, an id that is no device's, DoT and DoQ by SNI -- and then
# every file the daemon, the entrance and the resolver write is searched for it: the daemon's log, the query logs, the
# state directory, the temporary directory. The policy file names it, as it must; nothing else may. The device's name
# stands in the query log for it.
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

echo "=== Integration: a device's id in no log ==="
for c in curl kdig openssl python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_device_log
T="$SOCKETLEY_TMPD"
RS="home home-proxy"
cleanup() {
    for r in $RS $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in $RS $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
GATE=8443 DOH=8053

cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=lab CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=doh.home.lab" -keyout s.key -out s.csr \
    >/dev/null 2>&1
printf 'subjectAltName=DNS:doh.home.lab,DNS:*.home.lab,DNS:*.doh.home.lab\n' > s.ext
openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile s.ext -out s.pem >/dev/null 2>&1
cd - >/dev/null || exit 2

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
ID=k7m2q9x4w8r3t6y5u1i0o2p4a6
printf 'group kids block-answer=nxdomain\ndevice tablet %s group=kids\n' "$ID" > "$T/p.policy"
printf '||ads.example.lab^\n' > "$T/ads.txt"
"$BIN" create proxy home-proxy -p "$GATE" --tls --cert "$T/s.pem" --key "$T/s.key" -s >/dev/null 2>&1
"$BIN" create dns home -p 53 --bind 127.0.0.1 --zone home.lab --publish 127.0.0.1 --proxy-port "$GATE" \
    --recursion local --doh "$DOH" --domain doh --dot 853 --doq 853 --tls --cert "$T/s.pem" --key "$T/s.key" \
    --blocklist "$T/ads.txt" --policy "$T/p.policy" -s >/dev/null 2>&1
lab_wait 127.0.0.1 "$DOH" tcp || { echo "  FATAL: --doh never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
{ cat /etc/hosts; echo "127.0.0.1 doh.home.lab"; } > "$T/hosts" && mount --bind "$T/hosts" /etc/hosts 2>/dev/null
b64=$(python3 -c '
import base64, struct
q = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0) + b"\x03ads\x07example\x03lab\x00" + struct.pack("!HH", 1, 1)
print(base64.urlsafe_b64encode(q).decode().rstrip("="))')
code=""
for _ in $(seq 1 100); do
    code=$(curl -s --max-time 5 --cacert "$T/ca.pem" -o /dev/null -w '%{http_code}' --http2 \
        "https://doh.home.lab:$GATE/dns-query/$ID?dns=$b64")
    [ "$code" = 200 ] && break; sleep 0.1
done
expect "DoH through the entrance with the id, over HTTP/2" "$code" 200
expect "and the device is its group's (NXDOMAIN)" "$(curl -s --max-time 5 --cacert "$T/ca.pem" --http2 \
    "https://doh.home.lab:$GATE/dns-query/$ID?dns=$b64" | python3 -c 'import sys; m=sys.stdin.buffer.read(); print(m[3] & 15)')" 3
curl -s --max-time 5 --cacert "$T/ca.pem" --http1.1 -o /dev/null "https://doh.home.lab:$GATE/dns-query/$ID?dns=$b64"
curl -s --max-time 5 --cacert "$T/ca.pem" -o /dev/null -X POST -H 'Content-Type: text/plain' --data x \
    "https://doh.home.lab:$GATE/dns-query/$ID"
curl -s --max-time 5 --cacert "$T/ca.pem" -o /dev/null "https://doh.home.lab:$GATE/dns-query/$ID/more?dns=$b64"
curl -s --max-time 5 --cacert "$T/ca.pem" -o /dev/null -X PUT "https://doh.home.lab:$GATE/dns-query/${ID}x"
# The resolver's own DoH port answers its --domain alone, as the entrance asks it.
curl -s --max-time 5 -o /dev/null -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query/$ID?dns=$b64"
curl -s --max-time 5 -o /dev/null -H "Host: doh.home.lab" "http://127.0.0.1:$DOH/dns-query/$ID?dns=%%%"
if python3 -c 'import aioquic.h3.connection' 2>/dev/null; then
    python3 - "$T/ca.pem" "$GATE" "$ID" "$b64" <<'PY' >/dev/null 2>&1
import asyncio, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.quic.configuration import QuicConfiguration
ca, gate, did, b64 = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic)
    def quic_event_received(self, e):
        self.h3.handle_event(e)
async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="doh.home.lab")
    cfg.load_verify_locations(ca)
    async with connect("127.0.0.1", gate, configuration=cfg, create_protocol=P) as c:
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"doh.home.lab"),
                                (b":path", ("/dns-query/%s?dns=%s" % (did, b64)).encode())], end_stream=True)
        c.transmit()
        await asyncio.sleep(1)
asyncio.run(main())
PY
fi
kdig +tls +tls-ca="$T/ca.pem" +tls-hostname=doh.home.lab +tls-sni="$ID.doh.home.lab" +time=5 +retry=0 \
    @127.0.0.1 -p 853 ads.example.lab A >/dev/null 2>&1
kdig +quic +tls-ca="$T/ca.pem" +tls-hostname=doh.home.lab +tls-sni="$ID.doh.home.lab" +time=5 +retry=0 \
    @127.0.0.1 -p 853 ads.example.lab A >/dev/null 2>&1
sleep 2

# Every file written by now: the daemon's log, the query logs, the state, the temporary directory.
found=$( { grep -rlaF "$ID" "$HOME" "$T" "$SOCKETLEY_DLOG" 2>/dev/null; } | grep -vF "$T/p.policy" | sort -u)
expect "no log or file but the policy holds the id" "$found" ""
expect "the policy itself still names it" "$(grep -c "$ID" "$T/p.policy")" 1
log=$("$BIN" home log --limit 200 2>/dev/null)
expect "the query log names the device instead" "$(grep -o 'device=[a-z]*' <<<"$log" | sort -u)" "device=tablet"
expect "for DoH, DoT and DoQ alike" \
    "$(grep 'q=ads.example.lab. .*device=tablet' <<<"$log" | grep -o 'proto=[a-z]*' | sort -u | tr '\n' ' ')" \
    "proto=doh proto=doq proto=dot "
expect "and the log the verb prints holds no id either" "$(grep -c "$ID" <<<"$log")" 0

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
