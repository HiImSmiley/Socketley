#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: a runtime with names shows a scanner that knows only its address neither its certificate nor an
# answer. TLS's server name and a cleartext request's Host are held to --domain; --no-name-check answers every client.
#
# What each part would catch:
#   * a ClientHello with no server name, with the address as its name, or with another name answered with the
#     certificate, which names the domain -- on a proxy, a server, a cache, a storage, an mqtt, a sql (STARTTLS),
#     a stream, a metrics runtime, a dns runtime's DoT, and an entrance (a proxy without --backend) whose names are
#     its routes'
#   * the name itself, a name under a wildcard, or the name in capitals with a trailing dot, refused
#   * --no-name-check not answering every client again, on create, and through edit on a running runtime; and
#     --name-check not taking it back
#   * a runtime without names that stopped answering a client without a server name
#   * a cleartext request whose Host is the address, another name, or missing answered at all (a page, an error page,
#     a redirect naming the domain) by a proxy, a server, a storage, a web runtime, an entrance, or a --redirect-https
#     proxy without names; and the name's request no longer answered, or a CA's HTTP-01 under the right name
#   * HTTP/3 (aioquic) given a connection with no server name or with another one
#   * the strangers turned away not counted as unknown_name in stats, or missing from the metrics
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_ready.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: a stranger who names none of a runtime's names is not answered ==="
for c in openssl curl kdig; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
daemon_isolate namegate
unset SOCKETLEY_CONFIG
# A hello turned away is no failed handshake, which the report would say within the second.
export SOCKETLEY_TLS_FAILURE_REPORT_SECS=1
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=sv.example.org" \
    -addext "subjectAltName=DNS:sv.example.org,DNS:*.wsv.example.org" -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
# The entrances' own, so a name passed through shows as another certificate.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=ent.example.org" \
    -addext "subjectAltName=DNS:ent.example.org,DNS:app.example.org" -keyout "$T/ek.pem" -out "$T/ec.pem" >/dev/null 2>&1
mkdir -p "$T/www" "$T/st" "$T/st2" "$T/sm" "$T/site"
echo hello >"$T/www/index.html"
echo hello >"$T/site/index.html"
printf 'secret\n' | "$BIN" stream passwd "$T/users" u >/dev/null 2>&1; chmod 600 "$T/users"
TLS=(--tls --cert "$T/c.pem" --key "$T/k.pem")
# A runtime's names: <name>.example.org, and every name under w<name>.example.org.
dom() { echo "--domain $1.example.org,*.w$1.example.org"; }

B=$SL_PORT_BASE
P_PX=$((B + 1)); P_BE=$((B + 2)); P_SV=$((B + 3)); P_CA=$((B + 4)); P_ST=$((B + 5)); P_MQ=$((B + 6))
P_SQ=$((B + 7)); P_SM=$((B + 8)); P_MT=$((B + 9)); P_DNS=$((B + 10)); P_DOT=$((B + 11)); P_DOH=$((B + 12))
P_PLAIN=$((B + 13)); P_HSV=$((B + 14)); P_HPX=$((B + 15)); P_HST=$((B + 16)); P_HW=$((B + 17)); P_RD=$((B + 18))
P_ENT=$((B + 19)); P_EBE=$((B + 20)); P_HENT=$((B + 21)); P_OFF=$((B + 22)); P_DOQ=$((B + 23))

"$BIN" create server be -p "$P_BE" --http "$T/www" -s >/dev/null 2>&1
"$BIN" create proxy px -p "$P_PX" --protocol http --backend "127.0.0.1:$P_BE" $(dom px) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create server sv -p "$P_SV" --http "$T/www" $(dom sv) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create cache ca -p "$P_CA" $(dom ca) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create storage st -p "$P_ST" --dir "$T/st" --anonymous --domain st.example.org "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create mqtt mq -p "$P_MQ" --anonymous $(dom mq) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create sql sq -p "$P_SQ" --bind 127.0.0.1 --users "$T/users" $(dom sq) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create stream sm -p "$P_SM" --anonymous --dir "$T/sm" $(dom sm) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create metrics mt -p "$P_MT" --every 1s $(dom mt) "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create dns dn -p "$P_DNS" --bind 127.0.0.1 --recursion local --proxy none --dot "$P_DOT" --doh "$P_DOH" \
    --doq "$P_DOQ" $(dom dn) "${TLS[@]}" -s >/dev/null 2>&1
# The same with --no-name-check, and one with no names at all.
"$BIN" create server off -p "$P_OFF" --http "$T/www" $(dom off) --no-name-check "${TLS[@]}" -s >/dev/null 2>&1
"$BIN" create server plain -p "$P_PLAIN" --http "$T/www" "${TLS[@]}" -s >/dev/null 2>&1
# Cleartext HTTP: a server, a proxy, a storage, a web runtime, and a redirect to HTTPS without names of its own.
"$BIN" create server hsv -p "$P_HSV" --http "$T/www" --domain hsv.example.org -s >/dev/null 2>&1
"$BIN" create proxy hpx -p "$P_HPX" --protocol http --backend "127.0.0.1:$P_BE" --domain hpx.example.org -s >/dev/null 2>&1
"$BIN" create storage hst -p "$P_HST" --dir "$T/st2" --anonymous --domain hst.example.org -s >/dev/null 2>&1
"$BIN" create web hw -p "$P_HW" --root "$T/site" --domain hw.example.org -s >/dev/null 2>&1
"$BIN" create proxy rd -p "$P_RD" --redirect-https -s >/dev/null 2>&1
# An entrance over TLS and HTTP/3, and one in cleartext, both reaching a server by its name.
"$BIN" create server ebe -p "$P_EBE" --http "$T/www" --domain app.example.org -s >/dev/null 2>&1
"$BIN" create proxy ent -p "$P_ENT" --tls --cert "$T/ec.pem" --key "$T/ek.pem" -s >/dev/null 2>&1
"$BIN" create proxy hent -p "$P_HENT" -s >/dev/null 2>&1

for p in "$P_PX" "$P_SV" "$P_CA" "$P_ST" "$P_MQ" "$P_SQ" "$P_SM" "$P_MT" "$P_DOT" "$P_DOH" "$P_OFF" "$P_PLAIN" \
         "$P_HSV" "$P_HPX" "$P_HST" "$P_HW" "$P_RD" "$P_ENT" "$P_HENT"; do
    ready_tcp 127.0.0.1 "$p" 10 || bad "port $p listens" "$("$BIN" ls 2>&1 | tail -30)"
done

# What a hello with server name `sn` (- for none) is answered with: cert, alert (unrecognized_name), or other.
hello() {
    local p=$1 sn=$2 starttls=${3:-} args=(-noservername) out
    [ "$sn" != - ] && args=(-servername "$sn")
    [ -n "$starttls" ] && args+=(-starttls "$starttls")
    out=$(timeout 6 openssl s_client -connect "127.0.0.1:$p" "${args[@]}" </dev/null 2>&1)
    if grep -q "BEGIN CERTIFICATE" <<<"$out"; then echo cert
    elif grep -qiE "unrecognized name|alert number 112" <<<"$out"; then echo alert
    else echo "other: $(grep -m1 -iE 'error|alert' <<<"$out")"; fi
}

for rt in "px $P_PX" "sv $P_SV" "ca $P_CA" "st $P_ST" "mq $P_MQ" "sq $P_SQ postgres" "sm $P_SM" "mt $P_MT" \
          "dn $P_DOT" "dn $P_DOH"; do
    set -- $rt
    name=$1 port=$2 st=${3:-}
    check "$name:$port: no server name gets no certificate" "$(hello "$port" - "$st")" alert
    check "$name:$port: the address as the name gets none" "$(hello "$port" 127.0.0.1 "$st")" alert
    check "$name:$port: another name gets none" "$(hello "$port" other.example.com "$st")" alert
    check "$name:$port: its name gets the certificate" "$(hello "$port" "$name.example.org" "$st")" cert
done
for rt in "px $P_PX" "sv $P_SV" "ca $P_CA" "mq $P_MQ"; do
    set -- $rt
    check "$1: a name under its wildcard gets the certificate" "$(hello "$2" "a.w$1.example.org")" cert
    check "$1: the wildcard's own name gets none" "$(hello "$2" "w$1.example.org")" alert
done
check "st: a bucket's virtual host gets the certificate" "$(hello "$P_ST" b1.st.example.org)" cert
check "sv: the name in capitals with a trailing dot is the name" "$(hello "$P_SV" SV.Example.ORG.)" cert
check "--no-name-check answers a hello with no server name" "$(hello "$P_OFF" -)" cert
check "a runtime with no names answers a hello with no server name" "$(hello "$P_PLAIN" -)" cert

# DoT as resolvers ask: kdig without a name, and with the name the certificate is checked by.
for q in tls quic; do
    p=$P_DOT; [ "$q" = quic ] && p=$P_DOQ
    out=$(kdig @127.0.0.1 -p "$p" +$q +time=3 +retry=0 localhost A 2>&1)
    grep -q "status:" <<<"$out" && bad "dn: kdig +$q without a name is answered" "$(head -3 <<<"$out")" || ok
    out=$(kdig @127.0.0.1 -p "$p" +$q +tls-sni=dn.example.org +time=3 +retry=0 localhost A 2>&1)
    grep -q "status:" <<<"$out" && ok || bad "dn: kdig +$q with the name is answered" "$(head -5 <<<"$out")"
done

# Turned off and on again on a running runtime.
"$BIN" edit sv --no-name-check >/dev/null 2>&1
check "edit --no-name-check on a running runtime answers every hello" "$(hello "$P_SV" -)" cert
"$BIN" edit sv --name-check >/dev/null 2>&1
check "edit --name-check takes it back" "$(hello "$P_SV" -)" alert
"$BIN" show sv 2>/dev/null | grep -q "no.name.check" && bad "--name-check is kept" "inspect still shows it" || ok
"$BIN" show off 2>/dev/null | grep -q "no.name.check" && ok || bad "--no-name-check is kept" "$("$BIN" show off 2>&1 | head -20)"

# Cleartext HTTP: curl's 52 is an empty reply, the connection closed without a byte.
get() { # url [host]: curl's exit code and the status line it read
    local out rc
    if [ -n "${2:-}" ]; then out=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $2" "$1" 2>/dev/null)
    else out=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "$1" 2>/dev/null); fi
    rc=$?
    echo "$rc $out"
}
for rt in "hsv $P_HSV" "hpx $P_HPX" "hst $P_HST" "hw $P_HW"; do
    set -- $rt
    check "$1: a request naming the address is closed unanswered" "$(get "http://127.0.0.1:$2/")" "52 000"
    check "$1: a request naming another host is closed unanswered" "$(get "http://127.0.0.1:$2/" other.example.com)" "52 000"
    check "$1: a request naming no host is closed unanswered" \
        "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --http1.0 -H 'Host:' "http://127.0.0.1:$2/" 2>/dev/null; echo " $?")" "000 52"
    r=$(get "http://127.0.0.1:$2/index.html" "$1.example.org:$2")
    case "$r" in "0 2"*|"0 3"*|"0 4"*) ok ;; *) bad "$1: a request naming the runtime is answered" "$r" ;; esac
done
# The entrances: their names are their routes'.
for _ in $(seq 1 50); do
    [ "$(get "http://127.0.0.1:$P_HENT/index.html" app.example.org)" = "0 200" ] && break
    sleep 0.1
done
# rd has no names of its own: it sends any name on to HTTPS, where the entrance it points to judges it, and no address.
check "rd: --redirect-https does not redirect an address" "$(get "http://127.0.0.1:$P_RD/")" "52 000"
check "rd: nor a request that names no host" \
    "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --http1.0 -H 'Host:' "http://127.0.0.1:$P_RD/" 2>/dev/null; echo " $?")" "000 52"
loc=$(curl -sS -D - -o /dev/null --max-time 5 -H "Host: rd.example.org" "http://127.0.0.1:$P_RD/x" 2>/dev/null |
      tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
check "rd: a name is redirected to HTTPS" "$loc" "https://rd.example.org/x"

check "hent: a name it routes is answered" "$(get "http://127.0.0.1:$P_HENT/index.html" app.example.org)" "0 200"
check "hent: a request naming the address is closed unanswered" "$(get "http://127.0.0.1:$P_HENT/")" "52 000"
check "hent: a name it does not route is closed unanswered" "$(get "http://127.0.0.1:$P_HENT/" nope.example.org)" "52 000"
check "ent: no server name gets no certificate" "$(hello "$P_ENT" -)" alert
check "ent: a name it does not route gets none" "$(hello "$P_ENT" nope.example.org)" alert
check "ent: a name it routes gets the certificate" "$(hello "$P_ENT" app.example.org)" cert
# sv ends its own TLS with --domain, so the entrance passes its name through: sv's certificate, not the entrance's.
out=$(timeout 6 openssl s_client -connect "127.0.0.1:$P_ENT" -servername sv.example.org </dev/null 2>&1)
grep -q "^subject=.*CN *= *sv.example.org" <<<"$out" && grep -q "BEGIN CERTIFICATE" <<<"$out" && ok ||
    bad "ent: a name it passes through reaches its runtime" "$(grep -m1 -iE 'subject|error|alert' <<<"$out")"
out=$(curl -sS -k --max-time 5 --resolve "app.example.org:$P_ENT:127.0.0.1" "https://app.example.org:$P_ENT/index.html" 2>&1)
grep -q "^hello" <<<"$out" && ok || bad "ent: HTTPS by the name is answered" "$out"

# HTTP/3 through the entrance, by aioquic, with no server name, another one, and the routed one.
if python3 -c 'import aioquic' 2>/dev/null; then
    cat >"$T/h3.py" <<'PY'
import asyncio, ssl, sys
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

port, sni, authority = int(sys.argv[1]), sys.argv[2], sys.argv[3]

class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic); self.status = None; self.ev = asyncio.Event()
    def quic_event_received(self, e):
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived):
                self.status = dict(ev.headers).get(b":status", b"?").decode(); self.ev.set()

async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, verify_mode=ssl.CERT_NONE)
    cfg.server_name = None if sni == "-" else sni
    try:
        async with connect("127.0.0.1", port, configuration=cfg, create_protocol=P, wait_connected=True) as c:
            sid = c._quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority.encode()),
                                    (b":path", b"/index.html")], end_stream=True)
            c.transmit()
            await asyncio.wait_for(c.ev.wait(), 4)
            print(c.status)
    except Exception as e:
        print("refused")

asyncio.run(asyncio.wait_for(main(), 6))
PY
    h3() { timeout 8 python3 "$T/h3.py" "$P_ENT" "$1" "$2" 2>/dev/null | tail -1; }
    check "h3: no server name is refused" "$(h3 - app.example.org)" refused
    check "h3: a name it does not route is refused" "$(h3 nope.example.org nope.example.org)" refused
    check "h3: a name it routes is answered" "$(h3 app.example.org app.example.org)" 200
else
    echo "  (aioquic not installed: HTTP/3 not checked)"
fi

# Counted, not logged: in stats and in the metrics.
n=$("$BIN" stats px 2>/dev/null | sed -n 's/^unknown_name://p')
[ "${n:-0}" -ge 3 ] && ok || bad "px counts the hellos it turned away" "unknown_name=${n:-none}"
n=$("$BIN" stats hsv 2>/dev/null | sed -n 's/^unknown_name://p')
[ "${n:-0}" -ge 2 ] && ok || bad "hsv counts the requests it turned away" "unknown_name=${n:-none}"
grep -q "inbound handshake.*failed" "$SOCKETLEY_DLOG" 2>/dev/null && bad "a hello turned away is no failed handshake" \
    "$(grep -m1 'inbound handshake' "$SOCKETLEY_DLOG")" || ok

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
