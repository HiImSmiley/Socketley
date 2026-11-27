#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: DANE holds while a domain's exchangers are asked again. A domain's MX records count for an hour;
# when they were asked again, the domain was taken as unsigned until the answer came, and the exchangers still known
# were connected to meanwhile with no TLSA record asked: whoever stands between and breaks every checked connection had
# the waiting mail at the next question. And a route stayed for every domain ever written to.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * mail for a domain whose TLSA records name another certificate delivered once its exchangers are asked again
#   * a second connection to a DANE domain, made after the question went out again, not checked against its records
#   * a route kept for a domain nothing waits for, past the time its exchangers count
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate mail_dane_lookups
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1981)); SINK=$((SL_PORT_BASE+1982)); NS=$((SL_PORT_BASE+1983))
PIDS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: DANE holds while the exchangers are asked again ==="
cd "$T" || exit 2
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=test CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
leaf() {
    local f=$1; shift
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$f.key" -out "$f.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:%s\n' "$1" > "$f.ext"
    openssl x509 -req -in "$f.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$f.ext" -out "$f.pem" >/dev/null 2>&1
}
leaf dane mx.dane.test
leaf wrong some.other.name
spki() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -c1-64; }
DANE=$(spki dane.pem); OTHER=$(spki wrong.pem)
cd - >/dev/null || exit 2

# Asked again, each domain's exchangers are answered late and its exchanger's address at once: 0.6 s for one, which
# the question waits out, and 1.5 s for the other, past the second a question waits, so no answer comes to it.
python3 "$HERE/lib_fake_dns.py" "$NS" 0 normal \
    dane.test=MX:10:mx.dane.test dane.test=AD dane.test=MXLATE:600 mx.dane.test=127.0.0.4 \
    _${SINK}._tcp.mx.dane.test=TLSA:3:1:1:$DANE _${SINK}._tcp.mx.dane.test=AD \
    danebad.test=MX:10:mx.danebad.test danebad.test=AD danebad.test=MXLATE:1500 mx.danebad.test=127.0.0.4 \
    _${SINK}._tcp.mx.danebad.test=TLSA:3:1:1:$OTHER _${SINK}._tcp.mx.danebad.test=AD \
    p1.test=MX:10:mx.plain.test p2.test=MX:10:mx.plain.test p3.test=MX:10:mx.plain.test p4.test=MX:10:mx.plain.test \
    mx.plain.test=127.0.0.5 >/dev/null 2>&1 &
PIDS+=($!)
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
mkdir -p "$T/s4" "$T/s5"
FAKESINK_ADDR=127.0.0.4 python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/s4" --tls "$T/dane.pem" "$T/dane.key" >/dev/null 2>&1 &
PIDS+=($!)
FAKESINK_ADDR=127.0.0.5 python3 "$HERE/lib_smtp_sink.py" "$SINK" "$T/s5" >/dev/null 2>&1 &
PIDS+=($!)
for a in 4 5; do ready_tcp 127.0.0.$a "$SINK" || bad "the exchangers listen" "127.0.0.$a"; done

# A domain's exchangers count two seconds here, where they count an hour; the retries come 400 times as soon, the
# third 3.15 s after the first try, while the route of the first question is still held.
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf" SOCKETLEY_MAIL_MX_PORT="$SINK" SOCKETLEY_MAIL_LOCAL_EXCHANGERS=1 \
    SOCKETLEY_MAIL_TLS_CA="$T/ca.pem" SOCKETLEY_MAIL_LOOKUP_MS=2000 SOCKETLEY_MAIL_QUEUE_SCALE=400
daemon_start "$BIN"
"$BIN" create mail t -p "$P" --mail-domain example.test -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the mail runtime listens" "$(tail -3 "$SOCKETLEY_DLOG")"

send_to() { "$BIN" send t --from a@example.test --to "$1" --subject "to $1" --text "$2 for $1" </dev/null 2>&1 | sed -n 's/^queued //p'; }
at_sink() {
    for _ in $(seq 1 "${3:-60}"); do
        f=$(grep -l -- "$2" "$T/$1"/*.eml 2>/dev/null | head -1)
        [ -n "$f" ] && { echo "$f"; return 0; }
        sleep 0.1
    done
    return 1
}
stat_of() { "$BIN" stats t 2>/dev/null | sed -n "s/^$1://p"; }
why_of() { "$BIN" mail t show "$1" 2>/dev/null | sed -n 's/^rcpt: [^\t]*\twaiting\t//p'; }

# ─── a certificate the records do not name, across the questions asked again ─
bad_id=$(send_to u@danebad.test first)
send_to u@dane.test first >/dev/null
at_sink s4 "first for u@dane.test" >/dev/null && ok || bad "a certificate its TLSA records name is taken" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 30); do [ "$(stat_of mail_out_dane_verified)" = 1 ] && break; sleep 0.1; done
check "and counted as checked by DANE" "$(stat_of mail_out_dane_verified)" "1"
# Past the time the exchangers count and the idle connection's five seconds: a new connection, after a new question.
sleep 7
send_to u@dane.test second >/dev/null
at_sink s4 "second for u@dane.test" >/dev/null && ok || bad "the domain is sent to again" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 30); do [ "$(stat_of mail_out_dane_verified)" = 2 ] && break; sleep 0.1; done
check "the connection made after the exchangers were asked again is checked by DANE too" "$(stat_of mail_out_dane_verified)" "2"
# The mail for the domain whose records name another certificate was tried again several times meanwhile.
at_sink s4 "first for u@danebad.test" 20 >/dev/null && bad "mail is never sent to a certificate the TLSA records do not name" "sent" || ok
case "$(why_of "$bad_id")" in *4.7.5*TLSA*) ok ;; *) bad "and it waits, with why" "$(why_of "$bad_id")" ;; esac

# ─── a route is let go ──────────────────────────────────────────────────────
for d in p1 p2 p3 p4; do send_to u@$d.test plain >/dev/null; done
at_sink s5 "plain for u@p4.test" >/dev/null && ok || bad "four more domains are sent to" "$(ls "$T/s5" | wc -l)"
r0=$(stat_of mail_out_routes)
[ "${r0:-0}" -ge 4 ] && ok || bad "each has its route while it is sent to" "routes: '$r0'"
for _ in $(seq 1 150); do [ "$(stat_of mail_out_routes)" -le 2 ] 2>/dev/null && break; sleep 0.1; done
r1=$(stat_of mail_out_routes)
[ -n "$r1" ] && [ "$r1" -le 2 ] && ok || bad "and none once nothing waits for them and their exchangers count no more" "routes: '$r1'"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 9 ] || exit 1
