#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a client a runtime's names turned away at its TLS handshake is reported to the runtime's shield,
# and the third such hello in ten minutes bans its address.  Real clients from a second network namespace, one address
# each: openssl s_client at every runtime that names itself over TLS, and aioquic's HTTP/3 at a storage's QUIC port.
#
# What each check would catch:
#   * a runtime that counts a hello turned away (name_gate) without telling its shield, per runtime: proxy, server,
#     cache, storage, mqtt, sql and metrics (both through conn_server), stream, dns over TLS, storage over QUIC
#   * a ban for a hello that named the runtime, or before the third that did not
#   * a ban of the wrong address, or for another reason than tls_name, or told as from another runtime
#   * a script's on_report not called, or called without the hello's JA4 fingerprint, or with one of the wrong shape;
#     one client's fingerprint differing between runtimes, or a QUIC hello's not marked q
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: hellos naming none of a runtime's names ban at its shield ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
. "$HERE/lib_ready.sh"
exec 2>&1
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: hellos naming none of a runtime's names ban at its shield ==="
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
ip link set lo up
daemon_isolate shieldtls
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
B=$((SL_PORT_BASE + 1960))

# name port [starttls]: each runtime on an address of its own, which its client reaches from an address of its own.
RTS=("px $((B + 1))" "sv $((B + 2))" "ca $((B + 3))" "st $((B + 4))" "mq $((B + 5))" "sq $((B + 6)) postgres"
     "sm $((B + 7))" "mt $((B + 8))" "dn $((B + 9))")
P_DNS=$((B + 10)); P_BE=$((B + 11)); P_H3=$((B + 12)); P_DOH=$((B + 13))
host_of() { echo "10.79.0.$((10 + $1))"; }
client_of() { echo "10.79.0.$((100 + $1))"; }
H3=9   # the storage over QUIC: its own pair of addresses

unshare -n sleep 100000 &
NSB=$!
cleanup() { kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add st0 type veth peer name st1 netns "/proc/$NSB/ns/net"
ip link set st0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
inb ip link set st1 up
for i in $(seq 0 $H3); do
    ip addr add "$(host_of "$i")/24" dev st0
    inb ip addr add "$(client_of "$i")/24" dev st1
done
# Every runtime's client leaves from its own address, so a ban of one shows at that runtime alone.
for i in $(seq 0 $H3); do inb ip route add "$(host_of "$i")/32" dev st1 src "$(client_of "$i")"; done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=sv.example.org" \
    -keyout "$T/k.pem" -out "$T/c.pem" >/dev/null 2>&1
mkdir -p "$T/www" "$T/st" "$T/sh3" "$T/sm"
echo hello >"$T/www/index.html"
printf 'secret\n' | "$BIN" stream passwd "$T/users" u >/dev/null 2>&1; chmod 600 "$T/users"
printf 'admin shieldtlskey0123456789abcdef admin\n' > "$T/keys"; chmod 600 "$T/keys"
TLS=(--tls --cert "$T/c.pem" --key "$T/k.pem")
dom() { echo "--domain $1.example.org"; }

# The script writes down each report it hears and lets the ban follow its history.
cat > "$T/rule.lua" <<EOF
function on_report(address, reason, runtime, ja4)
    local f = io.open("$T/reports", "a")
    f:write(runtime .. " " .. reason .. " " .. address .. " " .. tostring(ja4) .. "\n")
    f:close()
end
EOF
daemon_start "$BIN"
"$BIN" create shield sh --lua "$T/rule.lua" -s >/dev/null 2>&1 || bad "a shield is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create server be -p "$P_BE" --bind 127.0.0.1 --http "$T/www" -s >/dev/null 2>&1
mk() {
    local i=$1 name=$2 port=$3; shift 3
    local out
    out=$("$BIN" create "$@" -p "$port" --bind "$(host_of "$i")" $(dom "$name") "${TLS[@]}" --shield sh -s 2>&1) \
        || bad "$name is made" "$out"
}
set -- ${RTS[0]}; mk 0 px "$2" proxy px --protocol http --backend "127.0.0.1:$P_BE"
set -- ${RTS[1]}; mk 1 sv "$2" server sv --http "$T/www"
set -- ${RTS[2]}; mk 2 ca "$2" cache ca --public
set -- ${RTS[3]}; mk 3 st "$2" storage st --dir "$T/st" --anonymous
set -- ${RTS[4]}; mk 4 mq "$2" mqtt mq --anonymous
set -- ${RTS[5]}; mk 5 sq "$2" sql sq --users "$T/users"
set -- ${RTS[6]}; mk 6 sm "$2" stream sm --anonymous --dir "$T/sm"
set -- ${RTS[7]}; mk 7 mt "$2" metrics mt --every 1s --keys "$T/keys"
set -- ${RTS[8]}; mk 8 dn "$P_DNS" dns dn --recursion local --proxy none --dot "$2" --doh "$P_DOH"
mk $H3 sh3 "$P_H3" storage sh3 --dir "$T/sh3" --anonymous
for i in $(seq 0 8); do
    set -- ${RTS[$i]}
    ready_tcp "$(host_of "$i")" "$2" 10 || bad "$1 listens" "$("$BIN" ls 2>&1 | tail -20)"
done
ready_tcp "$(host_of $H3)" "$P_H3" 10 || bad "sh3 listens" "$("$BIN" ls 2>&1 | tail -20)"

# hello I PORT NAME [STARTTLS]: cert when the client of runtime I is answered with a certificate, alert when not.
hello() {
    local args=(-servername "$3") out
    [ -n "${4:-}" ] && args+=(-starttls "$4")
    out=$(inb timeout 6 openssl s_client -connect "$(host_of "$1"):$2" "${args[@]}" </dev/null 2>&1)
    if grep -q "BEGIN CERTIFICATE" <<<"$out"; then echo cert
    elif grep -qiE "unrecognized name|alert number 112" <<<"$out"; then echo alert
    else echo "other: $(grep -m1 -iE 'error|alert' <<<"$out")"; fi
}
# reach I PORT: "open" when runtime I's client is accepted and kept a moment, "closed" when it is ended.
reach() {
    inb python3 -I - "$(client_of "$1")" "$(host_of "$1")" "$2" <<'EOF'
import socket, sys
s = socket.socket(); s.settimeout(2); s.bind((sys.argv[1], 0))
try:
    s.connect((sys.argv[2], int(sys.argv[3])))
    s.settimeout(0.4)
    try:
        print("closed" if s.recv(1) == b"" else "open")
    except socket.timeout:
        print("open")
except OSError:
    print("closed")
EOF
}
# why ADDRESS: the shield's word on it, asked again while a daemon busy starting runtimes has not answered.
why() { local r; for _ in 1 2 3; do r=$("$BIN" sh why "$1" 2>&1); grep -q "has not answered" <<<"$r" || break; done; echo "$r"; }
banned_at() { local r; for _ in $(seq 1 30); do r=$(reach "$1" "$2"); [ "$r" = closed ] && break; sleep 0.1; done; echo "$r"; }

for i in $(seq 0 8); do
    set -- ${RTS[$i]}
    name=$1 port=$2 st=${3:-} c=$(client_of "$i")
    out=""; for _ in 1 2 3; do out="$out$(hello "$i" "$port" "$name.example.org" "$st") "; done
    check "$name: three hellos naming it are answered" "$out" "cert cert cert "
    out=""; for _ in 1 2; do out="$out$(hello "$i" "$port" stranger.example.net "$st") "; done
    check "$name: two naming another are turned away and ban nothing" "$out$(reach "$i" "$port")" "alert alert open"
    check "$name: the third bans its address" "$(hello "$i" "$port" stranger.example.net "$st") $(banned_at "$i" "$port")" \
        "alert closed"
    has "$name: why says a hello to $name" "$(why "$c")" "banned as $c, tls_name from $name"
done

# ── storage over QUIC: the handshake turned away by aioquic's HTTP/3 ───────
if python3 -c 'import aioquic' 2>/dev/null; then
    cat >"$T/h3.py" <<'PY'
import asyncio, ssl, sys
from aioquic.asyncio import connect
from aioquic.h3.connection import H3_ALPN
from aioquic.quic.configuration import QuicConfiguration

async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, verify_mode=ssl.CERT_NONE)
    cfg.server_name = sys.argv[3]
    try:
        async with connect(sys.argv[1], int(sys.argv[2]), configuration=cfg, wait_connected=True):
            print("answered")
    except Exception:
        print("refused")

asyncio.run(asyncio.wait_for(main(), 12))
PY
    h3() { inb timeout 15 python3 "$T/h3.py" "$(host_of $H3)" "$P_H3" "$1" 2>/dev/null | tail -1; }
    check "sh3: a QUIC hello naming it is answered" "$(h3 sh3.example.org)" answered
    out=""; for _ in 1 2; do out="$out$(h3 stranger.example.net) "; done
    check "sh3: two QUIC hellos naming another ban nothing" "$out$(reach $H3 "$P_H3")" "refused refused open"
    check "sh3: the third bans its address" "$(h3 stranger.example.net) $(banned_at $H3 "$P_H3")" "refused closed"
    has "sh3: why says a hello to sh3" "$(why "$(client_of $H3)")" "tls_name from sh3"
else
    echo "  (aioquic not installed: QUIC not checked)"
fi

has "the shield counts its tls_name bans" "$("$BIN" stats sh 2>&1)" "banned_tls_name:(9|10)"

# What the script heard: the report that bans, one a runtime (the shield's own bar takes the first two), with the
# fingerprint of the hello turned away.
rep=$(cat "$T/reports" 2>/dev/null)
for i in $(seq 0 8); do
    set -- ${RTS[$i]}
    check "$1: on_report heard the third, as tls_name from $1 with a fingerprint" \
        "$(grep -cE "^$1 tls_name $(client_of "$i") t13[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}\$" <<<"$rep")" 1
done
check "openssl's hello has one fingerprint at every runtime" \
    "$(grep -E '^(px|sv|ca|st|mq|sq|sm|mt|dn) ' <<<"$rep" | awk '{print $4}' | sort -u | wc -l)" 1
if python3 -c 'import aioquic' 2>/dev/null; then
    has "a QUIC hello's fingerprint is marked q" "$(grep '^sh3 ' <<<"$rep")" "^sh3 tls_name $(client_of $H3) q13[di][0-9]{4}"
fi
drive_done
