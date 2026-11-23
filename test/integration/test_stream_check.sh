#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# `socketley <stream> check`: every port a client is given dialled as a client dials it -- the SASL mechanisms each
# offers, PLAIN on a cleartext port marked, over TLS the version, whether the certificate names the advertised host
# and whether this machine trusts its issuer, a name that does not resolve said so -- and one port only under
# --no-cluster.
#
# What each part would catch:
#   * a shard's broker port not checked, or checked under --no-cluster where clients never dial it
#   * the mechanisms read wrong, or PLAIN on a cleartext port not pointed out
#   * a certificate for another name passing, or an IP-address certificate failing for its own address
#   * a check that fails and still exits 0
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: socketley <stream> check ==="
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is required"; exit 0; }
daemon_isolate streamcheck
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1960))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
up() { for q in "$@"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
printf 'pencil-long-enough\n' | "$BIN" stream passwd "$T/users" alice >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$T/l.key" -out "$T/l.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=address-only -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$T/i.key" -out "$T/i.crt" >/dev/null 2>&1

# Cleartext, two shards, --users: three ports, each with the SCRAM and PLAIN mechanisms.
"$BIN" create stream plain -p "$P" --shards 2 --users "$T/users" --dir "$T/p" -s >/dev/null 2>&1 || bad "plain is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" $((P + 1)) $((P + 2))
out=$("$BIN" plain check 2>&1); rc=$?
[ $rc = 0 ] && ok || bad "check of a healthy stream exits 0" "rc=$rc $out"
[ "$(grep -c ': answers Kafka, SASL ' <<<"$out")" = 3 ] && ok || bad "the bootstrap port and both brokers answer Kafka" "$out"
grep -q "^broker 1 at 127.0.0.1:$((P + 2)): answers Kafka" <<<"$out" && ok || bad "broker 1 is checked on its own port" "$out"
grep -q 'SCRAM-SHA-256' <<<"$out" && grep -q 'SCRAM-SHA-512' <<<"$out" && grep -q 'PLAIN (PLAIN on a cleartext port: only from this machine)' <<<"$out" \
    && ok || bad "the mechanisms are listed, PLAIN on cleartext marked" "$out"

# --no-cluster: one port.
"$BIN" create stream one -p $((P + 10)) --shards 2 --no-cluster --anonymous --dir "$T/o" -s >/dev/null 2>&1
up $((P + 10))
out=$("$BIN" one check 2>&1)
[ "$(grep -c 'answers Kafka' <<<"$out")" = 1 ] && grep -q 'no SASL mechanism offered' <<<"$out" && ok \
    || bad "--no-cluster dials one port, anonymous offers no mechanism" "$out"

# TLS with a certificate for localhost, advertised as localhost: named, not trusted (self-signed).
"$BIN" create stream tl -p $((P + 20)) --anonymous --tls --cert "$T/l.crt" --key "$T/l.key" --domain localhost --dir "$T/t" -s >/dev/null 2>&1 \
    || bad "tl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up $((P + 20))
out=$("$BIN" tl check 2>&1); rc=$?
grep -q 'bootstrap at localhost:'$((P + 20))': TLS TLSv1.3, the certificate names localhost, and this machine does not trust it' <<<"$out" \
    && ok || bad "TLS: the version, the name and the issuer not trusted" "$out"
grep -q 'answers Kafka' <<<"$out" && ok || bad "and over TLS it answers Kafka" "$out"
# The same certificate advertised under another name: does not name it, exit 1.
"$BIN" create stream tw -p $((P + 30)) --anonymous --tls --cert "$T/l.crt" --key "$T/l.key" --domain 127.0.0.1 --dir "$T/w" -s >/dev/null 2>&1
up $((P + 30))
out=$("$BIN" tw check 2>&1); rc=$?
[ $rc = 1 ] && grep -q 'the certificate does not name 127.0.0.1' <<<"$out" && ok || bad "a certificate for another name fails, exit 1" "rc=$rc $out"
# An IP-address certificate for the address it is advertised under passes the name check (tw gives the domain up).
"$BIN" stop tw >/dev/null 2>&1; "$BIN" remove tw >/dev/null 2>&1
"$BIN" create stream tip -p $((P + 40)) --anonymous --tls --cert "$T/i.crt" --key "$T/i.key" --domain 127.0.0.1 --dir "$T/i" -s >/dev/null 2>&1
up $((P + 40))
out=$("$BIN" tip check 2>&1); rc=$?
grep -q 'the certificate names 127.0.0.1' <<<"$out" && ok || bad "an IP certificate names its address" "rc=$rc $out"
# A domain that does not resolve.
"$BIN" create stream nx -p $((P + 50)) --anonymous --domain no-such-host.invalid --dir "$T/n" -s >/dev/null 2>&1
up $((P + 50))
out=$("$BIN" nx check 2>&1); rc=$?
[ $rc = 1 ] && grep -q 'no-such-host.invalid:'$((P + 50))': the name does not resolve here' <<<"$out" && ok \
    || bad "an advertised name that does not resolve is said so, exit 1" "rc=$rc $out"
out=$("$BIN" nope check 2>&1); rc=$?
[ $rc = 1 ] && ok || bad "check of no such runtime is exit 1" "rc=$rc $out"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
