#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a lookup made on a thread that waits for it (resolve_now) asks the loop's resolver first, as the
# runtimes' other lookups do, and the system's resolver behind it.
#
# What it would catch: getaddrinfo at these places (the CLI's stream check and git fetch, an HTTPS client, an LDAP
# link, the content scanner, mail's last way to an exchanger) asked the system's resolver alone, so a name that
# daemon.resolver's mailbox or SOCKETLEY_RESOLV_CONF's nameserver knows was no name there, and a resolver that did not
# answer held the thread for glibc's whole timeout and retries.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: names a waiting thread resolves ==="
daemon_isolate resolvenow
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1970)); NS=$((P + 1))
# Two names this nameserver alone knows.
python3 "$HERE/lib_fake_dns.py" "$NS" 0 normal kafka.test=127.0.0.1 git.test=127.0.0.1 >/dev/null 2>&1 &
DNS=$!
for _ in $(seq 1 100); do ss -Hlun "sport = :$NS" | grep -q . && break; sleep 0.05; done
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"
unset SOCKETLEY_CONFIG
trap 'kill $DNS 2>/dev/null; "$BIN" stop ev >/dev/null 2>&1; "$BIN" remove ev >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create stream ev -p "$P" --anonymous --dir "$T/data" --domain kafka.test -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -Hltn "sport = :$P" | grep -q . && break; sleep 0.1; done
has "the CLI's stream check dials the advertised name the loop's resolver knows" \
    "$("$BIN" ev check 2>&1)" "bootstrap at kafka.test:$P: answers Kafka"
out=$(SOCKETLEY_GIT_ACCESS_KEY=k SOCKETLEY_GIT_SECRET=s "$BIN" git-sync --url "git://git.test:9418/demo.git" \
    --branch main --work "$T/w" --endpoint "127.0.0.1:1" --bucket b --name n --public-only 2>&1)
has "a git fetch kept public finds the name, and refuses it for the address it has" "$out" \
    "git.test is on this machine or a private network"

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
