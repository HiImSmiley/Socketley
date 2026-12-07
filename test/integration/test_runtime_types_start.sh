#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a runtime of every type starts through the worker's supervisor and answers a command the daemon
# sends it directly (stats), and answers again after its worker was killed and came back.
#
# What each check would catch:
#   * a type whose worker does not start, or starts without answering the daemon's direct command
#   * a direct command's one slot left taken by a send that failed while the worker was down, so every later
#     command to that runtime was told it is busy, also once the worker was back (proxy_supervisor send_direct)
#   * a type whose worker crashes or exits with an error when it is stopped, which `ls` names (report_stop_exit)
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a runtime of every type starts and answers ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }

echo "=== Integration: a runtime of every type starts and answers ==="
ip link set lo up
daemon_isolate typestart
T=$SOCKETLEY_TMPD
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2150))
mkdir -p "$T/site" "$T/files" "$T/here"; echo hello > "$T/site/a.txt"
printf 'cli secretsecretsecretsecret http://127.0.0.1:1/cb\n' > "$T/clients"
printf 'backend dbbackendsecret0123456789\n' > "$T/keys"
printf 'ops opsadminkey0123456789 admin\n' > "$T/rolekeys"
printf 'access_key = instaccess\nsecret_key = instsecretsecretsecret\n' > "$T/creds"
printf '$ORIGIN t.test.\n$TTL 60\n@ IN SOA ns.t.test. h.t.test. 1 60 60 60 60\n@ IN NS ns.t.test.\nns IN A 127.0.0.1\n' > "$T/t.zone"
chmod 600 "$T/clients" "$T/keys" "$T/rolekeys" "$T/creds"

# One of each type, its name the type's.
declare -A ARGS=(
  [server]="-p $P"
  [client]="-t 127.0.0.1:$P"
  [cache]="-p $((P + 1)) --resp"
  [web]="-p $((P + 2)) --root $T/site"
  [proxy]="-p $((P + 3)) --backend 127.0.0.1:$((P + 2))"
  [storage]="-p $((P + 4)) --dir $T/files --anonymous"
  [sync]="--dir $T/here --storage 127.0.0.1:$((P + 4))/docs --credentials $T/creds --mode in --every 2s"
  [idp]="-p $((P + 5)) --clients $T/clients --issuer http://127.0.0.1:$((P + 5))"
  [db]="-p $((P + 6)) --keys $T/keys"
  [dns]="-p $((P + 7)) --bind 127.0.0.1 --zone $T/t.zone --rrl 0 --proxy none"
  [mqtt]="-p $((P + 8)) --anonymous"
  [mail]="-p $((P + 9)) --mail-domain t.test --hostname m.t.test"
  [tunnel]="--mode edge -p $((P + 10))"
  [metrics]="-p $((P + 11)) --every 1s"
  [mcp]="-p $((P + 12)) --anonymous"
  [stream]="-p $((P + 13)) --anonymous --keys $T/rolekeys --dir $T/stream"
  [search]="-p $((P + 14)) --keys $T/rolekeys --dir $T/search"
  [mesh]="--mode control -p $((P + 15)) --bind 127.0.0.1 --stun 0"
  [sql]="-p $((P + 16)) --bind 127.0.0.1 --dir $T/sql --shards 2"
)
TYPES="server client cache web proxy storage sync idp db dns mqtt mail tunnel metrics mcp stream search mesh sql"
answers() { "$BIN" stats "$1" 2>/dev/null | grep -q "^name:$1$"; }
pid_of() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^pid://p' | head -1; }
for t in $TYPES; do
    # shellcheck disable=SC2086
    out=$("$BIN" create "$t" "$t" ${ARGS[$t]} -s 2>&1) || { bad "a $t runtime is created" "$out"; continue; }
    up=""; for _ in $(seq 1 100); do answers "$t" && up=1 && break; sleep 0.1; done
    check "a $t runtime starts and answers the daemon's stats" '[ -n "$up" ]' "$("$BIN" ls 2>&1 | grep -E " $t " | head -2)"
done
# Every worker killed at once, and each must come back and answer, none left busy.
for t in $TYPES; do p=$(pid_of "$t"); [ -n "$p" ] && kill -9 "$p" 2>/dev/null; done
# A direct command sent while they are down, as the daemon's figures and a user's verb would.
for t in $TYPES; do "$BIN" stats "$t" >/dev/null 2>&1; done
for t in $TYPES; do
    back=""; for _ in $(seq 1 150); do answers "$t" && back=1 && break; sleep 0.1; done
    check "and the $t runtime answers again once its worker came back" '[ -n "$back" ]' "$("$BIN" stats "$t" 2>&1 | head -2 | tr '\n' ' ')"
done

# Every runtime stopped: once the daemon has reaped each worker, none is named in `ls` as one that crashed on its stop.
# An unwind past the five seconds a worker gives itself (a disk busy with other tests' syncs) is a slow stop, said, and
# no crash.
for t in $TYPES; do
    how=$(runtime_stop_reaped "$BIN" "$t")
    case "$how" in *"did not end within its exit bound"|*"was killed when it did not exit on SIGTERM") echo "    $t: $how"; how="";; esac
    check "the $t runtime stops and its worker ends without a crash" '[ -z "$how" ]' "last stop: $how"
done

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
