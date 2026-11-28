#!/usr/bin/env bash
# suite: isolated -- its own user namespace with several uids, mount and network namespaces, daemon and state
# Integration test: a daemon run as root keeps the runtimes whose state directory the package's postinst handed to
# the service account (chown -R socketley:socketley on every upgrade), as an upgrade in a container does.
#
# What each check would catch:
#   * a mesh coordination refusing its own state directory once the service account owns it ("not a directory of
#     this user's alone"), so a root daemon lost its network on every package upgrade
#   * the same for a metrics runtime, whose store checks its directory the same way
#   * another user's directory taken as root's: only the service account's is
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    # Root inside, and the uids of /etc/subuid beside it, so a directory can belong to a second account.
    if ! unshare --map-root-user --map-auto -mn true 2>/dev/null; then
        echo "=== Integration: root keeps the state the service account was handed ==="
        echo "  SKIP: no user namespace with subordinate uids here (/etc/subuid, newuidmap)"
        exit 0
    fi
    exec unshare --map-root-user --map-auto -mn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if eval "$2"; then ok; else bad "$1" "${3:-$2}"; fi; }

echo "=== Integration: root keeps the state the service account was handed ==="
ip link set lo up
daemon_isolate rootstate
T=$SOCKETLEY_TMPD
unset SOCKETLEY_CONFIG
# The service account, 991 here as the package's useradd picks it, and a user who is not it.
SVC=991; OTHER=1500
cp /etc/passwd "$T/passwd"
printf 'socketley:x:%d:%d::/nonexistent:/usr/sbin/nologin\nsomeone:x:%d:%d::/nonexistent:/usr/sbin/nologin\n' \
    $SVC $SVC $OTHER $OTHER >> "$T/passwd"
mount --bind "$T/passwd" /etc/passwd
# The system state directory, as the package installs it.
mkdir -p "$T/varlib"
mount --bind "$T/varlib" /var/lib 2>/dev/null || { echo "  SKIP: /var/lib cannot be covered here"; echo "=== Results: 0 passed, 0 failed ==="; exit 0; }
trap 'daemon_stop' EXIT
PC=$((SL_PORT_BASE + 2140))
PM=$((SL_PORT_BASE + 2141))
# Where this daemon keeps its runtimes: /var/lib/socketley when installed, else under HOME, keyed to its socket.
state_root() { for d in /var/lib/socketley "$HOME/.local/share/socketley"; do compgen -G "$d/runtimes*" >/dev/null && { echo "$d"; return; }; done; }
# A stop that keeps the run's directory, which daemon_stop deletes with its daemon.
halt() { kill "$SOCKETLEY_DPID" 2>/dev/null; for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done; daemon_sweep "$SOCKETLEY_SOCKET"; }

daemon_start "$BIN"
"$BIN" create mesh net --mode control -p "$PC" --bind 127.0.0.1 --stun 0 -s >/dev/null 2>&1
"$BIN" create metrics met -p "$PM" --every 1s -s >/dev/null 2>&1
for _ in $(seq 1 50); do "$BIN" stats net 2>/dev/null | grep -q '^prefix4:' && break; sleep 0.1; done
before=$("$BIN" stats net 2>/dev/null | grep -E '^prefix[46]:' | sort | tr '\n' ' ')
check "a coordination runs as root and names its network" '[ -n "$before" ]' "$("$BIN" stats net 2>&1 | head -5)"
halt

# What the package's postinst does on an upgrade: the whole state tree to the service account.
R=$(state_root)
check "the state tree is where the daemon keeps it" '[ -n "$R" ]' "$(ls -la /var/lib "$HOME/.local/share" 2>&1 | head)"
chown -R $SVC:$SVC "$R"
daemon_start "$BIN"
for _ in $(seq 1 100); do "$BIN" stats net 2>/dev/null | grep -q '^prefix4:' && break; sleep 0.1; done
after=$("$BIN" stats net 2>/dev/null | grep -E '^prefix[46]:' | sort | tr '\n' ' ')
check "the coordination comes back with its network once the service account owns its directory" \
    '[ -n "$after" ] && [ "$after" = "$before" ]' "before '$before' after '$after'; $("$BIN" ls 2>&1 | grep -E 'net|met'); $(grep -E 'alone|failed' "$SOCKETLEY_DLOG" | tail -3)"
check "and so does the metrics runtime" '"$BIN" ls 2>/dev/null | grep -E "^\S+\s+met\s" | grep -q " Up "' "$("$BIN" ls 2>&1 | grep met)"
halt

# Another user's directory is still not root's.
chown -R $OTHER:$OTHER "$R"
daemon_start "$BIN"
sleep 2
check "a directory another user owns is still refused" '! "$BIN" stats net 2>/dev/null | grep -q "^prefix4:"' "$("$BIN" ls 2>&1 | grep net)"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
