#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, directories and port window, so it runs beside the others
# Integration test: a WebDAV client's Basic sign-in by a user's name and password is checked off the loop. The password
# of a login profile is kept as a scrypt hash, and app_login ran the scrypt -- tens of milliseconds -- on the loop that
# serves every other connection of the shard, for each first sign-in and for each wrong password.
#
# What each part would catch:
#   * the scrypt on the loop: twelve users' first sign-ins cost the worker's loop thread nearly all the CPU the worker
#     spent on them
#   * the sign-in broken by being answered later: a right password not 207, a wrong one not 401, a second request of
#     the same connection after a wrong one answered anything but 401
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage WebDAV, a Basic sign-in's scrypt off the loop ==="
python3 -c "import boto3" 2>/dev/null || { echo "  SKIP: boto3 is required"; exit 0; }
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
daemon_isolate davlogin
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1916))
U="http://127.0.0.1:$P1"
T="$SOCKETLEY_TMPD"
printf '[root]\nadmin = true\nAKIALOGINROOT0000000:loginrootsecretloginrootsecretloginroot0\n' > "$T/creds"
"$BIN" create storage davlogin -p "$P1" --dir "$T/d" --credentials "$T/creds" -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
python3 - "$P1" <<'PY'
import sys, boto3
from botocore.config import Config
iam = boto3.client("iam", endpoint_url="http://127.0.0.1:" + sys.argv[1], region_name="us-east-1",
                   aws_access_key_id="AKIALOGINROOT0000000", aws_secret_access_key="loginrootsecretloginrootsecretloginroot0",
                   config=Config(retries={"max_attempts": 1}))
for i in range(1, 14):
    iam.create_user(UserName="user%d" % i)
    iam.create_login_profile(UserName="user%d" % i, Password="password-of-user%d" % i)
PY
W=$(ss -ltnpH "sport = :$P1" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
[ -n "$W" ] || { echo "  FAIL [worker]: no listener found on $P1"; exit 1; }
# CPU ticks of the worker's loop thread (the thread whose id is the process's) and of every thread of it.
loop_ticks() { awk '{print $14 + $15}' "/proc/$W/task/$W/stat"; }
all_ticks() { cat /proc/$W/task/*/stat | awk '{s += $14 + $15} END {print s}'; }
code() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }
sleep 1
l0=$(loop_ticks); a0=$(all_ticks)
out=""
for i in $(seq 1 12); do out="$out$(code -u "user$i:password-of-user$i" -X PROPFIND -H 'Depth: 0' "$U/~dav/") "; done
l1=$(loop_ticks); a1=$(all_ticks)
check "twelve users sign in to WebDAV by name and password" "$out" "207 207 207 207 207 207 207 207 207 207 207 207 "
echo "  (the worker spent $((a1 - a0)) ticks on them, its loop thread $((l1 - l0)))"
check "their scrypts cost the worker CPU at all (10 ticks or more)" "$([ $((a1 - a0)) -ge 10 ] && echo yes || echo $((a1 - a0)))" yes
check "and its loop thread less than a third of it" "$([ $(( (l1 - l0) * 3 )) -lt $((a1 - a0)) ] && echo yes || echo "$((l1 - l0)) of $((a1 - a0))")" yes
check "a wrong password is 401" "$(code -u "user13:not-the-password" -X PROPFIND -H 'Depth: 0' "$U/~dav/")" 401
check "and so is the same again on one connection, then the right one is taken on it" \
    "$(curl -s -m 30 -o /dev/null -w '%{http_code} ' -u "user13:not-the-password" -X PROPFIND -H 'Depth: 0' "$U/~dav/" \
        --next -s -m 30 -o /dev/null -w '%{http_code} ' -u "user13:not-the-password" -X PROPFIND -H 'Depth: 0' "$U/~dav/" \
        --next -s -m 30 -o /dev/null -w '%{http_code}' -u "user13:password-of-user13" -X PROPFIND -H 'Depth: 0' "$U/~dav/")" \
    "401 401 207"
check "an access key and its secret sign in as before" \
    "$(code -u "AKIALOGINROOT0000000:loginrootsecretloginrootsecretloginroot0" -X PROPFIND -H 'Depth: 0' "$U/~dav/")" 207
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
