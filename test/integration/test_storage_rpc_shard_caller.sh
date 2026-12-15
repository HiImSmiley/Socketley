#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a runtime of four shards asks a storage of four as the runtime it is, not as the shard that asked.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the bucket the mail runtime made tagged socketley:runtime=m#0, the shard's name, whose '#' S3 refuses in a tag
#     value, so storage's other shards log that the tagging does not parse and keep no owner for the bucket
#   * mail's other shards refused the bucket their runtime made ("reaches only a bucket of its own"), so a message
#     taken on any shard but the first is never stored
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate storage_rpc_shard_caller
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2274)); PI=$((SL_PORT_BASE+2275)); PS=$((SL_PORT_BASE+2276))
trap daemon_stop EXIT

echo "=== Integration: a sharded runtime asks a sharded storage as itself ==="
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --bind 127.0.0.1 --domain auth.example.test -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --bind 127.0.0.1 --dir "$T/data" --access-key AKIASHARDCALLER \
    --secret-key shardcallersecret0123456789 --shards 4 -s >/dev/null 2>&1
"$BIN" idp-user auth add u1 --password password-of-u1 >/dev/null 2>&1
"$BIN" create mail m -p "$P" --bind 127.0.0.1 --mail-domain example.test --idp auth --storage st --shards 4 -s \
    >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$P") 2>/dev/null && break; sleep 0.1; done
# Mail comes once the shards are settled, as it does to a running runtime: a shard, not the start, makes the bucket.
sleep 2
SENT=$(python3 - "$P" <<'PY'
import smtplib, sys
n = 0
try:
    s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=20)
    for i in range(16):
        s.sendmail("a@x.test", ["u1@example.test"], "From: a@x.test\r\nTo: u1@example.test\r\nSubject: m%d\r\n\r\nbody %d\r\n" % (i, i))
        n += 1
    s.quit()
except Exception as e:
    print("error", repr(e)[:200], file=sys.stderr)
print(n)
PY
)
[ "$SENT" = 16 ] && ok "sixteen messages are taken" || bad "sixteen messages are taken" "taken: $SENT"

stored=0
for _ in $(seq 1 100); do
    stored=$("$BIN" stats m 2>/dev/null | awk -F: '$1 == "mail_stored" { n += $2 } END { print n + 0 }')
    [ "$stored" -ge 16 ] && break
    sleep 0.1
done
[ "$stored" = 16 ] && ok "every message is stored" || bad "every message is stored" "stored $stored of 16"

tag=$(cat "$T/data/mail/tagging" 2>/dev/null)
case "$tag" in
    *"<Key>socketley:runtime</Key><Value>m</Value>"*) ok "the bucket is the runtime's, not a shard's" ;;
    *) bad "the bucket is the runtime's, not a shard's" "tagging: ${tag:-none}" ;;
esac
if grep -q "does not parse here" "$SOCKETLEY_DLOG"; then
    bad "every storage shard takes the tagging" "$(grep -m1 "does not parse here" "$SOCKETLEY_DLOG")"
else
    ok "every storage shard takes the tagging"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
