#!/usr/bin/env bash
# Integration test: `recycle = <n>d` in a share file -- the bucket's lifecycle rule socketley-recycle-<share> that
# keeps what was removed or overwritten n days (NoncurrentVersionExpiration, the delete marker after it), scoped to
# the share's folder, beside the bucket's own rules; changed and removed with the file; refused with a log line on a
# bucket that keeps no versions, and made once its versioning is turned on. The buckets are made after the runtime,
# as a user makes them, and nothing but S3 asks.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the rule made only when the share file is read: a bucket made, or its versioning turned on, after that never
#     gets one until the file is edited again
#   * the rule's days, folder or delete-marker clause wrong; one share's rule for another share's folder
#   * the bucket's own rules dropped when ours are written, or ours left behind when the file no longer asks for them
#   * a bucket without versions given a rule that keeps nothing, without a word in the log; the word said every time
#     the file is looked at
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, the share file's recycle = as the bucket's lifecycle ==="
daemon_isolate drrecycle
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
F="$T/shares"
cat > "$F" <<'SHARES'
[papier]
bucket = papier
write = *
recycle = 30d
[team]
bucket = papier
prefix = team/
write = *
recycle = 7d
[alt]
bucket = alt
write = *
recycle = 5d
SHARES
drive_start drrecycle --shares "$F" --shards 2
s3 "$ANN" -o /dev/null -X PUT "$U/papier"
s3 "$ANN" -o /dev/null -X PUT "$U/alt"
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/papier?versioning"
# The bucket's own rule, which the share's must leave standing.
own='<LifecycleConfiguration><Rule><ID>logs-weg</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>90</Days></Expiration></Rule></LifecycleConfiguration>'
s3 "$ANN" -o /dev/null -X PUT -H "Content-MD5: $(printf '%s' "$own" | openssl dgst -md5 -binary | base64)" \
    --data "$own" "$U/papier?lifecycle"

lc() { s3 "$ANN" "$U/$1?lifecycle" | tr -d '\n'; }
# rule BUCKET ID: the rule of that ID, one line, or nothing.
rule() { lc "$1" | sed 's/<Rule>/\n<Rule>/g' | grep "<ID>$2</ID>"; }
# One part of a rule: its folder, its noncurrent days, whether the delete marker goes.
part() {
    case $2 in
        prefix)  sed -n 's/.*<Prefix>\([^<]*\)<\/Prefix>.*/\1/p' <<<"$1" ;;
        days)    sed -n 's/.*<NoncurrentDays>\([0-9]*\)<\/NoncurrentDays>.*/\1/p' <<<"$1" ;;
        marker)  sed -n 's/.*<ExpiredObjectDeleteMarker>\([a-z]*\)<\/ExpiredObjectDeleteMarker>.*/\1/p' <<<"$1" ;;
    esac
}
# The rules follow the file and the buckets within seconds, with nothing but S3 asking.
wait_rule() {   # wait_rule BUCKET ID WANT(present|absent|days=N)
    local _ r
    for _ in $(seq 1 60); do
        r=$(rule "$1" "$2")
        case $3 in
            present) [ -n "$r" ] && return ;;
            absent)  [ -z "$r" ] && return ;;
            days=*)  [ "$(part "$r" days)" = "${3#days=}" ] && return ;;
        esac
        sleep 0.5
    done
}

wait_rule papier socketley-recycle-papier present
r=$(rule papier socketley-recycle-papier)
check "a bucket made after the runtime gets the share's rule" "$([ -n "$r" ] && echo yes)" yes
check "its versions removed or overwritten go after 30 days" "$(part "$r" days)" 30
check "and the delete marker a removal left goes after them" "$(part "$r" marker)" true
check "over the whole bucket, the share's folder" "$(part "$r" prefix)" ""
r=$(rule papier socketley-recycle-team)
check "a share of a folder has a rule of its own, for its folder" "$(part "$r" prefix) $(part "$r" days)" "team/ 7"
check "the bucket's own rule stands beside them" "$(part "$(rule papier logs-weg)" prefix)" "logs/"

# A bucket that keeps no versions keeps nothing removed: no rule, and the log says so -- once, not at every look
# (two more looks, a few seconds apart).
for _ in 1 2 3 4 5 6; do rule alt socketley-recycle-alt >/dev/null; sleep 2; done
check "a bucket without versions gets no rule" "$(rule alt socketley-recycle-alt)" ""
check "and the log says it keeps nothing, once" \
    "$(grep -c 'recycle on a share of alt, a bucket that keeps no versions' "$SOCKETLEY_DLOG")" 1
# Turned on as the log asks, the rule follows without the file being touched.
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/alt?versioning"
for _ in $(seq 1 60); do [ -n "$(rule alt socketley-recycle-alt)" ] && break; sleep 0.5; done
check "its versioning turned on, it gets the rule" "$(part "$(rule alt socketley-recycle-alt)" days)" 5

# The file changed: the days follow; a share without recycle loses its rule, the bucket's own rule stays.
sed -i 's/^recycle = 30d$/recycle = 10d/; /^prefix = team\//{n;n;d}' "$F"
touch -d '+2 seconds' "$F"
wait_rule papier socketley-recycle-papier days=10
check "a changed recycle = changes the rule's days" "$(part "$(rule papier socketley-recycle-papier)" days)" 10
wait_rule papier socketley-recycle-team absent
check "a share whose recycle = is gone loses its rule" "$(rule papier socketley-recycle-team)" ""
check "and the bucket's own rule still stands" "$(part "$(rule papier logs-weg)" prefix)" "logs/"

# A share taken out of the file takes its rule with it.
sed -i '/^\[alt\]$/,$d' "$F"
touch -d '+4 seconds' "$F"
for _ in $(seq 1 60); do [ -z "$(rule alt socketley-recycle-alt)" ] && break; sleep 0.5; done
check "a share gone from the file leaves no rule of its bucket" "$(rule alt socketley-recycle-alt)" ""
drive_done
