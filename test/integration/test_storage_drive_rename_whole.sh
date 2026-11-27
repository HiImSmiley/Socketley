#!/usr/bin/env bash
# Integration test: a folder's rename over SMB is all of it or none of it. Its keys were renamed one after the other,
# each judged just before its own rename: a policy that refuses one key in the middle, or a rename the store refused,
# stopped it there, the client was told ACCESS_DENIED and the folder lay under both names. Every key is judged before
# the first is renamed now, and what a later failure leaves renamed is renamed back.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * keys renamed before the one the policy refuses: files under the new name after ACCESS_DENIED
#   * the refusal taking a rename that is allowed: the same folder not renamed once the policy is gone
#   * a rename that failed part way left as it was: a file put under the new name while the rename runs stops it, and
#     the folder's files lie under both names
#   * a rename a crash cut short left as it was: the worker killed at the 150th file, and the folder under both names
#     after the restart
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a folder's rename is whole ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate mvwhole
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start mvwhole
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
put_many() {   # put_many FOLDER COUNT
    seq -f '%04g' 1 "$2" | xargs -P 16 -I{} curl -s -m 60 -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" \
        -X PUT --data-binary "file {}" "$U/fotos/$1/f{}"
}
under() { s3 "$ANN" "$U/fotos?list-type=2&prefix=$1/&max-keys=1000" | grep -o '<Key>' | wc -l; }
# A rename is over when it is written down no more, whatever its client waited for: smbclient gives up after its
# timeout, the storage ends what it began.
settled() {
    for _ in $(seq 1 600); do [ -z "$(find "$T/d/.fs/tree_moves" -type f 2>/dev/null | head -1)" ] && return 0; sleep 0.2; done
    return 1
}

# ── a key in the middle the policy lets nobody remove ──
put_many projekt 300
check "the folder has its 300 files" "$(under projekt)" 300
cat > "$T/policy.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject",
 "Resource":"arn:aws:s3:::fotos/projekt/f0200"}]}
JSON
check "a policy refuses the removal of one file in the middle" \
    "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$T/policy.json" "$U/fotos?policy")" 204
out=$(smb "$ANN" fotos SMB3_11 'rename projekt projekt-alt' -t 120)
check "the folder's rename is refused" "$(echo "$out" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "and nothing of it was renamed: every file under the old name, none under the new" \
    "$(under projekt) $(under projekt-alt)" "300 0"
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos?policy"
out=$(smb "$ANN" fotos SMB3_11 'rename projekt projekt-alt' -t 120)
check "without the policy the same rename is taken" "$(echo "$out" | grep -c NT_STATUS)" 0
check "and every file is under the new name" "$(under projekt) $(under projekt-alt)" "0 300"

# ── a rename the store refuses part way: a file put under the new name while it runs ──
# Whenever the file lands -- before the rename (refused as a collision), in it (stopped and taken back) or after it
# (done) -- the folder is under one name.
split=0; stopped=0
for round in 1 2 3; do
    s3 "$ANN" -o /dev/null -X PUT "$U/lager$round"
    put_many_in() { seq -f '%04g' 1 1000 | xargs -P 16 -I{} curl -s -m 60 -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" \
        -u "$ANN" -X PUT --data-binary "file {}" "$U/lager$round/alt/f{}"; }
    put_many_in
    count() { s3 "$ANN" "$U/lager$round?list-type=2&prefix=$1/&max-keys=1000" | grep -o '<Key>' | wc -l; }
    [ "$(count alt)" = 1000 ] || { echo "  FAIL [round $round: 1000 files]: $(count alt)"; FAIL=$((FAIL+1)); continue; }
    ( smbclient "//127.0.0.1/lager$round" -p "$PS" -U "$KA%$SA" -m SMB3_11 -t 120 -c 'rename alt neu' > "$T/mv$round.out" 2>&1 ) &
    mv=$!
    # The last name of the folder, under its new name, as soon as the rename is under way.
    for _ in $(seq 1 200); do
        [ "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/lager$round/neu/f0001")" = 200 ] && break
        kill -0 $mv 2>/dev/null || break
    done
    s3 "$ANN" -o /dev/null -X PUT --data-binary 'a stranger' "$U/lager$round/neu/f1000"
    wait $mv
    settled
    a=$(count alt); n=$(count neu)
    stranger=$([ "$(s3 "$ANN" "$U/lager$round/neu/f1000")" = 'a stranger' ] && echo 1 || echo 0)
    if grep -q NT_STATUS "$T/mv$round.out"; then
        # Refused or stopped: all 1000 under the old name, under the new one the stranger's file alone.
        [ "$a" = 1000 ] && [ "$n" = "$stranger" ] || { split=$((split+1)); echo "    round $round: refused, $a under the old name and $n under the new"; }
        [ "$stranger" = 1 ] && stopped=$((stopped+1))
    else
        [ "$a" = 0 ] && [ "$n" = 1000 ] || { split=$((split+1)); echo "    round $round: done, $a under the old name and $n under the new"; }
    fi
done
check "a rename stopped part way leaves the folder under one name, in each of three rounds" "$split" 0
echo "  ($stopped of 3 rounds were stopped by the stranger's file)"

# ── the worker killed in the middle of a rename: the next start ends it ──
up() {
    for _ in $(seq 1 150); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && return 0; sleep 0.1; done
    return 1
}
# The daemon again, with the hook that kills the worker in the rename of the key named, or without it.
restart_with() {
    kill "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "$SOCKETLEY_SOCKET"
    if [ -n "$1" ]; then SOCKETLEY_STORAGE_KILL_IN_MOVE="$1" daemon_start "$BIN"; else daemon_start "$BIN"; fi
    "$BIN" start mvwhole >/dev/null 2>&1
    up
}
s3 "$ANN" -o /dev/null -X PUT "$U/absturz"
seq -f '%04g' 1 300 | xargs -P 16 -I{} curl -s -m 60 -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" \
    -X PUT --data-binary "file {}" "$U/absturz/alt/f{}"
cnt() { s3 "$ANN" "$U/absturz?list-type=2&prefix=$1/&max-keys=1000" | grep -o '<Key>' | wc -l; }
check "the folder to be renamed through a crash has its 300 files" "$(cnt alt)" 300
if restart_with "removed:alt/f0150"; then
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
    timeout 30 smbclient //127.0.0.1/absturz -p "$PS" -U "$KA%$SA" -m SMB3_11 -c 'rename alt neu' >/dev/null 2>&1
    check "the worker was killed in the rename" "$(grep -c 'killed in a rename' "$SOCKETLEY_DLOG")" 1
    restart_with "" || check "the runtime came back after the kill" down up
    # The start ends what was written down: forward, or back where a file would not go on.
    settled
    whole=$(cnt alt)-$(cnt neu)
    check "after the restart the folder is whole under one of its names" \
        "$([ "$whole" = 0-300 ] || [ "$whole" = 300-0 ] && echo yes || echo "$whole")" yes
    at=$([ "$whole" = 0-300 ] && echo neu || echo alt)
    check "each file with its bytes" "$(s3 "$ANN" "$U/absturz/$at/f0007") $(s3 "$ANN" "$U/absturz/$at/f0299")" "file 0007 file 0299"
    check "and nothing is left written down" "$(find "$T/d/.fs/tree_moves" -type f 2>/dev/null | wc -l)" 0
else
    check "the runtime came back with the kill hook" down up
fi
drive_done
