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

# ── a key in the middle the policy lets nobody remove ──
put_many projekt 300
check "the folder has its 300 files" "$(under projekt)" 300
cat > "$T/policy.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject",
 "Resource":"arn:aws:s3:::fotos/projekt/f0200"}]}
JSON
check "a policy refuses the removal of one file in the middle" \
    "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$T/policy.json" "$U/fotos?policy")" 204
out=$(smb "$ANN" fotos SMB3_11 'rename projekt projekt-alt')
check "the folder's rename is refused" "$(echo "$out" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "and nothing of it was renamed: every file under the old name, none under the new" \
    "$(under projekt) $(under projekt-alt)" "300 0"
s3 "$ANN" -o /dev/null -X DELETE "$U/fotos?policy"
out=$(smb "$ANN" fotos SMB3_11 'rename projekt projekt-alt')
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
    ( smbclient "//127.0.0.1/lager$round" -p "$PS" -U "$KA%$SA" -m SMB3_11 -c 'rename alt neu' > "$T/mv$round.out" 2>&1 ) &
    mv=$!
    # The last name of the folder, under its new name, as soon as the rename is under way.
    for _ in $(seq 1 200); do
        [ "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/lager$round/neu/f0001")" = 200 ] && break
        kill -0 $mv 2>/dev/null || break
    done
    s3 "$ANN" -o /dev/null -X PUT --data-binary 'a stranger' "$U/lager$round/neu/f1000"
    wait $mv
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
drive_done
