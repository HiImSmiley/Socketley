#!/usr/bin/env bash
# Integration test: a rename without a copy (WebDAV MOVE) killed at each of its steps -- the old key's header naming
# the new one, the second name in tmp/, the new owner's commit, the old name's removal -- and at a commit between its
# rename and its journal record; after the restart the file is under exactly one of its names, byte for byte, over
# four shards (SOCKETLEY_STORAGE_KILL_IN_MOVE, SOCKETLEY_STORAGE_KILL_AFTER_RENAME).
# A small body, a record of the segment log, is killed at the same steps of its rename: after its mark, after the
# new key's commit, after the old key's removal.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file lost by a crash mid-rename (under neither name), or doubled (under both)
#   * a file under one name with another's bytes, or cut short
#   * a listing that names it twice, or a name whose GET is 404
#   * a runtime that does not come back after the worker died
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage, a rename killed at each of its steps ==="
daemon_isolate mvcrash
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start mvcrash --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for step in slot link committed removed commit; do
    for i in 1 2 3; do
        head -c $((70000 + i)) /dev/urandom > "$T/$step-$i.bin"
        s3 "$ANN" -o /dev/null -X PUT -T "$T/$step-$i.bin" "$U/fotos/k$step/f$i.bin"
        # A small body is a record of the segment log, renamed by a mark in it rather than a slot of a file.
        head -c $((2000 + i)) /dev/urandom > "$T/$step-s$i.bin"
        s3 "$ANN" -o /dev/null -X PUT -T "$T/$step-s$i.bin" "$U/fotos/k$step/s$i.bin"
        [ "$step" = commit ] && s3 "$ANN" -o /dev/null -X PUT --data-binary "old $i" "$U/fotos/kcommit/new$i.bin"
    done
done

up() {
    for _ in $(seq 1 150); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && return 0; sleep 0.1; done
    return 1
}
# The daemon again with the hook set for `step`, the storage restarted by it.
restart_with() {
    kill "$SOCKETLEY_DPID" 2>/dev/null; wait "$SOCKETLEY_DPID" 2>/dev/null
    daemon_sweep "$SOCKETLEY_SOCKET"
    if [ "$1" = commit ]; then
        SOCKETLEY_STORAGE_KILL_AFTER_RENAME="kcommit/" daemon_start "$BIN"
    elif [ -n "$1" ]; then
        SOCKETLEY_STORAGE_KILL_IN_MOVE="$1:k$1/" daemon_start "$BIN"
    else
        daemon_start "$BIN"
    fi
    "$BIN" start mvcrash >/dev/null 2>&1
    up
}

for step in slot link committed removed commit; do
    restart_with "$step" || { check "the runtime came back before the $step kill" down up; continue; }
    for i in 1 2 3; do
        if [ "$step" = commit ]; then
            # A commit killed after its rename: the drive's overwrite of a key under kcommit/ (S3 put its old bytes
            # before the hook was set, so the drive's one commit is the close's).
            smb "$ANN" fotos SMB3 "put $T/$step-$i.bin kcommit\\new$i.bin" >/dev/null 2>&1
        else
            dav "$ANN" -o /dev/null -X MOVE -H "Destination: $U/~dav/fotos/k$step/moved$i.bin" "$U/~dav/fotos/k$step/f$i.bin"
        fi
        sleep 0.3
        "$BIN" stop mvcrash >/dev/null 2>&1; "$BIN" start mvcrash >/dev/null 2>&1; up
        [ "$step" = commit ] && continue
        dav "$ANN" -o /dev/null -X MOVE -H "Destination: $U/~dav/fotos/k$step/smoved$i.bin" "$U/~dav/fotos/k$step/s$i.bin"
        sleep 0.3
        "$BIN" stop mvcrash >/dev/null 2>&1; "$BIN" start mvcrash >/dev/null 2>&1; up
    done
    restart_with "" || { check "the runtime came back after the $step kill" down up; continue; }
    for i in 1 2 3 s1 s2 s3; do
        [ "$step" = commit ] && [ "${i#s}" != "$i" ] && continue
        want=$(sha "$T/$step-$i.bin")
        if [ "$step" = commit ]; then
            names="kcommit/new$i.bin"
        elif [ "${i#s}" != "$i" ]; then
            names="k$step/$i.bin k$step/smoved${i#s}.bin"
        else
            names="k$step/f$i.bin k$step/moved$i.bin"
        fi
        found=0; good=0
        for n in $names; do
            got=$(s3 "$ANN" -w '\n%{http_code}' "$U/fotos/$n" | tail -1)
            if [ "$got" = 200 ]; then
                found=$((found + 1))
                body=$(s3 "$ANN" "$U/fotos/$n" | sha256sum | cut -d' ' -f1)
                # Killed after its rename, the overwrite is whole or not made: the new bytes or the old.
                if [ "$body" = "$want" ] || { [ "$step" = commit ] && [ "$body" = "$(printf 'old %s' "$i" | sha256sum | cut -d' ' -f1)" ]; }; then
                    good=$((good + 1))
                fi
            fi
        done
        if [ "$step" = commit ]; then
            check "kill after a commit's rename ($i): the file is there, the new bytes or the old, whole" "$found $good" "1 1"
        else
            check "kill at $step ($i): the file under exactly one name" "$found" 1
            check "kill at $step ($i): byte for byte" "$good" 1
        fi
    done
    check "the listing names no key twice" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=k$step/" | grep -o '<Key>[^<]*</Key>' | sort | uniq -d | wc -l)" 0
done
drive_done
