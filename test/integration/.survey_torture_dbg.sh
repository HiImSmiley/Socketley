#!/usr/bin/env bash
# Survey: each smb2 suite of the P1 list against a drive, the subtests' results kept.
set -uo pipefail
BIN=$(pwd)/bin/Release/socketley
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"; . "$HERE/lib_ports.sh"; . "$HERE/lib_drive.sh"
exec 2>&1
daemon_isolate survt; trap daemon_stop EXIT; daemon_start "$BIN"
drive_start survt
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
echo "$PS" > "$OUT/port"; sleep 4
TB=/home/jonasschenk.linux/socketley-perf/storage/tools/samba-4.23/bin/smbtorture
OUT=${OUT:?}
for s in ${SUITES:?}; do
    echo "== $s"
    timeout ${PER:-300} "$TB" //127.0.0.1/fotos -p "$PS" -U "${KA}%${SA}" --option=torture:sharedelay=1000 \
        --format=subunit -d ${TDBG:-0} "$s" > "$OUT/$s.subunit" 2>"$OUT/$s.err"
    echo "rc=$?"
    grep -cE "^success:" "$OUT/$s.subunit"; grep -cE "^(failure|error):" "$OUT/$s.subunit"
done
