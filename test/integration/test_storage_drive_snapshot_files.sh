#!/usr/bin/env bash
# Integration test: a share's named snapshots (`socketley <storage> snapshot <share> <name> [remove]`, `snapshots`) as
# its files show them.
# A snapshot of a share whose bucket keeps versions is a moment the share's Previous Versions list (SMB's
# ENUMERATE_SNAPSHOTS, smbclient's allinfo) and an @GMT path reads the files as they were then, while the share
# itself shows them as they are; `snapshots` lists it; a name that is none, one taken already, and a bucket that keeps
# no versions are refused, saying why; removed, `snapshots` no longer lists it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the verb not reaching shard 0's file, or `snapshots` not reading it
#   * the snapshot's moment not among the share's Previous Versions, or an
#     @GMT path at it reading the file as it is now
#   * a snapshot of a bucket without versions taken (it would keep nothing)
#   * a version's moment the second it began in, before the version (its @GMT
#     path then finds nothing)
#   * a removed snapshot still listed
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a share's named snapshots in its files' Previous Versions ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate snapfiles
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start snapdrv
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/plain"
s3 "$ANN" -o /dev/null -X PUT --data-binary \
    '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>' \
    "$U/fotos?versioning"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'as it was' "$U/fotos/a.txt"
sleep 1.1
out=$("$BIN" snapdrv snapshot fotos vor-umbau 2>&1)
check "a snapshot of a share whose bucket keeps versions is taken" "$out" ""
sleep 1.1
s3 "$ANN" -o /dev/null -X PUT --data-binary 'as it is' "$U/fotos/a.txt"

line=$("$BIN" snapdrv snapshots 2>&1 | grep vor-umbau)
check "snapshots lists it with its share and bucket" "$(awk '{print $1, $2, $5, $6}' <<<"$line")" "fotos vor-umbau fotos /"
at=$(awk '{print $3, $4}' <<<"$line")
gmt="@GMT-$(date -u -d "$at" +%Y.%m.%d-%H.%M.%S 2>/dev/null)"
check "the share's Previous Versions hold its moment" \
    "$(smb "$ANN" fotos SMB3_11 'allinfo a.txt' | grep -c -- "$gmt")" 1
check "and every moment listed is one the file can be read at" \
    "$(smb "$ANN" fotos SMB3_11 'allinfo a.txt' | grep -c 'pathinfo(@GMT.*failed')" 0
smb "$ANN" fotos SMB3_11 "get $gmt\\a.txt $T/then.txt" >/dev/null
check "an @GMT path at it reads the file as it was" "$(cat "$T/then.txt" 2>/dev/null)" "as it was"
smb "$ANN" fotos SMB3_11 "get a.txt $T/now.txt" >/dev/null
check "and the share shows it as it is" "$(cat "$T/now.txt" 2>/dev/null)" "as it is"

check "a name that is none is refused" "$("$BIN" snapdrv snapshot fotos 'bad name' 2>&1 | grep -c "a snapshot's name is")" 1
check "a name taken already is refused" "$("$BIN" snapdrv snapshot fotos vor-umbau 2>&1 | grep -c 'already')" 1
check "a bucket that keeps no versions is refused, saying why" \
    "$("$BIN" snapdrv snapshot plain eins 2>&1 | grep -c 'keeps no versions')" 1
check "a share that is not there is refused" "$("$BIN" snapdrv snapshot nirgends eins 2>&1 | grep -c 'no share nirgends')" 1

check "removed, it is gone from the list" \
    "$("$BIN" snapdrv snapshot fotos vor-umbau remove 2>&1; "$BIN" snapdrv snapshots 2>&1 | grep -c vor-umbau)" 0

drive_done
