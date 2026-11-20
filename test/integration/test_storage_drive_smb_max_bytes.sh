#!/usr/bin/env bash
# Integration test: --max-bytes holds for files written over SMB as for S3 and WebDAV PUTs (audit R12-H3). With
# --max-bytes 1M on one shard, three 5 MB files put over SMB are refused as a full disk and nothing of them is stored,
# a 300 KB one is stored; on two shards the same, and the files being written are what is held against the bound, so
# a 5 MB write never sits whole in tmp/.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the commit judging --max-bytes only with more than one shard: on one
#     shard all three 5 MB files stored, 15 MB under a 1 MB bound (before the fix)
#   * staging that reserves nothing: on two shards each 5 MB file written
#     whole into tmp/ before its commit is refused
#   * a reservation never given back: the small file refused after the big ones,
#     or after it was removed, a second small one
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, --max-bytes ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbmaxbytes
trap 'daemon_stop' EXIT
daemon_start "$BIN"

stored() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^bytes:\([0-9]*\)$/\1/p' | awk '{ s += $1 } END { print s + 0 }'; }

for shards in 1 2; do
    name=mb$shards
    drive_start "$name" --max-bytes 1M --shards "$shards"
    s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
    head -c 5000000 /dev/urandom > "$T/big"
    head -c 300000 /dev/urandom > "$T/small"
    put_status=$(s3 "$ANN" -o /dev/null -w '%{http_code}' -T "$T/big" "$U/fotos/s3big")
    check "$shards shard(s): an S3 PUT of 5 MB is 507" "$put_status" 507
    # The tmp/ high-water mark while the three are written, read beside smbclient.
    ( peak=0; while [ ! -e "$T/done" ]; do
          n=$(du -s --block-size=1 "$T/d" 2>/dev/null | cut -f1); [ "${n:-0}" -gt "$peak" ] && peak=$n; echo "$peak" > "$T/peak"; sleep 0.05
      done ) &
    watcher=$!
    out=$(smb "$ANN" fotos SMB3_11 "put $T/big b1; put $T/big b2; put $T/big b3")
    touch "$T/done"; wait "$watcher" 2>/dev/null; rm -f "$T/done"
    echo "$out" | grep -o 'NT_STATUS_[A-Z_]*' | sort | uniq -c | sed 's/^/  /'
    check "$shards shard(s): each 5 MB SMB put is refused as a full disk" \
        "$(echo "$out" | grep -c 'NT_STATUS_DISK_FULL')" 3
    check "$shards shard(s): and the runtime stores under 1 MB" "$([ "$(stored "$name")" -lt 1048576 ] && echo yes)" yes
    check "$shards shard(s): the directory never held a 5 MB file" "$([ "$(cat "$T/peak")" -lt 4000000 ] && echo yes)" yes
    check "$shards shard(s): a 300 KB file is stored" \
        "$(smb "$ANN" fotos SMB3_11 "put $T/small s1" | grep -c NT_STATUS)" 0
    check "$shards shard(s): read back whole" \
        "$(smb "$ANN" fotos SMB3_11 "get s1 $T/s1.back" >/dev/null; sha "$T/s1.back")" "$(sha "$T/small")"
    smb "$ANN" fotos SMB3_11 "del s1" >/dev/null
    check "$shards shard(s): removed, another one fits" \
        "$(smb "$ANN" fotos SMB3_11 "put $T/small s2" | grep -c NT_STATUS)" 0
    echo "  $shards shard(s): stored $(stored "$name") bytes, tmp/ peak $(cat "$T/peak") bytes of the directory"
    "$BIN" stop "$name" >/dev/null 2>&1; "$BIN" remove "$name" >/dev/null 2>&1
    rm -rf "$T/d" 2>/dev/null
done
drive_done
