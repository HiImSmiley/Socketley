#!/usr/bin/env bash
# Integration test: the sweep of named streams whose file is gone (SOCKETLEY_STORAGE_ORPHAN_SWEEP shortens its first
# run and the age it takes): over two shards, a stream file of an id no shard's file has is removed, with a log line;
# the streams of a living file, as old, stay; one younger than the age stays too.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * streams of deleted files kept for good (the stream area grows with every file a crash left)
#   * a living file's streams swept because its id is on another shard than the sweeping one
#   * a stream swept while it may still belong to a file being made (younger than the age)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, streams whose file is gone ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate orphans
trap daemon_stop EXIT
# One sweep, 20 s after the runtime's start (a second or two later, as the sweep's tick comes), of streams older than
# 4 s: the orphan made at once is swept, the young one made a second before it stays.
SOCKETLEY_STORAGE_ORPHAN_SWEEP=20:4 daemon_start "$BIN"
drive_start orphans --shards 2
S=$(date +%s.%N)
S_NS=$(date +%s%N)
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for i in 1 2 3 4; do s3 "$ANN" -o /dev/null -X PUT --data-binary "file $i" "$U/fotos/live$i.txt"; done
echo kept > "$T/k"
for i in 1 2 3 4; do smb "$ANN" fotos SMB3 "put $T/k live$i.txt:keep" >/dev/null; done
SD="$T/d/fotos/streams"
n_live=$(find "$SD" -type f 2>/dev/null | wc -l)
check "four living files have a stream each" "$n_live" 4
# A stream of an id no file has: a copy of one under another file id.
one=$(find "$SD" -type f | head -1)
# A stream lies under streams/<the first two hex of its file id>/.
mkdir -p "$SD/01" "$SD/0f"
orphan="$SD/01/0123456789abcdef.$(basename "$one" | cut -d. -f2)"
cp "$one" "$orphan"
young="$SD/0f/0fedcba987654321.$(basename "$one" | cut -d. -f2)"
while [ "$(date +%s%N)" -lt $((S_NS + 19000000000)) ]; do sleep 0.1; done
cp "$one" "$young"
for _ in $(seq 1 30); do [ -e "$orphan" ] || break; sleep 0.5; done
check "the stream of a file no shard has is swept" "$([ -e "$orphan" ] && echo kept || echo gone)" gone
[ -e "$orphan" ] && { echo "    | $(date +%T) orphan $(stat -c '%y' "$orphan" | cut -c12-19), runtime up since $(date -d "@${S%.*}" +%T)";
                      grep -iE 'stream|sweep|orphan' "$SOCKETLEY_DLOG" | tail -4 | sed 's/^/    | /'; }
check "with a log line" "$([ "$(grep -c 'the streams of a file gone from bucket fotos removed' "$SOCKETLEY_DLOG")" -ge 1 ] && echo yes)" yes
check "a younger one stays" "$([ -e "$young" ] && echo kept || echo gone)" kept
check "and the living files' streams stay, whichever shard has the file" "$(find "$SD" -type f -name '*' ! -name '0123456789abcdef.*' ! -name '0fedcba987654321.*' | wc -l)" 4
for i in 1 2 3 4; do rm -f "$T/g"; smb "$ANN" fotos SMB3 "get live$i.txt:keep $T/g" >/dev/null; [ "$(cat "$T/g" 2>/dev/null)" = kept ] || echo "  live$i lost its stream"; done
drive_done
