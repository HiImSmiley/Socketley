#!/usr/bin/env bash
# Integration test: a rename onto a file that exists, in a bucket that keeps versions (share_P76 8.2.3 step 4: the
# target noncurrent, not gone). Over SMB (smbclient rename -f) and over WebDAV (MOVE, Overwrite: T) the target then
# holds the renamed file's bytes as its current version, and what it held before is a noncurrent version of it that
# S3 lists and reads by its id; a rename onto a target without overwrite is refused and changes nothing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the target's bytes overwritten in place, or removed with all it had: no noncurrent version, or none that reads
#   * the rename's bytes not the target's current version
#   * an overwrite without the client asking for one
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, a rename onto a file in a bucket that keeps versions ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate drvren
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start drvren
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/fotos?versioning"
put() { s3 "$ANN" -o /dev/null -X PUT --data-binary "$2" "$U/fotos/$1"; }
get() { s3 "$ANN" "$U/fotos/$1"; }
# versions <key>: "<id> <latest>" a line, newest first, as ListObjectVersions gives them.
versions() {
    s3 "$ANN" "$U/fotos?versions&prefix=$1" | python3 -c '
import re, sys
x = sys.stdin.read()
for v in re.findall(r"<Version>(.*?)</Version>", x, re.S):
    if re.search(r"<Key>" + re.escape(sys.argv[1]) + r"</Key>", v):
        print(re.search(r"<VersionId>(.*?)</VersionId>", v).group(1), re.search(r"<IsLatest>(.*?)</IsLatest>", v).group(1))' "$1"
}
old_of() { versions "$1" | awk '$2 == "false" {print $1; exit}'; }

# ── over SMB ──
put a.txt "the renamed file"
put b.txt "what the target held"
smb "$ANN" fotos SMB3 'rename a.txt b.txt -f' > "$T/ren1.out"
check "over SMB the target holds the renamed file's bytes" "$(get b.txt)" "the renamed file"
check "and the old name is gone" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/a.txt")" 404
check "what the target held is a noncurrent version of it" "$(versions b.txt | awk '$2 == "false"' | wc -l)" 1
check "which S3 reads by its id" "$(s3 "$ANN" "$U/fotos/b.txt?versionId=$(old_of b.txt)")" "what the target held"

# ── over WebDAV ──
put c.txt "moved over WebDAV"
put d.txt "the other target's bytes"
check "a MOVE onto a file without Overwrite is refused" \
    "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X MOVE -H "Destination: $U/~dav/fotos/d.txt" -H 'Overwrite: F' "$U/~dav/fotos/c.txt")" 412
check "and changes nothing" "$(get d.txt) | $(versions d.txt | wc -l)" "the other target's bytes | 1"
check "with Overwrite: T it is made" \
    "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X MOVE -H "Destination: $U/~dav/fotos/d.txt" -H 'Overwrite: T' "$U/~dav/fotos/c.txt")" 204
check "the target holds the moved file's bytes" "$(get d.txt)" "moved over WebDAV"
check "and keeps what it held as a noncurrent version" "$(s3 "$ANN" "$U/fotos/d.txt?versionId=$(old_of d.txt)")" "the other target's bytes"
drive_done
