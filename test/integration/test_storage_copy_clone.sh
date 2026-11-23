#!/usr/bin/env bash
# Integration test: a copy made by the file system -- S3 CopyObject and WebDAV COPY of an object whose digests are
# its source's, cloned on XFS (the two objects' files share their extents), copied by copy_file_range on ext4,
# pumped only where the copy hashes anew (a multipart source), and refused, not half made, over a quota.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a copy that is not its source byte for byte, or whose ETag is not the source's (a single-part one)
#   * a copy read and written through the process on XFS: no extent shared (stats share_moves_clone not counted)
#   * a WebDAV COPY that does not clone where S3's does, or of a file a drive wrote (8 MiB parts) read and hashed anew
#     instead, or given another ETag than the drive's file has
#   * a multipart source copied with its parts' digests for bytes they do not hold (its ETag the MD5 of the bytes)
#   * a copy over the bucket's quota that is made, or half made
#   * a shard that stops answering while a large copy runs (the copy on the loop rather than on its own thread)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage, copies made by the file system ==="
daemon_isolate cpclone
XD=""
cleanup() {
    daemon_stop
    [ -n "$XD" ] && { sudo -n umount "$XD/m" 2>/dev/null; rm -rf "$XD"; }
}
trap cleanup EXIT
daemon_start "$BIN"
XFS=""
if command -v mkfs.xfs >/dev/null 2>&1 && command -v filefrag >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    XD=$(mktemp -d /tmp/socketley-cpclone-XXXXXX)
    mkdir -p "$XD/m" && truncate -s 1G "$XD/img" && mkfs.xfs -q -m reflink=1 "$XD/img" &&
        sudo -n mount -o loop "$XD/img" "$XD/m" && sudo -n chown "$(id -u):$(id -g)" "$XD/m" &&
        ln -s "$XD/m" "$SOCKETLEY_TMPD/d" && XFS="$XD/m"
fi
[ -n "$XFS" ] || echo "  (no XFS volume could be made: the clone is not checked, only the bytes)"
DRIVE_ANN_ADMIN=1 drive_start cpclone
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c $((96 << 20)) /dev/urandom > "$T/src.bin"
s3 "$ANN" -o /dev/null -X PUT -T "$T/src.bin" "$U/fotos/src.bin"
etag() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r"' | awk -F': ' 'tolower($1) == "etag" {print $2}'; }
stat_of() { "$BIN" cpclone stats 2>/dev/null | awk -F: -v k="$1" '$1 == k {s += $2} END {print s + 0}'; }
clones0=$(stat_of share_moves_clone); clones0=${clones0:-0}
# The clones counted since the start, once they reach N: a shard's counters reach the stats a moment after its copy.
clones() { local i n=0; for i in $(seq 1 50); do n=$(( $(stat_of share_moves_clone) - clones0 )); [ "$n" -ge "$1" ] && break; sleep 0.1; done; echo "$n"; }

# A shard answering while the copy runs: a GET every 20 ms beside it, none slower than 1 s.
( worst=0; end=$((SECONDS + 4)); while [ $SECONDS -lt $end ]; do
      t=$(curl -s -o /dev/null -w '%{time_total}' "$U/" ); awk -v t="$t" -v w="$worst" 'BEGIN {exit !(t > w)}' && worst=$t
      sleep 0.02; done; echo "$worst" > "$T/worst" ) &
WP=$!
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-copy-source: /fotos/src.bin' "$U/fotos/copy.bin"
wait "$WP"
check "CopyObject: the copy is the source byte for byte" "$(s3 "$ANN" "$U/fotos/copy.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src.bin")"
check "with the source's ETag" "$(etag copy.bin)" "$(etag src.bin)"
check "the storage answered within a second while a 96 MiB copy ran" "$(awk -v w="$(cat "$T/worst")" 'BEGIN {print (w < 1.0) ? "yes" : "no (" w " s)"}')" yes
if [ -n "$XFS" ]; then
    shared=0
    for f in $(find "$XFS" -type f -size +90M); do filefrag -v "$f" 2>/dev/null | grep -q shared && shared=$((shared + 1)); done
    check "on XFS the copy was cloned: both objects' files share their extents" "$shared" 2
    check "and counted as a clone" "$(clones 1)" 1
fi
dav "$ANN" -o /dev/null -X COPY -H "Destination: $U/~dav/fotos/davcopy.bin" "$U/~dav/fotos/src.bin"
check "WebDAV COPY: the copy is the source byte for byte" "$(s3 "$ANN" "$U/fotos/davcopy.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src.bin")"
[ -n "$XFS" ] && check "and cloned too" "$(clones 2)" 2
# A file a drive wrote is of 8 MiB parts (its ETag theirs): WebDAV's COPY keeps them, so it is cloned as well.
if command -v smbclient >/dev/null 2>&1; then
    head -c $((40 << 20)) "$T/src.bin" > "$T/drv.bin"
    smb "$ANN" fotos SMB3 "put $T/drv.bin drv.bin" >/dev/null
    check "a file SMB wrote has the drive's ETag of 8 MiB parts" "$(etag drv.bin)" "$(drive_etag "$T/drv.bin")"
    dav "$ANN" -o /dev/null -X COPY -H "Destination: $U/~dav/fotos/drvcopy.bin" "$U/~dav/fotos/drv.bin"
    check "WebDAV COPY of it: its bytes" "$(s3 "$ANN" "$U/fotos/drvcopy.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/drv.bin")"
    check "and its ETag, parts and all" "$(etag drvcopy.bin)" "$(etag drv.bin)"
    check "a part of it read by its number" "$(s3 "$ANN" "$U/fotos/drvcopy.bin?partNumber=2" | sha256sum | cut -d' ' -f1)" \
        "$(tail -c +$(((8 << 20) + 1)) "$T/drv.bin" | head -c $((8 << 20)) | sha256sum | cut -d' ' -f1)"
    [ -n "$XFS" ] && check "cloned, not read and hashed anew" "$(clones 3)" 3
fi

# A multipart source: its copy hashes the bytes, so its ETag is their MD5.
if python3 -c 'import boto3' 2>/dev/null; then
    python3 - "$U" "$KA" "$SA" "$T/src.bin" <<'PY'
import sys, boto3
u, k, s, path = sys.argv[1:5]
c = boto3.client("s3", endpoint_url=u, aws_access_key_id=k, aws_secret_access_key=s, region_name="us-east-1")
data = open(path, "rb").read()[:(16 << 20)]
m = c.create_multipart_upload(Bucket="fotos", Key="mp.bin")
parts = []
for i, off in enumerate(range(0, len(data), 8 << 20), 1):
    r = c.upload_part(Bucket="fotos", Key="mp.bin", UploadId=m["UploadId"], PartNumber=i, Body=data[off:off + (8 << 20)])
    parts.append({"ETag": r["ETag"], "PartNumber": i})
c.complete_multipart_upload(Bucket="fotos", Key="mp.bin", UploadId=m["UploadId"], MultipartUpload={"Parts": parts})
PY
    s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-copy-source: /fotos/mp.bin' "$U/fotos/mpcopy.bin"
    check "a multipart source's copy has the MD5 of its bytes as ETag" "$(etag mpcopy.bin)" "$(head -c $((16 << 20)) "$T/src.bin" | md5sum | cut -d' ' -f1)"
    check "and is its bytes" "$(s3 "$ANN" "$U/fotos/mpcopy.bin" | sha256sum | cut -d' ' -f1)" "$(head -c $((16 << 20)) "$T/src.bin" | sha256sum | cut -d' ' -f1)"
fi

# Over a quota: refused, and nothing of it left.
s3 "$ANN" -o /dev/null -X PUT --data '<BucketQuota><MaxBytes>314572800</MaxBytes></BucketQuota>' "$U/fotos?quota"
code=$(s3 "$ANN" -o "$T/q.out" -w '%{http_code}' -X PUT -H 'x-amz-copy-source: /fotos/src.bin' "$U/fotos/over.bin")
check "a copy over the bucket's quota is refused" "$code" 403
check "and is not there" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/over.bin")" 404
check "a WebDAV COPY over it is 507 Insufficient Storage" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -X COPY -H "Destination: $U/~dav/fotos/over2.bin" "$U/~dav/fotos/src.bin")" 507
check "and a WebDAV PUT" "$(dav "$ANN" -o /dev/null -w '%{http_code}' -T "$T/src.bin" "$U/~dav/fotos/over3.bin")" 507
drive_done
