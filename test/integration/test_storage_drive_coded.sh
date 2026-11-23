#!/usr/bin/env bash
# Integration test: objects not stored as their bytes -- sealed by the bucket's default encryption (SSE-S3), sealed by
# their own request (SSE-S3 or SSE-KMS in a bucket without a default), sealed with the client's key (SSE-C), compressed
# where they lie (--compress) -- read and written through a network drive (smbclient), and over S3 after.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a drive read of a sealed or compressed object that gives its stored bytes rather than its plaintext
#   * a change through the drive to an object of a bucket that seals every object, stored open, or with the old
#     bytes around it lost (S3 reads the whole new file), or no longer sealed (its header says so)
#   * an object sealed by its own request in a bucket that seals nothing changed through the drive: it would be
#     stored open, so it is refused
#   * an SSE-C object read through the drive: only the client has its key
#   * a compressed object changed through the drive that reads back otherwise
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, sealed and compressed objects ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbcoded
trap daemon_stop EXIT
daemon_start "$BIN"
KEY="$SOCKETLEY_TMPD/sse.key"
head -c 32 /dev/urandom > "$KEY"
chmod 600 "$KEY"
drive_start smbcoded --sse-key-file "$KEY" --compress soon
for b in sealed plain; do s3 "$ANN" -o /dev/null -X PUT "$U/$b"; done
s3 "$ANN" -o /dev/null -X PUT --data '<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>' "$U/sealed?encryption"
head -c $((3 << 20)) /dev/urandom > "$T/big.bin"
sse_of() { s3 "$ANN" -I "$U/$1" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-server-side-encryption" {print $2}'; }

# The bucket's default: sealed, read through the drive as its plaintext, changed in the middle, still sealed.
s3 "$ANN" -o /dev/null -X PUT -T "$T/big.bin" "$U/sealed/a.bin"
check "a PUT into a bucket that seals every object is sealed" "$(sse_of sealed/a.bin)" AES256
smb "$ANN" sealed SMB3 "get a.bin $T/a.got" >/dev/null
check "the drive reads its plaintext" "$(sha "$T/a.got")" "$(sha "$T/big.bin")"
"$(drive_python)" - "$PS" "$KA" "$SA" <<'PY' >/dev/null 2>&1
import sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\sealed"); t.connect()
o = Open(t, "a.bin")
o.create(ImpersonationLevel.Impersonation, 0x12019F, FileAttributes.FILE_ATTRIBUTE_NORMAL, 7,
         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
o.write(b"CHANGED IN THE MIDDLE", 1 << 20)
o.close()
PY
python3 - "$T/big.bin" > "$T/want.bin" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[1 << 20:(1 << 20) + 21] = b"CHANGED IN THE MIDDLE"
sys.stdout.buffer.write(b)
PY
for _ in $(seq 1 50); do [ "$(s3 "$ANN" "$U/sealed/a.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/want.bin")" ] && break; sleep 0.2; done
check "a change in the middle through the drive: S3 reads the whole file with it" "$(s3 "$ANN" "$U/sealed/a.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/want.bin")"
check "and the object is sealed still" "$(sse_of sealed/a.bin)" AES256
smb "$ANN" sealed SMB3 "get a.bin $T/a2.got" >/dev/null
check "the drive reads the change too" "$(sha "$T/a2.got")" "$(sha "$T/want.bin")"

# Sealed by its own request in a bucket that seals nothing: read, not changed (it would be stored open).
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-server-side-encryption: AES256' --data-binary 'sealed by request' "$U/plain/req.txt"
check "an object sealed by its request is sealed" "$(sse_of plain/req.txt)" AES256
check "the drive reads its plaintext" "$(smb "$ANN" plain SMB3 "get req.txt $T/r.got" >/dev/null; cat "$T/r.got")" "sealed by request"
echo x > "$T/x"
check "the drive does not overwrite it, which would store it open" "$(smb "$ANN" plain SMB3 "put $T/x req.txt" | grep -c NT_STATUS_)" 1
check "and it is as it was" "$(s3 "$ANN" "$U/plain/req.txt")" "sealed by request"

# SSE-C: the client's key, which the drive has not.
CK=$(head -c 32 /dev/urandom | base64)
CKM=$(printf %s "$CK" | base64 -d | openssl md5 -binary | base64)
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-server-side-encryption-customer-algorithm: AES256' \
    -H "x-amz-server-side-encryption-customer-key: $CK" -H "x-amz-server-side-encryption-customer-key-MD5: $CKM" \
    --data-binary 'only with my key' "$U/plain/ssec.txt"
check "an SSE-C object is refused to the drive" "$(smb "$ANN" plain SMB3 "get ssec.txt $T/c.got" | grep -c NT_STATUS_ACCESS_DENIED)" 1

# Compressed where it lies (--compress soon): read and changed through the drive.
head -c $((2 << 20)) /dev/zero | tr '\0' 'z' > "$T/z.bin"
s3 "$ANN" -o /dev/null -X PUT -T "$T/z.bin" "$U/plain/z.bin"
for _ in $(seq 1 120); do
    [ "$("$BIN" stats smbcoded 2>/dev/null | awk -F: '$1 == "compressed_objects" {s += $2} END {print s + 0}')" -ge 1 ] && break
    sleep 0.5
done
check "the object was compressed" "$([ "$("$BIN" stats smbcoded 2>/dev/null | awk -F: '$1 == "compressed_objects" {s += $2} END {print s + 0}')" -ge 1 ] && echo yes)" yes
smb "$ANN" plain SMB3 "get z.bin $T/z.got" >/dev/null
check "the drive reads its bytes" "$(sha "$T/z.got")" "$(sha "$T/z.bin")"
printf 'tail' >> "$T/z.bin"
smb "$ANN" plain SMB3 "put $T/z.bin z.bin" >/dev/null
check "a compressed object written again through the drive reads back" "$(s3 "$ANN" "$U/plain/z.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/z.bin")"
drive_done
