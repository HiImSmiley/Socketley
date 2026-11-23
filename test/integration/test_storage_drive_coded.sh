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
#   * an object sealed by its own request in a bucket that seals nothing changed in its middle through the drive: it
#     would be stored open, so it is refused (a whole new file over it is a new object, as an S3 PUT without the header)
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
# Over HTTPS: S3 takes a client's own key (SSE-C) only over TLS.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" -keyout "$SOCKETLEY_TMPD/tls.key" -out "$SOCKETLEY_TMPD/tls.pem" >/dev/null 2>&1
DRIVE_CA="$SOCKETLEY_TMPD/tls.pem"
drive_start smbcoded --sse-key-file "$KEY" --compress 1s --tls --cert "$SOCKETLEY_TMPD/tls.pem" --key "$SOCKETLEY_TMPD/tls.key"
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

# Sealed by its own request in a bucket that seals nothing: read, not changed in place (it would be stored open).
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-server-side-encryption: AES256' --data-binary 'sealed by request' "$U/plain/req.txt"
check "an object sealed by its request is sealed" "$(sse_of plain/req.txt)" AES256
check "the drive reads its plaintext" "$(smb "$ANN" plain SMB3 "get req.txt $T/r.got" >/dev/null; cat "$T/r.got")" "sealed by request"
mid=$("$(drive_python)" - "$PS" "$KA" "$SA" <<'PY' 2>&1
import sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\plain"); t.connect()
o = Open(t, "req.txt")
try:
    o.create(ImpersonationLevel.Impersonation, 0x12019F, FileAttributes.FILE_ATTRIBUTE_NORMAL, 7,
             CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
    o.write(b"CHANGED", 3)
    o.close()
    print("taken")
except Exception as e:
    print("%x" % getattr(e, "status", 1))
PY
)
check "a change in its middle through the drive is refused (it would be stored open)" "$(tail -1 <<<"$mid")" c00000bb
check "and it is as it was" "$(s3 "$ANN" "$U/plain/req.txt")" "sealed by request"
echo x > "$T/x"
smb "$ANN" plain SMB3 "put $T/x req.txt" >/dev/null
check "a whole new file over it is that file, stored as S3 stores a PUT without the header" "$(s3 "$ANN" "$U/plain/req.txt")" x

# SSE-C: the client's key, which the drive has not.
CK=$(head -c 32 /dev/urandom | base64)
CKM=$(printf %s "$CK" | base64 -d | openssl md5 -binary | base64)
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-server-side-encryption-customer-algorithm: AES256' \
    -H "x-amz-server-side-encryption-customer-key: $CK" -H "x-amz-server-side-encryption-customer-key-MD5: $CKM" \
    --data-binary 'only with my key' "$U/plain/ssec.txt"
check "the SSE-C object is stored (over TLS)" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -H 'x-amz-server-side-encryption-customer-algorithm: AES256' \
    -H "x-amz-server-side-encryption-customer-key: $CK" -H "x-amz-server-side-encryption-customer-key-MD5: $CKM" "$U/plain/ssec.txt")" 200
got=$(smb "$ANN" plain SMB3 "get ssec.txt $T/c.got")
check "an SSE-C object is refused to the drive" "$(grep -c NT_STATUS_ACCESS_DENIED <<<"$got")" 1
grep -q NT_STATUS_ACCESS_DENIED <<<"$got" || { sed 's/^/    | /' <<<"$got" | head -3; echo "    | got $(wc -c < "$T/c.got" 2>/dev/null) bytes"; }

# Compressed where it lies (--compress 1s): read and changed through the drive.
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
