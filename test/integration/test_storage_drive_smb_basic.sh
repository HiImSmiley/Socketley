#!/usr/bin/env bash
# Integration test: the buckets as an SMB network drive, with smbclient as the client a person would use.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a share that is not the bucket, a name that is no bucket taken as a
#     share, or a bucket the user may not list let in
#   * a share list (srvsvc on IPC$) that names a bucket its user may not list
#   * a sign-in that takes a wrong secret, or refuses the right one
#   * a file put over SMB that S3 does not read back byte for byte, or one put
#     over S3 that SMB does not
#   * a folder made, a rename and a removal that S3 does not see
#   * a dialect, 2.1, 3.0 or 3.1.1, that cannot carry the same conversation
#   * the SMB port not given up when the runtime stops
#   * a small file whose ETag is not the drive's of its bytes: its digests are taken on the shard at its close, a
#     larger one's by the hash pool
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage SMB drive ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

daemon_isolate stgsmb
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1915))
PS=$((SL_PORT_BASE + 1916))
U="http://127.0.0.1:$P1"
T="$SOCKETLEY_TMPD"
KA=AKIASMBANN0000000000; SA=smbannsecretsmbannsecretsmbannsecret000
KB=AKIASMBBEN0000000000; SB=smbbensecretsmbbensecretsmbbensecret000
cat > "$T/creds" <<CREDS
[ann]
$KA:$SA
[ben]
$KB:$SB
CREDS
"$BIN" create storage smbs -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" --shards 2 -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3() { curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$KA:$SA" "$@"; }
s3 -o /dev/null -X PUT "$U/fotos"
s3 -o /dev/null -X PUT --data-binary 'put over s3' "$U/fotos/from-s3.txt"
smb() { local proto=$1; shift; smbclient "//127.0.0.1/fotos" -p "$PS" -U "$KA%$SA" -m "$proto" -c "$*" 2>&1; }

check "a wrong secret is refused" "$(smbclient //127.0.0.1/fotos -p "$PS" -U "$KA%wrong-secret-wrong-secret" -c ls 2>&1 | grep -c NT_STATUS_LOGON_FAILURE)" 1
check "a bucket the user lists is a share of its name" "$(smb SMB3_11 ls | grep -c 'from-s3.txt')" 1
check "a name that is no bucket is no share" "$(smbclient //127.0.0.1/nope -p "$PS" -U "$KA%$SA" -c ls 2>&1 | grep -c NT_STATUS_BAD_NETWORK_NAME)" 1
check "smbclient -L lists the bucket the user may list" "$(smbclient -L 127.0.0.1 -p "$PS" -U "$KA%$SA" -m SMB3_11 2>&1 | grep -cE '^\s+fotos\s+Disk')" 1
check "and not to a user who may not" "$(smbclient -L 127.0.0.1 -p "$PS" -U "$KB%$SB" -m SMB3_11 2>&1 | grep -cE '^\s+fotos\s+Disk')" 0
check "ben's tree connect to it is refused" "$(smbclient //127.0.0.1/fotos -p "$PS" -U "$KB%$SB" -c ls 2>&1 | grep -c NT_STATUS_BAD_NETWORK_NAME)" 1

head -c 3000000 /dev/urandom > "$T/big.bin"
for proto in SMB2_10 SMB3_00 SMB3_11; do
    check "$proto: an S3 file reads back" "$(smb "$proto" "get from-s3.txt $T/got-$proto.txt" >/dev/null; cat "$T/got-$proto.txt" 2>/dev/null)" "put over s3"
    smb "$proto" "put $T/big.bin big-$proto.bin" >/dev/null
    check "$proto: a 3 MB file put over SMB is S3's byte for byte" "$(s3 "$U/fotos/big-$proto.bin" | cmp -s - "$T/big.bin" && echo same)" same
    smb "$proto" "get big-$proto.bin $T/back-$proto.bin" >/dev/null
    check "$proto: and reads back over SMB" "$(cmp -s "$T/back-$proto.bin" "$T/big.bin" && echo same)" same
done
check "a listing names the files" "$(smb SMB3_11 ls | grep -c 'from-s3.txt\|big-SMB3_11.bin')" 2
for n in 5000 8192 8193; do
    head -c "$n" /dev/urandom > "$T/s$n.bin"
    smb SMB3_11 "put $T/s$n.bin s$n.bin" >/dev/null
    want=$(python3 -c 'import hashlib, sys; d = open(sys.argv[1], "rb").read(); print(hashlib.md5(hashlib.md5(d).digest()).hexdigest() + "-1")' "$T/s$n.bin")
    check "a file of $n bytes put over SMB has the drive's ETag of its bytes" \
        "$(s3 -I "$U/fotos/s$n.bin" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: "\(.*\)"/\1/p')" "$want"
done
smb SMB3_11 "mkdir alben" >/dev/null
check "a folder made over SMB is S3's marker" "$(s3 -o /dev/null -w '%{http_code}' -I "$U/fotos/alben/")" 200
smb SMB3_11 "rename from-s3.txt alben/moved.txt" >/dev/null
check "a rename is S3's new key" "$(s3 "$U/fotos/alben/moved.txt")" "put over s3"
check "and not its old one" "$(s3 -o /dev/null -w '%{http_code}' "$U/fotos/from-s3.txt")" 404
smb SMB3_11 "del big-SMB2_10.bin" >/dev/null
check "a removal is S3's" "$(s3 -o /dev/null -w '%{http_code}' "$U/fotos/big-SMB2_10.bin")" 404
check "a folder with a file in it is not removed" "$(smb SMB3_11 "rmdir alben" | grep -c NT_STATUS_DIRECTORY_NOT_EMPTY)" 1

"$BIN" stop smbs >/dev/null 2>&1; sleep 0.5
check "the port is given up when the runtime stops" "$(ss -ltnH "sport = :$PS" | wc -l)" 0
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
