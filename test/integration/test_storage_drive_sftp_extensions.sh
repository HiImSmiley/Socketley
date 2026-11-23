#!/usr/bin/env bash
# Integration test: two of SFTP's OpenSSH extensions against a storage's --sftp. OpenSSH's own client with
# compression (sftp -C) takes zlib@openssh.com both ways, delayed until the sign-in as OpenSSH has it, and a
# compressible file put and fetched through it is byte-equal, through S3 too; without -C nothing is compressed.
# check-file (spoken raw over ssh -s sftp, since sftp has no command for it) gives a file's hash by name and by handle:
# the whole file's MD5 from its ETag, others read and hashed, block by block where asked.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * zlib@openssh.com not offered, or taken one way only
#   * compression begun before the sign-in (OpenSSH then fails the session)
#   * a stream that does not inflate to what was deflated: the file differs,
#     or the session ends on a MAC or decompression error
#   * check-file not answered, a hash of other bytes, blocks not cut where
#     asked, an algorithm it has not answered as one it has, or a block of a
#     byte answered with a hash of every byte (a reply of gigabytes)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, zlib@openssh.com and check-file ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's sftp is needed"; exit 0; }
daemon_isolate sftpzlib
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1976)); PF=$((SL_PORT_BASE + 1977)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
"$BIN" create storage sftpz -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o IdentitiesOnly=yes)

# Text compresses well: 6 MiB of numbered lines.
python3 -c "import sys; sys.stdout.write(''.join('line %08d of a file that compresses\n' % i for i in range(160000)))" > "$T/text"
printf 'put %s /fotos/text.txt\nget /fotos/text.txt %s\n' "$T/text" "$T/back" > "$T/batch"
sftp -C -v -P "$PF" -i "$T/key" "${SSHO[@]}" -b "$T/batch" ann@127.0.0.1 >"$T/zlib.out" 2>&1
check "the session ran" "$?" 0
check "zlib@openssh.com is taken from client to server" \
    "$(grep -c 'kex: client->server cipher: .* compression: zlib@openssh.com' "$T/zlib.out")" 1
check "and from server to client" "$(grep -c 'kex: server->client cipher: .* compression: zlib@openssh.com' "$T/zlib.out")" 1
check "a file put through it is the object S3 reads" "$(s3 "$ANN" "$U/fotos/text.txt" | sha256sum | cut -d' ' -f1)" "$(sha "$T/text")"
check "and fetched back the same" "$(sha "$T/back" 2>/dev/null)" "$(sha "$T/text")"
check "OpenSSH saw it compressed" "$(grep -cE 'compress outgoing: raw data [0-9]+, compressed [0-9]+' "$T/zlib.out")" 1

rm -f "$T/back"
sftp -v -P "$PF" -i "$T/key" "${SSHO[@]}" -b "$T/batch" ann@127.0.0.1 >"$T/plain.out" 2>&1
check "without -C nothing is compressed" "$(grep -c 'compression: none' "$T/plain.out") $(sha "$T/back" 2>/dev/null)" \
    "2 $(sha "$T/text")"

# check-file (draft-ietf-secsh-filexfer-extensions 3): by name and by handle, the whole file's MD5 from its ETag, a
# SHA-256 read and hashed, block by block where asked, and an algorithm it has not refused.
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/text" "$U/fotos/one.txt"
cf() { "$PY" "$HERE/lib_sftp_check_file.py" "$1" "$2" "$3" -- ssh -p "$PF" -i "$T/key" "${SSHO[@]}" -o LogLevel=ERROR \
    ann@127.0.0.1 2>&1; }
PY=python3
md5=$(md5sum "$T/text" | cut -d' ' -f1); sha=$(sha "$T/text")
o=$(cf /fotos/one.txt md5,sha256 0)
check "check-file-name gives the whole file's MD5" "$(sed -n 's/^name //p' <<<"$o")" "md5 $md5"
check "check-file-handle the same" "$(sed -n 's/^handle //p' <<<"$o")" "md5 $md5"
o=$(cf /fotos/one.txt sha256 0)
check "a SHA-256 is read and hashed" "$(sed -n 's/^name //p' <<<"$o")" "sha256 $sha"
blocks=$(python3 -c "import hashlib,sys; d=open(sys.argv[1],'rb').read(); print(''.join(hashlib.sha1(d[i:i+1048576]).hexdigest() for i in range(0,len(d),1048576)))" "$T/text")
check "block by block, one hash a MiB" "$(sed -n 's/^name //p' <<<"$(cf /fotos/one.txt sha1 1048576)")" "sha1 $blocks"
check "an algorithm it has not is refused (OP_UNSUPPORTED)" "$(sed -n 's/^name //p' <<<"$(cf /fotos/one.txt crc32 0)")" "status 8"
check "a file that is not there is NO_SUCH_FILE" "$(sed -n 's/^name //p' <<<"$(cf /fotos/none.txt md5 0)")" "status 2"
check "a block under 256 bytes is refused (FAILURE), not a hash of every byte" \
    "$(sed -n 's/^name //p' <<<"$(cf /fotos/one.txt md5 1)")" "status 4"
check "and so are more hashes than one reply holds (6 MiB in 256-byte SHA-512 blocks)" \
    "$(sed -n 's/^name //p' <<<"$(cf /fotos/one.txt sha512 256)")" "status 4"

drive_done
