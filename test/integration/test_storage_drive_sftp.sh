#!/usr/bin/env bash
# Integration test: the drives over SSH as OpenSSH's own clients use them -- sftp (ls of the shares, put, get, rename,
# mkdir, rmdir, rm, symlink, df), scp in its SFTP mode and in the old protocol (scp -O, -r, -p), a shell refused with a
# line and exit 1, the key exchange and host keys a modern client asks for, and a key not in the credentials refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a client that cannot finish the key exchange or the publickey sign-in (OpenSSH 9+ with its defaults)
#   * a listing of / that is not the user's shares, a path that leaves them with ..
#   * put/get that is not byte for byte, a file S3 does not see, a rename or a removal S3 does not see
#   * scp -O (the old protocol) that cannot send a tree or refuses -p, scp (SFTP) that cannot fetch
#   * a shell that runs, or ends without a word
#   * ssh-rsa (SHA-1) or a key nobody listed taken
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives over SFTP and SCP, with OpenSSH's clients ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's client is not installed"; exit 0; }
daemon_isolate drvsftp
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1981)); PF=$((SL_PORT_BASE + 1982)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/id" -C ann@test
ssh-keygen -q -t ed25519 -N '' -f "$T/stranger" -C nobody@test
printf '[ann]\n%s:%s\nssh_key = %s\nuid = 1000\n' "$KA" "$SA" "$(cat "$T/id.pub")" > "$T/creds"
"$BIN" create storage drvsftp -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'put over S3' "$U/fotos/early.txt"
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile="$T/known" -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR)
sf() { sftp -q -P "$PF" "${O[@]}" -i "$T/id" -b - ann@127.0.0.1 2>&1; }

check "ls / lists the user's shares" "$(echo 'ls -1 /' | sf | grep -cx '/fotos')" 1
check "a file S3 put is read" "$(echo "get /fotos/early.txt $T/early.got" | sf >/dev/null; cat "$T/early.got")" "put over S3"
head -c $((3 << 20)) /dev/urandom > "$T/big.bin"
printf 'put %s /fotos/big.bin\n' "$T/big.bin" | sf >/dev/null
check "put is byte for byte over S3" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
printf 'get /fotos/big.bin %s\n' "$T/big.got" | sf >/dev/null
check "and get back" "$(sha "$T/big.got")" "$(sha "$T/big.bin")"
printf 'rename /fotos/big.bin /fotos/moved.bin\nmkdir /fotos/dir\nsymlink /fotos/early.txt /fotos/dir/link.txt\n' | sf >/dev/null
check "rename: S3 sees the new name" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/moved.bin")" 200
check "and not the old" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/big.bin")" 404
check "a symlink is listed as one" "$(echo 'ls -l /fotos/dir' | sf | grep 'link.txt' | cut -c1)" l
check "mkdir of a folder that is there fails, as OpenSSH's sftp-server answers it" \
    "$(echo 'mkdir /fotos/dir' | sf | grep -cE 'remote mkdir "/fotos/dir": Failure|create directory: Failure')" 1
check "cd .. past / stays in /" "$(printf 'cd /fotos/../../..\npwd\n' | sf | grep -c 'Remote working directory: /$')" 1
check "df answers (statvfs)" "$(echo 'df -h /fotos' | sf | grep -cE 'Size|Avail')" 1
printf 'rm /fotos/moved.bin\nrm /fotos/dir/link.txt\nrmdir /fotos/dir\n' | sf >/dev/null
check "rm: gone over S3" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/moved.bin")" 404

mkdir -p "$T/tree/sub"; echo one > "$T/tree/one.txt"; echo two > "$T/tree/sub/two.txt"; touch -d '2020-01-02 03:04:05' "$T/tree/one.txt"
scp -q -O -r -p -P "$PF" "${O[@]}" -i "$T/id" "$T/tree" ann@127.0.0.1:/fotos/ 2>"$T/scp.err"; rc=$?
check "scp -O -r sends a tree" "$(s3 "$ANN" "$U/fotos/tree/sub/two.txt")" two
# A file's modify time is its object's own (as over SMB and NFS): -p's T record is taken, its times are not kept.
check "and -p is taken" "$rc" 0
scp -q -P "$PF" "${O[@]}" -i "$T/id" ann@127.0.0.1:/fotos/tree/one.txt "$T/one.got" 2>>"$T/scp.err"
check "scp (SFTP mode) fetches" "$(cat "$T/one.got" 2>/dev/null)" one
scp -q -O -P "$PF" "${O[@]}" -i "$T/id" ann@127.0.0.1:/fotos/tree/sub/two.txt "$T/two.got" 2>>"$T/scp.err"
check "scp -O fetches" "$(cat "$T/two.got" 2>/dev/null)" two

out=$(ssh -p "$PF" "${O[@]}" -i "$T/id" ann@127.0.0.1 2>&1 </dev/null); rc=$?
check "a shell is refused with a line" "$([ -n "$out" ] && echo said)" said
check "and exit status 1" "$rc" 1
check "a key nobody listed is refused" "$(echo 'ls /' | sftp -q -P "$PF" "${O[@]}" -i "$T/stranger" -b - ann@127.0.0.1 >/dev/null 2>&1 && echo in || echo refused)" refused
check "ssh-rsa (SHA-1 signatures) is not a host key it offers" \
    "$(ssh -p "$PF" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-rsa -o BatchMode=yes ann@127.0.0.1 true 2>&1 | grep -ciE 'no matching host key|no hostkey alg')" 1
if command -v ssh-audit >/dev/null 2>&1; then
    check "ssh-audit warns of nothing" "$(ssh-audit -p "$PF" 127.0.0.1 2>&1 | grep -cE '\(fail\)|\(warn\)')" 0
fi
drive_done
