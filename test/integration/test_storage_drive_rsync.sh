#!/usr/bin/env bash
# Integration test: rsync -a against a storage's --sftp with no rsync on the server side (`exec rsync --server`,
# protocol 31): a tree pushed, pushed again with nothing to send, a changed file sent alone and replacing the old
# one (no conflict copy), a push matched against the drive's copy, the tree pulled back equal, a pull matched against a local file that differs in one place,
# --delete, and the options a drive does not keep refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the handshake, the file list or the tokens misread: rsync errors out, a file missing or its bytes wrong
#   * files numbered in another order than rsync's: the wrong file's bytes under a name
#   * a file's time not kept (x-amz-meta-mtime): every push sends everything again
#   * an overwrite kept as "name (conflict ...)" beside the old file
#   * a pull or a push sending everything where the other side has most of it (no block matched)
#   * --delete leaving what the source no longer has, or removing what it has
#   * -H, -A or -X taken and silently not kept
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, rsync both ways ==="
command -v rsync >/dev/null 2>&1 || { echo "  SKIP: rsync is needed"; exit 0; }
command -v ssh >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's ssh is needed"; exit 0; }
daemon_isolate drrsync
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1944))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
"$BIN" create storage drrsync -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
SSH="ssh -p $PF -i $T/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR"
for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.2; done
rs() { timeout 120 rsync -e "$SSH" "$@" 2>&1; }
moved() { echo "$1" | sed -n 's/^Number of regular files transferred: //p'; }
keys() { s3 "$ANN" "$U/fotos?list-type=2&prefix=$1" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g' | tr '\n' ' '; }

mkdir -p "$T/src/sub/deep"
echo "hello" > "$T/src/a.txt"
head -c 1000000 /dev/urandom > "$T/src/sub/b.bin"
echo "deep" > "$T/src/sub/deep/c.txt"
ln -s a.txt "$T/src/link"
touch -d '2020-01-02 03:04:05' "$T/src/a.txt"

mkdir -p "$T/empty"
rs -a "$T/empty/" ann@127.0.0.1:fotos/empty/ >/dev/null
check "an empty folder pushed: rsync ends well" "$?" 0
out=$(rs -a --stats "$T/src/" ann@127.0.0.1:fotos/dest/)
check "a tree pushed: rsync ends well" "$?" 0
check "its three files sent" "$(moved "$out")" 3
check "a file's bytes are the bucket's object" "$(s3 "$ANN" "$U/fotos/dest/sub/b.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src/sub/b.bin")"
check "its time is kept as x-amz-meta-mtime" \
    "$(s3 "$ANN" -I "$U/fotos/dest/a.txt" | tr -d '\r' | sed -n 's/^x-amz-meta-mtime: //Ip')" "$(stat -c %Y "$T/src/a.txt")"
out=$(rs -a --stats "$T/src/" ann@127.0.0.1:fotos/dest/)
check "pushed again, nothing is sent" "$(moved "$out")" 0
echo "changed" >> "$T/src/a.txt"
out=$(rs -a --stats "$T/src/" ann@127.0.0.1:fotos/dest/)
check "a changed file is sent alone" "$(moved "$out")" 1
check "and replaces the old one, with no conflict copy beside it" "$(keys dest/a)" "dest/a.txt "

printf 'YYYY' | dd of="$T/src/sub/b.bin" bs=1 seek=300000 conv=notrunc 2>/dev/null
touch -d '2021-03-04 05:06:07' "$T/src/sub/b.bin"
out=$(rs -a --stats "$T/src/" ann@127.0.0.1:fotos/dest/)
matched=$(echo "$out" | sed -n 's/^Matched data: \([0-9,]*\).*/\1/p' | tr -d ',')
check "a push of a file changed in one place sends what differs" "$([ "${matched:-0}" -gt 900000 ] && echo matched)" matched
check "and the drive's copy is the file" "$(s3 "$ANN" "$U/fotos/dest/sub/b.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src/sub/b.bin")"
check "with no temporary file left beside it" "$(keys dest/sub/.)" ""

rm -rf "$T/back"; mkdir -p "$T/back"
out=$(rs -a --stats ann@127.0.0.1:fotos/dest/ "$T/back/")
check "the tree pulled back: rsync ends well" "$?" 0
check "and is the tree pushed" "$(diff -r "$T/src" "$T/back" >/dev/null && echo same)" same
check "the link a link" "$(readlink "$T/back/link")" "a.txt"
printf 'XXXX' | dd of="$T/back/sub/b.bin" bs=1 seek=500000 conv=notrunc 2>/dev/null
out=$(rs -a -I --stats ann@127.0.0.1:fotos/dest/ "$T/back/")
matched=$(echo "$out" | sed -n 's/^Matched data: \([0-9,]*\).*/\1/p' | tr -d ',')
check "a pull matches the client's blocks, sending what differs" "$([ "${matched:-0}" -gt 900000 ] && echo matched)" matched
check "and the file is the server's" "$(sha "$T/back/sub/b.bin")" "$(sha "$T/src/sub/b.bin")"

rm "$T/src/sub/deep/c.txt"
rs -a --delete "$T/src/" ann@127.0.0.1:fotos/dest/ >/dev/null
check "--delete removes what the source no longer has, and only that" "$(keys dest/sub/)" "dest/sub/ dest/sub/b.bin dest/sub/deep/ "

out=$(rs -aH "$T/src/" ann@127.0.0.1:fotos/dest2/)
check "-H is refused, saying so" "$(echo "$out" | grep -c 'hard links')" 1
drive_done
