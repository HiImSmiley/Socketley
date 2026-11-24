#!/usr/bin/env bash
# Integration test: the same OpenSSH sftp batch run against OpenSSH's own sftp-server on a directory and against a
# storage's --sftp on a share, the two outputs compared line by line -- what a user sees is what OpenSSH would show.
# Then what only the share can say: the file is the bucket's object, over S3.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a request answered unlike OpenSSH's (mkdir, put, rename, ls, get, rm, rmdir, df, an error's text): a line apart
#   * a write not committed at CLOSE: S3 not reading what sftp put
#   * an overwrite kept beside the file as a conflict copy: a second name beside kept.bin, a line apart at ls -1 d
#   * a body of 1 MiB or more put over a file not the object after, or the file it replaced left behind (its commit
#     swaps the new one in and unlinks the old after): "eins" still in a file under the bucket's tmp/
#   * a key the credentials do not name taken: the stranger's batch running
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp against OpenSSH's sftp-server ==="
SERVER=""
for p in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server; do
    [ -x "$p" ] && SERVER=$p && break
done
command -v sftp >/dev/null 2>&1 && [ -n "$SERVER" ] || { echo "  SKIP: OpenSSH's sftp and sftp-server are needed"; exit 0; }
daemon_isolate drsftp
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1944))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
ssh-keygen -q -t ed25519 -N '' -f "$T/stranger"
# As drive_start makes it, with ann's SSH key in the credentials from the start (they are read again once a minute).
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n[ben]\n%s:%s\n' "$KA" "$SA" "$(cat "$T/key.pub")" "$KB" "$SB" > "$T/creds"
"$BIN" create storage drsftp -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o IdentitiesOnly=yes)
ours() { sftp -q -P "$PF" -i "$1" "${SSHO[@]}" -b "$2" ann@127.0.0.1 2>&1; }
for _ in $(seq 1 30); do printf 'ls /\n' > "$T/probe"; ours "$T/key" "$T/probe" | grep -q fotos && break; sleep 0.3; done

printf 'eins\n' > "$T/a.txt"
printf 'zwei, laenger\n' > "$T/a2.txt"
head -c 300000 /dev/urandom > "$T/big.bin"
mkdir -p "$T/ref"
# What each side is told, after its own cd into the folder it starts in: errors included (each - goes on past one).
cat > "$T/batch" <<EOF
mkdir d
put $T/a.txt d/a.txt
put $T/a2.txt d/a.txt
put $T/big.bin d/big.bin
rename d/a.txt d/b.txt
ls -1 d
get d/big.bin $T/back.bin
-get d/nothing.txt $T/none.txt
-rmdir d
rm d/b.txt
rm d/big.bin
rmdir d
ls -1
EOF
{ echo "cd /fotos"; cat "$T/batch"; } > "$T/batch.ours"
{ echo "cd $T/ref"; cat "$T/batch"; } > "$T/batch.ref"
want=$(sftp -q -D "$SERVER" -b "$T/batch.ref" 2>&1 | tail -n +2 | sed "s|$T/ref|/X|g")
got=$(ours "$T/key" "$T/batch.ours" | tail -n +2 | sed "s|/fotos|/X|g")
if [ "$got" = "$want" ]; then
    check "every line is OpenSSH's" same same
else
    check "every line is OpenSSH's" "$(diff <(echo "$want") <(echo "$got") | head -20)" same
fi
check "a file got back is the file put" "$(sha "$T/back.bin")" "$(sha "$T/big.bin")"

# What only the share can say: the bytes are the bucket's object, and a key it does not know is refused.
# And a body of 1 MiB or more put over a file: swapped into place, the file it replaced unlinked after.
head -c 2097152 /dev/urandom > "$T/huge.bin"
printf 'cd /fotos\nput %s kept.bin\nput %s kept.bin\nput %s swapped.bin\nput %s swapped.bin\n' \
    "$T/a.txt" "$T/big.bin" "$T/a.txt" "$T/huge.bin" > "$T/batch2"
ours "$T/key" "$T/batch2" >/dev/null
check "a file put over SFTP is the bucket's object" "$(s3 "$ANN" "$U/fotos/kept.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
check "a second put over the name replaced it, no conflict copy beside it" \
    "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=kept" | grep -o '<Key>[^<]*</Key>' | tr '\n' ' ')" "<Key>kept.bin</Key> "
check "a body swapped over a file is the object" "$(s3 "$ANN" "$U/fotos/swapped.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/huge.bin")"
check "the file each overwrite replaced is gone, none left in tmp/" \
    "$(find "$T/d" -type d -path '*/fotos/tmp' | grep -c .) $(find "$T/d" -path '*/fotos/tmp/*' -type f \
       -exec grep -lF --binary-files=text eins {} + 2>/dev/null | wc -l)" "1 0"
# (sftp -q quiets ssh's own refusal, so ssh is asked.)
stranger=$(ssh -T -p "$PF" -i "$T/stranger" "${SSHO[@]}" ann@127.0.0.1 < /dev/null 2>&1)
check "a key the credentials do not name is refused" \
    "$(echo "$stranger" | grep -qiE 'permission denied|authentication' && echo refused || echo "$stranger")" refused
shell=$(ssh -T -p "$PF" -i "$T/key" "${SSHO[@]}" ann@127.0.0.1 < /dev/null 2>&1; echo "exit $?")
check "a shell is refused, saying why" "$(echo "$shell" | grep -c 'file transfer (SFTP and SCP) only')$(echo "$shell" | tail -1)" "1exit 1"
drive_done
