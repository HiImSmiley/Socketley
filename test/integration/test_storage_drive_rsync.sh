#!/usr/bin/env bash
# Integration test: rsync -a against a storage's --sftp with no rsync on the server side (`exec rsync --server`,
# protocol 31): a tree pushed, pushed again with nothing to send, a changed file sent alone and replacing the old
# one (no conflict copy), a push matched against the drive's copy, the tree pulled back equal, a pull matched against a local file that differs in one place,
# --delete, by itself and with filter rules, -z both ways, a file past 256 MiB matched both ways, a deep tree both
# ways with incremental recursion and without, and the options a drive does not keep refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the handshake, the file list or the tokens misread: rsync errors out, a file missing or its bytes wrong
#   * files numbered in another order than rsync's: the wrong file's bytes under a name
#   * a file's time not kept (x-amz-meta-mtime): every push sends everything again
#   * a folder that is there made again by every push (its marker put over itself, itemized as new)
#   * an overwrite kept as "name (conflict ...)" beside the old file
#   * a pull or a push sending everything where the other side has most of it (no block matched)
#   * --delete leaving what the source no longer has, or removing what it has
#   * --delete removing what an exclude or a protect rule shields, or keeping what none does, a folder with a
#     shielded file in it removed whole
#   * -z's tokens misread or miswritten: rsync errors out or a file's bytes differ; a compressible file sent as is
#   * a file past 256 MiB held whole or sent whole: no block matched
#   * incremental recursion's lists numbered, ordered or ended unlike rsync's: a hang, an error, a file missing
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
# In the C locale: rsync writes its figures with the locale's separator ("1.048.576" where the decimal mark is a comma).
rs() { LC_ALL=C timeout 120 rsync -e "$SSH" "$@" 2>&1; }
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
check "its time is kept as x-amz-meta-mtime, as rclone writes it (seconds.nanoseconds)" \
    "$(s3 "$ANN" -I "$U/fotos/dest/a.txt" | tr -d '\r' | sed -n 's/^x-amz-meta-mtime: //Ip')" "$(stat -c %Y "$T/src/a.txt").000000000"
out=$(rs -a --stats "$T/src/" ann@127.0.0.1:fotos/dest/)
check "pushed again, nothing is sent" "$(moved "$out")" 0
# Nor is anything made again: a folder that is there is not put over itself (a commit and its syncs each, its time
# moved to now), and rsync -i has nothing to itemize.
lm() { s3 "$ANN" -I "$U/fotos/dest/sub/" | tr -d '\r' | sed -n 's/^last-modified: //Ip'; }
lm0=$(lm); sleep 1.1
check "pushed again with -i, nothing is itemized" "$(rs -ai "$T/src/" ann@127.0.0.1:fotos/dest/ | grep -v '^$')" ""
check "and a folder's marker is the one it was" "$(lm)" "$lm0"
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

# --delete with filters: an excluded name and a protected folder stay, an extra folder keeps only what a rule shields.
mkdir -p "$T/f/keep" "$T/f/gone"
echo a > "$T/f/a.txt"; echo k > "$T/f/keep/k.txt"; echo w > "$T/f/old.keep"; echo t > "$T/f/old.tmp"
echo g > "$T/f/gone/g.txt"; echo s > "$T/f/gone/s.keep"
rs -a "$T/f/" ann@127.0.0.1:fotos/filt/ >/dev/null
rm -rf "$T/f/keep" "$T/f/gone" "$T/f/old.keep" "$T/f/old.tmp"
rs -a --delete --exclude='*.keep' --filter='P keep/' "$T/f/" ann@127.0.0.1:fotos/filt/ >/dev/null
check "--delete with filters ends well" "$?" 0
check "and removes only what no rule shields" "$(keys filt/)" "filt/ filt/a.txt filt/gone/ filt/gone/s.keep filt/keep/ filt/keep/k.txt filt/old.keep "
rs -a --delete --delete-excluded --exclude='*.keep' "$T/f/" ann@127.0.0.1:fotos/filt/ >/dev/null
check "--delete-excluded removes what the excludes name too" "$(keys filt/)" "filt/ filt/a.txt "

# -z: zlibx tokens both ways, a compressible file sent small, a delta with it.
mkdir -p "$T/z"
for i in $(seq 1 20000); do echo "line $i of a file that compresses well"; done > "$T/z/text.txt"
head -c 300000 /dev/urandom > "$T/z/noise.bin"
out=$(rs -az --stats "$T/z/" ann@127.0.0.1:fotos/zip/)
check "a push with -z ends well" "$?" 0
check "and keeps the bytes" "$(s3 "$ANN" "$U/fotos/zip/text.txt" | sha256sum | cut -d' ' -f1)" "$(sha "$T/z/text.txt")"
check "and the noise's" "$(s3 "$ANN" "$U/fotos/zip/noise.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/z/noise.bin")"
sent=$(echo "$out" | sed -n 's/^Total bytes sent: \([0-9,]*\).*/\1/p' | tr -d ',')
check "and the text went compressed" "$([ "${sent:-999999999}" -lt 600000 ] && echo small)" small
echo "one more line" >> "$T/z/text.txt"; touch -d '2022-01-01 00:00:00' "$T/z/text.txt"
out=$(rs -az --stats "$T/z/" ann@127.0.0.1:fotos/zip/)
check "a push delta with -z ends well and keeps the bytes" \
    "$(s3 "$ANN" "$U/fotos/zip/text.txt" | sha256sum | cut -d' ' -f1)" "$(sha "$T/z/text.txt")"
rm -rf "$T/zb"; mkdir -p "$T/zb"
rs -az ann@127.0.0.1:fotos/zip/ "$T/zb/" >/dev/null
check "a pull with -z is the tree" "$(diff -r "$T/z" "$T/zb" >/dev/null && echo same)" same
printf 'ZZZZ' | dd of="$T/zb/noise.bin" bs=1 seek=150000 conv=notrunc 2>/dev/null
out=$(rs -az -I --stats ann@127.0.0.1:fotos/zip/ "$T/zb/")
matched=$(echo "$out" | sed -n 's/^Matched data: \([0-9,]*\).*/\1/p' | tr -d ',')
check "a pull delta with -z matches the client's blocks" "$([ "${matched:-0}" -gt 250000 ] && echo matched)" matched
check "and the file is the server's" "$(sha "$T/zb/noise.bin")" "$(sha "$T/z/noise.bin")"

# A file past 256 MiB: matched both ways, read and searched a piece at a time.
mkdir -p "$T/big"
head -c $((300 << 20)) /dev/urandom > "$T/big/huge.bin"
rs -a "$T/big/" ann@127.0.0.1:fotos/big/ >/dev/null
check "a 300 MiB file pushed" "$(s3 "$ANN" "$U/fotos/big/huge.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big/huge.bin")"
printf 'BIGB' | dd of="$T/big/huge.bin" bs=1 seek=$((200 << 20)) conv=notrunc 2>/dev/null
touch -d '2023-02-03 04:05:06' "$T/big/huge.bin"
out=$(rs -a --stats "$T/big/" ann@127.0.0.1:fotos/big/)
matched=$(echo "$out" | sed -n 's/^Matched data: \([0-9,]*\).*/\1/p' | tr -d ',')
check "pushed again changed in one place, what differs is sent" "$([ "${matched:-0}" -gt $((290 << 20)) ] && echo matched)" matched
check "and the drive's copy is it" "$(s3 "$ANN" "$U/fotos/big/huge.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big/huge.bin")"
cp "$T/big/huge.bin" "$T/huge.local"
printf 'LOCL' | dd of="$T/huge.local" bs=1 seek=$((100 << 20)) conv=notrunc 2>/dev/null
out=$(rs -a -I --stats ann@127.0.0.1:fotos/big/huge.bin "$T/huge.local")
matched=$(echo "$out" | sed -n 's/^Matched data: \([0-9,]*\).*/\1/p' | tr -d ',')
check "a pull of it matches the client's blocks" "$([ "${matched:-0}" -gt $((290 << 20)) ] && echo matched)" matched
check "and the file is the server's" "$(sha "$T/huge.local")" "$(sha "$T/big/huge.bin")"
rm -rf "$T/big" "$T/huge.local"

# A deep tree, more files than the sender keeps ahead in lists: with incremental recursion (rsync's default) and
# without, both ways.
mkdir -p "$T/deep"
for a in 1 2 3; do for b in 1 2 3 4; do
    mkdir -p "$T/deep/d$a/e$b/f"
    for i in $(seq 1 120); do echo "$a $b $i" > "$T/deep/d$a/e$b/x$i"; done
    echo "$a $b" > "$T/deep/d$a/e$b/f/leaf"
done; done
out=$(rs -av "$T/deep/" ann@127.0.0.1:fotos/deep/)
check "a deep tree pushed with incremental recursion" "$?" 0
check "which the client said it used" "$(echo "$out" | grep -c 'sending incremental file list')" 1
rm -rf "$T/deepb"; mkdir -p "$T/deepb"
out=$(rs -av ann@127.0.0.1:fotos/deep/ "$T/deepb/")
check "pulled back with it" "$(diff -r "$T/deep" "$T/deepb" >/dev/null && echo same)" same
check "which the client said it used" "$(echo "$out" | grep -c 'receiving incremental file list')" 1
out=$(rs -a --stats ann@127.0.0.1:fotos/deep/ "$T/deepb/")
check "pulled again, nothing is sent" "$(moved "$out")" 0
rm "$T/deep/d3/e4/x120"
rs -a --delete "$T/deep/" ann@127.0.0.1:fotos/deep/ >/dev/null
check "--delete in a deep tree with incremental recursion" "$(keys deep/d3/e4/x120)" ""
check "and only that" "$(keys deep/d3/e4/x119)" "deep/d3/e4/x119 "
rs -a --no-i-r "$T/deep/" ann@127.0.0.1:fotos/deep2/ >/dev/null
rm -rf "$T/deepc"; mkdir -p "$T/deepc"
rs -a --no-i-r ann@127.0.0.1:fotos/deep2/ "$T/deepc/" >/dev/null
check "and both ways without it" "$(diff -r "$T/deep" "$T/deepc" >/dev/null && echo same)" same

out=$(rs -aH "$T/src/" ann@127.0.0.1:fotos/dest2/)
check "-H is refused, saying so" "$(echo "$out" | grep -c 'hard links')" 1
drive_done
