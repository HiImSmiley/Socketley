#!/usr/bin/env bash
# Integration test: files read over NFS, SFTP and S3 while their SMB writers' commits land are read whole and right --
# the case test_storage_drive_smb_read_while_committed.sh holds down for SMB readers, through every other way in. 64 fio
# jobs write a 16 MiB file each with crc32c headers over 16 kernel cifs mounts of a 4-shard runtime (one connection
# each, no fsync); at once after, while the files are committed, they are copied out of an NFS mount, over SFTP
# (rclone) and over S3 GET. Once all is committed, the files as S3 has them then must verify whole (fio's crc32c), and
# every copy made before must be a state of its file the writes passed through: fio lays a file out at its whole size
# first and writes each block of it once, so an earlier commit is the final file with blocks not written yet still
# zero -- each 512-byte sector of a copy is its final bytes or zero, never another's bytes. Four rounds.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a reader of another protocol given bytes from the wrong place, a header's or another file's: a sector of a copy
#     neither its final bytes nor zero, or a copy longer than its file
#   * a commit that lands wrong: the final files not verifying whole, or a writer's commit taken for another client's
#     change and kept beside the file as a conflict copy, the file left an earlier commit of it
#     (`j3.33 (conflict AKIADRIVEANN00000000 ...).0` in the share)
#   * a read refused while the commit lands: an NFS copy, an SFTP copy or an S3 GET that failed
#
# Needs root to mount (sudo -n), cifs-utils, nfs client, fio and rclone; SKIP without them.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, files read over NFS, SFTP and S3 while their SMB writers' commits land ==="
for t in fio mount.cifs mount.nfs4 rclone; do
    command -v "$t" >/dev/null 2>&1 || { echo "  SKIP: $t is not installed"; exit 0; }
done
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs sudo -n"; exit 0; }
daemon_isolate rdcommit
MNTS=()
cleanup() { for m in "${MNTS[@]}"; do sudo -n umount -l "$m" 2>/dev/null; done; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); PF=$((SL_PORT_BASE + 1949)); PN=$((SL_PORT_BASE + 1950))
U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
printf '[fotos]\nbucket = fotos\nfrom   = 127.0.0.0/8\nsquash = %s\n' "$KA" > "$T/shares"
"$BIN" create storage rdcommit -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" --nfs "127.0.0.1:$PN" --shares "$T/shares" --shards 4 -s > "$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for p in "$PS" "$PF" "$PN"; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
for i in $(seq 1 16); do
    m="$T/mnt$i"; mkdir -p "$m"
    sudo -n mount -t cifs //127.0.0.1/fotos "$m" -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,sign,cache=none,actimeo=0,nobrl,nosharesock,uid=$(id -u),gid=$(id -g),noperm" \
        || { echo "  FAIL [mount]: cifs mount $i failed"; exit 1; }
    MNTS+=("$m")
done
NM="$T/nfs"; mkdir -p "$NM"
sudo -n mount -t nfs4 127.0.0.1:/fotos "$NM" -o "vers=4.2,port=$PN,proto=tcp,hard,timeo=600,actimeo=0" \
    || { echo "  FAIL [mount]: the NFS mount failed"; exit 1; }
MNTS+=("$NM")
export RCLONE_CONFIG_SKL_TYPE=sftp RCLONE_CONFIG_SKL_HOST=127.0.0.1 RCLONE_CONFIG_SKL_PORT="$PF" \
       RCLONE_CONFIG_SKL_USER=ann RCLONE_CONFIG_SKL_KEY_FILE="$T/key" RCLONE_CONFIG_SKL_SHELL_TYPE=none \
       RCLONE_CONFIG_SKL_DISABLE_HASHCHECK=true RCLONE_CONFIG=/dev/null
dirs=$(printf '%s:' "${MNTS[@]:0:16}" | sed 's/:$//')
verify() {   # verify <dir> <out> <name>: fio's crc32c check of the 64 files of job name <name> there, whole
    fio --name="$3" --directory="$1" --rw=read --bs=1M --numjobs=64 --size=16M --verify=crc32c --verify_state_load=0 \
        --group_reporting > "$2" 2>&1
}
bad_of() { grep -ci 'verify.*bad\|bad magic\|crc32c.*wanted' "$1"; }
# states <final dir> <copy dir>: the copies that are no state their file passed through, by name: a sector that is
# neither the final file's there nor zero.
states() {
    python3 - "$1" "$2" <<'PY'
import os, sys
final, copies = sys.argv[1], sys.argv[2]
zero = bytes(512)
for name in sorted(os.listdir(copies)):
    if not os.path.exists(os.path.join(final, name)):
        print("%s: a name the writers never wrote" % name)
        continue
    with open(os.path.join(copies, name), "rb") as c, open(os.path.join(final, name), "rb") as f:
        got, want = c.read(), f.read()
    if len(got) > len(want):
        print("%s: %d bytes, more than the final file's %d" % (name, len(got), len(want)))
        continue
    bad = [i for i in range(0, len(got), 512) if got[i:i + 512] != want[i:i + 512] and got[i:i + 512] != zero[:len(got[i:i + 512])]]
    if bad:
        print("%s: %d sectors neither the final bytes nor zero, the first at %d" % (name, len(bad), bad[0]))
PY
}
# early <copy dir>: how many copies were an earlier state, not yet the final file -- a reader that came while commits landed.
early() { local n=0 c; for c in "$1"/*; do [ -f "$c" ] && ! cmp -s "$c" "$T/final/${c##*/}" && n=$((n + 1)); done; echo $n; }
final_bad=0; mixed=0; failed=0; no_room=0
for r in 1 2 3 4; do
    # A name of its own each round, so no file has a version from a round before.
    fio --name="j$r" --directory="$dirs" --ioengine=libaio --direct=1 --rw=write --bs=1M --iodepth=8 --numjobs=64 --size=16M \
        --verify=crc32c --do_verify=0 --verify_state_save=0 > "$T/w$r.out" 2>&1
    rm -rf "$T/nfs-c" "$T/sftp" "$T/s3" "$T/final"; mkdir -p "$T/nfs-c" "$T/sftp" "$T/s3" "$T/final"
    # The three readers at once, while the writers' commits land.
    ( for j in $(seq 0 63); do cp "$NM/j$r.$j.0" "$T/nfs-c/" 2>> "$T/nfs$r.err" || echo "cp j$r.$j.0" >> "$T/nfs$r.err"; done ) &
    nf=$!
    ( rclone --contimeout 10s --timeout 120s copy --transfers 16 --include "j$r.*" skl:/fotos "$T/sftp" > "$T/rc$r.out" 2>&1
      echo "rc=$?" >> "$T/rc$r.out" ) &
    rf=$!
    seq 0 63 | xargs -P 16 -I{} curl -sS -m 120 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -o "$T/s3/j$r.{}.0" \
        -w '%{http_code}\n' "$U/fotos/j$r.{}.0" > "$T/s3codes$r" 2> "$T/s3err$r"
    wait "$nf" "$rf"
    # Then the files as they are once every commit is in: the writers' 1 s of quiet and their closes past.
    sleep 3
    seq 0 63 | xargs -P 16 -I{} curl -s -m 120 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -o "$T/final/j$r.{}.0" \
        "$U/fotos/j$r.{}.0"
    verify "$T/final" "$T/vf$r.out" "j$r"
    fb=$(bad_of "$T/vf$r.out")
    [ "$fb" -gt 0 ] && grep -i 'bad magic\|wanted' "$T/vf$r.out" | head -4 | sed 's/^/    final: /'
    nm=$(states "$T/final" "$T/nfs-c" | tee "$T/pn$r" | grep -c .)
    sm=$(states "$T/final" "$T/sftp" | tee "$T/ps$r" | grep -c .)
    tm=$(states "$T/final" "$T/s3" | tee "$T/pt$r" | grep -c .)
    ea="NFS $(early "$T/nfs-c"), SFTP $(early "$T/sftp"), S3 $(early "$T/s3")"
    touch "$T/nfs$r.err"
    fl=$(( $(wc -l < "$T/nfs$r.err") + $(grep '^rc=[1-9]' "$T/rc$r.out" | wc -l) + $(grep -v '^200$' "$T/s3codes$r" | wc -l) ))
    echo "  round $r: final $fb bad blocks; copies no state of their file: NFS $nm, SFTP $sm, S3 $tm; reads failed $fl; earlier states read: $ea"
    cat "$T/pn$r" "$T/ps$r" "$T/pt$r" | head -4 | sed 's/^/    /'
    final_bad=$((final_bad + fb)); mixed=$((mixed + nm + sm + tm)); failed=$((failed + fl))
    # A copy this side could not keep (its /tmp full or over quota) is no reading of the server's: told apart, as no
    # room, rather than counted as a state no file passed through.
    room=$(cat "$T/nfs$r.err" "$T/rc$r.out" "$T/s3err$r" 2>/dev/null | grep -ciE 'quota exceeded|no space left')
    [ "$room" -gt 0 ] && no_room=$((no_room + room))
    rm -rf "$T/nfs-c" "$T/sftp" "$T/s3" "$T/final"
    # And the round's files out of the store, so four rounds keep one round's bytes on this disk, not four.
    seq 0 63 | xargs -P 16 -I{} curl -s -o /dev/null -m 60 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -X DELETE "$U/fotos/j$r.{}.0"
done
check "the copies had room here (no copy cut short by this side's disk)" "$no_room" 0
check "the files once committed are what was written" "$final_bad" 0
check "every copy made over NFS, SFTP or S3 while the commits landed is a state its file passed through" "$mixed" 0
check "and every read was answered" "$failed" 0
check "no writer's commit was kept as a conflict copy" "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -o '<Key>[^<]*conflict[^<]*</Key>' | wc -l)" 0
drive_done
