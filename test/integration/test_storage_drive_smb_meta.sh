#!/usr/bin/env bash
# Integration test: what a file has beside its bytes, over SMB with smbclient, rpcclient, smbcacls and the kernel's
# cifs client -- DOS attributes (setmode, allinfo) kept over a restart, extended attributes (setfattr on cifs) as the
# object's x-amz-meta-*, named streams, symbolic links, the Security Descriptor computed from the rights and \lsarpc
# naming its SIDs, holes punched (SET_ZERO_DATA) and their ranges, and a Time Machine share's size.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * setmode +h that allinfo does not show, or that a restart or a listing loses
#   * an xattr set on cifs that getfattr does not read back, S3 does not see, or a rename loses
#   * a stream written that allinfo does not list or that reads other bytes, or that S3 sees as a file
#   * ln -s on cifs that readlink does not read back, or that the client cannot follow
#   * a Security Descriptor without the owner and the users of the share file with their rights
#   * lookupsids that does not name a SID the descriptor gave, or names one it does not know
#   * fallocate -p that changes the size or leaves the bytes; a range query that says the hole is data
#   * a time_machine share whose volume is the disk's size rather than its own
#   * a POSIX path with '/' between its names (cifs's "sub/f") refused as an invalid name
#   * statfs on a mount with -o posix failing (FileFsPosixInformation not answered: EIO, xfstests cannot mount)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, what a file has beside its bytes ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbmeta
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket = fotos
read   = ben
write  = cid

[tm]
bucket       = tmbucket
time_machine = 2G
SHARES
drive_start smbmeta --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/tmbucket"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'hello' "$U/fotos/a.txt"

# ── DOS attributes ──
smb "$ANN" fotos SMB3 'setmode a.txt +h' >/dev/null
check "setmode +h: allinfo shows HIDDEN" "$(smb "$ANN" fotos SMB3 'allinfo a.txt' | grep -i '^attributes' | grep -c 'H')" 1
check "a listing shows it hidden" "$(smb "$ANN" fotos SMB3 'ls a.txt' | grep -E ' a.txt +[A-Z]*H' | wc -l)" 1
"$BIN" stop smbmeta >/dev/null; "$BIN" start smbmeta >/dev/null
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
check "and after a restart" "$(smb "$ANN" fotos SMB3 'allinfo a.txt' | grep -i '^attributes' | grep -c 'H')" 1
smb "$ANN" fotos SMB3 'setmode a.txt -h' >/dev/null
check "setmode -h takes it away" "$(smb "$ANN" fotos SMB3 'allinfo a.txt' | grep -i '^attributes' | grep -c 'H')" 0

# ── named streams ──
echo secret > "$T/st"
smb "$ANN" fotos SMB3 "put $T/st a.txt:geheim" >/dev/null
check "a stream written reads back" "$(smb "$ANN" fotos SMB3 "get a.txt:geheim $T/sg" >/dev/null; cat "$T/sg")" secret
check "allinfo lists it with its size" "$(smb "$ANN" fotos SMB3 'allinfo a.txt' | grep -c ':geheim:\$DATA')" 1
check "the file is unchanged" "$(s3 "$ANN" "$U/fotos/a.txt")" hello
check "and S3 sees no file of the stream" "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -c geheim)" 0
smb "$ANN" fotos SMB3 'rename a.txt b.txt' >/dev/null
check "a renamed file keeps its stream" "$(smb "$ANN" fotos SMB3 "get b.txt:geheim $T/sg2" >/dev/null; cat "$T/sg2")" secret
smb "$ANN" fotos SMB3 'rename b.txt a.txt' >/dev/null

# ── the Security Descriptor and \lsarpc ──
# smbcacls is pointed at the drive's port by "client smb transports", from Samba 4.20 on; 4.19 and before reach port
# 445 alone ("smb ports" is the server's), so with one of them the descriptor's checks are left out, not failed.
# SMBCACLS names the binary (default: smbcacls on PATH).
SMBCACLS="${SMBCACLS:-$(command -v smbcacls)}"
cacls() { "$SMBCACLS" "//127.0.0.1/fotos" "$@" --option="client smb transports=tcp:$PS" -U "$KA%$SA" 2>&1; }
cacls_ver=$([ -n "$SMBCACLS" ] && "$SMBCACLS" --version 2>/dev/null | sed -n 's/^Version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
if [ -n "$cacls_ver" ] && [ "${cacls_ver% *}" -eq 4 ] && [ "${cacls_ver#* }" -lt 20 ]; then
    echo "  SKIP (the descriptor and \\lsarpc): smbcacls $("$SMBCACLS" --version | cut -d' ' -f2) reaches port 445 alone; 4.20 or later is needed (set SMBCACLS)"
elif [ -n "$SMBCACLS" ] && [ -x "$SMBCACLS" ]; then
    acl=$(cacls a.txt)
    check "the descriptor names an owner" "$(grep -c '^OWNER:' <<<"$acl")" 1
    check "and Administrators with full control" "$(grep -cE 'ACL:(BUILTIN\\Administrators|S-1-5-32-544):ALLOWED/(0x0|OI\|CI)?/FULL' <<<"$acl")" 1
    check "the share file's reader may read" "$(grep -E "ben" <<<"$acl" | grep -cE '/(READ|R)$|0x001200a9')" 1
    check "and its writer may change (read, write, execute, delete)" "$(grep -E "cid" <<<"$acl" | grep -cE '/(CHANGE|C|RWXD)$|0x001301bf')" 1
    owner=$(cacls a.txt --numeric | awk -F: '/^OWNER:/ {print $2}')
    if command -v rpcclient >/dev/null 2>&1; then
        ls=$(rpcclient "127.0.0.1" -p "$PS" -U "$KA%$SA" -c "lookupsids $owner S-1-5-32-544 S-1-5-21-1-2-3-4242" 2>&1)
        check "lookupsids names the owner the descriptor gave" "$(grep "^$owner " <<<"$ls" | grep -vc unknown)" 1
        check "and Administrators" "$(grep -c 'S-1-5-32-544 BUILTIN\\Administrators' <<<"$ls")" 1
        check "and not a SID it never gave" "$(grep 'S-1-5-21-1-2-3-4242' <<<"$ls" | grep -ciE 'unknown|\*unknown\*')" 1
        # LookupNames4 (B74), on another connection than the descriptor came on: the names are the shard's.
        ln=$(rpcclient 127.0.0.1 -p "$PS" -U "$KA%$SA" -c "lookupnames4 ben" 2>&1)
        check "lookupnames4 gives the share file's user the SID its descriptor gave" "$(grep -cE '^ben S-1-5-21-[0-9-]+ \(User' <<<"$ln")" 1
        # rpcclient prints nothing of NetWkstaGetInfo's answer but at -d 10, as NDR.
        check "wkssvc answers NetWkstaGetInfo (level 100)" "$(rpcclient 127.0.0.1 -p "$PS" -U "$KA%$SA" -d 10 -c 'wkssvc_wkstagetinfo' 2>&1 | grep -cE '^ +platform_id +: ')" 1
    fi
fi

# ── a Time Machine share's size ──
du=$(smb "$ANN" tm SMB3 'du' | grep -i 'blocks of size')
blocks=$(awk '{print $1}' <<<"$du"); bsize=$(awk '{for (i = 1; i <= NF; i++) if ($i == "size") print $(i + 1)}' <<<"$du" | tr -d '.')
check "a time_machine = 2G share is a volume of 2 GiB" "$((blocks * bsize))" $((2 << 30))

# ── cifs: xattrs, symbolic links, holes ──
if command -v mount.cifs >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    MNT=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
    sudo -n mount -t cifs "//127.0.0.1/fotos" "$MNT" \
        -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,actimeo=0,user_xattr" \
        >"$T/mount.out" 2>&1 || { echo "  FAIL [mount]: $(cat "$T/mount.out")"; exit 1; }
    if command -v setfattr >/dev/null 2>&1; then
        setfattr -n user.colour -v blue "$MNT/a.txt"
        check "an xattr set on cifs reads back by its name" "$(getfattr --only-values -n user.colour "$MNT/a.txt" 2>/dev/null)" blue
        check "and lists under it, its case kept" "$(getfattr -d "$MNT/a.txt" 2>/dev/null | grep -c '^user.colour=')" 1
        check "and is the object's x-amz-meta-colour" "$(s3 "$ANN" -I "$U/fotos/a.txt" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-meta-colour" {print $2}')" blue
        mv "$MNT/a.txt" "$MNT/c.txt"
        check "a rename keeps it" "$(getfattr --only-values -n user.colour "$MNT/c.txt" 2>/dev/null)" blue
        setfattr -x user.colour "$MNT/c.txt"
        check "and it is removed" "$(s3 "$ANN" -I "$U/fotos/c.txt" | grep -ci 'x-amz-meta-colour')" 0
        setfattr -n user.big -v "$(head -c 9000 /dev/zero | tr '\0' x)" "$MNT/c.txt"
        check "an xattr of 9000 bytes is kept in the file's stream, not its header, and reads back whole" \
            "$(getfattr --only-values -n user.big "$MNT/c.txt" 2>/dev/null | wc -c) $(s3 "$ANN" -I "$U/fotos/c.txt" | grep -ci 'x-amz-meta-big')" "9000 0"
        mv "$MNT/c.txt" "$MNT/a.txt"
    fi
    ln -s a.txt "$MNT/link.txt"
    check "ln -s on cifs reads back" "$(readlink "$MNT/link.txt")" a.txt
    check "and is followed" "$(cat "$MNT/link.txt")" hello
    check "smbclient sees the link's reparse point" "$([ "$(smb "$ANN" fotos SMB3 'allinfo link.txt' | grep -ciE 'reparse|attributes: .*\(4[0-9a-f][0-9a-f]\)|symlink')" -ge 1 ] && echo yes)" yes
    rm "$MNT/link.txt"
    check "and rm takes it away" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/link.txt")" 404
    head -c $((4 << 20)) /dev/urandom > "$T/h"
    cp "$T/h" "$MNT/h.bin"
    fallocate -p -o $((1 << 20)) -l $((1 << 20)) "$MNT/h.bin"
    python3 - "$T/h" > "$T/h.want" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[1 << 20:2 << 20] = bytes(1 << 20)
sys.stdout.buffer.write(b)
PY
    check "a punched hole reads as zeros, the size kept" "$(sha "$MNT/h.bin") $(stat -c %s "$MNT/h.bin")" "$(sha "$T/h.want") $((4 << 20))"
    check "SEEK_HOLE on the mount finds the hole (QUERY_ALLOCATED_RANGES)" "$(python3 -c '
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
print(os.lseek(fd, 0, os.SEEK_HOLE))' "$MNT/h.bin")" $((1 << 20))
    for _ in $(seq 1 30); do [ "$(s3 "$ANN" "$U/fotos/h.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/h.want")" ] && break; sleep 0.2; done
    check "and S3 reads the zeros" "$(s3 "$ANN" "$U/fotos/h.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/h.want")"
fi
# SMB3 POSIX extensions (cifs -o posix): names as written, the mode the user's rights give.
if command -v mount.cifs >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    PM=$(mktemp -d /tmp/socketley-cifsposix-XXXXXX)
    if sudo -n mount -t cifs "//127.0.0.1/fotos" "$PM" \
        -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,posix,cache=none,actimeo=0" >"$T/pmount.out" 2>&1; then
        grep -q "$PM.*posix" /proc/mounts || echo "    | the mount took no posix: $(grep "$PM" /proc/mounts | cut -c1-200)"
        echo upper | sudo -n tee "$PM/Case.txt" >/dev/null
        echo lower | sudo -n tee "$PM/case.txt" >/dev/null
        check "posix: two names apart in case only are two files" "$(cat "$PM/Case.txt") $(cat "$PM/case.txt")" "upper lower"
        echo colon | sudo -n tee "$PM/a:b.txt" >/dev/null
        for _ in $(seq 1 25); do [ "$(s3 "$ANN" "$U/fotos/a:b.txt")" = colon ] && break; sleep 0.2; done
        check "and a name with a colon is a file, not a stream" "$(s3 "$ANN" "$U/fotos/a:b.txt")" colon
        check "listed as it is written" "$(ls "$PM" | grep -cx 'a:b.txt')" 1
        # The mode says what the user may do (B75): a writer's file 0644, its folder 0755 -- not the 0444 of the
        # read-only open a stat makes.
        check "a writer's file is 0644 over POSIX, and its folder 0755" "$(stat -c %a "$PM/case.txt") $(stat -c %a "$PM")" "644 755"
        # A file in a folder: cifs names it "sub/inner.txt" over POSIX, '/' between the names.
        sudo -n mkdir -p "$PM/sub/deeper" && echo inner | sudo -n tee "$PM/sub/deeper/inner.txt" >/dev/null
        for _ in $(seq 1 25); do [ "$(s3 "$ANN" "$U/fotos/sub/deeper/inner.txt")" = inner ] && break; sleep 0.2; done
        check "posix: a file in a folder in a folder is made, and is the object sub/deeper/inner.txt" \
            "$(cat "$PM/sub/deeper/inner.txt" 2>&1) $(s3 "$ANN" "$U/fotos/sub/deeper/inner.txt")" "inner inner"
        # statfs(2) over POSIX is FileFsPosixInformation: the blocks of 4 KiB FileFsFullSizeInformation counts.
        check "df on the posix mount answers, in blocks of 4 KiB" "$(stat -f -c %S "$PM" 2>&1)" 4096
        sudo -n umount "$PM"
    else
        check "a cifs mount with posix" "$(head -1 "$T/pmount.out")" mounted
    fi
    rmdir "$PM"
fi
drive_done
