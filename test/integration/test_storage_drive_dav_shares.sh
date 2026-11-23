#!/usr/bin/env bash
# Integration test: the share file of --shares over WebDAV. A path under /~dav/ that begins with a share's name is in
# the share's bucket and folder, by its settings: what it lists and where its hrefs point are the share's, its rights
# are given through it and nowhere else, read_only holds, a copy or move stays inside it, and a share not offered
# over WebDAV or to this address is no share and not its bucket either. A name that is no share is the bucket of the
# name, as without the file, which the web interface goes on reading. create --test refuses a share file that is wrong.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * WebDAV not routed through the file: /~dav/team/ a missing bucket, the
#     root listing without the shares
#   * hrefs in the bucket's terms: a client following /~dav/fotos/team/doc.txt
#     out of the share it opened
#   * a share's rights reaching past it: ben reading the bucket's own path, cid
#     moving a file out of the share onto a key it gives him nothing on
#   * read_only, protocols or from not applied over WebDAV
#   * --test taking a share file create would refuse
#   * group:<name> not given to the group's members, or given to others
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage WebDAV drive, the share file of --shares ==="
daemon_isolate davshares
trap 'daemon_stop' EXIT
daemon_start "$BIN"
F="$SOCKETLEY_TMPD/shares"

printf '[fotos]\nprotocols = webdav, gopher\n' > "$F"
out=$("$BIN" create storage testshares -p $((SL_PORT_BASE + 1951)) --dir "$SOCKETLEY_TMPD/t" --anonymous --shares "$F" --test 2>&1)
check "create --test refuses a share file that is wrong, naming the line" \
    "$(echo "$out" | grep -c 'line 2: protocols is a list of smb, nfs, sftp, ftp and webdav, not gopher')" 1

cat > "$F" <<'SHARES'
[team]
bucket = fotos
prefix = team/
read   = ben
write  = cid

[lesen]
bucket    = fotos
prefix    = pub/
read_only = on
read      = *

[privat]
bucket = fotos
from   = 10.0.0.0/8

[nursmb]
bucket    = fotos
protocols = smb

[leer]
bucket = fotos
prefix = leer/

[gruppe]
bucket = fotos
prefix = team/
read   = group:leser
SHARES
drive_start davshares --shares "$F"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'team doc' "$U/fotos/team/doc.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'pub doc' "$U/fotos/pub/p.txt"
code() { local who=$1; shift; dav "$who" -o /dev/null -w '%{http_code}' "$@"; }
hrefs() { grep -o '<D:href>[^<]*</D:href>' | sed 's/<[^>]*>//g' | sort | tr '\n' ' '; }

check "the root lists the shares offered over WebDAV, and the buckets no share is named after" \
    "$(dav "$ANN" -X PROPFIND -H 'Depth: 1' "$U/~dav/" | hrefs)" "/~dav/ /~dav/fotos/ /~dav/gruppe/ /~dav/leer/ /~dav/lesen/ /~dav/team/ "
check "a share's listing names its files in its own terms" \
    "$(dav "$BEN" -X PROPFIND -H 'Depth: 1' "$U/~dav/team/" | hrefs)" "/~dav/team/ /~dav/team/doc.txt "
check "an empty share folder is there all the same" "$(code "$ANN" -X PROPFIND -H 'Depth: 0' "$U/~dav/leer/")" 207
check "a user the share lets read reads its file" "$(dav "$BEN" "$U/~dav/team/doc.txt")" "team doc"
check "and writes nothing there" "$(code "$BEN" -X PUT --data-binary x "$U/~dav/team/ben.txt")" 403
check "a user the share lets write writes there" "$(code "$CID" -X PUT --data-binary 'by cid' "$U/~dav/team/c.txt")" 201
check "into the share's folder of its bucket" "$(s3 "$ANN" "$U/fotos/team/c.txt")" "by cid"
check "the share's rights do not reach the bucket's own path" "$(code "$BEN" "$U/~dav/fotos/team/doc.txt")" 403
check "nor a move out of the share onto the bucket's path" \
    "$(code "$CID" -X MOVE -H "Destination: $U/~dav/fotos/other/c.txt" "$U/~dav/team/c.txt")" 403
check "a move into another share is refused" \
    "$(code "$CID" -X MOVE -H "Destination: $U/~dav/lesen/c.txt" "$U/~dav/team/c.txt")" 403
check "a move within the share is made" \
    "$(code "$CID" -X MOVE -H "Destination: $U/~dav/team/d.txt" "$U/~dav/team/c.txt"; s3 "$ANN" "$U/fotos/team/d.txt")" "201by cid"
check "a read-only share is read" "$(dav "$BEN" "$U/~dav/lesen/p.txt")" "pub doc"
check "and takes no write, from its bucket's owner either" "$(code "$ANN" -X PUT --data-binary x "$U/~dav/lesen/n.txt")" 403
check "a share offered to 10.0.0.0/8 alone is no share from 127.0.0.1, and not its bucket" \
    "$(code "$ANN" -X PROPFIND -H 'Depth: 0' "$U/~dav/privat/")" 404
check "nor is a share offered over SMB alone" "$(code "$ANN" -X PROPFIND -H 'Depth: 0' "$U/~dav/nursmb/")" 404
if command -v smbclient >/dev/null 2>&1; then
    check "which SMB offers" "$(smbclient -L 127.0.0.1 -p "$PS" -U "$KA%$SA" -m SMB3_11 2>&1 | grep -cE '^\s+nursmb\s+Disk')" 1
fi
check "a name that is no share is the bucket, as the web interface reads it" "$(dav "$ANN" "$U/~dav/fotos/pub/p.txt")" "pub doc"

# group:<name>: the members of an IAM group. An admin key, which the credentials file is read again for, makes the
# group leser and puts cid in it.
ADMIN=AKIADRIVEADMIN000000:driveadminsecretdriveadminsecretdrivead0
{ echo "${ADMIN}"; cat "$T/creds"; } > "$T/creds.new" && mv "$T/creds.new" "$T/creds"
iam() { curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 "aws:amz:us-east-1:iam" -u "$ADMIN" -d "$1&Version=2010-05-08" "$U/"; }
check "a share for a group is no share to a user outside it" "$(code "$CID" "$U/~dav/gruppe/doc.txt")" 404
for _ in $(seq 1 50); do [ "$(iam 'Action=CreateGroup&GroupName=leser')" = 200 ] && break; sleep 0.1; done
check "an admin puts cid in the group leser" "$(iam 'Action=AddUserToGroup&GroupName=leser&UserName=cid')" 200
for _ in $(seq 1 50); do [ "$(code "$CID" "$U/~dav/gruppe/doc.txt")" = 200 ] && break; sleep 0.1; done
check "and the share lets its members read" "$(dav "$CID" "$U/~dav/gruppe/doc.txt")" "team doc"
check "and nothing more" "$(code "$CID" -X PUT --data-binary x "$U/~dav/gruppe/g.txt")" 403
drive_done
