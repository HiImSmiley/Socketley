#!/usr/bin/env bash
# Integration test: an SMB drive of four shards, whose connections land on whichever shard the kernel gives them:
# every one sees the same files and meets the same share modes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file put through one connection that a connection on another shard
#     does not list or read
#   * a share mode held on one shard that an open on another does not meet,
#     or one that outlives the close that let it go
#   * a folder renamed through one shard whose files another shard still
#     shows under the old name
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive over four shards ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbshards
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbshards --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

# ── twenty files through twenty connections, listed and read by sixteen more ─
for i in $(seq -w 1 20); do
    printf 'file %s' "$i" > "$T/f$i.txt"
    smb "$ANN" fotos SMB3_11 "put $T/f$i.txt f$i.txt" >/dev/null
done
seen=""
for _ in $(seq 1 16); do seen="$seen $(smb "$ANN" fotos SMB3_11 ls | grep -c 'f[0-9][0-9]\.txt')"; done
check "every connection lists the twenty files" "$seen" "$(printf ' 20%.0s' $(seq 1 16))"
reads=""
for i in $(seq -w 1 16); do reads="$reads$(smb "$ANN" fotos SMB3_11 "get f$i.txt $T/back$i" >/dev/null; cat "$T/back$i" 2>/dev/null | cut -c6-)"; done
check "and every one reads the one it asks for" "$reads" "$(seq -w 1 16 | tr -d '\n')"

smb "$ANN" fotos SMB3_11 "mkdir dir; put $T/f01.txt dir/inner.txt; rename dir moved" >/dev/null
seen=""
for _ in $(seq 1 8); do seen="$seen $(smb "$ANN" fotos SMB3_11 "ls moved/*" | grep -c 'inner.txt')$(smb "$ANN" fotos SMB3_11 "ls dir/*" | grep -c 'inner.txt')"; done
check "a folder renamed through one shard is renamed on every one" "$seen" "$(printf ' 10%.0s' $(seq 1 8))"

# ── share modes across shards ───────────────────────────────────────────────
PY=$(drive_python)
if [ -z "$PY" ]; then
    echo "  SKIP (part): no Python with smbprotocol (set SMB_PYTHON to one)"
else
    out=$(PS=$PS KA=$KA SA=$SA "$PY" - 2>&1 <<'PYTHON'
import os, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
from smbprotocol.exceptions import SMBResponseException

def tree():
    c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
    c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=False)
    s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\fotos")
    t.connect()
    return t

R = FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.FILE_READ_ATTRIBUTES
def try_open(t, share):
    o = Open(t, "f01.txt")
    try:
        o.create(ImpersonationLevel.Impersonation, R, 0x80, share, CreateDisposition.FILE_OPEN,
                 CreateOptions.FILE_NON_DIRECTORY_FILE)
        return o, "ok"
    except SMBResponseException as e:
        return None, "%08x" % e.status

holder, st = try_open(tree(), 0)
print("held", st)
others = [tree() for _ in range(12)]
print("while", " ".join(try_open(t, 7)[1] for t in others))
holder.close()
got = [try_open(t, 7) for t in others]
print("after", " ".join(s for _, s in got))
PYTHON
)
    check "an open that shares nothing is had" "$(echo "$out" | sed -n 's/^held //p')" ok
    check "and refuses an open on every shard while it is held" "$(echo "$out" | sed -n 's/^while //p')" \
        "$(printf 'c0000043 %.0s' $(seq 1 12) | sed 's/ $//')"
    check "and none once it is closed" "$(echo "$out" | sed -n 's/^after //p')" "$(printf 'ok %.0s' $(seq 1 12) | sed 's/ $//')"
    [ "$FAIL" -eq 0 ] || echo "$out" | tail -5
fi

drive_done
