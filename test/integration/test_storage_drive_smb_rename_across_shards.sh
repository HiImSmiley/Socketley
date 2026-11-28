#!/usr/bin/env bash
# Integration test: a file one client writes and has not closed, renamed onto another by a second client whose
# connection is on another shard of the storage (two Linux mounts, xfstests generic/001 across them). The rename
# takes the file with what was written, the old name stays gone once the writer closes, and what the writer writes
# after the rename lands under the new name.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the move taking the object as the writer's CREATE made it, empty: the writer's staging on its own shard not
#     committed first (storage_run::moved_elsewhere)
#   * the writer's close committing under the old name, which comes back: its staging not given the new name
#   * the two clients on one shard, so "across shards" would be said of nothing
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file renamed by a client on another shard than its writer ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbrenx
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbrenx --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
export PS KA SA HERE U ANN BIN

out=$("$PY" - <<'PYTHON'
import os, struct, subprocess, sys, time, uuid
sys.path.insert(0, os.environ["HERE"])
import lib_smb_ops as ops
from smbprotocol.open import CreateDisposition
U, ANN = os.environ["U"], os.environ["ANN"]
def s3(path, *extra):
    return subprocess.run(["curl", "-s", "-m", "30", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u", ANN] + list(extra) +
                          [U + "/fotos/" + path], capture_output=True, text=True).stdout
def shard_of(guid, shards=4):
    # The server's own choice (smb_listener owner_of): FNV-1a of the ClientGuid's 16 bytes.
    h = 2166136261
    for b in guid.bytes:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h % shards
def guid_for(shard):
    while True:
        g = uuid.uuid4()
        if shard_of(g) == shard:
            return g
a = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos", client_guid=guid_for(1))
b = ops.Drive(os.environ["PS"], os.environ["KA"], os.environ["SA"], "fotos", client_guid=guid_for(2))
ses = subprocess.run([os.environ["BIN"], "smbrenx", "sessions", "--tsv"], capture_output=True, text=True).stdout
print("session_shards=%s" % " ".join(sorted({l.split("\t")[0] for l in ses.splitlines() if l.strip()})))
for tag, wait in (("now", 0.0), ("after_tick", 1.5)):
    s3("sub/%s.last" % tag, "-X", "PUT", "--data-binary", "the old last")
    w, _ = a.open("sub\\%s.2" % tag, access=ops.READ | ops.WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
    w.write(b"sixteen bytes!!!", 0)
    time.sleep(wait)
    # The other client renames it over the existing .last (ReplaceIfExists), as cifs's rename does.
    r, _ = b.open("sub\\%s.2" % tag, access=ops.DELETE)
    name = ("sub\\%s.last" % tag).encode("utf-16-le")
    st = b.set_info(r, 1, 10, struct.pack("<B7xQI", 1, 0, len(name)) + name)
    r.close()
    print("%s_renamed=%d" % (tag, st))
    w.write(b" and more", 16)
    w.close()
    time.sleep(0.3)
    print("%s_last=%s" % (tag, s3("sub/%s.last" % tag)))
    print("%s_old=%s" % (tag, s3("sub/%s.2" % tag, "-o", "/dev/null", "-w", "%{http_code}")))
PYTHON
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "the two clients' sessions are on two shards" "$(v session_shards | wc -w)" 2
check "the rename by the other shard's client is made" "$(v now_renamed) $(v after_tick_renamed)" "0 0"
check "the renamed file holds what was written, and what came after" "$(v now_last)" "sixteen bytes!!! and more"
check "and its old name is gone after the writer closes" "$(v now_old)" 404
check "the same once the quiet file was committed before the rename" "$(v after_tick_last)" "sixteen bytes!!! and more"
check "and its old name is gone too" "$(v after_tick_old)" 404
drive_done
