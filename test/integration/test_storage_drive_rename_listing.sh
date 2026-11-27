#!/usr/bin/env bash
# Integration test: a folder renamed is renamed at once to a client listing it (share_P76 8.2.3, fs_move: "für
# Dateiprotokolle ist das Umbenennen atomar"). A folder of 4000 files is renamed over SMB on two shards, its keys moved
# one by one underneath, while a SMB client and the kernel's NFS client list the share and the folder over and over:
# no listing of the share shows both names, and no listing of the folder shows part of its files -- each file once,
# under the old name or the new one. And a rename into another share is refused as one (NFS4ERR_XDEV, SMB's
# NOT_SAME_DEVICE is never reached by a path).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a listing that reads the store while the rename moves keys: the share with both folders, each half full
#   * the rename not told to every shard, or a listing begun before it not waited for: the same on another shard
#   * a listing that waits and never goes on: the lister stuck, no listing after the rename
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drive, a folder rename is atomic to SMB and NFS listings ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (SMB_PYTHON)"; exit 0; }
daemon_isolate drvrenlist
MN=""; NP=""
cleanup() {
    [ -n "$NP" ] && sudo -n kill "$NP" 2>/dev/null
    [ -n "$MN" ] && { sudo -n umount -f -l "$MN" 2>/dev/null; rmdir "$MN" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1967))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = smb, nfs
from      = 127.0.0.0/8
squash    = $KA
[other]
bucket    = other
protocols = smb, nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start drvrenlist --shards 2 --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/other"
MN=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
# No cache of names or attributes: every listing the NFS client makes is the server's.
sudo -n mount -t nfs4 "127.0.0.1:/" "$MN" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0,lookupcache=none" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount nfs]: $(cat "$T/mount.out")"; rmdir "$MN"; MN=""; exit 1; }
N=4000
# The files put over S3, sixteen at a time (made over NFS they took minutes).
s3 "$ANN" -o /dev/null -X PUT "$U/fotos/big/"
seq 10000 $((10000 + N - 1)) | xargs -P 16 -I{} curl -s -m 60 -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" \
    -X PUT --data-binary x "$U/fotos/big/f{}"
check "the folder has its files" "$(ls "$MN/fotos/big" | wc -l)" "$N"

# The NFS lister: the share's root and the folder under either name, until told to stop.
sudo -n python3 - "$MN/fotos" "$N" "$T" <<'PY' &
import os, sys
root, n, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lists = bad = 0
seen = []
while not os.path.exists(os.path.join(out, "stop")):
    names = set(os.listdir(root))
    lists += 1
    both = "big" in names and "moved" in names
    for d in ("big", "moved"):
        if d in names:
            try:
                k = len(os.listdir(os.path.join(root, d)))
            except FileNotFoundError:
                continue
            if k != n:
                bad += 1; seen.append("%s:%d" % (d, k))
    if both:
        bad += 1; seen.append("both")
with open(os.path.join(out, "nfs.lists"), "w") as f:
    f.write("%d %d %s" % (lists, bad, " ".join(seen[:5])))
PY
NP=$!
# The SMB side: a lister of the share on one connection (its folder it does not open, which would hold the rename
# back as an open of what it renames), and the rename on another once the lister has begun.
"$PY" - "$PS" "$KA" "$SA" "$N" "$T" <<'PY'
import os, sys, threading, time
import smbclient
port, user, secret, n, out = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
smbclient.register_session("127.0.0.1", username=user, password=secret, port=port)
root = r"\\127.0.0.1\fotos"
state = {"lists": 0, "during": 0, "bad": [], "renaming": False, "done": False}
def lister():
    # A connection of its own, so its listings run beside the rename.
    cache = {}
    smbclient.register_session("127.0.0.1", username=user, password=secret, port=port, connection_cache=cache)
    while not state["done"]:
        during = state["renaming"]
        names = set(smbclient.listdir(root, port=port, connection_cache=cache))
        state["lists"] += 1
        if during:
            state["during"] += 1
        if "big" in names and "moved" in names:
            state["bad"].append("both")
        if "big" not in names and "moved" not in names:
            state["bad"].append("neither")
t = threading.Thread(target=lister); t.start()
while state["lists"] < 2:
    time.sleep(0.01)
state["renaming"] = True
started = time.time()
try:
    smbclient.rename(root + r"\big", root + r"\moved", port=port)
    renamed = "renamed"
except OSError as e:
    renamed = "refused " + str(e)
took = time.time() - started
state["renaming"] = False
time.sleep(0.5)
state["done"] = True
t.join()
with open(os.path.join(out, "smb.renamed"), "w") as f:
    f.write(renamed)
with open(os.path.join(out, "smb.lists"), "w") as f:
    f.write("%d %d %s" % (state["lists"], len(state["bad"]), " ".join(state["bad"][:5])))
with open(os.path.join(out, "smb.took"), "w") as f:
    f.write("%.3f %d" % (took, state["during"]))
PY
touch "$T/stop"
for _ in $(seq 1 300); do [ -e "$T/nfs.lists" ] && break; sleep 0.1; done
echo "    (the rename took $(cut -d' ' -f1 "$T/smb.took") s, $(cut -d' ' -f2 "$T/smb.took") SMB listings began during it)"
check "the SMB rename of the folder is made" "$(cat "$T/smb.renamed" 2>/dev/null)" renamed
check "the folder is renamed, every file in it" "$(ls "$MN/fotos/moved" | wc -l) $(ls "$MN/fotos" | tr '\n' ' ')" "$N moved "
check "no SMB listing of the share showed both folders, or neither" "$(cut -d' ' -f2- "$T/smb.lists")" "0 "
check "no NFS listing showed both folders or part of one" "$(cut -d' ' -f2- "$T/nfs.lists")" "0 "
check "and both listed on after the rename" \
    "$([ "$(cut -d' ' -f1 "$T/smb.lists")" -gt 2 ] && [ "$(cut -d' ' -f1 "$T/nfs.lists")" -gt 1 ] && echo yes)" yes
# Into another share: refused as a rename that cannot cross (EXDEV from the kernel's NFS client), nothing moved.
check "a rename into another share is refused as crossing devices" \
    "$(sudo -n python3 -c 'import os,sys,errno
try:
    os.rename(sys.argv[1], sys.argv[2]); print("renamed")
except OSError as e:
    print(errno.errorcode.get(e.errno, e.errno))' "$MN/fotos/moved/f10001" "$MN/other/f10001")" EXDEV
drive_done
