#!/usr/bin/env bash
# Integration test: SMB CHANGE_NOTIFY on a drive of four shards, told of changes whichever protocol made them and
# whichever shard owns their keys: a file put over S3 is ADDED and put again MODIFIED, one removed over WebDAV REMOVED,
# one renamed by another SMB client RENAMED (old then new); a watch of a folder hears of its children and, with
# WATCH_TREE, of everything below it; changes made between two requests are the next request's answer at once; more
# than the request's buffer holds is STATUS_NOTIFY_ENUM_DIR; a request waiting when its folder is closed ends with
# STATUS_NOTIFY_CLEANUP and one cancelled with STATUS_CANCELLED; and a sealed session is told sealed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a change told only to watches on the shard that owns its key, or only
#     of changes made over SMB: a watch that waits on while the change is made
#   * a write that replaces a file told as ADDED, or a removal as anything but
#     REMOVED, or a rename as a removal and an arrival
#   * a watch of a folder told of a grandchild without WATCH_TREE, or not with
#   * changes between requests dropped, or ones past the buffer cut short
#   * a waiting request left hanging by its folder's CLOSE or a CANCEL
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, CHANGE_NOTIFY across shards and protocols ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol (set SMB_PYTHON to one)"; exit 0; }
daemon_isolate smbnotify
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbnotify --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
printf 'one' > "$T/one.txt"
s3 "$ANN" -o /dev/null -T "$T/one.txt" "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -T "$T/one.txt" "$U/fotos/sub/keep.txt"
export PS KA SA U ANN T

out=$("$PY" - <<'PYTHON'
import os, subprocess, threading, time, uuid
from smbprotocol.change_notify import ChangeNotifyFlags, CompletionFilter, FileSystemWatcher
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import (Open, CreateDisposition, CreateOptions, DirectoryAccessMask, FileAttributes,
                              ImpersonationLevel, ShareAccess)
U, ANN, T = os.environ["U"], os.environ["ANN"], os.environ["T"]
def s3(*args):
    subprocess.run(["curl", "-s", "-m", "30", "--aws-sigv4", "aws:amz:us-east-1:s3", "-u", ANN, "-o", "/dev/null"]
                   + list(args), check=False)
def put(key):
    s3("-T", T + "/one.txt", U + "/fotos/" + key)
def dav_delete(key):
    subprocess.run(["curl", "-s", "-m", "30", "-u", ANN, "-o", "/dev/null", "-X", "DELETE", U + "/~dav/fotos/" + key])
def smb_rename(a, b):
    subprocess.run(["smbclient", "//127.0.0.1/fotos", "-p", os.environ["PS"], "-U", os.environ["KA"] + "%" +
                    os.environ["SA"], "-m", "SMB3_11", "-c", "rename %s %s" % (a, b)], capture_output=True)
def session(sealed=False):
    c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"]))
    c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"], require_encryption=sealed)
    s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\fotos")
    t.connect()
    return c, t
def folder(t, name=""):
    o = Open(t, name)
    o.create(ImpersonationLevel.Impersonation, DirectoryAccessMask.FILE_LIST_DIRECTORY,
             FileAttributes.FILE_ATTRIBUTE_DIRECTORY, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE |
             ShareAccess.FILE_SHARE_DELETE, CreateDisposition.FILE_OPEN, CreateOptions.FILE_DIRECTORY_FILE)
    return o
ALL = (CompletionFilter.FILE_NOTIFY_CHANGE_FILE_NAME | CompletionFilter.FILE_NOTIFY_CHANGE_DIR_NAME |
       CompletionFilter.FILE_NOTIFY_CHANGE_SIZE | CompletionFilter.FILE_NOTIFY_CHANGE_LAST_WRITE)
def told(o, change, flags=0, room=65536, delay=0.3):
    w = FileSystemWatcher(o)
    w.start(ALL, flags=flags, output_buffer_length=room)
    time.sleep(delay)
    if change:
        change()
    done = threading.Event()
    def waiter():
        try:
            w.wait()
        except Exception:
            pass
        done.set()
    threading.Thread(target=waiter, daemon=True).start()
    if not done.wait(10):
        return "nothing"
    st = w._request.response["status"].get_value()
    if st != 0:
        return "status %#x" % st
    return " ".join("%s:%s" % (a["action"].get_value(), a["file_name"].get_value()) for a in w.result)
c, t = session()
root = folder(t)
print("put new %s" % told(root, lambda: put("new.txt")))
print("put again %s" % told(root, lambda: put("new.txt")))
print("dav delete %s" % told(root, lambda: dav_delete("new.txt")))
print("smb rename %s" % told(root, lambda: smb_rename("a.txt", "b.txt")))
# A grandchild is no child: what is told is the child put after it.
print("not tree %s" % told(root, lambda: (put("sub/deep.txt"), time.sleep(0.5), put("top.txt"))))
# How deep an open hears is its first request's (as its filter): the tree is another open's watch.
tree_root = folder(t)
print("tree %s" % told(tree_root, lambda: put("sub/deep2.txt"), flags=ChangeNotifyFlags.SMB2_WATCH_TREE))
# Changes between two requests are the next one's at once.
put("between.txt")
time.sleep(0.5)
print("between %s" % told(root, None, delay=0))
# Eight keys, whose owners are every shard, all told in the requests after.
names = ["k%d.txt" % i for i in range(8)]
for n in names:
    put(n)
seen = set()
for _ in range(20):
    r = told(root, None, delay=0.2)
    for item in r.split():
        if ":" in item:
            seen.add(item.split(":", 1)[1])
    if all(n in seen for n in names):
        break
print("shards %d" % sum(n in seen for n in names))
print("overflow %s" % told(root, lambda: put("a-rather-long-name-for-a-small-buffer.txt"), room=16))
# The folder closed under a waiting request.
w = FileSystemWatcher(root)
w.start(ALL)
time.sleep(0.3)
root.close()
try:
    w.wait()
except Exception:
    pass
print("closed status %#x" % w._request.response["status"].get_value())
root = folder(t)
w = FileSystemWatcher(root)
w.start(ALL)
time.sleep(0.3)
w.cancel()
w._t_on_response.join(5)
resp = w._request.response
print("cancelled %s" % ("%#x" % resp["status"].get_value() if resp is not None else "unanswered"))
c2, t2 = session(sealed=True)
print("sealed %s" % told(folder(t2), lambda: put("sealed.txt")))
PYTHON
)
echo "$out" | sed 's/^/  /'
got() { echo "$out" | sed -n "s/^$1 //p"; }
check "a file put over S3 is ADDED" "$(got 'put new')" "1:new.txt"
check "and put again MODIFIED" "$(got 'put again')" "3:new.txt"
check "and removed over WebDAV REMOVED" "$(got 'dav delete')" "2:new.txt"
check "a rename by another SMB client is RENAMED, old name then new" "$(got 'smb rename')" "4:a.txt 5:b.txt"
check "a watch of a folder is not told of a grandchild" "$(got 'not tree')" "1:top.txt"
check "and with WATCH_TREE is, by its path below" "$(got tree)" '1:sub\deep2.txt'
check "a change between two requests is the next one's at once" "$(got between)" "1:between.txt"
check "changes of keys every shard owns are all told" "$(got shards)" 8
check "more than the buffer holds is STATUS_NOTIFY_ENUM_DIR" "$(got overflow)" "status 0x10c"
check "a request waiting when its folder closes ends with STATUS_NOTIFY_CLEANUP" "$(got 'closed status')" 0x10b
check "and one cancelled is answered STATUS_CANCELLED" "$(got cancelled)" 0xc0000120
check "a sealed session is told too" "$(got sealed)" "1:sealed.txt"

drive_done
