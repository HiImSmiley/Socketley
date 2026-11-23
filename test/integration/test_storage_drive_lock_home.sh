#!/usr/bin/env bash
# Integration test: a share's lock home (`lock_home = <node>`) in a two-node storage cluster. An SMB open for writing
# that shares only reads, held on either node, refuses a write open on the other; a WebDAV lock taken on either node
# refuses an SMB write and a WebDAV PUT without its token on the other, and its unlock lets both through; a node
# started again has the home's locks; and with the home stopped, the other node decides its opens itself and says so.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an open asked only of its own node's table: the other node's write open let in beside the one held
#   * a close not given back to the home: the write after it still refused
#   * a WebDAV lock kept in the table of the node it was taken on: an SMB write or a PUT on the other let through
#   * a lock's token unknown on the node it was taken on, the home's answer not put in its table: its own PUT refused
#   * an unlock not told every node: the write after it still refused
#   * a node that missed the home's locks (started later) not asking for them: a PUT there let through
#   * a home that is gone stalling or refusing every open of its buckets on the other node
#   * a WebDAV lock taken while the home is gone held by one node alone, to vanish once the home answers
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage cluster, a share's lock home ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: a Python with smbprotocol is needed (SMB_PYTHON)"; exit 0; }
daemon_isolate drlockhome
trap 'for r in lha lhb; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PA=$((SL_PORT_BASE + 1961)); PB=$((SL_PORT_BASE + 1963))
SA_=$((SL_PORT_BASE + 1962)); SB_=$((SL_PORT_BASE + 1964))
printf '[ann]\n%s:%s\nadmin = true\n' "$KA" "$SA" > "$T/creds"
for n in lha lhb; do
    printf 'self %s\nnode lha http://127.0.0.1:%s\nnode lhb http://127.0.0.1:%s\nkey AKIADRIVELOCKHOME001 %s\n' \
        "$n" "$PA" "$PB" "drive/lock/home/node/secret" > "$T/$n.cluster"
done
printf '[docs]\nbucket = docs\nwrite = *\nlock_home = lha\n' > "$T/shares"
"$BIN" create storage lha -p "$PA" --dir "$T/a" --credentials "$T/creds" --nodes "$T/lha.cluster" \
    --smb "127.0.0.1:$SA_" --shares "$T/shares" -s >/dev/null 2>&1 &&
"$BIN" create storage lhb -p "$PB" --dir "$T/b" --credentials "$T/creds" --nodes "$T/lhb.cluster" \
    --smb "127.0.0.1:$SB_" --shares "$T/shares" -s >/dev/null 2>&1 || { echo "  FAIL [create]: the nodes were not created"; exit 1; }
up() { local _; for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/")" != 000 ] && return 0; sleep 0.1; done; return 1; }
up "$PA"; up "$PB"
A="http://127.0.0.1:$PA"; B="http://127.0.0.1:$PB"
code() { s3 "$ANN" -o /dev/null -w '%{http_code}' "$@"; }
wait_for() { local _; for _ in $(seq 1 100); do "$@" && return 0; sleep 0.1; done; return 1; }
s3 "$ANN" -o /dev/null -X PUT "$A/docs"
echo hello > "$T/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/a.txt" "$A/docs/a.txt"
wait_for bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 -u '$ANN' -I '$B/docs/a.txt')\" = 200 ]" ||
    { echo "  FAIL [setup]: the file did not reach the other node"; exit 1; }

cat > "$T/smb.py" <<'PYTHON'
import os, sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, CreateOptions, FilePipePrinterAccessMask, ImpersonationLevel
from smbprotocol.exceptions import SMBResponseException
M = FilePipePrinterAccessMask
RW = M.FILE_READ_DATA | M.FILE_WRITE_DATA | M.FILE_READ_ATTRIBUTES
RO = M.FILE_READ_DATA | M.FILE_READ_ATTRIBUTES
def tree(port):
    c = Connection(uuid.uuid4(), "127.0.0.1", port); c.connect()
    s = Session(c, os.environ["KA"], os.environ["SA"]); s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\docs"); t.connect(); return t
def op(t, access, share):
    o = Open(t, "a.txt")
    try:
        o.create(ImpersonationLevel.Impersonation, access, 0x80, share, CreateDisposition.FILE_OPEN,
                 CreateOptions.FILE_NON_DIRECTORY_FILE)
        return "ok", o
    except SMBResponseException as e:
        return "%08x" % e.status, None
what = sys.argv[1]
if what == "hold":
    # Held on one node for writing, sharing reads alone; a write and a read asked on the other, the write again once
    # it is closed.
    held, other = int(sys.argv[2]), int(sys.argv[3])
    s, h = op(tree(held), RW, 1)
    w, o = op(tree(other), RW, 7)
    if o: o.close()
    r, o = op(tree(other), RO, 7)
    if o: o.close()
    if h: h.close()
    time.sleep(0.3)
    a, o = op(tree(other), RW, 7)
    if o: o.close()
    print(s, w, r, a)
else:
    # One write open, closed at once.
    s, o = op(tree(int(sys.argv[2])), RW, 7)
    if o: o.close()
    print(s)
PYTHON
export KA SA
smb_hold() { "$PY" "$T/smb.py" hold "$1" "$2" 2>&1 | tail -1; }
smb_write() { "$PY" "$T/smb.py" write "$1" 2>&1 | tail -1; }
LOCKINFO='<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>t</D:owner></D:lockinfo>'
dav_lock() { dav "$ANN" -D - -o /dev/null -X LOCK -H 'Timeout: Second-600' -H 'Content-Type: application/xml' \
    --data "$LOCKINFO" "$1/~dav/docs/a.txt" | tr -d '\r' | sed -n 's/^Lock-Token: <\(.*\)>$/\1/Ip'; }
dav_unlock() { dav "$ANN" -o /dev/null -w '%{http_code}' -X UNLOCK -H "Lock-Token: <$2>" "$1/~dav/docs/a.txt"; }
dav_put() { dav "$ANN" -o /dev/null -w '%{http_code}' -X PUT --data-binary "$2" "${@:3}" "$1/~dav/docs/a.txt"; }
# A PUT that is taken (201 or 204) as "taken", one refused as its status.
took() { case "$1" in 201|204) echo taken ;; *) echo "$1" ;; esac; }
is_put() { [ "$(took "$(dav_put "$1" probe)")" = "$2" ]; }
# The SMB status of a write open refused for a WebDAV lock.
CONFLICT=c0000054

check "held on the node that is not the home: the home refuses a write, takes a read, and the write once it is closed" \
    "$(smb_hold "$SB_" "$SA_")" "ok c0000043 ok ok"
check "held on the home: the other node refuses a write, takes a read, and the write once it is closed" \
    "$(smb_hold "$SA_" "$SB_")" "ok c0000043 ok ok"

tok=$(dav_lock "$B")
check "a WebDAV lock taken on the node that is not the home" "$(echo "$tok" | grep -c '^opaquelocktoken:')" 1
check "refuses an SMB write on the home" "$(smb_write "$SA_")" "$CONFLICT"
check "and a PUT on the home without its token" "$(dav_put "$A" x)" 423
check "and takes the PUT with it on the node it was taken on" "$(took "$(dav_put "$B" y -H "If: (<$tok>)")")" taken
check "its unlock is taken" "$(dav_unlock "$B" "$tok")" 204
check "and the home lets an SMB write in again" "$(smb_write "$SA_")" ok
check "and a PUT" "$(took "$(dav_put "$A" z)")" taken

tok=$(dav_lock "$A")
check "a WebDAV lock taken on the home" "$(echo "$tok" | grep -c '^opaquelocktoken:')" 1
check "refuses an SMB write on the other node" "$(smb_write "$SB_")" "$CONFLICT"
wait_for is_put "$B" 423
check "and a PUT there without its token" "$(dav_put "$B" x)" 423
"$BIN" stop lhb >/dev/null 2>&1; "$BIN" start lhb >/dev/null 2>&1; up "$PB"
wait_for is_put "$B" 423
check "a node started again has the home's lock" "$(dav_put "$B" x)" 423
check "its unlock on the home is taken" "$(dav_unlock "$A" "$tok")" 204
wait_for is_put "$B" taken
check "and the other node takes a PUT again" "$(took "$(dav_put "$B" w)")" taken

"$BIN" stop lha >/dev/null 2>&1
check "the home stopped: the other node decides a write open itself" "$(smb_write "$SB_")" ok
# A WebDAV lock the home cannot say yes to is refused, to be asked again, and not held by this node alone.
lock_answer=$(dav "$ANN" -s -D - -o /dev/null -X LOCK -H 'Timeout: Second-600' -H 'Content-Type: application/xml' \
    --data "$LOCKINFO" "$B/~dav/docs/a.txt" | tr -d '\r')
check "and refuses a WebDAV lock, to be asked again" "$(echo "$lock_answer" | head -1 | cut -d' ' -f2)" 503
check "saying when" "$(echo "$lock_answer" | grep -ci '^retry-after: ')" 1
check "and holds no lock it would lose" "$(took "$(dav_put "$B" free)")" taken
gone() { [ "$("$BIN" stats lhb | sed -n 's/^cluster_lock_home_unreached: *//p' | awk '{s+=$1} END {print s+0}')" -ge 1 ]; }
wait_for gone
check "and counts the home unreached" "$(gone && echo counted)" counted
drive_done
