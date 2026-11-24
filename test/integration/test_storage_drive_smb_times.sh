#!/usr/bin/env bash
# Integration test: the four times SMB's FileBasicInformation sets on the handle that made the file -- smbtorture's
# smb2.timestamps order (CREATE, SET_INFO of creation, access, write and change time, CLOSE, a new CREATE and a
# query) and robocopy's (CREATE, WRITE, SET_INFO, CLOSE) -- are the file's after its close and its commit, to the
# 100 ns, a time before 1970 too; and S3 reads the write time as x-amz-meta-mtime.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the close's commit writing the object's header over the times a SET_INFO on the same handle set (the staging
#     of a file a create committed visible not told of them): write and change time "now" after the reopen
#   * a write time before 1970 taken for "none set" (its sign the staging's mark of none)
#   * an open that may write answering with the object's own time (Last-Modified) for the one a client set
#   * the times kept only as long as the handle that set them is open
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, times set on the handle that made the file ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbtimes
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbtimes
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

out=$("$PY" - "$KA" "$SA" "$PS" <<'PY' 2>&1
import sys, smbclient
from smbclient._io import SMBRawIO, SMBFileTransaction, set_info, query_info
from smbprotocol.file_info import FileBasicInformation
user, pw, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
kw = {"port": port}
smbclient.register_session("127.0.0.1", username=user, password=pw, **kw)
EPOCH = 116444736000000000
def ft(unix_ns):
    return unix_ns // 100 + EPOCH
# 2001-01-01, 2002-02-02, 2003-02-03 04:05:06.1234567, 2004-04-04; and a write time in 1968.
times = {"creation": 978307200 * 10**9, "access": 1012608000 * 10**9, "write": 1044245106 * 10**9 + 123456700,
         "change": 1081036800 * 10**9}
def case(name, write_first, write_ns):
    path = "\\\\127.0.0.1\\fotos\\" + name
    raw = SMBRawIO(path, mode="w", share_access="rwd", **kw)
    raw.open()
    if write_first:
        raw.write(b"bytes before the times")
    info = FileBasicInformation()
    info["creation_time"] = ft(times["creation"])
    info["last_access_time"] = ft(times["access"])
    info["last_write_time"] = ft(write_ns)
    info["change_time"] = ft(times["change"])
    info["file_attributes"] = 0
    with SMBFileTransaction(raw) as t:
        set_info(t, info)
    raw.close()
    st = smbclient.stat(path, **kw)
    print("%s write=%d want=%d" % (name, st.st_mtime_ns, write_ns))
    # Reopened to write (MAXIMUM_ALLOWED, as smbtorture does): an open that may write has its time too.
    w = SMBRawIO(path, mode="r", share_access="rwd", desired_access=0x02000000, **kw)
    w.open()
    with SMBFileTransaction(w) as tr:
        query_info(tr, FileBasicInformation)
    got = tr.results[0]["last_write_time"].get_value()
    w.close()
    print("%s write_open=%d want=%d" % (name, got, ft(write_ns)))
    print("%s creation=%d want=%d" % (name, st.st_ctime_ns, times["creation"]))
    print("%s access=%d want=%d" % (name, st.st_atime_ns, times["access"]))
    print("%s change=%d want=%d" % (name, st.st_chgtime_ns, times["change"]))
case("torture.txt", False, times["write"])
case("robo.txt", True, times["write"])
case("old.txt", True, -52012800 * 10**9)   # 1968-05-08
PY
)
grep -q Traceback <<<"$out" && { echo "  FAIL [python]: $out" | head -20; FAIL=$((FAIL+1)); }
v() { sed -n "s/^$1 $2=\([-0-9]*\) want=\([-0-9]*\)$/\1 \2/p" <<<"$out"; }
same() { local p; p=$(v "$1" "$2"); [ -n "$p" ] && [ "${p% *}" = "${p#* }" ] && echo yes || echo "no: ${p:-none}"; }
check "smbtorture's order: the write time set before the close is the file's after it" "$(same torture.txt write)" yes
check "and an open to write (MAXIMUM_ALLOWED) reads it, as smbtorture reopens" "$(same torture.txt write_open)" yes
check "and the change time" "$(same torture.txt change)" yes
check "and the creation time" "$(same torture.txt creation)" yes
check "and the access time" "$(same torture.txt access)" yes
check "robocopy's order (written, then the times): the write time" "$(same robo.txt write)" yes
check "and the change time" "$(same robo.txt change)" yes
check "a write time in 1968 is kept" "$(same old.txt write)" yes
meta() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-meta-mtime" {print $2}'; }
check "S3 reads the write time as x-amz-meta-mtime" "$(meta robo.txt)" "1044245106.123456700"
check "and the one before 1970 with its minus" "$(meta old.txt)" "-52012800.000000000"
check "the bytes written before the times are the file's" "$(s3 "$ANN" "$U/fotos/robo.txt")" "bytes before the times"
drive_done
