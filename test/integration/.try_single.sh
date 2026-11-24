#!/usr/bin/env bash
set -uo pipefail
BIN=$(pwd)/bin/Release/socketley
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"; . "$HERE/lib_ports.sh"; . "$HERE/lib_drive.sh"
exec 2>&1
daemon_isolate trysingle; trap daemon_stop EXIT; daemon_start "$BIN"
drive_start trysingle
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
PY=$(drive_python)
"$PY" - "$PS" "$KA" "$SA" <<'PY'
import sys, uuid, collections
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions, FileInformationClass, QueryDirectoryFlags
from smbprotocol.exceptions import SMBResponseException
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
d = Open(t, "many")
d.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_ALL, FileAttributes.FILE_ATTRIBUTE_DIRECTORY,
         ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE, CreateDisposition.FILE_OPEN_IF, CreateOptions.FILE_DIRECTORY_FILE)
for i in range(699, -1, -1):
    f = Open(t, "many\\t%03d-%d.txt" % (i, i))
    f.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_ALL, FileAttributes.FILE_ATTRIBUTE_NORMAL,
             ShareAccess.FILE_SHARE_READ, CreateDisposition.FILE_CREATE, CreateOptions.FILE_NON_DIRECTORY_FILE)
    f.close()
names = []
flags = QueryDirectoryFlags.SMB2_RESTART_SCANS
calls = 0
while True:
    try:
        got = d.query_directory("*", FileInformationClass.FILE_BOTH_DIRECTORY_INFORMATION, flags=flags, max_output=int(__import__("os").environ.get("MAXOUT", "65536")))
    except SMBResponseException as e:
        print("ended", hex(e.status)); break
    calls += 1
    for g in got:
        names.append(g['file_name'].get_value().decode('utf-16-le'))
    if calls == 1: print("first answer", len(got))
    flags = QueryDirectoryFlags.SMB2_RETURN_SINGLE_ENTRY
names = [n for n in names if n not in (".", "..")]
dups = [n for n, k in collections.Counter(names).items() if k > 1]
print("calls", calls, "names", len(names), "dups", dups[:5])
PY
