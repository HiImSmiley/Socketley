#!/usr/bin/env bash
# Integration test: what Windows' "Check Names" and Quota tab ask a drive over SMB -- \lsarpc LookupNames4 and
# LookupSids3 (the calls without a policy handle) and QUERY_INFO of the quota class: the signed-in user's entry, its
# use and the share's bound, then the end of the list until a RestartScan.
#
# rpcclient (Samba's NDR, which takes no answer a byte off) asks for the well-known names on a connection of its
# own; the drive's users are named on the connection whose Security Descriptor gave their SIDs, as Explorer asks the
# Security tab and then Check Names over one, so smbprotocol asks those: the descriptor, then \lsarpc by hand.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * LookupNames4 or LookupSids3 not answered (opnum out of range): the dialog cannot add a drive user
#   * an answer Samba's NDR does not read (a name's RPC_UNICODE_STRING off its four-byte alignment): ARRAY_BOUNDS
#   * a name in DOMAIN\name or name@domain form not found, one under another domain or one not known found
#   * a SID LookupNames4 gave that LookupSids3 does not name back
#   * the quota entry not the signed-in user's SID, its limit not the share's quota, its use not the bytes written
#   * a second query without RestartScan answering again (Explorer would list the entry forever)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB, LookupNames4/LookupSids3 and the quota query ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: smbprotocol is not installed"; exit 0; }
daemon_isolate drlsaquota
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<'SHARES'
[fotos]
bucket = fotos
write = ann, cid
read = ben
quota = 100M
SHARES
drive_start drlsaquota --shares "$T/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
head -c $((3 << 20)) /dev/urandom > "$T/three.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/three.bin" "$U/fotos/three.bin"

# ── the well-known names, through Samba's NDR ──
if command -v rpcclient >/dev/null 2>&1; then
    # A configuration of its own, empty, so a host without /etc/samba/smb.conf does not add its complaint to the answer.
    : > "$T/rpc-smb.conf"
    rpc() { rpcclient -s "$T/rpc-smb.conf" 127.0.0.1 -p "$PS" -U "$KA%$SA" -c "$1" 2>&1; }
    check "rpcclient lookupsids3 reads the answer" "$(rpc 'lookupsids3 S-1-5-32-544 S-1-1-0' | tr '\n' '|')" \
        'S-1-5-32-544 Administrators (4)|S-1-1-0 Everyone (5)|'
    check "rpcclient lookupnames4 likewise" "$(rpc 'lookupnames4 Administrators' | awk '{print $1, $2}')" \
        "Administrators S-1-5-32-544"
else
    echo "  (rpcclient is not installed: the checks through Samba's NDR are left out)"
fi

# ── one connection: a descriptor, \lsarpc, the quota ──
"$PY" - "$PS" "$KA" "$SA" > "$T/smb.out" 2>&1 <<'PY'
import struct, sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import (Open, ImpersonationLevel, FilePipePrinterAccessMask, FileAttributes, ShareAccess,
                              CreateDisposition, CreateOptions, SMB2QueryInfoRequest, SMB2QueryInfoResponse)
from smbprotocol.exceptions import SMBResponseException
port, user, secret = int(sys.argv[1]), sys.argv[2], sys.argv[3]
conn = Connection(uuid.uuid4(), "127.0.0.1", port); conn.connect()
s = Session(conn, user, secret, require_encryption=False); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
A = FilePipePrinterAccessMask
def opened(tree, name, access, attrs=0, options=0):
    o = Open(tree, name)
    o.create(ImpersonationLevel.Impersonation, access, attrs, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
             CreateDisposition.FILE_OPEN, options)
    return o
def query(o, info_type, info_class, extra, buffer=b""):
    q = SMB2QueryInfoRequest()
    q["info_type"] = info_type
    q["file_info_class"] = info_class
    q["output_buffer_length"] = 8192
    q["additional_information"] = extra
    q["file_id"] = o.file_id
    q["buffer"] = buffer
    req = conn.send(q, s.session_id, t.tree_connect_id)
    try:
        resp = conn.receive(req)
    except SMBResponseException as e:
        return e.status, b""
    r = SMB2QueryInfoResponse(); r.unpack(resp["data"].get_value())
    return 0, r["buffer"].get_value()
def sid_text(b):
    return "S-%d-%d%s" % (b[0], int.from_bytes(b[2:8], "big"),
                          "".join("-%d" % struct.unpack_from("<I", b, 8 + 4 * i)[0] for i in range(b[1])))
def sid_bytes(text):
    p = [int(x) for x in text.split("-")[1:]]
    return bytes([p[0], len(p) - 2]) + p[1].to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in p[2:])

f = opened(t, "three.bin", A.READ_CONTROL | A.FILE_READ_ATTRIBUTES)
status, sd = query(f, 3, 0, 0x7)      # owner, group, DACL
print("descriptor status=%x size=%d" % (status, len(sd)))

# ── \lsarpc, DCE/RPC over the pipe by hand (C706; MS-LSAT 3.1.4.8, 3.1.4.9) ──
ipc = TreeConnect(s, r"\\127.0.0.1\IPC$"); ipc.connect()
p = opened(ipc, "lsarpc", A.FILE_READ_DATA | A.FILE_WRITE_DATA | A.FILE_READ_ATTRIBUTES)
def pdu(ptype, call_id, body):
    return struct.pack("<BBBBIHHI", 5, 0, ptype, 3, 0x10, 16 + len(body), 0, call_id) + body
lsarpc = uuid.UUID("12345778-1234-abcd-ef00-0123456789ab").bytes_le + struct.pack("<HH", 0, 0)
ndr = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le + struct.pack("<I", 2)
p.write(pdu(11, 1, struct.pack("<HHIB3xHB1x", 4280, 4280, 0, 1, 0, 1) + lsarpc + ndr), 0)
ack = p.read(0, 4280)
print("bind ptype=%d" % ack[2])
calls = [1]
def call(opnum, stub):
    calls[0] += 1
    p.write(pdu(0, calls[0], struct.pack("<IHH", len(stub), 0, opnum) + stub), 0)
    r = p.read(0, 65536)
    if r[2] != 2:
        raise RuntimeError("ptype %d status %x" % (r[2], struct.unpack_from("<I", r, 24)[0]))
    return r[24:]
class reader:
    def __init__(self, b): self.b, self.at = b, 0
    def align(self, n): self.at = (self.at + n - 1) // n * n
    def u16(self): self.align(2); v = struct.unpack_from("<H", self.b, self.at)[0]; self.at += 2; return v
    def u32(self): self.align(4); v = struct.unpack_from("<I", self.b, self.at)[0]; self.at += 4; return v
    def ustr_head(self): self.align(4); n = self.u16(); self.u16(); return n, self.u32()
    def ustr_body(self, head):
        if not head[1]: return ""
        self.u32(); self.u32(); n = self.u32()
        s = self.b[self.at:self.at + 2 * n].decode("utf-16-le"); self.at += 2 * n; self.align(4); return s
    def sid(self):
        self.u32(); n = self.b[self.at + 1]; v = self.b[self.at:self.at + 8 + 4 * n]; self.at += 8 + 4 * n
        return sid_text(v)
def domains(r):
    out = []
    if r.u32():
        entries = r.u32(); ptr = r.u32(); r.u32()
        if ptr:
            r.u32()
            heads = [(r.ustr_head(), r.u32()) for _ in range(entries)]
            for h, sp in heads:
                out.append((r.ustr_body(h), r.sid() if sp else ""))
    return out
def ustr(strings):
    head, body = b"", b""
    for x in strings:
        u = x.encode("utf-16-le")
        head += struct.pack("<HHI", len(u), len(u), 0x20000 + 4 * len(head))
        body += struct.pack("<III", len(u) // 2, 0, len(u) // 2) + u + b"\0" * (-len(u) % 4)
    return head, body
def names4(names):
    head, body = ustr(names)
    # Count, Names[], TranslatedSids {0, NULL}, LookupLevel (1, padded), MappedCount, LookupOptions, ClientRevision.
    r = reader(call(77, struct.pack("<II", len(names), len(names)) + head + body + struct.pack("<IIHHIII", 0, 0, 1, 0, 0, 0, 2)))
    doms = domains(r)
    n = r.u32(); ptr = r.u32(); out = []
    if ptr:
        r.u32()
        ents = []
        for _ in range(n):
            use = r.u16(); sp = r.u32(); di = r.u32(); r.u32(); ents.append((use, sp, di))
        for use, sp, di in ents:
            out.append((use, r.sid() if sp else "", doms[di][0] if di < len(doms) else ""))
    r.u32()
    return out, r.u32()
def sids3(sids):
    raw = [sid_bytes(x) for x in sids]
    stub = struct.pack("<III", len(raw), 0x20000, len(raw)) + b"".join(struct.pack("<I", 0x20004 + 4 * i) for i in range(len(raw)))
    stub += b"".join(struct.pack("<I", b[1]) + b for b in raw)
    # TranslatedNames {0, NULL}, LookupLevel (1, padded), MappedCount, LookupOptions, ClientRevision.
    r = reader(call(76, stub + struct.pack("<IIHHIII", 0, 0, 1, 0, 0, 0, 2)))
    doms = domains(r)
    n = r.u32(); ptr = r.u32(); out = []
    if ptr:
        r.u32()
        ents = []
        for _ in range(n):
            use = r.u16(); h = r.ustr_head(); di = r.u32(); r.u32(); ents.append((use, h, di))
        for use, h, di in ents:
            out.append((use, r.ustr_body(h), doms[di][0] if di < len(doms) else ""))
    r.u32()
    return out, r.u32()

found, st = names4(["ann", "ben", "cid", "nobody"])
print("names4 status=%x" % st)
for name, (use, sid, dom) in zip(["ann", "ben", "cid", "nobody"], found):
    print("sid %s %s %d %s" % (name, sid or "-", use, dom or "-"))
ann = found[0][1]
named, st = sids3([ann, "S-1-5-32-544", "S-1-5-21-1-2-3-4242"])
print("sids3 status=%x" % st)
for sid, (use, name, dom) in zip([ann, "S-1-5-32-544", "unknown"], named):
    print("name %s %s\\%s %d" % (sid, dom, name or "-", use))
dom = named[0][2]
forms, st = names4(["ben@" + dom, dom + "\\cid", "OTHER\\cid"])
for name, (use, sid, d) in zip(["ben@", "dom\\cid", "OTHER\\cid"], forms):
    print("form %s %s" % (name, sid or "-"))

# ── QUERY_INFO, quota class (MS-SMB2 2.2.37.1, MS-FSCC 2.4.36) ──
root = opened(t, "", A.GENERIC_READ, FileAttributes.FILE_ATTRIBUTE_DIRECTORY, CreateOptions.FILE_DIRECTORY_FILE)
def quota(restart):
    # SMB2_QUERY_QUOTA_INFO: ReturnSingle, RestartScan, Reserved, SidListLength, StartSidLength, StartSidOffset.
    status, b = query(root, 4, 0, 0, struct.pack("<BBHIII", 0, 1 if restart else 0, 0, 0, 0, 0))
    if status:
        return "status=%x" % status
    nxt, sidlen, _, used, thr, lim = struct.unpack_from("<IIqqqq", b, 0)
    return "used=%d threshold=%d limit=%d sid=%s next=%d" % (used, thr, lim, sid_text(b[40:40 + sidlen]), nxt)
print("quota first " + quota(True))
print("quota again " + quota(False))
print("quota restart " + quota(True))
PY
v() { sed -n "s/^$1 //p" "$T/smb.out"; }
grep -q Traceback "$T/smb.out" && sed 's/^/    /' "$T/smb.out" | tail -8
check "the descriptor is given" "$(v descriptor | grep -c 'status=0 ')" 1
check "the pipe binds" "$(v bind)" "ptype=12"
sid() { v sid | awk -v n="$1" '$1 == n {print $2}'; }
ann=$(sid ann); ben=$(sid ben); cid=$(sid cid)
check "LookupNames4 gives the share file's users their SIDs, as users" \
    "$(v sid | awk '$1 != "nobody" && $2 ~ /^S-1-5-21-/ && $3 == 1' | wc -l)" 3
check "each a SID of its own" "$(printf '%s\n' "$ann" "$ben" "$cid" | sort -u | grep -c '^S-1-5-21-')" 3
check "none to a name it does not know, and says some were not mapped" "$(sid nobody) $(v names4 | head -1)" "- status=107"
check "LookupSids3 names the SID back" "$(v name | awk -v s="$ann" '$1 == s {print $2}' | sed 's/.*\\//')" ann
check "and Administrators, and not a SID it never gave" \
    "$(v name | awk '$1 == "S-1-5-32-544" || $1 == "unknown" {print $2}' | tr '\n' ' ')" 'BUILTIN\Administrators \- '
check "a name written user@domain and DOMAIN\\user is found, not under another domain" \
    "$(v form | awk '{print $2}' | tr '\n' ' ')" "$ben $cid - "
first=$(v "quota first")
check "the quota entry is the signed-in user's" "$(sed -n 's/.* sid=\([^ ]*\).*/\1/p' <<<"$first")" "${ann:-no SID}"
check "its limit and threshold the share's quota" "$(sed -n 's/.*threshold=\([0-9]*\) limit=\([0-9]*\).*/\1 \2/p' <<<"$first")" \
    "104857600 104857600"
used=$(sed -n 's/.*used=\([0-9]*\).*/\1/p' <<<"$first")
check "its use the bytes in the share" "$([ "${used:-0}" -ge $((3 << 20)) ] && [ "${used:-0}" -lt $((4 << 20)) ] && echo yes || echo "$first")" yes
check "the next query without RestartScan is the end" "$(v 'quota again')" "status=8000001a"
check "and RestartScan answers again" "$(v 'quota restart' | grep -c 'limit=104857600')" 1
drive_done
