#!/usr/bin/env bash
# Integration test: what macOS, robocopy and Windows' own tools ask of a file server, sent as they send it (smbprotocol,
# raw contexts and FSCTLs) -- AAPL's server query and RESOLVE_ID, OSX_COPYFILE (a copy of no chunks takes the source's
# EAs and streams), a CREATE with a Security Descriptor (SecD) and an allocation (AlSi), the file system FSCTLs
# (object id, compression, snapshots, reparse point, ODX, trim), DUPLICATE_EXTENTS, and a folder renamed whole while
# another client opens what is under it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an AAPL answer a Mac does not take (bitmap, server and volume caps, model), a RESOLVE_ID that does not find a
#     file by its id after a rename
#   * a COPYCHUNK of no chunks on an AAPL connection that copies no metadata, or one that copies it without AAPL
#   * a SecD that is not the computed descriptor taken, a garbage one not refused, AlSi not answered
#   * an object id that changes with a rename; SET_COMPRESSION of LZNT1 taken; snapshots into 15 bytes not refused;
#     a regular file answering as a reparse point; ODX taken (the client would not fall back to COPYCHUNK)
#   * DUPLICATE_EXTENTS that copies other bytes, or one past the source's end taken
#   * a folder rename that leaves files under both names, or none
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, what macOS and Windows' tools ask ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbapple
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start smbapple --shards 2
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'alpha' "$U/fotos/a.txt"
head -c $((4 << 20)) /dev/urandom > "$T/src.bin"
s3 "$ANN" -o /dev/null -X PUT -T "$T/src.bin" "$U/fotos/src.bin"
for i in $(seq 0 299); do echo "$i"; done | xargs -P 16 -I{} curl -s -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -X PUT --data-binary "f{}" "$U/fotos/tree/f{}.txt"
export HERE PS KA SA U
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
out=$("$PY" - 2>&1 <<'PY'
import os, sys, struct, threading, time, subprocess
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.create_contexts import SMB2CreateContextRequest
from smbprotocol.open import CreateDisposition, CreateOptions
P, KA, SA, U = (os.environ[k] for k in ("PS", "KA", "SA", "U"))
def ctx(name, data):
    c = SMB2CreateContextRequest(); c["buffer_name"] = name; c["buffer_data"] = data; return c
def answered(got, name):
    for c in got or []:
        if c["buffer_name"].get_value() == name:
            d = c["buffer_data"].get_value()
            return d if isinstance(d, bytes) else d.pack()
    return None
d = Drive(P, KA, SA, "fotos")
# AAPL: the server query.
o, got = d.open("a.txt", contexts=[ctx(b"AAPL", struct.pack("<IIQQ", 1, 0, 7, 7))])
a = answered(got, b"AAPL") or b""
print("aapl_cmd=%d" % (struct.unpack_from("<I", a, 0)[0] if len(a) >= 4 else -1))
if len(a) >= 32:
    print("aapl_bitmap=%d" % struct.unpack_from("<Q", a, 8)[0])
    print("aapl_server_caps=%d" % struct.unpack_from("<Q", a, 16)[0])
    print("aapl_volume_caps=%d" % struct.unpack_from("<Q", a, 24)[0])
    print("aapl_model=%d" % int("Xserve".encode("utf-16-le") in a))
st, b = d.query_info(o, 1, 6, 8)
fid = b[:8]
o.close()
# RESOLVE_ID after a rename.
o, _ = d.open("a.txt", access=READ | DELETE)
name = "renamed.txt".encode("utf-16-le")
d.set_info(o, 1, 10, struct.pack("<B7xQI", 0, 0, len(name)) + name)
o.close()
o, got = d.open("src.bin", contexts=[ctx(b"AAPL", struct.pack("<II", 2, 0) + fid)])
r = answered(got, b"AAPL") or b""
if len(r) >= 16:
    status, n = struct.unpack_from("<II", r, 8)
    print("resolve=%x:%s" % (status, r[16:16 + n].decode("utf-16-le", "replace")))
o.close()
# OSX_COPYFILE: a source with an EA and a stream, copied with no chunks on this AAPL connection.
s, _ = d.open("meta-src.txt", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
s.write(b"source", 0)
ea_name = b"colour"
ea = struct.pack("<IBBH", 0, 0, len(ea_name), 4) + ea_name + b"\0" + b"blue"
print("set_ea=%x" % d.set_info(s, 1, 15, ea))
st_, _ = d.open("meta-src.txt:tag", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
st_.write(b"stream bytes", 0); st_.close()
stk, key = d.ioctl(s, 0x00140078, b"", 32)
dst, _ = d.open("meta-dst.txt", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
copy = key[:24] + struct.pack("<II", 0, 0)
print("copyfile=%x" % d.ioctl(dst, 0x001440F2, copy, 12)[0])
time.sleep(0.5)
st2, eas = d.query_info(dst, 1, 15, 4096)
print("copied_ea=%d" % int(b"colour" in eas.lower()))
st3, streams = d.query_info(dst, 1, 22, 4096)
print("copied_stream=%d" % int(":tag:$DATA".encode("utf-16-le") in streams))
dst.close(); s.close()
# Without AAPL: a copy of no chunks copies no metadata.
d2 = Drive(P, KA, SA, "fotos")
s2, _ = d2.open("meta-src.txt", access=READ)
_, key2 = d2.ioctl(s2, 0x00140078, b"", 32)
dst2, _ = d2.open("meta-dst2.txt", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
d2.ioctl(dst2, 0x001440F2, key2[:24] + struct.pack("<II", 0, 0), 12)
time.sleep(0.5)
_, eas2 = d2.query_info(dst2, 1, 15, 4096)
print("plain_ea=%d" % int(b"colour" in eas2.lower()))
dst2.close(); s2.close()
# SecD and AlSi.
o, _ = d.open("src.bin")
st, sd = d.query_info(o, 3, 0, 65536, additional=7)
o.close()
print("secd_same=%x" % d.status_of_open("src.bin", contexts=[ctx(b"SecD", sd)]))
bad = bytearray(sd)
for i in range(20, len(bad) - 8):
    if bad[i:i + 4] in (b"\xff\x01\x1f\x00", b"\xa9\x00\x12\x00", b"\xbf\x01\x13\x00"):
        bad[i:i + 4] = b"\x00\x00\x01\x00"
        break
print("secd_other=%x" % d.status_of_open("src.bin", contexts=[ctx(b"SecD", bytes(bad))]))
print("secd_garbage=%x" % d.status_of_open("src.bin", contexts=[ctx(b"SecD", b"\x01\x00\x04\x80" + b"\xff" * 16)]))
from smbprotocol.open import Open, ImpersonationLevel, FileAttributes
o = Open(d.tree, "alsi.bin")
o.create(ImpersonationLevel.Impersonation, READ | WRITE, FileAttributes.FILE_ATTRIBUTE_NORMAL, SHARE_ALL,
         CreateDisposition.FILE_OVERWRITE_IF, CreateOptions.FILE_NON_DIRECTORY_FILE,
         create_contexts=[ctx(b"AlSi", struct.pack("<Q", 1 << 20))])
print("alsi=%d" % o.allocation_size)
o.close()
# FSCTLs.
o, _ = d.open("src.bin", access=READ | WRITE)
st, oid = d.ioctl(o, 0x000900C0, b"", 64)
print("objectid=%x:%d" % (st, len(oid)))
st, comp = d.ioctl(o, 0x0009003C, b"", 2)
print("get_compression=%x:%s" % (st, comp.hex()))
print("set_compression_none=%x" % d.ioctl(o, 0x0009C040, struct.pack("<H", 0), 0)[0])
print("set_compression_lznt1=%x" % d.ioctl(o, 0x0009C040, struct.pack("<H", 2), 0)[0])
print("snapshots_15=%x" % d.ioctl(o, 0x00144064, b"", 15)[0])
print("snapshots_16=%x" % d.ioctl(o, 0x00144064, b"", 16)[0])
print("reparse=%x" % d.ioctl(o, 0x000900A8, b"", 1024)[0])
print("odx=%x" % d.ioctl(o, 0x00094264, b"\0" * 32, 1024)[0])
src_id = o.file_id
o.close()
o, _ = d.open("renamed.txt", access=READ)
st, oid2 = d.ioctl(o, 0x000900C0, b"", 64)
o.close()
o, _ = d.open("a-oid.txt", access=READ | WRITE | DELETE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
_, before = d.ioctl(o, 0x000900C0, b"", 64)
name = "b-oid.txt".encode("utf-16-le")
d.set_info(o, 1, 10, struct.pack("<B7xQI", 0, 0, len(name)) + name)
o.close()
o, _ = d.open("b-oid.txt", access=READ)
_, after = d.ioctl(o, 0x000900C0, b"", 64)
o.close()
print("objectid_kept=%d" % int(before[:16] == after[:16] and len(before) == 64))
# DUPLICATE_EXTENTS_TO_FILE: 4 MiB of src.bin into dup.bin.
s, _ = d.open("src.bin", access=READ)
t, _ = d.open("dup.bin", access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
print("dup=%x" % d.ioctl(t, 0x00098344, s.file_id + struct.pack("<QQQ", 0, 0, 4 << 20), 0)[0])
print("dup_past_end=%x" % d.ioctl(t, 0x00098344, s.file_id + struct.pack("<QQQ", 0, 0, 8 << 20), 0)[0])
t.close(); s.close()
# A folder renamed whole while another client opens a file under it.
seen = {"old": set(), "new": set()}
stop = []
def opener():
    d3 = Drive(P, KA, SA, "fotos")
    while not stop:
        for side, path in (("old", "tree\\f7.txt"), ("new", "moved\\f7.txt")):
            seen[side].add("%x" % d3.status_of_open(path))
th = threading.Thread(target=opener); th.start()
time.sleep(0.3)
o, _ = d.open("tree", access=READ | DELETE, options=CreateOptions.FILE_DIRECTORY_FILE)
name = "moved".encode("utf-16-le")
# A folder with a file open under it is not renamed (ACCESS_DENIED, as Windows has it and smbtorture's
# smb2.rename checks): tried again, as the Finder and Explorer do, until the other client's open is closed.
for _ in range(200):
    st = d.set_info(o, 1, 10, struct.pack("<B7xQI", 0, 0, len(name)) + name)
    if st != 0xC0000022:
        break
    time.sleep(0.01)
print("tree_rename=%x" % st)
o.close()
time.sleep(0.5)
stop.append(1); th.join()
print("tree_old_seen=" + ",".join(sorted(seen["old"])))
print("tree_new_seen=" + ",".join(sorted(seen["new"])))
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "AAPL: the server query answered" "$(v aapl_cmd)" 1
check "with the bitmap asked" "$(v aapl_bitmap)" 7
check "READ_DIR_ATTR and OSX_COPYFILE" "$(v aapl_server_caps)" 3
check "RESOLVE_ID and FULL_SYNC (a share not case-sensitive)" "$(v aapl_volume_caps)" 5
check "and the model" "$(v aapl_model)" 1
check "RESOLVE_ID finds a file by its id after a rename" "$(v resolve)" "0:renamed.txt"
check "an EA set" "$(v set_ea)" 0
check "a copy of no chunks on an AAPL connection" "$(v copyfile)" 0
check "takes the source's EA" "$(v copied_ea)" 1
check "and its stream" "$(v copied_stream)" 1
check "without AAPL it takes no metadata" "$(v plain_ea)" 0
check "a SecD that is the computed descriptor is taken" "$(v secd_same)" 0
check "one with another mask is ACCESS_DENIED" "$(v secd_other)" c0000022
check "and a garbage one INVALID_SECURITY_DESCR" "$(v secd_garbage)" c0000079
check "AlSi of 1 MiB is the new file's allocation" "$(v alsi)" $((1 << 20))
check "an object id of 64 bytes" "$(v objectid)" "0:64"
check "kept through a rename" "$(v objectid_kept)" 1
check "no compression" "$(v get_compression)" "0:0000"
check "SET_COMPRESSION of none is taken" "$(v set_compression_none)" 0
check "and of LZNT1 refused as not supported (a volume that compresses nothing)" "$(v set_compression_lznt1)" c00000bb
check "snapshots into 15 bytes is INVALID_PARAMETER" "$(v snapshots_15)" c000000d
check "into 16 it answers" "$(v snapshots_16)" 0
check "a regular file is no reparse point" "$(v reparse)" c0000275
check "ODX is not supported (the client falls back to COPYCHUNK)" "$(v odx)" c00000bb
check "DUPLICATE_EXTENTS of 4 MiB" "$(v dup)" 0
check "copies the bytes" "$(s3 "$ANN" "$U/fotos/dup.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/src.bin")"
check "past the source's end is refused" "$(v dup_past_end | grep -cE '^c0')" 1
check "a folder rename is taken" "$(v tree_rename)" 0
check "the folder's files are all under the new name" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=moved/" | grep -o '<Key>' | wc -l)" 300
check "and none under the old" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=tree/" | grep -o '<Key>' | wc -l)" 0
check "an open under either name was found, not found or a sharing violation, never anything else" \
    "$(tr ',' '\n' <<<"$(v tree_old_seen),$(v tree_new_seen)" | grep -vxE '0|c0000034|c000003a|c0000043|' | wc -l)" 0
drive_done
