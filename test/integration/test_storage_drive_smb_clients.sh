#!/usr/bin/env bash
# Integration test: the buckets as an SMB drive, through the clients people use: smbclient at each dialect, with
# signing and with encryption required, and smbprotocol's Python client when it is installed.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file of 0 bytes, 1 byte, one credit's 65536 bytes or 100 MB that does
#     not come back byte for byte (sha256), over SMB and over S3
#   * put, get, mkdir, rename and del that S3 does not see as SMB said
#   * a listing of more names than one QUERY_DIRECTORY answer holds that loses
#     or repeats one
#   * a recursive mput and mget of a tree that does not come back whole
#   * a dialect, SMB 2.1, 3.0 or 3.1.1, that cannot carry the conversation
#   * a session that cannot sign every message when the client requires it,
#     or cannot seal when the client requires encryption
#   * a second client library (smbprotocol) that reads or writes otherwise
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, its clients ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbcl
trap 'daemon_stop' EXIT
daemon_start "$BIN"
drive_start smbcl --shards 2
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

# ── sizes, both ways, compared by sha256 ────────────────────────────────────
mkdir -p "$T/in" "$T/out"
: > "$T/in/zero.bin"
printf 'x' > "$T/in/one.bin"
head -c 65536 /dev/urandom > "$T/in/credit.bin"
head -c 104857600 /dev/urandom > "$T/in/big.bin"
for f in zero one credit big; do
    smb "$ANN" fotos SMB3_11 "put $T/in/$f.bin $f.bin" >/dev/null
    s3 "$ANN" -o "$T/out/$f.s3" "$U/fotos/$f.bin"
    check "$f: put over SMB reads back over S3" "$(sha "$T/out/$f.s3")" "$(sha "$T/in/$f.bin")"
    smb "$ANN" fotos SMB3_11 "get $f.bin $T/out/$f.smb" >/dev/null
    check "$f: and over SMB" "$(sha "$T/out/$f.smb" 2>/dev/null)" "$(sha "$T/in/$f.bin")"
done
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/in/credit.bin" "$U/fotos/from-s3.bin"
smb "$ANN" fotos SMB3_11 "get from-s3.bin $T/out/from-s3.bin" >/dev/null
check "a file put over S3 reads back over SMB" "$(sha "$T/out/from-s3.bin")" "$(sha "$T/in/credit.bin")"

# ── the everyday commands ───────────────────────────────────────────────────
smb "$ANN" fotos SMB3_11 "mkdir alben; put $T/in/one.bin alben/a.txt; rename alben/a.txt alben/b.txt" >/dev/null
check "mkdir is S3's folder marker" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$U/fotos/alben/")" 200
check "rename is S3's new key" "$(s3 "$ANN" "$U/fotos/alben/b.txt")" x
check "and not its old one" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/alben/a.txt")" 404
smb "$ANN" fotos SMB3_11 "del alben/b.txt" >/dev/null
check "del is S3's removal" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/alben/b.txt")" 404
smb "$ANN" fotos SMB3_11 "rmdir alben" >/dev/null
check "rmdir of an empty folder removes its marker" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$U/fotos/alben/")" 404

# ── a listing past one answer ───────────────────────────────────────────────
mkdir -p "$T/many"
for i in $(seq -w 1 1500); do printf '%s' "$i" > "$T/many/f$i.txt"; done
smb "$ANN" fotos SMB3_11 "mkdir many; cd many; lcd $T/many; prompt off; mput *" >/dev/null
# S3 gives a page of 1000 at most, so two pages.
keys=$( { s3 "$ANN" "$U/fotos?list-type=2&prefix=many/f"; s3 "$ANN" "$U/fotos?list-type=2&prefix=many/f&start-after=many/f1000.txt"; } |
    grep -o '<Key>many/f[0-9]*\.txt</Key>' | sort -u | wc -l)
check "1500 files put by mput are 1500 keys" "$keys" 1500
names=$(smb "$ANN" fotos SMB3_11 "cd many; ls" | grep -o 'f[0-9]*\.txt' | sort)
check "ls of 1500 names lists each once" "$(echo "$names" | uniq | wc -l) $(echo "$names" | wc -l)" "1500 1500"

# ── recursive mput and mget ─────────────────────────────────────────────────
mkdir -p "$T/tree/a/b/c" "$T/tree/d"
for p in a/one a/b/two a/b/c/three d/four top; do head -c $((RANDOM * 7)) /dev/urandom > "$T/tree/$p.bin"; done
smb "$ANN" fotos SMB3_11 "mkdir tree; cd tree; lcd $T/tree; prompt off; recurse on; mput *" >/dev/null
mkdir -p "$T/back"
smb "$ANN" fotos SMB3_11 "lcd $T/back; prompt off; recurse on; mget tree" >/dev/null
check "a tree put with mput and fetched with mget is the same tree" \
    "$(cd "$T/back/tree" 2>/dev/null && find . -type f -exec sha256sum {} + | sort -k2 | sha256sum)" \
    "$(cd "$T/tree" && find . -type f -exec sha256sum {} + | sort -k2 | sha256sum)"

# ── dialects, signing, encryption ───────────────────────────────────────────
for proto in SMB2 SMB3 SMB2_10 SMB3_00 SMB3_11; do
    out=$(smb "$ANN" fotos "$proto" "get credit.bin $T/out/credit-$proto.bin" -d1)
    check "$proto reads a file" "$(sha "$T/out/credit-$proto.bin" 2>/dev/null)" "$(sha "$T/in/credit.bin")"
done
out=$(smb "$ANN" fotos SMB3_11 "get credit.bin $T/out/credit-signed.bin" --option='client signing=required')
check "signing required: the session signs and the file reads" "$(sha "$T/out/credit-signed.bin" 2>/dev/null)" "$(sha "$T/in/credit.bin")"
for proto in SMB3_00 SMB3_11; do
    out=$(smb "$ANN" fotos "$proto" "put $T/in/big.bin sealed-$proto.bin; get sealed-$proto.bin $T/out/sealed-$proto.bin" \
          --option='client smb encrypt=required')
    check "$proto, encryption required: 100 MB sealed both ways" "$(sha "$T/out/sealed-$proto.bin" 2>/dev/null)" "$(sha "$T/in/big.bin")"
done
out=$(smb "$ANN" fotos SMB2_10 "ls" --option='client smb encrypt=required')
check "SMB 2.1, which cannot seal, is refused when encryption is required" "$(echo "$out" | grep -c 'from-s3.bin')" 0

# ── a second client library ─────────────────────────────────────────────────
PY=$(drive_python)
if [ -z "$PY" ]; then
    echo "  SKIP (part): no Python with smbprotocol (set SMB_PYTHON to one)"
else
    out=$(PS=$PS KA=$KA SA=$SA SRC="$T/in/credit.bin" "$PY" - <<'PYTHON' 2>&1
import hashlib, os, smbclient
smbclient.register_session("127.0.0.1", port=int(os.environ["PS"]), username=os.environ["KA"],
                           password=os.environ["SA"], encrypt=False)
root = r"\\127.0.0.1\fotos"
port = int(os.environ["PS"])
data = open(os.environ["SRC"], "rb").read()
smbclient.makedirs(root + r"\py", exist_ok=True, port=port)
with smbclient.open_file(root + r"\py\made.bin", mode="wb", port=port) as f:
    f.write(data)
with smbclient.open_file(root + r"\py\made.bin", mode="rb", port=port) as f:
    back = f.read()
print("same" if back == data else "differs")
print(sorted(smbclient.listdir(root + r"\py", port=port)))
with smbclient.open_file(root + r"\credit.bin", mode="rb", port=port) as f:
    f.seek(1000)
    print(hashlib.sha256(f.read(100)).hexdigest() == hashlib.sha256(data[1000:1100]).hexdigest())
PYTHON
)
    check "smbprotocol writes and reads a file back" "$(echo "$out" | sed -n 1p)" same
    check "and lists its folder" "$(echo "$out" | sed -n 2p)" "['made.bin']"
    check "and reads at an offset" "$(echo "$out" | sed -n 3p)" True
    check "what it wrote is S3's" "$(s3 "$ANN" "$U/fotos/py/made.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/in/credit.bin")"
fi

drive_done
