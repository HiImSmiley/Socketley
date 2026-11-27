#!/usr/bin/env bash
# Integration test: two ways a WebDAV request made files it should not have. A LOCK of a name that is free makes an
# empty file there (RFC 4918 9.10.4), after a stat, a listing and the lock's round of the shards: a PUT of the same
# name that finished meanwhile was overwritten by the empty file. And `POST ?unzip` unpacked whatever an archive's
# directory said it holds, with no look at the sum: a deflated gigabyte of nothing is a terabyte on the disk, and the
# job goes on when its client is gone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * LOCK's empty file put without "only if none is there": a file of 0 bytes where a PUT of the same moment was
#     answered 201
#   * the condition breaking the plain case: a LOCK of a free name not answered 201 with an empty file made
#   * an archive unpacked without its sum looked at: one whose directory says more than the disk holds answered 201
#   * the bound taking an honest archive: a small one not unpacked
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage WebDAV, a LOCK's new file and an archive's sum ==="
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

daemon_isolate davnew
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1915))
U="http://127.0.0.1:$P1"
T="$SOCKETLEY_TMPD"
printf '[ann]\nAKIADAVLKANN00000000:davlkannsecretdavlkannsecretdavlkann000\n' > "$T/creds"
A="AKIADAVLKANN00000000:davlkannsecretdavlkannsecretdavlkann000"
"$BIN" create storage davnew -p "$P1" --dir "$T/d" --credentials "$T/creds" --shards 4 -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
code() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }
s3() { local who=$1; shift; curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" "$@"; }
s3 "$A" -o /dev/null -X PUT "$U/docs"
LOCKINFO='<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>ann</D:owner></D:lockinfo>'

# ── LOCK of a free name ──
check "a LOCK of a free name is 201" "$(code -u "$A" -X LOCK -d "$LOCKINFO" "$U/~dav/docs/free.txt")" 201
check "and made the empty file" "$(s3 "$A" -o /dev/null -w '%{http_code} %{size_download}' "$U/docs/free.txt")" "200 0"
# A PUT and a LOCK of the same new name at the same moment, 400 names: whichever comes first, the bytes a PUT was
# answered 201 for are the file's.
printf 'the bytes of a PUT' > "$T/body"
race() {
    local n=$1
    local a b
    curl -s -m 30 -o /dev/null -w '%{http_code}' -u "$A" -T "$T/body" "$U/~dav/docs/race/n$n.txt" > "$T/race.$n" &
    a=$!
    curl -s -m 30 -o /dev/null -u "$A" -X LOCK -d "$LOCKINFO" "$U/~dav/docs/race/n$n.txt" &
    b=$!
    wait "$a" "$b"
}
check "the folder of the race is made" "$(code -u "$A" -X MKCOL "$U/~dav/docs/race/")" 201
for n in $(seq 1 400); do race "$n"; done
lost=0; put=0
for n in $(seq 1 400); do
    # A PUT the shared lock was taken before is answered 423; only one that was answered 201 or 204 left its bytes.
    case "$(cat "$T/race.$n")" in 201|204) put=$((put+1)) ;; *) continue ;; esac
    [ "$(s3 "$A" "$U/docs/race/n$n.txt")" = 'the bytes of a PUT' ] || lost=$((lost+1))
done
echo "  ($put of 400 PUTs were taken beside their LOCK)"
check "no PUT that was taken lost its bytes to the LOCK's empty file" "$lost" 0
check "and PUTs were taken beside their LOCK at all" "$([ "$put" -ge 20 ] && echo yes || echo "$put")" yes

# ── an archive's sum ──
python3 - "$T" <<'ZEOF'
import struct, sys, zipfile
t = sys.argv[1]
with zipfile.ZipFile(t + "/small.zip", "w") as z:
    for k in range(3):
        z.writestr("s%d.txt" % k, b"small %d\n" % k, zipfile.ZIP_DEFLATED)
# 2,000 files, each said by the directory to unpack to 4 GiB less two bytes: 8 TiB of one deflated KiB each.
with zipfile.ZipFile(t + "/sum.zip", "w") as z:
    for k in range(2000):
        z.writestr("z%04d.bin" % k, b"\0" * 1024, zipfile.ZIP_DEFLATED, 9)
b = bytearray(open(t + "/sum.zip", "rb").read())
at = b.find(b"PK\x01\x02")
while at >= 0:
    struct.pack_into("<I", b, at + 24, 0xFFFFFFFE)
    at = b.find(b"PK\x01\x02", at + 46)
open(t + "/sum.zip", "wb").write(bytes(b))
ZEOF
check "an honest archive is put" "$(code -u "$A" -T "$T/small.zip" "$U/~dav/docs/small.zip")" 201
check "and unpacked" "$(code -u "$A" -X POST "$U/~dav/docs/small.zip?unzip") $(s3 "$A" "$U/docs/small/s1.txt")" "201 small 1"
check "one whose directory says 8 TiB is put" "$(code -u "$A" -T "$T/sum.zip" "$U/~dav/docs/sum.zip")" 201
check "and refused before a file of it is written: 507" "$(code -u "$A" -X POST "$U/~dav/docs/sum.zip?unzip")" 507
check "nothing of it is there" "$(s3 "$A" "$U/docs?list-type=2&prefix=sum/" | grep -c '<Key>')" 0
check "the honest one is unpacked again after it" "$(code -u "$A" -X POST "$U/~dav/docs/small.zip?unzip")" 201
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
