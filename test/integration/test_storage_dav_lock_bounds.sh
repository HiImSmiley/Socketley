#!/usr/bin/env bash
# Integration test: one user's WebDAV locks leave the others theirs. The lock table had one bound for everyone
# together (65,536) and none of its own for a user, and shared locks of one file stand beside each other, each for up
# to an hour with an owner of up to 8 KiB: whoever may write one file took the table, and every other client's LOCK
# -- Windows, macOS and Office lock before they write -- was answered 503 from then on.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no bound of a user's own: the 1,025th shared lock of one file taken like the first
#   * the bound taking the others too: another user's LOCK refused once the first holds all of hers
#   * a bound that never lets go: a LOCK refused after one of the user's own is given up
#   * every shard not holding the same count: the refusal coming from some shards only
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage WebDAV locks, a user's bound ==="
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

daemon_isolate davlkbnd
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1914))
U="http://127.0.0.1:$P1"
T="$SOCKETLEY_TMPD"
cat > "$T/creds" <<EOF
[ann]
AKIADAVLKANN00000000:davlkannsecretdavlkannsecretdavlkann000
[ben]
AKIADAVLKBEN00000000:davlkbensecretdavlkbensecretdavlkben000
EOF
A="AKIADAVLKANN00000000:davlkannsecretdavlkannsecretdavlkann000"
B="AKIADAVLKBEN00000000:davlkbensecretdavlkbensecretdavlkben000"
"$BIN" create storage davlkbnd -p "$P1" --dir "$T/d" --credentials "$T/creds" --shards 2 -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
code() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }
s3() { local who=$1; shift; curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" "$@"; }
s3 "$A" -o /dev/null -X PUT "$U/docs"
# ben may write everything in ann's library, so a refusal is the lock's bound and nobody else's.
s3 "$A" -o /dev/null -X PUT --data-binary '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::docs","arn:aws:s3:::docs/*"]}]}' "$U/docs?policy"
s3 "$A" -o /dev/null -X PUT --data-binary 'x' "$U/docs/x.txt"
printf '<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>%s</D:owner></D:lockinfo>' \
    "$(head -c 4000 /dev/zero | tr '\0' o)" > "$T/lockinfo"

# 1,024 shared locks of one file by ben, sixteen connections at a time, each answered 200.
seq 1 1024 | xargs -P 16 -I{} curl -s -m 60 -o /dev/null -w '%{http_code}\n' -u "$B" -X LOCK -H 'Timeout: Second-3600' \
    --data-binary @"$T/lockinfo" "$U/~dav/docs/x.txt" > "$T/taken"
check "ben takes 1,024 shared locks of one file" "$(grep -c '^200$' "$T/taken")" 1024
tok=$(curl -s -m 30 -u "$B" -X LOCK --data-binary @"$T/lockinfo" -D - -o /dev/null "$U/~dav/docs/x.txt" | tr -d '\r' |
    sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p')
check "his next is refused, 503, by whichever shard is asked" \
    "$(for _ in 1 2 3 4 5 6 7 8; do code -u "$B" -X LOCK --data-binary @"$T/lockinfo" "$U/~dav/docs/x.txt"; echo -n ' '; done)" \
    "503 503 503 503 503 503 503 503 "
check "the one before them was 503 too" "$tok" 503
atok=$(curl -s -m 30 -u "$A" -X LOCK --data-binary @"$T/lockinfo" -D - -o /dev/null "$U/~dav/docs/x.txt" | tr -d '\r' |
    sed -n 's/^[Ll]ock-[Tt]oken: <\(.*\)>$/\1/p')
check "ann's lock of the same file is taken all the same" "${atok%%:*}" opaquelocktoken
check "and of another" "$(code -u "$A" -X LOCK --data-binary @"$T/lockinfo" "$U/~dav/docs/other.txt")" 201
# One of ben's given up: found by PROPFIND's lockdiscovery, which names every lock of the file.
one=$(curl -s -m 30 -u "$B" -X PROPFIND -H 'Depth: 0' \
    -d '<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>' \
    "$U/~dav/docs/x.txt" | grep -o 'opaquelocktoken:[0-9a-f]*' | grep -v "${atok:-none}" | head -1)
check "ben gives one of his up" "$(code -u "$B" -X UNLOCK -H "Lock-Token: <$one>" "$U/~dav/docs/x.txt")" 204
check "and may take one again" "$(code -u "$B" -X LOCK --data-binary @"$T/lockinfo" "$U/~dav/docs/x.txt")" 200
check "but not two" "$(code -u "$B" -X LOCK --data-binary @"$T/lockinfo" "$U/~dav/docs/x.txt")" 503
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
