#!/usr/bin/env bash
# Integration test: the WebDAV drive's locks are enforced, across four shards, against another user and the holder.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a lock granted and not enforced, as it was: ben's PUT, DELETE, MOVE away
#     and MOVE onto a file ann locked must be 423, on whichever shard answers
#   * a holder let by without naming the token, or with a token that is no lock
#     (412), or another user let by with the holder's token
#   * a second lock taken over an exclusive one, shared or not
#   * lockdiscovery that does not name the lock, its owner and its timeout
#   * a refresh, an unlock or a timeout that does not end what it should, and
#     an unlock by another user that does
#   * a folder lock at depth infinity that misses a file deep under it, or one
#     at depth 0 that keeps a file in it from being written over, or lets a
#     new one be made; a folder removed with a lock under it
#   * a lock left on what was deleted or moved away, which would keep the next
#     file of the name from being written
#   * a LOCK of an unmapped name that makes no file (RFC 4918 9.10.4)
#   * an If header's ETag judged by which shard took the request: a wrong one
#     let by, or the right one refused, on a shard that does not own the key
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage WebDAV locks ==="
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

daemon_isolate stgdavlk
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1913))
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
"$BIN" create storage davlk -p "$P1" --dir "$T/d" --credentials "$T/creds" --shards 4 -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
code() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }
s3() { local who=$1; shift; curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" "$@"; }
info() { printf '<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:%s/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>%s</D:href></D:owner></D:lockinfo>' "$1" "$2"; }
# A lock's token, from the Lock-Token header of the LOCK that took it: who, scope, path, more curl arguments.
lock() { local who=$1 scope=$2 path=$3; shift 3
    curl -s -m 30 -u "$who" -X LOCK -d "$(info "$scope" owner-of-$path)" "$@" -D - -o /dev/null "$U/~dav/$path" |
        tr -d '\r' | sed -n 's/^[Ll]ock-[Tt]oken: <\(.*\)>$/\1/p'; }
# The same request eight times, each on a connection of its own, so the shards that answer are not all one.
eight() { local out=""; for _ in 1 2 3 4 5 6 7 8; do out="$out $(code "$@")"; done; echo "${out# }"; }

# ben may write everything in ann's library, so a refusal is the lock's and nobody else's.
check "ann's library" "$(s3 "$A" -o /dev/null -w '%{http_code}' -X PUT "$U/docs")" 200
check "lets ben write" "$(s3 "$A" -o /dev/null -w '%{http_code}' -X PUT "$U/docs?policy" -d \
    '{"Version":"2012-10-17","Statement":[{"Sid":"ben","Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/ben"},"Action":["s3:*"],"Resource":["arn:aws:s3:::docs","arn:aws:s3:::docs/*"]}]}')" 204
for f in report.docx other.txt flat/old.txt proj/sub/deep.txt gone.txt moved.txt; do
    code -u "$A" -T /dev/null "$U/~dav/docs/$f" >/dev/null
done
echo "v1" > "$T/v1"

# ── a file ──────────────────────────────────────────────────────────────────
tok=$(lock "$A" exclusive docs/report.docx -H 'Timeout: Second-300')
check "a LOCK of a file gives a token" "${tok%%:*}" opaquelocktoken
check "ben's PUT of it is 423 on every shard" "$(eight -u "$B" -T "$T/v1" "$U/~dav/docs/report.docx")" "423 423 423 423 423 423 423 423"
check "and the 423 names the lock in the way" \
    "$(curl -s -u "$B" -T "$T/v1" "$U/~dav/docs/report.docx" | grep -o '<D:href>[^<]*' | cut -d'>' -f2)" "/~dav/docs/report.docx"
check "ben's DELETE of it is 423" "$(code -u "$B" -X DELETE "$U/~dav/docs/report.docx")" 423
check "ben's MOVE of it is 423" "$(code -u "$B" -X MOVE -H "Destination: $U/~dav/docs/elsewhere.docx" "$U/~dav/docs/report.docx")" 423
check "ben's MOVE onto it is 423" "$(code -u "$B" -X MOVE -H "Destination: $U/~dav/docs/report.docx" "$U/~dav/docs/other.txt")" 423
check "ben's PROPPATCH of it is 423" "$(code -u "$B" -X PROPPATCH -d '<x/>' "$U/~dav/docs/report.docx")" 423
check "even with ann's token" "$(code -u "$B" -T "$T/v1" -H "If: (<$tok>)" "$U/~dav/docs/report.docx")" 423
check "ann without the token is 423 too" "$(code -u "$A" -T "$T/v1" "$U/~dav/docs/report.docx")" 423
check "ann naming a token that is no lock is 412" "$(code -u "$A" -T "$T/v1" -H "If: (<opaquelocktoken:nothing>)" "$U/~dav/docs/report.docx")" 412
check "an If that does not parse is 400" "$(code -u "$A" -T "$T/v1" -H "If: <broken" "$U/~dav/docs/report.docx")" 400
check "ann with it writes on every shard" "$(eight -u "$A" -T "$T/v1" -H "If: (<$tok>)" "$U/~dav/docs/report.docx")" "201 201 201 201 201 201 201 201"
check "and the file is hers" "$(curl -s -u "$B" "$U/~dav/docs/report.docx")" v1
check "the other file is ben's to write" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/other.txt")" 201
check "a second exclusive lock is 423" "$(code -u "$B" -X LOCK -d "$(info exclusive x)" "$U/~dav/docs/report.docx")" 423
check "and a shared one" "$(code -u "$B" -X LOCK -d "$(info shared x)" "$U/~dav/docs/report.docx")" 423
pf=$(curl -s -u "$B" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/report.docx")
check "PROPFIND tells its lock" "$(echo "$pf" | grep -o "<D:href>$tok</D:href>" | wc -l)" 1
check "with its owner" "$(echo "$pf" | grep -c 'owner-of-docs/report.docx')" 1
check "and its timeout" "$(echo "$pf" | grep -o '<D:timeout>[^<]*' | cut -d'>' -f2)" Second-300
check "and what locks it supports" "$(echo "$pf" | grep -c '<D:supportedlock>')" 1
check "a refresh by ben is refused" "$(code -u "$B" -X LOCK -H "If: (<$tok>)" -H 'Timeout: Second-60' "$U/~dav/docs/report.docx")" 403
check "a refresh by ann takes the new timeout" \
    "$(curl -s -u "$A" -X LOCK -H "If: (<$tok>)" -H 'Timeout: Second-120' "$U/~dav/docs/report.docx" | grep -o '<D:timeout>[^<]*' | cut -d'>' -f2)" Second-120
check "an UNLOCK by ben is refused" "$(code -u "$B" -X UNLOCK -H "Lock-Token: <$tok>" "$U/~dav/docs/report.docx")" 403
check "an UNLOCK by ann is 204" "$(code -u "$A" -X UNLOCK -H "Lock-Token: <$tok>" "$U/~dav/docs/report.docx")" 204
check "after which ben writes on every shard" "$(eight -u "$B" -T "$T/v1" "$U/~dav/docs/report.docx")" "201 201 201 201 201 201 201 201"

# ── a timeout ───────────────────────────────────────────────────────────────
tok=$(lock "$A" exclusive docs/other.txt -H 'Timeout: Second-2')
check "a lock of two seconds holds" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/other.txt")" 423
sleep 3
check "and is gone after them on every shard" "$(eight -u "$B" -T "$T/v1" "$U/~dav/docs/other.txt")" "201 201 201 201 201 201 201 201"

# ── folders ─────────────────────────────────────────────────────────────────
tok=$(lock "$A" exclusive docs/proj/)
check "a folder's lock at depth infinity" "${tok%%:*}" opaquelocktoken
check "keeps ben from a file deep under it" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/proj/sub/deep.txt")" 423
check "and from making one" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/proj/sub/new.txt")" 423
check "and from MKCOL in it" "$(code -u "$B" -X MKCOL "$U/~dav/docs/proj/newdir")" 423
check "but not beside it" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/project.txt")" 201
check "nor ann with the token, deep under it" "$(code -u "$A" -T "$T/v1" -H "If: (<$tok>)" "$U/~dav/docs/proj/sub/deep.txt")" 201
check "ben's DELETE of the folder is 423" "$(code -u "$B" -X DELETE "$U/~dav/docs/proj/")" 423
check "ann's with the token is 204" "$(code -u "$A" -X DELETE -H "If: (<$tok>)" "$U/~dav/docs/proj/")" 204
check "and its lock went with it" "$(eight -u "$B" -T "$T/v1" "$U/~dav/docs/proj/again.txt")" "201 201 201 201 201 201 201 201"

tok=$(lock "$A" exclusive docs/flat/ -H 'Depth: 0')
check "a folder's lock at depth 0 lets a file in it be written over" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/flat/old.txt")" 201
check "but not a new one made" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/flat/new.txt")" 423
check "nor one removed" "$(code -u "$B" -X DELETE "$U/~dav/docs/flat/old.txt")" 423
check "which ann does with the token" "$(code -u "$A" -T "$T/v1" -H "If: (<$tok>)" "$U/~dav/docs/flat/new.txt")" 201
check "and a file in it may have a lock of its own" "$(lock "$B" exclusive docs/flat/old.txt | cut -d: -f1)" opaquelocktoken
tok2=$(lock "$B" exclusive docs/inner/f.txt)
check "a lock to the bottom over another's lock is 423" "$(code -u "$A" -X LOCK -d "$(info exclusive x)" "$U/~dav/docs/inner/")" 423
check "and a folder with another's lock under it is not removed" "$(code -u "$A" -X DELETE "$U/~dav/docs/inner/")" 423
code -u "$B" -X UNLOCK -H "Lock-Token: <$tok2>" "$U/~dav/docs/inner/f.txt" >/dev/null

# ── what a lock goes with ───────────────────────────────────────────────────
tok=$(lock "$A" exclusive docs/gone.txt)
check "a locked file deleted by its holder" "$(code -u "$A" -X DELETE -H "If: (<$tok>)" "$U/~dav/docs/gone.txt")" 204
check "leaves no lock on its name" "$(eight -u "$B" -T "$T/v1" "$U/~dav/docs/gone.txt")" "201 201 201 201 201 201 201 201"
tok=$(lock "$A" exclusive docs/moved.txt)
check "a locked file moved by its holder" "$(code -u "$A" -X MOVE -H "If: (<$tok>)" -H "Destination: $U/~dav/docs/moved-to.txt" "$U/~dav/docs/moved.txt")" 201
check "leaves no lock on its old name" "$(eight -u "$B" -T "$T/v1" "$U/~dav/docs/moved.txt")" "201 201 201 201 201 201 201 201"
check "and takes none to its new one" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/moved-to.txt")" 201
tok=$(lock "$A" exclusive docs/unmapped.txt)
check "a LOCK of an unmapped name gives a token" "${tok%%:*}" opaquelocktoken
check "and makes it an empty file" "$(curl -s -u "$A" -o /dev/null -w '%{http_code} %{size_download}' "$U/~dav/docs/unmapped.txt")" "200 0"

# ── an If header's ETag ─────────────────────────────────────────────────────
code -u "$A" -T "$T/v1" "$U/~dav/docs/etag.txt" >/dev/null
et=$(s3 "$A" -I "$U/docs/etag.txt" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: //p')
check "a PUT whose If names another ETag is 412 on every shard" \
    "$(eight -u "$A" -T "$T/v1" -H 'If: (["not-its-etag"])' "$U/~dav/docs/etag.txt")" "412 412 412 412 412 412 412 412"
check "and one whose If names its ETag is made on every shard" \
    "$(eight -u "$A" -T "$T/v1" -H "If: ([$et])" "$U/~dav/docs/etag.txt")" "201 201 201 201 201 201 201 201"
check "and Not of its ETag is 412 on every shard" \
    "$(eight -u "$A" -T "$T/v1" -H "If: (Not [$et])" "$U/~dav/docs/etag.txt")" "412 412 412 412 412 412 412 412"

# Locks are memory: a restart of the runtime ends them.
tok=$(lock "$A" exclusive docs/report.docx)
"$BIN" stop davlk >/dev/null 2>&1; sleep 0.5; "$BIN" start davlk >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
check "a restart ends every lock" "$(code -u "$B" -T "$T/v1" "$U/~dav/docs/report.docx")" 201

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
