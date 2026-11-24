#!/usr/bin/env bash
# Integration test: what the web interface and the drive read for a user whose access to an object is left to
# the object's own ACL -- the bucket's policy lets bob list ann's library and says nothing about reading it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a search that names a file the object's ACL keeps from bob (geheim.txt),
#     or leaves out the one its ACL grants him (offen.txt)
#   * a ?zip of the folder that packs the file bob may not read
#   * a WebDAV COPY of the folder into bob's own library that copies it
#   * a fix that refuses everything left to an object's grants: offen.txt must
#     still be found, packed and copied, and its S3 GET answered
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage reads left to an object's own ACL ==="
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }

daemon_isolate stguiacl
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1911))
U="http://127.0.0.1:$P1"
T="$SOCKETLEY_TMPD"
cat > "$T/creds" <<EOF
[ann]
AKIAUIACLANN00000000:uiaclannsecretuiaclannsecretuiaclann0000
[bob]
AKIAUIACLBOB00000000:uiaclbobsecretuiaclbobsecretuiaclbob0000
EOF
A="AKIAUIACLANN00000000:uiaclannsecretuiaclannsecretuiaclann0000"
B="AKIAUIACLBOB00000000:uiaclbobsecretuiaclbobsecretuiaclbob0000"
"$BIN" create storage uiacl --search-builtin -p "$P1" --dir "$T/d" --credentials "$T/creds" --shards 2 -s >/dev/null 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3() { local who=$1; shift; curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" "$@"; }
code() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }

# ann's library takes ACLs, and its policy lets bob list it and nothing more.
check "ann makes her library with ObjectWriter" \
    "$(s3 "$A" -o /dev/null -w '%{http_code}' -X PUT -H 'x-amz-object-ownership: ObjectWriter' "$U/annlib")" 200
check "whose policy lets bob list it" "$(s3 "$A" -o /dev/null -w '%{http_code}' -X PUT "$U/annlib?policy" -d \
    '{"Version":"2012-10-17","Statement":[{"Sid":"list","Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/bob"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::annlib"}]}')" 204
check "a private file" "$(s3 "$A" -o /dev/null -w '%{http_code}' -X PUT --data-binary geheim "$U/annlib/akte/geheim.txt")" 200
check "and one its ACL lets bob read" "$(s3 "$A" -o /dev/null -w '%{http_code}' -X PUT -H 'x-amz-grant-read: id="bob"' \
    --data-binary offen "$U/annlib/akte/offen.txt")" 200
check "bob's own library" "$(s3 "$B" -o /dev/null -w '%{http_code}' -X PUT "$U/boblib")" 200

# S3 is the yardstick: what it gives bob is what every other way in may give him.
check "S3 lists both names to bob" \
    "$(s3 "$B" "$U/annlib?list-type=2" | grep -o '<Key>[^<]*' | cut -d'>' -f2 | sort | tr '\n' ' ')" "akte/geheim.txt akte/offen.txt "
check "S3 refuses bob the private file" "$(s3 "$B" -o /dev/null -w '%{http_code}' "$U/annlib/akte/geheim.txt")" 403
check "and reads him the granted one" "$(s3 "$B" "$U/annlib/akte/offen.txt")" offen

srch() { curl -s -m 30 -u "$1" "$U/~ui/search?q=$2" | python3 -c 'import json,sys; print(sorted(x["key"] for x in json.load(sys.stdin)["results"] if not x.get("dir")))'; }
check "a search by bob finds only what the object's ACL lets him read" "$(srch "$B" .txt)" "['akte/offen.txt']"
check "a search by ann finds both" "$(srch "$A" .txt)" "['akte/geheim.txt', 'akte/offen.txt']"

check "a ?zip of the folder by bob packs only the granted file" \
    "$(curl -s -m 30 -u "$B" -o "$T/b.zip" "$U/~dav/annlib/akte/?zip"; python3 -c 'import sys,zipfile; print(sorted(zipfile.ZipFile(sys.argv[1]).namelist()))' "$T/b.zip" 2>&1)" \
    "['offen.txt']"

check "a COPY of the folder into bob's library says one file failed, as a policy's Deny under it does" \
    "$(curl -s -m 30 -u "$B" -w ' %{http_code}' -X COPY -H "Destination: $U/~dav/boblib/kopie/" "$U/~dav/annlib/akte/")" \
    "1 of the folder's objects failed.
 500"
check "and copies the granted file" "$(s3 "$B" "$U/boblib/kopie/offen.txt")" offen
check "but not the private one" "$(s3 "$B" -o /dev/null -w '%{http_code}' "$U/boblib/kopie/geheim.txt")" 404

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
