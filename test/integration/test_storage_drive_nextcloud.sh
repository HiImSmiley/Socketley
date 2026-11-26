#!/usr/bin/env bash
# Integration test: what the Nextcloud clients ask of a server, as they ask it (the desktop client, nextcloudcmd, the
# apps). status.php says an installed server; OCS gives capabilities (v1 statuscode 100, v2 200) and the signed-in
# user; Login Flow v2 hands the app the credentials a browser signed in with, once, and not before; remote.php's
# WebDAV of the user's files lists them with Nextcloud's properties, takes a PUT that S3 reads, gives a folder an ETag
# that moves with a change below it, and refuses another user's files; a chunked upload (v2) becomes the file of its
# chunks in order when .file is moved, and leaves no chunk behind; an upload left unfinished goes when the user begins
# another after its time (SOCKETLEY_STORAGE_NC_UPLOAD_TTL, two seconds here). With nextcloudcmd installed, it syncs a
# folder both ways, and again after a change.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * status.php or OCS not answered: the client says "no Nextcloud server"
#   * Login Flow v2 handing out credentials before the sign-in, for a wrong
#     password, or twice
#   * remote.php not the user's files (another user's reachable), without
#     oc:fileid/oc:permissions, or a folder ETag that never changes (the
#     desktop client then never looks inside)
#   * chunks put together out of order, or kept after the file was made, or an abandoned upload's kept for ever, or a
#     cancelled one's (DELETE without a Destination) kept at all
#   * a file's earlier versions not listed, not readable or not restored; a deleted file missing from the trash, not
#     brought back by a MOVE, or kept after a DELETE of it
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage, the Nextcloud clients' API ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is not installed"; exit 0; }
daemon_isolate nextcloud
trap 'daemon_stop' EXIT
SOCKETLEY_STORAGE_NC_UPLOAD_TTL=2 daemon_start "$BIN"
drive_start nextcloud
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
js() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1" 2>/dev/null; }
nc() { curl -s -m 60 "$@"; }
code() { nc -o /dev/null -w '%{http_code}' "$@"; }

check "status.php says an installed server" "$(nc "$U/status.php" | js 'd["installed"], d["productname"]')" \
    "(True, 'socketley')"
check "OCS v1 capabilities: statuscode 100" \
    "$(nc -H 'OCS-APIRequest: true' "$U/ocs/v1.php/cloud/capabilities?format=json" | js 'd["ocs"]["meta"]["statuscode"]')" 100
check "OCS v2 capabilities: statuscode 200, chunking named" \
    "$(nc -H 'OCS-APIRequest: true' "$U/ocs/v2.php/cloud/capabilities?format=json" | js '(d["ocs"]["meta"]["statuscode"], "dav" in d["ocs"]["data"]["capabilities"])')" \
    "(200, True)"
check "cloud/user is the signed-in user" \
    "$(nc -u "$ANN" -H 'OCS-APIRequest: true' "$U/ocs/v2.php/cloud/user?format=json" | js 'd["ocs"]["data"]["id"]')" ann
check "and asks for a sign-in without one" "$(code -H 'OCS-APIRequest: true' "$U/ocs/v2.php/cloud/user?format=json")" 401

# Login Flow v2.
start=$(nc -X POST "$U/index.php/login/v2")
token=$(js 'd["poll"]["token"]' <<<"$start"); login=$(js 'd["login"]' <<<"$start"); endpoint=$(js 'd["poll"]["endpoint"]' <<<"$start")
check "the flow begins with a token, a page and a poll endpoint" \
    "$([ ${#token} -ge 32 ] && [[ "$login" == */index.php/login/v2/flow/$token ]] && [[ "$endpoint" == */index.php/login/v2/poll ]] && echo ok)" ok
check "the poll before the sign-in gives nothing" "$(code -X POST --data "token=$token" "$endpoint")" 404
check "the page is shown" "$(code "$login")" 200
check "a wrong password is refused" "$(code -X POST --data-urlencode "user=$KA" --data-urlencode "password=wrongwrongwrong" "$login")" 403
check "the right one is taken" "$(code -X POST --data-urlencode "user=$KA" --data-urlencode "password=$SA" "$login")" 200
got=$(nc -X POST --data "token=$token" "$endpoint")
check "the poll hands the app the credentials" \
    "$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(d['loginName'] == sys.argv[2] and d['appPassword'] == sys.argv[3])" "$got" "$KA" "$SA" 2>&1)" True
check "once" "$(code -X POST --data "token=$token" "$endpoint")" 404
# Beginning a sign-in takes no credentials, so how many may be under way at once is bounded (512).
for _ in $(seq 1 520); do nc -o /dev/null -X POST "$U/index.php/login/v2"; done
check "past 512 sign-ins under way, the next one is refused (503)" "$(code -X POST "$U/index.php/login/v2")" 503
check "and the server's folder holds no more than that" "$(ls "$T/d/.fs/nc-login" | wc -l)" 512

# remote.php: the user's files.
F="$U/remote.php/dav/files/ann"
props='<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:getetag/><oc:fileid/><oc:permissions/><oc:size/></d:prop></d:propfind>'
check "PUT under remote.php is the object S3 reads" \
    "$(code -u "$ANN" -X PUT --data-binary 'from the client' "$F/fotos/a.txt") $(s3 "$ANN" "$U/fotos/a.txt")" "201 from the client"
listing=$(nc -u "$ANN" -X PROPFIND -H 'Depth: 1' --data "$props" "$F/fotos/")
check "PROPFIND names the file under the user's path" "$(grep -c "<d:href>/remote.php/dav/files/ann/fotos/a.txt</d:href>\|<D:href>/remote.php/dav/files/ann/fotos/a.txt</D:href>" <<<"$listing")" 1
check "with Nextcloud's file id and permissions" "$(grep -o '<oc:fileid[^>]*>[0-9]*</oc:fileid>' <<<"$listing" | wc -l | tr -d ' ') $(grep -o '<oc:permissions[^>]*>RGDNVW</oc:permissions>' <<<"$listing" | wc -l | tr -d ' ')" "2 1"
etag() { nc -u "$ANN" -X PROPFIND -H 'Depth: 0' --data "$props" "$F/fotos/" | grep -o '<[dD]:getetag>[^<]*' | head -1; }
before=$(etag)
nc -u "$ANN" -o /dev/null -X PUT --data-binary 'deeper' "$F/fotos/sub/b.txt"
check "a folder's ETag moves with a change below it" "$([ -n "$before" ] && [ "$before" != "$(etag)" ] && echo moved)" moved
check "another user's files are refused" "$(code -u "$ANN" -X PROPFIND -H 'Depth: 1' "$U/remote.php/dav/files/ben/")" 403

# Chunked upload v2: MKCOL, chunks numbered, MOVE of .file.
UP="$U/remote.php/dav/uploads/ann/web-file-upload-1234"
D="Destination: $F/fotos/big.bin"
head -c 3000000 /dev/urandom > "$T/c1"; head -c 3000000 /dev/urandom > "$T/c2"; head -c 1000 /dev/urandom > "$T/c3"
cat "$T/c1" "$T/c2" "$T/c3" > "$T/whole"
check "the upload's folder is made" "$(code -u "$ANN" -X MKCOL -H "$D" "$UP")" 201
for n in 3 1 2; do code -u "$ANN" -X PUT -H "$D" --data-binary @"$T/c$n" "$UP/0000$n" >/dev/null; done
check "MOVE of .file makes the file" "$(code -u "$ANN" -X MOVE -H "$D" "$UP/.file")" 201
s3 "$ANN" -o "$T/big.s3" "$U/fotos/big.bin"
check "of the chunks in their order, whatever order they came in" "$(sha "$T/big.s3")" "$(sha "$T/whole")"
check "and no chunk is left in the bucket" \
    "$(s3 "$ANN" "$U/fotos?list-type=2" | grep -o '<Key>[^<]*</Key>' | grep -c 'socketley-uploads')" 0
# An upload given up after its first chunk: its chunk stays until the next upload of the user begins past its time.
UP2="$U/remote.php/dav/uploads/ann/abandoned-1"
D2="Destination: $F/fotos/never.bin"
code -u "$ANN" -X MKCOL -H "$D2" "$UP2" >/dev/null
code -u "$ANN" -X PUT -H "$D2" --data-binary @"$T/c3" "$UP2/00001" >/dev/null
chunks() { s3 "$ANN" "$U/fotos?list-type=2" | grep -o '<Key>[^<]*</Key>' | grep -c 'socketley-uploads'; }
check "an unfinished upload's chunk lies in the bucket" "$(chunks)" 1
sleep 3
code -u "$ANN" -X MKCOL -H "Destination: $F/fotos/next.bin" "$U/remote.php/dav/uploads/ann/next-1" >/dev/null
for _ in $(seq 1 50); do [ "$(chunks)" = 0 ] && break; sleep 0.1; done
check "and goes when the next upload begins after its time" "$(chunks)" 0

# An upload given up with a DELETE that names no Destination (the apps' cancel): its chunks go at once.
UP3="$U/remote.php/dav/uploads/ann/cancelled-1"
D3="Destination: $F/fotos/cancelled.bin"
code -u "$ANN" -X MKCOL -H "$D3" "$UP3" >/dev/null
code -u "$ANN" -X PUT -H "$D3" --data-binary @"$T/c3" "$UP3/00001" >/dev/null
check "a cancelled upload's chunk lies in the bucket" "$(chunks)" 1
check "its DELETE without a Destination is taken" "$(code -u "$ANN" -X DELETE "$UP3")" 204
for _ in $(seq 1 50); do [ "$(chunks)" = 0 ] && break; sleep 0.1; done
check "and its chunk is gone" "$(chunks)" 0

# The versions and the trash, in a bucket that keeps versions.
s3 "$ANN" -o /dev/null -X PUT "$U/docs"
s3 "$ANN" -o /dev/null -X PUT "$U/docs?versioning" -d '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>'
code -u "$ANN" -X PUT --data-binary 'first words' "$F/docs/v.txt" >/dev/null
code -u "$ANN" -X PUT --data-binary 'second words' "$F/docs/v.txt" >/dev/null
fid=$(nc -u "$ANN" -X PROPFIND -H 'Depth: 0' --data "$props" "$F/docs/v.txt" | grep -o '<oc:fileid[^>]*>[0-9]*' | grep -o '[0-9]*$')
VS="$U/remote.php/dav/versions/ann/versions/$fid"
vlist=$(nc -u "$ANN" -X PROPFIND -H 'Depth: 1' "$VS")
vhref=$(grep -o "<D:href>/remote.php/dav/versions/ann/versions/$fid/[^<]*" <<<"$vlist" | sed 's/<D:href>//' | head -1)
check "the versions view lists the file's one earlier version" \
    "$(grep -o "<D:href>/remote.php/dav/versions/ann/versions/$fid/[^<]*" <<<"$vlist" | wc -l | tr -d ' ')" 1
check "with its size" "$(grep -o '<D:getcontentlength>[0-9]*' <<<"$vlist" | tail -1 | grep -o '[0-9]*$')" 11
check "which reads as it was" "$(nc -u "$ANN" "$U$vhref")" "first words"
check "a COPY to restore/target makes it the file's again" \
    "$(code -u "$ANN" -X COPY -H "Destination: $U/remote.php/dav/versions/ann/restore/target" "$U$vhref") $(s3 "$ANN" "$U/docs/v.txt")" \
    "204 first words"
check "a file id that is no file's is 404" "$(code -u "$ANN" -X PROPFIND -H 'Depth: 1' "$U/remote.php/dav/versions/ann/versions/1")" 404
code -u "$ANN" -X PUT --data-binary 'binned' "$F/docs/gone.txt" >/dev/null
code -u "$ANN" -X DELETE "$F/docs/gone.txt" >/dev/null
TR="$U/remote.php/dav/trashbin/ann/trash"
tlist=$(nc -u "$ANN" -X PROPFIND -H 'Depth: 1' "$TR")
item=$(grep -o '<D:href>/remote.php/dav/trashbin/ann/trash/docs%2Fgone.txt.d[0-9]*' <<<"$tlist" | sed 's/<D:href>//' | head -1)
check "the trash lists the deleted file where it was" \
    "$([ -n "$item" ] && echo listed) $(grep -o '<nc:trashbin-original-location[^>]*>[^<]*' <<<"$tlist" | sed 's/.*>//' | grep -c '^docs/gone.txt$')" "listed 1"
check "a MOVE of it to restore/ brings it back" \
    "$(code -u "$ANN" -X MOVE -H "Destination: $U/remote.php/dav/trashbin/ann/restore/gone.txt" "$U$item") $(s3 "$ANN" "$U/docs/gone.txt")" \
    "204 binned"
code -u "$ANN" -X DELETE "$F/docs/gone.txt" >/dev/null
item=$(nc -u "$ANN" -X PROPFIND -H 'Depth: 1' "$TR" | grep -o '<D:href>/remote.php/dav/trashbin/ann/trash/docs%2Fgone.txt.d[0-9]*' | sed 's/<D:href>//' | head -1)
check "a DELETE of it removes it for good" "$(code -u "$ANN" -X DELETE "$U$item")" 204
check "and nothing of it is left" "$(s3 "$ANN" "$U/docs?versions&prefix=gone.txt" | grep -c '<Key>gone.txt</Key>')" 0
check "another user's trash is refused" "$(code -u "$ANN" -X PROPFIND -H 'Depth: 1' "$U/remote.php/dav/trashbin/ben/trash")" 403

if command -v nextcloudcmd >/dev/null 2>&1; then
    mkdir -p "$T/sync"; echo 'made on the desktop' > "$T/sync/desk.txt"
    nextcloudcmd --non-interactive -u "$KA" -p "$SA" --path /fotos "$T/sync" "$U" >"$T/ncc.out" 2>&1
    check "nextcloudcmd brought the server's files down" "$(cat "$T/sync/a.txt" 2>/dev/null)" "from the client"
    check "and the desktop's up" "$(s3 "$ANN" "$U/fotos/desk.txt")" "made on the desktop"
    # Again after a change, as the client runs every few seconds: folders with a modify time, or it refuses them.
    echo 'changed on the desktop' > "$T/sync/desk.txt"
    nextcloudcmd --non-interactive -u "$KA" -p "$SA" --path /fotos "$T/sync" "$U" >"$T/ncc2.out" 2>&1
    check "a second sync after a change succeeds" "$? $(grep -c 'invalid modification time' "$T/ncc2.out")" "0 0"
    check "and brings the change up" "$(s3 "$ANN" "$U/fotos/desk.txt")" "changed on the desktop"
else
    echo "  (nextcloudcmd is not installed: the sync itself not run)"
fi

drive_done
