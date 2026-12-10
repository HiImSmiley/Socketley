#!/usr/bin/env bash
# Integration test: the WebDAV drive at /~dav/, its trash, and the web interface at /~ui/
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a connection let in by a key still let in by it after the key left the
#     credentials file
#   * a drive that takes no credentials, takes wrong ones, or asks a browser
#     for them when the web interface signs in itself
#   * a folder, a file or a bucket a WebDAV client makes, lists, copies, moves
#     or removes not being what S3 then sees, on either shard
#   * a folder's copy or move losing an object, or its removal leaving one
#   * a copy or move with Overwrite: F replacing what is at its Destination
#   * a folder moved onto itself or into itself, which copied each object onto
#     its own key and then removed it: every object in it gone; or onto its
#     bucket's root, which wrote over objects the walk had still to read
#   * a user seeing or writing another user's bucket through the drive
#   * a library deleted with its contents taking a file, and then itself,
#     that a policy denies deleting
#   * a versioned bucket's deleted file missing from its trash, or not brought
#     back by a restore; one deleted twice left behind its second marker
#   * the interface not served, or served without its content policy
#   * a browser at the root reading S3's XML refusal rather than being
#     sent to the interface, or an S3 request being sent there instead
#   * a sign-in cookie not let in, let in tampered with, expired or after its
#     key's secret changed, readable by script, or taking a change that does
#     not carry the interface's header; a session extending itself, or
#     outliving its user's signing out everywhere
#   * a file read with ?download not saved under its name
#   * a folder's ZIP not holding its files byte for byte, its Content-Length
#     not its length, a selection taking more than it named, or the ZIP
#     giving what its reader may not read
#   * a ZIP whose files share one stretch of bytes (the overlapping-file bomb) unpacked
#     into as many copies of it as it names
#   * a ZIP entry named so it unpacks outside its folder ("..", a leading or
#     doubled '/', '\\'), with a control character, or twice under one name
#   * a user's watch positions seen by another user, kept for what the user
#     may not read, or shown after the film was replaced
#   * a search missing a file or folder by part of its name in any case,
#     or finding one the user may not list
#   * a library's size in the usage not its bytes, a user seeing another's
#     library there, or a quota set by one who is not an admin
#   * a library shared with a user not listed or not readable by them, giving
#     more than it says, shared by one who may not, or its policy's other
#     statements lost when it is shared or unshared
#   * a photo's time or place not read from a JPEG's EXIF or a HEIF's Exif
#     item, or read for a user who may not list the folder; or a HEIF whose
#     box says it is nearly 2**64 bytes long holding its shard in a loop, or a
#     time with a negative hour given as one
#   * an address that keeps guessing secrets not refused for a while, or
#     another address or a session refused with it
#   * an rclone mount's copy of a tree not coming back byte for byte
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
# The compatibility clients installed beside the suite (aws, mc, rclone, restic, mosquitto_*), taken before
# daemon_isolate moves HOME: without this, a machine that has them only there skipped every one of them.
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
[ -d "$COMPAT" ] && PATH="$COMPAT:$PATH"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

echo "=== Integration: storage WebDAV ==="
RCLONE="${RCLONE:-$(command -v rclone || true)}"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate stgdav
trap 'daemon_stop' EXIT
daemon_start "$BIN"
P1=$((SL_PORT_BASE + 1907))
U="http://127.0.0.1:$P1"
T="$SOCKETLEY_TMPD"
cat > "$T/creds" <<EOF
[ann]
AKIADAVANN0000000000:davannsecretdavannsecretdavannsecret0000
[ben]
AKIADAVBEN0000000000:davbensecretdavbensecretdavbensecret0000
[boss]
admin = true
AKIADAVBOSS000000000:davbosssecretdavbosssecretdavbosssecret00
EOF
R="AKIADAVBOSS000000000:davbosssecretdavbosssecretdavbosssecret00"
A="AKIADAVANN0000000000:davannsecretdavannsecretdavannsecret0000"
B="AKIADAVBEN0000000000:davbensecretdavbensecretdavbensecret0000"
"$BIN" create storage dav --search-builtin -p "$P1" --dir "$T/dav" --credentials "$T/creds" --shards 2 -s >/dev/null 2>&1
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && return 0; sleep 0.1; done; return 1; }
up || bad "the runtime serves" "no answer on $P1"
code() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }
s3() { curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$A" "$@"; }
# The names a PROPFIND of depth 1 lists, its own first, or its status when that is not 207.
names() {
    local r; r=$(curl -s -m 30 -u "$1" -X PROPFIND -H 'Depth: 1' -w '\n%{http_code}' "$U/~dav/$2")
    [ "${r##*$'\n'}" = 207 ] || { echo "PROPFIND answered ${r##*$'\n'}"; return; }
    printf '%s' "${r%$'\n'*}" | grep -o '<D:displayname>[^<]*' | sed 's/<D:displayname>//' | tr '\n' ' ' | sed 's/ $//'
}

# Signing in.
check "OPTIONS names the DAV classes" "$(curl -s -o /dev/null -D - -X OPTIONS "$U/~dav/" | grep -i '^dav:' | tr -d '\r')" "DAV: 1, 2, 3"
check "no credentials are 401" "$(code -X PROPFIND "$U/~dav/")" 401
check "a PROPFIND's status line says what 207 is" "$(curl -s -m 30 -u "$A" -X PROPFIND -H 'Depth: 0' -D - -o /dev/null "$U/~dav/" | head -1 | tr -d '\r')" "HTTP/1.1 207 Multi-Status"
check "which asks a browser for them" "$(curl -s -o /dev/null -D - -X PROPFIND "$U/~dav/" | grep -ci '^www-authenticate: basic')" 1
check "but not the web interface, which asks itself" "$(curl -s -o /dev/null -D - -H 'X-Socketley-UI: 1' -X PROPFIND "$U/~dav/" | grep -ci '^www-authenticate')" 0
# neon (cadaver, davfs2) sends a PROPFIND with its body, takes the 401 and sends it again with credentials on the
# same connection: the first body must not be read as the second request.
check "a PROPFIND sent again with credentials after a 401 on one connection is answered" "$(python3 - "$P1" "$A" <<'PY'
import base64, http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=10)
body = '<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/></prop></propfind>'
c.request("PROPFIND", "/~dav/", body, {"Depth": "0", "Content-Type": "application/xml"})
first = c.getresponse(); first.read()
auth = "Basic " + base64.b64encode(sys.argv[2].encode()).decode()
try:
    c.request("PROPFIND", "/~dav/", body, {"Depth": "0", "Content-Type": "application/xml", "Authorization": auth})
except Exception:
    # A server that closes after the 401 is answered on a new connection, as a client does then.
    c.close()
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=10)
    c.request("PROPFIND", "/~dav/", body, {"Depth": "0", "Content-Type": "application/xml", "Authorization": auth})
try:
    second = c.getresponse()
    print(first.status, second.status)
except Exception:
    print(first.status, "closed")
PY
)" "401 207"
check "a wrong secret is 401" "$(code -u "AKIADAVANN0000000000:nope" -X PROPFIND "$U/~dav/")" 401
# A connection let in once by a key is let in again by the same header without checking it: a key taken out of the
# credentials file must end that, on the connection that still sends it.
check "a key taken out of the credentials file no longer lets in a connection it let in before" "$(python3 - "$P1" "$T/creds" <<'PY'
import base64, http.client, shutil, sys, time
port, creds = int(sys.argv[1]), sys.argv[2]
shutil.copy(creds, creds + ".keep")
with open(creds, "a") as f:
    f.write("[cara]\nAKIADAVCARA000000000:davcarasecretdavcarasecretdavcarasecret00\n")
time.sleep(1.5)
c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
h = {"Depth": "0", "Authorization": "Basic " + base64.b64encode(
    b"AKIADAVCARA000000000:davcarasecretdavcarasecretdavcarasecret00").decode()}
out = []
for _ in range(2):
    c.request("PROPFIND", "/~dav/", headers=h); r = c.getresponse(); r.read(); out.append(r.status)
shutil.move(creds + ".keep", creds)
time.sleep(1.5)
try:
    c.request("PROPFIND", "/~dav/", headers=h); r = c.getresponse(); r.read(); out.append(r.status)
except Exception:
    out.append("closed")
print(*out)
PY
)" "207 207 401"

# Folders and files.
check "MKCOL at the root makes a bucket" "$(code -u "$A" -X MKCOL "$U/~dav/docs/")" 201
check "which S3 sees" "$(code --aws-sigv4 "aws:amz:us-east-1:s3" -u "$A" -I "$U/docs")" 200
check "a second MKCOL of it is 405" "$(code -u "$A" -X MKCOL "$U/~dav/docs/")" 405
check "MKCOL in a bucket makes a folder" "$(code -u "$A" -X MKCOL "$U/~dav/docs/a")" 201
check "a second MKCOL of a folder is 405" "$(code -u "$A" -X MKCOL "$U/~dav/docs/a")" 405
# What litmus asks of MKCOL and PROPFIND, here for when litmus is not installed (RFC 4918 9.1, 9.3).
check "MKCOL with a body is 415" "$(code -u "$A" -X MKCOL -H 'Content-Type: text/plain' -d 'what' "$U/~dav/docs/withbody")" 415
check "and made nothing" "$(code -u "$A" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/withbody/")" 404
check "MKCOL over a file is 405" "$(code -u "$A" -T /dev/null "$U/~dav/docs/plain" >/dev/null; code -u "$A" -X MKCOL "$U/~dav/docs/plain")" 405
check "a PROPFIND whose body is no XML is 400" \
    "$(code -u "$A" -X PROPFIND -H 'Depth: 0' -H 'Content-Type: application/xml' -d '<foo>' "$U/~dav/docs/")" 400
# Overwrite: T takes away what is at the Destination, a folder too (RFC 4918 9.8.4, 9.9.3).
code -u "$A" -X MKCOL "$U/~dav/docs/coll" >/dev/null
code -u "$A" -T /dev/null "$U/~dav/docs/coll/inner.txt" >/dev/null
check "a file COPY onto a folder with Overwrite: T replaces it (204, it was there)" \
    "$(code -u "$A" -X COPY -H "Destination: $U/~dav/docs/coll/" -H 'Overwrite: T' "$U/~dav/docs/plain")" 204
check "and the folder's files went with it" "$(code -u "$A" "$U/~dav/docs/coll/inner.txt")" 404
check "and the file is there in its place" "$(code -u "$A" "$U/~dav/docs/coll")" 200
code -u "$A" -X MKCOL "$U/~dav/docs/src2" >/dev/null; code -u "$A" -T /dev/null "$U/~dav/docs/src2/x.txt" >/dev/null
check "a folder MOVE onto a file with Overwrite: F is 412" \
    "$(code -u "$A" -X MOVE -H "Destination: $U/~dav/docs/coll/" -H 'Overwrite: F' "$U/~dav/docs/src2/")" 412
check "and with Overwrite: T takes its place" \
    "$(code -u "$A" -X MOVE -H "Destination: $U/~dav/docs/coll/" "$U/~dav/docs/src2/"; code -u "$A" "$U/~dav/docs/coll/x.txt")" "201200"
check "the folder is S3's marker object" "$(s3 -s -o /dev/null -w '%{http_code}' -I "$U/docs/a/")" 200
printf 'one' > "$T/one"; head -c 300000 /dev/urandom > "$T/big"
check "PUT of a file is 201" "$(code -u "$A" -T "$T/one" "$U/~dav/docs/a/one.txt")" 201
check "and a larger one" "$(code -u "$A" -T "$T/big" "$U/~dav/docs/a/sub/big.bin")" 201
head -c 5000000 /dev/urandom > "$T/huge"
check "a file that waits for 100 Continue" "$(code -u "$A" -H 'Expect: 100-continue' -T "$T/huge" "$U/~dav/docs/huge.bin")" 201
check "is stored whole" "$(curl -s -u "$A" "$U/~dav/docs/huge.bin" | cmp -s - "$T/huge" && echo same)" same
check "a GET reads it back" "$(curl -s -u "$A" "$U/~dav/docs/a/one.txt")" one
check "and S3 too" "$(s3 "$U/docs/a/sub/big.bin" | cmp -s - "$T/big" && echo same)" same
check "a folder lists its files and subfolders" "$(names "$A" docs/a/)" "a sub one.txt"
check "the root lists the user's buckets" "$(names "$A" "")" " docs"
check "a file's PROPFIND gives its length" \
      "$(curl -s -u "$A" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/a/sub/big.bin" | grep -o '<D:getcontentlength>[0-9]*' | cut -d'>' -f2)" 300000
check "a folder without its slash is a folder" "$(curl -s -u "$A" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/a/sub" | grep -c '<D:collection/>')" 1
check "a missing path is 404" "$(code -u "$A" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/nope")" 404
check "a folder opened in a browser is a page" "$(curl -s -u "$A" "$U/~dav/docs/a/" | grep -c 'one.txt')" 1
# What follows a HEAD's head on one connection, with a GET sent behind it: the GET's status line when the HEAD
# carried no body, as curl would hide by opening another connection.
after_head() { python3 - "$1" "$2" "$3" "$4" <<'PYEOF'
import socket, sys, base64
port, auth, head, get = sys.argv[1:5]
a = base64.b64encode(auth.encode()).decode()
req = lambda m, p: ("%s %s HTTP/1.1\r\nHost: x\r\nAuthorization: Basic %s\r\n\r\n" % (m, p, a)).encode()
s = socket.create_connection(("127.0.0.1", int(port)))
s.sendall(req("HEAD", head) + req("GET", get))
s.settimeout(3)
data = b""
try:
    while b"\r\n\r\n" not in data[data.find(b"\r\n\r\n") + 4:]:
        d = s.recv(65536)
        if not d:
            break
        data += d
except Exception:
    pass
i = data.find(b"\r\n\r\n")
print(data[i + 4:i + 16].decode(errors="replace"))
PYEOF
}
check "a HEAD of a folder's page answers no body, so the next answer is read as itself" \
      "$(after_head "$P1" "$A" /~dav/docs/a/ /~dav/docs/a/one.txt)" "HTTP/1.1 200"
pu='<?xml version="1.0"?><d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><x:color xmlns:x="urn:t">red</x:color>'
pu="$pu</d:prop></d:set></d:propertyupdate>"
check "PROPPATCH is answered" "$(code -u "$A" -X PROPPATCH "$U/~dav/docs/a/one.txt" -H 'Content-Type: application/xml' -d "$pu")" 207
check "and one whose body is no DAV:propertyupdate is 400" \
      "$(code -u "$A" -X PROPPATCH "$U/~dav/docs/a/one.txt" -d '<x/>')" 400
LOCKINFO='<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>ann</D:owner></D:lockinfo>'
tok=$(curl -s -u "$A" -X LOCK -H 'Timeout: Second-60' -d "$LOCKINFO" -D - -o /dev/null "$U/~dav/docs/a/one.txt" | tr -d '\r' | sed -n 's/^[Ll]ock-[Tt]oken: <\(.*\)>$/\1/p')
check "LOCK gives a token" "${tok%%:*}" opaquelocktoken
check "UNLOCK of a token that is no lock of it is 409" "$(code -u "$A" -X UNLOCK -H 'Lock-Token: <x>' "$U/~dav/docs/a/one.txt")" 409
check "UNLOCK of its own is 204" "$(code -u "$A" -X UNLOCK -H "Lock-Token: <$tok>" "$U/~dav/docs/a/one.txt")" 204

# A folder past one page of a listing.
curl -s -u "$A" -T "$T/one" -o /dev/null "$U/~dav/docs/many/f[1-1100]"
check "a folder of 1100 files lists them all" \
      "$(curl -s -u "$A" -X PROPFIND -H 'Depth: 1' "$U/~dav/docs/many/" | grep -o '<D:getcontentlength>' | wc -l)" 1100
check "and so does its page" "$(curl -s -u "$A" "$U/~dav/docs/many/" | grep -o '<li>' | wc -l)" 1100
check "it is moved whole, a page of the listing at a time" \
      "$(code -u "$A" -X MOVE -H "Destination: $U/~dav/docs/many2/" "$U/~dav/docs/many/") $(curl -s -u "$A" -X PROPFIND -H 'Depth: 1' "$U/~dav/docs/many2/" | grep -o '<D:getcontentlength>' | wc -l) $(code -u "$A" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/many")" "201 1100 404"
check "and it is removed whole" "$(code -u "$A" -X DELETE "$U/~dav/docs/many2/")" 204

# Copy and move, of a file and of a folder.
dst() { echo "Destination: $U/~dav/$1"; }
check "COPY of a file is 201" "$(code -u "$A" -X COPY -H "$(dst docs/b/one-copy.txt)" "$U/~dav/docs/a/one.txt")" 201
check "and the copy reads the same" "$(curl -s -u "$A" "$U/~dav/docs/b/one-copy.txt")" one
check "MOVE of a file is 201" "$(code -u "$A" -X MOVE -H "$(dst docs/b/moved.txt)" "$U/~dav/docs/b/one-copy.txt")" 201
check "and leaves no source" "$(code -u "$A" "$U/~dav/docs/b/one-copy.txt")" 404
printf 'two' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/docs/b/two.txt"
check "a MOVE onto a file with Overwrite: F is 412, and changes nothing" \
      "$(code -u "$A" -X MOVE -H "$(dst docs/b/moved.txt)" -H 'Overwrite: F' "$U/~dav/docs/b/two.txt") $(curl -s -u "$A" "$U/~dav/docs/b/moved.txt") $(code -u "$A" "$U/~dav/docs/b/two.txt")" "412 one 200"
check "as is a COPY" "$(code -u "$A" -X COPY -H "$(dst docs/b/moved.txt)" -H 'Overwrite: F' "$U/~dav/docs/b/two.txt") $(curl -s -u "$A" "$U/~dav/docs/b/moved.txt")" "412 one"
check "and a folder's onto one that holds files" "$(code -u "$A" -X COPY -H "$(dst docs/b/)" -H 'Overwrite: F' "$U/~dav/docs/a/") $(names "$A" docs/b/)" "412 b moved.txt two.txt"
check "to a free name it is made" "$(code -u "$A" -X COPY -H "$(dst 'docs/b/two%20(1).txt')" -H 'Overwrite: F' "$U/~dav/docs/b/two.txt") $(curl -s -u "$A" "$U/~dav/docs/b/two%20(1).txt")" "201 two"
# Depth: 0 copies the collection and none of its members (RFC 4918 9.8.3); litmus 0.17 copy_shallow asks it.
check "a COPY of a folder with Depth: 0 makes the folder alone" \
      "$(code -u "$A" -X COPY -H "$(dst docs/shallow/)" -H 'Depth: 0' "$U/~dav/docs/a/") $(names "$A" docs/shallow/)" "201 shallow"
# A Destination that was there and is replaced is 204 No Content (RFC 4918 9.8.5), one made 201.
check "without it, a file is replaced" "$(code -u "$A" -X COPY -H "$(dst 'docs/b/two%20(1).txt')" "$U/~dav/docs/b/moved.txt") $(curl -s -u "$A" "$U/~dav/docs/b/two%20(1).txt")" "204 one"
curl -s -u "$A" -o /dev/null -X DELETE "$U/~dav/docs/b/two.txt"; curl -s -u "$A" -o /dev/null -X DELETE "$U/~dav/docs/b/two%20(1).txt"
printf 'kept' | s3 -T - -H 'x-amz-meta-owner: ada' -H 'Content-Language: de' -H 'x-amz-tagging: k=v' -o /dev/null "$U/docs/m/x.txt"
code -u "$A" -X MOVE -H "$(dst docs/n/)" "$U/~dav/docs/m/" >/dev/null
check "a folder's MOVE keeps each object's metadata, as a file's does" \
      "$(s3 -I "$U/docs/n/x.txt" | tr -d '\r' | grep -iE '^(x-amz-meta-owner|content-language|x-amz-tagging-count):' | tr 'A-Z' 'a-z' | sort | tr '\n' ' ')" \
      "content-language: de x-amz-meta-owner: ada x-amz-tagging-count: 1 "
s3 -X DELETE -o /dev/null "$U/docs/n/x.txt"
check "COPY of a folder is 201" "$(code -u "$A" -X COPY -H "$(dst docs/c/)" "$U/~dav/docs/a/")" 201
check "with every object under it" "$(curl -s -u "$A" "$U/~dav/docs/c/sub/big.bin" | cmp -s - "$T/big" && echo same)" same
check "MOVE of a folder is 201" "$(code -u "$A" -X MOVE -H "$(dst docs/d/)" "$U/~dav/docs/c/")" 201
check "and the folder is gone" "$(code -u "$A" -X PROPFIND -H 'Depth: 0' "$U/~dav/docs/c")" 404
check "its objects moved" "$(names "$A" docs/d/)" "d sub one.txt"
check "a folder moved onto itself is refused, and keeps every object" \
      "$(code -u "$A" -X MOVE -H "$(dst docs/d/)" "$U/~dav/docs/d/") $(names "$A" docs/d/)" "403 d sub one.txt"
check "as is one moved into a folder of its own" \
      "$(code -u "$A" -X MOVE -H "$(dst docs/d/sub/inner/)" "$U/~dav/docs/d/") $(names "$A" docs/d/)" "403 d sub one.txt"
check "or one moved or copied onto its bucket's root, which holds it" \
      "$(code -u "$A" -X MOVE -H "$(dst docs/)" "$U/~dav/docs/d/") $(code -u "$A" -X COPY -H "$(dst docs/)" "$U/~dav/docs/d/") $(names "$A" docs/d/)" \
      "403 403 d sub one.txt"
check "and a file moved onto itself" \
      "$(code -u "$A" -X MOVE -H "$(dst docs/d/one.txt)" "$U/~dav/docs/d/one.txt") $(names "$A" docs/d/)" "403 d sub one.txt"
check "DELETE of a folder is 204" "$(code -u "$A" -X DELETE "$U/~dav/docs/d/")" 204
check "and leaves nothing under it" "$(s3 "$U/docs?list-type=2&prefix=d/" | grep -c '<Key>')" 0
check "COPY without a Destination is 400" "$(code -u "$A" -X COPY "$U/~dav/docs/a/one.txt")" 400

# A file sent in parts side by side, as the web interface sends a large one.
head -c 6000000 /dev/urandom > "$T/p1"; head -c 1234567 /dev/urandom > "$T/p2"; cat "$T/p1" "$T/p2" > "$T/parts"
mpu=$(curl -s -u "$A" -X POST -H 'Content-Type: video/mp4' "$U/~dav/docs/film.mp4?uploads" | grep -o '<UploadId>[^<]*' | cut -d'>' -f2)
check "POST ?uploads begins an upload in parts" "${#mpu}" 32
etag() { curl -s -u "$A" -T "$1" -D - -o /dev/null "$U/~dav/docs/film.mp4?partNumber=$2&uploadId=$mpu" | grep -i '^etag:' | cut -d' ' -f2 | tr -d '\r'; }
e2=$(etag "$T/p2" 2); e1=$(etag "$T/p1" 1)
check "each part is taken, in any order" "${#e1}${#e2}" 3434
check "nothing is there before the upload is completed" "$(code -u "$A" "$U/~dav/docs/film.mp4")" 404
check "GET ?uploadId lists the parts that arrived, to take an upload up again" \
      "$(curl -s -u "$A" "$U/~dav/docs/film.mp4?uploadId=$mpu" | grep -o '<PartNumber>[0-9]*' | cut -d'>' -f2 | tr '\n' ' ')" "1 2 "
check "a page at a time" "$(curl -s -u "$A" "$U/~dav/docs/film.mp4?uploadId=$mpu&max-parts=1" | grep -o '<NextPartNumberMarker>[0-9]*' | cut -d'>' -f2)" 1
check "POST ?uploadId completes it" "$(code -u "$A" -X POST "$U/~dav/docs/film.mp4?uploadId=$mpu" \
      -d "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>$e1</ETag></Part><Part><PartNumber>2</PartNumber><ETag>$e2</ETag></Part></CompleteMultipartUpload>")" 200
check "into the file whole" "$(curl -s -u "$A" "$U/~dav/docs/film.mp4" | cmp -s - "$T/parts" && echo same)" same
check "with the type it was begun with" "$(curl -s -u "$A" -I "$U/~dav/docs/film.mp4" | grep -i '^content-type:' | tr -d '\r')" "Content-Type: video/mp4"
check "a folder's upload in parts is no upload" "$(code -u "$A" -X POST "$U/~dav/docs/a/?uploads")" 405
mpu=$(curl -s -u "$A" -X POST "$U/~dav/docs/gone.bin?uploads" | grep -o '<UploadId>[^<]*' | cut -d'>' -f2)
check "DELETE ?uploadId abandons one" "$(code -u "$A" -X DELETE "$U/~dav/docs/gone.bin?uploadId=$mpu")" 204
check "which leaves no upload behind" "$(s3 "$U/docs?uploads" | grep -c '<UploadId>')" 0
check "another user may not begin one in the bucket" "$(code -u "$B" -X POST "$U/~dav/docs/x.bin?uploads")" 403
check "nor without credentials" "$(code -X POST "$U/~dav/docs/x.bin?uploads")" 401
check "the drive's PUT of a file still ignores S3's own queries" "$(code -u "$A" -T "$T/one" "$U/~dav/docs/q.txt?tagging")" 201
s3 -o /dev/null -X DELETE "$U/docs/film.mp4"; s3 -o /dev/null -X DELETE "$U/docs/q.txt"

# Another user's bucket.
check "another user's root does not list it" "$(names "$B" "")" ""
check "nor may they read it" "$(code -u "$B" "$U/~dav/docs/a/one.txt")" 403
check "or write to it" "$(code -u "$B" -T "$T/one" "$U/~dav/docs/x.txt")" 403
check "or list it" "$(code -u "$B" -X PROPFIND -H 'Depth: 1' "$U/~dav/docs/")" 403
check "a bucket with something in it is not removed" "$(code -u "$A" -X DELETE "$U/~dav/docs/")" 409

# The trash of a versioned bucket.
check "versioning is turned on" "$(s3 -o /dev/null -w '%{http_code}' -X PUT "$U/docs?versioning" \
      -d '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>')" 200
printf 'v1' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/docs/t/keep.txt"
printf 'v2' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/docs/t/keep.txt"
check "a deleted file" "$(code -u "$A" -X DELETE "$U/~dav/docs/t/keep.txt")" 204
check "is gone from its folder" "$(code -u "$A" "$U/~dav/docs/t/keep.txt")" 404
trash=$(curl -s -u "$A" "$U/~dav/docs/?trash")
check "and in the bucket's trash, with the size it had" "$(python3 -c 'import json,sys; print([(x["key"], x["size"]) for x in json.loads(sys.argv[1])])' "$trash")" "[('t/keep.txt', 2)]"
check "a folder's trash holds what was under it" "$(curl -s -u "$A" "$U/~dav/docs/t/?trash" | grep -c keep.txt)" 1
check "another user may not look into it" "$(code -u "$B" "$U/~dav/docs/?trash")" 403
check "a restore is 204" "$(code -u "$A" -X POST "$U/~dav/docs/t/keep.txt?restore")" 204
check "and brings back the last version" "$(curl -s -u "$A" "$U/~dav/docs/t/keep.txt")" v2
check "which leaves the trash" "$(curl -s -u "$A" "$U/~dav/docs/?trash")" "[]"
check "a file not in the trash is 409" "$(code -u "$A" -X POST "$U/~dav/docs/t/keep.txt?restore")" 409
# Deleted twice (S3 puts a second marker over the first): one restore takes both away, as the drives' recycle does.
s3 -o /dev/null -X DELETE "$U/docs/t/keep.txt"; s3 -o /dev/null -X DELETE "$U/docs/t/keep.txt"
check "a file deleted twice is in the trash once" "$(curl -s -u "$A" "$U/~dav/docs/t/?trash" | grep -o keep.txt | wc -l)" 1
check "and one restore brings it back" "$(code -u "$A" -X POST "$U/~dav/docs/t/keep.txt?restore") $(curl -s -u "$A" "$U/~dav/docs/t/keep.txt")" "204 v2"

# The web interface.
check "the interface is served" "$(code "$U/~ui/")" 200
check "as a page with its script" "$(curl -s "$U/~ui/" | grep -c '<script>')" 1
check "under a content policy" "$(curl -s -o /dev/null -D - "$U/~ui/" | grep -ci "^content-security-policy: default-src 'self'")" 1
check "and only read" "$(code -X POST "$U/~ui/")" 405
check "a path of no application is refused" "$(code "$U/~nope/")" 400
# A browser typing the host alone would otherwise read an XML refusal, and find no way to the interface at all.
# The code and the Location of a GET, as one line.
sent() { curl -s -m 30 -o /dev/null -D - "$@" | tr -d '\r' | awk '/^HTTP/{c=$2} tolower($1) == "location:"{l=$2} END{print l ? c " " l : c}'; }
check "a browser at the root is sent to the interface" "$(sent -H 'Accept: text/html,application/xhtml+xml,*/*;q=0.8' "$U/")" "302 /~ui/"
check "and so is its HEAD" "$(sent -I -H 'Accept: text/html' "$U/")" "302 /~ui/"
check "a client asking for no HTML still gets S3" "$(sent "$U/")" 403
check "a request that signs is judged, not sent away" "$(sent -H 'Accept: text/html' -H 'Authorization: AWS4-HMAC-SHA256 Credential=x/y' "$U/")" 400
check "nor is one carrying a query" "$(sent -H 'Accept: text/html' "$U/?encoding-type=url")" 403
check "nor one naming a bucket" "$(sent -H 'Accept: text/html' "$U/docs")" 403

# The interface's sign-in: a cookie sealed with the key's secret.
jar="$T/jar"
check "a sign-in with a wrong secret is 401" "$(code -X POST -u "AKIADAVANN0000000000:nope" "$U/~ui/session")" 401
check "and with none" "$(code -X POST "$U/~ui/session")" 401
hdr=$(curl -s -u "$A" -X POST -c "$jar" -D - -o "$T/who" "$U/~ui/session")
check "a sign-in sets a cookie script cannot read and no other site sends" \
      "$(echo "$hdr" | grep -i '^set-cookie: skl_ui=' | grep -ci 'httponly; samesite=strict')" 1
check "a session without ?remember ends with the browser" "$(echo "$hdr" | grep -i '^set-cookie: skl_ui=' | grep -ci 'max-age')" 0
check "and says who signed in" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["user"])' "$T/who")" ann
check "?remember keeps it a month" \
      "$(curl -s -u "$A" -X POST -D - -o /dev/null "$U/~ui/session?remember" | grep -i '^set-cookie: skl_ui=' | grep -o 'Max-Age=[0-9]*')" Max-Age=2592000
ck=$(grep skl_ui "$jar" | awk '{print $7}')
check "the cookie lists a folder" "$(code -b "skl_ui=$ck" -X PROPFIND -H 'Depth: 1' "$U/~dav/docs/")" 207
check "on either shard" "$(for _ in 1 2 3 4; do code -b "skl_ui=$ck" "$U/~dav/docs/a/one.txt"; done)" 200200200200
check "and reads media" "$(code -b "skl_ui=$ck" "$U/~ui/session")" 200
check "a change under it without the interface's header is refused" "$(code -b "skl_ui=$ck" -X DELETE "$U/~dav/docs/a/one.txt")" 403
check "with it, taken" "$(printf 'cookie' | code -b "skl_ui=$ck" -H 'X-Socketley-UI: 1' -T - "$U/~dav/docs/cookie.txt")" 201
check "a cookie whose seal was altered is 401" "$(code -b "skl_ui=${ck%?}$( [ "${ck: -1}" = 0 ] && echo 1 || echo 0)" "$U/~ui/session")" 401
key64=${ck%%.*}; mac=${ck##*.}; iat=$(echo "$ck" | cut -d. -f2); exp=$(echo "$ck" | cut -d. -f3)
check "as is one whose expiry was moved on" "$(code -b "skl_ui=$key64.$iat.99999999999999.$mac" "$U/~ui/session")" 401
check "or whose time of issue was" "$(code -b "skl_ui=$key64.$((iat + 1)).$exp.$mac" "$U/~ui/session")" 401
# A cookie sealed here with the given expiry from now in ms, issued 5 s before it.
seal() { python3 -c 'import hmac,hashlib,sys,time; e=int(time.time()*1000)+int(sys.argv[3]); print("%d.%d.%s" % (e-5000, e, hmac.new(sys.argv[1].encode(), ("socketley-ui\n%s\n%d\n%d" % (sys.argv[2], e-5000, e)).encode(), hashlib.sha256).hexdigest()))' "${A#*:}" "${A%%:*}" "$1"; }
check "a cookie sealed here is let in" "$(code -b "skl_ui=$key64.$(seal 60000)" "$U/~ui/session")" 200
check "and one past its expiry, though sealed right" "$(code -b "skl_ui=$key64.$(seal -1000)" "$U/~ui/session")" 401
check "a session cannot make itself a new one" "$(code -b "skl_ui=$ck" -X POST "$U/~ui/session")" 401
check "nor does a stale cookie make a browser ask for credentials" "$(curl -s -o /dev/null -D - -b 'skl_ui=x.1.y' "$U/~dav/" | grep -ci '^www-authenticate')" 0
check "a file read with ?download is saved under its name" \
      "$(curl -s -o /dev/null -D - -b "skl_ui=$ck" "$U/~dav/docs/a/one.txt?download" | grep -i '^content-disposition' | tr -d '\r')" \
      "Content-Disposition: attachment; filename=\"one.txt\"; filename*=UTF-8''one.txt"
check "signing out clears the cookie" "$(curl -s -X DELETE -D - -o /dev/null "$U/~ui/session" | grep -i '^set-cookie: skl_ui=;' | grep -c 'Max-Age=0')" 1
# A cookie is taken only as it was written, so no copy with its numbers spelled otherwise outlives its signing out.
ck2=$(curl -s -u "$A" -X POST -D - -o /dev/null "$U/~ui/session" | grep -i '^set-cookie: skl_ui=' | sed 's/^[^=]*=//; s/;.*//')
k2=${ck2%%.*}; m2=${ck2##*.}; i2=$(echo "$ck2" | cut -d. -f2); e2=$(echo "$ck2" | cut -d. -f3)
check "another sign-in's cookie is let in" "$(code -b "skl_ui=$ck2" "$U/~ui/session")" 200
check "but not with a + or a leading zero on its times" \
      "$(code -b "skl_ui=$k2.+$i2.$e2.$m2" "$U/~ui/session")$(code -b "skl_ui=$k2.0$i2.$e2.$m2" "$U/~ui/session")$(code -b "skl_ui=$k2.$i2.0$e2.$m2" "$U/~ui/session")" \
      401401401
check "signing out with it" "$(code -b "skl_ui=$ck2" -X DELETE "$U/~ui/session")" 204
check "ends it" "$(code -b "skl_ui=$ck2" "$U/~ui/session")" 401
check "and every copy spelled otherwise" \
      "$(code -b "skl_ui=$k2.+$i2.$e2.$m2" "$U/~ui/session")$(code -b "skl_ui=$k2.0$i2.$e2.$m2" "$U/~ui/session")" 401401

# A folder as one ZIP.
zipinfo() { python3 -c 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); print(z.testzip(), sorted((i.filename, i.file_size) for i in z.infolist()))' "$1"; }
check "a folder's ZIP has its files under their paths, each whole" \
      "$(curl -s -u "$A" -o "$T/a.zip" "$U/~dav/docs/a/?zip"; zipinfo "$T/a.zip")" "None [('one.txt', 3), ('sub/big.bin', 300000)]"
check "its Content-Length is its length" \
      "$(curl -s -u "$A" -o /dev/null -D - "$U/~dav/docs/a/?zip" | grep -i '^content-length' | tr -d '\r' | cut -d' ' -f2)" "$(stat -c %s "$T/a.zip")"
check "and it is saved under the folder's name" \
      "$(curl -s -u "$A" -o /dev/null -D - "$U/~dav/docs/a?zip" | grep -i '^content-disposition' | grep -c 'filename="a.zip"')" 1
check "a big file in it is the file" "$(python3 -c 'import zipfile,sys; print(zipfile.ZipFile(sys.argv[1]).read("sub/big.bin") == open(sys.argv[2],"rb").read())' "$T/a.zip" "$T/big")" True
check "?n= takes only what it names" "$(curl -s -u "$A" -o "$T/n.zip" "$U/~dav/docs/a/?zip&n=sub"; zipinfo "$T/n.zip")" "None [('sub/big.bin', 300000)]"
check "a whole bucket is one too" "$(curl -s -u "$A" -o "$T/b.zip" "$U/~dav/docs?zip"; python3 -c 'import zipfile,sys; print(zipfile.ZipFile(sys.argv[1]).testzip())' "$T/b.zip")" None
check "another user gets no ZIP of it" "$(code -u "$B" "$U/~dav/docs/a/?zip")" 403
check "nor of an empty folder" "$(curl -s -u "$A" -X MKCOL -o /dev/null "$U/~dav/docs/hollow"; code -u "$A" "$U/~dav/docs/hollow/?zip")" 404

# Keys an unzipper would put outside the folder, or not as named: each key's object holds the key itself.
zipsafe() { python3 - "$1" "$2" <<'ZEOF'
import zipfile, sys, os
z = zipfile.ZipFile(sys.argv[1])
names = [i.filename for i in z.infolist()]
bad = [n for n in names if n.startswith("/") or "\\" in n or any(s in ("", ".", "..") for s in n.split("/"))
       or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in n)]
contents = sorted(z.read(n).decode() for n in names)
print("bad=%s unique=%s test=%s size=%s contents=%s" % (bad, len(set(names)) == len(names), z.testzip(),
      os.path.getsize(sys.argv[1]) == int(sys.argv[2]), contents))
ZEOF
}
# Put by boto3, which sends a key's path as it is; curl 8.18 refuses --aws-sigv4 beside --path-as-is.
python3 - "$U" "${A%%:*}" "${A#*:}" 'z/../../evil.txt' 'z/./dot.txt' 'z//double.txt' 'z/double.txt' 'z/back%5Cslash.txt' 'z/a/../a.txt' 'z/a.txt' 'z/ctrl%01name.txt' <<'PEOF'
import sys, boto3, urllib.parse
from botocore.config import Config
u, key, secret = sys.argv[1:4]
s3 = boto3.client("s3", endpoint_url=u, aws_access_key_id=key, aws_secret_access_key=secret, region_name="us-east-1",
                  config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
# A %XX in a name is the byte curl's URL carried: a backslash, a control character.
for k in sys.argv[4:]:
    s3.put_object(Bucket="docs", Key=urllib.parse.unquote(k), Body=k.encode())
PEOF
len=$(curl -s -u "$A" -o "$T/z.zip" -D - "$U/~dav/docs/z/?zip" | grep -i '^content-length' | tr -d '\r' | cut -d' ' -f2)
check "a ZIP's names stay inside the folder, plain, and each once, and each holds its key's object" "$(zipsafe "$T/z.zip" "$len")" \
      "bad=[] unique=True test=None size=True contents=['z/../../evil.txt', 'z/./dot.txt', 'z//double.txt', 'z/a.txt', 'z/a/../a.txt', 'z/back%5Cslash.txt', 'z/ctrl%01name.txt', 'z/double.txt']"
check "where two keys clean to one name, the second is numbered" \
      "$(python3 -c 'import zipfile,sys; print(sorted(i.filename for i in zipfile.ZipFile(sys.argv[1]).infolist() if "double" in i.filename))' "$T/z.zip")" \
      "['double (2).txt', 'double.txt']"
for k in 'z/../../evil.txt' 'z/./dot.txt' 'z//double.txt' 'z/double.txt' 'z/back%5Cslash.txt' 'z/a/../a.txt' 'z/a.txt' 'z/ctrl%01name.txt'; do s3 -o /dev/null --path-as-is -X DELETE "$U/docs/$k"; done

# A folder's listing as compact JSON, and a look again with its ETag that finds nothing new.
check "?list gives a folder's subfolders and files with size, time and type" \
      "$(curl -s -u "$A" "$U/~dav/docs/a/?list" | python3 -c 'import json,sys; j=json.load(sys.stdin); print(j["d"], [(f[0], f[1], f[2] > 0, f[3]) for f in j["f"]])')" \
      "['sub'] [('one.txt', 3, True, 'binary/octet-stream')]"
tag=$(curl -s -u "$A" -D - -o /dev/null "$U/~dav/docs/a?list" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: //p')
check "with an ETag, and without the folder's slash too" "${tag:0:2}" '"l'
check "asked again with it, 304" "$(code -u "$A" -H "If-None-Match: $tag" "$U/~dav/docs/a/?list")" 304
printf 'two' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/docs/a/two.txt"
check "and 200 once the folder changed" "$(code -u "$A" -H "If-None-Match: $tag" "$U/~dav/docs/a/?list")" 200
curl -s -u "$A" -X DELETE -o /dev/null "$U/~dav/docs/a/two.txt"
check "another user is refused it" "$(code -u "$B" "$U/~dav/docs/a/?list")" 403
check "a folder that is not there is 404" "$(code -u "$A" "$U/~dav/docs/nope/?list")" 404

# A ZIP unpacked on the server, into a folder beside it, across both shards.
python3 - "$T" <<'ZEOF'
import zipfile, sys, os, random
t = sys.argv[1]
random.seed(5)
text = b"".join(b"line %d of a file that packs well\n" % i for i in range(90000))
noise = bytes(random.getrandbits(8) for _ in range(1 << 20))
with zipfile.ZipFile(t + "/mixed.zip", "w") as z:
    z.writestr("readme.txt", b"hello from the archive\n", zipfile.ZIP_STORED)
    z.writestr("deep/er/packed.txt", text, zipfile.ZIP_DEFLATED, 9)
    z.writestr("deep/noise.bin", noise, zipfile.ZIP_DEFLATED)
    z.writestr("empty/", b"")
    z.writestr("mXsik.txt", b"old code page\n", zipfile.ZIP_STORED)
    z.writestr("win\\path\\file.txt", b"backslashes\n", zipfile.ZIP_DEFLATED)
    z.writestr("../escape.txt", b"no\n", zipfile.ZIP_STORED)
    z.writestr("__MACOSX/._readme.txt", b"fork\n", zipfile.ZIP_STORED)
    z.writestr("bz.txt", b"bzip2 packed\n" * 100, zipfile.ZIP_BZIP2)
    z.writestr("film.mp4", b"\x00\x00\x00\x18ftypmp42", zipfile.ZIP_STORED)
    with z.open("big64.bin", "w", force_zip64=True) as f:
        f.write(noise[:300000])
# A name in code page 437, as an archiver from before UTF-8 writes it: "m\x81sik" is "müsik".
b = open(t + "/mixed.zip", "rb").read().replace(b"mXsik.txt", b"m\x81sik.txt")
open(t + "/mixed.zip", "wb").write(b)
open(t + "/text.bin", "wb").write(text)
open(t + "/noise.bin", "wb").write(noise)
with zipfile.ZipFile(t + "/broken.zip", "w") as z:
    z.writestr("good.txt", b"good\n", zipfile.ZIP_STORED)
    z.writestr("bad.txt", b"x" * 5000, zipfile.ZIP_DEFLATED)
b = bytearray(open(t + "/broken.zip", "rb").read())
i = b.find(b"PK\x03\x04", 10)           # the second entry's local header, its deflated bytes after it
b[i + 30 + 7 + 3] ^= 0xff
open(t + "/broken.zip", "wb").write(bytes(b))
# Forty files of the directory naming one deflated MiB, as a ZIP bomb's overlapping files do: 40 MiB out of 1 KiB.
import struct
with zipfile.ZipFile(t + "/one.zip", "w") as z:
    z.writestr("f00.bin", b"\0" * (1 << 20), zipfile.ZIP_DEFLATED, 9)
b = open(t + "/one.zip", "rb").read()
cd = b.find(b"PK\x01\x02")
eocd = b.find(b"PK\x05\x06")
rec = b[cd:eocd]
recs = b"".join(rec.replace(b"f00.bin", b"f%02d.bin" % k) for k in range(40))
end = b[eocd:eocd + 8] + struct.pack("<HHII", 40, 40, len(recs), cd) + b"\0\0"
open(t + "/overlap.zip", "wb").write(b[:cd] + recs + end)
ZEOF
unzip_code() { curl -s -m 60 -o "$T/unzip.json" -w '%{http_code}' "$@"; }
check "a ZIP is put" "$(code -u "$A" -T "$T/mixed.zip" "$U/~dav/docs/arch/mixed.zip")" 201
check "and POST ?unzip unpacks it" "$(unzip_code -u "$A" -X POST "$U/~dav/docs/arch/mixed.zip?unzip")" 201
check "telling into which folder and what it made and skipped" \
      "$(python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); print(j["folder"], j["files"], j["folders"], j["failed"], j["skipped"], sorted(j["skipped_names"]))' "$T/unzip.json")" \
      "arch/mixed/ 7 1 0 2 ['../escape.txt', 'bz.txt']"
check "a stored file is as it was" "$(curl -s -u "$A" "$U/~dav/docs/arch/mixed/readme.txt")" "hello from the archive"
check "a deflated one of 3 MB too" "$(curl -s -u "$A" "$U/~dav/docs/arch/mixed/deep/er/packed.txt" | cmp -s - "$T/text.bin" && echo same)" same
check "and one that did not pack" "$(curl -s -u "$A" "$U/~dav/docs/arch/mixed/deep/noise.bin" | cmp -s - "$T/noise.bin" && echo same)" same
check "and one with ZIP64's fields" "$(curl -s -u "$A" "$U/~dav/docs/arch/mixed/big64.bin" | cmp -s - <(head -c 300000 "$T/noise.bin") && echo same)" same
check "a name in the old code page is UTF-8" "$(curl -s -u "$A" "$U/~dav/docs/arch/mixed/m%C3%BCsik.txt")" "old code page"
check "backslashes are folders" "$(curl -s -u "$A" "$U/~dav/docs/arch/mixed/win/path/file.txt")" "backslashes"
check "an empty folder is kept" "$(s3 -o /dev/null -w '%{http_code}' -I "$U/docs/arch/mixed/empty/")" 200
check "a file is typed by its name" "$(s3 -o /dev/null -D - -I "$U/docs/arch/mixed/film.mp4" | grep -i '^content-type' | tr -d '\r')" "Content-Type: video/mp4"
check "nothing climbs out of the folder, nor is macOS's shadow kept" \
      "$(s3 "$U/docs?list-type=2&prefix=arch/" | grep -o '<Key>[^<]*' | grep -c 'escape\|__MACOSX')" 0
check "a second unpacking goes beside the first, numbered" \
      "$(unzip_code -u "$A" -X POST "$U/~dav/docs/arch/mixed.zip?unzip"; python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["folder"])' "$T/unzip.json")" \
      "201arch/mixed (2)/"
check "another user may not unpack it" "$(unzip_code -u "$B" -X POST "$U/~dav/docs/arch/mixed.zip?unzip")" 403
check "nor the interface's session without its header" "$(unzip_code -b "skl_ui=$ck" -X POST "$U/~dav/docs/arch/mixed.zip?unzip")" 403
check "a file that is not a ZIP is 400" "$(unzip_code -u "$A" -X POST "$U/~dav/docs/a/one.txt?unzip")" 400
check "and one not there 404" "$(unzip_code -u "$A" -X POST "$U/~dav/docs/arch/none.zip?unzip")" 404
code -u "$A" -T "$T/broken.zip" "$U/~dav/docs/arch/broken.zip" >/dev/null
check "a file whose bytes do not open to its CRC fails" \
      "$(unzip_code -u "$A" -X POST "$U/~dav/docs/arch/broken.zip?unzip"; python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); print(j["files"], j["failed"], j["failed_names"])' "$T/unzip.json")" \
      "5001 1 ['bad.txt']"
check "and is not written, while the rest are" \
      "$(code -u "$A" "$U/~dav/docs/arch/broken/bad.txt") $(curl -s -u "$A" "$U/~dav/docs/arch/broken/good.txt")" "404 good"
code -u "$A" -T "$T/overlap.zip" "$U/~dav/docs/arch/overlap.zip" >/dev/null
check "an archive whose files share their bytes is refused whole, as a ZIP bomb" \
      "$(unzip_code -u "$A" -X POST "$U/~dav/docs/arch/overlap.zip?unzip") $(code -u "$A" "$U/~dav/docs/arch/overlap/f00.bin") $(code -u "$A" "$U/~dav/docs/arch/overlap/f39.bin")" \
      "400 404 404"

# Watch positions, a user's own.
pos() { curl -s -b "skl_ui=$ck" -H 'X-Socketley-UI: 1' -o /dev/null -w '%{http_code}' -X POST -d "$1" "$U/~ui/progress"; }
check "a position is kept" "$(pos '{"bucket":"docs","key":"huge.bin","t":61.5,"d":3600}')" 204
check "beside another" "$(pos '{"bucket":"docs","key":"cookie.txt","t":3,"d":10}')" 204
check "and both are listed, the latest first" \
      "$(curl -s -b "skl_ui=$ck" "$U/~ui/progress" | python3 -c 'import json,sys; print([(x["key"], x["t"]) for x in json.load(sys.stdin)])')" \
      "[('cookie.txt', 3.0), ('huge.bin', 61.5)]"
check "one past the film's end is refused" "$(pos '{"bucket":"docs","key":"huge.bin","t":99,"d":10}')" 400
check "and one in what does not exist" "$(pos '{"bucket":"docs","key":"nope","t":1,"d":10}')" 404
check "another user keeps none in what it may not read" "$(curl -s -u "$B" -o /dev/null -w '%{http_code}' -X POST -d '{"bucket":"docs","key":"huge.bin","t":1,"d":10}' "$U/~ui/progress")" 403
check "nor sees the first user's" "$(curl -s -u "$B" "$U/~ui/progress")" "[]"
printf 'new' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/docs/cookie.txt"
check "a film replaced since is no longer listed" \
      "$(curl -s -b "skl_ui=$ck" "$U/~ui/progress" | python3 -c 'import json,sys; print([x["key"] for x in json.load(sys.stdin)])')" "['huge.bin']"
check "a position below 0 forgets one" "$(pos '{"bucket":"docs","key":"huge.bin","t":-1,"d":3600}') $(curl -s -b "skl_ui=$ck" "$U/~ui/progress")" "204 []"
s3 -o /dev/null -X DELETE "$U/docs/cookie.txt"

# Searching every library.
srch() { curl -s -u "$1" "$U/~ui/search?q=$2" | python3 -c 'import json,sys; print(sorted((x["bucket"], x["key"]) for x in json.load(sys.stdin)["results"]))'; }
check "a search finds a file by part of its name, in any case" "$(srch "$A" ONE.T)" "[('docs', 'a/one.txt')]"
check "and a folder by its own name" "$(srch "$A" sub)" "[('docs', 'a/sub/')]"
check "a search of another user finds nothing of the first's" "$(srch "$B" one)" "[]"
check "one character is not a search" "$(code -u "$A" "$U/~ui/search?q=o")" 400

# How full each library is.
use() { curl -s -u "$1" "$U/~ui/usage" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["admin"], [(l["bucket"], l["objects"], l["bytes"]) for l in d["libraries"]])'; }
want=$(s3 "$U/docs?list-type=2" | python3 -c 'import sys,re; t=sys.stdin.read(); print(len(re.findall("<Key>",t)), sum(int(x) for x in re.findall("<Size>([0-9]+)",t)))')
check "a library's usage is its objects and their bytes, summed on both shards" "$(use "$A")" "False [('docs', ${want% *}, ${want#* })]"
check "another user sees none of it" "$(use "$B")" "False []"
check "an admin sees every library" "$(use "$R" | cut -c1-14)" "True [('docs',"
setq() { curl -s -u "$1" -o /dev/null -w '%{http_code}' -X POST -d '{"bucket":"docs","max_bytes":'"$2"',"max_objects":0}' "$U/~ui/usage"; }
check "the owner sets no quota" "$(setq "$A" 1000)" 403
check "an admin does, which ?quota then says" "$(setq "$R" 123456789) $(curl -s --aws-sigv4 "aws:amz:us-east-1:s3" -u "$R" "$U/docs?quota" | grep -o '<MaxBytes>[0-9]*' | cut -d'>' -f2)" "204 123456789"
check "and the usage shows" "$(curl -s -u "$A" "$U/~ui/usage" | python3 -c 'import json,sys; print(json.load(sys.stdin)["libraries"][0]["max_bytes"])')" 123456789
check "0 takes it away" "$(setq "$R" 0) $(curl -s --aws-sigv4 "aws:amz:us-east-1:s3" -u "$R" -o /dev/null -w '%{http_code}' "$U/docs?quota")" "204 404"

# A library shared with another user, as statements of its policy.
acc() { curl -s -u "$1" -o /dev/null -w '%{http_code}' -X POST -d "{\"bucket\":\"docs\",\"user\":\"$2\",\"access\":\"$3\"}" "$U/~ui/access"; }
s3 -o /dev/null -X PUT "$U/docs?policy" -d '{"Version":"2012-10-17","Statement":[{"Sid":"mine","Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::docs/secret/*"}]}'
printf 'hid' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/docs/secret/x.txt"
check "the other user does not see the library" "$(names "$B" "")" ""
check "until it is shared with them to read" "$(acc "$A" AKIADAVBEN0000000000 read)$(acc "$A" ben read) $(names "$B" "")" "404204  docs"
check "which its owner sees" "$(curl -s -u "$A" "$U/~ui/access?bucket=docs")" '{"bucket":"docs","owner":"ann","grants":[{"user":"ben","access":"read"}]}'
check "and they do not" "$(code -u "$B" "$U/~ui/access?bucket=docs")" 403
check "they read it" "$(curl -s -u "$B" "$U/~dav/docs/a/one.txt")" one
check "and do not write" "$(printf 'b' | code -u "$B" -T - "$U/~dav/docs/b.txt")" 403
check "nor share it on" "$(acc "$B" ben write)" 403
check "the policy's own statements still hold" "$(code -u "$B" "$U/~dav/docs/secret/x.txt")" 403
check "write access lets them write" "$(acc "$A" ben write) $(printf 'b' | code -u "$B" -T - "$U/~dav/docs/b.txt") $(code -u "$B" -X DELETE "$U/~dav/docs/b.txt")" "204 201 204"
check "a user that is not one is 404" "$(acc "$A" nobody read)" 404
check "nor is the owner shared its own" "$(acc "$A" ann read)" 400
check "none takes it away" "$(acc "$A" ben none) $(code -u "$B" "$U/~dav/docs/a/one.txt") $(names "$B" "")" "204 403 "
check "and leaves the rest of the policy as it was" "$(s3 "$U/docs?policy" | python3 -c 'import json,sys; print([x["Sid"] for x in json.load(sys.stdin)["Statement"]])')" "['mine']"
s3 -o /dev/null -X DELETE "$U/docs?policy"; s3 -o /dev/null -X DELETE "$U/docs/secret/x.txt"
# A folder is listed as S3 lists it under its prefix, so a policy's s3:prefix condition reads the folder's.
s3 -o /dev/null -X PUT "$U/homes"
printf h | s3 -o /dev/null -X PUT -T - "$U/homes/ben/h.txt"
printf o | s3 -o /dev/null -X PUT -T - "$U/homes/ann/o.txt"
s3 -o /dev/null -X PUT "$U/homes?policy" -d '{"Version":"2012-10-17","Statement":[{"Sid":"home","Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/ben"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::homes","Condition":{"StringLike":{"s3:prefix":"ben/*"}}}]}'
check "S3 lets ben list his home by the policy's s3:prefix" "$(code --aws-sigv4 "aws:amz:us-east-1:s3" -u "$B" "$U/homes?list-type=2&prefix=ben/")" 200
check "and so does DAV" "$(curl -s -u "$B" "$U/~dav/homes/ben/?list" | python3 -c 'import json,sys; print([f[0] for f in json.load(sys.stdin)["f"]])')" "['h.txt']"
check "and its PROPFIND" "$(names "$B" homes/ben/)" "ben h.txt"
check "but not another's home" "$(code -u "$B" "$U/~dav/homes/ann/?list")" 403
check "nor the bucket's top" "$(code -u "$B" -X PROPFIND -H 'Depth: 1' "$U/~dav/homes/")" 403


# A library deleted with its contents loses each file only as a policy lets that file be deleted.
check "MKCOL makes a library to delete" "$(code -u "$A" -X MKCOL "$U/~dav/purged/")" 201
printf 'kept' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/purged/secret/x.txt"
printf 'gone' | curl -s -u "$A" -T - -o /dev/null "$U/~dav/purged/open.txt"
s3 -o /dev/null -X PUT "$U/purged?policy" -d '{"Version":"2012-10-17","Statement":[{"Sid":"keep","Effect":"Deny","Principal":"*","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":"arn:aws:s3:::purged/secret/*"}]}'
check "deleted with its contents, it keeps a file the policy denies deleting, and itself" \
      "$(code -u "$A" -X DELETE "$U/~dav/purged/?contents") $(curl -s -u "$A" "$U/~dav/purged/secret/x.txt")" "409 kept"
s3 -o /dev/null -X DELETE "$U/purged?policy"
check "and goes once the policy is taken away" \
      "$(code -u "$A" -X DELETE "$U/~dav/purged/?contents") $(s3 -o /dev/null -w '%{http_code}' -I "$U/purged")" "204 404"

# When and where photos were taken, from their EXIF: a JPEG's APP1, and a HEIF's Exif item past the first 64 KiB.
python3 - "$T" <<'XEOF'
import struct, sys
T = sys.argv[1]
def ifd(entries, base):
    n = len(entries); data = base + 2 + 12 * n + 4; body = b''; out = struct.pack('>H', n)
    for tag, typ, cnt, val in sorted(entries):
        if len(val) <= 4: out += struct.pack('>HHI', tag, typ, cnt) + val.ljust(4, b'\0')
        else: out += struct.pack('>HHII', tag, typ, cnt, data + len(body)); body += val
    return out + b'\0\0\0\0' + body
asc = lambda s: (2, len(s) + 1, s.encode() + b'\0')
def rat3(d):
    deg = int(d); m = int((d - deg) * 60); sec = round(((d - deg) * 60 - m) * 60 * 100)
    return (5, 3, struct.pack('>IIIIII', deg, 1, m, 1, sec, 100))
def tiff(dt, zone=None, gps=None):
    ex_e = [(0x9003,) + asc(dt)] + ([(0x9011,) + asc(zone)] if zone else [])
    size0 = 2 + 12 * (2 if gps else 1) + 4
    ex_at = 8 + size0; ex = ifd(ex_e, ex_at); gps_at = ex_at + len(ex)
    gp = ifd([(1,) + asc(gps[0]), (2,) + rat3(gps[1]), (3,) + asc(gps[2]), (4,) + rat3(gps[3])], gps_at) if gps else b''
    i0 = ifd([(0x8769, 4, 1, struct.pack('>I', ex_at))] + ([(0x8825, 4, 1, struct.pack('>I', gps_at))] if gps else []), 8)
    return b'MM\0*' + struct.pack('>I', 8) + i0 + ex + gp
t = tiff('2021:07:14 18:03:22', '+02:00', ('N', 52.52, 'W', 13.405))
open(T + '/photo.jpg', 'wb').write(b'\xff\xd8\xff\xe1' + struct.pack('>H', 2 + 6 + len(t)) + b'Exif\0\0' + t + b'\xff\xd9')
t = tiff('2021:07:14 -1:03:22')
open(T + '/neg.jpg', 'wb').write(b'\xff\xd8\xff\xe1' + struct.pack('>H', 2 + 6 + len(t)) + b'Exif\0\0' + t + b'\xff\xd9')
open(T + '/plain.jpg', 'wb').write(b'\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9')
box = lambda k, b: struct.pack('>I', 8 + len(b)) + k + b
full = lambda k, b, v=0: box(k, bytes([v, 0, 0, 0]) + b)
item = struct.pack('>I', 6) + b'Exif\0\0' + tiff('2019:01:02 03:04:05')
ftyp = box(b'ftyp', b'heic' + b'\0\0\0\0' + b'mif1heic')
hdlr = full(b'hdlr', b'\0' * 4 + b'pict' + b'\0' * 12 + b'\0')
iinf = full(b'iinf', struct.pack('>H', 1) + full(b'infe', struct.pack('>HH', 1, 0) + b'Exif' + b'\0', 2))
iloc_len = len(full(b'iloc', bytes([0x44, 0]) + struct.pack('>HHHHII', 1, 1, 0, 1, 0, 0)))
free = box(b'free', b'\0' * 70000)
head = len(ftyp) + len(full(b'meta', hdlr + iinf + b'\0' * iloc_len)) + len(free) + 8
iloc = full(b'iloc', bytes([0x44, 0]) + struct.pack('>HHHHII', 1, 1, 0, 1, head, len(item)))
open(T + '/far.heic', 'wb').write(ftyp + full(b'meta', hdlr + iinf + iloc) + free + box(b'mdat', item))
XEOF
for f in photo.jpg plain.jpg neg.jpg far.heic; do curl -s -u "$A" -T "$T/$f" -o /dev/null "$U/~dav/docs/pics/$f"; done
curl -s -u "$A" -T "$T/photo.jpg" -o /dev/null "$U/~dav/docs/pics/deeper/inner.jpg"
taken() { curl -s -u "$1" "$U/~ui/taken?bucket=docs&prefix=pics/" | python3 -c 'import json,sys; print(sorted((p["key"], p.get("taken"), round(p.get("lat", 0), 3), round(p.get("lon", 0), 3)) for p in json.load(sys.stdin)["photos"]))'; }
check "a folder's photos say when and where they were taken" "$(taken "$A")" \
      "[('pics/far.heic', '2019-01-02T03:04:05', 0, 0), ('pics/photo.jpg', '2021-07-14T18:03:22+02:00', 52.52, -13.405)]"
check "and again from what was read" "$(taken "$A")" \
      "[('pics/far.heic', '2019-01-02T03:04:05', 0, 0), ('pics/photo.jpg', '2021-07-14T18:03:22+02:00', 52.52, -13.405)]"
check "not to a user who may not list them" "$(code -u "$B" "$U/~ui/taken?bucket=docs&prefix=pics/")" 403
check "a folder is named with its slash" "$(code -u "$A" "$U/~ui/taken?bucket=docs&prefix=pics")" 400
# A HEIF whose second box says it is 2**64 - 16 bytes long, which carried the walk of its boxes back to the start forever.
python3 -c "import struct,sys; sys.stdout.buffer.write(struct.pack('>I', 16) + b'ftypheic' + b'\0' * 4 + struct.pack('>I', 1) + b'free' + struct.pack('>Q', 2**64 - 16) + b'\0' * 8)" > "$T/loop.heic"
curl -s -u "$A" -T "$T/loop.heic" -o /dev/null "$U/~dav/docs/pics/loop.heic"
check "a HEIF whose box size wraps is read to its end, and the folder's photos still answer" \
      "$(curl -s -m 10 -u "$A" -o /dev/null -w '%{http_code}' "$U/~ui/taken?bucket=docs&prefix=pics/")" 200
check "and so does the runtime after it" "$(curl -s -m 10 -u "$A" -X PROPFIND -H "Depth: 0" -o /dev/null -w '%{http_code}' "$U/~dav/docs/")" 207
for f in pics/photo.jpg pics/plain.jpg pics/neg.jpg pics/far.heic pics/deeper/inner.jpg pics/loop.heic; do curl -s -u "$A" -o /dev/null -X DELETE "$U/~dav/docs/$f"; done

# Signing out everywhere ends each session the user had, on both shards within a second, and no one else's.
curl -s -c "$T/j1" -o /dev/null -u "$A" -X POST "$U/~ui/session"; curl -s -c "$T/j2" -o /dev/null -u "$A" -X POST "$U/~ui/session?remember"
curl -s -c "$T/j3" -o /dev/null -u "$B" -X POST "$U/~ui/session"
check "two sessions of a user let in" "$(code -b "$T/j1" "$U/~ui/session")$(code -b "$T/j2" "$U/~ui/session")" 200200
check "ending them all takes the interface's header" "$(code -b "$T/j1" -X POST "$U/~ui/session?everywhere")" 403
check "with it, they end" "$(curl -s -b "$T/j1" -H 'X-Socketley-UI: 1' -X POST -D - -o /dev/null -w '%{http_code}' "$U/~ui/session?everywhere" | grep -c 'skl_ui=;')" 1
sleep 1.2
check "both, on either shard" "$(for _ in 1 2 3; do code -b "$T/j1" "$U/~ui/session"; code -b "$T/j2" "$U/~ui/session"; done)" 401401401401401401
check "the other user's session goes on" "$(code -b "$T/j3" "$U/~ui/session")" 200
check "and the user signs in anew" "$(curl -s -c "$T/j4" -o /dev/null -w '%{http_code}' -u "$A" -X POST "$U/~ui/session") $(for _ in 1 2 3; do code -b "$T/j4" "$U/~ui/session"; done)" "200 200200200"
check "the end outlasts a restart" "$("$BIN" stop dav >/dev/null 2>&1; "$BIN" start dav >/dev/null 2>&1; up; code -b "$T/j2" "$U/~ui/session") $(code -b "$T/j4" "$U/~ui/session")" "401 200"

# Guessing at sign-ins: an address past ten failures, on each shard, is refused a while, the right secret too.
jar="$T/guessjar"; curl -s -c "$jar" -o /dev/null -u "$A" -X POST "$U/~ui/session"
for _ in $(seq 1 60); do curl -s -m 30 --interface 127.0.0.3 -o /dev/null -u "${A%%:*}:wrong" -X PROPFIND "$U/~dav/"; done
check "an address that keeps guessing is refused even the right secret" "$(code --interface 127.0.0.3 -u "$A" -X PROPFIND "$U/~dav/")$(code --interface 127.0.0.3 -u "$A" -X PROPFIND "$U/~dav/")" 429429
check "and told for how long" "$(curl -s --interface 127.0.0.3 -o /dev/null -D - -u "$A" -X PROPFIND "$U/~dav/" | tr -d '\r' | awk -F': ' 'tolower($1)=="retry-after" { print ($2 > 0 && $2 <= 900) }')" 1
check "its session goes on" "$(code --interface 127.0.0.3 -b "$jar" -X PROPFIND "$U/~dav/")" 207
check "and another address signs in" "$(code -u "$A" -X PROPFIND "$U/~dav/")" 207

# A client of the drive: rclone copies a tree in and out.
if [ -n "$RCLONE" ] && [ -x "$RCLONE" ]; then
    mkdir -p "$T/tree/x/y" "$T/back"
    for i in 1 2 3; do head -c $((i * 70000)) /dev/urandom > "$T/tree/x/f$i"; done
    printf 'deep' > "$T/tree/x/y/deep.txt"
    # The pacer is shortened for speed alone, by an rclone that has the flag; 1.60 has not.
    PACER=()
    help_text=$("$RCLONE" help flags webdav 2>/dev/null) && grep -q -- --webdav-pacer-min-sleep <<<"$help_text" && PACER=(--webdav-pacer-min-sleep 0.01ms)
    rc() { "$RCLONE" --config /dev/null --webdav-url "$U/~dav/" --webdav-vendor other "${PACER[@]}" --webdav-user "${A%%:*}" \
                     --webdav-pass "$("$RCLONE" obscure "${A#*:}")" "$@" 2>&1; }
    out=$(rc copy "$T/tree" :webdav:docs/tree); check "rclone copies a tree in" "$out" ""
    out=$(rc copy :webdav:docs/tree "$T/back"); check "and out" "$out" ""
    check "byte for byte" "$(diff -r "$T/tree" "$T/back" && echo same)" same
    check "rclone lists it" "$(rc lsf -R :webdav:docs/tree | sort | tr '\n' ' ')" "x/ x/f1 x/f2 x/f3 x/y/ x/y/deep.txt "
    out=$(rc purge :webdav:docs/tree); check "and removes it" "$out" ""
    check "leaving nothing" "$(s3 "$U/docs?list-type=2&prefix=tree/" | grep -c '<Key>')" 0
else
    echo "  SKIP: rclone is not on PATH, so its part is not run"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
