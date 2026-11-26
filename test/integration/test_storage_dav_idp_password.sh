#!/usr/bin/env bash
# Integration test: a drive password of the --idp runtime over WebDAV's Basic sign-in -- what an idp-only user's
# WebDAV client and Nextcloud app sign in with, as SMB, NFS, SFTP and FTP take it already. The storage cannot check it
# itself (the idp keeps its hash): the request waits for the idp's answer and is served then, and an answer stands
# a few minutes. Nextcloud's Login Flow v2 takes it in its form and hands it to the app, which then signs in with it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a drive password refused over Basic (the idp never asked), or a wrong one taken
#   * a PUT signed in by one whose body was lost while the request waited
#   * the Login Flow's form refusing a drive password, or the app's credentials not working afterwards
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage WebDAV with the --idp runtime's drive passwords ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is not installed"; exit 0; }
daemon_isolate davidp
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1991)); P1=$((SL_PORT_BASE + 1992))
U="http://127.0.0.1:$P1"
AK=AKIADAVIDPALICE00000; AS=davidpalicesecretdavidpalicesecretdavi0
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >"$T/idp.out" 2>&1 \
    || { echo "  FAIL [create idp]: $(cat "$T/idp.out")"; exit 1; }
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth -s >"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
s3 "$AK:$AS" -o /dev/null -X PUT "$U/fotos"
code() { curl -s -m 60 -o /dev/null -w '%{http_code}' "$@"; }

check "the idp made alice a drive password" "$([ ${#PW} -ge 24 ] && echo yes)" yes
check "PROPFIND of /~dav/ signed in with it" "$(code -u "alice:$PW" -X PROPFIND -H 'Depth: 1' "$U/~dav/")" 207
check "a wrong one is refused" "$(code -u "alice:$PW-x" -X PROPFIND -H 'Depth: 1' "$U/~dav/")" 401
head -c 2000000 /dev/urandom > "$T/big"
check "a PUT signed in with it, its body kept while it waited" \
    "$(code -u "alice:$PW" -T "$T/big" "$U/~dav/fotos/big.bin")" 201
s3 "$AK:$AS" -o "$T/big.s3" "$U/fotos/big.bin"
check "is the object S3 reads, every byte" "$(sha "$T/big.s3")" "$(sha "$T/big")"
check "the next request is taken from the answer before" "$(code -u "alice:$PW" "$U/~dav/fotos/big.bin")" 200
check "another device's password, revoked, is refused" \
    "$(P2=$("$BIN" idp-user auth drive-password alice add phone 2>&1); "$BIN" idp-user auth drive-password alice revoke phone >/dev/null 2>&1; code -u "alice:$P2" -X PROPFIND -H 'Depth: 0' "$U/~dav/")" 401

# Nextcloud's Login Flow v2 with the drive password, and the app signing in with what it was handed.
js() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1" 2>/dev/null; }
start=$(curl -s -m 60 -X POST "$U/index.php/login/v2")
token=$(js 'd["poll"]["token"]' <<<"$start"); login=$(js 'd["login"]' <<<"$start"); endpoint=$(js 'd["poll"]["endpoint"]' <<<"$start")
check "the flow's form takes the drive password" \
    "$(code -X POST --data-urlencode "user=alice" --data-urlencode "password=$PW" "$login")" 200
got=$(curl -s -m 60 -X POST --data "token=$token" "$endpoint")
app_user=$(js 'd["loginName"]' <<<"$got"); app_pw=$(js 'd["appPassword"]' <<<"$got")
check "and hands it to the app" "$app_user $([ "$app_pw" = "$PW" ] && echo same)" "alice same"
check "which reads alice's files under remote.php with it" \
    "$(code -u "$app_user:$app_pw" -X PROPFIND -H 'Depth: 1' "$U/remote.php/dav/files/alice/fotos/")" 207
login2=$(curl -s -m 60 -X POST "$U/index.php/login/v2" | js 'd["login"]')
check "the form of another flow refuses a wrong one" \
    "$(code -X POST --data-urlencode "user=alice" --data-urlencode "password=nonsense-nonsense" "$login2")" 403

drive_done
