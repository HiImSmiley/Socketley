#!/usr/bin/env bash
# Integration test: what the file layer knows of who asks, and what it tells of a change, the same for every protocol
# (share_P76 8.2.1 fs_session, fs_notify). Who: a file made over SMB and one made over FTP are each in the drive's
# audit with the user that signed in, the protocol and the address it came from. Notify: a folder's change value (the
# ETag a Nextcloud client syncs by) moves with a change anywhere below it, whichever protocol made it -- S3, SMB, FTP --
# and stays where nothing changed, in the folder and in a sibling.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a protocol that hands the file layer a request without its user, its own name or its client's address: the
#     audit line of an FTP upload naming no one, or naming SMB
#   * a change made by one protocol that does not move the folder's change value, so a sync client of another
#     protocol never looks again
#   * a change deep below a folder that does not reach the folders above it
#   * a change value that moves with no change (a client syncing without end), or a sibling folder's moving
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, who asks and what a change tells, across protocols ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate whonotify
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); PF=$((SL_PORT_BASE + 1961))
PLO=$((SL_PORT_BASE + 1963)); PHI=$((SL_PORT_BASE + 1966))
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
cat > "$T/shares" <<SHARES
ftp_ports = $PLO-$PHI

[fotos]
bucket = fotos
write  = ann
SHARES
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
U="https://localhost:$P1"
"$BIN" create storage whonotify -p "$P1" --dir "$T/d" --credentials "$T/creds" --tls --cert "$T/cert.pem" \
    --key "$T/key.pem" --smb "127.0.0.1:$PS" --ftp "127.0.0.1:$PF" --shares "$T/shares" --shards 2 -s >"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created: $(cat "$T/create.out")"; exit 1; }
DRIVE_CA="$T/cert.pem"
for _ in $(seq 1 100); do [ "$(curl -s --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for p in "$PS" "$PF"; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
ftp_put() { curl -s -m 60 --cacert "$T/cert.pem" --ssl-reqd -u "$KA:$SA" -T "$1" "ftp://localhost:$PF/fotos/$2" --ftp-create-dirs -o /dev/null; }
echo 'a file' > "$T/f.txt"

# ── who ──
smb "$ANN" fotos SMB3_11 "put $T/f.txt by-smb.txt" >/dev/null
ftp_put "$T/f.txt" by-ftp.txt
line() { "$BIN" whonotify audit 500 --json 2>/dev/null | grep "\"key\":\"$1\"" | grep '"action":"create"' | head -1; }
for _ in $(seq 1 50); do [ -n "$(line by-ftp.txt)" ] && [ -n "$(line by-smb.txt)" ] && break; sleep 0.1; done
field() { sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" <<<"$(line "$1")"; }
check "a file made over SMB is audited with its user" "$(field by-smb.txt user)" "$KA"
check "its protocol" "$(field by-smb.txt protocol)" smb
check "and the address it came from" "$(field by-smb.txt address | grep -c '^127\.0\.0\.1')" 1
# Over FTP the user is named by its id in the credentials file (ann), over SMB by the access key it signed in with:
# one person under two names in one audit, reported 2026-11-27 (BUILT.md); here only that FTP names someone.
check "a file made over FTP is audited with a user" "$([ -n "$(field by-ftp.txt user)" ] && echo named)" named
check "its protocol" "$(field by-ftp.txt protocol)" ftp
check "and the address it came from" "$(field by-ftp.txt address | grep -c '^127\.0\.0\.1')" 1

# ── what a change tells ──
F="$U/remote.php/dav/files/ann"
props='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>'
etag() { curl -s -m 60 --cacert "$T/cert.pem" -u "$ANN" -X PROPFIND -H 'Depth: 0' --data "$props" "$F/fotos/$1" | grep -o '<[dD]:getetag>[^<]*' | head -1; }
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/album/deep/one.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'x' "$U/fotos/other/one.txt"
moved() {   # moved FOLDER BEFORE: whether the folder's change value is another now, waited for up to 2 s
    local _; for _ in $(seq 1 20); do [ "$(etag "$1")" != "$2" ] && { echo moved; return; }; sleep 0.1; done; echo same
}
a=$(etag album/); o=$(etag other/)
check "a folder has a change value" "$([ -n "$a" ] && [ -n "$o" ] && echo yes)" yes
sleep 1
check "which stays where nothing changed" "$(etag album/) $(etag other/)" "$a $o"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'y' "$U/fotos/album/deep/two.txt"
check "an S3 PUT deep below the folder moves it" "$(moved album/ "$a")" moved
check "and not its sibling's" "$(etag other/)" "$o"
a=$(etag album/)
smb "$ANN" fotos SMB3_11 "put $T/f.txt album\\deep\\three.txt" >/dev/null
check "a file made over SMB moves it" "$(moved album/ "$a")" moved
a=$(etag album/)
ftp_put "$T/f.txt" album/deep/four.txt
check "a file made over FTP moves it" "$(moved album/ "$a")" moved
a=$(etag album/)
smb "$ANN" fotos SMB3_11 'del album\deep\three.txt' >/dev/null
check "and a removal over SMB" "$(moved album/ "$a")" moved
check "the sibling's never moved" "$(etag other/)" "$o"
drive_done
