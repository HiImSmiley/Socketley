#!/usr/bin/env bash
# Integration test: the drives' audit names a person one way whatever the protocol. Over FTP a session was named by
# the user's id in the credentials file, over SMB by the access key typed at sign-in, so `audit --user` found half of
# what a person did.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * two names for one person: `audit --user ben` giving the FTP lines and not the SMB ones
#   * the key a session signed in with lost: an SMB line without its principal, `audit --user <key>` finding nothing
#   * another user's lines among them
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, one name for a person in the audit ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate auditnames
trap 'daemon_stop' EXIT
daemon_start "$BIN"
PF=$((SL_PORT_BASE + 1934)); PLO=$((SL_PORT_BASE + 1935)); PHI=$((SL_PORT_BASE + 1938))
printf 'ftp_ports = %s-%s\n\n[fotos]\nbucket = fotos\nfrom = 127.0.0.0/8\nwrite = *\n' "$PLO" "$PHI" > "$SOCKETLEY_TMPD/shares"
drive_start auditnames --shares "$SOCKETLEY_TMPD/shares" --ftp "127.0.0.1:$PF"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
echo one > "$T/one"
smb "$BEN" fotos SMB3_11 "put $T/one over-smb.txt" >/dev/null
curl -s -m 30 -u "$BEN" -T "$T/one" "ftp://127.0.0.1:$PF/fotos/over-ftp.txt" >/dev/null
smb "$CID" fotos SMB3_11 "put $T/one cids.txt" >/dev/null
for _ in $(seq 1 50); do [ "$("$BIN" auditnames audit --json | grep -c 'over-ftp.txt')" -ge 1 ] && break; sleep 0.2; done
all=$("$BIN" auditnames audit 200 --user ben --json)
check "audit --user ben has what ben did over SMB" "$(echo "$all" | grep '"protocol":"smb"' | grep -c 'over-smb.txt' | sed 's/^[1-9][0-9]*$/some/')" some
check "and over FTP" "$(echo "$all" | grep '"protocol":"ftp"' | grep -c 'over-ftp.txt' | sed 's/^[1-9][0-9]*$/some/')" some
check "every line of it names ben, none cid" "$(echo "$all" | grep -vc '"user":"ben"') $(echo "$all" | grep -c 'cids.txt')" "0 0"
check "an SMB line keeps the key the session signed in with" "$(echo "$all" | grep 'over-smb.txt' | grep -c "\"principal\":\"$KB\"" | sed 's/^[1-9][0-9]*$/some/')" some
check "which audit --user finds it by as well" "$("$BIN" auditnames audit 200 --user "$KB" --json | grep -c 'over-smb.txt' | sed 's/^[1-9][0-9]*$/some/')" some
check "cid's lines name cid" "$("$BIN" auditnames audit 200 --user cid --json | grep -c 'cids.txt' | sed 's/^[1-9][0-9]*$/some/')" some
drive_done
