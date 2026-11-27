#!/usr/bin/env bash
# Integration test: signing in to a drive over SFTP with an idp's device password. The storage asks its idp
# (`--idp`) whether a password is one of the account's drive passwords; the idp answers that question for another
# runtime (idp::channel_request_allowed's `ssh`), as it answers `verify` and `ntlm`.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the idp refusing the storage's `ssh` question as a command of another runtime: no device password signs in
#   * a password that is no device's taken, or a wrong one for the account
#   * a revoked device's password still signing in
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, signing in with an idp's device password ==="
command -v sftp >/dev/null 2>&1 || { echo "  SKIP: no sftp client (openssh-client)"; exit 0; }
daemon_isolate sftpidp
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1991)); P1=$((SL_PORT_BASE + 1992)); PF=$((SL_PORT_BASE + 1993)); U="http://127.0.0.1:$P1"
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 ||
    { echo "  FAIL [idp]: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
"$BIN" create storage drsftpidp -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --sftp "127.0.0.1:$PF" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for p in "$PI/jwks" "$P1/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
s3 "$AK:$AS" -o /dev/null -X PUT "$U/fotos"
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
check "a drive password is made" "$(echo "$PW" | grep -cE '^[a-z2-7]{4}(-[a-z2-7]{4}){5}$')" 1

printf '#!/bin/sh\ncat "%s/pw"\n' "$T" > "$T/askpass"; chmod +x "$T/askpass"
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile="$T/known" -o LogLevel=ERROR -o PubkeyAuthentication=no
   -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password)
# sign USER PASSWORD: "in" when sftp signed in and pwd answered.
sign() {
    printf '%s' "$2" > "$T/pw"
    echo pwd | SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
        timeout 30 sftp -q -P "$PF" "${O[@]}" "$1@127.0.0.1" 2>&1 |
        grep -q 'Remote working directory: /$' && echo in || echo refused
}
check "the device password signs alice in over SFTP" "$(sign alice "$PW")" in
check "a password that is no device's does not" "$(sign alice nodevicepasswordnodevice)" refused
check "nor the device password for another name" "$(sign bob "$PW")" refused
"$BIN" idp-user auth drive-password alice revoke laptop >/dev/null 2>&1
check "a revoked device's password no longer signs in" "$(sign alice "$PW")" refused
drive_done
