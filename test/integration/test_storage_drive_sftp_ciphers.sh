#!/usr/bin/env bash
# Integration test: every cipher a storage's --sftp offers, spoken by OpenSSH's own sftp. Files of the sizes around a
# packet's edges (empty, under and over one 64-byte ChaCha block, one SFTP read, megabytes) are put and fetched back
# under chacha20-poly1305, aes128-gcm, aes256-gcm and aes-ctr with both encrypt-then-MAC HMACs, and each comes back
# byte-equal.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a cipher whose packets OpenSSH cannot open (the session ends on a MAC error)
#   * a sealed packet whose padding, length or tag is off by a block for some payload sizes only
#   * an opened packet whose payload starts or ends a byte off (a put's file differs)
#   * a context carried from one packet into the next (the second file of a session differs)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, every cipher with OpenSSH's sftp ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's sftp is needed"; exit 0; }
daemon_isolate sftpciph
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 2493)); PF=$((SL_PORT_BASE + 2494)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
"$BIN" create storage sftpc -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR)

SIZES="0 1 50 63 64 65 100 1000 32700 32768 70000 3145728"
mkdir -p "$T/src"
for n in $SIZES; do head -c "$n" /dev/urandom > "$T/src/s$n"; done
i=0
for c in chacha20-poly1305@openssh.com:- aes128-gcm@openssh.com:- aes256-gcm@openssh.com:- \
         aes256-ctr:hmac-sha2-256-etm@openssh.com aes128-ctr:hmac-sha2-512-etm@openssh.com; do
    cipher=${c%%:*}; mac=${c#*:}; i=$((i + 1))
    mkdir -p "$T/back$i"
    printf 'mkdir /fotos/c%d\ncd /fotos/c%d\nlcd %s\nput *\nlcd %s\nget *\n' "$i" "$i" "$T/src" "$T/back$i" > "$T/batch$i"
    macs=(); [ "$mac" != - ] && macs=(-o "MACs=$mac")
    sftp -q -c "$cipher" "${macs[@]}" -P "$PF" -i "$T/key" "${SSHO[@]}" -b "$T/batch$i" ann@127.0.0.1 >"$T/out$i" 2>&1
    check "$cipher ${mac#-}: the session ran" "$?" 0
    same=0
    for n in $SIZES; do [ -f "$T/back$i/s$n" ] && [ "$(sha "$T/back$i/s$n")" = "$(sha "$T/src/s$n")" ] && same=$((same + 1)); done
    check "$cipher ${mac#-}: every file came back byte-equal" "$same" 12
done

drive_done
