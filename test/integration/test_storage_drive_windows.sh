#!/usr/bin/env bash
# Integration test: the storage drive as Windows 11 24H2 uses it, driven over SSH in a Windows VM (OpenSSH server,
# PowerShell): net use with a user's secret, a copy there and back byte-equal, a rename, an earlier version read
# back from its @GMT path, robocopy /MT:16 /COPY:DAT of a folder without an error, and a file opened with
# FileShare.None refused to a second opener (a sharing violation). With SOCKETLEY_WINDOWS_COMPRESS a copy with
# robocopy /compress. SMB over QUIC from Windows (net use /TRANSPORT:QUIC) needs a certificate the VM trusts for a
# name and is done by hand (BUILT.md, share-h2's Windows steps).
#
# SOCKETLEY_WINDOWS_VM is the VM's ssh target (user@host); SOCKETLEY_WINDOWS_HOST the address the VM reaches this
# machine at. Without them the test is skipped.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a sign-in Windows refuses (NTLMv2, signing, the dialect it asks for)
#   * a copy whose bytes differ either way, or a rename Explorer cannot make
#   * Previous Versions' @GMT path not opening the file as it was
#   * robocopy's attributes, times or multi-threaded writes refused (an exit code of 8 or more)
#   * share modes not held against another opener
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive from Windows 11 ==="
VM="${SOCKETLEY_WINDOWS_VM:-}"; HOSTADDR="${SOCKETLEY_WINDOWS_HOST:-}"
[ -n "$VM" ] && [ -n "$HOSTADDR" ] || { echo "  SKIP: SOCKETLEY_WINDOWS_VM and SOCKETLEY_WINDOWS_HOST are not set"; exit 0; }
# PowerShell given its script base64 in UTF-16LE (-EncodedCommand), so no shell between quotes or unquotes it.
win() {
    local enc
    enc=$(printf '%s' "$1" | iconv -t UTF-16LE | base64 -w0)
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$VM" "powershell -NoProfile -NonInteractive -EncodedCommand $enc" 2>&1 | tr -d '\r'
}
[ "$(win 'Write-Output ok')" = ok ] || { echo "  SKIP: $VM does not answer over ssh with PowerShell"; exit 0; }
daemon_isolate smbwin
trap 'win "net use Z: /delete /y" >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1995)); PS=$((SL_PORT_BASE + 1996)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
# The VM's address is a private one, which the SMB port serves.
"$BIN" create storage smbwin -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "$HOSTADDR:$PS" -s >"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos?versioning" -d '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>'
head -c 3000000 /dev/urandom > "$T/up.bin"

check "net use with the user's secret (port $PS, Windows 11 24H2's /TCPPORT)" \
    "$(win "net use Z: \\\\$HOSTADDR\\fotos /TCPPORT:$PS /USER:$KA $SA /PERSISTENT:NO | Out-Null; Test-Path Z:\\")" True
scp -q -o BatchMode=yes "$T/up.bin" "$VM:up.bin"
win 'Copy-Item -Path up.bin -Destination Z:\up.bin' >/dev/null
s3 "$ANN" -o "$T/up.s3" "$U/fotos/up.bin"
check "a copy onto the drive is the object S3 reads, every byte" "$(sha "$T/up.s3")" "$(sha "$T/up.bin")"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/up.bin" "$U/fotos/from-s3.bin"
check "a copy off the drive is the object's bytes" \
    "$(win '(Get-FileHash -Algorithm SHA256 Z:\from-s3.bin).Hash.ToLower()')" "$(sha "$T/up.bin")"
check "a rename" "$(win 'Rename-Item Z:\up.bin moved.bin; Test-Path Z:\moved.bin')" True
check "and S3 sees it under its new name" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/moved.bin")" 200

# An earlier version through its @GMT path, as Previous Versions opens it: the token names the state at the start of
# its second, which falls between the two writes.
s3 "$ANN" -o /dev/null -X PUT --data-binary 'the first words' "$U/fotos/doc.txt"
between=$(( $(date +%s) + 1 ))
sleep 2
s3 "$ANN" -o /dev/null -X PUT --data-binary 'the second words' "$U/fotos/doc.txt"
gmt=$(date -u -d "@$between" +@GMT-%Y.%m.%d-%H.%M.%S)
check "the version before, read from its @GMT path" "$(win "Get-Content -Raw 'Z:\\$gmt\\doc.txt'")" "the first words"
check "the file itself as it is now" "$(win 'Get-Content -Raw Z:\doc.txt')" "the second words"

# robocopy /MT:16 /COPY:DAT of a folder of 200 files.
win 'New-Item -ItemType Directory -Force rc | Out-Null; 1..200 | ForEach-Object { Set-Content -Path rc\f$_.txt -Value ("x" * $_) }' >/dev/null
code=$(win 'robocopy rc Z:\rc /MT:16 /COPY:DAT /NP /NFL /NDL /NJH /NJS | Out-Null; Write-Output $LASTEXITCODE')
check "robocopy /MT:16 /COPY:DAT without an error (exit code below 8)" "$([ "${code:-99}" -lt 8 ] 2>/dev/null && echo ok || echo "$code")" ok
check "and every file is there" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=rc/" | grep -o '<Key>' | wc -l | tr -d ' ')" 200

# FileShare.None held against a second opener.
check "a file open with FileShare.None refuses a second opener" "$(win '$a = [IO.File]::Open("Z:\moved.bin", "Open", "ReadWrite", "None"); try { $b = [IO.File]::Open("Z:\moved.bin", "Open", "Read", "ReadWrite"); "opened" } catch { if ($_.Exception.HResult -eq -2147024864) { "sharing violation" } else { $_.Exception.HResult } } finally { $a.Close() }')" "sharing violation"

if [ -n "${SOCKETLEY_WINDOWS_COMPRESS:-}" ]; then
    win 'robocopy rc Z:\rcz /compress /NP /NFL /NDL /NJH /NJS | Out-Null' >/dev/null
    check "robocopy /compress copies the folder" "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=rcz/" | grep -o '<Key>' | wc -l | tr -d ' ')" 200
fi
drive_done
