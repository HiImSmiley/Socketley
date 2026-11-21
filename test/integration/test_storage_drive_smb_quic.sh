#!/usr/bin/env bash
# Integration test: SMB over QUIC (MS-SMB2 2.1, share_P76 6.1.12). `--smb ...,quic` puts SMB on the runtime's QUIC
# endpoint -- its -p over UDP, with the certificate of --tls -- under ALPN "smb", beside its HTTP/3 under "h3". The
# client's one stream carries the frames TCP would, so a TCP-to-QUIC bridge (lib_smb_quic.py) runs smbclient over it
# unchanged: listing, 24 MiB each way byte for byte, sealed sessions, and a runtime with no TCP port at all.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the flag: quic without --tls taken, or a list naming a thing twice
#   * the ALPN choice: an endpoint that speaks only one of h3 and smb, or that
#     takes smb from a runtime that was not asked for it, or any name at all
#   * the stream's framing or its window: a listing that never comes, or a
#     transfer of more than the 1 MiB first window that stalls or comes back
#     different
#   * a second stream taken as the conversation, or one that ends it
#   * --smb quic alone not starting the drive's server
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive over QUIC ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is not installed"; exit 0; }
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || { echo "  SKIP: the python aioquic library 1.0 or later is not installed (pip install aioquic)"; exit 0; }
daemon_isolate smbquic
BR=""
cleanup() { [ -n "$BR" ] && kill "$BR" 2>/dev/null; for b in ${BRIDGES:-}; do kill "$b" 2>/dev/null; done; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1102)); PS=$((SL_PORT_BASE + 1103)); PB=$((SL_PORT_BASE + 1104))
P2=$((SL_PORT_BASE + 1105)); P3=$((SL_PORT_BASE + 1106)); PB3=$((SL_PORT_BASE + 1107)); PS2=$((SL_PORT_BASE + 1108))
LIB="$HERE/lib_smb_quic.py"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
TLS=(--tls --cert "$T/cert.pem" --key "$T/key.pem")
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"

out=$("$BIN" create storage noquic -p "$P2" --dir "$T/n" --credentials "$T/creds" --smb quic --test 2>&1)
check "--smb quic without --tls is refused, saying why" "$(echo "$out" | grep -c 'needs --tls')" 1
out=$("$BIN" create storage twice -p "$P2" --dir "$T/n" --credentials "$T/creds" --smb 445,quic,quic --test 2>&1)
check "and a list naming quic twice" "$(echo "$out" | grep -c -- '--smb requires')" 1

"$BIN" create storage drvq -p "$P1" --dir "$T/d" --credentials "$T/creds" "${TLS[@]}" --smb "127.0.0.1:$PS,quic" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
"$BIN" create storage plain -p "$P2" --dir "$T/p" --credentials "$T/creds" "${TLS[@]}" --smb "127.0.0.1:$PS2" -s \
    >/dev/null 2>&1
U="https://localhost:$P1"
for p in "$P1" "$P2"; do
    for _ in $(seq 1 100); do
        [ "$(curl -s -m 5 --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "https://localhost:$p/")" != 000 ] && break
        sleep 0.1
    done
done
s3t() { curl -s -m 120 --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" "$@"; }
s3t -o /dev/null -X PUT "$U/fotos"
s3t -o /dev/null -X PUT --data-binary 'over quic' "$U/fotos/a.txt"

check "the QUIC endpoint speaks SMB by ALPN smb" "$(python3 "$LIB" alpn "$P1" "$T/cert.pem" smb)" smb
check "and HTTP/3 beside it on the same port" "$(python3 "$LIB" alpn "$P1" "$T/cert.pem" h3)" h3
check "and nothing else" "$(python3 "$LIB" alpn "$P1" "$T/cert.pem" smb2)" refused
check "a runtime not asked for SMB over QUIC does not speak it" "$(python3 "$LIB" alpn "$P2" "$T/cert.pem" smb)" refused

# bridge PORT QUIC_PORT: the bridge on PORT, once it listens.
BRIDGES=""
bridge() {
    python3 "$LIB" bridge "$1" "$2" "$T/cert.pem" > "$T/bridge.$1" 2>&1 &
    BRIDGES="$BRIDGES $!"
    for _ in $(seq 1 100); do grep -q ready "$T/bridge.$1" && break; sleep 0.1; done
}
bridge "$PB" "$P1"
qsmb() { smbclient //localhost/fotos -p "$1" -U "${KA}%${SA}" -m SMB3_11 -c "$2" "${@:3}" 2>&1; }
check "smbclient lists the share over QUIC" "$(qsmb "$PB" ls | grep -c ' a.txt ')" 1
head -c $((24 << 20)) /dev/urandom > "$T/big.bin"
qsmb "$PB" "put $T/big.bin big.bin" >/dev/null
check "24 MiB written over QUIC, past every window, is the file S3 reads" "$(s3t "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" \
    "$(sha "$T/big.bin")"
qsmb "$PB" "get big.bin $T/back.bin" >/dev/null
check "and read back over QUIC byte for byte" "$(sha "$T/back.bin" 2>/dev/null)" "$(sha "$T/big.bin")"
rm -f "$T/back.bin"
qsmb "$PB" "get big.bin $T/back.bin" --option='client smb encrypt=required' >/dev/null
check "a sealed session over QUIC reads it the same" "$(sha "$T/back.bin" 2>/dev/null)" "$(sha "$T/big.bin")"
check "a second stream is stopped, the first going on" "$(python3 "$LIB" second "$P1" "$T/cert.pem")" "reset 1 first open"
check "and the drive still answers after it" "$(qsmb "$PB" ls | grep -c ' big.bin ')" 1

# --smb quic alone: no TCP port, the drive's server all the same.
"$BIN" create storage onlyq -p "$P3" --dir "$T/q" --credentials "$T/creds" "${TLS[@]}" --smb quic -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    [ "$(curl -s -m 5 --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "https://localhost:$P3/")" != 000 ] && break
    sleep 0.1
done
curl -s -m 30 --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -o /dev/null -X PUT "https://localhost:$P3/fotos"
curl -s -m 30 --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" -o /dev/null -X PUT \
    --data-binary 'only quic' "https://localhost:$P3/fotos/q.txt"
bridge "$PB3" "$P3"
check "--smb quic alone serves the drive over QUIC" "$(qsmb "$PB3" ls | grep -c ' q.txt ')" 1
drive_done
