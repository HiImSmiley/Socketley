#!/usr/bin/env bash
# Integration test: SMB over QUIC with Samba's own QUIC client (smbclient 4.23+, `client smb transports = quic`), a
# second QUIC stack beside test_storage_drive_smb_quic.sh's aioquic bridge -- ngtcp2 and GnuTLS where the drive has
# ngtcp2 and OpenSSL -- against a runtime with no TCP port for SMB at all.
#
# The client needs quic.ko (github.com/lxin/quic), or Samba's user-space stand-in for it: QUIC_KO_WRAPPER_SO names a
# libquic-ko-wrapper.so built from Samba's tree (`waf build --targets=quic_ko_wrapper`). The stand-in hands a
# NewSessionTicket that comes after the handshake to the next read of the stream, which a 4-byte read of the SMB header
# fails with EINVAL; quic.ko keeps the ticket (QUIC_SOCKOPT_SESSION_TICKET). So the stand-in is used patched to keep
# it too: in qwrap_recvmsg, once the handshake is done and nothing of it is still coming in, a waiting message at the
# application level is dropped before the read chooses between handshake and stream. Unpatched, every case fails with
# NT_STATUS_INVALID_PARAMETER at the protocol negotiation. The same patch has the stand-in send its ACKs before a read
# returns EAGAIN: it sent them only once in-order data was there, so after one datagram lost to a full receive buffer
# (a download's burst on loopback) nothing behind the gap was acknowledged, the server could only probe, and reads of
# more than ~200 KB ended in NT_STATUS_IO_TIMEOUT. quic.ko acknowledges as packets come.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an endpoint another QUIC stack cannot finish a handshake with, or that it cannot read SMB from (ALPN, the one
#     stream's framing, the version chosen -- this client offers v1 and is moved to v2)
#   * 24 MiB each way that stalls past the first flow-control window or comes back different, or a put S3 does not see
#   * a session that has to be sealed (`client smb encrypt = required`) not working over QUIC
#   * a certificate the client cannot verify against its CA taken anyway (a client with another CA must fail)
#   * a runtime not asked for SMB over QUIC answering it
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive over QUIC, Samba's own client ==="
SMBCLIENT="${SMBCLIENT:-$(command -v smbclient)}"
[ -n "$SMBCLIENT" ] && [ -x "$SMBCLIENT" ] || { echo "  SKIP: smbclient is not installed (set SMBCLIENT)"; exit 0; }
ver=$("$SMBCLIENT" --version 2>/dev/null | awk '{print $2}')
major=${ver%%.*}; rest=${ver#*.}; minor=${rest%%.*}
if [ -z "$major" ] || [ "$major" -lt 4 ] || { [ "$major" -eq 4 ] && [ "${minor:-0}" -lt 23 ]; }; then
    echo "  SKIP: smbclient $ver has no QUIC; 4.23 or later is needed (set SMBCLIENT)"; exit 0
fi
QUIC_ENV=()
if lsmod 2>/dev/null | grep -qw '^quic'; then
    :
elif [ -n "${QUIC_KO_WRAPPER_SO:-}" ] && [ -f "$QUIC_KO_WRAPPER_SO" ]; then
    QUIC_ENV=(QUIC_KO_WRAPPER=1 "LD_PRELOAD=$QUIC_KO_WRAPPER_SO")
else
    echo "  SKIP: neither quic.ko is loaded nor QUIC_KO_WRAPPER_SO names Samba's stand-in for it"; exit 0
fi
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is not installed"; exit 0; }
daemon_isolate smbquicnative
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1112)); P2=$((SL_PORT_BASE + 1113)); PS2=$((SL_PORT_BASE + 1114))
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/other.key" -out "$T/other.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
TLS=(--tls --cert "$T/cert.pem" --key "$T/key.pem")
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
# SMB over QUIC alone: no TCP port for SMB, so whatever smbclient gets went over UDP.
"$BIN" create storage natq -p "$P1" --dir "$T/d" --credentials "$T/creds" "${TLS[@]}" --smb quic -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
"$BIN" create storage plainq -p "$P2" --dir "$T/p" --credentials "$T/creds" "${TLS[@]}" --smb "127.0.0.1:$PS2" -s \
    >/dev/null 2>&1
for p in "$P1" "$P2"; do
    for _ in $(seq 1 100); do
        [ "$(curl -s -m 5 --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "https://localhost:$p/")" != 000 ] && break
        sleep 0.1
    done
done
U="https://localhost:$P1"
s3t() { curl -s -m 120 --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" "$@"; }
s3t -o /dev/null -X PUT "$U/fotos"
s3t -o /dev/null -X PUT --data-binary 'over quic' "$U/fotos/a.txt"

# conf NAME PORT CA [LINES...]: an smb.conf for a client that speaks SMB over QUIC to PORT only, trusting CA.
conf() {
    local f="$T/$1.conf"; shift
    { echo "[global]"; echo "client smb transports = quic:$1"; echo "tls verify peer = ca_only"
      echo "tls cafile = $2"; echo "client min protocol = SMB3_11"; shift 2; printf '%s\n' "$@"; } > "$f"
    echo "$f"
}
qsmb() {
    local c=$1; shift
    (cd "$T" && env "${QUIC_ENV[@]}" timeout 120 "$SMBCLIENT" -s "$c" //localhost/fotos -U "${KA}%${SA}" -c "$1" 2>&1)
}
C=$(conf plain "$P1" "$T/cert.pem")
check "Samba's QUIC client lists the share" "$(qsmb "$C" ls | grep -c ' a.txt ')" 1
check "and reads a file put over S3" "$(qsmb "$C" 'get a.txt got.txt' >/dev/null; cat "$T/got.txt" 2>/dev/null)" "over quic"

head -c $((24 << 20)) /dev/urandom > "$T/big.bin"
qsmb "$C" 'put big.bin big.bin' > "$T/put.out"
check "24 MiB put over QUIC is byte for byte over S3" "$(s3t "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
rm -f "$T/back.bin"
qsmb "$C" "get big.bin back.bin" > "$T/get.out"; cp "$T/get.out" "${GET_OUT:-/dev/null}"
check "and comes back over QUIC byte for byte" "$(sha "$T/back.bin" 2>/dev/null)" "$(sha "$T/big.bin")"

E=$(conf sealed "$P1" "$T/cert.pem" "client smb encrypt = required")
check "a sealed session works over QUIC" "$(qsmb "$E" ls | grep -c ' big.bin ')" 1

O=$(conf otherca "$P1" "$T/other.pem")
check "a client that trusts another CA does not connect" "$(qsmb "$O" ls | grep -c ' a.txt ')" 0
N=$(conf noquic "$P2" "$T/cert.pem")
check "a runtime not asked for SMB over QUIC does not answer it" "$(qsmb "$N" ls | grep -c ' a.txt ')" 0
drive_done
