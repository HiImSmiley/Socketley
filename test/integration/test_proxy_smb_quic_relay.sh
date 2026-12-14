#!/usr/bin/env bash
# Integration test: SMB over QUIC through the entrance (share_P76 5.3 point 6, 6.1.12). A storage runtime without --tls
# but with --domain and `--smb quic` is reached on the entrance's QUIC port: the entrance terminates QUIC with its own
# certificate, and the one stream of a connection whose ALPN is smb and whose server name is the storage's goes to the
# storage's relay node, behind a line naming the client. smbclient runs over a TCP-to-QUIC bridge (lib_smb_quic.py).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the table: no smb line for the storage, or one for a runtime that was not
#     asked for it -- the listing never comes
#   * the relay: bytes lost or reordered either way -- 24 MiB that come back
#     different, or never
#   * the routing: a server name no storage has relayed anywhere
#   * the node: a connection that does not begin with the preamble served
#   * --smb quic without --tls taken with no --domain to be relayed by
#   * a relay leg freed under the completion that saw the storage end first, which the shard then read (and died)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: SMB over QUIC through the entrance ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
command -v openssl >/dev/null 2>&1 || { echo "  SKIP: openssl is not installed"; exit 0; }
python3 -c 'import aioquic, sys; sys.exit(int(aioquic.__version__.split(".")[0]) < 1)' 2>/dev/null \
    || { echo "  SKIP: the python aioquic library 1.0 or later is not installed (pip install aioquic)"; exit 0; }
daemon_isolate smbrelay
BRIDGES=""
cleanup() { for b in $BRIDGES; do kill "$b" 2>/dev/null; done; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PE=$((SL_PORT_BASE + 1109)); P1=$((SL_PORT_BASE + 1110)); PB=$((SL_PORT_BASE + 1111)); PB2=$((SL_PORT_BASE + 1112))
P2=$((SL_PORT_BASE + 1113))
LIB="$HERE/lib_smb_quic.py"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=files.example.com" \
    -addext "subjectAltName=DNS:files.example.com,DNS:other.example.com,DNS:localhost" >/dev/null 2>&1
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"

out=$("$BIN" create storage nodomain -p "$P2" --dir "$T/n" --credentials "$T/creds" --smb quic --test 2>&1)
check "--smb quic with neither --tls nor --domain is refused, saying why" "$(echo "$out" | grep -c 'or a --domain')" 1

"$BIN" create proxy door -p "$PE" --tls --cert "$T/cert.pem" --key "$T/key.pem" -s >/dev/null 2>&1 \
    || { echo "  FAIL [entrance]: not created"; exit 1; }
"$BIN" create storage files -p "$P1" --dir "$T/d" --credentials "$T/creds" --domain files.example.com --smb quic -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
# The storage answers its --domain alone, so a request to it names it.
curl() { command curl --resolve "files.example.com:$P1:127.0.0.1" "$@"; }
U="http://files.example.com:$P1"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'through the entrance' "$U/fotos/a.txt"

bridge() {   # PORT SNI
    QUIC_SNI=$2 python3 "$LIB" bridge "$1" "$PE" "$T/cert.pem" > "$T/bridge.$1" 2>&1 &
    BRIDGES="$BRIDGES $!"
    for _ in $(seq 1 100); do grep -q ready "$T/bridge.$1" && break; sleep 0.1; done
}
qsmb() { smbclient //files.example.com/fotos -I 127.0.0.1 -p "$1" -U "${KA}%${SA}" -m SMB3_11 -c "$2" "${@:3}" 2>&1; }
bridge "$PB" files.example.com
# The entrance reads its table within a second of a change.
for _ in $(seq 1 50); do [ "$(qsmb "$PB" ls | grep -c ' a.txt ')" = 1 ] && break; sleep 0.2; done
check "smbclient lists the storage's share over QUIC through the entrance" "$(qsmb "$PB" ls | grep -c ' a.txt ')" 1
head -c $((24 << 20)) /dev/urandom > "$T/big.bin"
qsmb "$PB" "put $T/big.bin big.bin" >/dev/null
check "24 MiB written through the relay is the file S3 reads" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" \
    "$(sha "$T/big.bin")"
qsmb "$PB" "get big.bin $T/back.bin" >/dev/null
check "and read back through it byte for byte" "$(sha "$T/back.bin" 2>/dev/null)" "$(sha "$T/big.bin")"

bridge "$PB2" other.example.com
check "a server name no storage has is relayed nowhere" "$(qsmb "$PB2" ls | grep -c ' a.txt ')" 0

# Beside the daemon's socket, in the directory named after it (unix_listener.h companion_path).
NODE="$SOCKETLEY_SOCKET.rt/files.smb.sock"
check "the storage listens on its relay node" "$([ -S "$NODE" ] && echo yes)" yes
check "the storage's relay node is a socket only its user reaches" "$(stat -c '%a %F' "$(dirname "$NODE")" 2>/dev/null | cut -c1-3)" 700
got=$(python3 - "$NODE" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
# A well-formed SMB2 NEGOTIATE (2.0.2), which a node that skipped the preamble would answer.
import struct
hdr = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"\0" * 16)
body = struct.pack("<HHHHI16sQH", 36, 1, 1, 0, 0, b"\x11" * 16, 0, 0x0202)
msg = hdr + body
s.sendall(struct.pack(">I", len(msg)) + msg)
s.settimeout(5)
try:
    got = s.recv(100)
    print("closed" if got == b"" else ("answered" if got[4:8] == b"\xfeSMB" else "other"))
except Exception as e:
    print(type(e).__name__)
PY
)
check "a connection to the node without the preamble is closed unanswered" "$got" closed

# The storage ends first under an idle session (everything it sent acknowledged): the relay's leg is let go once,
# after the completion that saw the end, and the entrance's shard serves on (a freed leg read there ended it).
( sleep 6; echo exit ) | qsmb "$PB" "" >/dev/null 2>&1 &
idle=$!
sleep 2
"$BIN" stop files >/dev/null 2>&1
sleep 1
"$BIN" start files >/dev/null 2>&1
wait "$idle" 2>/dev/null
for _ in $(seq 1 50); do [ "$(qsmb "$PB" ls | grep -c ' a.txt ')" = 1 ] && break; sleep 0.2; done
check "the storage stopped under an idle session: the entrance's worker never restarted, and relays the next one" \
    "$(qsmb "$PB" ls | grep -c ' a.txt ') $("$BIN" ls 2>/dev/null | grep -E '^[0-9a-f]+ +door ' | grep -c 'restart')" "1 0"
drive_done
