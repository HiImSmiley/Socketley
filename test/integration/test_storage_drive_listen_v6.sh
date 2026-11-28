#!/usr/bin/env bash
# Integration test: a storage's NFS, SFTP and FTP ports listen on IPv4 and IPv6 as its SMB port does
# (conn_server::listen_tcp, each family a listener of its own, IPv6's V6ONLY; test_storage_drive_smb_listen.sh for
# SMB and --bind), and each answers over ::1: an NFS NULL call, SSH's banner, and an FTP listing whose data connection
# EPSV opens over IPv6.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a drive's port bound on IPv4 alone (no [::] listener), or on one family in a form the other cannot reach
#   * an FTP passive port opened on IPv4 for a control connection that came over IPv6 (the listing never comes)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, NFS, SFTP and FTP over IPv4 and IPv6 ==="
[ -e /proc/net/if_inet6 ] || { echo "  SKIP: no IPv6"; exit 0; }
daemon_isolate drvv6
trap 'daemon_stop' EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1961)); PF=$((SL_PORT_BASE + 1962)); PT=$((SL_PORT_BASE + 1963))
printf '[fotos]\nbucket = fotos\nfrom = 127.0.0.0/8, ::1\nsquash = %s\n' "AKIADRIVEANN00000000" > "$SOCKETLEY_TMPD/shares"
drive_start drvv6 --nfs "$PN" --sftp "$PF" --ftp "$PT" --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
listening() { ss -ltnH "sport = :$1" 2>/dev/null | awk '{ print $4 }' | sed 's/:[0-9]*$//' | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//'; }
for p in $PN $PF $PT; do for _ in $(seq 1 100); do [ "$(listening "$p")" = "0.0.0.0 [::]" ] && break; sleep 0.1; done; done
check "NFS listens on IPv4 and IPv6" "$(listening "$PN")" "0.0.0.0 [::]"
check "SFTP listens on IPv4 and IPv6" "$(listening "$PF")" "0.0.0.0 [::]"
check "FTP listens on IPv4 and IPv6" "$(listening "$PT")" "0.0.0.0 [::]"
# An ONC RPC NULL call for NFS 4 over ::1 (RFC 5531: record mark, xid, CALL, rpcvers 2, prog 100003, vers 4, proc 0,
# AUTH_NONE twice), and the reply's accept_stat.
nfs_null=$(python3 - "$PN" <<'PY'
import socket, struct, sys
s = socket.create_connection(("::1", int(sys.argv[1])), timeout=5)
body = struct.pack(">IIIIIIIIII", 0x1234, 0, 2, 100003, 4, 0, 0, 0, 0, 0)
s.sendall(struct.pack(">I", 0x80000000 | len(body)) + body)
r = s.recv(64)
xid, mtype, stat = struct.unpack(">III", r[4:16])
accept = struct.unpack(">I", r[-4:])[0]
print("answered" if xid == 0x1234 and mtype == 1 and stat == 0 and accept == 0 else "odd reply")
PY
)
check "NFS answers a NULL call over ::1" "$nfs_null" answered
check "SFTP's SSH banner comes over ::1" "$(python3 -c "
import socket; s = socket.create_connection(('::1', $PF), timeout=5); print(s.recv(64).split(b'\r')[0].decode())")" "SSH-2.0-socketley"
check "an FTP listing over ::1, its data connection over IPv6 too" \
    "$(curl -s -m 10 -g -u "$KA:$SA" --list-only "ftp://[::1]:$PT/" | tr -d '\r' | tr '\n' ' ')" "fotos "
drive_done
