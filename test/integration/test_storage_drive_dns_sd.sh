#!/usr/bin/env bash
# Integration test: unicast DNS-SD (RFC 6763) of the drives -- a storage runtime with --domain example.com writes
# the browse domains, the service types and each service's PTR, SRV and TXT into the zone a dns runtime of the same
# daemon serves: _smb._tcp, _adisk._tcp for a Time Machine share, _device-info._tcp, _nfs._tcp, _ftp._tcp and
# _webdav._tcp; dig reads them as avahi-browse -d and Finder ask; the storage stopped, they are gone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no browse domain (b./lb._dns-sd._udp), so a client never looks in the zone
#   * a service type missing from _services._dns-sd._udp, or its instance without an SRV of the right port
#   * a Time Machine share not in _adisk's TXT (macOS offers no backup disk)
#   * records outliving the runtime (a client sent to a port nobody listens on)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, unicast DNS-SD in a dns runtime's zone ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed"; exit 0; }
daemon_isolate drvdnssd
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PD=$((SL_PORT_BASE + 1976)); PN=$((SL_PORT_BASE + 1977)); PF=$((SL_PORT_BASE + 1978))
"$BIN" create dns ns -p "$PD" --zone example.com --publish 192.0.2.10 --proxy none -s >"$T/dns.out" 2>&1 ||
    { echo "  FAIL [create dns]: $(cat "$T/dns.out")"; exit 1; }
cat > "$T/shares" <<'SHARES'
[fotos]
bucket = fotos

[backup]
bucket       = tmbackup
time_machine = 2T
SHARES
drive_start drvdnssd --domain example.com --shares "$T/shares" --nfs "127.0.0.1:$PN" --ftp "127.0.0.1:$PF"
q() { dig +short +time=2 +tries=1 -p "$PD" @127.0.0.1 "$@" 2>/dev/null; }
for _ in $(seq 1 50); do [ -n "$(q _smb._tcp.example.com PTR)" ] && break; sleep 0.2; done

check "the browse domain (b._dns-sd._udp)" "$(q b._dns-sd._udp.example.com PTR)" "example.com."
check "the default browse domain (lb._dns-sd._udp)" "$(q lb._dns-sd._udp.example.com PTR)" "example.com."
check "the service types" "$(q _services._dns-sd._udp.example.com PTR | sort | tr '\n' ' ')" \
    "_adisk._tcp.example.com. _device-info._tcp.example.com. _ftp._tcp.example.com. _nfs._tcp.example.com. _smb._tcp.example.com. _webdav._tcp.example.com. "
check "_smb._tcp names its instance" "$(q _smb._tcp.example.com PTR)" "example._smb._tcp.example.com."
check "and its SRV the SMB port" "$(q example._smb._tcp.example.com SRV)" "0 0 $PS example.com."
check "_nfs._tcp: the NFS port" "$(q example._nfs._tcp.example.com SRV)" "0 0 $PN example.com."
check "and its path" "$(q example._nfs._tcp.example.com TXT)" '"path=/"'
check "_ftp._tcp: the FTP port" "$(q example._ftp._tcp.example.com SRV)" "0 0 $PF example.com."
check "_webdav._tcp: the S3/WebDAV port, path /~dav/" "$(q example._webdav._tcp.example.com SRV) $(q example._webdav._tcp.example.com TXT)" \
    "0 0 $P1 example.com. \"path=/~dav/\""
check "_adisk._tcp: the Time Machine share in its TXT" "$(q example._adisk._tcp.example.com TXT)" \
    '"sys=waMa=0,adVF=0x100" "dk0=adVN=backup,adVF=0x82"'
check "_device-info._tcp: the model" "$(q example._device-info._tcp.example.com TXT)" '"model=Xserve"'

"$BIN" stop drvdnssd >/dev/null 2>&1
for _ in $(seq 1 50); do [ -z "$(q _smb._tcp.example.com PTR)" ] && break; sleep 0.2; done
check "the storage stopped: its services are gone" "$(q _smb._tcp.example.com PTR)$(q example._nfs._tcp.example.com SRV)" ""
check "and the browse domain with them" "$(q b._dns-sd._udp.example.com PTR)" ""
"$BIN" start drvdnssd >/dev/null 2>&1
for _ in $(seq 1 50); do [ -n "$(q _smb._tcp.example.com PTR)" ] && break; sleep 0.2; done
check "started again: they are back" "$(q example._smb._tcp.example.com SRV)" "0 0 $PS example.com."
drive_done
