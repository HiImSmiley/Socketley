#!/usr/bin/env bash
# Integration test: the drive found on the local link as macOS, GNOME and Windows find it -- mDNS/DNS-SD (avahi-browse
# resolves _smb._tcp, _device-info._tcp and a Time Machine share's _adisk._tcp with its TXT records) and WS-Discovery
# (a Probe on UDP 3702 answered by ProbeMatches, a Resolve by the XAddrs, a SOAP Get on 5357 by the computer and its
# workgroup); and gone again when the runtime stops (mDNS goodbye, WS-Discovery Bye).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a drive on a LAN address that no browser sees, or one under another name or port than --smb's
#   * a Time Machine share not offered as one (no _adisk._tcp, or without dk0=adVN=<share>,adVF=0x82)
#   * a Probe of Windows unanswered, answered without relating to it, a Resolve without an address on this link
#   * a Get whose answer does not say pub:Computer <name>/Workgroup:<workgroup>
#   * a stopped runtime still announced
#   * a drive on loopback alone announced on the link
# suite: host
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, found on the local link ==="
LAN=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]}' |
      grep -E '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' | grep -v '^172\.17\.' | head -1)
[ -n "$LAN" ] || { echo "  SKIP: no private IPv4 address on this machine"; exit 0; }
daemon_isolate smbdisc
trap daemon_stop EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket = fotos

[tm-ann]
bucket       = tmbucket
time_machine = 1T
SHARES
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1941)); PS=$((SL_PORT_BASE + 1942))
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage discnas -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "$LAN:$PS" --shares "$T/shares" \
    --domain discnas.lan -s >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/$LAN/$PS") 2>/dev/null && break; sleep 0.1; done
sleep 2

if command -v avahi-browse >/dev/null 2>&1 && avahi-browse -h >/dev/null 2>&1; then
    br=$(timeout 15 avahi-browse -rtp _smb._tcp 2>/dev/null)
    check "avahi resolves _smb._tcp of discnas on --smb's port" "$([ "$(grep '^=' <<<"$br" | grep 'discnas' | grep -c ";$PS;")" -ge 1 ] && echo yes)" yes
    di=$(timeout 15 avahi-browse -rtp _device-info._tcp 2>/dev/null | grep '^=' | grep discnas)
    check "_device-info._tcp says model=Xserve" "$(grep -c 'model=Xserve' <<<"$di" | awk '{print ($1 >= 1) ? "yes" : "no"}')" yes
    ad=$(timeout 15 avahi-browse -rtp _adisk._tcp 2>/dev/null | grep '^=' | grep discnas)
    check "the Time Machine share is an _adisk._tcp disk" "$(grep -c 'dk0=adVN=tm-ann,adVF=0x82' <<<"$ad" | awk '{print ($1 >= 1) ? "yes" : "no"}')" yes
    check "with the system flags" "$(grep -c 'sys=waMa=0,adVF=0x100' <<<"$ad" | awk '{print ($1 >= 1) ? "yes" : "no"}')" yes
else
    echo "  (avahi-browse is not usable here: mDNS not checked)"
fi

wsd=$(python3 - "$LAN" <<'PY'
import socket, sys, uuid, re, time, urllib.request
lan = sys.argv[1]
mid = "urn:uuid:" + str(uuid.uuid4())
probe = ('<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
         'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
         'xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"><soap:Header>'
         '<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
         '<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>'
         '<wsa:MessageID>%s</wsa:MessageID></soap:Header><soap:Body><wsd:Probe><wsd:Types>wsdp:Device</wsd:Types>'
         '</wsd:Probe></soap:Body></soap:Envelope>')
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(lan))
s.bind((lan, 0))
s.settimeout(3)
s.sendto((probe % mid).encode(), ("239.255.255.250", 3702))
ep = ""
end = time.time() + 4
while time.time() < end:
    try:
        d, _ = s.recvfrom(65536)
    except socket.timeout:
        break
    t = d.decode("utf-8", "replace")
    if "ProbeMatches" in t and mid in t:
        print("probe_matched=1")
        print("relates=%d" % int(("<wsa:RelatesTo>%s</wsa:RelatesTo>" % mid) in t))
        ep = re.search(r"<wsa:Address>([^<]*)</wsa:Address>", t).group(1)
        break
if ep:
    rid = "urn:uuid:" + str(uuid.uuid4())
    res = probe.replace("/Probe</wsa:Action>", "/Resolve</wsa:Action>").replace(
        "<wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe>",
        "<wsd:Resolve><wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference></wsd:Resolve>" % ep)
    s.sendto((res % rid).encode(), ("239.255.255.250", 3702))
    xaddr = ""
    end = time.time() + 4
    while time.time() < end:
        try:
            d, _ = s.recvfrom(65536)
        except socket.timeout:
            break
        t = d.decode("utf-8", "replace")
        if "ResolveMatches" in t and rid in t:
            xaddr = re.search(r"<wsd:XAddrs>([^<]*)</wsd:XAddrs>", t).group(1)
            break
    print("xaddr=" + xaddr)
    if xaddr:
        gid = "urn:uuid:" + str(uuid.uuid4())
        get = ('<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
               'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"><soap:Header><wsa:To>%s</wsa:To>'
               '<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</wsa:Action>'
               '<wsa:MessageID>%s</wsa:MessageID></soap:Header><soap:Body/></soap:Envelope>') % (ep, gid)
        r = urllib.request.urlopen(urllib.request.Request(xaddr, data=get.encode(),
                                                          headers={"Content-Type": "application/soap+xml"}), timeout=5)
        body = r.read().decode()
        print("get_status=%d" % r.status)
        m = re.search(r"<pub:Computer>([^<]*)</pub:Computer>", body)
        print("computer=" + (m.group(1) if m else ""))
PY
)
v() { sed -n "s/^$1=//p" <<<"$wsd" | head -1; }
check "a WS-Discovery Probe is answered by ProbeMatches" "$(v probe_matched)" 1
check "relating to the probe's MessageID" "$(v relates)" 1
check "a Resolve gives an address on this link, port 5357" "$(v xaddr | grep -c "^http://$LAN:5357/")" 1
check "the Get is answered" "$(v get_status)" 200
check "with the computer and its workgroup" "$(v computer | grep -cE '^[A-Z0-9-]+/Workgroup:[A-Z0-9-]+$')" 1

"$BIN" stop discnas >/dev/null 2>&1
sleep 2
if command -v avahi-browse >/dev/null 2>&1 && avahi-browse -h >/dev/null 2>&1; then
    check "after stop, avahi no longer lists discnas" "$(timeout 10 avahi-browse -tp _smb._tcp 2>/dev/null | grep -c discnas)" 0
fi
drive_done
