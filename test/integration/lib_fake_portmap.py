# A router's port mapping service for a test, which gives a public port a thousand above the one asked for: lib_fake_portmap.py <listen address> <public address> <mode> <lifetime> <log>
# on UDP 5351, where <mode> is natpmp (PCP is answered "another version", as a router that speaks only NAT-PMP does),
# pcp, or refuse (every mapping refused); or upnp, upnp-permanent or upnp-conflict, a gateway found over SSDP and called
# with SOAP that answers nothing on 5351.  A mapping asked for is made in nftables -- table ip portmap, chain pre, which
# the test creates -- as a DNAT of the public port to the client's port, and taken away again when it is given back
# with lifetime 0; each request is written to <log> as one line.
import socket, struct, subprocess, sys
listen, public, mode, lifetime, log = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
if mode.startswith("upnp"):
    # A gateway that speaks UPnP alone: nothing on 5351, an answer to SSDP's search, a description and a service
    # called with SOAP on port 5000.  upnp-permanent takes only leases of 0, as some routers do; upnp-conflict says
    # the first public port asked for is another host's.
    import re, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    TYPE = "urn:schemas-upnp-org:service:WANIPConnection:1"
    DESC = ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>'
            'urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><deviceList><device><deviceList><device>'
            '<serviceList><service><serviceType>%s</serviceType><controlURL>/ctl/IPConn</controlURL></service>'
            '</serviceList></device></deviceList></device></deviceList></device></root>' % TYPE)
    refused_once = []
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def send(self, code, body):
            b = body.encode()
            self.send_response(code); self.send_header("Content-Type", "text/xml"); self.send_header("Content-Length", str(len(b)))
            self.send_header("Connection", "close"); self.end_headers(); self.wfile.write(b)
        def do_GET(self):
            note("upnp describe")
            self.send(200, DESC) if self.path == "/rootDesc.xml" else self.send(404, "")
        def fault(self, code):
            self.send(500, '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>'
                           '<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError '
                           'xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode></UPnPError></detail></s:Fault>'
                           '</s:Body></s:Envelope>' % code)
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            action = self.headers.get("SOAPAction", "").strip('"').split("#")[-1]
            arg = lambda n: (re.search("<%s>([^<]*)</%s>" % (n, n), body) or [None, ""])[1]
            ok = lambda inner: self.send(200, '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                                              '<s:Body><u:%sResponse xmlns:u="%s">%s</u:%sResponse></s:Body></s:Envelope>'
                                              % (action, TYPE, inner, action))
            if action == "GetExternalIPAddress":
                note("upnp address")
                ok("<NewExternalIPAddress>%s</NewExternalIPAddress>" % public)
            elif action == "AddPortMapping":
                ext, internal, lease = int(arg("NewExternalPort")), int(arg("NewInternalPort")), int(arg("NewLeaseDuration"))
                note("upnp map %d -> %d lease %d client %s proto %s" % (ext, internal, lease, arg("NewInternalClient"), arg("NewProtocol")))
                if mode == "upnp-permanent" and lease != 0:
                    return self.fault(725)
                if mode == "upnp-conflict" and not refused_once:
                    refused_once.append(ext)
                    return self.fault(718)
                remap(arg("NewInternalClient"), internal, ext, 1)
                ok("")
            elif action == "DeletePortMapping":
                note("upnp delete %s" % arg("NewExternalPort"))
                remap("", 0, 0, 0)
                ok("")
            else:
                self.fault(401)
    def note(line):
        with open(log, "a") as f:
            f.write(line + "\n")
    def nft(*words):
        subprocess.run(["nft", *words], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def remap(client, internal, external, life):
        nft("flush", "chain", "ip", "portmap", "pre")
        if life:
            nft("add", "rule", "ip", "portmap", "pre", "udp", "dport", str(external), "dnat", "to", "%s:%d" % (client, internal))
    def search():
        m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        m.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        m.bind(("", 1900))
        m.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("239.255.255.250") + socket.inet_aton(listen))
        while True:
            q, peer = m.recvfrom(2048)
            if q.startswith(b"M-SEARCH") and b"InternetGatewayDevice" in q:
                note("upnp search")
                out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                out.bind((listen, 0))
                out.sendto(("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:"
                            "InternetGatewayDevice:1\r\nUSN: uuid:fake::urn:schemas-upnp-org:device:InternetGatewayDevice:1"
                            "\r\nEXT:\r\nLOCATION: http://%s:5000/rootDesc.xml\r\n\r\n" % listen).encode(), peer)
                out.close()
    threading.Thread(target=search, daemon=True).start()
    HTTPServer((listen, 5000), H).serve_forever()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((listen, 5351))
epoch = 100
def note(line):
    with open(log, "a") as f:
        f.write(line + "\n")
def nft(*words):
    subprocess.run(["nft", *words], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def remap(client, internal, external, life):
    nft("flush", "chain", "ip", "portmap", "pre")
    if life:
        nft("add", "rule", "ip", "portmap", "pre", "udp", "dport", str(external), "dnat", "to", "%s:%d" % (client, internal))
while True:
    m, peer = s.recvfrom(2048)
    epoch += 1
    if len(m) >= 2 and m[0] == 2:
        if mode == "natpmp":
            note("pcp-refused")
            s.sendto(struct.pack(">BBHI", 0, 128, 1, epoch), peer)
            continue
        if len(m) < 60 or m[1] != 1:
            continue
        life = struct.unpack(">I", m[4:8])[0]
        nonce, proto = m[24:36], m[36]
        internal, wish = struct.unpack(">HH", m[40:44])
        external = wish if wish and wish != internal else internal + 1000
        note("pcp map %d -> %d lifetime %d" % (external, internal, life))
        result = 2 if mode == "refuse" else 0
        if result == 0:
            remap(peer[0], internal, external, life)
        given = min(life, lifetime) if life else 0
        addr = b"\0" * 10 + b"\xff\xff" + socket.inet_aton(public)
        s.sendto(struct.pack(">BBBBII", 2, 0x81, 0, result, given, epoch) + b"\0" * 12 + nonce + bytes([proto]) + b"\0" * 3 +
                 struct.pack(">HH", internal, external) + addr, peer)
    elif len(m) == 2 and m[0] == 0 and m[1] == 0:
        note("natpmp address")
        s.sendto(struct.pack(">BBHI", 0, 128, 0, epoch) + socket.inet_aton(public), peer)
    elif len(m) == 12 and m[0] == 0 and m[1] == 1:
        internal, wish, life = struct.unpack(">HHI", m[4:12])
        external = wish if wish and wish != internal else internal + 1000
        note("natpmp map %d -> %d lifetime %d" % (external, internal, life))
        result = 2 if mode == "refuse" else 0
        if result == 0:
            remap(peer[0], internal, external, life)
        given = min(life, lifetime) if life else 0
        s.sendto(struct.pack(">BBHIHHI", 0, 129, result, epoch, internal, external if life else 0, given), peer)
