# Multicast DNS for a test, on one interface's address (IPv4):
#
#   lib_mdns.py peer <addr> <name> <ip>     a device on the link: answers A for <name> (a .local name) with <ip>, by
#                                           unicast to a one-shot querier (its source port is not 5353, RFC 6762 6.7)
#                                           and by multicast otherwise; writes <name>.ready next to nothing, prints
#                                           "ready" once joined
#   lib_mdns.py ask <addr> <name> <type>    a question to 224.0.0.251:5353 from a port of its own, TTL 255; every
#                                           record of every answer within two seconds, a line each:
#                                           "<owner> <type> <ttl> <data>" (A as an address, SRV as "prio weight port
#                                           target", PTR as a name, TXT as its strings joined by ',')
#   lib_mdns.py ttl64 <addr> <name>         the same question from port 5353 with TTL 64, which a responder must ignore
import socket, struct, sys, time

GROUP, PORT = "224.0.0.251", 5353
TYPES = {"A": 1, "PTR": 12, "TXT": 16, "SRV": 33, "ANY": 255}

def wire(name):
    return b"".join(bytes([len(l)]) + l.encode() for l in name.rstrip(".").split(".")) + b"\0"

def read_name(m, i):
    labels, jumped, end = [], False, i
    while True:
        l = m[i]
        if l == 0:
            i += 1
            break
        if l >= 0xC0:
            p = ((l & 0x3F) << 8) | m[i + 1]
            if not jumped:
                end = i + 2
            jumped, i = True, p
            continue
        labels.append(m[i + 1:i + 1 + l].decode(errors="replace")); i += 1 + l
    return ".".join(labels).lower() + ".", (end if jumped else i)

def records(m):
    qd, an, ns, ar = struct.unpack(">HHHH", m[4:12])
    i = 12
    for _ in range(qd):
        _, i = read_name(m, i); i += 4
    out = []
    for _ in range(an + ns + ar):
        owner, i = read_name(m, i)
        t, c, ttl, ln = struct.unpack(">HHIH", m[i:i + 10]); i += 10
        rd = m[i:i + ln]
        if t == 1:
            data = socket.inet_ntoa(rd)
        elif t == 12:
            data = read_name(m, i)[0]
        elif t == 33:
            p, w, port = struct.unpack(">HHH", rd[:6]); data = "%d %d %d %s" % (p, w, port, read_name(m, i + 6)[0])
        elif t == 16:
            parts, j = [], 0
            while j < len(rd):
                parts.append(rd[j + 1:j + 1 + rd[j]].decode(errors="replace")); j += 1 + rd[j]
            data = ",".join(parts)
        else:
            data = rd.hex()
        out.append("%s %s %d %s" % (owner, {v: k for k, v in TYPES.items()}.get(t, str(t)), ttl, data))
        i += ln
    return out

def joined(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("0.0.0.0", PORT))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton(addr))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    return s

cmd, addr = sys.argv[1], sys.argv[2]
if cmd == "peer":
    name, ip = sys.argv[3].lower().rstrip("."), sys.argv[4]
    s = joined(addr)
    print("ready", flush=True)
    while True:
        m, (src, sport) = s.recvfrom(9000)
        if len(m) < 12 or m[2] & 0x80:
            continue
        qn, i = read_name(m, 12)
        qt = struct.unpack(">H", m[i:i + 2])[0]
        if qn.rstrip(".") != name or qt not in (1, 255):
            continue
        legacy = sport != PORT
        rr = wire(name) + struct.pack(">HHIH", 1, 1 if legacy else 0x8001, 10 if legacy else 120, 4) + socket.inet_aton(ip)
        if legacy:
            a = m[:2] + struct.pack(">HHHHH", 0x8400, 1, 1, 0, 0) + m[12:i + 4] + rr
            s.sendto(a, (src, sport))
        else:
            a = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) + rr
            s.sendto(a, (GROUP, PORT))
else:
    name = sys.argv[3]
    qt = TYPES[sys.argv[4]] if cmd == "ask" else 1
    if cmd == "ask":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.bind((addr, 0))
    else:
        s = joined(addr)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 64)
    q = struct.pack(">HHHHHH", 0x1234, 0, 1, 0, 0, 0) + wire(name) + struct.pack(">HH", qt, 1)
    s.sendto(q, (GROUP, PORT))
    if cmd != "ask":
        sys.exit(0)
    s.settimeout(0.3)
    end, seen = time.time() + 2, set()
    while time.time() < end:
        try:
            m, _ = s.recvfrom(9000)
        except socket.timeout:
            continue
        if len(m) >= 12 and m[2] & 0x80:
            for r in records(m):
                if r not in seen:
                    seen.add(r); print(r)
