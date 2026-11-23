# An authoritative server that writes down what reaches it, byte for byte: lib_wire_authority.py <addr> <zone> <log> <mode>.
#
# Answers every A question under <zone> with 198.18.9.1 (another type NODATA) over UDP on <addr>:53, the question as it
# was asked, and in its OPT a server cookie (RFC 7873: the client's eight bytes and sixteen of its own) when the
# question carried a client cookie. Each question is a line of <log>: "<qname as sent> cc=<client cookie hex> sc=<server cookie hex or ->".
# Mode "keep" gives the name back as asked; "lower" gives it back in lower case, as a server that does not keep a
# name's case would (RFC 5452's 0x20 then fails, and the resolver is to ask that server in the name's own case).
import os, socket, struct, sys

addr, zone, log_path, mode = sys.argv[1], sys.argv[2].lower().rstrip(".") + ".", sys.argv[3], sys.argv[4]
secret = os.urandom(16)


def name_at(m, at):
    labels = []
    while m[at]:
        labels.append(m[at + 1:at + 1 + m[at]])
        at += 1 + m[at]
    return labels, at + 1


udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((addr, 53))
open(log_path + ".ready", "w").close()
while True:
    m, peer = udp.recvfrom(4096)
    try:
        qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
        labels, at = name_at(m, 12)
        qtype, qclass = struct.unpack(">HH", m[at:at + 4])
        qend = at + 4
        text = ".".join(l.decode("latin-1") for l in labels) + "."
        cc, sc = "", "-"
        o = qend
        if ar and m[o] == 0 and struct.unpack(">H", m[o + 1:o + 3])[0] == 41:
            rdlen = struct.unpack(">H", m[o + 9:o + 11])[0]
            opts, p = m[o + 11:o + 11 + rdlen], 0
            while p + 4 <= len(opts):
                code, ln = struct.unpack(">HH", opts[p:p + 4])
                if code == 10:
                    cc = opts[p + 4:p + 12].hex()
                    sc = opts[p + 12:p + 4 + ln].hex() or "-"
                p += 4 + ln
        with open(log_path, "a") as f:
            f.write("%s cc=%s sc=%s\n" % (text, cc or "-", sc))
        asked = m[12:qend]
        if mode == "lower":
            asked = bytes(c | 0x20 if 65 <= c <= 90 else c for c in asked)
        inside = text.lower().endswith(zone)
        ok = inside and qtype == 1
        # Another type of a name here: NODATA; a name of no zone here: REFUSED.
        r = struct.pack(">HHHHHH", qid, (0x8400 if inside else 0x8000) | (0 if inside else 5), 1, 1 if ok else 0, 0,
                        1 if cc else 0) + asked
        if ok:
            r += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([198, 18, 9, 1])
        if cc:
            server = bytes.fromhex(cc) + secret
            opt = struct.pack(">HH", 10, len(server)) + server
            r += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, len(opt)) + opt
        udp.sendto(r, peer)
    except Exception as e:
        with open(log_path, "a") as f:
            f.write("error %r\n" % (e,))
