# dnstap for a test: Frame Streams (the format dnstap.info carries) read from a file, or taken from a socket as a
# collector does, each Dnstap message decoded far enough to check it.
#
#   lib_dnstap.py read <file>            the file's frames, a line each (see line())
#   lib_dnstap.py collect <socket> <log> listen on the unix socket, take one writer at a time through the bidirectional
#                                        handshake (READY, ACCEPT, START ... STOP, FINISH), a line per frame into <log>
#
# A line: "<type> <family> <protocol> <address>:<port> <qname> <has query> <has response> <identity>", type 5 a
# CLIENT_QUERY and 6 a CLIENT_RESPONSE, as dnstap.proto numbers them. The first line of `read` is the content type.
import os, socket, struct, sys

def varint(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7F) << s; s += 7
        if c < 0x80:
            return v, i

def fields(b):
    i, out = 0, {}
    while i < len(b):
        tag, i = varint(b, i)
        f, wt = tag >> 3, tag & 7
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 2:
            n, i = varint(b, i); v = b[i:i + n]; i += n
        elif wt == 5:
            v = struct.unpack("<I", b[i:i + 4])[0]; i += 4
        elif wt == 1:
            v = struct.unpack("<Q", b[i:i + 8])[0]; i += 8
        else:
            raise ValueError("wire type %d" % wt)
        out.setdefault(f, v)
    return out

def qname(msg):
    if len(msg) < 13:
        return "-"
    i, labels = 12, []
    while msg[i]:
        labels.append(msg[i + 1:i + 1 + msg[i]].decode(errors="replace").lower()); i += 1 + msg[i]
    return ".".join(labels) + "."

def line(frame):
    d = fields(frame)
    m = fields(d.get(14, b""))
    fam = m.get(2, 0)
    a = m.get(4, b"")
    addr = socket.inet_ntop(socket.AF_INET if fam == 1 else socket.AF_INET6, a) if a else "-"
    q = m.get(10, b"")
    r = m.get(14, b"")
    return "%d %d %d %s:%d %s %d %d %s" % (m.get(1, 0), fam, m.get(3, 0), addr, m.get(6, 0),
                                          qname(q if q else r), 1 if q else 0, 1 if r else 0,
                                          d.get(1, b"").decode(errors="replace"))

def frames(read):
    # Each frame: a 32-bit length, or 0 and then a control frame's length and body.
    while True:
        h = read(4)
        if len(h) < 4:
            return
        n = struct.unpack(">I", h)[0]
        if n == 0:
            cl = struct.unpack(">I", read(4))[0]
            body = read(cl)
            yield ("control", struct.unpack(">I", body[:4])[0], body[4:])
        else:
            yield ("data", 0, read(n))

def control(t, ctype=None):
    body = struct.pack(">I", t)
    if ctype:
        body += struct.pack(">II", 1, len(ctype)) + ctype
    return struct.pack(">II", 0, len(body)) + body

if sys.argv[1] == "read":
    f = open(sys.argv[2], "rb")
    def rd(n):
        return f.read(n)
    for kind, t, b in frames(rd):
        if kind == "control":
            if t == 2:   # START
                print("content-type", b[8:].decode(errors="replace"))
            elif t == 3:
                print("stop")
        else:
            print(line(b))
else:
    path, log = sys.argv[2], sys.argv[3]
    try:
        os.unlink(path)
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(4)
    open(log + ".ready", "w").close()
    while True:
        c, _ = s.accept()
        buf = b""
        def rd(n):
            global buf
            while len(buf) < n:
                d = c.recv(65536)
                if not d:
                    raise EOFError
                buf += d
            out, buf = buf[:n], buf[n:]
            return out
        try:
            for kind, t, b in frames(rd):
                if kind == "control":
                    if t == 4:   # READY: accept the content type it offers
                        c.sendall(control(1, b"protobuf:dnstap.Dnstap"))
                    elif t == 3:   # STOP
                        c.sendall(control(5))
                        break
                else:
                    with open(log, "a") as f:
                        f.write(line(b) + "\n")
        except EOFError:
            pass
        c.close()
