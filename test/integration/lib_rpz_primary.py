# A Response Policy Zone's primary for a test: lib_rpz_primary.py <zone file> <addr> <port> <key name> <secret>.
#
# It serves AXFR of the zone over TCP only to a request signed with TSIG (HMAC-SHA256) by the key given (the secret's
# bytes as the HMAC key, as a --keys file holds it), signing its answer; any other request is refused (NOTAUTH, as
# BIND answers a transfer it does not allow). The zone file is read again for each transfer, so a test bumps its serial
# by writing it. Every transfer is appended to <zone file>.log: "ok <serial>" or "refused <why>".
import base64, socket, struct, sys, threading
import dns.message, dns.name, dns.rcode, dns.rdatatype, dns.rrset, dns.tsig, dns.tsigkeyring, dns.zone, dns.flags

path, addr, port, keyname, secret = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
kr = dns.tsigkeyring.from_text({keyname + ".": ("hmac-sha256", base64.b64encode(secret.encode()).decode())})

def note(s):
    with open(path + ".log", "a") as f:
        f.write(s + "\n")

def transfer(m):
    try:
        q = dns.message.from_wire(m, keyring=kr)
    except Exception as e:
        note("refused " + type(e).__name__)
        bad = dns.message.from_wire(m, keyring=False)
        r = dns.message.make_response(bad)
        r.set_rcode(dns.rcode.NOTAUTH)
        r.keyring = None
        r.tsig = None
        return r.to_wire()
    if not q.had_tsig:
        note("refused unsigned")
        r = dns.message.make_response(q)
        r.set_rcode(dns.rcode.REFUSED)
        return r.to_wire()
    z = dns.zone.from_file(path, origin=q.question[0].name, relativize=False)
    soa = z.get_rdataset(z.origin, dns.rdatatype.SOA)
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA
    r.answer.append(dns.rrset.from_rdata_list(z.origin, soa.ttl, soa))
    for name, node in z.nodes.items():
        for rds in node.rdatasets:
            if name == z.origin and rds.rdtype == dns.rdatatype.SOA:
                continue
            r.answer.append(dns.rrset.from_rdata_list(name, rds.ttl, rds))
    r.answer.append(dns.rrset.from_rdata_list(z.origin, soa.ttl, soa))
    note("ok %d" % soa[0].serial)
    return r.to_wire(max_size=65535)

def one(c):
    try:
        h = c.recv(2)
        n = struct.unpack(">H", h)[0]
        m = b""
        while len(m) < n:
            b = c.recv(n - len(m))
            if not b:
                return
            m += b
        w = transfer(m)
        c.sendall(struct.pack(">H", len(w)) + w)
    except Exception as e:
        note("error " + repr(e))
    finally:
        c.close()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port))
s.listen(8)
open(path + ".ready", "w").close()
while True:
    c, _ = s.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
