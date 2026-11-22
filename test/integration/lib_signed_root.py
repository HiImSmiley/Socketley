# A root zone of the test's own, signed with keys it can roll (RFC 5011): lib_signed_root.py <dir> <addr>.
#
# It makes three ECDSA P-256 keys -- KSK1, KSK2 and a ZSK -- writes <dir>/anchor (KSK1's DS, the form
# SOCKETLEY_DNS_TRUST_ANCHOR reads) and <dir>/tags ("ksk1 <tag> ksk2 <tag> ksk1r <tag of KSK1 revoked>"), and answers
# on <addr>:53 over UDP and TCP for "." alone: its SOA, NS and DNSKEY with their signatures (when the query has DO), and
# NXDOMAIN with the SOA for any other name. <dir>/phase, read at each question, says which keys the zone publishes:
#
#   1   KSK1                          (the start)
#   2   KSK1, KSK2                    (KSK2 published: a resolver holds it down)
#   3   KSK1 revoked, KSK2            (KSK1 revokes itself: signed by itself with the REVOKE bit)
#   4   KSK2                          (KSK1 gone)
#
# The DNSKEY set is signed by every KSK it holds, everything else by the ZSK.
import os, socket, struct, sys, threading, time
import dns.dnssec, dns.message, dns.name, dns.rdataclass, dns.rdatatype, dns.rrset, dns.zone, dns.flags
from cryptography.hazmat.primitives.asymmetric import ec

d, addr = sys.argv[1], sys.argv[2]
ALG = dns.dnssec.Algorithm.ECDSAP256SHA256
ksk1, ksk2, zsk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
def key(priv, flags):
    return dns.dnssec.make_dnskey(priv.public_key(), ALG, flags=flags)
K1, K1R, K2, Z = key(ksk1, 257), key(ksk1, 257 | 0x80), key(ksk2, 257), key(zsk, 256)
ds = dns.dnssec.make_ds(dns.name.root, K1, "SHA256")
with open(os.path.join(d, "anchor"), "w") as f:
    f.write(". IN DS %d %d %d %s\n" % (ds.key_tag, ds.algorithm, ds.digest_type, ds.digest.hex().upper()))
with open(os.path.join(d, "tags"), "w") as f:
    f.write("ksk1 %d ksk2 %d ksk1r %d\n" % (dns.dnssec.key_id(K1), dns.dnssec.key_id(K2), dns.dnssec.key_id(K1R)))

BASE = """
$ORIGIN .
$TTL 60
@ IN SOA a.root.lab. hostmaster.lab. 1 1800 900 604800 60
@ IN NS a.root.lab.
"""
zones = {}
def build(phase):
    z = dns.zone.from_text(BASE, origin=dns.name.root, relativize=False)
    keys = {"1": [(ksk1, K1)], "2": [(ksk1, K1), (ksk2, K2)], "3": [(ksk1, K1R), (ksk2, K2)], "4": [(ksk2, K2)]}[phase]
    now = int(time.time())
    with z.writer() as txn:
        dns.dnssec.sign_zone(z, txn=txn, keys=keys + [(zsk, Z)], add_dnskey=True, dnskey_ttl=60,
                             inception=now - 3600, expiration=now + 86400)
    return z
def zone_now():
    try:
        phase = open(os.path.join(d, "phase")).read().strip() or "1"
    except OSError:
        phase = "1"
    if phase not in zones:
        zones[phase] = build(phase)
    return zones[phase]
lock = threading.Lock()

def answer(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA
    do = bool(q.ednsflags & dns.flags.DO)
    qn, qt = q.question[0].name, q.question[0].rdtype
    with lock:
        z = zone_now()
    node = z.get_node(qn) if qn == dns.name.root else None
    if node is None:
        r.set_rcode(dns.rcode.NXDOMAIN)
        soa = z.get_rdataset(dns.name.root, dns.rdatatype.SOA)
        r.authority.append(dns.rrset.from_rdata_list(dns.name.root, soa.ttl, soa))
        return r
    rds = node.get_rdataset(dns.rdataclass.IN, qt)
    if rds is not None:
        r.answer.append(dns.rrset.from_rdata_list(qn, rds.ttl, rds))
        sig = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.RRSIG, qt)
        if do and sig is not None:
            r.answer.append(dns.rrset.from_rdata_list(qn, sig.ttl, sig))
    else:
        soa = z.get_rdataset(dns.name.root, dns.rdatatype.SOA)
        r.authority.append(dns.rrset.from_rdata_list(dns.name.root, soa.ttl, soa))
    return r

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    while True:
        m, peer = s.recvfrom(4096)
        try:
            s.sendto(answer(m).to_wire(max_size=4096), peer)
        except Exception:
            pass

def tcp_one(c):
    try:
        while True:
            h = c.recv(2)
            if len(h) < 2:
                return
            n = struct.unpack(">H", h)[0]
            m = b""
            while len(m) < n:
                b = c.recv(n - len(m))
                if not b:
                    return
                m += b
            w = answer(m).to_wire()
            c.sendall(struct.pack(">H", len(w)) + w)
    except Exception:
        pass
    finally:
        c.close()

def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 53))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=tcp_one, args=(c,), daemon=True).start()

zone_now()
threading.Thread(target=tcp, daemon=True).start()
open(os.path.join(d, "ready"), "w").close()
udp()
