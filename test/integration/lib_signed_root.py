# A root zone of the test's own, signed with keys it can roll (RFC 5011): lib_signed_root.py <dir> <addr> [option...].
#
# It makes three ECDSA P-256 keys -- KSK1, KSK2 and a ZSK -- writes <dir>/anchor (KSK1's DS, the form
# SOCKETLEY_DNS_TRUST_ANCHOR reads) and <dir>/tags ("ksk1 <tag> ksk2 <tag> ksk1r <tag of KSK1 revoked>"), and answers
# on <addr>:53 over UDP and TCP: the apex's records with their signatures (when the query has DO), a referral for a name
# under a delegation (NS, glue, the NSEC that shows no DS, and its signature), NXDOMAIN with the SOA for the rest.
# <dir>/phase, read at each question, says which keys the zone publishes:
#
#   1   KSK1                          (the start)
#   2   KSK1, KSK2                    (KSK2 published: a resolver holds it down)
#   3   KSK1 revoked, KSK2            (KSK1 revokes itself: signed by itself with the REVOKE bit)
#   4   KSK2                          (KSK1 gone)
#
# Options:
#   lab       the zone delegates lab. to ns.lab. (127.0.0.41), as lib_lab_dns.sh's root does
#   zonemd    the zone carries a ZONEMD (RFC 8976, SIMPLE, SHA-384) of its serial, signed; AXFR over TCP gives it whole
#   expire=N  the SOA's expire field
# While <dir>/tamper exists, a transfer gives ns.lab.'s address changed after the digest was made; while <dir>/short
# exists, the zone's SOA expire is 5 s. Every question but a
# transfer is written to <dir>/queries.log as "<name> <type>".
#
# The DNSKEY set is signed by every KSK it holds, everything else by the ZSK.
import os, socket, struct, sys, threading, time
import dns.dnssec, dns.message, dns.name, dns.rdata, dns.rdataclass, dns.rdatatype, dns.rrset, dns.zone, dns.flags
import dns.rcode, dns.rdataset, dns.zonetypes
from cryptography.hazmat.primitives.asymmetric import ec

d, addr = sys.argv[1], sys.argv[2]
opts = sys.argv[3:]
with_lab = "lab" in opts
with_zonemd = "zonemd" in opts
expire = next((int(o.split("=", 1)[1]) for o in opts if o.startswith("expire=")), 604800)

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
@ IN SOA a.root.lab. hostmaster.lab. 2026112201 1800 900 %d 60
@ IN NS a.root.lab.
"""
if with_lab:
    BASE += "lab. IN NS ns.lab.\nns.lab. IN A 127.0.0.41\n"
if with_zonemd:
    BASE += "@ IN ZONEMD 2026112201 1 1 " + "00" * 48 + "\n"

zones = {}
def build(phase, exp):
    z = dns.zone.from_text(BASE % exp, origin=dns.name.root, relativize=False)
    keys = {"1": [(ksk1, K1)], "2": [(ksk1, K1), (ksk2, K2)], "3": [(ksk1, K1R), (ksk2, K2)], "4": [(ksk2, K2)]}[phase]
    now = int(time.time())
    inception, expiration = now - 3600, now + 86400
    with z.writer() as txn:
        dns.dnssec.sign_zone(z, txn=txn, keys=keys + [(zsk, Z)], add_dnskey=True, dnskey_ttl=60,
                             inception=inception, expiration=expiration)
    if with_zonemd:
        # RFC 8976 3: the digest over the signed zone (its own ZONEMD and that one's signature left out), then the
        # ZONEMD set signed again.
        zmd = z.compute_digest(dns.zonetypes.DigestHashAlgorithm.SHA384)
        rrs = dns.rrset.from_rdata(dns.name.root, 60, zmd)
        sig = dns.dnssec.sign(rrs, zsk, dns.name.root, Z, inception=inception, expiration=expiration)
        with z.writer() as txn:
            txn.replace(dns.name.root, dns.rdataset.from_rdata(60, zmd))
            txn.replace(dns.name.root, dns.rdataset.from_rdata(60, sig))
    return z
def zone_now():
    try:
        phase = open(os.path.join(d, "phase")).read().strip() or "1"
    except OSError:
        phase = "1"
    exp = 5 if os.path.exists(os.path.join(d, "short")) else expire
    if (phase, exp) not in zones:
        zones[(phase, exp)] = build(phase, exp)
    return zones[(phase, exp)]
lock = threading.Lock()

def rrsets(z, name, node, qt=None, do=True):
    out = []
    for rds in node.rdatasets:
        if rds.rdtype == dns.rdatatype.RRSIG:
            if do and (qt is None or rds.covers == qt):
                out.append(dns.rrset.from_rdata_list(name, rds.ttl, rds))
            continue
        if qt is None or rds.rdtype == qt:
            out.append(dns.rrset.from_rdata_list(name, rds.ttl, rds))
    return out

def answer(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q)
    do = bool(q.ednsflags & dns.flags.DO)
    qn, qt = q.question[0].name, q.question[0].rdtype
    with open(os.path.join(d, "queries.log"), "a") as f:
        f.write("%s %s\n" % (qn.to_text().lower(), dns.rdatatype.to_text(qt)))
    with lock:
        z = zone_now()
    soa = z.get_rdataset(dns.name.root, dns.rdatatype.SOA)
    # A delegation above the name: a referral.
    for cut in [n for n in z.nodes if n != dns.name.root]:
        node = z.nodes[cut]
        # The DS of a cut is the parent's to answer (RFC 4035 3.1.4.1), not a referral.
        if qn == cut and qt == dns.rdatatype.DS:
            continue
        if node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.NS) is not None and qn.is_subdomain(cut):
            r.authority += rrsets(z, cut, node, dns.rdatatype.NS, False)
            if do:
                r.authority += rrsets(z, cut, node, dns.rdatatype.NSEC, True)
            for glue in z.nodes:
                if glue.is_subdomain(cut) and z.nodes[glue].get_rdataset(dns.rdataclass.IN, dns.rdatatype.A):
                    r.additional += rrsets(z, glue, z.nodes[glue], dns.rdatatype.A, False)
            return r
    r.flags |= dns.flags.AA
    node = z.get_node(qn)
    if node is None:
        r.set_rcode(dns.rcode.NXDOMAIN)
        r.authority.append(dns.rrset.from_rdata_list(dns.name.root, soa.ttl, soa))
        return r
    got = rrsets(z, qn, node, qt, do)
    if got:
        r.answer += got
    else:
        # NODATA: the SOA, and the name's NSEC with its signature, which proves the type absent.
        r.authority.append(dns.rrset.from_rdata_list(dns.name.root, soa.ttl, soa))
        if do:
            r.authority += rrsets(z, dns.name.root, z.nodes[dns.name.root], dns.rdatatype.SOA, True)[1:]
            r.authority += rrsets(z, qn, node, dns.rdatatype.NSEC, True)
    return r

def axfr():
    with lock:
        z = zone_now()
    r = dns.message.Message()
    r.flags = dns.flags.QR | dns.flags.AA
    soa = z.get_rdataset(dns.name.root, dns.rdatatype.SOA)
    out = [dns.rrset.from_rdata_list(dns.name.root, soa.ttl, soa)]
    for name, node in z.nodes.items():
        for rds in node.rdatasets:
            if name == dns.name.root and rds.rdtype == dns.rdatatype.SOA:
                continue
            rs = dns.rrset.from_rdata_list(name, rds.ttl, rds)
            if os.path.exists(os.path.join(d, "tamper")) and name == dns.name.from_text("ns.lab.") and \
                    rds.rdtype == dns.rdatatype.A:
                rs = dns.rrset.from_text(name, rds.ttl, "IN", "A", "127.0.0.99")
            out.append(rs)
    out.append(dns.rrset.from_rdata_list(dns.name.root, soa.ttl, soa))
    return out

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    while True:
        m, peer = s.recvfrom(4096)
        try:
            s.sendto(answer(m).to_wire(max_size=1232), peer)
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
            q = dns.message.from_wire(m)
            if q.question and q.question[0].rdtype == dns.rdatatype.AXFR:
                r = dns.message.make_response(q)
                r.flags |= dns.flags.AA
                r.answer = axfr()
                w = r.to_wire(max_size=65535)
            else:
                w = answer(m).to_wire(max_size=65535)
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
