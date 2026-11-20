# A zone signed with NSEC3 for the lab, served by itself: lib_nsec3_zone.py <addr> <zone> <log> <ds-out> [neg [n3ttl]].
#
# The lab's own dns runtimes sign with NSEC alone, so a resolver's NSEC3 path needs a zone of another signer. This one
# signs `zone` with one ECDSA P-256 key (algorithm 13, flags 257), NSEC3 of SHA-1 with no extra iterations and no salt
# (RFC 9276), and answers over UDP and TCP on <addr>:53 as an authoritative server does: the records and their RRSIG,
# a NODATA with the name's NSEC3, an NXDOMAIN with the closest encloser proof (RFC 5155 7.2.2), and a wildcard's
# expansion with the NSEC3 over the next closer name (7.2.6). The zone's DS goes to <ds-out> in the RFC 3597 form a
# parent's zone file takes; each question asked is a line of <log>, "<name> <type>".
#
# Records: SOA (minimum <neg>, 5 unless given), NS ns, ns A <addr>, www A 198.18.3.1, mail MX, *.many A 198.18.3.2;
# the NSEC3 records live <n3ttl>, <neg> unless given -- longer than the SOA's minimum makes a zone RFC 9077 asks not
# to be, which a resolver's answers from them must not follow.
import os, socket, struct, sys, threading, time

import dns.dnssec, dns.exception, dns.flags, dns.message, dns.name, dns.rcode, dns.rdata, dns.rdataclass, dns.rdatatype, dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

addr, zone_text, log_path, ds_out = sys.argv[1:5]
zone = dns.name.from_text(zone_text)
IN = dns.rdataclass.IN
T = dns.rdatatype
TTL, NEG = 300, int(sys.argv[5]) if len(sys.argv) > 5 else 5
N3TTL = int(sys.argv[6]) if len(sys.argv) > 6 else NEG

key = ec.generate_private_key(ec.SECP256R1())
dnskey = dns.dnssec.make_dnskey(key.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=257)


def n(rel):
    return zone if rel == "@" else dns.name.from_text(rel, zone)


def rd(rtype, text):
    return dns.rdata.from_text(IN, rtype, text)


records = {
    (n("@"), T.SOA): [rd(T.SOA, "ns.%s hostmaster.%s 1 1800 900 604800 %d" % (zone_text, zone_text, NEG))],
    (n("@"), T.NS): [rd(T.NS, "ns." + zone_text)],
    (n("@"), T.DNSKEY): [dnskey],
    (n("@"), T.NSEC3PARAM): [rd(T.NSEC3PARAM, "1 0 0 -")],
    (n("ns"), T.A): [rd(T.A, addr)],
    (n("www"), T.A): [rd(T.A, "198.18.3.1")],
    (n("mail"), T.MX): [rd(T.MX, "10 www." + zone_text)],
    (n("*.many"), T.A): [rd(T.A, "198.18.3.2")],
}
owners = sorted({o for o, _ in records})
# Empty non-terminals have NSEC3 records of their own (RFC 5155 7.1): every name between an owner and the apex.
names = set(owners)
for o in owners:
    p = o
    while p != zone:
        p = p.parent()
        names.add(p)


def h(name):
    return dns.dnssec.nsec3_hash(name, None, 0, 1)


chain = sorted((h(x), x) for x in names)
nsec3 = {}
for i, (hx, x) in enumerate(chain):
    nxt = chain[(i + 1) % len(chain)][0]
    types = sorted({t for (o, t) in records if o == x} | ({T.RRSIG} if any(o == x for o, _ in records) else set()))
    bitmap = " ".join(dns.rdatatype.to_text(t) for t in types)
    owner = dns.name.from_text(hx.lower(), zone)
    nsec3[hx] = (owner, rd(T.NSEC3, "1 0 0 - %s %s" % (nxt, bitmap)))

now = int(time.time())
sigs = {}


def sign(owner, rtype, rdatas, ttl):
    rs = dns.rrset.from_rdata_list(owner, ttl, rdatas)
    return dns.dnssec.sign(rs, key, zone, dnskey, inception=now - 3600, expiration=now + 7 * 86400)


for (o, t), rds in records.items():
    sigs[(o, t)] = sign(o, t, rds, TTL)
for hx, (owner, r) in nsec3.items():
    sigs[(owner, T.NSEC3)] = sign(owner, T.NSEC3, [r], N3TTL)

ds = dns.dnssec.make_ds(zone, dnskey, "SHA256")
hexds = ds.to_wire().hex()
with open(ds_out, "w") as f:
    f.write("%s IN DS \\# %d %s\n" % (zone_text, len(hexds) // 2, hexds))

log_lock = threading.Lock()


def answer(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA
    qn, qt = q.question[0].name, q.question[0].rdtype
    with log_lock, open(log_path, "a") as f:
        f.write("%s %s\n" % (qn.to_text().lower(), dns.rdatatype.to_text(qt)))
    want = bool(q.ednsflags & dns.flags.DO)

    def add(section, owner, rtype, rds, ttl, sig_key=None):
        # One span may cover both the next closer name and the wildcard, and is given once.
        if any(x.name == owner and x.rdtype == rtype for x in section):
            return
        section.append(dns.rrset.from_rdata_list(owner, ttl, rds))
        if want:
            s = sigs[sig_key or (owner, rtype)]
            section.append(dns.rrset.from_rdata_list(owner, ttl, [s]))

    def soa():
        add(r.authority, zone, T.SOA, records[(zone, T.SOA)], TTL)

    def n3(name):
        owner, rr = nsec3[h(name)]
        add(r.authority, owner, T.NSEC3, [rr], N3TTL)

    def n3_covering(name):
        hx = h(name)
        prev = [c for c in chain if c[0] < hx]
        owner, rr = nsec3[(prev[-1] if prev else chain[-1])[0]]
        add(r.authority, owner, T.NSEC3, [rr], N3TTL)

    if not qn.is_subdomain(zone):
        r.set_rcode(dns.rcode.REFUSED)
        return r
    if (qn, qt) in records:
        add(r.answer, qn, qt, records[(qn, qt)], TTL)
        return r
    if qn in names:
        soa()
        n3(qn)
        return r
    # The closest encloser, the next closer name below it, and the wildcard of the encloser.
    ce = qn
    while ce not in names:
        ce = ce.parent()
    nc = dns.name.Name(qn.labels[-(len(ce.labels) + 1):])
    wild = dns.name.from_text("*", ce)
    if (wild, qt) in records:
        rrs = dns.rrset.from_rdata_list(qn, TTL, records[(wild, qt)])
        r.answer.append(rrs)
        if want:
            r.answer.append(dns.rrset.from_rdata_list(qn, TTL, [sigs[(wild, qt)]]))
        n3_covering(nc)
        return r
    if wild in names:
        soa()
        n3(ce)
        n3_covering(nc)
        n3(wild)
        return r
    r.set_rcode(dns.rcode.NXDOMAIN)
    soa()
    n3(ce)
    n3_covering(nc)
    n3_covering(wild)
    return r


udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((addr, 53))
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp.bind((addr, 53))
tcp.listen(16)


def serve_tcp():
    while True:
        c, _ = tcp.accept()
        try:
            c.settimeout(5)
            ln = struct.unpack("!H", c.recv(2))[0]
            m = b""
            while len(m) < ln:
                m += c.recv(ln - len(m))
            out = answer(m).to_wire()
            c.sendall(struct.pack("!H", len(out)) + out)
        except Exception:
            pass
        finally:
            c.close()


threading.Thread(target=serve_tcp, daemon=True).start()
print("up", flush=True)
while True:
    m, peer = udp.recvfrom(4096)
    try:
        out = answer(m).to_wire(max_size=1232)
    except dns.exception.TooBig:
        q = dns.message.from_wire(m)
        rr = dns.message.make_response(q)
        rr.flags |= dns.flags.TC
        out = rr.to_wire()
    except Exception:
        continue
    udp.sendto(out, peer)
