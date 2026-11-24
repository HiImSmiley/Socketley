#!/usr/bin/env python3
# A signed root of the test's own and one child zone for each way DNSSEC breaks:
# lib_broken_zones.py <dir> <root addr> <child addr>.
#
# Writes <dir>/anchor (the root KSK's DS, the form SOCKETLEY_DNS_TRUST_ANCHOR reads) and answers on <root addr>:53 as
# the root and on <child addr>:53 as every child, over UDP and TCP; the root delegates each child with its DS and
# glue at <child addr>. Every child has www.<child> A 192.0.2.1 and NXDOMAIN with its NSEC for anything else, signed with ECDSA
# P-256 (algorithm 13) unless its name says otherwise:
#
#   good          signed as it should be                              (secure)
#   expired       every signature's validity ended a day ago           (EDE 7)
#   future        every signature's validity starts tomorrow           (EDE 8)
#   nokey         the root's DS is there, the zone publishes no DNSKEY (EDE 9)
#   nosig         the address and the NSEC unsigned                    (EDE 10)
#   nozonebit     its one key lacks the Zone Key flag (flags 0)        (EDE 11)
#   nonsec        NXDOMAIN with no NSEC to prove it                    (EDE 12)
#   badsig        the address's signature altered                      (EDE 6)
#   unsupalg      the root's DS names algorithm 253                    (insecure, EDE 1)
#   unsupdigest   the root's DS names digest type 200                  (insecure, EDE 2)
#
# A child's answers are signed with its own key; the root's DS, NSEC and referrals with the root's.

import os, socket, struct, sys, threading, time

import dns.dnssec, dns.flags, dns.message, dns.name, dns.rcode, dns.rdata, dns.rdataclass, dns.rdatatype, dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

d, addr, child_addr = sys.argv[1], sys.argv[2], sys.argv[3]
ROOT = dns.name.root
CHILDREN = ["good", "expired", "future", "nokey", "nosig", "nozonebit", "nonsec", "badsig", "unsupalg", "unsupdigest"]
NOW = int(time.time())
TTL = 300


def key(flags=257):
    k = ec.generate_private_key(ec.SECP256R1())
    return k, dns.dnssec.make_dnskey(k.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=flags)


def rrset(name, rtype, *texts):
    return dns.rrset.from_text(name, TTL, "IN", rtype, *texts)


def sign(rs, priv, pub, signer, inception=None, expiration=None):
    return dns.dnssec.sign(rs, priv, signer, pub, inception=inception or NOW - 3600,
                           expiration=expiration or NOW + 86400 * 7)


class Zone:
    def __init__(self, origin, kind):
        self.origin, self.kind = origin, kind
        self.priv, self.pub = key(0 if kind == "nozonebit" else 257)
        self.window = {"expired": (NOW - 86400 * 8, NOW - 86400), "future": (NOW + 86400, NOW + 86400 * 8)}.get(
            kind, (None, None))

    def sig(self, rs):
        s = sign(rs, self.priv, self.pub, self.origin, *self.window)
        if self.kind == "badsig" and rs.rdtype == dns.rdatatype.A:
            raw = bytearray(s.signature)
            raw[5] ^= 0xFF
            s = s.replace(signature=bytes(raw))
        return dns.rrset.from_rdata(rs.name, TTL, s)

    def signed(self, rs, do, unsigned=False):
        out = [rs]
        if do and not unsigned:
            out.append(self.sig(rs))
        return out


root = Zone(ROOT, "good")
children = {dns.name.from_text(c): Zone(dns.name.from_text(c), c) for c in CHILDREN}

with open(os.path.join(d, "anchor"), "w") as f:
    ds = dns.dnssec.make_ds(ROOT, root.pub, "SHA256")
    f.write(". IN DS %s\n" % ds.to_text())


def ds_of(z):
    ds = dns.dnssec.make_ds(z.origin, z.pub, "SHA256")
    if z.kind == "unsupalg":
        ds = ds.replace(algorithm=253)
    elif z.kind == "unsupdigest":
        ds = ds.replace(digest_type=200)
    return dns.rrset.from_rdata(z.origin, TTL, ds)


def nsec(z, owner, next_name, types):
    return rrset(owner, "NSEC", "%s %s" % (next_name.to_text(), types))


def as_root(q):
    r = dns.message.make_response(q)
    do = q.ednsflags & dns.flags.DO != 0
    qn, qt = q.question[0].name, q.question[0].rdtype
    child = next((z for n, z in children.items() if qn.is_subdomain(n)), None)
    if child is not None and qn == child.origin and qt == dns.rdatatype.DS:
        r.flags |= dns.flags.AA
        r.answer += root.signed(ds_of(child), do)
    elif child is not None:
        # The referral: NS, the DS (signed), glue.
        r.authority.append(rrset(child.origin, "NS", "ns.%s" % child.origin))
        r.authority += root.signed(ds_of(child), do)
        r.additional.append(rrset(dns.name.from_text("ns", child.origin), "A", child_addr))
    else:
        r.flags |= dns.flags.AA
        soa = rrset(ROOT, "SOA", "a.root. h.root. 1 1800 900 604800 300")
        if qn == ROOT and qt == dns.rdatatype.DNSKEY:
            r.answer += root.signed(dns.rrset.from_rdata(ROOT, TTL, root.pub), do)
        elif qn == ROOT and qt == dns.rdatatype.SOA:
            r.answer += root.signed(soa, do)
        elif qn == ROOT and qt == dns.rdatatype.NS:
            r.answer += root.signed(rrset(ROOT, "NS", "a.root."), do)
        elif qn == dns.name.from_text("a.root.") and qt == dns.rdatatype.A:
            r.answer += root.signed(rrset(qn, "A", addr), do)
        else:
            r.set_rcode(dns.rcode.NXDOMAIN)
            r.authority += root.signed(soa, do)
            # The root's names in order: . a.root. then the children; one NSEC for each span.
            names = sorted([ROOT, dns.name.from_text("a.root.")] + list(children))
            covering = max(n for n in names if n < qn) if any(n < qn for n in names) else names[-1]
            nxt = names[(names.index(covering) + 1) % len(names)]
            types = "NS SOA RRSIG NSEC DNSKEY" if covering == ROOT else ("A RRSIG NSEC" if covering.labels[0] == b"a" and
                                                                       covering == dns.name.from_text("a.root.") else "NS DS RRSIG NSEC")
            r.authority += root.signed(nsec(root, covering, nxt, types), do)
            if covering != ROOT:
                r.authority += root.signed(nsec(root, ROOT, names[1], "NS SOA RRSIG NSEC DNSKEY"), do)
    return r


def as_child(q):
    r = dns.message.make_response(q)
    r.flags |= dns.flags.AA
    do = q.ednsflags & dns.flags.DO != 0
    qn, qt = q.question[0].name, q.question[0].rdtype
    z = next((z for n, z in children.items() if qn.is_subdomain(n)), None)
    if z is None:
        r.set_rcode(dns.rcode.REFUSED)
        return r
    ns_name = dns.name.from_text("ns", z.origin)
    www = dns.name.from_text("www", z.origin)
    soa = rrset(z.origin, "SOA", "ns.%s h.%s 1 1800 900 604800 300" % (z.origin, z.origin))
    if qn == z.origin and qt == dns.rdatatype.DNSKEY:
        if z.kind != "nokey":
            r.answer += z.signed(dns.rrset.from_rdata(z.origin, TTL, z.pub), do)
        else:
            r.authority += z.signed(soa, do)
    elif qn == z.origin and qt == dns.rdatatype.NS:
        r.answer += z.signed(rrset(z.origin, "NS", ns_name.to_text()), do)
    elif qn == z.origin and qt == dns.rdatatype.SOA:
        r.answer += z.signed(soa, do)
    elif qn == www and qt == dns.rdatatype.A:
        r.answer += z.signed(rrset(www, "A", "192.0.2.1"), do, unsigned=z.kind == "nosig")
    elif qn == ns_name and qt == dns.rdatatype.A:
        r.answer += z.signed(rrset(qn, "A", child_addr), do, unsigned=z.kind == "nosig")
    elif qn in (z.origin, www, ns_name):
        # NODATA: the name's own NSEC.
        r.authority += z.signed(soa, do)
        types = {z.origin: "NS SOA RRSIG NSEC DNSKEY", ns_name: "A RRSIG NSEC", www: "A RRSIG NSEC"}[qn]
        nxt = {z.origin: ns_name, ns_name: www, www: z.origin}[qn]
        if z.kind != "nonsec":
            r.authority += z.signed(nsec(z, qn, nxt, types), do, unsigned=z.kind == "nosig")
    else:
        r.set_rcode(dns.rcode.NXDOMAIN)
        r.authority += z.signed(soa, do)
        if z.kind != "nonsec":
            # The zone's names in order: apex, ns, www; the span covering the name, and the apex's for no wildcard.
            names = sorted([z.origin, ns_name, www])
            covering = max(n for n in names if n < qn)
            nxt = names[(names.index(covering) + 1) % 3]
            types = {z.origin: "NS SOA RRSIG NSEC DNSKEY", ns_name: "A RRSIG NSEC", www: "A RRSIG NSEC"}
            r.authority += z.signed(nsec(z, covering, nxt, types[covering]), do, unsigned=z.kind == "nosig")
            if covering != z.origin:
                r.authority += z.signed(nsec(z, z.origin, ns_name, types[z.origin]), do, unsigned=z.kind == "nosig")
    return r


def respond(wire, at_root):
    try:
        q = dns.message.from_wire(wire)
    except Exception:
        return None
    if not q.question:
        return None
    return (as_root(q) if at_root else as_child(q)).to_wire(max_size=65535)


def serve_udp(s, at_root):
    while True:
        m, frm = s.recvfrom(65535)
        out = respond(m, at_root)
        if out:
            s.sendto(out, frm)


def serve_tcp(s, at_root):
    def conn(c):
        try:
            while True:
                h = c.recv(2, socket.MSG_WAITALL)
                if len(h) < 2:
                    return
                out = respond(c.recv(struct.unpack("!H", h)[0], socket.MSG_WAITALL), at_root)
                if out:
                    c.sendall(struct.pack("!H", len(out)) + out)
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=conn, args=(c,), daemon=True).start()


for a, at_root in ((addr, True), (child_addr, False)):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((a, 53))
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind((a, 53))
    t.listen(64)
    threading.Thread(target=serve_tcp, args=(t, at_root), daemon=True).start()
    threading.Thread(target=serve_udp, args=(u, at_root), daemon=True).start()
print("ready", flush=True)
while True:
    time.sleep(3600)
