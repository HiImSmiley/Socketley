#!/usr/bin/env python3
"""An on-path attacker in front of one authoritative server, for the DNSSEC tests.

usage: lib_dns_forger.py <listen-ip> <port> <upstream-ip> <log> <rule>...

Every question is relayed to the server at <upstream-ip>:<port> and its answer relayed back, except those a rule names,
which the forger answers itself. A rule is "<name>/<TYPE>/<what>/<signer>":

  what    the record data of a forged answer ("6.6.6.6", "1 13 2 00..."), or NXDOMAIN for a forged denial
  signer  "-" for no RRSIG at all, or the zone an RRSIG of garbage claims as its signer (unsigned.lab. say)

A forged NXDOMAIN carries no SOA, only the RRSIG, so that its signer is all that names the zone it is from. Each
question is written to <log> as "<name> <TYPE>", forged ones marked "forged".
"""
import socket
import sys
import time

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.rrset

lip, port, up, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
rules = {}
for spec in sys.argv[5:]:
    name, rtype, what, signer = spec.split("/")
    rules[(dns.name.from_text(name), dns.rdatatype.from_text(rtype))] = (what, signer)

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((lip, port))
log = open(log_path, "a")


def rrsig(covered, owner, signer):
    now = int(time.time())
    stamp = lambda t: time.strftime("%Y%m%d%H%M%S", time.gmtime(t))
    return dns.rdata.from_text("IN", "RRSIG", "%s 13 %d 600 %s %s 12345 %s %s" % (
        dns.rdatatype.to_text(covered), len(owner.labels) - 1, stamp(now + 86400), stamp(now - 3600), signer, "A" * 88))


while True:
    data, peer = s.recvfrom(65535)
    try:
        q = dns.message.from_wire(data)
        qq = q.question[0]
    except Exception:
        continue
    rule = rules.get((qq.name, qq.rdtype))
    log.write("%s %s%s\n" % (qq.name, dns.rdatatype.to_text(qq.rdtype), " forged" if rule else ""))
    log.flush()
    if rule:
        what, signer = rule
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA
        if what == "NXDOMAIN":
            r.set_rcode(dns.rcode.NXDOMAIN)
            if signer != "-":
                r.authority.append(dns.rrset.from_rdata(qq.name, 600, rrsig(dns.rdatatype.SOA, qq.name, signer)))
        else:
            r.answer.append(dns.rrset.from_text(qq.name, 600, "IN", dns.rdatatype.to_text(qq.rdtype), what))
            if signer != "-":
                r.answer.append(dns.rrset.from_rdata(qq.name, 600, rrsig(qq.rdtype, qq.name, signer)))
        s.sendto(r.to_wire(), peer)
        continue
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    u.sendto(data, (up, port))
    try:
        a, _ = u.recvfrom(65535)
        # A relayed referral carrying a DS a rule names has that DS and its RRSIG forged as the rule says, as an
        # attacker on the path forges the delegation (a resolver takes the DS from the referral, RFC 4035 3.1.4).
        try:
            m = dns.message.from_wire(a)
            forged = False
            for rs in list(m.authority):
                key = (rs.name, dns.rdatatype.DS)
                if key in rules and (rs.rdtype == dns.rdatatype.DS or
                                     (rs.rdtype == dns.rdatatype.RRSIG and rs.covers == dns.rdatatype.DS)):
                    m.authority.remove(rs)
                    forged = True
            if forged:
                for (name, rtype), (what, signer) in rules.items():
                    if rtype == dns.rdatatype.DS and any(r.name == name for r in m.authority):
                        m.authority.append(dns.rrset.from_text(name, 600, "IN", "DS", what))
                        if signer != "-":
                            m.authority.append(dns.rrset.from_rdata(name, 600, rrsig(dns.rdatatype.DS, name, signer)))
                        log.write("%s DS forged\n" % name)
                        log.flush()
                a = m.to_wire(max_size=65535)
        except Exception:
            pass
        s.sendto(a, peer)
    except OSError:
        pass
    u.close()
