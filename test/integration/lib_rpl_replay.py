#!/usr/bin/env python3
# Deckard's scenarios (.rpl, gitlab.nic.cz/knot/deckard) played against a resolver: the scripted servers answer it
# on the addresses the scenario gives, and its answers to the scenario's questions are checked as Deckard checks them.
#
#   lib_rpl_replay.py config <file.rpl> <dir>     what the resolver must be given, as shell assignments: ROOT (the
#                                                 stub address), ADDRS (every address to put on lo), AT (the
#                                                 validation time, seconds), NOQMIN (1 when the scenario turns query
#                                                 minimisation off), ANCHORS (a --trust-anchor file written in <dir>,
#                                                 empty without); or SKIP="<why>" for a scenario this cannot play
#   lib_rpl_replay.py play <file.rpl> <addr:port> the servers up, the steps in order; a line for each CHECK_ANSWER,
#                                                 exit 0 when every one held
#
# What it plays as Deckard does: a RANGE answers for its steps on its ADDRESSes (any address without one), the first
# entry whose MATCH holds is the reply, with ADJUST copy_id and copy_query; no entry, no reply. A reply's question
# keeps the case the resolver asked in, as a server's does (0x20). CHECK_ANSWER compares what its MATCH names --
# flags (the header's), rcode, opcode, question, qname/qtype, subdomain, and each section as a set of records, TTLs
# aside unless MATCH ttl; OPT is not a record of the additional section here.
# Not played (SKIP): TIME_PASSES (the resolver's clock cannot be moved), RAW replies, REPLY and CHECK_OUT_QUERY steps,
# forwarding and stub zones, the resolvers' own features (feature-list), IPv4 turned off.

import calendar, ipaddress, os, select, socket, struct, sys, threading, time

import dns.dnssec, dns.flags, dns.message, dns.name, dns.opcode, dns.rcode, dns.rdataclass, dns.rdatatype, dns.rrset

FLAG_WORDS = {"QR", "AA", "TC", "RD", "RA", "AD", "CD"}


class Entry:
    def __init__(self):
        self.match, self.adjust, self.reply, self.sections, self.raw = [], [], [], {}, False

    def flags(self):
        f = 0
        for w in self.reply:
            if w in FLAG_WORDS:
                f |= dns.flags.from_text(w)
        return f

    def rcode(self):
        for w in self.reply:
            try:
                return dns.rcode.from_text(w)
            except Exception:
                pass
        return 0

    def opcode(self):
        for w in self.reply:
            if w in ("QUERY", "NOTIFY", "UPDATE", "IQUERY", "STATUS"):
                return dns.opcode.from_text(w)
        return 0

    def do(self):
        return "DO" in self.reply

    def question(self):
        return self.sections.get("QUESTION", [])


def parse(path):
    config, ranges, steps = {}, [], []
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    i, cur_range, cur_step, entry, section = 0, None, None, None, None
    in_config = True
    while i < len(lines):
        raw = lines[i]
        i += 1
        line = raw.split(";", 1)[0].rstrip()
        if in_config:
            if line.strip() == "CONFIG_END":
                in_config = False
                continue
            t = line.strip()
            if t.startswith("#") or ":" not in t:
                continue
            k, v = t.split(":", 1)
            v = v.split("#", 1)[0].strip().strip('"').strip()
            config.setdefault(k.strip(), []).append(v)
            continue
        w = line.split()
        if not w:
            continue
        if w[0] == "RANGE_BEGIN":
            cur_range = {"a": int(w[1]), "b": int(w[2]), "addrs": [], "entries": []}
        elif w[0] == "RANGE_END":
            ranges.append(cur_range)
            cur_range = None
        elif w[0] == "ADDRESS" and cur_range is not None:
            cur_range["addrs"].append(w[1])
        elif w[0] == "STEP":
            cur_step = {"id": int(w[1]), "type": w[2], "args": w[3:], "entries": []}
            steps.append(cur_step)
        elif w[0] == "ENTRY_BEGIN":
            entry, section = Entry(), None
        elif w[0] == "ENTRY_END":
            (cur_range["entries"] if cur_range is not None else cur_step["entries"]).append(entry)
            entry = None
        elif entry is not None:
            if w[0] == "MATCH":
                entry.match += [x.lower() for x in w[1:]]
            elif w[0] == "ADJUST":
                entry.adjust += w[1:]
            elif w[0] == "REPLY":
                entry.reply += w[1:]
            elif w[0] == "SECTION":
                section = w[1].upper()
                entry.sections.setdefault(section, [])
            elif w[0] in ("RAW", "TSIG"):
                entry.raw = True
            elif section is not None:
                entry.sections[section].append(line.strip())
    return config, ranges, steps


def rrs(texts, section):
    # The records of a section, from the scenario's zone-file lines; a question line as (name, class, type).
    out = []
    for t in texts:
        w = t.split()
        if section == "QUESTION":
            name = w[0]
            rest = [x for x in w[1:] if x.upper() != "IN"]
            out.append((dns.name.from_text(name), dns.rdataclass.IN, dns.rdatatype.from_text(rest[0] if rest else "A")))
            continue
        # A name without its final dot is read from the root, as Deckard's own parser reads it ("bla" is "bla.").
        out.append(dns.rrset.from_text_list(dns.name.from_text(w[0]), *ttl_and_rest(w[1:]), origin=dns.name.root,
                                            relativize=False))
    return out


def ttl_and_rest(w):
    ttl = 3600
    if w and w[0].isdigit():
        ttl = int(w[0])
        w = w[1:]
    cls = "IN"
    if w and w[0].upper() in ("IN", "CH", "HS", "ANY", "NONE"):
        cls = w[0]
        w = w[1:]
    return ttl, cls, w[0], [" ".join(w[1:])]


def addresses(config, ranges):
    # Every address a scripted server answers on: the ranges' own, the glue the entries give, and the stub's.
    addrs = set()
    for r in ranges:
        addrs.update(r["addrs"])
        for e in r["entries"]:
            for sec in ("ANSWER", "AUTHORITY", "ADDITIONAL"):
                for t in e.sections.get(sec, []):
                    w = t.split()
                    if len(w) >= 3 and w[-2].upper() in ("A", "AAAA"):
                        addrs.add(w[-1])
    if "stub-addr" in config:
        addrs.add(config["stub-addr"][0])
    good = []
    for a in sorted(addrs):
        try:
            ipaddress.ip_address(a)
            good.append(a)
        except ValueError:
            pass
    return good


def config_of(path, out_dir):
    config, ranges, steps = parse(path)
    why = []
    if any(s["type"] in ("TIME_PASSES", "REPLY", "CHECK_OUT_QUERY") for s in steps):
        why.append("its steps move the clock or script replies")
    if any(e.raw for r in ranges for e in r["entries"]) or any(e.raw for s in steps for e in s["entries"]):
        why.append("RAW or TSIG entries")
    for k in ("forward-addr", "stub-name", "feature-list", "features", "domain-insecure"):
        if k in config:
            why.append(k)
    if config.get("do-ip4", ["yes"])[0] == "no":
        why.append("IPv4 off")
    if "stub-addr" not in config:
        why.append("no stub-addr")
    if why:
        return 'SKIP="%s"' % ", ".join(why)
    good = addresses(config, ranges)
    at = ""
    if "val-override-date" in config:
        d = config["val-override-date"][0]
        at = str(calendar.timegm(time.strptime(d[:14], "%Y%m%d%H%M%S")))
    elif "val-override-timestamp" in config:
        at = config["val-override-timestamp"][0]
    anchors = ""
    if config.get("trust-anchor"):
        anchors = os.path.join(out_dir, "anchors")
        with open(anchors, "w") as f:
            for a in config["trust-anchor"]:
                # As dnspython reads it -- mnemonic algorithms, a key in parentheses -- written back plain and numeric.
                w = a.replace("(", " ").replace(")", " ").split()
                ttl, cls, rtype, rest = ttl_and_rest(w[1:])
                rs = dns.rrset.from_text_list(w[0], ttl, cls, rtype, rest)
                for rd in rs:
                    f.write("%s %d IN %s %s\n" % (rs.name.to_text(), rs.ttl, dns.rdatatype.to_text(rs.rdtype),
                                                    rd.to_text().replace("\n", " ")))
    noqmin = "1" if config.get("query-minimization", ["on"])[0] in ("off", "no") else ""
    stub = config["stub-addr"][0]
    root = ("[%s]:53" % stub) if ":" in stub else ("%s:53" % stub)
    return "ROOT='%s'\nADDRS='%s'\nAT='%s'\nNOQMIN='%s'\nANCHORS='%s'" % (root, " ".join(good), at, noqmin, anchors)


class Play:
    def __init__(self, ranges):
        self.ranges, self.step = ranges, 0
        self.lock = threading.Lock()

    def reply(self, wire, addr):
        out = self.reply_of(wire, addr)
        if os.environ.get("DECKARD_DEBUG"):
            try:
                q = dns.message.from_wire(wire)
                a = dns.message.from_wire(out) if out else None
                sys.stderr.write("  %s step %d: %s %s -> %s\n" % (addr, self.step, q.question[0].to_text() if q.question else "?",
                                 "edns" if q.edns >= 0 else "", (dns.rcode.to_text(a.rcode()) + " an=%d ns=%d" % (
                                     len(a.answer), len(a.authority))) if a else "no reply"))
            except Exception as e:
                sys.stderr.write("  debug: %s\n" % e)
        return out

    def reply_of(self, wire, addr):
        try:
            q = dns.message.from_wire(wire)
        except Exception:
            return None
        with self.lock:
            step = self.step
        for r in self.ranges:
            if not (r["a"] <= step <= r["b"]) or (r["addrs"] and addr not in r["addrs"]):
                continue
            for e in r["entries"]:
                if matches(e, q, query_side=True):
                    return build(e, q)
            return None
        return None


def matches(e, m, query_side):
    # Whether message m holds what entry e's MATCH asks; query_side: m is a question to a scripted server.
    eq = rrs(e.question(), "QUESTION")
    mq = [(r.name, r.rdclass, r.rdtype) for r in m.question]
    for k in e.match or ["opcode", "qtype", "qname"]:
        if k == "opcode" and m.opcode() != e.opcode():
            return False
        if k in ("qtype", "qname", "subdomain", "question", "qcase", "all") and not (eq and mq):
            return False
        if k == "qtype" and mq[0][2] != eq[0][2]:
            return False
        if k == "qname" and mq[0][0] != eq[0][0]:
            return False
        if k == "qcase" and mq[0][0].to_text() != eq[0][0].to_text():
            return False
        if k == "subdomain" and not mq[0][0].is_subdomain(eq[0][0]):
            return False
        if k in ("question", "all") and set(mq) != set(eq):
            return False
        if query_side:
            continue
        if k in ("flags", "all") and (m.flags & 0xFFFF & ~0x7800 & ~0xF) != e.flags():
            return False
        if k in ("rcode", "all") and m.rcode() != e.rcode():
            return False
        for sec, attr in (("answer", "answer"), ("authority", "authority"), ("additional", "additional")):
            if k in (sec, "all") and not same_records(getattr(m, attr), e.sections.get(sec.upper(), []), "ttl" in e.match):
                return False
    return True


def flat(rrsets, ttl):
    out = set()
    for s in rrsets:
        if s.rdtype == dns.rdatatype.OPT:
            continue
        for rd in s:
            out.add((s.name, s.rdclass, s.rdtype, rd.to_digestable(), s.ttl if ttl else 0))
    return out


def same_records(got, want_text, ttl):
    return flat(got, ttl) == flat(rrs(want_text, "ANSWER"), ttl)


def build(e, q):
    r = dns.message.Message(id=q.id if "copy_id" in e.adjust else 0)
    r.flags = e.flags()
    r.set_opcode(e.opcode())
    r.set_rcode(e.rcode())
    if "copy_query" in e.adjust:
        r.question = list(q.question)
    elif not e.question():
        # An entry with no question replies with none, which a resolver must not take (iter_req_qname).
        r.question = []
    else:
        for name, cls, typ in rrs(e.question(), "QUESTION"):
            # A server's reply repeats the question as it was asked, letters' case and all.
            if q.question and q.question[0].name == name:
                name = q.question[0].name
            r.question.append(dns.rrset.RRset(name, cls, typ))
    for sec, attr in (("ANSWER", "answer"), ("AUTHORITY", "authority"), ("ADDITIONAL", "additional")):
        setattr(r, attr, rrs(e.sections.get(sec, []), sec))
    if q.edns >= 0:
        r.use_edns(0, dns.flags.DO if e.do() else 0, 4096)
    try:
        return r.to_wire(max_size=65535)
    except Exception as x:
        # A script's record dnspython cannot write as it stands (a name relative to nothing, say): the reply without
        # its additional section, which is how such a record is written in Deckard's scripts, rather than none.
        sys.stderr.write("  reply without its additional section: %s\n" % x)
        r.additional = []
        return r.to_wire(max_size=65535)


def serve(play, addrs):
    socks = []
    for a in addrs:
        fam = socket.AF_INET6 if ":" in a else socket.AF_INET
        try:
            u = socket.socket(fam, socket.SOCK_DGRAM)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u.bind((a, 53))
            t = socket.socket(fam, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((a, 53))
            t.listen(64)
        except OSError as e:
            # An address the resolver itself holds: nothing scripted can answer there.
            sys.stderr.write("  %s:53 not served: %s\n" % (a, e))
            continue
        socks += [(u, a, "udp"), (t, a, "tcp")]

    def tcp_conn(c, a):
        c.settimeout(3)
        try:
            while True:
                h = c.recv(2, socket.MSG_WAITALL)
                if len(h) < 2:
                    return
                m = c.recv(struct.unpack("!H", h)[0], socket.MSG_WAITALL)
                out = play.reply(m, a)
                if out:
                    c.sendall(struct.pack("!H", len(out)) + out)
        except Exception:
            pass
        finally:
            c.close()

    def loop():
        by_fd = {s.fileno(): (s, a, k) for s, a, k in socks}
        while True:
            ready, _, _ = select.select(list(by_fd), [], [], 1)
            for fd in ready:
                s, a, k = by_fd[fd]
                try:
                    serve_one(s, a, k)
                except Exception as x:
                    # One reply that cannot be made does not stop every server of the scenario.
                    sys.stderr.write("  %s: %s\n" % (a, x))

    def serve_one(s, a, k):
        if k == "udp":
            m, frm = s.recvfrom(65535)
            out = play.reply(m, a)
            if out:
                s.sendto(out, frm)
        else:
            c, _ = s.accept()
            threading.Thread(target=tcp_conn, args=(c, a), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def play_it(path, target):
    config, ranges, steps = parse(path)
    addrs = addresses(config, ranges)
    play = Play(ranges)
    serve(play, addrs)
    host, port = target.rsplit(":", 1)
    last, failed, checks = None, 0, 0
    for s in steps:
        with play.lock:
            play.step = s["id"]
        if s["type"] == "QUERY":
            e = s["entries"][0]
            name, cls, typ = rrs(e.question(), "QUESTION")[0]
            q = dns.message.make_query(name, typ, use_edns=0 if e.do() else None, want_dnssec=e.do())
            q.flags = e.flags() or dns.flags.RD
            last = None
            for _ in range(2):
                try:
                    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    c.bind(("127.0.0.1", 0))
                    c.settimeout(6)
                    c.sendto(q.to_wire(), (host, int(port)))
                    w, _ = c.recvfrom(65535)
                    last = dns.message.from_wire(w)
                    if last.flags & dns.flags.TC:
                        t = socket.create_connection((host, int(port)), timeout=6, source_address=("127.0.0.1", 0))
                        wire = q.to_wire()
                        t.sendall(struct.pack("!H", len(wire)) + wire)
                        n = struct.unpack("!H", t.recv(2, socket.MSG_WAITALL))[0]
                        last = dns.message.from_wire(t.recv(n, socket.MSG_WAITALL))
                        t.close()
                    break
                except Exception:
                    continue
        elif s["type"] == "CHECK_ANSWER":
            checks += 1
            e = s["entries"][0]
            if last is None:
                failed += 1
                print("  step %d: no answer" % s["id"])
            elif not matches(e, last, query_side=False):
                failed += 1
                print("  step %d: got %s" % (s["id"], last.to_text().replace("\n", " | ")[:int(os.environ.get("RPL_SHOW", "600"))]))
    print("checks %d failed %d" % (checks, failed))
    return 0 if failed == 0 and checks > 0 else 1


if __name__ == "__main__":
    if sys.argv[1] == "config":
        print(config_of(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(play_it(sys.argv[2], sys.argv[3]))
