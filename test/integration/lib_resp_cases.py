#!/usr/bin/env python3
# Command lines checked against replies recorded from redis-server 8.12.2, in RESP2 and RESP3.
#
#   lib_resp_cases.py record <port> <gold.jsonl> <case files...>   -- run against Redis, write the gold
#   lib_resp_cases.py check  <port> <gold.jsonl> [--proto 2|3] [--alt <gold.jsonl>] [--redirect]
#
# A case file holds one command a line (shell quoting).  "---" starts a fresh keyspace (FLUSHALL), "#" is a comment.
# A line prefixed "~" compares only the reply's shape, "?" nothing, "=" its top-level elements in any order, "%" its
# top-level pairs in any order (a RESP2 map).  After the mode a backslash decodes C escapes in the arguments, and two
# send each \xHH as that one byte.  The gold keeps a 64-bit digest of each reply, recorded twice and left unchecked
# where the two differed.  With --alt a line also passes on the reply a second gold recorded for it: a sharded cache
# is held to Redis Cluster's answers (CROSSSLOT where its keys span slots) or, where it crosses shards instead, to
# a single Redis's.  With --redirect a blocking command answered with the sharded cache's redirect to its key's owner
# (as Redis Cluster answers MOVED) is counted apart, and RESULT names how many were.
import hashlib, json, os, shlex, socket, sys


class Err(str): pass
class Push(list): pass
class RSet(list): pass
class Map(dict): pass
class Dbl(float): pass
class Big(int): pass
class Verbatim(str): pass


class Conn:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port))
        self.s.settimeout(30)
        self.buf = b""

    def send(self, *args):
        out = [b"*%d\r\n" % len(args)]
        for a in args:
            if not isinstance(a, bytes):
                a = str(a).encode()
            out.append(b"$%d\r\n%s\r\n" % (len(a), a))
        self.s.sendall(b"".join(out))

    def _fill(self, n):
        while len(self.buf) < n:
            d = self.s.recv(1 << 20)
            if not d:
                raise EOFError
            self.buf += d

    def line(self):
        while b"\r\n" not in self.buf:
            d = self.s.recv(1 << 20)
            if not d:
                raise EOFError
            self.buf += d
        l, _, self.buf = self.buf.partition(b"\r\n")
        return l

    def nbytes(self, n):
        self._fill(n + 2)
        b = self.buf[:n]
        self.buf = self.buf[n + 2:]
        return b

    def read(self):
        l = self.line()
        t, rest = l[:1], l[1:]
        if t == b"+": return rest.decode(errors="replace")
        if t == b"-": return Err(rest.decode(errors="replace"))
        if t == b":": return int(rest)
        if t == b"$":
            n = int(rest)
            return None if n < 0 else self.nbytes(n).decode(errors="replace")
        if t == b"=": return Verbatim(self.nbytes(int(rest)).decode(errors="replace"))
        if t == b"!": return Err(self.nbytes(int(rest)).decode(errors="replace"))
        if t in (b"*", b"~", b">"):
            n = int(rest)
            if n < 0:
                return None
            v = [self.read() for _ in range(n)]
            return Push(v) if t == b">" else RSet(v) if t == b"~" else v
        if t in (b"%", b"|"):
            m = Map()
            for _ in range(int(rest)):
                k = self.read()
                m[k if not isinstance(k, list) else tuple(map(str, k))] = self.read()
            return self.read() if t == b"|" else m
        if t == b"_": return None
        if t == b",": return Dbl(float(rest))
        if t == b"#": return rest == b"t"
        if t == b"(": return Big(int(rest))
        raise ValueError(l)

    def cmd(self, *args):
        self.send(*args)
        return self.read()


def norm(v, shape=False):
    if shape:
        if isinstance(v, list): return [type(v).__name__] + [norm(x, True) for x in v]
        if isinstance(v, dict): return {"map": len(v)}
        return type(v).__name__
    if isinstance(v, Err): return "ERR:" + str(v)
    # A query's execution_time is a clock reading, compared by its presence only.
    if isinstance(v, dict):
        return {str(k): ("time",) if str(k) == "execution_time" else norm(x) for k, x in v.items()}
    if isinstance(v, list):
        out = [type(v).__name__] + [norm(x) for x in v]
        for i in range(1, len(out) - 1):
            if out[i] == ("str", "execution_time"):
                out[i + 1] = ("time",)
        return out
    # A NaN equals no NaN, so it is compared by its name.
    if isinstance(v, float) and v != v: return (type(v).__name__, "nan")
    return (type(v).__name__, v)


def canon(x):
    # A map's pairs in a fixed order, as a map compares: two maps with the same pairs are one map.
    if isinstance(x, dict): return ("map", sorted((repr(k), canon(y)) for k, y in x.items()))
    if isinstance(x, list): return [canon(y) for y in x]
    return x


def key(mode, v):
    n = norm(v, mode == "~")
    if mode == "=":
        def deep(x):
            if isinstance(x, list): return x[:1] + sorted(repr(deep(y)) for y in x[1:])
            if isinstance(x, dict): return {k: deep(y) for k, y in x.items()}
            return x
        n = deep(n)
    if mode == "%" and isinstance(n, list):
        n = n[:1] + sorted(repr(n[i:i + 2]) for i in range(1, len(n), 2))
    return repr(canon(n))


def parse(line):
    mode = ""
    if line[0] in "~?=%":
        mode, line = line[0], line[1:]
    esc = line[:1] == "\\"
    if esc: line = line[1:]
    raw = esc and line[:1] == "\\"
    if raw: line = line[1:]
    args = shlex.split(line)
    if esc: args = [a.encode("latin-1", "backslashreplace").decode("unicode_escape") for a in args]
    if raw: args = [a.encode("latin-1") for a in args]
    return mode, args


def digest(k):
    # A reply's comparison form, as 64 bits: the gold holds this rather than replies a series range makes megabytes of.
    return hashlib.blake2b(k.encode(), digest_size=8).hexdigest()


def record_once(port, files):
    # Every line's reply in RESP2 and in RESP3, each protocol on a connection of its own, file by file.
    out = {}
    order = []
    for proto in (2, 3):
        c = Conn(port)
        if proto == 3: c.cmd("HELLO", "3")
        for f in files:
            c.cmd("FLUSHALL")
            for ln, line in enumerate(open(f), 1):
                line = line.rstrip("\n")
                if not line.strip() or line.lstrip().startswith("#"): continue
                at = (os.path.basename(f), ln)
                rec = out.get(at)
                if rec is None:
                    rec = out[at] = {"f": at[0], "n": ln, "line": line}
                    order.append(at)
                if line.strip() == "---":
                    c.cmd("FLUSHALL")
                    continue
                mode, args = parse(line)
                rec["h%d" % proto] = digest(key(mode, c.cmd(*args)))
            c.cmd("FLUSHALL")
    return [out[a] for a in order]


def record(port, gold, files):
    # Twice, and a line whose reply moved between the two (a clock, a random member) is kept unchecked.
    a, b = record_once(port, files), record_once(port, files)
    unstable = 0
    with open(gold, "w") as out:
        for x, y in zip(a, b):
            for h in ("h2", "h3"):
                if h in x and x[h] != y.get(h):
                    x[h] = None
                    unstable += 1
            out.write(json.dumps(x, separators=(",", ":")) + "\n")
    print("recorded %d lines, %d replies unstable" % (len(a), unstable))


# The verbs that wait, and the refusal a sharded cache gives one sent to a shard that does not own its key.
BLOCKING = {"blpop", "brpop", "blmove", "blmpop", "brpoplpush", "bzpopmin", "bzpopmax", "bzmpop", "xread", "xreadgroup",
            "ts.read", "wait", "waitaof"}
REDIRECT = "ERR a blocking command waits on the shard that owns its keys"


def check(port, gold, protos, alt, redirect=False):
    bad = total = redirected = 0
    recs = [json.loads(l) for l in open(gold)]
    other = {}
    if alt:
        for l in open(alt):
            r = json.loads(l)
            other[(r["f"], r["n"])] = r
    for proto in protos:
        c = Conn(port)
        if proto == 3: c.cmd("HELLO", "3")
        cur = None
        for r in recs:
            # Each file starts from an empty keyspace, as it was recorded.
            if r["f"] != cur:
                c.cmd("FLUSHALL")
                cur = r["f"]
            line = r["line"]
            if line.strip() == "---":
                c.cmd("FLUSHALL")
                continue
            mode, args = parse(line)
            got = c.cmd(*args)
            total += 1
            want = r.get("h%d" % proto)
            if mode == "?" or want is None: continue
            k = key(mode, got)
            if digest(k) == want: continue
            if digest(k) == other.get((r["f"], r["n"]), {}).get("h%d" % proto): continue
            if redirect and args and args[0].lower() in BLOCKING and isinstance(got, Err) and got.startswith(REDIRECT):
                redirected += 1
                print("  RESP%d %s:%d  %s\n     redirected to its key's owner" % (proto, r["f"], r["n"], line))
                continue
            bad += 1
            print("  RESP%d %s:%d  %s\n     got:  %s" % (proto, r["f"], r["n"], line, k[:300]))
        c.cmd("FLUSHALL")
    if redirect:
        print("RESULT %d %d %d" % (total - bad - redirected, total, redirected))
    else:
        print("RESULT %d %d" % (total - bad, total))
    return bad == 0


def main():
    a = sys.argv[1:]
    if a[0] == "record":
        record(int(a[1]), a[2], a[3:])
        return 0
    protos, alt, redirect = [2, 3], None, False
    rest = a[3:]
    i = 0
    while i < len(rest):
        if rest[i] == "--proto":
            protos = [int(rest[i + 1])]
            i += 2
        elif rest[i] == "--alt":
            alt = rest[i + 1]
            i += 2
        elif rest[i] == "--redirect":
            redirect = True
            i += 1
        else:
            i += 1
    return 0 if check(int(a[1]), a[2], protos, alt, redirect) else 1


if __name__ == "__main__":
    sys.exit(main())
