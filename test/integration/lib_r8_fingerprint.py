#!/usr/bin/env python3
# lib_r8_fingerprint.py populate|read|dumprestore <port>: every newer type a cache holds, written, read back whole, or
# moved through DUMP and RESTORE.
#
#   populate     writes keys of every newer type (JSON, TS with a rule, the five probabilistic types, a vector set with
#                attributes, an FT index and its documents, an array, field and member deadlines, a stream and group)
#   read         prints one line a key, sorted: its type and everything a client can read of it, deadlines included
#   dumprestore  DUMPs every key, deletes it, RESTOREs it with its deadline, and says how many it moved
#
# Every key carries a {p} hash tag, so on --shards it lives on one shard and the multi-key reads stay legal; the
# index's documents are the exception, spread on purpose so the search gathers from every shard.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib_resp_cases import Conn, Err, norm

DEADLINE_MS = 4102444800000   # 2100-01-01, absolute so a reading does not move with the clock


def populate(c):
    w = lambda *a: c.cmd(*a)
    w("JSON.SET", "{p}j", "$", '{"a":1,"b":[1,2,{"c":"x"}],"d":{"e":null,"f":true},"g":3.25}')
    w("JSON.SET", "{p}j2", "$", "[1,2,3]")
    w("TS.CREATE", "{p}t", "RETENTION", "0", "LABELS", "kind", "m", "host", "h1")
    w("TS.CREATE", "{p}tagg", "LABELS", "kind", "agg")
    w("TS.CREATERULE", "{p}t", "{p}tagg", "AGGREGATION", "avg", "10")
    for i in range(1, 40):
        w("TS.ADD", "{p}t", str(i * 3), str(i * 1.5))
    w("BF.RESERVE", "{p}bf", "0.01", "1000")
    w("CF.RESERVE", "{p}cf", "1000")
    w("CMS.INITBYDIM", "{p}cm", "50", "4")
    w("TOPK.RESERVE", "{p}tk", "5", "50", "4", "0.9")
    w("TDIGEST.CREATE", "{p}td", "COMPRESSION", "100")
    for i in range(60):
        it = "i%d" % i
        w("BF.ADD", "{p}bf", it)
        w("CF.ADD", "{p}cf", it)
        w("CMS.INCRBY", "{p}cm", it, str(i % 7 + 1))
        w("TOPK.INCRBY", "{p}tk", "i%d" % (i % 9), str(i % 5 + 1))
        w("TDIGEST.ADD", "{p}td", str(i * 0.5))
    for i in range(20):
        w("VADD", "{p}v", "VALUES", "3", str(i), str(i % 4), str(-i), "e%d" % i, "SETATTR", '{"n":%d}' % i)
    w("FT.CREATE", "idx", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "title", "TEXT", "SORTABLE", "n", "NUMERIC",
      "tag", "TAG")
    for i in range(12):
        w("HSET", "doc:%d" % i, "title", "hello world %d" % i, "n", str(i), "tag", "t%d" % (i % 3))
    w("ARSET", "{p}a", "0", "x", "y", "z")
    w("ARSET", "{p}a", "100", "far")
    w("HSET", "{p}h", "f1", "1", "f2", "2", "f3", "3")
    w("HPEXPIREAT", "{p}h", str(DEADLINE_MS), "FIELDS", "2", "f1", "f3")
    w("SADD", "{p}s", "m1", "m2", "m3")
    w("SPEXPIREAT", "{p}s", str(DEADLINE_MS), "MEMBERS", "1", "m2")
    w("SET", "{p}str", "v", "PXAT", str(DEADLINE_MS))
    for i in range(1, 6):
        w("XADD", "{p}x", "%d-1" % i, "f", "v%d" % i)
    w("XGROUP", "CREATE", "{p}x", "g", "0")
    w("XREADGROUP", "GROUP", "g", "alice", "COUNT", "2", "STREAMS", "{p}x", ">")


def reads(c, k, t):
    r = lambda *a: norm(c.cmd(*a))
    out = [("pexpiretime", r("PEXPIRETIME", k))]
    if t == "ReJSON-RL":
        out += [("get", r("JSON.GET", k)), ("types", r("JSON.TYPE", k, "$..*"))]
    elif t == "TSDB-TYPE":
        info = c.cmd("TS.INFO", k)
        info = dict(zip(info[::2], info[1::2])) if isinstance(info, list) else dict(info)
        out += [("range", r("TS.RANGE", k, "-", "+")), ("labels", norm(info.get("labels"))),
                ("rules", norm(info.get("rules"))), ("retention", norm(info.get("retentionTime"))),
                ("source", norm(info.get("sourceKey")))]
    elif t == "MBbloom--":
        out += [("info", r("BF.INFO", k)), ("exists", r("BF.MEXISTS", k, "i0", "i33", "i59", "no1", "no2"))]
    elif t == "MBbloomCF":
        out += [("info", r("CF.INFO", k)), ("count", [r("CF.COUNT", k, x) for x in ("i0", "i30", "no")])]
    elif t == "CMSk-TYPE":
        out += [("info", r("CMS.INFO", k)), ("query", r("CMS.QUERY", k, "i0", "i6", "i59", "no"))]
    elif t == "TopK-TYPE":
        out += [("info", r("TOPK.INFO", k)), ("list", r("TOPK.LIST", k, "WITHCOUNT"))]
    elif t == "TDIS-TYPE":
        out += [("info", r("TDIGEST.INFO", k)), ("q", r("TDIGEST.QUANTILE", k, "0", "0.5", "0.9", "1"))]
    elif t == "vectorset":
        out += [("card", r("VCARD", k)), ("dim", r("VDIM", k)),
                ("emb", [r("VEMB", k, "e%d" % i) for i in range(20)]),
                ("attr", [r("VGETATTR", k, "e%d" % i) for i in range(20)])]
    elif t == "array":
        out += [("len", r("ARLEN", k)), ("count", r("ARCOUNT", k)), ("range", r("ARGETRANGE", k, "0", "120"))]
    elif t == "hash":
        f = sorted(x for x in c.cmd("HKEYS", k))
        out += [("fields", [(x, norm(c.cmd("HGET", k, x))) for x in f]),
                ("deadlines", r("HPEXPIRETIME", k, "FIELDS", str(len(f)), *f))]
    elif t == "set":
        m = sorted(c.cmd("SMEMBERS", k))
        out += [("members", m), ("deadlines", r("SPEXPIRETIME", k, "MEMBERS", str(len(m)), *m))]
    elif t == "stream":
        out += [("entries", r("XRANGE", k, "-", "+")), ("groups", r("XINFO", "GROUPS", k)),
                ("pending", [(e[0], e[1], e[3]) for e in c.cmd("XPENDING", k, "g", "-", "+", "10")])]   # idle is a clock
    else:
        out += [("value", r("DUMP", k) if t != "string" else r("GET", k))]
    return out


def read(c):
    keys = []
    cur = "0"
    while True:
        cur, part = c.cmd("SCAN", cur, "COUNT", "1000")
        keys += part
        if cur == "0":
            break
    for k in sorted(keys):
        t = c.cmd("TYPE", k)
        print(k, t, reads(c, k, t))
    for ix in sorted(c.cmd("FT._LIST")):
        info = c.cmd("FT.INFO", ix)
        info = dict(zip(info[::2], info[1::2])) if isinstance(info, list) else dict(info)
        print("index", ix, "docs", norm(info.get("num_docs")), "attrs", norm(info.get("attributes")))
        print("search", ix, norm(c.cmd("FT.SEARCH", ix, "hello", "SORTBY", "n", "ASC", "LIMIT", "0", "20")))
        print("search", ix, norm(c.cmd("FT.SEARCH", ix, "@tag:{t1}", "SORTBY", "n", "DESC", "NOCONTENT")))


def dumprestore(c):
    keys = []
    cur = "0"
    while True:
        cur, part = c.cmd("SCAN", cur, "COUNT", "1000")
        keys += part
        if cur == "0":
            break
    moved = 0
    for k in keys:
        ttl = c.cmd("PEXPIRETIME", k)
        c.send("DUMP", k)
        blob = raw_bulk(c)
        if blob is None:
            print("no dump", k)
            continue
        c.cmd("DEL", k)
        r = c.cmd("RESTORE", k, str(ttl if ttl > 0 else 0), blob, *(["ABSTTL"] if ttl > 0 else []))
        if r != "OK":
            print("restore", k, r)
            continue
        moved += 1
    print("moved", moved, "of", len(keys))


def raw_bulk(c):
    # DUMP's payload as bytes, which the reader would decode as text; an error or a nil is None.
    l = c.line()
    if l[:1] != b"$" or int(l[1:]) < 0:
        return None
    return c.nbytes(int(l[1:]))


def main():
    what, port = sys.argv[1], int(sys.argv[2])
    c = Conn(port)
    if what == "populate":
        populate(c)
        print("populated")
    elif what == "read":
        read(c)
    elif what == "dumprestore":
        dumprestore(c)


if __name__ == "__main__":
    main()
