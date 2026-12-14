#!/usr/bin/env python3
# lib_resp3_push.py <port>: the RESP3 pushes a client gets for the newer types, one line each, in the order they come.
# A tracking client reads each key and is told when another connection writes it; a subscriber to every keyspace and
# keyevent channel hears what each write announces.  The same script run against redis-server 8.12.2 gave the gold.
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib_resp_cases import Conn, Err, Push, norm

# The key, its setup, a read that tracks it, and a write that changes it.
CASES = [
    ("j", [["JSON.SET", "j", "$", '{"a":1,"b":[1,2]}']], ["JSON.GET", "j", "$.a"], ["JSON.NUMINCRBY", "j", "$.a", "1"]),
    ("j", [], ["JSON.TYPE", "j", "$.b"], ["JSON.ARRAPPEND", "j", "$.b", "3"]),
    ("j", [], ["JSON.GET", "j"], ["JSON.DEL", "j", "$.a"]),
    ("t", [["TS.CREATE", "t"]], ["TS.GET", "t"], ["TS.ADD", "t", "1", "1.5"]),
    ("t", [], ["TS.RANGE", "t", "-", "+"], ["TS.DEL", "t", "0", "10"]),
    ("bf", [["BF.RESERVE", "bf", "0.01", "100"]], ["BF.EXISTS", "bf", "x"], ["BF.ADD", "bf", "x"]),
    ("cf", [["CF.RESERVE", "cf", "100"]], ["CF.EXISTS", "cf", "x"], ["CF.ADD", "cf", "x"]),
    ("cf", [], ["CF.COUNT", "cf", "x"], ["CF.DEL", "cf", "x"]),
    ("cm", [["CMS.INITBYDIM", "cm", "10", "2"]], ["CMS.QUERY", "cm", "a"], ["CMS.INCRBY", "cm", "a", "1"]),
    ("tk", [["TOPK.RESERVE", "tk", "3"]], ["TOPK.LIST", "tk"], ["TOPK.ADD", "tk", "a"]),
    ("td", [["TDIGEST.CREATE", "td"]], ["TDIGEST.MIN", "td"], ["TDIGEST.ADD", "td", "1"]),
    ("td", [], ["TDIGEST.MAX", "td"], ["TDIGEST.RESET", "td"]),
    ("v", [["VADD", "v", "VALUES", "2", "1", "2", "e"]], ["VCARD", "v"], ["VADD", "v", "VALUES", "2", "3", "4", "f"]),
    ("v", [], ["VEMB", "v", "e"], ["VREM", "v", "e"]),
    ("v", [], ["VGETATTR", "v", "f"], ["VSETATTR", "v", "f", '{"x":1}']),
    ("h", [["HSET", "h", "f", "1", "g", "2"]], ["HGET", "h", "f"], ["HEXPIRE", "h", "100", "FIELDS", "1", "f"]),
    ("h", [], ["HTTL", "h", "FIELDS", "1", "f"], ["HPERSIST", "h", "FIELDS", "1", "f"]),
    ("h", [], ["HGETALL", "h"], ["HSETEX", "h", "EX", "100", "FIELDS", "1", "g", "3"]),
    ("h", [], ["HLEN", "h"], ["HGETDEL", "h", "FIELDS", "1", "g"]),
    ("a", [["ARSET", "a", "0", "x"]], ["ARGET", "a", "0"], ["ARSET", "a", "1", "y"]),
    ("a", [], ["ARLEN", "a"], ["ARDEL", "a", "0"]),
    ("s", [["SADD", "s", "m", "n"]], ["SISMEMBER", "s", "m"], ["SEXPIRE", "s", "100", "MEMBERS", "1", "m"]),
]


def drain(c):
    # The pushes queued before a PING's answer: every one the server sent ahead of it.
    c.send("PING")
    out = []
    while True:
        v = c.read()
        if isinstance(v, Push):
            out.append(v)
            continue
        return out


def main():
    port = int(sys.argv[1])
    w = Conn(port)
    w.cmd("FLUSHALL")
    w.cmd("CONFIG", "SET", "notify-keyspace-events", "KEA")
    t = Conn(port)
    t.cmd("HELLO", "3")
    print("tracking", norm(t.cmd("CLIENT", "TRACKING", "ON")))
    s = Conn(port)
    s.cmd("HELLO", "3")
    s.send("PSUBSCRIBE", "__keyspace@0__:*", "__keyevent@0__:*")
    print("subscribe", [norm(s.read()) for _ in range(2)])
    for k, setup, read, write in CASES:
        for c in setup:
            w.cmd(*c)
        drain(s)
        drain(t)
        r = t.cmd(*read)
        print("read", " ".join(read), "->", "error" if isinstance(r, Err) else "ok")
        print("write", " ".join(write), "->", norm(w.cmd(*write)))
        for p in drain(t):
            print("  tracking", norm(p))
        for p in drain(s):
            print("  keyspace", norm(p))
    w.cmd("CONFIG", "SET", "notify-keyspace-events", "")
    w.cmd("FLUSHALL")


if __name__ == "__main__":
    main()
