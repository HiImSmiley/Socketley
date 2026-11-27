#!/usr/bin/env python3
"""What a client that means harm sends an HTTP port, for test_http_request_bounds.sh.

  heads <port> <n> <secs> [from]   n connections, half a request head on each, a byte more every second for <secs>;
                                   prints how many the server closed.
  idle <port> <n> <secs> [from]    n connections that send nothing; prints how many the server closed within <secs>.
  body <port> <n> <bytes> <hold> <head lines...>
                                   n connections, each a request with Content-Length <bytes> and all of its body but
                                   the last byte; prints "<count> <answered status or none> <closed or open>" for each
                                   outcome, then keeps the connections for <hold> seconds.
  kept <port> <n> [from]           n connections one after the other, each a whole GET /-/healthy answered and the
                                   connection kept; then a second request on each. Prints how many answered both.
  split <port> <bytes> <head lines...>
                                   one POST whose body comes in two halves a moment apart; prints the status.
The request line of body and split is the first head line.
"""
import socket
import sys
import time


def dial(port, source=None):
    s = socket.socket()
    if source:
        s.bind((source, 0))
    s.settimeout(5)
    s.connect(("127.0.0.1", port))
    return s


def closed(s):
    """Whether the server has closed the connection, without waiting."""
    s.setblocking(False)
    try:
        return s.recv(65536) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True


def heads(port, n, secs, source):
    cs = []
    for _ in range(n):
        try:
            s = dial(port, source)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-a: ")
            cs.append(s)
        except OSError:
            pass
    gone = set()
    end = time.time() + secs
    while time.time() < end:
        time.sleep(1)
        for i, s in enumerate(cs):
            if i in gone:
                continue
            try:
                s.setblocking(True)
                s.settimeout(1)
                s.sendall(b"a")
            except OSError:
                gone.add(i)
                continue
            if closed(s):
                gone.add(i)
    print(len(gone) + n - len(cs))


def idle(port, n, secs, source):
    cs = []
    refused = 0
    for _ in range(n):
        try:
            cs.append(dial(port, source))
        except OSError:
            refused += 1
    time.sleep(secs)
    print(refused + sum(1 for s in cs if closed(s)))


def status_of(s, wait):
    s.setblocking(True)
    s.settimeout(wait)
    got = b""
    try:
        while b"\r\n" not in got:
            piece = s.recv(4096)
            if not piece:
                break
            got += piece
    except OSError:
        pass
    parts = got.split(b" ")
    return parts[1].decode() if len(parts) > 1 and got.startswith(b"HTTP/1.1 ") else "none"


def body(port, n, size, hold, lines):
    head = ("\r\n".join(lines) + "\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % size).encode()
    chunk = b"x" * 65536
    cs = []
    for _ in range(n):
        s = dial(port)
        s.settimeout(10)
        s.sendall(head)
        # A server that judges the head answers now; one that waits for the body is sent all of it but a byte.
        early = status_of(s, 0.3)
        if early == "none":
            try:
                s.settimeout(10)
                left = size - 1
                while left > 0:
                    s.sendall(chunk[:min(left, len(chunk))])
                    left -= min(left, len(chunk))
            except OSError:
                pass
        cs.append((s, early))
    time.sleep(1)
    seen = {}
    for s, early in cs:
        st = early if early != "none" else status_of(s, 0.2)
        key = "%s %s" % (st, "closed" if st != "none" or closed(s) else "open")
        seen[key] = seen.get(key, 0) + 1
    for key in sorted(seen):
        print(seen[key], key)
    sys.stdout.flush()
    time.sleep(hold)


def kept(port, n, source):
    ask = b"GET /-/healthy HTTP/1.1\r\nHost: x\r\n\r\n"
    def answered(s):
        s.setblocking(True)
        s.settimeout(3)
        got = b""
        try:
            while b"\r\n\r\n" not in got or len(got) < got.index(b"\r\n\r\n") + 4 + length_of(got):
                piece = s.recv(65536)
                if not piece:
                    return False
                got += piece
        except OSError:
            return False
        return got.startswith(b"HTTP/1.1 200")
    def length_of(got):
        for line in got.split(b"\r\n\r\n")[0].split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                return int(line.split(b":")[1])
        return 0
    cs = []
    for _ in range(n):
        try:
            s = dial(port, source)
            s.sendall(ask)
            cs.append(s if answered(s) else None)
        except OSError:
            cs.append(None)
    both = 0
    for s in cs:
        if s is None:
            continue
        try:
            s.sendall(ask)
            both += answered(s)
        except OSError:
            pass
    print(both)


def split(port, size, lines):
    head = ("\r\n".join(lines) + "\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % size).encode()
    payload = sys.stdin.buffer.read()
    assert len(payload) == size, (len(payload), size)
    s = dial(port)
    s.sendall(head + payload[: size // 2])
    time.sleep(0.5)
    s.sendall(payload[size // 2:])
    print(status_of(s, 5))


def main():
    what, port = sys.argv[1], int(sys.argv[2])
    if what == "heads":
        heads(port, int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] if len(sys.argv) > 5 else None)
    elif what == "idle":
        idle(port, int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] if len(sys.argv) > 5 else None)
    elif what == "body":
        body(port, int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6:])
    elif what == "kept":
        kept(port, int(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else None)
    elif what == "split":
        split(port, int(sys.argv[3]), sys.argv[4:])


main()
