#!/usr/bin/env python3
# Not a test: a backend whose answer is what the request's path names, for the proxy tests that need one that cuts an
# answer short, frames it two ways or says close and stays.  argv: port, log; each request read is logged as
# "method path".
import socket, sys, threading, time
port, log = int(sys.argv[1]), sys.argv[2]
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(256)
lock = threading.Lock()
def ok(c, body, extra=b""):
    c.sendall(b"HTTP/1.1 200 OK\r\n" + extra + b"Content-Length: %d\r\n\r\n" % len(body) + body)
def serve(c):
    buf = b""
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d: return
                buf += d
            head, buf = buf.split(b"\r\n\r\n", 1)
            method, target = head.split(b"\r\n")[0].split(b" ")[:2]
            p = target.split(b"?")[0]
            with lock:
                with open(log, "a") as f: f.write("%s %s\n" % (method.decode(), p.decode()))
            H = b"HTTP/1.1 200 OK\r\n"
            # Cut short: the sender ends before the length it framed the answer by.
            if p == b"/chunk-cut": c.sendall(H + b"Transfer-Encoding: chunked\r\n\r\n10000\r\n" + b"z" * 65536 + b"\r\n10000\r\n" + b"z" * 100); return
            if p == b"/cl-cut": c.sendall(H + b"Content-Length: 100\r\n\r\nshort"); return
            # Whole, ended by the close: a body larger than a client's HTTP/2 window.
            if p == b"/close-big": c.sendall(H + b"\r\n" + b"y" * 20000000); return
            if p == b"/close-small": c.sendall(H + b"\r\nwhole\n"); return
            if p == b"/say-close-stay": ok(c, b"said close\n", b"Connection: close\r\n"); time.sleep(30); return
            # A head two readers frame differently, or no reader frames at all.
            if p == b"/te-cl": c.sendall(H + b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"); continue
            if p == b"/cl-cl": c.sendall(H + b"Content-Length: 3\r\nContent-Length: 5\r\n\r\nhello"); continue
            if p == b"/cl-plus": c.sendall(H + b"Content-Length: +5\r\n\r\nhello"); continue
            if p == b"/fold": c.sendall(H + b"X-A: a\r\n b\r\nContent-Length: 5\r\n\r\nhello"); continue
            if p == b"/pseudo": c.sendall(H + b":status: 500\r\nContent-Length: 5\r\n\r\nhello"); continue
            if p == b"/status-99": c.sendall(b"HTTP/1.1 99 X\r\nContent-Length: 5\r\n\r\nhello"); continue
            if p == b"/chunk-bad": c.sendall(H + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nZZ\r\nxx\r\n0\r\n\r\n"); time.sleep(30); return
            # Sound, and unusual: these pass.
            if p == b"/trailers": c.sendall(H + b"Transfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n5\r\nhello\r\n0\r\nX-T: v\r\n\r\n"); continue
            if p == b"/early-hints": c.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"); time.sleep(0.1); ok(c, b"hinted\n"); continue
            if p == b"/long-head": ok(c, b"long\n", b"X-Pad: " + b"p" * 20000 + b"\r\n"); return
            if p == b"/no-content-length": c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 6\r\n\r\n"); continue
            if p == b"/tab-value": ok(c, b"tab\n", b"X-Tab: v\t\r\n"); continue
            ok(c, b"ok " + p + b"\n")
    except (OSError, ValueError):
        pass
    finally:
        try: c.close()
        except OSError: pass
while True:
    s, _ = srv.accept()
    threading.Thread(target=serve, args=(s,), daemon=True).start()
