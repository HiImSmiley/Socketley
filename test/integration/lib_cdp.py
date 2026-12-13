"""A headless Chrome driven over the DevTools protocol, with the standard library alone: a WebSocket client of its own,
one browser connection, and pages attached to it as flat sessions.

    with Chrome(path) as c:
        page = c.page("about:blank")
        page.call("Page.navigate", url=...)

Every page it opens is closed again, and the browser is stopped by its own process id.
"""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.parse


def find_chrome():
    import glob
    import pwd
    env = os.environ.get("SOCKETLEY_TEST_CHROME")
    if env == "none":
        return None
    if env:
        return env
    for n in ("chrome-headless-shell", "chromium", "chromium-browser", "google-chrome"):
        p = shutil.which(n)
        if p:
            return p
    home = pwd.getpwuid(os.getuid()).pw_dir
    found = sorted(glob.glob(home + "/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"))
    return found[-1] if found else None


class WebSocket:
    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
                           % (u.path or "/", u.hostname, u.port, key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            b = self.sock.recv(1)
            if not b:
                raise ConnectionError("the browser closed the WebSocket before answering")
            head += b
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise ConnectionError(head.decode(errors="replace"))
        self.buf = b""

    def send(self, text):
        data = text.encode()
        n = len(data)
        hdr = bytes([0x81])
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.sock.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        while len(self.buf) < n:
            b = self.sock.recv(65536)
            if not b:
                raise ConnectionError("the browser closed the WebSocket")
            self.buf += b
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        msg = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            payload = self._read(n)
            op = b0 & 0x0F
            if op == 8:
                raise ConnectionError("the browser closed the WebSocket")
            if op in (9, 10):
                continue
            msg += payload
            if b0 & 0x80:
                return msg.decode()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Page:
    def __init__(self, chrome, target, session):
        self.chrome, self.target, self.session = chrome, target, session

    def call(self, method, **params):
        return self.chrome.call(method, session=self.session, **params)

    def js(self, expr, await_promise=False):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=await_promise)
        if "exceptionDetails" in r:
            raise RuntimeError("the page's script failed: %s" % json.dumps(r["exceptionDetails"])[:400])
        return r.get("result", {}).get("value")

    def wait(self, expr, seconds=15):
        """Until `expr` is true in the page, through its navigations; its last value."""
        end = time.time() + seconds
        last = None
        while time.time() < end:
            try:
                last = self.js(expr)
                if last:
                    return last
            except RuntimeError:
                pass
            time.sleep(0.1)
        return last

    def url(self):
        return self.js("location.href")

    def close(self):
        self.chrome.call("Target.closeTarget", targetId=self.target)
        self.chrome.pages.remove(self)


class Chrome:
    def __init__(self, path):
        self.dir = tempfile.mkdtemp(prefix="skl-cdp-")
        args = [path, "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0",
                "--user-data-dir=" + self.dir, "about:blank"]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port_file = os.path.join(self.dir, "DevToolsActivePort")
        end = time.time() + 20
        while not os.path.exists(port_file) or len(open(port_file).read().split("\n")) < 2:
            if time.time() > end or self.proc.poll() is not None:
                self.stop()
                raise RuntimeError("the browser did not open its DevTools port")
            time.sleep(0.05)
        port, path_ = open(port_file).read().split("\n")[:2]
        self.ws = WebSocket("ws://127.0.0.1:%s%s" % (port, path_))
        self.next_id = 0
        self.events = []
        self.pages = []

    def call(self, method, session=None, **params):
        self.next_id += 1
        mid = self.next_id
        msg = {"id": mid, "method": method, "params": params}
        if session:
            msg["sessionId"] = session
        self.ws.send(json.dumps(msg))
        while True:
            r = json.loads(self.ws.recv())
            if r.get("id") == mid:
                if "error" in r:
                    raise RuntimeError("%s: %s" % (method, r["error"].get("message")))
                return r.get("result", {})
            self.events.append(r)

    def page(self, url="about:blank"):
        target = self.call("Target.createTarget", url=url)["targetId"]
        session = self.call("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
        p = Page(self, target, session)
        self.pages.append(p)
        return p

    def stop(self):
        for p in list(getattr(self, "pages", [])):
            try:
                p.close()
            except Exception:
                pass
        if getattr(self, "ws", None):
            self.ws.close()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.stop()
