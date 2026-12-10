"""A Postgres client written out over a raw socket, for what libpq and psycopg hide: the SQLSTATE of a refused sign-in,
CopyFail sent by hand, a connection cut in the middle of a COPY.  Only ever imported (PYTHONPATH=test/integration).

    c = Raw(port, user, password, db)       # signs in with SCRAM-SHA-256; c.refused holds the SQLSTATE if it was not
    rows, err = c.query("SELECT 1")         # rows as lists of text (None for NULL), err the SQLSTATE or None
    c.copy_in("COPY t FROM STDIN", [b"1\\tx\\n"], fail="why")   # CopyFail instead of CopyDone; answers the SQLSTATE
    rows, err = c.extended("SELECT $1::int", [b"\\0\\0\\0\\1"], binary_params=True, binary_results=True)
    c.columns                               # the names of the last RowDescription's columns
"""
import base64, hashlib, hmac, os, socket, struct


def _msg(t, body):
    return t + struct.pack("!I", len(body) + 4) + body


class Raw:
    def __init__(self, port, user, password, db, host="127.0.0.1", timeout=10):
        self.s = socket.create_connection((host, port), timeout)
        self.s.settimeout(timeout)
        self.refused = None
        self.columns = []
        body = struct.pack("!I", 196608) + b"user\0" + user.encode() + b"\0database\0" + db.encode() + b"\0\0"
        self.s.sendall(struct.pack("!I", len(body) + 4) + body)
        t, b = self.read()
        if t == b"E":
            self.refused = self.sqlstate(b)
            return
        if t != b"R" or struct.unpack("!I", b[:4])[0] != 10:
            raise RuntimeError(f"no SASL offered: {t!r}")
        nonce = base64.b64encode(os.urandom(18)).decode()
        bare = f"n=,r={nonce}"
        first = ("n,," + bare).encode()
        self.s.sendall(_msg(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first))
        t, b = self.read()
        if t == b"E":
            self.refused = self.sqlstate(b)
            return
        sf = b[4:].decode()
        f = dict(kv.split("=", 1) for kv in sf.split(","))
        salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(f["s"]), int(f["i"]))
        ck = hmac.new(salted, b"Client Key", "sha256").digest()
        fb = f"c=biws,r={f['r']}"
        sig = hmac.new(hashlib.sha256(ck).digest(), f"{bare},{sf},{fb}".encode(), "sha256").digest()
        proof = base64.b64encode(bytes(a ^ b for a, b in zip(ck, sig))).decode()
        self.s.sendall(_msg(b"p", f"{fb},p={proof}".encode()))
        while True:
            t, b = self.read()
            if t == b"E":
                self.refused = self.sqlstate(b)
                return
            if t == b"Z":
                return

    def read(self):
        h = self._exact(5)
        return h[:1], self._exact(struct.unpack("!I", h[1:5])[0] - 4)

    def _exact(self, n):
        out = b""
        while len(out) < n:
            d = self.s.recv(n - len(out))
            if not d:
                raise EOFError("closed")
            out += d
        return out

    @staticmethod
    def sqlstate(body):
        for part in body.split(b"\0"):
            if part[:1] == b"C":
                return part[1:].decode()
        return "?"

    @staticmethod
    def names(body):
        n, at, out = struct.unpack("!H", body[:2])[0], 2, []
        for _ in range(n):
            end = body.index(b"\0", at)
            out.append(body[at:end].decode())
            at = end + 1 + 18   # table oid, column, type oid, size, typmod, format
        return out

    def query(self, sql):
        self.s.sendall(_msg(b"Q", sql.encode() + b"\0"))
        rows, err = [], None
        while True:
            t, b = self.read()
            if t == b"D":
                n, at, row = struct.unpack("!H", b[:2])[0], 2, []
                for _ in range(n):
                    ln = struct.unpack("!i", b[at:at + 4])[0]
                    at += 4
                    row.append(None if ln < 0 else b[at:at + ln].decode())
                    at += max(ln, 0)
                rows.append(row)
            elif t == b"T":
                self.columns = self.names(b)
            elif t == b"E":
                err = self.sqlstate(b)
            elif t == b"Z":
                return rows, err

    def extended(self, sql, params=(), binary_params=False, binary_results=False, types=()):
        """Parse, Bind, Execute and Sync of `sql`: params as bytes, each in binary when `binary_params`, typed by the
        oids in `types` (none: the server infers them); rows as lists of bytes (None for NULL), in binary when
        `binary_results`; and the SQLSTATE or None."""
        self.s.sendall(_msg(b"P", b"\0" + sql.encode() + b"\0" + struct.pack("!H", len(types)) +
                            b"".join(struct.pack("!I", t) for t in types)))
        bind = b"\0\0" + struct.pack("!HH", 1, 1 if binary_params else 0) + struct.pack("!H", len(params))
        for v in params:
            bind += struct.pack("!i", -1) if v is None else struct.pack("!i", len(v)) + v
        bind += struct.pack("!HH", 1, 1 if binary_results else 0)
        # Describe of the portal, as libpq and psycopg send it: the row's shape before its rows.
        self.s.sendall(_msg(b"B", bind) + _msg(b"D", b"P\0") + _msg(b"E", b"\0" + struct.pack("!I", 0)) + _msg(b"S", b""))
        rows, err = [], None
        while True:
            t, b = self.read()
            if t == b"D":
                n, at, row = struct.unpack("!H", b[:2])[0], 2, []
                for _ in range(n):
                    ln = struct.unpack("!i", b[at:at + 4])[0]
                    at += 4
                    row.append(None if ln < 0 else b[at:at + ln])
                    at += max(ln, 0)
                rows.append(row)
            elif t == b"T":
                self.columns = self.names(b)
            elif t == b"E":
                err = self.sqlstate(b)
            elif t == b"Z":
                return rows, err

    def copy_in(self, sql, chunks, fail=None, cut=False):
        """COPY ... FROM STDIN with `chunks`; CopyFail(fail) when given, the socket cut when `cut`; the SQLSTATE or None."""
        self.s.sendall(_msg(b"Q", sql.encode() + b"\0"))
        t, b = self.read()
        if t != b"G":
            raise RuntimeError(f"no CopyInResponse: {t!r}")
        for c in chunks:
            self.s.sendall(_msg(b"d", c))
        if cut:
            self.s.shutdown(socket.SHUT_RDWR)
            self.s.close()
            return None
        self.s.sendall(_msg(b"f", fail.encode() + b"\0") if fail is not None else _msg(b"c", b""))
        err = None
        while True:
            t, b = self.read()
            if t == b"E":
                err = self.sqlstate(b)
            elif t == b"Z":
                return err

    def close(self):
        try:
            self.s.sendall(_msg(b"X", b""))
            self.s.close()
        except OSError:
            pass
