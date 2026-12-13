"""A software WebAuthn authenticator and browser for the idp's passkey pages, as the tests drive them.

The authenticator keeps its credentials in memory and answers navigator.credentials.create/get the way a platform
authenticator does: attestation "none", an ES256, EdDSA or RS256 key, a counter it moves on (or keeps at 0, as a synced
passkey does), and the flags it is told to set. Each answer can be broken on purpose -- another origin, another RP ID,
a signature that does not hold, a counter gone back -- so a test names the one defect it sends.

The browser is a cookie jar over http.client, which posts the forms the idp's pages hold as a page's script would.
"""
import base64
import hashlib
import html
import http.client
import json
import os
import re
import struct
import urllib.parse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

ES256, EDDSA, RS256 = -7, -8, -257


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ── CBOR, the subset an authenticator writes ──────────────────────────────────

def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
        if n < 1 << (8 * struct.calcsize(fmt)):
            return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    raise ValueError(n)


def cbor(v):
    if isinstance(v, bool):
        return bytes([0xF5 if v else 0xF4])
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return _head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(type(v))


# ── The authenticator ────────────────────────────────────────────────────────

class Credential:
    def __init__(self, alg, rp_id, user_handle):
        self.alg, self.rp_id, self.user_handle = alg, rp_id, user_handle
        self.id = os.urandom(32)
        self.count = 0
        if alg == ES256:
            self.key = ec.generate_private_key(ec.SECP256R1())
        elif alg == EDDSA:
            self.key = ed25519.Ed25519PrivateKey.generate()
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # Kept between a test's phases as PKCS #8, since a key object is not pickled.
    def __getstate__(self):
        d = dict(self.__dict__)
        d["key"] = self.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption())
        return d

    def __setstate__(self, d):
        d["key"] = serialization.load_der_private_key(d["key"], None)
        self.__dict__.update(d)

    def cose(self):
        pub = self.key.public_key()
        if self.alg == ES256:
            n = pub.public_numbers()
            return cbor({1: 2, 3: ES256, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        if self.alg == EDDSA:
            raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            return cbor({1: 1, 3: EDDSA, -1: 6, -2: raw})
        n = pub.public_numbers()
        return cbor({1: 3, 3: RS256, -1: n.n.to_bytes((n.n.bit_length() + 7) // 8, "big"), -2: n.e.to_bytes(3, "big")})

    def sign(self, data):
        if self.alg == ES256:
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        if self.alg == EDDSA:
            return self.key.sign(data)
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())


class Authenticator:
    """One authenticator: `uv` whether it verifies its user, `be`/`bs` its backup flags, `counting` whether its counter
    moves (a security key's) or stays 0 (a synced passkey's)."""

    def __init__(self, alg=ES256, uv=True, be=False, bs=False, counting=True):
        self.alg, self.uv, self.be, self.bs, self.counting = alg, uv, be, bs, counting
        self.creds = []

    def flags(self, at=False, up=True, uv=None):
        f = (0x01 if up else 0) | (0x04 if (self.uv if uv is None else uv) else 0)
        f |= (0x08 if self.be else 0) | (0x10 if self.bs else 0) | (0x40 if at else 0)
        return f

    @staticmethod
    def client_data(typ, challenge, origin, **extra):
        d = {"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": False}
        d.update(extra)
        return json.dumps(d, separators=(",", ":")).encode()

    def create(self, opts, origin, rp_id=None, typ="webauthn.create", alg=None, up=True, uv=None, fmt="none",
               challenge=None):
        """navigator.credentials.create: the fields the page's script posts."""
        pk = opts["publicKey"]
        cred = Credential(alg or self.alg, pk["rp"]["id"], unb64u(pk["user"]["id"]))
        self.creds.append(cred)
        ad = (hashlib.sha256((rp_id or pk["rp"]["id"]).encode()).digest() + bytes([self.flags(True, up, uv)]) +
              struct.pack(">I", 0) + bytes(16) + struct.pack(">H", len(cred.id)) + cred.id + cred.cose())
        att = cbor({"fmt": fmt, "attStmt": {}, "authData": ad})
        cd = self.client_data(typ, challenge or pk["challenge"], origin)
        return {"pk_ceremony": opts["ceremony"], "pk_id": b64u(cred.id), "pk_client": b64u(cd), "pk_att": b64u(att),
                "pk_transports": "internal,hybrid"}

    def get(self, opts, origin, cred=None, rp_id=None, typ="webauthn.get", count=None, up=True, uv=None,
            break_sig=False, user=None, challenge=None, client=None):
        """navigator.credentials.get: the fields the page's script posts, by `cred` or the first the options allow."""
        pk = opts["publicKey"]
        if cred is None:
            allow = [unb64u(c["id"]) for c in pk.get("allowCredentials", [])]
            cred = next((c for c in self.creds if not allow or c.id in allow), None)
            if cred is None:
                raise LookupError("no credential of this authenticator is allowed")
        if count is None:
            if self.counting:
                cred.count += 1
            count = cred.count
        cred.count = max(cred.count, count)
        ad = (hashlib.sha256((rp_id or pk["rpId"]).encode()).digest() + bytes([self.flags(False, up, uv)]) +
              struct.pack(">I", count))
        cd = client or self.client_data(typ, challenge or pk["challenge"], origin)
        sig = cred.sign(ad + hashlib.sha256(cd).digest())
        if break_sig:
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        return {"pk_ceremony": opts["ceremony"], "pk_id": b64u(cred.id), "pk_client": b64u(cd), "pk_auth": b64u(ad),
                "pk_sig": b64u(sig), "pk_user": b64u(cred.user_handle if user is None else user)}


# ── A browser of cookies and forms ───────────────────────────────────────────

class Browser:
    def __init__(self, port, host="127.0.0.1"):
        self.port, self.host, self.jar = int(port), host, {}

    def cookie_header(self):
        return "; ".join("%s=%s" % kv for kv in self.jar.items())

    def req(self, method, path, form=None, headers=None):
        c = http.client.HTTPConnection(self.host, self.port, timeout=15)
        h = {"Origin": "http://localhost:%d" % self.port, "Sec-Fetch-Site": "same-origin"}
        h.update(headers or {})
        if self.jar:
            h["Cookie"] = self.cookie_header()
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, path, body, h)
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        hs = r.getheaders()
        c.close()
        for k, v in hs:
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                value = rest.split(";")[0]
                if "Max-Age=0" in v or value == "":
                    self.jar.pop(name, None)
                else:
                    self.jar[name] = value
        return r.status, data, dict((k.lower(), v) for k, v in hs)

    def get(self, path):
        return self.req("GET", path)

    def post(self, path, form):
        return self.req("POST", path, form)


def options(page):
    """The passkey options a page hands its script, or None."""
    m = re.search(r'data-pk="([^"]*)"', page)
    return json.loads(html.unescape(m.group(1))) if m else None


def hidden(page, form_id="pka"):
    """The hidden fields of the form `form_id` holds, which its script posts beside the answer."""
    m = re.search(r'<form[^>]*id="%s"[^>]*>(.*?)</form>' % form_id, page, re.S)
    out = {}
    for name, value in re.findall(r'<input type="hidden" name="([^"]*)"(?: value="([^"]*)")?>', m.group(1) if m else ""):
        out[html.unescape(name)] = html.unescape(value)
    return out
