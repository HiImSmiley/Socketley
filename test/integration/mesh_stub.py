#!/usr/bin/env python3
"""A mesh node as a test drives one by hand: the socketley-mesh/1 upgrade with a Noise_IK_25519_ChaChaPoly_BLAKE2s
handshake whose hello carries whatever fields the test gives, then on the link the multiplexed stream of mesh
messages (reports). Only the standard library and `cryptography`; nothing of the runtime's own code.

    stub = MeshStub("127.0.0.1", port, credential)        # the coordination's key read from the credential
    status, head = stub.register(hub="x y", node_key=k)  # 101 and the link, or the refusal's status
    stub.report(["1.1.1.1:1"])                            # a stream message once registered
    peers = stub.peers()                                  # [(name, node key, disco key)] of the first netmap with any
    packet = disco_call_me_maybe(my_disco_private, peer_disco_key, [("203.0.113.5", 53)] * 64)
"""
import base64
import hashlib
import hmac
import os
import socket
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import poly1305, serialization

NAME = b"Noise_IK_25519_ChaChaPoly_BLAKE2s"
PROLOGUE = b"socketley-mesh/1"


def raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def b64url_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hkdf(ck, ikm, n):
    temp = hmac.new(ck, ikm, hashlib.blake2s).digest()
    outs, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(temp, prev + bytes([i]), hashlib.blake2s).digest()
        outs.append(prev)
    return outs


class Cipher:
    def __init__(self, k=None):
        self.k, self.n = k, 0

    def nonce(self):
        n = b"\0\0\0\0" + struct.pack("<Q", self.n)
        self.n += 1
        return n

    def seal(self, ad, plain):
        return plain if self.k is None else ChaCha20Poly1305(self.k).encrypt(self.nonce(), plain, ad)

    def open(self, ad, sealed):
        return sealed if self.k is None else ChaCha20Poly1305(self.k).decrypt(self.nonce(), sealed, ad)


class Symmetric:
    def __init__(self):
        self.h = NAME if len(NAME) == 32 else hashlib.blake2s(NAME).digest()
        self.ck = self.h
        self.c = Cipher()
        self.mix_hash(PROLOGUE)

    def mix_hash(self, data):
        self.h = hashlib.blake2s(self.h + data).digest()

    def mix_key(self, ikm):
        self.ck, k = hkdf(self.ck, ikm, 2)
        self.c = Cipher(k)

    def encrypt_and_hash(self, plain):
        out = self.c.seal(self.h, plain)
        self.mix_hash(out)
        return out

    def decrypt_and_hash(self, sealed):
        out = self.c.open(self.h, sealed)
        self.mix_hash(sealed)
        return out

    def split(self):
        a, b = hkdf(self.ck, b"", 2)
        return Cipher(a), Cipher(b)


def tlv(fields):
    out = b""
    for num, val in fields:
        out += struct.pack(">HI", num, len(val)) + val
    return out


def hello(credential="", node_key=None, hostname="stub", tags="", hub="", wg_port=41641, disco_key=None):
    f = [(1, bytes([1]))]
    if credential:
        f.append((2, credential.encode()))
    f.append((3, node_key or os.urandom(32)))
    if hostname:
        f.append((4, hostname.encode()))
    f.append((5, b"linux"))
    if tags:
        f.append((6, tags.encode()))
    if hub:
        f.append((7, hub.encode() if isinstance(hub, str) else hub))
    f.append((8, struct.pack(">H", wg_port)))
    if disco_key:
        f.append((9, disco_key))
    return tlv(f)


def _salsa20(words, add):
    """The Salsa20 core over 16 words: the words after 20 rounds, with the input added when `add`."""
    x = list(words)

    def qr(a, b, c, d):
        for dst, p, q, r in ((b, a, d, 7), (c, b, a, 9), (d, c, b, 13), (a, d, c, 18)):
            v = (x[p] + x[q]) & 0xffffffff
            x[dst] ^= ((v << r) & 0xffffffff) | (v >> (32 - r))

    for _ in range(10):
        qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11)
        qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14)
    return [(a + b) & 0xffffffff for a, b in zip(x, words)] if add else x


def _salsa_words(key, mid):
    k, m, c = struct.unpack("<8I", key), struct.unpack("<4I", mid), struct.unpack("<4I", b"expand 32-byte k")
    return [c[0], k[0], k[1], k[2], k[3], c[1], m[0], m[1], m[2], m[3], c[2], k[4], k[5], k[6], k[7], c[3]]


def _hsalsa20(key, nonce16):
    x = _salsa20(_salsa_words(key, nonce16), False)
    return struct.pack("<8I", x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9])


def _box_stream(private, their_public, nonce24, n):
    """XSalsa20's stream under crypto_box's key for these two keys: the Poly1305 key, then `n` bytes to xor."""
    shared = _hsalsa20(private.exchange(X25519PublicKey.from_public_bytes(their_public)), bytes(16))
    sub = _hsalsa20(shared, nonce24[:16])
    stream = b""
    for block in range((32 + n + 63) // 64):
        stream += struct.pack("<16I", *_salsa20(_salsa_words(sub, nonce24[16:] + struct.pack("<Q", block)), True))
    return stream


def nacl_box(private, their_public, nonce24, plain):
    """NaCl's crypto_box (X25519, HSalsa20, XSalsa20-Poly1305): the tag, then the sealed bytes."""
    stream = _box_stream(private, their_public, nonce24, len(plain))
    sealed = bytes(a ^ b for a, b in zip(plain, stream[32:]))
    return poly1305.Poly1305.generate_tag(stream[:32], sealed) + sealed


def nacl_box_open(private, their_public, nonce24, boxed):
    """crypto_box_open: the plain bytes, or None when the tag is not of these keys and this nonce."""
    if len(boxed) < 16:
        return None
    stream = _box_stream(private, their_public, nonce24, len(boxed) - 16)
    try:
        poly1305.Poly1305.verify_tag(stream[:32], boxed[16:], boxed[:16])
    except Exception:
        return None
    return bytes(a ^ b for a, b in zip(boxed[16:], stream[32:]))


def disco_call_me_maybe(private, their_disco, endpoints):
    """A disco packet as Tailscale writes one: a call-me-maybe naming `endpoints`, (IPv4, port) each."""
    plain = bytes([3, 0])
    for ip, port in endpoints:
        plain += bytes(10) + b"\xff\xff" + socket.inet_aton(ip) + struct.pack(">H", port)
    nonce = os.urandom(24)
    return b"TS\xf0\x9f\x92\xac" + raw(private.public_key()) + nonce + nacl_box(private, their_disco, nonce, plain)


def fields(b):
    """The (number, value) pairs of a message's body."""
    at = 0
    while at + 6 <= len(b):
        num, n = struct.unpack(">HI", b[at:at + 6])
        yield num, b[at + 6:at + 6 + n]
        at += 6 + n


class MeshStub:
    def __init__(self, host, port, credential, machine=None):
        self.host, self.port, self.credential = host, port, credential
        self.rs = b64url_decode(credential.rsplit(".", 1)[1])
        self.s = machine or X25519PrivateKey.generate()
        self.sock = None

    def register(self, **fields):
        """The upgrade with a hello of `fields`; (status, head) of the answer, the link kept on a 101."""
        sym = Symmetric()
        sym.mix_hash(self.rs)
        e = X25519PrivateKey.generate()
        rs = X25519PublicKey.from_public_bytes(self.rs)
        msg = raw(e.public_key())
        sym.mix_hash(msg)
        sym.mix_key(e.exchange(rs))
        msg += sym.encrypt_and_hash(raw(self.s.public_key()))
        sym.mix_key(self.s.exchange(rs))
        msg += sym.encrypt_and_hash(hello(self.credential, **fields))
        self.sock = socket.create_connection((self.host, self.port), timeout=10)
        req = ("GET /.mesh HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: socketley-mesh/1\r\nConnection: Upgrade\r\n"
               "Mesh-Handshake: %s\r\n\r\n" % (self.host, self.port, base64.b64encode(msg).decode()))
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = self.sock.recv(65536)
            if not d:
                break
            buf += d
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode(errors="replace").split("\r\n")
        status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
        if status != 101:
            body = rest
            self.sock.settimeout(2)
            try:
                while True:
                    d = self.sock.recv(65536)
                    if not d:
                        break
                    body += d
            except OSError:
                pass
            self.sock.close()
            self.sock = None
            return status, body.decode(errors="replace").strip()
        msg2 = b""
        for line in lines[1:]:
            k, _, v = line.partition(":")
            if k.strip().lower() == "mesh-handshake":
                msg2 = base64.b64decode(v.strip())
        re = msg2[:32]
        sym.mix_hash(re)
        rep = X25519PublicKey.from_public_bytes(re)
        sym.mix_key(e.exchange(rep))
        sym.mix_key(self.s.exchange(rep))
        sym.decrypt_and_hash(msg2[32:])
        self.send_c, self.recv_c = sym.split()
        # What of the link came with the answer's head is the link's first bytes.
        self._in = rest
        # The link: mux hello (stream 0, version 1, mesh=socketley-mesh/1) and the stream of messages, opened odd.
        hello_payload = bytes([1]) + struct.pack(">H", 4) + b"mesh" + struct.pack(">H", len(PROLOGUE)) + PROLOGUE
        self.out = self.frame(1, 0, hello_payload) + self.frame(2, 1, struct.pack(">H", 4) + b"mesh")
        self.flush()
        return 101, head.decode(errors="replace")

    @staticmethod
    def frame(t, stream, payload):
        return struct.pack(">IBI", len(payload), t, stream) + payload

    def flush(self):
        plain, self.out = self.out, b""
        records = b""
        while plain:
            part, plain = plain[:65000], plain[65000:]
            sealed = self.send_c.seal(b"", part)
            records += struct.pack(">H", len(sealed)) + sealed
        self.sock.sendall(records)

    def report(self, endpoints, flush=True):
        body = tlv([(1, e.encode()) for e in endpoints])
        message = struct.pack(">I", len(body) + 1) + bytes([2]) + body
        self.out += self.frame(3, 1, message)
        if flush:
            self.flush()

    def peers(self, wait=5.0):
        """The peers of the first netmap that names one with a disco key: [(name, node key, disco key)]. Read off the
        link: the transport's records opened, the stream's bytes taken out of the mux's data frames, a netmap's
        fields read."""
        import time
        end = time.monotonic() + wait
        cipher = getattr(self, "_in", b"")
        plain = getattr(self, "_plain", b"")
        stream = getattr(self, "_stream", b"")
        while time.monotonic() < end:
            self.sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                d = self.sock.recv(65536)
            except OSError:
                break
            if not d:
                break
            cipher += d
            while len(cipher) >= 2 and len(cipher) >= 2 + struct.unpack(">H", cipher[:2])[0]:
                n = struct.unpack(">H", cipher[:2])[0]
                plain += self.recv_c.open(b"", cipher[2:2 + n])
                cipher = cipher[2 + n:]
            while len(plain) >= 9 and len(plain) >= 9 + struct.unpack(">I", plain[:4])[0]:
                n, t, _ = struct.unpack(">IBI", plain[:9])
                if t == 3:
                    stream += plain[9:9 + n]
                plain = plain[9 + n:]
            while len(stream) >= 4 and len(stream) >= 4 + struct.unpack(">I", stream[:4])[0]:
                n = struct.unpack(">I", stream[:4])[0]
                kind, body, stream = stream[4], stream[5:4 + n], stream[4 + n:]
                if kind != 1:
                    continue
                found = []
                for num, val in fields(body):
                    if num == 3:
                        p = dict(fields(val))
                        if 14 in p and any(p[14]):
                            found.append((p.get(2, b"").decode(errors="replace"), p.get(3, b""), p[14]))
                if found:
                    self._in, self._plain, self._stream = cipher, plain, stream
                    return found
        self._in, self._plain, self._stream = cipher, plain, stream
        return []

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None


if __name__ == "__main__":
    # mesh_stub.py <port> <credential> <hub>: the status a registration with that hub gets.
    import sys
    st, why = MeshStub("127.0.0.1", int(sys.argv[1]), sys.argv[2]).register(hub=sys.argv[3])
    print(st, why)
