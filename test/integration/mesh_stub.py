#!/usr/bin/env python3
"""A mesh node as a test drives one by hand: the socketley-mesh/1 upgrade with a Noise_IK_25519_ChaChaPoly_BLAKE2s
handshake whose hello carries whatever fields the test gives, then on the link the multiplexed stream of mesh
messages (reports). Only the standard library and `cryptography`; nothing of the runtime's own code.

    stub = MeshStub("127.0.0.1", port, credential)        # the coordination's key read from the credential
    status, head = stub.register(hub="x y", node_key=k)  # 101 and the link, or the refusal's status
    stub.report(["1.1.1.1:1"])                            # a stream message once registered
"""
import base64
import hashlib
import hmac
import os
import socket
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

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

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None


if __name__ == "__main__":
    # mesh_stub.py <port> <credential> <hub>: the status a registration with that hub gets.
    import sys
    st, why = MeshStub("127.0.0.1", int(sys.argv[1]), sys.argv[2]).register(hub=sys.argv[3])
    print(st, why)
