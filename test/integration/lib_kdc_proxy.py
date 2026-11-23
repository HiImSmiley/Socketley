"""An AS-REQ without pre-authentication, sent to a KDC over TCP and through an idp's MS-KKDCP proxy, for
test_idp_kdc_proxy.sh. Prints what each gave back: "<way> error <code>" for a KRB-ERROR, "<way> <tag>" otherwise.

    lib_kdc_proxy.py KDC_PORT PROXY_URL REALM USER
"""
import socket
import struct
import sys
import time
import urllib.error
import urllib.request

kdc_port, url, realm, user = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def ctx(n, body):
    return tlv(0xA0 | n, body)


def integer(v):
    return tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def gstr(s):
    return tlv(0x1B, s.encode())


def principal(kind, *names):
    return tlv(0x30, ctx(0, integer(kind)) + ctx(1, tlv(0x30, b"".join(gstr(n) for n in names))))


till = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + 3600)).encode()
body = tlv(0x30, ctx(0, tlv(0x03, b"\x00\x40\x00\x00\x00")) + ctx(1, principal(1, user)) + ctx(2, gstr(realm)) +
           ctx(3, principal(2, "krbtgt", realm)) + ctx(5, tlv(0x18, till)) + ctx(7, integer(12345)) +
           ctx(8, tlv(0x30, integer(18) + integer(17))))
as_req = tlv(0x6A, tlv(0x30, ctx(1, integer(5)) + ctx(2, integer(10)) + ctx(4, body)))


def what(reply):
    # A KRB-ERROR is [APPLICATION 30]; its error-code is [6].
    if not reply:
        return "none"
    if reply[0] != 0x7E:
        return "tag %02x" % reply[0]
    at = reply.find(b"\xa6\x03\x02\x01")
    return "error %d" % reply[at + 4] if at >= 0 else "error ?"


s = socket.create_connection(("127.0.0.1", kdc_port), timeout=10)
s.sendall(struct.pack(">I", len(as_req)) + as_req)
n = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))[0]
print("tcp", what(s.recv(n, socket.MSG_WAITALL)))
s.close()

msg = tlv(0x30, ctx(0, tlv(0x04, struct.pack(">I", len(as_req)) + as_req)) + ctx(1, gstr(realm)))
req = urllib.request.Request(url, data=msg, headers={"Content-Type": "application/kerberos"}, method="POST")
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        d = r.read()
        print("proxy_type", r.headers.get("Content-Type"))
    # SEQUENCE { [0] OCTET STRING (4-byte length, the reply) }
    at = d.find(b"\x04", 2)
    ln = d[at + 1]
    at += 2 + (ln & 0x7F if ln & 0x80 else 0)
    print("proxy", what(d[at + 4:]))
except urllib.error.HTTPError as e:
    print("proxy http", e.code)
# Another realm's message is refused.
bad = tlv(0x30, ctx(0, tlv(0x04, struct.pack(">I", len(as_req)) + as_req)) + ctx(1, gstr("ELSEWHERE.TEST")))
try:
    urllib.request.urlopen(urllib.request.Request(url, data=bad, method="POST"), timeout=10)
    print("elsewhere", 200)
except urllib.error.HTTPError as e:
    print("elsewhere", e.code)
try:
    urllib.request.urlopen(urllib.request.Request(url, data=b"\x30\x03\x02\x01\x05", method="POST"), timeout=10)
    print("garbage", 200)
except urllib.error.HTTPError as e:
    print("garbage", e.code)
