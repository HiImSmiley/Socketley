"""A Kafka wire client of its own, for tests that must see the bytes: requests built by hand in the versions they
name, flexible or not, RecordBatch v2 with its CRC-32C, and responses read field by field. Only sourced by tests."""
import socket
import struct
import time


def _crc32c_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    return t


_T = _crc32c_table()


def crc32c(b):
    c = 0xFFFFFFFF
    for x in b:
        c = _T[(c ^ x) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def uvarint(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def varint(v):
    return uvarint((v << 1) ^ (v >> 63) if v < 0 else v << 1)


def compress(codec, data):
    """The records of a batch compressed as a Kafka client does it: 1 gzip, 2 snappy, 3 lz4 frame, 4 zstd; None
    when the module the codec needs is not installed (gzip needs none)."""
    try:
        if codec == 1:
            import gzip
            return gzip.compress(data, mtime=0)
        if codec == 2:
            import snappy
            return snappy.compress(data)
        if codec == 3:
            import lz4.frame
            return lz4.frame.compress(data)
        if codec == 4:
            import zstandard
            return zstandard.ZstdCompressor().compress(data)
    except ImportError:
        return None
    return data


def decompress(codec, data):
    if codec == 1:
        import gzip
        return gzip.decompress(data)
    if codec == 2:
        import snappy
        if data.startswith(b"\x82SNAPPY\x00"):
            import kafka.codec
            return kafka.codec.snappy_decode(data)
        return snappy.decompress(data)
    if codec == 3:
        import lz4.frame
        return lz4.frame.decompress(data)
    if codec == 4:
        import zstandard
        return zstandard.ZstdDecompressor().decompressobj().decompress(data)
    return data


def batch(records, base_ts=None, producer_id=-1, epoch=-1, base_seq=-1, attributes=0, codec=0):
    """records: list of (key or None, value or None, [(hk, hv)]); codec as compress() takes it."""
    base_ts = int(time.time() * 1000) if base_ts is None else base_ts
    body = bytearray()
    for i, (k, v, hs) in enumerate(records):
        r = bytearray(b"\x00")
        r += varint(0) + varint(i)
        r += varint(-1) if k is None else varint(len(k)) + k
        r += varint(-1) if v is None else varint(len(v)) + v
        r += varint(len(hs))
        for hk, hv in hs:
            r += varint(len(hk)) + hk + varint(len(hv)) + hv
        body += varint(len(r)) + r
    if codec:
        body = compress(codec, bytes(body))
        if body is None:
            return None
        attributes = (attributes & ~7) | codec
    after_crc = struct.pack(">hiqqqhii", attributes, len(records) - 1, base_ts, base_ts, producer_id, epoch,
                            base_seq, len(records)) + bytes(body)
    head = struct.pack(">qiib", 0, 4 + 1 + 4 + len(after_crc), 0, 2)
    return head + struct.pack(">I", crc32c(after_crc)) + after_crc


def read_batches(blob):
    """Every whole batch of a records field: (base, last, [ (offset, key, value, headers) ]), and the CRC checked."""
    out = []
    at = 0
    while at + 61 <= len(blob):
        base, length = struct.unpack_from(">qi", blob, at)
        if at + 12 + length > len(blob):
            break
        b = blob[at:at + 12 + length]
        crc = struct.unpack_from(">I", b, 17)[0]
        if crc32c(b[21:]) != crc:
            raise ValueError("a batch whose CRC does not match at offset %d" % base)
        attrs, last_delta, base_ts, max_ts, pid, pepoch, bseq, count = struct.unpack_from(">hiqqqhii", b, 21)
        recs = []
        p = 61
        if attrs & 7:
            b = b[:61] + decompress(attrs & 7, bytes(b[61:]))

        def rv():
            nonlocal p
            v = 0
            s = 0
            while True:
                x = b[p]
                p += 1
                v |= (x & 0x7F) << s
                s += 7
                if not x & 0x80:
                    break
            return (v >> 1) ^ -(v & 1)

        for _ in range(count):
            ln = rv()
            end = p + ln
            p += 1
            rv()
            od = rv()
            kl = rv()
            k = None if kl < 0 else bytes(b[p:p + kl])
            p += max(kl, 0)
            vl = rv()
            v = None if vl < 0 else bytes(b[p:p + vl])
            p += max(vl, 0)
            hs = []
            for _h in range(rv()):
                hl = rv()
                hk = bytes(b[p:p + hl])
                p += hl
                hvl = rv()
                hv = bytes(b[p:p + hvl])
                p += hvl
                hs.append((hk, hv))
            p = end
            recs.append((base + od, k, v, hs))
        out.append((base, base + last_delta, recs))
        at += 12 + length
    return out


class R:
    """A response read field by field."""

    def __init__(self, b, flexible=False):
        self.b = b
        self.p = 0
        self.flex = flexible

    def i8(self):
        v = struct.unpack_from(">b", self.b, self.p)[0]
        self.p += 1
        return v

    def i16(self):
        v = struct.unpack_from(">h", self.b, self.p)[0]
        self.p += 2
        return v

    def i32(self):
        v = struct.unpack_from(">i", self.b, self.p)[0]
        self.p += 4
        return v

    def i64(self):
        v = struct.unpack_from(">q", self.b, self.p)[0]
        self.p += 8
        return v

    def uv(self):
        v = 0
        s = 0
        while True:
            x = self.b[self.p]
            self.p += 1
            v |= (x & 0x7F) << s
            s += 7
            if not x & 0x80:
                return v

    def string(self):
        if self.flex:
            n = self.uv() - 1
        else:
            n = self.i16()
        if n < 0:
            return None
        s = self.b[self.p:self.p + n].decode()
        self.p += n
        return s

    def bytes_(self):
        n = self.uv() - 1 if self.flex else self.i32()
        if n < 0:
            return None
        s = bytes(self.b[self.p:self.p + n])
        self.p += n
        return s

    def array(self, fn):
        n = self.uv() - 1 if self.flex else self.i32()
        return [fn() for _ in range(max(n, 0))]

    def uuid(self):
        v = bytes(self.b[self.p:self.p + 16])
        self.p += 16
        return v

    def tags(self):
        if self.flex:
            for _ in range(self.uv()):
                self.uv()
                self.p += self.uv()


class W:
    def __init__(self, flexible=False):
        self.b = bytearray()
        self.flex = flexible

    def i8(self, v):
        self.b += struct.pack(">b", v)
        return self

    def i16(self, v):
        self.b += struct.pack(">h", v)
        return self

    def i32(self, v):
        self.b += struct.pack(">i", v)
        return self

    def i64(self, v):
        self.b += struct.pack(">q", v)
        return self

    def string(self, s):
        if s is None:
            self.b += b"\x00" if self.flex else struct.pack(">h", -1)
        else:
            e = s.encode()
            self.b += (uvarint(len(e) + 1) if self.flex else struct.pack(">h", len(e))) + e
        return self

    def bytes_(self, s):
        if s is None:
            self.b += b"\x00" if self.flex else struct.pack(">i", -1)
        else:
            self.b += (uvarint(len(s) + 1) if self.flex else struct.pack(">i", len(s))) + s
        return self

    def count(self, n):
        self.b += uvarint(n + 1) if self.flex else struct.pack(">i", n)
        return self

    def tags(self):
        if self.flex:
            self.b += b"\x00"
        return self


class Conn:
    def __init__(self, port, host="127.0.0.1", timeout=10, tls=None, source=None):
        # From `source` when given, as a tunnel's visitor comes from 127.0.0.2.
        self.s = socket.create_connection((host, port), timeout=timeout, source_address=(source, 0) if source else None)
        if tls is not None:
            self.s = tls.wrap_socket(self.s, server_hostname=host)
        self.corr = 0

    def close(self):
        self.s.close()

    def send(self, api, version, body, flexible_header=False, client_id="lib_kafka"):
        self.corr += 1
        h = struct.pack(">hhi", api, version, self.corr)
        cid = client_id.encode()
        h += struct.pack(">h", len(cid)) + cid
        if flexible_header:
            h += b"\x00"
        msg = h + bytes(body)
        self.s.sendall(struct.pack(">i", len(msg)) + msg)
        return self.corr

    def recv(self, flexible_header=False):
        n = struct.unpack(">i", self._exact(4))[0]
        b = self._exact(n)
        corr = struct.unpack_from(">i", b, 0)[0]
        r = R(b, flexible_header)
        r.p = 4
        if flexible_header:
            r.tags()
        return corr, r

    def call(self, api, version, body, flexible=False, response_header_flexible=None):
        rhf = flexible if response_header_flexible is None else response_header_flexible
        corr = self.send(api, version, body, flexible)
        got, r = self.recv(rhf)
        if got != corr:
            raise ValueError("answer %d to request %d" % (got, corr))
        r.flex = flexible
        return r

    def _exact(self, n):
        b = bytearray()
        while len(b) < n:
            c = self.s.recv(n - len(b))
            if not c:
                raise ConnectionError("closed")
            b += c
        return bytes(b)


# ─── requests ───────────────────────────────────────────────────────────────


def api_versions(c, v=3):
    w = W(v >= 3)
    if v >= 3:
        w.string("lib_kafka").string("1.0").tags()
    r = c.call(18, v, w.b, flexible=v >= 3, response_header_flexible=False)
    # A version the broker does not serve is answered as v0, whose arrays are not compact.
    r.flex = 3 <= v <= 4
    err = r.i16()
    keys = r.array(lambda: (r.i16(), r.i16(), r.i16(), r.tags())[:3])
    return err, {k: (lo, hi) for k, lo, hi in keys}


def create_topics(c, name, partitions=1, configs=(), v=4):
    w = W(v >= 5)
    w.count(1).string(name).i32(partitions).i16(-1).count(0).count(len(configs))
    for k, val in configs:
        w.string(k).string(val).tags()
    w.tags()
    w.i32(10000)
    if v >= 1:
        w.i8(0)
    w.tags()
    r = c.call(19, v, w.b, flexible=v >= 5)
    if v >= 2:
        r.i32()

    def one():
        n = r.string()
        e = r.i16()
        msg = r.string() if v >= 1 else None
        if v >= 5:
            r.i32()
            r.i16()
            r.array(lambda: (r.string(), r.string(), r.i8(), r.i8(), r.i8(), r.tags()))
            r.tags()
        return n, e, msg

    return r.array(one)


def metadata(c, topics=None, v=1):
    w = W(v >= 9)
    if topics is None:
        w.count(-1) if not w.flex else w.b.extend(b"\x00")
    else:
        w.count(len(topics))
        for t in topics:
            if v >= 10:
                w.b += b"\x00" * 16
            w.string(t).tags()
    if v >= 4:
        w.i8(0)
    if v >= 8:
        w.i8(0)
        if v <= 10:
            w.i8(0)
    w.tags()
    r = c.call(3, v, w.b, flexible=v >= 9)
    if v >= 3:
        r.i32()
    brokers = r.array(lambda: (r.i32(), r.string(), r.i32(), r.string() if v >= 1 else None, r.tags())[:3])
    if v >= 2:
        r.string()
    if v >= 1:
        r.i32()

    def topic():
        e = r.i16()
        n = r.string()
        if v >= 10:
            r.uuid()
        if v >= 1:
            r.i8()

        def part():
            pe = r.i16()
            pi = r.i32()
            leader = r.i32()
            if v >= 7:
                r.i32()
            r.array(r.i32)
            r.array(r.i32)
            if v >= 5:
                r.array(r.i32)
            r.tags()
            return pi, pe, leader

        parts = r.array(part)
        if v >= 8:
            r.i32()
        r.tags()
        return n, e, parts

    topics_out = r.array(topic)
    return brokers, {n: (e, parts) for n, e, parts in topics_out}


def produce(c, topic, partition, records_blob, acks=-1, v=3):
    w = W(v >= 9)
    w.string(None).i16(acks).i32(10000).count(1).string(topic).count(1).i32(partition).bytes_(records_blob).tags().tags()
    w.tags()
    if acks == 0:
        c.send(0, v, w.b, v >= 9)
        return None
    r = c.call(0, v, w.b, flexible=v >= 9)

    def part():
        idx = r.i32()
        e = r.i16()
        base = r.i64()
        r.i64()
        if v >= 5:
            r.i64()
        if v >= 8:
            r.array(lambda: (r.i32(), r.string(), r.tags()))
            r.string()
        r.tags()
        return idx, e, base

    res = r.array(lambda: (r.string(), r.array(part), r.tags())[:2])
    return res[0][1][0]


def fetch(c, topic, partition, offset, max_wait=0, min_bytes=1, max_bytes=1 << 20, v=4):
    w = W(v >= 12)
    w.i32(-1).i32(max_wait).i32(min_bytes)
    if v >= 3:
        w.i32(max_bytes)
    if v >= 4:
        w.i8(0)
    if v >= 7:
        w.i32(0).i32(-1)
    w.count(1).string(topic).count(1).i32(partition)
    if v >= 9:
        w.i32(-1)
    w.i64(offset)
    if v >= 12:
        w.i32(-1)
    if v >= 5:
        w.i64(-1)
    w.i32(max_bytes).tags().tags()
    if v >= 7:
        w.count(0)
    if v >= 11:
        w.string("")
    w.tags()
    r = c.call(1, v, w.b, flexible=v >= 12)
    if v >= 1:
        r.i32()
    top_err = r.i16() if v >= 7 else 0
    if v >= 7:
        r.i32()

    def part():
        idx = r.i32()
        e = r.i16()
        hw = r.i64()
        if v >= 4:
            r.i64()
        ls = r.i64() if v >= 5 else -1
        if v >= 4:
            r.array(lambda: (r.i64(), r.i64(), r.tags()))
        if v >= 11:
            r.i32()
        recs = r.bytes_()
        r.tags()
        return idx, e, hw, ls, recs or b""

    res = r.array(lambda: (r.string(), r.array(part), r.tags())[:2])
    if top_err:
        return top_err, None
    return top_err, res[0][1][0]


def list_offsets(c, topic, partition, ts, v=1):
    w = W(v >= 6)
    w.i32(-1)
    if v >= 2:
        w.i8(0)
    w.count(1).string(topic).count(1).i32(partition)
    if v >= 4:
        w.i32(-1)
    w.i64(ts).tags().tags()
    w.tags()
    r = c.call(2, v, w.b, flexible=v >= 6)
    if v >= 2:
        r.i32()

    def part():
        idx = r.i32()
        e = r.i16()
        t = r.i64()
        off = r.i64()
        if v >= 4:
            r.i32()
        r.tags()
        return e, off, t

    return r.array(lambda: (r.string(), r.array(part), r.tags())[:2])[0][1][0]


def init_producer_id(c, v=1):
    w = W(v >= 2)
    w.string(None).i32(60000)
    if v >= 3:
        w.i64(-1).i16(-1)
    w.tags()
    r = c.call(22, v, w.b, flexible=v >= 2)
    r.i32()
    return r.i16(), r.i64(), r.i16()


def find_coordinator(c, group, v=1):
    w = W(v >= 3)
    w.string(group).i8(0).tags()
    r = c.call(10, v, w.b, flexible=v >= 3)
    if v >= 1:
        r.i32()
    e = r.i16()
    if v >= 1:
        r.string()
    return e, r.i32(), r.string(), r.i32()


def join_group(c, group, member, protocols=(("range", b"md"),), v=5, session=10000):
    w = W(v >= 6)
    w.string(group).i32(session)
    if v >= 1:
        w.i32(30000)
    w.string(member)
    if v >= 5:
        w.string(None)
    w.string("consumer").count(len(protocols))
    for n, md in protocols:
        w.string(n).bytes_(md).tags()
    w.tags()
    r = c.call(11, v, w.b, flexible=v >= 6)
    if v >= 2:
        r.i32()
    e = r.i16()
    gen = r.i32()
    proto = r.string()
    leader = r.string()
    mid = r.string()
    members = r.array(lambda: (r.string(), r.string() if v >= 5 else None, r.bytes_(), r.tags())[::2])
    return e, gen, proto, leader, mid, members


def sync_group(c, group, gen, member, assignments=(), v=3):
    w = W(v >= 4)
    w.string(group).i32(gen).string(member)
    if v >= 3:
        w.string(None)
    w.count(len(assignments))
    for m, a in assignments:
        w.string(m).bytes_(a).tags()
    w.tags()
    r = c.call(14, v, w.b, flexible=v >= 4)
    if v >= 1:
        r.i32()
    return r.i16(), r.bytes_()


def heartbeat(c, group, gen, member, v=3):
    w = W(v >= 4)
    w.string(group).i32(gen).string(member)
    if v >= 3:
        w.string(None)
    w.tags()
    r = c.call(12, v, w.b, flexible=v >= 4)
    if v >= 1:
        r.i32()
    return r.i16()


def offset_commit(c, group, gen, member, topic, partition, offset, v=2):
    w = W(v >= 8)
    w.string(group).i32(gen).string(member)
    if v >= 7:
        w.string(None)
    if 2 <= v <= 4:
        w.i64(-1)
    w.count(1).string(topic).count(1).i32(partition).i64(offset)
    if v >= 6:
        w.i32(-1)
    w.string("").tags().tags().tags()
    r = c.call(8, v, w.b, flexible=v >= 8)
    if v >= 3:
        r.i32()
    return r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i16(), r.tags())[1]), r.tags())[1])[0][0]


def offset_fetch(c, group, topic, partition, v=1):
    w = W(v >= 6)
    w.string(group).count(1).string(topic).count(1).i32(partition).tags()
    if v >= 7:
        w.i8(0)
    w.tags()
    r = c.call(9, v, w.b, flexible=v >= 6)
    if v >= 3:
        r.i32()

    def part():
        idx = r.i32()
        off = r.i64()
        if v >= 5:
            r.i32()
        r.string()
        e = r.i16()
        r.tags()
        return off, e

    return r.array(lambda: (r.string(), r.array(part), r.tags())[1])[0][0]


def delete_records(c, topic, partition, before, v=1):
    w = W(v >= 2)
    w.count(1).string(topic).count(1).i32(partition).i64(before).tags().tags().i32(10000).tags()
    r = c.call(21, v, w.b, flexible=v >= 2)
    r.i32()
    return r.array(lambda: (r.string(), r.array(lambda: (r.i32(), r.i64(), r.i16(), r.tags())[1:3]), r.tags())[1])[0][0]


def consumer_heartbeat(c, group, member, epoch, topics=None, regex=None, assignor=None, owned=None,
                       rebalance_ms=30000, instance=None, v=1):
    """ConsumerGroupHeartbeat (KIP-848); owned is a list of (topic id, [partitions]) or None for unchanged.
    Answers (error, message, member id, epoch, interval, assignment or None)."""
    w = W(True)
    w.string(group).string(member).i32(epoch).string(instance).string(None).i32(rebalance_ms)
    if topics is None:
        w.b += b"\x00"
    else:
        w.count(len(topics))
        for t in topics:
            w.string(t)
    if v >= 1:
        w.string(regex)
    w.string(assignor)
    if owned is None:
        w.b += b"\x00"
    else:
        w.count(len(owned))
        for tid, parts in owned:
            w.b += tid
            w.count(len(parts))
            for p in parts:
                w.i32(p)
            w.tags()
    w.tags()
    r = c.call(68, v, w.b, flexible=True)
    r.i32()
    err = r.i16()
    msg = r.string()
    mid = r.string()
    ep = r.i32()
    interval = r.i32()
    assignment = None
    if r.i8() >= 0:
        assignment = r.array(lambda: (r.uuid(), r.array(r.i32), r.tags())[:2])
        r.tags()
    return err, msg, mid, ep, interval, assignment


def consumer_describe(c, groups, v=0):
    """ConsumerGroupDescribe: {group: (error, state, epoch, assignor, [(member, epoch, [(topic, [parts])])])}."""
    w = W(True)
    w.count(len(groups))
    for g in groups:
        w.string(g)
    w.i8(0).tags()
    r = c.call(69, v, w.b, flexible=True)
    r.i32()

    def assignment():
        tps = r.array(lambda: (r.uuid(), r.string(), r.array(r.i32), r.tags()))
        r.tags()
        return [(t[1], sorted(t[2])) for t in tps]

    def member():
        mid = r.string(); r.string(); r.string()
        ep = r.i32()
        r.string(); r.string()
        r.array(r.string)
        r.string()
        a = assignment()
        assignment()
        if v >= 1:
            r.i8()
        r.tags()
        return (mid, ep, a)

    out = {}
    for _ in range(r.uv() - 1):
        err = r.i16(); r.string()
        gid = r.string(); state = r.string()
        ep = r.i32(); r.i32()
        assignor = r.string()
        members = r.array(member)
        r.i32()
        r.tags()
        out[gid] = (err, state, ep, assignor, members)
    return out


_settled_n = [0]


def settled(bin_path, runtime, tries=150):
    """Returns once every shard's figures in `stats` are from after everything sent before it, as lib_stream.sh's
    stream_settled: a worker's figures reach the daemon on its own tick, and a topic made here is the marker."""
    import os, subprocess
    _settled_n[0] += 1
    run = lambda *a: subprocess.run([bin_path] + list(a), capture_output=True, text=True).stdout
    run(runtime, "topic", "create", "settled-%d-py-%d" % (os.getpid(), _settled_n[0]))
    want = len([l for l in run(runtime, "topics").splitlines() if l.strip()])
    for _ in range(tries):
        counts = [int(l.split(":")[1]) for l in run("stats", runtime).splitlines() if l.split(":")[0] == "topics"]
        if counts and min(counts) >= want:
            return True
        time.sleep(0.1)
    return False


def sasl_handshake(c, mech):
    """SaslHandshake v1: (error, the mechanisms offered)."""
    w = W(False)
    w.string(mech)
    r = c.call(17, 1, w.b)
    return r.i16(), r.array(lambda: r.string())


def sasl_authenticate(c, token):
    """SaslAuthenticate v2: (error, message, the server's bytes)."""
    w = W(True)
    w.b += uvarint(len(token) + 1) + token
    w.tags()
    r = c.call(36, 2, w.b, flexible=True)
    e = r.i16()
    msg = r.string()
    return e, msg, r.bytes_() or b""


def sign_in_plain(c, user, password):
    e, mechs = sasl_handshake(c, "PLAIN")
    if e:
        return e, "PLAIN not offered: %s" % mechs
    e, msg, _ = sasl_authenticate(c, b"\0" + user.encode() + b"\0" + password.encode())
    return e, msg


def sign_in_scram(c, user, password, mech="SCRAM-SHA-256"):
    import base64, hashlib, hmac, os
    e, _ = sasl_handshake(c, mech)
    if e:
        return e, "handshake"
    h = hashlib.sha256 if mech.endswith("256") else hashlib.sha512
    first_bare = "n=%s,r=%s" % (user, base64.b64encode(os.urandom(18)).decode())
    e, msg, sf = sasl_authenticate(c, ("n,," + first_bare).encode())
    if e:
        return e, msg
    sf = sf.decode()
    a = dict(x.split("=", 1) for x in sf.split(","))
    salted = hashlib.pbkdf2_hmac(h().name, password.encode(), base64.b64decode(a["s"]), int(a["i"]))
    ck = hmac.new(salted, b"Client Key", h).digest()
    final_wo = "c=biws,r=" + a["r"]
    sig = hmac.new(h(ck).digest(), (first_bare + "," + sf + "," + final_wo).encode(), h).digest()
    proof = bytes(x ^ y for x, y in zip(ck, sig))
    e, msg, _ = sasl_authenticate(c, (final_wo + ",p=" + base64.b64encode(proof).decode()).encode())
    return e, msg
