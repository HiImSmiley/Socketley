"""The segment log of small bodies, driven over S3 the way a client drives it.

Each subcommand prints one "  PASS:" or "  FAIL [...]:" line per check and exits 0;
test_storage_seg_log.sh counts them.
"""
import hashlib
import http.client
import os
import socket
import subprocess
import sys
import threading
import time

PORT = int(os.environ["SEG_PORT"])
BIN = os.environ.get("BIN", "")
RT = os.environ.get("SEG_RT", "")


def check(label, good, detail=""):
    if good:
        print("  PASS: %s" % label)
    else:
        print("  FAIL [%s]: %s" % (label, detail))
    sys.stdout.flush()


def body(key, n=None):
    """The body every write of `key` carries, so a reader can tell a whole one from anything else."""
    if n is None:
        n = 1 + int(hashlib.sha256(key.encode()).hexdigest()[:6], 16) % 4096
    unit = (key + "|").encode()
    return (unit * (n // len(unit) + 1))[:n]


def conn():
    return http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)


def request(c, method, path, data=None, headers=None):
    c.request(method, path, body=data, headers=headers or {})
    r = c.getresponse()
    return r.status, r.read(), r


def stats():
    out = subprocess.run([BIN, "stats", RT], capture_output=True, text=True).stdout
    s = {}
    for line in out.splitlines():
        k, _, v = line.partition(":")
        s[k.strip()] = v.strip()
    return s


def stat(name):
    try:
        return int(stats().get(name, "0"))
    except ValueError:
        return 0


def listed(c, bucket, prefix=""):
    keys, token = [], ""
    while True:
        q = "/%s?list-type=2&max-keys=1000&prefix=%s" % (bucket, prefix)
        if token:
            q += "&continuation-token=" + token
        st, data, _ = request(c, "GET", q)
        if st != 200:
            return None
        text = data.decode()
        for part in text.split("<Key>")[1:]:
            keys.append(part.split("</Key>")[0])
        if "<IsTruncated>true</IsTruncated>" not in text:
            return keys
        token = text.split("<NextContinuationToken>")[1].split("</NextContinuationToken>")[0]


def du(path):
    out = subprocess.run(["du", "-sk", path], capture_output=True, text=True).stdout
    return int(out.split()[0]) * 1024


def buckets(data_dir, n):
    """Many buckets with one small object each take of the order of their data on disk, not a segment each."""
    c = conn()
    names = ["many%04d" % i for i in range(n)]
    for b in names:
        request(c, "PUT", "/" + b)
    before = du(data_dir)
    puts_before = stat("seg_puts")
    bad = 0
    for b in names:
        st, _, _ = request(c, "PUT", "/%s/only" % b, body(b + "/only", 1024))
        bad += st != 200
    check("%d buckets each took one object" % n, bad == 0, "%d puts failed" % bad)
    took = stat("seg_puts") - puts_before
    check("each object is a record of its bucket's log", took >= n, "seg_puts rose by %d" % took)
    grew = du(data_dir) - before
    per = grew // n
    # A record, its log's directories and the journal's line take a few blocks; a pre-sized segment would take MiBs.
    check("the disk grew by %d bytes a bucket, not a segment's size" % per, per <= 32 * 1024,
          "%d bytes a bucket for 1 KiB objects" % per)
    wrong = 0
    for b in names:
        st, data, _ = request(c, "GET", "/%s/only" % b)
        wrong += st != 200 or data != body(b + "/only", 1024)
    check("every one reads back whole", wrong == 0, "%d wrong" % wrong)


def burst(acked_path, seconds):
    """Clients put small objects until the worker is killed under them, each answered key written down."""
    lock = threading.Lock()
    done = []
    stop_at = time.time() + seconds

    def client(t):
        n = 0
        try:
            c = conn()
            while time.time() < stop_at:
                key = "b-%d-%d" % (t, n)
                st, _, _ = request(c, "PUT", "/crash/" + key, body(key))
                if st == 200:
                    with lock:
                        done.append(key)
                n += 1
        except Exception:
            pass

    ts = [threading.Thread(target=client, args=(t,)) for t in range(16)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    with open(acked_path, "w") as f:
        f.write("\n".join(done) + "\n")


def whole(bucket, acked_path, label, save=None, before=None):
    """Every answered put is there and whole, every key that is there at all is whole, and one gone answers 404."""
    acked = [k for k in open(acked_path).read().split() if k] if acked_path != "-" else []
    c = conn()
    missing = wrong = 0
    for k in acked:
        st, data, _ = request(c, "GET", "/%s/%s" % (bucket, k))
        missing += st != 200
        wrong += st == 200 and data != body(k)
    if acked:
        check("%s: every one of %d answered puts reads back" % (label, len(acked)), missing == 0,
              "%d missing" % missing)
        check("%s: and whole" % label, wrong == 0, "%d not whole" % wrong)
    keys = listed(c, bucket) or []
    half = 0
    for k in keys:
        st, data, _ = request(c, "GET", "/%s/%s" % (bucket, k))
        half += st != 200 or data != body(k)
    check("%s: each of the %d listed keys reads whole" % (label, len(keys)), half == 0 and keys,
          "%d of %d are not" % (half, len(keys)))
    if save:
        with open(save, "w") as f:
            f.write("\n".join(keys) + "\n")
    if before:
        now = set(keys)
        lost = [k for k in open(before).read().split() if k and k not in now]
        odd = ["%s:%d" % (k, st) for k in lost for st in [request(c, "GET", "/%s/%s" % (bucket, k))[0]] if st != 404]
        check("%s: each of the %d keys no longer listed answers 404" % (label, len(lost)), lost and not odd,
              "%s" % (odd[:5] if lost else "no key was dropped"))


def compact():
    """Deletes make most of the log dead; it is compacted while readers, one of them slow, read the rest."""
    c = conn()
    request(c, "PUT", "/cmp")
    keep = ["keep-%04d" % i for i in range(300)]
    gone = ["gone-%04d" % i for i in range(2700)]
    slow_key = "slow"
    slow_body = body(slow_key, 60000)
    bad = 0
    for i, k in enumerate(gone + keep):
        st, _, _ = request(c, "PUT", "/cmp/" + k, body(k, 1200))
        bad += st != 200
    st, _, _ = request(c, "PUT", "/cmp/" + slow_key, slow_body)
    check("3,001 small objects put", bad == 0 and st == 200, "%d failed" % bad)

    # A reader whose socket takes a few KiB at a time holds its record's offset across the compaction.
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.connect(("127.0.0.1", PORT))
    s.sendall(("GET /cmp/%s HTTP/1.1\r\nHost: x\r\n\r\n" % slow_key).encode())
    got = s.recv(2048)

    errors = []
    halt = threading.Event()

    def reader(t):
        rc = conn()
        i = t
        while not halt.is_set():
            k = keep[i % len(keep)]
            try:
                st, data, _ = request(rc, "GET", "/cmp/" + k)
            except Exception as e:
                errors.append("%s: %s" % (k, e))
                rc = conn()
                continue
            if st != 200 or data != body(k, 1200):
                errors.append("%s: %d, %d bytes" % (k, st, len(data)))
            i += 7

    rs = [threading.Thread(target=reader, args=(t,)) for t in range(4)]
    for r in rs:
        r.start()
    before = stat("seg_compactions")
    dc = conn()
    for k in gone:
        request(dc, "DELETE", "/cmp/" + k)
    deadline = time.time() + 20
    while time.time() < deadline and stat("seg_compactions") <= before:
        time.sleep(0.1)
    ran = stat("seg_compactions") - before
    time.sleep(0.5)
    halt.set()
    for r in rs:
        r.join()
    check("the log was compacted once most of it was dead", ran >= 1, "seg_compactions rose by %d" % ran)
    check("readers read every kept object whole across it", not errors, "; ".join(errors[:5]))

    s.settimeout(10)
    while True:
        try:
            part = s.recv(65536)
        except socket.timeout:
            break
        if not part:
            break
        got += part
        if b"\r\n\r\n" in got and len(got.split(b"\r\n\r\n", 1)[1]) >= len(slow_body):
            break
    s.close()
    head, _, rest = got.partition(b"\r\n\r\n")
    check("the slow reader got its record whole after the compaction", head.startswith(b"HTTP/1.1 200") and
          rest[:len(slow_body)] == slow_body, "%s, %d of %d bytes right" %
          (head[:20], sum(1 for a, b in zip(rest, slow_body) if a == b), len(slow_body)))
    after_compaction("after the compaction", keep, gone)


def stat_sum(name):
    """A counter summed over the runtime's shards, which a runtime of one prints once."""
    out = subprocess.run([BIN, "stats", RT], capture_output=True, text=True).stdout
    return sum(int(v) for k, _, v in (ln.partition(":") for ln in out.splitlines()) if k.strip() == name and
               v.strip().isdigit())


def worker_pids():
    s = stats()
    return [p for p in (s.get("shard_pids") or s.get("pid", "")).split(",") if p]


def held_deleted(pids, part):
    """The descriptors the workers hold of files under `part` that were removed."""
    n = 0
    for pid in pids:
        for fd in os.listdir("/proc/%s/fd" % pid):
            try:
                t = os.readlink("/proc/%s/fd/%s" % (pid, fd))
            except OSError:
                continue
            n += part in t and t.endswith("(deleted)")
    return n


def overwrite(data_dir):
    """One key written over and over beside keys written once: each compaction frees what it was begun for, the
    segments it empties go, and so do the descriptors of the files it replaced."""
    c = conn()
    request(c, "PUT", "/ovw")
    keep = ["live-%04d" % i for i in range(300)]
    bad = sum(request(c, "PUT", "/ovw/" + k, body(k, 1200))[0] != 200 for k in keep)
    runs, applied = stat_sum("seg_compaction_runs"), stat_sum("seg_compactions")
    hot = body("hot", 1200)
    failed = []

    def writer():
        wc = conn()
        failed.append(sum(request(wc, "PUT", "/ovw/hot", hot)[0] != 200 for _ in range(1125)))

    ws = [threading.Thread(target=writer) for _ in range(8)]
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    bad += sum(failed)
    check("9,300 puts answered", bad == 0 and len(failed) == 8, "%d failed" % bad)
    time.sleep(0.5)
    runs, applied = stat_sum("seg_compaction_runs") - runs, stat_sum("seg_compactions") - applied
    check("the log was compacted as the key's old records filled it", applied >= 4, "%d compactions" % applied)
    check("no compaction was begun that had nothing to free", runs <= 2 * applied + 2,
          "%d begun for %d applied" % (runs, applied))
    logs = [f for d in os.listdir(data_dir + "/ovw/seg") for f in os.listdir(data_dir + "/ovw/seg/" + d)
            if f.endswith(".log")]
    check("the segments the compactions emptied are gone", len(logs) <= 10, "%d segments: %s" % (len(logs), logs[:8]))
    # The files a compaction replaced are closed a second after it, at a turn of the loop.
    time.sleep(1.5)
    for _ in range(3):
        request(c, "GET", "/ovw/hot")
        time.sleep(0.05)
    held = held_deleted(worker_pids(), "/ovw/seg/")
    check("no descriptor of a replaced segment is held", held == 0, "%d held" % held)
    wrong = sum(1 for k in keep if request(c, "GET", "/ovw/" + k)[:2] != (200, body(k, 1200)))
    wrong += request(c, "GET", "/ovw/hot")[:2] != (200, hot)
    check("every key reads its last body", wrong == 0, "%d wrong" % wrong)


def after_compaction(label, keep, gone):
    c = conn()
    wrong = sum(1 for k in keep if request(c, "GET", "/cmp/" + k)[:2] != (200, body(k, 1200)))
    check("%s: every kept object reads whole" % label, wrong == 0, "%d wrong" % wrong)
    back = sum(1 for k in gone[::50] if request(c, "GET", "/cmp/" + k)[0] != 404)
    check("%s: no deleted object came back" % label, back == 0, "%d came back" % back)


def compacted():
    after_compaction("after a restart", ["keep-%04d" % i for i in range(300)], ["gone-%04d" % i for i in range(2700)])


def change(data_dir):
    """A record changed where it lies (its tags, a rename) is written out to a file of its own first."""
    c = conn()
    request(c, "PUT", "/chg")
    k = "tagged"
    st, _, _ = request(c, "PUT", "/chg/" + k, body(k))
    before = stat("seg_moved_out")
    path = os.path.join(data_dir, "chg", "data", "%s" % rel(k))
    check("a small object is a record, with no file", st == 200 and not os.path.exists(path),
          "status %d, file there: %s" % (st, os.path.exists(path)))
    tags = "<Tagging><TagSet><Tag><Key>colour</Key><Value>teal</Value></Tag></TagSet></Tagging>"
    st, _, _ = request(c, "PUT", "/chg/%s?tagging" % k, tags.encode())
    check("its tags are written", st == 200, "status %d" % st)
    check("it was written out of the log to do so", stat("seg_moved_out") == before + 1,
          "seg_moved_out %d -> %d" % (before, stat("seg_moved_out")))
    check("and is a file now", os.path.exists(path), path)
    st, data, _ = request(c, "GET", "/chg/%s?tagging" % k)
    check("its tags read back", st == 200 and b"teal" in data, "%d %s" % (st, data[:200]))
    st, data, _ = request(c, "GET", "/chg/" + k)
    check("its body still reads whole", st == 200 and data == body(k), "status %d, %d bytes" % (st, len(data)))

    # A new body over the file of a record that moved out makes it a record again, and its file goes.
    st, _, _ = request(c, "PUT", "/chg/" + k, body(k, 77))
    check("a small put over it is a record again, its file gone", st == 200 and not os.path.exists(path),
          "status %d, file there: %s" % (st, os.path.exists(path)))
    st, data, _ = request(c, "GET", "/chg/" + k)
    check("and reads as the new body", st == 200 and data == body(k, 77), "status %d, %d bytes" % (st, len(data)))

    # A rename gives a file a second name, so a record moved is written out first; one moved onto a record ends it.
    request(c, "PUT", "/chg/mv-a", body("mv-a"))
    request(c, "PUT", "/chg/mv-c", body("mv-c"))
    st, _, _ = request(c, "MOVE", "/~dav/chg/mv-a", None, {"Destination": "http://x/~dav/chg/mv-b"})
    check("a record is renamed", st == 201, "status %d" % st)
    st, data, _ = request(c, "GET", "/chg/mv-b")
    check("it reads whole under its new name", st == 200 and data == body("mv-a"), "status %d, %d bytes" % (st, len(data)))
    check("and not under its old one", request(c, "GET", "/chg/mv-a")[0] == 404, "the old name still reads")
    st, _, _ = request(c, "MOVE", "/~dav/chg/mv-b", None, {"Destination": "http://x/~dav/chg/mv-c"})
    check("a rename onto a record replaces it", st == 204, "status %d" % st)
    st, data, _ = request(c, "GET", "/chg/mv-c")
    check("which reads as what was moved there", st == 200 and data == body("mv-a"), "status %d, %d bytes" % (st, len(data)))

    # A large body over a record makes it a file, and the record ends.
    st, _, _ = request(c, "PUT", "/chg/" + k, body(k, 200000))
    check("a large put over a record is a file", st == 200 and os.path.exists(path), "status %d" % st)
    st, data, _ = request(c, "GET", "/chg/" + k)
    check("and reads as the large body", st == 200 and data == body(k, 200000), "status %d, %d bytes" % (st, len(data)))


def changed(label):
    """What the changes in place left is what a later start reads: no record they ended comes back."""
    c = conn()
    st, data, _ = request(c, "GET", "/chg/tagged")
    check("%s: the large body over a record reads" % label, st == 200 and data == body("tagged", 200000),
          "status %d, %d bytes" % (st, len(data)))
    st, data, _ = request(c, "GET", "/chg/mv-c")
    check("%s: the rename onto a record reads" % label, st == 200 and data == body("mv-a"),
          "status %d, %d bytes" % (st, len(data)))
    gone = [k for k in ("mv-a", "mv-b") if request(c, "GET", "/chg/" + k)[0] != 404]
    check("%s: no name a rename left reads" % label, not gone, ", ".join(gone))


def rel(key):
    h = hashlib.sha256(key.encode()).hexdigest()
    return h[:2] + "/" + h


def deletes(phase):
    """Deleted records stay deleted across clean and unclean starts."""
    c = conn()
    if phase == "put":
        request(c, "PUT", "/del")
        for i in range(50):
            request(c, "PUT", "/del/d%02d" % i, body("d%02d" % i))
        bad = sum(1 for i in range(0, 50, 2) if request(c, "DELETE", "/del/d%02d" % i)[0] != 204)
        check("25 records deleted", bad == 0, "%d deletes failed" % bad)
    back = sum(1 for i in range(0, 50, 2) if request(c, "GET", "/del/d%02d" % i)[0] != 404)
    kept = sum(1 for i in range(1, 50, 2) if request(c, "GET", "/del/d%02d" % i)[:2] != (200, body("d%02d" % i)))
    check("%s: the deleted stay deleted" % phase, back == 0, "%d came back" % back)
    check("%s: the rest read whole" % phase, kept == 0, "%d wrong" % kept)
    keys = listed(c, "del") or []
    check("%s: a list names the 25 left" % phase, len(keys) == 25, "%d listed" % len(keys))


def beats(data_dir, phase):
    """A file and a live record of one key are a write cut before its answer, and the record, the newer, wins."""
    c = conn()
    if phase == "put":
        request(c, "PUT", "/win")
        # The second key's record is the log's last batch, which the test then tears.
        for k in ("both", "torn"):
            path = os.path.join(data_dir, "win", "data", rel(k))
            request(c, "PUT", "/win/" + k, body(k, 300000))
            open(os.path.join(data_dir, "..", k + ".file"), "wb").write(open(path, "rb").read())
            st, _, _ = request(c, "PUT", "/win/" + k, body(k, 500))
            check("a small put over a file of %s is a record and the file goes" % k,
                  st == 200 and not os.path.exists(path), "status %d, file there: %s" % (st, os.path.exists(path)))
        return
    k = "both"
    path = os.path.join(data_dir, "win", "data", rel(k))
    st, data, _ = request(c, "GET", "/win/" + k)
    check("after a start that read the files, the record is what reads", st == 200 and data == body(k, 500),
          "status %d, %d bytes" % (st, len(data)))
    check("and the file of the older write is gone", not os.path.exists(path), path)
    st, data, _ = request(c, "GET", "/win/torn")
    check("a file whose record over it was torn off is what reads", st == 200 and data == body("torn", 300000),
          "status %d, %d bytes" % (st, len(data)))


def sse(data_dir):
    """An encrypted small body is a record too, and no plaintext of it is in the log."""
    c = conn()
    request(c, "PUT", "/enc")
    secret = (b"plaintext-marker-" * 64)[:1000]
    before = stat("seg_puts")
    st, _, r = request(c, "PUT", "/enc/s", secret, {"x-amz-server-side-encryption": "AES256"})
    check("an AES256 put of a small body is answered AES256", st == 200 and
          r.getheader("x-amz-server-side-encryption") == "AES256", "status %d" % st)
    check("and is a record", stat("seg_puts") == before + 1, "seg_puts %d -> %d" % (before, stat("seg_puts")))
    st, data, r = request(c, "GET", "/enc/s")
    check("it reads back as its plaintext", st == 200 and data == secret, "status %d" % st)
    leaked = []
    for root, _, files in os.walk(os.path.join(data_dir, "enc", "seg")):
        for f in files:
            if b"plaintext-marker" in open(os.path.join(root, f), "rb").read():
                leaked.append(f)
    check("no segment holds its plaintext", not leaked, ", ".join(leaked))


def records_in(bucket_dir):
    """Every record image in the bucket's segments: its key, its segment, where its header and its body begin."""
    import struct
    out = {}
    for root, _, files in os.walk(os.path.join(bucket_dir, "seg")):
        for f in files:
            if not f.endswith(".log"):
                continue
            path = os.path.join(root, f)
            raw = open(path, "rb").read()
            at = raw.find(b"SKLOBJ\x01\x00")
            while at >= 0:
                try:
                    header_len, body_len = struct.unpack_from("<II", raw, at + 12)
                    n, = struct.unpack_from("<I", raw, at + 24 + 36)
                    key = raw[at + 24 + 40:at + 24 + 40 + n].decode()
                    out[key] = (path, at, at + header_len)
                except (struct.error, UnicodeDecodeError):
                    pass
                at = raw.find(b"SKLOBJ\x01\x00", at + 1)
    return out


def flip(path, at):
    """One byte of the file changed, as a disk that went bad or someone who can write it would."""
    with open(path, "r+b") as f:
        f.seek(at)
        b = f.read(1)
        f.seek(at)
        f.write(bytes([b[0] ^ 0x5A]))
        f.flush()
        os.fsync(f.fileno())


DAMAGE = {"rot": b"ROTMARK-" * 250, "hdr": b"HDRMARK-" * 250, "seal": b"SEALMARK" * 250,
          "meta": b"METAMARK" * 250}


def wait_until(fn, secs):
    end = time.time() + secs
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.1)
    return False


def damage(data_dir, phase):
    """A record the disk or someone else changed is found as a changed file is: by the scrub, by its header's CRC,
    by the seal of an encrypted one; a start without journals reads the records whole from the log."""
    c = conn()
    bdir = os.path.join(data_dir, "dmg")
    if phase == "put":
        request(c, "PUT", "/dmg")
        before = stat("seg_puts")
        for k, v in DAMAGE.items():
            h = {"x-amz-server-side-encryption": "AES256"} if k == "seal" else {}
            if k == "meta":
                h = {"Content-Type": "text/x-seg", "x-amz-meta-colour": "blue"}
            st, _, _ = request(c, "PUT", "/dmg/" + k, v, h)
            check("%s is stored" % k, st == 200, "status %d" % st)
        check("each is a record", stat("seg_puts") == before + len(DAMAGE),
              "seg_puts %d -> %d" % (before, stat("seg_puts")))
        passes = stat("scrub_passes")
        check("the scrub reads them all and finds none changed",
              wait_until(lambda: stat("scrub_passes") >= passes + 2, 40) and stat("scrub_corrupt") == 0,
              "passes %d -> %d, corrupt %d" % (passes, stat("scrub_passes"), stat("scrub_corrupt")))
        recs = records_in(bdir)
        check("the log holds each of them", set(DAMAGE) <= set(recs), sorted(recs))
        if not set(DAMAGE) <= set(recs):
            return
        path, _, data = recs["rot"]
        flip(path, data + 1000)
        check("a record whose body changed is found by the scrub", wait_until(lambda: stat("scrub_corrupt") >= 1, 30),
              "scrub_corrupt %d" % stat("scrub_corrupt"))
        return
    if phase == "torn-header":
        # Taken while the runtime is stopped, so no copy it holds in memory answers for the disk.
        recs = records_in(bdir)
        path, head, _ = recs["hdr"]
        flip(path, head + 24)
        path, _, data = recs["seal"]
        flip(path, data + 100)
        return
    if phase == "read":
        st, got, _ = request(c, "GET", "/dmg/hdr")
        check("a record whose header changed is not answered as an object", st not in (200, 206),
              "status %d, %d bytes" % (st, len(got)))
        st, got, _ = request(c, "GET", "/dmg/seal")
        check("an encrypted record whose sealed bytes changed is not answered", st not in (200, 206),
              "status %d, %d bytes" % (st, len(got)))
        st, got, r = request(c, "GET", "/dmg/meta")
        check("a record nobody changed still reads whole", st == 200 and got == DAMAGE["meta"],
              "status %d, %d bytes" % (st, len(got)))
        return
    if phase == "unjournaled":
        st, got, r = request(c, "GET", "/dmg/meta")
        check("a start with every journal removed reads a record whole from the log",
              st == 200 and got == DAMAGE["meta"], "status %d, %d bytes" % (st, len(got)))
        check("with its type and its metadata",
              (r.getheader("Content-Type"), r.getheader("x-amz-meta-colour")) == ("text/x-seg", "blue"),
              (r.getheader("Content-Type"), r.getheader("x-amz-meta-colour")))
        st, got, _ = request(c, "GET", "/dmg/hdr")
        check("and still answers no object for the record whose header changed", st not in (200, 206),
              "status %d, %d bytes" % (st, len(got)))
        keys = listed(c, "dmg")
        check("which a list does not name either", keys is not None and "hdr" not in keys and "meta" in keys, keys)


def spread(phase, n):
    """Keys of every shard put and read over connections that land on every shard."""
    if phase == "put":
        c = conn()
        request(c, "PUT", "/spread")
        bad = 0
        for i in range(n):
            k = "s%04d" % i
            bad += request(c, "PUT", "/spread/" + k, body(k))[0] != 200
        check("%d keys put across the shards" % n, bad == 0, "%d failed" % bad)
    wrong = []
    lock = threading.Lock()

    def reader(t):
        try:
            rc = conn()
            for i in range(t, n, 8):
                k = "s%04d" % i
                st, data, _ = request(rc, "GET", "/spread/" + k)
                if st != 200 or data != body(k):
                    with lock:
                        wrong.append("%s:%d" % (k, st))
        except Exception as e:
            with lock:
                wrong.append("reader %d: %s" % (t, e))

    rs = [threading.Thread(target=reader, args=(t,)) for t in range(8)]
    for r in rs:
        r.start()
    for r in rs:
        r.join()
    check("%s: every key reads whole from every shard" % phase, not wrong, "%d wrong: %s" % (len(wrong), wrong[:5]))


def shard_compact():
    """Readers on every shard read records while overwrites and deletes compact each shard's log, twice."""
    c = conn()
    request(c, "PUT", "/scmp")
    keep = ["k%04d" % i for i in range(400)]
    rounds = 2
    # Version 0 of every kept key is a body of its own, so an older version read at a newer place tells itself.
    # `done` is the version whose PUT was answered, `begun` the one whose PUT may be under way.
    done = {k: 0 for k in keep}
    begun = {k: 0 for k in keep}
    lock = threading.Lock()

    def want(k, v):
        return body("%s#%d" % (k, v), 1500 + v * 40)

    bad = sum(request(c, "PUT", "/scmp/" + k, want(k, 0))[0] != 200 for k in keep)
    check("400 small objects put across four shards", bad == 0, "%d failed" % bad)
    errors = []
    reads = [0]
    halt = threading.Event()

    def reader(t):
        rc = conn()
        i = t
        while not halt.is_set():
            k = keep[i % len(keep)]
            with lock:
                lo = done[k]
            try:
                st, data, _ = request(rc, "GET", "/scmp/" + k)
            except Exception as e:
                errors.append("%s: %s" % (k, e))
                rc = conn()
                continue
            with lock:
                hi = begun[k]
            # A read that raced an overwrite may answer either version, nothing else.
            if st != 200 or data not in [want(k, v) for v in range(lo, hi + 1)]:
                errors.append("%s: %d, %d bytes (v%d..v%d)" % (k, st, len(data), lo, hi))
            reads[0] += 1
            i += 13

    rs = [threading.Thread(target=reader, args=(t,)) for t in range(16)]
    for r in rs:
        r.start()
    before = stat("seg_compactions")
    per_round = []
    wc = conn()
    for rnd in range(1, rounds + 1):
        at = stat("seg_compactions")
        # Dead bytes past half of every shard's log: each kept key overwritten, and as many again put and deleted.
        gone = ["g%d-%04d" % (rnd, i) for i in range(3000)]
        for k in gone:
            request(wc, "PUT", "/scmp/" + k, body(k, 1500))
        for k in keep:
            with lock:
                begun[k] = rnd
            st, _, _ = request(wc, "PUT", "/scmp/" + k, want(k, rnd))
            with lock:
                done[k] = rnd if st == 200 else done[k]
        for k in gone:
            request(wc, "DELETE", "/scmp/" + k)
        deadline = time.time() + 20
        while time.time() < deadline and stat("seg_compactions") < at + 3:
            time.sleep(0.1)
        time.sleep(0.5)
        per_round.append(stat("seg_compactions") - at)
    halt.set()
    for r in rs:
        r.join()
    check("the shards' logs were compacted in both rounds", all(n >= 3 for n in per_round),
          "seg_compactions rose by %s" % per_round)
    check("readers on every shard read the latest version whole across them (%d reads)" % reads[0],
          not errors and reads[0] > 1000, "%d wrong: %s" % (len(errors), "; ".join(errors[:5])))
    wrong = sum(1 for k in keep if request(c, "GET", "/scmp/" + k)[:2] != (200, want(k, rounds)))
    check("after them every kept key reads its last version", wrong == 0, "%d wrong" % wrong)


def trash(data_dir):
    """A bucket emptied and deleted leaves the disk while the runtime runs: its records lie in it, not in files."""
    c = conn()
    request(c, "PUT", "/trsh")
    keys = ["k%05d" % i for i in range(2000)]
    put = sum(1 for k in keys if request(c, "PUT", "/trsh/" + k, body(k, 3000))[0] == 200)
    check("2,000 small objects written", put == len(keys), "%d answered 200" % put)
    held = du(os.path.join(data_dir, "trsh"))
    gone = sum(1 for k in keys if request(c, "DELETE", "/trsh/" + k)[0] == 204)
    st = request(c, "DELETE", "/trsh")[0]
    check("the emptied bucket was deleted", gone == len(keys) and st == 204, "%d deletes, bucket %d" % (gone, st))
    trash_dir = os.path.join(data_dir, ".trash")
    left = lambda: os.listdir(trash_dir) if os.path.isdir(trash_dir) else []
    check("its directory left .trash while the runtime runs (it held %d KiB)" % (held // 1024),
          wait_until(lambda: not left(), 10), "still there: %s" % left()[:3])


def main():
    cmd = sys.argv[1]
    if cmd == "buckets":
        buckets(sys.argv[2], int(sys.argv[3]))
    elif cmd == "burst":
        burst(sys.argv[2], float(sys.argv[3]))
    elif cmd == "whole":
        whole(sys.argv[2], sys.argv[3], sys.argv[4], *sys.argv[5:7])
    elif cmd == "compact":
        compact()
    elif cmd == "shard-compact":
        shard_compact()
    elif cmd == "compacted":
        compacted()
    elif cmd == "overwrite":
        overwrite(sys.argv[2])
    elif cmd == "change":
        change(sys.argv[2])
    elif cmd == "changed":
        changed(sys.argv[2])
    elif cmd == "deletes":
        deletes(sys.argv[2])
    elif cmd == "beats":
        beats(sys.argv[2], sys.argv[3])
    elif cmd == "sse":
        sse(sys.argv[2])
    elif cmd == "trash":
        trash(sys.argv[2])
    elif cmd == "damage":
        damage(sys.argv[2], sys.argv[3])
    elif cmd == "spread":
        spread(sys.argv[2], int(sys.argv[3]))


main()
