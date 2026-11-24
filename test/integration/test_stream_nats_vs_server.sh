#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The same NATS sessions to a stream's --nats and to a real nats-server 2.15 (JetStream on, file storage, one user),
# and their answers compared field by field: the core protocol as a raw client speaks it, and the JetStream API on
# $JS.API.> with its JSON. NATS_SERVER names the nats-server binary; without one the test is skipped.
#
# What is masked, because it is a clock or an identity: an INFO beyond the first (nats-server sends another after
# CONNECT; a client takes one at any time); INFO's server_id, server_name, version, go, git_commit, host,
# port, client_id, client_ip, nonce, xkey, connect_urls, cluster and domain; JSON's created, ts, first_ts, last_ts and
# time stamps, a stream's bytes (each server's own record overhead), cluster and leader names; an ack subject's
# timestamp token. Everything else -- which messages arrive where, an -ERR's text, a header's status line, a JSON
# answer's type, error code, err_code and description, sequences, counts -- must be the same.
#
# What each part would catch:
#   * a CONNECT, PING, SUB, PUB, HPUB or UNSUB answered otherwise than nats-server answers it (verbose +OK, -ERR text,
#     a connection kept where nats-server closes it, or closed where it keeps it)
#   * a wildcard (* or >) matching more or less than nats-server's, an UNSUB's max delivered past or short of it
#   * a queue group's message given twice or to nobody, headers changed on the way, no responders not a 503
#   * a JetStream API answer of another type, error code or description than nats-server's: a stream made twice, one
#     whose subjects overlap another's, one not found; a Msg-Id duplicate stored, a wrong Expected-Last-Sequence taken
#   * a stream's or a consumer's counts (messages, first and last sequence, pending, ack floor) apart from nats-server's
#     for the same publishes, gets, deletes, acks and purges; an ack subject of other tokens, an ack sent as a request
#     (AckSync) not answered once it is applied
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: a stream's --nats answers as nats-server 2.15 answers ==="
NATS_SERVER="${NATS_SERVER:-$HOME/socketley-perf/stream/compet/nats/nats-server}"
[ -x "$NATS_SERVER" ] || { echo "  SKIP: no nats-server at $NATS_SERVER (NATS_SERVER)"; echo "  Results: 0/0"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0"; exit 0; }
daemon_isolate streamnatsvs
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1614))
N=$((SL_PORT_BASE + 1615))
NS=$((SL_PORT_BASE + 1616))
NSPID=""
trap '[ -n "$NSPID" ] && { kill "$NSPID" 2>/dev/null; wait "$NSPID" 2>/dev/null; }; daemon_stop' EXIT
echo "  $("$NATS_SERVER" --version 2>&1 | head -1) on $NS"
"$NATS_SERVER" -a 127.0.0.1 -p "$NS" -js -sd "$T/nats-js" --user app --pass app-pencil-long >"$T/nats-server.log" 2>&1 &
NSPID=$!
daemon_start "$BIN"
printf 'app-pencil-long\n' | "$BIN" stream passwd "$T/users" app >/dev/null 2>&1
cat > "$T/acl" <<'EOF'
allow User:app all topic:*
allow User:app all group:*
allow User:app all cluster
EOF
"$BIN" create stream vs -p "$P" --nats "$N" --users "$T/users" --acl "$T/acl" --dir "$T/d" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --nats is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up() { for q in "$@"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done; }
up "$P" "$N" "$NS"
kill -0 "$NSPID" 2>/dev/null && ok || bad "nats-server runs" "$(tail -3 "$T/nats-server.log")"

tally_to_end < <(timeout 240 python3 -u - "$N" "$NS" 2>&1 <<'PY'
import base64, json, socket, sys, time

ours, theirs = int(sys.argv[1]), int(sys.argv[2])
USER, PASS = "app", "app-pencil-long"

class Conn:
    """A raw NATS client: what the server sends, op by op, as tuples."""
    def __init__(self, port, user=USER, pw=PASS, **opts):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""
        self.closed = False
        first = self.line()
        self.info = json.loads(first[5:]) if first.startswith(b"INFO ") else {}
        c = {"verbose": False, "pedantic": False, "user": user, "pass": pw, "headers": True,
             "no_responders": True, "protocol": 1, "lang": "python", "version": "0"}
        c.update(opts)
        self.send(b"CONNECT " + json.dumps(c).encode() + b"\r\n")
    def send(self, b):
        try:
            self.s.sendall(b)
        except OSError:
            self.closed = True
    def fill(self, deadline):
        while True:
            left = deadline - time.time()
            if left <= 0:
                return False
            self.s.settimeout(left)
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                return False
            except OSError:
                self.closed = True
                return False
            if not d:
                self.closed = True
                return False
            self.buf += d
            return True
    def line(self, wait=5.0):
        deadline = time.time() + wait
        while b"\r\n" not in self.buf:
            if not self.fill(deadline):
                return None
        l, self.buf = self.buf.split(b"\r\n", 1)
        return l
    def exact(self, n, deadline):
        while len(self.buf) < n + 2:
            if not self.fill(deadline):
                return None
        d, self.buf = self.buf[:n], self.buf[n + 2:]
        return d
    def op(self, wait=5.0):
        """The next op the server sent; a server PING answered; None for nothing within `wait`, CLOSED once closed."""
        deadline = time.time() + wait
        while True:
            l = self.line(max(deadline - time.time(), 0.001))
            if l is None:
                return ("CLOSED",) if self.closed else None
            w = l.split(b" ")
            v = w[0].upper()
            if v == b"PING":
                self.send(b"PONG\r\n")
                continue
            if v == b"MSG":
                subj, sid = w[1].decode(), w[2].decode()
                reply = w[3].decode() if len(w) == 5 else None
                return ("MSG", subj, sid, reply, self.exact(int(w[-1]), deadline))
            if v == b"HMSG":
                subj, sid = w[1].decode(), w[2].decode()
                reply = w[3].decode() if len(w) == 6 else None
                hl, tl = int(w[-2]), int(w[-1])
                d = self.exact(tl, deadline)
                return ("HMSG", subj, sid, reply, d[:hl] if d is not None else None, d[hl:] if d is not None else None)
            if v == b"-ERR":
                return ("-ERR", l[5:].decode())
            if v == b"INFO":
                continue   # an INFO may come at any time (nats-server sends one after CONNECT): a client takes it
            return (l.decode(),)
    def flush(self, wait=5.0):
        """PING, and every op before its PONG; CLOSED where the server closed instead."""
        self.send(b"PING\r\n")
        out = []
        while True:
            o = self.op(wait)
            if o is None or o == ("PONG",):
                return out
            out.append(o)
            if o == ("CLOSED",):
                return out
    def drain(self, wait=0.3):
        out = []
        while True:
            o = self.op(wait)
            if o is None:
                return out
            out.append(o)
            if o == ("CLOSED",):
                return out
    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

def msg_view(o):
    """A delivered message as compared: op, subject, sid, reply, header bytes, payload."""
    if o[0] == "MSG":
        return ("MSG", o[1], o[2], o[3], o[4])
    if o[0] == "HMSG":
        return ("HMSG", o[1], o[2], o[3], o[4], o[5])
    return o

MASK = {"created", "ts", "first_ts", "last_ts", "time", "bytes", "cluster", "leader", "domain", "server_id",
        "server_name", "version", "go", "git_commit", "host", "port", "client_id", "client_ip", "nonce", "xkey",
        "connect_urls", "metadata", "api", "ip", "seen", "last_active", "num_subjects", "subjects_filter"}
def masked(v):
    if isinstance(v, dict):
        return {k: masked(x) for k, x in v.items() if k not in MASK}
    if isinstance(v, list):
        return [masked(x) for x in v]
    return v

def pick(d, *paths):
    """The fields `paths` (dotted) of a JSON answer, absent ones as None."""
    out = {}
    for p in paths:
        x = d
        for part in p.split("."):
            x = x.get(part) if isinstance(x, dict) else None
        out[p] = x
    return out

class JS:
    """JetStream API requests over one connection: each its own reply inbox and subscription, the JSON answer. A
    JetStream message delivered to an inbox comes under its own subject, so the answer is told by its sid."""
    def __init__(self, c):
        self.c = c
        self.n = 0
    def raw(self, subject, body=b"", headers=None, wait=5.0):
        self.n += 1
        inbox = "_INBOX.vs.%d" % self.n
        sid = str(1000 + self.n)
        self.c.send(b"SUB %s %s\r\n" % (inbox.encode(), sid.encode()))
        if headers is None:
            self.c.send(b"PUB %s %s %d\r\n%s\r\n" % (subject.encode(), inbox.encode(), len(body), body))
        else:
            h = b"NATS/1.0\r\n" + b"".join(b"%s: %s\r\n" % (k.encode(), v.encode()) for k, v in headers) + b"\r\n"
            self.c.send(b"HPUB %s %s %d %d\r\n%s%s\r\n" % (subject.encode(), inbox.encode(), len(h), len(h) + len(body),
                                                          h, body))
        deadline = time.time() + wait
        got = None
        while time.time() < deadline:
            o = self.c.op(max(deadline - time.time(), 0.001))
            if o is None or o == ("CLOSED",):
                got = o
                break
            if o[0] in ("MSG", "HMSG") and o[2] == sid:
                got = o
                break
        self.c.send(b"UNSUB %s\r\n" % sid.encode())
        return got
    def req(self, subject, obj=None, headers=None, wait=5.0):
        body = b"" if obj is None else (obj if isinstance(obj, bytes) else json.dumps(obj).encode())
        o = self.raw(subject, body, headers, wait)
        if o is None or o[0] not in ("MSG", "HMSG"):
            return {"no answer": str(o)}
        if o[0] == "HMSG" and not o[5]:
            return {"status": o[4].split(b"\r\n")[0].decode()}
        try:
            return json.loads(o[-1])
        except ValueError:
            return {"not json": o[-1][:80].decode("latin-1")}

def err(d):
    e = d.get("error") if isinstance(d, dict) else None
    return (e.get("code"), e.get("err_code"), e.get("description")) if isinstance(e, dict) else None

def scenario(port):
    out = {}
    # INFO, sign-in, verbose.
    a = Conn(port)
    out["info"] = pick(a.info, "headers", "max_payload", "proto", "auth_required", "jetstream", "tls_required")
    out["connect, ping"] = a.flush()
    bad = Conn(port, pw="wrong-pencil")
    out["wrong password"] = bad.flush()
    bad.close()
    v = Conn(port, verbose=True)
    out["verbose connect"] = v.drain()
    v.send(b"SUB v 1\r\nPUB v 1\r\nx\r\nUNSUB 1\r\n")
    out["verbose sub pub unsub"] = [msg_view(o) for o in v.flush()]
    v.close()
    # Publish and subscribe: one connection to itself, then another's.
    a.send(b"SUB foo 1\r\nPUB foo 5\r\nhello\r\nPUB foo bar 2\r\nhi\r\nPUB foo 0\r\n\r\n")
    out["pub sub reply empty"] = [msg_view(o) for o in a.flush()]
    b = Conn(port)
    b.flush()
    b.send(b"SUB a.* 2\r\nSUB a.> 3\r\nSUB a.b.c 4\r\nSUB > 5\r\n")
    b.flush()
    a.send(b"PUB a.b.c 1\r\n1\r\nPUB a.b 1\r\n2\r\nPUB a 1\r\n3\r\nPUB b.a 1\r\n4\r\n")
    a.flush()
    out["wildcards"] = sorted(msg_view(o) for o in b.flush())
    b.send(b"UNSUB 2\r\nUNSUB 3\r\nUNSUB 4\r\nUNSUB 5\r\nSUB m 6\r\nUNSUB 6 2\r\nSUB u 7\r\nUNSUB 7\r\n")
    b.flush()
    a.send(b"PUB m 1\r\n1\r\nPUB m 1\r\n2\r\nPUB m 1\r\n3\r\nPUB u 1\r\nx\r\n")
    a.flush()
    out["unsub max, unsub"] = [msg_view(o) for o in b.flush()]
    h = b"NATS/1.0\r\nA: 1\r\nB: two\r\n\r\n"
    b.send(b"SUB h 8\r\n")
    b.flush()
    a.send(b"HPUB h %d %d\r\n%shello\r\n" % (len(h), len(h) + 5, h))
    a.send(b"HPUB h r.1 %d %d\r\n%s\r\n" % (len(h), len(h), h))
    a.flush()
    out["hpub"] = [msg_view(o) for o in b.flush()]
    # A queue group: each message to one member, every one to some.
    q1, q2 = Conn(port), Conn(port)
    q1.send(b"SUB q grp 1\r\n")
    q2.send(b"SUB q grp 1\r\n")
    q1.flush(); q2.flush()
    for i in range(20):
        a.send(b"PUB q 2\r\n%02d\r\n" % i)
    a.flush()
    got = [o[4] for o in q1.flush() + q2.flush() if o[0] == "MSG"]
    out["queue group"] = (len(got), sorted(got) == [b"%02d" % i for i in range(20)])
    q1.close(); q2.close()
    # No responders: a request nobody subscribes to answered 503 on the inbox.
    a.send(b"SUB _INBOX.nr 9\r\nPUB nobody.home _INBOX.nr 0\r\n\r\n")
    out["no responders"] = [msg_view(o) for o in a.flush()]
    # Refusals: pedantic subjects, an unknown op, a payload past max_payload.
    p = Conn(port, pedantic=True)
    p.flush()
    p.send(b"PUB a.* 1\r\nx\r\nSUB a..b 1\r\nPUB ok 1\r\nx\r\n")
    out["pedantic refusals"] = [msg_view(o) for o in p.flush()]
    p.close()
    u = Conn(port)
    u.flush()
    u.send(b"FOO\r\n")
    out["unknown op"] = u.flush(2.0)
    u.close()
    big = Conn(port)
    big.flush()
    mp = int(big.info.get("max_payload", 1048576))
    big.send(b"PUB big %d\r\n" % (mp + 1))
    out["past max_payload"] = big.flush(2.0)
    big.close()
    b.close()

    # JetStream.
    j = JS(a)
    cfg = {"name": "ORDERS", "subjects": ["orders.*"], "storage": "file", "retention": "limits", "max_msgs": -1,
           "max_bytes": -1, "max_age": 0, "discard": "old", "num_replicas": 1, "duplicate_window": 120000000000}
    r = j.req("$JS.API.STREAM.CREATE.ORDERS", cfg)
    out["stream create"] = pick(r, "type", "error", "config.name", "config.subjects", "config.retention", "config.storage",
                                "config.max_msgs", "config.discard", "config.num_replicas", "config.duplicate_window",
                                "state.messages", "state.first_seq", "state.last_seq", "state.consumer_count")
    out["stream create again"] = (r2 := j.req("$JS.API.STREAM.CREATE.ORDERS", cfg)).get("type"), err(r2)
    out["stream create other config"] = err(j.req("$JS.API.STREAM.CREATE.ORDERS", dict(cfg, subjects=["other.*"])))
    out["stream create overlap"] = err(j.req("$JS.API.STREAM.CREATE.MORE", dict(cfg, name="MORE")))
    out["stream create name mismatch"] = err(j.req("$JS.API.STREAM.CREATE.X", dict(cfg, name="Y", subjects=["y"])))
    out["stream create invalid name"] = err(j.req("$JS.API.STREAM.CREATE.a*b", dict(cfg, name="a*b", subjects=["ab"])))
    acks = []
    for i in range(3):
        acks.append(masked(j.req("orders.%s" % "abc"[i], b"m%d" % i)))
    out["publish acks"] = acks
    out["msg id"] = [masked(j.req("orders.d", b"dup", headers=[("Nats-Msg-Id", "x1")])) for _ in range(2)]
    out["expected last sequence"] = [masked(j.req("orders.e", b"e", headers=[("Nats-Expected-Last-Sequence", s)]))
                                     for s in ("99", "4")]
    out["expected stream"] = masked(j.req("orders.f", b"f", headers=[("Nats-Expected-Stream", "NOPE")]))
    info = j.req("$JS.API.STREAM.INFO.ORDERS")
    out["stream info"] = pick(info, "type", "state.messages", "state.first_seq", "state.last_seq", "state.consumer_count",
                              "config.subjects")
    out["stream info unknown"] = err(j.req("$JS.API.STREAM.INFO.NOPE"))
    out["stream names"] = pick(j.req("$JS.API.STREAM.NAMES", {}), "type", "total", "streams")
    lst = j.req("$JS.API.STREAM.LIST", {})
    out["stream list"] = (lst.get("type"), lst.get("total"), [s.get("config", {}).get("name") for s in lst.get("streams") or []])
    g = j.req("$JS.API.STREAM.MSG.GET.ORDERS", {"seq": 2})
    m = g.get("message") or {}
    out["msg get"] = (g.get("type"), m.get("subject"), m.get("seq"), base64.b64decode(m.get("data", "")) if m.get("data") else None)
    out["msg get last by subject"] = pick(j.req("$JS.API.STREAM.MSG.GET.ORDERS", {"last_by_subj": "orders.a"}),
                                          "message.subject", "message.seq")
    out["msg get none"] = err(j.req("$JS.API.STREAM.MSG.GET.ORDERS", {"seq": 99}))
    out["msg delete"] = masked(j.req("$JS.API.STREAM.MSG.DELETE.ORDERS", {"seq": 2}))
    out["msg delete again"] = err(j.req("$JS.API.STREAM.MSG.DELETE.ORDERS", {"seq": 2}))
    out["info after delete"] = pick(j.req("$JS.API.STREAM.INFO.ORDERS"), "state.messages", "state.first_seq",
                                    "state.last_seq", "state.num_deleted")
    # A durable pull consumer, explicit acks.
    c = j.req("$JS.API.CONSUMER.CREATE.ORDERS.dur", {"stream_name": "ORDERS", "config": {
        "durable_name": "dur", "ack_policy": "explicit", "deliver_policy": "all", "ack_wait": 30000000000}})
    out["consumer create"] = pick(c, "type", "error", "name", "stream_name", "config.durable_name", "config.ack_policy",
                                  "config.deliver_policy", "config.ack_wait", "num_pending", "num_ack_pending",
                                  "delivered.stream_seq", "ack_floor.stream_seq")
    out["consumer create unknown stream"] = err(j.req("$JS.API.CONSUMER.CREATE.NOPE.d", {"stream_name": "NOPE",
                                                      "config": {"durable_name": "d", "ack_policy": "explicit"}}))
    nxt = j.raw("$JS.API.CONSUMER.MSG.NEXT.ORDERS.dur", b'{"batch":1}')
    tokens = nxt[3].split(".") if nxt and nxt[0] in ("MSG", "HMSG") and nxt[3] else []
    out["msg next"] = (nxt[0] if nxt else None, nxt[1] if nxt else None, nxt[-1] if nxt else None,
                       tokens[:7] + tokens[8:] if len(tokens) >= 9 else tokens)
    # The ack as nats.go's AckSync sends it: a request, answered once the ack is applied.
    if len(tokens) >= 9:
        ackd = j.raw(nxt[3], b"+ACK")
        out["ack sync"] = (ackd[0], ackd[-1]) if ackd and ackd[0] in ("MSG", "HMSG") else ackd
    out["after ack"] = pick(j.req("$JS.API.CONSUMER.INFO.ORDERS.dur"), "type", "num_pending", "num_ack_pending",
                            "delivered.stream_seq", "ack_floor.stream_seq", "num_redelivered")
    out["consumer info unknown"] = err(j.req("$JS.API.CONSUMER.INFO.ORDERS.nope"))
    out["consumer names"] = pick(j.req("$JS.API.CONSUMER.NAMES.ORDERS", {}), "type", "total", "consumers")
    rest = j.raw("$JS.API.CONSUMER.MSG.NEXT.ORDERS.dur", b'{"batch":10,"no_wait":true}', wait=3.0)
    out["msg next no_wait first"] = (rest[0], rest[1]) if rest else None
    out["consumer delete"] = masked(j.req("$JS.API.CONSUMER.DELETE.ORDERS.dur"))
    out["purge by subject"] = masked(j.req("$JS.API.STREAM.PURGE.ORDERS", {"filter": "orders.a"}))
    out["purge"] = masked(j.req("$JS.API.STREAM.PURGE.ORDERS"))
    out["info after purge"] = pick(j.req("$JS.API.STREAM.INFO.ORDERS"), "state.messages", "state.first_seq",
                                   "state.last_seq")
    out["stream delete"] = masked(j.req("$JS.API.STREAM.DELETE.ORDERS"))
    out["stream delete unknown"] = err(j.req("$JS.API.STREAM.DELETE.ORDERS"))
    out["publish after delete"] = [msg_view(o) for o in a.flush()] + [j.req("orders.a", b"x", wait=2.0)]
    a.close()
    return out

s = scenario(ours)
n = scenario(theirs)
for key in n:
    a, b = s.get(key), n.get(key)
    print(("ok " if a == b else "bad ") + key + ("" if a == b else " -- stream %r, nats-server %r" % (a, b)))
print("compared %d %d" % (len(s), len(n)))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
