#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a shard that alone holds a user writes the user's IMAP journal without the lock and the stats, and
# a shard that takes the user later reads all of it and is written beside, through the lock again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * shard 0 taking the lock, a stat and an fstat for every write to a user no other shard holds
#   * a shard that takes the user after such writes and does not see all of them
#   * shard 0 writing alone while another shard holds the user and appends to it: shard 0 never reads the other's
#     lines, gives their UIDs again, and its sessions miss the messages
#   * shard 0 going on the long way for good once the other shard let the user go
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v ss >/dev/null 2>&1 || { echo "  SKIP: ss is required, to tell which shard a session is on"; exit 0; }
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_imap_lone_writer
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2264)); IM=$((SL_PORT_BASE+2265)); PI=$((SL_PORT_BASE+2266)); PS=$((SL_PORT_BASE+2267))
trap daemon_stop EXIT

echo "=== Integration: a shard that alone holds a user writes its journal without the lock ==="
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" --shards 4 -s >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$IM") 2>/dev/null && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$P") 2>/dev/null && break; sleep 0.1; done

tally < <(python3 - "$P" "$IM" "$BIN" <<'PY'
import asyncio, re, socket, subprocess, sys, threading, time, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
smtp_port, im, skl = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400])); sys.stdout.flush()
def pid_of(sock, port):
    out = subprocess.run(["ss", "-tnpH", "sport = :%d and dport = :%d" % (port, sock.getsockname()[1])],
                         capture_output=True, text=True).stdout
    m = re.search(r"pid=(\d+)", out)
    return m.group(1) if m else None
class Imap:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", im), timeout=60); self.f = self.s.makefile("rb"); self.f.readline(); self.n = 0
        self.lock = threading.Lock()
        self.login = self.cmd(b"LOGIN alice alicepassword1")[-1]
    def cmd(self, line, literal=None):
        with self.lock:
            self.n += 1; t = b"a%d" % self.n
            self.s.sendall(t + b" " + line + b"\r\n")
            lines = []
            while True:
                l = self.f.readline()
                if not l: raise OSError("closed")
                lines.append(l)
                if literal is not None and l.startswith(b"+"):
                    self.s.sendall(literal + b"\r\n"); literal = None
                    continue
                if l.startswith(t + b" "): return lines
def count(c):
    for l in c.cmd(b"SELECT INBOX"):
        m = re.match(rb"\* (\d+) EXISTS", l)
        if m: return int(m.group(1))
    return -1
def uids(c):
    c.cmd(b"SELECT INBOX")
    out = []
    for l in c.cmd(b"UID SEARCH ALL"):
        if l.startswith(b"* SEARCH"): out += [int(x) for x in l.split()[2:]]
    return out
def shard_stats():
    out = subprocess.run([skl, "stats", "m"], capture_output=True, text=True).stdout
    per, cur = {}, None
    for l in out.splitlines():
        m = re.match(r"\[shard (\d+)\]", l)
        if m: cur = per.setdefault(int(m.group(1)), {}); continue
        k, _, v = l.partition(":")
        if cur is not None and v.strip().isdigit(): cur[k.strip()] = int(v.strip())
    return per
def stored():
    return shard_stats().get(0, {}).get("mail_stored", 0)

async def burst(conns, each, tag):
    refused = []
    async def one(k):
        r, w = await asyncio.open_connection("127.0.0.1", smtp_port)
        async def reply():
            while True:
                l = await r.readline()
                if not l or l[3:4] != b"-":
                    return l
        await reply()
        w.write(b"EHLO lone.test\r\n"); await w.drain(); await reply()
        for i in range(each):
            j = b"%s%d-%d" % (tag, k, i)
            for line, want in ((b"MAIL FROM:<x@sender.test>\r\n", b"250"), (b"RCPT TO:<alice@example.test>\r\n", b"250"),
                               (b"DATA\r\n", b"354")):
                w.write(line); await w.drain()
                if not (await reply()).startswith(want): refused.append(line[:4]); return
            w.write(b"From: x@sender.test\r\nTo: alice@example.test\r\nSubject: " + j + b"\r\n" +
                    b"Message-ID: <" + j + b"@sender.test>\r\n\r\nbody\r\n.\r\n")
            await w.drain()
            if not (l := await reply()).startswith(b"250"): refused.append(l[:80]); return
        w.write(b"QUIT\r\n"); await w.drain(); w.close()
    await asyncio.gather(*(one(k) for k in range(conns)))
    return refused
def deliver(conns, each, tag, then=None):
    want = stored() + conns * each
    refused = asyncio.run(burst(conns, each, tag))
    for _ in range(300):
        if stored() >= want: break
        time.sleep(0.1)
    return refused

# The SMTP intake is shard 0's: the process that answers it is shard 0.
s0 = socket.create_connection(("127.0.0.1", smtp_port), timeout=30); s0.recv(512)
shard0 = pid_of(s0, smtp_port); s0.close()

# Mail while no session anywhere holds alice: shard 0 alone holds her and writes without the lock.
before = shard_stats().get(0, {})
refused = deliver(16, 40, b"a")
N = 640
after = shard_stats().get(0, {})
lone = after.get("imap_journal_lone_writes", 0) - before.get("imap_journal_lone_writes", 0)
writes = after.get("imap_journal_writes", 0) - before.get("imap_journal_writes", 0)
say("every message is taken", not refused, refused[:3])
say("shard 0 writes alice's journal without the lock while no other shard holds her", lone > 0 and lone * 2 > writes,
    (lone, writes))

# A session on shard 0 stays, and one on another shard takes alice after those writes and finds every one.
w, s, others = None, None, []
for _ in range(200):
    c = Imap(); who = pid_of(c.s, im)
    if who == shard0 and w is None: w = c
    elif who != shard0 and s is None: s = c
    else: others.append(c)
    if w and s: break
for c in others:
    c.cmd(b"LOGOUT"); c.s.close()
say("a session on shard 0 and one on another shard", w is not None and s is not None)
say("the shard that takes alice later sees every message", count(s) == N, (count(s), N))
say("and so does shard 0", count(w) == N, (count(w), N))

# The other shard appends while shard 0 takes more mail: both write, through the lock, and see each other's lines.
appended = []
def appends():
    for i in range(8):
        msg = b"From: s@example.test\r\nSubject: appended %d\r\n\r\nbody\r\n" % i
        r = s.cmd(b"APPEND INBOX {%d}" % len(msg), msg)
        appended.append(r[-1].split(b" ")[1] == b"OK")
        time.sleep(0.05)
t = threading.Thread(target=appends); t.start()
refused = deliver(16, 20, b"b")
t.join()
N += 320 + 8
say("the messages of both are taken", not refused and all(appended) and len(appended) == 8, (refused[:3], appended))
for _ in range(50):
    if count(w) == N and count(s) == N: break
    time.sleep(0.1)
say("shard 0 sees the other shard's appends", count(w) == N, (count(w), N))
say("the other shard sees every delivery", count(s) == N, (count(s), N))
u0, u1 = uids(w), uids(s)
say("no UID is given twice", len(u0) == N and len(set(u0)) == N, (len(u0), len(set(u0)), N))
say("both shards list the same UIDs", u0 == u1, (len(u0), len(u1)))

# The other shard lets alice go once its session left: shard 0 reads what it wrote, then writes alone again.
s.cmd(b"LOGOUT"); s.s.close()
time.sleep(3.5)
before = shard_stats().get(0, {})
refused = deliver(16, 20, b"c")
N += 320
after = shard_stats().get(0, {})
say("shard 0 writes alone again once the other shard let alice go",
    not refused and after.get("imap_journal_lone_writes", 0) > before.get("imap_journal_lone_writes", 0),
    (refused[:3], before.get("imap_journal_lone_writes"), after.get("imap_journal_lone_writes")))
for _ in range(50):
    if count(w) == N: break
    time.sleep(0.1)
say("shard 0 counts every message at the end", count(w) == N, (count(w), N))
fresh = None
for _ in range(200):
    c = Imap()
    if pid_of(c.s, im) != shard0:
        fresh = c; break
    c.cmd(b"LOGOUT"); c.s.close()
say("a shard that takes alice afresh counts every message", fresh is not None and count(fresh) == N,
    (fresh and count(fresh), N))
say("and lists the UIDs shard 0 lists", fresh is not None and uids(fresh) == uids(w))
PY
)

# A worker that died is started again by its supervisor, which says so in the daemon's log.
if grep -q "killed by signal" "$SOCKETLEY_DLOG" 2>/dev/null; then
    bad "no shard dies" "$(grep -m1 'killed by signal' "$SOCKETLEY_DLOG")"
else
    ok
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
