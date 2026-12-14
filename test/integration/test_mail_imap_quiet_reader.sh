#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: deliveries on shard 0 while another shard folds the same user's IMAP journal.
#
# A delivery handed add_message() a reference into the user's folder map; the fold another shard made sent shard 0's
# next delivery through reload(), which frees that map's nodes, and the delivery read its folder out of freed memory:
# SMTP to sixteen mailboxes on four shards killed shard 0 with SIGSEGV two runs in three.  The daemon runs with
# MALLOC_PERTURB_ and without glibc's tcache and fast bins, which keep a freed node as it was, so the node is garbage at
# once and the read fails every time rather than when the memory is taken again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a folder read through a reference a reload freed: shard 0 dies and is started again, its deliveries deferred
#   * a delivery that found its folder gone and so never reached the index
#   * a run that never folded on another shard, which would test nothing
#   * a journal written once a delivery, where the deliveries of a turn share one lock, stat and write
#   * shard 0 reading alice's whole index again after each fold of another shard, where it can go on from the new
#     journal: the fold copies the lines that came while it ran, so the reread came on every fold under load
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_imap_quiet_reader
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2188)); IM=$((SL_PORT_BASE+2189)); PI=$((SL_PORT_BASE+2190)); PS=$((SL_PORT_BASE+2191))
trap daemon_stop EXIT

echo "=== Integration: a shard where no session holds a user stops reading its journal ==="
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
import asyncio, re, socket, subprocess, sys, time, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
smtp_port, im, skl = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400])); sys.stdout.flush()
class Imap:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", im), timeout=60); self.f = self.s.makefile("rb"); self.f.readline(); self.n = 0
        self.login = self.cmd(b"LOGIN alice alicepassword1")[-1]
    def cmd(self, line):
        self.n += 1; t = b"a%d" % self.n
        self.s.sendall(t + b" " + line + b"\r\n")
        lines = []
        while True:
            l = self.f.readline()
            if not l: raise OSError("closed")
            lines.append(l)
            if l.startswith(t + b" "): return lines
    def pid(self):
        out = subprocess.run(["ss", "-tnpH", "sport = :%d and dport = :%d" % (im, self.s.getsockname()[1])],
                             capture_output=True, text=True).stdout
        m = re.search(r"pid=(\d+)", out)
        return m.group(1) if m else None
def count(c):
    for l in c.cmd(b"SELECT INBOX"):
        m = re.match(rb"\* (\d+) EXISTS", l)
        if m: return int(m.group(1))
    return -1
def shard_stats():
    out = subprocess.run([skl, "stats", "m"], capture_output=True, text=True).stdout
    per, cur = {}, None
    for l in out.splitlines():
        m = re.match(r"\[shard (\d+)\]", l)
        if m: cur = per.setdefault(int(m.group(1)), {}); continue
        k, _, v = l.partition(":")
        if cur is not None and v.strip().isdigit(): cur[k.strip()] = int(v.strip())
    return per

# A session on every shard reads alice's INBOX and leaves, so each shard holds her with nothing holding her folders.
seen = set()
for _ in range(200):
    if len(seen) == 4: break
    s = Imap(); who = s.pid()
    if who not in seen:
        seen.add(who); count(s)
    s.cmd(b"LOGOUT"); s.s.close()
say("a session on every shard read alice's mailbox", len(seen) == 4, len(seen))
time.sleep(3)
before = shard_stats()

BURST, EACH = 48, 120
refused = []
async def burst_one(k):
    r, w = await asyncio.open_connection("127.0.0.1", smtp_port)
    async def reply():
        while True:
            l = await r.readline()
            if not l or l[3:4] != b"-":
                return l
    await reply()
    w.write(b"EHLO quiet.test\r\n"); await w.drain(); await reply()
    for i in range(EACH):
        j = k * EACH + i
        for line, want in ((b"MAIL FROM:<x@sender.test>\r\n", b"250"), (b"RCPT TO:<alice@example.test>\r\n", b"250"),
                           (b"DATA\r\n", b"354")):
            w.write(line); await w.drain()
            if not (await reply()).startswith(want): refused.append(line[:4]); return
        w.write(b"From: x@sender.test\r\nTo: alice@example.test\r\nSubject: q%d\r\n" % j +
                b"Message-ID: <q%d@sender.test>\r\n\r\nbody\r\n.\r\n" % j)
        await w.drain()
        if not (l := await reply()).startswith(b"250"): refused.append(l[:80]); return
    w.write(b"QUIT\r\n"); await w.drain(); w.close()
async def burst_all():
    await asyncio.gather(*(burst_one(k) for k in range(BURST)))
asyncio.run(burst_all())
N = BURST * EACH
say("every message is taken", not refused, refused[:3])
for _ in range(300):
    if shard_stats().get(0, {}).get("mail_stored", 0) - before.get(0, {}).get("mail_stored", 0) >= N: break
    time.sleep(0.2)
time.sleep(2)
after = shard_stats()
moved = lambda k, key: after.get(k, {}).get(key, 0) - before.get(k, {}).get(key, 0)
say("shard 0 folded alice's journal while it took her mail", moved(0, "imap_folds") >= 1, {k: moved(k, "imap_folds") for k in after})
say("the shards where nothing held her folded none of it", all(moved(k, "imap_folds") == 0 for k in after if k != 0),
    {k: moved(k, "imap_folds") for k in after})

# Asked again, each shard reads what it missed and answers with every message.
counts = {}
for _ in range(200):
    if len(counts) == 4: break
    s = Imap(); who = s.pid()
    if who not in counts:
        counts[who] = count(s)
    s.cmd(b"LOGOUT"); s.s.close()
say("a session on every shard afterwards sees every message", sorted(counts.values()) == [N] * 4, counts)
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
