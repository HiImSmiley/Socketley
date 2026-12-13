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

daemon_isolate mail_imap_fold_delivery
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+2183)); IM=$((SL_PORT_BASE+2184)); PI=$((SL_PORT_BASE+2185)); PS=$((SL_PORT_BASE+2186))
trap daemon_stop EXIT

echo "=== Integration: deliveries on shard 0 while another shard folds the same journal ==="
export MALLOC_PERTURB_=165 GLIBC_TUNABLES=glibc.malloc.tcache_count=0:glibc.malloc.mxfast=0
daemon_start "$BIN"
unset MALLOC_PERTURB_ GLIBC_TUNABLES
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
import re, smtplib, socket, subprocess, sys, threading, time, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
smtp_port, im, skl = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400])); sys.stdout.flush()
class Imap:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", im), timeout=60); self.f = self.s.makefile("rb"); self.f.readline(); self.n = 0
        self.lock = threading.Lock()
        self.login = self.cmd(b"LOGIN alice alicepassword1")[-1]
    def cmd(self, line):
        with self.lock:
            self.n += 1; t = b"a%d" % self.n
            self.s.sendall(t + b" " + line + b"\r\n")
            lines = []
            while True:
                l = self.f.readline()
                if not l: raise OSError("closed")
                lines.append(l)
                if l.startswith(t + b" "): return lines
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

# Sessions on every shard the kernel hands them to, each holding alice's index, so the shards that are not shard 0
# fold her journal when it is due while shard 0 takes her mail.
sessions = [Imap() for _ in range(12)]
say("alice signs in on every session", all(s.login.split(b" ")[1] == b"OK" for s in sessions))
for s in sessions:
    count(s)
stop = threading.Event()
def keep():
    while not stop.is_set():
        for s in sessions:
            try: s.cmd(b"NOOP")
            except OSError: pass
        time.sleep(0.05)
threading.Thread(target=keep, daemon=True).start()

# Eight seconds of deliveries, so the folds other shards make at their ticks come while they go on rather than after.
CONNS, SECS = 8, 8.0
refused = []
sent = [0] * CONNS
until = time.time() + SECS
def send(k):
    c = smtplib.SMTP("127.0.0.1", smtp_port, timeout=120)
    i = k
    while time.time() < until:
        i += CONNS
        sent[k] += 1
        try:
            c.sendmail("x@sender.test", ["alice@example.test"],
                       b"From: x@sender.test\r\nTo: alice@example.test\r\nSubject: m%d\r\nMessage-ID: <m%d@sender.test>\r\n\r\nbody %d\r\n" % (i, i, i))
        except (smtplib.SMTPException, OSError) as e:
            refused.append(repr(e)[:120])
            try: c = smtplib.SMTP("127.0.0.1", smtp_port, timeout=120)
            except OSError: pass
    try: c.quit()
    except Exception: pass
ts = [threading.Thread(target=send, args=(k,)) for k in range(CONNS)]
for t in ts: t.start()
for t in ts: t.join()
say("every message is taken", not refused, (len(refused), refused[:3]))
N = sum(sent)
got = -1
for _ in range(300):
    got = count(sessions[0])
    if got >= N: break
    time.sleep(0.2)
stop.set()
say("every message is in the index", got == N, (got, N))
per = shard_stats()
others = sum(v.get("imap_folds", 0) for k, v in per.items() if k != 0)
say("another shard than shard 0 folded alice's journal meanwhile", others >= 1, {k: v.get("imap_folds") for k, v in per.items()})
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
