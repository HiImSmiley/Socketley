#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the IMAP index of a mail runtime of one shard, which writes its journals alone, without the lock
# and the stats a journal shared by shards needs, and takes the lock only while its own fold runs beside it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an append that takes the journal's end from anything but the journal: a second header line in the middle of it,
#     or an end the fold compares against that is never the file's, so no fold ever moves in
#   * a fold that loses a line appended while it ran, or one that never comes for a journal past its size
#   * messages the index does not have after a restart reads the snapshot and the journal back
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

daemon_isolate mail_imap_one_shard
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1986)); IM=$((SL_PORT_BASE+1987)); PI=$((SL_PORT_BASE+1988)); PS=$((SL_PORT_BASE+1989))
trap daemon_stop EXIT

echo "=== Integration: the IMAP index of a runtime of one shard -- appends, a fold beside them, a restart ==="
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" -s >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$IM") 2>/dev/null && break; sleep 0.1; done

tally < <(python3 - "$IM" "$T" "$BIN" <<'PY'
import os, re, socket, subprocess, sys, time, traceback
def crashed(kind, value, tb):
    print("bad the client ran to its end: " + repr(value) + " at " + "|".join(traceback.format_tb(tb)[-2:]).replace("\n", " "))
sys.excepthook = crashed
im, tmp, skl = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400])); sys.stdout.flush()
class Imap:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", im), timeout=60); self.f = self.s.makefile("rb"); self.f.readline(); self.n = 0
        self.login = self.cmd(b"LOGIN alice alicepassword1")[-1]
    def cmd(self, line, literal=None):
        self.n += 1; t = b"a%d" % self.n
        if literal is None:
            self.s.sendall(t + b" " + line + b"\r\n")
        else:
            self.s.sendall(t + b" " + line + b" {%d+}\r\n" % len(literal) + literal + b"\r\n")
        lines = []
        while True:
            l = self.f.readline()
            if not l: raise OSError("closed")
            lines.append(l)
            if l.startswith(t + b" "): return lines
def stats():
    out = subprocess.run([skl, "stats", "m"], capture_output=True, text=True).stdout
    return {k.strip(): v.strip() for k, _, v in (l.partition(":") for l in out.splitlines()) if v}
def count(c):
    sel = c.cmd(b"SELECT INBOX")
    for l in sel:
        m = re.match(rb"\* (\d+) EXISTS", l)
        if m: return int(m.group(1))
    return -1

N = 2400
a = Imap()
say("alice signs in", a.login.split(b" ")[1] == b"OK", a.login)
bad_appends = 0
for i in range(N):
    msg = b"From: x@example.test\r\nTo: alice@example.test\r\nSubject: m%d\r\nMessage-ID: <m%d@example.test>\r\n\r\nbody %d\r\n" % (i, i, i)
    if a.cmd(b"APPEND INBOX", msg)[-1].split(b" ")[1] != b"OK": bad_appends += 1
say("every APPEND is taken", bad_appends == 0, bad_appends)
# A fold is due past 256 KiB of journal, and comes at a tick; the appends go on while it runs.
folds = 0
for i in range(200):
    a.cmd(b"APPEND INBOX", b"Subject: during %d\r\n\r\nx\r\n" % i)
    folds = int(stats().get("imap_folds", "0"))
    if folds >= 1: break
    time.sleep(0.05)
extra = i + 1
time.sleep(1.5)
st = stats()
say("the journal past its size is folded", int(st.get("imap_folds", "0")) >= 1, st.get("imap_folds"))
say("and no fold is lost to an end it compares wrongly", st.get("imap_folds_lost", "0") == "0", st.get("imap_folds_lost"))
want = N + extra
say("the folder holds every message", count(a) == want, (count(a), want))
logs = [os.path.join(d, "alice.log") for d, _, fs in os.walk(tmp) if d.endswith("/mail/m.imap") and "alice.log" in fs]
say("the journal is where it is looked for", len(logs) == 1, logs)
if logs:
    text = open(logs[0], "rb").read()
    heads = [l for l in text.split(b"\n") if l.startswith(b"SKLIMAPLOG")]
    say("the journal has one header, at its start", len(heads) == 1 and text.startswith(b"SKLIMAPLOG"), (len(heads), text[:40]))
a.s.close()
subprocess.run([skl, "stop", "m"], capture_output=True)
subprocess.run([skl, "start", "m"], capture_output=True)
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", im), timeout=1).close(); break
    except OSError:
        time.sleep(0.1)
b = Imap()
say("after a restart the folder holds every message", count(b) == want, (count(b), want))
PY
)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
