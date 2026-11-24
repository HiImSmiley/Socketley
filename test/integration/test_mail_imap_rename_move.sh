#!/usr/bin/env bash
# Integration test: an IMAP RENAME of a folder renames its messages' objects in the storage with one storage_rpc
# move_prefix and points the index at them, instead of copying and expunging each message. Its subfolders go along;
# the messages read the same under the new name, keep their EMAILIDs, and are there after a restart.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the copy path still taken: imap_renames_moved 0, or the storage asked once per message
#   * the index left at the old keys: the messages unreadable under the new name
#   * a subfolder's messages not repointed: its FETCH failing after the rename
#   * the index not logged: the folder back under its old name after a restart
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_rename_move
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1911)); IM=$((SL_PORT_BASE+1912)); PI=$((SL_PORT_BASE+1913)); PS=$((SL_PORT_BASE+1914))
trap daemon_stop EXIT
echo "=== Integration: an IMAP RENAME moves its folder's objects at once ==="
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add bob --password bobpassword12 --email bob@example.test >/dev/null 2>&1
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$IM" || bad "the IMAP port listens" "$(tail -3 "$SOCKETLEY_DLOG")"
st() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | awk '{s+=$1} END {print s+0}'; }

cat > "$T/client.py" <<'PY'
import re, socket, sys
port, step, n = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
def say(name, cond, why=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else ": " + str(why)[:400]))
class C:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=60); self.f = self.s.makefile("rb"); self.n = 0
        self.f.readline(); self.cmd("LOGIN bob bobpassword12")
    def send(self, raw):
        self.n += 1; tag = "t%d" % self.n
        self.s.sendall(tag.encode() + b" " + raw)
        out = []
        while True:
            l = self.f.readline().decode(errors="replace").rstrip("\r\n")
            if l.endswith("}") and "{" in l:
                k = int(l[l.rindex("{") + 1:-1]); l += self.f.read(k).decode(errors="replace") + self.f.readline().decode(errors="replace").rstrip("\r\n")
            out.append(l)
            if l.startswith(tag + " "): return out
    def cmd(self, text): return self.send(text.encode() + b"\r\n")
    def append(self, folder, data):
        return self.send(("APPEND %s {%d+}\r\n" % (folder, len(data))).encode() + data + b"\r\n")
c = C()
if step == "fill":
    c.cmd("CREATE Alt"); c.cmd("CREATE Alt/Sub")
    for i in range(n):
        c.append("Alt", b"From: x@else.test\r\nSubject: m%d\r\n\r\nbody %d\r\n" % (i, i))
    c.append("Alt/Sub", b"From: x@else.test\r\nSubject: deep\r\n\r\ndeep body\r\n")
    r = c.cmd("SELECT Alt"); ids = c.cmd("FETCH 1 (EMAILID)")
    print("emailid " + (re.search(r"EMAILID \(([^)]+)\)", " ".join(ids)) or re.search("x", "x")).group(1))
elif step == "rename":
    r = c.cmd("RENAME Alt Neu")
    say("RENAME answers OK", r[-1].split()[1] == "OK", r)
elif step == "check":
    r = c.cmd("SELECT Neu")
    say("the renamed folder holds every message", any(("* %d EXISTS" % n) in x for x in r), r)
    r = c.cmd("FETCH %d BODY[TEXT]" % n)
    say("the last message reads under the new name", any("body %d" % (n - 1) in x for x in r), r[-3:])
    r = c.cmd("FETCH 1 (EMAILID)")
    print("emailid " + (re.search(r"EMAILID \(([^)]+)\)", " ".join(r)) or re.search("x", "x")).group(1))
    r = c.cmd("SELECT Neu/Sub"); f = c.cmd("FETCH 1 BODY[TEXT]")
    say("the subfolder went along, its message read", any("deep body" in x for x in f), r + f)
    r = c.cmd("LIST \"\" \"*\"")
    say("the old names are gone", not any('"Alt' in x or " Alt" in x for x in r), r)
PY
N=400
before_id=$(python3 "$T/client.py" "$IM" fill "$N" | sed -n 's/^emailid //p')
# The storage's count is told the daemon every second or so: read once the fill's own requests are in it, the same
# twice 1.5 s apart, or the rename was charged with them (488 for 400 on the jetson).
reqs_before=$(st st requests)
for _ in $(seq 1 20); do
    sleep 1.5; now=$(st st requests)
    [ "$now" = "$reqs_before" ] && break
    reqs_before=$now
done
python3 "$T/client.py" "$IM" rename "$N" | tally
# A runtime's figures are told the daemon every second or so.
for _ in $(seq 1 50); do [ "$(st m imap_renames_moved)" = 1 ] && break; sleep 0.2; done
if [ "$(st m imap_renames_moved)" = 1 ]; then ok "the rename was made by move_prefix"; else bad "the rename was made by move_prefix" "moved $(st m imap_renames_moved), copied $(st m imap_renames_copied)"; fi
reqs=$(( $(st st requests) - reqs_before ))
# Copying would ask twice per message (a copy, an expunge); the move asks once, beside the index's own listings.
if [ "$reqs" -lt $((N / 2)) ]; then ok "the storage was asked a few times, not once per message ($reqs)"; else bad "the storage was asked a few times" "$reqs requests for $N messages"; fi
out=$(python3 "$T/client.py" "$IM" check "$N")
echo "$out" | grep -v '^emailid' | tally
after_id=$(echo "$out" | sed -n 's/^emailid //p')
if [ -n "$before_id" ] && [ "$before_id" = "$after_id" ]; then ok "a message keeps its EMAILID"; else bad "a message keeps its EMAILID" "'$before_id' then '$after_id'"; fi
"$BIN" stop m >/dev/null 2>&1; "$BIN" start m >/dev/null 2>&1
ready_tcp 127.0.0.1 "$IM" || bad "the IMAP port listens again" "$(tail -3 "$SOCKETLEY_DLOG")"
python3 "$T/client.py" "$IM" check "$N" | grep -v '^emailid' | sed 's/^\(ok\|bad\) /\1 after a restart: /' | tally
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
