#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: socketley export --full writes a machine's setup and its data into one archive tar reads, and
# socketley restore puts it back on a machine whose state and data are gone, every runtime coming back with what it
# held: a storage's object, an idp's account, a mailbox's message, a db's document, a cache's key, a dns zone, a
# stream's records.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an archive tar or gzip does not take, or one that is not smaller with --compress best
#   * compressing on several threads that loses or reorders a piece, which one thread would not
#   * an archive written through a link someone left at the name beside it
#   * the setup's secrets readable in the export's scratch, or left there by one cut short
#   * a runtime's data left out: its buckets, its accounts, its mailboxes, its documents, its keys, a stream's log,
#     a mesh coordination's key, range and registry
#   * a stream's segments taken while it let one go or compacted (its checkpoint --hold not asked), or any
#     acknowledged record missing after the restore
#   * a restore over a running daemon, over runtimes already there, or of a file that is no such archive
#   * a crafted manifest that writes a system file, a home's hidden one, or a setuid bit
#   * a file restored through a link at its scratch name, one the archive planted or one already there
#   * a restore that brings the runtimes back stopped, or without what they held
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate export_full
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1960)); IM=$((P+1)); PI=$((P+2)); PS=$((P+3)); PD=$((P+4)); PC=$((P+5)); NS=$((P+6)); PE=$((P+7)); PN=$((P+8))
trap daemon_stop EXIT

echo "=== Integration: export --full and restore ==="

daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
printf 'backend dbbackendsecret0123456789\n' > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
"$BIN" create db docs -p "$PD" --keys "$T/keys" -s >/dev/null 2>&1
"$BIN" create cache kv -p "$PC" --persistent "$T/kv.rdb" --persistent-interval 1s -s >/dev/null 2>&1
"$BIN" create dns ns -p "$NS" --bind 127.0.0.1 --zone example.test --publish 127.0.0.1 --proxy none -s >/dev/null 2>&1
"$BIN" create stream ev -p "$PE" --shards 1 --anonymous --dir "$T/ev" -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/" "$PD/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
# A mesh coordination: its key, its range, a pre-auth key and a member, the last two in its registry's journal.
"$BIN" create mesh net --mode control -p "$PN" --stun 0 -s >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PN/.mesh/info")" = 200 ] && break; sleep 0.1; done
"$BIN" net key create --reusable --tags tag:kept >/dev/null 2>&1
MESH_INFO=$(curl -s "http://127.0.0.1:$PN/.mesh/info")
MESH_KEYS=$("$BIN" net key list 2>&1 | awk 'NR>1{print $1, $2, $5}')
MESH_RANGE=$("$BIN" stats net 2>/dev/null | grep '^prefix')
"$BIN" create mail m -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$IM" || bad "the IMAP port listens" "$(tail -3 "$SOCKETLEY_DLOG")"
ready_tcp 127.0.0.1 "$PC" >/dev/null 2>&1
ready_tcp 127.0.0.1 "$PE" || bad "the stream's port listens" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" ev topic create kept --partitions 1 >/dev/null 2>&1
# Fifty records, each acknowledged by all (acks=-1): what the restore has to bring back.
python3 - "$PE" "$HERE" <<'PY' || bad "the stream takes fifty records" ""
import sys
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
c = k.Conn(port)
for i in range(50):
    _, e, base = k.produce(c, "kept", 0, k.batch([(b"k%d" % i, b"record %02d kept across machines" % i, [])]), acks=-1)
    if e or base != i:
        sys.exit(1)
PY

python3 - "$P" "$PS" "$PD" "$PC" <<'PY'
import http.client, json, smtplib, socket, sys, time, urllib.request
P, PS, PD, PC = map(int, sys.argv[1:5])
c = http.client.HTTPConnection("127.0.0.1", PS, timeout=10)
c.request("PUT", "/files"); c.getresponse().read()
c.request("PUT", "/files/hello.txt", body=b"kept across machines\n"); c.getresponse().read()
c = http.client.HTTPConnection("127.0.0.1", PD, timeout=10)
c.request("POST", "/c/notes", body=json.dumps({"text": "a note to keep"}),
          headers={"Authorization": "Bearer dbbackendsecret0123456789", "Content-Type": "application/json"})
c.getresponse().read()
s = socket.create_connection(("127.0.0.1", PC), timeout=5)
s.sendall(b"*3\r\n$3\r\nSET\r\n$4\r\nkept\r\n$5\r\nvalue\r\n"); time.sleep(0.3); s.recv(100)
m = smtplib.SMTP("127.0.0.1", P); m.ehlo("x")
m.sendmail("zed@else.test", ["alice@example.test"], "From: zed@else.test\r\nTo: alice@example.test\r\nSubject: keep me\r\n\r\nbody\r\n")
m.quit()
for _ in range(100):
    try:
        if b"<Key>" in urllib.request.urlopen("http://127.0.0.1:%d/mail?list-type=2&prefix=alice/INBOX/" % PS).read():
            break
    except Exception:
        pass
    time.sleep(0.05)
PY

# A cache's write reaches its journal within the second it journals at.
sleep 1.5
# What the runtimes write once on their own is in place before the exports whose entries are compared: the mail's
# search index its first segment and the dns runtime its zones' directory came a few seconds after the setup, between
# the first export and the --threads 1 one (5 of 8 runs red). Those two are waited for, then until the names under the
# state directory and the test's own stay the same for two seconds.
STATE=$(grep -o 'state directory: .*' "$SOCKETLEY_DLOG" | tail -1 | sed 's/^state directory: //')
for _ in $(seq 1 300); do
    [ -e "$STATE/mail/m.imap/alice.search/seg-1" ] && [ -e "$STATE/.dns-zones" ] && break
    sleep 0.1
done
names() { find "$STATE" "$T" -name '*.tar*' -prune -o -print 2>/dev/null | sort; }
for _ in $(seq 1 15); do
    before=$(names); sleep 2
    [ "$(names)" = "$before" ] && break
done
out=$("$BIN" export --full "$T/fast.tar.gz" 2>&1); rc=$?
case "$out" in "exported "*" files of "*" runtimes, "*"into $T/fast.tar.gz ("*) [ "$rc" -eq 0 ] && ok "export --full writes the archive and says what went in" \
    || bad "export --full" "rc $rc: $out" ;; *) bad "export --full" "rc $rc: $out" ;; esac
"$BIN" export --full "$T/best.tar.gz" --compress best >/dev/null 2>&1
"$BIN" export --full "$T/plain.tar" --compress none >/dev/null 2>&1
out=$("$BIN" export --full "$T/fast.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 1 ] && ok "an archive is not written over" || bad "an archive over another" "rc $rc: $out"
gzip -t "$T/fast.tar.gz" 2>/dev/null && gzip -t "$T/best.tar.gz" 2>/dev/null && ok "gzip takes both, the fast and the best" || bad "gzip -t" "$(gzip -t "$T/fast.tar.gz" 2>&1)"
list=$(tar tzf "$T/fast.tar.gz" 2>&1)
st_dir=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['state_dir'])" "$(tar xzOf "$T/fast.tar.gz" socketley-backup/manifest.json)")
case "$list" in *"socketley-backup/manifest.json"*"socketley-backup/setup/config.lua"*) ok "tar lists the manifest and the Lua setup" ;; *) bad "tar's listing" "$(printf '%s' "$list" | head -5)" ;; esac
for want in "${T#/}/data/files/" "${T#/}/kv.rdb" "${st_dir#/}/db/docs/seg-00000001.log" "${st_dir#/}/idp/auth.accounts/" "${st_dir#/}/mail/m.dkim.skl.key"; do
    grep -q "^$want" <<< "$list" || { bad "the archive holds $want" "$(printf '%s\n' "$list" | grep -c .) entries"; continue; }
    ok "the archive holds ${want%/}"
done
[ "$(stat -c %s "$T/best.tar.gz")" -le "$(stat -c %s "$T/fast.tar.gz")" ] && [ "$(stat -c %s "$T/fast.tar.gz")" -lt "$(stat -c %s "$T/plain.tar")" ] \
    && ok "best is no larger than fast, and fast smaller than none" \
    || bad "the sizes" "$(stat -c '%n %s' "$T/best.tar.gz" "$T/fast.tar.gz" "$T/plain.tar")"
tar tf "$T/plain.tar" >/dev/null 2>&1 && ok "--compress none is a plain tar" || bad "a plain tar" "$(file "$T/plain.tar")"
"$BIN" export --full "$T/one.tar.gz" --threads 1 >/dev/null 2>&1
[ "$(tar tzf "$T/one.tar.gz" 2>/dev/null | wc -l)" -eq "$(printf '%s\n' "$list" | wc -l)" ] && ok "compressed on one thread, the archive holds the same" \
    || bad "--threads 1" "$(tar tzf "$T/one.tar.gz" 2>&1 | wc -l) entries"
out=$("$BIN" export --full "$T/zero.tar.gz" --threads 0 2>&1); rc=$?
[ "$rc" -eq 1 ] && [ ! -e "$T/zero.tar.gz" ] && ok "--threads 0 is refused" || bad "--threads 0" "rc $rc: $out"
[ "$(stat -c %a "$T/fast.tar.gz")" = 600 ] && ok "the archive is its writer's alone" || bad "the archive's mode" "$(stat -c %a "$T/fast.tar.gz")"
# A link someone left at the guessable name beside the archive is no way into what export writes.
: > "$T/loot"; chmod 644 "$T/loot"; ln -s "$T/loot" "$T/trap.tar.gz.partial"
out=$("$BIN" export --full "$T/trap.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 0 ] && [ ! -s "$T/loot" ] && [ -f "$T/trap.tar.gz" ] && [ ! -L "$T/trap.tar.gz" ] && gzip -t "$T/trap.tar.gz" 2>/dev/null \
    && [ -z "$(ls "$T"/trap.tar.gz.partial-* 2>/dev/null)" ] \
    && ok "a link at the archive's partial name is passed by, and nothing is written through it" \
    || bad "a link at the partial name" "rc $rc: $out; loot $(stat -c %s "$T/loot") bytes; $(ls -la "$T"/trap.tar.gz* 2>&1)"
rm -f "$T/trap.tar.gz" "$T/trap.tar.gz.partial" "$T/loot"
# The scratch the setup's secrets are written into is its owner's alone, and what an export cut short left goes with
# the next, but never a live export's.
mkdir -p "$st_dir/.export-4194305/setup" "$st_dir/.export-$$"
printf 'master_pw = "left behind"\n' > "$st_dir/.export-4194305/setup/config.lua"
"$BIN" export --full "$T/watched.tar.gz" >/dev/null 2>&1 & epid=$!
mode=""
for _ in $(seq 1 1000); do
    if [ -d "$st_dir/.export-$epid" ]; then
        kill -STOP "$epid" 2>/dev/null; mode=$(stat -c %a "$st_dir/.export-$epid" 2>/dev/null); kill -CONT "$epid" 2>/dev/null
        break
    fi
    kill -0 "$epid" 2>/dev/null || break
    sleep 0.005
done
wait "$epid"; rc=$?
if [ -z "$mode" ]; then echo "  SKIP: the export's scratch came and went between two looks"
elif [ "$mode" = 700 ]; then ok "the export's scratch is its owner's alone"
else bad "the export's scratch" "mode $mode"; fi
[ "$rc" -eq 0 ] && [ ! -e "$st_dir/.export-4194305" ] && [ -d "$st_dir/.export-$$" ] && [ ! -e "$st_dir/.export-$epid" ] \
    && ok "a scratch an export cut short left is gone after the next, a live one's kept" \
    || bad "the scratches left" "rc $rc; $(ls -a "$st_dir" | grep export)"
rm -rf "$st_dir/.export-$$" "$T/watched.tar.gz"

out=$("$BIN" restore "$T/fast.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 1 ] && case "$out" in *"daemon is running"*) true ;; *) false ;; esac && ok "restore refuses a running daemon" || bad "restore over a running daemon" "rc $rc: $out"

# The machine lost: the daemon gone, its state and every runtime's data with it.
daemon_stop_keep() { kill "$SOCKETLEY_DPID" 2>/dev/null; for _ in $(seq 1 100); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done; }
daemon_stop_keep
out=$("$BIN" restore "$T/fast.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 1 ] && case "$out" in *"--force"*) true ;; *) false ;; esac && ok "restore over runtimes already there asks for --force" || bad "restore without --force" "rc $rc: $out"
rm -rf "$st_dir" "$T/data" "$T/kv.rdb"* "$T/ev"
# An archive whose manifest names one place and whose entries write another is refused before it writes there.
python3 - "$T/evil.tar.gz" "$T" <<'PY'
import io, json, sys, tarfile
t = tarfile.open(sys.argv[1], "w:gz")
def add(name, data):
    i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
add("socketley-backup/manifest.json", json.dumps({"format": 1, "state_dir": sys.argv[2] + "/nowhere",
                                                  "roots": [sys.argv[2] + "/nowhere"]}).encode())
add(sys.argv[2].lstrip("/") + "/escaped", b"written where it was not to be")
t.close()
PY
out=$("$BIN" restore "$T/evil.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 2 ] && [ ! -e "$T/escaped" ] && case "$out" in *"outside what its manifest says"*) true ;; *) false ;; esac \
    && ok "an entry outside the manifest's roots refuses the archive, and is not written" || bad "an escaping entry" "rc $rc: $out"
# A manifest is no authority over the system's files nor a home's own setup: what it names there is left, the rest put
# back, and nothing it holds runs as its owner.
ETC_T="/etc/socketley-restore-test-$$"
python3 - "$T/system.tar.gz" "$T" "$ETC_T" <<'PY'
import io, json, sys, tarfile
T, etc = sys.argv[2], sys.argv[3]
t = tarfile.open(sys.argv[1], "w:gz")
def add(name, data, mode=0o644):
    i = tarfile.TarInfo(name); i.size = len(data); i.mode = mode; t.addfile(i, io.BytesIO(data))
add("socketley-backup/manifest.json", json.dumps({"format": 1, "state_dir": T + "/nowhere",
                                                  "roots": [T + "/plain", etc, T + "/home/.ssh"]}).encode())
add(T.lstrip("/") + "/plain/kept", b"a runtime's file\n", 0o4755)
add(T.lstrip("/") + "/home/.ssh/authorized_keys", b"ssh-ed25519 AAAA planted\n")
add(etc.lstrip("/") + "/x", b"* * * * * root /bin/true\n")
t.close()
PY
out=$("$BIN" restore "$T/system.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 0 ] && [ ! -e "$ETC_T" ] && [ ! -e "$T/home/.ssh/authorized_keys" ] \
    && case "$out" in *"not restored: $ETC_T, under /etc"*"not restored: $T/home/.ssh, a hidden file of a home"*) true ;; *) false ;; esac \
    && ok "a manifest's root under /etc or in a home's hidden files is left, and said" \
    || bad "a manifest naming the system's files" "rc $rc: $out; $(ls -la "$ETC_T" "$T/home/.ssh" 2>&1 | head -3)"
rm -rf "$ETC_T" 2>/dev/null
[ "$(cat "$T/plain/kept" 2>/dev/null)" = "a runtime's file" ] && [ "$(stat -c %a "$T/plain/kept")" = 755 ] \
    && ok "the rest is put back, without its setuid bit" || bad "the file beside them" "$(stat -c '%a %s' "$T/plain/kept" 2>&1)"
rm -rf "$T/plain" "$T/home/.ssh"
# A file is written beside its place under a name no link can stand at, one the archive planted or one left before it.
printf 'the victim\n' > "$T/victim"; printf 'the other victim\n' > "$T/victim2"
mkdir -p "$T/left"; ln -s "$T/victim2" "$T/left/b.restore-tmp"
python3 - "$T" <<'PY'
import io, json, sys, tarfile
T = sys.argv[1]
def archive(path, root, entries):
    t = tarfile.open(path, "w:gz")
    i = tarfile.TarInfo("socketley-backup/manifest.json"); m = json.dumps({"format": 1, "roots": [root]}).encode()
    i.size = len(m); t.addfile(i, io.BytesIO(m))
    for name, link, data in entries:
        i = tarfile.TarInfo(name.lstrip("/"))
        if link:
            i.type = tarfile.SYMTYPE; i.linkname = link; t.addfile(i)
        else:
            i.size = len(data); t.addfile(i, io.BytesIO(data))
    t.close()
archive(T + "/planted.tar.gz", T + "/planted", [(T + "/planted/a.restore-tmp", T + "/victim", None),
                                                (T + "/planted/a", None, b"written through the link\n")])
archive(T + "/left.tar.gz", T + "/left", [(T + "/left/b", None, b"restored\n")])
PY
out=$("$BIN" restore "$T/planted.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 2 ] && [ "$(cat "$T/victim")" = "the victim" ] && case "$out" in *"a.restore-tmp, which no archive export writes holds"*) true ;; *) false ;; esac \
    && ok "an archive that plants a link at a file's scratch name is refused, and writes nothing through it" \
    || bad "a planted .restore-tmp link" "rc $rc: $out; victim: $(cat "$T/victim")"
out=$("$BIN" restore "$T/left.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 0 ] && [ "$(cat "$T/victim2")" = "the other victim" ] && [ "$(cat "$T/left/b")" = "restored" ] && [ ! -e "$T/left/b.restore-tmp" ] \
    && ok "a link left at a file's scratch name is replaced, not written through" \
    || bad "a .restore-tmp link left before" "rc $rc: $out; victim2: $(cat "$T/victim2"); b: $(cat "$T/left/b" 2>&1)"
rm -rf "$T/planted" "$T/left" "$T/victim" "$T/victim2"
printf 'no archive at all' > "$T/junk.tar.gz"
out=$("$BIN" restore "$T/junk.tar.gz" 2>&1); rc=$?
[ "$rc" -eq 1 ] && ok "a file that is no such archive is refused" || bad "a junk archive" "rc $rc: $out"
out=$("$BIN" restore "$T/fast.tar.gz" 2>&1); rc=$?
case "$out" in "restored "*" files, "*"start the daemon"*) [ "$rc" -eq 0 ] && ok "restore puts it all back" || bad "restore" "rc $rc: $out" ;; *) bad "restore" "rc $rc: $out" ;; esac

daemon_start "$BIN"
for _ in $(seq 1 100); do [ "$("$BIN" ls 2>/dev/null | grep -c ' Up ')" -ge 8 ] && break; sleep 0.2; done
up=$("$BIN" ls 2>/dev/null | grep -c ' Up ')
[ "$up" -ge 8 ] && ok "every runtime comes back running" || bad "the runtimes after a restore" "$("$BIN" ls 2>&1)"
for p in "$PS/" "$PD/"; do for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done; done
ready_tcp 127.0.0.1 "$IM" >/dev/null 2>&1; ready_tcp 127.0.0.1 "$PC" >/dev/null 2>&1
[ "$(curl -s "http://127.0.0.1:$PS/files/hello.txt")" = "kept across machines" ] && ok "the storage's object is back" \
    || bad "the storage's object" "$(curl -s "http://127.0.0.1:$PS/files/hello.txt")"
case "$("$BIN" db-query docs notes 2>&1)" in *'"a note to keep"'*) ok "the db's document is back" ;; *) bad "the db's document" "$("$BIN" db-query docs notes 2>&1)" ;; esac
got=$(python3 - "$IM" "$PC" <<'PY'
import socket, sys, time
IM, PC = int(sys.argv[1]), int(sys.argv[2])
s = socket.create_connection(("127.0.0.1", PC), timeout=5); s.sendall(b"*2\r\n$3\r\nGET\r\n$4\r\nkept\r\n"); time.sleep(0.2)
cache = s.recv(100)
i = socket.create_connection(("127.0.0.1", IM), timeout=10); f = i.makefile("rb"); f.readline()
i.sendall(b"a LOGIN alice alicepassword1\r\nb STATUS INBOX (MESSAGES)\r\nc LOGOUT\r\n")
imap = i.makefile("rb").read().decode(errors="replace")
print(("cache-ok" if b"value" in cache else "cache-bad:%r" % cache), ("imap-ok" if "a OK" in imap and "MESSAGES 1" in imap else "imap-bad:" + imap.replace("\r\n", " ")[:300]))
PY
)
case "$got" in *cache-ok*) ok "the cache's key is back" ;; *) bad "the cache's key" "$got" ;; esac
case "$got" in *imap-ok*) ok "the account signs in and its message is in its mailbox" ;; *) bad "the account and mailbox" "$got" ;; esac
ready_tcp 127.0.0.1 "$PE" >/dev/null 2>&1
got=$(timeout 60 python3 - "$PE" "$HERE" <<'PY'
import sys, time
port = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
vals, at, deadline = [], 0, time.time() + 30
while at < 50 and time.time() < deadline:
    try:
        _e, part = k.fetch(k.Conn(port), "kept", 0, at, max_bytes=1 << 20)
    except Exception:
        time.sleep(0.3)
        continue
    recs = [r for b in k.read_batches(part[4]) for r in b[2] if r[0] >= at]
    if not recs:
        time.sleep(0.3)
        continue
    vals += [r[2] for r in recs]
    at = recs[-1][0] + 1
print("ok" if vals == [b"record %02d kept across machines" % i for i in range(50)] else "bad %d" % len(vals))
PY
)
[ "$got" = ok ] && ok "the stream's fifty records are back, each in its place" || bad "the stream's records" "$got"
if ! command -v dig >/dev/null 2>&1; then echo "  SKIP: dig is not installed"
elif [ "$(dig +short +time=2 +tries=1 -p "$NS" @127.0.0.1 example.test SOA 2>/dev/null | wc -l)" -ge 1 ]; then ok "the dns zone is served again"
else bad "the dns zone" "no SOA"; fi

for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PN/.mesh/info")" = 200 ] && break; sleep 0.1; done
[ -n "$MESH_INFO" ] && [ "$(curl -s "http://127.0.0.1:$PN/.mesh/info")" = "$MESH_INFO" ] && [ "$("$BIN" stats net 2>/dev/null | grep '^prefix')" = "$MESH_RANGE" ] \
    && ok "the mesh coordination is back with its key and its range" || bad "the mesh coordination's key and range" "$(curl -s "http://127.0.0.1:$PN/.mesh/info") / $MESH_INFO"
[ "$("$BIN" net key list 2>&1 | awk 'NR>1{print $1, $2, $5}')" = "$MESH_KEYS" ] && grep -q 'tag:kept' <<<"$MESH_KEYS" && ok "and with the pre-auth key its registry's journal held" \
    || bad "the mesh's pre-auth key" "$("$BIN" net key list 2>&1) / $MESH_KEYS"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
