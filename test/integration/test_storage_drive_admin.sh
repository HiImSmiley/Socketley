#!/usr/bin/env bash
# Integration test: what an operator sees and decides of a storage's network drives, over two shards -- the CLI's
# shares, sessions, opens and disconnect; the drive metrics on /metrics; the audit lines of .fs/audit.<shard>; a share
# file changed live by import; the size df shows (a bucket quota); the script's on_session and on_file.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * sessions or opens that miss a client or a file one shard holds (the join over the shards), or show another
#   * disconnect by user, address or session id that ends no connection, or one too many
#   * a share file's settings not shown by shares; a new share file (import) not in force without a restart, or a
#     broken one taking the shares away
#   * /metrics without the drive's counters after a sign-in, a read and a write, or a failed sign-in not counted
#   * audit lines that are not JSON, or lack the user, address, protocol, action or result of a sign-in (good and
#     refused), a remove and a rename
#   * df on the mount showing the disk rather than the bucket's quota, or the used bytes not after a write
#   * on_session not asked (a refused user signs in), on_file not asked (a refused name is written), or a raise
#     taken as yes
#   * a verb of a name no runtime has, or of a storage that is stopped, answered as anything but that (running_of)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage network drives, run by an operator ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate drvadmin
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    jobs -p | xargs -r kill 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
MPORT=$((SL_PORT_BASE + 1934))
mkdir -p "$HOME/.config/socketley"
printf 'config = {\n    metrics_port = %s\n}\n' "$MPORT" > "$HOME/.config/socketley/config.lua"
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<SHARES
[fotos]
bucket  = fotos
comment = the photos
case    = sensitive

[docs]
bucket = fotos
prefix = docs/
write  = ben
SHARES
cat > "$T/hooks.lua" <<'LUA'
function on_session(s)
    if s.user == "AKIADRIVECID00000000" then return false end
end
function on_file(f)
    if f.path:match("%.exe$") and (f.write or f.create) then return false end
    if f.path:match("raise%.txt$") then error("the hook fails") end
end
LUA
DRIVE_ANN_ADMIN=1 drive_start drvadmin --shards 2 --shares "$T/shares" --lua "$T/hooks.lua"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'hello' "$U/fotos/a.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'doc' "$U/fotos/docs/d.txt"

# ── shares ──
sh=$("$BIN" drvadmin shares 2>&1)
check "shares lists both shares" "$(grep -cE '^(fotos|docs) ' <<<"$sh")" 2
check "and what fotos sets apart from the default" "$(grep '^fotos ' <<<"$sh" | grep -c 'case=sensitive')" 1
check "and docs' folder" "$(grep '^docs ' <<<"$sh" | grep -c 'docs/')" 1

# ── sessions, opens, disconnect: two clients holding a file open each ──
hold() {
    "$PY" - "$PS" "$1" "$2" "$3" "$4" <<'PY' &
import sys, time, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess, ImpersonationLevel, FileAttributes, CreateOptions
port, user, secret, share, name = sys.argv[1:6]
c = Connection(uuid.uuid4(), "127.0.0.1", int(port)); c.connect()
s = Session(c, user, secret); s.connect()
t = TreeConnect(s, rf"\\127.0.0.1\{share}"); t.connect()
o = Open(t, name)
o.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.GENERIC_READ, FileAttributes.FILE_ATTRIBUTE_NORMAL,
         ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE, CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
print("open", flush=True)
try:
    time.sleep(30)
    o.close()
except Exception:
    print("ended", flush=True)
PY
}
hold "$KA" "$SA" fotos a.txt > "$T/hold.ann" 2>&1
HA=$!
hold "$KB" "$SB" docs d.txt > "$T/hold.ben" 2>&1
HB=$!
for _ in $(seq 1 50); do grep -q open "$T/hold.ann" && grep -q open "$T/hold.ben" && break; sleep 0.2; done
ses=$("$BIN" drvadmin sessions 2>&1)
check "sessions shows both clients, whichever shard took each" "$(grep -cE "$KA|$KB" <<<"$ses")" 2
op=$("$BIN" drvadmin opens 2>&1)
check "opens shows ann's file in fotos" "$(grep "$KA" <<<"$op" | grep -c 'a.txt')" 1
check "and ben's in docs" "$(grep "$KB" <<<"$op" | grep -c 'd.txt')" 1
sid=$(grep "$KB" <<<"$ses" | awk '{print $2}')
check "the disconnect of nobody ends nothing" "$("$BIN" drvadmin disconnect nobody 2>&1)" "disconnected 0 connections"
check "disconnect by user ends ann's connection" "$("$BIN" drvadmin disconnect "$KA" 2>&1)" "disconnected 1 connection"
check "disconnect by session id ends ben's" "$("$BIN" drvadmin disconnect "$sid" 2>&1)" "disconnected 1 connection"
sleep 1
check "and no session is left" "$("$BIN" drvadmin sessions 2>&1)" "no sessions"
check "disconnect without an argument says how" "$("$BIN" drvadmin disconnect 2>&1 | grep -c 'disconnect <session id|user|address>')" 1
kill "$HA" "$HB" 2>/dev/null
smb "$ANN" fotos SMB3 'ls' >/dev/null
check "disconnect by address ends a smbclient session" "$("$BIN" drvadmin disconnect 127.0.0.1 2>&1 | grep -c disconnected)" 1

# ── the script's hooks ──
check "on_session refuses cid" "$(smb "$CID" fotos SMB3 'ls' | grep -c NT_STATUS_LOGON_FAILURE)" 1
echo program > "$T/x.exe"
echo text > "$T/x.txt"
check "on_file refuses a program written" "$(smb "$ANN" fotos SMB3 "put $T/x.exe x.exe" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "and lets a text through" "$(smb "$ANN" fotos SMB3 "put $T/x.txt x.txt" | grep -c NT_STATUS)" 0
check "a hook that raises refuses" "$(smb "$ANN" fotos SMB3 "put $T/x.txt raise.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
check "S3 has no program" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/x.exe")" 404

# ── metrics ──
smb "$ANN" fotos SMB3 "get a.txt $T/a.got" >/dev/null
smb "$ANN:wrong-secret" fotos SMB3 'ls' >/dev/null
# The sum over the shards of a metric's lines that carry every label given.
m() {
    local name=$1; shift
    grep "^$name{" <<<"$metrics" | { while read -r l; do
        ok=1; for want in "$@"; do [[ "$l" == *"$want"* ]] || ok=0; done
        [ $ok = 1 ] && echo "${l##* }"; done; } | awk '{s += $1} END {print s + 0}'
}
for _ in $(seq 1 40); do
    metrics=$(curl -s -m 10 "http://127.0.0.1:$MPORT/metrics")
    # The scrape lags the counters: until it has the failed sign-in and the read.
    [ "$(m socketley_storage_share_logins_total 'result="fail"')" -ge 1 ] &&
        [ "$(m socketley_storage_share_bytes_read_total)" -ge 5 ] && break
    sleep 0.5
done
[ "$(m socketley_storage_share_logins_total 'result="ok"')" -ge 3 ] ||
    { echo "    | /metrics on $MPORT:"; grep -E 'share_(logins|errors)' <<<"$metrics" | head -8 | sed 's/^/    | /'; }
check "logins ok counted" "$([ "$(m socketley_storage_share_logins_total 'protocol="smb"' 'result="ok"')" -ge 3 ] && echo yes)" yes
check "a failed login counted" "$([ "$(m socketley_storage_share_logins_total 'protocol="smb"' 'result="fail"')" -ge 1 ] && echo yes)" yes
check "the requests of the reads counted by op" "$([ "$(m socketley_storage_share_requests_total 'protocol="smb"' 'op="read"')" -ge 1 ] && echo yes)" yes
check "the bytes read at least the file's" "$([ "$(m socketley_storage_share_bytes_read_total)" -ge 5 ] && echo yes)" yes
check "the errors by status: LOGON_FAILURE c000006d" "$([ "$(m socketley_storage_share_errors_total 'code="c000006d"')" -ge 1 ] && echo yes)" yes

# ── audit ──
smb "$ANN" fotos SMB3 "rename x.txt y.txt; del y.txt" >/dev/null
sleep 1
cat "$T"/d/.fs/audit.* > "$T/audit" 2>/dev/null
check "every audit line is JSON" "$(python3 -c '
import json, sys
n = 0
for l in open(sys.argv[1]):
    json.loads(l); n += 1
print("yes" if n else "none")' "$T/audit" 2>&1)" yes
aud() { python3 -c '
import json, sys
want = dict(a.split("=", 1) for a in sys.argv[2:])
print(sum(1 for l in open(sys.argv[1]) if all(str(json.loads(l).get(k)) == v for k, v in want.items())))' "$T/audit" "$@"; }
check "a sign-in, with user, protocol and address" "$([ "$(aud action=signin user=ann principal="$KA" protocol=smb)" -ge 1 ] && echo yes)" yes
check "a refused one" "$([ "$(aud action=signin_refused)" -ge 1 ] && echo yes)" yes
check "the rename, with its target" "$(aud action=rename key=x.txt to=y.txt)" 1
check "the remove" "$(aud action=remove key=y.txt)" 1
check "the audit file is the owner's alone" "$(stat -c %a "$(ls "$T"/d/.fs/audit.* | head -1)")" 600

# ── a share file changed live ──
cat > "$T/shares2" <<SHARES
[neu]
bucket = fotos
SHARES
"$BIN" show drvadmin > "$T/exp.json"
python3 - "$T/exp.json" "$T/shares2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["shares"] = sys.argv[2]
json.dump(d, open(sys.argv[1], "w"))
PY
"$BIN" import drvadmin < "$T/exp.json" >"$T/import.out" 2>&1
for _ in $(seq 1 30); do smb "$ANN" neu SMB3 'ls' | grep -q a.txt && break; sleep 0.2; done
check "import of another share file: its share is there without a restart" "$(smb "$ANN" neu SMB3 'ls' | grep -c a.txt)" 1
check "and the old ones are gone" "$(smb "$ANN" docs SMB3 'ls' | grep -c NT_STATUS_BAD_NETWORK_NAME)" 1
echo "[broken" > "$T/shares3"
python3 - "$T/exp.json" "$T/shares3" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["shares"] = sys.argv[2]
json.dump(d, open(sys.argv[1], "w"))
PY
imp=$("$BIN" import drvadmin < "$T/exp.json" 2>&1)
check "import of a broken share file is refused, naming its line" "$(grep -c '^the share file is refused: .*line 1:' <<<"$imp")" 1
grep -q '^the share file is refused: .*line 1:' <<<"$imp" || sed 's/^/    | /' <<<"$imp" | head -3
sleep 1.5
check "and the shares stay in force" "$(smb "$ANN" neu SMB3 'ls' | grep -c a.txt)" 1
check "and show keeps the file in force" "$("$BIN" show drvadmin | grep -c shares2)" 1

# ── the size a client sees: the bucket's quota ──
s3 "$ANN" -o /dev/null -X PUT --data '<BucketQuota><MaxBytes>104857600</MaxBytes></BucketQuota>' "$U/fotos?quota"
du=$(smb "$ANN" neu SMB3 'du' | grep -i 'blocks of size')
blocks=$(awk '{print $1}' <<<"$du"); bsize=$(awk '{for (i = 1; i <= NF; i++) if ($i == "size") print $(i + 1)}' <<<"$du" | tr -d '.')
check "smbclient's du: the volume is the bucket's quota of 100 MiB" "$((blocks * bsize))" 104857600
head -c $((30 << 20)) /dev/urandom > "$T/30m"
smb "$ANN" neu SMB3 "put $T/30m 30m" >/dev/null
du=$(smb "$ANN" neu SMB3 'du' | grep -i 'blocks available')
avail=$(awk '{for (i = 1; i <= NF; i++) if ($i == "blocks" && $(i + 1) == "available") print $(i - 1)}' <<<"$du")
# The other files of the bucket take a few bytes too: 70 MiB to the nearest.
check "and after 30 MiB written, 70 MiB are free" "$(( (avail * bsize + 524288) / 1048576 ))" 70

# ── the verbs of a name that is no runtime, and of a storage that is stopped ──
check "sessions of a name no runtime has says so" "$("$BIN" verb nodrive sessions 2>&1)" "no runtime named nodrive"
"$BIN" stop drvadmin >/dev/null 2>&1
for v in shares sessions opens "disconnect alice"; do
    check "$v of a stopped storage says it is not running" "$("$BIN" drvadmin $v 2>&1)" "runtime is not running: drvadmin"
done
"$BIN" start drvadmin >/dev/null 2>&1
drive_done
