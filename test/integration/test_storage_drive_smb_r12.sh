#!/usr/bin/env bash
# Security test (audit round 12, what it left open for the drives): an on-path replay of a signed or sealed SMB 3.x
# frame for every signing and cipher a client negotiates (CMAC in 3.0.2, GMAC and HMAC in 3.1.1, AES-128/256 in CCM and
# GCM) runs nothing a second time; a client that never acknowledges a lease break holds another client's open for the
# break's 35 seconds and nobody else's (over two shards); the per-session bounds of H10 answer INSUFFICIENT_RESOURCES
# rather than grow; a rename is judged by the rights of the share (S7).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a replayed CREATE of a file since deleted that makes it again: the sequence window not kept, for one signing
#     or one cipher (a nonce taken twice)
#   * a lease holder that never answers holding the other open for good, or the whole worker while it waits
#   * a session's opens past 16,384 or a file's locks past 4,096 taken (memory grows with what a client asks)
#   * a user of a read-only share renaming a file (the handle's access not checked)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Security: storage SMB drive, what round 12 left open ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate smbr12
trap daemon_stop EXIT
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket = fotos

[look]
bucket    = fotos
read_only = on
SHARES
drive_start smbr12 --shards 2 --shares "$SOCKETLEY_TMPD/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'held' "$U/fotos/held.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'other' "$U/fotos/other.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'look' "$U/fotos/look.txt"
export HERE PS KA SA U
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }

# ── replays of signed and sealed frames ──
out=$("$PY" - 2>&1 <<'PY'
import os, sys, subprocess, time, uuid
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.connection import Connection, Ciphers, SigningAlgorithms
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import CreateDisposition
from smbprotocol import Dialects
P, KA, SA, U = (os.environ[k] for k in ("PS", "KA", "SA", "U"))
def s3(method, key):
    return subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--aws-sigv4", "aws:amz:us-east-1:s3",
                           "-u", KA + ":" + SA, "-X", method, U + "/fotos/" + key], capture_output=True, text=True).stdout
cases = [("cmac302", Dialects.SMB_3_0_2, None, [SigningAlgorithms.AES_CMAC], False),
         ("gmac311", Dialects.SMB_3_1_1, None, [SigningAlgorithms.AES_GMAC], False),
         ("hmac311", Dialects.SMB_3_1_1, None, [SigningAlgorithms.HMAC_SHA256], False),
         ("ccm302", Dialects.SMB_3_0_2, [Ciphers.AES_128_CCM], None, True),
         ("ccm128", Dialects.SMB_3_1_1, [Ciphers.AES_128_CCM], None, True),
         ("gcm128", Dialects.SMB_3_1_1, [Ciphers.AES_128_GCM], None, True),
         ("ccm256", Dialects.SMB_3_1_1, [Ciphers.AES_256_CCM], None, True),
         ("gcm256", Dialects.SMB_3_1_1, [Ciphers.AES_256_GCM], None, True)]
for tag, dialect, ciphers, signing, seal in cases:
    try:
        c = Connection(uuid.uuid4(), "127.0.0.1", int(P))
        c.connect(dialect=dialect, preferred_encryption_algos=ciphers, preferred_signing_algos=signing)
        s = Session(c, KA, SA, require_encryption=seal)
        s.connect()
        t = TreeConnect(s, r"\\127.0.0.1\fotos")
        t.connect()
        frames = []
        send = c.transport.send
        def record(b, send=send):
            frames.append(b if isinstance(b, (bytes, bytearray)) else b.pack())
            return send(b)
        c.transport.send = record
        name = "replay-%s.txt" % tag
        from smbprotocol.open import Open, ImpersonationLevel, FileAttributes, CreateOptions
        o = Open(t, name)
        o.create(ImpersonationLevel.Impersonation, WRITE | READ, FileAttributes.FILE_ATTRIBUTE_NORMAL, SHARE_ALL,
                 CreateDisposition.FILE_CREATE, CreateOptions.FILE_NON_DIRECTORY_FILE)
        create_frame = frames[-1]
        o.close()
        c.transport.send = send
        kind = create_frame[:4]
        made = s3("HEAD", name)
        s3("DELETE", name)
        gone = s3("HEAD", name)
        send(create_frame)
        time.sleep(1.0)
        again = s3("HEAD", name)
        print("%s=%s made %s gone %s replay %s" % (tag, "sealed" if kind == b"\xfdSMB" else "signed", made, gone, again))
    except Exception as e:
        print("%s=error %s" % (tag, type(e).__name__ + ": " + str(e)[:120]))
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
for tag in cmac302 gmac311 hmac311 ccm302 ccm128 gcm128 ccm256 gcm256; do
    want="signed made 200 gone 404 replay 404"
    case $tag in ccm*|gcm*) want="sealed made 200 gone 404 replay 404" ;; esac
    check "a replayed CREATE ($tag) makes nothing again" "$(v "$tag")" "$want"
done
[ -n "$(v gcm256)" ] || echo "$out" | tail -6

# ── a lease break never acknowledged ──
out=$("$PY" - 2>&1 <<'PY'
import os, sys, struct, threading, time, uuid
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.create_contexts import CreateContextName, SMB2CreateContextRequest, SMB2CreateRequestLeaseV2
from smbprotocol.open import RequestedOplockLevel
P, KA, SA = (os.environ[k] for k in ("PS", "KA", "SA"))
holder = Drive(P, KA, SA, "fotos")
lease = SMB2CreateRequestLeaseV2(); lease["lease_key"] = uuid.uuid4().bytes; lease["lease_state"] = 7; lease["parent_lease_key"] = b"\0" * 16; lease["epoch"] = b"\x01\x00"
ctx = SMB2CreateContextRequest(); ctx["buffer_name"] = CreateContextName.SMB2_CREATE_REQUEST_LEASE_V2; ctx["buffer_data"] = lease
held, _ = holder.open("held.txt", access=READ | WRITE, contexts=[ctx], oplock=RequestedOplockLevel.SMB2_OPLOCK_LEVEL_LEASE)
# The holder's connection reads its break and never answers it (smbprotocol does not acknowledge on its own).
times = {}
def other_open():
    d = Drive(P, KA, SA, "fotos")
    t0 = time.monotonic()
    st = d.status_of_open("held.txt", access=READ | WRITE, share=SHARE_ALL)
    times["waiter"] = (time.monotonic() - t0, st)
th = threading.Thread(target=other_open); th.start()
time.sleep(2)
worst = 0.0
for _ in range(20):
    d = Drive(P, KA, SA, "fotos")
    t0 = time.monotonic()
    d.status_of_open("other.txt")
    worst = max(worst, time.monotonic() - t0)
th.join(timeout=60)
w = times.get("waiter", (-1, -1))
print("waited=%d" % int(w[0]))
print("waited_status=%x" % w[1])
print("others_worst_ms=%d" % int(worst * 1000))
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "the open of a file whose lease holder never answers its break waits out the break" \
    "$(awk -v s="$(v waited)" 'BEGIN {print (s >= 30 && s <= 40) ? "yes" : "no (" s " s)"}')" yes
check "and is then taken" "$(v waited_status)" 0
check "while every other client's open on the two shards is answered within a second" \
    "$(awk -v m="$(v others_worst_ms)" 'BEGIN {print (m < 1000) ? "yes" : "no (" m " ms)"}')" yes

# ── H10's bounds ──
out=$("$PY" - 2>&1 <<'PY'
import os, sys
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import SMB2LockElement, LockFlags
P, KA, SA = (os.environ[k] for k in ("PS", "KA", "SA"))
d = Drive(P, KA, SA, "fotos")
opened, refused = 0, 0
for i in range(16400):
    try:
        d.open("other.txt")
        opened += 1
    except SMBResponseException as e:
        refused = e.status
        break
print("opens=%d" % opened)
print("opens_refused=%x" % refused)
d2 = Drive(P, KA, SA, "fotos")
o, _ = d2.open("look.txt", access=READ | WRITE)
locked, lrefused = 0, 0
for i in range(4200):
    el = SMB2LockElement(); el["offset"] = i * 2; el["length"] = 1
    el["flags"] = LockFlags.SMB2_LOCKFLAG_EXCLUSIVE_LOCK | LockFlags.SMB2_LOCKFLAG_FAIL_IMMEDIATELY
    try:
        o.lock([el])
        locked += 1
    except SMBResponseException as e:
        lrefused = e.status
        break
print("locks=%d" % locked)
print("locks_refused=%x" % lrefused)
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "a session's opens stop at 16,384" "$(v opens)" 16384
check "the next is INSUFFICIENT_RESOURCES" "$(v opens_refused)" c000009a
check "a file's locks stop at 4,096" "$(v locks)" 4096
check "the next is INSUFFICIENT_RESOURCES" "$(v locks_refused)" c000009a

# ── the bytes of named streams a connection holds: 256 MiB (B46) ──
out=$("$PY" - 2>&1 <<'PY'
import os, sys
sys.path.insert(0, os.environ["HERE"])
from lib_smb_ops import *
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import CreateDisposition
P, KA, SA = (os.environ[k] for k in ("PS", "KA", "SA"))
d = Drive(P, KA, SA, "fotos")
chunk = b"s" * (4 << 20)
opens, result = [], "none"
try:
    for i in range(5):
        o, _ = d.open("other.txt:big%d" % i, access=READ | WRITE, disposition=CreateDisposition.FILE_OVERWRITE_IF)
        opens.append(o)
        for off in range(0, 60 << 20, len(chunk)):
            o.write(chunk, off)
    result = "all written"
except SMBResponseException as e:
    result = "%d:%x" % (len(opens), e.status)
print("streams=" + result)
PY
)
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "the fifth stream of 60 MiB a connection holds is INSUFFICIENT_RESOURCES" "$(v streams)" 5:c000009a

# ── S7: a rename judged by the share's rights ──
check "a rename in a read-only share is refused" "$(smb "$ANN" look SMB3 'rename look.txt moved.txt' | grep -cE 'NT_STATUS_(ACCESS_DENIED|MEDIA_WRITE_PROTECTED)')" 1
check "and the file is where it was" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/look.txt")" 200
drive_done
