#!/usr/bin/env bash
# Integration test: --clamav on a storage runtime. Every object written is streamed to clamd once its write was
# answered; what clamd finds is tagged socketley-av=<name> on that version and read by an admin alone, over S3 and
# over SMB; what clamd did not scan is tagged unscanned and read; a share's av = off keeps its files from clamd; the
# same bytes again (a copy) are not streamed again; the audit says what was found.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no scan after a put: the EICAR object never tagged
#   * the tag not honoured: a user reading the EICAR object over S3 or SMB
#   * the admin refused too: av_admits never true
#   * a clean file tagged, or a found one not, by the verdict read wrong
#   * clamd silent taken as clean: no unscanned tag with clamd down
#   * av = off ignored: a file of that share streamed (clamd's count grows)
#   * the clean cache not kept: a copy of clean bytes streamed again
#   * the audit not written: no virus line for the EICAR object
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --clamav, uploads scanned and held ==="
daemon_isolate clamav
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
CLAM=$((SL_PORT_BASE + 1945))

# A clamd that finds the EICAR test string and nothing in the rest, and counts the streams it was sent.
python3 - "$CLAM" "$T/clamd.count" <<'PY' &
import socket, struct, sys, threading
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1]))); srv.listen(8)
count = [0]; lock = threading.Lock()
def serve(c):
    data = b""
    while not data.startswith(b"zINSTREAM\0") or len(data) < 10:
        b = c.recv(4096)
        if not b: return
        data += b
    rest, body = data[10:], b""
    while True:
        while len(rest) < 4:
            rest += c.recv(65536)
        n = struct.unpack(">I", rest[:4])[0]; rest = rest[4:]
        if n == 0: break
        while len(rest) < n:
            rest += c.recv(65536)
        body += rest[:n]; rest = rest[n:]
    with lock:
        count[0] += 1
        open(sys.argv[2], "w").write(str(count[0]))
    c.sendall(b"stream: Eicar-Test-Signature FOUND\0" if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in body else b"stream: OK\0")
    c.close()
while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
PIDS+=($!)
for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$CLAM") 2>/dev/null && break; sleep 0.1; done

# ann is an admin, ben a user; a share of the bucket for both, and one whose files clamd is not given.
cat > "$T/shares" <<'SHARES'
[fotos]
write = *
[roh]
bucket = fotos
prefix = roh/
write = *
av = off
SHARES
# As drive_start makes it, but ann an admin of the runtime.
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nadmin = true\n[ben]\n%s:%s\n' "$KA" "$SA" "$KB" "$SB" > "$T/creds"
"$BIN" create storage clamav -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --clamav "127.0.0.1:$CLAM" --shares "$T/shares" -s > "$T/create.out" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
# ben's own bucket: he reads and writes it over S3; ann reads anything, being an admin.
s3 "$BEN" -o /dev/null -X PUT "$U/fotos"
count() { cat "$T/clamd.count" 2>/dev/null || echo 0; }
tags() { s3 "$ANN" "$U/fotos/$1?tagging" | grep -o 'socketley-av</Key><Value>[^<]*' | sed 's/.*<Value>//'; }
wait_tag() { local _; for _ in $(seq 1 50); do [ -n "$(tags "$1")" ] && break; sleep 0.1; done; tags "$1"; }

EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
printf '%s' "$EICAR" > "$T/eicar.com"
echo 'a clean file' > "$T/clean.txt"
s3 "$BEN" -o /dev/null -X PUT --data-binary @"$T/eicar.com" "$U/fotos/eicar.com"
s3 "$BEN" -o /dev/null -X PUT --data-binary @"$T/clean.txt" "$U/fotos/clean.txt"
check "what clamd finds is the version's tag" "$(wait_tag eicar.com)" "Eicar-Test-Signature"
for _ in $(seq 1 50); do [ "$(count)" -ge 2 ] && break; sleep 0.1; done
check "a clean file carries no tag" "$(tags clean.txt)" ""
check "a user's GET is refused, naming what was found" \
    "$(s3 "$BEN" -w ' %{http_code}' "$U/fotos/eicar.com" | grep -o 'ClamAV found Eicar-Test-Signature.* 403$' | grep -c 403)" 1
check "the clean file reads" "$(s3 "$BEN" "$U/fotos/clean.txt")" "a clean file"
check "an admin reads it" "$(s3 "$ANN" "$U/fotos/eicar.com")" "$EICAR"
if command -v smbclient >/dev/null 2>&1; then
    check "over SMB a user is refused STATUS_VIRUS_INFECTED" \
        "$(smb "$BEN" fotos SMB3_11 "get eicar.com $T/got.com" | grep -c 'NT_STATUS_VIRUS_INFECTED')" 1
    check "and SMB lists it still" "$(smb "$BEN" fotos SMB3_11 'ls' | grep -c ' eicar.com ')" 1
else
    echo "  SKIP: smbclient is not installed, the SMB checks"
fi
check "the audit says what clamd found" \
    "$("$BIN" clamav audit --action virus --json | grep -c '"detail":"Eicar-Test-Signature"')" 1

# The same bytes copied are not streamed again; a share with av = off gives clamd none of its files.
before=$(count)
s3 "$BEN" -o /dev/null -X PUT -H "x-amz-copy-source: /fotos/clean.txt" "$U/fotos/clean-copy.txt"
if command -v smbclient >/dev/null 2>&1; then
    smb "$BEN" roh SMB3_11 "put $T/eicar.com raw.com" >/dev/null
fi
sleep 1
check "a copy of clean bytes and a file of an av = off share are not streamed" "$(count)" "$before"
check "the av = off share's file is no one's held file" "$(tags roh/raw.com)" ""

# clamd down: a file is let in, tagged unscanned.
for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
PIDS=()
echo 'written while clamd is down' > "$T/later.txt"
s3 "$BEN" -o /dev/null -X PUT --data-binary @"$T/later.txt" "$U/fotos/later.txt"
check "a file clamd did not scan is tagged unscanned" "$(wait_tag later.txt)" "unscanned"
check "and is read" "$(s3 "$BEN" "$U/fotos/later.txt")" "written while clamd is down"
for _ in $(seq 1 50); do "$BIN" stats clamav | grep -q '^av_unscanned:1' && break; sleep 0.2; done
check "the metric counts each verdict" \
    "$("$BIN" stats clamav | grep -E '^av_(found|unscanned):' | sort | tr '\n' ' ')" "av_found:1 av_unscanned:1 "
drive_done
