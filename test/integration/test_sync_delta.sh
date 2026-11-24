#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a sync runtime sends a large file changed in one place to a socketley storage as its difference
# from the storage's copy (?x-socketley-delta): the bytes sent are the change and not the file, the storage's object is
# the file byte for byte; and to a target that knows no such thing (the same storage behind a proxy that hides it) the
# file goes whole, as it always did.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the delta not used: delta_carried stays 0 and the whole file goes again
#   * the signature, the tokens or the rebuild wrong: the storage's object differs from the file
#   * literals sent for blocks the storage has: delta_literal_bytes near the file's size
#   * a file written to while its difference was read sent whole, or carried twice: carried counts it more than once
#   * a target without the extension sent tokens it cannot read, or nothing: the object there differs or is old
#   * a client from before (no =2) answered XXH64's sums it cannot read, or a PUT's XXH64 not checked before the commit
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate syncdelta
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1975)); PX=$((SL_PORT_BASE+1976))
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; daemon_stop' EXIT

echo "=== Integration: a sync runtime sends a changed file as its difference ==="

daemon_start "$BIN"
mkdir -p "$T/stg" "$T/src" "$T/src2"
KEY=AKIASYNCDELTA0000000
SEC=syncsecretdeltasyncsecretdelta00
"$BIN" create storage box -p "$P" --dir "$T/stg" --access-key "$KEY" --secret-key "$SEC" -s >/dev/null 2>&1
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$P/" && break; sleep 0.1; done
S() { curl -s --user "$KEY:$SEC" --aws-sigv4 'aws:amz:us-east-1:s3' "$@"; }
S -o /dev/null -X PUT "http://127.0.0.1:$P/vms"
S -o /dev/null -X PUT "http://127.0.0.1:$P/plain"
cat > "$T/creds" <<EOF
access_key = $KEY
secret_key = $SEC
EOF
chmod 600 "$T/creds"
st() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p"; }
until_st() { local i; for i in $(seq 1 "$1"); do [ "$(st "$2" "$3")" = "$4" ] && return 0; sleep 1; done; return 1; }
until_ge() { local i; for i in $(seq 1 "$1"); do [ "$(st "$2" "$3")" -ge "$4" ] 2>/dev/null && return 0; sleep 1; done; return 1; }
# A change made beside the folder and moved in whole, so the file is never seen half written or touched while read.
place() { mv "$T/stage.img" "$1"; }
remote_sha() { S "http://127.0.0.1:$1/$2" | sha256sum | cut -d' ' -f1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

# The storage behind a proxy that takes its word of the extension out of every answer: an S3 like any other.
python3 - "$PX" "$P" <<'PY' &
import http.client, http.server, socketserver, sys
listen, upstream = int(sys.argv[1]), int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def relay(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else None
        c = http.client.HTTPConnection("127.0.0.1", upstream, timeout=120)
        c.request(self.command, self.path, body=body, headers={k: v for k, v in self.headers.items()})
        r = c.getresponse()
        data = r.read()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in ("x-socketley-delta", "content-length", "transfer-encoding", "connection"):
                self.send_header(k, v)
        self.send_header("content-length", str(len(data) if self.command != "HEAD" else r.getheader("content-length") or 0))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        c.close()
    do_GET = do_PUT = do_HEAD = do_DELETE = do_POST = relay
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
S(("127.0.0.1", listen), H).serve_forever()
PY
PIDS+=($!)
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$PX/" && break; sleep 0.1; done

head -c $((48 << 20)) /dev/urandom > "$T/src/disk.img"
cp "$T/src/disk.img" "$T/src2/disk.img"
"$BIN" create sync up --dir "$T/src" --storage "box/vms" --credentials "$T/creds" --mode out --every 2s -s >/dev/null 2>&1
"$BIN" create sync other --dir "$T/src2" --storage "http://127.0.0.1:$PX/plain" --credentials "$T/creds" --mode out \
    --every 2s -s >/dev/null 2>&1
until_st 60 up carried 1 || bad "the first copy is carried" "$(st up last_error)"
until_st 60 other carried 1 || bad "the first copy is carried past the proxy" "$(st other last_error)"
expect "the first copy goes whole" "$(st up delta_carried)" 0

# One MiB changed in the middle, as a disk image's write does.
cp "$T/src/disk.img" "$T/stage.img"
head -c $((1 << 20)) /dev/urandom | dd of="$T/stage.img" bs=1M seek=20 conv=notrunc 2>/dev/null
touch -d '2024-05-06 07:08:09' "$T/stage.img"
place "$T/src/disk.img"
until_st 60 up delta_carried 1 || bad "the changed file is carried as its difference" "$(st up delta_carried) / $(st up last_error)"
expect "as its difference from the storage's copy, and once" "$(st up carried)" 2
lit=$(st up delta_literal_bytes)
expect "sending the change and not the file (under 2 MiB of 48)" "$([ "${lit:-999999999}" -lt $((2 << 20)) ] && echo yes || echo "no: $lit")" yes
expect "and the storage's object is the file byte for byte" "$(remote_sha "$P" vms/disk.img)" "$(sha "$T/src/disk.img")"

# Changed again near its end and grown: still a difference, still the file.
cp "$T/src/disk.img" "$T/stage.img"
printf 'tail of the image' >> "$T/stage.img"
printf 'XXXX' | dd of="$T/stage.img" bs=1 seek=$((40 << 20)) conv=notrunc 2>/dev/null
touch -d '2024-05-06 08:09:10' "$T/stage.img"
place "$T/src/disk.img"
until_st 60 up delta_carried 2 || bad "changed again, carried as its difference" "$(st up delta_carried) / $(st up last_error)"
expect "and the object is the file" "$(remote_sha "$P" vms/disk.img)" "$(sha "$T/src/disk.img")"

# Changed in place and touched at once, as a running VM's image is: written to while it is read, it goes again once it
# is written -- as its difference, once, and not whole.
lit0=$(st up delta_literal_bytes)
head -c $((1 << 20)) /dev/urandom | dd of="$T/src/disk.img" bs=1M seek=7 conv=notrunc 2>/dev/null
touch -d '2024-05-06 09:10:11' "$T/src/disk.img"
until_st 60 up delta_carried 3 || bad "changed in place, carried as its difference" "$(st up delta_carried) / $(st up last_error)"
expect "once" "$(st up carried)" 4
lit=$(( $(st up delta_literal_bytes) - lit0 ))
expect "its change and not the file" "$([ "$lit" -lt $((2 << 20)) ] && echo yes || echo "no: $lit")" yes
expect "and the object is the file" "$(remote_sha "$P" vms/disk.img)" "$(sha "$T/src/disk.img")"

# The target that knows no ?x-socketley-delta: the file whole, as before.
cp "$T/src2/disk.img" "$T/stage.img"
head -c $((1 << 20)) /dev/urandom | dd of="$T/stage.img" bs=1M seek=20 conv=notrunc 2>/dev/null
touch -d '2024-05-06 07:08:09' "$T/stage.img"
place "$T/src2/disk.img"
until_ge 60 other carried 2 || bad "past the proxy, the changed file is carried" "$(st other last_error)"
expect "whole, the target saying nothing of the extension" "$(st other delta_carried)" 0
expect "and the object there is the file" "$(remote_sha "$P" plain/disk.img)" "$(sha "$T/src2/disk.img")"

# The framing's two versions, as a client from before and one of now ask for them: MD5's sums (version 1) without a
# value, XXH64's (version 2, kind 1) with =2; and a PUT whose XXH64 is not the rebuilt object's commits nothing (400),
# while one with the MD5 of a client from before still rebuilds.
printf 'small object, its first copy' > "$T/small"
S -o /dev/null -X PUT --data-binary @"$T/small" "http://127.0.0.1:$P/vms/small"
head8() { S -H 'range: bytes=0-0' "http://127.0.0.1:$P/vms/disk.img?x-socketley-delta$1" | head -c 36 |
          python3 -c 'import sys,struct; b=sys.stdin.buffer.read(); print(b[:4].decode(), *struct.unpack("<I",b[4:8]), *(struct.unpack("<I",b[32:36]) if b[4:8]==b"\x02\0\0\0" else ()))'; }
expect "a client from before gets MD5's sums" "$(head8 '=')" "SKDS 1"
expect "one that asks =2 gets XXH64's" "$(head8 '=2')" "SKDS 2 1"
etag=$(S -sI "http://127.0.0.1:$P/vms/small" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p')
python3 - "$T/toks" <<'TOK'
import struct, sys
new = b"rebuilt by tokens"
open(sys.argv[1], "wb").write(b"SKDT" + b"L" + struct.pack("<I", len(new)) + new + b"E")
TOK
D() { S -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$T/toks" -H "x-socketley-delta-base: \"$etag\"" \
        -H "x-socketley-delta-size: 17" "$@" "http://127.0.0.1:$P/vms/small?x-socketley-delta=2"; }
expect "a PUT whose XXH64 is not the object's is refused" "$(D -H 'x-socketley-delta-xxh64: 0123456789abcdef')" 400
expect "and commits nothing" "$(S "http://127.0.0.1:$P/vms/small")" "small object, its first copy"
expect "one with the MD5 of a client from before rebuilds" \
    "$(D -H "x-socketley-delta-md5: $(printf 'rebuilt by tokens' | md5sum | cut -d' ' -f1)")" 200
expect "the object it said" "$(S "http://127.0.0.1:$P/vms/small")" "rebuilt by tokens"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
