#!/usr/bin/env bash
# Integration test: SSH compression (zlib@openssh.com) and SFTP's check-file extension -- OpenSSH's sftp -C puts and
# gets a file of compressible and random runs byte for byte, its -v names zlib@openssh.com as the compression both
# ways; check-file-name and check-file-handle (spoken over `ssh -s sftp`, SFTP v3 by hand) give the md5, sha1 and
# sha256 md5sum and Python give: of the whole file, of a range, and of each 1 MiB block.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a compressed session that loses or reorders bytes (a sync flush missed, a packet inflated past its end)
#   * zlib@openssh.com not offered, or taken before the sign-in (OpenSSH would refuse it)
#   * a check-file hash of other bytes than asked: a block or a range off by its start, the last block too long
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SFTP, zlib@openssh.com and check-file ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's client is not installed"; exit 0; }
daemon_isolate sftpzlib
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1983)); PF=$((SL_PORT_BASE + 1984)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/id" -C ann@test
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/id.pub")" > "$T/creds"
"$BIN" create storage sftpzlib -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile="$T/known" -o BatchMode=yes -o IdentitiesOnly=yes -i "$T/id")

# 64 MiB: runs of zeros and of text, which zlib shrinks, between runs of random bytes, which it cannot.
python3 - "$T/mix.bin" <<'PY'
import os, sys
with open(sys.argv[1], "wb") as f:
    for i in range(64):
        f.write(os.urandom(256 << 10) + b"\0" * (256 << 10) + (b"compressible line %d\n" % i) * 12000 + os.urandom(256 << 10))
PY
truncate -s $((64 << 20)) "$T/mix.bin"
printf 'put %s /fotos/mix.bin\nget /fotos/mix.bin %s\n' "$T/mix.bin" "$T/mix.got" |
    sftp -q -C -P "$PF" "${O[@]}" -v -b - ann@127.0.0.1 >"$T/sftp.out" 2>&1
check "sftp -C: put is byte for byte over S3" "$(s3 "$ANN" "$U/fotos/mix.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/mix.bin")"
check "and get back" "$(sha "$T/mix.got" 2>/dev/null)" "$(sha "$T/mix.bin")"
check "the compression both ways is zlib@openssh.com" "$(grep -cE 'kex: (server->client|client->server) cipher: .* compression: zlib@openssh.com' "$T/sftp.out")" 2
echo 'ls /fotos' | sftp -q -P "$PF" "${O[@]}" -v -b - ann@127.0.0.1 >"$T/plain.out" 2>&1
check "without -C none" "$(grep -cE 'kex: (server->client|client->server) cipher: .* compression: none' "$T/plain.out")" 2

# check-file over SFTP v3, by hand.
head -c $((3 << 20)) /dev/urandom > "$T/c.bin"; head -c 12345 /dev/urandom >> "$T/c.bin"
printf 'put %s /fotos/c.bin\n' "$T/c.bin" | sftp -q -P "$PF" "${O[@]}" -b - ann@127.0.0.1 >/dev/null 2>&1
out=$(python3 - "$PF" "$T" <<'PY' 2>&1
import hashlib, struct, subprocess, sys
pf, T = sys.argv[1], sys.argv[2]
p = subprocess.Popen(["ssh", "-p", pf, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + T + "/known",
                      "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", T + "/id", "-s", "ann@127.0.0.1", "sftp"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def s(b): b = b.encode() if isinstance(b, str) else b; return struct.pack(">I", len(b)) + b
def send(t, body): p.stdin.write(struct.pack(">IB", len(body) + 1, t) + body); p.stdin.flush()
def recv():
    n = struct.unpack(">I", p.stdout.read(4))[0]; d = p.stdout.read(n); return d[0], d[1:]
def take(d):
    n = struct.unpack(">I", d[:4])[0]; return d[4:4 + n], d[4 + n:]
send(1, struct.pack(">I", 3)); t, d = recv()
exts = {}
d = d[4:]
while d:
    k, d = take(d); v, d = take(d); exts[k.decode()] = v.decode()
print("advertised=" + exts.get("check-file", ""))
rid = 0
def check(name, target, algs, start, length, block):
    global rid; rid += 1
    send(200, struct.pack(">I", rid) + s(name) + (s(target) if isinstance(target, str) else s(target)) + s(algs) +
         struct.pack(">QQI", start, length, block))
    t, d = recv()
    if t != 201:
        return "status %d" % struct.unpack(">I", d[4:8])[0]
    # The reply names the extension, then the algorithm used, then the hashes (filexfer-extensions 3.4).
    _, rest = take(d[4:])
    alg, rest = take(rest)
    return alg.decode() + ":" + rest.hex()
data = open(T + "/c.bin", "rb").read()
print("md5_whole=" + check("check-file-name", "/fotos/c.bin", "md5", 0, 0, 0))
print("md5_want=md5:" + hashlib.md5(data).hexdigest())
print("sha256_range=" + check("check-file-name", "/fotos/c.bin", "sha256", 1 << 20, 2 << 20, 0))
print("sha256_range_want=sha256:" + hashlib.sha256(data[1 << 20:3 << 20]).hexdigest())
got = check("check-file-name", "/fotos/c.bin", "sha256", 0, 0, 1 << 20)
want = "".join(hashlib.sha256(data[i:i + (1 << 20)]).hexdigest() for i in range(0, len(data), 1 << 20))
print("blocks=" + ("same" if got == "sha256:" + want else got[:80]))
# A range in blocks, starting off a block's start.
got = check("check-file-name", "/fotos/c.bin", "sha256", 12345, 2 << 20, 1 << 20)
r = data[12345:12345 + (2 << 20)]
want = "".join(hashlib.sha256(r[i:i + (1 << 20)]).hexdigest() for i in range(0, len(r), 1 << 20))
print("range_blocks=" + ("same" if got == "sha256:" + want else got[:80]))
# The first of the client's algorithms the server has: sha1 after an unknown name.
print("first_known=" + check("check-file-name", "/fotos/c.bin", "whirlpool,sha1", 0, 0, 0).split(":")[0])
rid += 1
send(3, struct.pack(">I", rid) + s("/fotos/c.bin") + struct.pack(">II", 1, 0)); t, d = recv()
handle, _ = take(d[4:])
print("by_handle=" + ("same" if check("check-file-handle", handle, "sha1", 0, 0, 0) == "sha1:" + hashlib.sha1(data).hexdigest() else "differs"))
print("missing=" + check("check-file-name", "/fotos/none.bin", "md5", 0, 0, 0))
p.stdin.close(); p.wait(timeout=10)
PY
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -8 | sed "s/^/    | /"
check "check-file is advertised with its algorithms" "$(v advertised)" "md5,sha1,sha256,sha512"
check "check-file-name md5 of the whole file is md5sum's" "$(v md5_whole)" "$(v md5_want)"
check "sha256 of a range" "$(v sha256_range)" "$(v sha256_range_want)"
check "sha256 of each 1 MiB block, the last one short" "$(v blocks)" same
check "and of the blocks of a range that starts off a block" "$(v range_blocks)" same
check "the first of the client's algorithms the server has" "$(v first_known)" sha1
check "check-file-handle sha1 of an open file" "$(v by_handle)" same
check "a file that is not there: NO_SUCH_FILE" "$(v missing)" "status 2"
drive_done
