#!/usr/bin/env bash
# Integration test: a file's modify time as the client set it, kept and shown by every drive -- a robocopy stand-in
# over SMB (smbprotocol's smbclient: a file copied when its size or LastWriteTime differs, then given the source's
# LastWriteTime by SET_INFO FileBasicInformation) run twice copies nothing the second time, to the 100 ns; rsync -t
# over --sftp likewise; a file put with scp -p or sftp's put -p is one rsync -t then leaves alone; the time one
# protocol set is the one SMB, SFTP, WebDAV's getlastmodified and S3's x-amz-meta-mtime (rclone's seconds.nanoseconds)
# show; a file written without a time set is given the time of the write; a sync runtime pulling the bucket gives the
# file it brings the time the object has.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * LastWriteTime of SET_INFO dropped, or kept only to the ms: robocopy copies the whole tree on every run
#   * scp -p's T record or SFTP's SETSTAT times dropped: rsync -t sends again what was just put
#   * a time kept that only the protocol that set it shows (each drive its own idea of the file's time)
#   * x-amz-meta-mtime in a form rclone does not read
#   * a write after the set time keeping the old one (a changed file robocopy would skip)
#   * a time written for a file no client gave one (S3's PUT): Last-Modified is its time
#   * sync's pull giving the file the time it was brought, so its next push sends it back (an empty one too)
#   * rsync -t from the drive giving the file its time in whole seconds only (protocol 31 sends the ns)
#   * FTP's MFMT (test_storage_drive_ftp.sh)
# suite: isolated
set -uo pipefail
# stat prints %.9Y with the locale's decimal mark, a comma under de_DE.
export LC_ALL=C
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1
# Every time below is UTC, as touch, date and sftp's listing read it.
export TZ=UTC

echo "=== Integration: storage drives, the modify time a client set ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
for c in rsync ssh scp sftp; do command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is needed"; exit 0; }; done
daemon_isolate drvmtime
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1944))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/key.pub")" > "$T/creds"
"$BIN" create storage drvmtime -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for p in "$PS" "$PF"; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
SSH="ssh -p $PF -i $T/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR"
SO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -i "$T/key")
rs() { timeout 120 rsync -e "$SSH" "$@" 2>&1; }
moved() { sed -n 's/^Number of regular files transferred: //p' <<<"$1"; }
meta() { s3 "$ANN" -I "$U/fotos/$1" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-meta-mtime" {print $2}'; }

# robocopy SRC SHARE-DIR: copies what is missing or differs in size or LastWriteTime (NTFS's 100 ns), then sets the
# source's LastWriteTime on the copy, as robocopy does; prints how many it copied.
cat > "$T/robo.py" <<'PY'
import os, sys, smbclient
src, dst, user, pw = sys.argv[1:5]
# Each call names the port: smbclient dials 445 otherwise, whatever session was registered.
kw = {"port": int(sys.argv[5])}
smbclient.register_session("127.0.0.1", username=user, password=pw, **kw)
copied = 0
for root, _, names in os.walk(src):
    rel = os.path.relpath(root, src)
    there = dst if rel == "." else dst + "\\" + rel.replace("/", "\\")
    try:
        smbclient.makedirs(there, exist_ok=True, **kw)
    except OSError:
        pass
    for n in sorted(names):
        p = os.path.join(root, n)
        st = os.stat(p)
        mtime100 = st.st_mtime_ns // 100 * 100
        r = there + "\\" + n
        try:
            rst = smbclient.stat(r, **kw)
            if rst.st_size == st.st_size and rst.st_mtime_ns // 100 * 100 == mtime100:
                continue
        except OSError:
            pass
        with open(p, "rb") as f, smbclient.open_file(r, mode="wb", **kw) as o:
            o.write(f.read())
        smbclient.utime(r, ns=(st.st_atime_ns, mtime100), **kw)
        copied += 1
print("copied=%d" % copied)
for n in sys.argv[6:]:
    print("%s=%d" % (n, smbclient.stat(dst + "\\" + n, **kw).st_mtime_ns))
PY
robo() { "$PY" "$T/robo.py" "$T/tree" '\\127.0.0.1\fotos\robo' "$KA" "$SA" "$PS" "$@" 2>&1; }
mkdir -p "$T/tree/sub"
for i in 1 2 3 4; do head -c $((i * 1000)) /dev/urandom > "$T/tree/f$i.bin"; done
echo deep > "$T/tree/sub/d.txt"
touch -d '2021-03-04 05:06:07.123456789' "$T/tree/f1.bin"
touch -d '2019-12-31 23:59:59.5' "$T/tree/sub/d.txt"
r1=$(robo); r2=$(robo f1.bin)
check "robocopy over SMB, first run: every file copied" "$(sed -n 's/^copied=//p' <<<"$r1")" 5
check "second run: none (each kept its LastWriteTime)" "$(sed -n 's/^copied=//p' <<<"$r2")" 0
F1=$(date -d '2021-03-04 05:06:07' +%s)
check "to the 100 ns, as SMB reads it back" "$(sed -n 's/^f1.bin=//p' <<<"$r2")" "${F1}123456700"
check "S3 says it as rclone writes x-amz-meta-mtime" "$(meta robo/f1.bin)" "$F1.123456700"
grep -q Traceback <<<"$r1$r2" && { echo "  FAIL [python]: $r1 $r2" | head -20; FAIL=$((FAIL+1)); }
echo changed >> "$T/tree/f2.bin"; touch -d '2022-01-01 00:00:00' "$T/tree/f2.bin"
check "a file changed at the source: only it is copied" "$(robo | sed -n 's/^copied=//p')" 1

# A write without a time set: the time of the write, past what was set before.
before=$(date +%s)
"$PY" - "$KA" "$SA" "$PS" <<'PY' >"$T/w3.out" 2>&1
import sys, smbclient
smbclient.register_session("127.0.0.1", username=sys.argv[1], password=sys.argv[2], port=int(sys.argv[3]))
with smbclient.open_file(r"\\127.0.0.1\fotos\robo\f3.bin", mode="ab", port=int(sys.argv[3])) as o:
    o.write(b"more")
print(smbclient.stat(r"\\127.0.0.1\fotos\robo\f3.bin", port=int(sys.argv[3])).st_mtime_ns // 1000000000)
PY
m=$(tail -1 "$T/w3.out")
check "a write without a time set gives the file the time of the write" "$([ "${m:-0}" -ge "$before" ] 2>/dev/null && echo now || echo "kept ${m:-none}")" now
check "and keeps no time of its own (Last-Modified is it)" "$(meta robo/f3.bin)" ""

# A file only S3 ever wrote has no time of its own: its Last-Modified is the time every drive shows.
s3 "$ANN" -o /dev/null -X PUT --data-binary 'by S3 alone' "$U/fotos/s3only.txt"
check "an S3 PUT keeps no x-amz-meta-mtime" "$(meta s3only.txt)" ""
lm=$(s3 "$ANN" -I "$U/fotos/s3only.txt" | tr -d '\r' | sed -n 's/^last-modified: //Ip')
check "and SMB shows its Last-Modified as its write time" \
    "$("$PY" -c 'import sys, smbclient
smbclient.register_session("127.0.0.1", username=sys.argv[1], password=sys.argv[2], port=int(sys.argv[3]))
print(smbclient.stat(r"\\127.0.0.1\fotos\s3only.txt", port=int(sys.argv[3])).st_mtime_ns // 1000000000)' "$KA" "$SA" "$PS" 2>&1)" \
    "$(date -d "$lm" +%s)"

# rsync -t, twice.
mkdir -p "$T/rs"
for i in 1 2 3; do head -c 5000 /dev/urandom > "$T/rs/r$i.bin"; touch -d "2020-0$i-02 03:04:05.25" "$T/rs/r$i.bin"; done
a=$(rs -rt --stats "$T/rs/" ann@127.0.0.1:/fotos/rs/)
b=$(rs -rt --stats "$T/rs/" ann@127.0.0.1:/fotos/rs/)
check "rsync -t, first run: every file sent" "$(moved "$a")" 3
check "second run: none" "$(moved "$b")" 0
[ "$(moved "$b")" = 0 ] || sed 's/^/    | /' <<<"$a$b" | head -8

# scp -p and sftp's put -p: rsync -t then finds the file as it is.
mkdir -p "$T/cp"
head -c 7000 /dev/urandom > "$T/cp/s.bin"; touch -d '2018-05-06 07:08:09' "$T/cp/s.bin"
head -c 7000 /dev/urandom > "$T/cp/p.bin"; touch -d '2017-05-06 07:08:09' "$T/cp/p.bin"
scp -q -p -P "$PF" "${SO[@]}" "$T/cp/s.bin" ann@127.0.0.1:/fotos/cp/s.bin >/dev/null 2>&1 ||
    scp -q -O -p -P "$PF" "${SO[@]}" "$T/cp/s.bin" ann@127.0.0.1:/fotos/cp/s.bin >/dev/null 2>&1
printf 'put -p %s /fotos/cp/p.bin\n' "$T/cp/p.bin" | sftp -q -P "$PF" "${SO[@]}" -b - ann@127.0.0.1 >/dev/null 2>&1
check "scp -p keeps the source's time" "$(meta cp/s.bin)" "$(date -d '2018-05-06 07:08:09' +%s).000000000"
check "sftp's put -p keeps it" "$(meta cp/p.bin)" "$(date -d '2017-05-06 07:08:09' +%s).000000000"
c=$(rs -rt --stats "$T/cp/" ann@127.0.0.1:/fotos/cp/)
check "rsync -t over what scp -p and put -p wrote: nothing to send" "$(moved "$c")" 0
# Each over the legacy scp protocol too (its T record), where the client speaks it.
head -c 300 /dev/urandom > "$T/cp/o.bin"; touch -d '2016-01-02 03:04:05' "$T/cp/o.bin"
if scp -O -q -p -P "$PF" "${SO[@]}" "$T/cp/o.bin" ann@127.0.0.1:/fotos/cp/o.bin >/dev/null 2>&1; then
    check "scp -O -p (the T record) keeps it" "$(meta cp/o.bin)" "$(date -d '2016-01-02 03:04:05' +%s).000000000"
fi

# The time one protocol set, as the others show it.
want=$(date -d '2020-01-02 03:04:05' +%s)
check "SMB shows the time rsync -t set" \
    "$("$PY" -c 'import sys, smbclient
smbclient.register_session("127.0.0.1", username=sys.argv[1], password=sys.argv[2], port=int(sys.argv[3]))
print(smbclient.stat(r"\\127.0.0.1\fotos\rs\r1.bin", port=int(sys.argv[3])).st_mtime_ns)' "$KA" "$SA" "$PS" 2>&1)" "${want}250000000"
check "SFTP's stat shows it" "$(printf 'ls -l /fotos/rs/r1.bin\n' | sftp -q -P "$PF" "${SO[@]}" -b - ann@127.0.0.1 2>/dev/null |
    awk '$1 ~ /^-/ && $NF ~ /r1.bin$/ {print $6, $7, $8}')" "$(LC_ALL=C date -d @"$want" '+%b %e %Y' | tr -s ' ')"
check "WebDAV's getlastmodified" "$(dav "$ANN" -X PROPFIND -H 'Depth: 0' "$U/~dav/fotos/rs/r1.bin" |
    grep -o '<D:getlastmodified>[^<]*' | sed 's/.*>//')" "$(LC_ALL=C TZ=GMT date -d @"$want" '+%a, %d %b %Y %H:%M:%S GMT')"
# WebDAV's PROPPATCH sets it, which SMB then shows.
dav "$ANN" -o /dev/null -X PROPPATCH -H 'Content-Type: application/xml' --data \
    '<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:getlastmodified>Tue, 01 Feb 2011 10:00:00 GMT</D:getlastmodified></D:prop></D:set></D:propertyupdate>' \
    "$U/~dav/fotos/rs/r2.bin"
check "WebDAV's PROPPATCH getlastmodified sets it" "$(meta rs/r2.bin)" "$(date -d '2011-02-01 10:00:00 GMT' +%s).000000000"
# Nextcloud's X-OC-Mtime on a PUT.
code=$(dav "$ANN" -s -D "$T/h" -o /dev/null -w '%{http_code}' -X PUT -H 'X-OC-Mtime: 1300000000' --data-binary oc "$U/~dav/fotos/oc.txt")
check "a WebDAV PUT with X-OC-Mtime keeps it, and says so" "$code $(meta oc.txt) $(tr -d '\r' < "$T/h" | awk -F': ' 'tolower($1) == "x-oc-mtime" {print $2}')" \
    "201 1300000000.000000000 accepted"

# rsync -t from the drive gives the file it makes the time to the ns (protocol 31's nanoseconds).
mkdir -p "$T/back"
rs -rt "ann@127.0.0.1:/fotos/rs/" "$T/back/" >/dev/null
check "rsync -t from the drive gives the file its time to the ns" "$(stat -c %.9Y "$T/back/r1.bin" 2>/dev/null)" "$want.250000000"

# An empty object with a time, which the sync runtime's pull has no range to ask for.
s3 "$ANN" -o /dev/null -X PUT -H 'x-amz-meta-mtime: 1400000000.500000000' --data-binary '' "$U/fotos/empty.txt"

# A sync runtime pulling the bucket gives each file it brings the object's time.
printf 'access_key = %s\nsecret_key = %s\n' "$KA" "$SA" > "$T/screds"; chmod 600 "$T/screds"
mkdir -p "$T/pulled"
"$BIN" create sync pull --dir "$T/pulled" --storage "drvmtime/fotos" --credentials "$T/screds" --mode in --every 2s -s \
    >"$T/sync.out" 2>&1 || echo "  FAIL [create sync]: $(cat "$T/sync.out")"
for _ in $(seq 1 40); do [ -e "$T/pulled/robo/f1.bin" ] && [ -e "$T/pulled/rs/r1.bin" ] && break; sleep 0.5; done
check "the sync runtime's pull gives the file the time SMB set" "$(stat -c %.9Y "$T/pulled/robo/f1.bin" 2>/dev/null)" "$F1.123456700"
check "and the time rsync -t set" "$(stat -c %Y "$T/pulled/rs/r1.bin" 2>/dev/null)" "$want"
for _ in $(seq 1 20); do [ -e "$T/pulled/empty.txt" ] && break; sleep 0.5; done
check "and an empty object's time" "$(stat -c %.9Y "$T/pulled/empty.txt" 2>/dev/null)" "1400000000.500000000"
"$BIN" stop pull >/dev/null 2>&1
drive_done
