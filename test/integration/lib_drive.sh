# What the network drive tests share -- only ever sourced, since run_all.sh globs test_*.sh.
#
# drive_start NAME [create flags...]: a storage runtime NAME with ann, ben and cid in its credentials (ann an admin with
# DRIVE_ANN_ADMIN=1), S3 on $P1 and
# SMB on $PS (and WebDAV at $U/~dav/); the bucket "fotos" is ann's. Then s3 WHO ..., smb WHO SHARE PROTO CMDS,
# dav WHO ... and check NAME GOT WANT, and drive_python, which names a Python that has smbprotocol or is empty.
# The caller has sourced lib_daemon.sh and lib_ports.sh and said daemon_isolate and daemon_start. With --tls, set
# DRIVE_CA to the CA of its certificate: $U is https then, and s3 and dav trust that CA; with --ca as well, DRIVE_CERT
# and DRIVE_KEY name the client certificate they show.

PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
drive_done() { echo "  $PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]; }

KA=AKIADRIVEANN00000000; SA=driveannsecretdriveannsecretdriveann0000
KB=AKIADRIVEBEN00000000; SB=drivebensecretdrivebensecretdriveben0000
KC=AKIADRIVECID00000000; SC=drivecidsecretdrivecidsecretdrivecid0000
ANN="$KA:$SA"; BEN="$KB:$SB"; CID="$KC:$SC"

# drive_unmount MNT...: each mount gone while its server still runs -- unmounted, after up to 3 s for a program in it
# to end, then forced, lazily only last -- since a hard mount left behind a stopped server retries it for ever, and a
# later mount of that address and user takes over its session.
drive_unmount() {
    local m _
    for m in "$@"; do
        [ -n "$m" ] || continue
        for _ in $(seq 1 30); do
            awk -v m="$m" '$2 == m {f = 1} END {exit !f}' /proc/mounts || break
            sudo -n umount "$m" 2>/dev/null && break
            sleep 0.1
        done
        if awk -v m="$m" '$2 == m {f = 1} END {exit !f}' /proc/mounts; then
            sudo -n umount -f "$m" 2>/dev/null || sudo -n umount -f -l "$m" 2>/dev/null
        fi
        rmdir "$m" 2>/dev/null
    done
    return 0
}

drive_start() {
    local name=$1; shift
    T="$SOCKETLEY_TMPD"
    P1=$((SL_PORT_BASE + 1931))
    PS=$((SL_PORT_BASE + 1932))
    U="http${DRIVE_CA:+s}://127.0.0.1:$P1"
    cat > "$T/creds" <<CREDS
[ann]
$KA:$SA
${DRIVE_ANN_ADMIN:+admin = true}
[ben]
$KB:$SB
[cid]
$KC:$SC
CREDS
    "$BIN" create storage "$name" -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" -s "$@" \
        >"$T/create.out" 2>&1 || { echo "  FAIL [create]: the runtime was not created: $(cat "$T/create.out")"; exit 1; }
    local _
    for _ in $(seq 1 100); do [ "$(curl -s ${DRIVE_CA:+--cacert "$DRIVE_CA"} ${DRIVE_CERT:+--cert "$DRIVE_CERT" --key "$DRIVE_KEY"} -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
}

s3() { local who=$1; shift; curl -s -m 120 ${DRIVE_CA:+--cacert "$DRIVE_CA"} ${DRIVE_CERT:+--cert "$DRIVE_CERT" --key "$DRIVE_KEY"} --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" "$@"; }
dav() { local who=$1; shift; curl -s -m 120 ${DRIVE_CA:+--cacert "$DRIVE_CA"} ${DRIVE_CERT:+--cert "$DRIVE_CERT" --key "$DRIVE_KEY"} -u "$who" "$@"; }
# smb WHO SHARE PROTO CMDS [smbclient options...]: WHO as KEY:SECRET.
smb() {
    local who=$1 share=$2 proto=$3 cmds=$4; shift 4
    smbclient "//127.0.0.1/$share" -p "$PS" -U "${who%%:*}%${who#*:}" -m "$proto" -c "$cmds" "$@" 2>&1
}
sha() { sha256sum "$1" | cut -d' ' -f1; }
# The ETag a drive gives the file's bytes: the multipart one over its 8 MiB parts, md5(md5(part 1)..md5(part N))-N.
drive_etag() {
    python3 - "$1" <<'PYTHON'
import hashlib, sys
d, n = b"", 0
with open(sys.argv[1], "rb") as f:
    while True:
        b = f.read(8 << 20)
        if not b:
            break
        d += hashlib.md5(b).digest()
        n += 1
print(hashlib.md5(d).hexdigest() + "-" + str(n) if n else hashlib.md5(b"").hexdigest())
PYTHON
}

# A Python that imports smbprotocol: $SMB_PYTHON when it does, else python3 when it does, else nothing.
drive_python() {
    local p
    for p in "${SMB_PYTHON:-}" python3; do
        [ -n "$p" ] && "$p" -c 'import smbprotocol, smbclient' 2>/dev/null && { echo "$p"; return; }
    done
}
