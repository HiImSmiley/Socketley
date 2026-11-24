#!/usr/bin/env bash
# Integration test: the network drives over FTP and FTPS (--ftp with AUTH TLS, --ftps from the first byte). The root
# lists the shares offered over FTP; a file put is the object S3 reads, and what S3 put is what RETR gives, from an
# offset too; renames, folders and removals are the drive's. A password in the clear is taken from this machine, and
# then only the shares that name their `from` are there. A data connection goes only to the control connection's own
# address, from a port of 1024 or more, and a TLS one only as a resumption of the control connection's session.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the root not the shares: a share not offered over FTP listed, or one
#     that is missing
#   * STOR/RETR not over the file layer: bytes S3 does not read back, REST
#     ignored (the whole file again), APPE overwriting
#   * the clear-text rule: a TLS-only share shown, or a file of it moved,
#     over a connection without TLS
#   * PORT/EPRT to another host or to a port below 1024 taken (FXP, bounce)
#   * a TLS data connection that resumes no session taken (resumes() true)
#   * a wrong secret signed in
#   * MDTM, SIZE, MLSD and MLST not saying what the file is; MFMT not setting the file's modify time
#   * a TLS data connection closed without close_notify: curl ends a listing with "unexpected eof" (rc 56) and never
#     sends the commands queued after it
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
. "$HERE/lib_certs.sh"
exec 2>&1

echo "=== Integration: storage drives over FTP and FTPS ==="
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is not installed"; exit 0; }
curl -V | grep -q 'ftps' || { echo "  SKIP: this curl speaks no FTPS"; exit 0; }
daemon_isolate driveftp
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1961)); PFS=$((SL_PORT_BASE + 1962))
PLO=$((SL_PORT_BASE + 1963)); PHI=$((SL_PORT_BASE + 1966))
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
F="$T/shares"
cat > "$F" <<SHARES
ftp_ports = $PLO-$PHI

[fotos]
bucket = fotos
write  = ann

[scan]
bucket = fotos
prefix = scan/
from   = 127.0.0.0/8
write  = ann

[nursmb]
bucket    = fotos
protocols = smb
SHARES
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
P1=$((SL_PORT_BASE + 1960))
U="https://localhost:$P1"
"$BIN" create storage driveftp -p "$P1" --dir "$T/d" --credentials "$T/creds" --tls --cert "$T/cert.pem" \
    --key "$T/key.pem" --ftp "127.0.0.1:$PF" --ftps "127.0.0.1:$PFS" --shares "$F" -s >"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: the runtime was not created: $(cat "$T/create.out")"; exit 1; }
s3() { local who=$1; shift; curl -s -m 120 --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" "$@"; }
for _ in $(seq 1 100); do [ "$(curl -s --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for p in "$PF" "$PFS"; do
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
TLSC=(--cacert "$T/cert.pem" --ssl-reqd)
ftps() { curl -s -m 60 "${TLSC[@]}" -u "$KA:$SA" "$@"; }
ftpc() { curl -s -m 60 -u "$KA:$SA" "$@"; }
E="ftp://localhost:$PF"

check "the root over TLS lists the shares offered over FTP" "$(ftps --list-only "$E/" | tr -d '\r' | sort | tr '\n' ' ')" \
    "fotos scan "
check "and over the implicit FTPS port alike" \
    "$(curl -s -m 60 --cacert "$T/cert.pem" -u "$KA:$SA" --list-only "ftps://localhost:$PFS/" | tr -d '\r' | sort | tr '\n' ' ')" \
    "fotos scan "
# A listing is read to the end of its data connection: the end is TLS's close_notify, or curl takes it as cut off.
lrc=$(ftps --list-only "$E/" -o /dev/null; echo $?)
check "a listing over TLS ends with its close_notify (curl exits 0)" "$lrc" 0
[ "$lrc" = 0 ] || ftps -v --list-only "$E/" -o /dev/null 2>&1 | grep -vE 'subject|date|issuer|subjectAlt|CAfile|CApath' | tail -40 | sed 's/^/    | /'

head -c 300000 /dev/urandom > "$T/big"
ftps -T "$T/big" "$E/fotos/dir/big.bin" --ftp-create-dirs -o /dev/null
s3 "$ANN" -o "$T/big.s3" "$U/fotos/dir/big.bin"
check "a file STOR put is the object S3 reads" "$(sha "$T/big.s3")" "$(sha "$T/big")"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'hello from s3' "$U/fotos/s3.txt"
check "what S3 put is what RETR gives" "$(ftps "$E/fotos/s3.txt")" "hello from s3"
check "REST gives it from the offset" "$(ftps -C 6 "$E/fotos/s3.txt")" "from s3"
check "a range is the part asked" "$(ftps -r 0-4 "$E/fotos/s3.txt")" "hello"
printf ' and more' > "$T/more"
ftps -T "$T/more" --append "$E/fotos/s3.txt" -o /dev/null
check "APPE adds to the end" "$(s3 "$ANN" "$U/fotos/s3.txt")" "hello from s3 and more"
# MFMT (FileZilla and WinSCP keep an upload's time so): the file's modify time from then on, as S3 and MDTM say it.
ftps -o /dev/null -Q "MFMT 20200102030405 /fotos/s3.txt" --list-only "$E/"
check "MFMT sets the file's modify time (x-amz-meta-mtime)" \
    "$(s3 "$ANN" -I "$U/fotos/s3.txt" | tr -d '\r' | sed -n 's/^x-amz-meta-mtime: //Ip')" "1577934245.000000000"
check "and MDTM gives it back (curl -I's Last-Modified)" \
    "$(ftps -I "$E/fotos/s3.txt" | tr -d '\r' | sed -n 's/^Last-Modified: //p')" "Thu, 02 Jan 2020 03:04:05 GMT"
check "MFMT with no time it reads is 501" \
    "$(curl -s -m 60 "${TLSC[@]}" -u "$KA:$SA" -o /dev/null -Q "MFMT yesterday /fotos/s3.txt" --list-only "$E/"; echo $?)" 21

ftps -o /dev/null -Q "-RNFR s3.txt" -Q "-RNTO renamed.txt" --list-only "$E/fotos/"
check "RNFR and RNTO rename the file" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/s3.txt") $(s3 "$ANN" "$U/fotos/renamed.txt")" \
    "404 hello from s3 and more"
ftps -o /dev/null -Q "-MKD neu" -Q "-DELE renamed.txt" --list-only "$E/fotos/"
check "MKD makes a folder, DELE removes a file" \
    "$(ftps --list-only "$E/fotos/" | tr -d '\r' | sort | tr '\n' ' ')" "dir neu "
ftps -o /dev/null -Q "-RMD neu" --list-only "$E/fotos/"
check "RMD removes the empty folder" "$(ftps --list-only "$E/fotos/" | tr -d '\r' | tr '\n' ' ')" "dir "
check "a wrong secret is refused (curl 67)" \
    "$(curl -s -m 60 "${TLSC[@]}" -u "$KA:wrongwrongwrong" --list-only "$E/" -o /dev/null; echo $?)" 67

# In the clear, from this machine: only the share that names its from.
check "the root in the clear lists only the shares whose from names the client" \
    "$(ftpc --list-only "$E/" | tr -d '\r' | tr '\n' ' ')" "scan "
printf 'scanned page' > "$T/page"
ftpc -T "$T/page" "$E/scan/page.txt" -o /dev/null
check "a file put in the clear lands in the share's folder" "$(s3 "$ANN" "$U/fotos/scan/page.txt")" "scanned page"
check "a TLS-only share is not there in the clear (CWD refused: curl 9)" \
    "$(ftpc -T "$T/page" "$E/fotos/page.txt" -o /dev/null; echo $?)" 9

# What only raw commands show: PORT's bounds, the data connection's TLS session, MDTM/SIZE/MLST/MLSD.
python3 - "$PF" "$KA" "$SA" "$T/cert.pem" <<'PYTHON' > "$T/py.out" 2>&1
import ftplib, socket, ssl, sys
port, key, secret, ca = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
def code(f, cmd):
    try:
        return f.sendcmd(cmd)[:3]
    except ftplib.all_errors as e:
        return str(e)[:3]
f = ftplib.FTP()
f.connect("127.0.0.1", port, timeout=30)
f.login(key, secret)
print("port_other", code(f, "PORT 10,0,0,1,195,80"))
print("port_low", code(f, "PORT 127,0,0,1,0,80"))
print("eprt_other", code(f, "EPRT |1|10.0.0.1|50000|"))
lsn = socket.socket(); lsn.bind(("127.0.0.1", 0)); lsn.listen(1)
print("eprt_own", code(f, "EPRT |1|127.0.0.1|%d|" % lsn.getsockname()[1]))
lsn.close()
f.cwd("/scan")
print("size", f.sendcmd("SIZE page.txt"))
print("mdtm", code(f, "MDTM page.txt"))
facts = dict(f.mlsd())
print("mlsd", facts["page.txt"]["type"], facts["page.txt"]["size"])
print("mlst", "size=12;" in f.sendcmd("MLST page.txt").replace("Size", "size"))
print("cwd_up", f.sendcmd("CWD ..")[:3], f.pwd())
f.quit()
# TLS, but a data connection that resumes no session (ftplib makes a new one for each).
ctx = ssl.create_default_context(cafile=ca)
t = ftplib.FTP_TLS(context=ctx)
t.connect("localhost", port, timeout=30)
t.login(key, secret)
t.prot_p()
try:
    t.nlst("/fotos")
    print("unresumed", "taken")
except ftplib.all_errors:
    # The data connection is closed at its handshake; the control connection says why.
    try:
        print("unresumed", t.getresp()[:3])
    except ftplib.all_errors as e:
        print("unresumed", str(e)[:3])
try:
    t.quit()
except ftplib.all_errors:
    pass
PYTHON
py() { sed -n "s/^$1 //p" "$T/py.out"; }
check "PORT to another host is refused" "$(py port_other)" 504
check "PORT to a port below 1024 is refused" "$(py port_low)" 504
check "EPRT to another host is refused" "$(py eprt_other)" 504
check "EPRT to the client's own address is taken" "$(py eprt_own)" 200
check "SIZE says the bytes" "$(py size)" "213 12"
check "MDTM says the time" "$(py mdtm)" 213
check "MLSD gives type and size" "$(py mlsd)" "file 12"
check "MLST gives the size" "$(py mlst)" True
check "CWD .. leaves the share for the root" "$(py cwd_up)" "250 /"
check "a TLS data connection that resumes no session of its control connection is refused" "$(py unresumed)" 425
grep -q Traceback "$T/py.out" && { echo "  FAIL [python]: $(cat "$T/py.out")"; FAIL=$((FAIL+1)); }

drive_done
