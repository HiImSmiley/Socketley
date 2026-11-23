#!/usr/bin/env bash
# Integration test: the drives over FTP and FTPS as Python's ftplib and curl use them -- sign-in over AUTH TLS, in the
# clear from this machine (only the shares named by `from`), refused in the clear from a public address; LIST, MLSD
# and NLST; STOR and RETR byte for byte with S3, REST for both, APPE, RNFR/RNTO, MKD/RMD/DELE, SIZE; PROT P that does
# not resume the control connection's TLS session refused, a share of TLS data asked in the clear refused; PORT to
# another host or a port under 1024 refused, a passive port taken only from the control connection's host; a file
# a SMB client holds without sharing busy (450); the passive span of the share file followed when it changes; implicit
# FTPS; curl, which resumes the session as vsftpd's require_ssl_reuse asks.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a password in the clear taken from the internet, or a share without `from` reached in the clear
#   * a listing that is not the shapes clients parse (ls -l of vsftpd, RFC 3659 facts)
#   * bytes over FTP that are not S3's, a REST that starts elsewhere, an APPE that replaces
#   * a data connection over TLS whose session is not the control connection's (data stolen by another client)
#   * FXP/bounce (PORT to a third host, to a privileged port), a passive port taken by a stranger
#   * a file opened past an SMB client's ShareAccess none
#   * ftp_ports read once at the start
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives over FTP and FTPS ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate drvftpedge
NS=""
cleanup() { [ -n "$NS" ] && sudo -n ip netns del "$NS" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1945)); PFS=$((SL_PORT_BASE + 1946))
LO=$((SL_PORT_BASE + 1950)); LO2=$((SL_PORT_BASE + 1960))
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" -keyout "$T/tls.key" -out "$T/tls.pem" >/dev/null 2>&1
shares() {
    cat > "$T/shares.new" <<SHARES
ftp_ports = $1-$(($1 + 9))

[fotos]
bucket    = fotos
protocols = ftp, smb

[lan]
bucket    = lan
protocols = ftp, smb
from      = 127.0.0.0/8
SHARES
    mv "$T/shares.new" "$T/shares"
}
shares "$LO"
drive_start drvftp --shares "$T/shares" --tls --cert "$T/tls.pem" --key "$T/tls.key" --ftp "$PF" --ftps "$PFS"
for p in "$PF" "$PFS"; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
for b in fotos lan; do s3 "$ANN" -o /dev/null -X PUT "$U/$b"; done
s3 "$ANN" -o /dev/null -X PUT --data-binary 'on the lan' "$U/lan/l.txt"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'held by smb' "$U/fotos/held.txt"
head -c $((3 << 20)) /dev/urandom > "$T/big.bin"

export PF PFS LO KA SA PS T
run() {
    "$PY" - "$@" 2>&1 <<'PY'
import ftplib, io, os, socket, ssl, sys, uuid
PF, PFS, LO = int(os.environ["PF"]), int(os.environ["PFS"]), int(os.environ["LO"])
KA, SA, T = os.environ["KA"], os.environ["SA"], os.environ["T"]
ctx = ssl.create_default_context(cafile=T + "/tls.pem")
def out(k, v): print("%s=%s" % (k, v), flush=True)
def code(f):
    try:
        r = f()
        return (r or "200")[:3] if isinstance(r, str) else "ok"
    except ftplib.all_errors as e:
        return str(e)[:3]
class Reuse(ftplib.FTP_TLS):
    # The data connection resumes the control connection's session, as curl, lftp and FileZilla do.
    def ntransfercmd(self, cmd, rest=None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=self.sock.session)
        return conn, size
def tls(cls=Reuse):
    f = cls(context=ctx, timeout=20)
    f.connect("127.0.0.1", PF)
    f.login(KA, SA)
    f.prot_p()
    return f
def lines(f, cmd):
    got = []
    f.retrlines(cmd, got.append)
    return got
def final(f, path):
    # The reply that ends a transfer whose data connection the server dropped.
    try:
        get(f, path)
        return "ok"
    except ftplib.Error as e:
        return str(e)[:3]
    except OSError:
        try:
            return f.getresp()[:3]
        except ftplib.Error as e:
            return str(e)[:3]
def get(f, path, rest=None):
    b = io.BytesIO()
    f.retrbinary("RETR " + path, b.write, rest=rest)
    return b.getvalue()
big = open(T + "/big.bin", "rb").read()
step = sys.argv[1]
if step == "main":
    # In the clear from this machine: only the share `from` names.
    p = ftplib.FTP(timeout=20); p.connect("127.0.0.1", PF)
    out("plain_login", code(lambda: p.login(KA, SA)))
    out("plain_root", ",".join(sorted(n for n in p.nlst("/"))))
    out("plain_get", get(p, "/lan/l.txt").decode())
    p.storbinary("STOR /lan/p.txt", io.BytesIO(b"stored in the clear"))
    # The passive port: a stranger's connection (127.0.0.2) is closed, the control host's taken.
    p.voidcmd("TYPE I")
    host, port = ftplib.parse227(p.sendcmd("PASV"))
    out("pasv_in_span", "yes" if LO <= port <= LO + 9 else "no %d" % port)
    s = socket.socket(); s.bind(("127.0.0.2", 0)); s.settimeout(5); s.connect((host, port))
    try:
        stranger = s.recv(100)
    except (ConnectionResetError, socket.timeout) as e:
        stranger = type(e).__name__.encode()
    s.close()
    d = socket.create_connection((host, port), timeout=10)
    p.sendcmd("RETR /lan/l.txt")
    got = b""
    while True:
        b = d.recv(65536)
        if not b:
            break
        got += b
    d.close(); p.voidresp()
    out("pasv_stranger", stranger.decode() or "closed")
    out("pasv_own", got.decode())
    # PORT: another host, a privileged port, refused; its own host taken (the server dials).
    out("port_other_host", code(lambda: p.sendcmd("PORT 127,0,0,2,%d,%d" % (LO2 >> 8, LO2 & 255))))
    out("port_privileged", code(lambda: p.sendcmd("PORT 127,0,0,1,0,80")))
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
    ap = ls.getsockname()[1]
    out("port_own", code(lambda: p.sendcmd("PORT 127,0,0,1,%d,%d" % (ap >> 8, ap & 255))))
    p.sendcmd("RETR /lan/l.txt")
    ls.settimeout(10); d, _ = ls.accept(); got = b""
    while True:
        b = d.recv(65536)
        if not b:
            break
        got += b
    d.close(); ls.close(); p.voidresp()
    out("port_get", got.decode())
    p.quit()
    bad = ftplib.FTP_TLS(context=ctx, timeout=20); bad.connect("127.0.0.1", PF)
    out("bad_password", code(lambda: bad.login(KA, "not the secret")))
    bad.close()

    # Over AUTH TLS: every share; listings; transfers.
    f = tls()
    out("tls_root", ",".join(sorted(f.nlst("/"))))
    f.storbinary("STOR /fotos/big.bin", io.BytesIO(big))
    out("tls_get", "same" if get(f, "/fotos/big.bin") == big else "differs")
    out("rest_get", "same" if get(f, "/fotos/big.bin", rest=1 << 20) == big[1 << 20:] else "differs")
    out("size", f.size("/fotos/big.bin"))
    f.storbinary("STOR /fotos/half.bin", io.BytesIO(big[:1 << 20]))
    f.storbinary("STOR /fotos/half.bin", io.BytesIO(big[1 << 20:]), rest=1 << 20)
    out("rest_stor", "same" if get(f, "/fotos/half.bin") == big else "differs")
    f.storbinary("STOR /fotos/a.txt", io.BytesIO(b"head "))
    f.storbinary("APPE /fotos/a.txt", io.BytesIO(b"tail"))
    l = [x for x in lines(f, "LIST /fotos") if x.endswith(" a.txt")]
    out("list_line", l[0] if l else "none")
    m = [x for x in lines(f, "MLSD /fotos") if x.endswith(" a.txt")]
    out("mlsd_line", m[0] if m else "none")
    f.mkd("/fotos/dir")
    f.rename("/fotos/a.txt", "/fotos/dir/b.txt")
    out("nlst_dir", ",".join(f.nlst("/fotos/dir")))
    # A share without `from` sends its files only over TLS.
    f.prot_c()
    out("clear_data", code(lambda: get(f, "/fotos/dir/b.txt")))
    f.quit()
    # PROT P whose data connection makes a new session (Python's own FTP_TLS) is refused.
    n = tls(ftplib.FTP_TLS)
    out("no_resume", final(n, "/fotos/dir/b.txt"))
    n.close()
elif step == "held":
    # A file an SMB client holds without sharing is busy.
    from smbprotocol.connection import Connection
    from smbprotocol.session import Session
    from smbprotocol.tree import TreeConnect
    from smbprotocol.open import Open, CreateDisposition, ImpersonationLevel, FileAttributes, CreateOptions, ShareAccess
    c = Connection(uuid.uuid4(), "127.0.0.1", int(os.environ["PS"])); c.connect()
    s = Session(c, KA, SA); s.connect()
    t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
    o = Open(t, "held.txt")
    o.create(ImpersonationLevel.Impersonation, 0x12019F, FileAttributes.FILE_ATTRIBUTE_NORMAL, 0,
             CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
    f = tls()
    out("held_get", code(lambda: get(f, "/fotos/held.txt")))
    o.close()
    out("released_get", get(f, "/fotos/held.txt").decode())
    f.quit()
elif step == "pasv":
    f = tls()
    f.voidcmd("TYPE I")
    _, port = ftplib.parse227(f.sendcmd("PASV"))
    out("pasv_port", port)
    f.close()
elif step == "public":
    p = ftplib.FTP(timeout=20); p.connect(sys.argv[2], PF)
    out("public_plain", code(lambda: p.login(KA, SA)))
PY
}
out=$(run main)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "a password in the clear from this machine signs in" "$(v plain_login)" 230
check "and lists only the share from names" "$(v plain_root)" lan
check "RETR in the clear" "$(v plain_get)" "on the lan"
check "STOR in the clear: S3 reads it" "$(s3 "$ANN" "$U/lan/p.txt")" "stored in the clear"
check "the passive port is in ftp_ports" "$(v pasv_in_span)" yes
check "a passive port's connection from another host is closed" "$(v pasv_stranger)" closed
check "and the control connection's host gets the file" "$(v pasv_own)" "on the lan"
check "PORT to another host is 504" "$(v port_other_host)" 504
check "PORT to a port under 1024 is 504" "$(v port_privileged)" 504
check "PORT to its own host is taken" "$(v port_own)" 200
check "and the server dials it with the file" "$(v port_get)" "on the lan"
check "a wrong password is 530" "$(v bad_password)" 530
check "AUTH TLS: every share" "$(v tls_root)" "fotos,lan"
check "STOR over TLS: S3 reads it byte for byte" "$(s3 "$ANN" "$U/fotos/big.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/big.bin")"
check "RETR over TLS byte for byte" "$(v tls_get)" same
check "REST RETR starts at the offset" "$(v rest_get)" same
check "SIZE" "$(v size)" $((3 << 20))
check "REST STOR writes from the offset" "$(v rest_stor)" same
check "APPE appends" "$(s3 "$ANN" "$U/fotos/dir/b.txt")" "head tail"
check "LIST is ls -l's line (vsftpd's)" "$(v list_line | grep -cE '^-rw-rw-rw- +1 ftp +ftp +9 [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2} a\.txt$')" 1
check "MLSD gives RFC 3659's facts" "$(v mlsd_line | grep -cE '^type=file;size=9;modify=[0-9]{14}(\.[0-9]+)?;perm=rwadf; a\.txt$')" 1
check "MKD and RNFR/RNTO: the file under its new name" "$(v nlst_dir | tr ',' '\n' | grep -c 'b.txt$')" 1
check "and S3 has the old name no more" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/a.txt")" 404
check "PROT C for a share without from: 521" "$(v clear_data)" 521
check "PROT P whose data connection resumes no session of the control connection: 425" "$(v no_resume)" 425

out=$(run held)
check "a file an SMB client opened with ShareAccess none: RETR is 450" "$(v held_get)" 450
check "and read once it is closed" "$(v released_get)" "held by smb"

# curl: explicit TLS with --ssl-reqd (it resumes the session), implicit FTPS on its own port.
echo 'curl put' > "$T/c.txt"
curl -s -m 60 --ssl-reqd --cacert "$T/tls.pem" -T "$T/c.txt" "ftp://$KA:$SA@127.0.0.1:$PF/fotos/c.txt" >"$T/curl.out" 2>&1
check "curl --ssl-reqd STOR" "$(s3 "$ANN" "$U/fotos/c.txt")" "curl put"
check "curl, implicit FTPS: RETR" "$(curl -s -m 60 --cacert "$T/tls.pem" "ftps://$KA:$SA@127.0.0.1:$PFS/fotos/c.txt")" "curl put"
check "curl, implicit FTPS: a listing" "$(curl -s -m 60 --cacert "$T/tls.pem" -l "ftps://$KA:$SA@127.0.0.1:$PFS/fotos/" | tr -d '\r' | grep -cx 'c.txt')" 1
curl -s -m 60 --ssl-reqd --cacert "$T/tls.pem" -Q 'DELE /fotos/dir/b.txt' -Q 'RMD /fotos/dir' "ftp://$KA:$SA@127.0.0.1:$PF/" -o /dev/null
check "DELE: gone over S3" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/dir/b.txt")" 404

# The share file's passive span, changed while it runs.
shares "$LO2"
got=""
for _ in $(seq 1 40); do
    got=$(run pasv | sed -n 's/^pasv_port=//p')
    [ -n "$got" ] && [ "$got" -ge "$LO2" ] && [ "$got" -le $((LO2 + 9)) ] && break
    sleep 1
done
check "ftp_ports changed in the share file: the next passive port is in the new span" "$([ -n "$got" ] && [ "$got" -ge "$LO2" ] && [ "$got" -le $((LO2 + 9)) ] && echo yes || echo "no ($got)")" yes

# From a public address (TEST-NET-3 on a veth into a namespace): no password in the clear.
if sudo -n true 2>/dev/null; then
    NS="ftp-pub-$$"; HIF="vfp$$"
    if sudo -n ip netns add "$NS" && sudo -n ip link add "$HIF" type veth peer name eth0 netns "$NS" &&
       sudo -n ip addr add 203.0.113.1/24 dev "$HIF" && sudo -n ip link set "$HIF" up &&
       sudo -n ip netns exec "$NS" ip addr add 203.0.113.2/24 dev eth0 &&
       sudo -n ip netns exec "$NS" ip link set eth0 up; then
        out=$(sudo -n ip netns exec "$NS" env PF="$PF" PFS="$PFS" LO="$LO" KA="$KA" SA="$SA" PS="$PS" T="$T" \
              bash -c "$(declare -f run); PY='$PY' run public 203.0.113.1")
        check "a password in the clear from a public address is 530" "$(v public_plain)" 530
    else
        echo "  (no veth pair could be made: the public-address check is skipped)"
    fi
else
    echo "  (sudo -n asks for a password: the public-address check is skipped)"
fi
drive_done
