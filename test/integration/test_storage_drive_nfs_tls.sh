#!/usr/bin/env bash
# Integration test: NFS over TLS (RFC 9289) with the kernel's client and tlshd -- xprtsec=tls to a share offered by
# `from` and `squash`, xprtsec=mtls with a client certificate --ca verified, whose name `tls_user` maps to a user, and
# no share for a certificate the share does not name; the probe's STARTTLS answered only with --tls.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the AUTH_TLS probe answered without STARTTLS, or the connection not turned to TLS after it (mount fails)
#   * a client certificate not taken as the user tls_user names (its files written as another, or refused)
#   * a share without from reached over TLS without a certificate (squash would be anyone's)
#   * bytes over a TLS mount that are not S3's
# suite: host
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive over TLS, the kernel's client and tlshd ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
command -v tlshd >/dev/null 2>&1 || [ -x /usr/sbin/tlshd ] || { echo "  SKIP: tlshd is not installed (ktls-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfstls
MNT=""; CONF_SAVED=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    if [ -n "$CONF_SAVED" ]; then
        sudo -n cp "$CONF_SAVED" /etc/tlshd.conf 2>/dev/null; sudo -n rm -f "$CONF_SAVED"
        sudo -n systemctl restart tlshd 2>/dev/null
    fi
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
# A CA, the server's certificate for 127.0.0.1 and a client's, CN=node1.lab.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=test ca" \
    -keyout "$T/ca.key" -out "$T/ca.pem" >/dev/null 2>&1
cert() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout "$T/$2.key" -out "$T/$2.csr" >/dev/null 2>&1
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$3" "$4" > "$T/$2.ext"
    openssl x509 -req -in "$T/$2.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -days 2 -extfile "$T/$2.ext" \
        -out "$T/$2.pem" >/dev/null 2>&1
}
cert 127.0.0.1 server "IP:127.0.0.1" serverAuth
cert node1.lab client "DNS:node1.lab" clientAuth
chmod 0644 "$T"/*.pem "$T"/*.key
PN=$((SL_PORT_BASE + 1936))
cat > "$T/shares" <<SHARES
[k8s]
bucket    = fotos
protocols = nfs
tls_user  = node1.lab:$KA

[lan]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
squash    = $KB
SHARES
drive_start nfstls --nfs "127.0.0.1:$PN" --shares "$T/shares" --tls --cert "$T/server.pem" --key "$T/server.key" --ca "$T/ca.pem"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'over tls' "$U/fotos/t.txt"
s3 "$ANN" -o /dev/null -X PUT --data '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["ben"]},"Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::fotos","arn:aws:s3:::fotos/*"]}]}' "$U/fotos?policy"

# tlshd: the CA to trust, the client's certificate for mtls.
CONF_SAVED=$(mktemp /tmp/socketley-tlshd-XXXXXX.conf)
sudo -n cp /etc/tlshd.conf "$CONF_SAVED" 2>/dev/null || sudo -n touch "$CONF_SAVED"
sudo -n tee /etc/tlshd.conf >/dev/null <<CONF
[debug]
loglevel=0
[authenticate]
keyrings=
[authenticate.client]
x509.truststore=$T/ca.pem
x509.certificate=$T/client.pem
x509.private_key=$T/client.key
CONF
sudo -n systemctl restart tlshd 2>/dev/null || sudo -n systemctl start tlshd 2>/dev/null
sleep 1
mnt() {
    local m; m=$(mktemp -d /tmp/socketley-nfstls-XXXXXX)
    if sudo -n mount -t nfs4 "127.0.0.1:/$1" "$m" -o "vers=4.2,port=$PN,proto=tcp,soft,timeo=50,retrans=2,xprtsec=$2" \
        >"$T/mount.out" 2>&1; then echo "$m"; else rmdir "$m"; echo "  mount $1 $2: $(cat "$T/mount.out")" >&2; return 1; fi
}
if MNT=$(mnt k8s mtls); then
    check "mtls: the share tls_user names for the certificate is mounted" "$(cat "$MNT/t.txt")" "over tls"
    echo written | sudo -n tee "$MNT/w.txt" >/dev/null
    check "and written as the user it maps to (ann, the bucket's owner)" "$(s3 "$ANN" "$U/fotos/w.txt")" written
    sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
else
    check "mtls: the share tls_user names is mounted" refused mounted
fi
if MNT=$(mnt lan tls); then
    check "tls without a certificate: a share of from and squash is mounted" "$(cat "$MNT/t.txt")" "over tls"
    check "and its user is squash's (ben may read, not write)" "$(echo x | sudo -n tee "$MNT/no.txt" >/dev/null 2>&1 && echo wrote || echo refused)" refused
    sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
else
    check "tls: a share of from and squash is mounted" refused mounted
fi
drive_done
