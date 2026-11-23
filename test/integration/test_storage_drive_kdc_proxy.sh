#!/usr/bin/env bash
# Integration test: the idp's KDC proxy (MS-KKDCP) and a storage's keytab of a foreign realm -- MIT's kinit and kvno
# reach the KDC only over https://.../KdcProxy (TLS ended in front of it) of an idp with two shards (a reading shard asks shard 0's KDC); a
# message for another realm and one that is no KDC-PROXY-MESSAGE are 400, an idp without --kerberos 404. Then a second
# idp stands for an Active Directory: its keytab named by `keytab =` in the storage's share file, a ticket of that
# realm signs smbclient in as the storage's user of the principal's name, with no idp of the storage's own.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a KDC proxy that does not carry AS and TGS exchanges both ways, or only on the shard that has the KDC
#   * a proxy that serves any realm it is asked for (an open relay to the KDC), or takes a message without its length
#   * a ticket of the keytab's realm not taken, or taken as another user than its principal's name
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: idp KDC proxy (MS-KKDCP) and a storage's keytab of another realm ==="
command -v kinit >/dev/null 2>&1 && command -v kvno >/dev/null 2>&1 || { echo "  SKIP: MIT Kerberos' clients are not installed (krb5-user)"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
command -v socat >/dev/null 2>&1 || { echo "  SKIP: socat is not installed (it ends TLS in front of the idp)"; exit 0; }
daemon_isolate kdcproxy
SOCAT=""
trap '[ -n "$SOCAT" ] && kill "$SOCAT" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1961)); PK=$((SL_PORT_BASE + 1962)); PJ=$((SL_PORT_BASE + 1963))
PA=$((SL_PORT_BASE + 1964)); PAK=$((SL_PORT_BASE + 1965)); P1=$((SL_PORT_BASE + 1966)); PS=$((SL_PORT_BASE + 1967))
U="http://127.0.0.1:$P1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" -keyout "$T/tls.key" -out "$T/tls.pem" >/dev/null 2>&1
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" --domain example.com \
    --kerberos "$PK" --shards 2 -s >"$T/idp.out" 2>&1 || { echo "  FAIL [create idp]: $(cat "$T/idp.out")"; exit 1; }
# MIT's client speaks to a KDC proxy over HTTPS only, and the idp listens in the clear: socat ends TLS in front of it
# (socketley's entrance would too, but routes by a name MIT would have to resolve).
PX=$((SL_PORT_BASE + 1960))
socat "OPENSSL-LISTEN:$PX,bind=127.0.0.1,reuseaddr,fork,cert=$T/tls.pem,key=$T/tls.key,verify=0" "TCP:127.0.0.1:$PI" \
    >"$T/socat.out" 2>&1 &
SOCAT=$!
"$BIN" create idp nokdc -p "$PJ" --clients "$T/clients" --issuer "http://127.0.0.1:$PJ" --domain other.test -s >/dev/null 2>&1
for p in "$PI" "$PJ" "$PX"; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)

# The KDC's own port is not in the configuration: only the proxy is.
cat > "$T/krb5.conf" <<CONF
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
[realms]
    EXAMPLE.COM = {
        kdc = https://127.0.0.1:$PX/KdcProxy
        http_anchors = FILE:$T/tls.pem
    }
CONF
export KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc"
# MIT speaks HTTPS to a KDC proxy through its k5tls plugin (Debian/Ubuntu: krb5-k5tls).
if ls /usr/lib/*/krb5/plugins/tls/k5tls.so >/dev/null 2>&1 || ls /usr/lib*/krb5/plugins/tls/k5tls.so >/dev/null 2>&1; then
    got=0
    for i in 1 2 3 4; do
        kdestroy -q 2>/dev/null
        echo "$PW" | kinit alice@EXAMPLE.COM >"$T/kinit.out" 2>&1 && klist 2>/dev/null | grep -q 'krbtgt/EXAMPLE.COM@EXAMPLE.COM' && got=$((got + 1))
    done
    check "kinit through the KDC proxy gets a TGT (four times, over both shards)" "$got" 4
    [ "$got" = 4 ] || { sed 's/^/    | /' "$T/kinit.out" | head -3
        echo "$PW" | KRB5_TRACE=/dev/stdout kinit alice@EXAMPLE.COM 2>&1 | grep -iE 'https|proxy|tls|error|cert|connect' | head -8 | sed 's/^/    | trace: /'
        sed 's/^/    | socat: /' "$T/socat.out" | head -3; }
    check "and kvno a service ticket through it" "$(kvno cifs/example.com@EXAMPLE.COM 2>&1 | grep -c 'kvno = ')" 1
    kdestroy -q 2>/dev/null
    check "a wrong password through the proxy gets none" "$(echo 'wrong-password-wrong' | kinit alice@EXAMPLE.COM >/dev/null 2>&1 && echo got || echo refused)" refused
else
    echo "  (MIT's k5tls plugin is not installed, krb5-k5tls: kinit through the proxy is skipped)"
fi

msg() { python3 -c '
import struct, sys
def der(t, b):
    n = len(b)
    return bytes([t]) + (bytes([n]) if n < 128 else b"\x82" + struct.pack(">H", n)) + b
kerb = b"\x6a\x03\x30\x01\x00"
framed = struct.pack(">I", len(kerb)) + kerb if sys.argv[1] != "short" else struct.pack(">I", 99) + kerb
body = der(0xA0, der(0x04, framed))
if sys.argv[1] == "realm":
    body += der(0xA1, der(0x1B, b"OTHER.REALM"))
sys.stdout.buffer.write(der(0x30, body))' "$1" > "$T/msg.der"; }
post() { curl -s -o /dev/null -w '%{http_code}' --cacert "$T/tls.pem" -H 'Content-Type: application/kerberos' --data-binary @"$T/msg.der" "$1"; }
msg realm
check "a message for another realm is 400" "$(post "https://127.0.0.1:$PX/KdcProxy")" 400
msg short
check "a message whose length is not its own is 400" "$(post "https://127.0.0.1:$PX/KdcProxy")" 400
msg ok
check "an idp without --kerberos has no proxy: 404" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/kerberos' --data-binary @"$T/msg.der" "http://127.0.0.1:$PJ/KdcProxy")" 404

# A foreign realm: a second idp is its KDC, its keytab the storage's `keytab =`; the storage has no idp of its own.
"$BIN" create idp ad -p "$PA" --clients "$T/clients" --issuer "http://127.0.0.1:$PA" --domain ad.test \
    --kerberos "$PAK" -s >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PAK") 2>/dev/null && break; sleep 0.1; done
"$BIN" idp-user ad add bob --password bobpassword12 >/dev/null 2>&1
PB=$("$BIN" idp-user ad drive-password bob add laptop 2>&1)
for _ in $(seq 1 70); do KT=$(find "$SOCKETLEY_TMPD" -name ad.keytab 2>/dev/null | head -1); [ -n "$KT" ] && break; sleep 1; done
cp "$KT" "$T/ad.keytab"; chmod 600 "$T/ad.keytab"
KB2=AKIADRIVEBOB00000000; SB2=drivebobsecretdrivebobsecretdrivebob0000
printf '[bob]\n%s:%s\n' "$KB2" "$SB2" > "$T/creds"
printf 'keytab = %s\n\n[fotos]\nbucket = fotos\n' "$T/ad.keytab" > "$T/shares"
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --shares "$T/shares" --smb "127.0.0.1:$PS" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create storage]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
s3 "$KB2:$SB2" -o /dev/null -X PUT "$U/fotos"
s3 "$KB2:$SB2" -o /dev/null -X PUT --data-binary 'by the ad keytab' "$U/fotos/b.txt"
cat > "$T/krb5-ad.conf" <<CONF
[libdefaults]
    default_realm = AD.TEST
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    udp_preference_limit = 1
[realms]
    AD.TEST = {
        kdc = 127.0.0.1:$PAK
    }
[domain_realm]
    ad.test = AD.TEST
CONF
export KRB5_CONFIG="$T/krb5-ad.conf" KRB5CCNAME="FILE:$T/cc-ad"
echo "$PB" | kinit bob@AD.TEST >/dev/null 2>&1
check "bob of the foreign realm has a TGT" "$(klist 2>/dev/null | grep -c 'krbtgt/AD.TEST@AD.TEST')" 1
rm -f "$T/b.got"
smbclient //ad.test/fotos -I 127.0.0.1 -p "$PS" --use-kerberos=required -m SMB3_11 -c "get b.txt $T/b.got" >"$T/smb.out" 2>&1
check "a ticket of the keytab's realm signs in as the storage's user bob" "$(cat "$T/b.got" 2>/dev/null)" "by the ad keytab"
[ -s "$T/b.got" ] || sed 's/^/    | /' "$T/smb.out" | head -4
echo written > "$T/w"
smbclient //ad.test/fotos -I 127.0.0.1 -p "$PS" --use-kerberos=required -m SMB3_11 -c "put $T/w w.txt" >/dev/null 2>&1
check "and writes as bob" "$(s3 "$KB2:$SB2" "$U/fotos/w.txt")" written
drive_done
