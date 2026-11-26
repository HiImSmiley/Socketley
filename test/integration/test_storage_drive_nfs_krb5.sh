#!/usr/bin/env bash
# Integration test: NFS over Kerberos (RPCSEC_GSS) with MIT's and Linux's own clients -- an idp runtime's KDC
# (--kerberos) gives alice a TGT for her drive password, the kernel mounts the storage's share with sec=krb5p through
# a rpc.gssd of the test's own (its krb5.conf, its credential cache, the system's gssd left off), and what is written
# there S3 reads, and the other way; then pynfs, where a checkout and Python's gssapi are there, runs a subset of
# NFSv4.1 under krb5, krb5i and krb5p.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a context the kernel's gssd cannot set up (INIT with the AP-REQ, the reply's verifier, the window)
#   * krb5p's sealed arguments or results the kernel cannot open or the server cannot (wrap, RRC, sequence numbers)
#   * a mount by Kerberos that is not alice's: S3 not seeing her writes, or her bucket's files not seen
#   * pynfs's RPCSEC_GSS client refused under one of the three services
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive over Kerberos (sec=krb5p, pynfs RPCSEC_GSS) ==="
command -v kinit >/dev/null 2>&1 || { echo "  SKIP: MIT kinit is not installed (krb5-user)"; exit 0; }
GSSD=$(command -v rpc.gssd || echo /usr/sbin/rpc.gssd)
[ -x "$GSSD" ] || { echo "  SKIP: rpc.gssd is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
PIPEFS=""
for d in /run/rpc_pipefs /var/lib/nfs/rpc_pipefs; do [ -d "$d/gssd" ] && { PIPEFS=$d; break; }; done
[ -n "$PIPEFS" ] || { echo "  SKIP: no rpc_pipefs mounted (/run/rpc_pipefs)"; exit 0; }
# One gssd answers the kernel's upcalls: the system's, where it runs, would use /etc/krb5.conf and not this realm.
[ "$(systemctl is-active rpc-gssd 2>/dev/null)" = active ] && { echo "  SKIP: the system's rpc-gssd runs"; exit 0; }
# pynfs and its Python, named before daemon_isolate gives the test a home of its own.
PYNFS="${PYNFS:-$HOME/socketley-perf/share/pynfs}"
PY="${PYNFS_PYTHON:-$HOME/socketley-perf/share/pynfs-venv/bin/python}"
daemon_isolate nfskrb
MNT=""
GSSD_PID=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    [ -n "$GSSD_PID" ] && sudo -n kill "$GSSD_PID" 2>/dev/null
    sudo -n rm -rf "$SOCKETLEY_TMPD/cc" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1981)); P1=$((SL_PORT_BASE + 1982)); PN=$((SL_PORT_BASE + 1983)); PK=$((SL_PORT_BASE + 1984))
U="http://127.0.0.1:$P1"
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
# A ticket's user is the user tls_user names, as a certificate's name is.
cat > "$T/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
tls_user  = alice:$AK
SHARES
# The kernel and pynfs ask for nfs@<the name mounted>, localhost here: the realm's domains name it.
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" --domain example.com,localhost \
    --kerberos "$PK" -s >"$T/idp.out" 2>&1 || { echo "  FAIL [create idp]: $(cat "$T/idp.out")"; exit 1; }
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --nfs "127.0.0.1:$PN" \
    --shares "$T/shares" -s >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" != 000 ] && break; sleep 0.1; done
for p in "$PN" "$PK"; do
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
s3 "$AK:$AS" -o /dev/null -X PUT "$U/fotos"
s3 "$AK:$AS" -o /dev/null -X PUT --data-binary 'put over s3' "$U/fotos/from-s3.txt"
cat > "$T/krb5.conf" <<CONF
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    dns_canonicalize_hostname = false
    # MIT 1.18 and later would ask for nfs/localhost.<the resolver's search domain>.
    qualify_shortname = ""
    udp_preference_limit = 1
    kdc_timesync = 0
[realms]
    EXAMPLE.COM = {
        kdc = 127.0.0.1:$PK
    }
[domain_realm]
    example.com = EXAMPLE.COM
    localhost = EXAMPLE.COM
CONF
KT=$(find "$T" -name auth.keytab 2>/dev/null | head -1)
check "the idp's keytab holds nfs/localhost" "$(KRB5_CONFIG="$T/krb5.conf" klist -k "$KT" 2>/dev/null | grep -c 'nfs/localhost@EXAMPLE.COM' | awk '{print ($1 >= 1) ? "yes" : "no"}')" yes

# The kernel's credentials: root's cache (gssd -n takes it in place of a machine's keytab), in a folder of the test's.
mkdir -p "$T/cc"
echo "$PW" | sudo -n env KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc/krb5cc_0" kinit alice@EXAMPLE.COM \
    >"$T/kinit.out" 2>&1
check "kinit (as root) with alice's drive password gets a TGT" \
    "$(sudo -n env KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc/krb5cc_0" klist 2>/dev/null | grep -c 'krbtgt/EXAMPLE.COM@EXAMPLE.COM')" 1
sudo -n bash -c 'echo $$ > "$1/gssd.pid"; exec env KRB5_CONFIG="$1/krb5.conf" "$2" -f -n -d "$1/cc" -p "$3" -vvv' \
    _ "$T" "$GSSD" "$PIPEFS" >"$T/gssd.log" 2>&1 &
for _ in $(seq 1 50); do [ -s "$T/gssd.pid" ] && break; sleep 0.1; done
GSSD_PID=$(cat "$T/gssd.pid" 2>/dev/null)
sleep 0.5

MNT=$(mktemp -d /tmp/socketley-nfskrb-XXXXXX)
sudo -n mount -t nfs4 "localhost:/fotos" "$MNT" -o "vers=4.2,port=$PN,proto=tcp,sec=krb5p,hard,timeo=50,retrans=2" \
    >"$T/mount.out" 2>&1
check "the kernel mounts the share with sec=krb5p" "$(grep " $MNT " /proc/mounts | grep -c 'sec=krb5p')" 1
if ! grep -q " $MNT " /proc/mounts; then
    echo "    | mount said: $(cat "$T/mount.out")"
    echo "    | gssd said: $(tail -15 "$T/gssd.log")"
    rmdir "$MNT"; MNT=""
else
    check "and reads alice's file S3 put there" "$(sudo -n cat "$MNT/from-s3.txt" 2>&1)" "put over s3"
    head -c 300000 /dev/urandom > "$T/big.bin"
    sudo -n cp "$T/big.bin" "$MNT/big.bin" && sudo -n sync
    s3 "$AK:$AS" -o "$T/big.s3" "$U/fotos/big.bin"
    check "a file written through the mount is the object S3 reads, every byte" "$(sha "$T/big.s3")" "$(sha "$T/big.bin")"
    check "listed as it is" "$(sudo -n ls "$MNT" | sort | tr '\n' ' ')" "big.bin from-s3.txt "
    # Read back past the client's cache, a MiB a READ: a READ the server would send from the file (sendfile) is sealed
    # too, or the kernel refuses its reply.
    s3 "$AK:$AS" -o /dev/null -X PUT --data-binary @"$T/big.bin" "$U/fotos/big2.bin"
    sudo -n dd if="$MNT/big2.bin" of="$T/big2.got" bs=1M iflag=direct status=none 2>"$T/dd.err"
    check "a file S3 put, read through the mount a MiB at a time, every byte" "$(sha "$T/big2.got" 2>/dev/null)" "$(sha "$T/big.bin")"
    check "the context was the kernel's, set up by this gssd" "$(grep -c 'krb5_use_machine_creds\|creating context\|doing downcall' "$T/gssd.log" | awk '{print ($1 >= 1) ? "yes" : "no"}')" yes
    sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
fi

# pynfs's own RPCSEC_GSS client, under each service, as alice.
if [ -f "$PYNFS/nfs4.1/testserver.py" ] && "$PY" -c 'import ply, gssapi' 2>/dev/null; then
    export KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/ucc"
    echo "$PW" | kinit alice@EXAMPLE.COM >/dev/null 2>&1
    CODES="EID1 CSESS1 SEQ1 OPEN1 OPEN2 OPEN6 SEC1 SECNN1 PUTFH1r LKPP1r RNM1r CSID1"
    for sec in krb5 krb5i krb5p; do
        out="$T/pynfs-$sec.json"
        ( cd "$PYNFS/nfs4.1" && PATH="$(dirname "$PY"):$PATH" timeout 600 "$PY" testserver.py "localhost:$PN/fotos" \
            --minorversion=1 --security="$sec" --maketree --json="$out" $CODES >"$T/pynfs-$sec.log" 2>&1 )
        res=$("$PY" - "$out" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("no json: %s" % e); sys.exit(0)
bad = [tc.get("code", tc.get("name")) for tc in d.get("testcase", []) if "failure" in tc]
ran = [tc for tc in d.get("testcase", []) if "skipped" not in tc]
print("%s, failed: %s" % ("ran" if len(ran) >= 12 else "%d ran" % len(ran), " ".join(map(str, bad)) or "none"))
PY
)
        check "pynfs under $sec: the subset passes" "$res" "ran, failed: none"
        grep -q "failed: none" <<<"$res" || echo "    | $(grep -m3 -i 'gssapi call\|unsecure\|GSSError' "$T/pynfs-$sec.log"; tail -3 "$T/pynfs-$sec.log")"
    done
    kdestroy -q 2>/dev/null
else
    echo "  (pynfs or Python's gssapi is not there: its RPCSEC_GSS run is skipped)"
fi

drive_done
