#!/usr/bin/env bash
# Integration test: Kerberos with MIT's own clients -- an idp runtime's KDC (--kerberos) gives alice a TGT for her
# drive password (kinit) and a ticket for the storage's SMB (smbclient --use-kerberos=required), whose keytab the idp
# wrote and klist -k reads; a wrong password, a disabled account and a clock five minutes off are refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a KDC MIT's kinit cannot get a TGT from with a drive password (string-to-key, pre-authentication, AS-REP)
#   * a ticket for cifs/<domain> smbclient cannot get (TGS) or the storage does not take (AP-REQ, keytab)
#   * a session signed in by Kerberos that is not alice's: S3 writes she makes not readable over it
#   * a keytab klist -k cannot read, or without the cifs principal, or readable by others
#   * a wrong password that gets a TGT, a disabled account that gets one or a new service ticket
#   * the idp's kerberos verb not naming the realm, the port and the principals
#   * a zone of the realm's domain without _kerberos._udp/_tcp SRV and the _kerberos TXT naming the realm
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, Kerberos from an idp runtime ==="
command -v kinit >/dev/null 2>&1 && command -v klist >/dev/null 2>&1 || { echo "  SKIP: MIT kinit/klist are not installed (krb5-user)"; exit 0; }
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate smbkrb
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1971)); P1=$((SL_PORT_BASE + 1972)); PS=$((SL_PORT_BASE + 1973)); PK=$((SL_PORT_BASE + 1974))
U="http://127.0.0.1:$P1"
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
# A dns runtime of the realm's zone, which the KDC's SRV and TXT records go to (RFC 4120 7.2.3).
PD=$((SL_PORT_BASE + 1975))
"$BIN" create dns ns -p "$PD" --zone example.com --publish 192.0.2.10 --proxy none -s >/dev/null 2>&1
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" --domain example.com \
    --kerberos "$PK" -s >"$T/idp.out" 2>&1 || { echo "  FAIL [create idp]: $(cat "$T/idp.out")"; exit 1; }
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --smb "127.0.0.1:$PS" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for p in "$PI/jwks" "$P1/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
for p in "$PS" "$PK"; do
    for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
s3 "$AK:$AS" -o /dev/null -X PUT "$U/fotos"
s3 "$AK:$AS" -o /dev/null -X PUT --data-binary 'by kerberos' "$U/fotos/k.txt"

cat > "$T/krb5.conf" <<CONF
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    udp_preference_limit = 1
    # MIT's client would otherwise take the KDC's time from its first error and send a timestamp that fits.
    kdc_timesync = 0
[realms]
    EXAMPLE.COM = {
        kdc = 127.0.0.1:$PK
    }
[domain_realm]
    example.com = EXAMPLE.COM
    .example.com = EXAMPLE.COM
CONF
export KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc"

v=$("$BIN" auth kerberos 2>&1)
check "the verb names the realm" "$(grep -q 'EXAMPLE.COM' <<<"$v" && echo yes)" yes
check "and the cifs principal" "$(grep -q 'cifs/example.com' <<<"$v" && echo yes)" yes
KT=$(find "$SOCKETLEY_TMPD" -name auth.keytab 2>/dev/null | head -1)
if command -v dig >/dev/null 2>&1; then
    q() { dig +short +time=2 +tries=1 -p "$PD" @127.0.0.1 "$@" 2>/dev/null; }
    for _ in $(seq 1 50); do [ -n "$(q _kerberos._udp.example.com SRV)" ] && break; sleep 0.2; done
    check "the zone names the KDC over UDP" "$(q _kerberos._udp.example.com SRV)" "0 0 $PK example.com."
    check "and over TCP" "$(q _kerberos._tcp.example.com SRV)" "0 0 $PK example.com."
    check "and the realm" "$(q _kerberos.example.com TXT)" '"EXAMPLE.COM"'
fi
check "the keytab the idp wrote is read by klist -k, with cifs/example.com" "$([ "$(klist -k "$KT" 2>/dev/null | grep -c 'cifs/example.com@EXAMPLE.COM')" -ge 1 ] && echo yes)" yes
check "and is the owner's alone" "$(stat -c %a "$KT")" 600
check "a KDC that is no other's: no krbtgt key in the storage's keytab" "$(klist -k "$KT" 2>/dev/null | grep -c krbtgt)" 0

check "kinit with a wrong password gets no TGT" "$(echo 'abcd-efgh-ijkl-mnop-qrst-uvwx' | kinit alice@EXAMPLE.COM >/dev/null 2>&1 && echo got || echo refused)" refused
echo "$PW" | kinit alice@EXAMPLE.COM >"$T/kinit.out" 2>&1
check "kinit with alice's drive password gets a TGT" "$(klist 2>/dev/null | grep -c 'krbtgt/EXAMPLE.COM@EXAMPLE.COM')" 1
out=$(smbclient //example.com/fotos -I 127.0.0.1 -p "$PS" --use-kerberos=required -m SMB3_11 -c 'get k.txt '"$T/k.got" 2>&1)
check "smbclient signs in by Kerberos and reads alice's file" "$(cat "$T/k.got" 2>/dev/null)" "by kerberos"
check "with a cifs ticket in the cache" "$(klist 2>/dev/null | grep -c 'cifs/example.com@EXAMPLE.COM')" 1
check "and kvno gets the same service ticket" "$(kvno cifs/example.com@EXAMPLE.COM 2>&1 | grep -c 'kvno = ')" 1
echo written > "$T/w"
smbclient //example.com/fotos -I 127.0.0.1 -p "$PS" --use-kerberos=required -m SMB3_11 -c "put $T/w w.txt" >/dev/null 2>&1
check "and writes as alice (S3 sees it)" "$(s3 "$AK:$AS" "$U/fotos/w.txt")" written

# Disabled: the TGT she has buys no new service ticket, and no new TGT is given.
"$BIN" idp-user auth disable alice >/dev/null 2>&1
kdestroy -q 2>/dev/null
check "a disabled account gets no TGT" "$(echo "$PW" | kinit alice@EXAMPLE.COM >/dev/null 2>&1 && echo got || echo refused)" refused
"$BIN" idp-user auth enable alice >/dev/null 2>&1
echo "$PW" | kinit alice@EXAMPLE.COM >/dev/null 2>&1
"$BIN" idp-user auth disable alice >/dev/null 2>&1
check "nor a service ticket for the TGT it has" "$(kvno host/example.com@EXAMPLE.COM >/dev/null 2>&1 && echo got || echo refused)" refused
"$BIN" idp-user auth enable alice >/dev/null 2>&1

# A clock five minutes and more off: the KDC refuses its pre-authentication.
if command -v faketime >/dev/null 2>&1; then
    "$BIN" idp-user auth enable alice >/dev/null 2>&1
    # Disabling revoked the drive passwords issued before it: a new one, which the KDC knows within a few seconds.
    PW=$("$BIN" idp-user auth drive-password alice add laptop2 2>&1)
    for _ in $(seq 1 30); do echo "$PW" | kinit alice@EXAMPLE.COM >/dev/null 2>&1 && break; sleep 0.5; done
    kdestroy -q 2>/dev/null
    sk=$(echo "$PW" | faketime -f '+360s' kinit alice@EXAMPLE.COM 2>&1)
    check "kinit from a clock six minutes ahead is refused" "$(grep -ciE 'skew|clock' <<<"$sk")" 1
    grep -qiE 'skew|clock' <<<"$sk" || echo "    | kinit said: ${sk:-nothing}; faketime's date: $(faketime -f '+360s' date -u +%T), now $(date -u +%T)"
fi
drive_done
