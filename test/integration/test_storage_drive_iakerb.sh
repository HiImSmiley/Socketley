#!/usr/bin/env bash
# Integration test: IAKerb (a client with no way to the KDC signs in by Kerberos through the file server) -- impacket
# builds the AS-REQ and TGS-REQ as MIT and Windows do; each goes to the storage inside SESSION_SETUP, framed as IAKerb
# (OID 1.3.6.1.5.2.5, IAKERB_PROXY with its header), the storage asks its idp's KDC and frames the answer back:
# PREAUTH_REQUIRED first, the AS-REP with pre-authentication, the TGS-REP for cifs/<domain>, and the AP-REQ under
# the IAKerb OID ends the sign-in. A broken header is refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an IAKerb token not offered or not taken in SESSION_SETUP (no MORE_PROCESSING with the KDC's answer)
#   * a KDC message not carried both ways, or carried without its header (the client cannot match the answer)
#   * pre-authentication skipped over IAKerb (an AS-REP without it)
#   * an AP-REQ under the IAKerb OID not ending the sign-in, or a garbage header taken
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, IAKerb through the file server ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
"$PY" -c 'import impacket.krb5.kerberosv5' 2>/dev/null || { echo "  SKIP: impacket is not installed"; exit 0; }
daemon_isolate smbiakerb
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1991)); P1=$((SL_PORT_BASE + 1992)); PS=$((SL_PORT_BASE + 1993)); PK=$((SL_PORT_BASE + 1994))
AK=AKIADRIVEALICE000000; AS=drivealicesecretdrivealicesecretdrivea0
printf '[alice]\n%s:%s\n' "$AK" "$AS" > "$T/creds"
printf 'files - http://127.0.0.1:9/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" --domain example.com \
    --kerberos "$PK" -s >"$T/idp.out" 2>&1 || { echo "  FAIL [create idp]: $(cat "$T/idp.out")"; exit 1; }
"$BIN" create storage st -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --smb "127.0.0.1:$PS" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for p in "$PS" "$PK"; do for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done; done
"$BIN" idp-user auth add alice --password alicepassword1 >/dev/null 2>&1
PW=$("$BIN" idp-user auth drive-password alice add laptop 2>&1)
# The storage reads its idp's keytab within a minute of its start.
for _ in $(seq 1 70); do [ -n "$(find "$SOCKETLEY_TMPD" -name auth.keytab 2>/dev/null)" ] && break; sleep 1; done
sleep 2
export PS PW
out=$("$PY" - 2>&1 <<'PY'
import os, struct, uuid, datetime, random
from smbprotocol.connection import Connection
from smbprotocol.session import SMB2SessionSetupRequest, SMB2SessionSetupResponse
from smbprotocol.exceptions import SMBResponseException
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue
import impacket.krb5.kerberosv5 as kv5
from impacket.krb5 import constants
from impacket.krb5.asn1 import KRB_ERROR, AP_REQ, Authenticator, TGS_REP, EncTGSRepPart, seq_set
from impacket.krb5.types import Principal, KerberosTime, Ticket
from impacket.krb5.crypto import Key, _enctype_table
P, PW = int(os.environ["PS"]), os.environ["PW"]
# impacket's enum of etypes stops before RFC 8009's: a ticket sealed in the krbtgt's aes256-cts-hmac-sha384-192 key is
# read by its number (the client never opens it).
import impacket.krb5.types as ktypes
from impacket.krb5 import asn1 as kasn1
def enc_from_asn1(self, data):
    data = ktypes._asn1_decode(data, kasn1.EncryptedData())
    self.etype = int(data.getComponentByName("etype"))
    kvno = data.getComponentByName("kvno")
    self.kvno = False if kvno is None or not kvno.hasValue() else kvno
    self.ciphertext = str(data.getComponentByName("cipher"))
    return self
ktypes.EncryptedData.from_asn1 = enc_from_asn1
IAKERB = b"\x2b\x06\x01\x05\x02\x05"
def der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + struct.pack(">H", n))
    return bytes([tag]) + ln + body
def undef(b, at=0):
    tag = b[at]; n = b[at + 1]; at += 2
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(b[at:at + k], "big"); at += k
    return tag, b[at:at + n], at + n
def gss(tok_id, inner):
    return der(0x60, der(0x06, IAKERB) + struct.pack(">H", tok_id) + inner)
def ungss(t):
    tag, body, _ = undef(t)
    _, oid, at = undef(body)
    return oid, struct.unpack(">H", body[at:at + 2])[0], body[at + 2:]
def header(realm):
    return der(0x30, der(0xA1, der(0x0C, realm.encode())))
def neg_init(token):
    mechs = der(0xA0, der(0x30, der(0x06, IAKERB)))
    return der(0x60, der(0x06, b"\x2b\x06\x01\x05\x05\x02") + der(0xA0, der(0x30, mechs + der(0xA2, der(0x04, token)))))
def neg_resp(token):
    return der(0xA1, der(0x30, der(0xA2, der(0x04, token))))
def resp_token(b):
    # NegTokenResp: [1] SEQUENCE { [0] state, [1] mech, [2] responseToken }
    tag, seq, _ = undef(b); _, inner, _ = undef(seq); at = 0
    while at < len(inner):
        t, v, at = undef(inner, at)
        if t == 0xA2:
            return undef(v)[1]
    return b""
c = Connection(uuid.uuid4(), "127.0.0.1", P); c.connect()
state = {"sid": 0, "first": True}
def setup(token):
    req = SMB2SessionSetupRequest()
    req["security_mode"] = 1
    req["buffer"] = neg_init(token) if state["first"] else neg_resp(token)
    state["first"] = False
    sent = c.send(req, sid=state["sid"])
    try:
        r = c.receive(sent)
        status = 0
    except SMBResponseException as e:
        status, r = e.status, e.header
    state["sid"] = r["session_id"].get_value()
    resp = SMB2SessionSetupResponse(); resp.unpack(r["data"].get_value())
    return status, resp["buffer"].get_value()
log = []
def send_receive(data, host, kdc_host, port=88):
    st, buf = setup(gss(0x0501, header("EXAMPLE.COM") + data))
    log.append("%x" % st)
    oid, tok, inner = ungss(resp_token(buf))
    _, hdr, at = undef(inner)
    r = inner[at:]
    try:
        err = kv5.KerberosError(packet=decoder.decode(r, asn1Spec=KRB_ERROR())[0])
    except Exception:
        return r
    log.append("krb_error_%d" % err.getErrorCode())
    if err.getErrorCode() != constants.ErrorCodes.KDC_ERR_PREAUTH_REQUIRED.value:
        raise err
    return r
kv5.sendReceive = send_receive
user = Principal("alice", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
tgt, cipher, old_key, session_key = kv5.getKerberosTGT(user, PW, "EXAMPLE.COM", b"", b"", "", "127.0.0.1")
print("as_rounds=" + ",".join(log)); log.clear()
srv = Principal("cifs/example.com", type=constants.PrincipalNameType.NT_SRV_INST.value)
# The TGS-REQ as MIT sends it: its authenticator carries the checksum of the request's body (RFC 4120 7.5.1 usage 6),
# which impacket's getKerberosTGS leaves out and the KDC asks for.
from impacket.krb5.asn1 import TGS_REQ, AS_REP, EncTGSRepPart, seq_set_iter
from impacket.krb5.crypto import _checksum_table
def get_tgs(tgt, cipher, session_key, server):
    as_rep = decoder.decode(tgt, asn1Spec=AS_REP())[0]
    tgt_ticket = Ticket(); tgt_ticket.from_asn1(as_rep["ticket"])
    req = TGS_REQ()
    req["pvno"] = 5
    req["msg-type"] = int(constants.ApplicationTagNumbers.TGS_REQ.value)
    body = seq_set(req, "req-body")
    body["kdc-options"] = constants.encodeFlags([constants.KDCOptions.forwardable.value, constants.KDCOptions.canonicalize.value])
    seq_set(body, "sname", server.components_to_asn1)
    body["realm"] = "EXAMPLE.COM"
    body["till"] = KerberosTime.to_asn1(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
    body["nonce"] = random.getrandbits(31)
    seq_set_iter(body, "etype", (int(cipher.enctype),))
    ck_type = {17: 15, 18: 16}[cipher.enctype]
    a = Authenticator()
    a["authenticator-vno"] = 5
    a["crealm"] = "EXAMPLE.COM"
    seq_set(a, "cname", user.components_to_asn1)
    a["cksum"] = noValue
    a["cksum"]["cksumtype"] = ck_type
    # Over KDC-REQ-BODY itself, not the [4] that tags it inside the TGS-REQ.
    body_der = encoder.encode(req["req-body"])
    if body_der[0] == 0xA4:
        body_der = undef(body_der)[1]
    a["cksum"]["checksum"] = _checksum_table[ck_type].checksum(session_key, 6, body_der)
    t = datetime.datetime.now(datetime.timezone.utc)
    a["cusec"] = t.microsecond
    a["ctime"] = KerberosTime.to_asn1(t)
    ap_ = AP_REQ()
    ap_["pvno"] = 5
    ap_["msg-type"] = int(constants.ApplicationTagNumbers.AP_REQ.value)
    ap_["ap-options"] = constants.encodeFlags([])
    seq_set(ap_, "ticket", tgt_ticket.to_asn1)
    ap_["authenticator"] = noValue
    ap_["authenticator"]["etype"] = cipher.enctype
    ap_["authenticator"]["cipher"] = cipher.encrypt(session_key, 7, encoder.encode(a), None)
    req["padata"] = noValue
    req["padata"][0] = noValue
    req["padata"][0]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_TGS_REQ.value)
    req["padata"][0]["padata-value"] = encoder.encode(ap_)
    r = send_receive(encoder.encode(req), "EXAMPLE.COM", "127.0.0.1")
    rep = decoder.decode(r, asn1Spec=TGS_REP())[0]
    part = decoder.decode(cipher.decrypt(session_key, 8, rep["enc-part"]["cipher"].asOctets()), asn1Spec=EncTGSRepPart())[0]
    k = int(part["key"]["keytype"])
    return r, _enctype_table[k], Key(k, part["key"]["keyvalue"].asOctets())
tgs, cipher2, svc_key = get_tgs(tgt, cipher, session_key, srv)
print("tgs_rounds=" + ",".join(log))
# The AP-REQ under the IAKerb OID.
rep = decoder.decode(tgs, asn1Spec=TGS_REP())[0]
ticket = Ticket(); ticket.from_asn1(rep["ticket"])
ap = AP_REQ()
ap["pvno"] = 5
ap["msg-type"] = int(constants.ApplicationTagNumbers.AP_REQ.value)
ap["ap-options"] = constants.encodeFlags([])
seq_set(ap, "ticket", ticket.to_asn1)
auth = Authenticator()
auth["authenticator-vno"] = 5
auth["crealm"] = "EXAMPLE.COM"
seq_set(auth, "cname", user.components_to_asn1)
now = datetime.datetime.now(datetime.timezone.utc)
auth["cusec"] = now.microsecond
auth["ctime"] = KerberosTime.to_asn1(now)
enc = cipher2.encrypt(svc_key, 11, encoder.encode(auth), None)
ap["authenticator"] = noValue
ap["authenticator"]["etype"] = cipher2.enctype
ap["authenticator"]["cipher"] = enc
st, buf = setup(gss(0x0100, encoder.encode(ap)))
print("ap_status=%x" % st)
# A garbage header is refused.
c2 = Connection(uuid.uuid4(), "127.0.0.1", P); c2.connect()
c = c2; state.update(sid=0, first=True)
st, _ = setup(gss(0x0501, b"\x30\x03\x02\x01\x00" + b"\x6a\x02\x30\x00"))
print("garbage_status=%x" % st)
PY
)
v() { sed -n "s/^$1=//p" <<<"$out" | head -1; }
grep -vE "^[a-z_0-9]+=" <<<"$out" | head -12 | sed "s/^/    | /"
check "IAKerb: the AS-REQ without pre-authentication comes back PREAUTH_REQUIRED, the one with it an AS-REP" "$(v as_rounds)" "c0000016,krb_error_25,c0000016"
check "the TGS-REQ comes back a TGS-REP" "$(v tgs_rounds)" c0000016
check "the AP-REQ under the IAKerb OID ends the sign-in" "$(v ap_status)" 0
check "a garbage IAKerb header is LOGON_FAILURE" "$(v garbage_status)" c000006d
drive_done
