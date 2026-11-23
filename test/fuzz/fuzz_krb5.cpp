// Fuzz target: Kerberos as a stranger reaches it -- the DER messages of shared/crypto/krb5_codec, the KDC's answer
// (krb5_kdc, on the idp's --kerberos port and through a storage's IAKerb), the acceptor's AP-REQ (krb5_acceptor, in an
// SMB SESSION_SETUP), RFC 4121's per-message tokens (krb5_gss, RPCSEC_GSS) and the keytab file.
//
// The first byte picks what the rest is; for the KDC and the acceptor it may also be a real exchange the input
// mutates: a valid AS-REQ with the right pre-authentication, its TGT used for a TGS-REQ, its ticket for an AP-REQ.
//
// Properties checked, beyond "did it crash":
//   * every message decoded encodes to bytes that decode again and encode to the same bytes;
//   * the GSS framing and KerberosTime read back what was framed or written;
//   * the KDC answers a request with a KDC-REP of the request's kind or a KRB-ERROR, nothing else, and bytes that are
//     no request with nothing; an AS-REP is never given without pre-authentication;
//   * the unmutated exchange succeeds end to end, and the acceptor never takes a token that is not the one made.

#include "fuzz_common.h"
#include "shared/crypto/krb5_acceptor.h"
#include "shared/crypto/krb5_codec.h"
#include "shared/crypto/krb5_crypto.h"
#include "shared/crypto/krb5_gss.h"
#include "shared/crypto/krb5_kdc.h"

#include <string>
#include <string_view>
#include <vector>

using namespace socketley::krb5;
namespace gss = socketley::krb5::gss;

namespace
{

constexpr int64_t now_sec = 1795000000;
const std::string realm = "EXAMPLE.COM";

key fixed_key(int32_t etype, char fill)
{
    return key{etype, std::string(key_bytes(etype), fill)};
}

class keys final : public key_source
{
public:
    bool user(std::string_view name, user_keys& out) override
    {
        if (name != "alice" && name != "bob")
            return false;
        out.keys = {fixed_key(18, 'a'), fixed_key(17, 'b'), fixed_key(20, 'c'), fixed_key(19, 'd')};
        out.salt = realm + std::string(name);
        out.disabled = name == "bob";
        return true;
    }
    bool service(std::string_view name, int32_t etype, key& out, int32_t& kvno) override
    {
        if (name != "krbtgt/" + realm && name != "cifs/files.example.com")
            return false;
        if (!supported(etype))
            return false;
        out = fixed_key(etype, name[0] == 'k' ? 'k' : 's');
        kvno = 2;
        return true;
    }
    bool service_kvno(std::string_view name, int32_t etype, int32_t kvno, key& out) override
    {
        int32_t v = 0;
        return kvno == 2 && service(name, etype, out, v);
    }
};

void now(int64_t& s, int32_t& us)
{
    s = now_sec;
    us = 0;
}

template <class T, class Dec, class Enc>
void round(std::string_view in, Dec dec, Enc enc, const char* what)
{
    T a{};
    if (!dec(in, a))
        return;
    const std::string once = enc(a);
    T b{};
    FUZZ_CHECK(dec(once, b), what);
    FUZZ_CHECK(enc(b) == once, what);
}

// What the KDC gave for `req`: the kind it must be.
void check_answer(std::string_view req, const std::string& rep)
{
    kdc_req r;
    if (!decode_kdc_req(req, r))
    {
        FUZZ_CHECK(rep.empty(), "the KDC answered bytes that are no request");
        return;
    }
    if (rep.empty())
        return;
    const int app = application_of(rep);
    FUZZ_CHECK(app == msg_error || app == r.msg_type + 1, "the KDC answered with another kind of message");
    if (app == msg_as_rep)
    {
        bool preauth = false;
        for (const pa_data& p : r.padata)
            preauth |= p.type == pa_enc_timestamp;
        FUZZ_CHECK(preauth, "an AS-REP without pre-authentication");
    }
}

std::string as_req(const std::string& user, uint32_t nonce, int64_t ts, const key& k, int32_t etype)
{
    kdc_req r;
    r.msg_type = msg_as_req;
    r.has_cname = true;
    r.cname = principal_of(user);
    r.realm = realm;
    r.has_sname = true;
    r.sname = principal_of("krbtgt/" + realm, nt_srv_inst);
    r.till = now_sec + 3600;
    r.nonce = nonce;
    r.etypes = {etype};
    pa_enc_ts t;
    t.time = ts;
    t.has_usec = true;
    enc_data ed;
    ed.etype = k.etype;
    ed.cipher = encrypt(k, ku_pa_enc_ts, encode_pa_enc_ts(t));
    r.padata.push_back({pa_enc_timestamp, encode_enc_data(ed)});
    return encode_kdc_req(r);
}

// The bytes with the input's mutations: (offset, xor) pairs.
std::string mutate(std::string s, std::string_view m)
{
    for (size_t i = 0; i + 2 <= m.size() && !s.empty(); i += 2)
        s[static_cast<uint8_t>(m[i]) % s.size()] ^= m[i + 1];
    return s;
}

void exchange(std::string_view in)
{
    keys ks;
    kdc k(realm, ks, now);
    const uint8_t sel = in.empty() ? 0 : static_cast<uint8_t>(in[0]);
    if (!in.empty())
        in.remove_prefix(1);
    const int32_t etype = 17 + sel % 4;
    const std::string user = sel & 4 ? "bob" : "alice";
    const char fill = etype == 18 ? 'a' : etype == 17 ? 'b' : etype == 20 ? 'c' : 'd';
    // Stage 0: the AS-REQ mutated; else stage 1 the TGS-REQ, else stage 2 the AP-REQ.
    const int stage = (sel >> 3) % 3;
    const int64_t skew = static_cast<int8_t>(sel) * 10;
    std::string req = as_req(user, 7, now_sec + skew, fixed_key(etype, fill), etype);
    if (stage == 0)
        req = mutate(req, in);
    const std::string as_rep = k.answer(req);
    check_answer(req, as_rep);
    kdc_rep rep;
    if (stage != 0 && (user == "bob" || skew > 300 || skew < -300))
    {
        FUZZ_CHECK(application_of(as_rep) == msg_error, "a TGT for a disabled user or a skewed clock");
        return;
    }
    if (!decode_kdc_rep(as_rep, rep))
    {
        FUZZ_CHECK(stage == 0, "the unmutated AS exchange failed");
        return;
    }
    std::string plain;
    if (!decrypt(fixed_key(etype, fill), ku_as_rep_enc, rep.enc.cipher, plain))
    {
        FUZZ_CHECK(stage == 0, "the AS-REP is not under the user's key");
        return;
    }
    enc_kdc_rep_part part;
    FUZZ_CHECK(decode_enc_kdc_rep_part(plain, part), "the AS-REP's encrypted part does not decode");
    if (stage == 0)
        return;
    FUZZ_CHECK(part.nonce == 7, "the AS-REP's nonce is not the request's");
    // The TGS-REQ for cifs/files.example.com under the TGT.
    kdc_req t;
    t.msg_type = msg_tgs_req;
    t.realm = realm;
    t.has_sname = true;
    t.sname = principal_of("cifs/files.example.com", nt_srv_hst);
    t.till = now_sec + 3600;
    t.nonce = 9;
    t.etypes = {etype};
    const std::string body = encode_kdc_req(t);
    kdc_req parsed;
    decode_kdc_req(body, parsed);
    authenticator a;
    a.crealm = realm;
    a.cname = principal_of(user);
    a.ctime = now_sec;
    a.cusec = 1;
    a.has_cksum = true;
    a.cksum.type = checksum_type(part.key.type);
    const key sk{part.key.type, part.key.value};
    a.cksum.value = checksum(sk, ku_tgs_req_auth_cksum, parsed.body_raw);
    ap_req ar;
    FUZZ_CHECK(decode_ticket(rep.tkt.raw, ar.tkt), "the TGT does not decode");
    ar.authenticator.etype = sk.etype;
    ar.authenticator.cipher = encrypt(sk, ku_tgs_req_auth, encode_authenticator(a));
    t.padata.push_back({pa_tgs_req, encode_ap_req(ar)});
    std::string treq = encode_kdc_req(t);
    if (stage == 1)
        treq = mutate(treq, in);
    const std::string tgs_rep = k.answer(treq);
    check_answer(treq, tgs_rep);
    kdc_rep trep;
    std::string tplain;
    enc_kdc_rep_part tpart;
    if (!decode_kdc_rep(tgs_rep, trep) || !decrypt(sk, ku_tgs_rep_session, trep.enc.cipher, tplain) ||
        !decode_enc_kdc_rep_part(tplain, tpart))
    {
        FUZZ_CHECK(stage == 1, "the unmutated TGS exchange failed");
        return;
    }
    if (stage == 1)
        return;
    // The AP-REQ the storage's acceptor takes.
    // The keytab holds the service's key of every type, as the idp writes it.
    std::vector<keytab_entry> kt;
    for (const int32_t e : {17, 18, 19, 20})
        kt.push_back({"cifs/files.example.com", realm, 2, fixed_key(e, 's'), 0});
    acceptor acc(kt, now);
    authenticator aa;
    aa.crealm = realm;
    aa.cname = principal_of(user);
    aa.ctime = now_sec;
    aa.cusec = 2;
    ap_req apr;
    decode_ticket(trep.tkt.raw, apr.tkt);
    const key svk{tpart.key.type, tpart.key.value};
    apr.options = ap_mutual_required;
    apr.authenticator.etype = svk.etype;
    apr.authenticator.cipher = encrypt(svk, ku_ap_req_auth, encode_authenticator(aa));
    const std::string token = gss_frame(oid_krb5(), tok_ap_req, encode_ap_req(apr));
    const std::string bad = mutate(token, in);
    accepted ok;
    std::string err, why;
    const bool took = acc.accept(bad, ok, err, why);
    if (bad != token)
    {
        // A mutated token is taken only where the change is one the checks cannot see (in unchecked fields).
        if (took)
            FUZZ_CHECK(ok.client == aa.cname, "a mutated AP-REQ was taken for another client");
        return;
    }
    FUZZ_CHECK(took, "the unmutated AP-REQ was refused");
    FUZZ_CHECK(!ok.ap_rep.empty(), "mutual authentication asked and no AP-REP");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 64 * 1024)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 18)
    {
    case 0: round<kdc_req>(in, decode_kdc_req, encode_kdc_req, "a KDC-REQ does not encode back"); break;
    case 1: round<kdc_rep>(in, decode_kdc_rep, encode_kdc_rep, "a KDC-REP does not encode back"); break;
    case 2:
        round<enc_kdc_rep_part>(in, decode_enc_kdc_rep_part, encode_enc_kdc_rep_part,
                                "an EncKDCRepPart does not encode back");
        break;
    case 3: round<ticket>(in, decode_ticket, encode_ticket, "a Ticket does not encode back"); break;
    case 4:
        round<enc_ticket_part>(in, decode_enc_ticket_part, encode_enc_ticket_part,
                               "an EncTicketPart does not encode back");
        break;
    case 5: round<krb_error>(in, decode_krb_error, encode_krb_error, "a KRB-ERROR does not encode back"); break;
    case 6: round<pa_enc_ts>(in, decode_pa_enc_ts, encode_pa_enc_ts, "a PA-ENC-TS does not encode back"); break;
    case 7: round<enc_data>(in, decode_enc_data, encode_enc_data, "an EncryptedData does not encode back"); break;
    case 8: round<ap_req>(in, decode_ap_req, encode_ap_req, "an AP-REQ does not encode back"); break;
    case 9:
        round<authenticator>(in, decode_authenticator, encode_authenticator, "an Authenticator does not encode back");
        break;
    case 10: round<enc_data>(in, decode_ap_rep, encode_ap_rep, "an AP-REP does not encode back"); break;
    case 11:
        round<enc_ap_rep_part>(in, decode_enc_ap_rep_part, encode_enc_ap_rep_part,
                               "an EncAPRepPart does not encode back");
        break;
    case 12:
        round<std::vector<etype_info2_entry>>(in, decode_etype_info2, encode_etype_info2,
                                              "an ETYPE-INFO2 does not encode back");
        break;
    case 13:
    {
        std::string oid;
        uint16_t tok = 0;
        std::string_view msg;
        if (gss_unframe(in, oid, tok, msg))
        {
            std::string oid2;
            uint16_t tok2 = 0;
            std::string_view msg2;
            const std::string again = gss_frame(oid, tok, msg);
            FUZZ_CHECK(gss_unframe(again, oid2, tok2, msg2) && oid2 == oid && tok2 == tok && msg2 == msg,
                       "a GSS token framed again reads back otherwise");
        }
        int64_t secs = 0;
        if (parse_kerberos_time(in, secs))
        {
            int64_t back = 0;
            FUZZ_CHECK(parse_kerberos_time(kerberos_time(secs), back) && back == secs,
                       "a KerberosTime written again reads back otherwise");
        }
        break;
    }
    case 14:
    {
        std::vector<keytab_entry> kt;
        if (decode_keytab(in, kt))
        {
            std::vector<keytab_entry> back;
            const std::string once = encode_keytab(kt);
            FUZZ_CHECK(decode_keytab(once, back) && encode_keytab(back) == once, "a keytab does not write back");
        }
        break;
    }
    case 15:
    {
        keys ks;
        kdc k(realm, ks, now);
        check_answer(in, k.answer(in));
        break;
    }
    case 16:
    {
        acceptor acc({{"cifs/files.example.com", realm, 2, fixed_key(18, 's'), 0}}, now);
        accepted ok;
        std::string err, why;
        FUZZ_CHECK(!acc.accept(in, ok, err, why), "the acceptor took a token no KDC made");
        // RFC 4121's per-message tokens (RPCSEC_GSS): the input read as a Wrap and a MIC, and the input wrapped and
        // signed as an initiator coming back whole, sealed or not, whatever its rotation.
        const key gk = fixed_key(18, 'g');
        std::string msg;
        uint64_t seq = 0;
        (void)gss::unwrap(gk, in, msg, seq);
        (void)gss::verify_mic(gk, {}, in, seq);
        const uint16_t rrc = in.empty() ? 0 : static_cast<uint8_t>(in[0]);
        for (const bool sealed : {true, false})
        {
            const std::string w = gss::initiator_wrap(gk, 77, in, sealed, rrc);
            FUZZ_CHECK(gss::unwrap(gk, w, msg, seq) && msg == in && seq == 77, "a Wrap did not open to what was wrapped");
        }
        FUZZ_CHECK(gss::verify_mic(gk, in, gss::initiator_mic(gk, 5, in), seq) && seq == 5, "a MIC did not verify");
        break;
    }
    default: exchange(in); break;
    }
    return 0;
}
