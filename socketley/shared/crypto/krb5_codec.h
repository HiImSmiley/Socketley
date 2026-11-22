#pragma once
// Kerberos V5 messages (RFC 4120) in DER, over shared/util/der: what a KDC takes and gives (AS, TGS, KRB-ERROR) and
// what an acceptor takes and gives (AP-REQ, AP-REP, the GSS-API framing of RFC 4121). Decoding is strict: every
// field at its context tag in ascending order, lengths whole, nothing past a sequence's end -- and lenient only where
// clients differ (a KerberosString as GeneralString, UTF8String or IA5String).
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::krb5
{

inline constexpr int32_t msg_as_req = 10, msg_as_rep = 11, msg_tgs_req = 12, msg_tgs_rep = 13, msg_ap_req = 14,
                         msg_ap_rep = 15, msg_error = 30;
inline constexpr int32_t nt_principal = 1, nt_srv_inst = 2, nt_srv_hst = 3, nt_enterprise = 10;
// PA-DATA types.
inline constexpr int32_t pa_tgs_req = 1, pa_enc_timestamp = 2, pa_etype_info2 = 19, pa_pac_request = 128;
// KRB-ERROR codes this KDC and acceptor give.
inline constexpr int32_t err_c_principal_unknown = 6, err_s_principal_unknown = 7, err_badoption = 13,
                         err_etype_nosupp = 14, err_preauth_failed = 24, err_preauth_required = 25,
                         err_ap_modified = 41, err_skew = 37, err_repeat = 34, err_generic = 60, err_field_toolong = 52,
                         err_client_revoked = 18, err_tkt_expired = 32;
// Key usage numbers (RFC 4120 7.5.1, RFC 4121 2).
inline constexpr uint32_t ku_pa_enc_ts = 1, ku_ticket = 2, ku_as_rep_enc = 3, ku_tgs_rep_session = 8,
                          ku_tgs_rep_subkey = 9, ku_tgs_req_auth_cksum = 6, ku_tgs_req_auth = 7, ku_ap_req_auth = 11,
                          ku_ap_rep_enc = 12, ku_gss_acceptor_seal = 22, ku_gss_acceptor_sign = 23,
                          ku_gss_initiator_seal = 24, ku_gss_initiator_sign = 25;
// Ticket and KDC option bits, numbered as RFC 4120 numbers them (bit 0 the most significant).
inline constexpr uint32_t flag_bit(int n) { return 0x80000000u >> n; }
inline constexpr uint32_t tf_forwardable = flag_bit(1), tf_renewable = flag_bit(8), tf_initial = flag_bit(9),
                          tf_pre_authent = flag_bit(10), tf_enc_pa_rep = flag_bit(15);
inline constexpr uint32_t ap_mutual_required = flag_bit(2);

struct principal
{
    int32_t type{nt_principal};
    std::vector<std::string> names;
    // "a/b" joined by '/'.
    std::string text() const;
    bool operator==(const principal&) const = default;
};
principal principal_of(std::string_view text, int32_t type = nt_principal);

struct enc_data
{
    int32_t     etype{0};
    int32_t     kvno{-1};
    std::string cipher;
};
struct enc_key
{
    int32_t     type{0};
    std::string value;
};
struct pa_data
{
    int32_t     type{0};
    std::string value;
};
struct checksum_data
{
    int32_t     type{0};
    std::string value;
};

struct ticket
{
    std::string realm;
    principal   sname;
    enc_data    enc;
    // The DER as it came, which a KDC-REP and an AP-REQ carry on unchanged.
    std::string raw;
};

struct kdc_req
{
    int32_t     msg_type{0};
    std::vector<pa_data> padata;
    uint32_t    options{0};
    bool        has_cname{false};
    principal   cname;
    std::string realm;
    bool        has_sname{false};
    principal   sname;
    int64_t     from{0}, till{0}, rtime{0};
    uint32_t    nonce{0};
    std::vector<int32_t> etypes;
    std::vector<ticket> additional;
    // The KDC-REQ-BODY's DER, which a TGS request's authenticator checksums.
    std::string body_raw;
};

struct kdc_rep
{
    int32_t     msg_type{0};
    std::vector<pa_data> padata;
    std::string crealm;
    principal   cname;
    ticket      tkt;
    enc_data    enc;
};

struct enc_kdc_rep_part
{
    // 25 (EncASRepPart) or 26 (EncTGSRepPart).
    int32_t     app{25};
    enc_key     key;
    int64_t     last_req{0};
    uint32_t    nonce{0};
    uint32_t    flags{0};
    int64_t     authtime{0}, starttime{0}, endtime{0}, renew_till{0};
    std::string srealm;
    principal   sname;
    std::vector<pa_data> enc_padata;
};

struct enc_ticket_part
{
    uint32_t    flags{0};
    enc_key     key;
    std::string crealm;
    principal   cname;
    int64_t     authtime{0}, starttime{0}, endtime{0}, renew_till{0};
};

struct krb_error
{
    int32_t     code{0};
    int64_t     stime{0};
    int32_t     susec{0};
    std::string crealm;
    bool        has_cname{false};
    principal   cname;
    std::string realm;
    principal   sname;
    std::string e_text;
    std::string e_data;
};

struct ap_req
{
    uint32_t    options{0};
    ticket      tkt;
    enc_data    authenticator;
};

struct authenticator
{
    std::string crealm;
    principal   cname;
    bool        has_cksum{false};
    checksum_data cksum;
    int32_t     cusec{0};
    int64_t     ctime{0};
    bool        has_subkey{false};
    enc_key     subkey;
    bool        has_seq{false};
    uint32_t    seq{0};
};

struct enc_ap_rep_part
{
    int64_t     ctime{0};
    int32_t     cusec{0};
    bool        has_subkey{false};
    enc_key     subkey;
    bool        has_seq{false};
    uint32_t    seq{0};
};

struct etype_info2_entry
{
    int32_t     etype{0};
    bool        has_salt{false};
    std::string salt;
    std::string s2kparams;
};

struct pa_enc_ts
{
    int64_t     time{0};
    bool        has_usec{false};
    int32_t     usec{0};
};

// ─── KDC ────────────────────────────────────────────────────────────────────
bool decode_kdc_req(std::string_view der, kdc_req& out);
std::string encode_kdc_req(const kdc_req& r);
std::string encode_kdc_rep(const kdc_rep& r);
bool decode_kdc_rep(std::string_view der, kdc_rep& out);
std::string encode_enc_kdc_rep_part(const enc_kdc_rep_part& p);
bool decode_enc_kdc_rep_part(std::string_view der, enc_kdc_rep_part& out);
std::string encode_ticket(const ticket& t);
bool decode_ticket(std::string_view der, ticket& out);
std::string encode_enc_ticket_part(const enc_ticket_part& p);
bool decode_enc_ticket_part(std::string_view der, enc_ticket_part& out);
std::string encode_krb_error(const krb_error& e);
bool decode_krb_error(std::string_view der, krb_error& out);
std::string encode_etype_info2(const std::vector<etype_info2_entry>& entries);
bool decode_etype_info2(std::string_view der, std::vector<etype_info2_entry>& out);
std::string encode_pa_enc_ts(const pa_enc_ts& t);
bool decode_pa_enc_ts(std::string_view der, pa_enc_ts& out);
std::string encode_enc_data(const enc_data& d);
bool decode_enc_data(std::string_view der, enc_data& out);
std::string encode_pa_list(const std::vector<pa_data>& pa);

// ─── Acceptor ───────────────────────────────────────────────────────────────
bool decode_ap_req(std::string_view der, ap_req& out);
std::string encode_ap_req(const ap_req& r);
bool decode_authenticator(std::string_view der, authenticator& out);
std::string encode_authenticator(const authenticator& a);
std::string encode_ap_rep(const enc_data& enc);
bool decode_ap_rep(std::string_view der, enc_data& out);
std::string encode_enc_ap_rep_part(const enc_ap_rep_part& p);
bool decode_enc_ap_rep_part(std::string_view der, enc_ap_rep_part& out);

// The first element's [APPLICATION n] number, -1 for none.
int application_of(std::string_view der);

// RFC 4121 / RFC 2743 3.1: a token framed for the Kerberos mechanism (the OID, then a two-byte TOK_ID and the
// message), and the reverse for the mechanism `oid` (its DER contents).
inline constexpr uint16_t tok_ap_req = 0x0100, tok_ap_rep = 0x0200, tok_error = 0x0300;
std::string gss_frame(std::string_view mech_oid_contents, uint16_t tok_id, std::string_view message);
bool gss_unframe(std::string_view token, std::string& mech_oid_contents, uint16_t& tok_id, std::string_view& message);

// KerberosTime as "YYYYMMDDHHMMSSZ", seconds since 1970.
std::string kerberos_time(int64_t secs);
bool parse_kerberos_time(std::string_view text, int64_t& secs);

}   // namespace socketley::krb5
