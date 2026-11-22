#include "krb5_kdc.h"

#include <algorithm>

namespace socketley::krb5
{

namespace
{

// Strongest first: what this KDC prefers when a client lists several.
constexpr int32_t preference[] = {etype_aes256_sha384, etype_aes256_sha1, etype_aes128_sha256, etype_aes128_sha1};

std::string upper(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
    return out;
}

}   // namespace

kdc::kdc(std::string realm, key_source& keys, std::function<void(int64_t&, int32_t&)> now)
    : m_realm(upper(realm)), m_keys(keys), m_now(std::move(now))
{
}

int32_t kdc::pick(const std::vector<int32_t>& asked, const std::vector<key>& have)
{
    for (const int32_t e : preference)
        if (std::find(asked.begin(), asked.end(), e) != asked.end() &&
            std::any_of(have.begin(), have.end(), [e](const key& k) { return k.etype == e; }))
            return e;
    return 0;
}

int32_t kdc::pick_session(const std::vector<int32_t>& asked)
{
    for (const int32_t e : preference)
        if (std::find(asked.begin(), asked.end(), e) != asked.end())
            return e;
    return 0;
}

bool kdc::fresh(std::string_view who, int64_t ctime, int32_t cusec)
{
    int64_t now = 0;
    int32_t us = 0;
    m_now(now, us);
    // What has aged past the skew can no longer be replayed anyway.
    if (m_seen.size() > 65536)
        std::erase_if(m_seen, [now](const auto& p) { return p.second < now - 2 * skew_secs; });
    std::string k(who);
    k += '\0';
    k += std::to_string(ctime);
    k += '.';
    k += std::to_string(cusec);
    return m_seen.emplace(std::move(k), ctime).second;
}

std::string kdc::error(int32_t code, const kdc_req& r, std::string text, std::string data)
{
    krb_error e;
    m_now(e.stime, e.susec);
    e.code = code;
    e.realm = m_realm;
    e.sname = r.has_sname ? r.sname : principal{nt_srv_inst, {"krbtgt", m_realm}};
    if (r.has_cname)
    {
        e.has_cname = true;
        e.cname = r.cname;
        e.crealm = m_realm;
    }
    e.e_text = std::move(text);
    e.e_data = std::move(data);
    return encode_krb_error(e);
}

std::string kdc::answer(std::string_view request)
{
    kdc_req r;
    if (!decode_kdc_req(request, r))
        return {};
    if (upper(r.realm) != m_realm)
        return error(err_generic, r, "this KDC is the realm " + m_realm + "'s");
    return r.msg_type == msg_as_req ? as(r) : tgs(r);
}

std::string kdc::as(const kdc_req& r)
{
    if (!r.has_cname || r.cname.names.size() != 1 || !r.has_sname)
        return error(err_badoption, r);
    std::string name = r.cname.names.front();
    // An enterprise name (user@REALM) is the user of this realm.
    if (const size_t at = name.find('@'); at != std::string::npos)
    {
        if (upper(std::string_view(name).substr(at + 1)) != m_realm)
            return error(err_c_principal_unknown, r);
        name.resize(at);
    }
    user_keys uk;
    if (!m_keys.user(name, uk) || uk.keys.empty())
    {
        m_keys.signed_in(name, false, "unknown");
        return error(err_c_principal_unknown, r);
    }
    if (uk.disabled)
    {
        m_keys.signed_in(name, false, "disabled");
        return error(err_client_revoked, r);
    }
    const int32_t etype = pick(r.etypes, uk.keys);
    const int32_t session_etype = pick_session(r.etypes);
    if (!etype || !session_etype)
        return error(err_etype_nosupp, r);
    // The service: this realm's krbtgt, or a service of it directly.
    key skey;
    int32_t kvno = 0;
    const std::string sname = r.sname.text();
    bool have_service = false;
    for (const int32_t e : preference)
        if ((have_service = m_keys.service(sname, e, skey, kvno)))
            break;
    if (!have_service)
        return error(err_s_principal_unknown, r);

    // Pre-authentication, required: PA-ENC-TIMESTAMP under one of the user's keys of the type it names.
    const auto method_data = [&]()
    {
        std::vector<etype_info2_entry> info;
        for (const int32_t e : preference)
            if (std::find(r.etypes.begin(), r.etypes.end(), e) != r.etypes.end() &&
                std::any_of(uk.keys.begin(), uk.keys.end(), [e](const key& k) { return k.etype == e; }))
            {
                etype_info2_entry x;
                x.etype = e;
                x.has_salt = true;
                x.salt = uk.salt;
                info.push_back(std::move(x));
            }
        return encode_pa_list({{pa_etype_info2, encode_etype_info2(info)}, {pa_enc_timestamp, {}}});
    };
    const auto ts = std::find_if(r.padata.begin(), r.padata.end(), [](const pa_data& p) { return p.type == pa_enc_timestamp; });
    if (ts == r.padata.end())
        return error(err_preauth_required, r, {}, method_data());
    enc_data ed;
    if (!decode_enc_data(ts->value, ed))
        return error(err_preauth_failed, r, {}, method_data());
    int64_t now = 0;
    int32_t usec = 0;
    m_now(now, usec);
    const key* used = nullptr;
    for (const key& k : uk.keys)
    {
        std::string plain;
        pa_enc_ts t;
        if (k.etype == ed.etype && decrypt(k, ku_pa_enc_ts, ed.cipher, plain) && decode_pa_enc_ts(plain, t))
        {
            if (t.time < now - skew_secs || t.time > now + skew_secs)
                return error(err_skew, r);
            used = &k;
            break;
        }
    }
    if (!used)
    {
        m_keys.signed_in(name, false, "preauth");
        return error(err_preauth_failed, r, {}, method_data());
    }

    const key session = random_key(session_etype);
    int64_t end = std::min<int64_t>(r.till ? r.till : now + ticket_secs, now + ticket_secs);
    if (end <= now)
        end = now + ticket_secs;
    enc_ticket_part tp;
    tp.flags = tf_initial | tf_pre_authent | tf_forwardable | ((r.options & flag_bit(8)) ? tf_renewable : 0);
    tp.key = {session.etype, session.bytes};
    tp.crealm = m_realm;
    tp.cname = principal{nt_principal, {name}};
    tp.authtime = now;
    tp.starttime = now;
    tp.endtime = end;
    if (tp.flags & tf_renewable)
        tp.renew_till = now + renew_secs;
    ticket t;
    t.realm = m_realm;
    t.sname = r.sname;
    t.enc = {skey.etype, kvno, encrypt(skey, ku_ticket, encode_enc_ticket_part(tp))};

    enc_kdc_rep_part ep;
    ep.app = 25;
    ep.key = tp.key;
    ep.last_req = now;
    ep.nonce = r.nonce;
    ep.flags = tp.flags;
    ep.authtime = now;
    ep.starttime = now;
    ep.endtime = end;
    ep.renew_till = tp.renew_till;
    ep.srealm = m_realm;
    ep.sname = r.sname;

    kdc_rep rep;
    rep.msg_type = msg_as_rep;
    std::vector<etype_info2_entry> info(1);
    info[0].etype = used->etype;
    info[0].has_salt = true;
    info[0].salt = uk.salt;
    rep.padata.push_back({pa_etype_info2, encode_etype_info2(info)});
    rep.crealm = m_realm;
    rep.cname = tp.cname;
    rep.tkt = t;
    rep.enc = {used->etype, -1, encrypt(*used, ku_as_rep_enc, encode_enc_kdc_rep_part(ep))};
    m_keys.signed_in(name, true, {});
    return encode_kdc_rep(rep);
}

std::string kdc::tgs(const kdc_req& r)
{
    const auto pa = std::find_if(r.padata.begin(), r.padata.end(), [](const pa_data& p) { return p.type == pa_tgs_req; });
    ap_req ap;
    if (pa == r.padata.end() || !decode_ap_req(pa->value, ap) || !r.has_sname)
        return error(err_badoption, r);
    // The TGT: this realm's krbtgt's, under the key it names.
    const std::string tgs_name = "krbtgt/" + m_realm;
    if (ap.tkt.sname.text() != tgs_name || upper(ap.tkt.realm) != m_realm)
        return error(err_s_principal_unknown, r);
    key tgs_key;
    if (!m_keys.service_kvno(tgs_name, ap.tkt.enc.etype, ap.tkt.enc.kvno, tgs_key))
        return error(err_badoption, r, "the ticket's key is not this KDC's");
    std::string plain;
    enc_ticket_part tgt;
    if (!decrypt(tgs_key, ku_ticket, ap.tkt.enc.cipher, plain) || !decode_enc_ticket_part(plain, tgt))
        return error(err_ap_modified, r);
    int64_t now = 0;
    int32_t usec = 0;
    m_now(now, usec);
    if (tgt.endtime <= now)
        return error(err_tkt_expired, r);
    const key tkey{tgt.key.type, tgt.key.value};
    authenticator au;
    if (!decrypt(tkey, ku_tgs_req_auth, ap.authenticator.cipher, plain) || !decode_authenticator(plain, au))
        return error(err_ap_modified, r);
    if (!(au.cname == tgt.cname) || upper(au.crealm) != upper(tgt.crealm))
        return error(err_badoption, r);
    if (au.ctime < now - skew_secs || au.ctime > now + skew_secs)
        return error(err_skew, r);
    // The request's body is bound to the authenticator by its checksum, under the TGT's session key.
    if (!au.has_cksum || etype_of_checksum(au.cksum.type) != tkey.etype ||
        !verify_checksum(tkey, ku_tgs_req_auth_cksum, r.body_raw, au.cksum.value))
        return error(err_ap_modified, r, "the request's checksum does not hold");
    if (!fresh(tgt.cname.text(), au.ctime, au.cusec))
        return error(err_repeat, r);
    // The user may still sign in: a disabled account's TGT stops getting service tickets.
    user_keys uk;
    if (tgt.cname.names.size() == 1 && m_keys.user(tgt.cname.names.front(), uk) && uk.disabled)
        return error(err_client_revoked, r);

    const std::string sname = r.sname.text();
    const int32_t session_etype = pick_session(r.etypes);
    key skey;
    int32_t kvno = 0;
    bool found = false;
    for (const int32_t e : preference)
        if ((found = m_keys.service(sname, e, skey, kvno)))
            break;
    if (!found)
        return error(err_s_principal_unknown, r);
    if (!session_etype)
        return error(err_etype_nosupp, r);
    const key session = random_key(session_etype);
    enc_ticket_part tp;
    tp.flags = tgt.flags & ~(tf_initial | tf_forwardable);
    tp.key = {session.etype, session.bytes};
    tp.crealm = tgt.crealm;
    tp.cname = tgt.cname;
    tp.authtime = tgt.authtime;
    tp.starttime = now;
    tp.endtime = std::min<int64_t>(r.till && r.till > now ? r.till : tgt.endtime, tgt.endtime);
    ticket t;
    t.realm = m_realm;
    t.sname = r.sname;
    t.enc = {skey.etype, kvno, encrypt(skey, ku_ticket, encode_enc_ticket_part(tp))};

    enc_kdc_rep_part ep;
    ep.app = 26;
    ep.key = tp.key;
    ep.last_req = now;
    ep.nonce = r.nonce;
    ep.flags = tp.flags;
    ep.authtime = tp.authtime;
    ep.starttime = tp.starttime;
    ep.endtime = tp.endtime;
    ep.srealm = m_realm;
    ep.sname = r.sname;
    kdc_rep rep;
    rep.msg_type = msg_tgs_rep;
    rep.crealm = tgt.crealm;
    rep.cname = tgt.cname;
    rep.tkt = t;
    // Under the authenticator's subkey when it gave one, else the TGT's session key.
    if (au.has_subkey)
    {
        const key sub{au.subkey.type, au.subkey.value};
        rep.enc = {sub.etype, -1, encrypt(sub, ku_tgs_rep_subkey, encode_enc_kdc_rep_part(ep))};
    }
    else
        rep.enc = {tkey.etype, -1, encrypt(tkey, ku_tgs_rep_session, encode_enc_kdc_rep_part(ep))};
    if (rep.enc.cipher.empty())
        return error(err_etype_nosupp, r);
    return encode_kdc_rep(rep);
}

}   // namespace socketley::krb5
