#include "krb5_acceptor.h"

#include <algorithm>

#include <openssl/rand.h>

#include "../util/der.h"

namespace socketley::krb5
{

namespace
{

std::string upper(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
    return out;
}

void put16(std::string& o, uint16_t v)
{
    o += static_cast<char>(v >> 8);
    o += static_cast<char>(v & 0xff);
}

void put32(std::string& o, uint32_t v)
{
    put16(o, static_cast<uint16_t>(v >> 16));
    put16(o, static_cast<uint16_t>(v & 0xffff));
}

void counted(std::string& o, std::string_view s)
{
    put16(o, static_cast<uint16_t>(s.size()));
    o += s;
}

struct cursor
{
    std::string_view in;
    bool ok{true};
    uint32_t u(size_t n)
    {
        if (in.size() < n)
        {
            ok = false;
            return 0;
        }
        uint32_t v = 0;
        for (size_t i = 0; i < n; ++i)
            v = v << 8 | static_cast<uint8_t>(in[i]);
        in.remove_prefix(n);
        return v;
    }
    std::string_view bytes(size_t n)
    {
        if (in.size() < n)
        {
            ok = false;
            return {};
        }
        const std::string_view v = in.substr(0, n);
        in.remove_prefix(n);
        return v;
    }
};

}   // namespace

std::string_view oid_krb5()
{
    static const std::string o = der::oid("1.2.840.113554.1.2.2");
    return o;
}

std::string_view oid_ms_krb5()
{
    static const std::string o = der::oid("1.2.840.48018.1.2.2");
    return o;
}

std::string_view oid_iakerb()
{
    static const std::string o = der::oid("1.3.6.1.5.2.5");
    return o;
}

std::string encode_keytab(const std::vector<keytab_entry>& entries)
{
    std::string out("\x05\x02", 2);
    for (const keytab_entry& e : entries)
    {
        const principal p = principal_of(e.principal);
        std::string rec;
        put16(rec, static_cast<uint16_t>(p.names.size()));
        counted(rec, e.realm);
        for (const std::string& n : p.names)
            counted(rec, n);
        put32(rec, static_cast<uint32_t>(p.names.size() > 1 ? nt_srv_hst : nt_principal));
        put32(rec, static_cast<uint32_t>(e.timestamp));
        rec += static_cast<char>(e.kvno & 0xff);
        put16(rec, static_cast<uint16_t>(e.k.etype));
        counted(rec, e.k.bytes);
        put32(rec, static_cast<uint32_t>(e.kvno));
        put32(out, static_cast<uint32_t>(rec.size()));
        out += rec;
    }
    return out;
}

bool decode_keytab(std::string_view bytes, std::vector<keytab_entry>& out)
{
    out.clear();
    cursor c{bytes};
    if (c.u(1) != 5 || c.u(1) != 2 || !c.ok)
        return false;
    while (!c.in.empty())
    {
        const int32_t size = static_cast<int32_t>(c.u(4));
        if (!c.ok)
            return false;
        // A negative size is a hole a deleted entry left.
        if (size < 0)
        {
            c.bytes(static_cast<size_t>(-static_cast<int64_t>(size)));
            if (!c.ok)
                return false;
            continue;
        }
        cursor e{c.bytes(static_cast<size_t>(size))};
        if (!c.ok || out.size() >= 4096)
            return false;
        keytab_entry k;
        const uint32_t n = e.u(2);
        k.realm.assign(e.bytes(e.u(2)));
        std::string name;
        // A principal is kept as its text, its names joined by '/': one whose name holds a '/' could not be written
        // back as itself (fuzz_krb5: 14 names that held slashes came back as 17 and did not read), and is skipped.
        bool slashed = false;
        for (uint32_t i = 0; i < n && e.ok && i < 16; ++i)
        {
            if (i)
                name += '/';
            const std::string_view part = e.bytes(e.u(2));
            slashed = slashed || part.find('/') != std::string_view::npos;
            name.append(part);
        }
        k.principal = std::move(name);
        e.u(4);
        k.timestamp = e.u(4);
        k.kvno = static_cast<int32_t>(e.u(1));
        k.k.etype = static_cast<int32_t>(e.u(2));
        k.k.bytes.assign(e.bytes(e.u(2)));
        // The 32-bit version, when the entry has room for it, wins over the byte.
        if (e.ok && e.in.size() >= 4)
            k.kvno = static_cast<int32_t>(e.u(4));
        if (!e.ok || n == 0 || n > 16)
            return false;
        if (slashed)
            continue;
        out.push_back(std::move(k));
    }
    return true;
}

acceptor::acceptor(std::vector<keytab_entry> keys, std::function<void(int64_t&, int32_t&)> now)
    : m_keys(std::move(keys)), m_now(std::move(now))
{
}

const keytab_entry* acceptor::key_for(const principal& sname, std::string_view realm, int32_t etype, int32_t kvno) const
{
    const std::string name = sname.text();
    const keytab_entry* best = nullptr;
    for (const keytab_entry& e : m_keys)
    {
        if (e.k.etype != etype || upper(e.realm) != upper(realm))
            continue;
        // The host part of a service name in any case, as clients write it.
        if (upper(e.principal) != upper(name))
            continue;
        if (kvno >= 0 && e.kvno != kvno)
            continue;
        if (!best || e.kvno > best->kvno)
            best = &e;
    }
    return best;
}

bool acceptor::fresh(std::string_view who, int64_t ctime, int32_t cusec, int64_t now)
{
    if (m_seen.size() > 65536)
        std::erase_if(m_seen, [now](const auto& p) { return p.second < now - 2 * skew_secs; });
    std::string k(who);
    k += '\0';
    k += std::to_string(ctime);
    k += '.';
    k += std::to_string(cusec);
    return m_seen.emplace(std::move(k), ctime).second;
}

bool acceptor::accept(std::string_view token, accepted& out, std::string& error_token, std::string& why)
{
    out = {};
    error_token.clear();
    std::string mech;
    uint16_t tok = 0;
    std::string_view msg;
    // IAKerb's last token is a Kerberos AP-REQ framed under the IAKerb mechanism, its answer under it too.
    if (!gss_unframe(token, mech, tok, msg) || (mech != oid_krb5() && mech != oid_ms_krb5() && mech != oid_iakerb()) ||
        tok != tok_ap_req)
    {
        why = "not a Kerberos AP-REQ";
        return false;
    }
    ap_req ap;
    if (!decode_ap_req(msg, ap))
    {
        why = "a malformed AP-REQ";
        return false;
    }
    int64_t now = 0;
    int32_t usec = 0;
    m_now(now, usec);
    const auto refuse = [&](int32_t code, std::string text)
    {
        krb_error e;
        e.stime = now;
        e.susec = usec;
        e.code = code;
        e.realm = ap.tkt.realm;
        e.sname = ap.tkt.sname;
        e.e_text = text;
        error_token = gss_frame(oid_krb5(), tok_error, encode_krb_error(e));
        why = std::move(text);
        return false;
    };
    const keytab_entry* ke = key_for(ap.tkt.sname, ap.tkt.realm, ap.tkt.enc.etype, ap.tkt.enc.kvno);
    if (!ke)
        ke = key_for(ap.tkt.sname, ap.tkt.realm, ap.tkt.enc.etype, -1);
    if (!ke)
        return refuse(err_s_principal_unknown, "no key for " + ap.tkt.sname.text() + "@" + ap.tkt.realm);
    std::string plain;
    enc_ticket_part tp;
    if (!decrypt(ke->k, ku_ticket, ap.tkt.enc.cipher, plain) || !decode_enc_ticket_part(plain, tp))
        return refuse(err_ap_modified, "the ticket does not decrypt under the keytab's key");
    if (tp.endtime + skew_secs < now)
        return refuse(err_tkt_expired, "the ticket expired");
    if (tp.starttime && tp.starttime - skew_secs > now)
        return refuse(err_generic, "the ticket is not valid yet");
    const key tkey{tp.key.type, tp.key.value};
    authenticator au;
    if (!decrypt(tkey, ku_ap_req_auth, ap.authenticator.cipher, plain) || !decode_authenticator(plain, au))
        return refuse(err_ap_modified, "the authenticator does not decrypt");
    if (!(au.cname == tp.cname) || upper(au.crealm) != upper(tp.crealm))
        return refuse(err_badoption, "the authenticator names another client than the ticket");
    if (au.ctime < now - skew_secs || au.ctime > now + skew_secs)
        return refuse(err_skew, "the clocks differ by more than five minutes");
    if (!fresh(tp.cname.text() + "@" + tp.crealm, au.ctime, au.cusec, now))
        return refuse(err_repeat, "a replayed authenticator");
    // RFC 4121 4.1.1: the GSS checksum (0x8003) carries the context flags.
    if (au.has_cksum && au.cksum.type == 0x8003 && au.cksum.value.size() >= 24)
    {
        const std::string& v = au.cksum.value;
        out.gss_flags = static_cast<uint32_t>(static_cast<uint8_t>(v[20])) |
                        static_cast<uint32_t>(static_cast<uint8_t>(v[21])) << 8 |
                        static_cast<uint32_t>(static_cast<uint8_t>(v[22])) << 16 |
                        static_cast<uint32_t>(static_cast<uint8_t>(v[23])) << 24;
    }
    out.crealm = tp.crealm;
    out.client = tp.cname;
    out.endtime = tp.endtime;
    out.session = au.has_subkey ? key{au.subkey.type, au.subkey.value} : tkey;
    if (!supported(out.session.etype) || out.session.bytes.size() != key_bytes(out.session.etype))
        return refuse(err_etype_nosupp, "a session key of a type not had");
    // Mutual authentication: asked by the AP options or the GSS flags (GSS_C_MUTUAL_FLAG).
    if ((ap.options & ap_mutual_required) || (out.gss_flags & 2))
    {
        enc_ap_rep_part rp;
        rp.ctime = au.ctime;
        rp.cusec = au.cusec;
        if (au.has_seq)
        {
            rp.has_seq = true;
            uint32_t s = 0;
            if (RAND_bytes(reinterpret_cast<unsigned char*>(&s), sizeof s) != 1)
                s = au.seq;
            rp.seq = s & 0x3fffffffu;
        }
        const enc_data ed{tkey.etype, -1, encrypt(tkey, ku_ap_rep_enc, encode_enc_ap_rep_part(rp))};
        out.ap_rep = gss_frame(mech == oid_iakerb() ? oid_iakerb() : oid_krb5(), tok_ap_rep, encode_ap_rep(ed));
    }
    return true;
}

}   // namespace socketley::krb5
