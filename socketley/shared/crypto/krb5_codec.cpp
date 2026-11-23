#include "krb5_codec.h"

#include <array>
#include <cstdio>
#include <ctime>
#include <optional>

#include "../util/der.h"

namespace socketley::krb5
{

namespace
{

constexpr uint8_t gstring = 0x1B, utf8string = 0x0C, ia5string = 0x16, gtime = 0x18;
// Nothing a Kerberos message holds is longer: a ticket's authorization data, a long name list.
constexpr size_t max_list = 256;

// ─── Writing ────────────────────────────────────────────────────────────────

std::string ctx(uint8_t n, std::string_view inner)
{
    return der::tlv(der::context(n), inner);
}

std::string seq(std::string_view inner)
{
    return der::tlv(der::sequence, inner);
}

std::string app(uint8_t n, std::string_view inner)
{
    return der::tlv(static_cast<uint8_t>(0x60 | n), inner);
}

// A signed INTEGER's contents: the fewest bytes two's complement takes.
std::string int_contents(int64_t v)
{
    std::string out;
    for (int i = 7; i >= 0; --i)
        out += static_cast<char>((static_cast<uint64_t>(v) >> (8 * i)) & 0xff);
    size_t at = 0;
    while (at + 1 < out.size() &&
           ((out[at] == '\0' && !(static_cast<uint8_t>(out[at + 1]) & 0x80)) ||
            (out[at] == '\xff' && (static_cast<uint8_t>(out[at + 1]) & 0x80))))
        ++at;
    return out.substr(at);
}

std::string int_v(int64_t v)
{
    return der::tlv(der::integer, int_contents(v));
}

std::string octs(std::string_view s)
{
    return der::tlv(der::octets, s);
}

std::string kstr(std::string_view s)
{
    return der::tlv(gstring, s);
}

std::string ktime(int64_t t)
{
    return der::tlv(gtime, kerberos_time(t));
}

std::string kflags(uint32_t f)
{
    std::string v(1, '\0');
    for (int i = 3; i >= 0; --i)
        v += static_cast<char>((f >> (8 * i)) & 0xff);
    return der::tlv(der::bit_string, v);
}

std::string principal_v(const principal& p)
{
    std::string names;
    for (const std::string& n : p.names)
        names += kstr(n);
    return seq(ctx(0, int_v(p.type)) + ctx(1, seq(names)));
}

std::string key_v(const enc_key& k)
{
    return seq(ctx(0, int_v(k.type)) + ctx(1, octs(k.value)));
}

std::string checksum_v(const checksum_data& c)
{
    return seq(ctx(0, int_v(c.type)) + ctx(1, octs(c.value)));
}

std::string pa_list_v(const std::vector<pa_data>& pa)
{
    std::string items;
    for (const pa_data& p : pa)
        items += seq(ctx(1, int_v(p.type)) + ctx(2, octs(p.value)));
    return seq(items);
}

// ─── Reading ────────────────────────────────────────────────────────────────

// A SEQUENCE's [n] fields, each at most once and in ascending order, nothing else in it.
struct fields
{
    std::array<std::optional<std::string_view>, 16> f;
    std::optional<std::string_view>& operator[](size_t i) { return f[i]; }
};

bool fields_of(std::string_view content, fields& out)
{
    int last = -1;
    while (!content.empty())
    {
        uint8_t tag = 0;
        std::string_view v;
        if (!der::take(content, tag, v) || (tag & 0xE0) != 0xA0)
            return false;
        const int n = tag & 0x1F;
        if (n <= last || n >= 16)
            return false;
        last = n;
        out[static_cast<size_t>(n)] = v;
    }
    return true;
}

// The one element a context field holds, of tag `want`.
bool one(std::string_view field, uint8_t want, std::string_view& content)
{
    uint8_t tag = 0;
    return der::take(field, tag, content) && tag == want && field.empty();
}

bool get_int(std::string_view field, int64_t& out)
{
    std::string_view c;
    if (!one(field, der::integer, c) || c.empty() || c.size() > 8)
        return false;
    // Minimal encoding is not insisted on: some clients pad a nonce.
    int64_t v = (static_cast<uint8_t>(c[0]) & 0x80) ? -1 : 0;
    for (const char ch : c)
        v = static_cast<int64_t>(static_cast<uint64_t>(v) << 8 | static_cast<uint8_t>(ch));
    out = v;
    return true;
}

bool get_i32(std::string_view field, int32_t& out)
{
    int64_t v = 0;
    if (!get_int(field, v) || v < INT32_MIN || v > INT32_MAX)
        return false;
    out = static_cast<int32_t>(v);
    return true;
}

bool get_u32(std::string_view field, uint32_t& out)
{
    int64_t v = 0;
    if (!get_int(field, v))
        return false;
    // A nonce or a sequence number a client wrote as a negative Int32 is the same 32 bits.
    if (v < INT32_MIN || v > static_cast<int64_t>(UINT32_MAX))
        return false;
    out = static_cast<uint32_t>(v);
    return true;
}

bool get_str(std::string_view field, std::string& out)
{
    uint8_t tag = 0;
    std::string_view c;
    if (!der::take(field, tag, c) || !field.empty() ||
        (tag != gstring && tag != utf8string && tag != ia5string))
        return false;
    out.assign(c);
    return true;
}

bool get_octs(std::string_view field, std::string& out)
{
    std::string_view c;
    if (!one(field, der::octets, c))
        return false;
    out.assign(c);
    return true;
}

bool get_time(std::string_view field, int64_t& out)
{
    std::string_view c;
    return one(field, gtime, c) && parse_kerberos_time(c, out);
}

bool get_flags(std::string_view field, uint32_t& out)
{
    std::string_view c;
    if (!one(field, der::bit_string, c) || c.empty() || c.size() > 9)
        return false;
    // The first 32 bits, MSB first; a shorter string is padded, a longer one's rest ignored.
    uint32_t v = 0;
    for (size_t i = 0; i < 4; ++i)
        v = v << 8 | (i + 1 < c.size() ? static_cast<uint8_t>(c[i + 1]) : 0u);
    out = v;
    return true;
}

bool get_seq(std::string_view field, fields& out)
{
    std::string_view c;
    return one(field, der::sequence, c) && fields_of(c, out);
}

bool get_principal(std::string_view field, principal& out)
{
    fields f;
    if (!get_seq(field, f) || !f[0] || !f[1] || !get_i32(*f[0], out.type))
        return false;
    std::string_view list;
    if (!one(*f[1], der::sequence, list))
        return false;
    out.names.clear();
    while (!list.empty())
    {
        uint8_t tag = 0;
        std::string_view c;
        if (!der::take(list, tag, c) || (tag != gstring && tag != utf8string && tag != ia5string) ||
            out.names.size() >= 16)
            return false;
        out.names.emplace_back(c);
    }
    return !out.names.empty();
}

bool get_key(std::string_view field, enc_key& out)
{
    fields f;
    return get_seq(field, f) && f[0] && f[1] && get_i32(*f[0], out.type) && get_octs(*f[1], out.value);
}

bool get_checksum(std::string_view field, checksum_data& out)
{
    fields f;
    return get_seq(field, f) && f[0] && f[1] && get_i32(*f[0], out.type) && get_octs(*f[1], out.value);
}

bool get_enc_data(std::string_view field, enc_data& out)
{
    fields f;
    if (!get_seq(field, f) || !f[0] || !f[2] || !get_i32(*f[0], out.etype) || !get_octs(*f[2], out.cipher))
        return false;
    out.kvno = -1;
    return !f[1] || get_i32(*f[1], out.kvno);
}

bool get_pa_list(std::string_view field, std::vector<pa_data>& out)
{
    std::string_view list;
    if (!one(field, der::sequence, list))
        return false;
    out.clear();
    while (!list.empty())
    {
        uint8_t tag = 0;
        std::string_view c;
        fields f;
        pa_data p;
        if (!der::take(list, tag, c) || tag != der::sequence || !fields_of(c, f) || !f[1] || !f[2] ||
            !get_i32(*f[1], p.type) || !get_octs(*f[2], p.value) || out.size() >= max_list)
            return false;
        out.push_back(std::move(p));
    }
    return true;
}

// The [APPLICATION n] element `der` is whole, its content.
bool get_app(std::string_view der, uint8_t n, std::string_view& content)
{
    uint8_t tag = 0;
    return der::take(der, tag, content) && tag == (0x60 | n) && der.empty();
}

bool get_ticket_field(std::string_view field, ticket& out)
{
    // The field holds the Ticket whole: what it is, kept as it came.
    std::string_view rest = field, c;
    uint8_t tag = 0;
    if (!der::take(rest, tag, c) || !rest.empty())
        return false;
    return decode_ticket(field, out);
}

}   // namespace

// ─── Names and times ────────────────────────────────────────────────────────

std::string principal::text() const
{
    std::string out;
    for (const std::string& n : names)
    {
        if (!out.empty())
            out += '/';
        out += n;
    }
    return out;
}

principal principal_of(std::string_view text, int32_t type)
{
    principal p;
    p.type = type;
    for (size_t at = 0; at <= text.size();)
    {
        const size_t slash = std::min(text.find('/', at), text.size());
        p.names.emplace_back(text.substr(at, slash - at));
        at = slash + 1;
    }
    return p;
}

std::string kerberos_time(int64_t secs)
{
    const time_t t = static_cast<time_t>(secs < 0 ? 0 : secs);
    tm g{};
    gmtime_r(&t, &g);
    char b[32];
    std::snprintf(b, sizeof b, "%04d%02d%02d%02d%02d%02dZ", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour,
                  g.tm_min, g.tm_sec);
    return b;
}

bool parse_kerberos_time(std::string_view s, int64_t& secs)
{
    if (s.size() != 15 || s[14] != 'Z')
        return false;
    for (size_t i = 0; i < 14; ++i)
        if (s[i] < '0' || s[i] > '9')
            return false;
    const auto num = [&s](size_t at, size_t n)
    {
        int v = 0;
        for (size_t i = 0; i < n; ++i)
            v = v * 10 + (s[at + i] - '0');
        return v;
    };
    tm g{};
    g.tm_year = num(0, 4) - 1900;
    g.tm_mon = num(4, 2) - 1;
    g.tm_mday = num(6, 2);
    g.tm_hour = num(8, 2);
    g.tm_min = num(10, 2);
    g.tm_sec = num(12, 2);
    // A time of 1970 or later that was (no 31st of April, no leap second): what kerberos_time writes again.
    static constexpr int month_days[12] = {31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const int year = g.tm_year + 1900;
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (year < 1970 || g.tm_mon < 0 || g.tm_mon > 11 || g.tm_mday < 1 || g.tm_mday > month_days[g.tm_mon] ||
        (g.tm_mon == 1 && g.tm_mday == 29 && !leap) || g.tm_hour > 23 || g.tm_min > 59 || g.tm_sec > 59)
        return false;
    secs = static_cast<int64_t>(timegm(&g));
    return true;
}

// ─── KDC ────────────────────────────────────────────────────────────────────

bool decode_kdc_req(std::string_view input, kdc_req& out)
{
    out = {};
    const int a = application_of(input);
    if (a != msg_as_req && a != msg_tgs_req)
        return false;
    std::string_view c;
    fields f;
    if (!get_app(input, static_cast<uint8_t>(a), c) || !get_seq(c, f) || !f[1] || !f[2] || !f[4])
        return false;
    int32_t pvno = 0;
    if (!get_i32(*f[1], pvno) || pvno != 5 || !get_i32(*f[2], out.msg_type) || out.msg_type != a)
        return false;
    if (f[3] && !get_pa_list(*f[3], out.padata))
        return false;
    // The body, kept as its bytes for a TGS request's checksum.
    std::string_view body = *f[4], bc;
    uint8_t tag = 0;
    {
        std::string_view probe = body;
        if (!der::take(probe, tag, bc) || tag != der::sequence || !probe.empty())
            return false;
    }
    out.body_raw.assign(body);
    fields b;
    if (!fields_of(bc, b) || !b[0] || !b[2] || !b[5] || !b[7] || !b[8])
        return false;
    if (!get_flags(*b[0], out.options) || !get_str(*b[2], out.realm) || !get_time(*b[5], out.till) ||
        !get_u32(*b[7], out.nonce))
        return false;
    if (b[1] && !(out.has_cname = get_principal(*b[1], out.cname)))
        return false;
    if (b[3] && !(out.has_sname = get_principal(*b[3], out.sname)))
        return false;
    if (b[4] && !get_time(*b[4], out.from))
        return false;
    if (b[6] && !get_time(*b[6], out.rtime))
        return false;
    std::string_view et;
    if (!one(*b[8], der::sequence, et))
        return false;
    while (!et.empty())
    {
        std::string_view ic;
        int64_t v = 0;
        if (!der::take(et, tag, ic) || tag != der::integer || out.etypes.size() >= 64)
            return false;
        const std::string one_int = der::tlv(der::integer, ic);
        if (!get_int(one_int, v) || v < INT32_MIN || v > INT32_MAX)
            return false;
        out.etypes.push_back(static_cast<int32_t>(v));
    }
    if (b[11])
    {
        std::string_view list;
        if (!one(*b[11], der::sequence, list))
            return false;
        while (!list.empty())
        {
            std::string_view tc;
            std::string_view before = list;
            if (!der::take(list, tag, tc) || out.additional.size() >= 4)
                return false;
            ticket t;
            if (!decode_ticket(before.substr(0, before.size() - list.size()), t))
                return false;
            out.additional.push_back(std::move(t));
        }
    }
    return true;
}

std::string encode_kdc_req(const kdc_req& r)
{
    std::string body = ctx(0, kflags(r.options));
    if (r.has_cname)
        body += ctx(1, principal_v(r.cname));
    body += ctx(2, kstr(r.realm));
    if (r.has_sname)
        body += ctx(3, principal_v(r.sname));
    if (r.from)
        body += ctx(4, ktime(r.from));
    body += ctx(5, ktime(r.till));
    if (r.rtime)
        body += ctx(6, ktime(r.rtime));
    body += ctx(7, int_v(r.nonce));
    std::string et;
    for (const int32_t e : r.etypes)
        et += int_v(e);
    body += ctx(8, seq(et));
    if (!r.additional.empty())
    {
        std::string ts;
        for (const ticket& t : r.additional)
            ts += t.raw.empty() ? encode_ticket(t) : t.raw;
        body += ctx(11, seq(ts));
    }
    std::string inner = ctx(1, int_v(5)) + ctx(2, int_v(r.msg_type));
    if (!r.padata.empty())
        inner += ctx(3, pa_list_v(r.padata));
    inner += ctx(4, seq(body));
    return app(static_cast<uint8_t>(r.msg_type), seq(inner));
}

std::string encode_kdc_rep(const kdc_rep& r)
{
    std::string inner = ctx(0, int_v(5)) + ctx(1, int_v(r.msg_type));
    if (!r.padata.empty())
        inner += ctx(2, pa_list_v(r.padata));
    inner += ctx(3, kstr(r.crealm));
    inner += ctx(4, principal_v(r.cname));
    inner += ctx(5, r.tkt.raw.empty() ? encode_ticket(r.tkt) : r.tkt.raw);
    inner += ctx(6, encode_enc_data(r.enc));
    return app(static_cast<uint8_t>(r.msg_type), seq(inner));
}

bool decode_kdc_rep(std::string_view input, kdc_rep& out)
{
    out = {};
    const int a = application_of(input);
    if (a != msg_as_rep && a != msg_tgs_rep)
        return false;
    std::string_view c;
    fields f;
    int32_t pvno = 0;
    if (!get_app(input, static_cast<uint8_t>(a), c) || !get_seq(c, f) || !f[0] || !f[1] || !f[3] || !f[4] || !f[5] ||
        !f[6] || !get_i32(*f[0], pvno) || pvno != 5 || !get_i32(*f[1], out.msg_type) || out.msg_type != a)
        return false;
    if (f[2] && !get_pa_list(*f[2], out.padata))
        return false;
    return get_str(*f[3], out.crealm) && get_principal(*f[4], out.cname) && get_ticket_field(*f[5], out.tkt) &&
           get_enc_data(*f[6], out.enc);
}

std::string encode_enc_kdc_rep_part(const enc_kdc_rep_part& p)
{
    std::string inner = ctx(0, key_v(p.key));
    // LastReq: one entry, type 0 (none in particular).
    inner += ctx(1, seq(seq(ctx(0, int_v(0)) + ctx(1, ktime(p.last_req ? p.last_req : p.authtime)))));
    inner += ctx(2, int_v(p.nonce));
    inner += ctx(4, kflags(p.flags));
    inner += ctx(5, ktime(p.authtime));
    if (p.starttime)
        inner += ctx(6, ktime(p.starttime));
    inner += ctx(7, ktime(p.endtime));
    if (p.renew_till)
        inner += ctx(8, ktime(p.renew_till));
    inner += ctx(9, kstr(p.srealm));
    inner += ctx(10, principal_v(p.sname));
    if (!p.enc_padata.empty())
        inner += ctx(12, pa_list_v(p.enc_padata));
    return app(static_cast<uint8_t>(p.app), seq(inner));
}

bool decode_enc_kdc_rep_part(std::string_view input, enc_kdc_rep_part& out)
{
    out = {};
    out.app = application_of(input);
    // MIT and Heimdal clients send 25 for a TGS reply too, which the RFC lets a reader take.
    if (out.app != 25 && out.app != 26)
        return false;
    std::string_view c;
    fields f;
    if (!get_app(input, static_cast<uint8_t>(out.app), c) || !get_seq(c, f) || !f[0] || !f[2] || !f[4] || !f[5] ||
        !f[7] || !f[9] || !f[10])
        return false;
    if (!get_key(*f[0], out.key) || !get_u32(*f[2], out.nonce) || !get_flags(*f[4], out.flags) ||
        !get_time(*f[5], out.authtime) || !get_time(*f[7], out.endtime) || !get_str(*f[9], out.srealm) ||
        !get_principal(*f[10], out.sname))
        return false;
    if (f[6] && !get_time(*f[6], out.starttime))
        return false;
    if (f[8] && !get_time(*f[8], out.renew_till))
        return false;
    if (f[12] && !get_pa_list(*f[12], out.enc_padata))
        return false;
    return true;
}

std::string encode_ticket(const ticket& t)
{
    return app(1, seq(ctx(0, int_v(5)) + ctx(1, kstr(t.realm)) + ctx(2, principal_v(t.sname)) +
                      ctx(3, encode_enc_data(t.enc))));
}

bool decode_ticket(std::string_view input, ticket& out)
{
    out = {};
    std::string_view c;
    fields f;
    int32_t vno = 0;
    if (!get_app(input, 1, c) || !get_seq(c, f) || !f[0] || !f[1] || !f[2] || !f[3] || !get_i32(*f[0], vno) || vno != 5)
        return false;
    if (!get_str(*f[1], out.realm) || !get_principal(*f[2], out.sname) || !get_enc_data(*f[3], out.enc))
        return false;
    out.raw.assign(input);
    return true;
}

std::string encode_enc_ticket_part(const enc_ticket_part& p)
{
    std::string inner = ctx(0, kflags(p.flags)) + ctx(1, key_v(p.key)) + ctx(2, kstr(p.crealm)) +
                        ctx(3, principal_v(p.cname));
    // No realm was crossed.
    inner += ctx(4, seq(ctx(0, int_v(1)) + ctx(1, octs({}))));
    inner += ctx(5, ktime(p.authtime));
    if (p.starttime)
        inner += ctx(6, ktime(p.starttime));
    inner += ctx(7, ktime(p.endtime));
    if (p.renew_till)
        inner += ctx(8, ktime(p.renew_till));
    return app(3, seq(inner));
}

bool decode_enc_ticket_part(std::string_view input, enc_ticket_part& out)
{
    out = {};
    std::string_view c;
    fields f;
    if (!get_app(input, 3, c) || !get_seq(c, f) || !f[0] || !f[1] || !f[2] || !f[3] || !f[4] || !f[5] || !f[7])
        return false;
    if (!get_flags(*f[0], out.flags) || !get_key(*f[1], out.key) || !get_str(*f[2], out.crealm) ||
        !get_principal(*f[3], out.cname) || !get_time(*f[5], out.authtime) || !get_time(*f[7], out.endtime))
        return false;
    if (f[6] && !get_time(*f[6], out.starttime))
        return false;
    if (f[8] && !get_time(*f[8], out.renew_till))
        return false;
    return true;
}

std::string encode_krb_error(const krb_error& e)
{
    std::string inner = ctx(0, int_v(5)) + ctx(1, int_v(msg_error));
    inner += ctx(4, ktime(e.stime));
    inner += ctx(5, int_v(e.susec));
    inner += ctx(6, int_v(e.code));
    if (!e.crealm.empty())
        inner += ctx(7, kstr(e.crealm));
    if (e.has_cname)
        inner += ctx(8, principal_v(e.cname));
    inner += ctx(9, kstr(e.realm));
    inner += ctx(10, principal_v(e.sname));
    if (!e.e_text.empty())
        inner += ctx(11, kstr(e.e_text));
    if (!e.e_data.empty())
        inner += ctx(12, octs(e.e_data));
    return app(30, seq(inner));
}

bool decode_krb_error(std::string_view input, krb_error& out)
{
    out = {};
    std::string_view c;
    fields f;
    int32_t pvno = 0, type = 0;
    if (!get_app(input, 30, c) || !get_seq(c, f) || !f[0] || !f[1] || !f[4] || !f[5] || !f[6] || !f[9] || !f[10] ||
        !get_i32(*f[0], pvno) || pvno != 5 || !get_i32(*f[1], type) || type != msg_error)
        return false;
    if (!get_time(*f[4], out.stime) || !get_i32(*f[5], out.susec) || !get_i32(*f[6], out.code) ||
        !get_str(*f[9], out.realm) || !get_principal(*f[10], out.sname))
        return false;
    if (f[7] && !get_str(*f[7], out.crealm))
        return false;
    if (f[8] && !(out.has_cname = get_principal(*f[8], out.cname)))
        return false;
    if (f[11] && !get_str(*f[11], out.e_text))
        return false;
    if (f[12] && !get_octs(*f[12], out.e_data))
        return false;
    return true;
}

std::string encode_etype_info2(const std::vector<etype_info2_entry>& entries)
{
    std::string items;
    for (const etype_info2_entry& e : entries)
    {
        std::string inner = ctx(0, int_v(e.etype));
        if (e.has_salt)
            inner += ctx(1, kstr(e.salt));
        if (!e.s2kparams.empty())
            inner += ctx(2, octs(e.s2kparams));
        items += seq(inner);
    }
    return seq(items);
}

bool decode_etype_info2(std::string_view input, std::vector<etype_info2_entry>& out)
{
    out.clear();
    std::string_view list;
    uint8_t tag = 0;
    if (!der::take(input, tag, list) || tag != der::sequence || !input.empty())
        return false;
    while (!list.empty())
    {
        std::string_view c;
        fields f;
        etype_info2_entry e;
        if (!der::take(list, tag, c) || tag != der::sequence || !fields_of(c, f) || !f[0] || !get_i32(*f[0], e.etype) ||
            out.size() >= 16)
            return false;
        if (f[1] && !(e.has_salt = get_str(*f[1], e.salt)))
            return false;
        if (f[2] && !get_octs(*f[2], e.s2kparams))
            return false;
        out.push_back(std::move(e));
    }
    return true;
}

std::string encode_pa_enc_ts(const pa_enc_ts& t)
{
    std::string inner = ctx(0, ktime(t.time));
    if (t.has_usec)
        inner += ctx(1, int_v(t.usec));
    return seq(inner);
}

bool decode_pa_enc_ts(std::string_view input, pa_enc_ts& out)
{
    out = {};
    std::string_view c;
    fields f;
    uint8_t tag = 0;
    if (!der::take(input, tag, c) || tag != der::sequence || !input.empty() || !fields_of(c, f) || !f[0] ||
        !get_time(*f[0], out.time))
        return false;
    if (f[1] && !(out.has_usec = get_i32(*f[1], out.usec)))
        return false;
    return true;
}

std::string encode_enc_data(const enc_data& d)
{
    std::string inner = ctx(0, int_v(d.etype));
    if (d.kvno >= 0)
        inner += ctx(1, int_v(d.kvno));
    inner += ctx(2, octs(d.cipher));
    return seq(inner);
}

bool decode_enc_data(std::string_view input, enc_data& out)
{
    return get_enc_data(input, out);
}

std::string encode_pa_list(const std::vector<pa_data>& pa)
{
    return pa_list_v(pa);
}

// ─── Acceptor ───────────────────────────────────────────────────────────────

bool decode_ap_req(std::string_view input, ap_req& out)
{
    out = {};
    std::string_view c;
    fields f;
    int32_t pvno = 0, type = 0;
    if (!get_app(input, 14, c) || !get_seq(c, f) || !f[0] || !f[1] || !f[2] || !f[3] || !f[4] ||
        !get_i32(*f[0], pvno) || pvno != 5 || !get_i32(*f[1], type) || type != msg_ap_req)
        return false;
    return get_flags(*f[2], out.options) && get_ticket_field(*f[3], out.tkt) && get_enc_data(*f[4], out.authenticator);
}

std::string encode_ap_req(const ap_req& r)
{
    return app(14, seq(ctx(0, int_v(5)) + ctx(1, int_v(msg_ap_req)) + ctx(2, kflags(r.options)) +
                       ctx(3, r.tkt.raw.empty() ? encode_ticket(r.tkt) : r.tkt.raw) +
                       ctx(4, encode_enc_data(r.authenticator))));
}

bool decode_authenticator(std::string_view input, authenticator& out)
{
    out = {};
    std::string_view c;
    fields f;
    int32_t vno = 0;
    if (!get_app(input, 2, c) || !get_seq(c, f) || !f[0] || !f[1] || !f[2] || !f[4] || !f[5] || !get_i32(*f[0], vno) ||
        vno != 5)
        return false;
    if (!get_str(*f[1], out.crealm) || !get_principal(*f[2], out.cname) || !get_i32(*f[4], out.cusec) ||
        !get_time(*f[5], out.ctime))
        return false;
    if (f[3] && !(out.has_cksum = get_checksum(*f[3], out.cksum)))
        return false;
    if (f[6] && !(out.has_subkey = get_key(*f[6], out.subkey)))
        return false;
    if (f[7] && !(out.has_seq = get_u32(*f[7], out.seq)))
        return false;
    return true;
}

std::string encode_authenticator(const authenticator& a)
{
    std::string inner = ctx(0, int_v(5)) + ctx(1, kstr(a.crealm)) + ctx(2, principal_v(a.cname));
    if (a.has_cksum)
        inner += ctx(3, checksum_v(a.cksum));
    inner += ctx(4, int_v(a.cusec));
    inner += ctx(5, ktime(a.ctime));
    if (a.has_subkey)
        inner += ctx(6, key_v(a.subkey));
    if (a.has_seq)
        inner += ctx(7, int_v(a.seq));
    return app(2, seq(inner));
}

std::string encode_ap_rep(const enc_data& enc)
{
    return app(15, seq(ctx(0, int_v(5)) + ctx(1, int_v(msg_ap_rep)) + ctx(2, encode_enc_data(enc))));
}

bool decode_ap_rep(std::string_view input, enc_data& out)
{
    std::string_view c;
    fields f;
    int32_t pvno = 0, type = 0;
    return get_app(input, 15, c) && get_seq(c, f) && f[0] && f[1] && f[2] && get_i32(*f[0], pvno) && pvno == 5 &&
           get_i32(*f[1], type) && type == msg_ap_rep && get_enc_data(*f[2], out);
}

std::string encode_enc_ap_rep_part(const enc_ap_rep_part& p)
{
    std::string inner = ctx(0, ktime(p.ctime)) + ctx(1, int_v(p.cusec));
    if (p.has_subkey)
        inner += ctx(2, key_v(p.subkey));
    if (p.has_seq)
        inner += ctx(3, int_v(p.seq));
    return app(27, seq(inner));
}

bool decode_enc_ap_rep_part(std::string_view input, enc_ap_rep_part& out)
{
    out = {};
    std::string_view c;
    fields f;
    if (!get_app(input, 27, c) || !get_seq(c, f) || !f[0] || !f[1] || !get_time(*f[0], out.ctime) ||
        !get_i32(*f[1], out.cusec))
        return false;
    if (f[2] && !(out.has_subkey = get_key(*f[2], out.subkey)))
        return false;
    if (f[3] && !(out.has_seq = get_u32(*f[3], out.seq)))
        return false;
    return true;
}

int application_of(std::string_view der)
{
    if (der.empty())
        return -1;
    const uint8_t t = static_cast<uint8_t>(der[0]);
    return (t & 0xE0) == 0x60 && (t & 0x1F) != 0x1F ? (t & 0x1F) : -1;
}

std::string gss_frame(std::string_view mech_oid_contents, uint16_t tok_id, std::string_view message)
{
    std::string inner = der::tlv(der::oid_tag, mech_oid_contents);
    inner += static_cast<char>(tok_id >> 8);
    inner += static_cast<char>(tok_id & 0xff);
    inner += message;
    return der::tlv(0x60, inner);
}

bool gss_unframe(std::string_view token, std::string& mech_oid_contents, uint16_t& tok_id, std::string_view& message)
{
    std::string_view c, oid;
    uint8_t tag = 0;
    if (!der::take(token, tag, c) || tag != 0x60 || !token.empty() || !der::take(c, tag, oid) || tag != der::oid_tag ||
        c.size() < 2)
        return false;
    mech_oid_contents.assign(oid);
    tok_id = static_cast<uint16_t>(static_cast<uint8_t>(c[0]) << 8 | static_cast<uint8_t>(c[1]));
    message = c.substr(2);
    return true;
}

}   // namespace socketley::krb5
