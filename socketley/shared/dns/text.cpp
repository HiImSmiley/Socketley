#include "text.h"

#include <arpa/inet.h>
#include <charconv>
#include <cstdio>

namespace socketley::dns
{

namespace
{

struct type_name
{
    const char* name;
    uint16_t code;
};
constexpr type_name type_names[] = {
    {"A", type::A},         {"NS", type::NS},       {"CNAME", type::CNAME}, {"SOA", type::SOA},
    {"PTR", type::PTR},     {"HINFO", type::HINFO}, {"MX", type::MX},       {"TXT", type::TXT},
    {"AAAA", type::AAAA},   {"SRV", type::SRV},     {"DNAME", type::DNAME}, {"OPT", type::OPT},
    {"DS", type::DS},       {"RRSIG", type::RRSIG}, {"NSEC", type::NSEC},   {"DNSKEY", type::DNSKEY},
    {"NSEC3", type::NSEC3}, {"NSEC3PARAM", type::NSEC3PARAM}, {"TLSA", type::TLSA}, {"SVCB", type::SVCB},
    {"HTTPS", type::HTTPS}, {"IXFR", type::IXFR},   {"AXFR", type::AXFR},   {"ANY", type::ANY},
    {"CAA", type::CAA}};

std::string hex(const uint8_t* p, size_t n)
{
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(2 * n);
    for (size_t i = 0; i < n; ++i)
    {
        out += digits[p[i] >> 4];
        out += digits[p[i] & 15];
    }
    return out;
}

// A character-string as a zone file quotes it.
void quoted(std::string& out, const uint8_t* p, size_t n)
{
    out += '"';
    for (size_t i = 0; i < n; ++i)
    {
        const uint8_t c = p[i];
        if (c == '"' || c == '\\')
        {
            out += '\\';
            out += static_cast<char>(c);
        }
        else if (c >= 0x20 && c < 0x7F)
            out += static_cast<char>(c);
        else
        {
            char e[5];
            std::snprintf(e, sizeof e, "\\%03u", c);
            out += e;
        }
    }
    out += '"';
}

}   // namespace

std::string type_text(uint16_t t)
{
    for (const auto& n : type_names)
        if (n.code == t)
            return n.name;
    return "TYPE" + std::to_string(t);
}

uint16_t type_code(std::string_view s)
{
    std::string up(s);
    for (char& c : up)
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
    for (const auto& n : type_names)
        if (up == n.name)
            return n.code;
    if (up.size() > 4 && up.starts_with("TYPE"))
    {
        uint16_t v = 0;
        const auto r = std::from_chars(up.data() + 4, up.data() + up.size(), v);
        if (r.ec == std::errc{} && r.ptr == up.data() + up.size())
            return v;
    }
    return 0;
}

std::string rcode_text(unsigned rc)
{
    static constexpr const char* names[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
    return rc < 6 ? names[rc] : std::to_string(rc);
}

std::string name_text(std::string_view wire)
{
    std::string out;
    for (size_t i = 0; i < wire.size() && wire[i];)
    {
        const size_t l = static_cast<uint8_t>(wire[i]);
        if (!out.empty())
            out += '.';
        out.append(wire.substr(i + 1, l));
        i += 1 + l;
    }
    return out.empty() ? std::string(".") : out;
}

std::string record_text(const record_reader& rr, const record_view& r)
{
    std::string out = to_text(r.owner_name());
    out += '\t';
    out += std::to_string(r.ttl);
    out += r.rclass == rclass::IN ? "\tIN\t" : "\tCLASS" + std::to_string(r.rclass) + "\t";
    out += type_text(r.type);
    out += '\t';
    out += rdata_text(rr, r);
    return out;
}

std::string rdata_text(const record_reader& rr, const record_view& r)
{
    std::string out;
    const uint8_t* rd = rr.rdata(r);
    const size_t n = r.rdlen;
    char buf[INET6_ADDRSTRLEN];
    std::string expanded;
    const bool names = expand_rdata(rr.message(), rr.size(), r.type, r.rdata_at, r.rdlen, expanded);
    // The wire names in `expanded` from `at`, one, as text.
    const auto take_name = [&](size_t& at) {
        size_t i = at;
        while (i < expanded.size() && expanded[i])
            i += 1 + static_cast<uint8_t>(expanded[i]);
        const std::string t = to_text(std::string_view(expanded).substr(at, i + 1 - at));
        at = i + 1;
        return t;
    };
    const auto* ex = reinterpret_cast<const uint8_t*>(expanded.data());
    if (r.type == type::A && n == 4 && ::inet_ntop(AF_INET, rd, buf, sizeof buf))
        out += buf;
    else if (r.type == type::AAAA && n == 16 && ::inet_ntop(AF_INET6, rd, buf, sizeof buf))
        out += buf;
    else if ((r.type == type::NS || r.type == type::CNAME || r.type == type::PTR || r.type == type::DNAME) && names)
    {
        size_t at = 0;
        out += take_name(at);
    }
    else if (r.type == type::MX && names && expanded.size() > 2)
    {
        size_t at = 2;
        out += std::to_string(rd16(ex)) + " " + take_name(at);
    }
    else if (r.type == type::SRV && names && expanded.size() > 6)
    {
        size_t at = 6;
        out += std::to_string(rd16(ex)) + " " + std::to_string(rd16(ex + 2)) + " " + std::to_string(rd16(ex + 4)) +
               " " + take_name(at);
    }
    else if (r.type == type::SOA && names)
    {
        size_t at = 0;
        out += take_name(at);
        out += ' ';
        out += take_name(at);
        for (int i = 0; i < 5 && at + 4 <= expanded.size(); ++i, at += 4)
            out += " " + std::to_string(rd32(ex + at));
    }
    else if (r.type == type::TXT)
    {
        for (size_t i = 0; i < n;)
        {
            const size_t l = std::min<size_t>(rd[i], n - i - 1);
            if (i)
                out += ' ';
            quoted(out, rd + i + 1, l);
            i += 1 + l;
        }
    }
    else if (r.type == type::DS && n >= 4)
        out += std::to_string(rd16(rd)) + " " + std::to_string(rd[2]) + " " + std::to_string(rd[3]) + " " +
               hex(rd + 4, n - 4);
    else
        out += "\\# " + std::to_string(n) + (n ? " " + hex(rd, n) : std::string());
    return out;
}

bool ede_of(const uint8_t* msg, size_t len, uint16_t& code, std::string& text)
{
    record_reader rr(msg, len);
    record_view r;
    while (rr.next(r))
    {
        if (r.type != type::OPT)
            continue;
        const uint8_t* p = rr.rdata(r);
        for (size_t i = 0; i + 4 <= r.rdlen;)
        {
            const uint16_t opt = rd16(p + i), olen = rd16(p + i + 2);
            if (i + 4 + olen > r.rdlen)
                break;
            if (opt == 15 && olen >= 2)
            {
                code = rd16(p + i + 4);
                text.assign(reinterpret_cast<const char*>(p + i + 6), olen - 2);
                return true;
            }
            i += 4 + olen;
        }
    }
    return false;
}

}   // namespace socketley::dns
