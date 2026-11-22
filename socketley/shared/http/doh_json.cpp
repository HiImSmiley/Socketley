#include "doh_json.h"

#include "../dns/text.h"
#include "../dns/wire.h"
#include "../json/json_escape.h"
#include "../util/number_parse.h"

#include <cstring>

namespace socketley::http::doh_json
{

namespace
{

// The value of `key` in a query string, percent-decoded and with '+' as a space; false when it is not there.
bool param(std::string_view qs, std::string_view key, std::string& out)
{
    while (!qs.empty())
    {
        const size_t amp = qs.find('&');
        const std::string_view pair = qs.substr(0, amp);
        if (pair.size() >= key.size() + 1 && pair.substr(0, key.size()) == key && pair[key.size()] == '=')
        {
            const std::string_view v = pair.substr(key.size() + 1);
            out.clear();
            for (size_t i = 0; i < v.size(); ++i)
            {
                const auto hexval = [](char c) -> int {
                    return c >= '0' && c <= '9' ? c - '0'
                           : c >= 'a' && c <= 'f' ? c - 'a' + 10
                           : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                                  : -1;
                };
                if (v[i] == '%' && i + 2 < v.size() && hexval(v[i + 1]) >= 0 && hexval(v[i + 2]) >= 0)
                {
                    out.push_back(static_cast<char>(hexval(v[i + 1]) * 16 + hexval(v[i + 2])));
                    i += 2;
                }
                else
                    out.push_back(v[i] == '+' ? ' ' : v[i]);
            }
            return true;
        }
        if (amp == std::string_view::npos)
            break;
        qs.remove_prefix(amp + 1);
    }
    return false;
}

bool truthy(std::string_view v)
{
    return v == "1" || v == "true";
}

}   // namespace

bool wanted(std::string_view query_string, std::string_view accept)
{
    std::string v;
    if (param(query_string, "name", v) && !param(query_string, "dns", v))
        return true;
    // Accept's list, each type before its parameters.
    while (!accept.empty())
    {
        const size_t comma = accept.find(',');
        std::string_view t = accept.substr(0, comma);
        t = t.substr(0, t.find(';'));
        while (!t.empty() && (t.front() == ' ' || t.front() == '\t'))
            t.remove_prefix(1);
        while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
            t.remove_suffix(1);
        if (t.size() == media_type.size() && ::strncasecmp(t.data(), media_type.data(), t.size()) == 0)
            return true;
        if (comma == std::string_view::npos)
            break;
        accept.remove_prefix(comma + 1);
    }
    return false;
}

int take_query(std::string_view query_string, std::string& msg, std::string& name, uint16_t& qtype)
{
    std::string text, wire;
    if (!param(query_string, "name", text) || text.empty() || text.size() > 1024)
        return 400;
    // A name in presentation form, absolute whether or not it ends in a dot.
    if (text.back() != '.')
        text.push_back('.');
    if (!dns::name_from_text(text, {}, wire))
        return 400;
    qtype = dns::type::A;
    if (std::string t; param(query_string, "type", t) && !t.empty())
    {
        uint32_t n = 0;
        if (socketley::parse_whole(t, n))
        {
            if (n == 0 || n > 65535)
                return 400;
            qtype = static_cast<uint16_t>(n);
        }
        else if ((qtype = dns::type_code(t)) == 0)
            return 400;
    }
    std::string v;
    const bool want_do = param(query_string, "do", v) && truthy(v);
    const bool cd = param(query_string, "cd", v) && truthy(v);

    msg.assign(dns::header_len, '\0');
    auto* h = reinterpret_cast<uint8_t*>(msg.data());
    // RD, and AD to be told whether it validated (RFC 6840 5.7); CD when asked.
    dns::wr16(h + 2, static_cast<uint16_t>(0x0100 | 0x0020 | (cd ? 0x0010 : 0)));
    dns::wr16(h + 4, 1);
    dns::wr16(h + 10, 1);
    msg += wire;
    uint8_t tail[4 + 11] = {};
    dns::wr16(tail, qtype);
    dns::wr16(tail + 2, dns::rclass::IN);
    // The OPT record: root owner, type 41, the payload size in its class, DO in its TTL's flags.
    tail[4] = 0;
    dns::wr16(tail + 5, dns::type::OPT);
    dns::wr16(tail + 7, dns::udp_payload);
    dns::wr32(tail + 9, want_do ? 0x8000u : 0u);
    msg.append(reinterpret_cast<const char*>(tail), sizeof tail);
    // rdlen 0 is the last two bytes of `tail`, which the OPT record ends with.
    name = dns::to_text(wire);
    return 0;
}

std::string answer(const uint8_t* msg, size_t len, std::string_view name, uint16_t qtype)
{
    std::string o;
    o.reserve(256);
    dns::record_reader rr(msg, len);
    const bool reads = len >= dns::header_len && rr.ok();
    const uint16_t flags = reads ? dns::rd16(msg + 2) : 0;
    const auto flag = [&](const char* key, uint16_t bit) {
        o += ",\"";
        o += key;
        o += (flags & bit) ? "\":true" : "\":false";
    };
    o += "{\"Status\":";
    o += std::to_string(reads ? (flags & 0x000F) : dns::rcode::SERVFAIL);
    flag("TC", 0x0200);
    flag("RD", 0x0100);
    flag("RA", 0x0080);
    flag("AD", 0x0020);
    flag("CD", 0x0010);
    o += ",\"Question\":[{\"name\":";
    socketley::json::quote_into(o, name);
    o += ",\"type\":";
    o += std::to_string(qtype);
    o += "}]";
    if (reads)
    {
        std::string sections[2];
        dns::record_view r;
        while (rr.next(r))
        {
            if (r.section > 1)
                break;
            if (r.type == dns::type::OPT)
                continue;
            std::string& s = sections[r.section];
            s += s.empty() ? "{\"name\":" : ",{\"name\":";
            socketley::json::quote_into(s, dns::to_text(r.owner_name()));
            s += ",\"type\":";
            s += std::to_string(r.type);
            s += ",\"TTL\":";
            s += std::to_string(r.ttl);
            s += ",\"data\":";
            socketley::json::quote_into(s, dns::rdata_text(rr, r));
            s += '}';
        }
        if (!sections[0].empty())
            o += ",\"Answer\":[" + sections[0] + "]";
        if (!sections[1].empty())
            o += ",\"Authority\":[" + sections[1] + "]";
        // An extended error, as Google's Comment carries one.
        uint16_t code = 0;
        if (std::string why; dns::ede_of(msg, len, code, why))
        {
            o += ",\"Comment\":";
            socketley::json::quote_into(o, "EDE " + std::to_string(code) + (why.empty() ? "" : ": " + why));
        }
    }
    o += "}\n";
    return o;
}

}   // namespace socketley::http::doh_json
