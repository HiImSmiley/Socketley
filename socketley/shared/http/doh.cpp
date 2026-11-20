#include "doh.h"

#include "../dns/wire.h"
#include "../util/base64.h"

#include <algorithm>
#include <limits>

namespace socketley::http::doh
{

namespace
{

// The value of `key` in an application/x-www-form-urlencoded query string, empty when it is not there.
std::string_view param(std::string_view qs, std::string_view key)
{
    while (!qs.empty())
    {
        const size_t amp = qs.find('&');
        const std::string_view pair = qs.substr(0, amp);
        if (pair.size() > key.size() && pair.substr(0, key.size()) == key && pair[key.size()] == '=')
            return pair.substr(key.size() + 1);
        if (amp == std::string_view::npos)
            break;
        qs.remove_prefix(amp + 1);
    }
    return {};
}

}   // namespace

int take_query(std::string_view method, std::string_view query_string, std::string_view content_type,
               std::string_view body, std::string& msg)
{
    msg.clear();
    if (method == "GET")
    {
        const std::string_view v = param(query_string, "dns");
        // base64url of 65535 bytes is 87380 characters.
        if (v.size() > 87380)
            return 413;
        // Unpadded, as 4.1 asks; a client that pads anyway means the same, so its padding is dropped.
        std::string_view s = v;
        while (!s.empty() && s.back() == '=')
            s.remove_suffix(1);
        if (s.empty() || !base64url::decode(s, msg))
            return 400;
    }
    else if (method == "POST")
    {
        // The type's parameters, if a client sends any, after the first semicolon.
        std::string_view t = content_type.substr(0, content_type.find(';'));
        while (!t.empty() && (t.back() == ' ' || t.back() == '\t'))
            t.remove_suffix(1);
        if (t.size() != media_type.size() ||
            !std::equal(t.begin(), t.end(), media_type.begin(),
                        [](char a, char b) { return (a >= 'A' && a <= 'Z' ? a + 32 : a) == b; }))
            return 415;
        if (body.size() > 65535)
            return 413;
        msg.assign(body);
    }
    else
        return 405;
    if (msg.size() > 65535)
        return 413;
    if (msg.size() < dns::header_len)
        return 400;
    return 0;
}

uint32_t max_age(const uint8_t* msg, size_t len)
{
    dns::record_reader rr(msg, len);
    if (!rr.ok())
        return 0;
    uint32_t least = std::numeric_limits<uint32_t>::max();
    bool any = false;
    dns::record_view r;
    while (rr.next(r))
    {
        if (r.section > 1)
            break;
        if (r.type == dns::type::OPT)
            continue;
        least = std::min(least, r.ttl);
        any = true;
    }
    return any ? least : 0;
}

}   // namespace socketley::http::doh
