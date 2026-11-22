#include "svcb.h"

#include "wire.h"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <cstdio>

namespace socketley::dns::svcb
{

namespace
{

void put16(std::string& o, uint16_t v)
{
    o.push_back(static_cast<char>(v >> 8));
    o.push_back(static_cast<char>(v & 0xFF));
}

void param(std::string& o, uint16_t k, const std::string& value)
{
    put16(o, k);
    put16(o, static_cast<uint16_t>(value.size()));
    o += value;
}

}   // namespace

std::string encode(const record& r)
{
    std::string o;
    put16(o, r.priority);
    o += r.target.empty() ? std::string(1, '\0') : r.target;
    if (r.priority == 0)
        return o;
    if (!r.alpn.empty())
    {
        std::string v;
        for (const auto& a : r.alpn)
            if (!a.empty() && a.size() <= 255)
            {
                v.push_back(static_cast<char>(a.size()));
                v += a;
            }
        if (!v.empty())
            param(o, key::alpn, v);
    }
    if (r.no_default_alpn)
        param(o, key::no_default_alpn, {});
    if (r.port)
    {
        std::string v;
        put16(v, r.port);
        param(o, key::port, v);
    }
    if (!r.ipv4hint.empty())
    {
        std::string v;
        for (const auto& a : r.ipv4hint)
            v.append(reinterpret_cast<const char*>(a.data()), a.size());
        param(o, key::ipv4hint, v);
    }
    if (!r.ipv6hint.empty())
    {
        std::string v;
        for (const auto& a : r.ipv6hint)
            v.append(reinterpret_cast<const char*>(a.data()), a.size());
        param(o, key::ipv6hint, v);
    }
    if (!r.dohpath.empty())
        param(o, key::dohpath, r.dohpath);
    return o;
}

bool decode(const uint8_t* rd, size_t n, record& out)
{
    out = record{};
    if (n < 3)
        return false;
    out.priority = rd16(rd);
    // The target, uncompressed (RFC 9460 2.2): labels up to the root, within the data and 255 bytes.
    size_t at = 2;
    out.target.clear();
    for (;;)
    {
        if (at >= n)
            return false;
        const uint8_t l = rd[at];
        if (l > max_label || at + 1 + l > n || out.target.size() + 1 + l > max_name)
            return false;
        out.target.push_back(static_cast<char>(l));
        for (size_t i = 0; i < l; ++i)
            out.target.push_back(static_cast<char>(lower(rd[at + 1 + i])));
        at += 1 + l;
        if (l == 0)
            break;
    }
    if (out.priority == 0)
        return at == n;
    int last = -1;
    while (at < n)
    {
        if (n - at < 4)
            return false;
        const uint16_t k = rd16(rd + at), len = rd16(rd + at + 2);
        at += 4;
        if (static_cast<int>(k) <= last || n - at < len)
            return false;
        last = k;
        const uint8_t* v = rd + at;
        switch (k)
        {
            case key::alpn:
                if (len == 0)
                    return false;
                for (size_t i = 0; i < len;)
                {
                    const uint8_t l = v[i];
                    if (l == 0 || i + 1 + l > len)
                        return false;
                    out.alpn.emplace_back(reinterpret_cast<const char*>(v + i + 1), l);
                    i += 1 + l;
                }
                break;
            case key::no_default_alpn:
                if (len != 0)
                    return false;
                out.no_default_alpn = true;
                break;
            case key::port:
                if (len != 2)
                    return false;
                out.port = rd16(v);
                break;
            case key::ipv4hint:
                if (len == 0 || len % 4)
                    return false;
                for (size_t i = 0; i < len; i += 4)
                    out.ipv4hint.push_back({v[i], v[i + 1], v[i + 2], v[i + 3]});
                break;
            case key::ipv6hint:
                if (len == 0 || len % 16)
                    return false;
                for (size_t i = 0; i < len; i += 16)
                {
                    std::array<uint8_t, 16> a{};
                    for (size_t j = 0; j < 16; ++j)
                        a[j] = v[i + j];
                    out.ipv6hint.push_back(a);
                }
                break;
            case key::dohpath:
                out.dohpath.assign(reinterpret_cast<const char*>(v), len);
                break;
            default:
                break;
        }
        at += len;
    }
    return true;
}

std::string to_text(const record& r)
{
    std::string o = std::to_string(r.priority);
    o += ' ';
    o += dns::to_text(r.target);
    if (!r.alpn.empty())
    {
        o += " alpn=";
        for (size_t i = 0; i < r.alpn.size(); ++i)
        {
            if (i)
                o += ',';
            for (const char c : r.alpn[i])
                if (c == ',' || c == '\\')
                    (o += '\\') += c;
                else if (static_cast<unsigned char>(c) < 0x21 || static_cast<unsigned char>(c) > 0x7E)
                {
                    char b[5];
                    std::snprintf(b, sizeof b, "\\%03u", static_cast<unsigned>(static_cast<unsigned char>(c)));
                    o += b;
                }
                else
                    o += c;
        }
    }
    if (r.no_default_alpn)
        o += " no-default-alpn";
    if (r.port)
        o += " port=" + std::to_string(r.port);
    char buf[INET6_ADDRSTRLEN];
    for (size_t i = 0; i < r.ipv4hint.size(); ++i)
        if (::inet_ntop(AF_INET, r.ipv4hint[i].data(), buf, sizeof buf))
            (o += i ? "," : " ipv4hint=") += buf;
    for (size_t i = 0; i < r.ipv6hint.size(); ++i)
        if (::inet_ntop(AF_INET6, r.ipv6hint[i].data(), buf, sizeof buf))
            (o += i ? "," : " ipv6hint=") += buf;
    if (!r.dohpath.empty())
        o += " dohpath=" + r.dohpath;
    return o;
}

}   // namespace socketley::dns::svcb
