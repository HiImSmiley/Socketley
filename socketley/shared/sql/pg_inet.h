#pragma once
// Postgres' inet and cidr values: their text input and output as inet_in, cidr_in, inet_out and abbrev read and write
// them, and their binary form on the wire (inet_send: family, bits, is_cidr, length, address).

#include <arpa/inet.h>
#include <sys/socket.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace socketley::sql::pg
{

struct inet_value
{
    uint8_t family{4};   // 4 or 6
    uint8_t bits{32};
    uint8_t addr[16]{};
    int size() const { return family == 4 ? 4 : 16; }
    int max_bits() const { return family == 4 ? 32 : 128; }
};

enum class inet_parse : uint8_t { ok, syntax, bits_right_of_mask };

// Whether any bit of `v` past its mask is set.
inline bool inet_host_bits_set(const inet_value& v)
{
    for (int i = 0; i < v.size(); ++i)
    {
        const int from = i * 8;
        const uint8_t mask = v.bits >= from + 8 ? 0xff : v.bits <= from ? 0 : static_cast<uint8_t>(0xff << (8 - (v.bits - from)));
        if (v.addr[i] & static_cast<uint8_t>(~mask))
            return true;
    }
    return false;
}

namespace inet_detail
{
inline bool decimal(std::string_view s, int most, int& out)
{
    if (s.empty() || s.size() > 3)
        return false;
    out = 0;
    for (const char c : s)
    {
        if (c < '0' || c > '9')
            return false;
        out = out * 10 + (c - '0');
    }
    return out <= most;
}
}   // namespace inet_detail

// `text` as inet_in reads it (`cidr` false: four octets or an IPv6 address, an optional /bits) or as cidr_in (octets
// may be left off and the mask then follows the address's class, and no bit may be set past the mask).
inline inet_parse parse_inet(std::string_view text, bool cidr, inet_value& v)
{
    v = inet_value{};
    std::string_view a = text, b;
    if (const size_t slash = text.find('/'); slash != std::string_view::npos)
    {
        a = text.substr(0, slash);
        b = text.substr(slash + 1);
        if (b.empty())
            return inet_parse::syntax;
    }
    int bits = -1;
    if (a.find(':') != std::string_view::npos)
    {
        const std::string s(a);
        if (s.size() > 45 || inet_pton(AF_INET6, s.c_str(), v.addr) != 1)
            return inet_parse::syntax;
        v.family = 6;
        if (!b.empty() && !inet_detail::decimal(b, 128, bits))
            return inet_parse::syntax;
    }
    else
    {
        int octets = 0;
        size_t at = 0;
        while (true)
        {
            const size_t dot = a.find('.', at);
            const std::string_view part = a.substr(at, dot == std::string_view::npos ? std::string_view::npos : dot - at);
            int o = 0;
            if (octets == 4 || !inet_detail::decimal(part, 255, o))
                return inet_parse::syntax;
            v.addr[octets++] = static_cast<uint8_t>(o);
            if (dot == std::string_view::npos)
                break;
            at = dot + 1;
        }
        if (!cidr && octets != 4)
            return inet_parse::syntax;
        if (!b.empty() && !inet_detail::decimal(b, 32, bits))
            return inet_parse::syntax;
        if (bits < 0 && cidr && octets < 4)
        {
            // The class of the address gives the mask, widened to cover the octets written (inet_net_pton_ipv4).
            const uint8_t first = v.addr[0];
            bits = first >= 240 ? 32 : first >= 224 ? 8 : first >= 192 ? 24 : first >= 128 ? 16 : 8;
            if (bits < octets * 8)
                bits = octets * 8;
            if (bits == 8 && first == 224)
                bits = 4;
        }
    }
    v.bits = static_cast<uint8_t>(bits < 0 ? v.max_bits() : bits);
    if (cidr && inet_host_bits_set(v))
        return inet_parse::bits_right_of_mask;
    return inet_parse::ok;
}

// The address alone, as host() writes it.
inline std::string inet_host(const inet_value& v)
{
    char buf[INET6_ADDRSTRLEN];
    if (!inet_ntop(v.family == 4 ? AF_INET : AF_INET6, v.addr, buf, sizeof buf))
        return {};
    return buf;
}

// inet_out and cidr_out: the address, then /bits unless an inet's mask is the whole address; `always_bits` as text()
// writes it.
inline std::string format_inet(const inet_value& v, bool cidr, bool always_bits = false)
{
    std::string out = inet_host(v);
    if (cidr || always_bits || v.bits != v.max_bits())
        out += "/" + std::to_string(v.bits);
    return out;
}

// abbrev(cidr): an IPv4 network as few octets as its mask needs (10.1/16).
inline std::string abbrev_cidr(const inet_value& v)
{
    if (v.family == 6)
        return format_inet(v, true);
    std::string out;
    const int whole = v.bits / 8, part = v.bits % 8;
    for (int i = 0; i < whole; ++i)
        out += (i ? "." : "") + std::to_string(v.addr[i]);
    if (part)
        out += (whole ? "." : "") + std::to_string(v.addr[whole] & static_cast<uint8_t>(0xff << (8 - part)));
    if (out.empty())
        out = "0";
    return out + "/" + std::to_string(v.bits);
}

// The binary form inet_send writes (family 2 for IPv4, 3 for IPv6).
inline void inet_to_binary(const inet_value& v, bool cidr, std::string& out)
{
    out += static_cast<char>(v.family == 4 ? 2 : 3);
    out += static_cast<char>(v.bits);
    out += static_cast<char>(cidr ? 1 : 0);
    out += static_cast<char>(v.size());
    out.append(reinterpret_cast<const char*>(v.addr), static_cast<size_t>(v.size()));
}

inline bool inet_from_binary(std::string_view b, inet_value& v)
{
    if (b.size() < 4)
        return false;
    const auto fam = static_cast<uint8_t>(b[0]);
    const auto n = static_cast<uint8_t>(b[3]);
    if (!((fam == 2 && n == 4) || (fam == 3 && n == 16)) || b.size() != 4u + n)
        return false;
    v = inet_value{};
    v.family = fam == 2 ? 4 : 6;
    v.bits = static_cast<uint8_t>(b[1]);
    if (v.bits > v.max_bits())
        return false;
    std::memcpy(v.addr, b.data() + 4, n);
    return true;
}

}   // namespace socketley::sql::pg
