#include "uuid.h"

#include <chrono>

#include "base64.h"
#include "random_id.h"

namespace socketley::uuid
{

bytes v4()
{
    bytes u{};
    do
    {
        // A system without randomness gives a time-and-counter id rather than none: unique, not secret.
        if (!socketley::random_bytes(u.data(), u.size()))
        {
            static uint64_t n = 0;
            const uint64_t t = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) ^ ++n;
            for (int i = 0; i < 8; ++i)
                u[i] = static_cast<uint8_t>(t >> (8 * i)), u[8 + i] = static_cast<uint8_t>(n >> (8 * i));
        }
        u[6] = static_cast<uint8_t>((u[6] & 0x0f) | 0x40);   // version 4
        u[8] = static_cast<uint8_t>((u[8] & 0x3f) | 0x80);   // variant 10
    } while (u == bytes{});
    return u;
}

bytes kafka_random()
{
    static const bytes one = [] {
        bytes b{};
        b[15] = 1;
        return b;
    }();
    for (;;)
    {
        const bytes u = v4();
        if (u != one && base64url(u)[0] != '-')
            return u;
    }
}

std::string text(const bytes& u)
{
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (size_t i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out += '-';
        out += hex[u[i] >> 4];
        out += hex[u[i] & 15];
    }
    return out;
}

bool parse(std::string_view s, bytes& out)
{
    if (s.size() != 36)
        return false;
    size_t k = 0;
    for (size_t i = 0; i < 36; ++i)
    {
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (s[i] != '-')
                return false;
            continue;
        }
        const char c = s[i];
        const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0)
            return false;
        if (k % 2 == 0)
            out[k / 2] = static_cast<uint8_t>(v << 4);
        else
            out[k / 2] = static_cast<uint8_t>(out[k / 2] | v);
        ++k;
    }
    return true;
}

std::string base64url(const bytes& u)
{
    std::string s = socketley::base64url::encode(std::string_view(reinterpret_cast<const char*>(u.data()), u.size()));
    while (!s.empty() && s.back() == '=')
        s.pop_back();
    return s;
}

bool parse_base64url(std::string_view s, bytes& out)
{
    if (s.size() != 22)
        return false;
    std::string raw;
    if (!socketley::base64url::decode(std::string(s) + "==", raw) || raw.size() != 16)
        return false;
    for (size_t i = 0; i < 16; ++i)
        out[i] = static_cast<uint8_t>(raw[i]);
    return true;
}

}   // namespace socketley::uuid
