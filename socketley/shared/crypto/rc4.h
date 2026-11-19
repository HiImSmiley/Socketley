#pragma once
// RC4, which NTLM's KEY_EXCH seals the session key with and OpenSSL 3 keeps only in its legacy provider; it carries
// no data here but a 16-byte key a client chose, under a key only the two ends hold.
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace socketley::crypto
{

// `in` under `key`, which is its own inverse.
inline std::string rc4(std::string_view key, std::string_view in)
{
    uint8_t s[256];
    for (int i = 0; i < 256; ++i)
        s[i] = static_cast<uint8_t>(i);
    if (key.empty())
        return {};
    uint8_t j = 0;
    for (int i = 0; i < 256; ++i)
    {
        j = static_cast<uint8_t>(j + s[i] + static_cast<uint8_t>(key[static_cast<size_t>(i) % key.size()]));
        std::swap(s[i], s[j]);
    }
    std::string out(in);
    uint8_t a = 0, b = 0;
    for (char& ch : out)
    {
        a = static_cast<uint8_t>(a + 1);
        b = static_cast<uint8_t>(b + s[a]);
        std::swap(s[a], s[b]);
        ch = static_cast<char>(static_cast<uint8_t>(ch) ^ s[static_cast<uint8_t>(s[a] + s[b])]);
    }
    return out;
}

}   // namespace socketley::crypto
