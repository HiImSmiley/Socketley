#include "ja4.h"

#include <algorithm>
#include <openssl/evp.h>

namespace socketley::tls
{

namespace
{

bool grease(uint16_t v)
{
    return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

uint16_t be16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>((uint16_t(uint8_t(s[at])) << 8) | uint8_t(s[at + 1]));
}

const char hex[] = "0123456789abcdef";

void put_hex16(std::string& out, uint16_t v)
{
    out += hex[(v >> 12) & 15];
    out += hex[(v >> 8) & 15];
    out += hex[(v >> 4) & 15];
    out += hex[v & 15];
}

void put_count(std::string& out, size_t n)
{
    n = std::min<size_t>(n, 99);
    out += char('0' + n / 10);
    out += char('0' + n % 10);
}

// The list as JA4 hashes it: four hex digits each, comma-separated.
std::string listed(const std::vector<uint16_t>& v)
{
    std::string s;
    s.reserve(v.size() * 5);
    for (size_t i = 0; i < v.size(); ++i)
    {
        if (i)
            s += ',';
        put_hex16(s, v[i]);
    }
    return s;
}

// The first twelve hex digits of the text's SHA-256, or twelve zeros for no text at all.
void put_hash12(std::string& out, std::string_view text)
{
    if (text.empty())
    {
        out.append(12, '0');
        return;
    }
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!EVP_Digest(text.data(), text.size(), d, &n, EVP_sha256(), nullptr) || n < 6)
    {
        out.append(12, '0');
        return;
    }
    for (int i = 0; i < 6; ++i)
    {
        out += hex[d[i] >> 4];
        out += hex[d[i] & 15];
    }
}

bool alnum(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

const char* version_text(uint16_t v)
{
    switch (v)
    {
        case 0x0304: return "13";
        case 0x0303: return "12";
        case 0x0302: return "11";
        case 0x0301: return "10";
        case 0x0300: return "s3";
        case 0x0002: return "s2";
        case 0xfeff: return "d1";
        case 0xfefd: return "d2";
        case 0xfefc: return "d3";
        default: return "00";
    }
}

}   // namespace

std::string ja4(const hello_view& h)
{
    if (h.ciphers.size() % 2 != 0)
        return {};

    // The highest version a supported_versions list names, else the hello's own.
    uint16_t version = h.legacy_version;
    if (!h.supported_versions.empty())
    {
        const std::string_view sv = h.supported_versions;
        const size_t n = uint8_t(sv[0]);
        if (n % 2 != 0 || 1 + n != sv.size())
            return {};
        uint16_t best = 0;
        for (size_t p = 1; p < 1 + n; p += 2)
            if (const uint16_t v = be16(sv, p); !grease(v))
                best = std::max(best, v);
        if (best)
            version = best;
    }

    std::vector<uint16_t> ciphers;
    ciphers.reserve(h.ciphers.size() / 2);
    for (size_t p = 0; p < h.ciphers.size(); p += 2)
        if (const uint16_t v = be16(h.ciphers, p); !grease(v))
            ciphers.push_back(v);

    std::vector<uint16_t> exts;
    exts.reserve(h.extensions.size());
    size_t ext_count = 0;
    for (const uint16_t e : h.extensions)
    {
        if (grease(e))
            continue;
        ++ext_count;
        // The server name and the protocols are told apart in the first part, so the hash leaves them out.
        if (e != 0x0000 && e != 0x0010)
            exts.push_back(e);
    }

    std::vector<uint16_t> sigalgs;
    if (!h.signature_algorithms.empty())
    {
        const std::string_view sa = h.signature_algorithms;
        if (sa.size() < 2)
            return {};
        const size_t n = be16(sa, 0);
        if (n % 2 != 0 || 2 + n != sa.size())
            return {};
        for (size_t p = 2; p < 2 + n; p += 2)
            if (const uint16_t v = be16(sa, p); !grease(v))
                sigalgs.push_back(v);
    }

    // The first protocol's first and last character, or of its hex where either is no letter or digit.
    char alpn[2] = {'0', '0'};
    if (!h.alpn.empty())
    {
        const std::string_view a = h.alpn;
        if (a.size() < 3 || be16(a, 0) + 2u != a.size())
            return {};
        const size_t n = uint8_t(a[2]);
        if (n == 0 || 3 + n > a.size())
            return {};
        const auto first = uint8_t(a[3]), last = uint8_t(a[2 + n]);
        if (alnum(first) && alnum(last))
        {
            alpn[0] = char(first);
            alpn[1] = char(last);
        }
        else
        {
            alpn[0] = hex[first >> 4];
            alpn[1] = hex[last & 15];
        }
    }

    std::string out;
    out.reserve(ja4_size);
    out += h.quic ? 'q' : 't';
    out += version_text(version);
    out += h.server_name ? 'd' : 'i';
    put_count(out, ciphers.size());
    put_count(out, ext_count);
    out += alpn[0];
    out += alpn[1];
    out += '_';
    std::sort(ciphers.begin(), ciphers.end());
    put_hash12(out, listed(ciphers));
    out += '_';
    std::sort(exts.begin(), exts.end());
    std::string c = listed(exts);
    if (!c.empty() && !sigalgs.empty())
        c += '_' + listed(sigalgs);
    put_hash12(out, c);
    return out;
}

bool ja4_shaped(std::string_view s)
{
    if (s.size() != ja4_size || s[10] != '_' || s[23] != '_')
        return false;
    for (size_t i = 0; i < s.size(); ++i)
    {
        const auto c = uint8_t(s[i]);
        if (i == 10 || i == 23)
            continue;
        if (!alnum(c))
            return false;
    }
    return true;
}

}   // namespace socketley::tls
