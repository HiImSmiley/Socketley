// md5_mb: several MD5s at once, each equal to OpenSSL's MD5 of the same bytes, whatever the number of lanes and
// wherever a message's tail ends in its last block.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/crypto/md5_mb.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

using namespace socketley::crypto;

namespace
{

std::array<uint8_t, 16> openssl_md5(const std::string& m)
{
    std::array<uint8_t, 16> out{};
    unsigned n = 0;
    EVP_Digest(m.data(), m.size(), out.data(), &n, EVP_md5(), nullptr);
    return out;
}

std::string random_bytes(std::mt19937_64& g, size_t n)
{
    std::string s(n, '\0');
    for (char& c : s)
        c = static_cast<char>(g());
    return s;
}

}   // namespace

TEST_CASE("RFC 1321's test suite")
{
    const std::pair<const char*, const char*> v[] = {
        {"", "d41d8cd98f00b204e9800998ecf8427e"},
        {"abc", "900150983cd24fb0d6963f7d28e17f72"},
        {"message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
        {"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
         "57edf4a22be3c955ac49da2e2107b67a"}};
    for (const auto& [m, want] : v)
    {
        const std::string s(m);
        md5_state st;
        const size_t whole = s.size() / md5_block;
        md5_blocks(st, reinterpret_cast<const uint8_t*>(s.data()), whole);
        const auto d = md5_finish(st, reinterpret_cast<const uint8_t*>(s.data()) + whole * md5_block,
                                  s.size() - whole * md5_block);
        char hex[33];
        for (int i = 0; i < 16; ++i)
            std::snprintf(hex + 2 * i, 3, "%02x", d[static_cast<size_t>(i)]);
        CHECK(std::string(hex) == want);
    }
}

TEST_CASE("one to eight messages side by side each give OpenSSL's MD5")
{
    std::mt19937_64 g(76);
    for (size_t lanes = 1; lanes <= md5_lanes; ++lanes)
        for (size_t len : {size_t{0}, size_t{55}, size_t{56}, size_t{63}, size_t{64}, size_t{65}, size_t{4096 + 7},
                           size_t{1} << 20})
        {
            // Storage for all eight lanes whatever `lanes` is, the first `lanes` of it used: sized by the run-time
            // count, GCC 13's LTO on arm64 could not bound it and warned of a write past a vector's strings.
            std::array<std::string, md5_lanes> m;
            std::array<md5_state, md5_lanes> st{};
            std::array<const uint8_t*, md5_lanes> p{};
            for (size_t l = 0; l < lanes; ++l)
            {
                m[l] = random_bytes(g, len);
                p[l] = reinterpret_cast<const uint8_t*>(m[l].data());
            }
            // Fed in uneven runs of whole blocks, as a caller with a buffer of its own does.
            const size_t whole = len / md5_block;
            for (size_t done = 0; done < whole;)
            {
                const size_t take = std::min<size_t>(whole - done, 1 + (g() % 300));
                std::array<const uint8_t*, md5_lanes> at{};
                for (size_t l = 0; l < lanes; ++l)
                    at[l] = p[l] + done * md5_block;
                md5_blocks_mb(st.data(), at.data(), lanes, take);
                done += take;
            }
            for (size_t l = 0; l < lanes; ++l)
                CHECK(md5_finish(st[l], p[l] + whole * md5_block, len - whole * md5_block) == openssl_md5(m[l]));
        }
}
