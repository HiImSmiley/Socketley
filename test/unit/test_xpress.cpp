// The [MS-XCA] codecs of SMB compression: the examples of [MS-XCA] 3.1 and 3.2 opened and, where the format leaves
// one way, made byte for byte; every writer's output opened back; and the bounds a hostile stream meets.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "shared/util/xpress.h"

using namespace socketley::xpress;

namespace
{

std::string abc_times(size_t n)
{
    std::string s;
    for (size_t i = 0; i < n; ++i)
        s += "abc";
    return s;
}

bool opens_to(algorithm a, const std::vector<uint8_t>& in, std::string_view want)
{
    std::vector<uint8_t> out(want.size() + 1);
    return decompress(a, in.data(), in.size(), out.data(), want.size()) &&
           std::memcmp(out.data(), want.data(), want.size()) == 0;
}

std::vector<uint8_t> lz77(std::string_view s)
{
    std::vector<uint8_t> out(lz77_bound(s.size()));
    out.resize(lz77_compress(reinterpret_cast<const uint8_t*>(s.data()), s.size(), out.data()));
    return out;
}

std::vector<uint8_t> huffman(std::string_view s)
{
    std::vector<uint8_t> out(s.size() * 2 + 4096);
    out.resize(huffman_compress(reinterpret_cast<const uint8_t*>(s.data()), s.size(), out.data(), out.size()));
    return out;
}

// [MS-XCA] 3.2, example 1 and 2: a table of half-byte lengths and the bit stream after it.
std::vector<uint8_t> huffman_example_1()
{
    std::vector<uint8_t> v(256);
    const uint8_t lens[] = {0x50, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x45, 0x44, 0x04};
    std::memcpy(v.data() + 48, lens, sizeof lens);
    v[128] = 0x04;
    const uint8_t stream[] = {0xd8, 0x52, 0x3e, 0xd7, 0x94, 0x11, 0x5b, 0xe9, 0x19, 0x5f,
                              0xf9, 0xd6, 0x7c, 0xdf, 0x8d, 0x04, 0x00, 0x00, 0x00, 0x00};
    v.insert(v.end(), stream, stream + sizeof stream);
    return v;
}

std::vector<uint8_t> huffman_example_2()
{
    std::vector<uint8_t> v(256);
    v[48] = 0x30;
    v[49] = 0x23;
    v[128] = 0x02;
    v[143] = 0x20;
    const uint8_t stream[] = {0xa8, 0xdc, 0x00, 0x00, 0xff, 0x26, 0x01};
    v.insert(v.end(), stream, stream + sizeof stream);
    return v;
}

std::string noise(size_t n, uint32_t seed)
{
    std::mt19937 r(seed);
    std::string s(n, '\0');
    for (auto& c : s)
        c = static_cast<char>(r());
    return s;
}

// Text with repeats near and far, runs, and noise between.
std::string mixed(size_t n, uint32_t seed)
{
    std::mt19937 r(seed);
    std::string s;
    while (s.size() < n)
    {
        switch (r() % 4)
        {
            case 0: s += "the quick brown fox jumps over the lazy dog "; break;
            case 1: s.append(r() % 3000, static_cast<char>(r())); break;
            case 2:
                if (s.size() > 100)
                    s += s.substr(r() % (s.size() - 50), 50);
                break;
            default: s += noise(r() % 40, r()); break;
        }
    }
    s.resize(n);
    return s;
}

}   // namespace

TEST_CASE("plain LZ77: the examples of [MS-XCA] 3.1, made and opened")
{
    const std::vector<uint8_t> one = {0x3f, 0x00, 0x00, 0x00, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k',
                                      'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z'};
    CHECK(lz77("abcdefghijklmnopqrstuvwxyz") == one);
    CHECK(opens_to(algorithm::lz77, one, "abcdefghijklmnopqrstuvwxyz"));

    const std::vector<uint8_t> two = {0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01};
    CHECK(lz77(abc_times(100)) == two);
    CHECK(opens_to(algorithm::lz77, two, abc_times(100)));
}

TEST_CASE("LZ77+Huffman: the examples of [MS-XCA] 3.2 open")
{
    CHECK(opens_to(algorithm::lz77_huffman, huffman_example_1(), "abcdefghijklmnopqrstuvwxyz"));
    CHECK(opens_to(algorithm::lz77_huffman, huffman_example_2(), abc_times(100)));
}

TEST_CASE("LZNT1: literals, a copy token whose split moves, and a stored chunk")
{
    // "abcabcabc": three literals and a copy of six from three back; the chunk header counts its bytes less three.
    std::vector<uint8_t> c = {0x00, 0xB0, 0x08, 'a', 'b', 'c', 0x00, 0x00};
    // Position 3: twelve length bits, offset 3 -> (2 << 12) | (6 - 3).
    c[6] = 0x03;
    c[7] = 0x20;
    c[0] = static_cast<uint8_t>(c.size() - 3);
    CHECK(opens_to(algorithm::lznt1, c, "abcabcabc"));

    std::vector<uint8_t> stored = {0x02, 0x30, 'x', 'y', 'z', 0x00, 0x00};
    CHECK(opens_to(algorithm::lznt1, stored, "xyz"));
}

TEST_CASE("Pattern_V1 stands for its byte repeated")
{
    uint8_t p[8];
    pattern_payload('q', 5000, p);
    CHECK(opens_to(algorithm::pattern_v1, {p, p + 8}, std::string(5000, 'q')));
    std::vector<uint8_t> out(4999);
    CHECK_FALSE(decompress(algorithm::pattern_v1, p, 8, out.data(), out.size()));
    CHECK(leading_run(reinterpret_cast<const uint8_t*>("aaab"), 4) == 3);
    CHECK(trailing_run(reinterpret_cast<const uint8_t*>("abbb"), 4) == 3);
}

TEST_CASE("what the writers make opens to itself")
{
    for (uint32_t seed = 1; seed <= 12; ++seed)
    {
        for (size_t n : {size_t{0}, size_t{1}, size_t{2}, size_t{3}, size_t{31}, size_t{32}, size_t{33}, size_t{4095},
                         size_t{65535}, size_t{65536}, size_t{65537}, size_t{200000}})
        {
            for (const std::string& s : {mixed(n, seed), noise(n, seed), std::string(n, static_cast<char>(seed))})
            {
                CAPTURE(seed);
                CAPTURE(n);
                CHECK(opens_to(algorithm::lz77, lz77(s), s));
                const auto h = huffman(s);
                REQUIRE(!h.empty());
                CHECK(opens_to(algorithm::lz77_huffman, h, s));
            }
        }
    }
}

TEST_CASE("a match that runs for millions of bytes takes the four-byte length")
{
    const std::string s = "x" + std::string(3u << 20, 'y');
    CHECK(opens_to(algorithm::lz77, lz77(s), s));
    CHECK(opens_to(algorithm::lz77_huffman, huffman(s), s));
    CHECK(lz77(s).size() < 32);
}

TEST_CASE("a stream is opened only to the size the caller names")
{
    const std::string s = mixed(10000, 7);
    for (const auto a : {algorithm::lz77, algorithm::lz77_huffman})
    {
        const auto c = a == algorithm::lz77 ? lz77(s) : huffman(s);
        std::vector<uint8_t> out(s.size() + 100);
        CHECK_FALSE(decompress(a, c.data(), c.size(), out.data(), s.size() - 1));
        CHECK_FALSE(decompress(a, c.data(), c.size(), out.data(), s.size() + 1));
        // Cut short anywhere, it opens to nothing.
        for (size_t cut : {c.size() / 3, c.size() / 2, c.size() - 5})
            CHECK_FALSE(decompress(a, c.data(), cut, out.data(), s.size()));
    }
}

TEST_CASE("a match reaching before the output is refused")
{
    // A flag word saying match, then offset 8192 at the very start.
    const std::vector<uint8_t> v = {0xff, 0xff, 0xff, 0xff, 0xf8, 0xff};
    std::vector<uint8_t> out(10);
    CHECK_FALSE(decompress(algorithm::lz77, v.data(), v.size(), out.data(), 10));
    // A huffman table that is not a prefix code: 512 symbols of length 1.
    std::vector<uint8_t> t(300, 0x11);
    CHECK_FALSE(decompress(algorithm::lz77_huffman, t.data(), t.size(), out.data(), 10));
}
