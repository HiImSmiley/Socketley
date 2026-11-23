// The unicode helpers: one code point at a time, UTF-16LE, NFC and NFD against Unicode's NormalizationTest,
// simple case folding against CaseFolding, and the Services for Macintosh characters.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <random>
#include <string>

#include "shared/util/unicode.h"
#include "shared/util/utf8.h"

namespace u = socketley::unicode;

namespace
{

struct vector3
{
    const char* source;
    const char* nfc;
    const char* nfd;
};

constexpr vector3 vectors[] = {
#include "unicode_vectors.inc"
};

std::string cp8(uint32_t cp)
{
    std::string s;
    u::append(s, cp);
    return s;
}

}   // namespace

TEST_CASE("NFC and NFD give what NormalizationTest says, and each other's forms back")
{
    CHECK(std::string(u::version()) == "17.0.0");
    size_t n = 0;
    for (const vector3& v : vectors)
    {
        std::string c, d;
        REQUIRE(u::nfc(v.source, c));
        REQUIRE(u::nfd(v.source, d));
        CHECK_MESSAGE(c == v.nfc, "NFC of line ", n);
        CHECK_MESSAGE(d == v.nfd, "NFD of line ", n);
        REQUIRE(u::nfc(v.nfd, c));
        CHECK(c == v.nfc);
        REQUIRE(u::nfd(v.nfc, d));
        CHECK(d == v.nfd);
        CHECK(u::is_nfc(v.nfc));
        ++n;
    }
    CHECK(n == 720);
    // What macOS writes (NFD) is the name Windows writes (NFC), and ASCII is its own.
    std::string c;
    REQUIRE(u::nfc("Mu\xCC\x88nchen.txt", c));
    CHECK(c == "M\xC3\xBCnchen.txt");
    CHECK_FALSE(u::is_nfc("Mu\xCC\x88nchen.txt"));
    CHECK(u::is_nfc("plain/ascii name.txt"));
    // A Hangul syllable both ways.
    std::string d;
    REQUIRE(u::nfd("\xEA\xB0\x81", d));
    CHECK(d == "\xE1\x84\x80\xE1\x85\xA1\xE1\x86\xA8");
    REQUIRE(u::nfc(d, c));
    CHECK(c == "\xEA\xB0\x81");
    CHECK_FALSE(u::nfc("bad\xFF", c));
    CHECK(c.empty());
    CHECK_FALSE(u::nfd("\xED\xA0\x80", d));
}

TEST_CASE("decode reads what utf8::valid accepts, and refuses one byte at a time what it does not")
{
    for (uint32_t cp = 0; cp <= 0x10FFFF; cp += (cp < 0x3000 ? 1 : 97))
    {
        if (cp >= 0xD800 && cp <= 0xDFFF)
            continue;
        const std::string s = cp8(cp);
        size_t i = 0;
        CHECK(u::decode(s, i) == cp);
        CHECK(i == s.size());
    }
    for (const char* bad : {"\x80", "\xC0\xAF", "\xE0\x80\xAF", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xF8\x88\x80\x80\x80", "\xC3"})
    {
        const std::string s(bad);
        size_t i = 0;
        CHECK(u::decode(s, i) == u::invalid);
        CHECK(i == 1);
        CHECK_FALSE(socketley::utf8::valid(s));
    }
    // Random bytes: valid exactly when every code point decodes.
    std::mt19937 rng(7);
    for (int round = 0; round < 20000; ++round)
    {
        std::string s(rng() % 8, '\0');
        for (char& ch : s)
            ch = static_cast<char>(rng() % 3 == 0 ? 0x80 | (rng() & 0x3F) : rng());
        bool all = true;
        for (size_t i = 0; i < s.size();)
            if (u::decode(s, i) == u::invalid)
                all = false;
        CHECK(all == socketley::utf8::valid(s));
    }
    std::string out;
    u::append(out, 0xD800);
    CHECK(out == "\xEF\xBF\xBD");
}

TEST_CASE("UTF-16LE both ways, a pair for what is past the first plane, and an unpaired surrogate refused")
{
    std::string w, back;
    REQUIRE(u::to_utf16le("A\xC3\xA9\xF0\x9F\x93\x81", w));
    CHECK(w == std::string("A\0\xE9\0\x3D\xD8\xC1\xDC", 8));
    REQUIRE(u::from_utf16le(w, back));
    CHECK(back == "A\xC3\xA9\xF0\x9F\x93\x81");
    CHECK_FALSE(u::from_utf16le(std::string("\x3D\xD8", 2), back));
    CHECK_FALSE(u::from_utf16le(std::string("\xC1\xDC", 2), back));
    CHECK_FALSE(u::from_utf16le(std::string("\x3D\xD8" "A\0", 4), back));
    CHECK_FALSE(u::from_utf16le(std::string("A", 1), back));
    CHECK_FALSE(u::to_utf16le("\xFF", w));
    REQUIRE(u::from_utf16le({}, back));
    CHECK(back.empty());
}

TEST_CASE("simple case folding, as CaseFolding's C and S lines have it")
{
    CHECK(u::fold('A') == 'a');
    CHECK(u::fold('z') == 'z');
    CHECK(u::fold(0x3A3) == 0x3C3);     // Σ
    CHECK(u::fold(0x3C2) == 0x3C3);     // ς
    CHECK(u::fold(0x1E9E) == 0xDF);     // ẞ, whose full folding is "ss"
    CHECK(u::fold(0xDF) == 0xDF);
    CHECK(u::fold(0x212A) == 'k');      // the Kelvin sign
    CHECK(u::fold(0xAB70) == 0x13A0);   // Cherokee folds to its capitals
    CHECK(u::fold(0x10400) == 0x10428); // Deseret, past the first plane
    std::string f;
    REQUIRE(u::fold("Stra\xC3\x9F" "E \xCE\xA3\xCF\x82", f));
    CHECK(f == "stra\xC3\x9F" "e \xCF\x83\xCF\x83");
    CHECK_FALSE(u::fold("\xC0", f));
    CHECK(u::upcase('a') == 'A');
    CHECK(u::upcase(0xFC) == 0xDC);     // ü
    CHECK(u::upcase(0xDF) == 0xDF);     // ß, whose uppercase is two letters
    CHECK(u::upcase(0x3C3) == 0x3A3);
    REQUIRE(u::upcase("J\xC3\xBCrgen", f));
    CHECK(f == "J\xC3\x9CRGEN");
}

TEST_CASE("a cut ends between characters, and the SFM characters go both ways")
{
    const std::string s = "a\xC3\xA9\xE2\x82\xAC";
    CHECK(u::cut(s, 1) == 1);
    CHECK(u::cut(s, 2) == 1);
    CHECK(u::cut(s, 3) == 3);
    CHECK(u::cut(s, 5) == 3);
    CHECK(u::cut(s, 6) == 6);
    CHECK(u::cut(s, 99) == 6);
    for (const uint32_t c : {uint32_t{'"'}, uint32_t{'*'}, uint32_t{':'}, uint32_t{'<'}, uint32_t{'>'}, uint32_t{'?'},
                             uint32_t{'\\'}, uint32_t{'|'}, uint32_t{0x01}, uint32_t{0x1F}})
    {
        const uint32_t m = u::sfm_from_native(c, false);
        CHECK(m >= 0xF001);
        CHECK(m <= 0xF029);
        CHECK(u::sfm_to_native(m) == c);
    }
    CHECK(u::sfm_from_native(' ', false) == ' ');
    CHECK(u::sfm_from_native(' ', true) == 0xF028);
    CHECK(u::sfm_from_native('.', true) == 0xF029);
    CHECK(u::sfm_to_native(0xF029) == '.');
    CHECK(u::sfm_from_native('a', true) == 'a');
    CHECK(u::sfm_to_native(0xF030) == 0xF030);
}
