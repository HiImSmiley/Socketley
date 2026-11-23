// The unicode helpers against the Unicode Character Database itself, every line of it: NFC, NFD, NFKC and NFKD
// against NormalizationTest.txt, full case folding against CaseFolding.txt (statuses C and F), and NFKC_Casefold
// against DerivedNormalizationProps.txt.  The files are read from SOCKETLEY_UCD_DIR (the UCD of the tables' version,
// which scripts/gen_unicode.py was run on); without it the cases say so and check nothing.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "shared/util/unicode.h"

namespace u = socketley::unicode;

namespace
{

// The UCD file `name`, or empty with a message where SOCKETLEY_UCD_DIR names none.
std::vector<std::string> ucd_lines(const char* name)
{
    const char* dir = std::getenv("SOCKETLEY_UCD_DIR");
    std::vector<std::string> out;
    if (!dir || !*dir)
    {
        MESSAGE("SOCKETLEY_UCD_DIR is not set: ", name, " not checked");
        return out;
    }
    std::ifstream f(std::string(dir) + "/" + name);
    REQUIRE_MESSAGE(f, (std::string(dir) + "/" + name + " cannot be read"));
    for (std::string line; std::getline(f, line);)
    {
        line = line.substr(0, line.find('#'));
        if (line.find_first_not_of(" \t\r") != std::string::npos)
            out.push_back(line);
    }
    return out;
}

// Code points written as hex, space-separated, as UTF-8.
std::string utf8_of(const std::string& hex)
{
    std::istringstream in(hex);
    std::string out, word;
    while (in >> word)
        u::append(out, static_cast<uint32_t>(std::stoul(word, nullptr, 16)));
    return out;
}

std::vector<std::string> fields(const std::string& line)
{
    std::vector<std::string> out;
    size_t at = 0;
    while (at <= line.size())
    {
        const size_t semi = std::min(line.find(';', at), line.size());
        std::string f = line.substr(at, semi - at);
        f.erase(0, f.find_first_not_of(" \t"));
        f.erase(f.find_last_not_of(" \t\r") + 1);
        out.push_back(f);
        at = semi + 1;
    }
    return out;
}

std::string hex(uint32_t cp)
{
    std::ostringstream o;
    o << "U+" << std::hex << std::uppercase << cp;
    return o.str();
}

}   // namespace

TEST_CASE("NFC, NFD, NFKC and NFKD give what every line of NormalizationTest.txt says")
{
    const auto lines = ucd_lines("NormalizationTest.txt");
    size_t n = 0;
    for (const std::string& line : lines)
    {
        if (line[0] == '@')
            continue;
        const auto f = fields(line);
        REQUIRE(f.size() >= 5);
        const std::string c1 = utf8_of(f[0]), c2 = utf8_of(f[1]), c3 = utf8_of(f[2]), c4 = utf8_of(f[3]),
                          c5 = utf8_of(f[4]);
        std::string got;
        REQUIRE(u::nfc(c1, got));
        CHECK_MESSAGE(got == c2, "NFC of ", f[0]);
        REQUIRE(u::nfd(c1, got));
        CHECK_MESSAGE(got == c3, "NFD of ", f[0]);
        REQUIRE(u::nfkc(c1, got));
        CHECK_MESSAGE(got == c4, "NFKC of ", f[0]);
        REQUIRE(u::nfkd(c1, got));
        CHECK_MESSAGE(got == c5, "NFKD of ", f[0]);
        // The invariants the file states: NFKC and NFKD of every column are c4 and c5.
        REQUIRE(u::nfkc(c3, got));
        CHECK(got == c4);
        REQUIRE(u::nfkd(c2, got));
        CHECK(got == c5);
        ++n;
    }
    if (!lines.empty())
        CHECK(n > 19000);
}

TEST_CASE("full case folding maps every code point CaseFolding.txt names with C or F, F before S")
{
    std::map<uint32_t, std::string> full;
    for (const std::string& line : ucd_lines("CaseFolding.txt"))
    {
        const auto f = fields(line);
        REQUIRE(f.size() >= 3);
        const uint32_t cp = static_cast<uint32_t>(std::stoul(f[0], nullptr, 16));
        if (f[1] == "F" || (f[1] == "C" && !full.count(cp)))
            full[cp] = utf8_of(f[2]);
    }
    for (const auto& [cp, want] : full)
    {
        std::string in, got;
        u::append(in, cp);
        REQUIRE(u::fold_full(in, got));
        CHECK_MESSAGE(got == want, "full fold of ", hex(cp));
    }
    if (!full.empty())
        CHECK(full.size() > 1400);
}

TEST_CASE("NFKC_Casefold maps every code point DerivedNormalizationProps.txt names, default ignorables to nothing")
{
    size_t n = 0;
    for (const std::string& line : ucd_lines("DerivedNormalizationProps.txt"))
    {
        const auto f = fields(line);
        if (f.size() < 3 || f[1] != "NFKC_CF")
            continue;
        const size_t dots = f[0].find("..");
        const uint32_t lo = static_cast<uint32_t>(std::stoul(f[0].substr(0, dots), nullptr, 16));
        const uint32_t hi = dots == std::string::npos ? lo : static_cast<uint32_t>(std::stoul(f[0].substr(dots + 2), nullptr, 16));
        std::string want;
        REQUIRE(u::nfc(utf8_of(f[2]), want));
        for (uint32_t cp = lo; cp <= hi; ++cp)
        {
            if (cp >= 0xd800 && cp <= 0xdfff)
                continue;
            std::string in, got;
            u::append(in, cp);
            REQUIRE(u::nfkc_casefold(in, got));
            CHECK_MESSAGE(got == want, "NFKC_CF of ", hex(cp));
            ++n;
        }
    }
    if (n)
        CHECK(n > 5000);
}
