// The file layer's names: what a name may be, a protocol's path made a key, and the wildcards Windows lists with.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <chrono>
#include <string>
#include <vector>

#include "shared/storage/fs_names.h"

using namespace socketley::fs;

TEST_CASE("a name is refused for what no file system holds")
{
    CHECK(check_name("Bericht.docx") == fs_err::ok);
    CHECK(check_name("M\xC3\xBCller ~$x.tmp") == fs_err::ok);
    CHECK(check_name("a:b*c?\"<>|\\") == fs_err::ok);
    for (const std::string_view bad : {std::string_view(""), std::string_view("."), std::string_view(".."),
                                       std::string_view("a/b"), std::string_view("a\0b", 3), std::string_view("tab\there"),
                                       std::string_view("del\x7f"), std::string_view("bad\xff")})
        CHECK(check_name(bad) == fs_err::name_invalid);
    CHECK(check_name(std::string(255, 'x')) == fs_err::ok);
    CHECK(check_name(std::string(256, 'x')) == fs_err::too_long);
}

TEST_CASE("a share's path is the key under its prefix, NFC, a folder's with its slash")
{
    std::string key;
    REQUIRE(path_to_key("dir\\Bericht.docx", '\\', "", false, key) == fs_err::ok);
    CHECK(key == "dir/Bericht.docx");
    REQUIRE(path_to_key("dir\\sub\\", '\\', "scans/", false, key) == fs_err::ok);
    CHECK(key == "scans/dir/sub/");
    REQUIRE(path_to_key("", '\\', "scans/", false, key) == fs_err::ok);
    CHECK(key == "scans/");
    REQUIRE(path_to_key("Mu\xCC\x88ller", '/', "", true, key) == fs_err::ok);
    CHECK(key == "M\xC3\xBCller/");
    CHECK(path_to_key("dir\\\\x", '\\', "", false, key) == fs_err::name_invalid);
    CHECK(path_to_key("\\x", '\\', "", false, key) == fs_err::name_invalid);
    CHECK(path_to_key("a\\..\\b", '\\', "", false, key) == fs_err::name_invalid);
    CHECK(path_to_key("a/b", '\\', "", false, key) == fs_err::name_invalid);
    std::string deep;
    for (int i = 0; i < 5; ++i)
        deep += std::string(250, 'd') + "\\";
    CHECK(path_to_key(deep, '\\', "", false, key) == fs_err::too_long);
    // A name within name_max as sent that NFC makes longer (U+0344 is two bytes, U+0308 U+0301 four) is too long all
    // the same: the key holds the NFC name, and a key no lookup could be given again is never made.
    std::string grows(251, 'x');
    grows += "\xCD\x84\xCD\x84";
    REQUIRE(check_name(grows) == fs_err::ok);
    CHECK(path_to_key(grows, '\\', "", false, key) == fs_err::too_long);
    CHECK(path_to_key(std::string(251, 'x') + "\xCD\x84", '\\', "", false, key) == fs_err::ok);
    CHECK(leaf("a/b/c.txt") == "c.txt");
    CHECK(leaf("a/b/") == "b");
    CHECK(leaf("top") == "top");
}

TEST_CASE("Windows' wildcards, DOS_STAR, DOS_QM and DOS_DOT among them, case blind unless asked")
{
    CHECK(dos_match("*", "anything"));
    CHECK(dos_match("*.txt", "notes.TXT"));
    CHECK_FALSE(dos_match("*.txt", "notes.TXT", true));
    CHECK(dos_match("b?richt.docx", "Bericht.docx"));
    CHECK_FALSE(dos_match("b?richt.docx", "Brricht.docxx"));
    CHECK(dos_match("Bericht.docx", "BERICHT.DOCX"));
    CHECK(dos_match("\xC3\x9C*", "\xC3\xBC" "ber"));
    // "*.*" as a client sends it, <"*: every name, with a period or without.
    CHECK(dos_match("<\"*", "readme"));
    CHECK(dos_match("<\"*", "a.b.c"));
    // DOS_STAR stops at the last period: "<.txt" is every name whose last extension is txt.
    CHECK(dos_match("<.txt", "a.b.txt"));
    CHECK_FALSE(dos_match("<.txt", "a.txt.bak"));
    // DOS_QM matches one character, or none at a period or the end.
    CHECK(dos_match("ab>>>.txt", "ab.txt"));
    CHECK(dos_match("ab>>>.txt", "abcd.txt"));
    CHECK_FALSE(dos_match("ab>.txt", "abcd.txt"));
    // DOS_DOT is a period or nothing past the end.
    CHECK(dos_match("file\"", "file"));
    CHECK(dos_match("file\"", "file."));
    CHECK_FALSE(dos_match("file\"", "fileX"));
    // A long pattern of stars against a long name ends at once.
    CHECK_FALSE(dos_match(std::string(500, '*') + "z", std::string(255, 'a')));
    CHECK_FALSE(dos_match(std::string(2000, '?'), "x"));
}

namespace
{

// The matcher as it was written first, each (pattern, name) position asked once: what the rows are held to.
struct reference
{
    std::string p, n;
    size_t last_dot{std::string::npos};
    std::vector<int> memo;

    bool at(size_t i, size_t j)
    {
        int& m = memo[i * (n.size() + 1) + j];
        if (m == 0)
            m = step(i, j) ? 1 : 2;
        return m == 1;
    }
    bool step(size_t i, size_t j)
    {
        if (i == p.size())
            return j == n.size();
        switch (p[i])
        {
            case '*':
                return at(i + 1, j) || (j < n.size() && at(i, j + 1));
            case '?':
                return j < n.size() && at(i + 1, j + 1);
            case '<':
            {
                const size_t stop = last_dot != std::string::npos && last_dot >= j ? last_dot + 1 : n.size();
                for (size_t k = j; k <= stop; ++k)
                    if (at(i + 1, k))
                        return true;
                return false;
            }
            case '>':
                return j < n.size() && n[j] != '.' ? at(i + 1, j + 1) : at(i + 1, j);
            case '"':
                return j < n.size() && n[j] == '.' ? at(i + 1, j + 1) : j == n.size() && at(i + 1, j);
            default:
                return j < n.size() && p[i] == n[j] && at(i + 1, j + 1);
        }
    }
    static bool match(const std::string& pattern, const std::string& name)
    {
        if (pattern == "*" || pattern == "<")
            return true;
        reference r{pattern, name, name.rfind('.'), std::vector<int>((pattern.size() + 1) * (name.size() + 1), 0)};
        return r.at(0, 0);
    }
};

}   // namespace

TEST_CASE("a pattern taken apart once matches as the first matcher did, for every short pattern and name of its letters")
{
    // Every pattern of up to 5 and every name of up to 5 of these: 9^5 by 3^5 pairs and their shorter ones.
    const std::string in_pattern = "ab.*?<>\"", in_name = "ab.";
    std::vector<std::string> patterns{""}, names{""};
    for (size_t at = 0, len = 0; len < 5; ++len)
        for (const size_t end = patterns.size(); at < end; ++at)
            for (const char c : in_pattern)
                patterns.push_back(patterns[at] + c);
    for (size_t at = 0, len = 0; len < 5; ++len)
        for (const size_t end = names.size(); at < end; ++at)
            for (const char c : in_name)
                names.push_back(names[at] + c);
    size_t differ = 0, matched = 0;
    for (const std::string& p : patterns)
    {
        dos_pattern prepared(p, true);
        for (const std::string& n : names)
        {
            const bool want = reference::match(p, n);
            matched += want;
            differ += prepared.matches(n) != want;
        }
    }
    CHECK(differ == 0);
    CHECK(matched > 100000);
}

TEST_CASE("a pattern of DOS_STARs costs a name pattern times name steps, and one longer than a name matches nothing "
          "(audit full-1 M1: 1023 '<' and 255 letters were 33 million steps for each name of a listing)")
{
    const std::string name(255, 'a');
    // As long as a pattern may be: answered for a thousand names in well under the second one name took.
    dos_pattern hostile(std::string(254, '<') + "\x01");
    const auto start = std::chrono::steady_clock::now();
    size_t hits = 0;
    for (int i = 0; i < 1000; ++i)
        hits += hostile.matches(name);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    CHECK(hits == 0);
    CHECK(ms < 2000);
    // Longer than a name may be it is no listing's, whatever it is made of; runs of '*' count once.
    CHECK_FALSE(dos_match(std::string(1023, '<') + "\x01", name));
    CHECK_FALSE(dos_match(std::string(256, '?'), name));
    CHECK(dos_match(std::string(2000, '*') + "a", name));
    CHECK(dos_match(std::string(255, '?'), name));
    CHECK(dos_match(std::string(255, '>'), "short"));
}

TEST_CASE("FILETIME and milliseconds since 1970")
{
    CHECK(filetime_of_ms(0) == filetime_epoch);
    CHECK(filetime_of_ms(1'700'000'000'123) == 116444736000000000ull + 17000000001230000ull);
    CHECK(ms_of_filetime(filetime_of_ms(1'700'000'000'123)) == 1'700'000'000'123);
    // Before 1970 a negative count of ms, rounded toward 1601: 5 ticks after 1601 is that far before 1970.
    CHECK(ms_of_filetime(5) == -11644473600000);
    CHECK(ms_of_filetime(filetime_of_ms(-86'400'000)) == -86'400'000);
    CHECK(filetime_of_ms(-1) == filetime_epoch - 10000);
}

TEST_CASE("a client's seconds as ns since 1970, held to what 64 bits hold rather than wrapped")
{
    CHECK(ns_of_seconds(1614830767, 5) == 1614830767000000005);
    CHECK(ns_of_seconds(-2, 500000000) == -1500000000);
    // scp's T record, rsync's and NFS's nfstime4 seconds are any 64-bit number.
    CHECK(ns_of_seconds(INT64_MAX) == (INT64_MAX / 1000000000 - 1) * 1000000000);
    CHECK(ns_of_seconds(INT64_MIN) == -(INT64_MAX / 1000000000 - 1) * 1000000000);
    CHECK(ns_of_seconds(INT64_MAX, 999999999) > 0);
}

TEST_CASE("a Windows path's streams and SFM characters, and a key's name as a Windows client is given it")
{
    std::string out;
    // The unnamed $DATA stream is the file itself, in any case; any other stream is no key.
    CHECK(windows_path("dir\\a.txt::$DATA", out) == fs_err::ok);
    CHECK(out == "dir/a.txt");
    CHECK(windows_path("a.txt::$data", out) == fs_err::ok);
    CHECK(out == "a.txt");
    CHECK(windows_path("a.zip:Zone.Identifier:$DATA", out) == fs_err::name_invalid);
    CHECK(windows_path("a.zip:Zone.Identifier", out) == fs_err::name_invalid);
    CHECK(windows_path("a:b", out) == fs_err::name_invalid);
    CHECK(windows_path("dir::$DATA\\a", out) == fs_err::name_invalid);
    CHECK(windows_path("a.txt:", out) == fs_err::name_invalid);
    // SFM's private-use characters are the ones they stand for: a Mac's "a:b" and "x." and a key's backslash.
    CHECK(windows_path("a\xEF\x80\xA2" "b\\x\xEF\x80\xA9", out) == fs_err::ok);
    CHECK(out == "a:b/x.");
    CHECK(windows_path("k\xEF\x80\xA6" "v", out) == fs_err::ok);
    CHECK(out == "k\\v");
    CHECK(windows_path("", out) == fs_err::ok);
    CHECK(out.empty());
    CHECK(windows_path("dir\\", out) == fs_err::ok);
    CHECK(out == "dir/");
    // A '/' is in no Windows name.
    CHECK(windows_path("a/b", out) == fs_err::name_invalid);
    // A control character SFM stands for is refused when the path is made a key.
    std::string key;
    CHECK(windows_path("a\xEF\x80\x81", out) == fs_err::ok);
    CHECK(path_to_key(out, '/', "", false, key) == fs_err::name_invalid);
    // A backslash SFM stands for is a name's, not a separator.
    CHECK(windows_path("d\\k\xEF\x80\xA6v", out) == fs_err::ok);
    CHECK(path_to_key(out, '/', "", false, key) == fs_err::ok);
    CHECK(key == "d/k\\v");

    // Back: what no Windows name holds is written as SFM writes it, a last space or period too.
    CHECK(windows_name("plain.txt") == "plain.txt");
    CHECK(windows_name("a\\b") == "a\xEF\x80\xA6" "b");
    CHECK(windows_name("q:x*?\"<>|") ==
          "q\xEF\x80\xA2" "x\xEF\x80\xA1\xEF\x80\xA5\xEF\x80\xA0\xEF\x80\xA3\xEF\x80\xA4\xEF\x80\xA7");
    CHECK(windows_name("end. ") == "end.\xEF\x80\xA8");
    CHECK(windows_name("end.") == "end\xEF\x80\xA9");
    CHECK(windows_name("a b.c") == "a b.c");
    // What cannot be given at all: an empty name, ".", "..", NUL, a control character, one holding SFM's own range.
    CHECK(windows_name("").empty());
    CHECK(windows_name(".").empty());
    CHECK(windows_name("..").empty());
    CHECK(windows_name(std::string("a\0b", 3)).empty());
    CHECK(windows_name("a\x01" "b").empty());
    CHECK(windows_name("a\xEF\x80\xA2" "b").empty());
    // Every name given goes back to the key's.
    for (const std::string n : {"a\\b", "q:x*?\"<>|", "end. ", "end.", "trail ", "x"})
    {
        REQUIRE(windows_path(windows_name(n), out) == fs_err::ok);
        CHECK(out == n);
    }
}

TEST_CASE("@GMT tokens: written and read back, impossible ones refused, taken out of a path anywhere")
{
    CHECK(gmt_token(0) == "@GMT-1970.01.01-00.00.00");
    CHECK(gmt_token(1'795'000'000'999) == "@GMT-2026.11.18-11.06.40");
    int64_t ms = 0;
    REQUIRE(parse_gmt_token("@GMT-2028.02.29-23.59.59", ms));
    CHECK(gmt_token(ms) == "@GMT-2028.02.29-23.59.59");
    REQUIRE(parse_gmt_token("@GMT-1970.01.01-00.00.00", ms));
    CHECK(ms == 0);
    for (int64_t t : {int64_t{0}, int64_t{951'782'400'000}, int64_t{1'795'000'000'000}, int64_t{4'102'444'799'000}})
    {
        REQUIRE(parse_gmt_token(gmt_token(t), ms));
        CHECK(ms == t);
    }
    // Not a day there was, not the shape, not UTC's digits.
    for (const char* bad : {"@GMT-2027.02.29-00.00.00", "@GMT-2026.02.31-00.00.00", "@GMT-2026.04.31-00.00.00",
                            "@GMT-2026.13.01-00.00.00", "@GMT-2026.00.10-00.00.00", "@GMT-2026.01.00-00.00.00",
                            "@GMT-2026.01.01-24.00.00", "@GMT-2026.01.01-00.60.00", "@GMT-2026.01.01-00.00.60",
                            "@GMT-1969.12.31-23.59.59", "@GMT-2026.1.01-00.00.00", "@gmt-2026.01.01-00.00.00",
                            "@GMT-2026.01.01-00.00.00Z", "@GMT-2026-01-01-00.00.00", "@GMT-2026.01.01 00.00.00",
                            "@GMT-２026.01.01-00.00.00", ""})
    {
        CAPTURE(bad);
        CHECK_FALSE(parse_gmt_token(bad, ms));
    }
    // A version's snapshot is the second after it, whose @GMT path then holds it.
    CHECK(gmt_second_of(0) == 0);
    CHECK(gmt_second_of(1000) == 1000);
    CHECK(gmt_second_of(1001) == 2000);
    CHECK(gmt_second_of(1'795'000'000'111) == 1'795'000'001'000);
    const std::string tok = "@GMT-2026.11.22-10.00.00";
    std::string p = tok + "\\dir\\a.txt";
    REQUIRE(strip_gmt_token(p, '\\', ms));
    CHECK(p == "dir\\a.txt");
    CHECK(gmt_token(ms) == tok);
    p = "dir\\" + tok + "\\a.txt";
    REQUIRE(strip_gmt_token(p, '\\', ms));
    CHECK(p == "dir\\a.txt");
    p = "dir\\" + tok;
    REQUIRE(strip_gmt_token(p, '\\', ms));
    CHECK(p == "dir");
    p = tok;
    REQUIRE(strip_gmt_token(p, '\\', ms));
    CHECK(p.empty());
    p = "dir/" + tok + "/a";
    REQUIRE(strip_gmt_token(p, '/', ms));
    CHECK(p == "dir/a");
    p = "dir\\x" + tok + "\\a.txt";
    CHECK_FALSE(strip_gmt_token(p, '\\', ms));
    CHECK(p == "dir\\x" + tok + "\\a.txt");
    p = "dir\\a.txt";
    CHECK_FALSE(strip_gmt_token(p, '\\', ms));
}

TEST_CASE("a Windows path naming a stream: the file and the stream apart, $DATA alone")
{
    std::string out, stream;
    CHECK(windows_path("dir\\a.txt:geheim", out, stream) == fs_err::ok);
    CHECK(out == "dir/a.txt");
    CHECK(stream == "geheim");
    CHECK(windows_path("a.zip:Zone.Identifier:$DATA", out, stream) == fs_err::ok);
    CHECK(out == "a.zip");
    CHECK(stream == "Zone.Identifier");
    CHECK(windows_path("a.txt:s:$data", out, stream) == fs_err::ok);
    CHECK(stream == "s");
    CHECK(windows_path("a.txt::$DATA", out, stream) == fs_err::ok);
    CHECK(out == "a.txt");
    CHECK(stream.empty());
    CHECK(windows_path("a.txt", out, stream) == fs_err::ok);
    CHECK(stream.empty());
    // Another stream type, an unnamed file, a stream in a folder's name, a '\' or NUL in the stream's name.
    CHECK(windows_path("a.txt:s:$FOO", out, stream) == fs_err::name_invalid);
    CHECK(windows_path(":s", out, stream) == fs_err::name_invalid);
    CHECK(windows_path("a:b\\c", out, stream) == fs_err::name_invalid);
    CHECK(windows_path(std::string("a.txt:s\0x", 9), out, stream) == fs_err::name_invalid);
    CHECK(windows_path("a.txt:" + std::string(256, 's'), out, stream) == fs_err::name_invalid);
    CHECK(windows_path("a.txt:" + std::string(255, 's'), out, stream) == fs_err::ok);
    CHECK(windows_path("a.txt:\xff", out, stream) == fs_err::name_invalid);
}

TEST_CASE("a file's default id is the first 64 bits of SHA-256(bucket, 0, key), never 0")
{
    // printf 'b\0k' | sha256sum begins 265def662ae38081.
    CHECK(default_file_id("b", "k") == default_file_id("b", "k"));
    CHECK(default_file_id("b", "k") != default_file_id("b", "k2"));
    CHECK(default_file_id("b", "k") != default_file_id("b2", "k"));
    // The 0 between them: ("ab", "c") is not ("a", "bc").
    CHECK(default_file_id("ab", "c") != default_file_id("a", "bc"));
    CHECK(default_file_id("b", "k") == 0x265def662ae38081ull);
}

TEST_CASE("a Windows path's names hold no pattern or device character as it is; a stream's name may (smbtorture "
          "smb2.streams.names)")
{
    std::string out, stream;
    for (const char* bad : {"dir\\stream*", "a?b.txt", "a<b", "a>b", "a\"b", "a|b", "dir*\\file.txt"})
    {
        CAPTURE(bad);
        CHECK(windows_path(bad, out, stream) == fs_err::name_invalid);
    }
    // Before, "stream*:?Stream*:$DATA" opened a stream of a file named `stream*`.
    CHECK(windows_path("dir\\stream*:?Stream*:$DATA", out, stream) == fs_err::name_invalid);
    // A stream's own name holds them, as Windows lets it.
    REQUIRE(windows_path("dir\\file.txt:?Stream*:$DATA", out, stream) == fs_err::ok);
    CHECK(out == "dir/file.txt");
    CHECK(stream == "?Stream*");
}
