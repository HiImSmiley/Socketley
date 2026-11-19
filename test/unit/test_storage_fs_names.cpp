// The file layer's names: what a name may be, a protocol's path made a key, and the wildcards Windows lists with.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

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

TEST_CASE("FILETIME and milliseconds since 1970")
{
    CHECK(filetime_of_ms(0) == filetime_epoch);
    CHECK(filetime_of_ms(1'700'000'000'123) == 116444736000000000ull + 17000000001230000ull);
    CHECK(ms_of_filetime(filetime_of_ms(1'700'000'000'123)) == 1'700'000'000'123);
    CHECK(ms_of_filetime(5) == 0);
}
