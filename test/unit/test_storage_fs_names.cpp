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

TEST_CASE("FILETIME and milliseconds since 1970")
{
    CHECK(filetime_of_ms(0) == filetime_epoch);
    CHECK(filetime_of_ms(1'700'000'000'123) == 116444736000000000ull + 17000000001230000ull);
    CHECK(ms_of_filetime(filetime_of_ms(1'700'000'000'123)) == 1'700'000'000'123);
    CHECK(ms_of_filetime(5) == 0);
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
