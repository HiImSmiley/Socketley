// The information classes: each listing entry and QUERY_INFO answer at the size MS-FSCC gives it, entries chained by
// NextEntryOffset and aligned to eight bytes, and a listing that stops at its buffer.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/storage/smb/smb_info.h"

using namespace socketley::storage::smb;

namespace
{

uint32_t g32(std::string_view s, size_t at)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(s[at])) | static_cast<uint32_t>(static_cast<uint8_t>(s[at + 1])) << 8 |
           static_cast<uint32_t>(static_cast<uint8_t>(s[at + 2])) << 16 | static_cast<uint32_t>(static_cast<uint8_t>(s[at + 3])) << 24;
}

info_entry file(std::string name)
{
    info_entry e;
    e.name = std::move(name);
    e.basics.end_of_file = 1000;
    e.basics.allocation = 4096;
    e.basics.last_write = 0x01d9000000000000ull;
    e.file_id = 77;
    return e;
}

}   // namespace

TEST_CASE("each listing class's entry is its fixed size and the name in UTF-16LE")
{
    const struct { uint8_t cls; size_t fixed; } classes[] = {
        {fi_directory, 64}, {fi_full_directory, 68}, {fi_both_directory, 94}, {fi_names, 12},
        {fi_id_both_directory, 104}, {fi_id_full_directory, 80}};
    for (const auto& c : classes)
    {
        std::string out;
        size_t last = 0;
        REQUIRE(append_entry(out, last, c.cls, file("abc"), 65536));
        CHECK_MESSAGE(out.size() == c.fixed + 6, int(c.cls));
        CHECK(out.substr(out.size() - 6) == std::string("a\0b\0c\0", 6));
    }
    std::string out;
    size_t last = 0;
    CHECK_FALSE(append_entry(out, last, fi_basic, file("x"), 65536));
    CHECK(out.empty());
}

TEST_CASE("entries chain by NextEntryOffset, each 8-byte aligned, and the one that does not fit is left out")
{
    std::string out;
    size_t last = 0;
    REQUIRE(append_entry(out, last, fi_id_both_directory, file("a"), 4096));
    REQUIRE(append_entry(out, last, fi_id_both_directory, file("bb"), 4096));
    REQUIRE(append_entry(out, last, fi_id_both_directory, file("ccc"), 4096));
    const uint32_t first = g32(out, 0);
    CHECK(first == 112);   // 104 + 2 padded to 112
    const uint32_t second = g32(out, first);
    CHECK(second % 8 == 0);
    CHECK(g32(out, first + second) == 0);
    // The file id at its place, and a directory's sizes as nothing.
    CHECK(static_cast<uint8_t>(out[96]) == 77);
    info_entry d = file("dir");
    d.directory = true;
    std::string one;
    size_t l = 0;
    REQUIRE(append_entry(one, l, fi_directory, d, 4096));
    CHECK(g32(one, 40) == 0);
    CHECK((g32(one, 56) & attr_directory));
    // A buffer one byte too short takes nothing more.
    const size_t full = out.size();
    std::string tight = out;
    size_t tl = last;
    CHECK_FALSE(append_entry(tight, tl, fi_id_both_directory, file("dddd"), static_cast<uint32_t>(((full + 7) & ~size_t{7}) + 104 + 8 - 1)));
    CHECK(tight == out);
    CHECK(tl == last);
}

TEST_CASE("a file's QUERY_INFO classes and a file system's, each at its size, and others refused")
{
    const info_entry e = file("Bericht.docx");
    CHECK(file_info(fi_basic, e, "").size() == 40);
    CHECK(file_info(fi_standard, e, "").size() == 24);
    CHECK(file_info(fi_internal, e, "").size() == 8);
    CHECK(file_info(fi_network_open, e, "").size() == 56);
    CHECK(file_info(fi_attribute_tag, e, "").size() == 8);
    CHECK(file_info(fi_all, e, "\\dir\\Bericht.docx").size() == 100 + 34);
    CHECK(file_info(fi_name, e, "\\x").size() == 4 + 4);
    CHECK(file_info(fi_stream, e, "").size() == 24 + 14);
    CHECK(file_info(0x7f, e, "").empty());
    volume v;
    v.label = "fotos";
    v.total_units = 1000;
    v.free_units = 400;
    v.caller_free_units = 300;
    CHECK(fs_info(fs_volume, v).size() == 18 + 10);
    CHECK(fs_info(fs_size, v).size() == 24);
    CHECK(fs_info(fs_device, v).size() == 8);
    CHECK(fs_info(fs_attribute, v).size() == 12 + 8);
    const std::string full = fs_info(fs_full_size, v);
    REQUIRE(full.size() == 32);
    CHECK(g32(full, 8) == 300);
    CHECK(g32(full, 16) == 400);
    CHECK(fs_info(fs_sector_size, v).size() == 28);
    CHECK(fs_info(0x55, v).empty());
}
