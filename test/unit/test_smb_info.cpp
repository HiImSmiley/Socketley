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
    // Reparse points among the attributes, which Linux's cifs asks before it makes a symbolic link; EAs and ACLs too.
    const uint32_t fs_attrs = g32(fs_info(fs_attribute, v), 0);
    CHECK((fs_attrs & 0x80) != 0);
    CHECK((fs_attrs & 0x800000) != 0);
    CHECK((fs_attrs & 0x8) != 0);
    const std::string full = fs_info(fs_full_size, v);
    REQUIRE(full.size() == 32);
    CHECK(g32(full, 8) == 300);
    CHECK(g32(full, 16) == 400);
    CHECK(fs_info(fs_sector_size, v).size() == 28);
    CHECK(fs_info(0x55, v).empty());
}

TEST_CASE("a Security Descriptor built is read back the same, and one with any offset or size wrong is refused")
{
    security_desc d;
    d.control = se_dacl_present | se_self_relative;
    d.has_owner = d.has_group = d.has_dacl = true;
    d.owner = {5, {21, 1, 2, 3, 1000}};
    d.group = {5, {21, 1, 2, 3, 513}};
    d.dacl = {{ace_allowed, ace_object_inherit | ace_container_inherit, mask_full, d.owner},
              {ace_allowed, 0, mask_full, {5, {32, 544}}},
              {ace_allowed, 0, mask_read, {5, {11}}},
              {ace_denied, 0, 0x00010000, {1, {0}}}};
    const uint32_t all = sec_owner | sec_group | sec_dacl;
    const std::string b = build_security(d, all);
    security_desc back;
    REQUIRE(parse_security(b, back));
    CHECK(same_security(d, back, all));
    CHECK(build_security(back, all) == b);
    CHECK(sid_text(back.owner) == "S-1-5-21-1-2-3-1000");
    // In another order and with other inheritance flags it is the same; with a mask or a SID changed it is not.
    security_desc moved = back;
    std::swap(moved.dacl[0], moved.dacl[3]);
    moved.dacl[1].flags = ace_container_inherit;
    CHECK(same_security(d, moved, all));
    security_desc changed = back;
    changed.dacl[2].mask = mask_modify;
    CHECK_FALSE(same_security(d, changed, all));
    changed = back;
    changed.dacl[1].who.subs.back() = 545;
    CHECK_FALSE(same_security(d, changed, all));
    changed = back;
    changed.dacl.pop_back();
    CHECK_FALSE(same_security(d, changed, all));
    // Only the parts asked are compared.
    changed = back;
    changed.owner.subs.back() = 1001;
    CHECK_FALSE(same_security(d, changed, all));
    CHECK(same_security(d, changed, sec_dacl));

    // Every 32-bit offset of the header and every size field past the end, or a byte short: refused, never read out of.
    for (size_t at : {4u, 8u, 12u, 16u})
    {
        CAPTURE(at);
        std::string bad = b;
        const uint32_t past = static_cast<uint32_t>(b.size());
        bad[at] = static_cast<char>(past & 0xff);
        bad[at + 1] = static_cast<char>(past >> 8);
        bad[at + 2] = bad[at + 3] = '\0';
        security_desc x;
        CHECK_FALSE(parse_security(bad, x));
    }
    for (size_t cut = 0; cut < b.size(); ++cut)
    {
        security_desc x;
        CHECK_FALSE(parse_security(b.substr(0, cut), x));
    }
    // A SID of 16 sub-authorities, an ACL that says more ACEs or bytes than it holds.
    {
        const uint32_t dacl_off = static_cast<uint32_t>(static_cast<uint8_t>(b[16]) | static_cast<uint8_t>(b[17]) << 8);
        std::string bad = b;
        bad[dacl_off + 4] = 0x7f;   // AceCount
        security_desc x;
        CHECK_FALSE(parse_security(bad, x));
        bad = b;
        bad[dacl_off + 2] = static_cast<char>(0xff);   // AclSize
        bad[dacl_off + 3] = static_cast<char>(0xff);
        CHECK_FALSE(parse_security(bad, x));
        const uint32_t owner_off = static_cast<uint32_t>(static_cast<uint8_t>(b[4]) | static_cast<uint8_t>(b[5]) << 8);
        bad = b;
        bad[owner_off + 1] = 16;   // SubAuthorityCount
        CHECK_FALSE(parse_security(bad, x));
    }
    // A descriptor without a DACL (NULL DACL) reads as none, and builds without one.
    security_desc null_dacl;
    null_dacl.control = se_self_relative;
    null_dacl.has_owner = true;
    null_dacl.owner = d.owner;
    security_desc nd;
    REQUIRE(parse_security(build_security(null_dacl, sec_owner), nd));
    CHECK(nd.has_owner);
    CHECK_FALSE(nd.has_dacl);
}
