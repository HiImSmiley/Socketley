// What a network drive keeps beside an object and writes before it changes one in place (drive_parts.h): the part
// size and the multipart ETag of its parts, the file of the parts' digests, and the apply journal, read whole and
// applied to a file.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/storage/drive_parts.h"
#include "runtime/storage/digest.h"
#include "runtime/storage/object_format.h"
#include "shared/util/crc.h"

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

using namespace socketley::storage;

namespace
{

std::string pattern(size_t n, unsigned seed)
{
    std::string s(n, '\0');
    uint32_t x = seed * 2654435761u + 1;
    for (size_t i = 0; i < n; ++i)
    {
        x = x * 1103515245u + 12345u;
        s[i] = static_cast<char>(x >> 16);
    }
    return s;
}

// The digests of `data` over parts of `part`, each taken alone.
std::vector<part_digest> digests_of(std::string_view data, uint64_t part)
{
    std::vector<part_digest> out;
    for (uint64_t at = 0; at < data.size(); at += part)
    {
        const std::string_view p = data.substr(at, part);
        out.push_back({md5_of(p), socketley::crc::crc64nvme(p.data(), p.size())});
    }
    return out;
}

std::string be64(uint64_t v)
{
    std::string out(8, '\0');
    for (int i = 7; i >= 0; --i, v >>= 8)
        out[static_cast<size_t>(i)] = static_cast<char>(v & 0xff);
    return out;
}

object_meta drive_object(std::string_view data)
{
    object_meta m;
    set_drive_meta(m, data.size(), drive_part_size(data.size()), digests_of(data, drive_part_size(data.size())));
    m.mtime_ms = 1700000000123;
    return m;
}

// A whole journal of `p`, whose ranges' bytes are `bytes` in order.
std::string journal(const apply_plan& p, std::string_view bytes)
{
    std::string j = encode_apply_head(p);
    j.append(bytes);
    j += encode_apply_trailer(socketley::crc::crc64nvme(j.data(), j.size()));
    return j;
}

}   // namespace

TEST_CASE("the part size is 8 MiB, doubled only past S3's 10000 parts")
{
    CHECK(drive_part_size(0) == drive_part_bytes);
    CHECK(drive_part_size(1) == drive_part_bytes);
    CHECK(drive_part_size(uint64_t{drive_max_parts} * drive_part_bytes) == drive_part_bytes);
    CHECK(drive_part_size(uint64_t{drive_max_parts} * drive_part_bytes + 1) == 2 * drive_part_bytes);
    CHECK(drive_part_count(0, drive_part_bytes) == 0);
    CHECK(drive_part_count(drive_part_bytes, drive_part_bytes) == 1);
    CHECK(drive_part_count(drive_part_bytes + 1, drive_part_bytes) == 2);
    CHECK(drive_part_count(10ull << 40, drive_part_size(10ull << 40)) <= drive_max_parts);
    // Near 2^64 the count is what it is, not wrapped to nothing (audit R12-H2).
    CHECK(drive_part_count(~uint64_t{0} - 1, drive_part_bytes) == (~uint64_t{0} - 1) / drive_part_bytes + 1);
    CHECK(drive_part_count(~uint64_t{0}, 1) == ~uint64_t{0});
    CHECK(drive_part_count(~uint64_t{0} - 1, drive_part_size(~uint64_t{0} - 1)) <= drive_max_parts);
    CHECK(drive_part_count(~uint64_t{0} - 1, drive_part_size(~uint64_t{0} - 1)) > 0);
}

TEST_CASE("a drive's object has the multipart ETag, the part sizes and the whole CRC64NVME of its bytes")
{
    const std::string data = pattern(20u << 20, 1);
    object_meta m;
    m.extra.emplace_back(std::string(part_numbers_extra), "1-3");
    set_drive_meta(m, data.size(), drive_part_bytes, digests_of(data, drive_part_bytes));
    // md5(md5(p1) md5(p2) md5(p3))-3, as S3 computes it.
    std::string cat;
    for (uint64_t at = 0; at < data.size(); at += drive_part_bytes)
    {
        const md5_t d = md5_of(std::string_view(data).substr(at, drive_part_bytes));
        cat.append(reinterpret_cast<const char*>(d.data()), d.size());
    }
    CHECK(m.etag() == hex(md5_of(cat)) + "-3");
    CHECK(m.size == data.size());
    CHECK(m.checksum.algo == checksum_algo::crc64nvme);
    CHECK(m.checksum.composite == 0);
    CHECK(m.checksum.raw_bytes() == be64(socketley::crc::crc64nvme(data.data(), data.size())));
    part_list l;
    REQUIRE(part_list_of(m, l));
    CHECK(l.sizes == std::vector<uint64_t>{drive_part_bytes, drive_part_bytes, (20u << 20) - 2 * drive_part_bytes});
    CHECK(l.numbers == std::vector<uint32_t>{1, 2, 3});

    SUBCASE("one part is still -1")
    {
        const std::string small = pattern(5000, 2);
        object_meta s;
        set_drive_meta(s, small.size(), drive_part_bytes, digests_of(small, drive_part_bytes));
        const md5_t d = md5_of(small);
        CHECK(s.etag() == hex(md5_of(std::string_view(reinterpret_cast<const char*>(d.data()), d.size()))) + "-1");
        CHECK(s.checksum.raw_bytes() == be64(socketley::crc::crc64nvme(small.data(), small.size())));
    }
    SUBCASE("an empty file is the plain MD5 of no bytes")
    {
        object_meta e;
        set_drive_meta(e, 0, drive_part_bytes, {});
        CHECK(e.etag() == "d41d8cd98f00b204e9800998ecf8427e");
        CHECK(e.parts == 0);
    }
}

TEST_CASE("the parts' digests are read back only for the version they were taken of")
{
    const std::string data = pattern(17u << 20, 3);
    const object_meta m = drive_object(data);
    const std::vector<part_digest> d = digests_of(data, drive_part_bytes);
    const std::string file = encode_part_digests(m, drive_part_bytes, d);
    uint64_t part = 0;
    std::vector<part_digest> back;
    REQUIRE(decode_part_digests(file, m, part, back));
    CHECK(part == drive_part_bytes);
    CHECK(back == d);

    object_meta later = m;
    later.mtime_ms += 1;
    CHECK_FALSE(decode_part_digests(file, later, part, back));
    object_meta other = drive_object(pattern(17u << 20, 4));
    other.mtime_ms = m.mtime_ms;
    CHECK_FALSE(decode_part_digests(file, other, part, back));
    for (size_t at : {size_t{3}, size_t{20}, file.size() / 2, file.size() - 1})
    {
        std::string bent = file;
        bent[at] = static_cast<char>(bent[at] ^ 0x40);
        CHECK_FALSE(decode_part_digests(bent, m, part, back));
    }
    CHECK_FALSE(decode_part_digests(file.substr(0, file.size() - 1), m, part, back));
    // Digests that do not make the version's ETag are not its, whatever the file says it is of.
    std::vector<part_digest> wrong = d;
    wrong[1].md5[0] ^= 1;
    CHECK_FALSE(decode_part_digests(encode_part_digests(m, drive_part_bytes, wrong), m, part, back));
    CHECK(part_digests_rel_path("a/b.txt") == "parts/" + key_hash("a/b.txt"));
}

TEST_CASE("an apply journal is read back whole, and torn or bent it is no journal")
{
    apply_plan p;
    p.key = "docs/db.bin";
    p.ino = 1234;
    p.dev = 66;
    p.from = drive_object(pattern(9u << 20, 5));
    p.to = drive_object(pattern(9u << 20, 6));
    p.file_len = 4096 + (9u << 20);
    p.ranges = {{4096 + 100, 7}, {4096 + 5000, 3}, {0, 4096}};
    const std::string bytes = pattern(7 + 3 + 4096, 7);
    const std::string j = journal(p, bytes);
    apply_plan back;
    uint64_t at = 0;
    REQUIRE(decode_apply(j, back, at));
    CHECK(back.key == p.key);
    CHECK(back.ino == p.ino);
    CHECK(back.dev == p.dev);
    CHECK(back.from == p.from);
    CHECK(back.to == p.to);
    CHECK(back.file_len == p.file_len);
    REQUIRE(back.ranges.size() == 3);
    CHECK(back.ranges[1].off == 4096 + 5000);
    CHECK(back.ranges[2].len == 4096);
    CHECK(j.substr(at, bytes.size()) == bytes);
    CHECK(apply_matches(back, p.from));
    CHECK(apply_matches(back, p.to));
    CHECK_FALSE(apply_matches(back, drive_object(pattern(9u << 20, 8))));

    // Its head alone, from a prefix of it, says the same.
    apply_plan head;
    uint64_t hat = 0;
    REQUIRE(decode_apply_head(j.substr(0, at + 1), j.size(), head, hat));
    CHECK(hat == at);
    CHECK_FALSE(decode_apply_head(j.substr(0, at - 1), j.size(), head, hat));

    for (size_t cut : {size_t{0}, size_t{8}, at, j.size() - 17, j.size() - 1})
        CHECK_FALSE(decode_apply(j.substr(0, cut), back, at));
    for (size_t bend : {size_t{9}, at / 2, at + 2, j.size() - 12})
    {
        std::string bent = j;
        bent[bend] = static_cast<char>(bent[bend] ^ 1);
        CHECK_FALSE(decode_apply(bent, back, at));
    }
    // Ranges that do not fill the journal, or reach past the file, are not a journal either.
    CHECK_FALSE(decode_apply(journal(p, bytes + "x"), back, at));
    apply_plan past = p;
    past.ranges[0].off = p.file_len - 3;
    CHECK_FALSE(decode_apply(journal(past, bytes), back, at));
}

TEST_CASE("a journal applied writes its ranges into the file, grows it, and is applied again to the same end")
{
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / ("drive_parts_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const std::string file = (dir / "obj").string(), jpath = (dir / "journal").string();
    const std::string old = pattern(10000, 9);
    std::string want = old;
    apply_plan p;
    p.key = "k";
    p.from = drive_object(old);
    p.file_len = 12000;
    p.ranges = {{10, 5}, {9998, 2002}, {0, 3}};
    const std::string bytes = pattern(5 + 2002 + 3, 10);
    want.replace(10, 5, bytes.substr(0, 5));
    want.resize(12000, '\0');
    want.replace(9998, 2002, bytes.substr(5, 2002));
    want.replace(0, 3, bytes.substr(2007, 3));
    p.to = drive_object(want);
    {
        const int fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
        REQUIRE(::write(fd, old.data(), old.size()) == static_cast<ssize_t>(old.size()));
        ::close(fd);
        const std::string j = journal(p, bytes);
        const int jf = ::open(jpath.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
        REQUIRE(::write(jf, j.data(), j.size()) == static_cast<ssize_t>(j.size()));
        ::close(jf);
    }
    for (int round = 0; round < 2; ++round)
    {
        const int jf = ::open(jpath.c_str(), O_RDONLY);
        const int fd = ::open(file.c_str(), O_RDWR);
        apply_plan back;
        uint64_t at = 0;
        REQUIRE(read_apply_journal(jf, back, at));
        CHECK(apply_journal(jf, at, fd, back) == 0);
        std::string got(20000, '\0');
        got.resize(static_cast<size_t>(::pread(fd, got.data(), got.size(), 0)));
        CHECK(got == want);
        ::close(fd);
        ::close(jf);
    }
    // A journal cut short reads as none.
    std::filesystem::resize_file(jpath, std::filesystem::file_size(jpath) - 1);
    const int jf = ::open(jpath.c_str(), O_RDONLY);
    apply_plan back;
    uint64_t at = 0;
    CHECK_FALSE(read_apply_journal(jf, back, at));
    ::close(jf);
    std::filesystem::remove_all(dir);
}
