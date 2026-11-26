// The cache's mutation journal: what is appended is what a replay hands back, whatever its length.
//
// A record longer than the replay would read was written whole and then taken for damage: the replay stopped at it,
// and the next open cut it and every record after it off the file. A runtime with a --read-buffer above that length
// took such a command and lost what followed it at the next start.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdio>
#include <string>
#include <unistd.h>
#include <vector>

#include "shared/persist/mutation_journal.h"

namespace
{

std::string temp_path()
{
    static int n = 0;
    return "/tmp/skl-mutation-journal-" + std::to_string(::getpid()) + "-" + std::to_string(++n);
}

// Removes its file on every exit path, a failed REQUIRE included.
struct tmp_file
{
    std::string path;
    explicit tmp_file(std::string p) : path(std::move(p)) {}
    ~tmp_file() { ::unlink(path.c_str()); }
};

}   // namespace

TEST_CASE("a record longer than 64 MiB is replayed, and so is every record after it")
{
    const tmp_file tf(temp_path());
    const std::string& p = tf.path;
    const std::string big(70u << 20, 'v');
    {
        mutation_journal j;
        REQUIRE(j.open_append(p, "owner"));
        j.append("set a 1");
        j.append(big);
        j.append("set b 2");
        REQUIRE(j.flush());
    }
    std::vector<size_t> sizes;
    std::string last;
    mutation_journal::replay_stats st;
    REQUIRE(mutation_journal::replay(p, [&](std::string_view r) { sizes.push_back(r.size()); last.assign(r); }, st));
    CHECK(st.records == 3);
    REQUIRE(sizes.size() == 3);
    CHECK(sizes[1] == big.size());
    CHECK(last == "set b 2");
    CHECK_FALSE(st.torn);
}

TEST_CASE("a tail of zeros, a size on the disk before its blocks, is torn; an empty record before data is a record")
{
    // A power cut under --fsync interval left a journal whose size had reached the disk and whose last blocks had
    // not: zeros there, which frame as empty records (length 0, CRC32 0). The search runtime read them as records it
    // could not decode and refused the index, the synced records before them too.
    const tmp_file tf(temp_path());
    const std::string& p = tf.path;
    {
        mutation_journal j;
        REQUIRE(j.open_append(p, "owner"));
        j.append("set a 1");
        j.append("set b 2");
        REQUIRE(j.flush());
    }
    {
        FILE* f = std::fopen(p.c_str(), "ab");
        REQUIRE(f);
        const std::string zeros(8192, '\0');
        std::fwrite(zeros.data(), 1, zeros.size(), f);
        std::fclose(f);
    }
    std::vector<std::string> got;
    mutation_journal::replay_stats st;
    REQUIRE(mutation_journal::replay(p, [&](std::string_view r) { got.emplace_back(r); }, st));
    CHECK(got == std::vector<std::string>{"set a 1", "set b 2"});
    CHECK(st.torn);
    CHECK(st.dropped_bytes == 8192);
    // Opened again for appending, the tail is cut and the next record follows the last good one.
    {
        mutation_journal j;
        REQUIRE(j.open_append(p, "owner"));
        j.append("set c 3");
        REQUIRE(j.flush());
    }
    got.clear();
    REQUIRE(mutation_journal::replay(p, [&](std::string_view r) { got.emplace_back(r); }, st));
    CHECK(got == std::vector<std::string>{"set a 1", "set b 2", "set c 3"});
    CHECK_FALSE(st.torn);

    // An empty record written as one, with records after it, is replayed as it was.
    const tmp_file tf2(temp_path());
    {
        mutation_journal j;
        REQUIRE(j.open_append(tf2.path, "owner"));
        j.append("x");
        j.append("");
        j.append("y");
        REQUIRE(j.flush());
    }
    got.clear();
    REQUIRE(mutation_journal::replay(tf2.path, [&](std::string_view r) { got.emplace_back(r); }, st));
    CHECK(got == std::vector<std::string>{"x", "", "y"});
    CHECK_FALSE(st.torn);
}

TEST_CASE("a record whose bytes do not match its checksum still ends the replay")
{
    const tmp_file tf(temp_path());
    const std::string& p = tf.path;
    {
        mutation_journal j;
        REQUIRE(j.open_append(p, "owner"));
        j.append("set a 1");
        j.append("set b 2");
        REQUIRE(j.flush());
    }
    // The last byte of the file belongs to the second record.
    FILE* f = std::fopen(p.c_str(), "r+b");
    REQUIRE(f);
    std::fseek(f, -1, SEEK_END);
    std::fputc('X', f);
    std::fclose(f);
    std::vector<std::string> got;
    mutation_journal::replay_stats st;
    REQUIRE(mutation_journal::replay(p, [&](std::string_view r) { got.emplace_back(r); }, st));
    REQUIRE(got.size() == 1);
    CHECK(got[0] == "set a 1");
}

TEST_CASE("the record checksum is CRC-32 at every length and alignment")
{
    // The bitwise definition the table form must agree with, so a slip in the eight-byte fold shows here and not as a journal the next build cannot replay.
    auto bitwise = [](std::string_view s) {
        uint32_t c = 0xFFFFFFFFu;
        for (const unsigned char b : s)
        {
            c ^= b;
            for (int k = 0; k < 8; ++k)
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        return c ^ 0xFFFFFFFFu;
    };
    CHECK(socketley::crc::crc32("123456789") == 0xCBF43926u);
    std::string buf;
    uint32_t    x = 0x12345678u;
    for (int i = 0; i < 300; ++i)
    {
        x = x * 1664525u + 1013904223u;
        buf.push_back(static_cast<char>(x >> 24));
    }
    for (size_t off = 0; off < 8; ++off)
        for (size_t len = 0; len + off <= 140; ++len)
            CHECK(socketley::crc::crc32(std::string_view(buf).substr(off, len))
                  == bitwise(std::string_view(buf).substr(off, len)));
}
