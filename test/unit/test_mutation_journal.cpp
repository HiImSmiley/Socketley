// The cache's mutation journal: what is appended is what a replay hands back, whatever its length.
//
// A record longer than the replay would read was written whole and then taken for damage: the replay stopped at it,
// and the next open cut it and every record after it off the file. A runtime with a --read-buffer above that length
// took such a command and lost what followed it at the next start.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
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

TEST_CASE("a record that does not read with whole ones after it is damage: nothing is replayed past it, cut, or opened")
{
    // Corrupted in a payload (its header still says where the next record is) and in a header (it does not).
    for (const bool in_header : {false, true})
    {
        CAPTURE(in_header);
        const tmp_file tf(temp_path());
        const std::string& p = tf.path;
        size_t second = 0;
        {
            mutation_journal j;
            REQUIRE(j.open_append(p, "owner"));
            j.append("set a 1");
            REQUIRE(j.flush());
            second = static_cast<size_t>(j.bytes());
            for (int i = 0; i < 6; ++i)
                j.append("set key-" + std::to_string(i) + " " + std::string(200, 'v'));
            REQUIRE(j.flush());
        }
        FILE* f = std::fopen(p.c_str(), "r+b");
        REQUIRE(f);
        // The second record: its length made one no file holds, or a byte of its value another.
        std::fseek(f, static_cast<long>(second + (in_header ? 2 : 40)), SEEK_SET);
        std::fputc(in_header ? 0x7f : 'X', f);
        std::fseek(f, 0, SEEK_END);
        const long size = std::ftell(f);
        std::fclose(f);

        std::vector<std::string> got;
        mutation_journal::replay_stats st;
        CHECK_FALSE(mutation_journal::replay(p, [&](std::string_view r) { got.emplace_back(r); }, st));
        CHECK(st.damaged);
        CHECK(st.damaged_at == second);
        CHECK_FALSE(st.torn);
        CHECK(got.size() == 1);

        mutation_journal j;
        CHECK_FALSE(j.open_append(p, "owner"));
        CHECK(j.refusal().find("damaged at byte " + std::to_string(second)) != std::string::npos);
        CHECK(j.refusal().find(p) != std::string::npos);
        f = std::fopen(p.c_str(), "rb");
        REQUIRE(f);
        std::fseek(f, 0, SEEK_END);
        CHECK(std::ftell(f) == size);
        std::fclose(f);
    }
}

TEST_CASE("a block of zeros with whole records behind it is a power cut's hole: cut there, the records behind it counted")
{
    // The hole as blocks of the file (records lie across its edges), and as nothing but zeros from one record's start
    // to another's.
    for (const bool on_records : {false, true})
    {
        CAPTURE(on_records);
        const tmp_file tf(temp_path());
        const std::string& p = tf.path;
        std::vector<uint64_t> starts;
        uint64_t end = 0;
        {
            mutation_journal j;
            REQUIRE(j.open_append(p, "owner"));
            for (int i = 0; i < 60; ++i)
            {
                starts.push_back(j.bytes());
                // Built by appending: g++ 13 on arm64 takes the temporaries' operator+ for a copy past a 16-byte buffer.
                std::string line = "set key-";
                line += std::to_string(i);
                line += ' ';
                line.append(300, 'v');
                j.append(line);
            }
            REQUIRE(j.flush());
            end = j.bytes();
        }
        REQUIRE(end > 3 * 4096);
        uint64_t from = 4096, to = 8192;
        if (on_records)
        {
            // From the last record that begins before the second block to the first that begins after the third.
            from = *std::prev(std::upper_bound(starts.begin(), starts.end(), uint64_t{4096}));
            to = *std::lower_bound(starts.begin(), starts.end(), uint64_t{3 * 4096});
        }
        FILE* f = std::fopen(p.c_str(), "r+b");
        REQUIRE(f);
        std::fseek(f, static_cast<long>(from), SEEK_SET);
        const std::string zeros(to - from, '\0');
        std::fwrite(zeros.data(), 1, zeros.size(), f);
        std::fclose(f);
        // Cut where the first record the hole touches begins; whole behind it are those that begin at or after `to`.
        const uint64_t cut = *std::prev(std::upper_bound(starts.begin(), starts.end(), from));
        const auto kept = static_cast<size_t>(std::lower_bound(starts.begin(), starts.end(), cut) - starts.begin());
        const auto behind = static_cast<uint64_t>(starts.end() - std::lower_bound(starts.begin(), starts.end(), to));

        std::vector<std::string> got;
        mutation_journal::replay_stats st;
        REQUIRE(mutation_journal::replay(p, [&](std::string_view r) { got.emplace_back(r); }, st));
        CHECK(st.hole);
        CHECK(st.torn);
        CHECK_FALSE(st.damaged);
        CHECK(st.hole_at == cut);
        CHECK(st.dropped_records == behind);
        CHECK(got.size() == kept);
        CHECK(mutation_journal::hole_text(p, st).find("cut at byte " + std::to_string(cut)) != std::string::npos);

        mutation_journal j;
        REQUIRE(j.open_append(p, "owner"));
        CHECK(j.bytes() == cut);
    }
}

TEST_CASE("a tail a crash tore is still cut, whatever it holds: half a record, bytes of no record, zeros behind them")
{
    const std::string junk = [] {
        std::string s(1u << 20, '\0');
        uint32_t x = 0x9e3779b9;
        for (char& c : s)
        {
            x = x * 1664525u + 1013904223u;
            c = static_cast<char>(x >> 24);
        }
        return s;
    }();
    // Bytes of no record with zeros behind them, as blocks whose size reached the disk before they did.
    std::string junk_then_zeros(junk, 0, 5000);
    junk_then_zeros.append(8192, '\0');
    const std::vector<std::string> tails = {std::string("\x40\x00\x00\x00\xde\xad\xbe\xefjunk", 12), junk, junk_then_zeros};
    for (const std::string& tail : tails)
    {
        CAPTURE(tail.size());
        const tmp_file tf(temp_path());
        const std::string& p = tf.path;
        uint64_t whole = 0;
        {
            mutation_journal j;
            REQUIRE(j.open_append(p, "owner"));
            j.append("set a 1");
            j.append("set b 2");
            REQUIRE(j.flush());
            whole = j.bytes();
        }
        FILE* f = std::fopen(p.c_str(), "ab");
        REQUIRE(f);
        std::fwrite(tail.data(), 1, tail.size(), f);
        std::fclose(f);
        std::vector<std::string> got;
        mutation_journal::replay_stats st;
        REQUIRE(mutation_journal::replay(p, [&](std::string_view r) { got.emplace_back(r); }, st));
        CHECK(st.torn);
        CHECK_FALSE(st.damaged);
        CHECK(got.size() == 2);
        mutation_journal j;
        REQUIRE(j.open_append(p, "owner"));
        CHECK(j.bytes() == whole);
    }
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
