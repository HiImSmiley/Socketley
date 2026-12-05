// runtime/sql/db_wal: bundles appended and replayed with their LSNs, from any LSN; a torn tail ends the log there
// and is cut before the next append; segments begun at checkpoints and dropped before them; a gap refused.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "runtime/sql/db_wal.h"

namespace db = socketley::sql::db;
namespace fs = std::filesystem;

namespace
{

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        char t[] = "/tmp/sqldb-wal-XXXXXX";
        path = ::mkdtemp(t);
        path += "/wal";
    }
    ~tmpdir() { fs::remove_all(fs::path(path).parent_path()); }
};

// The segments in `dir`, spares left out.
long segment_count(const std::string& dir)
{
    long n = 0;
    for (const auto& e : fs::directory_iterator(dir))
        n += e.path().extension() == ".seg" && !e.path().filename().string().starts_with("spare.");
    return n;
}

std::vector<std::pair<uint64_t, std::string>> all(const std::string& dir, uint64_t from, uint64_t& end)
{
    std::vector<std::pair<uint64_t, std::string>> out;
    std::string why;
    REQUIRE_MESSAGE(db::wal::replay(dir, from, [&](uint64_t lsn, std::string_view b) { out.emplace_back(lsn, b); },
                                    end, why),
                    why);
    return out;
}

}   // namespace

TEST_CASE("bundles come back in order with increasing LSNs, from any LSN on, and appending goes on after a reopen")
{
    tmpdir d;
    db::wal w;
    std::string why;
    REQUIRE(w.open(d.path, 0, nullptr, why));
    std::vector<uint64_t> lsns;
    for (int i = 0; i < 100; ++i)
    {
        const uint64_t l = w.append("bundle " + std::to_string(i), why);
        REQUIRE(l > 0);
        lsns.push_back(l);
    }
    CHECK(w.durable() == w.end());
    w.close();
    uint64_t end = 0;
    auto got = all(d.path, 0, end);
    REQUIRE(got.size() == 100);
    CHECK(got[42].second == "bundle 42");
    CHECK(got[42].first == lsns[42]);
    CHECK(end == lsns.back());
    got = all(d.path, lsns[89], end);
    REQUIRE(got.size() == 10);
    CHECK(got.front().second == "bundle 90");
    db::wal w2;
    REQUIRE(w2.open(d.path, end, nullptr, why));
    const uint64_t l = w2.append("after", why);
    CHECK(l > end);
    w2.close();
    got = all(d.path, 0, end);
    CHECK(got.size() == 101);
    CHECK(got.back().second == "after");
    CHECK(got.back().first == l);
}

TEST_CASE("a torn tail ends the log at the last whole bundle, and the next open cuts it")
{
    tmpdir d;
    db::wal w;
    std::string why;
    REQUIRE(w.open(d.path, 0, nullptr, why));
    uint64_t last = 0;
    for (int i = 0; i < 10; ++i)
        REQUIRE((last = w.append(std::string(100, 'a' + i), why)));
    w.close();
    // The last bundle torn in its middle: bytes of it never reached the disk (its file is the whole segment's size).
    const std::string seg = d.path + "/" + db::wal::segment_name(0);
    {
        const int fd = ::open(seg.c_str(), O_WRONLY);
        REQUIRE(fd >= 0);
        const char junk[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        REQUIRE(::pwrite(fd, junk, sizeof junk, static_cast<off_t>(16 + last - 30)) == 8);
        ::close(fd);
    }
    uint64_t end = 0;
    auto got = all(d.path, 0, end);
    REQUIRE(got.size() == 9);
    db::wal w2;
    REQUIRE(w2.open(d.path, end, nullptr, why));
    REQUIRE(w2.append("new", why) > end);
    w2.close();
    got = all(d.path, 0, end);
    REQUIRE(got.size() == 10);
    CHECK(got.back().second == "new");
}

TEST_CASE("a checkpoint's segment begins at the log's end; the ones before its LSN go; replay spans segments")
{
    tmpdir d;
    db::wal w;
    std::string why;
    REQUIRE(w.open(d.path, 0, nullptr, why));
    uint64_t mid = 0;
    for (int i = 0; i < 30; ++i)
    {
        const uint64_t l = w.append("b" + std::to_string(i), why);
        if (i == 9 || i == 19)
        {
            REQUIRE(w.rotate(why));
            if (i == 19)
                mid = l;
        }
    }
    CHECK(segment_count(d.path) == 3);
    uint64_t end = 0;
    CHECK(all(d.path, 0, end).size() == 30);
    // A checkpoint at bundle 19's LSN: the segments wholly before it go, the records after it stay.
    w.drop_before(mid);
    CHECK(segment_count(d.path) == 1);
    auto got = all(d.path, mid, end);
    REQUIRE(got.size() == 10);
    CHECK(got.front().second == "b20");
    w.close();
}

TEST_CASE("a missing segment between two others is a gap the replay refuses")
{
    tmpdir d;
    db::wal w;
    std::string why;
    REQUIRE(w.open(d.path, 0, nullptr, why));
    std::vector<uint64_t> starts{0};
    for (int i = 0; i < 9; ++i)
    {
        w.append("x" + std::to_string(i), why);
        if (i % 3 == 2)
        {
            starts.push_back(w.end());
            REQUIRE(w.rotate(why));
        }
    }
    w.close();
    fs::remove(d.path + "/" + db::wal::segment_name(starts[1]));
    uint64_t end = 0;
    CHECK(!db::wal::replay(d.path, 0, [](uint64_t, std::string_view) {}, end, why));
    CHECK(why.find("begins at") != std::string::npos);
}

TEST_CASE("segments are made whole at their size and reused after a checkpoint, a reused one's old records never read")
{
    tmpdir d;
    db::wal w;
    std::string why;
    REQUIRE(w.open(d.path, 0, nullptr, why));
    const auto size_of = [&](uint64_t start) { return fs::file_size(d.path + "/" + db::wal::segment_name(start)); };
    CHECK(size_of(0) == db::wal::segment_bytes);
    for (int i = 0; i < 50; ++i)
        REQUIRE(w.append("first " + std::to_string(i), why));
    const uint64_t second = w.end();
    REQUIRE(w.rotate(why));
    // Appending writes into the made segment: its size stays.
    REQUIRE(w.append("into the second", why));
    CHECK(size_of(second) == db::wal::segment_bytes);
    // A checkpoint past the first segment keeps it as a spare; the next segment is that spare, renamed.
    w.drop_before(w.end());
    CHECK(segment_count(d.path) == 1);
    CHECK(fs::exists(d.path + "/spare." + db::wal::segment_name(0)));
    const uint64_t third = w.end();
    REQUIRE(w.rotate(why));
    CHECK_FALSE(fs::exists(d.path + "/spare." + db::wal::segment_name(0)));
    const uint64_t l = w.append("into the reused one", why);
    REQUIRE(l);
    w.close();
    // The reused segment still holds the first segment's records after its own: they do not read.
    uint64_t end = 0;
    const auto got = all(d.path, third, end);
    REQUIRE(got.size() == 1);
    CHECK(got[0].second == "into the reused one");
    CHECK(end == l);
    // Appending goes on in the reused segment after a reopen, over the old records.
    db::wal w2;
    REQUIRE(w2.open(d.path, end, nullptr, why));
    const uint64_t l2 = w2.append("after reopen", why);
    w2.close();
    const auto again = all(d.path, third, end);
    REQUIRE(again.size() == 2);
    CHECK(again[1].second == "after reopen");
    CHECK(end == l2);
}

TEST_CASE("a bundle past the segment's room begins the next segment; a bundle larger than a segment fits one alone")
{
    tmpdir d;
    db::wal w;
    std::string why;
    REQUIRE(w.open(d.path, 0, nullptr, why));
    const std::string mb(1u << 20, 'm');
    for (int i = 0; i < 20; ++i)
        REQUIRE(w.append(mb, why));
    CHECK(segment_count(d.path) == 2);
    const std::string big(db::wal::segment_bytes + 4096, 'b');
    const uint64_t l = w.append(big, why);
    REQUIRE(l);
    w.close();
    uint64_t end = 0;
    const auto got = all(d.path, 0, end);
    REQUIRE(got.size() == 21);
    CHECK(got.back().second.size() == big.size());
    CHECK(end == l);
}

TEST_CASE("a replay from an LSN inside a segment reads that segment, which begins before it")
{
    // A base backup's checkpoint LSN lies inside a segment when commits were logged and not yet applied at its rotate.
    const std::vector<uint64_t> starts{100, 200, 300};
    CHECK(db::wal::first_needed(starts, 250) == 1);
    CHECK(db::wal::first_needed(starts, 200) == 1);
    CHECK(db::wal::first_needed(starts, 50) == 0);
    CHECK(db::wal::first_needed(starts, 300) == 2);
    CHECK(db::wal::first_needed(starts, 1000) == 2);
    CHECK(db::wal::first_needed({}, 1000) == 0);
}
