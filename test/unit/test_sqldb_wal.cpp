// runtime/sql/db_wal: bundles appended and replayed with their LSNs, from any LSN; a torn tail ends the log there
// and is cut before the next append; segments begun at checkpoints and dropped before them; a gap refused.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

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
    for (int i = 0; i < 10; ++i)
        REQUIRE(w.append(std::string(100, 'a' + i), why));
    w.close();
    const std::string seg = d.path + "/" + db::wal::segment_name(0);
    const auto size = fs::file_size(seg);
    fs::resize_file(seg, size - 30);   // the last bundle cut in its middle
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
    CHECK(std::distance(fs::directory_iterator(d.path), fs::directory_iterator{}) == 3);
    uint64_t end = 0;
    CHECK(all(d.path, 0, end).size() == 30);
    // A checkpoint at bundle 19's LSN: the segments wholly before it go, the records after it stay.
    w.drop_before(mid);
    CHECK(std::distance(fs::directory_iterator(d.path), fs::directory_iterator{}) == 1);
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
