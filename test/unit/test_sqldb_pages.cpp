// runtime/sql/db_pages: cells in and out of leaves and inner pages, the free bytes and compaction, the CRC and the
// structural check that every page read from the disk passes before it is used.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "runtime/sql/db_pages.h"
#include "shared/util/crc.h"

namespace db = socketley::sql::db;

namespace
{

struct frame
{
    alignas(64) char b[db::page_size];
};

std::string key_of(int i)
{
    char k[16];
    std::snprintf(k, sizeof k, "k%08d", i);
    return k;
}

// Recomputes the CRC after a test changed bytes by hand, so check() looks at the structure.
void reseal_raw(char* p)
{
    const uint32_t crc = socketley::crc::crc32c(p + 4, db::page_size - 4);
    std::memcpy(p, &crc, 4);
}

}   // namespace

TEST_CASE("a leaf keeps its cells in key order with their rows and commit_ts, and checks after seal")
{
    frame f;
    db::page_builder b(f.b);
    b.init(db::page_kind::leaf, 7);
    std::map<std::string, std::string> want;
    std::mt19937 rng(3);
    for (int n = 0; n < 200; ++n)
    {
        const std::string k = key_of(static_cast<int>(rng() % 100000));
        if (want.count(k))
            continue;
        const std::string row(rng() % 30, static_cast<char>('a' + n % 26));
        bool exact = false;
        const uint16_t at = b.view().lower_bound(k, exact);
        REQUIRE(!exact);
        db::leaf_row r;
        r.inline_bytes = row;
        r.commit_ts = 0xABCDEF123456ull + static_cast<uint64_t>(n);
        if (!b.insert_leaf(at, k, r))
            break;
        want[k] = row;
    }
    REQUIRE(want.size() > 100);
    b.seal(99);
    db::page_view v(f.b);
    std::string why;
    REQUIRE(v.check(why));
    CHECK(v.number() == 7);
    CHECK(v.lsn() == 99);
    CHECK(v.cells() == want.size());
    uint16_t i = 0;
    for (const auto& [k, row] : want)
    {
        CHECK(v.key(i) == k);
        CHECK(v.row(i).inline_bytes == row);
        CHECK(v.row(i).total == row.size());
        CHECK(v.row(i).overflow == 0);
        CHECK((v.row(i).commit_ts >> 24) == 0xABCDEFull);
        ++i;
    }
    bool exact = false;
    CHECK(v.lower_bound(want.begin()->first, exact) == 0);
    CHECK(exact);
    CHECK(v.lower_bound("zzz", exact) == v.cells());
    CHECK(!exact);
}

TEST_CASE("a full page refuses the next cell; removing frees its bytes, and compaction makes them one run")
{
    frame f;
    db::page_builder b(f.b);
    b.init(db::page_kind::leaf, 1);
    const std::string row(100, 'r');
    int n = 0;
    for (;; ++n)
    {
        db::leaf_row r;
        r.inline_bytes = row;
        if (!b.insert_leaf(static_cast<uint16_t>(n), key_of(n), r))
            break;
    }
    CHECK(n == static_cast<int>((db::page_size - db::page_head) / (db::page_builder::leaf_cell_size(9, 100, false) + 2)));
    const size_t before = b.view().free_bytes();
    // Every other cell out: the bytes are free but in holes until compaction.
    for (int i = n - 1; i >= 0; i -= 2)
        b.remove(static_cast<uint16_t>(i));
    CHECK(b.view().fragmented() > 0);
    CHECK(b.view().free_bytes() > before);
    // A cell larger than any hole still goes in: the insert compacts first.
    db::leaf_row big;
    const std::string bigrow(1500, 'B');
    big.inline_bytes = bigrow;
    bool exact = false;
    const uint16_t at = b.view().lower_bound("k5", exact);
    REQUIRE(b.insert_leaf(at, "k5", big));
    CHECK(b.view().fragmented() == 0);
    b.seal(1);
    std::string why;
    CHECK(db::page_view(f.b).check(why));
}

TEST_CASE("a row past inline_max keeps its first bytes and points to its overflow chain")
{
    frame f, o;
    db::page_builder b(f.b);
    b.init(db::page_kind::leaf, 2);
    db::leaf_row r;
    const std::string head(db::inline_max, 'h');
    r.inline_bytes = head;
    r.total = 10000;
    r.overflow = 41;
    r.commit_ts = 5;
    REQUIRE(b.insert_leaf(0, "big", r));
    db::leaf_row too;
    const std::string over(db::inline_max + 1, 'x');
    too.inline_bytes = over;
    CHECK(!b.insert_leaf(1, "c", too));
    const std::string long_key(db::max_key + 1, 'k');
    db::leaf_row small;
    CHECK(!b.insert_leaf(1, long_key, small));
    b.seal(3);
    db::page_view v(f.b);
    std::string why;
    REQUIRE(v.check(why));
    CHECK(v.row(0).total == 10000);
    CHECK(v.row(0).overflow == 41);
    CHECK(v.row(0).inline_bytes.size() == db::inline_max);
    db::page_builder ob(o.b);
    ob.init(db::page_kind::overflow, 41);
    ob.set_link(42);
    const std::string data(db::overflow_capacity + 10, 'd');
    ob.set_overflow(data);
    ob.seal(3);
    db::page_view ov(o.b);
    REQUIRE(ov.check(why));
    CHECK(ov.overflow_data().size() == db::overflow_capacity);
    CHECK(ov.link() == 42);
}

TEST_CASE("an inner page routes a key to the leftmost child below its first key, else to the last key at or below")
{
    frame f;
    db::page_builder b(f.b);
    b.init(db::page_kind::inner, 3, 1);
    b.set_link(100);
    REQUIRE(b.insert_inner(0, "d", 101));
    REQUIRE(b.insert_inner(1, "m", 102));
    REQUIRE(b.insert_inner(2, "t", 103));
    b.seal(1);
    db::page_view v(f.b);
    std::string why;
    REQUIRE(v.check(why));
    CHECK(v.child_for("a") == 100);
    CHECK(v.child_for("d") == 101);
    CHECK(v.child_for("e") == 101);
    CHECK(v.child_for("m") == 102);
    CHECK(v.child_for("s") == 102);
    CHECK(v.child_for("zz") == 103);
    CHECK(v.child(1) == 102);
}

TEST_CASE("copy makes a compacted twin at a new number, and the original is left as it was")
{
    frame f, g;
    db::page_builder b(f.b);
    b.init(db::page_kind::leaf, 10);
    for (int i = 0; i < 20; ++i)
    {
        db::leaf_row r;
        const std::string row = "row" + std::to_string(i);
        r.inline_bytes = row;
        REQUIRE(b.insert_leaf(static_cast<uint16_t>(i), key_of(i), r));
    }
    b.remove(3);
    b.seal(4);
    const std::string original(f.b, db::page_size);
    db::page_builder c(g.b);
    c.copy(db::page_view(f.b), 11);
    CHECK(c.view().number() == 11);
    CHECK(c.view().fragmented() == 0);
    CHECK(c.view().cells() == 19);
    db::leaf_row r;
    r.inline_bytes = "new";
    bool exact = false;
    REQUIRE(c.insert_leaf(c.view().lower_bound("k00000003", exact), "k00000003", r));
    c.seal(5);
    CHECK(std::string(f.b, db::page_size) == original);
    std::string why;
    CHECK(db::page_view(g.b).check(why));
    CHECK(db::page_view(g.b).cells() == 20);
}

TEST_CASE("check refuses a flipped bit, and every structural damage even with a matching CRC")
{
    frame f;
    db::page_builder b(f.b);
    b.init(db::page_kind::leaf, 1);
    for (int i = 0; i < 5; ++i)
    {
        db::leaf_row r;
        r.inline_bytes = "v";
        REQUIRE(b.insert_leaf(static_cast<uint16_t>(i), key_of(i), r));
    }
    b.seal(1);
    const std::string good(f.b, db::page_size);
    std::string why;
    REQUIRE(db::page_view(f.b).check(why));
    const auto damaged = [&](auto change) {
        std::memcpy(f.b, good.data(), db::page_size);
        change(f.b);
        reseal_raw(f.b);
        std::string w;
        const bool ok = db::page_view(f.b).check(w);
        return !ok && !w.empty();
    };
    // a bit flipped and not resealed
    std::memcpy(f.b, good.data(), db::page_size);
    f.b[5000] ^= 1;
    CHECK(!db::page_view(f.b).check(why));
    CHECK(why == "CRC32C mismatch");
    CHECK(damaged([](char* p) { p[4] = 9; }));                                   // unknown kind
    CHECK(damaged([](char* p) { p[5] = 1; }));                                   // a leaf at level 1
    CHECK(damaged([](char* p) { uint16_t n = 4000; std::memcpy(p + 6, &n, 2); })); // more slots than the page holds
    CHECK(damaged([](char* p) { uint16_t s = 8190; std::memcpy(p + 32, &s, 2); })); // a cell past the end
    CHECK(damaged([](char* p) { uint16_t s; std::memcpy(&s, p + 34, 2); std::memcpy(p + 32, &s, 2); })); // keys out of order
    CHECK(damaged([](char* p) { uint16_t fr = 7; std::memcpy(p + 26, &fr, 2); }));  // bytes that do not add up
    CHECK(damaged([](char* p) {                                                   // a key length over the bound
        uint16_t off;
        std::memcpy(&off, p + 32, 2);
        uint16_t k = 2000;
        std::memcpy(p + off, &k, 2);
    }));
}
