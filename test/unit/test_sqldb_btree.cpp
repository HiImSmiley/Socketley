// runtime/sql/db_btree: the copy-on-write trees against a std::map -- bundles of inserts, replaces and deletes of
// every size, lookups, scans both ways from any key, rows past inline_max, an old root still reading its state, no
// page lost or kept, pages not in memory answered with wait and the read going on after they came.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstring>
#include <map>
#include <optional>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "runtime/sql/db_btree.h"
#include "runtime/sql/db_bulk.h"

namespace db = socketley::sql::db;
namespace bt = socketley::sql::db::btree;

namespace
{

// Pages in a map; `hidden` ones answer as not in memory; replaced ones stay readable until free_replaced().
struct mem_source final : db::page_source
{
    struct frame
    {
        alignas(64) char b[db::page_size];
    };
    std::map<db::page_no, std::unique_ptr<frame>> pages;
    std::set<db::page_no> hidden, replaced_set;
    db::page_no next{1};
    size_t fresh_count{0};

    const char* page(db::page_no p) override
    {
        if (hidden.count(p))
            return nullptr;
        const auto it = pages.find(p);
        return it == pages.end() ? nullptr : it->second->b;
    }
    char* fresh(db::page_no& p) override
    {
        p = next++;
        ++fresh_count;
        auto& f = pages[p];
        f = std::make_unique<frame>();
        return f->b;
    }
    void replaced(db::page_no p) override
    {
        REQUIRE(pages.count(p));
        REQUIRE(!replaced_set.count(p));
        replaced_set.insert(p);
    }
    void free_replaced()
    {
        for (const db::page_no p : replaced_set)
            pages.erase(p);
        replaced_set.clear();
    }
};

std::string key_of(uint32_t i)
{
    std::string k(4, '\0');
    for (int b = 0; b < 4; ++b)
        k[static_cast<size_t>(3 - b)] = static_cast<char>(i >> (8 * b));
    return "t" + k;
}

// A load's pages over a mem_source: writes answered at once, given-back pages counted.  A pool writes and evicts a
// dirty frame whenever it trims, so a taken frame is held only until its own write, and is the same after it.
struct mem_load final : db::load_pages
{
    mem_source& s;
    std::set<db::page_no> taken, given;
    std::map<db::page_no, std::string> disk;
    db::page_no open{0};
    size_t writes{0};
    explicit mem_load(mem_source& src) : s(src) {}
    char* take(uint64_t, db::page_no& p) override
    {
        REQUIRE(open == 0);
        char* f = s.fresh(p);
        taken.insert(p);
        open = p;
        return f;
    }
    void write(db::page_no p, std::function<void(bool)> done) override
    {
        REQUIRE(open == p);
        open = 0;
        disk[p].assign(s.page(p), db::page_size);
        ++writes;
        done(true);
    }
    // Pages changed after their write.
    size_t changed() const
    {
        size_t n = 0;
        for (const auto& [p, bytes] : disk)
            if (const auto it = s.pages.find(p); it != s.pages.end() && !given.count(p))
                n += std::memcmp(it->second->b, bytes.data(), db::page_size) != 0;
        return n;
    }
    db::page_source& source() override { return s; }
    void fetch(db::page_no p, std::function<void()> then) override
    {
        s.hidden.erase(p);
        then();
    }
    void give_back(uint64_t, const std::vector<db::page_no>& pages) override
    {
        for (const db::page_no p : pages)
        {
            REQUIRE(taken.count(p));
            REQUIRE(!given.count(p));
            given.insert(p);
        }
    }
};

// The tree's whole content through a forward cursor.
std::map<std::string, std::string> scan(db::page_source& s, db::page_no root)
{
    std::map<std::string, std::string> out;
    bt::cursor c(s, root, {}, false);
    std::string k, r;
    uint64_t ts = 0;
    db::page_no miss = 0;
    while (c.next(k, r, ts, miss) == db::step::row)
        out[k] = r;
    return out;
}

// Every page the root reaches, overflow chains included, each passing its check.
std::set<db::page_no> reachable(mem_source& s, db::page_no root)
{
    std::set<db::page_no> seen;
    std::vector<db::page_no> todo{root};
    while (!todo.empty())
    {
        const db::page_no p = todo.back();
        todo.pop_back();
        if (!seen.insert(p).second)
            continue;
        const db::page_view v(s.page(p));
        std::string why;
        REQUIRE_MESSAGE(v.check(why), "page ", p, ": ", why);
        if (v.kind() == db::page_kind::inner)
        {
            todo.push_back(v.link());
            for (uint16_t i = 0; i < v.cells(); ++i)
                todo.push_back(v.child(i));
        }
        else if (v.kind() == db::page_kind::leaf)
        {
            for (uint16_t i = 0; i < v.cells(); ++i)
                if (v.row(i).overflow)
                    todo.push_back(v.row(i).overflow);
        }
        else if (v.link())
            todo.push_back(v.link());
    }
    return seen;
}

db::page_no apply(mem_source& s, db::page_no root, std::map<std::string, std::optional<std::string>>& bundle,
                  uint64_t lsn)
{
    std::vector<db::tree_change> ch;
    for (auto& [k, v] : bundle)
        ch.push_back({k, v ? &*v : nullptr, lsn});
    std::vector<db::page_no> miss;
    bt::missing(s, root, ch, miss);
    REQUIRE(miss.empty());
    db::page_no out = 0;
    std::string why;
    REQUIRE(bt::apply(s, root, ch, lsn, out, why));
    return out;
}

}   // namespace

TEST_CASE("bundles of inserts, replaces and deletes match a map, and no page is lost or kept")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::map<std::string, std::string> want;
    std::mt19937 rng(7);
    for (int round = 0; round < 120; ++round)
    {
        std::map<std::string, std::optional<std::string>> bundle;
        const int n = round % 10 == 0 ? 2000 : 1 + static_cast<int>(rng() % 60);
        for (int i = 0; i < n; ++i)
        {
            const std::string k = key_of(rng() % 20000);
            if (rng() % 4 == 0)
                bundle[k] = std::nullopt;
            else
                bundle[k] = std::string(rng() % 120, static_cast<char>('a' + rng() % 26));
        }
        root = apply(s, root, bundle, static_cast<uint64_t>(round + 2));
        for (auto& [k, v] : bundle)
            if (v)
                want[k] = *v;
            else
                want.erase(k);
        // No page lost: what the root reaches and what was replaced are every page there is.
        const auto live = reachable(s, root);
        CHECK(live.size() + s.replaced_set.size() == s.pages.size());
        for (const db::page_no p : live)
            CHECK(!s.replaced_set.count(p));
        s.free_replaced();
    }
    CHECK(scan(s, root) == want);
    for (int i = 0; i < 300; ++i)
    {
        const std::string k = key_of(rng() % 20000);
        std::string row;
        uint64_t ts = 0;
        db::page_no miss = 0;
        const db::step st = bt::get(s, root, k, row, ts, miss);
        if (want.count(k))
        {
            REQUIRE(st == db::step::row);
            CHECK(row == want[k]);
            CHECK(ts >= 2);
        }
        else
            CHECK(st == db::step::end);
    }
    bt::shape sh;
    db::page_no miss = 0;
    REQUIRE(bt::measure(s, root, sh, miss));
    CHECK(sh.rows == want.size());
    CHECK(sh.height >= 2);
    MESSAGE("rows ", sh.rows, " leaves ", sh.leaves, " inners ", sh.inners, " height ", sh.height,
            " fill ", (sh.leaf_bytes_used * 100) / (sh.leaves * (db::page_size - db::page_head)), "%");
}

TEST_CASE("a change that fits its leaf edits a copy in place: the other cells keep their bytes where they were")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::map<std::string, std::optional<std::string>> load;
    for (int i = 0; i < 20000; ++i)
        load[key_of(static_cast<uint32_t>(i))] = std::string(40, 'a');
    root = apply(s, root, load, 2);
    s.free_replaced();
    // The leaf of one key, found down from the root.
    const auto leaf_of = [&](db::page_no r, const std::string& k) {
        for (;;)
        {
            const db::page_view v(s.page(r));
            if (v.kind() == db::page_kind::leaf)
                return r;
            r = v.child_for(k);
        }
    };
    const std::string k = key_of(7777);
    const db::page_view before(s.page(leaf_of(root, k)));
    std::map<std::string, size_t> offsets;
    for (uint16_t i = 0; i < before.cells(); ++i)
        offsets[std::string(before.key(i))] = static_cast<size_t>(before.key(i).data() - before.bytes());
    const size_t fresh = s.fresh_count;
    std::map<std::string, std::optional<std::string>> one;
    one[k] = std::string(60, 'b');
    root = apply(s, root, one, 3);
    bt::shape sh;
    db::page_no miss = 0;
    REQUIRE(bt::measure(s, root, sh, miss));
    // One new page per level: the leaf and each inner page above it, none split.
    CHECK(s.fresh_count - fresh == sh.height);
    const db::page_view after(s.page(leaf_of(root, k)));
    REQUIRE(after.cells() == before.cells());
    size_t kept = 0;
    for (uint16_t i = 0; i < after.cells(); ++i)
        if (after.key(i) != k && static_cast<size_t>(after.key(i).data() - after.bytes()) == offsets[std::string(after.key(i))])
            ++kept;
    CHECK(kept == after.cells() - 1u);
    std::string row;
    uint64_t ts = 0;
    REQUIRE(bt::get(s, root, k, row, ts, miss) == db::step::row);
    CHECK(row == std::string(60, 'b'));
    CHECK(ts == 3);
    const auto live = reachable(s, root);
    CHECK(live.size() + s.replaced_set.size() == s.pages.size());
}

TEST_CASE("an old root reads its own state while newer bundles are applied (copy-on-write)")
{
    mem_source s;
    db::page_no r0 = bt::create(s, 1);
    std::map<std::string, std::optional<std::string>> b1;
    for (uint32_t i = 0; i < 3000; ++i)
        b1[key_of(i)] = "v1-" + std::to_string(i);
    const db::page_no r1 = apply(s, r0, b1, 2);
    const auto at1 = scan(s, r1);
    std::map<std::string, std::optional<std::string>> b2;
    for (uint32_t i = 0; i < 3000; i += 3)
        b2[key_of(i)] = std::nullopt;
    for (uint32_t i = 1; i < 3000; i += 3)
        b2[key_of(i)] = "v2";
    const db::page_no r2 = apply(s, r1, b2, 3);
    // Not freed yet: the snapshot at r1 still sees every row as it was.
    CHECK(scan(s, r1) == at1);
    CHECK(scan(s, r2).size() == 2000);
    CHECK(scan(s, r2).at(key_of(1)) == "v2");
}

TEST_CASE("scans both ways from any key, at the ends and between keys")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::map<std::string, std::optional<std::string>> b;
    for (uint32_t i = 0; i < 5000; i += 2)
        b[key_of(i)] = std::to_string(i);
    root = apply(s, root, b, 2);
    const auto collect = [&](std::string from, bool reverse, size_t most) {
        std::vector<std::string> keys;
        bt::cursor c(s, root, std::move(from), reverse);
        std::string k, r;
        uint64_t ts;
        db::page_no miss;
        while (keys.size() < most && c.next(k, r, ts, miss) == db::step::row)
            keys.push_back(k);
        return keys;
    };
    CHECK(collect({}, false, 100000).size() == 2500);
    CHECK(collect({}, true, 100000).size() == 2500);
    CHECK(collect({}, true, 1).front() == key_of(4998));
    auto f = collect(key_of(1001), false, 3);
    CHECK(f == std::vector<std::string>{key_of(1002), key_of(1004), key_of(1006)});
    f = collect(key_of(1002), false, 1);
    CHECK(f.front() == key_of(1002));
    auto r = collect(key_of(1001), true, 3);
    CHECK(r == std::vector<std::string>{key_of(1000), key_of(998), key_of(996)});
    CHECK(collect(key_of(0), true, 5) == std::vector<std::string>{key_of(0)});
    CHECK(collect("s", true, 5).empty());
    CHECK(collect("u", false, 5).empty());
    // A reverse scan from past the last key starts at the last.
    CHECK(collect("u", true, 1).front() == key_of(4998));
}

TEST_CASE("rows past inline_max go to overflow chains, read back whole, and their pages go when replaced")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::map<std::string, std::optional<std::string>> b;
    // Bytes LZ4 cannot shrink, so the row keeps its whole length on the chain.
    std::string big(30000, 'x');
    uint64_t x = 88172645463325252ull;
    for (size_t i = 0; i < big.size(); ++i)
    {
        x ^= x << 13, x ^= x >> 7, x ^= x << 17;
        big[i] = static_cast<char>(x);
    }
    b["big"] = big;
    b["small"] = "s";
    root = apply(s, root, b, 2);
    std::string row;
    uint64_t ts;
    db::page_no miss;
    REQUIRE(bt::get(s, root, "big", row, ts, miss) == db::step::row);
    CHECK(row == big);
    bt::shape sh;
    REQUIRE(bt::measure(s, root, sh, miss));
    CHECK(sh.overflow == (30000 - db::inline_max + db::overflow_capacity - 1) / db::overflow_capacity);
    s.free_replaced();
    std::map<std::string, std::optional<std::string>> b2{{"big", std::string("now small")}};
    root = apply(s, root, b2, 3);
    CHECK(s.replaced_set.size() == 1 + sh.overflow);   // the old leaf and the whole chain
    s.free_replaced();
    REQUIRE(bt::get(s, root, "big", row, ts, miss) == db::step::row);
    CHECK(row == "now small");
    CHECK(reachable(s, root).size() == s.pages.size());
}

TEST_CASE("a long row LZ4 shrinks is kept packed in its leaf and read back whole")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::string big(30000, 'x');
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<char>('a' + i % 23);
    std::map<std::string, std::optional<std::string>> b{{"big", big}};
    root = apply(s, root, b, 2);
    std::string row;
    uint64_t ts;
    db::page_no miss;
    REQUIRE(bt::get(s, root, "big", row, ts, miss) == db::step::row);
    CHECK(row == big);
    bt::shape sh;
    REQUIRE(bt::measure(s, root, sh, miss));
    CHECK(sh.overflow == 0);
}

TEST_CASE("deleting every row leaves one empty leaf and no other page")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::map<std::string, std::optional<std::string>> b;
    for (uint32_t i = 0; i < 20000; ++i)
        b[key_of(i)] = std::string(50, 'r');
    root = apply(s, root, b, 2);
    s.free_replaced();
    for (auto& [k, v] : b)
        v = std::nullopt;
    root = apply(s, root, b, 3);
    s.free_replaced();
    CHECK(s.pages.size() == 1);
    CHECK(db::page_view(s.page(root)).kind() == db::page_kind::leaf);
    CHECK(scan(s, root).empty());
}

TEST_CASE("a page not in memory: get, missing and the cursor say wait with its number and go on after it came")
{
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::map<std::string, std::optional<std::string>> b;
    for (uint32_t i = 0; i < 4000; ++i)
        b[key_of(i)] = std::to_string(i);
    root = apply(s, root, b, 2);
    s.free_replaced();
    // Hide one leaf: the one key_of(2500) lives in.
    db::page_no p = root;
    for (;;)
    {
        const db::page_view v(s.page(p));
        if (v.kind() == db::page_kind::leaf)
            break;
        p = v.child_for(key_of(2500));
    }
    s.hidden.insert(p);
    std::string row;
    uint64_t ts;
    db::page_no miss = 0;
    CHECK(bt::get(s, root, key_of(2500), row, ts, miss) == db::step::wait);
    CHECK(miss == p);
    std::vector<db::page_no> need;
    // The change views its key: held here, not in a temporary gone before the call.
    const std::string hidden_key = key_of(2500);
    const db::tree_change one{hidden_key, nullptr, 3};
    bt::missing(s, root, std::span<const db::tree_change>(&one, 1), need);
    CHECK(need == std::vector<db::page_no>{p});
    // The cursor stops at it, then goes on where it was.
    bt::cursor c(s, root, {}, false);
    std::string k, r;
    size_t n = 0, waits = 0;
    for (;;)
    {
        const db::step st = c.next(k, r, ts, miss);
        if (st == db::step::end)
            break;
        if (st == db::step::wait)
        {
            CHECK(miss == p);
            s.hidden.clear();
            ++waits;
            continue;
        }
        CHECK(k == key_of(static_cast<uint32_t>(n)));
        ++n;
    }
    CHECK(n == 4000);
    CHECK(waits == 1);
}

TEST_CASE("a key over max_key is refused before anything is written")
{
    mem_source s;
    const db::page_no root = bt::create(s, 1);
    const std::string long_key(db::max_key + 1, 'k'), row = "r";
    const db::tree_change ch{long_key, &row, 2};
    db::page_no out = 0;
    std::string why;
    const size_t before = s.pages.size();
    CHECK(!bt::apply(s, root, std::span<const db::tree_change>(&ch, 1), 2, out, why));
    CHECK(!why.empty());
    CHECK(s.pages.size() == before);
}

TEST_CASE("leaves stay filled: keys in order fill them whole, random keys half or more, deletes merge them")
{
    const auto fill = [](mem_source& s, db::page_no root) {
        bt::shape sh;
        db::page_no miss = 0;
        REQUIRE(bt::measure(s, root, sh, miss));
        return (sh.leaf_bytes_used * 100) / (sh.leaves * (db::page_size - db::page_head));
    };
    {
        mem_source s;
        db::page_no root = bt::create(s, 1);
        for (uint32_t i = 0; i < 20000; i += 10)
        {
            std::map<std::string, std::optional<std::string>> b;
            for (uint32_t j = i; j < i + 10; ++j)
                b[key_of(j)] = std::string(40, 'a');
            root = apply(s, root, b, i + 2);
            s.free_replaced();
        }
        CHECK(fill(s, root) >= 90);
    }
    mem_source s;
    db::page_no root = bt::create(s, 1);
    std::mt19937 rng(11);
    std::vector<uint32_t> ids;
    for (int i = 0; i < 20000; ++i)
        ids.push_back(static_cast<uint32_t>(rng()));
    for (size_t i = 0; i < ids.size(); i += 20)
    {
        std::map<std::string, std::optional<std::string>> b;
        for (size_t j = i; j < i + 20; ++j)
            b[key_of(ids[j])] = std::string(40, 'a');
        root = apply(s, root, b, i + 2);
        s.free_replaced();
    }
    CHECK(fill(s, root) >= 50);
    // Nine of ten rows gone, a few at a time: the leaves left are merged, not a tree of near-empty pages.
    for (size_t i = 0; i < ids.size(); i += 10)
    {
        std::map<std::string, std::optional<std::string>> b;
        for (size_t j = i; j < i + 9; ++j)
            b[key_of(ids[j])] = std::nullopt;
        root = apply(s, root, b, 50000 + i);
        s.free_replaced();
    }
    CHECK(scan(s, root).size() == 2000);
    CHECK(fill(s, root) >= 25);
}

TEST_CASE("a load in key order fills leaves from the bottom: every row read back, long rows too, the tree's pages its own")
{
    mem_source s;
    mem_load lp(s);
    auto alive = std::make_shared<const bool>(true);
    for (const size_t n : {size_t{0}, size_t{1}, size_t{7}, size_t{300}, size_t{60000}})
    {
        auto l = std::make_shared<db::bulk_load>(lp, alive, 1, db::bulk_load::order::ascending, 5);
        std::map<std::string, std::string> want;
        for (size_t i = 0; i < n; ++i)
        {
            // Every 97th row is past inline_max, into an overflow chain.
            const std::string row = i % 97 == 3 ? std::string(5000 + i % 13, char('a' + i % 26)) : "row " + std::to_string(i);
            l->add(key_of(static_cast<uint32_t>(i * 3 + 1)), &row);
            want[key_of(static_cast<uint32_t>(i * 3 + 1))] = row;
        }
        bool sealed = false;
        l->seal([&](std::string why, std::optional<db::bulk_load::duplicate> dup) {
            CHECK(why.empty());
            CHECK(!dup);
            sealed = true;
        });
        REQUIRE(sealed);
        CHECK(scan(s, l->root()) == want);
        std::string row;
        uint64_t ts = 0;
        db::page_no miss = 0;
        if (n)
        {
            CHECK(bt::get(s, l->root(), key_of(static_cast<uint32_t>((n / 2) * 3 + 1)), row, ts, miss) == db::step::row);
            CHECK(row == want[key_of(static_cast<uint32_t>((n / 2) * 3 + 1))]);
            CHECK(ts == 5);
            CHECK(bt::get(s, l->root(), key_of(2), row, ts, miss) == db::step::end);
        }
        // The tree's pages are those the load lists, each once; nothing given back while it is kept.
        std::set<db::page_no> listed(l->pages().begin(), l->pages().end());
        CHECK(listed.size() == l->pages().size());
        bt::shape sh;
        REQUIRE(bt::measure(s, l->root(), sh, miss));
        CHECK(sh.leaves + sh.inners + sh.overflow == listed.size());
        if (n == 60000)
            CHECK(sh.height == 2);
        CHECK(lp.changed() == 0);
        l->keep();
        l.reset();
        CHECK(lp.given.empty());
    }
}

TEST_CASE("a load of long keys closes inner pages at every level and its root reaches each row")
{
    mem_source s;
    mem_load lp(s);
    auto alive = std::make_shared<const bool>(true);
    auto l = std::make_shared<db::bulk_load>(lp, alive, 5, db::bulk_load::order::ascending, 2);
    std::map<std::string, std::string> want;
    for (uint32_t i = 0; i < 3000; ++i)
    {
        const std::string k = key_of(i) + std::string(900, 'k');
        const std::string row = std::to_string(i);
        l->add(k, &row);
        want[k] = row;
    }
    l->seal([](std::string why, std::optional<db::bulk_load::duplicate>) { CHECK(why.empty()); });
    REQUIRE(l->sealed());
    CHECK(scan(s, l->root()) == want);
    bt::shape sh;
    db::page_no miss = 0;
    REQUIRE(bt::measure(s, l->root(), sh, miss));
    CHECK(sh.height >= 4);
    CHECK(lp.changed() == 0);
    std::string row;
    uint64_t ts = 0;
    for (const uint32_t i : {0u, 1u, 1234u, 2999u})
    {
        CHECK(bt::get(s, l->root(), key_of(i) + std::string(900, 'k'), row, ts, miss) == db::step::row);
        CHECK(row == std::to_string(i));
    }
}

TEST_CASE("a load in any order: runs spilled and merged, the last add of a key winning, deletions, a repeated unique prefix")
{
    mem_source s;
    mem_load lp(s);
    auto alive = std::make_shared<const bool>(true);
    std::mt19937 rng(7);
    // A budget of 4 KiB makes a run every hundred rows or so.
    auto l = std::make_shared<db::bulk_load>(lp, alive, 2, db::bulk_load::order::any, 9, 4096);
    std::map<std::string, std::string> want;
    for (int i = 0; i < 30000; ++i)
    {
        const uint32_t k = rng() % 20000;
        if (i % 11 == 0 && want.count(key_of(k)))
        {
            l->add(key_of(k), nullptr);
            want.erase(key_of(k));
            continue;
        }
        const std::string row = i % 501 == 0 ? std::string(3000, 'z') : "v" + std::to_string(i);
        l->add(key_of(k), &row);
        want[key_of(k)] = row;
    }
    bool sealed = false;
    l->seal([&](std::string why, std::optional<db::bulk_load::duplicate> dup) {
        CHECK(why.empty());
        CHECK(!dup);
        sealed = true;
    });
    // Run pages out of memory make the merge wait for them, then go on.
    REQUIRE(sealed);
    CHECK(scan(s, l->root()) == want);
    // The runs went back once merged; the tree keeps the rest.
    std::set<db::page_no> listed(l->pages().begin(), l->pages().end());
    for (const db::page_no p : listed)
        CHECK(!lp.given.count(p));
    CHECK(lp.given.size() + listed.size() == lp.taken.size());
    CHECK(lp.changed() == 0);
    l.reset();
    CHECK(lp.given.size() == lp.taken.size());

    // Unique prefixes: the first two bytes may not repeat among the rows that stay.
    mem_source s2;
    mem_load lp2(s2);
    auto u = std::make_shared<db::bulk_load>(lp2, alive, 3, db::bulk_load::order::any, 9, 256);
    const std::string r = "r";
    for (uint32_t i = 0; i < 500; ++i)
        u->add(key_of(i * 65536 + 1), &r, 3);   // "t" and the high bytes: distinct prefixes
    u->add(key_of(42 * 65536 + 9), &r, 3);      // the same prefix as row 42
    std::optional<db::bulk_load::duplicate> got;
    u->seal([&](std::string why, std::optional<db::bulk_load::duplicate> dup) {
        CHECK(why.empty());
        got = std::move(dup);
    });
    REQUIRE(got);
    CHECK(((got->key == key_of(42 * 65536 + 9) && got->other_key == key_of(42 * 65536 + 1)) ||
           (got->other_key == key_of(42 * 65536 + 9) && got->key == key_of(42 * 65536 + 1))));
}

TEST_CASE("a load's merge waits for run pages not in memory and goes on after they came")
{
    mem_source s;
    mem_load lp(s);
    auto alive = std::make_shared<const bool>(true);
    auto l = std::make_shared<db::bulk_load>(lp, alive, 4, db::bulk_load::order::any, 1, 2048);
    std::map<std::string, std::string> want;
    for (uint32_t i = 0; i < 5000; ++i)
    {
        const uint32_t k = (i * 7919) % 5000;
        const std::string row = std::to_string(i);
        l->add(key_of(k), &row);
        want[key_of(k)] = row;
    }
    // Every page so far out of memory: each read of a run asks for its page first.
    for (const auto& [p, f] : s.pages)
        s.hidden.insert(p);
    bool sealed = false;
    l->seal([&](std::string why, std::optional<db::bulk_load::duplicate>) {
        CHECK(why.empty());
        sealed = true;
    });
    REQUIRE(sealed);
    CHECK(scan(s, l->root()) == want);
    CHECK(lp.changed() == 0);
}

TEST_CASE("a load in any order past its budget: a run and the sorter's rest merged into one tree of every row")
{
    mem_source s;
    mem_load lp(s);
    auto alive = std::make_shared<const bool>(true);
    auto l = std::make_shared<db::bulk_load>(lp, alive, 6, db::bulk_load::order::any, 3);
    // W9's ADD PRIMARY KEY (k, id): keys that repeat their first column, rows of ~45 bytes, past the 32 MiB budget.
    const uint32_t n = 1000000;
    for (uint32_t i = 1; i <= n; ++i)
    {
        const std::string row = "name " + std::to_string(i) + " of the load, a row of some length";
        const std::string k = key_of((i * 7919u) % 100003u) + key_of(i);
        l->add(k, &row, static_cast<uint32_t>(k.size()));
    }
    bool sealed = false;
    l->seal([&](std::string why, std::optional<db::bulk_load::duplicate> dup) {
        CHECK(why.empty());
        CHECK(!dup);
        sealed = true;
    });
    REQUIRE(sealed);
    size_t rows = 0;
    std::string prev, k, r;
    uint64_t ts = 0;
    db::page_no miss = 0;
    bt::cursor c(s, l->root(), {}, false);
    bool ordered = true;
    while (c.next(k, r, ts, miss) == db::step::row)
    {
        ordered = ordered && (rows == 0 || prev < k);
        prev = k;
        ++rows;
    }
    CHECK(rows == n);
    CHECK(ordered);
    bt::shape sh;
    REQUIRE(bt::measure(s, l->root(), sh, miss));
    CHECK(sh.leaves + sh.inners + sh.overflow == l->pages().size());
    CHECK(lp.changed() == 0);
}

TEST_CASE("a load in any order: one key added twice whose unique part is the whole key is a duplicate, in a run or not")
{
    for (const size_t budget : {size_t{1} << 20, size_t{256}})
    {
        mem_source s;
        mem_load lp(s);
        auto alive = std::make_shared<const bool>(true);
        auto l = std::make_shared<db::bulk_load>(lp, alive, 7, db::bulk_load::order::any, 1, budget);
        const std::string a = "first", b = "second";
        for (uint32_t i = 0; i < 300; ++i)
            l->add(key_of(i), &a, 5);
        l->add(key_of(123), &b, 5);   // ADD PRIMARY KEY over a value that repeats
        std::optional<db::bulk_load::duplicate> got;
        l->seal([&](std::string why, std::optional<db::bulk_load::duplicate> dup) {
            CHECK(why.empty());
            got = std::move(dup);
        });
        REQUIRE(got);
        CHECK(got->key == key_of(123));
        CHECK(((got->row == b && got->other_row == a) || (got->row == a && got->other_row == b)));
    }
    // Without a unique part the later add replaces the earlier one, as an update of a row the load holds does.
    mem_source s;
    mem_load lp(s);
    auto alive = std::make_shared<const bool>(true);
    auto l = std::make_shared<db::bulk_load>(lp, alive, 8, db::bulk_load::order::any, 1, 256);
    const std::string a = "first", b = "second";
    for (uint32_t i = 0; i < 300; ++i)
        l->add(key_of(i), &a);
    l->add(key_of(123), &b);
    bool sealed = false;
    l->seal([&](std::string why, std::optional<db::bulk_load::duplicate> dup) {
        CHECK(why.empty());
        CHECK(!dup);
        sealed = true;
    });
    REQUIRE(sealed);
    std::string row;
    uint64_t ts = 0;
    db::page_no miss = 0;
    CHECK(bt::get(s, l->root(), key_of(123), row, ts, miss) == db::step::row);
    CHECK(row == b);
}
