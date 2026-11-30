// runtime/sql/db_btree: the copy-on-write trees against a std::map -- bundles of inserts, replaces and deletes of
// every size, lookups, scans both ways from any key, rows past inline_max, an old root still reading its state, no
// page lost or kept, pages not in memory answered with wait and the read going on after they came.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <map>
#include <optional>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "runtime/sql/db_btree.h"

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
    std::string big(30000, 'x');
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<char>('a' + i % 23);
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
    const db::tree_change one{key_of(2500), nullptr, 3};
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
