#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <map>
#include <random>
#include <string>

#include "shared/util/top_k.h"

using socketley::top_k;

TEST_CASE("top_k counts exactly while there are no more items than counters")
{
    top_k t(4);
    for (int i = 0; i < 5; ++i)
        t.add("a.example");
    t.add("b.example", 3);
    t.add("c.example");
    const auto top = t.top();
    REQUIRE(top.size() == 3);
    CHECK(top[0].item == "a.example");
    CHECK(top[0].count == 5);
    CHECK(top[0].error == 0);
    CHECK(top[1].item == "b.example");
    CHECK(top[1].count == 3);
    CHECK(top[2].count == 1);
    CHECK(t.total() == 9);
    CHECK(t.top(1).size() == 1);
}

TEST_CASE("top_k keeps every heavy item of a skewed stream, never under its true count nor over it by more than its error")
{
    std::mt19937 rng(7);
    // A Zipf-like stream of 2000 names over 50,000 queries.
    std::vector<double> w;
    for (int i = 1; i <= 2000; ++i)
        w.push_back(1.0 / i);
    std::discrete_distribution<int> pick(w.begin(), w.end());
    std::map<std::string, uint64_t> truth;
    top_k t(64);
    const int n = 50000;
    for (int i = 0; i < n; ++i)
    {
        const std::string name = "n" + std::to_string(pick(rng)) + ".example";
        ++truth[name];
        t.add(name);
    }
    CHECK(t.size() == 64);
    for (const auto& e : t.top())
    {
        CAPTURE(e.item);
        const uint64_t real = truth.count(e.item) ? truth[e.item] : 0;
        CHECK(e.count >= real);
        CHECK(e.count - e.error <= real);
    }
    // Space-Saving's guarantee: whatever is more frequent than n/k is in the table.
    for (const auto& [name, c] : truth)
        if (c > static_cast<uint64_t>(n / 64))
        {
            CAPTURE(name);
            const auto top = t.top();
            CHECK(std::any_of(top.begin(), top.end(), [&](const top_k::entry& e) { return e.item == name; }));
        }
    CHECK(t.top(1)[0].item == "n0.example");
}

TEST_CASE("top_k tables of two shards merge into one that bounds what both saw")
{
    top_k a(3), b(3);
    a.add("x", 10);
    a.add("y", 5);
    b.add("x", 4);
    b.add("z", 7);
    a.merge(b);
    const auto top = a.top();
    REQUIRE(top.size() == 3);
    CHECK(top[0].item == "x");
    CHECK(top[0].count == 14);
    CHECK(top[1].item == "z");
    CHECK(top[1].count == 7);
    CHECK(top[2].count == 5);
    CHECK(a.total() == 26);

    // Full tables: an item one side never counted is given that side's smallest counter as possible error.
    top_k c(2), d(2);
    c.add("p", 9);
    c.add("q", 2);
    d.add("p", 1);
    d.add("r", 6);
    c.merge(d);
    const auto m = c.top();
    REQUIRE(m.size() == 2);
    CHECK(m[0].item == "p");
    CHECK(m[0].count == 10);
    CHECK(m[1].item == "r");
    CHECK(m[1].count == 8);
    CHECK(m[1].error == 2);
}

TEST_CASE("top_k finds every counted item again after a stream of far more items than counters, and so does a copy")
{
    // A thousand names over 32 counters: nearly every add takes a counter over and sifts the heap.
    top_k t(32);
    for (int round = 0; round < 3; ++round)
        for (int i = 0; i < 1000; ++i)
            t.add("u" + std::to_string(i) + ".example");
    const auto check_index = [](top_k& x) {
        for (const auto& e : x.top())
        {
            CAPTURE(e.item);
            x.add(e.item, 1000000);
            const auto after = x.top();
            const auto it = std::find_if(after.begin(), after.end(), [&](const top_k::entry& a) { return a.item == e.item; });
            REQUIRE(it != after.end());
            CHECK(it->count == e.count + 1000000);
            CHECK(it->error == e.error);
        }
    };
    top_k copy(t);
    check_index(t);
    check_index(copy);
    CHECK(copy.size() == 32);
}
