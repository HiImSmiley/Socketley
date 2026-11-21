#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/util/lru_index.h"

#include <list>
#include <map>
#include <random>
#include <string>
#include <vector>

using socketley::util::lru_index;

namespace
{

std::vector<std::string> hot_first(lru_index<int>& l)
{
    std::vector<std::string> out;
    l.each_hot_first([&](const std::string& k, int&) { out.push_back(k); });
    return out;
}

std::vector<std::string> cold_first(lru_index<int>& l)
{
    std::vector<std::string> out;
    l.each_cold_first([&](const std::string& k, int&) {
        out.push_back(k);
        return true;
    });
    return out;
}

}   // namespace

TEST_CASE("use orders entries most recent first and touch moves one to the front")
{
    lru_index<int> l;
    *l.use(std::string("a")).first = 1;
    *l.use(std::string("b")).first = 2;
    *l.use(std::string("c")).first = 3;
    CHECK(hot_first(l) == std::vector<std::string>{"c", "b", "a"});
    CHECK(cold_first(l) == std::vector<std::string>{"a", "b", "c"});
    REQUIRE(l.touch("a"));
    CHECK(*l.touch("a") == 1);
    CHECK(hot_first(l) == std::vector<std::string>{"a", "c", "b"});
    CHECK(l.touch("zz") == nullptr);
    const auto [v, made] = l.use(std::string("b"));
    CHECK_FALSE(made);
    CHECK(*v == 2);
    CHECK(hot_first(l) == std::vector<std::string>{"b", "a", "c"});
}

TEST_CASE("find does not reorder; use_cold places a new entry last")
{
    lru_index<int> l;
    l.use(std::string("a"));
    l.use(std::string("b"));
    REQUIRE(l.find("a"));
    CHECK(hot_first(l) == std::vector<std::string>{"b", "a"});
    l.use_cold(std::string("z"));
    CHECK(hot_first(l) == std::vector<std::string>{"b", "a", "z"});
    l.use_cold(std::string("b"));
    CHECK(hot_first(l) == std::vector<std::string>{"b", "a", "z"});
}

TEST_CASE("erase unlinks from any place, and the order of the rest holds")
{
    lru_index<int> l;
    for (const char* k : {"a", "b", "c", "d"})
        l.use(std::string(k));
    CHECK(l.erase("b"));
    CHECK_FALSE(l.erase("b"));
    CHECK(hot_first(l) == std::vector<std::string>{"d", "c", "a"});
    CHECK(l.erase("d"));
    CHECK(l.erase("a"));
    CHECK(hot_first(l) == std::vector<std::string>{"c"});
    CHECK(cold_first(l) == std::vector<std::string>{"c"});
    CHECK(l.erase("c"));
    CHECK(l.empty());
    CHECK(hot_first(l).empty());
    CHECK(l.coldest().first == nullptr);
    l.use(std::string("again"));
    CHECK(hot_first(l) == std::vector<std::string>{"again"});
}

TEST_CASE("coldest passes over a pinned entry until it is unpinned as often as pinned")
{
    lru_index<int> l;
    for (const char* k : {"a", "b", "c"})
        l.use(std::string(k));
    REQUIRE(*l.coldest().first == "a");
    CHECK(l.pin("a"));
    CHECK(l.pin("a"));
    CHECK(*l.coldest().first == "b");
    CHECK(l.unpin("a"));
    CHECK(*l.coldest().first == "b");
    CHECK(l.unpin("a"));
    CHECK_FALSE(l.unpin("a"));
    CHECK(*l.coldest().first == "a");
    for (const char* k : {"a", "b", "c"})
        l.pin(k);
    CHECK(l.coldest().first == nullptr);
    CHECK_FALSE(l.pop_coldest());
    CHECK(l.size() == 3);
    l.unpin("c");
    CHECK(l.pop_coldest());
    CHECK_FALSE(l.contains("c"));
}

TEST_CASE("a located entry is used and erased without its key, and erase_if takes out what it names")
{
    lru_index<int> l;
    for (int i = 0; i < 6; ++i)
        *l.use(std::to_string(i)).first = i;
    auto h = l.locate("2");
    REQUIRE(h);
    CHECK(lru_index<int>::value(h) == 2);
    CHECK(lru_index<int>::key(h) == "2");
    CHECK_FALSE(l.locate("9"));
    l.touch(h);
    CHECK(hot_first(l) == std::vector<std::string>{"2", "5", "4", "3", "1", "0"});
    l.erase(l.locate("5"));
    CHECK(hot_first(l) == std::vector<std::string>{"2", "4", "3", "1", "0"});
    CHECK(l.erase_if([](const std::string&, int v) { return v % 2 == 0; }) == 3);
    CHECK(hot_first(l) == std::vector<std::string>{"3", "1"});
    CHECK(cold_first(l) == std::vector<std::string>{"1", "3"});
    CHECK(l.erase_if([](const std::string&, int) { return true; }) == 2);
    CHECK(l.empty());
    CHECK(l.coldest().first == nullptr);
}

TEST_CASE("a moved index keeps its order, its keys and the links in its nodes")
{
    lru_index<int> a;
    for (int i = 0; i < 100; ++i)
        *a.use(std::to_string(i)).first = i;
    lru_index<int> b(std::move(a));
    CHECK(a.empty());
    CHECK(b.size() == 100);
    CHECK(*b.coldest().first == "0");
    CHECK(*b.hottest().first == "99");
    b.touch("0");
    CHECK(*b.hottest().first == "0");
    lru_index<int> c;
    c = std::move(b);
    CHECK(*c.coldest().first == "1");
    CHECK(c.erase("50"));
    CHECK(c.size() == 99);
}

TEST_CASE("random uses, erases, pins and evictions keep the order a list and a map keep")
{
    // The list and map this replaces, kept beside it as the model.
    std::list<std::string> model;
    std::map<std::string, std::list<std::string>::iterator> where;
    std::map<std::string, int> pinned;
    lru_index<int> l;
    std::mt19937 rng(7);
    for (int step = 0; step < 200000; ++step)
    {
        const std::string k = std::to_string(rng() % 300);
        switch (rng() % 7)
        {
            case 0:
            case 1:
            case 2:
            {
                const bool had = where.count(k);
                const auto [v, made] = l.use(std::string(k));
                REQUIRE(made == !had);
                if (had)
                    model.erase(where[k]);
                model.push_front(k);
                where[k] = model.begin();
                *v = step;
                break;
            }
            case 3:
                REQUIRE(l.erase(k) == (where.count(k) == 1));
                if (where.count(k))
                {
                    model.erase(where[k]);
                    where.erase(k);
                    pinned.erase(k);
                }
                break;
            case 4:
                REQUIRE((l.touch(k) != nullptr) == (where.count(k) == 1));
                if (where.count(k))
                {
                    model.erase(where[k]);
                    model.push_front(k);
                    where[k] = model.begin();
                }
                break;
            case 5:
                if (rng() % 2)
                {
                    REQUIRE(l.pin(k) == (where.count(k) == 1));
                    if (where.count(k))
                        ++pinned[k];
                }
                else
                {
                    const bool can = where.count(k) && pinned[k] > 0;
                    REQUIRE(l.unpin(k) == can);
                    if (can)
                        --pinned[k];
                }
                break;
            default:
            {
                std::string want;
                for (auto it = model.rbegin(); it != model.rend(); ++it)
                    if (pinned[*it] == 0)
                    {
                        want = *it;
                        break;
                    }
                const auto [key, value] = l.coldest();
                REQUIRE((key ? *key : std::string()) == want);
                if (!want.empty())
                {
                    REQUIRE(l.pop_coldest());
                    model.erase(where[want]);
                    where.erase(want);
                    pinned.erase(want);
                }
                break;
            }
        }
        if (step % 997 == 0)
        {
            REQUIRE(l.size() == model.size());
            REQUIRE(hot_first(l) == std::vector<std::string>(model.begin(), model.end()));
        }
    }
    REQUIRE(hot_first(l) == std::vector<std::string>(model.begin(), model.end()));
}
