// runtime/sql/db_keys: the memcmp order of encoded keys is the order of their values, for every type, ascending and
// descending, NULLs last (ascending) and first (descending), in composite keys; every key reads back.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "runtime/sql/db_keys.h"

namespace keys = socketley::sql::db::keys;

namespace
{

int sign(int x) { return (x > 0) - (x < 0); }

int cmp_bytes(const std::string& a, const std::string& b)
{
    return sign(std::memcmp(a.data(), b.data(), std::min(a.size(), b.size())) != 0
                    ? std::memcmp(a.data(), b.data(), std::min(a.size(), b.size()))
                    : static_cast<int>(a.size() > b.size()) - static_cast<int>(a.size() < b.size()));
}

// Checks that the keys' order is the values' order (and its reverse descending) over every pair of `vals`.
template <class T, class Put, class Cmp>
void check_order(const std::vector<T>& vals, Put put, Cmp cmp)
{
    for (const bool desc : {false, true})
    {
        std::vector<std::string> ks;
        for (const auto& v : vals)
        {
            std::string k;
            put(k, v, desc);
            ks.push_back(k);
        }
        for (size_t i = 0; i < vals.size(); ++i)
            for (size_t j = 0; j < vals.size(); ++j)
            {
                const int want = desc ? -cmp(vals[i], vals[j]) : cmp(vals[i], vals[j]);
                if (cmp_bytes(ks[i], ks[j]) != want)
                {
                    FAIL_CHECK("order broken at ", i, " and ", j, (desc ? " (desc)" : ""));
                    return;
                }
            }
    }
}

}   // namespace

TEST_CASE("integers: every width as eight bytes, negatives before positives")
{
    std::vector<int64_t> v = {std::numeric_limits<int64_t>::min(), -1000000000000LL, -65536, -1, 0, 1, 255, 256, 65535,
                              2147483647, 2147483648LL, std::numeric_limits<int64_t>::max()};
    std::mt19937_64 rng(1);
    for (int i = 0; i < 200; ++i)
        v.push_back(static_cast<int64_t>(rng()));
    check_order(v, [](std::string& k, int64_t x, bool d) { keys::put_int(k, x, d); },
                [](int64_t a, int64_t b) { return (a > b) - (a < b); });
    for (const int64_t x : v)
    {
        std::string k;
        keys::put_int(k, x);
        keys::reader r(k);
        int64_t back = 0;
        REQUIRE(r.take_int(back));
        CHECK(back == x);
        CHECK(r.at_end());
    }
}

TEST_CASE("floats: -Infinity, negatives, -0 as 0, positives, +Infinity, then NaN")
{
    const double inf = std::numeric_limits<double>::infinity();
    std::vector<double> v = {-inf, -1e300, -2.5, -1e-300, -0.0, 0.0, 5e-324, 1e-300, 1.0, 2.5, 1e300, inf,
                             std::nan(""), -std::nan("")};
    const auto cmp = [](double a, double b) {
        // Postgres: NaN equals NaN and is greater than everything else.
        const bool na = std::isnan(a), nb = std::isnan(b);
        if (na || nb)
            return na && nb ? 0 : na ? 1 : -1;
        return (a > b) - (a < b);
    };
    check_order(v, [](std::string& k, double x, bool d) { keys::put_float(k, x, d); }, cmp);
    for (const double x : v)
    {
        std::string k;
        keys::put_float(k, x);
        keys::reader r(k);
        double back = 1;
        REQUIRE(r.take_float(back));
        CHECK(cmp(back, x) == 0);
    }
}

TEST_CASE("bytes: byte order, a prefix first, an embedded NUL kept")
{
    std::vector<std::string> v = {"", std::string(1, '\0'), std::string("\0\0", 2), std::string("\0a", 2), "a",
                                  std::string("a\0", 2), std::string("a\0b", 3), "a\x01", "aa", "ab", "b", "\xff",
                                  "\xff\xff", "héllo", "zebra"};
    check_order(v, [](std::string& k, const std::string& x, bool d) { keys::put_bytes(k, x, d); },
                [](const std::string& a, const std::string& b) { return a.compare(b) < 0 ? -1 : a == b ? 0 : 1; });
    for (const bool desc : {false, true})
        for (const auto& x : v)
        {
            std::string k;
            keys::put_bytes(k, x, desc);
            keys::put_int(k, 7, desc);
            keys::reader r(k);
            std::string back;
            REQUIRE(r.take_bytes(back, desc));
            CHECK(back == x);
            int64_t seven = 0;
            REQUIRE(r.take_int(seven, desc));
            CHECK(seven == 7);
        }
}

TEST_CASE("numeric: equal values of another scale are one key, the order over signs, weights and digits")
{
    const auto key = [](std::string_view t) {
        std::string k;
        REQUIRE(keys::put_numeric(k, t));
        return k;
    };
    CHECK(key("12.5") == key("12.50"));
    CHECK(key("0012.5000") == key("12.5"));
    CHECK(key("0") == key("-0.000"));
    CHECK(key("1e3") == key("1000"));
    CHECK(key("1.5E-2") == key("0.015"));
    std::string bad;
    CHECK(!keys::put_numeric(bad, "12x"));
    CHECK(!keys::put_numeric(bad, ""));
    CHECK(!keys::put_numeric(bad, "-NaN"));
    // Values as mantissa and scale, compared exactly.
    struct num
    {
        int64_t m;
        int s;
    };
    std::vector<num> v = {{-123456789012345LL, 2}, {-100000, 0}, {-15001, 4}, {-15, 1}, {-1, 0}, {-1, 8}, {0, 0},
                          {1, 8}, {5, 2}, {1, 0}, {15, 1}, {15001, 4}, {150, 2}, {9999, 0}, {10000, 0}, {10001, 0},
                          {99999999, 0}, {100000000, 0}, {123456789012345LL, 2}};
    std::mt19937_64 rng(2);
    for (int i = 0; i < 150; ++i)
        v.push_back({static_cast<int64_t>(rng() % 2000000000000ULL) - 1000000000000LL, static_cast<int>(rng() % 9)});
    const auto text = [](const num& n) {
        std::string d = std::to_string(n.m < 0 ? -n.m : n.m);
        while (static_cast<int>(d.size()) <= n.s)
            d.insert(0, "0");
        if (n.s)
            d.insert(d.size() - static_cast<size_t>(n.s), ".");
        return (n.m < 0 ? "-" : "") + d;
    };
    const auto cmp = [](const num& a, const num& b) {
        __int128 x = a.m, y = b.m;
        for (int i = a.s; i < 9; ++i)
            x *= 10;
        for (int i = b.s; i < 9; ++i)
            y *= 10;
        return (x > y) - (x < y);
    };
    check_order(v, [&](std::string& k, const num& n, bool d) { REQUIRE(keys::put_numeric(k, text(n), d)); }, cmp);
    // NaN and the infinities around them.
    std::vector<std::string> special = {"-Infinity", "-1e30", "0", "1e30", "Infinity", "NaN"};
    for (size_t i = 0; i + 1 < special.size(); ++i)
        CHECK(key(special[i]) < key(special[i + 1]));
    // Read back in the canonical text.
    for (const auto& [in, out] : std::vector<std::pair<std::string, std::string>>{
             {"12.50", "12.5"}, {"-0.015", "-0.015"}, {"100000000", "100000000"}, {"0.00000001", "0.00000001"},
             {"-123456789012345.67", "-123456789012345.67"}, {"0.0", "0"}, {"NaN", "NaN"}, {"-Infinity", "-Infinity"},
             {"10000.0001", "10000.0001"}, {"1e-9", "0.000000001"}})
        for (const bool desc : {false, true})
        {
            std::string k;
            REQUIRE(keys::put_numeric(k, in, desc));
            keys::reader r(k);
            std::string back;
            REQUIRE(r.take_numeric(back, desc));
            CHECK(back == out);
            CHECK(r.at_end());
        }
}

TEST_CASE("NULL sorts after every value ascending and before every value descending")
{
    for (const bool desc : {false, true})
    {
        std::string n, lo, hi;
        keys::put_null(n, desc);
        keys::put_int(lo, std::numeric_limits<int64_t>::min(), desc);
        keys::put_int(hi, std::numeric_limits<int64_t>::max(), desc);
        if (!desc)
            CHECK((lo < n && hi < n));
        else
            CHECK((n < lo && n < hi));
        keys::reader r(n);
        CHECK(r.null_next(desc));
        CHECK(r.skip_null(desc));
        CHECK(r.at_end());
    }
}

TEST_CASE("composite keys order by the first column, then the next; a secondary entry ends in the primary key")
{
    struct row
    {
        std::string a;
        int64_t b;
        bool b_null;
    };
    std::vector<row> v = {{"a", 1, false}, {"a", 2, false}, {"a", 0, true}, {"ab", -5, false}, {"b", 0, true},
                          {"", 9, false}, {std::string(1, '\0'), 3, false}};
    const auto cmp = [](const row& x, const row& y) {
        if (x.a != y.a)
            return x.a < y.a ? -1 : 1;
        if (x.b_null != y.b_null)
            return x.b_null ? 1 : -1;
        return x.b_null ? 0 : (x.b > y.b) - (x.b < y.b);
    };
    // The second column descending: its order reversed, its NULLs first.
    const auto put = [](std::string& k, const row& r, bool desc) {
        keys::put_bytes(k, r.a, desc);
        if (r.b_null)
            keys::put_null(k, desc);
        else
            keys::put_int(k, r.b, desc);
    };
    check_order(v, put, cmp);
    std::string k;
    keys::put_bytes(k, "idx");
    keys::put_int(k, 42);
    keys::reader r(k);
    std::string a;
    REQUIRE(r.take_bytes(a));
    std::string pk(r.rest());
    int64_t id = 0;
    keys::reader pr(pk);
    REQUIRE(pr.take_int(id));
    CHECK(id == 42);
}

TEST_CASE("intervals order by their total with a month as 30 days; uuids by their bytes; booleans false first")
{
    struct iv
    {
        int64_t us;
        int32_t d, m;
    };
    std::vector<iv> v = {{-1, 0, 0}, {0, 0, 0}, {86399999999, 0, 0}, {0, 1, 0}, {1, 1, 0}, {0, 29, 0}, {0, 0, 1},
                         {0, 31, 0}, {0, 0, -1}, {0, 0, 12}, {0, 365, 0}};
    const auto total = [](const iv& x) { return __int128(x.us) + __int128(x.d) * 86400000000 + __int128(x.m) * 30 * 86400000000; };
    check_order(v, [](std::string& k, const iv& x, bool d) { keys::put_interval(k, x.us, x.d, x.m, d); },
                [&](const iv& a, const iv& b) { return (total(a) > total(b)) - (total(a) < total(b)); });
    std::string a, b;
    const uint8_t u1[16] = {0x00, 0xff}, u2[16] = {0x01};
    keys::put_uuid(a, u1);
    keys::put_uuid(b, u2);
    CHECK(a < b);
    std::string f, t;
    keys::put_bool(f, false);
    keys::put_bool(t, true);
    CHECK(f < t);
}

TEST_CASE("damaged keys are refused and leave the reader where it was")
{
    std::string k;
    keys::put_bytes(k, "abc");
    k.resize(k.size() - 1);   // no end
    keys::reader r(k);
    std::string out;
    CHECK(!r.take_bytes(out));
    CHECK(r.position() == 0);
    int64_t i = 0;
    CHECK(!r.take_int(i));
    std::string n;
    keys::put_numeric(n, "12.5");
    n.resize(n.size() - 2);   // no end of the digits
    keys::reader rn(n);
    std::string t;
    CHECK(!rn.take_numeric(t));
    CHECK(rn.position() == 0);
    CHECK(keys::prefix_end("ab") == "ac");
    CHECK(keys::prefix_end("a\xff") == "b");
    CHECK(keys::prefix_end("\xff\xff").empty());
}
