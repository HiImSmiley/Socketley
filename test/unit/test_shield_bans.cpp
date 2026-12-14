// Unit test: a shield's ban table (runtime/shield/shield_bans.cpp) without a daemon -- how long a ban lasts, what is
// never banned, what the ban file is cut from, the limit of a million and what a restart keeps.
//
// What each case would catch:
//   * a second ban within a day as short as the first, a length past 7 days, or a quiet day that does not start it short
//   * an offence counted twice while its ban still runs, which would double the next one for nothing
//   * two addresses of one IPv6 /64 banned apart, so a host walks its /64 past every ban
//   * loopback or an allowlisted address banned, or a wider ban written to the file over a never address
//   * ranges in the file that overlap or touch apart, which the runtimes' binary search reads wrong
//   * past the limit the wrong ban evicted (not the one with the least time left), or none counted
//   * a restart that gives a ban its whole time again, brings back an ended one, or forgets the history
//   * `unban` lifting what a list names, or `why` naming a list where a ban covers the address
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/shield/shield_bans.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstring>
#include <string>
#include <vector>

using namespace socketley;
using namespace socketley::shield;

namespace
{

constexpr int64_t minute = 60 * 1000;
constexpr int64_t hour = 60 * minute;
constexpr int64_t day = 24 * hour;

ip_block P(const char* text)
{
    ip_block b;
    REQUIRE_MESSAGE(ip_block::parse(text, b), text);
    return b;
}

uint32_t v4(const char* text)
{
    const ip_block b = P(text);
    return range_of4(b).first;
}

// The length of the ban `add_event` gives `who` at `now`, the table's earlier bans of it run out first.
int64_t next_length(ban_table& t, const char* who, int64_t now)
{
    std::vector<ban_table::change> ch;
    t.expire(now, ch);
    int64_t until = 0;
    REQUIRE(t.add_event(P(who), reason::auth, "idp", now, -1, ch, &until));
    return until - now;
}

}   // namespace

TEST_CASE("a ban's length: 10 minutes, twice as long within a day of the last, at most 7 days, short after a quiet day")
{
    ban_table t;
    int64_t now = 1'000'000;
    CHECK(next_length(t, "198.51.100.7", now) == 10 * minute);
    now += 11 * minute;
    CHECK(next_length(t, "198.51.100.7", now) == 20 * minute);
    now += 21 * minute;
    CHECK(next_length(t, "198.51.100.7", now) == 40 * minute);
    // Each one more doubles until the seventh day stops it.
    int64_t len = 40 * minute;
    for (int i = 0; i < 12; ++i)
    {
        now += len + minute;
        len = next_length(t, "198.51.100.7", now);
    }
    CHECK(len == ban_table::longest_ms);
    // A day after the last one ended, the next is short again.
    now += len + day;
    CHECK(next_length(t, "198.51.100.7", now) == 10 * minute);
    // Another address has a history of its own.
    CHECK(next_length(t, "198.51.100.8", now) == 10 * minute);
}

TEST_CASE("an offence while the ban runs neither lengthens it nor doubles the next")
{
    ban_table t;
    std::vector<ban_table::change> ch;
    int64_t until1 = 0, until2 = 0;
    REQUIRE(t.add_event(P("203.0.113.9"), reason::auth, "mail", 0, -1, ch, &until1));
    REQUIRE(t.add_event(P("203.0.113.9"), reason::auth, "mail", 5 * minute, -1, ch, &until2));
    CHECK(until2 == until1);
    CHECK(t.bans() == 1);
    CHECK(next_length(t, "203.0.113.9", 11 * minute) == 20 * minute);
}

TEST_CASE("a script's duration is taken as it is, and the next ban doubles from it")
{
    ban_table t;
    std::vector<ban_table::change> ch;
    int64_t until = 0;
    REQUIRE(t.add_event(P("192.0.2.44"), reason::scan, "proxy", 0, day, ch, &until));
    CHECK(until == day);
    CHECK(next_length(t, "192.0.2.44", day + minute) == 2 * day);
}

TEST_CASE("IPv6 is banned by its /64, and an IPv4 address by itself")
{
    ban_table t;
    std::vector<ban_table::change> ch;
    REQUIRE(t.add_event(P("2001:db8:1:2::5"), reason::auth, "sql", 0, -1, ch));
    int64_t until = 0;
    REQUIRE(t.add_event(P("2001:db8:1:2:ffff::1"), reason::auth, "sql", minute, -1, ch, &until));
    CHECK(t.bans() == 1);
    CHECK(until == 10 * minute);
    const auto v = t.why(P("2001:db8:1:2:abcd::77"));
    CHECK(v.k == ban_table::verdict::kind::banned);
    CHECK(prefix_text(v.prefix) == "2001:db8:1:2::/64");
    CHECK(t.why(P("2001:db8:1:3::5")).k == ban_table::verdict::kind::free);
    CHECK(t.why(P("10.9.9.9")).k == ban_table::verdict::kind::free);
    REQUIRE(t.add_event(P("10.9.9.9"), reason::auth, "sql", 0, -1, ch));
    CHECK(t.why(P("10.9.9.10")).k == ban_table::verdict::kind::free);
}

TEST_CASE("what is never banned is refused, named by why, and cut out of a wider ban's ranges")
{
    ban_table t;
    t.set_never({{P("127.0.0.0/8"), "loopback"}, {P("::1"), "loopback"}, {P("10.1.1.1"), "allowlist"},
                 {P("2001:db8:aa::/48"), "node"}});
    std::vector<ban_table::change> ch;
    CHECK_FALSE(t.add_event(P("127.0.0.5"), reason::auth, "idp", 0, -1, ch));
    CHECK_FALSE(t.add_event(P("::1"), reason::auth, "idp", 0, -1, ch));
    CHECK_FALSE(t.add_until(P("10.1.1.1"), reason::manual, "hand", 0, hour, ch));
    CHECK_FALSE(t.add_event(P("2001:db8:aa:5::9"), reason::node, "b", 0, -1, ch));
    CHECK(t.refused_never() == 4);
    CHECK(t.bans() == 0);
    std::string rule;
    CHECK(t.never(P("10.1.1.1"), &rule));
    CHECK(rule == "allowlist");
    CHECK(t.why(P("2001:db8:aa:1::1")).rule == "node");

    // A wider ban stands, but the file leaves the never address out of it.
    REQUIRE(t.add_until(P("10.0.0.0/8"), reason::manual, "hand", 0, hour, ch));
    std::vector<range4> r4;
    std::vector<range6> r6;
    t.ranges(r4, r6);
    REQUIRE(r4.size() == 2);
    CHECK(r4[0].first == v4("10.0.0.0"));
    CHECK(r4[0].last == v4("10.1.1.0"));
    CHECK(r4[1].first == v4("10.1.1.2"));
    CHECK(r4[1].last == v4("10.255.255.255"));
    CHECK(r6.empty());
    CHECK(t.why(P("10.1.1.1")).k == ban_table::verdict::kind::never);
    CHECK(t.why(P("10.1.1.2")).k == ban_table::verdict::kind::banned);
}

TEST_CASE("the file's ranges are sorted, merged where they touch or overlap, and the edges of the space hold")
{
    std::vector<range4> in{{v4("10.0.0.8"), v4("10.0.0.15")},
                           {v4("10.0.0.0"), v4("10.0.0.7")},
                           {v4("10.0.0.4"), v4("10.0.0.5")},
                           {v4("192.0.2.0"), v4("192.0.2.255")},
                           {v4("255.255.255.0"), v4("255.255.255.255")}};
    auto out = merge_minus(in, {});
    REQUIRE(out.size() == 3);
    CHECK(out[0].first == v4("10.0.0.0"));
    CHECK(out[0].last == v4("10.0.0.15"));
    CHECK(out[2].last == 0xffffffffu);
    // A cut at the very end and one that takes a whole range.
    out = merge_minus(in, {{v4("192.0.2.0"), v4("192.0.2.255")}, {0xffffffffu, 0xffffffffu}});
    REQUIRE(out.size() == 2);
    CHECK(out[1].first == v4("255.255.255.0"));
    CHECK(out[1].last == v4("255.255.255.254"));
    // Everything cut.
    CHECK(merge_minus(in, {{0, 0xffffffffu}}).empty());
    // And the whole IPv6 space at /64.
    std::vector<range6> six{{0, ~uint64_t{0}}};
    auto o6 = merge_minus(six, {{5, 5}});
    REQUIRE(o6.size() == 2);
    CHECK(o6[0].last == 4);
    CHECK(o6[1].first == 6);
    CHECK(o6[1].last == ~uint64_t{0});
}

TEST_CASE("past a million bans the one with the least time left goes, and it is counted")
{
    ban_table t;
    std::vector<ban_table::change> ch;
    ch.reserve(4);
    // The first ends soonest; every later one an hour after it.
    REQUIRE(t.add_until(P("100.64.0.1"), reason::manual, "hand", 0, minute, ch));
    for (uint32_t i = 1; i < ban_table::max_bans; ++i)
    {
        ip_block b;
        b.family = AF_INET;
        b.bits = 32;
        const uint32_t a = htonl(0x0b000000u + i);
        std::memcpy(b.addr, &a, 4);
        ch.clear();
        REQUIRE(t.add_until(b, reason::manual, "hand", 0, hour + i, ch));
    }
    CHECK(t.bans() == ban_table::max_bans);
    CHECK(t.evicted() == 0);
    ch.clear();
    REQUIRE(t.add_until(P("100.64.0.2"), reason::manual, "hand", 0, day, ch));
    CHECK(t.bans() == ban_table::max_bans);
    CHECK(t.evicted() == 1);
    CHECK(t.why(P("100.64.0.1")).k == ban_table::verdict::kind::free);
    CHECK(t.why(P("100.64.0.2")).k == ban_table::verdict::kind::banned);
    CHECK(t.why(P("11.0.0.1")).k == ban_table::verdict::kind::banned);
}

TEST_CASE("a restart keeps each ban with the time it had left, not what ended, and the history")
{
    ban_table t;
    std::vector<ban_table::change> ch;
    REQUIRE(t.add_event(P("198.51.100.1"), reason::auth, "storage sftp", 0, -1, ch));
    REQUIRE(t.add_until(P("198.51.100.0/24"), reason::manual, "hand", 0, 3 * hour, ch));
    REQUIRE(t.add_until(P("2001:db8::/32"), reason::node, "edge", 0, ban_table::forever, ch));
    REQUIRE(t.add_event(P("192.0.2.1"), reason::trap, "trap", 0, -1, ch));
    t.expire(11 * minute, ch);
    const std::string saved = t.save();

    ban_table u;
    u.load(saved, hour);
    // 198.51.100.1's own ban ended at 10 minutes; the /24 by hand still covers it.
    const auto a = u.why(P("198.51.100.1"));
    CHECK(a.k == ban_table::verdict::kind::banned);
    CHECK(prefix_text(a.prefix) == "198.51.100.0/24");
    CHECK(a.e.b.until_ms == 3 * hour);
    CHECK(u.source_name(a.e.b.source) == "hand");
    const auto f = u.why(P("2001:db8:5::1"));
    CHECK(f.k == ban_table::verdict::kind::banned);
    CHECK(f.e.b.until_ms == ban_table::forever);
    CHECK(u.source_name(f.e.b.source) == "edge");
    CHECK(u.why(P("192.0.2.1")).k == ban_table::verdict::kind::free);
    CHECK(u.bans() == 2);
    // The history came along: the next ban of 192.0.2.1 is the second within a day.
    CHECK(next_length(u, "192.0.2.1", hour) == 20 * minute);
    // A ban whose time ran out while the shield was down does not come back.
    ban_table w;
    w.load(saved, 4 * hour);
    CHECK(w.bans() == 1);
    // A line that does not read is skipped, not the rest after it.
    ban_table x;
    x.load("socketley-shield-bans 1\nb 300.1.1.1 manual 0 99999999 hand\nb 192.0.2.9 bogus 0 9999 hand\n"
           "b 192.0.2.10 manual 0 99999999 hand\n",
           0);
    CHECK(x.bans() == 1);
    CHECK(x.why(P("192.0.2.10")).k == ban_table::verdict::kind::banned);
}

TEST_CASE("a list's entries: unban does not lift them, a ban beside them stays when the list goes")
{
    ban_table t;
    std::vector<ban_table::change> ch;
    t.set_list(0, {P("203.0.113.0/24"), P("198.51.100.77")}, ch);
    CHECK(t.list_size(0) == 2);
    CHECK(t.bans() == 0);
    CHECK(t.why(P("203.0.113.5")).k == ban_table::verdict::kind::listed);
    CHECK_FALSE(t.lift(P("203.0.113.0/24"), ch));
    CHECK(t.why(P("203.0.113.5")).k == ban_table::verdict::kind::listed);
    // A ban of an address a list names too: lifted, the list still holds it.
    REQUIRE(t.add_until(P("198.51.100.77"), reason::manual, "hand", 0, hour, ch));
    CHECK(t.why(P("198.51.100.77")).k == ban_table::verdict::kind::banned);
    CHECK(t.lift(P("198.51.100.77"), ch));
    CHECK(t.why(P("198.51.100.77")).k == ban_table::verdict::kind::listed);
    // The list read again without them: the ban stays, the list's share goes.
    REQUIRE(t.add_until(P("203.0.113.0/24"), reason::manual, "hand", 0, hour, ch));
    t.set_list(0, {}, ch);
    CHECK(t.list_size(0) == 0);
    CHECK(t.why(P("203.0.113.5")).k == ban_table::verdict::kind::banned);
    CHECK(t.why(P("198.51.100.77")).k == ban_table::verdict::kind::free);
    std::vector<range4> r4;
    std::vector<range6> r6;
    t.ranges(r4, r6);
    REQUIRE(r4.size() == 1);
    CHECK(r4[0].first == v4("203.0.113.0"));
}

TEST_CASE("why names the ban that covers an address before a narrower list entry")
{
    // shield_bans.h: "What covers `addr`: the never rule, else the most specific ban, else a list."
    ban_table t;
    std::vector<ban_table::change> ch;
    t.set_list(0, {P("192.0.2.5")}, ch);
    REQUIRE(t.add_until(P("192.0.2.0/24"), reason::manual, "hand", 0, hour, ch));
    const auto v = t.why(P("192.0.2.5"));
    CHECK(v.k == ban_table::verdict::kind::banned);
    CHECK(prefix_text(v.prefix) == "192.0.2.0/24");
}
