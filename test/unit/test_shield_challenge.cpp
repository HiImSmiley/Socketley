// Unit test: what --challenge counts an answer as (shared/http/challenge.cpp), with the clock in the test's hand, and
// the series the metric catalog makes of those counts for a proxy and a web runtime.
//
// What each case would catch:
//   * an answer to a task whose five minutes have passed counted as wrong, which made a harness's slow batches read
//     as a gate refusing good work
//   * a task with a forged MAC and an end in the past counted as expired, which would let anyone hide forgeries there
//   * an expired answer ending its connection, or a wrong one keeping it
//   * a solved, wrong or expired answer missing from socketley_challenge_answers_total, or under another label
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/http/challenge.h"
#include "shared/runtime/metric_catalog.h"

#include <map>
#include <string>

using socketley::ip_block;
using socketley::http::challenge;
namespace mc = socketley::metric_catalog;

namespace
{

constexpr int64_t now = 1'800'000'000;

ip_block net_of(const char* text)
{
    ip_block b;
    REQUIRE(ip_block::parse(text, b));
    return b;
}

// The first counter whose SHA-256 of "<task>:<counter>" opens with `bits` zero bits.
std::string solve(const std::string& task, uint32_t bits)
{
    for (uint64_t n = 0;; ++n)
    {
        if (challenge::solves(task, std::to_string(n), bits))
            return std::to_string(n);
    }
}

std::string query(const std::string& task, const std::string& counter)
{
    return "t=" + task + "&n=" + counter + "&r=%2F";
}

// What the catalog writes for a runtime of type `t` whose stats text is `text`, by family name and label value.
std::map<std::string, uint64_t> series_of(runtime_type t, const std::string& text)
{
    mc::figures f;
    f.parse(t, text);
    const mc::source src{"gate", &f};
    std::map<std::string, uint64_t> out;
    auto sink = [&](const mc::series& s) {
        std::string key(s.fam->name);
        for (const auto& l : s.labels)
            if (l.name != "name")
                key += "{" + std::string(l.name) + "=" + std::string(l.value) + "}";
        out[key] = s.integer;
    };
    const mc::type_entry* e = mc::entry_for(t);
    REQUIRE(e != nullptr);
    mc::emit(*e, std::span<const mc::source>(&src, 1), mc::sink_ref(sink));
    return out;
}

}   // namespace

TEST_CASE("an answer past its task's five minutes is expired, not wrong, and keeps its connection")
{
    challenge c;
    c.set_secret("0123456789abcdef0123456789abcdef");
    const ip_block client = net_of("198.51.100.7");
    const std::string task = c.make_task(client, now, challenge::base_bits);
    const std::string n = solve(task, challenge::base_bits);

    const auto late = c.verify(query(task, n), client, false, now + challenge::task_s + 1, {});
    CHECK_FALSE(late.pass);
    CHECK_FALSE(late.close);
    CHECK(late.status == "303 See Other");
    CHECK(c.counted().expired == 1);
    CHECK(c.counted().wrong == 0);
    CHECK(c.counted().solved == 0);

    // The same answer in time is solved, once.
    const auto in_time = c.verify(query(task, n), client, false, now + 10, {});
    CHECK(c.counted().solved == 1);
    CHECK(in_time.headers.find("socketley_pass=") != std::string::npos);
}

TEST_CASE("a forged task is wrong whatever its end says, and a wrong answer ends its connection")
{
    challenge c;
    c.set_secret("0123456789abcdef0123456789abcdef");
    const ip_block client = net_of("198.51.100.7");
    std::string task = c.make_task(client, now, challenge::base_bits);
    // The MAC's last digit changed: the task is no longer this gate's, so its end means nothing.
    task.back() = task.back() == '0' ? '1' : '0';
    const auto forged = c.verify(query(task, solve(task, challenge::base_bits)), client, false,
                                 now + challenge::task_s + 1, {});
    CHECK(forged.close);
    CHECK(c.counted().expired == 0);
    CHECK(c.counted().wrong == 1);

    // Another network's task, expired, is not this network's to call expired either.
    const std::string theirs = c.make_task(net_of("203.0.113.9"), now, challenge::base_bits);
    c.verify(query(theirs, solve(theirs, challenge::base_bits)), client, false, now + challenge::task_s + 1, {});
    CHECK(c.counted().expired == 0);
    CHECK(c.counted().wrong == 2);

    // A live task with a counter that does not solve it.
    const std::string live = c.make_task(client, now, challenge::base_bits);
    std::string bad = "0";
    while (challenge::solves(live, bad, challenge::base_bits))
        bad += "0";
    CHECK(c.verify(query(live, bad), client, false, now + 1, {}).close);
    CHECK(c.counted().wrong == 3);
    CHECK(c.counted().expired == 0);

    bool expired = false;
    uint32_t bits = 0;
    CHECK_FALSE(c.task_ok(task, client, now + challenge::task_s + 1, bits, &expired));
    CHECK_FALSE(expired);
}

TEST_CASE("the catalog writes solved, wrong and expired as results of one family, for a proxy and a web runtime")
{
    challenge c;
    c.set_secret("0123456789abcdef0123456789abcdef");
    const ip_block client = net_of("198.51.100.7");
    for (int i = 0; i < 3; ++i)
    {
        const std::string t = c.make_task(client, now, challenge::base_bits);
        c.verify(query(t, solve(t, challenge::base_bits)), client, false, now + challenge::task_s + 1, {});
    }
    const std::string t = c.make_task(client, now, challenge::base_bits);
    c.verify(query(t, solve(t, challenge::base_bits)), client, false, now + 1, {});
    c.verify(query(t, "x"), client, false, now + 1, {});
    REQUIRE(c.stats().find("challenge_expired:3\n") != std::string::npos);

    for (const auto type : {runtime_proxy, runtime_web})
    {
        CAPTURE(static_cast<int>(type));
        const auto s = series_of(type, c.stats());
        CHECK(s.at("socketley_challenge_answers_total{result=expired}") == 3);
        CHECK(s.at("socketley_challenge_answers_total{result=solved}") == 1);
        CHECK(s.at("socketley_challenge_answers_total{result=wrong}") == 1);
        CHECK(s.count("socketley_challenge_pages_total") == 1);
    }
}
