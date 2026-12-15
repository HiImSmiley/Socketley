// The metrics runtime's StatsD lines (--statsd): the parser's samples and refusals, statsd_exporter's names, and what a
// flush writes into a real store for each type, with the line path allocating nothing for a series seen before.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <new>
#include <string>
#include <vector>

#include <unistd.h>

#include "runtime/metrics/metrics_statsd.h"
#include "runtime/metrics/metrics_store.h"

using namespace socketley::metrics;
namespace fs = std::filesystem;

// Every allocation this binary makes, so a test can say a line made none.
static size_t g_allocations = 0;
void* operator new(size_t n)
{
    ++g_allocations;
    if (void* p = std::malloc(n ? n : 1))
        return p;
    throw std::bad_alloc();
}
// The nothrow form too, which stable_sort's buffer takes, so its delete below frees what this malloc gave.
void* operator new(size_t n, const std::nothrow_t&) noexcept
{
    ++g_allocations;
    return std::malloc(n ? n : 1);
}
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }
#pragma GCC diagnostic pop

namespace
{

// 2026-01-01T00:00:00Z.
constexpr int64_t T0 = 1767225600000;

struct parsed
{
    std::string name, values, type, tags, container;
    statsd_kind kind;
    double rate;
};

bool parse(std::string_view line, std::vector<parsed>& out, statsd_refusal& why)
{
    out.clear();
    why = statsd_refusal::none;
    return statsd_line(
        line,
        [&](const statsd_sample& s) {
            out.push_back({std::string(s.name), std::string(s.values), std::string(s.type), std::string(s.tags),
                           std::string(s.container), s.kind, s.rate});
        },
        why);
}

std::string escaped(std::string_view in)
{
    std::string out;
    statsd_escape(in, out);
    return out;
}

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        char t[] = "/tmp/test_statsd.XXXXXX";
        REQUIRE(::mkdtemp(t) != nullptr);
        path = t;
    }
    ~tmpdir() { fs::remove_all(path); }
};

struct fixture
{
    tmpdir dir;
    store st;
    statsd_into_store into{st};
    std::unique_ptr<statsd_agg> agg;
    fixture()
    {
        std::string why;
        REQUIRE(st.open(dir.path, store_config{}, why));
        agg = std::make_unique<statsd_agg>(into);
    }
    ~fixture()
    {
        agg.reset();
        st.stop();
    }

    // The samples of the series `name{labels}`, empty when there is none.
    std::vector<sample> of(std::string name, std::vector<std::pair<std::string, std::string>> labels = {})
    {
        label_set ls{{std::string(name_label), std::move(name)}};
        for (auto& [k, v] : labels)
            ls.push_back({k, v});
        std::sort(ls.begin(), ls.end(), [](const label& a, const label& b) { return a.name < b.name; });
        std::vector<sample> out;
        const uint32_t id = st.find(ls);
        if (id != no_series)
            st.samples(id, INT64_MIN, INT64_MAX, out);
        return out;
    }
    double last(std::string name, std::vector<std::pair<std::string, std::string>> labels = {})
    {
        const auto s = of(std::move(name), std::move(labels));
        REQUIRE(!s.empty());
        return s.back().v;
    }
};

}   // namespace

TEST_CASE("a line's samples: name, value, type, rate, tags and container as written")
{
    std::vector<parsed> p;
    statsd_refusal why;
    REQUIRE(parse("api.hits:1|c", p, why));
    REQUIRE(p.size() == 1);
    CHECK(p[0].name == "api.hits");
    CHECK(p[0].values == "1");
    CHECK(p[0].kind == statsd_kind::counter);
    CHECK(p[0].rate == 1);

    REQUIRE(parse("api.hits:3|c|@0.1|#route:/a,k2|c:abc|e:it-false,cn-x|card:low|T1700000000", p, why));
    REQUIRE(p.size() == 1);
    CHECK(p[0].rate == doctest::Approx(0.1));
    CHECK(p[0].tags == "route:/a,k2");
    CHECK(p[0].container == "abc");

    // DogStatsD's several values of one timer, and the old form's several samples of one name.
    REQUIRE(parse("lat:1:2:3|ms|#a:b", p, why));
    REQUIRE(p.size() == 1);
    CHECK(p[0].values == "1:2:3");
    CHECK(p[0].kind == statsd_kind::timer);
    REQUIRE(parse("x:1|c:2|ms|@0.5:-3|g", p, why));
    REQUIRE(p.size() == 3);
    CHECK((p[0].values == "1" && p[0].kind == statsd_kind::counter));
    CHECK((p[1].values == "2" && p[1].kind == statsd_kind::timer && p[1].rate == 0.5));
    CHECK((p[2].values == "-3" && p[2].kind == statsd_kind::gauge));

    for (const char* t : {"g", "h", "s", "d", "ms"})
    {
        REQUIRE(parse(std::string("x:1|") + t, p, why));
        CHECK(p[0].type == t);
    }
}

TEST_CASE("a line that is no StatsD is refused, and says why")
{
    std::vector<parsed> p;
    statsd_refusal why;
    const std::pair<const char*, statsd_refusal> bad[] = {
        {"", statsd_refusal::malformed},          {"nocolon", statsd_refusal::malformed},
        {":1|c", statsd_refusal::malformed},      {"a:1", statsd_refusal::malformed},
        {"a:|c", statsd_refusal::malformed},      {"a:1|", statsd_refusal::bad_type},
        {"a:1|zz", statsd_refusal::bad_type},     {"a:1|C", statsd_refusal::bad_type},
        {"a:1|c|@x", statsd_refusal::bad_rate},   {"a:1|c|@0", statsd_refusal::bad_rate},
        {"a:1|c|@2", statsd_refusal::bad_rate},   {"a:1|c|@-1", statsd_refusal::bad_rate},
        {"a:1|c||#k:v", statsd_refusal::malformed}, {"a:1|c|q", statsd_refusal::malformed},
        {"a:1:2|c", statsd_refusal::malformed},   {"a:1:2|g", statsd_refusal::malformed},
        {"a:1|c|c:", statsd_refusal::malformed},  {"a:1|c|cx", statsd_refusal::malformed},
        {"a:1|c|e", statsd_refusal::malformed},   {"a:1|c|ex", statsd_refusal::malformed},
    };
    for (const auto& [line, reason] : bad)
    {
        INFO(line);
        CHECK_FALSE(parse(line, p, why));
        CHECK(why == reason);
    }
}

TEST_CASE("names as statsd_exporter escapes them")
{
    CHECK(escaped("api.requests") == "api_requests");
    CHECK(escaped("already_fine_09") == "already_fine_09");
    CHECK(escaped("1st") == "_1st");
    CHECK(escaped("a-b") == "a_b");
    CHECK(escaped("a--b") == "a_b");
    CHECK(escaped("a---b") == "a_b");
    CHECK(escaped("caf\xc3\xa9.x") == "caf__x");
    CHECK(escaped("a b/c") == "a_b_c");
    // A stray UTF-8 continuation byte first is a `_` of its own, so a digit after it never starts the name.
    CHECK(escaped("\xae" "5") == "_5");
}

TEST_CASE("values: decimals, signs, exponents; nothing that is no finite number")
{
    double v = 0;
    CHECK((statsd_number("1", v) && v == 1));
    CHECK((statsd_number("-1.5", v) && v == -1.5));
    CHECK((statsd_number("+5", v) && v == 5));
    CHECK((statsd_number("0.1", v) && v == 0.1));
    CHECK((statsd_number("1e3", v) && v == 1000));
    CHECK((statsd_number("123456789.123456789", v) && v == 123456789.123456789));
    CHECK((statsd_number("18446744073709551616", v) && v == 18446744073709551616.0));
    CHECK((statsd_number(".5", v) && v == 0.5));
    CHECK((statsd_number("5.", v) && v == 5));
    CHECK_FALSE(statsd_number("", v));
    CHECK_FALSE(statsd_number("-", v));
    CHECK_FALSE(statsd_number(".", v));
    CHECK_FALSE(statsd_number("1x", v));
    CHECK_FALSE(statsd_number("NaN", v));
    CHECK_FALSE(statsd_number("+Inf", v));
    CHECK_FALSE(statsd_number("1e400", v));
    CHECK_FALSE(statsd_number(" 1", v));
}

TEST_CASE("a counter is its running total, a sample rate counting each as many")
{
    fixture f;
    f.agg->datagram("hits:1|c\nhits:2|c\nhits:1|c|@0.5\n");
    f.agg->flush(T0);
    CHECK(f.last("hits") == 5);
    f.agg->datagram("hits:1|c");
    f.agg->flush(T0 + 10'000);
    CHECK(f.last("hits") == 6);
    // A negative count is no count, and the total stays.
    CHECK_FALSE(f.agg->line("hits:-1|c"));
    CHECK(f.agg->last_refusal() == statsd_refusal::negative_counter);
    f.agg->flush(T0 + 20'000);
    CHECK(f.last("hits") == 6);
    CHECK(f.of("hits").size() == 3);
    CHECK(f.st.type_of("hits") == metric_type::counter);
}

TEST_CASE("a gauge is its value, a sign changing it")
{
    fixture f;
    f.agg->datagram("temp:10|g\ntemp:+5|g\ntemp:-3|g");
    f.agg->flush(T0);
    CHECK(f.last("temp") == 12);
    f.agg->line("temp:4|g");
    f.agg->flush(T0 + 10'000);
    CHECK(f.last("temp") == 4);
    // A gauge not sent keeps its value.
    f.agg->flush(T0 + 20'000);
    CHECK(f.last("temp") == 4);
    CHECK(f.st.type_of("temp") == metric_type::gauge);
}

TEST_CASE("timers, histograms and distributions are Prometheus histograms, ms in seconds")
{
    fixture f;
    f.agg->datagram("lat:100|ms\nlat:2000|ms|@0.5\nsize:5|h\nsize:20|d");
    f.agg->flush(T0);
    // 0.1s falls in le=0.1, 2s in le=2.5 counted twice.
    CHECK(f.last("lat_bucket", {{"le", "0.05"}}) == 0);
    CHECK(f.last("lat_bucket", {{"le", "0.1"}}) == 1);
    CHECK(f.last("lat_bucket", {{"le", "1"}}) == 1);
    CHECK(f.last("lat_bucket", {{"le", "2.5"}}) == 3);
    CHECK(f.last("lat_bucket", {{"le", "+Inf"}}) == 3);
    CHECK(f.last("lat_count") == 3);
    CHECK(f.last("lat_sum") == doctest::Approx(4.1));
    CHECK(f.last("size_bucket", {{"le", "5"}}) == 1);
    CHECK(f.last("size_bucket", {{"le", "10"}}) == 1);
    CHECK(f.last("size_bucket", {{"le", "+Inf"}}) == 2);
    CHECK(f.last("size_sum") == 25);
    CHECK(f.st.type_of("lat") == metric_type::histogram);
    // Several values of one line, each observed.
    f.agg->line("lat:1:2:3|ms");
    f.agg->flush(T0 + 10'000);
    CHECK(f.last("lat_count") == 6);
    CHECK(f.last("lat_bucket", {{"le", "0.005"}}) == 3);
}

TEST_CASE("a set counts the distinct values of each interval")
{
    fixture f;
    f.agg->datagram("users:alice|s\nusers:bob|s\nusers:alice|s");
    f.agg->flush(T0);
    CHECK(f.last("users") == 2);
    f.agg->flush(T0 + 10'000);
    CHECK(f.last("users") == 0);
    for (int i = 0; i < 1000; ++i)
        f.agg->line("users:u" + std::to_string(i % 700) + "|s");
    f.agg->flush(T0 + 20'000);
    CHECK(f.last("users") == 700);
}

TEST_CASE("DogStatsD tags are labels, in any order the same series")
{
    fixture f;
    f.agg->datagram("req:1|c|#route:/a,code:200\nreq:1|c|#code:200,route:/a\nreq:1|c|##route:/b,code:500,bare,:x,y:");
    f.agg->line("req:1|c|#route:/a,code:200|c:ctr1");
    f.agg->flush(T0);
    CHECK(f.last("req", {{"code", "200"}, {"route", "/a"}}) == 2);
    CHECK(f.last("req", {{"code", "500"}, {"route", "/b"}}) == 1);
    CHECK(f.last("req", {{"code", "200"}, {"container_id", "ctr1"}, {"route", "/a"}}) == 1);
    CHECK(f.agg->figures().tags_dropped == 3);
    // Tag names escaped; a name given twice keeps its last value; `__` and a histogram's `le` dropped.
    f.agg->line("q:1|c|#my.tag:x,my.tag:y,__name__:z");
    f.agg->line("h:1|h|#le:9");
    f.agg->flush(T0 + 10'000);
    CHECK(f.last("q", {{"my_tag", "y"}}) == 1);
    CHECK(f.last("h_count") == 1);
}

TEST_CASE("broken lines are dropped and counted, never the datagram around them")
{
    fixture f;
    f.agg->datagram("ok:1|c\ngarbage\nbad:x|c\nbad:1|zz\r\nok:1|c\r\n\n\nok:1|c");
    f.agg->flush(T0);
    CHECK(f.last("ok") == 3);
    CHECK(f.agg->figures().refused == 3);
    CHECK(f.agg->figures().lines == 6);
    CHECK(f.of("bad").empty());
    // A type the name does not have is refused; the series keeps its own.
    f.agg->line("ok:5|g");
    CHECK(f.agg->last_refusal() == statsd_refusal::conflict);
    CHECK(f.agg->figures().refused == 4);
    // Nor on other labels, since Prometheus gives a name one type.
    CHECK_FALSE(f.agg->line("ok:5|s|#k:v"));
    CHECK(f.agg->last_refusal() == statsd_refusal::conflict);
    // A line of two samples, both refused, is one refused line.
    CHECK_FALSE(f.agg->line("ok:-1|c:x|c"));
    CHECK(f.agg->figures().refused == 6);
    // Bytes that are no UTF-8 make no series.
    CHECK_FALSE(f.agg->line("bad\xff:1|c"));
    CHECK_FALSE(f.agg->line("v:1|c|#k:\xc3"));
    // A value that is no finite number.
    CHECK_FALSE(f.agg->line("ok:NaN|c"));
    CHECK(f.agg->last_refusal() == statsd_refusal::bad_value);
}

TEST_CASE("a series seen before costs no allocation")
{
    fixture f;
    f.agg->datagram("a.b:1|c|#k:v\nlat:12|ms|#route:/x\ng:5|g\nu:x|s\nd:1:2|d");
    f.agg->flush(T0);
    const size_t before = g_allocations;
    for (int i = 0; i < 1000; ++i)
        f.agg->datagram("a.b:1|c|#k:v\nlat:12|ms|@0.5|#route:/x\ng:+5|g\nu:x|s\nd:1:2|d\ngarbage\n");
    CHECK(g_allocations == before);
    f.agg->flush(T0 + 10'000);
    CHECK(f.last("a_b", {{"k", "v"}}) == 1001);
    CHECK(f.last("lat_count", {{"route", "/x"}}) == 2001);
}

TEST_CASE("a series not sent for an hour ends with a staleness marker")
{
    fixture f;
    f.agg->line("gone:1|g");
    f.agg->line("kept:1|c");
    f.agg->flush(T0);
    CHECK(f.agg->figures().series == 2);
    int64_t t = T0;
    for (int i = 0; i < 400; ++i)
    {
        t += 10'000;
        f.agg->line("kept:1|c");
        f.agg->flush(t);
    }
    CHECK(f.agg->figures().series == 1);
    CHECK(f.agg->figures().expired == 1);
    CHECK(is_stale(f.of("gone").back().v));
    CHECK(f.last("kept") == 401);
    // It comes back as a new series when it is sent again.
    f.agg->line("gone:7|g");
    f.agg->flush(t + 10'000);
    CHECK(f.last("gone") == 7);
}

TEST_CASE("past --max-series a new series is refused and counted, the others go on")
{
    tmpdir dir;
    store st;
    std::string why;
    store_config cfg;
    cfg.max_series = 3;
    REQUIRE(st.open(dir.path, cfg, why));
    {
        statsd_into_store into(st);
        statsd_agg agg(into);
        agg.line("one:1|c");
        agg.line("two:1|c");
        agg.line("three:1|h");
        agg.line("three:1|h");
        agg.line("one:1|c");
        CHECK(agg.figures().series_refused >= 2);
        agg.flush(T0);
        std::vector<sample> s;
        st.samples(st.find(label_set{{std::string(name_label), "one"}}), INT64_MIN, INT64_MAX, s);
        REQUIRE(s.size() == 1);
        CHECK(s[0].v == 2);
    }
    st.stop();
}
