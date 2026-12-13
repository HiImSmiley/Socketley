// Fuzz target: the metrics runtime's StatsD and DogStatsD lines (socketley/runtime/metrics/metrics_statsd), what any
// sender on --statsd's UDP port writes.
//
// Properties checked, beyond "did it crash":
//   * every view of a sample lies in its line, its name is not empty, its type is the kind it says, its rate in (0, 1];
//   * an escaped name holds only [A-Za-z0-9_] and begins with no digit; a value taken is a finite number;
//   * every series a datagram makes has sorted, distinct, valid label names and non-empty UTF-8 values, `__name__`
//     among them;
//   * what flushes write: a counter never goes down, a histogram's buckets rise with `le` to its count;
//   * the counts add up: refused lines never outnumber the lines.
#include "fuzz_common.h"
#include "runtime/metrics/metrics_statsd.h"
#include "shared/util/utf8.h"

#include <algorithm>
#include <cmath>
#include <map>
#include <string>
#include <vector>

namespace m = socketley::metrics;

namespace {

bool inside(std::string_view part, std::string_view whole)
{
    return part.empty() || (part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size());
}

bool prom_name(std::string_view n)
{
    if (n.empty() || (n[0] >= '0' && n[0] <= '9'))
        return false;
    for (const char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    return true;
}

struct fake_target final : m::statsd_target
{
    std::vector<m::label_set> series_of;
    // Each series by its labels written out, a byte no StatsD label holds between.
    std::map<std::string, uint32_t> ids;
    std::map<uint32_t, std::vector<std::pair<int64_t, double>>> written;
    std::map<std::string, m::metric_type> types;
    size_t cap{64};

    uint32_t series(const m::label_set& ls) override
    {
        bool named = false;
        for (size_t i = 0; i < ls.size(); ++i)
        {
            FUZZ_CHECK(i == 0 || ls[i - 1].name < ls[i].name, "labels not sorted or a name twice");
            FUZZ_CHECK(!ls[i].value.empty(), "a label with an empty value");
            FUZZ_CHECK(socketley::utf8::valid(ls[i].value), "a label value that is no UTF-8");
            if (ls[i].name == m::name_label)
            {
                named = true;
                FUZZ_CHECK(prom_name(ls[i].value), "a metric name Prometheus does not take");
            }
            else
                FUZZ_CHECK(prom_name(ls[i].name) && !ls[i].name.starts_with("__"), "a label name Prometheus does not take");
        }
        FUZZ_CHECK(named, "a series without __name__");
        std::string key;
        for (const auto& l : ls)
            key += l.name + '\x01' + l.value + '\x02';
        if (const auto it = ids.find(key); it != ids.end())
            return it->second;
        if (series_of.size() >= cap)
            return m::no_series;
        const auto id = static_cast<uint32_t>(series_of.size());
        series_of.push_back(ls);
        ids.emplace(std::move(key), id);
        return id;
    }
    void meta(std::string_view metric, m::metric_type type, std::string_view) override
    {
        FUZZ_CHECK(prom_name(metric), "metadata for a name Prometheus does not take");
        types[std::string(metric)] = type;
    }
    void append(uint32_t id, int64_t t, double v) override
    {
        FUZZ_CHECK(id < series_of.size(), "a sample for a series never made");
        FUZZ_CHECK(std::isfinite(v), "a sample that is no finite number");
        written[id].emplace_back(t, v);
    }
    void stale(uint32_t id, int64_t) override { FUZZ_CHECK(id < series_of.size(), "a staleness marker for no series"); }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = fuzz::never_null(data);
    fuzz::set_current(data, size);
    const std::string_view in(reinterpret_cast<const char*>(data), size);

    // Each line alone, through the parser.
    std::string_view rest = in;
    while (!rest.empty())
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        m::statsd_refusal why = m::statsd_refusal::none;
        size_t n = 0;
        const bool ok = m::statsd_line(
            line,
            [&](const m::statsd_sample& s) {
                ++n;
                FUZZ_CHECK(!s.name.empty() && inside(s.name, line), "name outside the line");
                FUZZ_CHECK(!s.values.empty() && inside(s.values, line), "values outside the line");
                FUZZ_CHECK(inside(s.type, line) && inside(s.tags, line) && inside(s.container, line),
                           "a field outside the line");
                m::statsd_kind k;
                FUZZ_CHECK(m::statsd_kind_of(s.type, k) && k == s.kind, "the kind is not the type's");
                FUZZ_CHECK(s.rate > 0 && s.rate <= 1, "a rate outside (0, 1]");
                std::string esc;
                m::statsd_escape(s.name, esc);
                FUZZ_CHECK(esc.empty() || prom_name(esc), "an escaped name Prometheus does not take");
                double v = 0;
                if (m::statsd_number(s.values, v))
                    FUZZ_CHECK(std::isfinite(v), "a value taken that is no finite number");
            },
            why);
        FUZZ_CHECK(ok == (why == m::statsd_refusal::none), "a refusal without a reason, or a reason without one");
        (void)n;
    }

    // The whole input as datagrams, flushed twice, into a target that checks what it is given.
    fake_target t;
    m::statsd_agg agg(t);
    agg.datagram(in);
    agg.flush(1'000);
    agg.datagram(in.substr(in.size() / 2));
    agg.flush(11'000);
    const auto& f = agg.figures();
    FUZZ_CHECK(f.refused <= f.lines + f.samples, "more refused than lines and samples");

    // A counter never goes down; a histogram's buckets rise with le up to +Inf, which is its count.
    for (const auto& [id, pts] : t.written)
    {
        const m::label_set& ls = t.series_of[id];
        const auto type = t.types.find(std::string(m::label_value(ls, m::name_label)));
        const bool counter = type != t.types.end() && type->second == m::metric_type::counter;
        if (!counter && m::label_value(ls, "le").empty())
            continue;
        for (size_t i = 1; i < pts.size(); ++i)
            FUZZ_CHECK(pts[i].second >= pts[i - 1].second, "a counter or a bucket went down");
    }
    std::map<std::pair<std::string, int64_t>, std::vector<std::pair<double, double>>> buckets;
    for (const auto& [id, pts] : t.written)
    {
        const m::label_set& ls = t.series_of[id];
        const std::string_view le = m::label_value(ls, "le");
        if (le.empty())
            continue;
        std::string key;
        for (const auto& l : ls)
            if (l.name != "le")
                key += l.name + "=" + l.value + ",";
        const double bound = le == "+Inf" ? INFINITY : std::stod(std::string(le));
        for (const auto& [ts, v] : pts)
            buckets[{key, ts}].emplace_back(bound, v);
    }
    for (auto& [k, v] : buckets)
    {
        std::sort(v.begin(), v.end());
        for (size_t i = 1; i < v.size(); ++i)
            FUZZ_CHECK(v[i].second >= v[i - 1].second, "a bucket of a larger le holds fewer");
    }
    return 0;
}
