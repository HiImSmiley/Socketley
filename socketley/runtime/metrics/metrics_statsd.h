#pragma once
// StatsD and DogStatsD over UDP (--statsd), aggregated in memory as statsd_exporter does and written into the store
// at every --every tick: a counter `c` its running total, a gauge `g` its value (`+`/`-` a change), a timer `ms`, a
// histogram `h` and a distribution `d` a Prometheus histogram `_bucket{le}`, `_sum`, `_count` over Prometheus's
// default buckets (`ms` in seconds), a set `s` the distinct values of the last interval, as Telegraf counts them.
//
// A line is `name:value|type[|@rate][|#tag:value,...][|c:container][|e:..][|card:..][|T<time>]`, several to a
// datagram, a newline between; `name:1|c:2|ms` is two samples and `name:1:2:3|ms` three values of one. A line that is
// none is counted and dropped. Names and tag names are escaped as statsd_exporter escapes them.
//
// The datagram path allocates nothing for a series seen before: the line's name, type and tags are looked up as
// bytes, as a scrape finds a series by the bytes it was written as, and only a new one builds its labels.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/util/nh_hash.h"
#include "../../shared/util/transparent_string.h"
#include "metrics_index.h"
#include "metrics_types.h"

namespace socketley::metrics
{
class store;

// Where the series a flush writes are made and written: the store, or a test's own. Called for a series not seen
// before and at a flush, never per line.
class statsd_target
{
public:
    virtual ~statsd_target() = default;
    // The id of `ls`, made when new; no_series when refused.
    virtual uint32_t series(const label_set& ls) = 0;
    virtual void meta(std::string_view metric, metric_type type, std::string_view help) = 0;
    virtual void append(uint32_t id, int64_t t, double v) = 0;
    virtual void stale(uint32_t id, int64_t t) = 0;
};

// The store as a statsd_target.
class statsd_into_store final : public statsd_target
{
public:
    explicit statsd_into_store(store& s) : m_store(s) {}
    uint32_t series(const label_set& ls) override;
    void meta(std::string_view metric, metric_type type, std::string_view help) override;
    void append(uint32_t id, int64_t t, double v) override;
    void stale(uint32_t id, int64_t t) override;

private:
    store& m_store;
};

enum class statsd_kind : uint8_t { counter, gauge, timer, histogram, set, distribution };

// One sample of a line, its parts views into the line.
struct statsd_sample
{
    std::string_view name;
    // The values, one or several a ':' between (several only for ms, h and d), as written.
    std::string_view values;
    std::string_view type;
    std::string_view tags;        // after `#`, a comma between
    std::string_view container;   // after `c:`
    statsd_kind kind{statsd_kind::counter};
    // Several values, which only a timer, histogram or distribution has.
    bool multi{false};
    double rate{1};
};

// Why a line or a sample was dropped.
enum class statsd_refusal : uint8_t { none, malformed, bad_type, bad_value, bad_rate, negative_counter, conflict,
                                      series };

// Prometheus's own name rule over `in`, as statsd_exporter's EscapeMetricName: each byte outside [A-Za-z0-9_] one
// `_` (a UTF-8 character one in all, a run of `-` one), and `_` before a leading digit; appended to `out`.
void statsd_escape(std::string_view in, std::string& out);

// The type a StatsD type field names; false for another.
inline bool statsd_kind_of(std::string_view t, statsd_kind& k)
{
    if (t.size() == 1)
    {
        switch (t[0])
        {
            case 'c': k = statsd_kind::counter; return true;
            case 'g': k = statsd_kind::gauge; return true;
            case 'h': k = statsd_kind::histogram; return true;
            case 's': k = statsd_kind::set; return true;
            case 'd': k = statsd_kind::distribution; return true;
            default: return false;
        }
    }
    if (t.size() == 2 && t[0] == 'm' && t[1] == 's')
        return k = statsd_kind::timer, true;
    return false;
}

// What Go's ParseFloat reads, for a value past the plain decimals statsd_number() reads itself.
bool statsd_number_slow(std::string_view s, double& out);

// A StatsD value: what Go's ParseFloat reads, a plain decimal of up to 15 digits read here without a call; false for
// anything else and for what is no finite number.
[[gnu::always_inline]] inline bool statsd_number(std::string_view s, double& out)
{
    // Exact powers of ten, so a mantissa below 2^53 over one of them is the correctly rounded value.
    static constexpr double pow10[] = {1e0, 1e1, 1e2,  1e3,  1e4,  1e5,  1e6,  1e7,
                                       1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15};
    const char* p = s.data();
    const char* const e = p + s.size();
    const bool neg = p < e && *p == '-';
    p += p < e && (*p == '-' || *p == '+');
    const char* const start = p;
    uint64_t m = 0;
    while (p < e && static_cast<unsigned char>(*p - '0') < 10)
        m = m * 10 + static_cast<unsigned>(*p++ - '0');
    size_t digits = static_cast<size_t>(p - start);
    size_t frac = 0;
    if (p < e && *p == '.')
    {
        const char* const f = ++p;
        while (p < e && static_cast<unsigned char>(*p - '0') < 10)
            m = m * 10 + static_cast<unsigned>(*p++ - '0');
        frac = static_cast<size_t>(p - f);
        digits += frac;
    }
    if (p != e || digits == 0 || digits > 15)
        return statsd_number_slow(s, out);
    // Signed, which converts in one instruction where an unsigned one takes a branch; 15 digits fit either.
    double v = static_cast<double>(static_cast<int64_t>(m));
    if (frac)
        v /= pow10[frac];
    out = neg ? -v : v;
    return true;
}

// Where a buffer holds '\n' (`nl`) and any of '\n', ':' and '|' (`delim`), a bit a byte, n / 64 + 1 words each,
// with a bit at `n` in both, so a walk over them always meets one more.
void statsd_delims(const char* p, size_t n, uint64_t* nl, uint64_t* delim);

// The marked places of a buffer one after another from `from`, the bit at its end the last.
struct statsd_events
{
    const uint64_t* bits;
    size_t w;
    uint64_t m;

    statsd_events(const uint64_t* b, size_t from) : bits(b), w(from >> 6), m(b[from >> 6] & (~uint64_t{0} << (from & 63)))
    {
    }
    size_t next()
    {
        while (!m)
            m = bits[++w];
        const size_t r = (w << 6) + static_cast<size_t>(__builtin_ctzll(m));
        m &= m - 1;
        return r;
    }
};

// Each sample of the line [lo, hi) of `p`, whose delimiters statsd_delims() marked in `delim`, handed to `each`;
// false when the line, or a sample of it, is no StatsD, with `why` saying what. Samples before a bad one of
// `a:1|c:x|ms` are still handed on. A ':' inside a field of tags, a container, external data or a cardinality is the
// field's; anywhere else after the values it begins the next sample, as in `a:1|c:2|ms`.
template <class F>
bool statsd_parse(const char* p, size_t lo, size_t hi, const uint64_t* delim, F&& each, statsd_refusal& why)
{
    const auto view = [p, hi](size_t a, size_t b) { return std::string_view(p + a, (b < hi ? b : hi) - a); };
    statsd_events ev(delim, lo);
    // The next delimiter that is not a ':', which a field of tags, a container or more values holds.
    const auto past_colons = [&](size_t e) __attribute__((always_inline)) {
        while (e < hi && p[e] == ':')
            e = ev.next();
        return e;
    };
    size_t e = ev.next();
    if (e >= hi || e == lo || p[e] != ':')
        return why = statsd_refusal::malformed, false;
    statsd_sample s;
    s.name = std::string_view(p + lo, e - lo);
    for (size_t pos = e + 1;;)
    {
        // The values, several a ':' between, up to the type's '|'.
        e = ev.next();
        const size_t first = e;
        e = past_colons(e);
        if (e >= hi || e == pos || p[e - 1] == ':' || p[pos] == ':')
            return why = statsd_refusal::malformed, false;
        s.values = std::string_view(p + pos, e - pos);
        s.multi = first != e;
        const size_t t = e + 1;
        e = ev.next();
        s.type = view(t, e);
        if (!statsd_kind_of(s.type, s.kind))
            return why = statsd_refusal::bad_type, false;
        if (s.multi && s.kind != statsd_kind::timer && s.kind != statsd_kind::histogram &&
            s.kind != statsd_kind::distribution)
            return why = statsd_refusal::malformed, false;
        s.rate = 1;
        s.tags = {};
        s.container = {};
        while (e < hi && p[e] == '|')
        {
            const size_t f = e + 1;
            if (f >= hi)
                return why = statsd_refusal::malformed, false;
            switch (p[f])
            {
                case '#':
                    e = past_colons(ev.next());
                    s.tags = view(f + 1, e);
                    break;
                case 'c':
                {
                    e = past_colons(ev.next());
                    const std::string_view field = view(f, e);
                    // DogStatsD 1.3's cardinality is the Datadog Agent's to read.
                    if (field.starts_with("card:"))
                        break;
                    if (field.size() < 3 || field[1] != ':')
                        return why = statsd_refusal::malformed, false;
                    s.container = field.substr(2);
                    break;
                }
                // DogStatsD's external data, the Datadog Agent's to read too.
                case 'e':
                    e = past_colons(ev.next());
                    if (view(f, e).size() < 2 || p[f + 1] != ':')
                        return why = statsd_refusal::malformed, false;
                    break;
                case '@':
                    e = ev.next();
                    if (!statsd_number(view(f + 1, e), s.rate) || !(s.rate > 0) || s.rate > 1)
                        return why = statsd_refusal::bad_rate, false;
                    break;
                // DogStatsD's own time of the sample, which a flush's time stands in for.
                case 'T':
                    e = ev.next();
                    break;
                default:
                    return why = statsd_refusal::malformed, false;
            }
        }
        each(static_cast<const statsd_sample&>(s));
        if (e >= hi)
            return true;
        pos = e + 1;
    }
}

// Each sample of one line (no newline in it) handed to `each(const statsd_sample&)`, as statsd_parse() reads it.
template <class F>
bool statsd_line(std::string_view line, F&& each, statsd_refusal& why)
{
    std::vector<uint64_t> nl(line.size() / 64 + 1), delim(line.size() / 64 + 1);
    statsd_delims(line.data(), line.size(), nl.data(), delim.data());
    return statsd_parse(line.data(), 0, line.size(), delim.data(), each, why);
}

struct statsd_figures
{
    uint64_t datagrams{0};
    uint64_t lines{0};
    uint64_t samples{0};
    // Lines with something dropped, once a line: no StatsD, a type or value that is none, a negative count, a type
    // other than the series already has.
    uint64_t refused{0};
    // Tags without a name or a value, dropped from a sample that is still taken.
    uint64_t tags_dropped{0};
    // Lines otherwise good whose new series the store would not take past --max-series.
    uint64_t series_refused{0};
    // Datagrams over a sender's --rate-limit, or cut short by a buffer they did not fit.
    uint64_t limited{0};
    uint64_t cut{0};
    // Series held now, and ended for want of a sample.
    uint64_t series{0};
    uint64_t expired{0};
};

class statsd_agg
{
public:
    // Prometheus's DefBuckets, which statsd_exporter observes into.
    static constexpr double bounds[] = {0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10};
    static constexpr size_t n_bounds = std::size(bounds);
    // A series without a sample for this long ends with a staleness marker and is let go.
    static constexpr int64_t expire_ms = 3'600'000;

    explicit statsd_agg(statsd_target& t);
    ~statsd_agg();
    statsd_agg(const statsd_agg&) = delete;
    statsd_agg& operator=(const statsd_agg&) = delete;

    // Every line of a datagram taken.
    void datagram(std::string_view d);
    // One line without its newline; false, counted, when it or a sample of it was dropped.
    bool line(std::string_view l);
    // Every series written at `stamp`, a set's distinct values counted afresh after, and what had no sample since
    // `stamp - expire_ms` ended.
    void flush(int64_t stamp);

    statsd_figures& figures() { return m_fig; }
    const statsd_figures& figures() const { return m_fig; }
    statsd_refusal last_refusal() const { return m_last_refusal; }

private:
    struct family
    {
        statsd_kind kind{statsd_kind::counter};
        // A sample since the last flush, and the flush that last saw one.
        bool touched{false};
        int64_t seen_ms{0};
        // A counter's total, a gauge's value, a histogram's sum.
        double value{0};
        double count{0};
        // A histogram's count in each bucket alone, +Inf last; summed at a flush.
        std::unique_ptr<double[]> buckets;
        // Its series: one, or a histogram's buckets, sum and count.
        std::vector<uint32_t> ids;
        // A set's distinct values of this interval, as hashes in open addressing, 0 an empty slot.
        std::vector<uint64_t> members;
        uint32_t n_members{0};
        std::string canon;
    };
    bool sample(const statsd_sample& s);
    [[gnu::cold]] void refuse(statsd_refusal why);
    // The family of the sample's name, type and tags, made at first sight; null when refused.
    family* find(const statsd_sample& s);
    family* make(const statsd_sample& s, std::string_view key, uint64_t hash);
    // The lines of a datagram whose delimiters are marked.
    void lines(const char* p, size_t n);
    bool series(std::string_view suffix, std::string_view le, uint32_t& id);
    void forget_expired(int64_t stamp);
    void add_member(family& f, std::string_view v);
    void observe(family& f, double x, double w);

    statsd_target& m_target;
    statsd_figures m_fig;
    statsd_refusal m_last_refusal{statsd_refusal::none};
    // Whether the line being read was counted refused already.
    bool m_line_refused{false};
    std::vector<family> m_families;
    // The bytes of a sample's name, type, tags and container in one place, which a datagram cannot outgrow.
    std::unique_ptr<char[]> m_key;
    // A datagram's delimiters, statsd_delims()'s.
    std::unique_ptr<uint64_t[]> m_nl, m_delim;
    // Each sample's key to its family: open addressing over m_keys, a power of two of slots at most half full, since
    // a node per key and a prime's division per lookup cost std::unordered_map a third of a line.
    struct slot
    {
        uint64_t hash;
        uint32_t family;   // its index + 1; 0 an empty slot
        uint32_t len;
        size_t off;
    };
    std::vector<slot> m_slots;
    std::string m_keys;
    size_t m_used{0};
    // The process's hash key, read once rather than through its guard each lookup.
    const socketley::nh_key* m_hash_key;
    void index_put(uint64_t h, std::string_view key, uint32_t family);
    // Each family by its labels, which two orders of the same tags share; only a new key looks here.
    std::unordered_map<std::string, uint32_t, string_hash, string_equal> m_canon;
    // Each metric name's kind and how many families have it.
    struct name_use
    {
        statsd_kind kind;
        uint32_t families;
    };
    std::unordered_map<std::string, name_use, string_hash, string_equal> m_names;
    // Scratch of a new series.
    label_set m_labels;
    label_set m_one;
    std::string m_name;
    std::string m_canon_key;
};

}   // namespace socketley::metrics
