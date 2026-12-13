#include "metrics_statsd.h"

#include <algorithm>
#include <cmath>
#if defined(__SSSE3__)
#include <tmmintrin.h>
#elif defined(__SSE2__)
#include <emmintrin.h>
#endif

#include "metrics_text.h"
#include "../../shared/util/nh_hash.h"
#include "../../shared/util/utf8.h"

namespace socketley::metrics
{

namespace
{

// The largest datagram, which no key of one of its lines outgrows.
constexpr size_t max_datagram = 65536;
// A set counts at most this many distinct values an interval, so one sender of random values holds a bounded table.
constexpr uint32_t max_members = 1u << 20;

// How Prometheus writes each bound as `le`, +Inf after them.
constexpr std::string_view le_text[] = {"0.005", "0.01", "0.025", "0.05", "0.1", "0.25",
                                        "0.5",   "1",    "2.5",   "5",    "10",   "+Inf"};

bool is_observer(statsd_kind k)
{
    return k == statsd_kind::timer || k == statsd_kind::histogram || k == statsd_kind::distribution;
}

// The family a kind is kept as: timers and distributions are histograms.
statsd_kind family_kind(statsd_kind k)
{
    return is_observer(k) ? statsd_kind::histogram : k;
}

bool name_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

}   // namespace

void statsd_escape(std::string_view in, std::string& out)
{
    if (!in.empty() && in[0] >= '0' && in[0] <= '9')
        out += '_';
    unsigned char prev = 0;
    for (const char ch : in)
    {
        const auto c = static_cast<unsigned char>(ch);
        if (name_byte(c))
            out += ch;
        // The bytes after a UTF-8 character's first are of the same character, which was one `_` already; one with
        // no such first byte before it is a `_` of its own, so no name starts with a digit.
        else if ((c & 0xC0) == 0x80 && prev >= 0x80)
            continue;
        // statsd_exporter folds a run of '-' into one '_'.
        else if (c == '-' && prev == '-')
            continue;
        else
            out += '_';
        prev = c;
    }
}

bool statsd_number_slow(std::string_view s, double& out)
{
    return parse_go_float(s, out) && std::isfinite(out);
}

void statsd_delims(const char* p, size_t n, uint64_t* nl, uint64_t* delim)
{
    size_t i = 0;
#if defined(__SSE2__)
    const __m128i n_nl = _mm_set1_epi8('\n');
#if defined(__SSSE3__)
    // ':' and '|' sit at their low nibbles A and C and every other slot holds a byte of another low nibble, so one
    // shuffle and one compare find both.
    const __m128i by_nibble = _mm_setr_epi8(0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, ':', 0x7c, '|', 0x7e,
                                            0x7f, 0x70);
    const auto other = [&](__m128i v) { return _mm_cmpeq_epi8(v, _mm_shuffle_epi8(by_nibble, _mm_and_si128(v, _mm_set1_epi8(0x0f)))); };
#else
    const __m128i n_colon = _mm_set1_epi8(':'), n_bar = _mm_set1_epi8('|');
    const auto other = [&](__m128i v) { return _mm_or_si128(_mm_cmpeq_epi8(v, n_colon), _mm_cmpeq_epi8(v, n_bar)); };
#endif
    // Sixteen bytes a compare: their newlines and their delimiters as two masks.
    const auto sixteen = [&](const char* q, uint32_t& a, uint32_t& b) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(q));
        const __m128i l = _mm_cmpeq_epi8(v, n_nl);
        a = static_cast<uint32_t>(_mm_movemask_epi8(l));
        b = static_cast<uint32_t>(_mm_movemask_epi8(_mm_or_si128(l, other(v))));
    };
    for (; i + 64 <= n; i += 64)
    {
        uint64_t a = 0, b = 0;
        for (int k = 0; k < 4; ++k)
        {
            uint32_t x, y;
            sixteen(p + i + 16 * k, x, y);
            a |= static_cast<uint64_t>(x) << (16 * k);
            b |= static_cast<uint64_t>(y) << (16 * k);
        }
        nl[i / 64] = a;
        delim[i / 64] = b;
    }
    if (i == n)
    {
        nl[n / 64] = uint64_t{1} << (n & 63);
        delim[n / 64] = uint64_t{1} << (n & 63);
        return;
    }
    // The last part word: sixteens while they fit, then the sixteen that ends at `n`, shifted down past what an
    // earlier one saw, so nothing past `n` is read.
    uint64_t a = 0, b = 0;
    size_t j = i;
    for (; j + 16 <= n; j += 16)
    {
        uint32_t x, y;
        sixteen(p + j, x, y);
        a |= static_cast<uint64_t>(x) << (j - i);
        b |= static_cast<uint64_t>(y) << (j - i);
    }
    if (j < n && n >= 16)
    {
        uint32_t x, y;
        sixteen(p + n - 16, x, y);
        const unsigned drop = static_cast<unsigned>(16 - (n - j));
        a |= static_cast<uint64_t>(x >> drop) << (j - i);
        b |= static_cast<uint64_t>(y >> drop) << (j - i);
    }
    else
        for (; j < n; ++j)
        {
            const char c = p[j];
            a |= static_cast<uint64_t>(c == '\n') << (j - i);
            b |= static_cast<uint64_t>(c == '\n' || c == ':' || c == '|') << (j - i);
        }
    nl[i / 64] = a | uint64_t{1} << (n & 63);
    delim[i / 64] = b | uint64_t{1} << (n & 63);
#else
    for (; i < n; i += 64)
    {
        uint64_t a = 0, b = 0;
        const size_t m = n - i < 64 ? n - i : 64;
        for (size_t k = 0; k < m; ++k)
        {
            const char c = p[i + k];
            a |= static_cast<uint64_t>(c == '\n') << k;
            b |= static_cast<uint64_t>(c == '\n' || c == ':' || c == '|') << k;
        }
        nl[i / 64] = a;
        delim[i / 64] = b;
    }
    if (n % 64 == 0)
        nl[n / 64] = delim[n / 64] = 0;
    nl[n / 64] |= uint64_t{1} << (n & 63);
    delim[n / 64] |= uint64_t{1} << (n & 63);
#endif
}

statsd_agg::statsd_agg(statsd_target& s)
    : m_target(s), m_key(std::make_unique_for_overwrite<char[]>(max_datagram + 16)),
      m_nl(std::make_unique_for_overwrite<uint64_t[]>(max_datagram / 64 + 1)),
      m_delim(std::make_unique_for_overwrite<uint64_t[]>(max_datagram / 64 + 1)), m_slots(64),
      m_hash_key(&process_nh_key())
{
}

statsd_agg::~statsd_agg() = default;

void statsd_agg::datagram(std::string_view d)
{
    ++m_fig.datagrams;
    // No UDP datagram is longer, so one that is was never one.
    if (d.size() > max_datagram)
    {
        ++m_fig.cut;
        return;
    }
    statsd_delims(d.data(), d.size(), m_nl.get(), m_delim.get());
    lines(d.data(), d.size());
}

void statsd_agg::lines(const char* p, size_t n)
{
    const uint64_t* const nl = m_nl.get();
    const uint64_t* const delim = m_delim.get();
    statsd_events ends(nl, 0);
    for (size_t lo = 0; lo < n;)
    {
        const size_t end = ends.next();
        size_t hi = end;
        if (hi > lo && p[hi - 1] == '\r')
            --hi;
        if (hi > lo)
        {
            ++m_fig.lines;
            m_line_refused = false;
            statsd_refusal why = statsd_refusal::none;
            if (!statsd_parse(p, lo, hi, delim, [&](const statsd_sample& s) { sample(s); }, why))
                refuse(why);
        }
        lo = end + 1;
    }
}

bool statsd_agg::line(std::string_view l)
{
    const uint64_t refused = m_fig.refused + m_fig.series_refused;
    if (l.size() > max_datagram || std::memchr(l.data(), '\n', l.size()))
        return m_last_refusal = statsd_refusal::malformed, ++m_fig.lines, ++m_fig.refused, false;
    statsd_delims(l.data(), l.size(), m_nl.get(), m_delim.get());
    lines(l.data(), l.size());
    return m_fig.refused + m_fig.series_refused == refused;
}

void statsd_agg::refuse(statsd_refusal why)
{
    // A line is counted once, though several of its samples, or they and the rest of it, are no StatsD.
    m_last_refusal = why;
    if (m_line_refused)
        return;
    m_line_refused = true;
    ++(why == statsd_refusal::series ? m_fig.series_refused : m_fig.refused);
}

bool statsd_agg::sample(const statsd_sample& s)
{
    // The values are read before the series is looked for, so a line that is no StatsD never makes one.
    double x = 0;
    const bool one = !s.multi;
    if (s.kind != statsd_kind::set)
    {
        if (one)
        {
            if (!statsd_number(s.values, x))
                return refuse(statsd_refusal::bad_value), false;
            if (s.kind == statsd_kind::counter && x < 0)
                return refuse(statsd_refusal::negative_counter), false;
        }
        else
        {
            // Several values only of a timer, histogram or distribution, which statsd_line() saw to.
            const char* p = s.values.data();
            const char* const e = p + s.values.size();
            for (const char* c = p;; p = c + 1)
            {
                c = static_cast<const char*>(std::memchr(p, ':', static_cast<size_t>(e - p)));
                if (!statsd_number(std::string_view(p, static_cast<size_t>((c ? c : e) - p)), x))
                    return refuse(statsd_refusal::bad_value), false;
                if (!c)
                    break;
            }
        }
    }
    family* f = find(s);
    if (!f)
        return refuse(m_last_refusal), false;
    f->touched = true;
    const double w = 1 / s.rate;
    switch (s.kind)
    {
        case statsd_kind::counter:
            ++m_fig.samples;
            f->value += x * w;
            return true;
        case statsd_kind::gauge:
            ++m_fig.samples;
            // A sign makes it a change, as StatsD has always read it.
            if (s.values[0] == '+' || s.values[0] == '-')
                f->value += x;
            else
                f->value = x;
            return true;
        case statsd_kind::set:
            ++m_fig.samples;
            add_member(*f, s.values);
            return true;
        default:
            break;
    }
    // Prometheus counts in seconds where StatsD timed in milliseconds.
    const double scale = s.kind == statsd_kind::timer ? 1.0 / 1000 : 1.0;
    if (one)
    {
        ++m_fig.samples;
        observe(*f, x * scale, w);
        return true;
    }
    const char* p = s.values.data();
    const char* const e = p + s.values.size();
    for (const char* c = p;; p = c + 1)
    {
        c = static_cast<const char*>(std::memchr(p, ':', static_cast<size_t>(e - p)));
        if (!statsd_number(std::string_view(p, static_cast<size_t>((c ? c : e) - p)), x)) {}
        ++m_fig.samples;
        observe(*f, x * scale, w);
        if (!c)
            break;
    }
    return true;
}

void statsd_agg::observe(family& f, double x, double w)
{
    // How many bounds lie below `x`, which is its bucket: eleven compares two at a time, no branch on the data.
    size_t b = 0;
#if defined(__SSE2__)
    const __m128d v = _mm_set1_pd(x);
    for (size_t i = 0; i + 2 <= n_bounds; i += 2)
        b += static_cast<size_t>(__builtin_popcount(_mm_movemask_pd(_mm_cmpgt_pd(v, _mm_loadu_pd(bounds + i)))));
    b += x > bounds[n_bounds - 1];
#else
    for (const double bound : bounds)
        b += x > bound;
#endif
    f.buckets[b] += w;
    f.count += w;
    f.value += x * w;
}

void statsd_agg::add_member(family& f, std::string_view v)
{
    uint64_t h = nh_hash(v);
    h += h == 0;
    if (f.members.empty())
        f.members.assign(16, 0);
    size_t mask = f.members.size() - 1;
    for (size_t i = h & mask;; i = (i + 1) & mask)
    {
        if (f.members[i] == h)
            return;
        if (f.members[i] == 0)
        {
            if (f.n_members >= max_members)
                return;
            f.members[i] = h;
            ++f.n_members;
            break;
        }
    }
    if (f.n_members * 2 <= f.members.size())
        return;
    std::vector<uint64_t> grown(f.members.size() * 2, 0);
    mask = grown.size() - 1;
    for (const uint64_t m : f.members)
        if (m)
        {
            size_t i = m & mask;
            while (grown[i])
                i = (i + 1) & mask;
            grown[i] = m;
        }
    f.members.swap(grown);
}

namespace
{

// `n` bytes copied with loads and stores of a size known here, which a call to memcpy for each field cost a tenth of
// a line.
[[gnu::always_inline]] inline void copy_short(char* d, const char* s, size_t n)
{
    if (n >= 16)
    {
        for (size_t i = 0; i + 16 < n; i += 16)
            __builtin_memcpy(d + i, s + i, 16);
        __builtin_memcpy(d + n - 16, s + n - 16, 16);
    }
    else if (n >= 8)
    {
        __builtin_memcpy(d, s, 8);
        __builtin_memcpy(d + n - 8, s + n - 8, 8);
    }
    else if (n >= 4)
    {
        __builtin_memcpy(d, s, 4);
        __builtin_memcpy(d + n - 4, s + n - 4, 4);
    }
    else
        for (size_t i = 0; i < n; ++i)
            d[i] = s[i];
}

// Whether two keys of `n` bytes each are the same, sixteen bytes a compare.
[[gnu::always_inline]] inline bool same_short(const char* a, const char* b, size_t n)
{
    if (n < 16)
        return string_equal{}(std::string_view(a, n), std::string_view(b, n));
    uint64_t diff = 0;
    const auto chunk = [&](size_t i) {
        uint64_t x0, x1, y0, y1;
        __builtin_memcpy(&x0, a + i, 8);
        __builtin_memcpy(&x1, a + i + 8, 8);
        __builtin_memcpy(&y0, b + i, 8);
        __builtin_memcpy(&y1, b + i + 8, 8);
        diff |= (x0 ^ y0) | (x1 ^ y1);
    };
    for (size_t i = 0; i + 16 < n; i += 16)
        chunk(i);
    chunk(n - 16);
    return diff == 0;
}

}   // namespace

statsd_agg::family* statsd_agg::find(const statsd_sample& s)
{
    // The key: the name, the kind, the tags and the container, each closed by a byte no field of a line holds here.
    char* const k = m_key.get();
    size_t n = s.name.size();
    copy_short(k, s.name.data(), n);
    k[n] = '|';
    k[n + 1] = static_cast<char>('0' + static_cast<int>(s.kind));
    n += 2;
    copy_short(k + n, s.tags.data(), s.tags.size());
    n += s.tags.size();
    k[n++] = '|';
    if (!s.container.empty())
    {
        copy_short(k + n, s.container.data(), s.container.size());
        n += s.container.size();
    }
    const uint64_t h = nh_hash_with(*m_hash_key, std::string_view(k, n));
    const size_t mask = m_slots.size() - 1;
    for (size_t i = h & mask;; i = (i + 1) & mask)
    {
        const slot& sl = m_slots[i];
        if (sl.family == 0)
            break;
        if (sl.hash == h && sl.len == n && same_short(m_keys.data() + sl.off, k, n))
            return &m_families[sl.family - 1];
    }
    return make(s, std::string_view(k, n), h);
}

void statsd_agg::index_put(uint64_t h, std::string_view key, uint32_t family)
{
    if ((m_used + 1) * 2 > m_slots.size())
    {
        std::vector<slot> grown(m_slots.size() * 2, slot{0, 0, 0, 0});
        const size_t mask = grown.size() - 1;
        for (const slot& sl : m_slots)
            if (sl.family)
            {
                size_t i = sl.hash & mask;
                while (grown[i].family)
                    i = (i + 1) & mask;
                grown[i] = sl;
            }
        m_slots.swap(grown);
    }
    const size_t mask = m_slots.size() - 1;
    size_t i = h & mask;
    while (m_slots[i].family)
        i = (i + 1) & mask;
    m_slots[i] = slot{h, family + 1, static_cast<uint32_t>(key.size()), m_keys.size()};
    m_keys.append(key);
    ++m_used;
}

bool statsd_agg::series(std::string_view suffix, std::string_view le, uint32_t& id)
{
    m_one = m_labels;
    std::string name = m_name;
    name += suffix;
    m_one.push_back({std::string(name_label), std::move(name)});
    if (!le.empty())
        m_one.push_back({"le", std::string(le)});
    std::sort(m_one.begin(), m_one.end(), [](const label& a, const label& b) { return a.name < b.name; });
    id = m_target.series(m_one);
    return id != no_series;
}

statsd_agg::family* statsd_agg::make(const statsd_sample& s, std::string_view key, uint64_t hash)
{
    const statsd_kind kind = family_kind(s.kind);
    if (!utf8::valid(s.name) || !utf8::valid(s.tags) || !utf8::valid(s.container))
        return m_last_refusal = statsd_refusal::malformed, nullptr;
    m_name.clear();
    statsd_escape(s.name, m_name);
    m_labels.clear();
    // Each tag `name:value`, a `#` before it taken off, as statsd_exporter reads DogStatsD's.
    std::string_view tags = s.tags;
    while (!tags.empty())
    {
        const size_t comma = tags.find(',');
        std::string_view t = tags.substr(0, comma);
        tags = comma == std::string_view::npos ? std::string_view{} : tags.substr(comma + 1);
        if (!t.empty() && t[0] == '#')
            t.remove_prefix(1);
        const size_t colon = t.find(':');
        if (colon == std::string_view::npos || colon == 0 || colon + 1 == t.size())
        {
            ++m_fig.tags_dropped;
            continue;
        }
        std::string ln;
        statsd_escape(t.substr(0, colon), ln);
        // Prometheus keeps `__` names to itself, and `le` is a histogram's own.
        if (ln.starts_with("__") || (kind == statsd_kind::histogram && ln == "le"))
        {
            ++m_fig.tags_dropped;
            continue;
        }
        m_labels.push_back({std::move(ln), std::string(t.substr(colon + 1))});
    }
    if (!s.container.empty())
        m_labels.push_back({"container_id", std::string(s.container)});
    // A name given twice keeps its last value, as statsd_exporter's map of them does.
    std::stable_sort(m_labels.begin(), m_labels.end(), [](const label& a, const label& b) { return a.name < b.name; });
    size_t w = 0;
    for (size_t i = 0; i < m_labels.size(); ++i)
    {
        if (i + 1 < m_labels.size() && m_labels[i + 1].name == m_labels[i].name)
            continue;
        if (w != i)
            m_labels[w] = std::move(m_labels[i]);
        ++w;
    }
    m_labels.resize(w);

    // The same series by another order of its tags is the family already made.
    m_canon_key = m_name;
    for (const label& l : m_labels)
    {
        m_canon_key += '\0';
        m_canon_key += l.name;
        m_canon_key += '\0';
        m_canon_key += std::to_string(l.value.size());
        m_canon_key += ':';
        m_canon_key += l.value;
    }
    // A metric name has one type in Prometheus, so a line of another type than the name's series have is refused.
    const auto named = m_names.find(m_name);
    if (named != m_names.end() && named->second.kind != kind)
        return m_last_refusal = statsd_refusal::conflict, nullptr;
    uint32_t idx = 0;
    if (const auto it = m_canon.find(m_canon_key); it != m_canon.end())
        idx = it->second;
    else
    {
        family f;
        f.kind = kind;
        f.canon = m_canon_key;
        bool made = true;
        if (kind == statsd_kind::histogram)
        {
            f.buckets = std::make_unique<double[]>(n_bounds + 1);
            f.ids.resize(n_bounds + 3, no_series);
            for (size_t i = 0; i <= n_bounds && made; ++i)
                made = series("_bucket", le_text[i], f.ids[i]);
            made = made && series("_sum", {}, f.ids[n_bounds + 1]) && series("_count", {}, f.ids[n_bounds + 2]);
        }
        else
        {
            f.ids.resize(1, no_series);
            made = series({}, {}, f.ids[0]);
        }
        // A family the store refused is not kept, so a sender of new names past --max-series holds no memory here.
        if (!made)
            return m_last_refusal = statsd_refusal::series, nullptr;
        static constexpr std::string_view help[] = {"A StatsD counter.", "A StatsD gauge.", "",
                                                    "A StatsD timer, histogram or distribution.",
                                                    "A StatsD set: its distinct values in the last interval."};
        const metric_type mt = kind == statsd_kind::counter     ? metric_type::counter
                               : kind == statsd_kind::histogram ? metric_type::histogram
                                                                : metric_type::gauge;
        m_target.meta(m_name, mt, help[static_cast<size_t>(kind)]);
        idx = static_cast<uint32_t>(m_families.size());
        m_families.push_back(std::move(f));
        m_canon.emplace(m_canon_key, idx);
        if (named != m_names.end())
            ++named->second.families;
        else
            m_names.emplace(m_name, name_use{kind, 1});
        m_fig.series = m_families.size();
    }
    // Other spellings of a family's key (its tags reordered) are kept up to a bound, past which they are looked up by
    // their labels each time, so a sender of endless spellings holds no memory here.
    if (m_used < m_families.size() * 4 + 1024)
        index_put(hash, key, idx);
    return &m_families[idx];
}

void statsd_agg::flush(int64_t stamp)
{
    for (family& f : m_families)
    {
        if (f.touched)
        {
            f.seen_ms = stamp;
            f.touched = false;
        }
        // A family about to end writes no value, since its staleness marker takes this stamp.
        else if (f.seen_ms != 0 && stamp - f.seen_ms > expire_ms)
            continue;
        switch (f.kind)
        {
            case statsd_kind::counter:
            case statsd_kind::gauge:
                m_target.append(f.ids[0], stamp, f.value);
                break;
            case statsd_kind::set:
                m_target.append(f.ids[0], stamp, static_cast<double>(f.n_members));
                if (f.n_members)
                {
                    std::fill(f.members.begin(), f.members.end(), 0);
                    f.n_members = 0;
                }
                break;
            default:
            {
                double c = 0;
                for (size_t i = 0; i <= n_bounds; ++i)
                {
                    c += f.buckets[i];
                    m_target.append(f.ids[i], stamp, c);
                }
                m_target.append(f.ids[n_bounds + 1], stamp, f.value);
                m_target.append(f.ids[n_bounds + 2], stamp, f.count);
                break;
            }
        }
    }
    forget_expired(stamp);
}

void statsd_agg::forget_expired(int64_t stamp)
{
    // A family is first seen at the flush after its first sample, so a new one is never taken for an old one.
    bool any = false;
    for (family& f : m_families)
        if (f.seen_ms == 0)
            f.seen_ms = stamp;
        else if (stamp - f.seen_ms > expire_ms)
            any = true;
    if (!any)
        return;
    std::vector<uint32_t> moved(m_families.size(), UINT32_MAX);
    size_t w = 0;
    for (size_t i = 0; i < m_families.size(); ++i)
    {
        family& f = m_families[i];
        if (stamp - f.seen_ms > expire_ms)
        {
            for (const uint32_t id : f.ids)
                m_target.stale(id, stamp);
            // The name's type is free again once none of its series is left.
            const auto named = m_names.find(std::string_view(f.canon).substr(0, f.canon.find('\0')));
            if (named != m_names.end() && --named->second.families == 0)
                m_names.erase(named);
            ++m_fig.expired;
            continue;
        }
        moved[i] = static_cast<uint32_t>(w);
        if (w != i)
            m_families[w] = std::move(f);
        ++w;
    }
    m_families.resize(w);
    m_fig.series = w;
    // The keys of the families kept, put again into a table and an arena of their own size.
    std::vector<slot> slots;
    slots.swap(m_slots);
    std::string keys;
    keys.swap(m_keys);
    size_t cap = 64;
    while (cap < m_families.size() * 4)
        cap *= 2;
    m_slots.assign(cap, slot{0, 0, 0, 0});
    m_used = 0;
    for (const slot& sl : slots)
        if (sl.family && moved[sl.family - 1] != UINT32_MAX)
            index_put(sl.hash, std::string_view(keys.data() + sl.off, sl.len), moved[sl.family - 1]);
    m_canon.clear();
    for (size_t i = 0; i < m_families.size(); ++i)
        m_canon.emplace(m_families[i].canon, static_cast<uint32_t>(i));
}

}   // namespace socketley::metrics
