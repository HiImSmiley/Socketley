#include "db_stats.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <utility>

#include "db_slice.h"
#include "db_txn.h"

namespace socketley::sql::db
{

namespace
{

// The hashes db_types gives are spread again, so each register's leading zeros count.
uint64_t mix(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

bool numeric_like(type_oid t)
{
    return t == types::int2 || t == types::int4 || t == types::int8 || t == types::oid || t == types::float4 ||
           t == types::float8 || t == types::numeric;
}

}   // namespace

void distinct_counter::add(uint64_t hash)
{
    const uint64_t h = mix(hash);
    const size_t idx = static_cast<size_t>(h >> 50);
    const uint64_t rest = (h << 14) | (uint64_t{1} << 13);
    const auto rank = static_cast<uint8_t>(__builtin_clzll(rest) + 1);
    m_reg[idx] = std::max(m_reg[idx], rank);
}

double distinct_counter::estimate() const
{
    constexpr double m = 1u << 14;
    double sum = 0;
    size_t zeros = 0;
    for (const uint8_t r : m_reg)
    {
        sum += std::ldexp(1.0, -static_cast<int>(r));
        zeros += r == 0;
    }
    const double e = 0.7213 / (1 + 1.079 / m) * m * m / sum;
    // Few values: linear counting over the empty registers is the closer one.
    if (e <= 2.5 * m && zeros)
        return m * std::log(m / static_cast<double>(zeros));
    return e;
}

analyzer::analyzer(std::shared_ptr<const relation_desc> r, uint64_t seed) : m_r(std::move(r)), m_rng(seed)
{
    for (size_t i = 0; i < m_r->columns.size(); ++i)
    {
        m_types.push_back(m_r->columns[i].type);
        m_all.push_back(static_cast<uint16_t>(i));
    }
    m_missing = missing_values_of(*m_r);
    m_nulls.assign(m_types.size(), 0);
    m_distinct.resize(m_types.size());
    m_values.resize(m_types.size());
    m_null_flags = std::make_unique<bool[]>(m_types.size());
    m_sample.reserve(stats_sample_rows);
}

bool analyzer::add(std::string_view stored_row)
{
    m_arena.clear();
    std::span<bool> flags(m_null_flags.get(), m_types.size());
    if (!decode_row(m_types, stored_row, m_all, m_arena, m_values, flags, m_missing.get()))
        return false;
    for (size_t i = 0; i < m_types.size(); ++i)
    {
        if (m_r->columns[i].dropped)
            continue;
        if (flags[i])
            ++m_nulls[i];
        else
            m_distinct[i].add(hash(m_types[i].oid, m_values[i]));
    }
    ++m_rows;
    // Every row has the same chance to be in the sample.
    if (m_sample.size() < stats_sample_rows)
        m_sample.emplace_back(stored_row);
    else if (const uint64_t at = m_rng() % m_rows; at < stats_sample_rows)
        m_sample[at].assign(stored_row);
    return true;
}

table_stats analyzer::finish(double pages) const
{
    table_stats out;
    out.rows = static_cast<double>(m_rows);
    out.pages = pages;
    out.columns.resize(m_types.size());
    if (!m_rows)
        return out;
    const double n = static_cast<double>(m_sample.size());
    arena a;
    std::vector<datum> vals(m_types.size());
    const auto nb = std::make_unique<bool[]>(m_types.size());
    std::span<bool> nulls(nb.get(), m_types.size());
    // The sample decoded once, column by column.
    std::vector<std::vector<datum>> cols(m_types.size());
    for (const std::string& row : m_sample)
    {
        if (!decode_row(m_types, row, m_all, a, vals, nulls, m_missing.get()))
            continue;
        for (size_t i = 0; i < m_types.size(); ++i)
            if (!nulls[i])
                cols[i].push_back(vals[i]);
    }
    for (size_t i = 0; i < m_types.size(); ++i)
    {
        table_stats::column& c = out.columns[i];
        if (m_r->columns[i].dropped)
            continue;
        const type_ref t = m_types[i];
        c.null_frac = static_cast<double>(m_nulls[i]) / static_cast<double>(m_rows);
        const double nonnull = static_cast<double>(m_rows - m_nulls[i]);
        double d = std::min(nonnull, std::max(1.0, std::round(m_distinct[i].estimate())));
        if (nonnull == 0)
            d = 0;
        // Postgres keeps a count that grows with the table as a share of its rows (over 10 % distinct).
        c.distinct = d > 0.1 * static_cast<double>(m_rows) ? -d / static_cast<double>(m_rows) : d;
        std::vector<datum>& v = cols[i];
        if (v.empty())
            continue;
        std::sort(v.begin(), v.end(), [&](const datum& x, const datum& y) { return compare(t, x, y) < 0; });
        // The runs of equal values and their counts.
        std::vector<std::pair<size_t, size_t>> runs;   // first index, count
        for (size_t k = 0; k < v.size();)
        {
            size_t e = k + 1;
            while (e < v.size() && compare(t, v[k], v[e]) == 0)
                ++e;
            runs.emplace_back(k, e - k);
            k = e;
        }
        // The common values: every one when the sample holds them all, else those well above the average count.
        const bool all_seen = runs.size() <= stats_target && d <= static_cast<double>(runs.size()) * 1.1;
        const double avg = static_cast<double>(v.size()) / static_cast<double>(runs.size());
        std::vector<std::pair<size_t, size_t>> common;
        for (const auto& r : runs)
            if (all_seen || (r.second >= 2 && static_cast<double>(r.second) > 1.25 * avg))
                common.push_back(r);
        std::stable_sort(common.begin(), common.end(), [](const auto& x, const auto& y) { return x.second > y.second; });
        if (common.size() > stats_target)
            common.resize(stats_target);
        std::vector<bool> is_common(v.size(), false);
        for (const auto& [first, count] : common)
        {
            std::string s;
            to_text(t, v[first], s);
            c.common.push_back(std::move(s));
            c.common_freq.push_back(static_cast<double>(count) / n);
            for (size_t k = first; k < first + count; ++k)
                is_common[k] = true;
        }
        // The histogram: equal-count buckets over the values that are not common.
        std::vector<const datum*> rest;
        for (size_t k = 0; k < v.size(); ++k)
            if (!is_common[k])
                rest.push_back(&v[k]);
        if (rest.size() >= 2 && runs.size() > common.size() + 1)
        {
            const size_t buckets = std::min(stats_target, rest.size() - 1);
            for (size_t b = 0; b <= buckets; ++b)
            {
                std::string s;
                to_text(t, *rest[b * (rest.size() - 1) / buckets], s);
                if (c.bounds.empty() || c.bounds.back() != s)
                    c.bounds.push_back(std::move(s));
            }
        }
    }
    return out;
}

analyze_run::analyze_run(store& st, std::shared_ptr<const relation_desc> r, std::shared_ptr<txn> own)
    : m_store(st), m_r(r), m_an(r), m_own(std::move(own))
{
}

analyze_run::~analyze_run() = default;

step analyze_run::run(std::function<void()> ready)
{
    turn_slice slice;
    // The transaction's own view is one scan under its snapshot: renewing it would lose the rows it wrote.
    while (m_own)
    {
        if (!m_own_cur)
            m_own_cur = m_own->scan(m_r->tree, {}, false);
        if (slice.spent())
        {
            ready();
            return step::wait;
        }
        std::string_view key, row;
        const step st = m_own_cur->next(key, row);
        if (st == step::wait)
        {
            m_own_cur->when_ready(std::move(ready));
            return step::wait;
        }
        if (st == step::error)
            return step::error;
        if (st == step::end)
        {
            m_own_cur.reset();
            m_result = m_an.finish(std::ceil(static_cast<double>(m_bytes) / 8192));
            return step::row;
        }
        m_bytes += key.size() + row.size() + 16;
        if (!m_an.add(row))
            return step::error;
    }
    for (;;)
    {
        if (!m_cur)
        {
            if (!m_snap.valid())
                m_snap = m_store.latest();
            // The table's last key first: rows inserted past it while the run goes on are not chased.
            m_cur = m_store.scan(m_snap, m_r->tree, m_end ? m_after : std::string(), !m_end);
        }
        if (slice.spent())
        {
            ready();
            return step::wait;
        }
        std::string_view key;
        row_view row;
        const step st = m_cur->next(key, row);
        if (st == step::wait)
        {
            m_cur->when_ready(std::move(ready));
            return step::wait;
        }
        if (st == step::error)
            return step::error;
        if (!m_end)
        {
            if (st == step::end)
                break;
            m_end = std::string(key);
            m_cur.reset();
            continue;
        }
        if (st == step::end || key > *m_end)
            break;
        if (std::exchange(m_skip, false) && key == m_after)
            continue;
        m_bytes += key.size() + row.bytes.size() + 16;
        if (!m_an.add(row.bytes))
            return step::error;
        if (++m_since == renew_rows)
        {
            m_after.assign(key);
            m_since = 0;
            m_skip = true;
            m_cur.reset();
            m_snap = snapshot();
        }
    }
    m_cur.reset();
    m_snap = snapshot();
    m_result = m_an.finish(std::ceil(static_cast<double>(m_bytes) / 8192));
    return step::row;
}

double distinct_values(const table_stats& s, uint16_t column)
{
    if (column >= s.columns.size())
        return 200;
    const double d = s.columns[column].distinct;
    // Postgres' default of 200 for a column ANALYZE could not judge.
    if (d == 0)
        return 200;
    return std::max(1.0, d > 0 ? d : -d * std::max(1.0, s.rows));
}

double eq_share(const table_stats& s, uint16_t column, type_ref t, const std::optional<std::string>& value,
                const zone* tz)
{
    if (column >= s.columns.size())
        return 0.005;
    const table_stats::column& c = s.columns[column];
    double common_sum = 0;
    for (const double f : c.common_freq)
        common_sum += f;
    const double distinct = distinct_values(s, column);
    if (value)
    {
        // The value in its canonical text form, as the common values are kept.
        arena a;
        datum d{};
        db_error err;
        std::string canon = *value;
        if (from_text(t, *value, a, d, err, tz))
        {
            canon.clear();
            to_text(t, d, canon, tz);
        }
        for (size_t i = 0; i < c.common.size(); ++i)
            if (c.common[i] == canon)
                return c.common_freq[i];
        const double others = std::max(1.0, distinct - static_cast<double>(c.common.size()));
        return std::clamp((1 - c.null_frac - common_sum) / others, 0.0, 1.0);
    }
    return std::clamp((1 - c.null_frac) / distinct, 0.0, 1.0);
}

double range_share(const table_stats& s, uint16_t column, type_ref t, const std::optional<std::string>& lo,
                   bool lo_inclusive, const std::optional<std::string>& hi, bool hi_inclusive, const zone* tz)
{
    constexpr double fallback = 1.0 / 3;
    if (column >= s.columns.size())
        return fallback;
    const table_stats::column& c = s.columns[column];
    arena a;
    db_error err;
    datum dlo{}, dhi{};
    if ((lo && !from_text(t, *lo, a, dlo, err, tz)) || (hi && !from_text(t, *hi, a, dhi, err, tz)))
        return fallback;
    const auto inside = [&](const datum& v) {
        if (lo)
        {
            const int x = compare(t, v, dlo);
            if (x < 0 || (x == 0 && !lo_inclusive))
                return false;
        }
        if (hi)
        {
            const int x = compare(t, v, dhi);
            if (x > 0 || (x == 0 && !hi_inclusive))
                return false;
        }
        return true;
    };
    double common_sum = 0, common_in = 0;
    for (size_t i = 0; i < c.common.size(); ++i)
    {
        common_sum += c.common_freq[i];
        datum v{};
        if (from_text(t, c.common[i], a, v, err, tz) && inside(v))
            common_in += c.common_freq[i];
    }
    if (c.bounds.size() < 2)
        return c.common.empty() ? fallback * (1 - c.null_frac) : common_in;
    std::vector<datum> b(c.bounds.size());
    for (size_t i = 0; i < b.size(); ++i)
        if (!from_text(t, c.bounds[i], a, b[i], err, tz))
            return fallback;
    // The share of the histogram's values below `v`, interpolated inside its bucket for numbers.
    const auto below = [&](const datum& v, const std::string& text) {
        if (compare(t, v, b.front()) <= 0)
            return 0.0;
        if (compare(t, v, b.back()) >= 0)
            return 1.0;
        const size_t i = static_cast<size_t>(
            std::upper_bound(b.begin(), b.end(), v, [&](const datum& x, const datum& y) { return compare(t, x, y) < 0; }) -
            b.begin() - 1);
        double within = 0.5;
        if (numeric_like(t.oid))
        {
            const double x = std::strtod(text.c_str(), nullptr), l = std::strtod(c.bounds[i].c_str(), nullptr),
                         h = std::strtod(c.bounds[i + 1].c_str(), nullptr);
            if (h > l)
                within = std::clamp((x - l) / (h - l), 0.0, 1.0);
        }
        return (static_cast<double>(i) + within) / static_cast<double>(b.size() - 1);
    };
    // A bound stands in the middle of its own value's share: an inclusive one takes that half in, as Postgres'
    // scalarineqsel with iseq does, an exclusive one leaves it out.
    const double half = 0.5 / std::max(1.0, distinct_values(s, column) - static_cast<double>(c.common.size()));
    const double from = lo ? std::clamp(below(dlo, *lo) + (lo_inclusive ? -half : half), 0.0, 1.0) : 0.0;
    const double to = hi ? std::clamp(below(dhi, *hi) + (hi_inclusive ? half : -half), 0.0, 1.0) : 1.0;
    const double hist = std::max(0.0, to - from) * std::max(0.0, 1 - c.null_frac - common_sum);
    return std::clamp(hist + common_in, 0.0, 1.0);
}

}   // namespace socketley::sql::db
