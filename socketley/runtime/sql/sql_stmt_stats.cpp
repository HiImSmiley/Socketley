#include "sql_stmt_stats.h"

#include <algorithm>

namespace socketley::sql
{

uint64_t stmt_figures::p99_us() const
{
    const uint64_t n = hist.count();
    if (n == 0)
        return 0;
    const uint64_t want = n - n / 100;
    uint64_t seen = 0;
    for (int i = 0; i < fine_latency_histogram::buckets; ++i)
    {
        seen += hist.bucket(i);
        if (seen >= want)
            return i < fine_latency_histogram::finite ? fine_latency_histogram::bound_us(i) : max_us;
    }
    return max_us;
}

void stmt_stats::record(std::string_view normalized, uint64_t fingerprint, uint64_t took_us, uint64_t rows, bool error)
{
    stmt_figures* f;
    if (const auto it = m_by_text.find(normalized); it != m_by_text.end())
        f = &it->second;
    else if (m_by_text.size() < capacity)
    {
        f = &m_by_text.emplace(std::string(normalized), stmt_figures{}).first->second;
        f->fingerprint = fingerprint;
    }
    else
        f = &m_other;
    ++f->calls;
    f->total_us += took_us;
    f->min_us = std::min(f->min_us, took_us);
    f->max_us = std::max(f->max_us, took_us);
    f->rows += rows;
    f->errors += error;
    f->hist.observe_ns(took_us * 1000);
}

void stmt_stats::slow(slow_entry e)
{
    if (m_slow.size() == slow_kept)
        m_slow.pop_front();
    m_slow.push_back(std::move(e));
}

std::vector<std::pair<const std::string*, const stmt_figures*>> stmt_stats::top(order by, size_t n) const
{
    std::vector<std::pair<const std::string*, const stmt_figures*>> all;
    all.reserve(m_by_text.size());
    for (const auto& [text, f] : m_by_text)
        all.emplace_back(&text, &f);
    const auto key = [by](const stmt_figures& f) -> uint64_t {
        switch (by)
        {
            case order::time:   return f.total_us;
            case order::calls:  return f.calls;
            case order::p99:    return f.p99_us();
            case order::errors: return f.errors;
        }
        return f.total_us;
    };
    const size_t k = std::min(n, all.size());
    std::partial_sort(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(k), all.end(),
                      [&](const auto& a, const auto& b) { return key(*a.second) > key(*b.second); });
    all.resize(k);
    return all;
}

}   // namespace socketley::sql
