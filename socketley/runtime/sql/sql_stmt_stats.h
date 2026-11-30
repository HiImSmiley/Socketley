#pragma once
// Statistics by statement (plan 6.11): calls, time, rows, errors and a histogram from 1 microsecond, keyed by the
// normalized text whole, never by its fingerprint alone; the slow log's last entries beside them.
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/runtime/latency_histogram.h"
#include "../../shared/util/transparent_string.h"

namespace socketley::sql
{

struct stmt_figures
{
    uint64_t fingerprint{0};
    uint64_t calls{0}, total_us{0}, min_us{UINT64_MAX}, max_us{0}, rows{0}, errors{0};
    fine_latency_histogram hist;
    // The 99th percentile's bucket bound, in microseconds.
    uint64_t p99_us() const;
};

struct slow_entry
{
    int64_t at_ms{0};
    uint64_t took_us{0}, rows{0}, fingerprint{0};
    std::string text, user, database, application, client;
};

class stmt_stats
{
public:
    // At most this many texts are kept; a statement past them is counted under "other", so a stream of unique texts
    // costs one lookup each and the ones kept keep their figures.
    static constexpr size_t capacity = 5000;
    static constexpr size_t slow_kept = 100;

    void record(std::string_view normalized, uint64_t fingerprint, uint64_t took_us, uint64_t rows, bool error);
    void slow(slow_entry e);

    enum class order : uint8_t { time, calls, p99, errors };
    // The `n` first by `by`, as (text, figures) pairs.
    std::vector<std::pair<const std::string*, const stmt_figures*>> top(order by, size_t n) const;
    const std::deque<slow_entry>& slow_log() const { return m_slow; }
    const stmt_figures& other() const { return m_other; }
    size_t size() const { return m_by_text.size(); }

private:
    std::unordered_map<std::string, stmt_figures, string_hash, string_equal> m_by_text;
    stmt_figures m_other;
    std::deque<slow_entry> m_slow;
};

}   // namespace socketley::sql
