#pragma once
// The fingerprint (xxh64 under a fixed, public seed) only groups statements -- statistics, series, the slow log, what
// is shown -- and no decision ever rests on the hash alone: a prepared statement's mapping, a rule, the firewall, a
// Lua or query cache all key on the full text, in buckets of util/nh_hash.h, compared exactly.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "../util/lru_index.h"
#include "sql_lex.h"

namespace socketley::sql
{

// What analyze said of one text, kept under the text itself, so a statement sent again is not lexed again.
struct analysis
{
    statement_info info;      // its views point into the cache's own copy of the text
    std::string normalized;
};

class analysis_cache
{
public:
    explicit analysis_cache(dialect d, size_t max_entries = 5000, size_t max_bytes = 8u << 20)
        : m_d(d), m_max_entries(max_entries), m_max_bytes(max_bytes)
    {
    }

    // The analysis of `text`, valid until the next call; a text longer than 16 KiB is analysed into `scratch` and
    // never kept, so a few long statements do not push out every short one.
    const analysis& of(std::string_view text)
    {
        if (text.size() > max_text)
        {
            m_scratch_text.assign(text);
            analyze(m_scratch_text, m_d, m_scratch.info);
            m_scratch.normalized = normalize(m_scratch_text, m_d);
            return m_scratch;
        }
        if (auto h = m_map.locate(text))
        {
            m_map.touch(h);
            ++m_hits;
            return util::lru_index<analysis>::value(h);
        }
        while (!m_map.empty() && (m_map.size() >= m_max_entries || m_bytes + text.size() > m_max_bytes))
        {
            const auto [key, value] = m_map.coldest();
            if (!key)
                break;
            m_bytes -= key->size();
            m_map.pop_coldest();
        }
        m_map.use(std::string(text));
        auto h = m_map.locate(text);
        const std::string& key = util::lru_index<analysis>::key(h);
        analysis& a = util::lru_index<analysis>::value(h);
        analyze(key, m_d, a.info);
        a.normalized = normalize(key, m_d);
        m_bytes += key.size();
        return a;
    }

    size_t size() const { return m_map.size(); }
    uint64_t hits() const { return m_hits; }

    static constexpr size_t max_text = 16u << 10;

private:
    dialect m_d;
    size_t m_max_entries, m_max_bytes;
    size_t m_bytes{0};
    uint64_t m_hits{0};
    util::lru_index<analysis> m_map;
    std::string m_scratch_text;
    analysis m_scratch;
};

}   // namespace socketley::sql
