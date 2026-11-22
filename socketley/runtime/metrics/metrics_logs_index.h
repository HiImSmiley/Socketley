#pragma once
// The trigrams of each day file's lines (ASCII letters of either case alike, as search's segments fold them), so a
// LogQL line filter `|= "text"` or `|~ "re"` reads only the lines that may hold what it looks for and judges those as
// before.  A day's postings are made the first time a query reads it and grow with the file as it does; a day that is
// over keeps them beside its file (`<file>.grams`, the search library's roaring bitmaps) for the next query, and a few
// days stay in memory.
#include <cstdint>
#include <list>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "../../shared/search/bitmap.h"

namespace socketley::metrics
{

class log_grams
{
public:
    // The records of the file at `path` (its records `recs` in `data`, each record's text after `text_at` of it)
    // that may hold every needle (each a set of trigrams), as indexes into `recs`; none where nothing narrows.
    std::optional<search::bitmap> candidates(const std::string& path, bool finished, const std::string& data,
                                             const std::vector<std::pair<size_t, size_t>>& recs,
                                             const std::vector<std::vector<uint32_t>>& needles);
    void forget(const std::string& path);

    struct figures
    {
        uint64_t built{0}, loaded{0}, saved{0}, narrowed{0}, records_skipped{0};
    };
    const figures& fig() const { return m_fig; }

private:
    struct day
    {
        size_t indexed{0};
        std::unordered_map<uint32_t, search::bitmap> post;
    };
    day& of(const std::string& path, bool finished, size_t records);
    bool load(const std::string& path, day& d, size_t records);
    void save(const std::string& path, const day& d);

    std::list<std::pair<std::string, day>> m_days;   // most recently used first
    figures m_fig;
};

// A record's text in a day file: after its time (8), level (1), runtime's length (2) and runtime.
std::string_view log_record_text(const std::string& data, const std::pair<size_t, size_t>& rec);

}   // namespace socketley::metrics
