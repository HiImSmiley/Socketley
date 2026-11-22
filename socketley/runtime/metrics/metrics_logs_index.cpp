#include "metrics_logs_index.h"

#include <cstring>

#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/segment.h"

namespace socketley::metrics
{

namespace
{

// At most this many days' postings are held in memory.
constexpr size_t days_held = 4;
constexpr std::string_view magic = "SKLGRAM1";

}   // namespace

std::string_view log_record_text(const std::string& data, const std::pair<size_t, size_t>& rec)
{
    const char* p = data.data() + rec.first;
    uint16_t rl = 0;
    std::memcpy(&rl, p + 9, 2);
    if (11u + rl > rec.second)
        return {};
    return std::string_view(p + 11 + rl, rec.second - 11 - rl);
}

bool log_grams::load(const std::string& path, day& d, size_t records)
{
    std::string bytes;
    if (!socketley::read_file(path + ".grams", bytes) || bytes.size() < magic.size() + 12 ||
        std::string_view(bytes).substr(0, magic.size()) != magic)
        return false;
    size_t at = magic.size();
    uint64_t n = 0;
    uint32_t count = 0;
    std::memcpy(&n, bytes.data() + at, 8);
    std::memcpy(&count, bytes.data() + at + 8, 4);
    at += 12;
    // Postings of fewer records than the file holds were made before it was whole: made again.
    if (n != records)
        return false;
    day fresh;
    for (uint32_t i = 0; i < count; ++i)
    {
        if (at + 4 > bytes.size())
            return false;
        uint32_t gram = 0;
        std::memcpy(&gram, bytes.data() + at, 4);
        at += 4;
        size_t used = 0;
        search::bitmap b;
        if (!search::bitmap::read(std::string_view(bytes).substr(at), b, &used))
            return false;
        at += used;
        fresh.post.emplace(gram, std::move(b));
    }
    fresh.indexed = records;
    d = std::move(fresh);
    ++m_fig.loaded;
    return true;
}

void log_grams::save(const std::string& path, const day& d)
{
    std::string out(magic);
    const uint64_t n = d.indexed;
    const uint32_t count = static_cast<uint32_t>(d.post.size());
    out.append(reinterpret_cast<const char*>(&n), 8);
    out.append(reinterpret_cast<const char*>(&count), 4);
    for (const auto& [gram, b] : d.post)
    {
        out.append(reinterpret_cast<const char*>(&gram), 4);
        b.write(out);
    }
    if (replace_file(path + ".grams", out, durability::none))
        ++m_fig.saved;
}

log_grams::day& log_grams::of(const std::string& path, bool finished, size_t records)
{
    for (auto it = m_days.begin(); it != m_days.end(); ++it)
        if (it->first == path)
        {
            m_days.splice(m_days.begin(), m_days, it);
            return m_days.front().second;
        }
    m_days.emplace_front(path, day{});
    if (m_days.size() > days_held)
        m_days.pop_back();
    day& d = m_days.front().second;
    if (finished)
        load(path, d, records);
    return d;
}

std::optional<search::bitmap> log_grams::candidates(const std::string& path, bool finished, const std::string& data,
                                                    const std::vector<std::pair<size_t, size_t>>& recs,
                                                    const std::vector<std::vector<uint32_t>>& needles)
{
    bool narrows = false;
    for (const auto& n : needles)
        narrows = narrows || !n.empty();
    if (!narrows)
        return std::nullopt;
    day& d = of(path, finished, recs.size());
    // A file cut shorter than what was indexed (a torn tail cut off) is indexed again.
    if (d.indexed > recs.size())
        d = day{};
    const bool grew = d.indexed < recs.size();
    std::vector<uint32_t> grams;
    for (size_t i = d.indexed; i < recs.size(); ++i)
    {
        grams.clear();
        search::grams_of(log_record_text(data, recs[i]), grams);
        for (const uint32_t g : grams)
            d.post[g].add(static_cast<uint32_t>(i));
    }
    if (grew)
    {
        ++m_fig.built;
        d.indexed = recs.size();
        if (finished)
            save(path, d);
    }
    std::optional<search::bitmap> out;
    for (const auto& n : needles)
        for (const uint32_t g : n)
        {
            const auto it = d.post.find(g);
            if (it == d.post.end())
                return search::bitmap{};
            out = out ? *out & it->second : it->second;
        }
    if (out)
    {
        ++m_fig.narrowed;
        m_fig.records_skipped += recs.size() - out->size();
    }
    return out;
}

void log_grams::forget(const std::string& path)
{
    m_days.remove_if([&](const auto& kv) { return kv.first == path; });
}

}   // namespace socketley::metrics
