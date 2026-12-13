#include "metrics_logs_index.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>

#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/segment.h"

namespace socketley::metrics
{

namespace
{

// At most this many days that are over are held in memory (their asked-for postings), the day being written beside them.
constexpr size_t days_held = 16;
constexpr std::string_view magic = "SKLGRAM2";
// Entries of the trigram table between two trigrams of its top index.
constexpr uint32_t table_block = 1024;
// A table entry: the trigram, where its postings start after the table, and their length.
constexpr size_t entry_bytes = 16;

bool pread_all(int fd, uint64_t at, size_t n, std::string& out)
{
    out.resize(n);
    for (size_t got = 0; got < n;)
    {
        const ssize_t r = ::pread(fd, out.data() + got, n - got, static_cast<off_t>(at + got));
        if (r <= 0)
        {
            if (r < 0 && errno == EINTR)
                continue;
            return false;
        }
        got += static_cast<size_t>(r);
    }
    return true;
}

struct fd_closer
{
    int fd;
    ~fd_closer()
    {
        if (fd >= 0)
            ::close(fd);
    }
};

}   // namespace

std::string_view log_record_text(const std::string& data, const std::pair<size_t, size_t>& rec)
{
    const char* p = data.data() + rec.first;
    // A stream's line after its id; a stream's labels are no line and hold no trigrams.
    if (const uint8_t k = static_cast<uint8_t>(p[8]); k & 0xc0) [[unlikely]]
        return (k & 0x80) && rec.second >= 13 ? std::string_view(p + 13, rec.second - 13) : std::string_view();
    uint16_t rl = 0;
    std::memcpy(&rl, p + 9, 2);
    if (11u + rl > rec.second)
        return {};
    return std::string_view(p + 11 + rl, rec.second - 11 - rl);
}

bool log_grams::load(const std::string& path, day& d, size_t records)
{
    // The header and the top index alone: the postings are read as a query asks for their trigrams.
    const fd_closer f{::open((path + ".grams").c_str(), O_RDONLY | O_CLOEXEC)};
    std::string head;
    if (f.fd < 0 || !pread_all(f.fd, 0, magic.size() + 16, head) || std::string_view(head).substr(0, magic.size()) != magic)
        return false;
    uint64_t n = 0;
    uint32_t count = 0, tops = 0;
    std::memcpy(&n, head.data() + magic.size(), 8);
    std::memcpy(&count, head.data() + magic.size() + 8, 4);
    std::memcpy(&tops, head.data() + magic.size() + 12, 4);
    // Postings of fewer records than the file holds were made before it was whole: made again.
    if (n != records || tops != (count + table_block - 1) / table_block)
        return false;
    std::string top;
    if (!pread_all(f.fd, magic.size() + 16, size_t{tops} * 4, top))
        return false;
    day fresh;
    fresh.top.resize(tops);
    std::memcpy(fresh.top.data(), top.data(), top.size());
    fresh.count = count;
    fresh.table_at = magic.size() + 16 + uint64_t{tops} * 4;
    fresh.postings_at = fresh.table_at + uint64_t{count} * entry_bytes;
    fresh.from_file = true;
    fresh.finished = true;
    fresh.indexed = records;
    d = std::move(fresh);
    ++m_fig.loaded;
    return true;
}

const search::bitmap* log_grams::posting(const std::string& path, day& d, uint32_t gram)
{
    if (const auto it = d.post.find(gram); it != d.post.end())
        return &it->second;
    if (!d.from_file || d.top.empty())
        return nullptr;
    // The block of the table the trigram falls in, then its entry, then its postings.
    const auto at = std::upper_bound(d.top.begin(), d.top.end(), gram);
    if (at == d.top.begin())
        return nullptr;
    const size_t block = static_cast<size_t>(at - d.top.begin()) - 1;
    const size_t first = block * table_block, n = std::min<size_t>(table_block, d.count - first);
    const fd_closer f{::open((path + ".grams").c_str(), O_RDONLY | O_CLOEXEC)};
    std::string table;
    if (f.fd < 0 || !pread_all(f.fd, d.table_at + first * entry_bytes, n * entry_bytes, table))
        return nullptr;
    size_t lo = 0, hi = n;
    while (lo < hi)
    {
        const size_t mid = (lo + hi) / 2;
        uint32_t g = 0;
        std::memcpy(&g, table.data() + mid * entry_bytes, 4);
        if (g < gram)
            lo = mid + 1;
        else
            hi = mid;
    }
    uint32_t g = 0;
    if (lo < n)
        std::memcpy(&g, table.data() + lo * entry_bytes, 4);
    if (lo == n || g != gram)
        return nullptr;
    uint64_t off = 0;
    uint32_t len = 0;
    std::memcpy(&off, table.data() + lo * entry_bytes + 4, 8);
    std::memcpy(&len, table.data() + lo * entry_bytes + 12, 4);
    std::string bytes;
    search::bitmap b;
    if (!pread_all(f.fd, d.postings_at + off, len, bytes) || !search::bitmap::read(bytes, b))
        return nullptr;
    return &d.post.emplace(gram, std::move(b)).first->second;
}

void log_grams::save(const std::string& path, const day& d)
{
    // The trigrams in order, each with its postings' place, a top index of every 1,024th, the postings after them.
    std::vector<uint32_t> grams;
    grams.reserve(d.post.size());
    for (const auto& [gram, b] : d.post)
        grams.push_back(gram);
    std::sort(grams.begin(), grams.end());
    const uint64_t n = d.indexed;
    const uint32_t count = static_cast<uint32_t>(grams.size());
    const uint32_t tops = (count + table_block - 1) / table_block;
    std::string out(magic), table, postings;
    out.append(reinterpret_cast<const char*>(&n), 8);
    out.append(reinterpret_cast<const char*>(&count), 4);
    out.append(reinterpret_cast<const char*>(&tops), 4);
    for (uint32_t i = 0; i < count; i += table_block)
        out.append(reinterpret_cast<const char*>(&grams[i]), 4);
    for (const uint32_t gram : grams)
    {
        const uint64_t off = postings.size();
        d.post.at(gram).write(postings);
        const uint32_t len = static_cast<uint32_t>(postings.size() - off);
        table.append(reinterpret_cast<const char*>(&gram), 4);
        table.append(reinterpret_cast<const char*>(&off), 8);
        table.append(reinterpret_cast<const char*>(&len), 4);
    }
    out += table;
    out += postings;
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
    // The least recently used day that is over goes; the day being written stays, as it is made from its lines.
    if (m_days.size() > days_held + 1)
        for (auto it = std::prev(m_days.end()); it != m_days.begin(); --it)
            if (it->second.finished)
            {
                m_days.erase(it);
                break;
            }
    day& d = m_days.front().second;
    d.finished = finished;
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
    d.finished = finished;
    const bool grew = d.indexed < recs.size();
    if (grew && d.from_file)
        d = day{};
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
        d.finished = finished;
        // A day that is over is saved and then read from its file like the others, its postings let go.
        if (finished)
        {
            save(path, d);
            if (day from_file; load(path, from_file, d.indexed))
                d = std::move(from_file);
        }
    }
    // The needles' postings, the smallest first, so the running intersection stays small.
    std::vector<const search::bitmap*> lists;
    for (const auto& n : needles)
        for (const uint32_t g : n)
        {
            const search::bitmap* b = posting(path, d, g);
            if (!b)
                return search::bitmap{};
            lists.push_back(b);
        }
    std::sort(lists.begin(), lists.end(), [](const auto* a, const auto* b) { return a->size() < b->size(); });
    std::optional<search::bitmap> out;
    for (const search::bitmap* b : lists)
        out = out ? *out & *b : *b;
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
