#include "segment_log_index.h"

#include <algorithm>
#include <atomic>

#include <fcntl.h>
#include <unistd.h>

#include "segment_log_batch.h"

namespace socketley::seglog
{

std::string encode_index(const std::vector<index_entry>& v)
{
    std::string out;
    out.reserve(v.size() * index_entry_bytes);
    char b[8];
    for (const auto& [rel, pos] : v)
    {
        store_be32(b, static_cast<int32_t>(rel));
        store_be32(b + 4, static_cast<int32_t>(pos));
        out.append(b, 8);
    }
    return out;
}

std::string encode_tindex(const std::vector<time_entry>& v)
{
    std::string out;
    out.reserve(v.size() * time_entry_bytes);
    char b[12];
    for (const auto& [ts, rel] : v)
    {
        store_be64(b, ts);
        store_be32(b + 8, static_cast<int32_t>(rel));
        out.append(b, 12);
    }
    return out;
}

uint64_t index_pages::next_key()
{
    static std::atomic<uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}

const std::string* index_pages::page(uint64_t key, bool time, const std::string& path, uint64_t n)
{
    // Key, file and page in one number: the key's low 40 bits, the file's bit, the page's 23 (a page of 4 KiB is
    // 32 GiB of index at 2^23, past any segment's).
    const uint64_t id = (key << 24) | (static_cast<uint64_t>(time) << 23) | (n & ((1u << 23) - 1));
    if (auto it = m_by_id.find(id); it != m_by_id.end())
    {
        ++m_hits;
        m_lru.splice(m_lru.begin(), m_lru, it->second);
        return &it->second->data;
    }
    ++m_misses;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return nullptr;
    const size_t entry = time ? time_entry_bytes : index_entry_bytes;
    const size_t per = time ? time_page_entries : index_page_entries;
    std::string data(per * entry, '\0');
    const ssize_t r = ::pread(fd, data.data(), data.size(), static_cast<off_t>(n * per * entry));
    ::close(fd);
    if (r < 0)
        return nullptr;
    data.resize(static_cast<size_t>(r) / entry * entry);
    m_lru.push_front({id, std::move(data)});
    m_by_id[id] = m_lru.begin();
    m_bytes += m_lru.front().data.size();
    while (m_bytes > m_budget && m_lru.size() > 1)
    {
        m_bytes -= m_lru.back().data.size();
        m_by_id.erase(m_lru.back().id);
        m_lru.pop_back();
    }
    return &m_lru.front().data;
}

void segment_index::to_file()
{
    on_file = true;
    key = index_pages::next_key();
    index_n = static_cast<uint32_t>(index.size());
    tindex_n = static_cast<uint32_t>(tindex.size());
    tindex_last = tindex.empty() ? time_entry{-1, 0} : tindex.back();
    index_firsts.clear();
    tindex_firsts.clear();
    for (size_t i = 0; i < index.size(); i += index_page_entries)
        index_firsts.push_back(index[i]);
    for (size_t i = 0; i < tindex.size(); i += time_page_entries)
        tindex_firsts.push_back(tindex[i]);
    std::vector<index_entry>().swap(index);
    std::vector<time_entry>().swap(tindex);
}

uint64_t segment_index::position_for(uint32_t rel, index_pages& pages, const std::string& index_path) const
{
    const auto after = [](uint32_t r, const index_entry& e) { return r < e.first; };
    if (!on_file)
    {
        auto it = std::upper_bound(index.begin(), index.end(), rel, after);
        return it == index.begin() ? 0 : std::prev(it)->second;
    }
    // The page whose first entry is the last at most `rel`, then the entry in it.
    auto pg = std::upper_bound(index_firsts.begin(), index_firsts.end(), rel, after);
    if (pg == index_firsts.begin())
        return 0;
    const auto n = static_cast<uint64_t>(std::prev(pg) - index_firsts.begin());
    const std::string* p = pages.page(key, false, index_path, n);
    if (!p || p->empty())
        return std::prev(pg)->second;   // the page's first entry, which the summary holds
    uint64_t best = std::prev(pg)->second;
    for (size_t i = 0; i < p->size(); i += index_entry_bytes)
    {
        const auto r = static_cast<uint32_t>(load_be32(p->data() + i));
        if (r > rel)
            break;
        best = static_cast<uint32_t>(load_be32(p->data() + i + 4));
    }
    return best;
}

bool segment_index::before_time(int64_t ts, index_pages& pages, const std::string& tindex_path, uint32_t& rel) const
{
    const auto lower = [](const time_entry& e, int64_t t) { return e.first < t; };
    if (!on_file)
    {
        auto it = std::lower_bound(tindex.begin(), tindex.end(), ts, lower);
        if (it == tindex.begin())
            return false;
        rel = std::prev(it)->second;
        return true;
    }
    auto pg = std::lower_bound(tindex_firsts.begin(), tindex_firsts.end(), ts, lower);
    if (pg == tindex_firsts.begin())
        return false;
    // The last entry before `ts` is in the page before the first whose first entry reaches `ts`.
    const auto n = static_cast<uint64_t>(std::prev(pg) - tindex_firsts.begin());
    rel = std::prev(pg)->second;
    const std::string* p = pages.page(key, true, tindex_path, n);
    if (!p)
        return true;
    for (size_t i = 0; i < p->size(); i += time_entry_bytes)
    {
        if (load_be64(p->data() + i) >= ts)
            break;
        rel = static_cast<uint32_t>(load_be32(p->data() + i + 8));
    }
    return true;
}

}   // namespace socketley::seglog
