#include "block_cache.h"

#include <cerrno>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

#include "../util/lru_index.h"
#include "../util/settings.h"

namespace socketley::search
{

namespace
{

struct entry
{
    std::shared_ptr<const void> obj;
    size_t bytes{0};
};

struct the_cache
{
    std::mutex mu;
    util::lru_index<entry> entries;
    // Each file's keys, so a file closed lets its entries go; a key evicted meanwhile is simply not found.
    std::unordered_map<uint64_t, std::unordered_set<std::string>> by_file;
    size_t held{0};
    uint64_t hits{0}, misses{0}, read_bytes{0};
    size_t bound{static_cast<size_t>(settings::number<int64_t>("SOCKETLEY_SEARCH_DOC_CACHE").value_or(64) << 20)};
};

the_cache& cache()
{
    static the_cache c;
    return c;
}

uint64_t file_of(const std::string& key)
{
    uint64_t f = 0;
    for (int i = 0; i < 8 && static_cast<size_t>(i) < key.size(); ++i)
        f |= uint64_t{static_cast<uint8_t>(key[static_cast<size_t>(i)])} << (8 * i);
    return f;
}

}   // namespace

uint64_t cache_file_id()
{
    static std::atomic<uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}

std::string cache_key(uint64_t file, uint32_t kind, uint32_t n)
{
    std::string k(16, '\0');
    for (int i = 0; i < 8; ++i)
        k[static_cast<size_t>(i)] = static_cast<char>(file >> (8 * i));
    for (int i = 0; i < 4; ++i)
    {
        k[static_cast<size_t>(8 + i)] = static_cast<char>(kind >> (8 * i));
        k[static_cast<size_t>(12 + i)] = static_cast<char>(n >> (8 * i));
    }
    return k;
}

std::shared_ptr<const void> cache_get(const std::string& key)
{
    the_cache& c = cache();
    std::lock_guard lock(c.mu);
    if (auto* v = c.entries.touch(key))
    {
        ++c.hits;
        return v->obj;
    }
    ++c.misses;
    return nullptr;
}

std::shared_ptr<const void> cache_put(const std::string& key, std::shared_ptr<const void> obj, size_t bytes)
{
    the_cache& c = cache();
    std::lock_guard lock(c.mu);
    auto [v, made] = c.entries.use(std::string(key));
    if (!made)
        return v->obj;
    v->obj = std::move(obj);
    v->bytes = bytes;
    c.held += bytes;
    c.by_file[file_of(key)].insert(key);
    std::shared_ptr<const void> out = v->obj;
    // The coldest let go past the bound, the one just kept whatever it weighs.
    while (c.held > c.bound && c.entries.size() > 1)
    {
        const auto [k, cold] = c.entries.coldest();
        if (!k || *k == key)
            break;
        c.held -= cold->bytes;
        if (const auto f = c.by_file.find(file_of(*k)); f != c.by_file.end())
        {
            f->second.erase(*k);
            if (f->second.empty())
                c.by_file.erase(f);
        }
        c.entries.pop_coldest();
    }
    return out;
}

void cache_drop_file(uint64_t file)
{
    the_cache& c = cache();
    std::lock_guard lock(c.mu);
    const auto f = c.by_file.find(file);
    if (f == c.by_file.end())
        return;
    for (const std::string& k : f->second)
        if (const auto* v = c.entries.find(k))
        {
            c.held -= v->bytes;
            c.entries.erase(k);
        }
    c.by_file.erase(f);
}

void cache_count_read(size_t bytes)
{
    the_cache& c = cache();
    std::lock_guard lock(c.mu);
    c.read_bytes += bytes;
}

void set_doc_cache_bytes(size_t bytes)
{
    std::lock_guard lock(cache().mu);
    cache().bound = bytes;
}

size_t doc_cache_held()
{
    std::lock_guard lock(cache().mu);
    return cache().held;
}

doc_cache_figures doc_cache_counts()
{
    std::lock_guard lock(cache().mu);
    return {cache().hits, cache().misses, cache().read_bytes};
}

bool read_at(int fd, uint64_t at, size_t len, std::string& out)
{
    out.resize(len);
    size_t got = 0;
    while (got < len)
    {
        const ssize_t n = ::pread(fd, out.data() + got, len - got, static_cast<off_t>(at + got));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        got += static_cast<size_t>(n);
    }
    cache_count_read(len);
    return true;
}

}   // namespace socketley::search
