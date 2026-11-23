#include "block_cache.h"

#include <cerrno>
#include <unistd.h>

#include <algorithm>
#include <array>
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

// At namespace scope: clang 18 does not run a consteval constructor inside a default member initializer.
constexpr settings::key doc_cache_mib{"SOCKETLEY_SEARCH_DOC_CACHE"};

struct the_cache
{
    std::mutex mu;
    util::lru_index<entry> entries;
    // Each file's keys, so a file closed lets its entries go; a key evicted meanwhile is simply not found.
    std::unordered_map<uint64_t, std::unordered_set<std::string>> by_file;
    size_t held{0};
    uint64_t hits{0}, misses{0}, read_bytes{0}, passed{0};
    size_t bound{static_cast<size_t>(settings::number<int64_t>(doc_cache_mib).value_or(64) << 20)};
};

the_cache& cache()
{
    static the_cache c;
    return c;
}

// The budget of the scope a thread is in, if any.
thread_local bool t_budget_on = false;
thread_local size_t t_budget_left = 0;
// The last entries a scope read and did not keep, so a reader going through a file in order (a merge, a document a
// time from its block) does not read the same block again; let go with the outermost scope.
thread_local std::array<std::pair<std::string, std::shared_ptr<const void>>, 4> t_recent;
thread_local size_t t_recent_next = 0;

// The reads a deferring scope put off, and their keys.
thread_local bool t_deferring = false;
thread_local std::vector<std::function<void()>>* t_deferred = nullptr;
thread_local std::unordered_set<std::string>* t_deferred_keys = nullptr;

std::shared_ptr<const void> recent(const std::string& key)
{
    for (const auto& [k, v] : t_recent)
        if (v && k == key)
            return v;
    return nullptr;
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
    if (t_budget_on)
        if (auto v = recent(key))
            return v;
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

cache_budget::cache_budget(size_t bytes)
    : m_start(t_budget_on ? std::min(bytes, t_budget_left) : bytes), m_prev_left(t_budget_left), m_prev_on(t_budget_on)
{
    t_budget_on = true;
    t_budget_left = m_start;
}

cache_budget::~cache_budget()
{
    const size_t used = m_start - t_budget_left;
    t_budget_on = m_prev_on;
    t_budget_left = m_prev_on ? m_prev_left - std::min(used, m_prev_left) : m_prev_left;
    if (!m_prev_on)
        t_recent = {};
}

bool cache_deferring_now()
{
    return t_deferring;
}

cache_deferring::cache_deferring() : m_outer(!t_deferring)
{
    if (!m_outer)
        return;
    t_deferring = true;
    t_deferred = new std::vector<std::function<void()>>();
    t_deferred_keys = new std::unordered_set<std::string>();
}

cache_deferring::~cache_deferring()
{
    if (!m_outer)
        return;
    t_deferring = false;
    delete t_deferred;
    delete t_deferred_keys;
    t_deferred = nullptr;
    t_deferred_keys = nullptr;
}

std::vector<std::function<void()>> cache_deferring::take() const
{
    std::vector<std::function<void()>> out;
    if (t_deferred)
    {
        out.swap(*t_deferred);
        t_deferred_keys->clear();
    }
    return out;
}

bool cache_defer(const std::string& key, std::function<void()> read)
{
    if (!t_deferring)
        return false;
    if (t_deferred_keys->insert(key).second)
        t_deferred->push_back(std::move(read));
    return true;
}

size_t cache_budget::query()
{
    static const size_t mib = static_cast<size_t>(settings::number<int64_t>("SOCKETLEY_SEARCH_QUERY_CACHE").value_or(64));
    return mib << 20;
}

std::shared_ptr<const void> cache_put(const std::string& key, std::shared_ptr<const void> obj, size_t bytes)
{
    the_cache& c = cache();
    if (t_budget_on && bytes > t_budget_left)
    {
        // Past the scope's budget: used by the reader, not kept, unless another reader kept it meanwhile.
        {
            std::lock_guard lock(c.mu);
            ++c.passed;
            if (auto* v = c.entries.find(key))
                return v->obj;
        }
        t_recent[t_recent_next++ % t_recent.size()] = {key, obj};
        return obj;
    }
    if (t_budget_on)
        t_budget_left -= bytes;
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
    return {cache().hits, cache().misses, cache().read_bytes, cache().passed};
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
