#include "block_cache.h"

#include <cerrno>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <mutex>
#include <shared_mutex>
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
    // Found since eviction last passed it: a hit sets it under the stripe's shared lock instead of moving the entry
    // to the front, and eviction moves an entry so marked to the front once instead of letting it go (second chance).
    mutable std::atomic<bool> used{false};
    entry() = default;
    entry(const entry& o) : obj(o.obj), bytes(o.bytes), used(o.used.load(std::memory_order_relaxed)) {}
    entry& operator=(const entry& o)
    {
        obj = o.obj;
        bytes = o.bytes;
        used.store(o.used.load(std::memory_order_relaxed), std::memory_order_relaxed);
        return *this;
    }
};

// At namespace scope: clang 18 does not run a consteval constructor inside a default member initializer.
constexpr settings::key doc_cache_mib{"SOCKETLEY_SEARCH_DOC_CACHE"};

// The cache in stripes by key, each with its own lock and order of use: the query pool's threads looking pages up at
// once (some 80,000 a search at 1 M documents) share a stripe's lock for a hit, which changes nothing but the entry's
// mark, and hold it alone only to add or let go.  (With a hit moving its entry to the front, every lookup held the
// lock alone, and at 16 clients the pool's threads slept on it: 88 % of their switches.)  The bound is of all stripes
// together; a stripe let go of its own coldest first, then of the others'.
struct stripe
{
    std::shared_mutex mu;
    util::lru_index<entry> entries;
    // Each file's keys, so a file closed lets its entries go; a key evicted meanwhile is simply not found.
    std::unordered_map<uint64_t, std::unordered_set<std::string>> by_file;
    size_t held{0};
    std::atomic<uint64_t> misses{0}, passed{0};
};

constexpr size_t stripe_count = 64;

// Hits counted by each thread and added to the whole 256 at a time, so a hit writes no line another core reads.
std::atomic<uint64_t> g_hits{0};
thread_local uint64_t t_hits = 0;
thread_local bool t_loop = false;
std::atomic<uint64_t> g_loop_reads{0};

struct the_cache
{
    std::array<stripe, stripe_count> stripes;
    std::atomic<size_t> held{0};
    std::atomic<uint64_t> read_bytes{0};
    std::atomic<size_t> bound{static_cast<size_t>(settings::number<int64_t>(doc_cache_mib).value_or(64) << 20)};
};

the_cache& cache()
{
    static the_cache c;
    return c;
}

uint64_t file_of(const std::string& key);

// A key's stripe: its file, part and page mixed, so one file's pages spread over every stripe.
stripe& stripe_of(const std::string& key)
{
    uint64_t a = 0, b = 0;
    for (size_t i = 0; i < key.size(); ++i)
        (i < 8 ? a : b) |= uint64_t{static_cast<uint8_t>(key[i])} << (8 * (i % 8));
    const uint64_t h = (a * 0x9E3779B97F4A7C15ull) ^ (b * 0xC2B2AE3D27D4EB4Full);
    return cache().stripes[(h >> 32) % stripe_count];
}

// The coldest of `st` let go, under its lock; false when it holds nothing but `keep`.
bool evict_one(stripe& st, const std::string* keep)
{
    // The coldest marked found since last passed goes to the front once more, its mark cleared, until one unmarked
    // is coldest; every entry passed at most once, so it ends.  No hit runs meanwhile: this holds the lock alone.
    for (size_t passed = 0, n = st.entries.size(); passed < n; ++passed)
    {
        const auto [k, cold] = st.entries.coldest();
        if (!k || (keep && *k == *keep) || !cold->used.load(std::memory_order_relaxed))
            break;
        cold->used.store(false, std::memory_order_relaxed);
        st.entries.touch(*k);
    }
    if (st.entries.empty())
        return false;
    const auto [k, cold] = st.entries.coldest();
    if (!k || (keep && *k == *keep))
        return false;
    st.held -= cold->bytes;
    cache().held.fetch_sub(cold->bytes, std::memory_order_relaxed);
    if (const auto f = st.by_file.find(file_of(*k)); f != st.by_file.end())
    {
        f->second.erase(*k);
        if (f->second.empty())
            st.by_file.erase(f);
    }
    st.entries.pop_coldest();
    return true;
}

// Past the bound: the coldest of the other stripes let go, one lock at a time, none held beside another.
void evict_others(const stripe& mine)
{
    the_cache& c = cache();
    for (size_t round = 0; round < 4 && c.held.load(std::memory_order_relaxed) > c.bound.load(std::memory_order_relaxed);
         ++round)
    {
        bool any = false;
        for (stripe& st : c.stripes)
        {
            if (&st == &mine)
                continue;
            if (c.held.load(std::memory_order_relaxed) <= c.bound.load(std::memory_order_relaxed))
                return;
            std::lock_guard lock(st.mu);
            any = evict_one(st, nullptr) || any;
        }
        if (!any)
            return;
    }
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
    stripe& st = stripe_of(key);
    std::shared_lock lock(st.mu);
    if (const entry* v = st.entries.find(key))
    {
        if (!v->used.load(std::memory_order_relaxed))
            v->used.store(true, std::memory_order_relaxed);
        if (++t_hits == 256)
        {
            g_hits.fetch_add(t_hits, std::memory_order_relaxed);
            t_hits = 0;
        }
        return v->obj;
    }
    st.misses.fetch_add(1, std::memory_order_relaxed);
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
    stripe& st = stripe_of(key);
    if (t_budget_on && bytes > t_budget_left)
    {
        // Past the scope's budget: used by the reader, not kept, unless another reader kept it meanwhile.
        {
            std::lock_guard lock(st.mu);
            ++st.passed;
            if (auto* v = st.entries.find(key))
                return v->obj;
        }
        t_recent[t_recent_next++ % t_recent.size()] = {key, obj};
        return obj;
    }
    if (t_budget_on)
        t_budget_left -= bytes;
    std::shared_ptr<const void> out;
    {
        std::lock_guard lock(st.mu);
        auto [v, made] = st.entries.use(std::string(key));
        if (!made)
            return v->obj;
        v->obj = std::move(obj);
        v->bytes = bytes;
        st.held += bytes;
        c.held.fetch_add(bytes, std::memory_order_relaxed);
        st.by_file[file_of(key)].insert(key);
        out = v->obj;
        // The coldest let go past the bound, the one just kept whatever it weighs.
        while (c.held.load(std::memory_order_relaxed) > c.bound.load(std::memory_order_relaxed) && evict_one(st, &key))
        {
        }
    }
    if (c.held.load(std::memory_order_relaxed) > c.bound.load(std::memory_order_relaxed))
        evict_others(st);
    return out;
}

void cache_drop_file(uint64_t file)
{
    the_cache& c = cache();
    for (stripe& st : c.stripes)
    {
        std::lock_guard lock(st.mu);
        const auto f = st.by_file.find(file);
        if (f == st.by_file.end())
            continue;
        for (const std::string& k : f->second)
            if (const auto* v = st.entries.find(k))
            {
                st.held -= v->bytes;
                c.held.fetch_sub(v->bytes, std::memory_order_relaxed);
                st.entries.erase(k);
            }
        st.by_file.erase(f);
    }
}

void cache_count_read(size_t bytes)
{
    cache().read_bytes.fetch_add(bytes, std::memory_order_relaxed);
    if (t_loop)
        g_loop_reads.fetch_add(1, std::memory_order_relaxed);
}

void cache_mark_loop()
{
    t_loop = true;
}

void set_doc_cache_bytes(size_t bytes)
{
    cache().bound.store(bytes, std::memory_order_relaxed);
}

size_t doc_cache_held()
{
    return cache().held.load(std::memory_order_relaxed);
}

doc_cache_figures doc_cache_counts()
{
    doc_cache_figures out;
    out.hits = g_hits.load(std::memory_order_relaxed) + t_hits;
    out.read_bytes = cache().read_bytes.load(std::memory_order_relaxed);
    out.loop_reads = g_loop_reads.load(std::memory_order_relaxed);
    for (stripe& st : cache().stripes)
    {
        std::lock_guard lock(st.mu);
        out.misses += st.misses.load(std::memory_order_relaxed);
        out.passed += st.passed.load(std::memory_order_relaxed);
    }
    return out;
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
