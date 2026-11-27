#pragma once
// The one cache every index file reads through (plan 8.3.4): documents' blocks, segments' pages and decoded parts,
// each kept by its file, its kind and its number, the coldest let go once they weigh more than the bound (--cache).
// What is in it is immutable, so a reader holds its shared_ptr without a lock while it reads.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace socketley::search
{

// A file's number in the cache, never reused while the process runs.
uint64_t cache_file_id();

// The key of entry `n` of kind `kind` of file `file`.
std::string cache_key(uint64_t file, uint32_t kind, uint32_t n);

// What the cache holds under `key`, made the warmest; null where it holds nothing.
std::shared_ptr<const void> cache_get(const std::string& key);
// `obj` kept under `key`, weighing `bytes`; what is there already wins and is returned, so two readers of a cold
// entry end up with one.
std::shared_ptr<const void> cache_put(const std::string& key, std::shared_ptr<const void> obj, size_t bytes);
// Every entry of `file` let go, as a file closes.
void cache_drop_file(uint64_t file);
// Bytes read from files into the cache, counted by the readers.
void cache_count_read(size_t bytes);

// While one lives on a thread, what that thread adds to the cache is held to `bytes` (plan 8.3.6: a query's budget):
// past it, what it reads is handed to it and not kept, so one search over much of an index, or a merge reading whole
// segments (a budget of 0), does not push every other search's pages out.  A scope inside another takes no more than
// the outer one has left, and what it adds counts against the outer one too.
class cache_budget
{
public:
    explicit cache_budget(size_t bytes);
    ~cache_budget();
    cache_budget(const cache_budget&) = delete;
    cache_budget& operator=(const cache_budget&) = delete;
    // SOCKETLEY_SEARCH_QUERY_CACHE, in bytes.
    static size_t query();

private:
    size_t m_start, m_prev_left;
    bool m_prev_on;
};

// While one lives on a thread -- the loop's first pass of a request that only reads -- a reader that misses the
// cache does not read: it hands how to read to cache_defer and gives back nothing, as for a damaged page.  The
// request is then answered again once the pool has done those reads (plan 8.3.6: plan, fetch, then evaluate on bytes
// in memory).  Scopes do not nest: an inner one defers into the outer one's list.
class cache_deferring
{
public:
    cache_deferring();
    ~cache_deferring();
    cache_deferring(const cache_deferring&) = delete;
    cache_deferring& operator=(const cache_deferring&) = delete;
    // The reads put off so far, taken.
    std::vector<std::function<void()>> take() const;

private:
    bool m_outer;
};
// True where the thread defers reads: `read` (which reads what `key` names into the cache) is kept for the pool, once
// a key, and the caller gives back nothing.
bool cache_defer(const std::string& key, std::function<void()> read);
// Whether this thread is in a pass that defers its reads (what it makes from parts may be missing some).
bool cache_deferring_now();

// The bound in bytes (documents and segment parts together), what is held now, and since the start: entries found,
// entries read, bytes read.
void set_doc_cache_bytes(size_t bytes);
size_t doc_cache_held();
struct doc_cache_figures
{
    uint64_t hits{0}, misses{0}, read_bytes{0};
    uint64_t passed{0};   // entries read and not kept, past a budget
    uint64_t loop_reads{0};   // reads of a file made on the thread cache_mark_loop() named
};
// Names the calling thread the one that serves requests, whose reads of a file are counted apart: each held every
// request for as long as the disk took.
void cache_mark_loop();
doc_cache_figures doc_cache_counts();

// The bytes [at, at + len) of file `fd`; false where they cannot all be read.
bool read_at(int fd, uint64_t at, size_t len, std::string& out);

}   // namespace socketley::search
