#pragma once
// The one cache every index file reads through (plan 8.3.4): documents' blocks, segments' pages and decoded parts,
// each kept by its file, its kind and its number, the coldest let go once they weigh more than the bound (--cache).
// What is in it is immutable, so a reader holds its shared_ptr without a lock while it reads.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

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

// The bound in bytes (documents and segment parts together), what is held now, and since the start: entries found,
// entries read, bytes read.
void set_doc_cache_bytes(size_t bytes);
size_t doc_cache_held();
struct doc_cache_figures
{
    uint64_t hits{0}, misses{0}, read_bytes{0};
};
doc_cache_figures doc_cache_counts();

// The bytes [at, at + len) of file `fd`; false where they cannot all be read.
bool read_at(int fd, uint64_t at, size_t len, std::string& out);

}   // namespace socketley::search
