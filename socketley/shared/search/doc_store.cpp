#include "doc_store.h"

#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

#include "../util/crc.h"
#include "../util/lru_index.h"
#include "../util/lz4.h"
#include "../util/settings.h"

namespace socketley::search
{

namespace
{

constexpr size_t block_bytes = 16 * 1024;

// The cache of opened blocks, by file and block, the coldest let go past the bound.
struct block_cache
{
    std::mutex mu;
    util::lru_index<std::shared_ptr<const std::string>> blocks;
    size_t held{0};
    uint64_t hits{0}, misses{0}, read_bytes{0};
    size_t bound{static_cast<size_t>(settings::number<int64_t>("SOCKETLEY_SEARCH_DOC_CACHE").value_or(64) << 20)};
};

block_cache& cache()
{
    static block_cache c;
    return c;
}

std::string cache_key(uint64_t file, uint32_t block)
{
    std::string k(12, '\0');
    for (int i = 0; i < 8; ++i)
        k[static_cast<size_t>(i)] = static_cast<char>(file >> (8 * i));
    for (int i = 0; i < 4; ++i)
        k[static_cast<size_t>(8 + i)] = static_cast<char>(block >> (8 * i));
    return k;
}

}   // namespace

size_t doc_table::memory() const
{
    return 8 * block_at.capacity() + 4 * (block_raw.capacity() + block_crc.capacity() + doc_block.capacity() +
                                          doc_start.capacity() + doc_len.capacity());
}

bool doc_writer::add(std::string_view doc)
{
    // A document is never split: one past the block's size starts a block of its own.
    if (!m_raw.empty() && m_raw.size() + doc.size() > block_bytes && !flush())
        return false;
    m_table.doc_block.push_back(static_cast<uint32_t>(m_table.block_raw.size()));
    m_table.doc_start.push_back(static_cast<uint32_t>(m_raw.size()));
    m_table.doc_len.push_back(static_cast<uint32_t>(doc.size()));
    m_raw.append(doc);
    return m_ok;
}

bool doc_writer::flush()
{
    if (m_raw.empty())
        return m_ok;
    m_packed.resize(lz4::bound(m_raw.size()));
    const size_t n = lz4::compress(reinterpret_cast<const uint8_t*>(m_raw.data()), m_raw.size(),
                                   reinterpret_cast<uint8_t*>(m_packed.data()));
    m_packed.resize(n);
    m_table.block_at.push_back(m_at);
    m_table.block_raw.push_back(static_cast<uint32_t>(m_raw.size()));
    m_table.block_crc.push_back(crc::crc32c(m_packed));
    m_at += n;
    m_ok = m_ok && m_put(m_packed);
    m_raw.clear();
    return m_ok;
}

bool doc_writer::finish()
{
    if (!flush())
        return false;
    m_table.block_at.push_back(m_at);
    return m_ok;
}

std::shared_ptr<const doc_file> doc_file::open(const std::string& path, doc_table table, std::string& why)
{
    static std::atomic<uint64_t> next{1};
    std::shared_ptr<doc_file> f(new doc_file());
    f->m_fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    struct stat st{};
    if (f->m_fd < 0 || ::fstat(f->m_fd, &st) != 0)
    {
        why = "the documents of " + path + " cannot be opened";
        return nullptr;
    }
    if (table.block_at.empty() || static_cast<uint64_t>(st.st_size) != table.block_at.back())
    {
        why = "the documents of " + path + " are not as long as the segment says";
        return nullptr;
    }
    f->m_id = next.fetch_add(1, std::memory_order_relaxed);
    f->m_table = std::move(table);
    return f;
}

doc_file::~doc_file()
{
    if (m_fd >= 0)
        ::close(m_fd);
    // Its blocks are let go too, so a file closed takes no room in the cache.
    block_cache& c = cache();
    std::lock_guard lock(c.mu);
    for (uint32_t b = 0; b + 1 < m_table.block_at.size(); ++b)
        if (const auto* v = c.blocks.find(cache_key(m_id, b)))
        {
            c.held -= (*v)->size();
            c.blocks.erase(cache_key(m_id, b));
        }
}

std::shared_ptr<const std::string> doc_file::block(uint32_t b) const
{
    block_cache& c = cache();
    const std::string key = cache_key(m_id, b);
    {
        std::lock_guard lock(c.mu);
        if (auto* v = c.blocks.touch(key))
        {
            ++c.hits;
            return *v;
        }
        ++c.misses;
    }
    const uint64_t at = m_table.block_at[b], len = m_table.block_at[b + 1] - at;
    std::string packed(len, '\0');
    size_t got = 0;
    while (got < len)
    {
        const ssize_t n = ::pread(m_fd, packed.data() + got, len - got, static_cast<off_t>(at + got));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return nullptr;
        got += static_cast<size_t>(n);
    }
    if (crc::crc32c(packed) != m_table.block_crc[b])
        return nullptr;
    auto raw = std::make_shared<std::string>(m_table.block_raw[b], '\0');
    if (lz4::decompress(reinterpret_cast<const uint8_t*>(packed.data()), packed.size(),
                        reinterpret_cast<uint8_t*>(raw->data()), raw->size()) != static_cast<long>(raw->size()))
        return nullptr;
    std::shared_ptr<const std::string> out = std::move(raw);
    std::lock_guard lock(c.mu);
    c.read_bytes += len;
    auto [v, made] = c.blocks.use(key);
    if (!made)
        return *v;
    *v = out;
    c.held += out->size();
    // The coldest let go past the bound, the one just read kept whatever it weighs.
    while (c.held > c.bound && c.blocks.size() > 1)
    {
        const auto [k, cold] = c.blocks.coldest();
        if (!k || *k == key)
            break;
        c.held -= (*cold)->size();
        c.blocks.pop_coldest();
    }
    return out;
}

doc_text doc_file::get(uint32_t i) const
{
    if (i >= m_table.doc_block.size())
        return {};
    auto b = block(m_table.doc_block[i]);
    if (!b || static_cast<uint64_t>(m_table.doc_start[i]) + m_table.doc_len[i] > b->size())
        return {};
    const std::string_view text = std::string_view(*b).substr(m_table.doc_start[i], m_table.doc_len[i]);
    return {std::move(b), text};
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

}   // namespace socketley::search
