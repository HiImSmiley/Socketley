#include "doc_store.h"

#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

#include "../util/crc.h"
#include "block_cache.h"
#include "../util/lz4.h"
#include "../util/settings.h"

namespace socketley::search
{

namespace
{

constexpr size_t block_bytes = 16 * 1024;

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
    f->m_id = cache_file_id();
    f->m_table = std::move(table);
    return f;
}

doc_file::~doc_file()
{
    if (m_fd >= 0)
        ::close(m_fd);
    // Its blocks are let go too, so a file closed takes no room in the cache.
    cache_drop_file(m_id);
}

std::shared_ptr<const std::string> doc_file::block(uint32_t b) const
{
    const std::string key = cache_key(m_id, 0, b);
    if (auto held = cache_get(key))
        return std::static_pointer_cast<const std::string>(held);
    // A pass that only finds out what it needs: the read left to the pool.
    if (cache_defer(key, [self = shared_from_this(), b] { (void)self->block(b); }))
        return nullptr;
    const uint64_t at = m_table.block_at[b], len = m_table.block_at[b + 1] - at;
    std::string packed;
    if (!read_at(m_fd, at, len, packed) || crc::crc32c(packed) != m_table.block_crc[b])
        return nullptr;
    auto raw = std::make_shared<std::string>(m_table.block_raw[b], '\0');
    if (lz4::decompress(reinterpret_cast<const uint8_t*>(packed.data()), packed.size(),
                        reinterpret_cast<uint8_t*>(raw->data()), raw->size()) != static_cast<long>(raw->size()))
        return nullptr;
    const size_t weight = raw->size();
    return std::static_pointer_cast<const std::string>(cache_put(key, std::move(raw), weight));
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

}   // namespace socketley::search
