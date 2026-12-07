#include "db_shared.h"

#include "../../shared/runtime/process_identity.h"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <utility>

namespace socketley::sql::db
{

shared_pages::~shared_pages()
{
    if (m_base)
        ::munmap(m_base, m_len);
    if (m_fd >= 0)
        ::close(m_fd);
}

bool shared_pages::create(uint32_t frames, std::string& why)
{
    static_assert(sizeof(header) <= head_bytes);
    int fd = -1;
    void* base = nullptr;
    const size_t len = bytes_for(frames);
    if (!memfd_region::create("skl-sql-pages", len, fd, base))
    {
        why = "the shared pages could not be made";
        return false;
    }
    m_fd = fd;
    m_base = static_cast<char*>(base);
    m_len = len;
    m_frames = frames;
    m_head = new (m_base) header{};
    m_head->magic = magic_v1;
    m_head->frames = frames;
    m_head->owner_pid = static_cast<int32_t>(::getpid());
    const std::string me = process_identity(::getpid());
    std::memcpy(m_head->owner_identity, me.data(), std::min(me.size(), sizeof m_head->owner_identity - 1));
    // Epoch 0 is a slot's "reads nothing".
    m_head->epoch.store(1, std::memory_order_relaxed);
    return true;
}

int shared_pages::open_owner() const
{
    if (!m_head)
        return -1;
    const std::string_view id(m_head->owner_identity, ::strnlen(m_head->owner_identity, sizeof m_head->owner_identity));
    // With no identity read at create(), a pid alone could name a later process: such a region is taken as ended.
    return id.empty() ? -1 : open_process(m_head->owner_pid, id);
}

bool shared_pages::attach(int fd, std::string& why)
{
    const size_t len = memfd_region::size_of(fd);
    void* base = len > head_bytes ? memfd_region::map(fd, len) : nullptr;
    const auto* h = static_cast<const header*>(base);
    if (!base || h->magic != magic_v1 || bytes_for(h->frames) != len)
    {
        if (base)
            ::munmap(base, len);
        ::close(fd);
        why = "the owner's shared pages could not be mapped";
        return false;
    }
    m_fd = fd;
    m_base = static_cast<char*>(base);
    m_len = len;
    m_head = static_cast<header*>(base);
    m_frames = h->frames;
    return true;
}

bool shared_pages::quiet_since(uint64_t tag) const
{
    for (const auto& s : m_head->slots)
    {
        const uint64_t a = s.active.load(std::memory_order_seq_cst);
        if (a != 0 && a < tag)
            return false;
    }
    return true;
}

void shared_pages::publish(const root& r, uint64_t version, uint64_t catalog_gen, uint64_t schema_gen)
{
    const uint64_t v = memfd_region::begin_write(m_head->seq);
    m_head->catalog_page.store(r.catalog_page, std::memory_order_relaxed);
    m_head->commit_ts.store(r.commit_ts, std::memory_order_relaxed);
    m_head->lsn.store(r.lsn, std::memory_order_relaxed);
    m_head->version.store(version, std::memory_order_relaxed);
    m_head->catalog_gen.store(catalog_gen, std::memory_order_relaxed);
    m_head->schema_gen.store(schema_gen, std::memory_order_relaxed);
    memfd_region::end_write(m_head->seq, v);
    // Ordered before the pins the owner reads next, against a shard pinning the root it read before this one.
    std::atomic_thread_fence(std::memory_order_seq_cst);
}

uint64_t shared_pages::oldest_pin() const
{
    uint64_t oldest = 0;
    for (const auto& s : m_head->slots)
    {
        const uint64_t v = s.pinned.load(std::memory_order_seq_cst);
        if (v != 0 && (oldest == 0 || v < oldest))
            oldest = v;
    }
    return oldest;
}

shared_pages::published shared_pages::read_root() const
{
    published out;
    // An owner that died inside a write leaves it torn for good: version 0 then, which no reader takes.
    for (int attempt = 0; attempt < 100000; ++attempt)
    {
        const uint64_t v = m_head->seq.load(std::memory_order_acquire);
        if (v & 1u)
            continue;
        out.r.catalog_page = static_cast<uint32_t>(m_head->catalog_page.load(std::memory_order_relaxed));
        out.r.commit_ts = m_head->commit_ts.load(std::memory_order_relaxed);
        out.r.lsn = m_head->lsn.load(std::memory_order_relaxed);
        out.version = m_head->version.load(std::memory_order_relaxed);
        out.catalog_gen = m_head->catalog_gen.load(std::memory_order_relaxed);
        out.schema_gen = m_head->schema_gen.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        if (m_head->seq.load(std::memory_order_relaxed) == v)
            return out;
    }
    return {};
}

// ── another shard's reading ─────────────────────────────────────────────────

shared_reader::~shared_reader()
{
    if (!m_pins.empty())
    {
        m_sh.set_pin(m_shard, 0);
        m_sh.set_active(m_shard, 0);
    }
    if (m_fd >= 0)
        ::close(m_fd);
}

bool shared_reader::take(shared_pages::published& out)
{
    for (int attempt = 0; attempt < 1000; ++attempt)
    {
        out = m_sh.read_root();
        if (out.version == 0)
            return false;
        // A pinned version at or below this one already keeps every page it reaches.
        if (!m_pins.empty())
        {
            pin& p = m_pins[out.version];
            if (p.count++ == 0)
                p.epoch = m_sh.epoch_now();
            return true;
        }
        // The first: pinned and its epoch shown, then the root read again, so the owner either saw the pin before it
        // freed what this version reaches or published a newer one, which is taken instead.
        m_sh.set_pin(m_shard, out.version);
        const uint64_t e = m_sh.epoch_now();
        m_sh.set_active(m_shard, e);
        if (m_sh.read_root().version == out.version)
        {
            m_pins[out.version] = pin{1, e};
            return true;
        }
    }
    m_sh.set_pin(m_shard, 0);
    m_sh.set_active(m_shard, 0);
    return false;
}

bool shared_reader::take_at(const shared_pages::published& v)
{
    if (v.version == 0)
        return false;
    pin& p = m_pins[v.version];
    if (p.count++ == 0)
    {
        p.epoch = m_sh.epoch_now();
        // The other shard's pin keeps its pages until this floor is shown.
        if (m_pins.begin()->first == v.version)
            floor_moved();
    }
    return true;
}

void shared_reader::give_back(uint64_t version)
{
    const auto it = m_pins.find(version);
    if (it == m_pins.end())
        return;
    const bool oldest = it == m_pins.begin();
    if (--it->second.count != 0)
        return;
    m_pins.erase(it);
    if (oldest)
        floor_moved();
}

void shared_reader::floor_moved()
{
    if (m_pins.empty())
    {
        m_sh.set_active(m_shard, 0);
        m_sh.set_pin(m_shard, 0);
        m_copies.clear();
        return;
    }
    // A version taken at another shard's word can be older than one taken before it: the oldest epoch of any pin counts.
    const uint64_t floor = m_pins.begin()->first;
    uint64_t epoch = UINT64_MAX;
    for (const auto& [v, p] : m_pins)
        epoch = std::min(epoch, p.epoch);
    m_sh.set_active(m_shard, epoch);
    m_sh.set_pin(m_shard, floor);
    // A copy no pinned version read may be a page number the owner has freed and used again.
    std::erase_if(m_copies, [floor](const auto& c) { return c.second.tag < floor; });
}

const char* shared_reader::page(page_no p)
{
    bool held = false;
    if (const char* f = m_sh.lookup(p, held))
        return f;
    if (held)
    {
        m_owner_held = true;
        return nullptr;
    }
    if (const auto it = m_copies.find(p); it != m_copies.end())
    {
        it->second.tag = std::max(it->second.tag, m_version);
        return it->second.bytes.get();
    }
    // Not in the owner's memory: on the disk, where a page a pinned version reaches is never written again.
    auto bytes = std::make_unique<char[]>(page_size);
    size_t got = 0;
    while (got < page_size)
    {
        const ssize_t n = ::pread(m_fd, bytes.get() + got, page_size - got, static_cast<off_t>(uint64_t(p) * page_size + got));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            m_error = "page " + std::to_string(p) + " could not be read: " + (n < 0 ? std::strerror(errno) : "short file");
            return nullptr;
        }
        got += static_cast<size_t>(n);
    }
    std::string bad;
    if (!page_view(bytes.get()).check(bad))
    {
        m_error = "page " + std::to_string(p) + " is damaged: " + bad;
        return nullptr;
    }
    ++m_file_reads;
    m_warm.push_back(p);
    const char* out = bytes.get();
    m_copies[p] = copy{std::move(bytes), m_version};
    return out;
}

}   // namespace socketley::sql::db
