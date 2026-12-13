#pragma once
// One direction of a shard mesh link in shared memory: a single-producer single-consumer ring of whole frames in a
// memfd the consumer makes and hands its sibling over the link, so a crossing costs two copies and no syscall while
// the consumer is awake, and one eventfd write when it sleeps.
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <utility>

#include <sys/mman.h>
#include <unistd.h>

#include "memfd_region.h"

namespace shard_ring
{

inline constexpr const char* region_name   = "socketley-ring";
inline constexpr uint32_t    magic_value    = 0x524c4b53u;   // 'SKLR'
inline constexpr uint32_t    format_version = 1u;
inline constexpr size_t      line_size      = 64;
// A record's length word that says the rest of the ring's end is unused and the next record is at its start.
inline constexpr uint32_t    wrap_mark      = 0xffffffffu;

// Each word on a cache line of its own, written by one side only, so neither side's stores evict the other's.
struct alignas(line_size) header
{
    uint32_t magic;
    uint32_t version;
    uint64_t capacity;
    alignas(line_size) std::atomic<uint64_t> tail;        // producer: bytes published, ever
    alignas(line_size) std::atomic<uint64_t> head;        // consumer: bytes released, ever
    // consumer: set while its loop is about to sleep, and the socket bytes of this link it has handled, ever.
    alignas(line_size) std::atomic<uint32_t> sleeping;
    std::atomic<uint64_t> sock_done;
};
static_assert(sizeof(header) == 4 * line_size);
static_assert(std::atomic<uint64_t>::is_always_lock_free && std::atomic<uint32_t>::is_always_lock_free,
              "a ring between processes needs lock-free atomics");

// A record is its length, four bytes of padding and the frame, rounded up to eight bytes.
inline constexpr size_t record_header = 8;
inline constexpr size_t round8(size_t n) { return (n + 7) & ~size_t{7}; }

// What the producer writes into and the consumer reads from, mapped by both; the region is the header and then
// `capacity` bytes, a power of two.
class region
{
public:
    region() = default;
    ~region() { reset(); }
    region(const region&) = delete;
    region& operator=(const region&) = delete;

    // A new ring of `capacity` bytes, its descriptor kept to be handed to the producer.
    bool create(size_t capacity)
    {
        reset();
        if (capacity < 4096 || (capacity & (capacity - 1)) != 0)
            return false;
        int fd = -1;
        void* base = nullptr;
        if (!memfd_region::create(region_name, sizeof(header) + capacity, fd, base))
            return false;
        m_fd   = fd;
        m_len  = sizeof(header) + capacity;
        m_hdr  = static_cast<header*>(base);
        m_data = static_cast<char*>(base) + sizeof(header);
        m_cap  = capacity;
        m_hdr->magic    = magic_value;
        m_hdr->version  = format_version;
        m_hdr->capacity = capacity;
        return true;
    }

    // A ring a sibling made, taken over with its descriptor, which this closes once mapped; false leaves it closed.
    bool adopt(int fd)
    {
        reset();
        const size_t len = memfd_region::size_of(fd);
        if (len <= sizeof(header) || !memfd_region::is_named(fd, region_name, len))
        {
            if (fd >= 0) ::close(fd);
            return false;
        }
        void* base = memfd_region::map(fd, len);
        ::close(fd);
        if (!base)
            return false;
        auto* h = static_cast<header*>(base);
        const size_t cap = len - sizeof(header);
        if (h->magic != magic_value || h->version != format_version || h->capacity != cap || (cap & (cap - 1)) != 0)
        {
            ::munmap(base, len);
            return false;
        }
        m_len  = len;
        m_hdr  = h;
        m_data = static_cast<char*>(base) + sizeof(header);
        m_cap  = cap;
        return true;
    }

    void reset()
    {
        if (m_hdr)
            ::munmap(m_hdr, m_len);
        if (m_fd >= 0)
            ::close(m_fd);
        m_hdr  = nullptr;
        m_data = nullptr;
        m_cap  = 0;
        m_len  = 0;
        m_fd   = -1;
    }

    // The descriptor to hand over, given up by this side.
    int release_fd() { return std::exchange(m_fd, -1); }

    bool     mapped()   const { return m_hdr != nullptr; }
    header*  hdr()      const { return m_hdr; }
    char*    data()     const { return m_data; }
    uint64_t capacity() const { return m_cap; }

private:
    header* m_hdr{nullptr};
    char*   m_data{nullptr};
    size_t  m_cap{0};
    size_t  m_len{0};
    int     m_fd{-1};
};

// The producer's side: frames reserved and written, then published in one store at the end of the turn.
class producer
{
public:
    explicit producer(region& r) : m_r(r) {}

    // The longest frame the ring takes, so one large frame cannot hold it for everything behind it.
    size_t max_frame() const { return m_r.capacity() / 4 - record_header; }

    // Room for a frame of `len` bytes, null when the ring cannot take it now; commit() makes it count.
    char* reserve(size_t len)
    {
        if (len > max_frame())
            return nullptr;
        const uint64_t cap  = m_r.capacity();
        const size_t   need = record_header + round8(len);
        uint64_t       pos  = m_local & (cap - 1);
        uint64_t       skip = 0;
        // A record never wraps: the end's rest is marked and skipped when the record does not fit there.
        if (cap - pos < need)
            skip = cap - pos;
        if (m_local + skip + need - m_head_seen > cap)
        {
            m_head_seen = m_r.hdr()->head.load(std::memory_order_acquire);
            if (m_local + skip + need - m_head_seen > cap)
                return nullptr;
        }
        if (skip)
        {
            std::memcpy(m_r.data() + pos, &wrap_mark, 4);
            m_local += skip;
            pos = 0;
        }
        const uint32_t l = static_cast<uint32_t>(len);
        std::memcpy(m_r.data() + pos, &l, 4);
        m_pending = need;
        return m_r.data() + pos + record_header;
    }

    void commit() { m_local += std::exchange(m_pending, 0); }

    // True when anything was committed since the last publish.
    bool unpublished() const { return m_local != m_published; }

    // What was committed, made visible; true when the consumer had said it sleeps, so the caller wakes it.
    bool publish()
    {
        if (m_local == m_published)
            return false;
        m_published = m_local;
        m_r.hdr()->tail.store(m_local, std::memory_order_release);
        // Against the consumer's store of `sleeping` and its load of `tail`: one of the two sides sees the other.
        std::atomic_thread_fence(std::memory_order_seq_cst);
        return m_r.hdr()->sleeping.load(std::memory_order_relaxed) != 0
            && m_r.hdr()->sleeping.exchange(0, std::memory_order_relaxed) != 0;
    }

    // The consumer said it sleeps, and nothing of this turn waits in the ring to be published before it.
    bool peer_sleeps() const
    {
        return m_local == m_published && m_r.hdr()->sleeping.load(std::memory_order_relaxed) != 0;
    }

    // The socket bytes of this link the consumer has handled, which the ring may follow only once they are all of
    // those sent, or a ring frame would overtake a socket frame still on its way.
    uint64_t sock_done() const { return m_r.hdr()->sock_done.load(std::memory_order_acquire); }

private:
    region&  m_r;
    uint64_t m_local{0};
    uint64_t m_published{0};
    uint64_t m_head_seen{0};
    size_t   m_pending{0};
};

// The consumer's side: every frame published so far walked in place, and the space released after the walk.
class consumer
{
public:
    explicit consumer(region& r) : m_r(r) {}

    bool ready() const { return m_r.hdr()->tail.load(std::memory_order_acquire) != m_local; }

    // Each frame published by now to `f(std::string_view)`, in order; false from f stops the walk there, with the
    // frames after it left for the next drain.  The bytes stay the consumer's until the walk ends.
    template <class F>
    size_t drain(F&& f)
    {
        const uint64_t tail = m_r.hdr()->tail.load(std::memory_order_acquire);
        const uint64_t cap  = m_r.capacity();
        size_t n = 0;
        while (m_local != tail)
        {
            const uint64_t pos = m_local & (cap - 1);
            uint32_t len = 0;
            std::memcpy(&len, m_r.data() + pos, 4);
            if (len == wrap_mark)
            {
                m_local += cap - pos;
                continue;
            }
            // A length past what the producer may write is a ring that cannot be read, which the owner ends.
            if (len > cap / 4 || pos + record_header + len > cap)
            {
                m_broken = true;
                break;
            }
            const std::string_view frame(m_r.data() + pos + record_header, len);
            m_local += record_header + round8(len);
            ++n;
            if (!f(frame))
                break;
        }
        m_r.hdr()->head.store(m_local, std::memory_order_release);
        return n;
    }

    bool broken() const { return m_broken; }

    // Said before the loop sleeps: false when a frame came in meanwhile, and then the loop does not sleep.
    bool sleep()
    {
        m_r.hdr()->sleeping.store(1, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (m_r.hdr()->tail.load(std::memory_order_relaxed) != m_local)
        {
            m_r.hdr()->sleeping.store(0, std::memory_order_relaxed);
            return false;
        }
        return true;
    }

    void woke()
    {
        if (m_r.hdr()->sleeping.load(std::memory_order_relaxed) != 0)
            m_r.hdr()->sleeping.store(0, std::memory_order_relaxed);
    }

    // The socket bytes handled, published so the producer knows the ring may follow them.
    void sock_done(uint64_t bytes) { m_r.hdr()->sock_done.store(bytes, std::memory_order_release); }

private:
    region&  m_r;
    uint64_t m_local{0};
    bool     m_broken{false};
};

} // namespace shard_ring
