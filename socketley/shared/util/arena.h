#pragma once
// A bump allocator for what one request needs and its answer frees: the Kafka, NATS and AMQP decoders' arrays and
// strings, an HTTP parser that wants one, the values of a sql batch. Blocks of 64 KiB (or one that size of a larger
// request), handed out in order and never freed one by one; reset() after the answer keeps one block for the next
// request, so a connection's steady state allocates nothing. Given a smaller first block, the blocks double up to
// the largest, so an arena that copies one string takes no 64 KiB. Under ASan what reset() let go is poisoned.
// As a std::pmr::memory_resource, a pmr container draws from it.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <new>
#include <span>
#include <string_view>
#include <cstring>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#define SOCKETLEY_ARENA_POISON(p, n) ASAN_POISON_MEMORY_REGION((p), (n))
#define SOCKETLEY_ARENA_UNPOISON(p, n) ASAN_UNPOISON_MEMORY_REGION((p), (n))
#else
#define SOCKETLEY_ARENA_POISON(p, n) ((void)(p), (void)(n))
#define SOCKETLEY_ARENA_UNPOISON(p, n) ((void)(p), (void)(n))
#endif

namespace socketley
{

class arena : public std::pmr::memory_resource
{
public:
    explicit arena(size_t block = 64u << 10) : m_block(block), m_max(block) {}
    // Blocks from `first` bytes, each twice the last, up to `largest`.
    arena(size_t first, size_t largest) : m_block(first), m_max(largest < first ? first : largest) {}
    arena(const arena&) = delete;
    arena& operator=(const arena&) = delete;
    // Moved, what it handed out stays where it is; a pmr container drawing from the old one must be gone by then.
    arena(arena&& o) noexcept
        : std::pmr::memory_resource(), m_block(o.m_block), m_max(o.m_max), m_blocks(std::move(o.m_blocks)),
          m_at(std::exchange(o.m_at, 0)), m_end(std::exchange(o.m_end, 0)), m_used(std::exchange(o.m_used, 0))
    {
    }
    arena& operator=(arena&& o) noexcept
    {
        if (this != &o)
        {
            m_block = o.m_block;
            m_max = o.m_max;
            m_blocks = std::move(o.m_blocks);
            m_at = std::exchange(o.m_at, 0);
            m_end = std::exchange(o.m_end, 0);
            m_used = std::exchange(o.m_used, 0);
        }
        return *this;
    }
    ~arena() override = default;

    // `n` bytes aligned to `align` (a power of two), valid until reset().
    void* alloc(size_t n, size_t align = alignof(std::max_align_t))
    {
        uintptr_t at = (m_at + align - 1) & ~(uintptr_t(align) - 1);
        if (at + n > m_end)
        {
            grow(n + align);
            at = (m_at + align - 1) & ~(uintptr_t(align) - 1);
        }
        m_at = at + n;
        m_used += n;
        SOCKETLEY_ARENA_UNPOISON(reinterpret_cast<void*>(at), n);
        return reinterpret_cast<void*>(at);
    }

    // `n` default-made Ts; their destructors are never run, so only trivially destructible ones.
    template <class T>
    std::span<T> array(size_t n)
    {
        static_assert(std::is_trivially_destructible_v<T>, "an arena does not run destructors");
        T* p = static_cast<T*>(alloc(n * sizeof(T), alignof(T)));
        for (size_t i = 0; i < n; ++i)
            new (p + i) T();
        return {p, n};
    }

    // A copy of `s` that lives as long as the arena's request.
    std::string_view copy(std::string_view s)
    {
        if (s.empty())
            return {};
        char* p = static_cast<char*>(alloc(s.size(), 1));
        std::memcpy(p, s.data(), s.size());
        return {p, s.size()};
    }

    // Everything handed out let go at once; the largest block of regular size is kept for the next request, larger
    // ones freed.
    void reset()
    {
        if (m_blocks.size() > 1)
        {
            size_t keep = m_blocks.size();
            for (size_t i = 0; i < m_blocks.size(); ++i)
                if (m_blocks[i].size <= m_max && (keep == m_blocks.size() || m_blocks[i].size > m_blocks[keep].size))
                    keep = i;
            if (keep == m_blocks.size())
                m_blocks.clear();
            else
            {
                if (keep != 0)
                    std::swap(m_blocks[0], m_blocks[keep]);
                m_blocks.erase(m_blocks.begin() + 1, m_blocks.end());
            }
        }
        if (m_blocks.empty())
        {
            m_at = m_end = 0;
        }
        else
        {
            m_at = reinterpret_cast<uintptr_t>(m_blocks.front().data.get());
            m_end = m_at + m_blocks.front().size;
            SOCKETLEY_ARENA_POISON(m_blocks.front().data.get(), m_blocks.front().size);
        }
        m_used = 0;
    }

    // Bytes handed out since the last reset, and held in blocks now.
    size_t used() const { return m_used; }
    size_t held() const
    {
        size_t n = 0;
        for (const auto& b : m_blocks)
            n += b.size;
        return n;
    }

private:
    void* do_allocate(size_t n, size_t align) override { return alloc(n, align); }
    void do_deallocate(void*, size_t, size_t) override {}
    bool do_is_equal(const std::pmr::memory_resource& o) const noexcept override { return this == &o; }

    void grow(size_t need)
    {
        size_t regular = m_block;
        if (!m_blocks.empty() && m_block < m_max)
        {
            for (const auto& b : m_blocks)
                if (b.size <= m_max && b.size * 2 > regular)
                    regular = b.size * 2 < m_max ? b.size * 2 : m_max;
        }
        const size_t size = need > regular ? need : regular;
        m_blocks.push_back({std::unique_ptr<unsigned char[]>(new unsigned char[size]), size});
        m_at = reinterpret_cast<uintptr_t>(m_blocks.back().data.get());
        m_end = m_at + size;
        SOCKETLEY_ARENA_POISON(m_blocks.back().data.get(), size);
    }

    struct block
    {
        std::unique_ptr<unsigned char[]> data;
        size_t size;
    };
    size_t m_block, m_max;
    std::vector<block> m_blocks;
    uintptr_t m_at{0}, m_end{0};
    size_t m_used{0};
};

}   // namespace socketley
