#pragma once
// A bump allocator for what one request needs and its answer frees: the Kafka, NATS and AMQP decoders' arrays and
// strings, an HTTP parser that wants one. Blocks of 64 KiB (or one that size of a larger request), handed out in
// order and never freed one by one; reset() after the answer keeps the first block for the next request, so a
// connection's steady state allocates nothing. As a std::pmr::memory_resource, a pmr container draws from it.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <memory_resource>
#include <new>
#include <span>
#include <string_view>
#include <cstring>
#include <type_traits>
#include <vector>

namespace socketley
{

class arena : public std::pmr::memory_resource
{
public:
    explicit arena(size_t block = 64u << 10) : m_block(block) {}
    arena(const arena&) = delete;
    arena& operator=(const arena&) = delete;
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

    // Everything handed out let go at once; the first block is kept for the next request, larger ones freed.
    void reset()
    {
        if (m_blocks.size() > 1)
            m_blocks.erase(m_blocks.begin() + 1, m_blocks.end());
        if (m_blocks.empty())
        {
            m_at = m_end = 0;
        }
        else
        {
            m_at = reinterpret_cast<uintptr_t>(m_blocks.front().data.get());
            m_end = m_at + m_blocks.front().size;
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
        const size_t size = need > m_block ? need : m_block;
        m_blocks.push_back({std::unique_ptr<unsigned char[]>(new unsigned char[size]), size});
        m_at = reinterpret_cast<uintptr_t>(m_blocks.back().data.get());
        m_end = m_at + size;
    }

    struct block
    {
        std::unique_ptr<unsigned char[]> data;
        size_t size;
    };
    size_t m_block;
    std::vector<block> m_blocks;
    uintptr_t m_at{0}, m_end{0};
    size_t m_used{0};
};

}   // namespace socketley
