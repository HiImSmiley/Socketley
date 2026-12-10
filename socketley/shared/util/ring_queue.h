#pragma once

// A first-in first-out queue in one ring of slots that keeps its room: std::deque frees a block as its front passes
// and allocates one as its back grows, an allocation every few pushes of a queue that never holds more than a handful.

#include <compare>
#include <cstddef>
#include <iterator>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace socketley
{

template <class T>
class ring_queue
{
public:
    template <bool Const>
    class iter
    {
        using queue_t = std::conditional_t<Const, const ring_queue, ring_queue>;

    public:
        using iterator_category = std::random_access_iterator_tag;
        using value_type        = T;
        using difference_type   = std::ptrdiff_t;
        using pointer           = std::conditional_t<Const, const T*, T*>;
        using reference         = std::conditional_t<Const, const T&, T&>;

        iter() = default;
        iter(queue_t* q, size_t i) : m_q(q), m_i(i) {}
        // A template, so it is never iter<false>'s copy constructor.
        template <bool C = Const>
            requires C
        iter(const iter<false>& o) : m_q(o.m_q), m_i(o.m_i) {}

        reference operator*() const { return (*m_q)[m_i]; }
        pointer operator->() const { return &(*m_q)[m_i]; }
        reference operator[](difference_type n) const { return (*m_q)[m_i + static_cast<size_t>(n)]; }

        iter& operator++() { ++m_i; return *this; }
        iter operator++(int) { iter t = *this; ++m_i; return t; }
        iter& operator--() { --m_i; return *this; }
        iter operator--(int) { iter t = *this; --m_i; return t; }
        iter& operator+=(difference_type n) { m_i += static_cast<size_t>(n); return *this; }
        iter& operator-=(difference_type n) { m_i -= static_cast<size_t>(n); return *this; }
        friend iter operator+(iter a, difference_type n) { return a += n; }
        friend iter operator+(difference_type n, iter a) { return a += n; }
        friend iter operator-(iter a, difference_type n) { return a -= n; }
        friend difference_type operator-(const iter& a, const iter& b)
        {
            return static_cast<difference_type>(a.m_i) - static_cast<difference_type>(b.m_i);
        }
        friend bool operator==(const iter& a, const iter& b) { return a.m_i == b.m_i; }
        friend auto operator<=>(const iter& a, const iter& b) { return a.m_i <=> b.m_i; }

    private:
        friend class iter<!Const>;
        queue_t* m_q{nullptr};
        size_t   m_i{0};
    };
    using iterator       = iter<false>;
    using const_iterator = iter<true>;
    using value_type     = T;

    ring_queue() = default;
    ring_queue(const ring_queue&) = delete;
    ring_queue& operator=(const ring_queue&) = delete;
    ring_queue(ring_queue&& o) noexcept
        : m_slots(std::exchange(o.m_slots, nullptr)), m_cap(std::exchange(o.m_cap, 0)),
          m_head(std::exchange(o.m_head, 0)), m_size(std::exchange(o.m_size, 0))
    {
    }
    ring_queue& operator=(ring_queue&& o) noexcept
    {
        if (this != &o)
        {
            release();
            m_slots = std::exchange(o.m_slots, nullptr);
            m_cap   = std::exchange(o.m_cap, 0);
            m_head  = std::exchange(o.m_head, 0);
            m_size  = std::exchange(o.m_size, 0);
        }
        return *this;
    }
    ~ring_queue() { release(); }

    bool empty() const { return m_size == 0; }
    size_t size() const { return m_size; }
    size_t capacity() const { return m_cap; }

    T& operator[](size_t i) { return m_slots[(m_head + i) & (m_cap - 1)]; }
    const T& operator[](size_t i) const { return m_slots[(m_head + i) & (m_cap - 1)]; }
    T& front() { return (*this)[0]; }
    const T& front() const { return (*this)[0]; }
    T& back() { return (*this)[m_size - 1]; }
    const T& back() const { return (*this)[m_size - 1]; }

    iterator begin() { return {this, 0}; }
    iterator end() { return {this, m_size}; }
    const_iterator begin() const { return {this, 0}; }
    const_iterator end() const { return {this, m_size}; }

    template <class... A>
    T& emplace_back(A&&... a)
    {
        if (m_size == m_cap)
            grow();
        T* p = &m_slots[(m_head + m_size) & (m_cap - 1)];
        std::construct_at(p, std::forward<A>(a)...);
        ++m_size;
        return *p;
    }
    void push_back(T&& v) { emplace_back(std::move(v)); }
    void push_back(const T& v) { emplace_back(v); }

    void pop_front()
    {
        std::destroy_at(&m_slots[m_head]);
        m_head = (m_head + 1) & (m_cap - 1);
        --m_size;
    }
    void pop_back()
    {
        std::destroy_at(&back());
        --m_size;
    }

    // Every element destroyed, the room kept.
    void clear()
    {
        while (m_size)
            pop_front();
        m_head = 0;
    }

    // The elements `pred` names taken out, the rest kept in their order; how many went.
    template <class P>
    size_t erase_if(P pred)
    {
        size_t kept = 0;
        for (size_t i = 0; i < m_size; ++i)
        {
            T& v = (*this)[i];
            if (pred(v))
                continue;
            if (kept != i)
                (*this)[kept] = std::move(v);
            ++kept;
        }
        const size_t gone = m_size - kept;
        while (m_size > kept)
            pop_back();
        return gone;
    }

private:
    // Twice the room, the elements moved to its start in their order; power-of-two sizes make the wrap a mask.
    void grow()
    {
        const size_t cap = m_cap ? m_cap * 2 : 8;
        T* next = std::allocator<T>{}.allocate(cap);
        for (size_t i = 0; i < m_size; ++i)
        {
            T& v = (*this)[i];
            std::construct_at(&next[i], std::move(v));
            std::destroy_at(&v);
        }
        if (m_slots)
            std::allocator<T>{}.deallocate(m_slots, m_cap);
        m_slots = next;
        m_cap   = cap;
        m_head  = 0;
    }
    void release()
    {
        clear();
        if (m_slots)
            std::allocator<T>{}.deallocate(m_slots, m_cap);
        m_slots = nullptr;
        m_cap   = 0;
    }

    T*     m_slots{nullptr};
    size_t m_cap{0};
    size_t m_head{0};
    size_t m_size{0};
};

}   // namespace socketley
