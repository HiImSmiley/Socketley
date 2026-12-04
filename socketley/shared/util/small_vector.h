#pragma once
// A vector of trivially copyable values that keeps its first N in itself and goes to the heap past them, so the usual
// short ones (a numeric's limbs, a key's columns) cost no malloc.  The subset of std::vector's interface its users take.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <new>
#include <type_traits>

namespace socketley
{

template <class T, size_t N>
class small_vector
{
    static_assert(std::is_trivially_copyable_v<T>, "small_vector moves its values with memcpy");
    static_assert(N > 0);

public:
    using value_type = T;
    using size_type = size_t;
    using iterator = T*;
    using const_iterator = const T*;

    small_vector() = default;
    explicit small_vector(size_t n, const T& v = T()) { assign(n, v); }
    small_vector(std::initializer_list<T> l) { assign(l.begin(), l.end()); }
    template <class It, class = typename std::iterator_traits<It>::iterator_category>
    small_vector(It first, It last)
    {
        assign(first, last);
    }
    small_vector(const small_vector& o) { assign(o.begin(), o.end()); }
    small_vector(small_vector&& o) noexcept { take(o); }
    small_vector& operator=(const small_vector& o)
    {
        if (this != &o)
            assign(o.begin(), o.end());
        return *this;
    }
    small_vector& operator=(small_vector&& o) noexcept
    {
        if (this != &o)
        {
            release();
            take(o);
        }
        return *this;
    }
    ~small_vector() { release(); }

    size_t size() const { return m_size; }
    bool empty() const { return m_size == 0; }
    size_t capacity() const { return m_cap; }
    T* data() { return m_p; }
    const T* data() const { return m_p; }
    T* begin() { return m_p; }
    T* end() { return m_p + m_size; }
    const T* begin() const { return m_p; }
    const T* end() const { return m_p + m_size; }
    T& operator[](size_t i) { return m_p[i]; }
    const T& operator[](size_t i) const { return m_p[i]; }
    T& front() { return m_p[0]; }
    const T& front() const { return m_p[0]; }
    T& back() { return m_p[m_size - 1]; }
    const T& back() const { return m_p[m_size - 1]; }

    void reserve(size_t n)
    {
        if (n > m_cap)
            regrow(n);
    }
    void clear() { m_size = 0; }
    void push_back(const T& v)
    {
        if (m_size == m_cap)
        {
            const T keep = v;   // v may live in this vector
            regrow(m_cap * 2);
            m_p[m_size++] = keep;
            return;
        }
        m_p[m_size++] = v;
    }
    void pop_back() { --m_size; }
    void resize(size_t n, const T& v = T())
    {
        reserve(n);
        for (size_t i = m_size; i < n; ++i)
            m_p[i] = v;
        m_size = n;
    }
    void assign(size_t n, const T& v)
    {
        m_size = 0;
        resize(n, v);
    }
    template <class It>
    void assign(It first, It last)
    {
        m_size = 0;
        if constexpr (std::is_base_of_v<std::forward_iterator_tag, typename std::iterator_traits<It>::iterator_category>)
            reserve(static_cast<size_t>(std::distance(first, last)));
        for (; first != last; ++first)
            push_back(static_cast<T>(*first));
    }
    template <class It>
    T* insert(const T* pos, It first, It last)
    {
        const size_t at = static_cast<size_t>(pos - m_p);
        const auto n = static_cast<size_t>(std::distance(first, last));
        if (n == 0)
            return m_p + at;
        if constexpr (std::is_pointer_v<It>)
            if (first >= m_p && first < m_p + m_size)
            {
                // Inserting a piece of itself: from a copy.
                small_vector tmp(first, last);
                return insert(m_p + at, tmp.begin(), tmp.end());
            }
        reserve(m_size + n);
        std::memmove(m_p + at + n, m_p + at, (m_size - at) * sizeof(T));
        std::copy(first, last, m_p + at);
        m_size += n;
        return m_p + at;
    }
    T* insert(const T* pos, size_t n, const T& v)
    {
        const size_t at = static_cast<size_t>(pos - m_p);
        const T keep = v;
        reserve(m_size + n);
        std::memmove(m_p + at + n, m_p + at, (m_size - at) * sizeof(T));
        std::fill(m_p + at, m_p + at + n, keep);
        m_size += n;
        return m_p + at;
    }
    T* insert(const T* pos, const T& v) { return insert(pos, 1, v); }
    T* erase(const T* first, const T* last)
    {
        const size_t a = static_cast<size_t>(first - m_p), b = static_cast<size_t>(last - m_p);
        std::memmove(m_p + a, m_p + b, (m_size - b) * sizeof(T));
        m_size -= b - a;
        return m_p + a;
    }
    T* erase(const T* pos) { return erase(pos, pos + 1); }

    friend bool operator==(const small_vector& a, const small_vector& b)
    {
        return a.m_size == b.m_size && std::equal(a.begin(), a.end(), b.begin());
    }

private:
    bool on_heap() const { return m_p != m_inline; }
    void regrow(size_t n)
    {
        n = std::max(n, N * 2);
        T* p = static_cast<T*>(std::malloc(n * sizeof(T)));
        if (!p)
            throw std::bad_alloc();
        if (m_size)
            std::memcpy(p, m_p, m_size * sizeof(T));
        release();
        m_p = p;
        m_cap = static_cast<uint32_t>(n);
    }
    void release()
    {
        if (on_heap())
            std::free(m_p);
        m_p = m_inline;
        m_cap = N;
    }
    void take(small_vector& o)
    {
        m_size = o.m_size;
        if (o.on_heap())
        {
            m_p = o.m_p;
            m_cap = o.m_cap;
            o.m_p = o.m_inline;
            o.m_cap = N;
        }
        else
        {
            m_p = m_inline;
            m_cap = N;
            if (m_size)
                std::memcpy(m_inline, o.m_inline, m_size * sizeof(T));
        }
        o.m_size = 0;
    }

    T* m_p{m_inline};
    uint32_t m_size{0};
    uint32_t m_cap{N};
    T m_inline[N];
};

}   // namespace socketley
