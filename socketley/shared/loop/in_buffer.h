#pragma once
// What a connection has read and not yet parsed, taken off the front by moving an offset and moved down only when an
// append would otherwise grow the allocation and the part taken is the larger half, so pipelined requests are parsed
// where they lie and not shifted once each.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley
{

class in_buffer
{
public:
    static constexpr size_t npos = std::string_view::npos;

    in_buffer() = default;
    in_buffer(const in_buffer&) = default;
    in_buffer& operator=(const in_buffer&) = default;
    in_buffer(in_buffer&& o) noexcept : m_buf(std::move(o.m_buf)), m_off(o.m_off) { o.clear(); }
    in_buffer& operator=(in_buffer&& o) noexcept
    {
        m_buf = std::move(o.m_buf);
        m_off = o.m_off;
        o.clear();
        return *this;
    }
    // A buffer that holds `s` and nothing taken off it.
    in_buffer& operator=(std::string&& s) noexcept
    {
        m_buf = std::move(s);
        m_off = 0;
        return *this;
    }

    // The bytes not yet taken.
    const char* data() const noexcept { return m_buf.data() + m_off; }
    size_t size() const noexcept { return m_buf.size() - m_off; }
    bool empty() const noexcept { return m_buf.size() == m_off; }
    char operator[](size_t i) const noexcept { return m_buf[m_off + i]; }
    std::string_view view() const noexcept { return {data(), size()}; }
    std::string_view view(size_t pos, size_t n = npos) const { return view().substr(pos, n); }
    operator std::string_view() const noexcept { return view(); }
    size_t find(char c, size_t pos = 0) const noexcept { return view().find(c, pos); }
    size_t find(std::string_view s, size_t pos = 0) const noexcept { return view().find(s, pos); }
    bool starts_with(std::string_view s) const noexcept { return view().starts_with(s); }

    // The first `n` bytes taken: nothing moves, so a view of what is left stays valid until the next append.
    void consume(size_t n) noexcept
    {
        m_off += n;
        if (m_off >= m_buf.size())
            clear();
    }

    void append(const char* p, size_t n)
    {
        make_room(n);
        m_buf.append(p, n);
    }
    void append(std::string_view s) { append(s.data(), s.size()); }
    void assign(std::string_view s)
    {
        m_buf.assign(s);
        m_off = 0;
    }
    // What is left cut to its first `n` bytes.
    void resize(size_t n) { m_buf.resize(m_off + n); }
    // `n` bytes at `pos` of what is left replaced by `s`, for a head rewritten where it lies.
    void replace(size_t pos, size_t n, std::string_view s) { m_buf.replace(m_off + pos, n, s); }
    void clear() noexcept
    {
        m_buf.clear();
        m_off = 0;
    }
    // Room for `n` bytes of content without growing, the taken front given back first.
    void reserve(size_t n)
    {
        compact();
        m_buf.reserve(n);
    }
    size_t capacity() const noexcept { return m_buf.capacity(); }
    // The allocation itself given back, for a connection gone quiet with nothing left in it.
    void release() noexcept
    {
        std::string().swap(m_buf);
        m_off = 0;
    }
    // What is left handed out as a string of its own, and the buffer emptied.
    std::string take()
    {
        compact();
        std::string r;
        r.swap(m_buf);
        return r;
    }

    // The allocation handed out as it is, `front` the bytes at its start already taken, so what is left is not moved.
    std::string take_whole(size_t& front) noexcept
    {
        front = m_off;
        std::string r;
        r.swap(m_buf);
        m_off = 0;
        return r;
    }

private:
    // The taken front given back when an append would otherwise grow the allocation, and only when the part taken
    // is at least as large as what is left: moving what is left costs its size, so each byte moved is paid for by one
    // taken, and the string grows (doubling) instead while most of it is not yet taken. Before, every append past
    // the capacity moved all that was left: with pipelined requests waiting behind the one being served (a producer's
    // batches) that was most of the buffer at every read, about half of the stream's user time on W1 and W2
    // (std::string::erase under conn_server::on_cqe).
    void make_room(size_t n)
    {
        if (m_off != 0 && m_buf.size() + n > m_buf.capacity() && m_off >= m_buf.size() - m_off)
            compact();
    }
    void compact()
    {
        if (m_off != 0)
        {
            m_buf.erase(0, m_off);
            m_off = 0;
        }
    }

    std::string m_buf;
    size_t m_off{0};
};

}   // namespace socketley
