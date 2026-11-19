#pragma once
// The primitive types of the Kafka protocol, big-endian, as the generated codecs (kafka_messages.h) read and write them:
// a reader that turns bad at the first byte too few and stays bad, so a decode checks once at its end, and a writer
// whose records may be spans of a file, sent with sendfile beside the bytes it wrote.
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "../../../shared/util/byte_codec.h"

namespace socketley::kafka
{

using uuid = std::array<uint8_t, 16>;

// A batch of records: bytes in memory, or a span of a log segment that goes to the socket without passing through here.
struct records_ref
{
    std::string_view mem;
    int fd{-1};
    uint64_t pos{0};
    uint32_t len{0};
    uint32_t size() const { return fd >= 0 ? len : static_cast<uint32_t>(mem.size()); }
};

class reader
{
public:
    reader() = default;
    explicit reader(std::string_view in) : m_p(in.data()), m_n(in.size()) {}

    bool ok() const { return !m_bad; }
    void fail() { m_bad = true; }
    size_t left() const { return m_bad ? 0 : m_n - m_off; }
    size_t offset() const { return m_off; }
    std::string_view rest() const { return m_bad ? std::string_view() : std::string_view(m_p + m_off, m_n - m_off); }

    int8_t i8() { return static_cast<int8_t>(be(1)); }
    int16_t i16() { return static_cast<int16_t>(be(2)); }
    int32_t i32() { return static_cast<int32_t>(be(4)); }
    int64_t i64() { return static_cast<int64_t>(be(8)); }
    double f64()
    {
        const uint64_t b = be(8);
        double d;
        std::memcpy(&d, &b, sizeof d);
        return d;
    }
    uuid uuid_()
    {
        uuid u{};
        if (need(16))
        {
            std::memcpy(u.data(), m_p + m_off, 16);
            m_off += 16;
        }
        return u;
    }
    uint64_t uvarint(unsigned width = 10)
    {
        uint64_t v = 0;
        if (m_bad || !bytes::load_uvarint(m_p, m_n, m_off, v, width))
        {
            m_bad = true;
            return 0;
        }
        return v;
    }
    uint32_t uvarint32() { return static_cast<uint32_t>(uvarint(5)); }
    int32_t varint() { return static_cast<int32_t>(socketley::bytes::unzigzag(uvarint(5))); }
    int64_t varlong() { return socketley::bytes::unzigzag(uvarint(10)); }

    // An array's count, -1 for null; one that claims more elements than bytes are left, or more than the request's
    // budget of elements, is refused before any is made.
    int32_t count()
    {
        const int32_t n = i32();
        if (n < -1 || static_cast<size_t>(n < 0 ? 0 : n) > left() || !spend(n))
            return bad_count();
        return n;
    }
    int32_t compact_count()
    {
        const uint32_t n = uvarint32();
        if (n == 0)
            return -1;
        if (n - 1 > left() || n - 1 > INT32_MAX || !spend(static_cast<int32_t>(n - 1)))
            return bad_count();
        return static_cast<int32_t>(n - 1);
    }
    // How many array elements one request may decode in all, so bytes of one-byte elements do not become a hundred
    // times as much memory in structs; a nested reader shares what is left.
    static constexpr int64_t element_budget = 1 << 18;
    uint32_t tag_count()
    {
        const uint32_t n = uvarint32();
        if (n > left())
        {
            m_bad = true;
            return 0;
        }
        return n;
    }

    std::string_view string(bool& is_null) { return take(i16(), is_null); }
    std::string_view compact_string(bool& is_null) { return take(static_cast<int64_t>(uvarint32()) - 1, is_null); }
    std::string_view bytes(bool& is_null) { return take(i32(), is_null); }
    std::string_view compact_bytes(bool& is_null) { return take(static_cast<int64_t>(uvarint32()) - 1, is_null); }
    std::string_view string_nn() { return not_null(string(m_null)); }
    std::string_view compact_string_nn() { return not_null(compact_string(m_null)); }
    std::string_view bytes_nn() { return not_null(bytes(m_null)); }
    std::string_view compact_bytes_nn() { return not_null(compact_bytes(m_null)); }

    // The next `n` bytes as a reader of their own, as a tagged field's are.
    reader sub(uint32_t n)
    {
        if (!need(n))
            return bad_reader();
        reader r(std::string_view(m_p + m_off, n));
        r.m_elements = m_elements;
        m_off += n;
        return r;
    }

    // `n` bytes passed over.
    void skip(size_t n)
    {
        if (need(n))
            m_off += n;
    }

private:
    bool need(size_t n)
    {
        if (m_bad || m_n - m_off < n)
        {
            m_bad = true;
            return false;
        }
        return true;
    }
    uint64_t be(unsigned n)
    {
        if (!need(n))
            return 0;
        uint64_t v = 0;
        for (unsigned i = 0; i < n; ++i)
            v = (v << 8) | static_cast<uint8_t>(m_p[m_off + i]);
        m_off += n;
        return v;
    }
    std::string_view take(int64_t n, bool& is_null)
    {
        is_null = n == -1;
        if (n < -1)
            m_bad = true;
        if (n <= 0 || !need(static_cast<size_t>(n)))
            return {};
        std::string_view s(m_p + m_off, static_cast<size_t>(n));
        m_off += static_cast<size_t>(n);
        return s;
    }
    std::string_view not_null(std::string_view s)
    {
        if (m_null)
            m_bad = true;
        return s;
    }
    int32_t bad_count()
    {
        m_bad = true;
        return 0;
    }
    bool spend(int32_t n)
    {
        if (n <= 0)
            return true;
        m_elements -= n;
        return m_elements >= 0;
    }
    static reader bad_reader()
    {
        reader r;
        r.m_bad = true;
        return r;
    }

    const char* m_p{nullptr};
    size_t m_n{0};
    size_t m_off{0};
    bool m_bad{false};
    bool m_null{false};
    int64_t m_elements{element_budget};
};

// Where the bytes of a file go in an answer: after `at` bytes of what the writer wrote, `len` bytes of `fd` at `pos`.
struct splice
{
    size_t at;
    int fd;
    uint64_t pos;
    uint32_t len;
};

class writer
{
public:
    writer() = default;

    void i8(int8_t v) { m_out += static_cast<char>(v); }
    void i16(int16_t v) { be(static_cast<uint16_t>(v), 2); }
    void i32(int32_t v) { be(static_cast<uint32_t>(v), 4); }
    void i64(int64_t v) { be(static_cast<uint64_t>(v), 8); }
    void f64(double d)
    {
        uint64_t b;
        std::memcpy(&b, &d, sizeof b);
        be(b, 8);
    }
    void uuid_(const uuid& u) { m_out.append(reinterpret_cast<const char*>(u.data()), u.size()); }
    void uvarint(uint64_t v) { socketley::bytes::append_uvarint(m_out, v); }
    void varint(int32_t v) { uvarint(socketley::bytes::zigzag(v)); }
    void varlong(int64_t v) { uvarint(socketley::bytes::zigzag(v)); }
    void count(int32_t n) { i32(n); }
    void compact_count(int32_t n) { uvarint(n < 0 ? 0 : static_cast<uint64_t>(n) + 1); }

    void string(std::string_view s, bool null)
    {
        if (null)
            return i16(-1);
        i16(static_cast<int16_t>(s.size()));
        m_out.append(s);
    }
    void compact_string(std::string_view s, bool null)
    {
        if (null)
            return uvarint(0);
        uvarint(s.size() + 1);
        m_out.append(s);
    }
    void bytes(std::string_view s, bool null)
    {
        if (null)
            return i32(-1);
        i32(static_cast<int32_t>(s.size()));
        m_out.append(s);
    }
    void compact_bytes(std::string_view s, bool null)
    {
        if (null)
            return uvarint(0);
        uvarint(s.size() + 1);
        m_out.append(s);
    }
    void records(const records_ref& r, bool null, bool compact)
    {
        if (null)
            return compact ? uvarint(0) : i32(-1);
        const uint32_t n = r.size();
        if (compact)
            uvarint(static_cast<uint64_t>(n) + 1);
        else
            i32(static_cast<int32_t>(n));
        if (r.fd >= 0)
        {
            if (n)
            {
                m_splices.push_back({m_out.size(), r.fd, r.pos, n});
                m_spliced += n;
            }
        }
        else
            m_out.append(r.mem);
    }
    // A tagged field's bytes, written by `tw`, after their length.
    void tagged(const writer& tw)
    {
        uvarint(tw.m_out.size());
        m_out.append(tw.m_out);
    }

    void raw(std::string_view s) { m_out.append(s); }
    std::string& out() { return m_out; }
    const std::string& out() const { return m_out; }
    const std::vector<splice>& splices() const { return m_splices; }
    // Every byte of the answer, those of the files included.
    size_t size() const { return m_out.size() + m_spliced; }
    void clear()
    {
        m_out.clear();
        m_splices.clear();
        m_spliced = 0;
    }

private:
    void be(uint64_t v, unsigned n)
    {
        char b[8];
        for (unsigned i = 0; i < n; ++i)
            b[i] = static_cast<char>(v >> (8 * (n - 1 - i)));
        m_out.append(b, n);
    }

    std::string m_out;
    std::vector<splice> m_splices;
    size_t m_spliced{0};
};

}   // namespace socketley::kafka
