#pragma once
// A RecordBatch of Kafka's message format v2, the unit the segment log stores: its 61-byte header read without a copy,
// its CRC-32C checked, its records walked when it is uncompressed, and a batch built from records for a writer that is
// not a Kafka client (a bridge, a script, the stream's own offsets topic).
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "../util/byte_codec.h"
#include "../util/crc.h"

namespace socketley::seglog
{

inline constexpr uint32_t batch_header = 61;
// Up to and including the length, which is all a walk over the batches of a file needs.
inline constexpr uint32_t batch_prefix = 12;

inline int64_t load_be64(const char* p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | static_cast<uint8_t>(p[i]);
    return static_cast<int64_t>(v);
}
inline int32_t load_be32(const char* p)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i)
        v = (v << 8) | static_cast<uint8_t>(p[i]);
    return static_cast<int32_t>(v);
}
inline int16_t load_be16(const char* p)
{
    return static_cast<int16_t>((static_cast<uint8_t>(p[0]) << 8) | static_cast<uint8_t>(p[1]));
}
inline void store_be64(char* p, int64_t v)
{
    for (int i = 7; i >= 0; --i, v = static_cast<int64_t>(static_cast<uint64_t>(v) >> 8))
        p[i] = static_cast<char>(v & 0xff);
}
inline void store_be32(char* p, int32_t v)
{
    auto u = static_cast<uint32_t>(v);
    for (int i = 3; i >= 0; --i, u >>= 8)
        p[i] = static_cast<char>(u & 0xff);
}
inline void store_be16(char* p, int16_t v)
{
    p[0] = static_cast<char>(static_cast<uint16_t>(v) >> 8);
    p[1] = static_cast<char>(v & 0xff);
}

namespace attr
{
inline constexpr int16_t codec_mask = 7;
inline constexpr int16_t log_append_time = 8;
inline constexpr int16_t transactional = 16;
inline constexpr int16_t control = 32;
inline constexpr int16_t delete_horizon = 64;
}   // namespace attr

enum class codec : uint8_t { none = 0, gzip = 1, snappy = 2, lz4 = 3, zstd = 4 };

struct batch_view
{
    int64_t base_offset{0};
    int32_t length{0};
    int32_t leader_epoch{0};
    int8_t magic{0};
    uint32_t crc{0};
    int16_t attributes{0};
    int32_t last_offset_delta{0};
    int64_t base_ts{0};
    int64_t max_ts{0};
    int64_t producer_id{-1};
    int16_t producer_epoch{-1};
    int32_t base_sequence{-1};
    int32_t record_count{0};

    // The whole batch's size on disk, header included.
    uint32_t size() const { return batch_prefix + static_cast<uint32_t>(length); }
    int64_t last_offset() const { return base_offset + last_offset_delta; }
    codec compression() const { return static_cast<codec>(attributes & attr::codec_mask); }
    bool transactional() const { return (attributes & attr::transactional) != 0; }
    bool control() const { return (attributes & attr::control) != 0; }

    // The header of the batch at `p`, of which `n` bytes are at hand: false with `why` when it is no v2 batch, its
    // length runs past `n` or below the header, or its counts disagree.
    static bool parse(const char* p, size_t n, batch_view& out, const char*& why)
    {
        if (n < batch_header)
        {
            why = "a batch shorter than its header";
            return false;
        }
        out.base_offset = load_be64(p);
        out.length = load_be32(p + 8);
        out.leader_epoch = load_be32(p + 12);
        out.magic = static_cast<int8_t>(p[16]);
        out.crc = static_cast<uint32_t>(load_be32(p + 17));
        out.attributes = load_be16(p + 21);
        out.last_offset_delta = load_be32(p + 23);
        out.base_ts = load_be64(p + 27);
        out.max_ts = load_be64(p + 35);
        out.producer_id = load_be64(p + 43);
        out.producer_epoch = load_be16(p + 51);
        out.base_sequence = load_be32(p + 53);
        out.record_count = load_be32(p + 57);
        if (out.magic != 2)
        {
            why = "a batch of a message format before v2";
            return false;
        }
        if (out.length < static_cast<int32_t>(batch_header - batch_prefix) || static_cast<uint64_t>(out.length) + batch_prefix > n)
        {
            why = "a batch whose length runs past what was sent";
            return false;
        }
        if (out.last_offset_delta < 0 || out.record_count < 0 ||
            (!out.control() && out.record_count > 0 && out.last_offset_delta < out.record_count - 1))
        {
            why = "a batch whose offsets do not cover its records";
            return false;
        }
        return true;
    }

    // The header alone, for a walk over a file's batches that reads no records: false unless it is v2 with a length
    // that holds its header.
    static bool parse_header(const char* p, batch_view& out)
    {
        const char* why = nullptr;
        const int32_t len = load_be32(p + 8);
        if (len < static_cast<int32_t>(batch_header - batch_prefix))
            return false;
        // parse() reads no byte past the header, so the length it is told is the batch's own.
        return parse(p, batch_prefix + static_cast<size_t>(len), out, why);
    }

    // Whether the CRC-32C over attributes to the end is the one the batch carries.
    bool crc_ok(const char* p) const
    {
        return socketley::crc::crc32c(p + 21, static_cast<size_t>(size() - 21)) == crc;
    }
};

// The CRC a batch must carry, after its fields past the CRC were changed in place.
inline void reseal(char* p, uint32_t size)
{
    store_be32(p + 17, static_cast<int32_t>(socketley::crc::crc32c(p + 21, static_cast<size_t>(size - 21))));
}

struct header_view
{
    std::string_view key, value;
};

struct record_view
{
    int64_t offset{0};
    int64_t timestamp{0};
    std::string_view key, value;
    bool key_null{false}, value_null{false};
    std::vector<header_view> headers;
};

// Signed varints of a record, read from `p` with `n` bytes at hand.
class record_reader
{
public:
    record_reader(const char* p, size_t n) : m_p(p), m_n(n) {}
    bool ok() const { return m_ok; }
    size_t pos() const { return m_pos; }
    int64_t varlong()
    {
        uint64_t v = 0;
        if (!m_ok || !socketley::bytes::load_uvarint(m_p, m_n, m_pos, v, 10))
            m_ok = false;
        return socketley::bytes::unzigzag(v);
    }
    int32_t varint()
    {
        uint64_t v = 0;
        if (!m_ok || !socketley::bytes::load_uvarint(m_p, m_n, m_pos, v, 5))
            m_ok = false;
        return static_cast<int32_t>(socketley::bytes::unzigzag(v));
    }
    int8_t i8()
    {
        if (!m_ok || m_pos >= m_n)
        {
            m_ok = false;
            return 0;
        }
        return static_cast<int8_t>(m_p[m_pos++]);
    }
    std::string_view take(int32_t len, bool& is_null)
    {
        is_null = len < 0;
        if (len < -1)
            m_ok = false;
        if (len <= 0 || !m_ok)
            return {};
        if (static_cast<size_t>(len) > m_n - m_pos)
        {
            m_ok = false;
            return {};
        }
        std::string_view s(m_p + m_pos, static_cast<size_t>(len));
        m_pos += static_cast<size_t>(len);
        return s;
    }
    void seek(size_t to) { m_pos = to; }

private:
    const char* m_p;
    size_t m_n;
    size_t m_pos{0};
    bool m_ok{true};
};

// Every record of an uncompressed batch, given to `fn(const record_view&)`; false when a record is cut off or the
// count disagrees, or when the batch is compressed, which a caller decompresses first.
template <class F>
bool for_each_record(const char* batch, const batch_view& b, F&& fn, std::string_view records = {})
{
    if (records.empty())
    {
        if (b.compression() != codec::none)
            return false;
        records = std::string_view(batch + batch_header, b.size() - batch_header);
    }
    record_reader r(records.data(), records.size());
    record_view rec;
    for (int32_t i = 0; i < b.record_count; ++i)
    {
        const int32_t len = r.varint();
        if (!r.ok() || len < 0 || static_cast<size_t>(len) > records.size() - r.pos())
            return false;
        const size_t end = r.pos() + static_cast<size_t>(len);
        record_reader one(records.data(), end);
        one.seek(r.pos());
        one.i8();
        const int64_t ts_delta = one.varlong();
        const int32_t off_delta = one.varint();
        rec.key = one.take(one.varint(), rec.key_null);
        rec.value = one.take(one.varint(), rec.value_null);
        const int32_t nh = one.varint();
        rec.headers.clear();
        if (nh < 0 || nh > len)
            return false;
        for (int32_t h = 0; h < nh && one.ok(); ++h)
        {
            bool kn = false, vn = false;
            header_view hv;
            hv.key = one.take(one.varint(), kn);
            hv.value = one.take(one.varint(), vn);
            rec.headers.push_back(hv);
        }
        if (!one.ok() || one.pos() != end)
            return false;
        // Added unsigned: both terms are a client's, and their sum past INT64_MAX wraps rather than being undefined.
        rec.timestamp = static_cast<int64_t>(static_cast<uint64_t>(b.base_ts) + static_cast<uint64_t>(ts_delta));
        rec.offset = static_cast<int64_t>(static_cast<uint64_t>(b.base_offset) + static_cast<uint64_t>(off_delta));
        fn(static_cast<const record_view&>(rec));
        r.seek(end);
    }
    return r.pos() == records.size();
}

// An uncompressed batch made from records, for a writer that is no Kafka client; offsets are assigned by the log.
class batch_builder
{
public:
    explicit batch_builder(int64_t first_ts) : m_base_ts(first_ts), m_max_ts(first_ts)
    {
        m_out.assign(batch_header, '\0');
    }

    void add(int64_t ts, std::string_view key, bool key_null, std::string_view value, bool value_null,
             const std::vector<std::pair<std::string_view, std::string_view>>& headers = {})
    {
        std::string rec;
        rec += '\0';
        socketley::bytes::append_uvarint(rec, socketley::bytes::zigzag(ts - m_base_ts));
        socketley::bytes::append_uvarint(rec, socketley::bytes::zigzag(m_count));
        put_bytes(rec, key, key_null);
        put_bytes(rec, value, value_null);
        socketley::bytes::append_uvarint(rec, socketley::bytes::zigzag(static_cast<int64_t>(headers.size())));
        for (const auto& [k, v] : headers)
        {
            put_bytes(rec, k, false);
            put_bytes(rec, v, false);
        }
        socketley::bytes::append_uvarint(m_out, socketley::bytes::zigzag(static_cast<int64_t>(rec.size())));
        m_out += rec;
        if (ts > m_max_ts)
            m_max_ts = ts;
        ++m_count;
    }

    int32_t count() const { return m_count; }
    size_t bytes() const { return m_out.size(); }

    // The batch, with its header and CRC; `producer_id` -1 for none. Uncompressed: the codec bits of `attributes`
    // are the caller's to leave clear.
    std::string finish(int16_t attributes = 0, int64_t producer_id = -1, int16_t producer_epoch = -1,
                       int32_t base_sequence = -1)
    {
        char* p = m_out.data();
        store_be64(p, 0);
        store_be32(p + 8, static_cast<int32_t>(m_out.size() - batch_prefix));
        store_be32(p + 12, 0);
        p[16] = 2;
        store_be16(p + 21, attributes);
        store_be32(p + 23, m_count > 0 ? m_count - 1 : 0);
        store_be64(p + 27, m_base_ts);
        store_be64(p + 35, m_max_ts);
        store_be64(p + 43, producer_id);
        store_be16(p + 51, producer_epoch);
        store_be32(p + 53, base_sequence);
        store_be32(p + 57, m_count);
        reseal(p, static_cast<uint32_t>(m_out.size()));
        return std::move(m_out);
    }

    // The same with the records compressed by `c` (segment_log_batch.cpp, which needs the codecs): gzip, snappy in
    // snappy-java's framing, lz4's frame; zstd is written as lz4, and the attributes say which.
    std::string finish_packed(codec c, int16_t attributes = 0, int64_t producer_id = -1, int16_t producer_epoch = -1,
                              int32_t base_sequence = -1);

private:
    static void put_bytes(std::string& out, std::string_view s, bool null)
    {
        if (null)
        {
            socketley::bytes::append_uvarint(out, socketley::bytes::zigzag(-1));
            return;
        }
        socketley::bytes::append_uvarint(out, socketley::bytes::zigzag(static_cast<int64_t>(s.size())));
        out.append(s);
    }

    std::string m_out;
    int64_t m_base_ts;
    int64_t m_max_ts;
    int32_t m_count{0};
};

}   // namespace socketley::seglog
