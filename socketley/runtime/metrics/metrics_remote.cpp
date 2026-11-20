#include "metrics_remote.h"

#include "../../shared/util/protobuf_wire.h"

#include <algorithm>
#include <bit>
#include <cstring>

namespace socketley::metrics::remote
{

namespace
{

// ── protobuf ────────────────────────────────────────────────────────────────

using socketley::protobuf::reader;
using socketley::protobuf::sub;
using socketley::protobuf::varint_size;
using socketley::protobuf::wire_bytes;
using socketley::protobuf::wire_fixed32;
using socketley::protobuf::wire_fixed64;
using socketley::protobuf::wire_varint;

void put_varint(std::string& out, uint64_t v)
{
    socketley::protobuf::put_varint(out, v);
}

void put_bytes_field(std::string& out, uint8_t tag, std::string_view s)
{
    out += static_cast<char>(tag);
    put_varint(out, s.size());
    out += s;
}

size_t bytes_field_size(std::string_view s)
{
    return 1 + varint_size(s.size()) + s.size();
}

}   // namespace

// ── WriteRequest, read ──────────────────────────────────────────────────────

namespace
{

constexpr const char* malformed = "the request is not a well-formed WriteRequest";
constexpr const char* wrong_type = "a field of the request has the wrong wire type";
// What a field handler answers for a field it does not take, which is then skipped.
constexpr const char* not_mine = "";

// One message's fields, each handed to `on`, which checks the wire type of those it takes.
template <class F>
const char* each_field(reader r, F&& on)
{
    while (!r.done())
    {
        uint32_t field, type;
        if (!r.tag(field, type))
            return malformed;
        const char* e = on(r, field, type);
        if (e == not_mine)
        {
            if (!r.skip(type))
                return malformed;
        }
        else if (e != nullptr)
            return e;
    }
    return nullptr;
}

const char* read_label(std::string_view body, label& out)
{
    return each_field(sub(body), [&](reader& r, uint32_t field, uint32_t type) -> const char* {
        if (field != 1 && field != 2)
            return not_mine;
        if (type != wire_bytes)
            return wrong_type;
        std::string_view s;
        if (!r.bytes(s))
            return malformed;
        (field == 1 ? out.name : out.value) = s;
        return nullptr;
    });
}

const char* read_sample(std::string_view body, sample& out)
{
    return each_field(sub(body), [&](reader& r, uint32_t field, uint32_t type) -> const char* {
        if (field == 1)
        {
            uint64_t bits;
            if (type != wire_fixed64)
                return wrong_type;
            if (!r.fixed64(bits))
                return malformed;
            out.value = std::bit_cast<double>(bits);
            return nullptr;
        }
        if (field == 2)
        {
            uint64_t v;
            if (type != wire_varint)
                return wrong_type;
            if (!r.varint(v))
                return malformed;
            out.timestamp_ms = static_cast<int64_t>(v);
            return nullptr;
        }
        return not_mine;
    });
}

const char* read_metadata(std::string_view body, metadata& out)
{
    return each_field(sub(body), [&](reader& r, uint32_t field, uint32_t type) -> const char* {
        if (field == 1)
        {
            uint64_t v;
            if (type != wire_varint)
                return wrong_type;
            if (!r.varint(v))
                return malformed;
            out.type = static_cast<uint32_t>(v);
            return nullptr;
        }
        if (field != 2 && field != 4 && field != 5)
            return not_mine;
        if (type != wire_bytes)
            return wrong_type;
        std::string_view s;
        if (!r.bytes(s))
            return malformed;
        (field == 2 ? out.family : field == 4 ? out.help : out.unit) = s;
        return nullptr;
    });
}

// The request walked once: to check it whole, then again to hand each series on.
template <bool Deliver>
const char* walk(std::string_view proto, std::vector<label>& labels, std::vector<sample>& samples, write_sink* sink,
                 decode_result& res)
{
    return each_field(sub(proto), [&](reader& r, uint32_t field, uint32_t type) -> const char* {
        if (field != 1 && field != 3)
            return not_mine;
        if (type != wire_bytes)
            return wrong_type;
        std::string_view body;
        if (!r.bytes(body))
            return malformed;
        if (field == 3)
        {
            metadata m;
            if (const char* e = read_metadata(body, m))
                return e;
            ++res.metadata;
            if constexpr (Deliver)
                sink->on_metadata(m);
            return nullptr;
        }
        labels.clear();
        samples.clear();
        series s;
        const char* e = each_field(sub(body), [&](reader& ts, uint32_t f, uint32_t t) -> const char* {
            if (f < 1 || f > 4)
                return not_mine;
            if (t != wire_bytes)
                return wrong_type;
            std::string_view part;
            if (!ts.bytes(part))
                return malformed;
            if (f == 1)
            {
                label l;
                if (const char* le = read_label(part, l))
                    return le;
                if constexpr (Deliver)
                    labels.push_back(l);
            }
            else if (f == 2)
            {
                sample x;
                if (const char* se = read_sample(part, x))
                    return se;
                ++res.samples;
                if constexpr (Deliver)
                    samples.push_back(x);
            }
            else if (f == 3)
                ++s.exemplars;
            else
                ++s.histograms;
            return nullptr;
        });
        if (e)
            return e;
        ++res.series;
        res.histograms += s.histograms;
        if constexpr (Deliver)
        {
            s.labels = labels;
            s.samples = samples;
            sink->on_series(s);
        }
        return nullptr;
    });
}

}   // namespace

decode_result write_decoder::decode(std::string_view proto, write_sink& sink)
{
    decode_result checked;
    if (const char* e = walk<false>(proto, m_labels, m_samples, nullptr, checked))
    {
        checked.error = e;
        return checked;
    }
    decode_result res;
    if (const char* e = walk<true>(proto, m_labels, m_samples, &sink, res))
        res.error = e;
    else
        res.ok = true;
    return res;
}

decode_result write_decoder::decode_snappy(std::string_view body, write_sink& sink, size_t limit)
{
    if (!snappy_decompress(body, m_opened, limit))
    {
        decode_result res;
        res.error = "the body is not a Snappy block, or opens past the limit";
        return res;
    }
    return decode(m_opened, sink);
}

// ── WriteRequest, written ───────────────────────────────────────────────────

void write_encoder::add(std::span<const label> labels, std::span<const sample> samples)
{
    // Fields at their default left out, as protobuf writes them.
    const auto label_size = [](const label& l) {
        return (l.name.empty() ? 0 : bytes_field_size(l.name)) + (l.value.empty() ? 0 : bytes_field_size(l.value));
    };
    const auto sample_size = [](const sample& s) {
        return (std::bit_cast<uint64_t>(s.value) != 0 ? 9 : 0) +
               (s.timestamp_ms != 0 ? 1 + varint_size(static_cast<uint64_t>(s.timestamp_ms)) : 0);
    };
    size_t body = 0;
    for (const label& l : labels)
    {
        const size_t n = label_size(l);
        body += 1 + varint_size(n) + n;
    }
    for (const sample& s : samples)
    {
        const size_t n = sample_size(s);
        body += 1 + varint_size(n) + n;
    }
    m_out.reserve(m_out.size() + 1 + varint_size(body) + body);
    m_out += '\x0a';
    put_varint(m_out, body);
    for (const label& l : labels)
    {
        m_out += '\x0a';
        put_varint(m_out, label_size(l));
        if (!l.name.empty())
            put_bytes_field(m_out, 0x0a, l.name);
        if (!l.value.empty())
            put_bytes_field(m_out, 0x12, l.value);
    }
    for (const sample& s : samples)
    {
        m_out += '\x12';
        put_varint(m_out, sample_size(s));
        if (uint64_t bits = std::bit_cast<uint64_t>(s.value); bits != 0)
        {
            if constexpr (std::endian::native == std::endian::big)
                bits = std::byteswap(bits);
            m_out += '\x09';
            m_out.append(reinterpret_cast<const char*>(&bits), 8);
        }
        if (s.timestamp_ms != 0)
        {
            m_out += '\x10';
            put_varint(m_out, static_cast<uint64_t>(s.timestamp_ms));
        }
    }
}

void write_encoder::add_metadata(const metadata& m)
{
    size_t body = (m.type != 0 ? 1 + varint_size(m.type) : 0);
    for (const std::string_view s : {m.family, m.help, m.unit})
        body += s.empty() ? 0 : bytes_field_size(s);
    m_out += '\x1a';
    put_varint(m_out, body);
    if (m.type != 0)
    {
        m_out += '\x08';
        put_varint(m_out, m.type);
    }
    if (!m.family.empty())
        put_bytes_field(m_out, 0x12, m.family);
    if (!m.help.empty())
        put_bytes_field(m_out, 0x22, m.help);
    if (!m.unit.empty())
        put_bytes_field(m_out, 0x2a, m.unit);
}

bool series_fits(const series& s, const series_bounds& b)
{
    if (s.labels.size() > b.max_labels)
        return false;
    size_t bytes = 0;
    for (const label& l : s.labels)
    {
        if (l.name.size() > b.max_name)
            return false;
        bytes += l.name.size() + l.value.size();
    }
    return bytes <= b.max_bytes;
}

}   // namespace socketley::metrics::remote
