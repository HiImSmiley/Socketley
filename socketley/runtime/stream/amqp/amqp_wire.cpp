#include "amqp_wire.h"

#include <charconv>
#include <cstring>

namespace socketley::amqp
{

namespace
{
// Tables and arrays nested deeper than this are refused, so a crafted frame cannot exhaust the stack.
constexpr int max_depth = 16;
}   // namespace

int read_frame(std::string_view in, uint32_t frame_max, frame& f, size_t& used)
{
    if (in.size() < 7)
        return 0;
    const auto* b = reinterpret_cast<const uint8_t*>(in.data());
    const uint32_t size = static_cast<uint32_t>(b[3]) << 24 | static_cast<uint32_t>(b[4]) << 16 |
                          static_cast<uint32_t>(b[5]) << 8 | b[6];
    if (size + 8ull > frame_max)
        return -1;
    if (in.size() < size + 8ull)
        return 0;
    if (b[7 + size] != frame_end)
        return -1;
    f.type = b[0];
    f.channel = static_cast<uint16_t>(b[1] << 8 | b[2]);
    f.payload = in.substr(7, size);
    used = size + 8;
    return 1;
}

void put_frame(std::string& out, uint8_t type, uint16_t channel, std::string_view payload)
{
    const auto n = static_cast<uint32_t>(payload.size());
    const char h[7] = {static_cast<char>(type), static_cast<char>(channel >> 8), static_cast<char>(channel & 0xff),
                       static_cast<char>(n >> 24), static_cast<char>((n >> 16) & 0xff), static_cast<char>((n >> 8) & 0xff),
                       static_cast<char>(n & 0xff)};
    out.append(h, 7);
    out.append(payload);
    out += static_cast<char>(frame_end);
}

bool value::numeric() const
{
    switch (type)
    {
        case 'b': case 'B': case 's': case 'u': case 'I': case 'i': case 'l': case 'L': case 'T':
            return true;
        default:
            return false;
    }
}

const value* find(const table& t, std::string_view name)
{
    for (const auto& f : t)
        if (f.name == name)
            return &f.v;
    return nullptr;
}

std::string text_of(const table& t, std::string_view name)
{
    const value* v = find(t, name);
    if (!v)
        return {};
    if (v->type == 'S' || v->type == 'x')
        return v->s;
    if (v->numeric())
        return std::to_string(v->i);
    return {};
}

int64_t int_of(const table& t, std::string_view name, int64_t fallback)
{
    const value* v = find(t, name);
    if (!v)
        return fallback;
    if (v->numeric())
        return v->i;
    if (v->type == 'S')
    {
        int64_t n = 0;
        const auto [p, ec] = std::from_chars(v->s.data(), v->s.data() + v->s.size(), n);
        if (ec == std::errc() && p == v->s.data() + v->s.size())
            return n;
    }
    return fallback;
}

bool same(const value& a, const value& b)
{
    if (a.numeric() && b.numeric())
        return a.i == b.i;
    if (a.type != b.type)
        return false;
    switch (a.type)
    {
        case 'f': case 'd':
            return a.d == b.d;
        case 'D':
            return a.i == b.i && a.scale == b.scale;
        case 't':
            return a.i == b.i;
        case 'S': case 'x':
            return a.s == b.s;
        case 'V':
            return true;
        case 'A':
            if (a.array.size() != b.array.size())
                return false;
            for (size_t i = 0; i < a.array.size(); ++i)
                if (!same(a.array[i], b.array[i]))
                    return false;
            return true;
        case 'F':
            if (a.fields.size() != b.fields.size())
                return false;
            for (size_t i = 0; i < a.fields.size(); ++i)
                if (a.fields[i].name != b.fields[i].name || !same(a.fields[i].v, b.fields[i].v))
                    return false;
            return true;
        default:
            return false;
    }
}

// ─── reader ─────────────────────────────────────────────────────────────────

bool reader::need(size_t n)
{
    if (!m_ok || m_in.size() - m_at < n)
    {
        m_ok = false;
        return false;
    }
    return true;
}

uint8_t reader::octet()
{
    if (!need(1))
        return 0;
    return static_cast<uint8_t>(m_in[m_at++]);
}

uint16_t reader::u16()
{
    if (!need(2))
        return 0;
    const auto* b = reinterpret_cast<const uint8_t*>(m_in.data() + m_at);
    m_at += 2;
    return static_cast<uint16_t>(b[0] << 8 | b[1]);
}

uint32_t reader::u32()
{
    if (!need(4))
        return 0;
    const auto* b = reinterpret_cast<const uint8_t*>(m_in.data() + m_at);
    m_at += 4;
    return static_cast<uint32_t>(b[0]) << 24 | static_cast<uint32_t>(b[1]) << 16 | static_cast<uint32_t>(b[2]) << 8 | b[3];
}

uint64_t reader::u64()
{
    const uint64_t hi = u32();
    return hi << 32 | u32();
}

std::string_view reader::shortstr()
{
    const uint8_t n = octet();
    if (!need(n))
        return {};
    const std::string_view s = m_in.substr(m_at, n);
    m_at += n;
    return s;
}

std::string_view reader::longstr()
{
    const uint32_t n = u32();
    if (!need(n))
        return {};
    const std::string_view s = m_in.substr(m_at, n);
    m_at += n;
    return s;
}

std::string_view reader::table_bytes() { return longstr(); }

bool reader::read_table(table& out)
{
    const std::string_view b = table_bytes();
    if (!m_ok)
        return false;
    if (!read_table_at(b, out, 0))
        m_ok = false;
    return m_ok;
}

bool reader::read_table_at(std::string_view bytes, table& out, int depth)
{
    if (depth > max_depth)
        return false;
    reader r(bytes);
    out.clear();
    while (r.m_ok && r.m_at < bytes.size())
    {
        field f;
        f.name = std::string(r.shortstr());
        if (!r.m_ok || !r.read_value(f.v, depth))
            return false;
        out.push_back(std::move(f));
    }
    return r.m_ok;
}

bool reader::read_value(value& v, int depth)
{
    v.type = static_cast<char>(octet());
    if (!m_ok)
        return false;
    switch (v.type)
    {
        case 't':
            v.i = octet() != 0;
            break;
        case 'b':
            v.i = static_cast<int8_t>(octet());
            break;
        case 'B':
            v.i = octet();
            break;
        case 's':
            v.i = static_cast<int16_t>(u16());
            break;
        case 'u':
            v.i = u16();
            break;
        case 'I':
            v.i = static_cast<int32_t>(u32());
            break;
        case 'i':
            v.i = u32();
            break;
        case 'l':
        case 'L':
        case 'T':
            v.i = static_cast<int64_t>(u64());
            break;
        case 'f':
        {
            const uint32_t bits = u32();
            float f;
            std::memcpy(&f, &bits, sizeof f);
            v.d = f;
            break;
        }
        case 'd':
        {
            const uint64_t bits = u64();
            std::memcpy(&v.d, &bits, sizeof v.d);
            break;
        }
        case 'D':
            v.scale = octet();
            v.i = static_cast<int32_t>(u32());
            break;
        case 'S':
        case 'x':
            v.s = std::string(longstr());
            break;
        case 'V':
            break;
        case 'F':
        {
            const std::string_view b = longstr();
            if (!m_ok || !read_table_at(b, v.fields, depth + 1))
                return m_ok = false;
            break;
        }
        case 'A':
        {
            if (depth + 1 > max_depth)
                return m_ok = false;
            const std::string_view b = longstr();
            if (!m_ok)
                return false;
            reader r(b);
            while (r.m_ok && r.m_at < b.size())
            {
                value item;
                if (!r.read_value(item, depth + 1))
                    return m_ok = false;
                v.array.push_back(std::move(item));
            }
            break;
        }
        default:
            return m_ok = false;
    }
    return m_ok;
}

// ─── writer ─────────────────────────────────────────────────────────────────

writer& writer::octet(uint8_t v)
{
    m_out += static_cast<char>(v);
    return *this;
}

writer& writer::u16(uint16_t v)
{
    m_out += static_cast<char>(v >> 8);
    m_out += static_cast<char>(v & 0xff);
    return *this;
}

writer& writer::u32(uint32_t v)
{
    for (int k = 3; k >= 0; --k)
        m_out += static_cast<char>((v >> (8 * k)) & 0xff);
    return *this;
}

writer& writer::u64(uint64_t v)
{
    u32(static_cast<uint32_t>(v >> 32));
    return u32(static_cast<uint32_t>(v));
}

writer& writer::shortstr(std::string_view s)
{
    if (s.size() > 255)
        s = s.substr(0, 255);
    octet(static_cast<uint8_t>(s.size()));
    m_out.append(s);
    return *this;
}

writer& writer::longstr(std::string_view s)
{
    u32(static_cast<uint32_t>(s.size()));
    m_out.append(s);
    return *this;
}

writer& writer::raw_table(std::string_view bytes) { return longstr(bytes); }

writer& writer::put_table(const table& t)
{
    const size_t at = m_out.size();
    u32(0);
    for (const auto& f : t)
    {
        shortstr(f.name);
        put_value(f.v);
    }
    const auto n = static_cast<uint32_t>(m_out.size() - at - 4);
    for (int k = 0; k < 4; ++k)
        m_out[at + static_cast<size_t>(k)] = static_cast<char>((n >> (8 * (3 - k))) & 0xff);
    return *this;
}

void writer::put_value(const value& v)
{
    octet(static_cast<uint8_t>(v.type));
    switch (v.type)
    {
        case 't': case 'b': case 'B':
            octet(static_cast<uint8_t>(v.i));
            break;
        case 's': case 'u':
            u16(static_cast<uint16_t>(v.i));
            break;
        case 'I': case 'i':
            u32(static_cast<uint32_t>(v.i));
            break;
        case 'l': case 'L': case 'T':
            u64(static_cast<uint64_t>(v.i));
            break;
        case 'f':
        {
            const float f = static_cast<float>(v.d);
            uint32_t bits;
            std::memcpy(&bits, &f, sizeof bits);
            u32(bits);
            break;
        }
        case 'd':
        {
            uint64_t bits;
            std::memcpy(&bits, &v.d, sizeof bits);
            u64(bits);
            break;
        }
        case 'D':
            octet(v.scale);
            u32(static_cast<uint32_t>(v.i));
            break;
        case 'S': case 'x':
            longstr(v.s);
            break;
        case 'F':
            put_table(v.fields);
            break;
        case 'A':
        {
            const size_t at = m_out.size();
            u32(0);
            for (const auto& item : v.array)
                put_value(item);
            const auto n = static_cast<uint32_t>(m_out.size() - at - 4);
            for (int k = 0; k < 4; ++k)
                m_out[at + static_cast<size_t>(k)] = static_cast<char>((n >> (8 * (3 - k))) & 0xff);
            break;
        }
        default:   // 'V' and anything unknown carry nothing
            m_out.back() = 'V';
            break;
    }
}

writer& writer::bits(std::initializer_list<bool> b)
{
    uint8_t v = 0;
    int i = 0;
    for (const bool x : b)
        v |= static_cast<uint8_t>((x ? 1 : 0) << i++);
    return octet(v);
}

std::string method_payload(uint32_t id, std::string_view args)
{
    std::string o;
    o.reserve(4 + args.size());
    o += static_cast<char>(id >> 24);
    o += static_cast<char>((id >> 16) & 0xff);
    o += static_cast<char>((id >> 8) & 0xff);
    o += static_cast<char>(id & 0xff);
    o.append(args);
    return o;
}

bool method_of(std::string_view payload, uint32_t& id, std::string_view& args)
{
    if (payload.size() < 4)
        return false;
    const auto* b = reinterpret_cast<const uint8_t*>(payload.data());
    id = static_cast<uint32_t>(b[0]) << 24 | static_cast<uint32_t>(b[1]) << 16 | static_cast<uint32_t>(b[2]) << 8 | b[3];
    args = payload.substr(4);
    return true;
}

// ─── content ────────────────────────────────────────────────────────────────

bool decode_properties(std::string_view bytes, properties& p)
{
    reader r(bytes);
    p = properties{};
    p.flags = r.u16();
    if (!r.ok() || (p.flags & 1))
        return false;
    if (p.has(properties::f_content_type))
        p.content_type = std::string(r.shortstr());
    if (p.has(properties::f_content_encoding))
        p.content_encoding = std::string(r.shortstr());
    if (p.has(properties::f_headers))
        r.read_table(p.headers);
    if (p.has(properties::f_delivery_mode))
        p.delivery_mode = r.octet();
    if (p.has(properties::f_priority))
        p.priority = r.octet();
    if (p.has(properties::f_correlation_id))
        p.correlation_id = std::string(r.shortstr());
    if (p.has(properties::f_reply_to))
        p.reply_to = std::string(r.shortstr());
    if (p.has(properties::f_expiration))
        p.expiration = std::string(r.shortstr());
    if (p.has(properties::f_message_id))
        p.message_id = std::string(r.shortstr());
    if (p.has(properties::f_timestamp))
        p.timestamp = r.u64();
    if (p.has(properties::f_type))
        p.type = std::string(r.shortstr());
    if (p.has(properties::f_user_id))
        p.user_id = std::string(r.shortstr());
    if (p.has(properties::f_app_id))
        p.app_id = std::string(r.shortstr());
    if (p.has(properties::f_cluster_id))
        p.cluster_id = std::string(r.shortstr());
    return r.ok();
}

std::string encode_properties(const properties& p)
{
    writer w;
    w.u16(static_cast<uint16_t>(p.flags & ~1u));
    if (p.has(properties::f_content_type))
        w.shortstr(p.content_type);
    if (p.has(properties::f_content_encoding))
        w.shortstr(p.content_encoding);
    if (p.has(properties::f_headers))
        w.put_table(p.headers);
    if (p.has(properties::f_delivery_mode))
        w.octet(p.delivery_mode);
    if (p.has(properties::f_priority))
        w.octet(p.priority);
    if (p.has(properties::f_correlation_id))
        w.shortstr(p.correlation_id);
    if (p.has(properties::f_reply_to))
        w.shortstr(p.reply_to);
    if (p.has(properties::f_expiration))
        w.shortstr(p.expiration);
    if (p.has(properties::f_message_id))
        w.shortstr(p.message_id);
    if (p.has(properties::f_timestamp))
        w.u64(p.timestamp);
    if (p.has(properties::f_type))
        w.shortstr(p.type);
    if (p.has(properties::f_user_id))
        w.shortstr(p.user_id);
    if (p.has(properties::f_app_id))
        w.shortstr(p.app_id);
    if (p.has(properties::f_cluster_id))
        w.shortstr(p.cluster_id);
    return w.take();
}

bool read_content_header(std::string_view payload, content_header& h)
{
    reader r(payload);
    h.cls = r.u16();
    r.u16();   // weight, always 0
    h.body_size = r.u64();
    if (!r.ok())
        return false;
    h.props = r.rest();
    return h.props.size() >= 2;
}

std::string content_header_payload(uint64_t body_size, std::string_view props)
{
    writer w;
    w.u16(60).u16(0).u64(body_size);
    w.out().append(props.empty() ? std::string_view("\0\0", 2) : props);
    return w.take();
}

bool topic_matches(std::string_view pattern, std::string_view key)
{
    // Words of each, then a match where '#' may take none or more words: by the table of which word pairs agree.
    const auto words = [](std::string_view s) {
        std::vector<std::string_view> out;
        for (size_t at = 0; at <= s.size();)
        {
            const size_t dot = std::min(s.find('.', at), s.size());
            out.push_back(s.substr(at, dot - at));
            at = dot + 1;
        }
        return out;
    };
    const auto p = words(pattern), k = words(key);
    // can[i][j]: the first i words of the pattern match the first j of the key.
    std::vector<std::vector<char>> can(p.size() + 1, std::vector<char>(k.size() + 1, 0));
    can[0][0] = 1;
    for (size_t i = 1; i <= p.size(); ++i)
    {
        const std::string_view w = p[i - 1];
        if (w == "#")
            can[i][0] = can[i - 1][0];
        for (size_t j = 1; j <= k.size(); ++j)
        {
            if (w == "#")
                can[i][j] = can[i - 1][j] || can[i][j - 1];
            else if (w == "*" || w == k[j - 1])
                can[i][j] = can[i - 1][j - 1];
        }
    }
    return can[p.size()][k.size()] != 0;
}

}   // namespace socketley::amqp
