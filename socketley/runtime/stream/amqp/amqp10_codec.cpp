#include "amqp10_codec.h"

#include <cstring>

namespace socketley::amqp10
{

namespace
{
constexpr int max_depth = 32;
// A list, map or array may claim no more items than its bytes could hold (one byte each at least).
constexpr uint64_t max_items = 1u << 20;

uint64_t be(std::string_view in, size_t at, int n)
{
    uint64_t v = 0;
    for (int k = 0; k < n; ++k)
        v = v << 8 | static_cast<uint8_t>(in[at + static_cast<size_t>(k)]);
    return v;
}

void put_be(std::string& out, uint64_t v, int n)
{
    for (int k = n - 1; k >= 0; --k)
        out += static_cast<char>((v >> (8 * k)) & 0xff);
}

bool decode_as(uint8_t c, std::string_view in, size_t& at, value& out, int depth);

bool decode_at(std::string_view in, size_t& at, value& out, int depth)
{
    if (depth > max_depth || at >= in.size())
        return false;
    const uint8_t c = static_cast<uint8_t>(in[at++]);
    if (c == 0x00)
    {
        // A described value: its descriptor, then the value.
        out = value{};
        out.k = value::kind::described;
        out.items.resize(2);
        if (!decode_at(in, at, out.items[0], depth + 1) || !decode_at(in, at, out.items[1], depth + 1))
            return false;
        if (out.items[0].k == value::kind::ulong)
            out.u = out.items[0].u;
        return true;
    }
    return decode_as(c, in, at, out, depth);
}

bool fixed(std::string_view in, size_t& at, size_t n)
{
    if (in.size() - at < n)
        return false;
    return true;
}

bool decode_as(uint8_t c, std::string_view in, size_t& at, value& out, int depth)
{
    out = value{};
    using K = value::kind;
    const auto need = [&](size_t n) { return fixed(in, at, n); };
    switch (c)
    {
        case 0x40: out.k = K::null; return true;
        case 0x41: out.k = K::boolean; out.u = 1; return true;
        case 0x42: out.k = K::boolean; out.u = 0; return true;
        case 0x56:
            if (!need(1)) return false;
            out.k = K::boolean; out.u = in[at++] != 0; return true;
        case 0x50:
            if (!need(1)) return false;
            out.k = K::ubyte; out.u = static_cast<uint8_t>(in[at++]); return true;
        case 0x51:
            if (!need(1)) return false;
            out.k = K::byte; out.i = static_cast<int8_t>(in[at++]); return true;
        case 0x60:
            if (!need(2)) return false;
            out.k = K::ushort; out.u = be(in, at, 2); at += 2; return true;
        case 0x61:
            if (!need(2)) return false;
            out.k = K::short_; out.i = static_cast<int16_t>(be(in, at, 2)); at += 2; return true;
        case 0x43: out.k = K::uint; return true;
        case 0x52:
            if (!need(1)) return false;
            out.k = K::uint; out.u = static_cast<uint8_t>(in[at++]); return true;
        case 0x70:
            if (!need(4)) return false;
            out.k = K::uint; out.u = be(in, at, 4); at += 4; return true;
        case 0x44: out.k = K::ulong; return true;
        case 0x53:
            if (!need(1)) return false;
            out.k = K::ulong; out.u = static_cast<uint8_t>(in[at++]); return true;
        case 0x80:
            if (!need(8)) return false;
            out.k = K::ulong; out.u = be(in, at, 8); at += 8; return true;
        case 0x54:
            if (!need(1)) return false;
            out.k = K::int_; out.i = static_cast<int8_t>(in[at++]); return true;
        case 0x71:
            if (!need(4)) return false;
            out.k = K::int_; out.i = static_cast<int32_t>(be(in, at, 4)); at += 4; return true;
        case 0x55:
            if (!need(1)) return false;
            out.k = K::long_; out.i = static_cast<int8_t>(in[at++]); return true;
        case 0x81:
            if (!need(8)) return false;
            out.k = K::long_; out.i = static_cast<int64_t>(be(in, at, 8)); at += 8; return true;
        case 0x72:
        {
            if (!need(4)) return false;
            const auto bits = static_cast<uint32_t>(be(in, at, 4));
            float f;
            std::memcpy(&f, &bits, 4);
            out.k = K::float_; out.d = f; at += 4; return true;
        }
        case 0x82:
        {
            if (!need(8)) return false;
            const uint64_t bits = be(in, at, 8);
            std::memcpy(&out.d, &bits, 8);
            out.k = K::double_; at += 8; return true;
        }
        case 0x73:
            if (!need(4)) return false;
            out.k = K::char_; out.u = be(in, at, 4); at += 4; return true;
        case 0x83:
            if (!need(8)) return false;
            out.k = K::timestamp; out.i = static_cast<int64_t>(be(in, at, 8)); at += 8; return true;
        case 0x98:
            if (!need(16)) return false;
            out.k = K::uuid; out.s = std::string(in.substr(at, 16)); at += 16; return true;
        case 0x74: case 0x84: case 0x94:
        {
            const size_t n = c == 0x74 ? 4 : c == 0x84 ? 8 : 16;
            if (!need(n)) return false;
            out.k = K::decimal; out.s = std::string(in.substr(at, n)); at += n; return true;
        }
        case 0xa0: case 0xa1: case 0xa3: case 0xb0: case 0xb1: case 0xb3:
        {
            const int w = (c & 0xf0) == 0xa0 ? 1 : 4;
            if (!need(static_cast<size_t>(w))) return false;
            const uint64_t n = be(in, at, w);
            at += static_cast<size_t>(w);
            if (in.size() - at < n) return false;
            out.k = (c & 0x0f) == 0 ? K::binary : (c & 0x0f) == 1 ? K::string : K::symbol;
            out.s = std::string(in.substr(at, n));
            at += n;
            return true;
        }
        case 0x45: out.k = K::list; return true;
        case 0xc0: case 0xd0: case 0xc1: case 0xd1:
        {
            const int w = (c & 0xf0) == 0xc0 ? 1 : 4;
            if (!need(static_cast<size_t>(2 * w))) return false;
            const uint64_t size = be(in, at, w);
            const uint64_t count = be(in, at + static_cast<size_t>(w), w);
            at += static_cast<size_t>(w);
            if (size < static_cast<uint64_t>(w) || in.size() - at < size || count > max_items || count > size)
                return false;
            const size_t end = at + size;
            at += static_cast<size_t>(w);
            out.k = (c & 0x0f) == 0 ? K::list : K::map;
            if (out.k == K::map && count % 2)
                return false;
            std::string_view body = in.substr(0, end);
            for (uint64_t i = 0; i < count; ++i)
            {
                value item;
                if (!decode_at(body, at, item, depth + 1))
                    return false;
                out.items.push_back(std::move(item));
            }
            at = end;
            return true;
        }
        case 0xe0: case 0xf0:
        {
            const int w = c == 0xe0 ? 1 : 4;
            if (!need(static_cast<size_t>(2 * w))) return false;
            const uint64_t size = be(in, at, w);
            const uint64_t count = be(in, at + static_cast<size_t>(w), w);
            at += static_cast<size_t>(w);
            if (size < static_cast<uint64_t>(w) || in.size() - at < size || count > max_items || count > size)
                return false;
            const size_t end = at + size;
            at += static_cast<size_t>(w);
            std::string_view body = in.substr(0, end);
            if (at >= end)
            {
                if (count)
                    return false;
                out.k = K::array;
                return true;
            }
            // One constructor for every element; a described one names its descriptor first.
            value descriptor;
            bool described = false;
            uint8_t ec = static_cast<uint8_t>(body[at++]);
            if (ec == 0x00)
            {
                if (!decode_at(body, at, descriptor, depth + 1) || at >= end)
                    return false;
                described = true;
                ec = static_cast<uint8_t>(body[at++]);
            }
            out.k = K::array;
            for (uint64_t i = 0; i < count; ++i)
            {
                value item;
                if (!decode_as(ec, body, at, item, depth + 1))
                    return false;
                if (described)
                {
                    value d;
                    d.k = K::described;
                    d.items = {descriptor, std::move(item)};
                    if (descriptor.k == K::ulong)
                        d.u = descriptor.u;
                    item = std::move(d);
                }
                out.items.push_back(std::move(item));
            }
            at = end;
            return true;
        }
        default:
            return false;
    }
}

void encode_list_like(std::string& out, uint8_t small, uint8_t large, const std::vector<value>& items)
{
    std::string body;
    for (const auto& v : items)
        encode(body, v);
    if (body.size() + 1 <= 255 && items.size() <= 255)
    {
        out += static_cast<char>(small);
        out += static_cast<char>(body.size() + 1);
        out += static_cast<char>(items.size());
    }
    else
    {
        out += static_cast<char>(large);
        put_be(out, body.size() + 4, 4);
        put_be(out, items.size(), 4);
    }
    out += body;
}
}   // namespace

value value::described(uint64_t c, value inner)
{
    value v;
    v.k = kind::described;
    v.u = c;
    v.items = {ulong_v(c), std::move(inner)};
    return v;
}

uint64_t value::descriptor() const { return k == kind::described ? u : 0; }

const value& value::field(size_t n) const
{
    static const value none;
    const value& l = inner();
    return l.k == kind::list && n < l.items.size() ? l.items[n] : none;
}

bool value::numeric() const
{
    switch (k)
    {
        case kind::ubyte: case kind::ushort: case kind::uint: case kind::ulong: case kind::byte: case kind::short_:
        case kind::int_: case kind::long_: case kind::timestamp:
            return true;
        default:
            return false;
    }
}

uint64_t value::as_u() const
{
    switch (k)
    {
        case kind::ubyte: case kind::ushort: case kind::uint: case kind::ulong: case kind::char_:
            return u;
        case kind::byte: case kind::short_: case kind::int_: case kind::long_: case kind::timestamp:
            return static_cast<uint64_t>(i);
        default:
            return 0;
    }
}

int64_t value::as_i() const
{
    switch (k)
    {
        case kind::byte: case kind::short_: case kind::int_: case kind::long_: case kind::timestamp:
            return i;
        default:
            return static_cast<int64_t>(as_u());
    }
}

const value* value::get(std::string_view key) const
{
    const value& m = inner();
    if (m.k != kind::map)
        return nullptr;
    for (size_t j = 0; j + 1 < m.items.size(); j += 2)
        if ((m.items[j].k == kind::symbol || m.items[j].k == kind::string) && m.items[j].s == key)
            return &m.items[j + 1];
    return nullptr;
}

bool decode(std::string_view in, size_t& at, value& out) { return decode_at(in, at, out, 0); }

void encode(std::string& out, const value& v)
{
    using K = value::kind;
    switch (v.k)
    {
        case K::null: out += '\x40'; return;
        case K::boolean: out += v.u ? '\x41' : '\x42'; return;
        case K::ubyte: out += '\x50'; out += static_cast<char>(v.u); return;
        case K::byte: out += '\x51'; out += static_cast<char>(v.i); return;
        case K::ushort: out += '\x60'; put_be(out, v.u, 2); return;
        case K::short_: out += '\x61'; put_be(out, static_cast<uint64_t>(v.i), 2); return;
        case K::uint:
            if (v.u == 0)
                out += '\x43';
            else if (v.u < 256)
            {
                out += '\x52';
                out += static_cast<char>(v.u);
            }
            else
            {
                out += '\x70';
                put_be(out, v.u, 4);
            }
            return;
        case K::ulong:
            if (v.u == 0)
                out += '\x44';
            else if (v.u < 256)
            {
                out += '\x53';
                out += static_cast<char>(v.u);
            }
            else
            {
                out += static_cast<char>(0x80);
                put_be(out, v.u, 8);
            }
            return;
        case K::int_:
            if (v.i >= -128 && v.i <= 127)
            {
                out += '\x54';
                out += static_cast<char>(v.i);
            }
            else
            {
                out += '\x71';
                put_be(out, static_cast<uint64_t>(v.i), 4);
            }
            return;
        case K::long_:
            if (v.i >= -128 && v.i <= 127)
            {
                out += '\x55';
                out += static_cast<char>(v.i);
            }
            else
            {
                out += static_cast<char>(0x81);
                put_be(out, static_cast<uint64_t>(v.i), 8);
            }
            return;
        case K::float_:
        {
            const float f = static_cast<float>(v.d);
            uint32_t bits;
            std::memcpy(&bits, &f, 4);
            out += '\x72';
            put_be(out, bits, 4);
            return;
        }
        case K::double_:
        {
            uint64_t bits;
            std::memcpy(&bits, &v.d, 8);
            out += static_cast<char>(0x82);
            put_be(out, bits, 8);
            return;
        }
        case K::char_: out += '\x73'; put_be(out, v.u, 4); return;
        case K::timestamp: out += static_cast<char>(0x83); put_be(out, static_cast<uint64_t>(v.i), 8); return;
        case K::uuid:
            out += static_cast<char>(0x98);
            out += v.s.substr(0, 16);
            out.append(16 - std::min<size_t>(16, v.s.size()), '\0');
            return;
        case K::decimal:
            out += static_cast<char>(v.s.size() == 4 ? 0x74 : v.s.size() == 8 ? 0x84 : 0x94);
            out += v.s;
            return;
        case K::binary: case K::string: case K::symbol:
        {
            const uint8_t low = v.k == K::binary ? 0 : v.k == K::string ? 1 : 3;
            if (v.s.size() <= 255)
            {
                out += static_cast<char>(0xa0 | low);
                out += static_cast<char>(v.s.size());
            }
            else
            {
                out += static_cast<char>(0xb0 | low);
                put_be(out, v.s.size(), 4);
            }
            out += v.s;
            return;
        }
        case K::list:
            if (v.items.empty())
            {
                out += '\x45';
                return;
            }
            return encode_list_like(out, 0xc0, 0xd0, v.items);
        case K::map:
            return encode_list_like(out, 0xc1, 0xd1, v.items);
        case K::array:
        {
            // An array of symbols (capabilities, mechanisms), the one kind a broker sends.
            std::string body;
            bool big = false;
            for (const auto& it : v.items)
                big = big || it.s.size() > 255;
            body += static_cast<char>(big ? 0xb3 : 0xa3);
            for (const auto& it : v.items)
            {
                if (big)
                    put_be(body, it.s.size(), 4);
                else
                    body += static_cast<char>(it.s.size());
                body += it.s;
            }
            out += static_cast<char>(0xf0);
            put_be(out, body.size() + 4, 4);
            put_be(out, v.items.size(), 4);
            out += body;
            return;
        }
        case K::described:
            out += '\0';
            if (v.items.size() == 2)
            {
                encode(out, v.items[0]);
                encode(out, v.items[1]);
            }
            else
            {
                encode(out, value::ulong_v(v.u));
                out += '\x40';
            }
            return;
    }
}

int read_frame(std::string_view in, uint32_t max, frame& f, size_t& used)
{
    if (in.size() < 8)
        return 0;
    const uint64_t size = be(in, 0, 4);
    const uint8_t doff = static_cast<uint8_t>(in[4]);
    if (size < 8 || size > max || doff < 2 || static_cast<uint64_t>(doff) * 4 > size)
        return -1;
    if (in.size() < size)
        return 0;
    f.type = static_cast<uint8_t>(in[5]);
    f.channel = static_cast<uint16_t>(be(in, 6, 2));
    f.body = in.substr(static_cast<size_t>(doff) * 4, size - static_cast<size_t>(doff) * 4);
    used = size;
    return 1;
}

void put_frame(std::string& out, uint8_t type, uint16_t channel, std::string_view body)
{
    put_be(out, body.size() + 8, 4);
    out += '\x02';
    out += static_cast<char>(type);
    put_be(out, channel, 2);
    out += body;
}

}   // namespace socketley::amqp10
