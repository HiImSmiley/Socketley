#include "my_binlog.h"

#include <cmath>
#include <cstdio>
#include <cstring>

#include "../json/json_escape.h"
#include "../util/base64.h"
#include "../util/byte_codec.h"
#include "../util/civil_time.h"
#include "../util/crc.h"
#include "my_gtid.h"

namespace socketley::sql::my::binlog
{

namespace
{

inline uint8_t u8(std::string_view s, size_t i) { return static_cast<uint8_t>(s[i]); }

uint64_t le(std::string_view s, size_t at, int n)
{
    uint64_t v = 0;
    for (int i = 0; i < n; ++i)
        v |= static_cast<uint64_t>(u8(s, at + i)) << (8 * i);
    return v;
}

uint64_t be(std::string_view s, size_t at, int n)
{
    uint64_t v = 0;
    for (int i = 0; i < n; ++i)
        v = v << 8 | u8(s, at + i);
    return v;
}

bool fits(std::string_view s, size_t at, size_t n) { return at <= s.size() && s.size() - at >= n; }

void two(std::string& out, unsigned v)
{
    out += static_cast<char>('0' + v / 10 % 10);
    out += static_cast<char>('0' + v % 10);
}

void frac(std::string& out, uint32_t usec, unsigned fsp)
{
    if (fsp == 0)
        return;
    char b[8];
    std::snprintf(b, sizeof b, "%06u", usec % 1000000);
    out += '.';
    out.append(b, fsp > 6 ? 6 : fsp);
}

void ymd(std::string& out, unsigned y, unsigned m, unsigned d)
{
    char b[8];
    std::snprintf(b, sizeof b, "%04u-", y % 10000);
    out += b;
    two(out, m);
    out += '-';
    two(out, d);
}

void hms(std::string& out, unsigned h, unsigned m, unsigned s)
{
    two(out, h);
    out += ':';
    two(out, m);
    out += ':';
    two(out, s);
}

// The fractional seconds that follow a temporal value of `fsp` digits, as microseconds.
bool frac_of(std::string_view in, size_t at, unsigned fsp, uint32_t& usec, size_t& n)
{
    n = (fsp + 1) / 2;
    if (!fits(in, at, n))
        return false;
    const uint64_t v = be(in, at, static_cast<int>(n));
    usec = static_cast<uint32_t>(n == 1 ? v * 10000 : n == 2 ? v * 100 : v);
    return true;
}

bool numeric(field_type t)
{
    return t == field_type::tiny || t == field_type::short_ || t == field_type::int24 || t == field_type::long_ ||
           t == field_type::longlong || t == field_type::newdecimal || t == field_type::decimal ||
           t == field_type::float_ || t == field_type::double_;
}

bool character(field_type t)
{
    return t == field_type::string || t == field_type::var_string || t == field_type::varchar ||
           t == field_type::blob || t == field_type::tiny_blob || t == field_type::medium_blob ||
           t == field_type::long_blob;
}

// How many bytes of TABLE_MAP's metadata block a column of type `t` takes.
int meta_bytes(field_type t)
{
    switch (t)
    {
    case field_type::float_:
    case field_type::double_:
    case field_type::blob:
    case field_type::tiny_blob:
    case field_type::medium_blob:
    case field_type::long_blob:
    case field_type::geometry:
    case field_type::json:
    case field_type::timestamp2:
    case field_type::datetime2:
    case field_type::time2:
    case field_type::vector:
        return 1;
    case field_type::varchar:
    case field_type::bit:
    case field_type::newdecimal:
    case field_type::var_string:
    case field_type::string:
    case field_type::enum_:
    case field_type::set:
        return 2;
    default:
        return 0;
    }
}

constexpr int dig2bytes[10] = {0, 1, 1, 2, 2, 3, 3, 4, 4, 4};

// MySQL's packed DECIMAL(precision, scale) as its digits.
int64_t decimal_json(uint8_t precision, uint8_t scale, std::string_view in, std::string& out)
{
    if (precision == 0 || precision > 65 || scale > 30 || scale > precision)
        return -1;
    const int intg = precision - scale;
    const int intg0 = intg / 9, intg0x = intg % 9, frac0 = scale / 9, frac0x = scale % 9;
    const size_t size = static_cast<size_t>(intg0 * 4 + dig2bytes[intg0x] + frac0 * 4 + dig2bytes[frac0x]);
    if (in.size() < size)
        return -1;
    std::string b(in.substr(0, size));
    const bool positive = static_cast<uint8_t>(b[0]) & 0x80;
    b[0] = static_cast<char>(b[0] ^ 0x80);
    if (!positive)
        for (char& c : b)
            c = static_cast<char>(~c);
    std::string digits;
    size_t at = 0;
    const auto group = [&](int bytes, int width) {
        const uint64_t v = be(b, at, bytes);
        at += static_cast<size_t>(bytes);
        char t[16];
        std::snprintf(t, sizeof t, "%0*llu", width, static_cast<unsigned long long>(v));
        digits += t;
    };
    if (intg0x)
        group(dig2bytes[intg0x], intg0x);
    for (int i = 0; i < intg0; ++i)
        group(4, 9);
    std::string fraction;
    std::swap(digits, fraction);
    std::string whole = fraction;
    fraction.clear();
    digits.clear();
    for (int i = 0; i < frac0; ++i)
        group(4, 9);
    if (frac0x)
        group(dig2bytes[frac0x], frac0x);
    fraction = digits;
    // Leading zeros of the integer part go, one is kept.
    size_t z = 0;
    while (z + 1 < whole.size() && whole[z] == '0')
        ++z;
    whole.erase(0, z);
    if (whole.empty())
        whole = "0";
    std::string text = positive ? "" : "-";
    text += whole;
    if (scale > 0)
        text += "." + fraction;
    json::quote_into(out, text);
    return static_cast<int64_t>(size);
}

void number_json(std::string& out, double d, bool single)
{
    if (!std::isfinite(d))
    {
        out += "null";
        return;
    }
    char b[40];
    std::snprintf(b, sizeof b, single ? "%.9g" : "%.17g", d);
    out += b;
}

// ---- MySQL's binary JSON ----

bool json_value(std::string_view doc, uint8_t type, size_t at, std::string& out, int depth);

bool json_inline(uint8_t type, bool large)
{
    return type == 0x04 || type == 0x05 || type == 0x06 || (large && (type == 0x07 || type == 0x08));
}

// The variable-length length of a JSON string: seven bits a byte, low first, at most five bytes.
bool json_length(std::string_view doc, size_t& at, uint64_t& len)
{
    len = 0;
    for (int i = 0; i < 5; ++i)
    {
        if (at >= doc.size())
            return false;
        const uint8_t b = u8(doc, at++);
        len |= static_cast<uint64_t>(b & 0x7f) << (7 * i);
        if (!(b & 0x80))
            return true;
    }
    return false;
}

bool json_container(std::string_view doc, size_t at, bool object, bool large, std::string& out, int depth)
{
    const int w = large ? 4 : 2;
    const std::string_view c = doc.substr(std::min(at, doc.size()));
    if (!fits(c, 0, static_cast<size_t>(2 * w)))
        return false;
    const uint64_t count = le(c, 0, w), size = le(c, w, w);
    if (size > c.size() || count > size)
        return false;
    const std::string_view body = c.substr(0, size);
    const size_t key_entry = static_cast<size_t>(w + 2), value_entry = static_cast<size_t>(1 + w);
    size_t pos = static_cast<size_t>(2 * w);
    out += object ? '{' : '[';
    const size_t keys_at = pos;
    const size_t values_at = keys_at + (object ? count * key_entry : 0);
    if (!fits(body, values_at, count * value_entry))
        return false;
    for (uint64_t i = 0; i < count; ++i)
    {
        if (i)
            out += ',';
        if (object)
        {
            const size_t k = keys_at + i * key_entry;
            const uint64_t koff = le(body, k, w), klen = le(body, k + w, 2);
            if (!fits(body, koff, klen))
                return false;
            json::quote_into(out, body.substr(koff, klen));
            out += ':';
        }
        const size_t v = values_at + i * value_entry;
        const uint8_t t = u8(body, v);
        if (json_inline(t, large))
        {
            // The value sits in the entry itself.
            if (!json_value(body.substr(v + 1, w), t, 0, out, depth + 1))
                return false;
        }
        else
        {
            const uint64_t off = le(body, v + 1, w);
            if (off >= body.size() || !json_value(body, t, off, out, depth + 1))
                return false;
        }
    }
    out += object ? '}' : ']';
    return true;
}

bool json_value(std::string_view doc, uint8_t type, size_t at, std::string& out, int depth)
{
    if (depth > 100)
        return false;
    switch (type)
    {
    case 0x00: return json_container(doc, at, true, false, out, depth);
    case 0x01: return json_container(doc, at, true, true, out, depth);
    case 0x02: return json_container(doc, at, false, false, out, depth);
    case 0x03: return json_container(doc, at, false, true, out, depth);
    case 0x04:
        if (!fits(doc, at, 1))
            return false;
        out += u8(doc, at) == 0 ? "null" : u8(doc, at) == 1 ? "true" : "false";
        return u8(doc, at) <= 2;
    case 0x05:
    case 0x06:
        if (!fits(doc, at, 2))
            return false;
        out += type == 0x05 ? std::to_string(static_cast<int16_t>(le(doc, at, 2))) : std::to_string(le(doc, at, 2));
        return true;
    case 0x07:
    case 0x08:
        if (!fits(doc, at, 4))
            return false;
        out += type == 0x07 ? std::to_string(static_cast<int32_t>(le(doc, at, 4))) : std::to_string(le(doc, at, 4));
        return true;
    case 0x09:
    case 0x0a:
        if (!fits(doc, at, 8))
            return false;
        out += type == 0x09 ? std::to_string(static_cast<int64_t>(le(doc, at, 8))) : std::to_string(le(doc, at, 8));
        return true;
    case 0x0b:
    {
        if (!fits(doc, at, 8))
            return false;
        const uint64_t x = le(doc, at, 8);
        double d;
        std::memcpy(&d, &x, 8);
        number_json(out, d, false);
        return true;
    }
    case 0x0c:
    {
        uint64_t len = 0;
        size_t p = at;
        if (!json_length(doc, p, len) || !fits(doc, p, len))
            return false;
        json::quote_into(out, doc.substr(p, len));
        return true;
    }
    case 0x0f:
    {
        // An opaque value: its column type, then its bytes; a DECIMAL as its number, a temporal as its text.
        if (!fits(doc, at, 1))
            return false;
        const auto ft = static_cast<field_type>(u8(doc, at));
        uint64_t len = 0;
        size_t p = at + 1;
        if (!json_length(doc, p, len) || !fits(doc, p, len))
            return false;
        const std::string_view v = doc.substr(p, len);
        if (ft == field_type::newdecimal && v.size() >= 2)
        {
            std::string q;
            if (decimal_json(u8(v, 0), u8(v, 1), v.substr(2), q) == static_cast<int64_t>(v.size() - 2))
            {
                out.append(q.substr(1, q.size() - 2));   // a JSON number, not the string a column's DECIMAL is
                return true;
            }
        }
        if ((ft == field_type::datetime || ft == field_type::timestamp || ft == field_type::date ||
             ft == field_type::time) && v.size() == 8)
        {
            // MySQL's packed temporal: the integer part above 24 bits of fraction.
            const auto packed = static_cast<int64_t>(le(v, 0, 8));
            std::string t;
            if (packed < 0)
                t += '-';
            const uint64_t mag = packed < 0 ? 0 - static_cast<uint64_t>(packed) : static_cast<uint64_t>(packed);
            const uint32_t usec = static_cast<uint32_t>(mag % (1 << 24));
            const auto ip = static_cast<int64_t>(mag >> 24);
            if (ft == field_type::time)
            {
                const int64_t h = ip;
                two(t, static_cast<unsigned>((h >> 12) % (1 << 10)));
                t += ':';
                two(t, static_cast<unsigned>((h >> 6) % 64));
                t += ':';
                two(t, static_cast<unsigned>(h % 64));
            }
            else
            {
                const int64_t ymdv = ip >> 17, ym = ymdv >> 5, hm = ip % (1 << 17);
                ymd(t, static_cast<unsigned>(ym / 13), static_cast<unsigned>(ym % 13), static_cast<unsigned>(ymdv % 32));
                if (ft != field_type::date)
                {
                    t += ' ';
                    hms(t, static_cast<unsigned>(hm >> 12), static_cast<unsigned>((hm >> 6) % 64),
                        static_cast<unsigned>(hm % 64));
                }
            }
            if (usec && ft != field_type::date)
                frac(t, usec, 6);
            json::quote_into(out, t);
            return true;
        }
        json::quote_into(out, base64::encode(v));
        return true;
    }
    default:
        return false;
    }
}

}   // namespace

bool binary_json(std::string_view in, std::string& out)
{
    // An empty value is the JSON null MySQL writes for a column set to NULL inside a document's update.
    if (in.empty())
    {
        out += "null";
        return true;
    }
    return json_value(in.substr(1), u8(in, 0), 0, out, 0);
}

// ---- Events ----

bool read_header(std::string_view ev, header& out)
{
    if (ev.size() < header_bytes)
        return false;
    out.timestamp = static_cast<uint32_t>(le(ev, 0, 4));
    out.type = static_cast<event>(u8(ev, 4));
    out.server_id = static_cast<uint32_t>(le(ev, 5, 4));
    out.size = static_cast<uint32_t>(le(ev, 9, 4));
    out.next_pos = static_cast<uint32_t>(le(ev, 13, 4));
    out.flags = static_cast<uint16_t>(le(ev, 17, 2));
    return out.size >= header_bytes && out.size <= ev.size();
}

bool read_format(std::string_view ev, format& out, std::string& why)
{
    header h;
    if (!read_header(ev, h) || h.type != event::format_description)
    {
        why = "not a format description";
        return false;
    }
    const std::string_view b = ev.substr(header_bytes, h.size - header_bytes);
    if (b.size() < 2 + 50 + 4 + 1)
    {
        why = "a format description cut short";
        return false;
    }
    out.binlog_version = static_cast<uint16_t>(le(b, 0, 2));
    const std::string_view v = b.substr(2, 50);
    out.server_version.assign(v.substr(0, v.find('\0')));
    out.header_length = u8(b, 56);
    std::string_view rest = b.substr(57);
    // Servers since MySQL 5.6.1 and MariaDB 5.3 end it in the checksum algorithm and its own CRC-32.
    if (rest.size() >= 5)
    {
        const uint8_t alg = u8(rest, rest.size() - 5);
        out.crc32 = alg == 1;
        if (alg <= 1)
            rest.remove_suffix(5);
    }
    out.post_header.assign(rest.begin(), rest.end());
    if (out.binlog_version != 4 || out.header_length < header_bytes)
    {
        why = "a binlog of version " + std::to_string(out.binlog_version) + ", not 4";
        return false;
    }
    // Its checksum was taken with LOG_EVENT_BINLOG_IN_USE_F clear, which a file still written to carries.
    std::string copy(ev.substr(0, h.size - 4));
    copy[17] = static_cast<char>(copy[17] & ~1);
    if (out.crc32 && crc::crc32(std::string_view(copy)) != static_cast<uint32_t>(le(ev, h.size - 4, 4)))
    {
        why = "the format description's checksum does not match";
        return false;
    }
    return true;
}

bool body_of(std::string_view ev, const format& f, std::string_view& body, std::string& why)
{
    header h;
    if (!read_header(ev, h))
    {
        why = "an event cut short";
        return false;
    }
    size_t end = h.size;
    if (f.crc32)
    {
        if (end < f.header_length + 4u)
        {
            why = "an event shorter than its checksum";
            return false;
        }
        end -= 4;
        if (crc::crc32(ev.substr(0, end)) != static_cast<uint32_t>(le(ev, end, 4)))
        {
            why = "an event's checksum does not match";
            return false;
        }
    }
    if (end < f.header_length)
    {
        why = "an event shorter than its header";
        return false;
    }
    body = ev.substr(f.header_length, end - f.header_length);
    return true;
}

bool read_rotate(std::string_view body, rotate& out)
{
    if (body.size() < 8)
        return false;
    out.position = le(body, 0, 8);
    out.file = body.substr(8);
    return true;
}

bool read_query(std::string_view body, const format& f, query& out)
{
    const size_t post = f.post_header_of(event::query) ? f.post_header_of(event::query) : 13;
    if (post < 13 || body.size() < post)
        return false;
    out.thread_id = static_cast<uint32_t>(le(body, 0, 4));
    const size_t db_len = u8(body, 8);
    out.error_code = static_cast<uint16_t>(le(body, 9, 2));
    const size_t status_len = le(body, 11, 2);
    size_t at = post + status_len;
    if (!fits(body, at, db_len + 1))
        return false;
    out.schema = body.substr(at, db_len);
    at += db_len + 1;
    out.text = body.substr(at);
    return true;
}

bool read_xid(std::string_view body, uint64_t& xid)
{
    if (body.size() < 8)
        return false;
    xid = le(body, 0, 8);
    return true;
}

bool read_gtid(std::string_view body, std::string& uuid, uint64_t& seq)
{
    if (body.size() < 25)
        return false;
    static const char* hexd = "0123456789abcdef";
    uuid.clear();
    for (int i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            uuid += '-';
        const uint8_t b = u8(body, 1 + i);
        uuid += hexd[b >> 4];
        uuid += hexd[b & 15];
    }
    seq = le(body, 17, 8);
    return true;
}

bool read_mariadb_gtid(std::string_view body, mariadb_gtid_event& out)
{
    if (body.size() < 13)
        return false;
    out.seq = le(body, 0, 8);
    out.domain = static_cast<uint32_t>(le(body, 8, 4));
    out.flags = u8(body, 12);
    return true;
}

bool read_annotate(std::string_view body, event e, std::string_view& text)
{
    if (e == event::annotate_rows)
    {
        text = body;
        return true;
    }
    if (e == event::rows_query && !body.empty())
    {
        text = body.substr(1);
        return true;
    }
    return false;
}

bool read_table_map(std::string_view body, const format& f, table& out, std::string& why)
{
    out = table{};
    const size_t post = f.post_header_of(event::table_map) == 6 ? 6 : 8;
    if (body.size() < post)
    {
        why = "a TABLE_MAP cut short";
        return false;
    }
    out.id = le(body, 0, post == 6 ? 4 : 6);
    size_t at = post;
    const auto name = [&](std::string& s) {
        if (!fits(body, at, 1))
            return false;
        const size_t n = u8(body, at++);
        if (!fits(body, at, n + 1))
            return false;
        s.assign(body.substr(at, n));
        at += n + 1;
        return true;
    };
    uint64_t n = 0;
    if (!name(out.schema) || !name(out.name) || !read_lenenc(body, at, n) || n > 4096 || !fits(body, at, n))
    {
        why = "a TABLE_MAP's names or column count are cut short";
        return false;
    }
    out.columns.resize(n);
    for (size_t i = 0; i < n; ++i)
        out.columns[i].type = static_cast<field_type>(u8(body, at + i));
    at += n;
    uint64_t meta_len = 0;
    if (!read_lenenc(body, at, meta_len) || !fits(body, at, meta_len))
    {
        why = "a TABLE_MAP's metadata is cut short";
        return false;
    }
    const std::string_view meta = body.substr(at, meta_len);
    at += meta_len;
    size_t m = 0;
    for (column& c : out.columns)
    {
        const int k = meta_bytes(c.type);
        if (!fits(meta, m, static_cast<size_t>(k)))
        {
            why = "a TABLE_MAP's metadata is shorter than its columns";
            return false;
        }
        if (k == 1)
            c.meta = u8(meta, m);
        else if (k == 2)
            c.meta = c.type == field_type::string ? static_cast<uint16_t>(u8(meta, m) << 8 | u8(meta, m + 1))
                                                  : static_cast<uint16_t>(le(meta, m, 2));
        m += static_cast<size_t>(k);
        // ENUM and SET are written as STRING with their real type in the metadata.
        if (c.type == field_type::string && ((c.meta >> 8) == static_cast<uint8_t>(field_type::enum_) ||
                                             (c.meta >> 8) == static_cast<uint8_t>(field_type::set)))
            c.type = static_cast<field_type>(c.meta >> 8);
    }
    if (!fits(body, at, (n + 7) / 8))
    {
        why = "a TABLE_MAP's null bitmap is cut short";
        return false;
    }
    for (size_t i = 0; i < n; ++i)
        out.columns[i].nullable = u8(body, at + i / 8) >> (i % 8) & 1;
    at += (n + 7) / 8;
    // The optional metadata of binlog_row_metadata (MINIMAL or FULL): type, length, value.
    while (at < body.size())
    {
        const uint8_t type = u8(body, at++);
        uint64_t len = 0;
        if (!read_lenenc(body, at, len) || !fits(body, at, len))
        {
            why = "a TABLE_MAP's optional metadata is cut short";
            return false;
        }
        const std::string_view v = body.substr(at, len);
        at += len;
        size_t p = 0;
        switch (type)
        {
        case 1:   // SIGNEDNESS: a bit a numeric column, the highest first
        {
            size_t k = 0;
            for (column& c : out.columns)
                if (numeric(c.type))
                {
                    if (k / 8 < v.size())
                        c.is_unsigned = u8(v, k / 8) >> (7 - k % 8) & 1;
                    ++k;
                }
            break;
        }
        case 2:   // DEFAULT_CHARSET: the charset of the character columns, then the exceptions by index
        {
            uint64_t def = 0;
            if (!read_lenenc(v, p, def))
                break;
            for (column& c : out.columns)
                if (character(c.type))
                    c.charset = static_cast<uint16_t>(def);
            std::vector<size_t> chars;
            for (size_t i = 0; i < out.columns.size(); ++i)
                if (character(out.columns[i].type))
                    chars.push_back(i);
            uint64_t idx = 0, cs = 0;
            while (p < v.size() && read_lenenc(v, p, idx) && read_lenenc(v, p, cs))
                if (idx < chars.size())
                    out.columns[chars[idx]].charset = static_cast<uint16_t>(cs);
            break;
        }
        case 3:   // COLUMN_CHARSET: one a character column
        {
            uint64_t cs = 0;
            for (column& c : out.columns)
                if (character(c.type) && p < v.size() && read_lenenc(v, p, cs))
                    c.charset = static_cast<uint16_t>(cs);
            break;
        }
        case 4:   // COLUMN_NAME
        {
            std::string_view s;
            for (column& c : out.columns)
                if (p < v.size() && read_lenenc_str(v, p, s, 1024))
                    c.name.assign(s);
            break;
        }
        case 5:   // SET_STR_VALUE
        case 6:   // ENUM_STR_VALUE
        {
            const field_type want = type == 5 ? field_type::set : field_type::enum_;
            for (column& c : out.columns)
            {
                if (c.type != want)
                    continue;
                uint64_t count = 0;
                if (!read_lenenc(v, p, count) || count > 65535)
                    break;
                for (uint64_t i = 0; i < count; ++i)
                {
                    std::string_view s;
                    if (!read_lenenc_str(v, p, s, 1024))
                        break;
                    c.enum_values.emplace_back(s);
                }
            }
            break;
        }
        case 8:   // SIMPLE_PRIMARY_KEY
        {
            uint64_t idx = 0;
            while (p < v.size() && read_lenenc(v, p, idx))
                if (idx < out.columns.size())
                    out.columns[idx].key = true;
            break;
        }
        case 9:   // PRIMARY_KEY_WITH_PREFIX
        {
            uint64_t idx = 0, prefix = 0;
            while (p < v.size() && read_lenenc(v, p, idx) && read_lenenc(v, p, prefix))
                if (idx < out.columns.size())
                    out.columns[idx].key = true;
            break;
        }
        default:
            break;
        }
    }
    return true;
}

bool is_rows(event e)
{
    return e == event::write_rows || e == event::update_rows || e == event::delete_rows ||
           e == event::write_rows_v1 || e == event::update_rows_v1 || e == event::delete_rows_v1;
}

bool rows_table_id(std::string_view body, event e, const format& f, uint64_t& id)
{
    const size_t post = f.post_header_of(e) == 6 ? 6 : 8;
    if (body.size() < post)
        return false;
    id = le(body, 0, post == 6 ? 4 : 6);
    return true;
}

int64_t value_json(const column& c, std::string_view in, std::string& out)
{
    const auto need = [&](size_t n) { return in.size() >= n; };
    const auto bytes_value = [&](std::string_view v) {
        if (c.charset == 63)
            json::quote_into(out, base64::encode(v));
        else
            json::quote_into(out, v);
    };
    switch (c.type)
    {
    case field_type::tiny:
        if (!need(1))
            return -1;
        out += c.is_unsigned ? std::to_string(u8(in, 0)) : std::to_string(static_cast<int8_t>(u8(in, 0)));
        return 1;
    case field_type::short_:
        if (!need(2))
            return -1;
        out += c.is_unsigned ? std::to_string(le(in, 0, 2)) : std::to_string(static_cast<int16_t>(le(in, 0, 2)));
        return 2;
    case field_type::int24:
    {
        if (!need(3))
            return -1;
        const uint32_t v = static_cast<uint32_t>(le(in, 0, 3));
        out += c.is_unsigned ? std::to_string(v) : std::to_string(static_cast<int32_t>(v << 8) >> 8);
        return 3;
    }
    case field_type::long_:
        if (!need(4))
            return -1;
        out += c.is_unsigned ? std::to_string(le(in, 0, 4)) : std::to_string(static_cast<int32_t>(le(in, 0, 4)));
        return 4;
    case field_type::longlong:
        if (!need(8))
            return -1;
        out += c.is_unsigned ? std::to_string(le(in, 0, 8)) : std::to_string(static_cast<int64_t>(le(in, 0, 8)));
        return 8;
    case field_type::float_:
    {
        if (!need(4))
            return -1;
        const uint32_t x = static_cast<uint32_t>(le(in, 0, 4));
        float v;
        std::memcpy(&v, &x, 4);
        number_json(out, v, true);
        return 4;
    }
    case field_type::double_:
    {
        if (!need(8))
            return -1;
        const uint64_t x = le(in, 0, 8);
        double v;
        std::memcpy(&v, &x, 8);
        number_json(out, v, false);
        return 8;
    }
    case field_type::year:
        if (!need(1))
            return -1;
        out += std::to_string(u8(in, 0) ? 1900 + u8(in, 0) : 0);
        return 1;
    case field_type::newdecimal:
        return decimal_json(static_cast<uint8_t>(c.meta & 0xff), static_cast<uint8_t>(c.meta >> 8), in, out);
    case field_type::date:
    case field_type::newdate:
    {
        if (!need(3))
            return -1;
        const uint32_t v = static_cast<uint32_t>(le(in, 0, 3));
        std::string s;
        ymd(s, v >> 9, (v >> 5) & 15, v & 31);
        json::quote_into(out, s);
        return 3;
    }
    case field_type::datetime2:
    {
        if (!need(5))
            return -1;
        const int64_t packed = static_cast<int64_t>(be(in, 0, 5)) - 0x8000000000LL;
        uint32_t usec = 0;
        size_t fn = 0;
        if (!frac_of(in, 5, c.meta, usec, fn))
            return -1;
        const int64_t ymdv = packed >> 17, ym = ymdv >> 5, t = packed % (1 << 17);
        std::string s;
        ymd(s, static_cast<unsigned>(ym / 13), static_cast<unsigned>(ym % 13), static_cast<unsigned>(ymdv % 32));
        s += ' ';
        hms(s, static_cast<unsigned>(t >> 12), static_cast<unsigned>((t >> 6) % 64), static_cast<unsigned>(t % 64));
        frac(s, usec, c.meta);
        json::quote_into(out, s);
        return static_cast<int64_t>(5 + fn);
    }
    case field_type::timestamp2:
    {
        if (!need(4))
            return -1;
        const int64_t secs = static_cast<int64_t>(be(in, 0, 4));
        uint32_t usec = 0;
        size_t fn = 0;
        if (!frac_of(in, 4, c.meta, usec, fn))
            return -1;
        // In UTC, as Debezium's ZonedTimestamp has it.
        const civil::utc_fields u = civil::utc_of(secs * 1000);
        std::string s;
        ymd(s, static_cast<unsigned>(u.year), u.month, u.day);
        s += 'T';
        hms(s, u.hour, u.minute, u.second);
        frac(s, usec, c.meta);
        s += 'Z';
        json::quote_into(out, s);
        return static_cast<int64_t>(4 + fn);
    }
    case field_type::time2:
    {
        const unsigned fsp = c.meta;
        const size_t n = 3 + (fsp + 1) / 2;
        if (!need(n))
            return -1;
        int64_t packed = 0;
        // As MySQL's my_time_packed_from_binary: the integer part, then the fraction with its own sign rules.
        if (fsp == 0)
            packed = (static_cast<int64_t>(be(in, 0, 3)) - 0x800000) * (1 << 24);
        else if (fsp <= 2)
        {
            int64_t ip = static_cast<int64_t>(be(in, 0, 3)) - 0x800000;
            int64_t fr = u8(in, 3);
            if (ip < 0 && fr)
            {
                ++ip;
                fr -= 0x100;
            }
            packed = ip * (1 << 24) + fr * 10000;
        }
        else if (fsp <= 4)
        {
            int64_t ip = static_cast<int64_t>(be(in, 0, 3)) - 0x800000;
            int64_t fr = static_cast<int64_t>(be(in, 3, 2));
            if (ip < 0 && fr)
            {
                ++ip;
                fr -= 0x10000;
            }
            packed = ip * (1 << 24) + fr * 100;
        }
        else
            packed = static_cast<int64_t>(be(in, 0, 6)) - 0x800000000000LL;
        std::string s;
        if (packed < 0)
        {
            s += '-';
            packed = -packed;
        }
        const int64_t h = packed >> 24;
        const unsigned hour = static_cast<unsigned>((h >> 12) % (1 << 10));
        if (hour >= 100)
            s += std::to_string(hour);
        else
            two(s, hour);
        s += ':';
        two(s, static_cast<unsigned>((h >> 6) % 64));
        s += ':';
        two(s, static_cast<unsigned>(h % 64));
        frac(s, static_cast<uint32_t>(packed % (1 << 24)), fsp);
        json::quote_into(out, s);
        return static_cast<int64_t>(n);
    }
    case field_type::timestamp:
    {
        if (!need(4))
            return -1;
        const civil::utc_fields u = civil::utc_of(static_cast<int64_t>(le(in, 0, 4)) * 1000);
        std::string s;
        ymd(s, static_cast<unsigned>(u.year), u.month, u.day);
        s += 'T';
        hms(s, u.hour, u.minute, u.second);
        s += 'Z';
        json::quote_into(out, s);
        return 4;
    }
    case field_type::datetime:
    {
        if (!need(8))
            return -1;
        const uint64_t v = le(in, 0, 8);
        std::string s;
        ymd(s, static_cast<unsigned>(v / 10000000000ULL), static_cast<unsigned>(v / 100000000 % 100),
            static_cast<unsigned>(v / 1000000 % 100));
        s += ' ';
        hms(s, static_cast<unsigned>(v / 10000 % 100), static_cast<unsigned>(v / 100 % 100),
            static_cast<unsigned>(v % 100));
        json::quote_into(out, s);
        return 8;
    }
    case field_type::time:
    {
        if (!need(3))
            return -1;
        const uint32_t v = static_cast<uint32_t>(le(in, 0, 3));
        std::string s;
        hms(s, v / 10000, v / 100 % 100, v % 100);
        json::quote_into(out, s);
        return 3;
    }
    case field_type::varchar:
    case field_type::var_string:
    case field_type::string:
    {
        size_t max_len = c.meta;
        if (c.type == field_type::string)
            max_len = (((c.meta >> 4) & 0x300) ^ 0x300) + (c.meta & 0xff);
        const size_t prefix = max_len < 256 ? 1 : 2;
        if (!need(prefix))
            return -1;
        const size_t len = static_cast<size_t>(le(in, 0, static_cast<int>(prefix)));
        if (!need(prefix + len))
            return -1;
        bytes_value(in.substr(prefix, len));
        return static_cast<int64_t>(prefix + len);
    }
    case field_type::enum_:
    {
        const size_t n = (c.meta & 0xff) == 2 ? 2 : 1;
        if (!need(n))
            return -1;
        const uint64_t v = le(in, 0, static_cast<int>(n));
        if (v >= 1 && v <= c.enum_values.size())
            json::quote_into(out, c.enum_values[v - 1]);
        else
            out += std::to_string(v);
        return static_cast<int64_t>(n);
    }
    case field_type::set:
    {
        const size_t n = c.meta & 0xff;
        if (n == 0 || n > 8 || !need(n))
            return -1;
        const uint64_t v = le(in, 0, static_cast<int>(n));
        if (c.enum_values.empty())
        {
            out += std::to_string(v);
            return static_cast<int64_t>(n);
        }
        std::string s;
        for (size_t i = 0; i < c.enum_values.size() && i < 64; ++i)
            if (v >> i & 1)
            {
                if (!s.empty())
                    s += ',';
                s += c.enum_values[i];
            }
        json::quote_into(out, s);
        return static_cast<int64_t>(n);
    }
    case field_type::bit:
    {
        const size_t n = static_cast<size_t>(c.meta >> 8) + ((c.meta & 0xff) ? 1 : 0);
        if (n == 0 || !need(n))
            return -1;
        if ((c.meta >> 8) == 0 && (c.meta & 0xff) == 1)
            out += u8(in, 0) ? "true" : "false";
        else
            json::quote_into(out, base64::encode(in.substr(0, n)));
        return static_cast<int64_t>(n);
    }
    case field_type::blob:
    case field_type::tiny_blob:
    case field_type::medium_blob:
    case field_type::long_blob:
    case field_type::geometry:
    case field_type::json:
    case field_type::vector:
    {
        const size_t pack = c.meta;
        if (pack < 1 || pack > 4 || !need(pack))
            return -1;
        const size_t len = static_cast<size_t>(le(in, 0, static_cast<int>(pack)));
        if (!need(pack + len))
            return -1;
        const std::string_view v = in.substr(pack, len);
        if (c.type == field_type::json)
        {
            std::string j;
            if (!binary_json(v, j))
                return -1;
            out += j;
        }
        else if (c.type == field_type::geometry || c.type == field_type::vector)
            json::quote_into(out, base64::encode(v));
        else
            bytes_value(v);
        return static_cast<int64_t>(pack + len);
    }
    default:
        return -1;
    }
}

bool read_rows(std::string_view body, event e, const format& f, const table& t, rows& out, std::string& why)
{
    out = rows{};
    const size_t post = f.post_header_of(e) == 6 ? 6 : 8;
    if (body.size() < post)
    {
        why = "a rows event cut short";
        return false;
    }
    out.table_id = le(body, 0, post == 6 ? 4 : 6);
    out.flags = static_cast<uint16_t>(le(body, post - 2, 2));
    size_t at = post;
    const bool v2 = e == event::write_rows || e == event::update_rows || e == event::delete_rows;
    if (v2)
    {
        if (!fits(body, at, 2))
        {
            why = "a rows event's extra data is cut short";
            return false;
        }
        const size_t extra = le(body, at, 2);
        if (extra < 2 || !fits(body, at, extra))
        {
            why = "a rows event's extra data is cut short";
            return false;
        }
        at += extra;
    }
    uint64_t width = 0;
    if (!read_lenenc(body, at, width) || width != t.columns.size())
    {
        why = "a rows event's column count is not its table's";
        return false;
    }
    const size_t bm = (width + 7) / 8;
    const bool update = e == event::update_rows || e == event::update_rows_v1;
    if (!fits(body, at, bm * (update ? 2 : 1)))
    {
        why = "a rows event's column bitmaps are cut short";
        return false;
    }
    const std::string_view present_before = body.substr(at, bm);
    at += bm;
    std::string_view present_after = present_before;
    if (update)
    {
        present_after = body.substr(at, bm);
        at += bm;
    }
    const auto image = [&](std::string_view present, row_image& img) {
        size_t count = 0;
        for (size_t i = 0; i < width; ++i)
            count += u8(present, i / 8) >> (i % 8) & 1;
        const size_t nb = (count + 7) / 8;
        if (!fits(body, at, nb))
            return false;
        const std::string_view nulls = body.substr(at, nb);
        at += nb;
        img.values.assign(width, "null");
        img.present.assign(width, false);
        size_t k = 0;
        for (size_t i = 0; i < width; ++i)
        {
            if (!(u8(present, i / 8) >> (i % 8) & 1))
                continue;
            img.present[i] = true;
            const bool null = u8(nulls, k / 8) >> (k % 8) & 1;
            ++k;
            if (null)
                continue;
            std::string v;
            const int64_t n = value_json(t.columns[i], body.substr(at), v);
            if (n < 0)
                return false;
            img.values[i] = std::move(v);
            at += static_cast<size_t>(n);
        }
        return true;
    };
    // Rows until the event ends; a bound on them keeps a forged event from asking for more than it holds.
    while (at < body.size())
    {
        // A row of no bytes (no column present) would never end the loop: such an event is no rows event.
        const size_t row_from = at;
        row_image a, b;
        if (e == event::write_rows || e == event::write_rows_v1)
        {
            if (!image(present_before, b))
                break;
            out.after.push_back(std::move(b));
        }
        else if (e == event::delete_rows || e == event::delete_rows_v1)
        {
            if (!image(present_before, a))
                break;
            out.before.push_back(std::move(a));
        }
        else
        {
            if (!image(present_before, a) || !image(present_after, b))
                break;
            out.before.push_back(std::move(a));
            out.after.push_back(std::move(b));
        }
        if (at == row_from)
            break;
    }
    if (at != body.size())
    {
        why = "a row's values are not what its table's columns say";
        return false;
    }
    return true;
}

// ---- Starting a stream ----

void build_dump_gtid(std::string& out, uint32_t server_id, std::string_view gtid_set, bool non_block)
{
    out += static_cast<char>(command::binlog_dump_gtid);
    // BINLOG_THROUGH_GTID: the start is the set, not a file and position.
    bytes::append16(out, static_cast<uint16_t>(0x04 | (non_block ? 0x01 : 0)));
    bytes::append32(out, server_id);
    bytes::append32(out, 0);   // no file name
    bytes::append64(out, 4);   // position 4
    bytes::append32(out, static_cast<uint32_t>(gtid_set.size()));
    out.append(gtid_set);
}

void build_dump(std::string& out, uint32_t server_id, std::string_view file, uint32_t position, bool non_block)
{
    out += static_cast<char>(command::binlog_dump);
    bytes::append32(out, position);
    bytes::append16(out, static_cast<uint16_t>(non_block ? 0x01 : 0));
    bytes::append32(out, server_id);
    out.append(file);
}

std::string mariadb_start(std::string_view gtid_pos)
{
    std::string q = "SET @mariadb_slave_capability = 4, @master_binlog_checksum = @@global.binlog_checksum, "
                    "@slave_gtid_strict_mode = 0, @slave_gtid_ignore_duplicates = 0, @slave_connect_state = '";
    for (const char c : gtid_pos)
        if ((c >= '0' && c <= '9') || c == '-' || c == ',')
            q += c;
    q += "'";
    return q;
}

bool encode_gtid_set(std::string_view text, std::string& out)
{
    mysql_gtid_set s;
    if (!s.parse(text))
        return false;
    // n_sids, then per source: its 16 bytes, n_intervals, and each interval [start, end + 1).
    const std::string t = s.text();
    std::vector<std::pair<std::string, std::vector<std::pair<uint64_t, uint64_t>>>> sets;
    std::string_view rest = t;
    while (!rest.empty())
    {
        const size_t comma = rest.find(',');
        std::string_view entry = rest.substr(0, comma);
        rest = comma == std::string_view::npos ? std::string_view() : rest.substr(comma + 1);
        std::string uuid(entry.substr(0, 36));
        entry.remove_prefix(std::min<size_t>(37, entry.size()));
        std::vector<std::pair<uint64_t, uint64_t>> ivs;
        while (!entry.empty())
        {
            const size_t colon = entry.find(':');
            const std::string_view iv = entry.substr(0, colon);
            entry = colon == std::string_view::npos ? std::string_view() : entry.substr(colon + 1);
            const size_t dash = iv.find('-');
            const uint64_t a = std::stoull(std::string(iv.substr(0, dash)));
            const uint64_t b = dash == std::string_view::npos ? a : std::stoull(std::string(iv.substr(dash + 1)));
            ivs.emplace_back(a, b + 1);
        }
        sets.emplace_back(std::move(uuid), std::move(ivs));
    }
    bytes::append64(out, sets.size());
    for (const auto& [uuid, ivs] : sets)
    {
        for (size_t i = 0; i < uuid.size(); i += 2)
        {
            if (uuid[i] == '-')
                ++i;
            const auto hex = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
            out += static_cast<char>(hex(uuid[i]) << 4 | hex(uuid[i + 1]));
        }
        bytes::append64(out, ivs.size());
        for (const auto& [a, b] : ivs)
        {
            bytes::append64(out, a);
            bytes::append64(out, b);
        }
    }
    return true;
}

}   // namespace socketley::sql::my::binlog
