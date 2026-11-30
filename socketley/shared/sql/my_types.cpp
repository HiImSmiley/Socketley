#include "my_types.h"

#include <cmath>
#include <cstdio>
#include <cstring>

#include "../json/json_escape.h"
#include "../util/base64.h"
#include "../util/byte_codec.h"

namespace socketley::sql::my
{

namespace
{

bool integer_type(field_type t)
{
    return t == field_type::tiny || t == field_type::short_ || t == field_type::int24 || t == field_type::long_ ||
           t == field_type::longlong || t == field_type::year;
}

bool float_type(field_type t) { return t == field_type::float_ || t == field_type::double_; }

bool decimal_type(field_type t) { return t == field_type::decimal || t == field_type::newdecimal; }

bool blob_type(field_type t)
{
    return t == field_type::tiny_blob || t == field_type::medium_blob || t == field_type::long_blob ||
           t == field_type::blob || t == field_type::var_string || t == field_type::string ||
           t == field_type::varchar;
}

// An integer's text as MySQL writes it: an optional minus and digits, nothing else.
bool integer_text(std::string_view s)
{
    if (!s.empty() && s.front() == '-')
        s.remove_prefix(1);
    if (s.empty() || s.size() > 20)
        return false;
    for (const char c : s)
        if (c < '0' || c > '9')
            return false;
    return true;
}

// A float's text: digits, one point, an exponent; inf and nan are none, a JSON number never holds them.
bool float_text(std::string_view s)
{
    if (s.empty() || s.size() > 64)
        return false;
    bool digit = false;
    for (const char c : s)
    {
        if (c >= '0' && c <= '9')
            digit = true;
        else if (c != '-' && c != '+' && c != '.' && c != 'e' && c != 'E')
            return false;
    }
    return digit;
}

void quoted(std::string& out, std::string_view s) { json::quote_into(out, s); }

void two(std::string& out, unsigned v)
{
    out += static_cast<char>('0' + v / 10 % 10);
    out += static_cast<char>('0' + v % 10);
}

void micros(std::string& out, uint32_t us, uint8_t decimals)
{
    if (decimals == 0 && us == 0)
        return;
    char b[8];
    std::snprintf(b, sizeof b, "%06u", us % 1000000);
    const unsigned keep = decimals == 0 || decimals > 6 ? 6 : decimals;
    out += '.';
    out.append(b, keep);
}

}   // namespace

bool binary_to_text(const column_type& t, std::string_view v, std::string& out)
{
    const auto u8 = [&](size_t i) { return static_cast<uint8_t>(v[i]); };
    switch (t.type)
    {
    case field_type::tiny:
        if (v.size() != 1)
            return false;
        out += t.is_unsigned() ? std::to_string(u8(0)) : std::to_string(static_cast<int8_t>(u8(0)));
        return true;
    case field_type::short_:
    case field_type::year:
    {
        if (v.size() != 2)
            return false;
        const uint16_t x = bytes::load16(v.data());
        out += t.is_unsigned() || t.type == field_type::year ? std::to_string(x)
                                                              : std::to_string(static_cast<int16_t>(x));
        return true;
    }
    case field_type::long_:
    case field_type::int24:
    {
        if (v.size() != 4)
            return false;
        const uint32_t x = bytes::load32(v.data());
        out += t.is_unsigned() ? std::to_string(x) : std::to_string(static_cast<int32_t>(x));
        return true;
    }
    case field_type::longlong:
    {
        if (v.size() != 8)
            return false;
        const uint64_t x = bytes::load64(v.data());
        out += t.is_unsigned() ? std::to_string(x) : std::to_string(static_cast<int64_t>(x));
        return true;
    }
    case field_type::float_:
    case field_type::double_:
    {
        double d = 0;
        if (t.type == field_type::float_ && v.size() == 4)
        {
            float f;
            const uint32_t x = bytes::load32(v.data());
            std::memcpy(&f, &x, 4);
            d = f;
        }
        else if (t.type == field_type::double_ && v.size() == 8)
        {
            const uint64_t x = bytes::load64(v.data());
            std::memcpy(&d, &x, 8);
        }
        else
            return false;
        char b[40];
        std::snprintf(b, sizeof b, t.type == field_type::float_ ? "%.9g" : "%.17g", d);
        out += b;
        return true;
    }
    case field_type::date:
    case field_type::newdate:
    case field_type::datetime:
    case field_type::timestamp:
    case field_type::datetime2:
    case field_type::timestamp2:
    {
        // Length 0, 4 (date), 7 (and time), 11 (and microseconds), as the binary protocol sends it.
        if (v.empty() || static_cast<size_t>(u8(0)) + 1 != v.size())
            return false;
        const size_t n = u8(0);
        unsigned y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
        uint32_t us = 0;
        if (n >= 4)
        {
            y = bytes::load16(v.data() + 1);
            mo = u8(3);
            d = u8(4);
        }
        if (n >= 7)
        {
            h = u8(5);
            mi = u8(6);
            s = u8(7);
        }
        if (n >= 11)
            us = bytes::load32(v.data() + 8);
        if (n != 0 && n != 4 && n != 7 && n != 11)
            return false;
        char b[16];
        std::snprintf(b, sizeof b, "%04u-", y % 10000);
        out += b;
        two(out, mo);
        out += '-';
        two(out, d);
        if (t.type == field_type::date || t.type == field_type::newdate)
            return true;
        out += ' ';
        two(out, h);
        out += ':';
        two(out, mi);
        out += ':';
        two(out, s);
        micros(out, us, t.decimals);
        return true;
    }
    case field_type::time:
    case field_type::time2:
    {
        // Length 0, 8 (sign, days, h, m, s), 12 (and microseconds).
        if (v.empty() || static_cast<size_t>(u8(0)) + 1 != v.size())
            return false;
        const size_t n = u8(0);
        if (n != 0 && n != 8 && n != 12)
            return false;
        if (n == 0)
        {
            out += "00:00:00";
            return true;
        }
        const bool neg = u8(1) != 0;
        const uint32_t days = bytes::load32(v.data() + 2);
        const unsigned hours = days * 24 + u8(6);
        if (neg)
            out += '-';
        if (hours >= 100)
            out += std::to_string(hours);
        else
            two(out, hours);
        out += ':';
        two(out, u8(7));
        out += ':';
        two(out, u8(8));
        micros(out, n == 12 ? bytes::load32(v.data() + 9) : 0, t.decimals);
        return true;
    }
    default:
    {
        // Everything else is a length-encoded string; the bytes after its length are the value.
        size_t at = 0;
        std::string_view s;
        if (!read_lenenc_str(v, at, s) || at != v.size())
            return false;
        out.append(s);
        return true;
    }
    }
}

bool text_to_json(const column_type& t, std::string_view cell, bool null, std::string& out)
{
    if (null)
    {
        out += "null";
        return true;
    }
    if (integer_type(t.type))
    {
        if (!integer_text(cell))
            return false;
        out.append(cell);
        return true;
    }
    if (float_type(t.type))
    {
        if (!float_text(cell))
            return false;
        out.append(cell);
        return true;
    }
    if (decimal_type(t.type))
    {
        if (!float_text(cell))
            return false;
        quoted(out, cell);
        return true;
    }
    if (t.type == field_type::json)
    {
        // The server checked it is JSON; it goes in as it is.
        if (cell.empty())
            return false;
        out.append(cell);
        return true;
    }
    if (t.type == field_type::bit || t.type == field_type::geometry || t.type == field_type::vector ||
        (blob_type(t.type) && t.is_bytes()))
    {
        quoted(out, base64::encode(cell));
        return true;
    }
    quoted(out, cell);
    return true;
}

bool binary_to_json(const column_type& t, std::string_view value, bool null, std::string& out)
{
    if (null)
    {
        out += "null";
        return true;
    }
    std::string text;
    if (!binary_to_text(t, value, text))
        return false;
    if (float_type(t.type))
    {
        // A float that is no finite number has no JSON form.
        if (!float_text(text))
        {
            out += "null";
            return true;
        }
        out += text;
        return true;
    }
    return text_to_json(t, text, false, out);
}

connect_type connect_schema(const column_type& t)
{
    switch (t.type)
    {
    case field_type::tiny:
        return {"int16", {}};
    case field_type::short_:
        return {t.is_unsigned() ? "int32" : "int16", {}};
    case field_type::int24:
        return {"int32", {}};
    case field_type::long_:
        return {t.is_unsigned() ? "int64" : "int32", {}};
    case field_type::longlong:
        return {"int64", {}};
    case field_type::float_:
    case field_type::double_:
        return {"float64", {}};
    case field_type::decimal:
    case field_type::newdecimal:
        return {"bytes", "org.apache.kafka.connect.data.Decimal"};
    case field_type::year:
        return {"int32", "io.debezium.time.Year"};
    case field_type::date:
    case field_type::newdate:
        return {"int32", "io.debezium.time.Date"};
    case field_type::time:
    case field_type::time2:
        return {"int64", "io.debezium.time.MicroTime"};
    case field_type::datetime:
    case field_type::datetime2:
        return t.decimals <= 3 ? connect_type{"int64", "io.debezium.time.Timestamp"}
                               : connect_type{"int64", "io.debezium.time.MicroTimestamp"};
    case field_type::timestamp:
    case field_type::timestamp2:
        return {"string", "io.debezium.time.ZonedTimestamp"};
    case field_type::json:
        return {"string", "io.debezium.data.Json"};
    case field_type::bit:
        return t.length <= 1 ? connect_type{"boolean", {}} : connect_type{"bytes", "io.debezium.data.Bits"};
    case field_type::geometry:
        return {"struct", "io.debezium.data.geometry.Geometry"};
    default:
        break;
    }
    if (t.flags & column_flag::enum_)
        return {"string", "io.debezium.data.Enum"};
    if (t.flags & column_flag::set)
        return {"string", "io.debezium.data.EnumSet"};
    if (blob_type(t.type) && t.is_bytes())
        return {"bytes", {}};
    return {"string", {}};
}

std::string_view type_name(field_type t)
{
    switch (t)
    {
    case field_type::decimal:
    case field_type::newdecimal: return "decimal";
    case field_type::tiny: return "tinyint";
    case field_type::short_: return "smallint";
    case field_type::long_: return "int";
    case field_type::float_: return "float";
    case field_type::double_: return "double";
    case field_type::null: return "null";
    case field_type::timestamp:
    case field_type::timestamp2: return "timestamp";
    case field_type::longlong: return "bigint";
    case field_type::int24: return "mediumint";
    case field_type::date:
    case field_type::newdate: return "date";
    case field_type::time:
    case field_type::time2: return "time";
    case field_type::datetime:
    case field_type::datetime2: return "datetime";
    case field_type::year: return "year";
    case field_type::varchar:
    case field_type::var_string: return "varchar";
    case field_type::bit: return "bit";
    case field_type::json: return "json";
    case field_type::enum_: return "enum";
    case field_type::set: return "set";
    case field_type::tiny_blob:
    case field_type::medium_blob:
    case field_type::long_blob:
    case field_type::blob: return "blob";
    case field_type::string: return "char";
    case field_type::geometry: return "geometry";
    case field_type::vector: return "vector";
    default: return {};
    }
}

}   // namespace socketley::sql::my
