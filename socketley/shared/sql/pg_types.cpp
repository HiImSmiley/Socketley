#include "pg_types.h"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <vector>

#include "../json/json_doc.h"
#include "../json/json_escape.h"
#include "../util/base64.h"
#include "../util/civil_time.h"

namespace socketley::sql::pg
{

namespace
{

// A number as JSON's grammar has it: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?, with `whole` no fraction or
// exponent, so a text the server should never send (00, +1, 1., NaN) goes as a string and the line stays valid.
bool json_number(std::string_view s, bool whole)
{
    size_t i = 0;
    const auto digits = [&] {
        const size_t from = i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9')
            ++i;
        return i > from;
    };
    if (i < s.size() && s[i] == '-')
        ++i;
    if (i < s.size() && s[i] == '0')
        ++i;
    else if (!digits())
        return false;
    if (whole)
        return i == s.size();
    if (i < s.size() && s[i] == '.')
    {
        ++i;
        if (!digits())
            return false;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E'))
    {
        ++i;
        if (i < s.size() && (s[i] == '+' || s[i] == '-'))
            ++i;
        if (!digits())
            return false;
    }
    return i == s.size();
}

void string_into(std::string& out, std::string_view s) { socketley::json::quote_bytes_into(out, s); }

}   // namespace

void to_json(uint32_t type_oid, std::string_view text, std::string& out)
{
    switch (type_oid)
    {
    case oid::boolean:
        if (text == "t" || text == "f")
        {
            out += text == "t" ? "true" : "false";
            return;
        }
        break;
    case oid::int2:
    case oid::int4:
    case oid::int8:
    case oid::oid:
        if (json_number(text, true))
        {
            out += text;
            return;
        }
        break;
    case oid::float4:
    case oid::float8:
        if (json_number(text, false))
        {
            out += text;
            return;
        }
        break;
    case oid::json:
    case oid::jsonb:
        // A source's text goes in as JSON only where a change line's reader takes it back, two levels down.
        {
            socketley::json::jvalue v;
            socketley::json::json_reader r(text, {.max_depth = socketley::json::document_depth - 2, .object_root = false});
            if (r.document(v))
            {
                out += text;
                return;
            }
        }
        break;
    default: break;
    }
    string_into(out, text);
}

std::string type_name(uint32_t type_oid)
{
    switch (type_oid)
    {
    case oid::boolean: return "bool";
    case oid::bytea: return "bytea";
    case oid::name: return "name";
    case oid::int8: return "int8";
    case oid::int2: return "int2";
    case oid::int4: return "int4";
    case oid::text: return "text";
    case oid::oid: return "oid";
    case oid::json: return "json";
    case oid::float4: return "float4";
    case oid::float8: return "float8";
    case oid::bpchar: return "bpchar";
    case oid::varchar: return "varchar";
    case oid::date: return "date";
    case oid::time: return "time";
    case oid::timestamp: return "timestamp";
    case oid::timestamptz: return "timestamptz";
    case oid::interval: return "interval";
    case oid::timetz: return "timetz";
    case oid::numeric: return "numeric";
    case oid::uuid: return "uuid";
    case oid::jsonb: return "jsonb";
    default: return "oid:" + std::to_string(type_oid);
    }
}

connect_type connect_schema(uint32_t type_oid)
{
    switch (type_oid)
    {
    case oid::boolean: return {"boolean", {}};
    case oid::int2: return {"int16", {}};
    case oid::int4: return {"int32", {}};
    case oid::int8:
    case oid::oid: return {"int64", {}};
    case oid::float4: return {"float", {}};
    case oid::float8: return {"double", {}};
    case oid::bytea: return {"bytes", {}};
    case oid::numeric: return {"bytes", "org.apache.kafka.connect.data.Decimal"};
    case oid::date: return {"int32", "io.debezium.time.Date"};
    case oid::time: return {"int64", "io.debezium.time.MicroTime"};
    case oid::timetz: return {"string", "io.debezium.time.ZonedTime"};
    case oid::timestamp: return {"int64", "io.debezium.time.MicroTimestamp"};
    case oid::timestamptz: return {"string", "io.debezium.time.ZonedTimestamp"};
    case oid::interval: return {"int64", "io.debezium.time.MicroDuration"};
    case oid::uuid: return {"string", "io.debezium.data.Uuid"};
    case oid::json:
    case oid::jsonb: return {"string", "io.debezium.data.Json"};
    default: return {"string", {}};
    }
}

uint32_t element_of(uint32_t array_oid)
{
    switch (array_oid)
    {
    case 1000: return oid::boolean;
    case 1001: return oid::bytea;
    case 1003: return oid::name;
    case 1005: return oid::int2;
    case 1007: return oid::int4;
    case 1009: return oid::text;
    case 1014: return oid::bpchar;
    case 1015: return oid::varchar;
    case 1016: return oid::int8;
    case 1021: return oid::float4;
    case 1022: return oid::float8;
    case 1028: return oid::oid;
    case 1115: return oid::timestamp;
    case 1182: return oid::date;
    case 1183: return oid::time;
    case 1185: return oid::timestamptz;
    case 1187: return oid::interval;
    case 1231: return oid::numeric;
    case 1270: return oid::timetz;
    case 199: return oid::json;
    case 2951: return oid::uuid;
    case 3807: return oid::jsonb;
    default: return 0;
    }
}

namespace
{

// numeric's typmod holds its precision and scale; -1 is a numeric of any scale.
bool numeric_typmod(int32_t typmod, int& precision, int& scale)
{
    if (typmod < 4)
        return false;
    precision = ((typmod - 4) >> 16) & 0xffff;
    scale = (typmod - 4) & 0xffff;
    return true;
}

// time(p) and timestamp(p) of three digits or fewer are milliseconds under time.precision.mode=adaptive.
bool millis(int32_t typmod) { return typmod >= 0 && typmod <= 3; }

}   // namespace

void connect_field(uint32_t type_oid, int32_t typmod, bool optional, std::string_view field, std::string& out,
                   std::string_view default_value)
{
    const char* opt = optional ? "true" : "false";
    const auto tail = [&] {
        if (!default_value.empty())
        {
            out += ",\"default\":";
            out += default_value;
        }
        if (!field.empty())
        {
            out += ",\"field\":";
            string_into(out, field);
        }
        out += '}';
    };
    if (const uint32_t elem = element_of(type_oid))
    {
        out += "{\"type\":\"array\",\"items\":";
        connect_field(elem, typmod, true, {}, out);
        out += ",\"optional\":";
        out += opt;
        return tail();
    }
    int precision = 0, scale = 0;
    if (type_oid == oid::numeric && !numeric_typmod(typmod, precision, scale))
    {
        out += "{\"type\":\"struct\",\"fields\":[{\"type\":\"int32\",\"optional\":false,\"field\":\"scale\"},{\"type\":"
               "\"bytes\",\"optional\":false,\"field\":\"value\"}],\"optional\":";
        out += opt;
        out += ",\"name\":\"io.debezium.data.VariableScaleDecimal\",\"version\":1,\"doc\":\"Variable scaled decimal\"";
        return tail();
    }
    connect_type t = connect_schema(type_oid);
    if (type_oid == oid::time && millis(typmod))
        t = {"int32", "io.debezium.time.Time"};
    else if (type_oid == oid::timestamp && millis(typmod))
        t = {"int64", "io.debezium.time.Timestamp"};
    out += "{\"type\":\"";
    out += t.type;
    out += "\",\"optional\":";
    out += opt;
    if (!t.name.empty())
    {
        out += ",\"name\":\"";
        out += t.name;
        out += "\",\"version\":1";
    }
    if (type_oid == oid::numeric)
        out += ",\"parameters\":{\"scale\":\"" + std::to_string(scale) + "\",\"connect.decimal.precision\":\"" +
               std::to_string(precision) + "\"}";
    tail();
}

namespace
{

bool digits_at(std::string_view s, size_t& i, size_t n, int64_t& out)
{
    if (i + n > s.size())
        return false;
    out = 0;
    for (size_t k = 0; k < n; ++k)
    {
        const char c = s[i + k];
        if (c < '0' || c > '9')
            return false;
        out = out * 10 + (c - '0');
    }
    i += n;
    return true;
}

bool expect(std::string_view s, size_t& i, char c)
{
    if (i >= s.size() || s[i] != c)
        return false;
    ++i;
    return true;
}

// YYYY-MM-DD as days since 1970-01-01.
bool date_at(std::string_view s, size_t& i, int64_t& days)
{
    int64_t y = 0, m = 0, d = 0;
    if (!digits_at(s, i, 4, y) || !expect(s, i, '-') || !digits_at(s, i, 2, m) || !expect(s, i, '-') ||
        !digits_at(s, i, 2, d) || m < 1 || m > 12 || d < 1 || d > 31)
        return false;
    days = socketley::civil::days_from_civil(y, static_cast<unsigned>(m), static_cast<unsigned>(d));
    return true;
}

// HH:MM:SS[.ffffff] as microseconds since midnight.
bool time_at(std::string_view s, size_t& i, int64_t& us)
{
    int64_t h = 0, m = 0, sec = 0;
    if (!digits_at(s, i, 2, h) || !expect(s, i, ':') || !digits_at(s, i, 2, m) || !expect(s, i, ':') ||
        !digits_at(s, i, 2, sec))
        return false;
    int64_t frac = 0;
    if (i < s.size() && s[i] == '.')
    {
        ++i;
        int64_t scale = 100000;
        const size_t from = i;
        for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; ++i, scale /= 10)
            frac += (s[i] - '0') * scale;
        if (i == from)
            return false;
    }
    us = ((h * 60 + m) * 60 + sec) * 1000000 + frac;
    return true;
}

// Z, or +HH[:MM[:SS]] / -HH..., as seconds east of UTC.
bool offset_at(std::string_view s, size_t& i, int64_t& secs)
{
    if (i < s.size() && s[i] == 'Z')
    {
        ++i;
        secs = 0;
        return true;
    }
    if (i >= s.size() || (s[i] != '+' && s[i] != '-'))
        return false;
    const int64_t sign = s[i++] == '-' ? -1 : 1;
    int64_t h = 0, m = 0, sec = 0;
    if (!digits_at(s, i, 2, h))
        return false;
    if (i < s.size() && s[i] == ':' && !(++i, digits_at(s, i, 2, m)))
        return false;
    if (i < s.size() && s[i] == ':' && !(++i, digits_at(s, i, 2, sec)))
        return false;
    secs = sign * (h * 3600 + m * 60 + sec);
    return true;
}

// A date and time with 'T' or ' ' between them, as microseconds since 1970 of the time as written.
bool timestamp_at(std::string_view s, size_t& i, int64_t& us)
{
    int64_t days = 0, t = 0;
    if (!date_at(s, i, days) || i >= s.size() || (s[i] != 'T' && s[i] != ' '))
        return false;
    ++i;
    if (!time_at(s, i, t))
        return false;
    us = days * 86400000000LL + t;
    return true;
}

int64_t floor_div(int64_t a, int64_t b) { return a / b - ((a % b != 0) && ((a < 0) != (b < 0))); }

// YYYY-MM-DD from days since 1970-01-01.
void civil_into(int64_t z, std::string& out)
{
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const auto doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    const unsigned d = doy - (153 * mp + 2) / 5 + 1;
    const unsigned m = mp < 10 ? mp + 3 : mp - 9;
    const int64_t y = static_cast<int64_t>(yoe) + era * 400 + (m <= 2);
    char buf[32];
    const int n = std::snprintf(buf, sizeof buf, "%04lld-%02u-%02u", static_cast<long long>(y), m, d);
    out.append(buf, static_cast<size_t>(n));
}

// HH:MM:SS and `width` digits of fraction (none for 0), or as many as are not zero for a width of -1.
void clock_into(int64_t us_of_day, int width, std::string& out)
{
    char buf[48];
    const int64_t secs = us_of_day / 1000000, frac = us_of_day % 1000000;
    int n = std::snprintf(buf, sizeof buf, "%02lld:%02lld:%02lld", static_cast<long long>(secs / 3600),
                          static_cast<long long>(secs / 60 % 60), static_cast<long long>(secs % 60));
    out.append(buf, static_cast<size_t>(n));
    if (width < 0)
    {
        if (!frac)
            return;
        n = std::snprintf(buf, sizeof buf, ".%06lld", static_cast<long long>(frac));
        while (n > 1 && buf[n - 1] == '0')
            --n;
        out.append(buf, static_cast<size_t>(n));
        return;
    }
    if (width == 0)
        return;
    n = std::snprintf(buf, sizeof buf, ".%06lld", static_cast<long long>(frac));
    out.append(buf, static_cast<size_t>(std::min(n, width + 1)));
    for (int k = 6; k < width; ++k)
        out += '0';
}

// A decimal's digits as Java's BigInteger.toByteArray gives the unscaled value: two's complement, big-endian, as few
// bytes as hold the sign.
std::string unscaled_bytes(std::string digits, bool negative)
{
    std::vector<uint8_t> le;
    while (!digits.empty() && !(digits.size() == 1 && digits[0] == '0'))
    {
        std::string q;
        unsigned rem = 0;
        for (const char c : digits)
        {
            rem = rem * 10 + static_cast<unsigned>(c - '0');
            if (!q.empty() || rem / 256)
                q += static_cast<char>('0' + rem / 256);
            rem %= 256;
        }
        le.push_back(static_cast<uint8_t>(rem));
        digits = q.empty() ? std::string("0") : std::move(q);
    }
    le.push_back(0);   // room for the sign
    if (negative)
    {
        unsigned carry = 1;
        for (uint8_t& b : le)
        {
            const unsigned v = static_cast<unsigned>(static_cast<uint8_t>(~b)) + carry;
            b = static_cast<uint8_t>(v);
            carry = v >> 8;
        }
    }
    const uint8_t pad = negative ? 0xff : 0x00;
    while (le.size() > 1 && le.back() == pad && ((le[le.size() - 2] & 0x80) != 0) == negative)
        le.pop_back();
    return std::string(le.rbegin(), le.rend());
}

// A numeric's text as its unscaled digits at `scale` (rounded half up where it has more), its sign apart; false for
// NaN, Infinity or anything else that is no plain decimal.
bool decimal_digits(std::string_view s, int scale, std::string& digits, bool& negative, int& own_scale)
{
    negative = !s.empty() && s[0] == '-';
    if (!s.empty() && (s[0] == '-' || s[0] == '+'))
        s.remove_prefix(1);
    const size_t dot = s.find('.');
    std::string_view whole = s.substr(0, dot), frac = dot == std::string_view::npos ? std::string_view() : s.substr(dot + 1);
    if (whole.empty() && frac.empty())
        return false;
    for (const char c : whole)
        if (c < '0' || c > '9')
            return false;
    for (const char c : frac)
        if (c < '0' || c > '9')
            return false;
    own_scale = static_cast<int>(frac.size());
    if (scale < 0)
        scale = own_scale;
    digits.assign(whole);
    digits.append(frac.substr(0, std::min<size_t>(frac.size(), static_cast<size_t>(scale))));
    for (int k = own_scale; k < scale; ++k)
        digits += '0';
    if (static_cast<int>(frac.size()) > scale && frac[static_cast<size_t>(scale)] >= '5')
    {
        size_t k = digits.size();
        while (k > 0 && digits[k - 1] == '9')
            digits[--k] = '0';
        if (k == 0)
            digits.insert(digits.begin(), '1');
        else
            ++digits[k - 1];
    }
    const size_t nz = digits.find_first_not_of('0');
    digits = nz == std::string::npos ? std::string("0") : digits.substr(nz);
    if (digits == "0")
        negative = false;
    return true;
}

// Postgres' interval output ("1 year 2 mons -3 days +04:05:06.5") as Debezium's MicroDuration counts it: a month as
// 365.25 / 12 days.
bool interval_micros(std::string_view s, int64_t& out)
{
    double years = 0, months = 0, days = 0, hours = 0, minutes = 0, seconds = 0;
    size_t i = 0;
    const auto ws = [&] {
        while (i < s.size() && s[i] == ' ')
            ++i;
    };
    ws();
    if (i == s.size())
        return false;
    while (i < s.size())
    {
        const size_t from = i;
        if (s[i] == '+' || s[i] == '-')
            ++i;
        while (i < s.size() && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.'))
            ++i;
        if (i == from)
            return false;
        if (i < s.size() && s[i] == ':')
        {
            // [+-]HH:MM:SS[.f]: the sign is the whole clock's.
            const double sign = s[from] == '-' ? -1 : 1;
            const size_t start = s[from] == '+' || s[from] == '-' ? from + 1 : from;
            double h = 0, m = 0, sec = 0;
            const char* b = s.data() + start;
            const char* e = s.data() + s.size();
            auto r = std::from_chars(b, e, h);
            if (r.ec != std::errc{} || r.ptr == e || *r.ptr != ':')
                return false;
            r = std::from_chars(r.ptr + 1, e, m);
            if (r.ec != std::errc{})
                return false;
            if (r.ptr != e && *r.ptr == ':')
            {
                r = std::from_chars(r.ptr + 1, e, sec);
                if (r.ec != std::errc{})
                    return false;
            }
            hours += sign * h;
            minutes += sign * m;
            seconds += sign * sec;
            i = static_cast<size_t>(r.ptr - s.data());
            ws();
            continue;
        }
        double n = 0;
        const size_t nb = s[from] == '+' ? from + 1 : from;
        if (std::from_chars(s.data() + nb, s.data() + i, n).ec != std::errc{})
            return false;
        ws();
        const size_t u = i;
        while (i < s.size() && s[i] >= 'a' && s[i] <= 'z')
            ++i;
        const std::string_view unit = s.substr(u, i - u);
        if (unit.starts_with("year"))
            years += n;
        else if (unit.starts_with("mon"))
            months += n;
        else if (unit.starts_with("day"))
            days += n;
        else if (unit.starts_with("hour"))
            hours += n;
        else if (unit.starts_with("min"))
            minutes += n;
        else if (unit.starts_with("sec"))
            seconds += n;
        else
            return false;
        ws();
    }
    const double day_count = (years * 12 + months) * (365.25 / 12) + days;
    const double secs = ((day_count * 24 + hours) * 60 + minutes) * 60 + seconds;
    out = static_cast<int64_t>(secs * 1e6);
    return true;
}

bool hex_bytes(std::string_view s, std::string& out)
{
    if (!s.starts_with("\\x") || s.size() % 2)
        return false;
    const auto nib = [](char c) {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    };
    out.clear();
    for (size_t i = 2; i < s.size(); i += 2)
    {
        const int hi = nib(s[i]), lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out += static_cast<char>(hi * 16 + lo);
    }
    return true;
}

// jsonb's text as Postgres writes it: ", " between members and items, ": " after a key.
void jsonb_text(const socketley::json::jvalue& v, std::string& out)
{
    using k = socketley::json::jvalue::kind;
    switch (v.k)
    {
    case k::object:
        out += '{';
        for (size_t i = 0; i < v.members.size(); ++i)
        {
            if (i)
                out += ", ";
            socketley::json::quote_into(out, v.members[i].first);
            out += ": ";
            jsonb_text(v.members[i].second, out);
        }
        out += '}';
        return;
    case k::array:
        out += '[';
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += ", ";
            jsonb_text(v.items[i], out);
        }
        out += ']';
        return;
    default: socketley::json::write_into(out, v);
    }
}

}   // namespace

void debezium_value(uint32_t type_oid, int32_t typmod, const socketley::json::jvalue& v, std::string& out)
{
    using k = socketley::json::jvalue::kind;
    if (v.k == k::null)
    {
        out += "null";
        return;
    }
    if (const uint32_t elem = element_of(type_oid))
    {
        if (v.k != k::array)
        {
            out += "null";
            return;
        }
        out += '[';
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (i)
                out += ',';
            debezium_value(elem, typmod, v.items[i], out);
        }
        out += ']';
        return;
    }
    // A scalar's text: a number's own, a string's bytes, a boolean's word.
    const std::string_view text = v.k == k::boolean ? std::string_view(v.b ? "true" : "false") : std::string_view(v.s);
    const bool scalar = v.k == k::number || v.k == k::string || v.k == k::boolean;
    switch (type_oid)
    {
    case oid::boolean:
        if (v.k == k::boolean)
            out += v.b ? "true" : "false";
        else if (text == "t" || text == "f" || text == "true" || text == "false")
            out += text[0] == 't' ? "true" : "false";
        else
            out += "null";
        return;
    case oid::int2:
    case oid::int4:
    case oid::int8:
    case oid::oid:
        if (scalar && json_number(text, true))
            out += text;
        else
            out += "null";
        return;
    case oid::float4:
    case oid::float8:
        // NaN and the infinities as JsonConverter writes a double that is one.
        if (scalar && json_number(text, false))
            out += text;
        else if (text == "NaN" || text == "Infinity" || text == "-Infinity")
            string_into(out, text);
        else
            out += "null";
        return;
    case oid::numeric:
    {
        int precision = 0, scale = -1, own = 0;
        const bool fixed = numeric_typmod(typmod, precision, scale);
        std::string digits;
        bool negative = false;
        if (!scalar || !decimal_digits(text, fixed ? scale : -1, digits, negative, own))
        {
            out += "null";
            return;
        }
        const std::string b64 = socketley::base64::encode(unscaled_bytes(std::move(digits), negative));
        if (fixed)
        {
            string_into(out, b64);
            return;
        }
        out += "{\"scale\":" + std::to_string(own) + ",\"value\":";
        string_into(out, b64);
        out += '}';
        return;
    }
    case oid::date:
    {
        size_t i = 0;
        int64_t days = 0;
        if (v.k == k::string && date_at(text, i, days) && i == text.size())
            out += std::to_string(days);
        else
            out += "null";
        return;
    }
    case oid::time:
    {
        size_t i = 0;
        int64_t us = 0;
        if (v.k != k::string || !time_at(text, i, us) || i != text.size())
            out += "null";
        else
            out += std::to_string(millis(typmod) ? us / 1000 : us);
        return;
    }
    case oid::timestamp:
    {
        size_t i = 0;
        int64_t us = 0;
        if (v.k != k::string || !timestamp_at(text, i, us) || i != text.size())
            out += "null";
        else
            out += std::to_string(millis(typmod) ? floor_div(us, 1000) : us);
        return;
    }
    case oid::timestamptz:
    {
        size_t i = 0;
        int64_t us = 0, off = 0;
        if (v.k != k::string || !timestamp_at(text, i, us) || !offset_at(text, i, off) || i != text.size())
        {
            out += "null";
            return;
        }
        us -= off * 1000000;
        const int64_t day = floor_div(us, 86400000000LL);
        std::string s;
        civil_into(day, s);
        s += 'T';
        clock_into(us - day * 86400000000LL, typmod >= 0 ? typmod : 6, s);
        s += 'Z';
        string_into(out, s);
        return;
    }
    case oid::timetz:
    {
        size_t i = 0;
        int64_t us = 0, off = 0;
        if (v.k != k::string || !time_at(text, i, us) || !offset_at(text, i, off) || i != text.size())
        {
            out += "null";
            return;
        }
        us -= off * 1000000;
        us = ((us % 86400000000LL) + 86400000000LL) % 86400000000LL;
        std::string s;
        clock_into(us, -1, s);
        s += 'Z';
        string_into(out, s);
        return;
    }
    case oid::interval:
    {
        int64_t us = 0;
        if (v.k == k::string && interval_micros(text, us))
            out += std::to_string(us);
        else
            out += "null";
        return;
    }
    case oid::bytea:
    {
        std::string raw;
        if (v.k == k::string && hex_bytes(text, raw))
            string_into(out, socketley::base64::encode(raw));
        else
            out += "null";
        return;
    }
    case oid::json:
    case oid::jsonb:
    {
        // The JSON's text as a string, jsonb's spaced as Postgres writes it.
        std::string t;
        if (type_oid == oid::jsonb)
            jsonb_text(v, t);
        else
            socketley::json::write_into(t, v);
        string_into(out, t);
        return;
    }
    default:
        if (v.k == k::string)
            string_into(out, v.s);
        else
        {
            std::string t;
            socketley::json::write_into(t, v);
            string_into(out, t);
        }
        return;
    }
}

namespace
{

bool temporal(uint32_t type_oid)
{
    return type_oid == oid::date || type_oid == oid::time || type_oid == oid::timetz || type_oid == oid::timestamp ||
           type_oid == oid::timestamptz;
}

}   // namespace

std::string debezium_zero(uint32_t type_oid, int32_t typmod)
{
    if (element_of(type_oid))
        return "[]";
    int precision = 0, scale = 0;
    switch (type_oid)
    {
    case oid::boolean: return "false";
    case oid::int2:
    case oid::int4:
    case oid::int8:
    case oid::oid:
    case oid::date:
    case oid::time:
    case oid::timestamp:
    case oid::interval: return "0";
    case oid::float4:
    case oid::float8: return "0.0";
    case oid::numeric:
        return numeric_typmod(typmod, precision, scale) ? std::string("\"AA==\"") : std::string("{\"scale\":0,\"value\":\"AA==\"}");
    case oid::timestamptz:
    {
        std::string s = "1970-01-01T";
        clock_into(0, typmod >= 0 ? typmod : 6, s);
        return "\"" + s + "Z\"";
    }
    case oid::timetz: return "\"00:00:00Z\"";
    default: return "\"\"";
    }
}

std::string debezium_default(uint32_t type_oid, int32_t typmod, std::string_view default_json, bool default_expr)
{
    if (!default_json.empty())
    {
        socketley::json::jvalue v;
        socketley::json::json_reader r(default_json, {.max_depth = socketley::json::document_depth, .object_root = false});
        if (!r.document(v) || v.k == socketley::json::jvalue::kind::null)
            return {};
        std::string out;
        debezium_value(type_oid, typmod, v, out);
        return out == "null" ? std::string() : out;
    }
    // now(), CURRENT_DATE and the like: the connector gives a time type the epoch for them.
    return default_expr && temporal(type_oid) ? debezium_zero(type_oid, typmod) : std::string();
}

}   // namespace socketley::sql::pg
