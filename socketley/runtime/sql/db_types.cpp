#include "db_types.h"

#include <charconv>
#include <cmath>
#include <cstdlib>

namespace socketley::sql::db
{

namespace
{

// The shortest digits of a scientific to_chars form and its exponent, written as Postgres' Ryu output writes them.
std::string shortest(const char* first, const char* last, int fixed_below)
{
    std::string s(first, last);
    const size_t e = s.find('e');
    std::string mant = s.substr(0, e);
    const int exp = std::atoi(s.c_str() + e + 1);
    bool neg = false;
    if (!mant.empty() && mant[0] == '-')
    {
        neg = true;
        mant.erase(0, 1);
    }
    std::string digits;
    for (const char c : mant)
        if (c != '.')
            digits += c;
    std::string out = neg ? "-" : "";
    if (exp < -4 || exp >= fixed_below)
    {
        out += digits.substr(0, 1);
        if (digits.size() > 1)
            out += "." + digits.substr(1);
        char buf[16];
        std::snprintf(buf, sizeof buf, "e%c%02d", exp < 0 ? '-' : '+', exp < 0 ? -exp : exp);
        return out + buf;
    }
    if (exp < 0)
        return out + "0." + std::string(static_cast<size_t>(-exp - 1), '0') + digits;
    const size_t whole = static_cast<size_t>(exp) + 1;
    if (digits.size() <= whole)
        return out + digits + std::string(whole - digits.size(), '0');
    return out + digits.substr(0, whole) + "." + digits.substr(whole);
}

}   // namespace

std::string float8_text(double v)
{
    if (std::isnan(v))
        return "NaN";
    if (std::isinf(v))
        return v > 0 ? "Infinity" : "-Infinity";
    if (v == 0)
        return std::signbit(v) ? "-0" : "0";
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    return shortest(buf, r.ptr, 15);
}

std::string float4_text(float v)
{
    if (std::isnan(v))
        return "NaN";
    if (std::isinf(v))
        return v > 0 ? "Infinity" : "-Infinity";
    if (v == 0)
        return std::signbit(v) ? "-0" : "0";
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    return shortest(buf, r.ptr, 6);
}

}   // namespace socketley::sql::db
