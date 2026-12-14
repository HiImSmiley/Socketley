#pragma once
// Long doubles read and written as Redis reads and writes them for INCRBYFLOAT and HINCRBYFLOAT, so a sum past a
// double's range and a result's digits come out as Redis's do.

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

namespace socketley
{

// A long double as Redis's string2ld reads one: no leading space, no nan, no overflow.
inline bool parse_ld(std::string_view s, long double& v)
{
    if (s.empty() || s.size() >= 5 * 1024) return false;
    if (std::isspace(static_cast<unsigned char>(s[0]))) return false;
    const std::string buf(s);
    char* end = nullptr;
    errno = 0;
    const long double d = std::strtold(buf.c_str(), &end);
    if (end != buf.c_str() + buf.size()) return false;
    if (errno == ERANGE && (d == HUGE_VALL || d == -HUGE_VALL || std::fpclassify(d) == FP_ZERO)) return false;
    if (std::isnan(d)) return false;
    v = d;
    return true;
}

// A long double as Redis writes one for people: seventeen decimals, the zeros that trail them dropped.
inline std::string ld_text(long double v)
{
    char buf[5200];
    int l = std::snprintf(buf, sizeof buf, "%.17Lf", v);
    if (l <= 0 || static_cast<size_t>(l) >= sizeof buf) return "0";
    if (std::memchr(buf, '.', static_cast<size_t>(l)))
    {
        while (buf[l - 1] == '0') --l;
        if (buf[l - 1] == '.') --l;
    }
    if (l == 2 && buf[0] == '-' && buf[1] == '0') return "0";
    return std::string(buf, static_cast<size_t>(l));
}

}   // namespace socketley
