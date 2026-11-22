#pragma once
// The small rules S3 states about names and their spellings on the wire: what a
// bucket may be called, how a key is percent-encoded, and the two time formats.
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include "../../shared/http/conditional.h"
#include "../../shared/http/url.h"
#include "../../shared/util/civil_time.h"

namespace socketley::storage
{

// The bucket naming rules of the S3 documentation, stated as the subset that
// can be checked from the name alone.
inline bool valid_bucket_name(std::string_view n)
{
    if (n.size() < 3 || n.size() > 63)
        return false;
    for (char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return false;
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(n.front()) || !alnum(n.back()))
        return false;
    if (n.find("..") != std::string_view::npos || n.find(".-") != std::string_view::npos ||
        n.find("-.") != std::string_view::npos)
        return false;
    // Not an IPv4 address.
    {
        int dots = 0;
        bool digits_only = true;
        for (char c : n)
        {
            if (c == '.') ++dots;
            else if (c < '0' || c > '9') digits_only = false;
        }
        if (dots == 3 && digits_only)
            return false;
    }
    // Reserved prefixes and suffixes.
    if (n.starts_with("xn--") || n.starts_with("sthree-") || n.starts_with("amzn-s3-demo-") ||
        n.ends_with("-s3alias") || n.ends_with("--ol-s3") || n.ends_with(".mrap") ||
        n.ends_with("--x-s3"))
        return false;
    return true;
}

using socketley::hex_digit;
using socketley::http::percent_decode;
using socketley::http::url_keeps;

// S3's encoding-type=url keeps '/' unless told otherwise.
inline void url_encode_to(std::string& out, std::string_view in, bool keep_slash = true)
{
    socketley::http::url_encode_to(out, in, keep_slash);
}

inline std::string url_encode(std::string_view in, bool keep_slash = true)
{
    return socketley::http::url_encode(in, keep_slash);
}



// The UTC fields of a time and back, and ISO 8601 read, from shared/util/civil_time.h, where they are for every runtime.
using socketley::civil::utc_fields;
using socketley::civil::utc_of;
using socketley::civil::days_from_civil;
using socketley::civil::parse_iso8601;
using socketley::http::parse_http_date;

inline void append_digits(std::string& out, uint64_t v, int width)
{
    char buf[24];
    int n = 0;
    do
    {
        buf[n++] = static_cast<char>('0' + v % 10);
        v /= 10;
    } while (v || n < width);
    while (n)
        out.push_back(buf[--n]);
}

inline void append_year(std::string& out, int64_t y)
{
    if (y < 0)
        out.push_back('-');
    append_digits(out, static_cast<uint64_t>(y < 0 ? -y : y), 4);
}

// The two digits of `v` (below 100) written at `p`.
inline char* put_two(char* p, unsigned v)
{
    p[0] = static_cast<char>('0' + v / 10);
    p[1] = static_cast<char>('0' + v % 10);
    return p + 2;
}

// 2006-01-02T15:04:05.000Z, what S3 writes into every XML timestamp, at `p`;
// room for 40 bytes, and the end of what was written comes back.
inline char* write_iso8601(char* p, int64_t ms)
{
    const utc_fields f = utc_of(ms);
    if (f.year < 0 || f.year > 9999)
    {
        std::string wide;
        append_year(wide, f.year);
        wide.push_back('-');
        append_digits(wide, f.month, 2);
        wide.push_back('-');
        append_digits(wide, f.day, 2);
        wide.push_back('T');
        append_digits(wide, f.hour, 2);
        wide.push_back(':');
        append_digits(wide, f.minute, 2);
        wide.push_back(':');
        append_digits(wide, f.second, 2);
        wide.push_back('.');
        append_digits(wide, f.milli, 3);
        wide.push_back('Z');
        std::memcpy(p, wide.data(), wide.size());
        return p + wide.size();
    }
    const auto year = static_cast<unsigned>(f.year);
    p = put_two(p, year / 100);
    p = put_two(p, year % 100);
    *p++ = '-';
    p = put_two(p, f.month);
    *p++ = '-';
    p = put_two(p, f.day);
    *p++ = 'T';
    p = put_two(p, f.hour);
    *p++ = ':';
    p = put_two(p, f.minute);
    *p++ = ':';
    p = put_two(p, f.second);
    *p++ = '.';
    *p++ = static_cast<char>('0' + f.milli / 100);
    p = put_two(p, f.milli % 100);
    *p++ = 'Z';
    return p;
}

inline void append_iso8601(std::string& out, int64_t ms)
{
    char buf[48];
    out.append(buf, static_cast<size_t>(write_iso8601(buf, ms) - buf));
}

inline std::string iso8601(int64_t ms)
{
    std::string out;
    out.reserve(24);
    append_iso8601(out, ms);
    return out;
}

// Mon, 02 Jan 2006 15:04:05 GMT, the HTTP date every header carries.
inline std::string http_date(int64_t ms)
{
    return socketley::http::http_date_of(ms >= 0 ? ms / 1000 : (ms - 999) / 1000);
}

}   // namespace socketley::storage
