#pragma once
// A file's modify time as text, as rclone writes S3's x-amz-meta-mtime and every drive keeps it: seconds since 1970, a
// dot, nine digits of nanoseconds, a minus before 1970. Header-only, so a target that has the rsync server or a drive
// and not the object store's format reads it too.
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

#include "fs_time.h"

namespace socketley::fs
{

// The text for `ns` since 1970 (rclone's "<s>.<9 digits>", a minus before 1970).
inline std::string mtime_text(int64_t ns)
{
    // Before 1970 a minus and the time's distance from it, which rclone reads as the same negative time.
    const bool before = ns < 0;
    const uint64_t a = before ? uint64_t{0} - static_cast<uint64_t>(ns) : static_cast<uint64_t>(ns);
    char out[40];
    std::snprintf(out, sizeof out, "%s%llu.%09llu", before ? "-" : "", static_cast<unsigned long long>(a / 1000000000),
                  static_cast<unsigned long long>(a % 1000000000));
    return out;
}

// `text` read back as ns since 1970: "<s>[.<fraction>]" (rclone), or a whole count of ns (sync before it took rclone's
// form, which no seconds count reaches before year 33658), a minus before either for a time before 1970; false for
// anything else or a time past what 64 bits of ns hold (1677-2262).
inline bool parse_mtime_text(std::string_view text, int64_t& ns)
{
    if (text.starts_with('-'))
    {
        // Only seconds with a fraction or without, never the whole count of ns sync once wrote.
        int64_t a = 0;
        if (text.size() < 2 || text[1] == '-' || !parse_mtime_text(text.substr(1), a) ||
            (text.find('.') == std::string_view::npos && a > 9223372036ll * 1000000000))
            return false;
        ns = -a;
        return true;
    }
    const size_t dot = text.find('.');
    const std::string_view whole = text.substr(0, dot);
    uint64_t w = 0;
    if (whole.empty() || whole.size() > 19)
        return false;
    const auto [end, ec] = std::from_chars(whole.data(), whole.data() + whole.size(), w);
    if (ec != std::errc{} || end != whole.data() + whole.size())
        return false;
    constexpr uint64_t max_s = 9223372036ull;
    if (dot == std::string_view::npos)
    {
        // A whole number past any count of seconds this format could hold is ns (sync's form before rclone's).
        if (w > max_s)
        {
            if (w > static_cast<uint64_t>(INT64_MAX))
                return false;
            ns = static_cast<int64_t>(w);
            return true;
        }
        ns = static_cast<int64_t>(w) * 1000000000;
        return true;
    }
    std::string_view frac = text.substr(dot + 1);
    // Past nine digits the fraction is cut to the ns.
    if (w > max_s || frac.empty() || frac.size() > 30 || frac.find_first_not_of("0123456789") != std::string_view::npos)
        return false;
    int64_t f = 0;
    for (size_t i = 0; i < 9; ++i)
        f = f * 10 + (i < frac.size() ? frac[i] - '0' : 0);
    // Unsigned, so a time just past 2262 is refused rather than wrapped.
    const uint64_t total = w * 1000000000 + static_cast<uint64_t>(f);
    if (total > static_cast<uint64_t>(INT64_MAX))
        return false;
    ns = static_cast<int64_t>(total);
    return true;
}

// The text for a FILETIME and the ns past its 100 (`sub`, 0 to 99), the same form: what a time past 2262 or before
// 1677 (SMB's, kept as a FILETIME) is written as, which rclone reads as the same time and parse_mtime_text refuses.
inline std::string mtime_text_of_filetime(int64_t ft, uint8_t sub = 0)
{
    const bool before = ft < filetime_1970;
    // The distance from 1970 in 100 ns, unsigned: a FILETIME's whole range has room in it.
    const uint64_t a = before ? static_cast<uint64_t>(filetime_1970) - static_cast<uint64_t>(ft)
                              : static_cast<uint64_t>(ft) - static_cast<uint64_t>(filetime_1970);
    uint64_t secs = a / 10000000, frac = a % 10000000 * 100;
    // `sub` is later in time: past 1970 it adds to the fraction, before it takes from the distance.
    if (!before)
        frac += sub;
    else if (frac >= sub)
        frac -= sub;
    else
    {
        secs -= 1;
        frac += 1000000000 - sub;
    }
    char out[40];
    std::snprintf(out, sizeof out, "%s%llu.%09llu", before && (secs || frac) ? "-" : "",
                  static_cast<unsigned long long>(secs), static_cast<unsigned long long>(frac));
    return out;
}

// `text` read back as a FILETIME and the ns past its 100 (`sub`): every form parse_mtime_text reads, and
// "<s>.<fraction>" with seconds past what ns hold; false for anything else or a time past what 64 bits of FILETIME
// hold.
inline bool parse_mtime_text_ft(std::string_view text, int64_t& ft, uint8_t* sub = nullptr)
{
    if (int64_t ns = 0; parse_mtime_text(text, ns))
    {
        ft = filetime_of_ns(ns);
        if (sub)
            *sub = static_cast<uint8_t>(ns - (ft - filetime_1970) * 100);
        return true;
    }
    const bool before = text.starts_with('-');
    if (before)
        text.remove_prefix(1);
    const size_t dot = text.find('.');
    if (dot == std::string_view::npos || dot == 0 || dot > 19)
        return false;
    uint64_t w = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + dot, w);
    std::string_view frac = text.substr(dot + 1);
    if (ec != std::errc{} || end != text.data() + dot || frac.empty() || frac.size() > 30 ||
        frac.find_first_not_of("0123456789") != std::string_view::npos)
        return false;
    uint64_t f = 0;
    for (size_t i = 0; i < 9; ++i)
        f = f * 10 + static_cast<uint64_t>(i < frac.size() ? frac[i] - '0' : 0);
    // In 100 ns from 1970 and the ns left; before 1970 the distance rounded up, the ns counted back up from there.
    uint64_t ticks = f / 100;
    uint8_t rest = static_cast<uint8_t>(f % 100);
    if (before && rest)
    {
        ticks += 1;
        rest = static_cast<uint8_t>(100 - rest);
    }
    // Room on the side of 1970 the time is on.
    const uint64_t room = before ? static_cast<uint64_t>(filetime_1970) - static_cast<uint64_t>(INT64_MIN)
                                 : static_cast<uint64_t>(INT64_MAX - filetime_1970);
    if (w > room / 10000000 || w * 10000000 + ticks > room)
        return false;
    ticks += w * 10000000;
    ft = before ? static_cast<int64_t>(static_cast<uint64_t>(filetime_1970) - ticks)
                : static_cast<int64_t>(static_cast<uint64_t>(filetime_1970) + ticks);
    if (sub)
        *sub = rest;
    return true;
}

}   // namespace socketley::fs
