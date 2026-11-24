#pragma once
// A file's modify time as text, as rclone writes S3's x-amz-meta-mtime and every drive keeps it: seconds since 1970, a
// dot, nine digits of nanoseconds, a minus before 1970. Header-only, so a target that has the rsync server or a drive
// and not the object store's format reads it too.
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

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

}   // namespace socketley::fs
