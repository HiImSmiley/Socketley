#pragma once
// A file's times as the file layer keeps them (share_P76 6.1, Zeiten): each a FILETIME, 100 ns since 1601-01-01 UTC
// in a signed 64 bits (before 1601 negative), with a bit of its own for whether it is set, so 1970 and 1601 are times
// and not "none", and every time SMB carries is kept as it came. A protocol of seconds or ns since 1970 (NFS, SFTP,
// scp, rsync, S3's x-amz-meta-mtime) converts at its boundary. Header-only, with no other dependency.
#include <cstdint>

namespace socketley::fs
{

// 1970-01-01 as a FILETIME.
inline constexpr int64_t filetime_1970 = 116444736000000000;

// Which of a file's times are set (node::times_set, time_set::set, the header's fs part).
inline constexpr uint8_t time_created = 1, time_accessed = 2, time_changed = 4, time_written = 8;

// ns since 1970 as a FILETIME, floored to the 100 ns (a time before 1970 is as many steps before and never rounded
// toward it).
inline int64_t filetime_of_ns(int64_t ns)
{
    return ns / 100 - (ns % 100 < 0 ? 1 : 0) + filetime_1970;
}

// A FILETIME as ns since 1970: false for one past what 64 bits of ns hold (before 1677, after 2262).
inline bool ns_of_filetime(int64_t ft, int64_t& ns)
{
    const int64_t ticks = ft - filetime_1970;
    if (ticks > INT64_MAX / 100 || ticks < INT64_MIN / 100)
        return false;
    ns = ticks * 100;
    return true;
}

// The same, held to the ends of that range rather than refused (a protocol of ns that must show something).
inline int64_t ns_of_filetime_held(int64_t ft)
{
    int64_t ns = 0;
    if (ns_of_filetime(ft, ns))
        return ns;
    return ft > filetime_1970 ? INT64_MAX / 100 * 100 : INT64_MIN / 100 * 100;
}

// Seconds since 1970 and the ns past them (0..999999999) as a FILETIME, held to what 64 bits of FILETIME hold (about
// 29000 BC to 29000 AD) rather than wrapped: a client's seconds (NFS's nfstime4, SFTP's v6 times, rsync) are any 64-bit
// number.
inline int64_t filetime_of_seconds(int64_t secs, uint32_t nsec = 0)
{
    constexpr int64_t lim = (INT64_MAX - filetime_1970) / 10000000 - 1;
    secs = secs > lim ? lim : secs < -lim ? -lim : secs;
    return secs * 10000000 + static_cast<int64_t>(nsec / 100) + filetime_1970;
}

// The ns below the 100 a FILETIME of `nsec` drops, which a modify time keeps beside it.
inline uint8_t sub_of_nsec(uint32_t nsec)
{
    return static_cast<uint8_t>(nsec % 100);
}

// A FILETIME as seconds since 1970, floored, and the ns past them.
inline int64_t seconds_of_filetime(int64_t ft, uint32_t* nsec = nullptr)
{
    const int64_t ticks = ft - filetime_1970;
    int64_t secs = ticks / 10000000;
    int64_t rest = ticks % 10000000;
    if (rest < 0)
    {
        secs -= 1;
        rest += 10000000;
    }
    if (nsec)
        *nsec = static_cast<uint32_t>(rest * 100);
    return secs;
}

// A FILETIME as ms since 1970, floored, and the ns past them (node::mtime_ms and mtime_sub_ns).
inline int64_t ms_of_filetime_floor(int64_t ft, uint32_t* sub_ns = nullptr)
{
    const int64_t ticks = ft - filetime_1970;
    int64_t ms = ticks / 10000;
    int64_t rest = ticks % 10000;
    if (rest < 0)
    {
        ms -= 1;
        rest += 10000;
    }
    if (sub_ns)
        *sub_ns = static_cast<uint32_t>(rest * 100);
    return ms;
}

// ms since 1970 and the ns past them as a FILETIME, held to its 64 bits.
inline int64_t filetime_of_ms_sub(int64_t ms, uint32_t sub_ns = 0)
{
    constexpr int64_t lim = (INT64_MAX - filetime_1970) / 10000 - 1;
    ms = ms > lim ? lim : ms < -lim ? -lim : ms;
    return ms * 10000 + static_cast<int64_t>(sub_ns / 100) + filetime_1970;
}

// A file's times as a client sets them -- SMB's FileBasicInformation, NFS's and SFTP's atime and mtime, scp -p,
// rsync -t, WebDAV's Win32 times -- each a FILETIME, applied where its bit in `set` is and left where it is not.
struct time_set
{
    int64_t created_ft{0};
    int64_t accessed_ft{0};
    int64_t changed_ft{0};
    int64_t written_ft{0};
    // The ns past written_ft's 100 (0 to 99), where a protocol of ns gave them: a modify time is kept to the ns, as
    // rsync and an NFS client compare it.
    uint8_t written_sub{0};
    uint8_t set{0};

    bool has(uint8_t bit) const { return (set & bit) != 0; }
    time_set& with(uint8_t bit, int64_t ft)
    {
        (bit == time_created ? created_ft : bit == time_accessed ? accessed_ft : bit == time_changed ? changed_ft
                                                                                                     : written_ft) = ft;
        set |= bit;
        return *this;
    }
    // The set without its write time (set_basics' part).
    time_set basics() const
    {
        time_set t = *this;
        t.set &= static_cast<uint8_t>(~time_written);
        return t;
    }
};

}   // namespace socketley::fs
