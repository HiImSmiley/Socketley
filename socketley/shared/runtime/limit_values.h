#pragma once
// The values --memory and --cpu take, read and written back, apart from the cgroup so the cluster's planner can read a spec's flags.
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

#include "../util/size_suffix.h"

namespace socketley::cgroup
{

// The smallest --cpu the kernel enforces: a quota of 1 ms in a period of 100 ms.
inline constexpr uint32_t min_cpu_milli = 10;
// The smallest --memory, below which no worker even starts.
inline constexpr uint64_t min_memory_bytes = 16ull << 20;

inline std::string format_memory(uint64_t bytes);
inline std::string format_cpu(uint32_t milli);

inline bool parse_memory(std::string_view text, uint64_t& bytes, std::string& err)
{
    size_t v = 0;
    if (!parse_size_suffix(text, v))
    {
        err = "invalid --memory value '" + std::string(text) + "': a size such as 256M or 2G";
        return false;
    }
    if (v < min_memory_bytes)
    {
        err = "--memory " + std::string(text) + " is below " + format_memory(min_memory_bytes) + ", too little for a worker to start";
        return false;
    }
    bytes = v;
    return true;
}

inline bool parse_cpu(std::string_view text, uint32_t& milli, std::string& err)
{
    err = "invalid --cpu value '" + std::string(text) + "': a number of cores such as 0.5 or 2";
    uint64_t whole = 0;
    auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), whole);
    const char* end = text.data() + text.size();
    if (ec != std::errc{} || whole > 4096)
        return false;
    uint64_t frac = 0;
    unsigned digits = 0;
    if (p < end && *p == '.')
    {
        for (++p; p < end && *p >= '0' && *p <= '9'; ++p, ++digits)
        {
            if (digits == 3)
                return false;
            frac = frac * 10 + static_cast<uint64_t>(*p - '0');
        }
        if (digits == 0)
            return false;
    }
    if (p != end)
        return false;
    while (digits++ < 3)
        frac *= 10;
    const uint64_t m = whole * 1000 + frac;
    if (m < min_cpu_milli)
    {
        err = "--cpu " + std::string(text) + " is below " + format_cpu(min_cpu_milli) + ", the least the kernel enforces";
        return false;
    }
    milli = static_cast<uint32_t>(m);
    err.clear();
    return true;
}

inline std::string format_cpu(uint32_t milli)
{
    std::string s = std::to_string(milli / 1000);
    uint32_t frac = milli % 1000;
    if (frac == 0)
        return s;
    std::string f = std::to_string(1000 + frac).substr(1);
    while (!f.empty() && f.back() == '0')
        f.pop_back();
    return s + "." + f;
}

inline std::string format_memory(uint64_t bytes)
{
    if (bytes && bytes % (1ull << 30) == 0)
        return std::to_string(bytes >> 30) + "G";
    if (bytes && bytes % (1ull << 20) == 0)
        return std::to_string(bytes >> 20) + "M";
    if (bytes && bytes % (1ull << 10) == 0)
        return std::to_string(bytes >> 10) + "K";
    // A size no flag gave, such as a machine's memory less a tenth, to the megabyte below it.
    if (bytes >= (1ull << 20))
        return std::to_string(bytes >> 20) + "M";
    return std::to_string(bytes);
}

}   // namespace socketley::cgroup
