#pragma once
// A backend's health as its checks found it: out after `threshold` failures in a row, back at the first success.
#include <chrono>

namespace socketley::net
{

struct backend_health
{
    bool healthy{true};
    int consecutive_failures{0};
    std::chrono::steady_clock::time_point last_check{};

    // One check's outcome; true when it changed whether the backend is healthy.
    bool note(bool ok, int threshold)
    {
        last_check = std::chrono::steady_clock::now();
        if (ok)
        {
            consecutive_failures = 0;
            const bool changed = !healthy;
            healthy = true;
            return changed;
        }
        if (++consecutive_failures >= (threshold > 0 ? threshold : 1) && healthy)
        {
            healthy = false;
            return true;
        }
        return false;
    }
};

}   // namespace socketley::net
