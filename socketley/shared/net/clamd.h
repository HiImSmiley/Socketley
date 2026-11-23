#pragma once
// ClamAV's clamd asked about bytes streamed to it (INSTREAM): what it found in them, or that it did not scan them. A
// runtime that takes files from elsewhere -- mail's messages, storage's uploads -- asks it the same way.
#include <string>
#include <string_view>

namespace socketley
{

struct virus_verdict
{
    bool scanned{false};
    // What clamd named, empty for nothing found.
    std::string found;
    std::string why;
};

// A connection to the clamd at `where`, host:port or a unix socket's path, its timeout on every read and write; -1
// with why where it cannot be made. Blocking.
int clamd_connect(const std::string& where, int timeout_s, std::string& why);

// `msg` streamed to the clamd at `where`; unscanned, with why, where it does not answer within `timeout_s`. Blocking,
// for a thread of a pool.
virus_verdict clamav_scan(const std::string& where, std::string_view msg, int timeout_s = 20);

}   // namespace socketley
