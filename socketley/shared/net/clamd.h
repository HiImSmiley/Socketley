#pragma once
// ClamAV's clamd asked about bytes streamed to it (INSTREAM): what it found in them, or that it did not scan them. A
// runtime that takes files from elsewhere -- mail's messages, storage's uploads -- asks it the same way.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace socketley
{

class file_io;
class async_resolver;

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

// The bytes a scan on the ring streams, asked for a piece at a time: `got` with how many were put at `dst` (0 at the
// end) or a negative errno.
using clamd_source = std::function<void(char* dst, uint32_t len, std::function<void(int64_t got)> got)>;

// The pieces a scan on the ring reads and sends, each after its length.
inline constexpr uint32_t clamd_chunk_bytes = 1u << 20;

struct clamd_scan;

// What `source` gives streamed to the clamd at `where` on `io`'s ring, a host name looked up through `resolver`, and
// `done` called once with the verdict: unscanned, with why, where clamd cannot be reached, refuses the stream (past its
// StreamMaxLength) or has not answered within `timeout_ms`. The scan lives until `done` runs; null with nothing
// started where `where` is no address.
std::shared_ptr<clamd_scan> clamd_scan_async(file_io& io, async_resolver& resolver, const std::string& where,
                                             clamd_source source, uint32_t timeout_ms,
                                             std::function<void(virus_verdict)> done);

// clamd's answer to INSTREAM, "stream: OK", "stream: <name> FOUND" or "<what> ERROR", as a verdict.
virus_verdict clamd_verdict(std::string reply);

}   // namespace socketley
