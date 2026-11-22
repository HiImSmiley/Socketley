#pragma once
// How many of this process's lookups (dns_client) were answered from daemon.resolver's cache read in place, before
// its mailbox would have been asked: one count for the process, which every runtime's `stats` prints as
// resolver_cache_reads (W9's read path, resolver_P90 P3). Header-only so what prints it needs no dns_client to link.
#include <atomic>
#include <cstdint>

namespace socketley
{

inline std::atomic<uint64_t> g_resolver_cache_reads{0};

}   // namespace socketley
