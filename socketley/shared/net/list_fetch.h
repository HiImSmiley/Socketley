#pragma once
// Lists a runtime takes from files and https:// addresses (dns's and shield's --blocklist and --allowlist): a list
// named by a URL is fetched into a copy beside the runtime's state, asked for again after its period with the ETag it
// was given, and read from that copy as a file would be. A fetch that fails leaves the copy before it.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "ip_block.h"

namespace socketley::net::lists
{

// The items of a comma list, blanks around each taken away, empty ones skipped.
std::vector<std::string> split(std::string_view flag);
// Whether a source is fetched rather than read: https://.
bool fetched(std::string_view source);
// Where the copy of `url` is kept under `dir`: <dir>/lists/<the first 8 bytes of its SHA-256 in hex>.list.
std::string copy_path(const std::string& dir, std::string_view url);
// When the copy is next asked for: `period_ms` after it was last asked (its .etag file's time), at once when never.
int64_t next_fetch_ms(const std::string& copy, int64_t period_ms);

// `url` fetched into `copy` with the ETag of the last answer (and, given `since`, If-Modified-Since the copy's time):
// true for a new copy or a 304, with `status` saying which; false with `status` naming the error, the copy untouched.
// Blocking, for a thread of its own; `ca` a CA file, the system's roots when empty.
bool fetch(const std::string& url, const std::string& copy, const std::string& ca, std::string& status,
           bool since = false);

// The addresses and networks of a list, whatever form it has: one a line, with # and ; starting a comment
// (Spamhaus DROP as text, the Tor bulk exit list, ipdeny's country zones, a file of one's own), or Spamhaus' JSON lines
// ({"cidr":"192.0.2.0/24",...}). A line that names none is counted in `skipped` and passed over.
// Each comes out as shield::normal_prefix(b, false) makes it, so "10.0.0.4/8" is 10.0.0.0/8.
void parse_prefixes(std::string_view text, std::vector<ip_block>& out, size_t& skipped);

}   // namespace socketley::net::lists
