#pragma once
// RFC 2136 UPDATE on an authoritative dns runtime, signed with TSIG under a key of its --keys (RFC 8945), so an ACME
// client of another machine -- certbot, lego, acme.sh -- proves a name over DNS-01 as `socketley acme issue` does on
// this one. A key without `admin` may only add and remove TXT records named _acme-challenge.<name> in the runtime's
// zones; one with it any record. Nothing changes a zone file: a challenge is written to the feed as `acme issue`
// writes one (dns_feed.h, acme-<token>), any other record to records-update-<runtime>, both of which every shard reads
// within a second and the zone is re-signed with, as today. An unsigned UPDATE, or one with prerequisites, is
// refused.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/stat.h>

#include "../../shared/dns/tsig.h"

namespace socketley::dns
{

struct zone_set;

// The keys of --keys as an UPDATE's TSIG names them, read when a signed UPDATE first asks and again when the file is
// another, which is looked at once a second at most: no packet reads a file.
class update_keys
{
public:
    // The key named `owner` (lower case wire), null for none; `admin` says whether it may change any record.
    const tsig::key* find(const std::string& path, std::string_view owner, int64_t now_s);
    bool admin(const tsig::key& k) const;

private:
    struct entry
    {
        tsig::key key;
        bool admin{false};
    };
    std::vector<entry> m_keys;
    std::string m_path;
    int64_t m_looked{-1};
    struct timespec m_mtime{};
    off_t m_size{-1};
    ino_t m_ino{0};
};

// What an UPDATE did or why it was refused, for the runtime's log.
struct update_said
{
    std::string text;
    // The sender signed with a key of --keys; a line of anyone else is one anyone can cause.
    bool proven{false};
};

// Whether `q` is an UPDATE (opcode 5).
inline bool is_update(const uint8_t* q, size_t len)
{
    return len >= 12 && ((q[2] >> 3) & 0x0F) == 5;
}

// The most an admin's records of one runtime may be, records-update-<runtime> whole.
inline constexpr size_t update_records_max = size_t(4) << 20;
// The most challenges that may stand in the feed when an UPDATE adds one: an ACME client removes its own.
inline constexpr size_t update_challenges_max = 1024;

// The response to the UPDATE `q`, written to `out` (`cap` bytes); its length, 0 for none. What was done, or refused
// and why, goes into `said` for the runtime's log.
size_t answer_update(const zone_set& zones, std::string_view runtime, update_keys& keys, const std::string& keys_path,
                     const uint8_t* q, size_t len, uint8_t* out, size_t cap, update_said& said);

}   // namespace socketley::dns
