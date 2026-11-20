#pragma once
// Aggressive use of the DNSSEC-validated cache (RFC 8198): the NSEC and NSEC3 records a secure zone's validated
// answers proved with, its SOA, and the records of a wildcard a validated answer was expanded from, kept per zone, so
// a later question they already answer -- a name in a span no name is in, a type a name does not have, a name a
// wildcard stands for -- is answered from them, secure, and never asked. Only a secure zone's records are kept, and an
// opt-out span or a delegation point proves nothing here.
//
// One per resolver, so one per shard: what one shard learnt another asks once more for itself.
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "canonical.h"
#include "../util/transparent_string.h"

namespace socketley::dns
{

class denial_cache
{
public:
    // A record as it goes into an answer; `ttl` the seconds it has left.
    struct record
    {
        std::string owner;
        uint16_t type{0};
        uint32_t ttl{0};
        std::string rdata;
    };
    // A validated RRset with its signatures, as the answer that proved it held it.
    struct rrset
    {
        std::string owner;
        uint16_t type{0};
        uint32_t ttl{0};
        std::vector<std::string> rdata, sigs;
    };

    // The NSEC, NSEC3 and SOA sets of a secure zone's validated proof; others are passed over.
    void learn(std::string_view zone, const std::vector<rrset>& sets, uint32_t now_s);
    // A wildcard's RRset (owner "*.<encloser>") of a secure zone, as its expansion was signed.
    void learn_wildcard(std::string_view zone, const rrset& set, uint32_t now_s);

    struct answer
    {
        uint8_t rcode{0};
        std::vector<record> an, ns;
    };
    // `qname` of `qtype` answered from what is kept: NXDOMAIN, NODATA or a wildcard's records, each with the records
    // that prove it and their signatures; false when what is kept does not prove it.
    bool synthesize(std::string_view qname, uint16_t qtype, uint32_t now_s, answer& out);

    size_t size() const { return m_count; }
    void clear();

    // Bounds: zones kept, and records of one zone, past which the zone's oldest knowledge is let go.
    static constexpr size_t max_zones = 4096, max_per_zone = 8192;

private:
    struct entry
    {
        std::string owner;
        std::vector<std::string> rdata, sigs;
        uint32_t expires{0};
    };
    struct canon_less
    {
        bool operator()(const std::string& a, const std::string& b) const { return canonical_less(a, b); }
    };
    struct zone_data
    {
        entry soa;
        uint32_t soa_minimum{0};
        std::map<std::string, entry, canon_less> nsec;
        std::string salt;
        uint16_t iterations{0};
        std::map<std::string, entry> nsec3;            // by the owner's raw hash
        std::map<std::pair<std::string, uint16_t>, entry> wild;
        size_t count() const { return nsec.size() + nsec3.size() + wild.size(); }
    };

    zone_data* zone_for(std::string_view qname, std::string& zone);
    bool from_nsec(zone_data& z, std::string_view zone, std::string_view qname, uint16_t qtype, uint32_t now_s,
                   answer& out);
    bool from_nsec3(zone_data& z, std::string_view zone, std::string_view qname, uint16_t qtype, uint32_t now_s,
                    answer& out);

    std::unordered_map<std::string, zone_data, string_hash, string_equal> m_zones;
    size_t m_count{0};
};

}   // namespace socketley::dns
