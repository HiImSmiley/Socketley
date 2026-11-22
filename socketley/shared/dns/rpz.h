#pragma once
// A Response Policy Zone (draft-vixie-dnsop-dns-rpz) as the rules of a list (filter.h's syntax), so a feed fetched by
// zone transfer is compiled, mapped and asked exactly as any other list. QNAME triggers: a name (`bad.example`) or
// every name below one (`*.bad.example`), each relative to the policy zone. Their actions:
//
//   CNAME .                NXDOMAIN
//   CNAME *.               NODATA
//   CNAME rpz-passthru.    not filtered (an allowing rule)
//   CNAME rpz-drop.        no answer at all
//   CNAME rpz-tcp-only.    over UDP an empty truncated answer, so the client asks again over TCP, where it is let by
//   A / AAAA <address>     local data: answered with the address (only from a feed the policy trusts, as any
//                          $dnsrewrite address, filter.h)
//
// IP, NSDNAME, NSIP and client IP triggers (rpz-ip, rpz-nsdname, rpz-nsip, rpz-client-ip) and a CNAME to another name
// are not taken, and counted.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "xfr_client.h"

namespace socketley::dns::rpz
{

struct counts
{
    uint64_t rules{0};
    uint64_t unsupported{0};
};

// The rules of the policy zone `origin` (lower case wire form), a line each.
std::string to_list(std::string_view origin, const std::vector<xfr::record>& records, counts& c);

}   // namespace socketley::dns::rpz
