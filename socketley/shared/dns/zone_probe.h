#pragma once
// A zone checked from outside, as the world sees it (resolver_P90 Frage 3): its delegation at the parent, the NS set
// the parent holds against the zone's own, the glue against --publish, the DS against the zone's key, the chain of
// trust from the root (a validating resolver's AD), every name server on the current serial, and the signatures'
// time left. Blocking, off the loop: a dns runtime runs it every 15 minutes on a thread of its own, `socketley <ns>
// check` at once, and `acme issue` asks its questions through the same code.
#include <sys/socket.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::dns::zone_probe
{

// One question to `host`:`port` (a literal address) over UDP, again over TCP when the answer is truncated; the answer
// raw, empty when none came. `rd` sets RD, `dnssec` asks with DO. The question name is text.
std::string ask(const std::string& host, const std::string& port, const std::string& qname, uint16_t qtype, bool rd,
                bool dnssec = false);

// The NS names an answer holds in its answer section, or with `authority` in its authority section (a referral), as
// text without the trailing dot.
std::vector<std::string> ns_names(const std::string& msg, bool authority = false);

// The resolver checks ask through: SOCKETLEY_ACME_DNS_PROBE's address (host[:port], [v6]:port), else the first
// nameserver of /etc/resolv.conf; false when there is none or it says "off".
bool resolver_of(std::string& host, std::string& port, bool& off);

// The A and AAAA addresses of `name`, asked of the resolver, as literal text.
std::vector<std::string> addresses(const std::string& resolver, const std::string& port, const std::string& name);

struct zone_facts
{
    std::string origin;                  // text, no trailing dot
    std::vector<std::string> ns;         // the zone's own NS names, text
    uint32_t serial{0};
    std::vector<std::string> publish;    // --publish's addresses, text (glue to expect for names under the zone)
    std::vector<std::string> ds;         // the DS (digest 2) of each of its SEP keys, rdata; empty for an unsigned zone
    int64_t sig_expires_s{0};            // when its first signature ends; 0 for an unsigned zone
};

struct check
{
    std::string name;   // delegation, ns, glue, ds, chain, serial, signatures
    bool ok{false};
    std::string detail;
};

inline constexpr const char* check_names[] = {"delegation", "ns", "glue", "ds", "chain", "serial", "signatures"};

std::vector<check> probe(const zone_facts& z, int64_t now_s);

}   // namespace socketley::dns::zone_probe
