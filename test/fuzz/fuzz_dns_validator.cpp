// Fuzz target: DNSSEC validation of sets an upstream sends (socketley/shared/dns/validator.cpp).
//
// An answer's RRset, its RRSIGs, the zone's DNSKEYs and the parent's DS are whoever answered's to write -- or a
// forger's. The record parsers alone are fuzz_dns_resolver's mode 4; this target hands whole sets to validate_rrset and
// validate_dnskeys. Most fuzzed signatures would fail the cheap checks before any key is tried, so with bit 0 of the
// first byte the harness makes each RRSIG one the validator has to verify: the type it covers, the zone as signer, a
// window around now, and the algorithm and key tag of one of the keys -- the work a forger can ask for.
//
// An input: one byte of flags, then the zone (a wire name, a length byte and labels), then counts of rdata, RRSIGs,
// DNSKEYs and DS (a byte each, at most 8), then each record as a two-byte length and its bytes.
//
// What must hold beside no report from the sanitizers: the budget a client question has is never overspent (it stays
// at or above zero, and starts at 16), and a verdict is one of the states.

#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "fuzz_common.h"
#include "shared/dns/validator.h"

namespace
{

namespace dn = socketley::dns;

struct reader
{
    const uint8_t* d;
    size_t n, at{0};
    bool byte(uint8_t& v)
    {
        if (at >= n)
            return false;
        v = d[at++];
        return true;
    }
    bool record(std::string& out)
    {
        if (at + 2 > n)
            return false;
        const size_t l = std::min<size_t>((size_t{d[at]} << 8 | d[at + 1]), n - at - 2);
        out.assign(reinterpret_cast<const char*>(d + at + 2), l);
        at += 2 + l;
        return true;
    }
    bool name(std::string& out)
    {
        out.clear();
        while (at < n && out.size() < 255)
        {
            const size_t l = std::min<size_t>(d[at] & 0x3f, n - at - 1);
            out.push_back(static_cast<char>(l));
            out.append(reinterpret_cast<const char*>(d + at + 1), l);
            at += 1 + l;
            if (l == 0)
                return true;
        }
        out.push_back('\0');
        return !out.empty();
    }
};

// RFC 4034 appendix B: a DNSKEY's tag, over its rdata.
uint16_t key_tag(std::string_view rdata)
{
    uint32_t ac = 0;
    for (size_t i = 0; i < rdata.size(); ++i)
        ac += (i & 1) ? static_cast<uint8_t>(rdata[i]) : static_cast<uint32_t>(static_cast<uint8_t>(rdata[i])) << 8;
    ac += (ac >> 16) & 0xFFFF;
    return static_cast<uint16_t>(ac & 0xFFFF);
}

// The labels of a wire name, the root not counted: what an RRSIG over its owner says.
uint8_t labels_of(std::string_view w)
{
    uint8_t n = 0;
    for (size_t at = 0; at < w.size() && w[at] != 0; at += 1 + static_cast<uint8_t>(w[at]))
        ++n;
    return n;
}

void put16(std::string& s, size_t at, uint16_t v)
{
    s[at] = static_cast<char>(v >> 8);
    s[at + 1] = static_cast<char>(v);
}
void put32(std::string& s, size_t at, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        s[at + i] = static_cast<char>(v >> (24 - 8 * i));
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::current_data() = data;
    fuzz::current_size() = size;
    if (size < 8 || size > (64u << 10))
        return 0;
    reader r{data, size};
    uint8_t flags = 0, n_rd = 0, n_sig = 0, n_key = 0, n_ds = 0;
    std::string zone;
    if (!r.byte(flags) || !r.name(zone) || !r.byte(n_rd) || !r.byte(n_sig) || !r.byte(n_key) || !r.byte(n_ds))
        return 0;
    std::vector<std::string> rdata(std::min<uint8_t>(n_rd, 8)), sigs(std::min<uint8_t>(n_sig, 8)),
        keys(std::min<uint8_t>(n_key, 8)), ds(std::min<uint8_t>(n_ds, 8));
    for (auto* set : {&rdata, &sigs, &keys, &ds})
        for (auto& x : *set)
            if (!r.record(x))
                x.clear();
    const uint32_t now = 1'700'000'000;
    const uint16_t type = 1;

    // Signatures made worth verifying: covering the set's type (or DNSKEY for the key set), signed by the zone, in
    // their window, naming one of the keys by its algorithm and tag; what follows the signer is the signature.
    const auto made = [&](uint16_t covered) {
        std::vector<std::string> out = sigs;
        if (!(flags & 1) || keys.empty())
            return out;
        for (size_t i = 0; i < out.size(); ++i)
        {
            std::string& s = out[i];
            const std::string& k = keys[i % keys.size()];
            const std::string sig = s.size() > 18 ? s.substr(18) : s;
            s.assign(18, '\0');
            put16(s, 0, covered);
            s[2] = static_cast<char>(k.size() > 3 ? static_cast<uint8_t>(k[3]) : 8);
            s[3] = static_cast<char>(labels_of(zone));
            put32(s, 4, 300);
            put32(s, 8, now + 1000);
            put32(s, 12, now - 1000);
            put16(s, 16, key_tag(k));
            s += zone;
            s += sig;
        }
        return out;
    };

    dn::validation_budget budget;
    FUZZ_CHECK(budget.left == 16, "a question's budget that does not start at 16");
    dn::rrset_view set{zone, type, 1, &rdata};
    const auto v1 = dn::validate_rrset(set, made(type), keys, zone, now, budget);
    FUZZ_CHECK(budget.left >= 0, "a set validated past its question's budget");
    const auto v2 = dn::validate_dnskeys(zone, keys, made(48), ds, now, budget);
    FUZZ_CHECK(budget.left >= 0, "a key set validated past its question's budget");
    for (const auto& v : {v1, v2})
        FUZZ_CHECK(v.state == dn::security::secure || v.state == dn::security::insecure ||
                       v.state == dn::security::bogus || v.state == dn::security::indeterminate,
                   "a verdict of no state");
    // The same work again with what is left: a spent budget is spent.
    if (budget.left == 0)
    {
        const auto v3 = dn::validate_rrset(set, made(type), keys, zone, now, budget);
        FUZZ_CHECK(budget.left == 0, "a spent budget that was spent again");
        FUZZ_CHECK(v3.state != dn::security::secure, "a set called secure with no budget left to check it");
    }
    return 0;
}
