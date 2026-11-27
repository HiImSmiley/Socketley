#pragma once
// DNSSEC validation (RFC 4033 to 4035, 5155, 6840), the pieces a resolver puts together for each zone cut: is this
// RRset signed by a key of its zone, is this DNSKEY set the one its parent's DS names, does this NSEC or NSEC3 record
// prove a name or a type is not there.
//
// The cryptography is OpenSSL's: RSA with SHA-1, SHA-256 and SHA-512 (algorithms 5, 7, 8, 10), ECDSA P-256 and P-384
// (13, 14), Ed25519 and Ed448 (15, 16); DS digests SHA-1, SHA-256 and SHA-384 (1, 2, 4), as RFC 8624 asks of a
// validator. An algorithm or digest outside these makes a zone insecure, not bogus. Every signature checked costs one
// of a budget, so an answer crafted with many keys of one tag and many signatures cannot spend a resolver's CPU
// (KeyTrap, CVE-2023-50387); NSEC3 iterations past 50 make a zone insecure (RFC 9276).
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::dns
{

enum class security : uint8_t
{
    indeterminate = 0,
    insecure = 1,
    secure = 2,
    bogus = 3,
};

std::string_view security_name(security s);

struct rrsig_fields
{
    uint16_t covered{0};
    uint8_t  algorithm{0};
    uint8_t  labels{0};
    uint32_t original_ttl{0};
    uint32_t expiration{0};
    uint32_t inception{0};
    uint16_t key_tag{0};
    std::string signer;           // lower case wire form
    std::string_view signature;
    // The data up to and including the signer's name, which is what the signature covers of the RRSIG itself.
    std::string_view fields;
};
// An RRSIG's data, its signer's name uncompressed as RFC 4034 3.1.7 requires; false when it does not read.
bool parse_rrsig(std::string_view rdata, rrsig_fields& out);

struct dnskey_fields
{
    uint16_t flags{0};
    uint8_t  protocol{0};
    uint8_t  algorithm{0};
    std::string_view key;
    uint16_t tag{0};
    bool zone_key() const { return (flags & 0x0100) != 0; }
    bool sep() const { return (flags & 0x0001) != 0; }
    bool revoked() const { return (flags & 0x0080) != 0; }
};
bool parse_dnskey(std::string_view rdata, dnskey_fields& out);

bool algorithm_supported(uint8_t algorithm);
bool digest_supported(uint8_t digest_type);

// 1 when `signature` is `public_key`'s over `data` under `algorithm`, 0 when it is not, -1 when the algorithm is one
// this build does not verify.
int verify_signature(uint8_t algorithm, std::string_view public_key, std::string_view data, std::string_view signature);

// 1 when the DS record `ds` names the key `dnskey` of zone `owner` (wire form), 0 when not, -1 for a digest type not
// supported.
int ds_matches(std::string_view owner, std::string_view dnskey, std::string_view ds);

// Whether `now` lies in a signature's window, in RFC 1982's serial arithmetic, an hour of either clock's error allowed.
bool within_window(uint32_t inception, uint32_t expiration, uint32_t now, uint32_t skew = 3600);

// How many signatures may still be checked for the client question being answered, and how many SHA-1 rounds of
// NSEC3 hashing (a name costs its iterations and one) it may still take.
struct validation_budget
{
    int left{16};
    int hashes{1500};
};

// The RRSIGs of one set that are looked at, in the order given (a zone rolling its algorithm has two to four).
inline constexpr int max_signatures = 8;

// An RRset in canonical form: owner and the names inside each rdata lower case (expand_rdata gives them so).
struct rrset_view
{
    std::string_view owner;
    uint16_t type{0};
    uint16_t rclass{1};
    const std::vector<std::string>* rdata{nullptr};
};

struct verdict
{
    security state{security::indeterminate};
    uint16_t ede{0xFFFF};
    // The signature's own limit on how long the set may be cached: its original TTL and the time to its expiry.
    uint32_t ttl_cap{0xFFFFFFFF};
    // For a set expanded from a wildcard, the labels the wildcard had, so the caller proves no closer name exists.
    bool wildcard{false};
    uint8_t wildcard_labels{0};
};

// `set` checked against its RRSIGs `sigs` with the DNSKEY records `keys` of `zone` (wire form): secure when a
// signature by one of the zone's keys, in its window, verifies.
verdict validate_rrset(const rrset_view& set, const std::vector<std::string>& sigs, const std::vector<std::string>& keys,
                       std::string_view zone, uint32_t now, validation_budget& budget);

// The DNSKEY set of `zone` checked against the DS records `ds` its parent gave (or a trust anchor's): secure when a
// DS names a key of the set and that key signs the set.
verdict validate_dnskeys(std::string_view zone, const std::vector<std::string>& keys, const std::vector<std::string>& sigs,
                         const std::vector<std::string>& ds, uint32_t now, validation_budget& budget);

// A name a type bitmap says is a delegation (NS without SOA) or a DNAME, below which its zone's records prove nothing
// (RFC 6840 4.1).
bool cut_or_dname(std::string_view bitmap);

// NSEC: whether the span from `owner` to `next` covers `name` (all wire form), the last span wrapping to the apex.
bool nsec_covers(std::string_view owner, std::string_view next, std::string_view name);

// NSEC3 (RFC 5155 5): the hash of `name` iterated `iterations` times with `salt`, raw; and the base32hex form a
// record's owner gives it in.
std::string nsec3_hash(std::string_view name, std::string_view salt, uint16_t iterations);
// The same charged to a question's budget (CVE-2023-50868): empty, and nothing hashed, once it would overspend it.
std::string nsec3_hash(std::string_view name, std::string_view salt, uint16_t iterations, validation_budget& budget);
// The raw hash an NSEC3 owner's first label spells; empty when it spells none.
std::string nsec3_owner_hash(std::string_view owner);
std::string base32hex_encode(std::string_view raw);
bool base32hex_decode(std::string_view text, std::string& raw);
// Whether the span from `owner_hash` to `next_hash` covers `hash` (raw), the last span wrapping.
bool nsec3_covers(std::string_view owner_hash, std::string_view next_hash, std::string_view hash);

struct nsec3_fields
{
    uint8_t algorithm{0};
    uint8_t flags{0};
    uint16_t iterations{0};
    std::string_view salt;
    std::string_view next;   // raw hash
    std::string_view bitmap;
    bool opt_out() const { return (flags & 1) != 0; }
};
bool parse_nsec3(std::string_view rdata, nsec3_fields& out);

// The most NSEC3 iterations a validator accepts before it calls a zone insecure (RFC 9276 3.2).
inline constexpr uint16_t max_nsec3_iterations = 50;

// An NSEC3 record of a proof: its owner's raw hash and its rdata.
struct nsec3_record
{
    std::string owner_hash;
    std::string_view rdata;
};

struct nsec3_denial
{
    bool proven{false};
    bool opt_out{false};    // the span over the next closer name is opt-out: an unsigned delegation may be there
    bool too_many{false};   // a record of more than max_nsec3_iterations
    bool spent{false};      // the question's hashing budget ran out before a proof was found
};

// Whether signed NSEC3 records prove that `name` (wire, lower case) has no `qtype` (nodata) or is not there (RFC 5155
// 8.5-8.7), or, for an answer a wildcard of `wildcard_labels` labels expanded (-1: none), that the next closer name is
// not there (8.8).
nsec3_denial nsec3_deny(std::string_view name, uint16_t qtype, bool positive, bool nodata, int wildcard_labels,
                        const std::vector<nsec3_record>& records, validation_budget& budget);

// An NSEC or NSEC3 record of a proof, as it came.
struct proof_record
{
    uint16_t type{0};
    std::string_view owner, rdata;
};

// Whether signed NSEC records prove that `name` has no `qtype` (nodata: its own record, or the wildcard's at its closest
// encloser without the type) or is not there (a span over it and over that wildcard), or, for a wildcard's expansion,
// that the name itself is not there (RFC 4035 5.4, 3.1.3).
bool nsec_deny(std::string_view name, uint16_t qtype, bool positive, bool nodata, const std::vector<proof_record>& records);

struct no_ds_proof
{
    bool matched{false};    // a record is the zone's own
    bool cut{false};        // and says it is a delegation (NS without SOA)
    bool opt_out{false};    // an opt-out span may hide an unsigned delegation
    bool too_many{false};   // a record of more than max_nsec3_iterations, not hashed for
    bool spent{false};      // the budget ran out before a record of the zone's own was found
};

// What a parent's signed answer of no DS says of `zone` (wire, lower case): whether it is an unsigned delegation or a
// name inside the parent (RFC 4035 5.2, RFC 5155 8.6).
no_ds_proof prove_no_ds(std::string_view zone, const std::vector<proof_record>& records, validation_budget& budget);

}   // namespace socketley::dns
