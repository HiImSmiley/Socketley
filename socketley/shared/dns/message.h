#pragma once
// A query as a resolver reads it, and the OPT record it answers with: the header, the one question, and what EDNS
// carries (RFC 6891) -- the payload size, DO, a cookie (RFC 7873), an ECS option it removes (RFC 7871), keepalive
// (RFC 7828), and the runtime name the machine's own processes send over the resolver's mailbox. Written back: an
// Extended DNS Error (RFC 8914), a cookie, keepalive and padding to RFC 8467's blocks.
//
// Nothing here allocates: a query is read into fixed fields, and an OPT is written into the answer's own buffer.
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "wire.h"

namespace socketley::dns
{

// Extended DNS Error codes (RFC 8914 4, and 27 from RFC 9276).
namespace ede
{
inline constexpr uint16_t other = 0, unsupported_dnskey_algorithm = 1, unsupported_ds_digest = 2, stale_answer = 3,
                          forged_answer = 4, indeterminate = 5, bogus = 6, signature_expired = 7,
                          signature_not_yet_valid = 8, dnskey_missing = 9, rrsigs_missing = 10, no_zone_key_bit = 11,
                          nsec_missing = 12, cached_error = 13, not_ready = 14, blocked = 15, censored = 16,
                          filtered = 17, prohibited = 18, stale_nxdomain = 19, not_authoritative = 20,
                          not_supported = 21, no_reachable_authority = 22, network_error = 23, invalid_data = 24,
                          unsupported_nsec3_iterations = 27;
// No error to say.
inline constexpr uint16_t none = 0xFFFF;
}

// EDNS option codes.
namespace opt_code
{
inline constexpr uint16_t ecs = 8, cookie = 10, keepalive = 11, padding = 12, ede = 15;
// The name of the runtime asking, from the range RFC 6891 9 leaves for local use; believed over the mailbox alone.
inline constexpr uint16_t runtime_name = 65001;
}

inline constexpr size_t max_runtime_name = 64;

struct query_view
{
    uint16_t id{0};
    uint8_t  opcode{0};
    bool     rd{false}, cd{false}, ad{false};
    uint8_t  qname[max_name];      // lower case, wire form
    size_t   qname_len{0};
    uint16_t qtype{0}, qclass{0};
    // Where the question ends; the client's own spelling of the name is in the query from offset 12 up to it.
    size_t   question_end{0};

    bool     edns{false};
    uint8_t  edns_version{0};
    uint16_t udp_size{512};
    bool     do_bit{false};
    bool     keepalive{false};
    // The client padded its query (RFC 7830), so an answer over an encrypted transport is padded too (RFC 8467).
    bool     padding{false};
    bool     ecs{false};
    // A client cookie of 8 bytes, and the server cookie it brought back (8 to 32 bytes), if any.
    bool     cookie{false};
    uint8_t  client_cookie[8]{};
    uint8_t  server_cookie[32]{};
    uint8_t  server_cookie_len{0};
    // The runtime that asked, for the mailbox; empty from anywhere else.
    char     runtime[max_runtime_name]{};
    uint8_t  runtime_len{0};

    std::string_view name() const { return {reinterpret_cast<const char*>(qname), qname_len}; }
    std::string_view runtime_name() const { return {runtime, runtime_len}; }
};

enum class query_verdict : uint8_t
{
    ok,
    drop,      // a response, or too short to answer: nothing goes back
    formerr,   // a query that does not read
    notimp,    // an opcode other than QUERY
    badvers,   // an EDNS version above 0 (RFC 6891 6.1.3)
};

// The query in `q`, read into `out`. Every length is checked against the message; a query with more than one
// question, or with answer or authority records, is a FORMERR, as is an OPT with its owner other than the root, a
// second OPT, or an option that runs past the record.
query_verdict read_query(const uint8_t* q, size_t len, query_view& out);

// What an answer's OPT record says.
struct opt_out
{
    uint16_t       udp_size{udp_payload};
    bool           do_bit{false};
    uint8_t        ext_rcode{0};        // the upper eight bits of a 12-bit rcode
    uint16_t       ede_code{ede::none};
    std::string_view ede_text{};
    // The client's 8 bytes and the server's, written back as one option when given.
    const uint8_t* cookie{nullptr};
    size_t         cookie_len{0};
    // In units of 100 ms; 0xFFFF for none.
    uint16_t       keepalive{0xFFFF};
    // Pad the whole message to a multiple of this many bytes (RFC 8467: 468 for answers), 0 for none.
    uint16_t       pad_block{0};
};

// The OPT record appended to `w`, its ARCOUNT raised by one at offset 10; false, with `w` as it was, when the record
// does not fit within the writer's limit, padding dropped first.
bool write_opt(writer& w, const opt_out& o);

// The block an encrypted transport pads answers to (RFC 8467 4.1), and queries.
inline constexpr uint16_t pad_answers = 468;
inline constexpr uint16_t pad_queries = 128;

}   // namespace socketley::dns
