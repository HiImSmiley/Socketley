#pragma once
// STUN binding (RFC 8489, and RFC 3489's classic form without the magic cookie) as pure functions: a request written,
// a message read as a view of the caller's bytes, the address a server saw, and the answer to a request. No socket,
// timer or allocation; the transaction id is the caller's. The mesh's node asks with it from its raw socket and the
// coordination answers with it on --stun; rtc's STUN and ICE are built on the same.
#include <cstddef>
#include <cstdint>
#include <span>

#include <sys/socket.h>

namespace socketley::stun
{

constexpr uint32_t magic_cookie = 0x2112A442;
constexpr uint16_t binding_request = 0x0001;
constexpr uint16_t binding_success = 0x0101;
constexpr size_t header_size = 20;

struct txid
{
    uint8_t b[12];
};

struct message_view
{
    uint16_t type{0};
    // RFC 3489's clients send no magic cookie: their transaction id is all sixteen bytes after the length.
    bool classic{false};
    txid id{};
    const uint8_t* id16{nullptr};
    // The attributes, each walked and in bounds.
    std::span<const uint8_t> attributes;
    bool fingerprint{false};
};

enum class parse
{
    ok,
    not_stun,
    short_input,
    bad_fingerprint,
    bad_attr,
};

// The request's length, 20 or 28 with FINGERPRINT; 0 when `cap` is too small.
size_t write_binding_request(uint8_t* out, size_t cap, const txid& id, bool fingerprint);
// A success naming `seen` in XOR-MAPPED-ADDRESS, and nothing else unasked; 0 when `cap` is too small or `seen` is
// neither IPv4 nor IPv6.
size_t write_binding_success(uint8_t* out, size_t cap, const txid& id, const sockaddr_storage& seen, bool fingerprint);
// The answer to `request` as its kind of client reads one: MAPPED-ADDRESS for a classic one, FINGERPRINT when it sent
// one. At most 52 bytes, so an answer is never more than 2.6 times the smallest request.
size_t write_binding_answer(uint8_t* out, size_t cap, const message_view& request, const sockaddr_storage& seen);

// `in` read as one whole STUN message, its fingerprint checked when it has one.
parse read(std::span<const uint8_t> in, message_view& out);
// XOR-MAPPED-ADDRESS, or else MAPPED-ADDRESS; false when it has neither or one that does not read.
bool mapped_address(const message_view& m, sockaddr_storage& out);
// The two leading bits zero and the magic cookie at byte 4: what the mesh's raw socket filter also checks.
bool looks_like_stun(std::span<const uint8_t> in);

}   // namespace socketley::stun
