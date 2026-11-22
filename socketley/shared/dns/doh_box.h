#pragma once
// The entrance's road to a resolver's DoH: the DNS message it took out of an HTTP request (GET's dns=, a POST's body),
// sent as one message on a SOCK_SEQPACKET connection to the dns runtime's DoH mailbox -- doh-<shard>.sock, beside the
// resolve-<shard>.sock of daemon.resolver -- with the client it came from and the device its path named; and the
// answer back as one message on that connection. No HTTP/1.1 lies between the two: the entrance writes the HTTP answer.
//
// Both ends are processes of this daemon, and the mailbox believes the client a question names only on a connection
// whose credentials (SO_PEERCRED) are this user's, root's or the daemon's account's, as the mailbox of daemon.resolver
// takes a question at all only from one; the entrance speaks only to a mailbox whose process is one of those.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace socketley::dns::doh_box
{

inline constexpr uint8_t version = 1;

// A question: version, the client's family (0 for this machine, 4, 6), the device's length, flags, a ticket the answer
// carries back (big-endian), the client's address (an IPv4 one in the first four bytes), then the device's name and
// the DNS message.
inline constexpr size_t question_head = 24;
inline constexpr uint8_t flag_post = 1;   // asked by POST, counted as such

// An answer: the question's ticket, a verdict, then the DNS message when the verdict is `answered`.
inline constexpr size_t answer_head = 5;
enum class verdict : uint8_t
{
    answered = 0,     // 200 with the message
    forbidden = 1,    // 403: the resolver does not answer this client
    not_a_query = 2,  // 400: the message is not a query
    no_answer = 3,    // 502: none was found
};

// A client connection handed over whole, its descriptor beside the message (SCM_RIGHTS): this kind (a question's
// first byte is its version, never this), a byte kept at 0, the length of the Alt-Svc its answers carry (big-endian),
// that Alt-Svc, then the bytes the entrance already read off the connection -- its TLS ClientHello. Sent only to a
// mailbox that said it takes connections: a message of answer_head bytes with ticket 0 and the verdict below, sent
// once as the connection to it is accepted.
inline constexpr uint8_t kind_connection = 0x80;
inline constexpr size_t connection_head = 4;
inline constexpr uint8_t takes_connections = 0x80;

inline void put_connection_head(std::string& out, std::string_view alt_svc)
{
    const size_t a = alt_svc.size() > 0xffff ? 0 : alt_svc.size();
    out += static_cast<char>(kind_connection);
    out += '\0';
    out += static_cast<char>(a >> 8);
    out += static_cast<char>(a & 0xff);
    out.append(alt_svc.substr(0, a));
}

// A handed-over connection's message: false for one too short for the length it states.
inline bool take_connection(const uint8_t* d, size_t n, std::string_view& alt_svc, std::string_view& backlog)
{
    if (n < connection_head || d[0] != kind_connection)
        return false;
    const size_t a = (size_t{d[2]} << 8) | d[3];
    if (n < connection_head + a)
        return false;
    alt_svc = std::string_view(reinterpret_cast<const char*>(d + connection_head), a);
    backlog = std::string_view(reinterpret_cast<const char*>(d + connection_head + a), n - connection_head - a);
    return true;
}

// Whether an answer-sized message is the mailbox's word that it takes connections.
inline bool says_takes_connections(const uint8_t* d, size_t n)
{
    return n == answer_head && d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 0 && d[4] == takes_connections;
}

// The socket of shard `shard`'s DoH mailbox, in the directory resolver_mailbox_dir() names.
inline std::string socket_name(uint32_t shard)
{
    return "doh-" + std::to_string(shard) + ".sock";
}

struct question
{
    sockaddr_storage client{};   // AF_UNIX for family 0: a client of this machine, as the mailbox's are
    uint32_t ticket{0};
    uint8_t flags{0};
    std::string_view device;
    const uint8_t* msg{nullptr};
    size_t len{0};
};

// The head of a question into `out` (question_head bytes, then the device): false for a device longer than a byte
// can say or a client address that is not one.
inline bool put_question(std::string& out, uint32_t ticket, uint8_t flags, std::string_view client_ip,
                         std::string_view device)
{
    if (device.size() > 255)
        return false;
    uint8_t h[question_head] = {};
    h[0] = version;
    if (!client_ip.empty())
    {
        char ip[INET6_ADDRSTRLEN];
        if (client_ip.size() >= sizeof ip)
            return false;
        std::memcpy(ip, client_ip.data(), client_ip.size());
        ip[client_ip.size()] = '\0';
        if (::inet_pton(AF_INET, ip, h + 8) == 1)
            h[1] = 4;
        else if (::inet_pton(AF_INET6, ip, h + 8) == 1)
            h[1] = 6;
        else
            return false;
    }
    h[2] = static_cast<uint8_t>(device.size());
    h[3] = flags;
    h[4] = static_cast<uint8_t>(ticket >> 24);
    h[5] = static_cast<uint8_t>(ticket >> 16);
    h[6] = static_cast<uint8_t>(ticket >> 8);
    h[7] = static_cast<uint8_t>(ticket);
    out.append(reinterpret_cast<const char*>(h), sizeof h);
    out.append(device);
    return true;
}

// A question read from a datagram of `n` bytes: false for one this version cannot read, or one with no DNS header.
inline bool take_question(const uint8_t* d, size_t n, question& q)
{
    if (n < question_head || d[0] != version)
        return false;
    const size_t dev = d[2];
    if (n < question_head + dev + 12)
        return false;
    q.client = sockaddr_storage{};
    if (d[1] == 4)
    {
        auto* a = reinterpret_cast<sockaddr_in*>(&q.client);
        a->sin_family = AF_INET;
        std::memcpy(&a->sin_addr, d + 8, 4);
    }
    else if (d[1] == 6)
    {
        auto* a = reinterpret_cast<sockaddr_in6*>(&q.client);
        a->sin6_family = AF_INET6;
        std::memcpy(&a->sin6_addr, d + 8, 16);
    }
    else if (d[1] == 0)
        q.client.ss_family = AF_UNIX;
    else
        return false;
    q.flags = d[3];
    q.ticket = (uint32_t{d[4]} << 24) | (uint32_t{d[5]} << 16) | (uint32_t{d[6]} << 8) | d[7];
    q.device = std::string_view(reinterpret_cast<const char*>(d + question_head), dev);
    q.msg = d + question_head + dev;
    q.len = n - question_head - dev;
    return true;
}

inline void put_answer_head(uint8_t* h, uint32_t ticket, verdict v)
{
    h[0] = static_cast<uint8_t>(ticket >> 24);
    h[1] = static_cast<uint8_t>(ticket >> 16);
    h[2] = static_cast<uint8_t>(ticket >> 8);
    h[3] = static_cast<uint8_t>(ticket);
    h[4] = static_cast<uint8_t>(v);
}

// An answer's ticket and verdict: false for a datagram too short to hold them or a verdict this version does not know.
inline bool take_answer(const uint8_t* d, size_t n, uint32_t& ticket, verdict& v)
{
    if (n < answer_head || d[4] > static_cast<uint8_t>(verdict::no_answer))
        return false;
    ticket = (uint32_t{d[0]} << 24) | (uint32_t{d[1]} << 16) | (uint32_t{d[2]} << 8) | d[3];
    v = static_cast<verdict>(d[4]);
    return true;
}

}   // namespace socketley::dns::doh_box
