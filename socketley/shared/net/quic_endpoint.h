#pragma once
// QUIC (RFC 9000) on the ring, for any application that names its ALPN: the UDP sockets of a port, the connections
// on them, their handshakes, timers and packets, the shards' shared port, Retry, and the bounds a stranger meets.
// QUIC is ngtcp2's and its TLS 1.3 OpenSSL's through ngtcp2's helper. An application -- HTTP/3 (shared/http/
// h3_endpoint), DNS over QUIC (shared/dns/doq) -- is told of its streams through quic::app (quic_conn.h) and never
// reaches a packet; the packet path, the congestion controller and the loss recovery do not reach it at all.
//
// Lifted out of h3_endpoint.cpp, which held this and HTTP/3 in one, so DoQ and SMB over QUIC need not copy it.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#include <sys/socket.h>

#include "../runtime/latency_histogram.h"

struct io_request;
class io_handler;
class event_loop;
namespace socketley::net { class name_gate; }

namespace socketley::quic
{

struct endpoint;
struct conn;
class app;

// How an endpoint is opened. `cert`/`key` are the files its context watches, `ca` a client CA or empty.
struct options
{
    // What a completion of this endpoint is dispatched by: the runtime that holds it, which the event loop knows.
    io_handler* owner{nullptr};
    uint16_t    port{0};
    uint32_t    shard{0};
    uint32_t    shards{1};
    std::string cert, key, ca;
    // The address to listen on, IPv4 or IPv6, or empty for every address of both, each family a socket of its own.
    std::string bind;
    // The runtime's name and what it serves, for the log: "storage", "HTTP/3".
    std::string who{"quic"}, what{"QUIC"};
    // The bidirectional streams a client may have open at once, the unidirectional ones it may open, and the
    // connections the endpoint holds.
    uint64_t    max_streams{128};
    uint64_t    max_uni_streams{3};
    size_t      max_conns{4096};
    // An application's bound on a request head, which it reads back through max_head_of().
    size_t      max_head{32 * 1024};
    // Handshakes under way past which a new client proves its address with a Retry first (RFC 9000 8.1.2), so
    // datagrams with forged sources cannot fill the table; 0 always retries.
    size_t      retry_after{64};
    // bbr, cubic or reno. BBR by default: it paces by the path's measured rate and round trip rather than backing
    // off at every loss, so a link that loses a packet in a hundred at 50 ms -- Wi-Fi, mobile -- carried a download
    // ten to twenty times faster than with CUBIC, and as fast without loss.
    std::string cc{"bbr"};
    // The name of the shards' inboxes, which two endpoints of one port in one runtime must not share.
    std::string inbox_tag{"h3"};
    // The names a client must ask for to be answered (tls_context::check_names), null for any.
    std::shared_ptr<const socketley::net::name_gate> names;
    // Told the address of a client those names turned away at its handshake, for the runtime's --shield.
    std::function<void(const sockaddr_storage&, std::string_view ja4)> turned_away;
};

struct endpoint_free { void operator()(endpoint* e) const; };
using endpoint_ptr = std::unique_ptr<endpoint, endpoint_free>;

// Opens the socket and the context; empty with `err` set when it cannot. `loop` is the ring every read, write and
// timer of this endpoint goes through, and `a` is told about its connections for as long as it lives.
endpoint_ptr open(const options& o, app& a, event_loop& loop, std::string& err);

// Whether this request is one of the endpoint's, and its completion. Asked before every other owner, because the
// endpoint's reads and timers carry no connection of their own.
bool owns(const endpoint& e, const io_request* req);
void completion(endpoint& e, io_request* req, int res);
// An endpoint let go of with a read or a timer still in the ring is kept, stopped, until the last of them is
// answered, and the host hands those completions here.
bool owns_retired(const io_request* req);
void completion_retired(io_request* req, int res);

// The client role: an endpoint that listens nowhere and dials, checking servers against `o.ca` (the system's roots
// when empty), and a connection dialled to `to`, its certificate checked against `name`, which SNI also says. The
// application hears of it as of a server's connection, but ready() once its handshake is done, gone() when it ends.
endpoint_ptr open_client(const options& o, app& a, event_loop& loop, std::string& err);
std::shared_ptr<conn> dial(endpoint& e, const sockaddr_storage& to, socklen_t to_len, const std::string& name,
                           std::string& why);
// A dial that checks no certificate and sends no name: only for opportunistic privacy (RFC 9539, DNS over QUIC to an
// authoritative server), where the alternative is cleartext and a failed handshake falls back to it.
std::shared_ptr<conn> dial_unauthenticated(endpoint& e, const sockaddr_storage& to, socklen_t to_len,
                                           std::string& why);

// Once per turn of the loop, after the completions: every connection whose state moved writes its packets.
void flush(endpoint& e);
size_t open_conns(const endpoint& e);

// What an endpoint counted, for the socketley_quic_* series: connections it accepted or dialled, handshakes finished,
// Retries sent, and of every connection ended and every one held now the packets ngtcp2 found lost and the bytes each
// way; `rtt`, each ended connection's smoothed round trip.
struct counters
{
    uint64_t connections{0}, handshakes{0}, retries{0}, packets_lost{0}, bytes_received{0}, bytes_sent{0};
    latency_histogram rtt;
    void add(const counters& o)
    {
        connections += o.connections;
        handshakes += o.handshakes;
        retries += o.retries;
        packets_lost += o.packets_lost;
        bytes_received += o.bytes_received;
        bytes_sent += o.bytes_sent;
        rtt.merge(o.rtt);
    }
};
counters counted(const endpoint& e);
// `c` as a runtime's stats lines: quic_connections, quic_handshakes, quic_retries, quic_packets_lost,
// quic_bytes_received, quic_bytes_sent and the histogram quic_rtt.
inline void put_stats(std::string& out, const counters& c)
{
    const std::pair<const char*, uint64_t> rows[] = {
        {"quic_connections", c.connections}, {"quic_handshakes", c.handshakes}, {"quic_retries", c.retries},
        {"quic_packets_lost", c.packets_lost}, {"quic_bytes_received", c.bytes_received},
        {"quic_bytes_sent", c.bytes_sent}};
    for (const auto& [name, v] : rows)
        out.append(name).append(":").append(std::to_string(v)).append("\n");
    c.rtt.put(out, "quic_rtt");
}
uint16_t port_of(const endpoint& e);
// Every connection told it ends, the socket closed.
void stop(endpoint& e);

}   // namespace socketley::quic
