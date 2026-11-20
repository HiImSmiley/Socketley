#pragma once
// HTTP/3's client side (RFC 9114) as an application of the QUIC endpoint's client role: one connection to each server,
// kept and shared by every request to it at once, a request a stream. For a resolver's --forward h3://, whose
// requests are a POST of a DNS message; HTTP/3 and QPACK are nghttp3's.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include <sys/socket.h>

#include "../net/quic_endpoint.h"

struct io_request;
class event_loop;
class io_handler;

namespace socketley::h3
{

class client
{
public:
    // A ticket's answer: its status and body, or status 0 when no answer came.
    using answer_fn = std::function<void(uint64_t ticket, int status, std::string body)>;

    // `ca` is what the servers' certificates are checked against, the system's roots when empty.
    client(event_loop& loop, io_handler* owner, answer_fn answer, std::string ca);
    ~client();
    client(const client&) = delete;
    client& operator=(const client&) = delete;

    // A POST of `body` of `type` to `path` on the server at `to`, its certificate and :authority `name`; false when it
    // could not be sent at all.
    bool post(uint64_t ticket, const sockaddr_storage& to, socklen_t to_len, const std::string& name,
              const std::string& path, std::string_view type, std::string body);
    void cancel(uint64_t ticket);
    bool owns(const io_request* req) const;
    void completion(io_request* req, int res);
    // Once a turn: the answers found handed on, then what is to be sent written.
    void flush();
    // Connections with nothing asked of them for a while closed.
    void tick(int64_t now_ms);
    void stop();

    struct counters
    {
        uint64_t sent{0}, connects{0}, failed{0};
    };
    const counters& counted() const;
    // The endpoint's socketley_quic_* figures.
    quic::counters quic_counted() const;

    struct impl;
    std::unique_ptr<impl> m;
};

}   // namespace socketley::h3
