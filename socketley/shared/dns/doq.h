#pragma once
// DNS over QUIC (RFC 9250), the server side, as an application of the QUIC endpoint (shared/net/quic_endpoint): ALPN
// "doq", one query a client-initiated bidirectional stream, the message after a two-byte length with its ID 0, the
// answer the same way on the same stream with its end. What a question is answered with is the owner's to say, now or
// on a later turn; a stream the client reset, or a connection that went, takes no answer.
//
// A protocol error -- a stream of another kind, a query that runs past its length or ends before it, an ID other
// than 0 -- ends the connection with DOQ_PROTOCOL_ERROR (RFC 9250 4.3).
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

namespace socketley::dns
{

class doq_server
{
public:
    struct question
    {
        const uint8_t* msg{nullptr};
        size_t len{0};
        const sockaddr_storage* peer{nullptr};
        // The first label of the name the client asked for in its SNI, which may be a device's id.
        std::string_view device;
    };
    // The answer, or empty for none: the stream is then reset as a request cancelled.
    using answer_fn = std::function<void(const uint8_t* msg, size_t len)>;
    using ask_fn = std::function<void(const question& q, answer_fn answer)>;

    explicit doq_server(ask_fn ask);
    ~doq_server();
    doq_server(const doq_server&) = delete;
    doq_server& operator=(const doq_server&) = delete;

    // The endpoint opened on `o` (its port, shards, certificate); false with `why`.
    bool open(const quic::options& o, event_loop& loop, std::string& why);
    bool owns(const io_request* req) const;
    void completion(io_request* req, int res);
    // Once a turn: what the turn's completions and answers have to send.
    void flush();
    void stop();

    struct counters
    {
        uint64_t conns{0}, queries{0}, protocol_errors{0}, cancelled{0};
    };
    const counters& counted() const;
    size_t open_conns() const;

    // The application on the endpoint, which fuzz_doq drives without a socket.
    struct impl;
    std::unique_ptr<impl> m;
};

}   // namespace socketley::dns
