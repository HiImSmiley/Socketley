#pragma once
// A resolver's upstreams over a stream, a mesh node's stub DNS its second user: DNS over TLS (tls://, RFC 7858), DNS over HTTPS (https://, RFC 8484, over
// HTTP/2 where the server offers it and HTTP/1.1 where it does not), and plain DNS over TCP to an authority or a
// forwarder (RFC 7766: kept and pipelined, answers matched by ID, not one connection a question). One connection to each, kept and
// shared by every question to it at once: a DoT answer found by its ID, a DoH one by its stream or, over HTTP/1.1, by
// its place in the order. The certificate is checked against the name the target gives after '#'.
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#include "resolver.h"
#include "../loop/event_loop.h"

class tls_context;
typedef struct ssl_st SSL;

namespace socketley::h2
{
class client;
}

namespace socketley::dns
{

class upstream_pool
{
public:
    // A ticket's answer, or none (empty) when it failed.
    using answer_fn = std::function<void(uint64_t ticket, std::string_view msg)>;

    upstream_pool(event_loop& loop, io_handler* handler, answer_fn answer);
    ~upstream_pool();

    // `query` to the encrypted upstream `to`; false when it could not be sent at all.
    bool send(uint64_t ticket, const server& to, const uint8_t* query, size_t len);
    void cancel(uint64_t ticket);
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // Connections with nothing asked of them for a while closed.
    void tick(int64_t now_ms);
    void stop();

    struct counters
    {
        uint64_t dot_sent{0}, doh_sent{0}, connects{0}, reused{0}, failed{0}, h2{0}, h1{0};
        // Plain TCP to authorities and forwarders: questions, and connections opened (the rest were reused).
        uint64_t tcp_sent{0}, tcp_connects{0};
    };
    const counters& counted() const { return m_c; }

private:
    struct link;
    link* link_for(const server& to);
    void connected(link& l, int res);
    void readable(link& l, int res);
    void writable(link& l, int res);
    bool handshake(link& l);
    // What waits for the handshake, sent.
    void begin(link& l);
    bool put(link& l, uint64_t ticket, const std::string& query);
    // Plaintext to the server, encrypted and written.
    bool write_plain(link& l, std::string_view plain);
    bool flush(link& l);
    void take_plain(link& l, std::string_view plain);
    void arm_read(link& l);
    void arm_write(link& l);
    void drop(link& l);
    void deliver();

    event_loop& m_loop;
    io_handler* m_handler;
    answer_fn m_answer;
    std::unique_ptr<tls_context> m_tls;
    bool m_tls_tried{false};
    std::unordered_map<std::string, std::unique_ptr<link>> m_links;
    std::unordered_map<uint64_t, link*> m_ticket;
    std::unordered_map<const io_request*, link*> m_reqs;
    // Answers gathered while a link's bytes are read, handed on after, since the resolver may send again in them.
    std::deque<std::pair<uint64_t, std::string>> m_ready;
    std::vector<std::unique_ptr<link>> m_dead;
    counters m_c;
    bool m_stopped{false};
};

}   // namespace socketley::dns
