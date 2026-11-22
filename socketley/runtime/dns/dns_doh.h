#pragma once
// DNS over HTTPS for a resolving dns runtime: an HTTP/1.1 listener on loopback (--doh), which the entrance reaches by
// the runtime's --domain names and fronts with TLS, HTTP/2 and HTTP/3; a client may also speak HTTP/1.1 to it here.
// Each request's DNS message (RFC 8484) is the resolver's to answer, as a question over UDP or TCP is.
//
// The entrance itself takes the message out of a request and hands it to the resolver as one message on a connection
// to the DoH mailbox this opens beside the resolver's own (doh_box.h), and writes the HTTP answer; the listener answers the
// requests the entrance relays all the same -- those it cannot take apart, and those of an entrance before this one.
#include <cstdint>
#include <deque>
#include <unordered_map>
#include <memory>
#include <string>
#include <vector>

#include "../../shared/http/conn_server.h"

class dns_instance;

namespace socketley::dns
{

class resolve_role;

class doh_server final : public socketley::http::conn_hooks
{
public:
    doh_server(dns_instance& owner, event_loop& loop, io_handler* handler, resolve_role& role);
    ~doh_server() override;

    bool start(uint16_t port, uint32_t shards, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn();
    void tick(int64_t now_sec);

    struct counters
    {
        uint64_t requests{0}, get{0}, post{0}, refused{0}, forbidden{0};
        // Of the requests, those the entrance handed over through the DoH mailbox.
        uint64_t direct{0};
    };
    const counters& counted() const { return m_c; }

    // conn_hooks
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;

private:
    struct conn;
    void respond(conn& c, int status, std::string_view type, std::string_view body, uint32_t max_age = 0);

    // The DoH mailbox: a SOCK_SEQPACKET listener each entrance process connects to, its credentials asked once at the
    // accept (SO_PEERCRED); each connection woken by a poll and read a batch of questions at a wake, every answer sent
    // back on it, and one it has no room for kept until it has (POLLOUT), so a busy entrance slows the answers down
    // and loses none.
    struct box_pump;
    struct box_conn
    {
        int fd{-1};
        bool armed{false};
        bool out_armed{false};
        // Answers this turn made, sent at its end (on_loop_turn).
        bool dirty{false};
        std::deque<std::string> owed;
    };
    bool open_box(std::string& why);
    void close_box();
    void arm_box();
    void box_accept();
    void arm_conn(uint64_t id);
    void conn_ready(uint64_t id);
    void conn_close(uint64_t id);
    void box_question(uint64_t id, const uint8_t* d, size_t n);
    void box_send(uint64_t id, const uint8_t* head, const uint8_t* msg, size_t len);
    void box_flush(uint64_t id);

    dns_instance& m_owner;
    resolve_role& m_role;
    socketley::http::conn_server m_http;
    counters m_c;
    std::unique_ptr<box_pump> m_box;
    int m_box_fd{-1};
    std::string m_box_path;
    bool m_box_armed{false};
    std::vector<uint8_t> m_box_in;
    std::vector<uint8_t> m_box_out;
    std::unordered_map<uint64_t, box_conn> m_box_conns;
    std::vector<uint64_t> m_box_dirty;
    uint64_t m_box_next{0};
};

}   // namespace socketley::dns
