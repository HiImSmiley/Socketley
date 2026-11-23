#pragma once
// DNS over HTTPS for a resolving dns runtime: an HTTP/1.1 listener on loopback (--doh), which the entrance reaches by
// the runtime's --domain names and fronts with TLS, HTTP/2 and HTTP/3; a client may also speak HTTP/1.1 to it here.
// Each request's DNS message (RFC 8484) is the resolver's to answer, as a question over UDP or TCP is.
//
// The entrance itself takes the message out of a request and hands it to the resolver as one message on a connection
// to the DoH mailbox this opens beside the resolver's own (doh_box.h), and writes the HTTP answer; the listener answers the
// requests the entrance relays all the same -- those it cannot take apart, and those of an entrance before this one.
//
// With a certificate of its own (--tls, or the entrance's for its names), a shard also takes whole client connections
// over that mailbox: the entrance hands over a TLS connection whose ClientHello names one of the resolver's names before
// it answers it, and from there the client's TLS, its HTTP/2 session (dns_doh_h2.cpp) or HTTP/1.1, and every answer are
// this process's -- no request crosses a process or is written as HTTP/1.1 on the way.
#include <cstdint>
#include <deque>
#include <unordered_map>
#include <memory>
#include <string>
#include <vector>

#include "../../shared/http/conn_server.h"

class dns_instance;
class tls_context;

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
        // Of the requests, those asked in JSON (?name=&type=, doh_json.h).
        uint64_t json{0};
        // Apple profiles handed out by their one-time links.
        uint64_t profiles{0};
        // Of the requests, those the entrance handed over through the DoH mailbox.
        uint64_t direct{0};
        // Client connections the entrance handed over whole, and the HTTP/2 streams they opened.
        uint64_t handed{0}, h2_streams{0};
        // Connections handed over whose ClientHello asked for a name the certificate does not carry, or none.
        uint64_t handed_refused{0};
    };
    const counters& counted() const { return m_c; }

    // conn_hooks
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    bool keeps_open(const socketley::http::server_conn& c) const override;
    bool closes_idle(const socketley::http::server_conn& c) const override;
    void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;

    // Whether client connections are taken over the mailbox: a certificate was loaded.
    bool takes_connections() const { return m_tls != nullptr && !m_own_tls; }
    // Whether it answers TLS on its --doh port itself, with no entrance in front.
    bool own_tls() const { return m_own_tls; }

private:
    struct conn;
    struct h2_conn;
    struct h2_stream;
    void respond(conn& c, int status, std::string_view type, std::string_view body, uint32_t max_age = 0);
    // A device's Apple profile at /profile/<token> (the `profile` verb's link): true when `path` is one, with the
    // profile in `body`, or `body` empty for a token that is not there, has been fetched, or is a day old. The link's
    // file is removed as it is read, and only the shard whose removal succeeds answers it, so it works once.
    bool take_profile(std::string_view path, std::string& body);
    // The server a connection is of: the loopback listener's, or that of the connections handed over.
    socketley::http::conn_server& server_of(const conn& c);

    // A client connection the entrance handed over, with what it read of it already and the Alt-Svc its answers carry.
    void take_connection(int fd, std::string_view alt_svc, std::string_view backlog);

    // HTTP/2 on a connection taken over that chose it by ALPN (dns_doh_h2.cpp).
    void h2_open(conn& c);
    void h2_serve(const std::shared_ptr<conn>& c);
    void h2_ask(const std::shared_ptr<conn>& c, uint32_t sid);
    void h2_answer(const std::shared_ptr<conn>& c, uint32_t sid, int status, std::string_view type,
                   std::string_view body, int64_t max_age);
    void h2_schedule(const std::shared_ptr<conn>& c);
    void h2_goaway(conn& c, uint32_t code);
    void h2_forget(conn& c, uint32_t sid);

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
    // The connections handed over, which speak TLS with m_tls; made while m_making_handed is set.
    std::unique_ptr<tls_context> m_tls;
    bool m_tls_wanted{false};
    int64_t m_tls_retry{0};
    bool load_tls();
    // The word that this shard takes connections (doh_box::takes_connections), on a mailbox connection.
    static void say_takes(int fd);
    socketley::http::conn_server m_https;
    bool m_making_handed{false};
    bool m_own_tls{false};
    std::string m_handed_alt_svc;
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
