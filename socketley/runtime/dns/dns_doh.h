#pragma once
// DNS over HTTPS for a resolving dns runtime: an HTTP/1.1 listener on loopback (--doh), which the entrance reaches by
// the runtime's --domain names and fronts with TLS, HTTP/2 and HTTP/3; a client may also speak HTTP/1.1 to it here.
// Each request's DNS message (RFC 8484) is the resolver's to answer, as a question over UDP or TCP is.
#include <cstdint>
#include <memory>
#include <string>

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
    void on_loop_turn() { m_http.on_loop_turn(); }
    void tick(int64_t now_sec);

    struct counters
    {
        uint64_t requests{0}, get{0}, post{0}, refused{0}, forbidden{0};
    };
    const counters& counted() const { return m_c; }

    // conn_hooks
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;

private:
    struct conn;
    void respond(conn& c, int status, std::string_view type, std::string_view body, uint32_t max_age = 0);

    dns_instance& m_owner;
    resolve_role& m_role;
    socketley::http::conn_server m_http;
    counters m_c;
};

}   // namespace socketley::dns
