#pragma once
// One outbound connection that asks to upgrade past HTTP/1.1 and then carries the far side's protocol: the name
// resolved off the loop, the connection made on the ring, TLS through memory BIOs for https:// with the request sent
// only once the handshake is done, the 101 and whatever followed it handed over, and plaintext both ways after.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <openssl/ssl.h>

#include "async_resolver.h"
#include "../crypto/tls_context.h"
#include "../http/conn_server.h"

class runtime_instance;

namespace socketley::net
{

class upgrade_dial : public http::conn_hooks
{
public:
    class events
    {
    public:
        virtual ~events() = default;
        // The far side's 101, its head through the last header line, and what came after it in the same read.
        virtual void upgraded(std::string_view head, std::string_view rest) = 0;
        // Bytes of the far side's protocol after the upgrade.
        virtual void data(std::string_view bytes) = 0;
        // An answer that is not a 101: its status line and what of its body came.
        virtual void refused(std::string_view status_line, std::string_view body) = 0;
        // The connection ended, or none could be made, and why; the next dial() may follow.
        virtual void gone(std::string_view why) = 0;
        // Everything send() was given is written.
        virtual void drained() {}
    };

    upgrade_dial(event_loop& loop, io_handler* owner, runtime_instance& rt, events& ev);
    ~upgrade_dial() override;

    // Where to dial, https://host[:port][/...] or http://; false with `why` for an address that is not one.
    bool target(std::string_view url, std::string& why);
    const std::string& host() const { return m_host; }
    // A connection begun with `request`, a request line and header lines each ending in CRLF, to which the Host line
    // and the blank line are added; while the name resolves nothing is begun, and the caller asks again later.
    void dial(std::string_view request);
    // Plaintext for the far side once upgraded; through TLS where the target is https.
    void send(std::string_view plain);
    // The upgraded connection's unsent bytes, for a caller that writes into them itself and then push()es; null where
    // TLS of OpenSSL's sits between, or no connection is upgraded.
    std::string* plain_out();
    void push();
    // What send() was given and the socket has not taken.
    size_t backlog() const;
    bool connecting() const { return !m_srv.empty() && !m_upgraded; }
    bool is_upgraded() const { return m_upgraded; }
    bool idle() const { return m_srv.empty(); }
    // The connection, for what it has not written and its socket's round trip; null while there is none.
    std::shared_ptr<http::server_conn> transport() const { return conn(); }
    // The address the connection reached; false while there is none.
    bool far_address(sockaddr_storage& out) const;
    void close();
    // Stops for good: no dial after it, and the connection closed.
    void stop();

    bool on_cqe(io_request* req, struct io_uring_cqe* cqe) { return m_srv.on_cqe(req, cqe); }
    void on_loop_turn() { m_srv.on_loop_turn(); }
    void trim(int64_t now) { m_srv.trim(now); }

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    // Past the upgrade, a cleartext connection's reads go to the far side's protocol as they lie.
    bool takes_reads(const http::server_conn& c) const override;
    void take_read(const std::shared_ptr<http::server_conn>& c, std::string_view bytes) override;
    bool written(const std::shared_ptr<http::server_conn>& c) override;
    bool keeps_open(const http::server_conn&) const override { return true; }
    void closing(const std::shared_ptr<http::server_conn>& c) override;
    void connected(const std::shared_ptr<http::server_conn>& c, int res) override;

private:
    // Bytes the far side sent, in the clear.
    void from_far(const std::shared_ptr<http::server_conn>& c, std::string_view plain);
    std::shared_ptr<http::server_conn> conn() const;

    events& m_ev;
    http::conn_server m_srv;
    std::string m_scheme, m_host, m_path_host;
    uint16_t m_port{0};
    tls_context m_tls;
    bool m_tls_ready{false};
    socketley::async_resolver m_resolver;
    // The request a connection being made sends once it can.
    std::string m_request;
    std::string m_head;
    bool m_upgraded{false};
    bool m_stopped{false};
    // Why the connection that is going went, said once it is gone.
    std::string m_why;
};

}   // namespace socketley::net
