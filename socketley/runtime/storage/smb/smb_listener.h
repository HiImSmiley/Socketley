#pragma once
// SMB's port in the storage worker: the connections conn_server accepts and reads, each with its smb::connection,
// Direct TCP frames cut out of what it read and handed over whole, and its answers written back. A frame whose answer
// waits on the store holds the connection's reading until it is sent. And SMB over QUIC (MS-SMB2 2.1, share_P76
// 6.1.12): the same frames on the one stream a client opens on the runtime's QUIC endpoint, under ALPN "smb".
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "smb_server.h"
#include "../../../shared/http/conn_server.h"

namespace socketley::quic { class app; }

namespace socketley::storage::smb
{

class quic_side;

// Its own owner of what it submits, so the loop hands it its completions and the storage worker never looks at them.
class listener : public http::conn_hooks, public io_handler
{
public:
    listener(event_loop& loop, runtime_instance& rt, fs::backing& store, server_config cfg, size_t max_conns);
    ~listener() override;

    // The port on `host`, an IPv4 or IPv6 address, or with none on every address of both, every shard's at once;
    // false with `why` when it cannot be had.
    bool listen(const std::string& host, uint16_t port, std::string& why);
    void stop();
    void on_cqe(struct io_uring_cqe* cqe) override;
    // Told of each connection taken, so the worker's sweep, which closes the silent ones, runs while there are any.
    void set_on_accept(std::function<void()> fn) { m_on_accept = std::move(fn); }
    // Where each connection's large answers are signed or sealed (connection::set_offload).
    void set_offload(connection::offload_fn fn) { m_offload = std::move(fn); }
    // Where each connection's large frames are opened or checked (connection::set_check_offload).
    void set_check_offload(connection::offload_fn fn) { m_check_offload = std::move(fn); }
    void on_loop_turn() { m_server.on_loop_turn(); }
    // A connection silent for longer than `idle_secs` closed; Windows sends an ECHO well inside two minutes.
    void sweep(int64_t now, int64_t idle_secs);
    size_t connections() const;
    size_t sessions() const;
    // The application the runtime's QUIC endpoint speaks SMB by, made on the first ask; never with no QUIC endpoint.
    quic::app& quic_app();
    // Connections closed unanswered because their peer is on the internet.
    uint64_t refused() const { return m_refused; }
    // Whether a peer at `peer` is served: this machine, a private network, a carrier's or a mesh's.
    static bool admits(const sockaddr_storage& peer);
    bool drained() const;

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    void accepted(const std::shared_ptr<http::server_conn>& c) override;
    void closing(const std::shared_ptr<http::server_conn>& c) override;

private:
    friend class quic_side;
    // An smb::connection as the port's are made: its answers by `send`, its asynchronous ones by `push`, `idle` told
    // when it takes frames again, and its work under the listener's bound.
    std::unique_ptr<connection> open_connection(std::string peer, connection::send_fn send, connection::send_fn push,
                                                std::function<void()> idle);

    struct conn : http::server_conn
    {
        std::unique_ptr<smb::connection> smb;
        bool refused{false};
    };

    event_loop&       m_loop;
    fs::backing&      m_store;
    server_config     m_cfg;
    std::function<void()> m_on_accept;
    connection::offload_fn m_offload;
    connection::offload_fn m_check_offload;
    http::conn_server m_server;
    // Work under way on every connection against the store's request_budget(), and the connections that wait for room.
    size_t            m_work{0};
    std::vector<std::function<void()>> m_open_waiters;
    bool              m_room_asked{false};
    void work_changed(int by);
    void when_open(std::function<void()> fn);
    void reopen();
    uint64_t          m_refused{0};
    std::unique_ptr<quic_side> m_quic;
};

}   // namespace socketley::storage::smb
