#pragma once
// SMB's port in the storage worker: the connections conn_server accepts and reads, each with its smb::connection,
// Direct TCP frames cut out of what it read and handed over whole, and its answers written back. A frame whose answer
// waits on the store holds the connection's reading until it is sent.
#include <cstdint>
#include <memory>
#include <string>

#include "smb_server.h"
#include "../../../shared/http/conn_server.h"

namespace socketley::storage::smb
{

class listener : public http::conn_hooks
{
public:
    listener(event_loop& loop, io_handler* owner, runtime_instance& rt, fs::backing& store, server_config cfg,
             size_t max_conns);
    ~listener() override;

    // The port on `addr` (network order), every shard's at once; false with `why` when it cannot be had.
    bool listen(uint32_t addr, uint16_t port, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe) { return m_server.on_cqe(req, cqe); }
    void on_loop_turn() { m_server.on_loop_turn(); }
    // A connection silent for longer than `idle_secs` closed; Windows sends an ECHO well inside two minutes.
    void sweep(int64_t now, int64_t idle_secs) { m_server.sweep(now, idle_secs); }
    size_t connections() const { return m_server.size(); }
    size_t sessions() const;
    bool drained() const { return m_server.empty(); }

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    void accepted(const std::shared_ptr<http::server_conn>& c) override;
    void closing(const std::shared_ptr<http::server_conn>& c) override;

private:
    struct conn : http::server_conn
    {
        std::unique_ptr<smb::connection> smb;
    };

    fs::backing&      m_store;
    server_config     m_cfg;
    http::conn_server m_server;
};

}   // namespace socketley::storage::smb
