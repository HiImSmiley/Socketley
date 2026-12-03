#pragma once
// NFS's port in the storage worker (share_P76 6.6): the connections conn_server accepts and reads, ONC RPC records cut
// out of what each read (RFC 5531's record marking) and handed whole to its nfs::connection, its replies written back
// behind their marks. A connection's reading stops while it has many records waiting, so a client is held by TCP.
//
// Every shard listens, and a connection is served by the shard that keeps its client's state (its client id and
// sessions, in that worker's state_table): its first COMPOUND names the client (EXCHANGE_ID's owner) or its state (a
// session or client id, whose first byte is its shard), and a connection another shard keeps is handed there before
// it is answered, so every connection of a client (nconnect) finds its state. A connection that asks for TLS is
// handed to shard 0 at its probe, before the handshake that could not be handed. The opens, locks and bytes are the
// store's, shared with SMB and WebDAV as ever.
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>

#include "nfs4_server.h"
#include "../../../shared/http/conn_server.h"

namespace socketley::net { class handover_box; }
namespace socketley::storage { using net::handover_box; }

namespace socketley::storage::nfs
{

class listener : public http::conn_hooks, public io_handler
{
public:
    // `tls` (the runtime's --tls context, which outlives the listener; null for none) is what RPC-over-TLS speaks.
    listener(event_loop& loop, runtime_instance& rt, fs::backing& store, nfs_config cfg, size_t max_conns,
             const tls_context* tls);
    ~listener() override;

    // The port on `host` (every address of both families with none); false with `why` when it cannot be had.
    bool listen(const std::string& host, uint16_t port, std::string& why);
    // One shard of `shards`, taking connections at `path_of(shard)` and handing others to theirs.
    bool listen_handover(uint32_t shard, uint32_t shards, std::function<std::string(uint32_t)> path_of,
                         std::string& why);
    // A stop's first part: no connection taken from here on, and each closed once it owes its client no answer;
    // how many are still open (storage_run::stop drains them so).
    size_t drain_step();
    void stop();
    void on_cqe(struct io_uring_cqe* cqe) override;
    void set_on_accept(std::function<void()> fn) { m_on_accept = std::move(fn); }
    void on_loop_turn() { m_server.on_loop_turn(); }
    // Silent connections closed; clients past their lease forgotten.
    void sweep(int64_t now, int64_t idle_secs);
    size_t connections() const { return m_server.size(); }
    size_t clients() const { return m_state.clients.size(); }
    bool drained() const { return m_server.empty(); }

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    void accepted(const std::shared_ptr<http::server_conn>& c) override;
    void closing(const std::shared_ptr<http::server_conn>& c) override;
    bool exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const override;
    bool written(const std::shared_ptr<http::server_conn>& c) override;

private:
    struct conn : http::server_conn
    {
        std::unique_ptr<nfs::connection> nfs;
        // Inside serve(): a reply made there goes out with the read's flush.
        bool serving{false};
        // Its shard is decided (by its first call, or as one handed over).
        bool routed{false};
        // What goes out after what conn_server holds, in order: bytes, or a file's run sent by sendfile.
        struct piece
        {
            std::string mem;
            int fd{-1};
            uint64_t from{0}, len{0};
        };
        std::deque<piece> pieces;
        bool pumping{false};
        int sock_flags{-1};
        ~conn()
        {
            for (piece& p : pieces)
                if (p.fd >= 0)
                    ::close(p.fd);
        }
    };
    // The pieces sent as far as the socket takes them: true while some wait (for the socket's room or its out).
    bool pump(const std::shared_ptr<http::server_conn>& sc);
    void pump_later(const std::shared_ptr<http::server_conn>& sc);
    struct io_pump;
    std::unique_ptr<io_pump> m_io;
    // The shard the first record names, or this one; false while the record is not whole.
    bool shard_of(std::string_view in, uint32_t& to) const;
    bool route(const std::shared_ptr<http::server_conn>& sc);
    std::unique_ptr<handover_box> m_box;
    uint32_t m_shard{0}, m_shards{1};
    std::function<std::string(uint32_t)> m_box_path;
    bool m_adopting{false};
    // Records a connection may have waiting before its reading stops.
    static constexpr size_t max_queued = 32;

    event_loop&       m_loop;
    runtime_instance& m_rt;
    fs::backing&      m_store;
    nfs_config        m_cfg;
    state_table       m_state;
    const tls_context* m_tls;
    std::function<void()> m_on_accept;
    http::conn_server m_server;
};

}   // namespace socketley::storage::nfs
