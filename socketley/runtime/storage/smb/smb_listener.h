#pragma once
#include <optional>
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
namespace socketley::net { class handover_box; }
namespace socketley::storage { using net::handover_box; }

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
    // The port on a mesh node's addresses, `v4` and `v6` (empty for none), bound before the node's interface is up.
    bool listen_mesh(const std::string& v4, const std::string& v6, uint16_t port, std::string& why);
    // The node an entrance hands SMB over QUIC to (quic_relay.h): every connection on it begins with the preamble
    // that names its client, and only a process of this user may open one. false with `why` when it cannot be bound.
    bool listen_relay(const std::string& path, std::string& why);
    // One shard of `shards`: its mailbox opened at `path_of(shard)`, and from here on a connection whose client
    // (its NEGOTIATE's ClientGuid) another shard serves is handed there, so every connection of one client -- one
    // that comes back for its durable handles too -- is served by one shard. false with `why` when it cannot be had.
    bool listen_handover(uint32_t shard, uint32_t shards, std::function<std::string(uint32_t)> path_of,
                         std::string& why);
    // A stop's first part: no connection taken from here on, and each closed once it owes its client no answer;
    // how many are still open (storage_run::stop drains them so).
    size_t drain_step();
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
    void describe(std::vector<session_view>& sessions, std::vector<open_view>& opens) const;
    void gauges(smb_gauges& g) const;
    // Every connection with a session that is `who` (connection::matches) ended; how many.
    size_t disconnect(std::string_view who);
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
    bool exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const override;

private:
    friend class quic_side;
    // An smb::connection as the port's are made: its answers by `send`, its asynchronous ones by `push`, `idle` told
    // when it takes frames again, and its work under the listener's bound.
    std::shared_ptr<connection> open_connection(std::string peer, connection::send_fn send, connection::send_fn push,
                                                std::function<void()> idle);
    // The connection's smb::connection, its answers written back on the server it came by.
    void start_smb(const std::shared_ptr<http::server_conn>& sc, std::string peer);
    http::conn_server& server_of(const http::server_conn& c);
    // What the relay node's server asks: the port's own answers, its connections marked as relayed.
    class relay_hooks final : public http::conn_hooks
    {
    public:
        explicit relay_hooks(listener& l) : m_l(l) {}
        std::shared_ptr<http::server_conn> make_conn() override
        {
            auto c = m_l.make_conn();
            static_cast<conn&>(*c).relayed = true;
            return c;
        }
        void serve(const std::shared_ptr<http::server_conn>& c) override { m_l.serve(c); }
        void accepted(const std::shared_ptr<http::server_conn>& c) override { m_l.accepted(c); }
        void closing(const std::shared_ptr<http::server_conn>& c) override { m_l.closing(c); }
        bool exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const override
        {
            return m_l.exchange_of(c, half_closed, answer_owed);
        }

    private:
        listener& m_l;
    };

    struct conn : http::server_conn
    {
        // Its smb::connection, or with `channel` the one whose session it was bound to (multichannel), which every
        // channel of it holds.
        std::shared_ptr<smb::connection> smb;
        uint32_t channel{0};
        // A binding that finished on this connection, taken up before its next frame.
        std::shared_ptr<smb::connection> bound_to;
        uint32_t bound_channel{0};
        bool refused{false};
        // Came by the relay node, its client named by the preamble.
        bool relayed{false};
        // Its shard is decided: by its first SMB2 NEGOTIATE, or as one a shard handed over.
        bool routed{false};
        // A relayed connection's preamble as it came, which goes ahead of its bytes when it is handed to its shard.
        std::string preamble;
    };
    // The shard that serves every connection of the client whose SMB2 NEGOTIATE `frame` is (by its ClientGuid), or
    // none for a frame that is no SMB2 NEGOTIATE: the one place a connection's shard is decided, by TCP, by the
    // entrance's relay and by this shard's own QUIC endpoint alike.
    std::optional<uint32_t> owner_of(std::string_view frame) const;
    // The relay node's server, made when first asked: the entrance's relay listens on it, and the connections other
    // shards relay here (their own QUIC clients') are adopted by it.
    http::conn_server& relay_server();

    event_loop&       m_loop;
    runtime_instance& m_rt;
    fs::backing&      m_store;
    server_config     m_cfg;
    size_t            m_max_conns;
    std::function<void()> m_on_accept;
    connection::offload_fn m_offload;
    connection::offload_fn m_check_offload;
    http::conn_server m_server;
    std::unique_ptr<relay_hooks> m_relay_hooks;
    std::unique_ptr<http::conn_server> m_relay;
    // Work under way on every connection against the store's request_budget(), and the connections that wait for room.
    size_t            m_work{0};
    std::vector<std::function<void()>> m_open_waiters;
    bool              m_room_asked{false};
    void work_changed(int by);
    void when_open(std::function<void()> fn);
    void reopen();
    uint64_t          m_refused{0};
    std::unique_ptr<quic_side> m_quic;
    // This shard's own QUIC clients relayed to the shard of their ClientGuid: the local ends of their socket pairs.
    std::unique_ptr<http::conn_hooks> m_pump_hooks;
    std::unique_ptr<http::conn_server> m_pumps;
    std::unique_ptr<handover_box> m_box;
    uint32_t          m_shard{0}, m_shards{1};
    std::function<std::string(uint32_t)> m_box_path;
    // A connection taken over from another shard, its backlog its first bytes: it is served here, never handed on.
    bool              m_adopting{false};
    // Handed to the shard of its client, given away here; false where it stays.
    bool route(const std::shared_ptr<http::server_conn>& sc);
};

}   // namespace socketley::storage::smb
