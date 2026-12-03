#pragma once
// SFTP's port in the storage worker (share_P76 6.7): the connections conn_server accepts, each an SSH session --
// transport, user authentication, session channels -- whose `subsystem sftp` runs sftp::session and whose
// `exec scp -t/-f` runs legacy SCP and `exec rsync --server` rsync's own protocol, all on the file layer as the
// signed-in user.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "../../../shared/http/conn_server.h"
#include "../../../shared/net/ssh_auth.h"
#include "../../../shared/net/ssh_connection.h"
#include "../../../shared/net/ssh_transport.h"
#include "../../../shared/storage/fs_backing.h"

namespace socketley::net { class handover_box; }
namespace socketley::storage { using net::handover_box; }

namespace socketley::storage::sftp
{

// Who a signed-in SSH user is on the file layer, beside how it signs in.
class users : public ssh::auth_backing
{
public:
    virtual fs::who who_of(std::string_view user, std::string_view address) = 0;
    // The uid and gid its files are shown with.
    virtual void ids_of(std::string_view user, uint32_t& uid, uint32_t& gid) = 0;
};

class listener : public http::conn_hooks, public io_handler
{
public:
    // `keys` (the host keys, which outlive the listener) and `users` the runtime's.
    listener(event_loop& loop, runtime_instance& rt, fs::backing& store, users& u, ssh::transport_config cfg,
             size_t max_conns);
    ~listener() override;

    bool listen(const std::string& host, uint16_t port, std::string& why);
    // With more than one shard: this shard's mailbox (path_of(shard)), and the connections it accepts spread over every
    // shard in turn, handed over (SCM_RIGHTS) before a byte is sent: the kernel spreads them by a hash of their ports,
    // which put 6 of rclone's 13 on one of 4 shards, and that one shard was the rate of all (F1).
    bool listen_handover(uint32_t shard, uint32_t shards, std::function<std::string(uint32_t)> path_of,
                         std::string& why);
    // A stop's first part: no connection taken from here on, and each closed once it owes its client no answer;
    // how many are still open (storage_run::stop drains them so).
    size_t drain_step();
    void stop();
    void on_cqe(struct io_uring_cqe* cqe) override;
    void set_on_accept(std::function<void()> fn) { m_on_accept = std::move(fn); }
    void on_loop_turn() { m_server.on_loop_turn(); }
    // Silent connections closed (an SSH client sends keepalives when asked to), and keys renewed that are due.
    void sweep(int64_t now, int64_t idle_secs);
    size_t connections() const { return m_server.size(); }
    // A host key offered first from now on (a certificate the idp signed): new connections take it.
    void prefer_host_key(ssh::host_key k)
    {
        std::erase_if(m_cfg.host_keys, [&k](const ssh::host_key& h) { return h.algo == k.algo; });
        m_cfg.host_keys.insert(m_cfg.host_keys.begin(), std::move(k));
    }
    bool drained() const { return m_server.empty(); }

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    void accepted(const std::shared_ptr<http::server_conn>& c) override;
    void closing(const std::shared_ptr<http::server_conn>& c) override;
    bool exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const override;
    bool owes_answer(const http::server_conn& c) const override;

private:
    struct session;
    struct conn : http::server_conn
    {
        std::unique_ptr<session> ssh;
        bool serving{false};
        // The shard it goes to (listen_handover), -1 until accepted() said; handed over at its first read, with the
        // client's banner, before the server says a word.
        int64_t route_to{-1};
        // A flush asked for at the end of the loop's turn (after_batch), the answers of every completion of it in one.
        bool flush_due{false};
    };
    // What the session made sent, and its window given back; the messages it holds taken up.
    void pump(const std::shared_ptr<http::server_conn>& c);
    void run(const std::shared_ptr<http::server_conn>& c);

    event_loop&       m_loop;
    runtime_instance& m_rt;
    fs::backing&      m_store;
    users&            m_users;
    ssh::transport_config m_cfg;
    std::function<void()> m_on_accept;
    http::conn_server m_server;
    std::unique_ptr<handover_box> m_box;
    uint32_t m_shard{0}, m_shards{1};
    // The next shard this one's accepted connections go to, each in turn.
    uint32_t m_turn{0};
    std::function<std::string(uint32_t)> m_box_path;
    bool m_adopting{false};
};

}   // namespace socketley::storage::sftp
