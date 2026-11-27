#pragma once
// A mesh relay of its own (--mode relay), on another machine than the coordination: it joins the coordination with a
// pre-auth key, is told the network's nodes by their machine keys, and carries packets between those of them that
// link to it. A node proves its machine key in the same Noise IK its link to the coordination begins with; a packet
// goes under the id of the node it is for and arrives under the id of the node it is from, as at the coordination's
// own relay. Nothing is decrypted here: what is carried is WireGuard's and disco's, sealed by the nodes.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "mesh_join.h"
#include "mesh_link.h"
#include "mesh_run.h"
#include "mesh_wire.h"
#include "../../shared/crypto/noise_handshake.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/net/reconnect_policy.h"
#include "../../shared/net/upgrade_dial.h"

namespace socketley::mesh
{

class relay_run;

class relay_front : public http::conn_hooks
{
public:
    explicit relay_front(relay_run& run);
    relay_run& run;
    http::conn_server srv;

    std::shared_ptr<http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<http::server_conn>& c) override;
    bool keeps_open(const http::server_conn& c) const override;
    bool written(const std::shared_ptr<http::server_conn>&) override { return false; }
    bool fin_at_once(const http::server_conn&) const override { return false; }
    void closing(const std::shared_ptr<http::server_conn>& c) override;
};

class relay_run : public mesh_run, public link_events, public net::upgrade_dial::events
{
public:
    relay_run(mesh_instance& owner, event_loop& loop);
    ~relay_run() override;

    bool start(std::string& why) override;
    void stop() override;
    bool drained() const override;
    void on_loop_turn() override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    size_t conn_count() const override;
    std::string stats() const override;
    void call(uint64_t ticket, std::string_view verb_and_args) override;

    // Both the link to the coordination and the nodes' links report here; `l` tells which.
    void message(link& l, kind k, std::string& body) override;
    void datagram(link& l, uint32_t flow, std::string_view bytes) override;
    void goaway(link& l, std::string_view why) override;

    // The dial to the coordination.
    void upgraded(std::string_view head, std::string_view rest) override;
    void data(std::string_view bytes) override;
    void refused(std::string_view status_line, std::string_view body) override;
    void gone(std::string_view why) override;

private:
    friend class relay_front;

    void arm_tick();
    void tick();
    void dial();
    // What waits on the link to the coordination, written.
    void flush_up();
    void request(const std::shared_ptr<http::server_conn>& c);
    void upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head);
    void link_bytes(const std::shared_ptr<http::server_conn>& c);
    void flush(const std::shared_ptr<http::server_conn>& c);
    void link_gone(link& l);
    // The nodes the coordination named, taken: a link of one no longer among them is closed.
    void take_members(std::vector<relay_member> members);
    // The address nodes reach this relay at, from --domain or --bind and the port.
    std::string url() const;

    mesh_instance& m_owner;
    event_loop& m_loop;
    bool m_stopped{false};
    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};

    std::string m_dir;
    noise::keypair m_machine;
    pin m_pin;
    std::unique_ptr<net::upgrade_dial> m_dial;
    std::unique_ptr<noise::ik_handshake> m_hs;
    std::unique_ptr<link> m_up;
    reconnect_policy m_backoff{1000, 30000, 1000};
    int64_t m_next_dial_ms{0};
    // What the coordination said of this relay: joined, refused and why.
    bool m_joined{false};
    std::string m_why;
    welcome m_self;

    std::unique_ptr<relay_front> m_front;
    // Machine key -> node id, and each linked node's connection.
    std::unordered_map<std::string, uint32_t> m_members;
    std::unordered_map<uint32_t, std::weak_ptr<http::server_conn>> m_links;

    struct counters
    {
        uint64_t links{0}, refused{0}, handshakes_failed{0}, packets{0}, bytes{0}, dropped{0}, unknown{0};
    } m_c;
};

}   // namespace socketley::mesh
