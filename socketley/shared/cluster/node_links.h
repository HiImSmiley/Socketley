#pragma once
// A runtime's links to the other nodes of its cluster (--nodes, nodes_file.h), on their node ports: one outbound link
// to each node, dialled and dialled again while it is down, and the inbound ones the others dial.
//
// TLS when the nodes file gives this node a ca= (the runtime's --cert and --key presented), otherwise cleartext, which
// only an address that is not public may use (loopback, a private network, a mesh address). Every link opens with the
// called node's challenge and the caller's greeting signed with the file's key: HMAC-SHA256 over the runtime's domain,
// the speaking and the spoken-to node's names, a fresh nonce and that challenge, so a node that does not hold the key
// is nobody, the key never crosses, and a greeting read off one link opens no other.
//
// Frames, each a tag and its body inside the daemon's IPC framing:
//   'C' nonce(16)                      the called node's challenge, the first and only frame it sends on a link
//   'H' name '\0' nonce(16) mac(32)    the greeting, the caller's first frame, after the challenge
// and after them the owner's own tags, which may be any but these two.
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <netinet/in.h>

#include "node_greeting.h"
#include "nodes_file.h"
#include "peer_link.h"
#include "../crypto/tls_context.h"
#include "../loop/event_loop_definitions.h"

class event_loop;

namespace socketley::cluster
{

class node_links final : public link_owner, public io_handler
{
public:
    struct hooks
    {
        // A frame of the owner's from node `from`, once that link has greeted; false ends the link.
        std::function<bool(uint32_t from, char tag, std::string_view body)> on_frame;
        // Whether node `number` is still one of the cluster's (a removed node is neither dialled nor greeted); unset,
        // every node of the file is.
        std::function<bool(uint32_t number)> member;
    };

    // `domain` is signed into every greeting, so a greeting of one runtime type opens no link of another; `who` leads
    // this side's log lines.
    node_links(event_loop& loop, std::string domain, std::string who);
    ~node_links() override;

    // The TLS contexts set up, the others' addresses resolved and the node port bound (on --bind's address alone when
    // `bind` is given); nothing dialled yet. False with `why`.
    bool start(const nodes_config& nodes, const std::string& cert, const std::string& key, const std::string& bind,
               hooks h, std::string& why);
    void stop();
    // Whether the ring owes the accept nothing more.
    bool drained() const;
    // Dead links freed once the ring owes them nothing, and every member that has no link up dialled.
    void tick();
    void dial_all();
    // A frame to node `number`: queued on its link, held until the link has greeted. False when there is no link to
    // it at all (it could not be dialled); a frame past the 16 MiB a link holds is dropped as a lost one is.
    bool send(uint32_t number, char tag, std::string_view body);
    // Whether the outbound link to `number` is up.
    bool up(uint32_t number) const;
    // The bytes waiting on the outbound link to `number`, so a bulk sender paces itself under what a link holds.
    size_t queued(uint32_t number) const;
    uint64_t links_up() const;
    bool tls() const { return m_tls; }
    const nodes_config& nodes() const { return m_nodes; }
    const cluster_node& self() const { return *m_self; }
    // The nodes file read again, its nodes after the ones it had added: their addresses resolved and checked as at
    // start, then dialled. The owner checked that the lines before are unchanged. False with `why`, nothing changed.
    bool add_nodes(const nodes_config& file, std::string& why);

    // link_owner
    event_loop& link_loop() override { return m_loop; }
    bool link_tls() const override { return m_tls; }
    tls_context* link_server_tls() override { return &m_server_tls; }
    tls_context* link_client_tls() override { return &m_client_tls; }
    bool on_link_frame(peer_link& l, std::string_view payload) override;
    void on_link_dead(peer_link* l) override;
    void on_cqe(struct io_uring_cqe* cqe) override;

private:
    static constexpr uint64_t peer_of(uint32_t number) { return static_cast<uint64_t>(number) + 1; }
    bool is_member(uint32_t number) const { return !m_hooks.member || m_hooks.member(number); }
    bool resolve(const cluster_node& n, sockaddr_storage& sa, socklen_t& len, std::string& why) const;
    void dial(const cluster_node& n);
    void arm_accept();
    peer_link* to_node(uint32_t number);
    std::string greeting(const std::string& to, std::string_view challenge) const;
    bool check_greeting(peer_link& l, std::string_view body);

    event_loop& m_loop;
    std::string m_domain, m_who;
    hooks m_hooks;
    nodes_config m_nodes;
    const cluster_node* m_self{nullptr};
    bool m_tls{false};
    tls_context m_server_tls, m_client_tls;
    int m_listen_fd{-1};
    io_request m_accept_req{};
    sockaddr_storage m_accept_addr{};
    socklen_t m_accept_len{0};
    bool m_accept_armed{false};
    bool m_started{false};
    bool m_stopped{false};
    // Each other node's address, resolved at start; its outbound link, and the inbound ones, by who they are.
    std::map<uint32_t, std::pair<sockaddr_storage, socklen_t>> m_addr;
    std::map<uint32_t, std::unique_ptr<peer_link>> m_out;
    std::vector<std::unique_ptr<peer_link>> m_in;
    std::vector<std::unique_ptr<peer_link>> m_retired;
    std::map<uint32_t, std::chrono::steady_clock::time_point> m_dial_after;
    // The challenge each inbound link was sent, and what an outbound one is to send once it has greeted.
    std::map<const peer_link*, std::string> m_challenge;
    std::map<const peer_link*, std::string> m_held;
};

}   // namespace socketley::cluster
