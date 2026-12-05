#include "node_links.h"

#include <cerrno>
#include <cstring>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../crypto/mac.h"
#include "../ipc/ipc_framing.h"
#include "../loop/event_loop.h"
#include "../net/endpoint.h"
#include "../net/peer_address.h"
#include "../net/socket_tuning.h"
#include "../util/logging.h"
#include "../util/random_id.h"

namespace socketley::cluster
{

namespace
{
constexpr size_t outbound_cap = 16u << 20;
}

node_links::node_links(event_loop& loop, std::string domain, std::string who)
    : m_loop(loop), m_domain(std::move(domain)), m_who(std::move(who))
{
}

node_links::~node_links()
{
    if (m_listen_fd >= 0)
        ::close(m_listen_fd);
}

bool node_links::resolve(const cluster_node& n, sockaddr_storage& sa, socklen_t& len, std::string& why) const
{
    auto eps = resolve_all(n.node_host, std::to_string(n.node_port).c_str(), AF_UNSPEC);
    if (eps.empty())
        return why = "the node " + n.name + "'s address " + n.node_host + " does not resolve", false;
    // A node link without TLS carries the cluster's records in the clear: only to an address that is not public.
    if (!m_tls && socketley::is_public_address(reinterpret_cast<const sockaddr*>(&eps.front().addr)))
        return why = "the node " + n.name + " is at a public address (" + n.node_host +
                     ") and the nodes file gives no ca=, so its link would be cleartext over the Internet", false;
    sa = eps.front().addr;
    len = eps.front().len;
    return true;
}

bool node_links::start(const nodes_config& nodes, const std::string& cert, const std::string& key,
                       const std::string& bind, hooks h, std::string& why)
{
    m_nodes = nodes;
    m_self = m_nodes.self_node();
    m_hooks = std::move(h);
    if (!m_self)
        return why = "the nodes file names no node `self`", false;
    // TLS between the nodes where the file gives this node a CA, presenting this runtime's own certificate.
    if (!m_self->ca.empty())
    {
        if (cert.empty() || key.empty())
            return why = "the nodes file gives " + m_self->name + " a ca=, which needs --cert and --key to present", false;
        if (!m_server_tls.init_server(cert, key, m_self->ca) || !m_client_tls.init_client(m_self->ca, cert, key))
            return why = "the node link's TLS could not be set up from --cert, --key and " + m_self->ca, false;
        m_tls = true;
    }
    for (const auto& n : m_nodes.nodes)
    {
        if (n.number == m_self->number)
            continue;
        auto& a = m_addr[n.number];
        if (!resolve(n, a.first, a.second, why))
            return false;
    }
    // The node port, on every address of this machine (the file's address is where the others dial, maybe through NAT).
    auto self_eps = resolve_all(m_self->node_host, std::to_string(m_self->node_port).c_str(), AF_UNSPEC);
    const int family = !self_eps.empty() ? self_eps.front().addr.ss_family : AF_INET;
    m_listen_fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_storage any{};
    socklen_t any_len = 0;
    if (family == AF_INET6)
    {
        auto* a = reinterpret_cast<sockaddr_in6*>(&any);
        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_any;
        a->sin6_port = htons(m_self->node_port);
        any_len = sizeof(sockaddr_in6);
    }
    else
    {
        auto* a = reinterpret_cast<sockaddr_in*>(&any);
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_ANY);
        a->sin_port = htons(m_self->node_port);
        any_len = sizeof(sockaddr_in);
    }
    // Under --bind on that address alone, as the client port is: a runtime bound to one interface opens no other.
    if (!bind.empty())
    {
        sockaddr_in a4{};
        sockaddr_in6 a6{};
        int fam = 0;
        if (::inet_pton(AF_INET, bind.c_str(), &a4.sin_addr) == 1)
        {
            fam = AF_INET;
            a4.sin_family = AF_INET;
            a4.sin_port = htons(m_self->node_port);
            std::memcpy(&any, &a4, sizeof a4);
            any_len = sizeof a4;
        }
        else if (::inet_pton(AF_INET6, bind.c_str(), &a6.sin6_addr) == 1)
        {
            fam = AF_INET6;
            a6.sin6_family = AF_INET6;
            a6.sin6_port = htons(m_self->node_port);
            std::memcpy(&any, &a6, sizeof a6);
            any_len = sizeof a6;
        }
        if (!fam)
            return why = "--bind " + bind + " is no IP address", false;
        if (fam != family)
        {
            if (m_listen_fd >= 0)
                ::close(m_listen_fd);
            m_listen_fd = ::socket(fam, SOCK_STREAM | SOCK_CLOEXEC, 0);
        }
    }
    int on = 1;
    if (m_listen_fd < 0 || ::setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) != 0 ||
        ::bind(m_listen_fd, reinterpret_cast<sockaddr*>(&any), any_len) != 0 || ::listen(m_listen_fd, 64) != 0)
        return why = "the node port " + std::to_string(m_self->node_port) + " cannot be listened on: " + std::strerror(errno),
               false;
    m_loop.register_owner(this);
    m_started = true;
    arm_accept();
    return true;
}

void node_links::stop()
{
    m_stopped = true;
    for (auto& [n, l] : m_out)
        if (l && l->state != peer_link::phase::dead)
            l->fail("stopping");
    for (auto& l : m_in)
        if (l && l->state != peer_link::phase::dead)
            l->fail("stopping");
    if (m_listen_fd >= 0)
    {
        ::shutdown(m_listen_fd, SHUT_RDWR);
        m_loop.close_fd(m_listen_fd);
        m_listen_fd = -1;
    }
}

bool node_links::drained() const
{
    return !m_started || m_loop.owner_drained(this);
}

void node_links::arm_accept()
{
    if (m_accept_armed || m_stopped || m_listen_fd < 0)
        return;
    m_accept_len = sizeof m_accept_addr;
    m_accept_req = io_request{this, nullptr, m_listen_fd, 0, op_accept};
    m_accept_armed = m_loop.submit_accept(m_listen_fd, reinterpret_cast<sockaddr_in*>(&m_accept_addr), &m_accept_len,
                                          &m_accept_req);
}

void node_links::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (req != &m_accept_req)
        return;
    m_accept_armed = false;
    if (m_stopped)
    {
        if (cqe->res >= 0)
            ::close(cqe->res);
        return;
    }
    if (cqe->res >= 0)
    {
        if (m_in.size() >= 4 * m_nodes.nodes.size() + 8)
            ::close(cqe->res);
        else
        {
            auto l = std::make_unique<peer_link>();
            l->owner = this;
            l->outbound = false;
            l->fd = cqe->res;
            l->sa = m_accept_addr;
            l->salen = m_accept_len;
            l->max_first_frame = 256;
            int on = 1;
            if (::setsockopt(l->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
            socket_tuning::keepalive_dead_peer(l->fd);
            l->token = m_loop.register_owner(l.get());
            peer_link* raw = l.get();
            // This link's challenge, which its greeting must sign: one recorded from another link answers none.
            std::string challenge(node_greeting::nonce_size, '\0');
            socketley::random_bytes(challenge.data(), challenge.size());
            l->queue = ipc_frame::encode("C" + challenge);
            m_challenge[raw] = std::move(challenge);
            m_in.push_back(std::move(l));
            raw->begin();
        }
    }
    arm_accept();
}

void node_links::dial(const cluster_node& n)
{
    if (m_stopped || !m_started)
        return;
    auto it = m_out.find(n.number);
    if (it != m_out.end() && it->second && it->second->state != peer_link::phase::dead)
        return;
    const auto now = std::chrono::steady_clock::now();
    if (auto a = m_dial_after.find(n.number); a != m_dial_after.end() && now < a->second)
        return;
    const auto addr = m_addr.find(n.number);
    if (addr == m_addr.end())
        return;
    m_dial_after[n.number] = now + std::chrono::milliseconds(500);
    auto l = std::make_unique<peer_link>();
    l->owner = this;
    l->outbound = true;
    l->peer = peer_of(n.number);
    l->name = n.name;
    l->addr = n.node_host;
    l->sa = addr->second.first;
    l->salen = addr->second.second;
    l->fd = ::socket(l->sa.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (l->fd < 0)
        return;
    int on = 1;
    if (::setsockopt(l->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) < 0) {}
    socket_tuning::keepalive_dead_peer(l->fd);
    l->token = m_loop.register_owner(l.get());
    // It greets once the node it called has sent its challenge, so it reads.
    l->answered = true;
    l->conn_req = io_request{l.get(), nullptr, l->fd, 0, op_connect};
    peer_link* raw = l.get();
    if (!m_loop.submit_connect(l->fd, reinterpret_cast<sockaddr*>(&l->sa), l->salen, &l->conn_req))
    {
        m_loop.deregister_owner(raw);
        ::close(l->fd);
        return;
    }
    if (it != m_out.end() && it->second)
        m_retired.push_back(std::move(it->second));
    m_out[n.number] = std::move(l);
}

void node_links::dial_all()
{
    if (!m_started || m_stopped)
        return;
    for (const auto& n : m_nodes.nodes)
        if (n.number != m_self->number && is_member(n.number))
            dial(n);
}

peer_link* node_links::to_node(uint32_t number)
{
    auto it = m_out.find(number);
    if (it == m_out.end() || !it->second || it->second->state == peer_link::phase::dead)
    {
        if (number < m_nodes.nodes.size() && number != m_self->number)
            dial(m_nodes.nodes[number]);
        it = m_out.find(number);
        if (it == m_out.end() || !it->second)
            return nullptr;
    }
    return it->second.get();
}

bool node_links::send(uint32_t number, char tag, std::string_view body)
{
    peer_link* l = to_node(number);
    if (!l)
        return false;
    std::string payload(1, tag);
    payload.append(body);
    // Before its greeting a link sends nothing else: what is meant for it waits and follows the greeting.
    if (!l->hello_seen)
    {
        std::string& held = m_held[l];
        if (held.size() + body.size() <= outbound_cap)
            held += ipc_frame::encode(payload);
        return true;
    }
    if (l->queue.size() + body.size() > outbound_cap)
        return true;
    l->queue += ipc_frame::encode(payload);
    l->flush();
    return true;
}

size_t node_links::queued(uint32_t number) const
{
    const auto it = m_out.find(number);
    if (it == m_out.end() || !it->second)
        return 0;
    const auto h = m_held.find(it->second.get());
    const peer_link& l = *it->second;
    return l.queue.size() + (l.wire_out.size() - l.wire_off) + (h == m_held.end() ? 0 : h->second.size());
}

bool node_links::up(uint32_t number) const
{
    const auto it = m_out.find(number);
    return it != m_out.end() && it->second && it->second->state == peer_link::phase::ready;
}

uint64_t node_links::links_up() const
{
    uint64_t n = 0;
    for (const auto& [k, l] : m_out)
        if (l && l->state == peer_link::phase::ready)
            ++n;
    return n;
}

std::string node_links::greeting(const std::string& to, std::string_view challenge) const
{
    std::string nonce(node_greeting::nonce_size, '\0');
    socketley::random_bytes(nonce.data(), nonce.size());
    const std::string mac = socketley::crypto::hmac_sha256(
        m_nodes.secret, m_domain + "|" + m_self->name + "|" + to + "|" + nonce + "|" + std::string(challenge));
    return node_greeting::encode_greeting(m_self->name, nonce, mac);
}

bool node_links::check_greeting(peer_link& l, std::string_view body)
{
    node_greeting::greeting g;
    if (!node_greeting::decode_greeting(body, g))
        return false;
    const std::string name(g.name);
    const cluster_node* n = m_nodes.find(name);
    if (!n || n->number == m_self->number || !is_member(n->number))
        return false;
    const auto challenge = m_challenge.find(&l);
    if (challenge == m_challenge.end())
        return false;
    const std::string want = socketley::crypto::hmac_sha256(
        m_nodes.secret, m_domain + "|" + name + "|" + m_self->name + "|" + std::string(g.nonce) + "|" + challenge->second);
    if (!socketley::crypto::secure_equal(want, g.mac))
    {
        LOG_WARN((m_who + ": a link said it is node " + name + " and its greeting does not hold the cluster's key; refused")
                     .c_str());
        return false;
    }
    l.peer = peer_of(n->number);
    l.name = name;
    l.hello_seen = true;
    return true;
}

bool node_links::on_link_frame(peer_link& l, std::string_view payload)
{
    if (payload.empty())
        return false;
    const char tag = payload.front();
    const std::string_view body = payload.substr(1);
    if (l.outbound)
    {
        // The called node's challenge, once and nothing after it: signed into the greeting, and what waited for the
        // link goes after it. A node answers over its own link.
        if (tag != 'C' || l.hello_seen || body.size() != node_greeting::nonce_size)
            return false;
        l.hello_seen = true;
        l.queue = ipc_frame::encode("H" + greeting(l.name, body));
        if (auto held = m_held.find(&l); held != m_held.end())
        {
            l.queue += held->second;
            m_held.erase(held);
        }
        l.flush();
        return true;
    }
    if (!l.hello_seen)
        return tag == 'H' && check_greeting(l, body);
    if (tag == 'C' || tag == 'H' || !m_hooks.on_frame)
        return false;
    return m_hooks.on_frame(static_cast<uint32_t>(l.peer - 1), tag, body);
}

void node_links::on_link_dead(peer_link* l)
{
    m_challenge.erase(l);
    m_held.erase(l);
    for (auto it = m_in.begin(); it != m_in.end(); ++it)
        if (it->get() == l)
        {
            m_retired.push_back(std::move(*it));
            m_in.erase(it);
            return;
        }
}

void node_links::tick()
{
    if (m_stopped || !m_started)
        return;
    // Links freed once the ring owes them nothing.
    std::erase_if(m_retired, [&](const std::unique_ptr<peer_link>& l) {
        if (!m_loop.owner_drained(l.get()))
            return false;
        m_loop.deregister_owner(l.get());
        if (l->fd >= 0)
            ::close(l->fd);
        return true;
    });
    for (auto& [n, l] : m_out)
        if (l && l->state == peer_link::phase::dead)
            m_retired.push_back(std::move(l));
    dial_all();
}

bool node_links::add_nodes(const nodes_config& file, std::string& why)
{
    std::map<uint32_t, std::pair<sockaddr_storage, socklen_t>> fresh;
    for (size_t i = m_nodes.nodes.size(); i < file.nodes.size(); ++i)
    {
        const cluster_node& n = file.nodes[i];
        if (!n.ca.empty() != m_tls)
            return why = "node " + n.name + (m_tls ? " has no ca=" : " has a ca=") + " where the others do" +
                         (m_tls ? "" : " not") + "; the links of a cluster are all TLS or none", false;
        auto& a = fresh[n.number];
        if (!resolve(n, a.first, a.second, why))
            return false;
    }
    m_nodes = file;
    m_self = m_nodes.self_node();
    for (const auto& [number, a] : fresh)
        m_addr[number] = a;
    for (const auto& n : m_nodes.nodes)
        if (fresh.contains(n.number))
            dial(n);
    return true;
}

}   // namespace socketley::cluster
