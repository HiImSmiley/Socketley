#pragma once
// A mesh node's stub DNS, on its own mesh addresses, port 53, UDP and TCP: the names and PTRs of the network's members from
// the netmap (<name>.<suffix>, the coordination's first --domain or <network>.internal), NXDOMAIN for any other name
// under the suffix, and every other question passed on as it came, under an ID of its own, to the servers
// resolv.conf named before this node, the answer handed back as they gave it; or, where the coordination names
// servers (--forward), to those: a zone's names to that zone's, every other name to the one named for all. An answer cut short over UDP goes back
// cut (TC), and the question the client then asks over TCP is passed on over TCP, on a connection kept to the server.
//
// Not on 100.100.100.100, so two networks on one machine do not contend for one address.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>

#include "mesh_wire.h"
#include "../../shared/dns/upstream_pool.h"
#include "../../shared/net/udp_port.h"

namespace socketley::mesh
{

class stub_dns
{
public:
    stub_dns(event_loop& loop, net::udp_ports& ports, io_handler* handler)
        : m_loop(loop), m_ports(ports), m_handler(handler)
    {
    }
    ~stub_dns() { close(); }

    // Listening on `v4` and `v6`, the node's own addresses, which its interface must hold; false with `why`.
    bool open(const ip_block& v4, const ip_block& v6, std::string& why);
    bool is_open() const { return !m_listen.empty(); }
    void close();
    // Closed for good, with the connections kept to the servers asked over TCP.
    void stop();
    // Whether `req` is one of the stub's TCP side, handled if so.
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // The members as the netmap names them, this node among them.
    void names(const netmap& m, const welcome& self);
    // Where names that are not the network's go, as the coordination's --forward says it; text that does not read
    // leaves the rules before it.
    void rules(std::string_view forward);
    // The zones that have servers of their own, as text, and whether a server is named for every other name.
    const std::vector<std::string>& zones() const { return m_zone_texts; }
    bool takes_all() const { return m_takes_all; }
    const std::string& rules_text() const { return m_rules_text; }
    // The apps of the netmap: a name of one is asked of its connector's stub, and at a connector what it resolves to
    // is handed to `learned`.
    void apps(const netmap& m);
    std::function<void(const ip_block&)> learned;
    const std::string& suffix() const { return m_suffix; }
    const std::string& suffix_text() const { return m_suffix_text; }
    // Questions passed on that had no answer within three seconds, forgotten.
    void tick(int64_t now_ms);

    struct counters
    {
        uint64_t answered{0}, nxdomain{0}, forwarded{0}, forward_failed{0}, refused{0}, tcp{0};
    } c;

private:
    // The answer to a question about the network's own names in `buf`, its length; none with `pass` for a question
    // to pass on, none without for one dropped.
    size_t answer(std::string_view bytes, uint8_t* buf, size_t cap, bool& pass);
    void query(net::udp_port& from, std::string_view bytes);
    void forward(net::udp_port& from, std::string_view bytes);
    // The servers to pass other names on to, resolv.conf's but this node's own addresses.
    void read_forwarders();

    struct pending
    {
        std::unique_ptr<net::udp_port> io;
        net::udp_port* listen{nullptr};
        sockaddr_storage client{};
        uint16_t client_id{0}, our_id{0};
        int64_t asked_ms{0};
    };

    struct tcp_listener
    {
        int fd{-1};
        io_request req{};
        bool armed{false};
    };
    // A client over TCP: one read out at a time, and one write of `out`, what came meanwhile waiting in `later`.
    struct tcp_client
    {
        int fd{-1};
        io_request rd{}, wr{};
        bool reading{false}, writing{false}, dying{false};
        int64_t heard_ms{0};
        uint32_t asked{0};
        std::string in, out, later;
        char buf[2048];
    };
    // A question passed on over a connection of the pool: a TCP client's, or with `listen` a UDP client's whose
    // server is asked over TLS or HTTPS.
    struct tcp_pending
    {
        uint64_t client{0};
        uint16_t client_id{0};
        int64_t asked_ms{0};
        std::string query;
        net::udp_port* listen{nullptr};
        sockaddr_storage from{};
    };
    // The server a name goes to: of the rule whose zone holds it most closely, or of resolv.conf; false for none.
    bool server_for(std::string_view name, dns::server& out);
    dns::upstream_pool& pool();
    bool open_tcp(const sockaddr_storage& on, socklen_t len, std::string& why);
    void arm_accept(tcp_listener& l);
    void accepted(tcp_listener& l, int res);
    void arm_read(tcp_client& c);
    void heard(uint64_t id, int res);
    void wrote(uint64_t id, int res);
    void serve(uint64_t id, tcp_client& c, std::string_view msg);
    void forward_tcp(uint64_t id, tcp_client& c, std::string_view msg);
    void tcp_answered(uint64_t ticket, std::string_view msg);
    // A message to the client, its length before it.
    void send(tcp_client& c, std::string_view msg);
    void servfail(tcp_client& c, std::string_view query);
    void drop(tcp_client& c);
    // A client let go freed, once neither its read nor its write is out.
    void reap(uint64_t id);

    event_loop& m_loop;
    net::udp_ports& m_ports;
    io_handler* m_handler;
    std::vector<std::unique_ptr<tcp_listener>> m_tcp, m_tcp_dying;
    std::unordered_map<uint64_t, std::unique_ptr<tcp_client>> m_clients;
    std::unordered_map<uint64_t, tcp_pending> m_tcp_pending;
    std::unique_ptr<dns::upstream_pool> m_pool;
    uint64_t m_next_client{1};
    std::vector<std::unique_ptr<net::udp_port>> m_listen;
    std::string m_suffix;        // wire form, lower case
    std::string m_suffix_text;   // as the netmap says it
    // Wire name -> the addresses it has, and the reverse names (wire, under in-addr.arpa / ip6.arpa) -> wire name.
    std::unordered_map<std::string, std::pair<std::vector<ip_block>, std::vector<ip_block>>> m_names;
    std::unordered_map<std::string, std::string> m_reverse;
    std::vector<ip_block> m_own;
    std::vector<sockaddr_storage> m_forwarders;
    std::vector<dns::forward_rule> m_rules;
    // An app's name: its wire form, whether names under it are meant, the connector asked, and whether this node is
    // the connector.
    struct app_name
    {
        std::string zone;
        bool under{false};
        sockaddr_storage via{};
        bool self{false};
    };
    std::vector<app_name> m_app_names;
    const app_name* app_of(std::string_view name) const;
    // The addresses of an answer to a question about an app's name of this connector's, handed on.
    void harvest(std::string_view answer);
    std::vector<std::string> m_zone_texts;
    std::string m_rules_text;
    bool m_takes_all{false};
    uint64_t m_next{1};
    std::unordered_map<uint64_t, pending> m_pending;
};

}   // namespace socketley::mesh
