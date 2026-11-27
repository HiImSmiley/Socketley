#pragma once
// A mesh node's stub DNS, on its own mesh addresses, port 53, UDP: the names and PTRs of the network's members from
// the netmap (<name>.<suffix>, the coordination's first --domain or <network>.internal), NXDOMAIN for any other name
// under the suffix, and every other question passed on as it came, under an ID of its own, to the servers
// resolv.conf named before this node, the answer handed back as they gave it.
//
// Not on 100.100.100.100, so two networks on one machine do not contend for one address.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>

#include "mesh_wire.h"
#include "../../shared/net/udp_port.h"

namespace socketley::mesh
{

class stub_dns
{
public:
    stub_dns(event_loop& loop, net::udp_ports& ports) : m_loop(loop), m_ports(ports) {}
    ~stub_dns() { close(); }

    // Listening on `v4` and `v6`, the node's own addresses, which its interface must hold; false with `why`.
    bool open(const ip_block& v4, const ip_block& v6, std::string& why);
    bool is_open() const { return !m_listen.empty(); }
    void close();
    // The members as the netmap names them, this node among them.
    void names(const netmap& m, const welcome& self);
    const std::string& suffix() const { return m_suffix; }
    const std::string& suffix_text() const { return m_suffix_text; }
    // Questions passed on that had no answer within three seconds, forgotten.
    void tick(int64_t now_ms);

    struct counters
    {
        uint64_t answered{0}, nxdomain{0}, forwarded{0}, forward_failed{0}, refused{0};
    } c;

private:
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

    event_loop& m_loop;
    net::udp_ports& m_ports;
    std::vector<std::unique_ptr<net::udp_port>> m_listen;
    std::string m_suffix;        // wire form, lower case
    std::string m_suffix_text;   // as the netmap says it
    // Wire name -> the addresses it has, and the reverse names (wire, under in-addr.arpa / ip6.arpa) -> wire name.
    std::unordered_map<std::string, std::pair<std::vector<ip_block>, std::vector<ip_block>>> m_names;
    std::unordered_map<std::string, std::string> m_reverse;
    std::vector<ip_block> m_own;
    std::vector<sockaddr_storage> m_forwarders;
    uint64_t m_next{1};
    std::unordered_map<uint64_t, pending> m_pending;
};

}   // namespace socketley::mesh
