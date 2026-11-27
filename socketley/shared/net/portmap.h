#pragma once
// One UDP port of this host kept mapped at its router, so a peer beyond the router has a way in: the default gateway
// is asked with PCP, then with NAT-PMP where it speaks only that, then, where it answers neither, found over SSDP and
// asked with UPnP; the mapping is asked for again at half its lifetime and at once after the router lost its table,
// and given back when this stops.  The socket is connected to the gateway, so no other host's answer reaches it, and
// an answer must name this host's port and, for PCP, its nonce; a UPnP description is taken from the gateway's own
// address alone, and so is where it is called.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include <netinet/in.h>

#include "portmap_pcp.h"
#include "portmap_upnp.h"
#include "udp_port.h"
#include "../http/outbound_http.h"

namespace socketley::portmap
{

// The IPv4 default gateway of this machine, from the kernel's routing table; false where it has none.
bool default_gateway(in_addr& out);

class port_mapper
{
public:
    // With a loop, its file I/O and a resolver to hand, UPnP is asked where PCP and NAT-PMP are not answered.
    explicit port_mapper(net::udp_ports& ports, event_loop* loop = nullptr, file_io* io = nullptr, hash_pool* resolver = nullptr)
        : m_ports(ports), m_loop(loop), m_file_io(io), m_resolver(resolver)
    {
    }
    ~port_mapper() { close(); }

    // The mapping of UDP `internal` begun; false with `why` where the machine has no gateway to ask.
    bool start(uint16_t internal, std::string& why);
    // What is due now: a question asked again, a mapping renewed, a router that never answered asked anew later.
    void tick(int64_t now_ms);
    // The mapping given back, as far as one datagram can, and the socket closed; a UPnP mapping's giving back is a
    // call that takes a moment, and released() says when it is over, two seconds at most.
    void close();
    bool released() const;
    // The public address and port mapped to this host's, as host:port; empty while none holds.
    const std::string& mapped() const { return m_mapped; }
    // What a person is told: the protocol and the mapping, or why there is none.
    std::string text() const;
    // Called when mapped() became another.
    std::function<void()> changed;

    struct counters
    {
        uint64_t asked{0}, answered{0}, refused{0}, foreign{0}, renewed{0};
    } c;

private:
    enum class state : uint8_t
    {
        off,
        pcp,
        natpmp,
        none,
        // UPnP: the gateway looked for, its description fetched, its public address asked, the mapping asked.
        upnp_search,
        upnp_describe,
        upnp_address,
        upnp_map,
        upnp_held,
    };
    void ask();
    void got(std::string_view bytes);
    void take(const std::string& mapped, uint32_t lifetime, uint32_t epoch, int64_t now_ms);
    // No protocol gave a mapping: said, and asked anew in five minutes.
    void give_up(std::string why, int64_t now_ms);
    void upnp_begin(int64_t now_ms);
    void upnp_found(net::udp_port& u, std::string_view datagram);
    void upnp_described(const http_answer& a);
    void upnp_call(std::string_view action, std::initializer_list<std::pair<std::string_view, std::string_view>> args,
                   std::function<void(const http_answer&)> done);
    void upnp_ask_address();
    void upnp_ask_map();

    net::udp_ports& m_ports;
    event_loop* m_loop;
    file_io* m_file_io;
    hash_pool* m_resolver;
    std::unique_ptr<net::udp_port> m_io;
    // UPnP's: the socket the search is sent from, the gateway as an HTTP host, the service and where it is called.
    std::unique_ptr<net::udp_port> m_ssdp;
    mutable std::unique_ptr<http_peer> m_peer;
    http_target m_control;
    std::string m_service;
    uint32_t m_lease{0};
    int m_conflicts{0};
    int64_t m_search_until_ms{0};
    mutable int64_t m_release_until_ms{0};
    in_addr m_gateway{};
    in_addr m_local{};
    uint16_t m_internal{0};
    state m_state{state::off};
    // Which protocol holds the mapping, once one does.
    state m_holds{state::off};
    pcp::nonce m_nonce{};
    // The router's public address as NAT-PMP said it, which its mapping answer does not repeat.
    in_addr m_external{};
    uint16_t m_external_port{0};
    std::string m_mapped;
    uint32_t m_epoch{0};
    int64_t m_epoch_at_ms{0};
    int64_t m_next_ms{0};
    int64_t m_renew_ms{0};
    int64_t m_wait_ms{250};
    int m_tries{0};
    std::string m_why;
};

}   // namespace socketley::portmap
