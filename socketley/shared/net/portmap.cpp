#include "portmap.h"

#include <cstring>
#include <fstream>
#include <sstream>
#include <span>

#include <arpa/inet.h>
#include <sys/socket.h>

#include "portmap_natpmp.h"
#include "ssdp.h"
#include "../http/http_url.h"
#include "../util/random_id.h"
#include "../util/wall_clock.h"

namespace socketley::portmap
{

namespace
{

// What is asked for; a router gives what it gives, and half of that is when it is asked again.
constexpr uint32_t wanted_lifetime_s = 7200;
// A question is asked at 250 ms, doubled, this often before the protocol is given up on.
constexpr int most_tries = 4;
// A router that answered neither is asked again after this long: it may have been swapped, or turned the service on.
constexpr int64_t again_ms = 300'000;

std::string host_port(const in_addr& a, uint16_t port)
{
    char buf[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &a, buf, sizeof buf);
    return std::string(buf) + ":" + std::to_string(port);
}

// An address a router could not be reached at from outside by any reading: none, loopback, multicast, broadcast.
bool unusable(const in_addr& a)
{
    const uint32_t h = ntohl(a.s_addr);
    return h == 0 || (h >> 24) == 127 || (h >> 28) >= 14;
}

}   // namespace

bool default_gateway(in_addr& out)
{
    // Iface Destination Gateway Flags ...: the route to 0.0.0.0 with a gateway (RTF_GATEWAY), addresses as the kernel
    // holds them, written in hex.
    std::ifstream f("/proc/net/route");
    std::string line;
    std::getline(f, line);
    while (std::getline(f, line))
    {
        std::istringstream words(line);
        std::string iface, dest, gw, flags;
        if (!(words >> iface >> dest >> gw >> flags))
            continue;
        const unsigned long fl = std::strtoul(flags.c_str(), nullptr, 16);
        const unsigned long g = std::strtoul(gw.c_str(), nullptr, 16);
        if (dest == "00000000" && (fl & 0x2) && g != 0)
        {
            out.s_addr = static_cast<in_addr_t>(g);
            return true;
        }
    }
    return false;
}

bool port_mapper::start(uint16_t internal, std::string& why)
{
    close();
    m_internal = internal;
    if (!default_gateway(m_gateway))
    {
        why = m_why = "this machine has no default gateway to ask";
        m_state = state::none;
        return false;
    }
    sockaddr_storage to{};
    auto& in = reinterpret_cast<sockaddr_in&>(to);
    in.sin_family = AF_INET;
    in.sin_port = htons(natpmp::port);
    in.sin_addr = m_gateway;
    m_io = net::open_udp(to, sizeof(sockaddr_in), true, 1500, why);
    if (!m_io)
    {
        m_why = why;
        m_state = state::none;
        return false;
    }
    // The address this host has towards its gateway, which a PCP request names as the client.
    sockaddr_in mine{};
    socklen_t len = sizeof mine;
    if (::getsockname(m_io->fd, reinterpret_cast<sockaddr*>(&mine), &len) == 0)
        m_local = mine.sin_addr;
    m_io->got = [this](net::udp_port&, std::string_view bytes) { got(bytes); };
    m_ports.arm(*m_io);
    if (!random_bytes(m_nonce.data(), m_nonce.size())) {}
    m_state = state::pcp;
    m_tries = 0;
    m_wait_ms = 250;
    m_next_ms = 0;
    m_why.clear();
    return true;
}

void port_mapper::ask()
{
    if (!m_io)
        return;
    uint8_t buf[pcp::map_len];
    size_t n = 0;
    if (m_state == state::pcp)
    {
        const pcp::address none{};
        n = pcp::write_map(buf, sizeof buf, pcp::mapped_v4(reinterpret_cast<const uint8_t*>(&m_local)), m_nonce, pcp::udp,
                           m_internal, m_external_port ? m_external_port : m_internal, none, wanted_lifetime_s);
    }
    else if (m_state == state::natpmp)
    {
        // The address first, which the mapping's answer does not say; both are asked for each time.
        uint8_t a[natpmp::address_request_len];
        if (::send(m_io->fd, a, natpmp::write_address_request(a, sizeof a), MSG_DONTWAIT) < 0) {}
        n = natpmp::write_map_request(buf, sizeof buf, true, m_internal, m_external_port ? m_external_port : m_internal,
                                      wanted_lifetime_s);
    }
    if (n && ::send(m_io->fd, buf, n, MSG_DONTWAIT) >= 0)
        ++c.asked;
}

void port_mapper::tick(int64_t now_ms)
{
    if (m_state == state::off || !m_io)
        return;
    if (m_peer)
        m_peer->tick(std::chrono::steady_clock::now());
    if (m_state == state::upnp_search)
    {
        // Three searches a second apart, and a gateway that answered none of them has no UPnP either.
        if (now_ms >= m_search_until_ms)
            give_up("the router answers neither PCP nor NAT-PMP, and no UPnP gateway answered the search", now_ms);
        else if (now_ms >= m_next_ms && m_ssdp)
        {
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_port = htons(ssdp::port);
            ::inet_pton(AF_INET, std::string(ssdp::group).c_str(), &to.sin_addr);
            for (const std::string_view target : {upnp::igd1, upnp::igd2})
            {
                const std::string q = ssdp::search(target);
                if (::sendto(m_ssdp->fd, q.data(), q.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&to), sizeof to) >= 0)
                    ++c.asked;
            }
            m_next_ms = now_ms + 1000;
        }
        return;
    }
    if (m_state == state::upnp_describe || m_state == state::upnp_address || m_state == state::upnp_map)
        return;
    if (m_state == state::upnp_held)
    {
        if (now_ms >= m_renew_ms)
        {
            ++c.renewed;
            upnp_ask_map();
        }
        return;
    }
    if (m_state == state::none)
    {
        if (now_ms >= m_next_ms)
        {
            m_state = state::pcp;
            m_tries = 0;
            m_wait_ms = 250;
        }
        else
            return;
    }
    // A mapping that holds is asked for again at half its life; one never answered is not held any more.
    if (!m_mapped.empty())
    {
        if (now_ms < m_renew_ms)
            return;
        if (m_tries == 0)
            ++c.renewed;
    }
    if (now_ms < m_next_ms)
        return;
    if (m_tries >= most_tries)
    {
        if (m_state == state::pcp && m_mapped.empty())
        {
            // No word over PCP: an older router speaks NAT-PMP on the same port.
            m_state = state::natpmp;
            m_tries = 0;
            m_wait_ms = 250;
        }
        else if (m_mapped.empty() && m_loop && m_file_io && m_resolver)
        {
            upnp_begin(now_ms);
            return;
        }
        else
        {
            give_up(m_mapped.empty() ? "the router answers neither PCP nor NAT-PMP"
                                     : "the router stopped answering, so its mapping is not counted on",
                    now_ms);
            return;
        }
    }
    ask();
    ++m_tries;
    m_next_ms = now_ms + m_wait_ms;
    m_wait_ms *= 2;
}

void port_mapper::give_up(std::string why, int64_t now_ms)
{
    const bool had = !m_mapped.empty();
    m_mapped.clear();
    m_holds = state::off;
    m_why = std::move(why);
    m_state = state::none;
    m_next_ms = now_ms + again_ms;
    if (m_ssdp)
        m_ports.retire(std::move(m_ssdp));
    if (had && changed)
        changed();
}

// ─── UPnP ───

void port_mapper::upnp_begin(int64_t now_ms)
{
    // The search leaves from this host's address towards the gateway, and only the gateway's answer is taken.
    sockaddr_storage on{};
    auto& in = reinterpret_cast<sockaddr_in&>(on);
    in.sin_family = AF_INET;
    in.sin_addr = m_local;
    std::string why;
    m_ssdp = net::open_udp(on, sizeof(sockaddr_in), false, ssdp::max_answer + 1, why);
    if (!m_ssdp)
    {
        give_up("the router answers neither PCP nor NAT-PMP, and no socket for a UPnP search: " + why, now_ms);
        return;
    }
    m_ssdp->got = [this](net::udp_port& u, std::string_view bytes) { upnp_found(u, bytes); };
    m_ports.arm(*m_ssdp);
    m_state = state::upnp_search;
    m_search_until_ms = now_ms + 4000;
    m_next_ms = 0;
    m_conflicts = 0;
    m_lease = wanted_lifetime_s;
}

void port_mapper::upnp_found(net::udp_port& u, std::string_view datagram)
{
    if (m_state != state::upnp_search)
        return;
    const auto& from = reinterpret_cast<const sockaddr_in&>(u.from);
    ssdp::answer a;
    http_target t;
    std::string why;
    in_addr named{};
    // From the gateway, naming a description at the gateway: any other device of the LAN is not asked for a port.
    if (u.from.ss_family != AF_INET || from.sin_addr.s_addr != m_gateway.s_addr || !ssdp::parse(datagram, a) ||
        !parse_http_url(a.location, t, why) || t.tls || ::inet_pton(AF_INET, t.host.c_str(), &named) != 1 ||
        named.s_addr != m_gateway.s_addr)
    {
        ++c.foreign;
        return;
    }
    ++c.answered;
    m_control = t;
    m_peer = std::make_unique<http_peer>(*m_loop, *m_file_io, *m_resolver, t, std::string(), "port mapping");
    m_state = state::upnp_describe;
    http_request req;
    req.head = "GET " + t.path + " HTTP/1.1\r\nHost: " + t.authority() + "\r\nConnection: close\r\n\r\n";
    req.max_answer = upnp::max_description;
    req.answer_secs = 5;
    m_peer->exchange(std::move(req), [this](http_answer ans) { upnp_described(ans); });
}

void port_mapper::upnp_described(const http_answer& a)
{
    const int64_t now_ms = wall::now_ms();
    upnp::service s;
    http_target t;
    std::string why;
    in_addr named{};
    if (a.status != 200 || !upnp::find_service(a.body, s) || !parse_http_url(upnp::control_url(m_control.url, s), t, why) ||
        t.tls || ::inet_pton(AF_INET, t.host.c_str(), &named) != 1 || named.s_addr != m_gateway.s_addr)
    {
        give_up("the router's UPnP description names no service that maps ports", now_ms);
        return;
    }
    // Where the service is called may be another port of the gateway than where it is described.
    if (t.port != m_control.port)
        m_peer = std::make_unique<http_peer>(*m_loop, *m_file_io, *m_resolver, t, std::string(), "port mapping");
    m_control = t;
    m_service = s.type;
    upnp_ask_address();
}

void port_mapper::upnp_call(std::string_view action, std::initializer_list<std::pair<std::string_view, std::string_view>> args,
                            std::function<void(const http_answer&)> done)
{
    http_request req;
    upnp::call(m_control.authority(), m_control.path, m_service, action, args, req.head, req.body);
    req.max_answer = upnp::max_answer;
    req.answer_secs = 5;
    ++c.asked;
    m_peer->exchange(std::move(req), [done = std::move(done)](http_answer ans) { done(ans); });
}

void port_mapper::upnp_ask_address()
{
    m_state = state::upnp_address;
    upnp_call("GetExternalIPAddress", {}, [this](const http_answer& a) {
        std::string text;
        in_addr ext{};
        if (a.status != 200 || !upnp::answer_value(a.body, "NewExternalIPAddress", text) ||
            ::inet_pton(AF_INET, text.c_str(), &ext) != 1 || unusable(ext))
        {
            give_up("the router's UPnP service does not say its public address", wall::now_ms());
            return;
        }
        ++c.answered;
        m_external = ext;
        upnp_ask_map();
    });
}

void port_mapper::upnp_ask_map()
{
    m_state = state::upnp_map;
    if (!m_external_port)
        m_external_port = m_internal;
    char local[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &m_local, local, sizeof local);
    const std::string external = std::to_string(m_external_port), internal = std::to_string(m_internal),
                      lease = std::to_string(m_lease);
    upnp_call("AddPortMapping",
              {{"NewRemoteHost", ""}, {"NewExternalPort", external}, {"NewProtocol", "UDP"}, {"NewInternalPort", internal},
               {"NewInternalClient", local}, {"NewEnabled", "1"}, {"NewPortMappingDescription", "socketley mesh"},
               {"NewLeaseDuration", lease}},
              [this](const http_answer& a) {
                  const int64_t now_ms = wall::now_ms();
                  if (a.status == 200)
                  {
                      ++c.answered;
                      m_state = state::upnp_held;
                      // A mapping the router holds for ever is looked after every half hour all the same.
                      take(host_port(m_external, m_external_port), m_lease ? m_lease : 3600, 0, now_ms);
                      m_epoch_at_ms = 0;
                      return;
                  }
                  const int fault = upnp::fault_code(a.body);
                  if (fault == upnp::only_permanent_leases && m_lease)
                  {
                      m_lease = 0;
                      upnp_ask_map();
                      return;
                  }
                  if (fault == upnp::conflict_in_mapping && m_conflicts < 3)
                  {
                      // The public port is another host's: one a little further on is asked for.
                      ++m_conflicts;
                      uint16_t step = 0;
                      if (!random_bytes(&step, sizeof step)) {}
                      m_external_port = static_cast<uint16_t>(20000 + (m_internal + step) % 40000);
                      upnp_ask_map();
                      return;
                  }
                  ++c.refused;
                  give_up("the router refused the mapping over UPnP (" +
                              (fault ? "error " + std::to_string(fault) : a.failure.empty() ? "status " + std::to_string(a.status) : a.failure) +
                              ")",
                          now_ms);
              });
}

void port_mapper::take(const std::string& mapped, uint32_t lifetime, uint32_t epoch, int64_t now_ms)
{
    // A router whose clock ran slower than this host's since its last answer lost its table in between.
    const bool lost = m_epoch_at_ms && epoch + 2 < m_epoch + static_cast<uint32_t>((now_ms - m_epoch_at_ms) / 1000) * 7 / 8;
    m_epoch = epoch;
    m_epoch_at_ms = now_ms;
    m_holds = m_state;
    m_tries = 0;
    m_wait_ms = 250;
    m_next_ms = 0;
    m_renew_ms = lost ? now_ms : now_ms + static_cast<int64_t>(lifetime) * 500;
    m_why.clear();
    if (mapped != m_mapped)
    {
        m_mapped = mapped;
        if (changed)
            changed();
    }
}

void port_mapper::got(std::string_view bytes)
{
    const std::span<const uint8_t> b(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    const int64_t now_ms = wall::now_ms();
    if (m_state == state::pcp)
    {
        pcp::answer a;
        if (pcp::parse(b, a))
        {
            // Only the answer to this host's question about its own port.
            uint8_t v4[4];
            if (a.n != m_nonce || a.proto != pcp::udp || a.internal != m_internal)
            {
                ++c.foreign;
                return;
            }
            ++c.answered;
            in_addr ext{};
            if (a.result != 0 || a.lifetime == 0 || a.external == 0 || !pcp::is_v4(a.addr, v4) ||
                (std::memcpy(&ext, v4, 4), unusable(ext)))
            {
                ++c.refused;
                m_why = "the router refused the mapping over PCP (result " + std::to_string(a.result) + ")";
                m_tries = most_tries;
                // A refusal is the router's answer; NAT-PMP would be refused by the same router.
                m_mapped.clear();
                m_state = state::none;
                m_next_ms = now_ms + again_ms;
                return;
            }
            m_external_port = a.external;
            take(host_port(ext, a.external), a.lifetime, a.epoch, now_ms);
            return;
        }
        if (pcp::unsupported_version(b))
        {
            m_state = state::natpmp;
            m_tries = 0;
            m_wait_ms = 250;
            m_next_ms = 0;
        }
        return;
    }
    if (m_state != state::natpmp)
        return;
    natpmp::answer a;
    if (!natpmp::parse(b, a))
        return;
    ++c.answered;
    if (a.op == 0)
    {
        if (a.result == 0 && !unusable(a.external))
            m_external = a.external;
        return;
    }
    if (a.op != 1 || a.internal != m_internal)
    {
        ++c.foreign;
        return;
    }
    if (a.result != 0 || a.lifetime == 0 || a.mapped == 0)
    {
        ++c.refused;
        m_why = "the router refused the mapping over NAT-PMP (result " + std::to_string(a.result) + ")";
        m_mapped.clear();
        m_state = state::none;
        m_next_ms = now_ms + again_ms;
        return;
    }
    m_external_port = a.mapped;
    // The mapping counts once the router said its address too, which it is asked beside it.
    if (m_external.s_addr == 0)
        return;
    take(host_port(m_external, a.mapped), a.lifetime, a.epoch, now_ms);
}

void port_mapper::close()
{
    if (m_io && !m_mapped.empty())
    {
        // Given back with a lifetime of none; a datagram that is lost leaves the mapping to run out by itself.
        uint8_t buf[pcp::map_len];
        size_t n = 0;
        if (m_holds == state::pcp)
        {
            const pcp::address none{};
            n = pcp::write_map(buf, sizeof buf, pcp::mapped_v4(reinterpret_cast<const uint8_t*>(&m_local)), m_nonce, pcp::udp,
                               m_internal, 0, none, 0);
        }
        else if (m_holds == state::natpmp)
            n = natpmp::write_map_request(buf, sizeof buf, true, m_internal, 0, 0);
        if (n && ::send(m_io->fd, buf, n, MSG_DONTWAIT) < 0) {}
        if (m_holds == state::upnp_held && m_peer && !m_peer->busy())
        {
            // A call, so it is over a moment after this returns: released() says when.
            const std::string external = std::to_string(m_external_port);
            m_release_until_ms = wall::now_ms() + 2000;
            upnp_call("DeletePortMapping", {{"NewRemoteHost", ""}, {"NewExternalPort", external}, {"NewProtocol", "UDP"}},
                      [this](const http_answer&) { m_release_until_ms = 0; });
        }
    }
    if (m_peer && !m_release_until_ms)
        m_peer.reset();
    if (m_ssdp)
        m_ports.retire(std::move(m_ssdp));
    if (m_io)
        m_ports.retire(std::move(m_io));
    m_mapped.clear();
    m_state = state::off;
    m_holds = state::off;
    m_external = in_addr{};
    m_external_port = 0;
    m_epoch_at_ms = 0;
}

bool port_mapper::released() const
{
    if (!m_release_until_ms)
        return true;
    if (wall::now_ms() < m_release_until_ms)
        return false;
    // The router did not answer the giving back in time; its lease runs out by itself.
    m_release_until_ms = 0;
    if (m_peer)
        m_peer->stop();
    m_peer.reset();
    return true;
}

std::string port_mapper::text() const
{
    if (!m_mapped.empty())
        return std::string(m_holds == state::pcp ? "PCP" : m_holds == state::natpmp ? "NAT-PMP" : "UPnP") + " maps " + m_mapped +
               " to this node's port";
    if (m_state != state::none && m_state != state::off)
        return "asking the router";
    return "none: " + (m_why.empty() ? std::string("not asked") : m_why);
}

}   // namespace socketley::portmap
