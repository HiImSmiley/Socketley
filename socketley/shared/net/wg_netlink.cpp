#include "wg_netlink.h"

#include <algorithm>

#include <linux/time_types.h>
#include <linux/wireguard.h>
#include <netinet/in.h>

#include "../crypto/mac.h"

// Kernels from 6.17 take an allowed address's removal one at a time; older headers do not name it.
#ifndef WGALLOWEDIP_A_FLAGS
#define WGALLOWEDIP_A_FLAGS 4
#endif

namespace socketley::wg
{

namespace
{

size_t addr_bytes(uint8_t family)
{
    return family == AF_INET ? 4 : 16;
}

// The block with the bits past its prefix cleared, as the kernel keeps it.
ip_block masked(ip_block b)
{
    const size_t n = addr_bytes(b.family);
    for (size_t i = 0; i < n; ++i)
    {
        const int keep = std::clamp(static_cast<int>(b.bits) - static_cast<int>(8 * i), 0, 8);
        b.addr[i] &= static_cast<uint8_t>(0xff << (8 - keep));
    }
    for (size_t i = n; i < sizeof b.addr; ++i)
        b.addr[i] = 0;
    return b;
}

bool block_less(const ip_block& a, const ip_block& b)
{
    if (a.family != b.family)
        return a.family < b.family;
    if (a.bits != b.bits)
        return a.bits < b.bits;
    return std::memcmp(a.addr, b.addr, sizeof a.addr) < 0;
}

bool block_equal(const ip_block& a, const ip_block& b)
{
    return a.family == b.family && a.bits == b.bits && std::memcmp(a.addr, b.addr, sizeof a.addr) == 0;
}

std::vector<ip_block> normal(const std::vector<ip_block>& in)
{
    std::vector<ip_block> out;
    out.reserve(in.size());
    for (const ip_block& b : in)
        out.push_back(masked(b));
    std::sort(out.begin(), out.end(), block_less);
    out.erase(std::unique(out.begin(), out.end(), block_equal), out.end());
    return out;
}

bool same_allowed(const std::vector<ip_block>& a, const std::vector<ip_block>& b)
{
    const std::vector<ip_block> x = normal(a), y = normal(b);
    return x.size() == y.size() && std::equal(x.begin(), x.end(), y.begin(), block_equal);
}

size_t endpoint_size(const sockaddr_storage& e)
{
    return e.ss_family == AF_INET ? sizeof(sockaddr_in) : e.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : 0;
}

void put_peer(netlink::message& m, const peer& p, uint32_t flags)
{
    const size_t one = m.nest_begin(0);
    m.attr(WGPEER_A_PUBLIC_KEY, p.pub.data(), p.pub.size());
    if (flags)
        m.attr_u32(WGPEER_A_FLAGS, flags);
    if (!(flags & WGPEER_F_REMOVE_ME))
    {
        if (const size_t n = endpoint_size(p.endpoint))
            m.attr(WGPEER_A_ENDPOINT, &p.endpoint, n);
        m.attr_u16(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, p.keepalive);
        const size_t ips = m.nest_begin(WGPEER_A_ALLOWEDIPS);
        const std::vector<ip_block> blocks = normal(p.allowed);
        // A nested attribute's length is 16 bits, so a peer carries at most this many, far past what a member routes.
        for (size_t i = 0; i < std::min(blocks.size(), max_allowed); ++i)
        {
            const ip_block& b = blocks[i];
            const size_t ip = m.nest_begin(0);
            m.attr_u16(WGALLOWEDIP_A_FAMILY, b.family);
            m.attr(WGALLOWEDIP_A_IPADDR, b.addr, addr_bytes(b.family));
            m.attr_u8(WGALLOWEDIP_A_CIDR_MASK, b.bits);
            m.nest_end(ip);
        }
        m.nest_end(ips);
    }
    m.nest_end(one);
}

bool parse_peer(std::string_view v, peer_state& p, bool& has_key)
{
    netlink::attributes as(v);
    netlink::attribute a;
    has_key = false;
    while (as.next(a))
    {
        switch (a.type)
        {
            case WGPEER_A_PUBLIC_KEY:
                if (a.value.size() != p.pub.size())
                    return false;
                std::memcpy(p.pub.data(), a.value.data(), p.pub.size());
                has_key = true;
                break;
            case WGPEER_A_ENDPOINT:
                if (a.value.size() == sizeof(sockaddr_in) || a.value.size() == sizeof(sockaddr_in6))
                {
                    p.endpoint = sockaddr_storage{};
                    std::memcpy(&p.endpoint, a.value.data(), a.value.size());
                    if (p.endpoint.ss_family != (a.value.size() == sizeof(sockaddr_in) ? AF_INET : AF_INET6))
                        p.endpoint = sockaddr_storage{};
                }
                break;
            case WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL:
                a.as(p.keepalive);
                break;
            case WGPEER_A_LAST_HANDSHAKE_TIME:
            {
                __kernel_timespec ts{};
                if (a.as(ts))
                    p.last_handshake_s = ts.tv_sec;
                break;
            }
            case WGPEER_A_RX_BYTES:
                a.as(p.rx);
                break;
            case WGPEER_A_TX_BYTES:
                a.as(p.tx);
                break;
            case WGPEER_A_ALLOWEDIPS:
            {
                netlink::attributes ips(a.value);
                netlink::attribute one;
                while (ips.next(one))
                {
                    netlink::attributes f(one.value);
                    netlink::attribute x;
                    uint16_t family = 0;
                    uint8_t cidr = 0;
                    std::string_view addr;
                    while (f.next(x))
                    {
                        if (x.type == WGALLOWEDIP_A_FAMILY)
                            x.as(family);
                        else if (x.type == WGALLOWEDIP_A_IPADDR)
                            addr = x.value;
                        else if (x.type == WGALLOWEDIP_A_CIDR_MASK)
                            x.as(cidr);
                    }
                    if (f.bad() || (family != AF_INET && family != AF_INET6) || addr.size() != addr_bytes(family) ||
                        cidr > (family == AF_INET ? 32 : 128))
                        return false;
                    ip_block b;
                    b.family = static_cast<uint8_t>(family);
                    b.bits = cidr;
                    std::memcpy(b.addr, addr.data(), addr.size());
                    p.allowed.push_back(b);
                }
                if (ips.bad())
                    return false;
                break;
            }
            default:
                break;
        }
    }
    return !as.bad();
}

}   // namespace

bool same_endpoint(const sockaddr_storage& a, const sockaddr_storage& b)
{
    if (a.ss_family != b.ss_family)
        return false;
    if (a.ss_family == AF_INET)
    {
        const auto& x = reinterpret_cast<const sockaddr_in&>(a);
        const auto& y = reinterpret_cast<const sockaddr_in&>(b);
        return x.sin_port == y.sin_port && x.sin_addr.s_addr == y.sin_addr.s_addr;
    }
    if (a.ss_family == AF_INET6)
    {
        const auto& x = reinterpret_cast<const sockaddr_in6&>(a);
        const auto& y = reinterpret_cast<const sockaddr_in6&>(b);
        return x.sin6_port == y.sin6_port && std::memcmp(&x.sin6_addr, &y.sin6_addr, sizeof x.sin6_addr) == 0 &&
               x.sin6_scope_id == y.sin6_scope_id;
    }
    return a.ss_family == 0;
}

netlink::message get_family()
{
    netlink::message m(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK);
    m.genl(CTRL_CMD_GETFAMILY, 1);
    m.attr_str(CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
    return m;
}

bool parse_family(const netlink::header& h, uint16_t& id)
{
    if (h.type != GENL_ID_CTRL)
        return false;
    netlink::attributes as(netlink::after_fixed(h.payload, GENL_HDRLEN));
    netlink::attribute a;
    while (as.next(a))
        if (a.type == CTRL_ATTR_FAMILY_ID && a.as(id))
            return true;
    return false;
}

netlink::message get_device(uint16_t family, std::string_view name)
{
    netlink::message m(family, NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP);
    m.genl(WG_CMD_GET_DEVICE, WG_GENL_VERSION);
    m.attr_str(WGDEVICE_A_IFNAME, name);
    return m;
}

bool parse_device(const netlink::header& h, device& out)
{
    if (h.payload.size() < GENL_HDRLEN)
        return false;
    netlink::attributes as(netlink::after_fixed(h.payload, GENL_HDRLEN));
    netlink::attribute a;
    while (as.next(a))
    {
        switch (a.type)
        {
            case WGDEVICE_A_IFINDEX:
            {
                uint32_t i = 0;
                if (a.as(i))
                    out.index = static_cast<int>(i);
                break;
            }
            case WGDEVICE_A_IFNAME:
                out.name = std::string(a.text());
                break;
            case WGDEVICE_A_PRIVATE_KEY:
                if (a.value.size() == out.priv.size())
                {
                    std::memcpy(out.priv.data(), a.value.data(), out.priv.size());
                    out.has_private = true;
                }
                break;
            case WGDEVICE_A_PUBLIC_KEY:
                if (a.value.size() == out.pub.size())
                    std::memcpy(out.pub.data(), a.value.data(), out.pub.size());
                break;
            case WGDEVICE_A_LISTEN_PORT:
                a.as(out.port);
                break;
            case WGDEVICE_A_FWMARK:
                a.as(out.fwmark);
                break;
            case WGDEVICE_A_PEERS:
            {
                netlink::attributes ps(a.value);
                netlink::attribute one;
                while (ps.next(one))
                {
                    peer_state p;
                    bool has_key = false;
                    if (!parse_peer(one.value, p, has_key) || !has_key)
                        return false;
                    // The continuation of the last peer of the message before: more of its allowed addresses.
                    if (!out.peers.empty() && out.peers.back().pub == p.pub)
                        out.peers.back().allowed.insert(out.peers.back().allowed.end(), p.allowed.begin(),
                                                        p.allowed.end());
                    else
                        out.peers.push_back(std::move(p));
                }
                if (ps.bad())
                    return false;
                break;
            }
            default:
                break;
        }
    }
    return !as.bad();
}

std::vector<netlink::message> set_device(uint16_t family, std::string_view name, const wanted& want,
                                         const device* have)
{
    std::vector<netlink::message> out;
    const bool device_differs = !have || !have->has_private || !crypto::secure_equal(have->priv.data(), want.priv.data(), want.priv.size()) ||
                                have->port != want.port || have->fwmark != want.fwmark;

    // The peers to send: the unwanted removed, the new and the changed set whole.
    std::vector<std::pair<const peer*, uint32_t>> todo;
    std::vector<peer> removals;
    if (have)
    {
        for (const peer_state& p : have->peers)
            if (std::none_of(want.peers.begin(), want.peers.end(), [&](const peer& w) { return w.pub == p.pub; }))
            {
                peer r;
                r.pub = p.pub;
                removals.push_back(r);
            }
    }
    for (const peer& r : removals)
        todo.emplace_back(&r, WGPEER_F_REMOVE_ME);
    for (const peer& w : want.peers)
    {
        const peer_state* h = nullptr;
        if (have)
            for (const peer_state& p : have->peers)
                if (p.pub == w.pub)
                    h = &p;
        // An endpoint left unwanted is the kernel's to roam; one wanted is set.
        const bool same = h && (w.endpoint.ss_family == 0 || same_endpoint(w.endpoint, h->endpoint)) &&
                          h->keepalive == w.keepalive && same_allowed(h->allowed, w.allowed);
        if (!same)
            todo.emplace_back(&w, WGPEER_F_REPLACE_ALLOWEDIPS);
    }
    if (!device_differs && todo.empty())
        return out;

    auto start = [&](bool first) {
        out.emplace_back(family, static_cast<uint16_t>(NLM_F_REQUEST | NLM_F_ACK));
        netlink::message& m = out.back();
        m.genl(WG_CMD_SET_DEVICE, WG_GENL_VERSION);
        m.attr_str(WGDEVICE_A_IFNAME, name);
        if (first && device_differs)
        {
            m.attr(WGDEVICE_A_PRIVATE_KEY, want.priv.data(), want.priv.size());
            m.attr_u16(WGDEVICE_A_LISTEN_PORT, want.port);
            m.attr_u32(WGDEVICE_A_FWMARK, want.fwmark);
        }
        if (first && !have)
            m.attr_u32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    };
    start(true);
    size_t peers = todo.empty() ? 0 : out.back().nest_begin(WGDEVICE_A_PEERS);
    for (size_t i = 0; i < todo.size(); ++i)
    {
        if (out.back().size() > max_request)
        {
            out.back().nest_end(peers);
            start(false);
            peers = out.back().nest_begin(WGDEVICE_A_PEERS);
        }
        put_peer(out.back(), *todo[i].first, todo[i].second);
    }
    if (!todo.empty())
        out.back().nest_end(peers);
    return out;
}

}   // namespace socketley::wg
