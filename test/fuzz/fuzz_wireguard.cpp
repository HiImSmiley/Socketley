// Fuzz target: what a node whose WireGuard runs in socketley (--userspace) reads from the internet and from its peers
// (socketley/shared/net/wireguard.h, tun_offload.h): datagrams of WireGuard's four message types on its UDP port, and
// the IP packets a peer's transport carries, which the TUN coalescer joins.
//
// The first input byte picks what the rest is (mod 4): 0 a datagram as it is; 1 the rest made the size of an
// initiation (148), 2 of a response (92), 3 of a cookie reply (64) or a transport message, its type and reserved
// bytes set, so the bytes behind the head are what is fuzzed. The same bytes also go through the coalescer as packets.
// A first byte of 0xf8 or more instead seals the rest as a peer's IP packet under a session two devices made, and
// opens it at the other: what a peer can make the receiving side hand on.
//
// Properties checked, beyond "did it crash":
//   * nothing comes out as an IP packet: no session exists, and no datagram can make one without the keys;
//   * no answer goes out to anything but a well-formed initiation, and none of those can carry a valid mac1;
//   * the coalescer writes no buffer longer than a vnet_hdr and 64 KB, and none shorter than a vnet_hdr;
//   * under a session, a packet handed on has an honest length: its header at least, what was sealed (padded) at most, and
//     the length its header says exactly; and its source is one the peer may send from.
//
// WHAT THIS TARGET DOES NOT COVER: Noise itself (fuzz_noise.cpp), the TUN's own reads (the kernel's).

#include "fuzz_common.h"
#include "shared/net/tun_offload.h"
#include "shared/net/wireguard.h"

#include <cstring>
#include <memory>
#include <vector>

#include <netinet/in.h>

namespace wg = socketley::wireguard;
namespace noise = socketley::noise;

namespace
{

wg::device& device()
{
    static noise::keypair k = [] {
        noise::keypair p;
        p.priv.fill(7);
        noise::public_of(p.priv, p.pub);
        return p;
    }();
    static wg::device d = [] {
        wg::device x(k);
        noise::key peer{};
        peer.fill(9);
        wg::peer& p = x.peer_of(peer);
        socketley::ip_block b;
        socketley::ip_block::parse("10.0.0.0/8", b);
        p.allowed = {b};
        return x;
    }();
    return d;
}

// Two devices with a session between them, a the sender and b the receiver, made once.
struct session_pair
{
    noise::keypair ka, kb;
    std::unique_ptr<wg::device> a, b;
    wg::peer* a_b{nullptr};
    sockaddr_storage at_a{}, at_b{};
};

sockaddr_storage address(uint32_t ip)
{
    sockaddr_storage s{};
    auto& in = reinterpret_cast<sockaddr_in&>(s);
    in.sin_family = AF_INET;
    in.sin_port = htons(51820);
    in.sin_addr.s_addr = htonl(ip);
    return s;
}

session_pair& sessions()
{
    static session_pair x = [] {
        session_pair p;
        p.ka.priv.fill(3);
        noise::public_of(p.ka.priv, p.ka.pub);
        p.kb.priv.fill(5);
        noise::public_of(p.kb.priv, p.kb.pub);
        p.a = std::make_unique<wg::device>(p.ka);
        p.b = std::make_unique<wg::device>(p.kb);
        p.at_a = address(0x7f000001);
        p.at_b = address(0x7f000002);
        socketley::ip_block nets;
        socketley::ip_block::parse("10.0.0.0/8", nets);
        p.a_b = &p.a->peer_of(p.kb.pub);
        p.a_b->allowed = {nets};
        p.a_b->endpoint = p.at_b;
        p.a_b->endpoint_len = sizeof(sockaddr_in);
        wg::peer& b_a = p.b->peer_of(p.ka.pub);
        b_a.allowed = {nets};
        // The handshake, and the first transport message that confirms it at b.
        const int64_t now = 1'000'000;
        std::vector<wg::outgoing> to_b, to_a;
        p.a->wake(*p.a_b, now, to_b);
        const auto pass = [&](wg::device& d, const sockaddr_storage& from, std::vector<wg::outgoing>& in,
                              std::vector<wg::outgoing>& out) {
            for (auto& o : in)
                d.receive(from, sizeof(sockaddr_in), reinterpret_cast<uint8_t*>(o.bytes.data()), o.bytes.size(), now, out,
                          [](wg::peer&, const uint8_t*, size_t) {});
            in.clear();
        };
        pass(*p.b, p.at_a, to_b, to_a);
        pass(*p.a, p.at_b, to_a, to_b);
        pass(*p.b, p.at_a, to_b, to_a);
        return p;
    }();
    return x;
}

uint16_t be16(const uint8_t* p)
{
    return static_cast<uint16_t>(p[0] << 8 | p[1]);
}

int under_session(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    session_pair& x = sessions();
    if (!x.a_b->current || size > 65535)
        return 0;
    std::vector<uint8_t> out(size + wg::transport_overhead + 16);
    size_t len = 0;
    if (!x.a->seal(*x.a_b, data, size, out.data(), len, 1'000'001))
        return 0;
    std::vector<wg::outgoing> send;
    std::vector<std::vector<uint8_t>> handed;
    x.b->receive(x.at_a, sizeof(sockaddr_in), out.data(), len, 1'000'001, send,
                 [&](wg::peer&, const uint8_t* pkt, size_t n) { handed.emplace_back(pkt, pkt + n); });
    socketley::tun::coalescer g([&](const uint8_t*, size_t n) {
        FUZZ_CHECK(n >= sizeof(socketley::tun::vnet_hdr) && n <= sizeof(socketley::tun::vnet_hdr) + 65535,
                   "the coalescer wrote a buffer of an impossible length");
    });
    for (const auto& pkt : handed)
    {
        // What was sealed was padded to sixteen bytes; a length that reaches into the padding is the kernel's too.
        FUZZ_CHECK(pkt.size() <= ((size + 15) & ~size_t{15}), "a packet handed on is longer than what was sealed");
        const bool v4 = pkt.size() >= 20 && (pkt[0] >> 4) == 4;
        const bool v6 = pkt.size() >= 40 && (pkt[0] >> 4) == 6;
        FUZZ_CHECK(v4 || v6, "a packet handed on is no IP packet with its whole header");
        FUZZ_CHECK(v4 ? be16(pkt.data() + 2) == pkt.size() : size_t{40} + be16(pkt.data() + 4) == pkt.size(),
                   "a packet handed on is not the length its header says");
        FUZZ_CHECK(v4 ? pkt[12] == 10 : false, "a packet handed on is from an address the peer may not send from");
        g.add(pkt.data(), pkt.size());
    }
    g.flush();
    return 0;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    if (data[0] >= 0xf8)
        return under_session(data + 1, size - 1);
    const unsigned mode = data[0] % 4;
    std::vector<uint8_t> b(data + 1, data + size);
    const size_t want[] = {0, wg::initiation_bytes, wg::response_bytes, wg::cookie_bytes};
    if (mode)
    {
        // A cookie's size, or a transport message's when the input is longer than one.
        const bool transport = mode == 3 && b.size() > wg::cookie_bytes;
        if (!transport)
            b.resize(want[mode]);
        else
            b.resize(std::max<size_t>(wg::transport_overhead, b.size() & ~size_t{15}));
        b[0] = static_cast<uint8_t>(transport ? wg::msg_transport : mode);
        b[1] = b[2] = b[3] = 0;
    }
    sockaddr_storage from{};
    auto& in = reinterpret_cast<sockaddr_in&>(from);
    in.sin_family = AF_INET;
    in.sin_port = htons(51820);
    in.sin_addr.s_addr = htonl(0x7f000001);
    std::vector<wg::outgoing> send;
    size_t packets = 0;
    std::vector<uint8_t> copy = b;
    device().receive(from, sizeof(sockaddr_in), copy.data(), copy.size(), 1'000'000, send,
                     [&](wg::peer&, const uint8_t*, size_t) { ++packets; });
    FUZZ_CHECK(packets == 0, "an IP packet came out of a datagram with no session");
    FUZZ_CHECK(send.empty(), "an answer went out to a datagram no peer could have made");

    socketley::tun::coalescer g([&](const uint8_t*, size_t n) {
        FUZZ_CHECK(n >= sizeof(socketley::tun::vnet_hdr) && n <= sizeof(socketley::tun::vnet_hdr) + 65535,
                   "the coalescer wrote a buffer of an impossible length");
    });
    // The input as one packet and as packets of a size the first byte gives.
    g.add(data + 1, size - 1);
    const size_t step = 20 + data[0];
    for (size_t off = 1; off < size; off += step)
        g.add(data + off, std::min(step, size - off));
    g.flush();
    return 0;
}
