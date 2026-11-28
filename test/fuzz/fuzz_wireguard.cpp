// Fuzz target: what a node whose WireGuard runs in socketley (--userspace) reads from the internet and from its peers
// (socketley/shared/net/wireguard.h, tun_offload.h): datagrams of WireGuard's four message types on its UDP port, and
// the IP packets a peer's transport carries, which the TUN coalescer joins.
//
// The first input byte picks what the rest is (mod 4): 0 a datagram as it is; 1 the rest made the size of an
// initiation (148), 2 of a response (92), 3 of a cookie reply (64) or a transport message, its type and reserved
// bytes set, so the bytes behind the head are what is fuzzed. The same bytes also go through the coalescer as packets.
//
// Properties checked, beyond "did it crash":
//   * nothing comes out as an IP packet: no session exists, and no datagram can make one without the keys;
//   * no answer goes out to anything but a well-formed initiation, and none of those can carry a valid mac1;
//   * the coalescer writes no buffer longer than a vnet_hdr and 64 KB, and none shorter than a vnet_hdr.
//
// WHAT THIS TARGET DOES NOT COVER: Noise itself (fuzz_noise.cpp), the TUN's own reads (the kernel's).

#include "fuzz_common.h"
#include "shared/net/tun_offload.h"
#include "shared/net/wireguard.h"

#include <cstring>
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

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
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
