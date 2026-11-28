// WireGuard's protocol (shared/net/wireguard.h) and the primitives it adds to Noise: two devices that make a session
// with each other and carry packets, against what WireGuard requires of each message.
#include "doctest.h"

#include <cstring>
#include <string>
#include <vector>

#include <netinet/in.h>

#include "shared/crypto/noise_primitives.h"
#include "shared/net/wireguard.h"

namespace noise = socketley::noise;
namespace wg = socketley::wireguard;

namespace
{

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16));
    return out;
}

std::string hex(const uint8_t* p, size_t n)
{
    static const char* d = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < n; ++i)
    {
        out += d[p[i] >> 4];
        out += d[p[i] & 15];
    }
    return out;
}

sockaddr_storage at(uint8_t last, uint16_t port)
{
    sockaddr_storage a{};
    auto& in = reinterpret_cast<sockaddr_in&>(a);
    in.sin_family = AF_INET;
    in.sin_port = htons(port);
    in.sin_addr.s_addr = htonl(0x0A000000u | last);
    return a;
}

// An IPv4 packet of `body` bytes from `src` to `dst` (10.1.0.x), header and its length only.
std::string ip4(uint8_t src, uint8_t dst, size_t body)
{
    std::string p(20 + body, 'x');
    p[0] = 0x45;
    p[2] = static_cast<char>((20 + body) >> 8);
    p[3] = static_cast<char>((20 + body) & 0xff);
    const uint8_t s[4] = {10, 1, 0, src}, d[4] = {10, 1, 0, dst};
    std::memcpy(p.data() + 12, s, 4);
    std::memcpy(p.data() + 16, d, 4);
    return p;
}

struct pair
{
    noise::keypair ka, kb;
    wg::device* a{nullptr};
    wg::device* b{nullptr};
    wg::peer* a_b{nullptr};
    wg::peer* b_a{nullptr};
};

// Each side the other's peer, at 10.0.0.1:1 and 10.0.0.2:2, with 10.1.0.1 and 10.1.0.2 its allowed addresses.
void link(pair& x, wg::device& a, wg::device& b)
{
    x.a = &a;
    x.b = &b;
    x.a_b = &a.peer_of(x.kb.pub);
    x.b_a = &b.peer_of(x.ka.pub);
    socketley::ip_block blk;
    REQUIRE(socketley::ip_block::parse("10.1.0.2/32", blk));
    x.a_b->allowed = {blk};
    REQUIRE(socketley::ip_block::parse("10.1.0.1/32", blk));
    x.b_a->allowed = {blk};
    x.a_b->endpoint = at(2, 2);
    x.a_b->endpoint_len = sizeof(sockaddr_in);
}

// What `from` sent, delivered to `to` as if from `from_addr`; the packets that came out appended to `got`.
void deliver(wg::device& to, const sockaddr_storage& from_addr, std::vector<wg::outgoing>& sent, int64_t now,
             std::vector<wg::outgoing>& replies, std::vector<std::string>& got)
{
    for (auto& o : sent)
        to.receive(from_addr, sizeof(sockaddr_in), reinterpret_cast<uint8_t*>(o.bytes.data()), o.bytes.size(), now,
                   replies, [&](wg::peer&, const uint8_t* p, size_t n) { got.emplace_back(reinterpret_cast<const char*>(p), n); });
    sent.clear();
}

}   // namespace

TEST_CASE("wireguard primitives: HChaCha20 and keyed BLAKE2s against their published vectors")
{
    // draft-irtf-cfrg-xchacha-03 2.2.1.
    const std::string key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const std::string nonce = unhex("000000090000004a0000000031415927") + std::string(8, '\0');
    // HChaCha20's output is what XChaCha seals under: a seal of nothing under the vector's key and nonce is the tag
    // of ChaCha20-Poly1305 under the subkey, so the subkey is checked through it.
    std::string sealed;
    REQUIRE(noise::xaead_seal(reinterpret_cast<const uint8_t*>(key.data()), reinterpret_cast<const uint8_t*>(nonce.data()),
                              {}, {}, sealed));
    noise::aead direct;
    const std::string sub = unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    REQUIRE(direct.set_key(reinterpret_cast<const uint8_t*>(sub.data())));
    std::string expect;
    REQUIRE(direct.seal(0, {}, {}, expect));
    CHECK(hex(reinterpret_cast<const uint8_t*>(sealed.data()), sealed.size()) ==
          hex(reinterpret_cast<const uint8_t*>(expect.data()), expect.size()));
    std::string opened;
    CHECK(noise::xaead_open(reinterpret_cast<const uint8_t*>(key.data()), reinterpret_cast<const uint8_t*>(nonce.data()),
                            {}, sealed, opened));
    // BLAKE2s keyed, the empty message under key 00..1f (BLAKE2's blake2s-kat.txt, its first line).
    uint8_t mac[32];
    REQUIRE(noise::blake2s_mac(key, {}, mac, 32));
    CHECK(hex(mac, 32) == "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49");
}

TEST_CASE("wireguard: a public key of low order gives no shared secret, so no handshake goes on with it")
{
    noise::keypair k;
    REQUIRE(noise::generate(k));
    noise::key zero{}, out{};
    // The all-zero point and the point of order eight both give an all-zero result, which X25519 refuses.
    CHECK_FALSE(noise::dh(k.priv, zero, out));
    noise::key order8{};
    const uint8_t p8[32] = {0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
                            0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00};
    std::memcpy(order8.data(), p8, 32);
    CHECK_FALSE(noise::dh(k.priv, order8, out));
}

TEST_CASE("wireguard: under a flood of initiations the responder answers with cookies, not handshakes; a peer gets through")
{
    pair x;
    REQUIRE(noise::generate(x.ka));
    REQUIRE(noise::generate(x.kb));
    wg::device a(x.ka), b(x.kb);
    link(x, a, b);
    const sockaddr_storage from_a = at(1, 1);
    int64_t now = 2'000'000;

    // A stranger who knows only b's public key, so its initiations carry a valid mac1, from a thousand ports.
    noise::keypair kz;
    REQUIRE(noise::generate(kz));
    wg::device z(kz);
    wg::peer& z_b = z.peer_of(x.kb.pub);
    z_b.endpoint = at(2, 2);
    z_b.endpoint_len = sizeof(sockaddr_in);
    std::vector<wg::outgoing> flood, replies;
    std::vector<std::string> got;
    size_t cookie_replies = 0;
    for (int i = 0; i < 1000; ++i)
    {
        z.initiate(z_b, now, flood);
        deliver(b, at(9, static_cast<uint16_t>(1000 + i)), flood, now, replies, got);
        for (const auto& r : replies)
            cookie_replies += r.bytes.size() == wg::cookie_bytes && r.bytes[0] == wg::msg_cookie;
        replies.clear();
    }
    // Past the threshold no Diffie-Hellman is done for it: each is answered with a cookie, and none makes a session.
    CHECK(b.c.initiations_read <= wg::under_load_initiations);
    CHECK(b.c.cookies_sent >= 1000 - wg::under_load_initiations);
    CHECK(cookie_replies == b.c.cookies_sent);
    CHECK(b.c.handshakes_done == 0);

    // The real peer, still under load: its first initiation is answered with a cookie, which it keeps.
    std::vector<wg::outgoing> to_b, to_a;
    a.initiate(*x.a_b, now + 1, to_b);
    deliver(b, from_a, to_b, now + 1, to_a, got);
    REQUIRE(to_a.size() == 1);
    CHECK(to_a[0].bytes.size() == wg::cookie_bytes);
    CHECK(std::memcmp(&to_a[0].to, &from_a, sizeof(sockaddr_in)) == 0);
    deliver(a, at(2, 2), to_a, now + 1, to_b, got);
    CHECK(a.c.cookies == 1);
    // Its next initiation carries mac2 under that cookie and is taken, the load notwithstanding.
    const uint64_t read_before = b.c.initiations_read;
    a.initiate(*x.a_b, now + 30, to_b);
    deliver(b, from_a, to_b, now + 30, to_a, got);
    CHECK(b.c.initiations_read == read_before + 1);
    REQUIRE(to_a.size() == 1);
    CHECK(to_a[0].bytes.size() == wg::response_bytes);
    deliver(a, at(2, 2), to_a, now + 31, to_b, got);
    CHECK(a.c.handshakes_done == 1);

    // A second after the flood ends, an initiation needs no cookie again.
    std::vector<wg::outgoing> later;
    z.initiate(z_b, now + 30 + wg::under_load_ms + 1, later);
    const uint64_t cookies_before = b.c.cookies_sent;
    deliver(b, at(9, 7), later, now + 30 + wg::under_load_ms + 1, replies, got);
    CHECK(b.c.cookies_sent == cookies_before);
}

TEST_CASE("wireguard: TAI64N and the replay window")
{
    const auto t = wg::tai64n(1, 2);
    CHECK(hex(t.data(), t.size()) == "400000000000000100000002");
    wg::replay_window w;
    CHECK(w.accept(0));
    CHECK_FALSE(w.accept(0));
    CHECK(w.accept(5));
    CHECK(w.accept(3));
    CHECK_FALSE(w.accept(3));
    CHECK(w.accept(4000));
    // Older than the window is refused, inside it new ones are taken once.
    CHECK_FALSE(w.accept(5));
    CHECK(w.accept(4000 - 100));
    CHECK_FALSE(w.accept(4000 - 100));
    CHECK(w.accept(100000));
    CHECK_FALSE(w.accept(4000));
}

TEST_CASE("wireguard: two devices make a session and carry packets both ways, and refuse what WireGuard refuses")
{
    pair x;
    REQUIRE(noise::generate(x.ka));
    REQUIRE(noise::generate(x.kb));
    wg::device a(x.ka), b(x.kb);
    link(x, a, b);
    const sockaddr_storage from_a = at(1, 1), from_b = at(2, 2);
    int64_t now = 1'000'000;

    // No session yet: the packet is staged and the handshake begun.
    std::string pkt = ip4(1, 2, 100);
    std::string out(pkt.size() + 64, '\0');
    size_t len = 0;
    CHECK_FALSE(a.seal(*x.a_b, reinterpret_cast<const uint8_t*>(pkt.data()), pkt.size(),
                       reinterpret_cast<uint8_t*>(out.data()), len, now));
    std::vector<wg::outgoing> to_b, to_a;
    a.wake(*x.a_b, now, to_b);
    REQUIRE(to_b.size() == 1);
    CHECK(to_b[0].bytes.size() == wg::initiation_bytes);
    // A forged mac1 is not answered.
    {
        std::vector<wg::outgoing> forged = {to_b[0]};
        forged[0].bytes[120] ^= 1;
        std::vector<std::string> got;
        deliver(b, from_a, forged, now, to_a, got);
        CHECK(to_a.empty());
        CHECK(b.c.bad_mac == 1);
    }
    std::vector<std::string> at_b, at_a;
    deliver(b, from_a, to_b, now, to_a, at_b);
    REQUIRE(to_a.size() == 1);
    CHECK(to_a[0].bytes.size() == wg::response_bytes);
    // The response gives a the session; the staged packet goes under it, and b takes it and its session with it.
    deliver(a, from_b, to_a, now + 1, to_b, at_a);
    REQUIRE(to_b.size() == 1);
    deliver(b, from_a, to_b, now + 2, to_a, at_b);
    REQUIRE(at_b.size() == 1);
    CHECK(at_b[0] == pkt);
    CHECK(a.c.handshakes_done == 1);
    CHECK(b.c.handshakes_done == 1);
    // b learned where a is from its message, and answers there.
    REQUIRE(x.b_a->endpoint_len != 0);
    CHECK(std::memcmp(&x.b_a->endpoint, &from_a, sizeof(sockaddr_in)) == 0);

    // b to a, under the confirmed session.
    std::string back = ip4(2, 1, 1300);
    out.assign(back.size() + 64, '\0');
    REQUIRE(b.seal(*x.b_a, reinterpret_cast<const uint8_t*>(back.data()), back.size(),
                   reinterpret_cast<uint8_t*>(out.data()), len, now + 3));
    CHECK((len - wg::transport_overhead) % 16 == 0);
    std::string datagram = out.substr(0, len);
    std::vector<wg::outgoing> one(1);
    one[0].bytes = datagram;
    deliver(a, from_b, one, now + 3, to_b, at_a);
    REQUIRE(at_a.size() == 1);
    CHECK(at_a[0] == back);
    // The same message again is a replay, and is dropped.
    one.assign(1, {});
    one[0].bytes = datagram;
    deliver(a, from_b, one, now + 4, to_b, at_a);
    CHECK(at_a.size() == 1);
    CHECK(a.c.replays == 1);

    // A packet from an address b may not send from is dropped after it is opened.
    std::string spoof = ip4(9, 1, 40);
    out.assign(spoof.size() + 64, '\0');
    REQUIRE(b.seal(*x.b_a, reinterpret_cast<const uint8_t*>(spoof.data()), spoof.size(),
                   reinterpret_cast<uint8_t*>(out.data()), len, now + 5));
    one.assign(1, {});
    one[0].bytes = out.substr(0, len);
    deliver(a, from_b, one, now + 5, to_b, at_a);
    CHECK(at_a.size() == 1);
    CHECK(a.c.not_allowed == 1);

    // A packet whose own length is dishonest is dropped after it is opened: shorter than its header, or longer
    // than what was sealed (the kernel's dishonest_packet_size); an honest one with padding behind it comes out cut.
    const auto sealed_from_b = [&](std::string packet) {
        out.assign(packet.size() + 64, '\0');
        REQUIRE(b.seal(*x.b_a, reinterpret_cast<const uint8_t*>(packet.data()), packet.size(),
                       reinterpret_cast<uint8_t*>(out.data()), len, now + 6));
        std::vector<wg::outgoing> d(1);
        d[0].bytes = out.substr(0, len);
        return d;
    };
    std::string zero = ip4(2, 1, 100);
    zero[2] = zero[3] = 0;
    auto d = sealed_from_b(zero);
    deliver(a, from_b, d, now + 6, to_b, at_a);
    std::string longer = ip4(2, 1, 100);
    longer[2] = 0x05;
    longer[3] = static_cast<char>(0xdc);   // 1500, of a packet of 100
    d = sealed_from_b(longer);
    deliver(a, from_b, d, now + 6, to_b, at_a);
    CHECK(at_a.size() == 1);
    CHECK(a.c.dishonest == 2);
    std::string padded = ip4(2, 1, 60);
    std::string with_tail = padded + std::string(7, 'x');
    d = sealed_from_b(with_tail);
    deliver(a, from_b, d, now + 6, to_b, at_a);
    REQUIRE(at_a.size() == 2);
    CHECK(at_a[1] == padded);

    // Routing by destination: 10.1.0.2 is b's at a, nothing is 10.1.0.9's.
    CHECK(a.route(reinterpret_cast<const uint8_t*>(pkt.data()), pkt.size()) == x.a_b);
    std::string nowhere = ip4(1, 9, 10);
    CHECK(a.route(reinterpret_cast<const uint8_t*>(nowhere.data()), nowhere.size()) == nullptr);

    // Ten seconds after data came and nothing went back, b sends a keepalive; after 120 s the initiator rekeys.
    std::vector<wg::outgoing> ticks;
    // The last data a took came at now + 6 (the packets it then dropped were authentic all the same).
    a.tick(now + 6 + wg::keepalive_ms, ticks);
    REQUIRE(ticks.size() == 1);
    CHECK(ticks[0].bytes.size() == wg::transport_overhead);
    ticks.clear();
    a.tick(now + 1 + wg::rekey_after_ms, ticks);
    bool rekey = false;
    for (const auto& o : ticks)
        rekey = rekey || o.bytes.size() == wg::initiation_bytes;
    CHECK(rekey);
}

#include "shared/net/inet_checksum.h"
#include "shared/net/replay_window.h"
#include "shared/net/tun_offload.h"

namespace tun = socketley::tun;
namespace ck = socketley::net::inet_checksum;

TEST_CASE("inet_checksum: RFC 1071's example, the pseudo-header, and RFC 1624's update against a sum done again")
{
    // RFC 1071 3: the words 0001 f203 f4f5 f6f7 sum to ddf2 (carries folded), the checksum its complement.
    const uint8_t words[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    CHECK(ck::fold_only(ck::sum(words, sizeof words)) == 0xddf2);
    CHECK(ck::fold(ck::sum(words, sizeof words)) == 0x220d);
    // An odd last byte is the high half of its word.
    const uint8_t odd[] = {0x12, 0x34, 0x56};
    CHECK(ck::fold_only(ck::sum(odd, 3)) == 0x6834);
    // A header with its checksum in sums to all ones; one word changed and updated by RFC 1624 still does, and the
    // update equals the checksum summed over again.
    uint8_t hdr[20] = {0x45, 0x00, 0x00, 0x54, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0, 0, 0xc0, 0xa8, 0x00, 0x01,
                       0xc0, 0xa8, 0x00, 0xc7};
    const uint16_t c0 = ck::fold(ck::sum(hdr, 20));
    hdr[10] = static_cast<uint8_t>(c0 >> 8);
    hdr[11] = static_cast<uint8_t>(c0);
    CHECK(ck::fold(ck::sum(hdr, 20)) == 0);
    const uint16_t old_len = 0x0054, new_len = 0x05dc;
    hdr[2] = new_len >> 8;
    hdr[3] = new_len & 0xff;
    const uint16_t c1 = ck::update(c0, old_len, new_len);
    hdr[10] = hdr[11] = 0;
    CHECK(c1 == ck::fold(ck::sum(hdr, 20)));
}

TEST_CASE("replay_window: each number once, none older than the window, the window moving up")
{
    socketley::net::replay_window<128> w;
    CHECK(w.accept(10));
    CHECK_FALSE(w.accept(10));
    CHECK(w.accept(3));
    // The window is 128 numbers less the word it moves into: 64 below the newest is the oldest taken.
    CHECK(w.accept(200));
    CHECK(w.accept(200 - 63));
    CHECK_FALSE(w.accept(200 - 64));
    CHECK_FALSE(w.accept(10));
    // A jump far past the map clears all of it.
    CHECK(w.accept(100000));
    CHECK_FALSE(w.accept(100000));
    CHECK(w.accept(99999));
    CHECK_FALSE(w.accept(200));
}

TEST_CASE("tun offload: a TSO segment split into packets with their checksums, and joined again into one")
{
    // An IPv4 TCP segment of 3500 bytes of payload the kernel handed over with gso_size 1000 and the checksum left
    // to this side (the field holding the pseudo-header's sum).
    const size_t payload = 3500, ip = 20, tcp = 32;
    std::vector<uint8_t> read(sizeof(tun::vnet_hdr) + ip + tcp + payload);
    tun::vnet_hdr h;
    h.flags = tun::vnet_needs_csum;
    h.gso_type = tun::gso_tcpv4;
    h.gso_size = 1000;
    h.hdr_len = ip + tcp;
    h.csum_start = ip;
    h.csum_offset = 16;
    std::memcpy(read.data(), &h, sizeof h);
    uint8_t* p = read.data() + sizeof h;
    p[0] = 0x45;
    p[8] = 64;
    p[9] = 6;
    const uint8_t src[4] = {10, 1, 0, 1}, dst[4] = {10, 1, 0, 2};
    std::memcpy(p + 12, src, 4);
    std::memcpy(p + 16, dst, 4);
    uint8_t* t = p + ip;
    t[0] = 0x30; t[1] = 0x39; t[2] = 0x01; t[3] = 0xbb;   // ports 12345 -> 443
    t[4] = 0; t[5] = 0; t[6] = 0x10; t[7] = 0;            // seq 4096
    t[12] = static_cast<uint8_t>((tcp / 4) << 4);
    t[13] = 0x18;                                          // ACK and PSH
    for (size_t i = 0; i < payload; ++i)
        p[ip + tcp + i] = static_cast<uint8_t>(i * 7);
    std::vector<std::vector<uint8_t>> packets;
    std::vector<uint8_t> scratch;
    REQUIRE(tun::split(read.data(), read.size(), scratch,
                       [&](const uint8_t* q, size_t n) { packets.emplace_back(q, q + n); }));
    REQUIRE(packets.size() == 4);
    uint32_t seq = 4096;
    for (size_t i = 0; i < packets.size(); ++i)
    {
        const auto& q = packets[i];
        const size_t body = i < 3 ? 1000 : 500;
        CHECK(q.size() == ip + tcp + body);
        CHECK(((q[2] << 8) | q[3]) == static_cast<int>(ip + tcp + body));
        // The IP header and the TCP segment each sum to all ones with their checksums in.
        CHECK(ck::fold(ck::sum(q.data(), ip)) == 0);
        CHECK(ck::fold(ck::sum(q.data() + ip, tcp + body, ck::pseudo(q.data(), false, 6, tcp + body))) == 0);
        const uint32_t s = uint32_t{q[ip + 4]} << 24 | uint32_t{q[ip + 5]} << 16 | uint32_t{q[ip + 6]} << 8 | q[ip + 7];
        CHECK(s == seq);
        seq += static_cast<uint32_t>(body);
        // PSH only on the last.
        CHECK(((q[ip + 13] & 0x08) != 0) == (i == 3));
    }
    // The packets joined again: one write, a TCPV4 segment of size 1000 and the whole payload.
    std::vector<std::vector<uint8_t>> written;
    tun::coalescer g([&](const uint8_t* b, size_t n) { written.emplace_back(b, b + n); });
    for (const auto& q : packets)
        g.add(q.data(), q.size());
    g.flush();
    REQUIRE(written.size() == 1);
    tun::vnet_hdr w;
    std::memcpy(&w, written[0].data(), sizeof w);
    CHECK(w.gso_type == tun::gso_tcpv4);
    CHECK(w.gso_size == 1000);
    CHECK(w.flags == tun::vnet_needs_csum);
    CHECK(w.hdr_len == ip + tcp);
    CHECK(written[0].size() == sizeof w + ip + tcp + payload);
    CHECK(std::memcmp(written[0].data() + sizeof w + ip + tcp, p + ip + tcp, payload) == 0);
    CHECK(g.c.joined == 4);
    // A UDP packet goes as it came, its own write.
    std::string udp = ip4(1, 2, 30);
    udp[9] = 17;
    g.add(reinterpret_cast<const uint8_t*>(udp.data()), udp.size());
    g.flush();
    CHECK(written.size() == 2);
    CHECK(written[1].size() == sizeof(tun::vnet_hdr) + udp.size());
}

TEST_CASE("wireguard: the handshake and a transport message byte for byte against an independent implementation")
{
    // Fixed keys, ephemerals and timestamp; the bytes an implementation of the whitepaper's 5.4 written apart from
    // this one (Python: hashlib's BLAKE2s, hmac, cryptography's X25519 and ChaCha20-Poly1305) gives for them.
    const auto key_of = [](uint8_t from) {
        noise::keypair k;
        for (int i = 0; i < 32; ++i)
            k.priv[i] = static_cast<uint8_t>(from + i);
        REQUIRE(noise::public_of(k.priv, k.pub));
        return k;
    };
    const auto fill = [](uint8_t b) {
        noise::keypair k;
        k.priv.fill(b);
        REQUIRE(noise::public_of(k.priv, k.pub));
        return k;
    };
    noise::keypair si = key_of(1), sr = key_of(33), ei = fill(0x51), er = fill(0x62);
    CHECK(hex(si.pub.data(), 32) == "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c");
    CHECK(hex(sr.pub.data(), 32) == "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b");
    const std::string init = unhex(
        "0100000004030201ad908a8a708aca07588cda7c4ed3e44d4966a80a9abb2f1e4bbac53c67414e34c461b2042ea3179a6e2be8e87dd795cc"
        "1bc713d2cc943775435a7ade30526cdc82e91b9055ddbe33c3802356e822e610177b599026867af1976694e3837bb8dd809b86af1d91db68"
        "13b69327c8498d0640e0c0acf2bc026db8c2ff7a00000000000000000000000000000000");
    const std::string resp = unhex(
        "020000000d0c0b0a040302014a4f8ccde198d66e99b4c014418a3223ce256c98900ae4a6811fd10f7eb84c2c877786f286471ec30c7293e7"
        "9a02a623991a57ea2de516cd6b692740f20a5a5f00000000000000000000000000000000");
    const std::string transport = unhex(
        "040000000d0c0b0a07000000000000001fda0e6c4b8401b46d6f718c06767e8fb76412e4c73b55017d03b67217d2fea8709e5a53054f99fc"
        "9f6644b37c512a5d");
    const std::string ts = unhex("400000006553f1000a1b2c3d");
    const noise::key none{};

    // The initiator's Noise part (e, s and the timestamp sealed) and its mac1.
    auto i = noise::ik_handshake::initiator_psk2(si, sr.pub, none, wg::identifier);
    i.use_ephemeral(ei);
    std::string body;
    REQUIRE(i.write_message(ts, body));
    CHECK(hex(reinterpret_cast<const uint8_t*>(body.data()), body.size()) ==
          hex(reinterpret_cast<const uint8_t*>(init.data()) + 8, 108));
    noise::hash mac1_r{};
    REQUIRE(noise::blake2s("mac1----", std::string_view(reinterpret_cast<const char*>(sr.pub.data()), 32), mac1_r.data()));
    uint8_t mac[16];
    REQUIRE(noise::blake2s_mac(std::string_view(reinterpret_cast<const char*>(mac1_r.data()), 32), init.substr(0, 116), mac, 16));
    CHECK(hex(mac, 16) == hex(reinterpret_cast<const uint8_t*>(init.data()) + 116, 16));

    // The responder reads it, finds the timestamp, and answers with what the other implementation answers.
    auto r = noise::ik_handshake::responder_psk2(sr, none, wg::identifier);
    std::string got_ts;
    REQUIRE(r.read_message(init.substr(8, 108), got_ts));
    CHECK(got_ts == ts);
    CHECK(r.remote_static() == si.pub);
    r.use_ephemeral(er);
    std::string answer;
    REQUIRE(r.write_message({}, answer));
    CHECK(hex(reinterpret_cast<const uint8_t*>(answer.data()), answer.size()) ==
          hex(reinterpret_cast<const uint8_t*>(resp.data()) + 12, 48));
    noise::hash mac1_i{};
    REQUIRE(noise::blake2s("mac1----", std::string_view(reinterpret_cast<const char*>(si.pub.data()), 32), mac1_i.data()));
    REQUIRE(noise::blake2s_mac(std::string_view(reinterpret_cast<const char*>(mac1_i.data()), 32), resp.substr(0, 60), mac, 16));
    CHECK(hex(mac, 16) == hex(reinterpret_cast<const uint8_t*>(resp.data()) + 60, 16));

    // The initiator takes the answer; its first transport key seals message 7 as the other implementation sealed it.
    std::string empty;
    REQUIRE(i.read_message(resp.substr(12, 48), empty));
    noise::cipher_state send, recv;
    REQUIRE(i.split(send, recv));
    noise::aead s = send.take();
    std::string plain = std::string("socketley wireguard") + std::string(13, '\0');
    std::vector<uint8_t> sealed(plain.size() + 16);
    REQUIRE(s.seal(7, reinterpret_cast<const uint8_t*>(plain.data()), plain.size(), sealed.data()));
    CHECK(hex(sealed.data(), sealed.size()) == hex(reinterpret_cast<const uint8_t*>(transport.data()) + 16, transport.size() - 16));
}

#include <atomic>

#include "shared/loop/parallel_batch.h"

TEST_CASE("parallel_batch: every job once, on lanes that exist, batch after batch")
{
    socketley::parallel_batch pool(4);
    CHECK(pool.lanes() == 4);
    for (int round = 0; round < 50; ++round)
    {
        std::vector<std::atomic<int>> done(10000);
        std::atomic<bool> bad_lane{false};
        pool.run(done.size(), [&](size_t i, unsigned lane) {
            if (lane >= 4)
                bad_lane = true;
            done[i].fetch_add(1);
        });
        bool once = true;
        for (auto& d : done)
            once = once && d.load() == 1;
        CHECK(once);
        CHECK_FALSE(bad_lane.load());
    }
    // Below the batch's least, the caller does it alone, on lane 0.
    unsigned seen = 99;
    pool.run(3, [&](size_t, unsigned lane) { seen = lane; });
    CHECK(seen == 0);
}

TEST_CASE("wireguard: the batch path seals and opens on lanes as the one-at-a-time path does")
{
    pair x;
    REQUIRE(noise::generate(x.ka));
    REQUIRE(noise::generate(x.kb));
    wg::device a(x.ka), b(x.kb);
    a.set_lanes(3);
    b.set_lanes(3);
    link(x, a, b);
    const sockaddr_storage from_a = at(1, 1), from_b = at(2, 2);
    int64_t now = 2'000'000;
    std::vector<wg::outgoing> to_b, to_a;
    std::vector<std::string> at_a, at_b;
    // A session made the ordinary way, confirmed by a keepalive.
    a.initiate(*x.a_b, now, to_b);
    deliver(b, from_a, to_b, now, to_a, at_b);
    deliver(a, from_b, to_a, now, to_b, at_a);
    deliver(b, from_a, to_b, now, to_a, at_b);
    REQUIRE(x.a_b->current);
    REQUIRE(x.b_a->current);
    // Three packets framed in order, sealed on lane 2.
    std::vector<std::string> pkts = {ip4(1, 2, 10), ip4(1, 2, 1300), ip4(1, 2, 700)};
    std::vector<std::string> wire;
    for (const std::string& p : pkts)
    {
        wg::session* s = a.sending(*x.a_b, reinterpret_cast<const uint8_t*>(p.data()), p.size(), now);
        REQUIRE(s);
        std::string out(p.size() + wg::transport_overhead + 16, '\0');
        size_t len = 0;
        const uint64_t counter = a.frame(*x.a_b, *s, reinterpret_cast<uint8_t*>(out.data()),
                                         reinterpret_cast<const uint8_t*>(p.data()), p.size(), len, now);
        REQUIRE(wg::device::seal_body(*s, 2, counter, reinterpret_cast<uint8_t*>(out.data()) + wg::transport_head,
                                      len - wg::transport_overhead));
        out.resize(len);
        wire.push_back(out);
    }
    // Taken, opened on lane 1, finished in order: the packets as they were.
    std::vector<wg::rx_job> jobs(wire.size());
    for (size_t i = 0; i < wire.size(); ++i)
        REQUIRE(b.take_transport(from_a, sizeof(sockaddr_in), reinterpret_cast<uint8_t*>(wire[i].data()), wire[i].size(),
                                 now, jobs[i]));
    for (auto& j : jobs)
        wg::device::open_job(j, 1);
    at_b.clear();
    for (auto& j : jobs)
        b.finish(j, now, to_a, [&](wg::peer&, const uint8_t* p, size_t n) { at_b.emplace_back(reinterpret_cast<const char*>(p), n); });
    REQUIRE(at_b.size() == 3);
    for (size_t i = 0; i < 3; ++i)
        CHECK(at_b[i] == pkts[i]);
}

TEST_CASE("wireguard: a peer that stops answering is handshaken with again; a persistent keepalive begins a session")
{
    pair x;
    REQUIRE(noise::generate(x.ka));
    REQUIRE(noise::generate(x.kb));
    wg::device a(x.ka), b(x.kb);
    link(x, a, b);
    const sockaddr_storage from_a = at(1, 1), from_b = at(2, 2);
    int64_t now = 3'000'000;
    std::vector<wg::outgoing> to_b, to_a;
    std::vector<std::string> at_a, at_b;
    a.initiate(*x.a_b, now, to_b);
    deliver(b, from_a, to_b, now, to_a, at_b);
    deliver(a, from_b, to_a, now, to_b, at_a);
    to_b.clear();
    REQUIRE(x.a_b->current);
    // b is gone (its new self knows no session): a goes on sending every second and hears nothing back. Past
    // keepalive and rekey timeout from the first packet unanswered, a begins a handshake, however recently it sent.
    std::string pkt = ip4(1, 2, 50);
    std::string out(pkt.size() + 64, '\0');
    size_t len = 0;
    bool rekeyed = false;
    for (int s = 1; s <= 20 && !rekeyed; ++s)
    {
        REQUIRE(a.seal(*x.a_b, reinterpret_cast<const uint8_t*>(pkt.data()), pkt.size(),
                       reinterpret_cast<uint8_t*>(out.data()), len, now + s * 1000));
        std::vector<wg::outgoing> ticks;
        a.tick(now + s * 1000, ticks);
        for (const auto& o : ticks)
            if (o.bytes.size() == wg::initiation_bytes)
            {
                rekeyed = true;
                CHECK(s >= (wg::keepalive_ms + wg::rekey_timeout_ms) / 1000);
            }
    }
    CHECK(rekeyed);
    // A peer with a persistent keepalive and no session: the tick begins one, as the kernel's WireGuard does.
    wg::device c(x.kb);
    wg::peer& c_a = c.peer_of(x.ka.pub);
    c_a.endpoint = from_a;
    c_a.endpoint_len = sizeof(sockaddr_in);
    c_a.keepalive_s = 25;
    std::vector<wg::outgoing> ticks;
    c.tick(now, ticks);
    REQUIRE(ticks.size() == 1);
    CHECK(ticks[0].bytes.size() == wg::initiation_bytes);
}
