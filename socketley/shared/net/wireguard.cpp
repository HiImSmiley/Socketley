#include "wireguard.h"

#include <algorithm>
#include <cstring>

#include <netinet/in.h>

#include "../util/random_id.h"

namespace socketley::wireguard
{

namespace
{

std::string_view bytes_of(const void* p, size_t n)
{
    return {static_cast<const char*>(p), n};
}

void put32(uint8_t* p, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        p[i] = static_cast<uint8_t>(v >> (8 * i));
}

uint32_t get32(const uint8_t* p)
{
    return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}

void put64(uint8_t* p, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        p[i] = static_cast<uint8_t>(v >> (8 * i));
}

uint64_t get64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v |= uint64_t{p[i]} << (8 * i);
    return v;
}

// HASH(label || key), the key of a MAC or a cookie (whitepaper 5.4.4).
noise::hash labelled(std::string_view label, const noise::key& k)
{
    noise::hash h{};
    noise::blake2s(label, bytes_of(k.data(), k.size()), h.data());
    return h;
}

bool mac16(const noise::hash& key, std::string_view msg, uint8_t out[16])
{
    return noise::blake2s_mac(bytes_of(key.data(), key.size()), msg, out, 16);
}

// Whether an IP packet's address at `at` (4 or 16 bytes) lies in `b`.
bool within(const ip_block& b, const uint8_t* addr, int family)
{
    if (b.family != family)
        return false;
    const size_t full = b.bits / 8, rest = b.bits % 8;
    if (std::memcmp(b.addr, addr, full) != 0)
        return false;
    if (rest == 0)
        return true;
    const uint8_t mask = static_cast<uint8_t>(0xFF << (8 - rest));
    return (b.addr[full] & mask) == (addr[full] & mask);
}

// The source or destination address of an IP packet, with its family; null for no IP packet.
const uint8_t* address_of(const uint8_t* packet, size_t n, bool destination, int& family)
{
    if (n >= 20 && (packet[0] >> 4) == 4)
    {
        family = AF_INET;
        return packet + (destination ? 16 : 12);
    }
    if (n >= 40 && (packet[0] >> 4) == 6)
    {
        family = AF_INET6;
        return packet + (destination ? 24 : 8);
    }
    return nullptr;
}

}   // namespace

std::array<uint8_t, 12> tai64n(int64_t seconds, uint32_t nanoseconds)
{
    std::array<uint8_t, 12> t{};
    const uint64_t s = (uint64_t{1} << 62) + static_cast<uint64_t>(seconds);
    for (int i = 0; i < 8; ++i)
        t[i] = static_cast<uint8_t>(s >> (56 - 8 * i));
    for (int i = 0; i < 4; ++i)
        t[8 + i] = static_cast<uint8_t>(nanoseconds >> (24 - 8 * i));
    return t;
}

device::device(const noise::keypair& s) : m_static(s)
{
    m_mac1_key = labelled("mac1----", s.pub);
    m_cookie_key = labelled("cookie--", s.pub);
}

bool device::under_load(int64_t now_ms)
{
    if (now_ms - m_load_window_ms >= under_load_ms)
    {
        m_load_window_ms = now_ms;
        m_load_count = 0;
    }
    if (++m_load_count >= under_load_initiations)
        m_under_load_until_ms = now_ms + under_load_ms;
    return now_ms < m_under_load_until_ms;
}

std::array<uint8_t, 16> device::cookie_for(const sockaddr_storage& from, int64_t now_ms)
{
    if (m_cookie_secret_ms < 0 || now_ms - m_cookie_secret_ms >= cookie_secret_ms)
    {
        while (!random_bytes(m_cookie_secret.data(), m_cookie_secret.size())) {}
        m_cookie_secret_ms = now_ms;
    }
    // The sender's address and port, as the packet came from them.
    std::string who;
    if (from.ss_family == AF_INET)
    {
        const auto& in = reinterpret_cast<const sockaddr_in&>(from);
        who.assign(reinterpret_cast<const char*>(&in.sin_addr), 4);
        who.append(reinterpret_cast<const char*>(&in.sin_port), 2);
    }
    else if (from.ss_family == AF_INET6)
    {
        const auto& in6 = reinterpret_cast<const sockaddr_in6&>(from);
        who.assign(reinterpret_cast<const char*>(&in6.sin6_addr), 16);
        who.append(reinterpret_cast<const char*>(&in6.sin6_port), 2);
    }
    std::array<uint8_t, 16> c{};
    noise::blake2s_mac(bytes_of(m_cookie_secret.data(), m_cookie_secret.size()), who, c.data(), c.size());
    return c;
}

peer& device::peer_of(const noise::key& pub)
{
    for (auto& p : m_peers)
        if (p->pub == pub)
            return *p;
    auto p = std::make_unique<peer>();
    p->pub = pub;
    p->mac1_key = labelled("mac1----", pub);
    p->cookie_key = labelled("cookie--", pub);
    m_peers.push_back(std::move(p));
    return *m_peers.back();
}

void device::remove(const noise::key& pub)
{
    for (auto it = m_peers.begin(); it != m_peers.end(); ++it)
        if ((*it)->pub == pub)
        {
            std::erase_if(m_index, [&](const auto& e) { return e.second.p == it->get(); });
            m_peers.erase(it);
            return;
        }
}

peer* device::route(const uint8_t* packet, size_t n) const
{
    int family = 0;
    const uint8_t* dst = address_of(packet, n, true, family);
    if (!dst)
        return nullptr;
    peer* best = nullptr;
    int best_bits = -1;
    for (const auto& p : m_peers)
        for (const ip_block& b : p->allowed)
            if (b.bits > best_bits && within(b, dst, family))
            {
                best = p.get();
                best_bits = b.bits;
            }
    return best;
}

uint32_t device::fresh_index()
{
    for (;;)
    {
        uint32_t i = 0;
        if (!random_bytes(&i, sizeof i))
            continue;
        if (i != 0 && !m_index.contains(i))
            return i;
    }
}

void device::to(peer& p, std::string bytes, std::vector<outgoing>& send)
{
    if (!p.endpoint_len)
        return;
    outgoing o;
    o.to = p.endpoint;
    o.len = p.endpoint_len;
    o.bytes = std::move(bytes);
    send.push_back(std::move(o));
}

void device::install(peer& p, std::unique_ptr<session> s, bool as_current)
{
    s->send_lanes.resize(m_lanes);
    s->recv_lanes.resize(m_lanes);
    for (unsigned l = 0; l < m_lanes; ++l)
    {
        s->send.copy_key_to(s->send_lanes[l]);
        s->recv.copy_key_to(s->recv_lanes[l]);
    }
    m_index[s->local] = {&p, s.get()};
    if (!as_current)
    {
        // A responder's session waits for the initiator's first message under it before it is the one sent with.
        if (p.next)
            m_index.erase(p.next->local);
        p.next = std::move(s);
        return;
    }
    if (p.previous)
        m_index.erase(p.previous->local);
    p.previous = std::move(p.current);
    p.current = std::move(s);
}

void device::initiate(peer& p, int64_t now_ms, std::vector<outgoing>& send)
{
    if (p.hs_local)
        m_index.erase(p.hs_local);
    p.hs = std::make_unique<noise::ik_handshake>(
        noise::ik_handshake::initiator_psk2(m_static, p.pub, p.psk, identifier));
    p.hs_local = fresh_index();
    m_index[p.hs_local] = {&p, nullptr};
    p.hs_sent_ms = now_ms;
    if (!p.hs_first_ms)
        p.hs_first_ms = now_ms;
    std::string msg(8, '\0');
    msg[0] = static_cast<char>(msg_initiation);
    put32(reinterpret_cast<uint8_t*>(msg.data()) + 4, p.hs_local);
    const auto ts = tai64n(now_ms / 1000, static_cast<uint32_t>(now_ms % 1000) * 1'000'000);
    if (!p.hs->write_message(bytes_of(ts.data(), ts.size()), msg) || msg.size() != 116)
        return;
    msg.resize(initiation_bytes);
    auto* m = reinterpret_cast<uint8_t*>(msg.data());
    mac16(p.mac1_key, bytes_of(m, 116), m + 116);
    std::memcpy(p.last_mac1.data(), m + 116, 16);
    if (p.cookie_ms >= 0 && now_ms - p.cookie_ms < cookie_life_ms)
        noise::blake2s_mac(bytes_of(p.cookie.data(), 16), bytes_of(m, 132), m + 132, 16);
    else
        std::memset(m + 132, 0, 16);
    ++c.handshakes_sent;
    p.last_sent_ms = now_ms;
    to(p, std::move(msg), send);
}

bool device::seal(peer& p, const uint8_t* packet, size_t n, uint8_t* out, size_t& out_len, int64_t now_ms)
{
    session* s = p.current.get();
    if (!s || now_ms - s->born_ms >= reject_after_ms || s->sent >= reject_after_messages)
    {
        if (p.staged.size() < staged_max)
            p.staged.emplace_back(reinterpret_cast<const char*>(packet), n);
        else
            ++c.staged_dropped;
        return false;
    }
    // Padded to sixteen bytes, as WireGuard pads (5.4.6), the head before it.
    const size_t padded = (n + 15) & ~size_t{15};
    out[0] = msg_transport;
    out[1] = out[2] = out[3] = 0;
    put32(out + 4, s->remote);
    const uint64_t counter = s->sent++;
    put64(out + 8, counter);
    uint8_t* body = out + transport_head;
    if (n && body != packet)
        std::memmove(body, packet, n);
    std::memset(body + n, 0, padded - n);
    if (!s->send.seal(counter, body, padded, body))
        return false;
    out_len = transport_head + padded + noise::tag_bytes;
    p.tx_bytes += out_len;
    p.last_sent_ms = now_ms;
    if (n)
    {
        p.last_data_sent_ms = now_ms;
        if (!p.unanswered_since_ms)
            p.unanswered_since_ms = now_ms;
    }
    p.keepalive_owed = false;
    return true;
}

void device::wake(peer& p, int64_t now_ms, std::vector<outgoing>& send)
{
    if (p.endpoint_len && (!p.hs || now_ms - p.hs_sent_ms >= rekey_timeout_ms))
        initiate(p, now_ms, send);
}

session* device::sending(peer& p, const uint8_t* packet, size_t n, int64_t now_ms)
{
    session* s = p.current.get();
    if (s && now_ms - s->born_ms < reject_after_ms && s->sent < reject_after_messages && s->send_lanes.size() == m_lanes)
        return s;
    if (p.staged.size() < staged_max)
        p.staged.emplace_back(reinterpret_cast<const char*>(packet), n);
    else
        ++c.staged_dropped;
    return nullptr;
}

uint64_t device::frame(peer& p, session& s, uint8_t* out, const uint8_t* packet, size_t n, size_t& out_len, int64_t now_ms)
{
    const size_t padded = (n + 15) & ~size_t{15};
    out[0] = msg_transport;
    out[1] = out[2] = out[3] = 0;
    put32(out + 4, s.remote);
    const uint64_t counter = s.sent++;
    put64(out + 8, counter);
    uint8_t* body = out + transport_head;
    if (n && body != packet)
        std::memmove(body, packet, n);
    std::memset(body + n, 0, padded - n);
    out_len = transport_head + padded + noise::tag_bytes;
    p.tx_bytes += out_len;
    p.last_sent_ms = now_ms;
    if (n)
    {
        p.last_data_sent_ms = now_ms;
        if (!p.unanswered_since_ms)
            p.unanswered_since_ms = now_ms;
    }
    p.keepalive_owed = false;
    return counter;
}

bool device::seal_body(session& s, unsigned lane, uint64_t counter, uint8_t* body, size_t padded)
{
    return s.send_lanes[lane].seal(counter, body, padded, body);
}

bool device::take_transport(const sockaddr_storage& from, socklen_t len, uint8_t* data, size_t n, int64_t now_ms,
                            rx_job& j)
{
    if (n < transport_overhead || data[0] != msg_transport || data[1] || data[2] || data[3] ||
        (n - transport_head) % 16 != 0)
        return false;
    const auto it = m_index.find(get32(data + 4));
    if (it == m_index.end() || !it->second.s)
    {
        ++c.unknown_index;
        j = rx_job{};
        return true;
    }
    session& s = *it->second.s;
    j.p = it->second.p;
    j.s = &s;
    j.counter = get64(data + 8);
    j.body = data + transport_head;
    j.sealed = n - transport_head;
    j.from = &from;
    j.len = len;
    j.n = n;
    j.opened = false;
    // A session past its life, or one with no context for every lane, is opened by nobody.
    if (now_ms - s.born_ms >= reject_after_ms || s.recv_lanes.size() < m_lanes)
        j.s = nullptr;
    return true;
}

void device::open_job(rx_job& j, unsigned lane)
{
    if (j.s)
        j.opened = j.s->recv_lanes[lane].open(j.counter, j.body, j.sealed, j.body);
}

void device::finish(rx_job& j, int64_t now_ms, std::vector<outgoing>& send,
                    const std::function<void(peer&, const uint8_t*, size_t)>& packet)
{
    if (!j.p)
        return;
    if (!j.s || !j.opened)
    {
        ++c.undecryptable;
        return;
    }
    if (j.counter >= reject_after_messages || !j.s->seen.accept(j.counter))
    {
        ++c.replays;
        return;
    }
    delivered(*j.p, *j.s, *j.from, j.len, j.body, j.sealed - noise::tag_bytes, j.n, now_ms, send, packet);
}

void device::flush_staged(peer& p, int64_t now_ms, std::vector<outgoing>& send)
{
    while (!p.staged.empty() && p.current)
    {
        std::string packet = std::move(p.staged.front());
        p.staged.pop_front();
        std::string out(packet.size() + transport_overhead + 16, '\0');
        size_t len = 0;
        if (!seal(p, reinterpret_cast<const uint8_t*>(packet.data()), packet.size(),
                  reinterpret_cast<uint8_t*>(out.data()), len, now_ms))
            break;
        out.resize(len);
        to(p, std::move(out), send);
    }
}

void device::roam(peer& p, const sockaddr_storage& from, socklen_t len)
{
    // The peer is where its last authentic message came from (6.5).
    p.endpoint = from;
    p.endpoint_len = len;
}

void device::receive(const sockaddr_storage& from, socklen_t len, uint8_t* data, size_t n, int64_t now_ms,
                     std::vector<outgoing>& send, const std::function<void(peer&, const uint8_t*, size_t)>& packet)
{
    if (n < 4 || data[1] || data[2] || data[3])
        return;
    switch (data[0])
    {
        case msg_initiation:
            if (n == initiation_bytes)
                on_initiation(from, len, bytes_of(data, n), now_ms, send);
            return;
        case msg_response:
            if (n == response_bytes)
                on_response(from, len, bytes_of(data, n), now_ms, send);
            return;
        case msg_cookie:
            if (n == cookie_bytes)
                on_cookie(bytes_of(data, n), now_ms);
            return;
        case msg_transport:
            break;
        default:
            return;
    }
    if (n < transport_overhead || (n - transport_head) % 16 != 0)
        return;
    const auto it = m_index.find(get32(data + 4));
    if (it == m_index.end() || !it->second.s)
    {
        ++c.unknown_index;
        return;
    }
    peer& p = *it->second.p;
    session& s = *it->second.s;
    const uint64_t counter = get64(data + 8);
    uint8_t* body = data + transport_head;
    const size_t sealed = n - transport_head;
    if (now_ms - s.born_ms >= reject_after_ms || !s.recv.open(counter, body, sealed, body))
    {
        ++c.undecryptable;
        return;
    }
    if (counter >= reject_after_messages || !s.seen.accept(counter))
    {
        ++c.replays;
        return;
    }
    delivered(p, s, from, len, body, sealed - noise::tag_bytes, n, now_ms, send, packet);
}

void device::delivered(peer& p, session& s, const sockaddr_storage& from, socklen_t len, uint8_t* body, size_t plain,
                       size_t n, int64_t now_ms, std::vector<outgoing>& send,
                       const std::function<void(peer&, const uint8_t*, size_t)>& packet)
{
    // The responder's waiting session is confirmed by the initiator's first message under it.
    if (p.next && p.next.get() == &s)
    {
        if (p.previous)
            m_index.erase(p.previous->local);
        p.previous = std::move(p.current);
        p.current = std::move(p.next);
        flush_staged(p, now_ms, send);
    }
    roam(p, from, len);
    p.rx_bytes += n;
    p.last_received_ms = now_ms;
    p.unanswered_since_ms = 0;
    if (plain == 0)
        return;   // a keepalive
    p.last_data_received_ms = now_ms;
    p.keepalive_owed = true;
    // Only a packet from an address the peer is allowed to send from goes on (5.4.6's cryptokey routing), and only
    // one whose own length is honest: no shorter than its header, no longer than what was sealed, the padding after it
    // cut off (the kernel's dishonest_packet_size).
    int family = 0;
    const uint8_t* src = address_of(body, plain, false, family);
    size_t length = 0;
    if (src && family == AF_INET)
        length = (size_t{body[2]} << 8) | body[3];
    else if (src)
        length = 40 + ((size_t{body[4]} << 8) | body[5]);
    if (src && (length < (family == AF_INET ? 20u : 40u) || length > plain))
    {
        ++c.dishonest;
        return;
    }
    if (!src || std::none_of(p.allowed.begin(), p.allowed.end(),
                             [&](const ip_block& b) { return within(b, src, family); }))
    {
        ++c.not_allowed;
        return;
    }
    packet(p, body, length);
}

void device::on_initiation(const sockaddr_storage& from, socklen_t len, std::string_view msg, int64_t now_ms,
                           std::vector<outgoing>& send)
{
    uint8_t mac[16];
    if (!mac16(m_mac1_key, msg.substr(0, 116), mac) || std::memcmp(mac, msg.data() + 116, 16) != 0)
    {
        ++c.bad_mac;
        return;
    }
    // Under load, only an initiation that proves its sender's address with the cookie it was given costs a handshake;
    // any other is answered with a cookie to come back with (5.4.7), sealed to the mac1 it carried.
    if (under_load(now_ms))
    {
        const std::array<uint8_t, 16> cookie = cookie_for(from, now_ms);
        uint8_t mac2[16];
        if (!noise::blake2s_mac(bytes_of(cookie.data(), cookie.size()), msg.substr(0, 132), mac2, 16) ||
            std::memcmp(mac2, msg.data() + 132, 16) != 0)
        {
            std::string reply(8, '\0');
            reply[0] = static_cast<char>(msg_cookie);
            std::memcpy(reply.data() + 4, msg.data() + 4, 4);
            uint8_t nonce[24];
            std::string sealed;
            if (!random_bytes(nonce, sizeof nonce) ||
                !noise::xaead_seal(m_cookie_key.data(), nonce, msg.substr(116, 16),
                                   bytes_of(cookie.data(), cookie.size()), sealed) ||
                sealed.size() != 32)
                return;
            reply.append(reinterpret_cast<const char*>(nonce), sizeof nonce);
            reply += sealed;
            outgoing o;
            o.to = from;
            o.len = len;
            o.bytes = std::move(reply);
            send.push_back(std::move(o));
            ++c.cookies_sent;
            return;
        }
    }
    ++c.initiations_read;
    auto hs = noise::ik_handshake::responder_psk2(m_static, noise::key{}, identifier);
    std::string ts;
    if (!hs.read_message(msg.substr(8, 108), ts) || ts.size() != 12)
        return;
    peer* p = nullptr;
    for (auto& q : m_peers)
        if (q->pub == hs.remote_static())
            p = q.get();
    if (!p)
        return;
    // A peer with a pre-shared key: the handshake read again under it, now that it is known whose it is.
    if (p->psk != noise::key{})
    {
        hs = noise::ik_handshake::responder_psk2(m_static, p->psk, identifier);
        ts.clear();
        if (!hs.read_message(msg.substr(8, 108), ts) || ts.size() != 12)
            return;
    }
    // An initiation no newer than the last, or more than one in a fiftieth of a second, is not answered (5.1).
    if (std::memcmp(ts.data(), p->newest_ts.data(), 12) <= 0 || now_ms - p->last_initiation_ms < 20)
    {
        ++c.replays;
        return;
    }
    std::memcpy(p->newest_ts.data(), ts.data(), 12);
    p->last_initiation_ms = now_ms;
    auto s = std::make_unique<session>();
    s->local = fresh_index();
    s->remote = get32(reinterpret_cast<const uint8_t*>(msg.data()) + 4);
    s->born_ms = now_ms;
    std::string out(12, '\0');
    out[0] = static_cast<char>(msg_response);
    put32(reinterpret_cast<uint8_t*>(out.data()) + 4, s->local);
    put32(reinterpret_cast<uint8_t*>(out.data()) + 8, s->remote);
    noise::cipher_state tx, rx;
    if (!hs.write_message({}, out) || out.size() != 60 || !hs.split(tx, rx))
        return;
    s->send = tx.take();
    s->recv = rx.take();
    out.resize(response_bytes);
    auto* m = reinterpret_cast<uint8_t*>(out.data());
    mac16(p->mac1_key, bytes_of(m, 60), m + 60);
    std::memset(m + 76, 0, 16);
    roam(*p, from, len);
    install(*p, std::move(s), false);
    p->last_handshake_ms = now_ms;
    p->last_sent_ms = now_ms;
    ++c.handshakes_done;
    to(*p, std::move(out), send);
}

void device::on_response(const sockaddr_storage& from, socklen_t len, std::string_view msg, int64_t now_ms,
                         std::vector<outgoing>& send)
{
    uint8_t mac[16];
    if (!mac16(m_mac1_key, msg.substr(0, 60), mac) || std::memcmp(mac, msg.data() + 60, 16) != 0)
    {
        ++c.bad_mac;
        return;
    }
    const auto* m = reinterpret_cast<const uint8_t*>(msg.data());
    const auto it = m_index.find(get32(m + 8));
    if (it == m_index.end() || it->second.s || !it->second.p->hs || it->second.p->hs_local != get32(m + 8))
    {
        ++c.unknown_index;
        return;
    }
    peer& p = *it->second.p;
    std::string none;
    noise::cipher_state tx, rx;
    if (!p.hs->read_message(msg.substr(12, 48), none) || !none.empty() || !p.hs->split(tx, rx))
        return;
    auto s = std::make_unique<session>();
    s->local = p.hs_local;
    s->remote = get32(m + 4);
    s->born_ms = now_ms;
    s->initiator = true;
    s->send = tx.take();
    s->recv = rx.take();
    m_index.erase(p.hs_local);
    p.hs.reset();
    p.hs_local = 0;
    p.hs_first_ms = 0;
    roam(p, from, len);
    install(p, std::move(s), true);
    p.last_handshake_ms = now_ms;
    p.last_received_ms = now_ms;
    p.unanswered_since_ms = 0;
    ++c.handshakes_done;
    // The responder takes the session once a message under it arrives: the staged packets, or a keepalive.
    if (p.staged.empty())
        p.staged.emplace_back();
    flush_staged(p, now_ms, send);
}

void device::on_cookie(std::string_view msg, int64_t now_ms)
{
    const auto* m = reinterpret_cast<const uint8_t*>(msg.data());
    const auto it = m_index.find(get32(m + 4));
    if (it == m_index.end())
        return;
    peer& p = *it->second.p;
    std::string cookie;
    if (!noise::xaead_open(p.cookie_key.data(), m + 8, bytes_of(p.last_mac1.data(), 16), msg.substr(32, 32), cookie) ||
        cookie.size() != 16)
        return;
    std::memcpy(p.cookie.data(), cookie.data(), 16);
    p.cookie_ms = now_ms;
    ++c.cookies;
}

void device::tick(int64_t now_ms, std::vector<outgoing>& send)
{
    for (auto& up : m_peers)
    {
        peer& p = *up;
        // Sessions past their life are let go, and with them the indices they hold.
        for (std::unique_ptr<session>* s : {&p.current, &p.previous, &p.next})
            if (*s && now_ms - (*s)->born_ms >= reject_after_ms * 3)
            {
                m_index.erase((*s)->local);
                s->reset();
            }
        const bool want = !p.staged.empty() ||
                          (p.current && p.current->initiator &&
                           (now_ms - p.current->born_ms >= rekey_after_ms || p.current->sent >= rekey_after_messages)) ||
                          (p.current && p.current->initiator &&
                           now_ms - p.current->born_ms >= reject_after_ms - keepalive_ms - rekey_timeout_ms &&
                           p.last_data_received_ms > p.current->born_ms) ||
                          // Sent and heard nothing back for keepalive and rekey timeout: a new handshake (6.4).
                          (p.unanswered_since_ms && now_ms - p.unanswered_since_ms >= keepalive_ms + rekey_timeout_ms) ||
                          // A persistent keepalive with no session to send it under begins one, as the kernel does.
                          (p.keepalive_s && !p.current);
        if (want && p.endpoint_len)
        {
            if (p.hs && p.hs_first_ms && now_ms - p.hs_first_ms >= rekey_attempt_ms)
            {
                // Ninety seconds of handshakes unanswered: what was staged goes, and the next packet begins again.
                c.staged_dropped += p.staged.size();
                p.staged.clear();
                p.hs.reset();
                m_index.erase(p.hs_local);
                p.hs_local = 0;
                p.hs_first_ms = 0;
            }
            else if (!p.hs || now_ms - p.hs_sent_ms >= rekey_timeout_ms)
                initiate(p, now_ms, send);
        }
        // A keepalive where data came and nothing went back for ten seconds, and the persistent one.
        if (p.current && ((p.keepalive_owed && now_ms - p.last_data_received_ms >= keepalive_ms) ||
                          (p.keepalive_s && now_ms - p.last_sent_ms >= int64_t{p.keepalive_s} * 1000)))
        {
            std::string out(transport_overhead, '\0');
            size_t n = 0;
            if (seal(p, nullptr, 0, reinterpret_cast<uint8_t*>(out.data()), n, now_ms))
            {
                out.resize(n);
                to(p, std::move(out), send);
            }
            p.keepalive_owed = false;
        }
    }
}

}   // namespace socketley::wireguard
