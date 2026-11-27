#include "mesh_disco.h"

#include <cstring>

#include "../../shared/crypto/nacl_box.h"
#include "../../shared/util/random_id.h"

namespace socketley::mesh::disco
{

namespace
{

constexpr size_t addr_port = 18;

// An address as 16 bytes, IPv4 mapped into IPv6, and a big-endian port, as Tailscale writes one.
void put_addr(std::string& o, const sockaddr_storage& a)
{
    uint8_t b[addr_port] = {};
    if (a.ss_family == AF_INET)
    {
        const auto& in = reinterpret_cast<const sockaddr_in&>(a);
        b[10] = b[11] = 0xff;
        std::memcpy(b + 12, &in.sin_addr, 4);
        std::memcpy(b + 16, &in.sin_port, 2);
    }
    else if (a.ss_family == AF_INET6)
    {
        const auto& in = reinterpret_cast<const sockaddr_in6&>(a);
        std::memcpy(b, &in.sin6_addr, 16);
        std::memcpy(b + 16, &in.sin6_port, 2);
    }
    o.append(reinterpret_cast<const char*>(b), sizeof b);
}

sockaddr_storage take_addr(const uint8_t* b)
{
    sockaddr_storage out{};
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (std::memcmp(b, mapped, 12) == 0)
    {
        auto& in = reinterpret_cast<sockaddr_in&>(out);
        in.sin_family = AF_INET;
        std::memcpy(&in.sin_addr, b + 12, 4);
        std::memcpy(&in.sin_port, b + 16, 2);
    }
    else
    {
        auto& in = reinterpret_cast<sockaddr_in6&>(out);
        in.sin6_family = AF_INET6;
        std::memcpy(&in.sin6_addr, b, 16);
        std::memcpy(&in.sin6_port, b + 16, 2);
    }
    return out;
}

}   // namespace

std::string payload(const message& m)
{
    std::string o;
    o += static_cast<char>(m.t);
    o += '\0';
    switch (m.t)
    {
        case type::ping:
            o.append(reinterpret_cast<const char*>(m.tx.data()), m.tx.size());
            o.append(reinterpret_cast<const char*>(m.node_key.data()), m.node_key.size());
            break;
        case type::pong:
            o.append(reinterpret_cast<const char*>(m.tx.data()), m.tx.size());
            put_addr(o, m.src);
            break;
        case type::call_me_maybe:
            for (const sockaddr_storage& e : m.endpoints)
                put_addr(o, e);
            break;
    }
    return o;
}

bool parse(std::string_view p, message& out)
{
    out = message{};
    if (p.size() < 2)
        return false;
    const auto t = static_cast<uint8_t>(p[0]);
    // A later version of a message carries more after what this one reads, as Tailscale's do.
    p.remove_prefix(2);
    const auto* b = reinterpret_cast<const uint8_t*>(p.data());
    switch (t)
    {
        case static_cast<uint8_t>(type::ping):
            if (p.size() < 12 + 32)
                return false;
            out.t = type::ping;
            std::memcpy(out.tx.data(), b, 12);
            std::memcpy(out.node_key.data(), b + 12, 32);
            return true;
        case static_cast<uint8_t>(type::pong):
            if (p.size() < 12 + addr_port)
                return false;
            out.t = type::pong;
            std::memcpy(out.tx.data(), b, 12);
            out.src = take_addr(b + 12);
            return true;
        case static_cast<uint8_t>(type::call_me_maybe):
            if (p.size() % addr_port != 0 || p.size() / addr_port > 64)
                return false;
            out.t = type::call_me_maybe;
            for (size_t at = 0; at < p.size(); at += addr_port)
                out.endpoints.push_back(take_addr(b + at));
            return true;
        default:
            return false;
    }
}

bool seal(const noise::keypair& me, const noise::key& to, const message& m, std::string& out)
{
    crypto::nacl::nonce n{};
    if (!random_bytes(n.data(), n.size()))
        return false;
    const size_t at = out.size();
    out.append(magic);
    out.append(reinterpret_cast<const char*>(me.pub.data()), me.pub.size());
    out.append(reinterpret_cast<const char*>(n.data()), n.size());
    if (!crypto::nacl::box(me.priv, to, n, payload(m), out))
    {
        out.resize(at);
        return false;
    }
    return true;
}

bool sender_of(std::string_view packet, noise::key& sender)
{
    if (packet.size() < header_bytes + crypto::nacl::overhead || !packet.starts_with(magic))
        return false;
    std::memcpy(sender.data(), packet.data() + magic.size(), sender.size());
    return true;
}

bool open(const noise::keypair& me, std::string_view packet, noise::key& sender, message& out)
{
    if (!sender_of(packet, sender))
        return false;
    crypto::nacl::nonce n{};
    std::memcpy(n.data(), packet.data() + magic.size() + 32, n.size());
    std::string plain;
    return crypto::nacl::box_open(me.priv, sender, n, packet.substr(header_bytes), plain) && parse(plain, out);
}

bool seal_with(const noise::key& my_pub, const noise::key& shared, const message& m, std::string& out)
{
    crypto::nacl::nonce n{};
    if (!random_bytes(n.data(), n.size()))
        return false;
    const size_t at = out.size();
    out.append(magic);
    out.append(reinterpret_cast<const char*>(my_pub.data()), my_pub.size());
    out.append(reinterpret_cast<const char*>(n.data()), n.size());
    if (!crypto::nacl::seal(shared, n, payload(m), out))
    {
        out.resize(at);
        return false;
    }
    return true;
}

bool open_with(const noise::key& shared, std::string_view packet, message& out)
{
    noise::key sender{};
    if (!sender_of(packet, sender))
        return false;
    crypto::nacl::nonce n{};
    std::memcpy(n.data(), packet.data() + magic.size() + 32, n.size());
    std::string plain;
    return crypto::nacl::open(shared, n, packet.substr(header_bytes), plain) && parse(plain, out);
}

namespace
{

constexpr std::string_view bind_word = "socketley-udp-bind/1 ";

}   // namespace

bool seal_bind(const noise::keypair& me, const noise::key& relay, const std::array<uint8_t, 8>& session, std::string& out)
{
    crypto::nacl::nonce n{};
    if (!random_bytes(n.data(), n.size()))
        return false;
    std::string plain(bind_word);
    plain.append(reinterpret_cast<const char*>(session.data()), session.size());
    const size_t at = out.size();
    out.append(magic);
    out.append(reinterpret_cast<const char*>(me.pub.data()), me.pub.size());
    out.append(reinterpret_cast<const char*>(n.data()), n.size());
    if (!crypto::nacl::box(me.priv, relay, n, plain, out))
    {
        out.resize(at);
        return false;
    }
    return true;
}

bool open_bind(const noise::keypair& relay, std::string_view packet, const noise::key& sender, std::array<uint8_t, 8>& session)
{
    noise::key said{};
    if (!sender_of(packet, said) || said != sender)
        return false;
    crypto::nacl::nonce n{};
    std::memcpy(n.data(), packet.data() + magic.size() + 32, n.size());
    std::string plain;
    if (!crypto::nacl::box_open(relay.priv, sender, n, packet.substr(header_bytes), plain) ||
        plain.size() != bind_word.size() + session.size() || !plain.starts_with(bind_word))
        return false;
    std::memcpy(session.data(), plain.data() + bind_word.size(), session.size());
    return true;
}

}   // namespace socketley::mesh::disco
