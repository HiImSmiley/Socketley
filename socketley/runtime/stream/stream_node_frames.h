#pragma once
// The bodies of the frames between a cluster's nodes (stream_cluster.h names the tags), written and read here and
// nowhere else, so what one node sends is what the other reads and a fuzzer can drive the reading without a link.
// A body that does not read whole -- short, a length past its end, bytes over -- is refused.
#include <charconv>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>

#include "../../shared/util/byte_codec.h"

namespace socketley::stream::node_frame
{

// The greeting's parts: the speaking node's name, its nonce and the HMAC over both names, the nonce and the challenge.
constexpr size_t nonce_size = 16, mac_size = 32;
struct greeting
{
    std::string_view name, nonce, mac;
};

inline std::string encode_greeting(std::string_view name, std::string_view nonce, std::string_view mac)
{
    std::string out(name);
    out += '\0';
    out.append(nonce);
    out.append(mac);
    return out;
}

inline bool decode_greeting(std::string_view body, greeting& g)
{
    const size_t z = body.find('\0');
    if (z == std::string_view::npos || z == 0 || body.size() != z + 1 + nonce_size + mac_size)
        return false;
    g.name = body.substr(0, z);
    g.nonce = body.substr(z + 1, nonce_size);
    g.mac = body.substr(z + 1 + nonce_size, mac_size);
    return true;
}

// 'P' a record for the controller's leader, 'V' a stream command, 'v' and 'k' an answer: a cookie and one field.
constexpr size_t record_cap = 16u << 20, payload_cap = 256u << 20, principal_cap = 64u << 10;

inline std::string encode_cookie_bytes(uint64_t cookie, std::string_view field)
{
    socketley::bytes::writer w;
    w.u64(cookie);
    w.bytes(field);
    return w.take();
}

inline bool decode_cookie_bytes(std::string_view body, size_t cap, uint64_t& cookie, std::string& field)
{
    socketley::bytes::reader r(body);
    return r.u64(cookie) && r.bytes(field, cap) && r.left() == 0;
}

// 'p': whether the forwarded record was committed.
inline std::string encode_verdict(uint64_t cookie, bool ok)
{
    socketley::bytes::writer w;
    w.u64(cookie);
    w.flag(ok);
    return w.take();
}

inline bool decode_verdict(std::string_view body, uint64_t& cookie, bool& ok)
{
    socketley::bytes::reader r(body);
    return r.u64(cookie) && r.flag(ok) && r.left() == 0;
}

// 'K': a client's Kafka request, its principal, whether it administers and the address it came from (4 or 16 bytes,
// none when it has none), run at the controller's node.
struct kafka_ask
{
    uint64_t cookie{0};
    std::string principal;
    bool admin{false};
    std::string address;
    std::string frame;
};

inline std::string encode_kafka_ask(uint64_t cookie, std::string_view principal, bool admin, std::string_view address,
                                    std::string_view frame)
{
    socketley::bytes::writer w;
    w.u64(cookie);
    w.bytes(principal);
    w.flag(admin);
    w.bytes(address);
    w.bytes(frame);
    return w.take();
}

inline bool decode_kafka_ask(std::string_view body, kafka_ask& k)
{
    socketley::bytes::reader r(body);
    return r.u64(k.cookie) && r.bytes(k.principal, principal_cap) && r.flag(k.admin) && r.bytes(k.address, 16) &&
           (k.address.empty() || k.address.size() == 4 || k.address.size() == 16) && r.bytes(k.frame, payload_cap) &&
           r.left() == 0;
}

// A client's address as 'K' carries it, and back: an --acl rule that names a host is judged at the controller's node.
inline std::string address_bytes(const sockaddr_storage& peer)
{
    if (peer.ss_family == AF_INET)
        return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr), 4);
    if (peer.ss_family == AF_INET6)
        return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr), 16);
    return {};
}

inline sockaddr_storage address_of(std::string_view bytes)
{
    sockaddr_storage out{};
    if (bytes.size() == 4)
    {
        auto& v4 = reinterpret_cast<sockaddr_in&>(out);
        v4.sin_family = AF_INET;
        std::memcpy(&v4.sin_addr, bytes.data(), 4);
    }
    else if (bytes.size() == 16)
    {
        auto& v6 = reinterpret_cast<sockaddr_in6&>(out);
        v6.sin6_family = AF_INET6;
        std::memcpy(&v6.sin6_addr, bytes.data(), 16);
    }
    return out;
}

// 'B' "<node> <sent ms>", 'b' "<sent ms> <0|1 fenced> [<commit>]", 'S' "<node>": the heartbeat, its answer (with the
// controller's commit index, which the node must have applied before it takes the lease), a node stopping.
inline std::string encode_beat(uint32_t node, int64_t sent) { return std::to_string(node) + " " + std::to_string(sent); }
inline std::string encode_beat_answer(int64_t sent, bool fenced, uint64_t commit)
{
    return std::to_string(sent) + (fenced ? " 1 " : " 0 ") + std::to_string(commit);
}
inline std::string encode_stopping(uint32_t node) { return std::to_string(node); }

namespace detail
{
template <class T>
inline bool whole_number(std::string_view s, T& v)
{
    if (s.empty())
        return false;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc() && p == s.data() + s.size();
}
}   // namespace detail

inline bool decode_beat(std::string_view body, uint32_t& node, int64_t& sent)
{
    const size_t sp = body.find(' ');
    return sp != std::string_view::npos && detail::whole_number(body.substr(0, sp), node) &&
           detail::whole_number(body.substr(sp + 1), sent);
}

inline bool decode_beat_answer(std::string_view body, int64_t& sent, bool& fenced, uint64_t& commit)
{
    const size_t sp = body.find(' ');
    if (sp == std::string_view::npos || !detail::whole_number(body.substr(0, sp), sent))
        return false;
    std::string_view f = body.substr(sp + 1);
    commit = 0;
    if (const size_t sp2 = f.find(' '); sp2 != std::string_view::npos)
    {
        if (!detail::whole_number(f.substr(sp2 + 1), commit))
            return false;
        f = f.substr(0, sp2);
    }
    if (f != "0" && f != "1")
        return false;
    fenced = f == "1";
    return true;
}

inline bool decode_stopping(std::string_view body, uint32_t& node) { return detail::whole_number(body, node); }

}   // namespace socketley::stream::node_frame
