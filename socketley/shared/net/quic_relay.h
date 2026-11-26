#pragma once
// A QUIC application that hands each connection's one stream on to a local socket: the bytes a client sends on its
// first stream both ways go to the Unix socket chosen for the connection, behind a preamble line that names the client,
// and what comes back is written to the stream. Every other stream is stopped. QUIC cannot move to another process, so
// an entrance that terminates it relays this way the protocol a runtime behind it speaks over QUIC -- the proxy's
// ALPN "smb" to a storage's drive (share_P76 5.3 point 6) -- and the runtime reads the stream's bytes as from a TCP
// client, the client's address taken from the preamble.
//
// The preamble is one line, `QUIC-RELAY <client address> <server name>\n`, at most relay_preamble_max bytes, the
// address as "a.b.c.d:port" or "[v6]:port". Only a socket the runtime's own user can reach takes it: the node lives in
// the daemon's 0700 directory, and the runtime checks the peer's uid too.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::quic
{

inline constexpr size_t relay_preamble_max = 512;

inline std::string relay_preamble(std::string_view client, std::string_view server_name)
{
    std::string line = "QUIC-RELAY ";
    line.append(client).append(" ").append(server_name.empty() ? "-" : server_name).append("\n");
    return line;
}

enum class preamble_status : unsigned char { need_more, ok, bad };

// The preamble at the front of `in`: its length with the newline in `len`, the client's address and the server name.
inline preamble_status parse_relay_preamble(std::string_view in, size_t& len, std::string& client,
                                            std::string& server_name)
{
    static constexpr std::string_view tag = "QUIC-RELAY ";
    const size_t nl = in.substr(0, relay_preamble_max).find('\n');
    if (nl == std::string_view::npos)
    {
        // Bad as soon as what came cannot begin one, or is longer than one may be.
        const size_t n = in.size() < tag.size() ? in.size() : tag.size();
        if (in.size() >= relay_preamble_max || in.substr(0, n) != tag.substr(0, n))
            return preamble_status::bad;
        return preamble_status::need_more;
    }
    const std::string_view line = in.substr(0, nl);
    if (!line.starts_with("QUIC-RELAY "))
        return preamble_status::bad;
    const std::string_view rest = line.substr(11);
    const size_t sp = rest.find(' ');
    if (sp == 0 || sp == std::string_view::npos || rest.find(' ', sp + 1) != std::string_view::npos ||
        sp + 1 == rest.size())
        return preamble_status::bad;
    for (const char c : rest)
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e)
            return preamble_status::bad;
    client.assign(rest.substr(0, sp));
    server_name.assign(rest.substr(sp + 1));
    len = nl + 1;
    return preamble_status::ok;
}

}   // namespace socketley::quic

#if SOCKETLEY_HTTP3

#include <functional>
#include <memory>
#include <unordered_map>

#include "../loop/event_loop.h"
#include "quic_conn.h"

namespace socketley::quic
{

class relay final : public app, public io_handler
{
public:
    // Where a connection goes: the socket's path, or false to close the connection with no relay.
    using pick_fn = std::function<bool(conn& c, std::string& path)>;
    relay(event_loop& loop, std::string alpn, pick_fn pick);
    ~relay() override;
    relay(const relay&) = delete;
    relay& operator=(const relay&) = delete;

    std::string_view alpn() const override { return m_alpn; }
    bool ready(conn& c) override;
    int64_t data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin) override;
    int acked(conn& c, int64_t sid, uint64_t n) override;
    int closed(conn& c, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx) override;
    int stopped(conn& c, int64_t sid) override;
    int unblocked(conn& c, int64_t sid) override;
    int64_t next(conn& c, int64_t& sid, bool& fin, vec* v, size_t n) override;
    void blocked(conn& c, int64_t sid) override;
    void shut_write(conn& c, int64_t sid) override;
    int wrote(conn& c, int64_t sid, uint64_t n) override;
    bool open_streams(const conn& c) const override;
    void gone(conn& c) override;
    uint64_t no_error() const override { return 0; }

    void on_cqe(struct io_uring_cqe* cqe) override;

    // Connections relayed now, and ever.
    size_t relaying() const { return m_legs.size(); }
    uint64_t relayed() const { return m_relayed; }

    // What a leg holds before it stops reading more: the stream's bytes not yet sent to the socket, and the socket's
    // not yet acknowledged by the client.
    static constexpr size_t hold_max = 4u << 20;

    struct leg;

private:
    event_loop& m_loop;
    std::string m_alpn;
    pick_fn     m_pick;
    std::unordered_map<leg*, std::unique_ptr<leg>> m_legs;
    // Each leg's read and write, to the leg they are of.
    std::unordered_map<const io_request*, leg*> m_reqs;
    uint64_t    m_relayed{0};

    leg* of(conn& c) const;
    void arm_read(leg& l);
    void arm_write(leg& l);
    void end_socket(leg& l);
    void give_window(leg& l);
    void maybe_close(leg& l);
    void maybe_free(leg& l);
    void read_done(leg& l, int res);
    void write_done(leg& l, int res);
};

}   // namespace socketley::quic

#else

namespace socketley::quic
{
// A build without QUIC relays nothing; the type is there for the members that hold one.
class relay
{
};
}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
