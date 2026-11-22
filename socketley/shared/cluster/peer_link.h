#pragma once
// One TCP stream between two cluster members, in either direction: TLS or cleartext, frames of the daemon's IPC
// framing, a first frame held to a hello's length until the peer has said who it is. Lifted from the daemon's Raft
// host (L18, mesh_P85.md), so the stream's controller and node links and the daemon's Raft speak through the one;
// what a frame means, who may dial and when a link is stale stay with its owner.
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include <sys/socket.h>

#include "../crypto/tls_context.h"
#include "../ipc/ipc_framing.h"
#include "../loop/event_loop.h"
#include "../loop/event_loop_definitions.h"
#include "../util/logging.h"

namespace socketley::cluster
{

struct peer_link;

// What a link asks of whoever holds it.
class link_owner
{
public:
    virtual ~link_owner() = default;
    virtual event_loop& link_loop() = 0;
    // Whether links speak TLS, and the contexts they make their sessions from.
    virtual bool link_tls() const = 0;
    virtual tls_context* link_server_tls() = 0;
    virtual tls_context* link_client_tls() = 0;
    // A whole frame's payload; false ends the link.
    virtual bool on_link_frame(peer_link& l, std::string_view payload) = 0;
    // The link is dead (its last_error says why) and may be freed once its owner takes it out.
    virtual void on_link_dead(peer_link* l) = 0;
};

struct peer_link : io_handler
{
    enum class phase : uint8_t { connecting, handshake, ready, dead };

    link_owner*    owner = nullptr;
    bool           outbound = false;
    int            fd = -1;
    SSL*           ssl = nullptr;
    phase          state = phase::connecting;
    uint64_t       peer = 0;
    bool           hello_seen = false;
    // The joiner's connection to the node it dialled, the one outbound link whose peer writes back (kind::leader).
    bool           answered = false;
    std::string    addr, name;
    sockaddr_storage sa{};
    socklen_t      salen = 0;
    uint32_t       token = 0;
    std::chrono::steady_clock::time_point born = std::chrono::steady_clock::now();

    io_request conn_req{}, read_req{}, write_req{};
    bool       read_pending = false, write_pending = false;
    char       rbuf[16384];
    std::string in;
    std::string queue;
    std::string wire_out;
    size_t      wire_off = 0;

    ~peer_link() override { tls_context::free_ssl(ssl); }

    void begin()
    {
        if (owner->link_tls())
        {
            ssl = outbound ? owner->link_client_tls()->create_ssl_client(name) : owner->link_server_tls()->create_ssl_server();
            if (!ssl)
                return fail("could not set up TLS");
            state = phase::handshake;
            if (tls_context::do_handshake(ssl) < 0)
                return fail("TLS handshake failed");
        }
        else
        {
            state = phase::ready;
        }
        start_read();
        flush();
    }

    void start_read()
    {
        if (read_pending || state == phase::dead)
            return;
        read_req = io_request{this, rbuf, fd, sizeof rbuf, op_read};
        if (!owner->link_loop().submit_read(fd, rbuf, sizeof rbuf, &read_req))
            return fail("could not queue a read");
        read_pending = true;
    }

    void flush()
    {
        if (write_pending || state == phase::dead || state == phase::connecting)
            return;
        if (wire_off == wire_out.size())
        {
            wire_out.clear();
            wire_off = 0;
        }
        if (ssl)
        {
            // Consumed by offset and erased once, where an erase per 64 KiB moved the rest of an 8 MiB frame each time.
            size_t taken = 0;
            while (state == phase::ready && taken < queue.size())
            {
                const int n = tls_context::ssl_write(ssl, queue.data() + taken,
                                                     static_cast<int>(std::min<size_t>(queue.size() - taken, 65536)));
                if (n < 0)
                    return fail("TLS write failed");
                if (n == 0)
                    break;
                taken += static_cast<size_t>(n);
            }
            queue.erase(0, taken);
            tls_context::take_out(ssl, wire_out);
        }
        else if (state == phase::ready)
        {
            wire_out += queue;
            queue.clear();
        }
        if (wire_off == wire_out.size())
            return;
        const uint32_t len = static_cast<uint32_t>(std::min<size_t>(wire_out.size() - wire_off, 1u << 20));
        write_req = io_request{this, wire_out.data() + wire_off, fd, len, op_write};
        if (!owner->link_loop().submit_write(fd, wire_out.data() + wire_off, len, &write_req))
            return fail("could not queue a write");
        write_pending = true;
    }

    void on_bytes(const char* data, size_t n)
    {
        if (ssl)
        {
            if (tls_context::bio_write_in(ssl, data, static_cast<int>(n)) < 0)
                return fail("TLS input overflow");
            if (state == phase::handshake)
            {
                const int r = tls_context::do_handshake(ssl);
                if (r < 0)
                    return fail("TLS handshake failed");
                if (r == 1)
                    state = phase::ready;
            }
            if (state == phase::ready)
            {
                char buf[16384];
                for (;;)
                {
                    const int k = tls_context::ssl_read(ssl, buf, sizeof buf);
                    if (k < 0)
                        return fail("TLS stream closed");
                    if (k == 0)
                        break;
                    if (!outbound || answered)
                        in.append(buf, static_cast<size_t>(k));
                }
            }
            flush();
        }
        else if (!outbound || answered)
        {
            in.append(data, n);
        }

        if ((outbound && !answered) || state != phase::ready)
            return;
        size_t off = 0;
        while (state != phase::dead)
        {
            std::string_view payload;
            size_t next = 0;
            if (off < in.size() && in[off] != ipc_frame::marker)
                return fail("not a frame");
            // A peer that has not said who it is is nobody, so its first frame is held to a hello's length, not 16 MiB.
            if (!hello_seen && in.size() - off >= ipc_frame::header_size)
            {
                uint32_t len = 0;
                for (size_t b = 0; b < 4; ++b)
                    len |= static_cast<uint32_t>(static_cast<unsigned char>(in[off + 1 + b])) << (8 * b);
                if (len > max_first_frame)
                    return fail("a first frame longer than a hello");
            }
            const ipc_frame::take t = ipc_frame::peek_frame(in, off, payload, next);
            if (t == ipc_frame::take::need_more)
                break;
            if (t == ipc_frame::take::fatal)
                return fail("a frame past the 16 MiB cap");
            if (!owner->on_link_frame(*this, payload))
                return fail("refused a frame");
            off = next;
        }
        if (state != phase::dead)
            in.erase(0, off);
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (req == &read_req)
            read_pending = false;
        else if (req == &write_req)
            write_pending = false;
        if (state == phase::dead)
            return;

        if (req == &conn_req)
        {
            if (cqe->res < 0)
                return fail(std::string("connect: ") + std::strerror(-cqe->res));
            begin();
        }
        else if (req == &read_req)
        {
            if (cqe->res <= 0)
                return fail(cqe->res == 0 ? "closed by the peer" : std::string("read: ") + std::strerror(-cqe->res));
            on_bytes(rbuf, static_cast<size_t>(cqe->res));
            start_read();
        }
        else if (req == &write_req)
        {
            if (cqe->res <= 0)
                return fail(std::string("write: ") + std::strerror(-cqe->res));
            wire_off += static_cast<size_t>(cqe->res);
            flush();
        }
    }

    void fail(const std::string& why)
    {
        if (state == phase::dead)
            return;
        state = phase::dead;
        last_error = why;
        LOG_DEBUG(((outbound ? "peer link to " : "peer link from ") + (name.empty() ? addr : name) + " closed: " + why).c_str());
        owner->on_link_dead(this);
    }
    // Why it died, for the owner's log.
    std::string last_error;
    // The longest first frame taken before the peer has said who it is.
    uint32_t max_first_frame = 1024;
};

}   // namespace socketley::cluster
