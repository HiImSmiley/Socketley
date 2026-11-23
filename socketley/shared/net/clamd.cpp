// ClamAV's clamd over INSTREAM: see clamd.h.
#include "clamd.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <cstring>
#include <vector>

#include "async_resolver.h"
#include "endpoint.h"
#include "../loop/file_io.h"

namespace socketley
{

namespace
{

bool send_all(int fd, const void* p, size_t n)
{
    const auto* b = static_cast<const char*>(p);
    while (n)
    {
        const ssize_t w = ::send(fd, b, n, MSG_NOSIGNAL);
        if (w <= 0)
            return false;
        b += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

}   // namespace

// A connection to clamd, its timeout on every read and write; -1 with why where it cannot be made.
int clamd_connect(const std::string& where, int timeout_s, std::string& why)
{
    const timeval tv{timeout_s, 0};
    const auto timed = [&](int fd)
    {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0 ||
            ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) != 0) {}
    };
    int fd = -1;
    if (where.starts_with("/"))
    {
        sockaddr_un un{};
        un.sun_family = AF_UNIX;
        if (where.size() >= sizeof un.sun_path)
        {
            why = "the socket's path is too long";
            return -1;
        }
        std::memcpy(un.sun_path, where.c_str(), where.size() + 1);
        fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
        {
            why = std::string("its socket cannot be created: ") + std::strerror(errno);
            return -1;
        }
        timed(fd);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&un), sizeof un) != 0)
        {
            why = std::string("it cannot be reached: ") + std::strerror(errno);
            ::close(fd);
            return -1;
        }
    }
    else
    {
        const size_t colon = where.rfind(':');
        if (colon == std::string::npos)
        {
            why = "its address has no port";
            return -1;
        }
        std::string host = where.substr(0, colon);
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
            host = host.substr(1, host.size() - 2);
        const std::vector<socketley::endpoint> res = socketley::resolve_now(
            host, where.substr(colon + 1).c_str(), AF_UNSPEC, std::chrono::seconds(5));
        if (res.empty())
        {
            why = "its address does not resolve";
            return -1;
        }
        for (const socketley::endpoint& ai : res)
        {
            fd = ::socket(ai.addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (fd < 0)
            {
                why = std::string("its socket cannot be created: ") + std::strerror(errno);
                continue;
            }
            timed(fd);
            if (::connect(fd, reinterpret_cast<const sockaddr*>(&ai.addr), ai.len) == 0)
                break;
            why = std::string("it cannot be reached: ") + std::strerror(errno);
            ::close(fd);
            fd = -1;
        }
        if (fd < 0)
            return -1;
    }
    return fd;
}

virus_verdict clamav_scan(const std::string& where, std::string_view msg, int timeout_s)
{
    virus_verdict v;
    const int fd = clamd_connect(where, timeout_s, v.why);
    if (fd < 0)
        return v;
    // zINSTREAM, then chunks each after its length in four bytes in network order, then a length of 0.
    bool sent = send_all(fd, "zINSTREAM", 10);
    for (size_t at = 0; sent && at < msg.size(); at += 65536)
    {
        const std::string_view chunk = msg.substr(at, 65536);
        const uint32_t len = htonl(static_cast<uint32_t>(chunk.size()));
        sent = send_all(fd, &len, 4) && send_all(fd, chunk.data(), chunk.size());
    }
    const uint32_t end = 0;
    sent = sent && send_all(fd, &end, 4);
    std::string reply;
    char buf[512];
    while (sent && reply.size() < 4096)
    {
        const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        reply.append(buf, static_cast<size_t>(n));
        if (reply.find('\0') != std::string::npos)
            break;
    }
    ::close(fd);
    if (!sent)
        reply.clear();
    return clamd_verdict(std::move(reply));
}

virus_verdict clamd_verdict(std::string reply)
{
    virus_verdict v;
    if (const size_t z = reply.find('\0'); z != std::string::npos)
        reply.resize(z);
    while (!reply.empty() && (reply.back() == '\n' || reply.back() == '\r'))
        reply.pop_back();
    // "stream: OK", "stream: <name> FOUND", or "<what> ERROR".
    if (reply.empty())
    {
        v.why = "it did not answer";
        return v;
    }
    if (reply.ends_with(" FOUND"))
    {
        v.scanned = true;
        const size_t colon = reply.find(": ");
        v.found = reply.substr(colon == std::string::npos ? 0 : colon + 2, reply.size() - 6 - (colon == std::string::npos ? 0 : colon + 2));
        return v;
    }
    if (reply.ends_with(" OK"))
    {
        v.scanned = true;
        return v;
    }
    v.why = "it said " + reply;
    return v;
}

// ─── On the ring ────────────────────────────────────────────────────────────

struct clamd_scan : std::enable_shared_from_this<clamd_scan>
{
    file_io&        io;
    async_resolver& resolver;
    clamd_source    source;
    std::function<void(virus_verdict)> done;
    std::string     host;
    uint16_t        port{0};
    endpoint        to{};
    int             fd{-1};
    int64_t         deadline_ms{0};
    bool            finished{false};
    bool            timed_out{false};
    // The piece in flight: its length in four bytes in network order, then its bytes.
    std::unique_ptr<char[]> buf{new char[4 + clamd_chunk_bytes]};
    std::string     reply;

    clamd_scan(file_io& i, async_resolver& r) : io(i), resolver(r) {}

    ~clamd_scan()
    {
        if (fd >= 0)
            ::close(fd);
    }

    static int64_t now_ms()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    void finish(virus_verdict v)
    {
        if (finished)
            return;
        finished = true;
        if (timed_out && !v.scanned)
            v.why = "it did not answer in time";
        // The source stays until the scan goes: finish() may run inside a call of it.
        auto cb = std::move(done);
        done = {};
        if (cb)
            cb(std::move(v));
    }

    void fail(std::string why)
    {
        virus_verdict v;
        v.why = std::move(why);
        finish(std::move(v));
    }

    // The host asked for until the loop's resolver or the system's has answered, a short pause between asks.
    void resolve()
    {
        std::vector<async_resolver::address> got;
        switch (resolver.lookup(host, AF_UNSPEC, got))
        {
            case async_resolver::state::ready:
                to = got.front();
                async_resolver::set_port(to, port);
                dial();
                return;
            case async_resolver::state::failed:
                return fail("its address does not resolve");
            case async_resolver::state::pending:
                break;
        }
        if (now_ms() >= deadline_ms)
            return fail("its address does not resolve");
        auto self = shared_from_this();
        if (!io.after(std::chrono::milliseconds(20), [self](int64_t) { if (!self->finished) self->resolve(); }))
            fail("its address could not be looked up");
    }

    void dial()
    {
        fd = ::socket(to.addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            return fail(std::string("its socket cannot be created: ") + std::strerror(errno));
        auto self = shared_from_this();
        if (!io.connect(fd, reinterpret_cast<const sockaddr*>(&to.addr), to.len, [self](int64_t r)
            {
                if (self->finished)
                    return;
                if (r < 0)
                    return self->fail(std::string("it cannot be reached: ") + std::strerror(static_cast<int>(-r)));
                self->send(std::string_view("zINSTREAM", 10), [self] { self->next(); });
            }))
            fail("it could not be dialed");
    }

    // `bytes` written whole, then `then`; a refusal on the way is answered by what clamd said before it closed.
    void send(std::string_view bytes, std::function<void()> then)
    {
        auto self = shared_from_this();
        if (!io.pwrite(fd, bytes.data(), static_cast<uint32_t>(bytes.size()), file_io::at_stream,
                       [self, then = std::move(then)](int64_t w)
                       {
                           if (self->finished)
                               return;
                           if (w < 0)
                               return self->read();
                           then();
                       }))
            fail("it could not be written to");
    }

    // The next piece from the source, sent after its length; the end sent as a length of 0, then clamd's answer read.
    void next()
    {
        auto self = shared_from_this();
        source(buf.get() + 4, clamd_chunk_bytes, [self](int64_t got)
        {
            if (self->finished)
                return;
            if (got < 0)
                return self->fail("the file could not be read");
            const uint32_t n = htonl(static_cast<uint32_t>(got));
            std::memcpy(self->buf.get(), &n, 4);
            if (got == 0)
                return self->send(std::string_view(self->buf.get(), 4), [self] { self->read(); });
            self->send(std::string_view(self->buf.get(), 4 + static_cast<size_t>(got)), [self] { self->next(); });
        });
    }

    void read()
    {
        auto self = shared_from_this();
        if (!io.pread(fd, buf.get(), 4096, file_io::at_stream, [self](int64_t r)
            {
                if (self->finished)
                    return;
                if (r > 0)
                    self->reply.append(self->buf.get(), static_cast<size_t>(r));
                if (r > 0 && self->reply.size() < 4096 && self->reply.find('\0') == std::string::npos)
                    return self->read();
                self->finish(clamd_verdict(std::move(self->reply)));
            }))
            fail("it could not be read from");
    }
};

std::shared_ptr<clamd_scan> clamd_scan_async(file_io& io, async_resolver& resolver, const std::string& where,
                                             clamd_source source, uint32_t timeout_ms,
                                             std::function<void(virus_verdict)> done)
{
    auto s = std::make_shared<clamd_scan>(io, resolver);
    s->source = std::move(source);
    s->done = std::move(done);
    s->deadline_ms = clamd_scan::now_ms() + timeout_ms;
    if (where.starts_with("/"))
    {
        auto* un = reinterpret_cast<sockaddr_un*>(&s->to.addr);
        if (where.size() >= sizeof un->sun_path)
            return nullptr;
        un->sun_family = AF_UNIX;
        std::memcpy(un->sun_path, where.c_str(), where.size() + 1);
        s->to.len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + where.size() + 1);
    }
    else
    {
        const size_t colon = where.rfind(':');
        uint64_t port = 0;
        if (colon == std::string::npos || colon == 0 || colon + 1 == where.size() || where.size() - colon > 6)
            return nullptr;
        for (size_t i = colon + 1; i < where.size(); ++i)
        {
            if (where[i] < '0' || where[i] > '9')
                return nullptr;
            port = port * 10 + static_cast<uint64_t>(where[i] - '0');
        }
        if (port == 0 || port > 65535)
            return nullptr;
        s->port = static_cast<uint16_t>(port);
        s->host = where.substr(0, colon);
        if (s->host.size() >= 2 && s->host.front() == '[' && s->host.back() == ']')
            s->host = s->host.substr(1, s->host.size() - 2);
    }
    // One that has not answered by then is shut down, which makes the step under way come back and end it.
    std::weak_ptr<clamd_scan> weak = s;
    if (!io.after(std::chrono::milliseconds(timeout_ms), [weak](int64_t)
        {
            if (const auto c = weak.lock(); c && !c->finished)
            {
                c->timed_out = true;
                if (c->fd >= 0)
                    ::shutdown(c->fd, SHUT_RDWR);
            }
        }))
        return nullptr;
    if (s->host.empty())
        s->dial();
    else if (literal_endpoint(s->host, s->port, s->to))
        s->dial();
    else
        s->resolve();
    return s;
}

}   // namespace socketley
