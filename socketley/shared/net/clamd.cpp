// ClamAV's clamd over INSTREAM: see clamd.h.
#include "clamd.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>
#include <vector>

#include "endpoint.h"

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
    if (const size_t z = reply.find('\0'); z != std::string::npos)
        reply.resize(z);
    // "stream: OK", "stream: <name> FOUND", or "<what> ERROR".
    if (!sent || reply.empty())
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

}   // namespace socketley
