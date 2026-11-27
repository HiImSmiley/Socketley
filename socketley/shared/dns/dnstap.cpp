#include "dnstap.h"

#include "../util/protobuf_wire.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <cstring>

namespace socketley::dns
{

namespace
{

namespace pb = socketley::protobuf;

constexpr std::string_view content_type = "protobuf:dnstap.Dnstap";
constexpr uint32_t ctl_accept = 1, ctl_start = 2, ctl_stop = 3, ctl_ready = 4, ctl_finish = 5;
constexpr uint32_t field_content_type = 1;
constexpr size_t max_queue = 16384;
// And in bytes: a frame is up to two messages of 64 KiB, so the count alone let a stalled receiver hold a gigabyte.
constexpr size_t max_queue_bytes = size_t(32) << 20;

void put_be32(std::string& o, uint32_t v)
{
    o.push_back(static_cast<char>(v >> 24));
    o.push_back(static_cast<char>(v >> 16));
    o.push_back(static_cast<char>(v >> 8));
    o.push_back(static_cast<char>(v));
}

// A control frame: the escape, its length, its type and the content type it carries (none for STOP and FINISH).
std::string control(uint32_t type, bool with_type)
{
    std::string body;
    put_be32(body, type);
    if (with_type)
    {
        put_be32(body, field_content_type);
        put_be32(body, static_cast<uint32_t>(content_type.size()));
        body += content_type;
    }
    std::string f;
    put_be32(f, 0);
    put_be32(f, static_cast<uint32_t>(body.size()));
    return f + body;
}

void put_fixed32(std::string& o, uint32_t field, uint32_t v)
{
    pb::put_tag(o, field, pb::wire_fixed32);
    for (int i = 0; i < 4; ++i)
        o.push_back(static_cast<char>(v >> (8 * i)));
}

void put_uint(std::string& o, uint32_t field, uint64_t v)
{
    pb::put_tag(o, field, pb::wire_varint);
    pb::put_varint(o, v);
}

bool write_all(int fd, const std::string& s)
{
    size_t at = 0;
    while (at < s.size())
    {
        const ssize_t n = ::write(fd, s.data() + at, s.size() - at);
        if (n <= 0)
            return false;
        at += static_cast<size_t>(n);
    }
    return true;
}

// The receiver's control frame read back, its type; 0 for none within two seconds.
uint32_t read_control(int fd)
{
    uint8_t head[8];
    size_t got = 0;
    while (got < sizeof head)
    {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 2000) <= 0)
            return 0;
        const ssize_t n = ::read(fd, head + got, sizeof head - got);
        if (n <= 0)
            return 0;
        got += static_cast<size_t>(n);
    }
    const uint32_t escape = (uint32_t(head[0]) << 24) | (uint32_t(head[1]) << 16) | (uint32_t(head[2]) << 8) | head[3];
    const uint32_t len = (uint32_t(head[4]) << 24) | (uint32_t(head[5]) << 16) | (uint32_t(head[6]) << 8) | head[7];
    if (escape != 0 || len < 4 || len > 512)
        return 0;
    std::string body(len, '\0');
    for (size_t at = 0; at < len;)
    {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 2000) <= 0)
            return 0;
        const ssize_t n = ::read(fd, body.data() + at, len - at);
        if (n <= 0)
            return 0;
        at += static_cast<size_t>(n);
    }
    const auto* b = reinterpret_cast<const uint8_t*>(body.data());
    return (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3];
}

}   // namespace

std::string dnstap_writer::encode(bool response, const sockaddr_storage& client, proto p, std::string_view query,
                                  std::string_view answer, int64_t query_ns, int64_t response_ns,
                                  std::string_view identity)
{
    // Message (dnstap.proto): type, family, protocol, the client's address and port, the times and the messages.
    std::string m;
    put_uint(m, 1, response ? 6 : 5);   // CLIENT_RESPONSE, CLIENT_QUERY
    if (client.ss_family == AF_INET)
    {
        const auto& a = reinterpret_cast<const sockaddr_in&>(client);
        put_uint(m, 2, 1);
        put_uint(m, 3, static_cast<uint64_t>(p));
        pb::put_bytes(m, 4, std::string_view(reinterpret_cast<const char*>(&a.sin_addr), 4));
        put_uint(m, 6, ntohs(a.sin_port));
    }
    else if (client.ss_family == AF_INET6)
    {
        const auto& a = reinterpret_cast<const sockaddr_in6&>(client);
        put_uint(m, 2, 2);
        put_uint(m, 3, static_cast<uint64_t>(p));
        pb::put_bytes(m, 4, std::string_view(reinterpret_cast<const char*>(&a.sin6_addr), 16));
        put_uint(m, 6, ntohs(a.sin6_port));
    }
    put_uint(m, 8, static_cast<uint64_t>(query_ns / 1000000000));
    put_fixed32(m, 9, static_cast<uint32_t>(query_ns % 1000000000));
    if (!query.empty())
        pb::put_bytes(m, 10, query);
    if (response)
    {
        put_uint(m, 12, static_cast<uint64_t>(response_ns / 1000000000));
        put_fixed32(m, 13, static_cast<uint32_t>(response_ns % 1000000000));
        pb::put_bytes(m, 14, answer);
    }
    // Dnstap: identity, version, type MESSAGE, the message.
    std::string d;
    pb::put_bytes(d, 1, identity);
    pb::put_bytes(d, 2, "socketley");
    pb::put_bytes(d, 14, m);
    put_uint(d, 15, 1);
    return d;
}

dnstap_writer::~dnstap_writer()
{
    stop();
}

bool dnstap_writer::start(std::string target, std::string identity, std::string& why)
{
    if (target.empty())
        return why = "--dnstap requires a file or unix:<socket>", false;
    m_target = std::move(target);
    m_identity = std::move(identity);
    m_stop = false;
    m_th = std::thread([this] { run(); });
    return true;
}

void dnstap_writer::stop()
{
    if (!m_th.joinable())
        return;
    {
        std::lock_guard g(m_mu);
        m_stop = true;
    }
    m_cv.notify_all();
    m_th.join();
}

void dnstap_writer::client(bool response, const sockaddr_storage& client, proto p, std::string_view query,
                           std::string_view answer, int64_t query_ns, int64_t response_ns)
{
    if (!m_th.joinable())
        return;
    std::string msg = encode(response, client, p, query, answer, query_ns, response_ns, m_identity);
    std::string frame;
    put_be32(frame, static_cast<uint32_t>(msg.size()));
    frame += msg;
    {
        std::lock_guard g(m_mu);
        if (m_queue.size() >= max_queue || m_queued + frame.size() > max_queue_bytes)
        {
            ++m_c.dropped;
            return;
        }
        m_queued += frame.size();
        m_queue.push_back(std::move(frame));
    }
    m_cv.notify_one();
}

void dnstap_writer::run()
{
    const bool socket = m_target.starts_with("unix:");
    int fd = -1;
    const auto open_target = [&]() -> bool {
        if (!socket)
        {
            fd = ::open(m_target.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
            return fd >= 0 && write_all(fd, control(ctl_start, true));
        }
        fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        const std::string path = m_target.substr(5);
        if (fd < 0 || path.size() >= sizeof a.sun_path)
            return false;
        std::memcpy(a.sun_path, path.data(), path.size());
        // A receiver that stops reading fails the write after this long, so the frames behind it are dropped and a
        // stop is not held for good.
        const timeval patience{2, 0};
        if (::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience) != 0 ||
            ::connect(fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0)
            return false;
        // The bidirectional handshake: READY, the receiver's ACCEPT, then START.
        return write_all(fd, control(ctl_ready, true)) && read_control(fd) == ctl_accept &&
               write_all(fd, control(ctl_start, true));
    };
    const auto close_target = [&](bool tidy) {
        if (fd < 0)
            return;
        // The receiver's FINISH, waited for a moment; the socket goes either way.
        if (tidy && write_all(fd, control(ctl_stop, false)) && socket && read_control(fd) != ctl_finish) {}
        ::close(fd);
        fd = -1;
    };
    auto next_try = std::chrono::steady_clock::now();
    while (true)
    {
        std::deque<std::string> batch;
        bool stopping = false;
        {
            std::unique_lock g(m_mu);
            m_cv.wait_for(g, std::chrono::milliseconds(500), [&] { return m_stop || !m_queue.empty(); });
            batch.swap(m_queue);
            m_queued = 0;
            stopping = m_stop;
        }
        if (fd < 0 && !batch.empty() && std::chrono::steady_clock::now() >= next_try)
        {
            if (open_target())
                ++m_c.connects;
            else
            {
                if (fd >= 0)
                    ::close(fd);
                fd = -1;
                next_try = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            }
        }
        for (const auto& f : batch)
        {
            if (fd < 0 || !write_all(fd, f))
            {
                ++m_c.dropped;
                if (fd >= 0)
                    close_target(false);
                continue;
            }
            ++m_c.frames;
        }
        if (stopping)
        {
            close_target(true);
            return;
        }
    }
}

}   // namespace socketley::dns
