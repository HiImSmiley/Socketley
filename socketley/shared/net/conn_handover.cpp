#include "conn_handover.h"

#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "../loop/event_loop.h"
#include "unix_listener.h"

namespace socketley::net
{

// The mailbox's waits on the ring, under an owner of their own, so the runtime's dispatch never sees them.
struct handover_box::pump final : io_handler
{
    explicit pump(event_loop& l) : loop(l), io(l, this) {}
    void on_cqe(struct io_uring_cqe* cqe) override { io.on_cqe(cqe); }
    event_loop& loop;
    socketley::file_io io;
};

namespace
{

bool address_of(const std::string& path, sockaddr_un& a, std::string& why)
{
    a = {};
    a.sun_family = AF_UNIX;
    if (path.size() >= sizeof a.sun_path)
    {
        why = "the mailbox path is too long: " + path;
        return false;
    }
    std::memcpy(a.sun_path, path.c_str(), path.size() + 1);
    return true;
}

}   // namespace

handover_box::handover_box(event_loop& loop) : m_loop(loop), m_pump(std::make_unique<pump>(loop)) {}

handover_box::~handover_box()
{
    close();
}

bool handover_box::open(const std::string& path, std::function<void(int, std::string)> take, std::string& why)
{
    sockaddr_un a;
    if (!address_of(path, a, why))
        return false;
    // The daemon's node directory is made only for a runtime that has a node beside its port, which one with --tls
    // has not: made (or checked as this user's own and private) here, or no shard's mailbox could be bound.
    if (const std::string dir = socketley::unix_sock::node_dir_of(path);
        !dir.empty() && !socketley::unix_sock::secure_node_dir(dir))
    {
        why = "the node directory " + dir + " is not this user's own and private";
        return false;
    }
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        why = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    ::unlink(path.c_str());
    // Made private before it is bound, so no other user's process ever finds it open.
    const mode_t was = ::umask(0177);
    const bool bound = ::bind(fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) == 0;
    ::umask(was);
    if (!bound || ::listen(fd, 64) != 0)
    {
        why = std::string("bind ") + path + ": " + std::strerror(errno);
        ::close(fd);
        return false;
    }
    m_listen = fd;
    m_path = path;
    m_take = std::move(take);
    m_buf.resize(4 + max_backlog);
    arm_listen();
    return true;
}

void handover_box::close()
{
    for (const auto& [p, fd] : m_out)
        ::close(fd);
    m_out.clear();
    for (const int fd : m_in)
        ::close(fd);
    m_in.clear();
    if (m_listen >= 0)
    {
        ::close(m_listen);
        m_listen = -1;
        ::unlink(m_path.c_str());
    }
    // A wait still owed names the pump, so a pump with one is kept for the process's life, as the DoH mailbox keeps
    // its own: the listener's wait is always armed.
    if (m_pump)
    {
        m_pump->loop.deregister_owner(m_pump.get());
        if (m_pump->io.inflight() > 0)
        {
            static auto* const kept = new std::vector<std::unique_ptr<pump>>();
            kept->push_back(std::move(m_pump));
        }
        m_pump.reset();
    }
}

void handover_box::arm_listen()
{
    if (m_listen < 0 || m_listen_armed || !m_pump)
        return;
    m_listen_armed = m_pump->io.poll(m_listen, POLLIN, [this](int64_t)
    {
        m_listen_armed = false;
        accept_all();
    });
}

void handover_box::accept_all()
{
    for (;;)
    {
        const int fd = ::accept4(m_listen, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0)
            break;
        // Only a process of this runtime's own user hands a connection over.
        ucred cr{};
        socklen_t len = sizeof cr;
        if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0 || cr.uid != ::getuid())
        {
            ::close(fd);
            continue;
        }
        m_in.push_back(fd);
        arm_conn(fd);
    }
    arm_listen();
}

void handover_box::arm_conn(int fd)
{
    if (!m_pump)
        return;
    m_pump->io.poll(fd, POLLIN, [this, fd](int64_t) { read_conn(fd); });
}

void handover_box::read_conn(int fd)
{
    for (;;)
    {
        iovec iov{m_buf.data(), m_buf.size()};
        alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int))];
        msghdr mh{};
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctl;
        mh.msg_controllen = sizeof ctl;
        const ssize_t n = ::recvmsg(fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        int passed = -1;
        for (cmsghdr* cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm))
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len == CMSG_LEN(sizeof(int)))
                std::memcpy(&passed, CMSG_DATA(cm), sizeof passed);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
        {
            if (passed >= 0)
                ::close(passed);
            std::erase(m_in, fd);
            ::close(fd);
            return;
        }
        if (n < 0)
            break;
        // [u32 backlog length][backlog], the descriptor beside it; anything else is no handover.
        uint32_t blen = 0;
        if (n >= 4)
            std::memcpy(&blen, m_buf.data(), 4);
        if (passed < 0 || n < 4 || (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || blen != static_cast<size_t>(n) - 4)
        {
            if (passed >= 0)
                ::close(passed);
            continue;
        }
        if (m_take)
            m_take(passed, std::string(m_buf.data() + 4, blen));
        else
            ::close(passed);
    }
    arm_conn(fd);
}

bool handover_box::give(const std::string& path, int fd, std::string_view backlog, int* room)
{
    if (room)
        *room = -1;
    if (backlog.size() > max_backlog)
        return false;
    auto it = m_out.find(path);
    if (it == m_out.end())
    {
        sockaddr_un a;
        std::string why;
        if (!address_of(path, a, why))
            return false;
        const int s = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (s < 0)
            return false;
        if (::connect(s, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0)
        {
            ::close(s);
            return false;
        }
        it = m_out.emplace(path, s).first;
    }
    std::string msg(4, '\0');
    const uint32_t blen = static_cast<uint32_t>(backlog.size());
    std::memcpy(msg.data(), &blen, 4);
    msg += backlog;
    iovec iov{msg.data(), msg.size()};
    alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(int))] = {};
    msghdr mh{};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = ctl;
    mh.msg_controllen = sizeof ctl;
    cmsghdr* cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cm), &fd, sizeof fd);
    // One message or none: a full mailbox is no handover, and the connection stays where it is.
    const ssize_t n = ::sendmsg(it->second, &mh, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n == static_cast<ssize_t>(msg.size()))
        return true;
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
    {
        ::close(it->second);
        m_out.erase(it);
    }
    else if (room)
        *room = it->second;
    return false;
}

}   // namespace socketley::net
