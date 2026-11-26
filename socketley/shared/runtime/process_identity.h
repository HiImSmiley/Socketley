#pragma once
// A process told from a later one that was given its number: the boot it runs in and the tick it started at, and a
// pidfd on it, through which a signal reaches that process or nobody.
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#include <poll.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

namespace socketley
{

// "<boot id>:<start tick>" of `pid`, from /proc/sys/kernel/random/boot_id and field 22 of /proc/<pid>/stat; empty for
// no such process.
inline std::string process_identity(pid_t pid)
{
    char path[48];
    std::snprintf(path, sizeof path, "/proc/%d/stat", static_cast<int>(pid));
    char buf[1024];
    size_t n = 0;
    if (FILE* f = std::fopen(path, "re"))
    {
        n = std::fread(buf, 1, sizeof buf - 1, f);
        std::fclose(f);
    }
    buf[n] = '\0';
    // The command name may hold blanks and parentheses, so the fields are counted from its last closing parenthesis.
    const char* p = n ? std::strrchr(buf, ')') : nullptr;
    for (int field = 2; p && field < 22; ++field)
        p = std::strchr(p + 1, ' ');
    if (!p)
        return {};
    const std::string_view rest(p + 1);
    const std::string_view start = rest.substr(0, rest.find(' '));
    if (start.empty() || start.find_first_not_of("0123456789") != std::string_view::npos)
        return {};
    static const std::string boot = [] {
        char id[64] = {};
        if (FILE* f = std::fopen("/proc/sys/kernel/random/boot_id", "re"))
        {
            if (!std::fgets(id, sizeof id, f))
                id[0] = '\0';
            std::fclose(f);
        }
        std::string out(id);
        while (!out.empty() && (out.back() == '\n' || out.back() == ' '))
            out.pop_back();
        return out;
    }();
    return boot + ":" + std::string(start);
}

// A pidfd on `pid`: -1 when there is no such process or, with an `identity` given, when the process of that number is
// not that one any more. Opened before the identity is read, so the process it holds is the one that was read.
inline int open_process(pid_t pid, std::string_view identity = {})
{
    if (pid <= 0)
        return -1;
    const int fd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
    if (fd < 0)
        return -1;
    if (!identity.empty() && process_identity(pid) != identity)
    {
        ::close(fd);
        return -1;
    }
    return fd;
}

// `sig` to the process a pidfd is of; false when it has ended.
inline bool signal_process(int pidfd, int sig)
{
    return pidfd >= 0 && ::syscall(SYS_pidfd_send_signal, pidfd, sig, nullptr, 0) == 0;
}

// Whether the process a pidfd is of has ended, which makes the pidfd readable.
inline bool process_ended(int pidfd)
{
    pollfd p{pidfd, POLLIN, 0};
    return pidfd >= 0 && ::poll(&p, 1, 0) == 1 && (p.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
}

}   // namespace socketley
