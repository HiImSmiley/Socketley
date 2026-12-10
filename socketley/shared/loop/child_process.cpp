#include "child_process.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <csignal>
#include <cstring>
#include <ctime>

#include <climits>
#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "event_loop.h"
#include "../persist/read_file.h"
#include "../persist/replaced_file.h"

namespace socketley::proc
{

namespace
{

int64_t now_ms()
{
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

// Writes `s` whole, in the child where nothing else may be called.
void put(int fd, const char* s, size_t n)
{
    while (n > 0)
    {
        const ssize_t w = ::write(fd, s, n);
        if (w <= 0)
            return;
        s += w;
        n -= static_cast<size_t>(w);
    }
}

}   // namespace

std::unique_ptr<child> child::start(event_loop& loop, const plan& p, std::string& why)
{
    if (p.path.empty() || p.argv.empty())
    {
        why = "no program to start";
        return nullptr;
    }
    // Everything the child needs, made before the fork: after it only async-signal-safe calls are made.
    std::vector<std::string> argv_s = p.argv, env_s = p.env;
    std::vector<char*> argv, envp;
    for (auto& a : argv_s)
        argv.push_back(a.data());
    argv.push_back(nullptr);
    for (auto& e : env_s)
        envp.push_back(e.data());
    envp.push_back(nullptr);
    char oom[16] = {};
    const int oom_len = std::snprintf(oom, sizeof oom, "%d", p.oom_score_adj);
    const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0)
    {
        why = std::string("no /dev/null: ") + std::strerror(errno);
        return nullptr;
    }
    // Where each descriptor goes, its source first moved above every target so no placement lands on another's.
    std::vector<std::pair<int, int>> moves = {{p.fd_in >= 0 ? p.fd_in : devnull, 0},
                                              {p.fd_out >= 0 ? p.fd_out : devnull, 1},
                                              {p.fd_err >= 0 ? p.fd_err : devnull, 2}};
    for (const auto& k : p.keep)
        moves.push_back(k);
    int high = 3;
    for (const auto& [from, to] : moves)
        high = std::max({high, from + 1, to + 1});
    const pid_t parent = ::getpid();

    const pid_t pid = ::fork();
    if (pid < 0)
    {
        why = std::string("fork: ") + std::strerror(errno);
        ::close(devnull);
        return nullptr;
    }
    if (pid == 0)
    {
        if (p.die_with_parent)
        {
            ::prctl(PR_SET_PDEATHSIG, SIGKILL);
            // The parent may have gone between the fork and the prctl.
            if (::getppid() != parent)
                _exit(127);
        }
        int at = high;
        int staged[64];
        const size_t n = std::min<size_t>(moves.size(), 64);
        for (size_t i = 0; i < n; ++i)
        {
            staged[i] = ::fcntl(moves[i].first, F_DUPFD, at);
            if (staged[i] < 0)
                _exit(127);
            at = staged[i] + 1;
        }
        for (size_t i = 0; i < n; ++i)
            if (::dup2(staged[i], moves[i].second) < 0)
                _exit(127);
        int top = 3;
        for (size_t i = 0; i < n; ++i)
            top = std::max(top, moves[i].second + 1);
        ::syscall(SYS_close_range, static_cast<unsigned>(top), ~0u, 0u);
        sigset_t none;
        sigemptyset(&none);
        ::sigprocmask(SIG_SETMASK, &none, nullptr);
        for (int s = 1; s < NSIG; ++s)
            if (s != SIGKILL && s != SIGSTOP)
                ::signal(s, SIG_DFL);
        // The open-file limit the daemon was started with: a program that closes every number up to it is not slowed.
        event_loop::restore_inherited_nofile();
        if (p.memory_bytes)
        {
            const rlimit r{p.memory_bytes, p.memory_bytes};
            ::setrlimit(RLIMIT_AS, &r);
        }
        if (p.oom_score_adj)
        {
            const int fd = ::open("/proc/self/oom_score_adj", O_WRONLY);
            if (fd >= 0)
            {
                put(fd, oom, static_cast<size_t>(oom_len));
                ::close(fd);
            }
        }
        ::execve(p.path.c_str(), argv.data(), envp.data());
        _exit(127);
    }
    ::close(devnull);
    auto c = std::unique_ptr<child>(new child(loop));
    c->m_pid = pid;
    c->m_pid_file = p.pid_file;
    if (!p.pid_file.empty())
    {
        // The program as /proc/<pid>/exe will name it, its links followed.
        char real[PATH_MAX] = {};
        const std::string program = ::realpath(p.path.c_str(), real) ? std::string(real) : p.path;
        replace_file(p.pid_file, std::to_string(pid) + " " + program + "\n", durability::none, nullptr, 0600);
    }
    // The end through a pidfd the ring polls; without one (Linux before 5.3) tick() finds it.
    c->m_pidfd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
    if (c->m_pidfd >= 0)
    {
        c->m_req = io_request{};
        c->m_req.owner = c.get();
        c->m_req.type = op_poll;
        c->m_polling = loop.submit_poll_add(c->m_pidfd, POLLIN, &c->m_req);
    }
    return c;
}

child::~child()
{
    // Never freed while the ring holds its poll: the owner frees it once done(); a child still running is killed.
    if (!m_reaped && m_pid > 0)
    {
        ::kill(m_pid, SIGKILL);
        int st = 0;
        if (::waitpid(m_pid, &st, WNOHANG) == m_pid)
            m_reaped = true;
    }
    if (m_pidfd >= 0 && !m_polling)
        ::close(m_pidfd);
    m_loop.deregister_owner(this);
}

void child::reap()
{
    if (m_reaped || m_pid <= 0)
        return;
    int st = 0;
    const pid_t r = ::waitpid(m_pid, &st, WNOHANG);
    if (r != m_pid)
        return;
    m_reaped = true;
    if (!m_pid_file.empty())
        ::unlink(m_pid_file.c_str());
    if (on_exit)
    {
        auto f = std::move(on_exit);
        on_exit = nullptr;
        f(st);
    }
}

void child::on_cqe(struct io_uring_cqe*)
{
    m_polling = false;
    if (m_pidfd >= 0)
    {
        ::close(m_pidfd);
        m_pidfd = -1;
    }
    reap();
}

void child::stop(int64_t grace_ms)
{
    if (m_reaped || m_pid <= 0)
        return;
    ::kill(m_pid, SIGTERM);
    m_kill_at_ms = now_ms() + grace_ms;
}

void child::tick()
{
    reap();
    if (!m_reaped && m_kill_at_ms && now_ms() >= m_kill_at_ms)
    {
        ::kill(m_pid, SIGKILL);
        m_kill_at_ms = 0;
    }
}

bool child::done() const
{
    return m_reaped && !m_polling;
}

void kill_orphan(const std::string& pid_file)
{
    std::string text;
    if (!read_file(pid_file, text, {.missing_ok = true}, nullptr) || text.empty())
        return;
    ::unlink(pid_file.c_str());
    // "<pid> <program>": ended only while that pid still runs that program, never a pid another has taken since.
    const size_t sp = text.find(' ');
    const long pid = std::strtol(text.c_str(), nullptr, 10);
    if (pid <= 1 || sp == std::string::npos)
        return;
    std::string program = text.substr(sp + 1);
    while (!program.empty() && program.back() == '\n')
        program.pop_back();
    char exe[4096] = {};
    const ssize_t n = ::readlink(("/proc/" + std::to_string(pid) + "/exe").c_str(), exe, sizeof exe - 1);
    if (n > 0 && program == std::string_view(exe, static_cast<size_t>(n)))
        ::kill(static_cast<pid_t>(pid), SIGKILL);
}

}   // namespace socketley::proc
