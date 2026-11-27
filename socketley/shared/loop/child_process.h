#pragma once
// An outer program started from a runtime's loop: what the child gets planned before the fork, so the child makes
// only async-signal-safe calls before execve (its descriptors placed, everything from 3 closed, signals back to their
// defaults and unblocked, a memory limit and oom_score_adj, PR_SET_PDEATHSIG); its end heard through a pidfd the
// ring polls, or found by tick() without pidfds; stop() is SIGTERM and SIGKILL after a grace, never a blocking waitpid.
//
// The interface rtc's plan gives (rtc_P70.md 8.14, R18a), built first by mesh for resolvectl; the storage and ACME
// start sites move onto it with rtc's R18b and R18c.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <sys/types.h>

#include "event_loop.h"

namespace socketley::proc
{

struct plan
{
    std::string path;
    std::vector<std::string> argv, env;
    // Descriptors here the child's 0, 1 and 2 are; /dev/null for each that is -1.
    int fd_in = -1, fd_out = -1, fd_err = -1;
    // (descriptor here, its number in the child), each from 3 up.
    std::vector<std::pair<int, int>> keep;
    uint64_t memory_bytes = 0;
    int oom_score_adj = 0;
    bool die_with_parent = true;
    // Where the child's pid is written, so a worker that starts again can end what a dead one left (kill_orphan).
    std::string pid_file;
};

class child : public io_handler
{
public:
    // The child running, or null with `why`.
    static std::unique_ptr<child> start(event_loop& loop, const plan& p, std::string& why);
    ~child() override;
    child(const child&) = delete;
    child& operator=(const child&) = delete;

    // Its wait status once it has ended, called once.
    std::function<void(int status)> on_exit;
    // SIGTERM now, SIGKILL once `grace_ms` have passed without an end; the next tick()s see to it.
    void stop(int64_t grace_ms);
    // Reaps without blocking where no pidfd tells the ring, and sends the SIGKILL a stop's grace ran out for.
    void tick();
    pid_t pid() const { return m_pid; }
    // Ended and reaped, and nothing the ring holds names it: it may be freed.
    bool done() const;

    void on_cqe(struct io_uring_cqe* cqe) override;

private:
    explicit child(event_loop& loop) : m_loop(loop) {}
    void reap();

    event_loop& m_loop;
    pid_t m_pid{-1};
    int m_pidfd{-1};
    io_request m_req{};
    bool m_polling{false};
    bool m_reaped{false};
    int64_t m_kill_at_ms{0};
    std::string m_pid_file;
};

// A child a dead worker left, by the pid its file names, ended if it still runs that program; the file removed.
void kill_orphan(const std::string& pid_file);

}   // namespace socketley::proc
