#pragma once
// A few helper threads that run the digests of a body, so a loop that moves
// bytes is not also the one core that hashes them.
//
// A caller submits work under a lane: the work of one lane runs in order, on one
// thread at a time, so a digest that is fed piece by piece is only ever touched
// by one thread at a time.  Any thread that is free takes the next lane with work
// waiting, one piece at a time: a lane is not bound to a thread, so a lane busy
// with one connection's frames never holds up another's digest while a thread
// idles.  (Bound by lane % threads, one thread of three carried a connection's
// AES and its third of a 10 GiB file's MD5, and the commit waited 5.7 s on it
// while the other two had finished: share_P76 W2.)  When a piece of work is done its completion is queued for
// the loop, and an eventfd says so: the loop reads that descriptor through its
// ring and calls drain(), which runs the completions on the loop's own thread.
// Nothing here touches the loop from a helper thread but the eventfd write.
//
// The threads are started by the first submission, so a runtime that never
// receives a large body has none, and they end in stop().
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <pthread.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "backlog_gate.h"
#include "file_io.h"
#include "eventfd_wake.h"

namespace socketley
{

class hash_pool
{
public:
    using work       = std::function<void()>;
    using completion = std::function<void()>;

    // Zero threads means nothing is ever queued: enabled() is false and
    // submit() runs the work and its completion in line, until stop().
    explicit hash_pool(unsigned threads) : m_threads(threads), m_strands(threads ? threads * strands_per_thread : 0)
    {
        if (threads)
            m_wake = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (m_wake < 0)
        {
            m_threads = 0;
            m_strands.clear();
        }
    }

    ~hash_pool()
    {
        stop();
        if (m_wake >= 0)
            ::close(m_wake);
    }

    hash_pool(const hash_pool&)            = delete;
    hash_pool& operator=(const hash_pool&) = delete;

    bool     enabled() const { return m_threads != 0 && !m_stopped; }
    unsigned threads() const { return m_threads; }

    // The name its threads show in /proc and top -H, at most 15 characters, set before the first submission.
    void name(std::string_view n) { m_name.assign(n.substr(0, 15)); }

    // Waits for the eventfd on the loop's ring, through `io`, and drains the
    // completions when it fires.  False means the read could not be queued and
    // the pool must not be used.
    bool attach(file_io& io)
    {
        m_io = &io;
        if (!enabled())
            return true;
        return arm();
    }

    // The descriptor that becomes readable when completions are waiting.
    int wake_fd() const { return m_wake; }

    // Hands the descriptor to a caller that closes it through its loop, which
    // is how an outstanding read on it is cancelled; call after stop().
    int release_wake_fd()
    {
        const int fd = m_wake;
        m_wake = -1;
        return fd;
    }

    // Stops the threads and hands the descriptor to `loop` to close, which cancels the read waiting on it; the
    // teardown every owner does.
    template <class Loop>
    void retire(Loop& loop)
    {
        stop();
        if (const int fd = release_wake_fd(); fd >= 0)
            loop.close_fd(fd);
    }

    // How many pieces of work have been handed over, for a test to tell that the pool was used.
    uint64_t submitted() const { return m_submitted; }

    // A lane number for a new stream, spread over the threads.
    uint32_t next_lane() { return m_next_lane++; }

    // Runs `w` on the lane's thread after the work submitted before it, then
    // queues `done` for drain().  Called from the loop's thread only.
    void submit(uint32_t lane_no, work w, completion done)
    {
        if (m_stopped)
            return;
        if (m_threads == 0)
        {
            w();
            done();
            return;
        }
        if (!m_started)
            start();
        // A re-arm that found the ring full is tried again here.
        if (m_need_arm && m_io)
            arm();
        ++m_submitted;
        const uint32_t sn = lane_no % static_cast<uint32_t>(m_strands.size());
        bool wake_one = false;
        {
            std::lock_guard<std::mutex> g(m_mu);
            strand& st = m_strands[sn];
            st.q.push_back({std::move(w), std::move(done)});
            // A strand that is waiting or running already is taken up again when its piece is done.
            if (!st.active)
            {
                st.active = true;
                m_ready.push_back(sn);
                wake_one = true;
            }
        }
        if (wake_one)
            m_cv.notify_one();
    }

    // submit(), unless the lane has `cap` pieces waiting or running already: then false, nothing queued, and the
    // caller holds its producer back until a completion of that lane has run (a reader of a file feeding a digest, a
    // copy of a file range by range). One warning per stall, as backlog_gate gives it. Called from the loop's thread.
    bool try_submit(uint32_t lane_no, size_t cap, work w, completion done)
    {
        if (m_stopped)
            return false;
        if (m_threads != 0)
        {
            const uint32_t sn = lane_no % static_cast<uint32_t>(m_strands.size());
            size_t pending = 0;
            {
                std::lock_guard<std::mutex> g(m_mu);
                pending = m_strands[sn].q.size() + (m_strands[sn].active ? 1 : 0);
            }
            if (!m_capped.admit(pending, 1, cap, "hash pool: a lane is at its cap; its producer waits",
                                "piece(s) were held back"))
                return false;
        }
        submit(lane_no, std::move(w), std::move(done));
        return true;
    }

    // How many pieces the lane has waiting, its running one counted (and one more while the strand waits for a thread):
    // what try_submit compares with the cap.
    size_t lane_backlog(uint32_t lane_no)
    {
        if (m_threads == 0)
            return 0;
        std::lock_guard<std::mutex> g(m_mu);
        const strand& st = m_strands[lane_no % static_cast<uint32_t>(m_strands.size())];
        return st.q.size() + (st.active ? 1 : 0);
    }

    // Queues `done` for drain() from any thread, for work that finishes what other work was submitted for.
    void post_done(completion done)
    {
        {
            std::lock_guard<std::mutex> g(m_done_mu);
            m_done.push_back(std::move(done));
        }
        wake();
    }

    // Runs the completions that are waiting, on the calling thread.
    void drain()
    {
        // Before the swap, so a completion queued after it writes the
        // descriptor again and is not left waiting for a wake-up that never comes.
        m_wake_pending.store(false, std::memory_order_seq_cst);
        std::vector<completion> ready;
        {
            std::lock_guard<std::mutex> g(m_done_mu);
            ready.swap(m_done);
        }
        for (completion& c : ready)
            c();
    }

    // Ends the threads, discarding whatever was queued; completions that had
    // not been drained never run.  Idempotent.
    // stop() once every piece already handed over has run, so what an owner answered for (a log line, a record)
    // reaches the disk before it goes; the completions are not run.
    void stop_after_work()
    {
        {
            std::lock_guard<std::mutex> g(m_mu);
            m_drain = true;
        }
        stop();
    }
    void stop()
    {
        if (m_stopped)
            return;
        m_stopped = true;
        {
            std::lock_guard<std::mutex> g(m_mu);
            m_quit = true;
        }
        m_cv.notify_all();
        for (std::thread& t : m_th)
            if (t.joinable())
                t.join();
        for (strand& st : m_strands)
            st.q.clear();
        m_ready.clear();
        std::lock_guard<std::mutex> g(m_done_mu);
        m_done.clear();
    }

private:
    struct item
    {
        work       w;
        completion done;
    };

    // A lane's queue, `active` while it is in the ready queue or one thread runs its piece: never two at once.
    struct strand
    {
        std::deque<item> q;
        bool             active{false};
    };
    // Lanes past this many per thread share a strand, which only puts them in one order.
    static constexpr unsigned strands_per_thread = 16;

    bool arm()
    {
        m_need_arm = false;
        const bool queued = m_io->pread(m_wake, reinterpret_cast<char*>(&m_wake_buf), sizeof m_wake_buf, 0,
            [this](int64_t r)
            {
                if (r < 0 || m_stopped)
                    return;
                drain();
                if (!arm())
                    m_need_arm = true;
            });
        if (!queued)
            m_need_arm = true;
        return queued;
    }

    void start()
    {
        m_started = true;
        for (unsigned i = 0; i < m_threads; ++i)
        {
            m_th.emplace_back([this] { run(); });
            if (!m_name.empty())
                ::pthread_setname_np(m_th.back().native_handle(), m_name.c_str());
        }
    }

    // One piece of the first ready strand, its completion queued, then the strand back at the end of the ready queue
    // while it has more: strands take turns, and each runs in order.
    void run()
    {
        for (;;)
        {
            item it;
            uint32_t sn = 0;
            {
                std::unique_lock<std::mutex> g(m_mu);
                m_cv.wait(g, [&] { return m_quit || !m_ready.empty(); });
                if (m_quit && (!m_drain || m_ready.empty()))
                    return;
                sn = m_ready.front();
                m_ready.pop_front();
                it = std::move(m_strands[sn].q.front());
                m_strands[sn].q.pop_front();
            }
            it.w();
            post_done(std::move(it.done));
            bool more = false;
            {
                std::lock_guard<std::mutex> g(m_mu);
                strand& st = m_strands[sn];
                if (st.q.empty())
                    st.active = false;
                else
                {
                    m_ready.push_back(sn);
                    more = true;
                }
            }
            if (more)
                m_cv.notify_one();
        }
    }

    void wake()
    {
        if (!m_wake_pending.exchange(true, std::memory_order_seq_cst))
        {
            eventfd_bump(m_wake);
        }
    }

    unsigned                m_threads{0};
    std::vector<strand>     m_strands;
    std::deque<uint32_t>    m_ready;
    std::mutex              m_mu;
    std::condition_variable m_cv;
    bool                    m_quit{false};
    bool                    m_drain{false};
    std::vector<std::thread> m_th;
    std::string             m_name;
    int                     m_wake{-1};
    bool                    m_started{false};
    bool                    m_stopped{false};
    uint32_t                m_next_lane{0};
    uint64_t                m_submitted{0};
    backlog_gate            m_capped;
    std::mutex              m_done_mu;
    std::vector<completion> m_done;
    std::atomic<bool>       m_wake_pending{false};
    file_io*                m_io{nullptr};
    uint64_t                m_wake_buf{0};
    bool                    m_need_arm{false};
};

}   // namespace socketley
