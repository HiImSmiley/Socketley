#pragma once
// A batch of independent jobs spread over a few threads: run(n, fn) calls fn(i, lane) for every i below n, the caller
// working on them too, and returns once all are done; each lane is one thread, the caller's lane 0.
// Not hash_pool.h, which runs ordered streams of work on whichever thread is free and answers the loop later by an
// eventfd: this is fork-join inside one step of the loop, a few microseconds and no allocation a job, and its lane is
// the thread, so what belongs to a lane (an OpenSSL context) needs no lock. The workers sleep between batches on a
// condition variable.
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace socketley
{

class parallel_batch
{
public:
    // `lanes` threads in all, the caller's included; 1 runs everything on the caller.
    explicit parallel_batch(unsigned lanes) : m_lanes(std::max(1u, lanes))
    {
        for (unsigned l = 1; l < m_lanes; ++l)
            m_threads.emplace_back([this, l] { work(l); });
    }
    ~parallel_batch()
    {
        {
            std::lock_guard lk(m_mx);
            m_stop = true;
            ++m_epoch;
        }
        m_cv.notify_all();
        for (auto& t : m_threads)
            if (t.joinable())
                t.join();
    }
    parallel_batch(const parallel_batch&) = delete;
    parallel_batch& operator=(const parallel_batch&) = delete;

    unsigned lanes() const { return m_lanes; }

    // fn(i, lane) for every i in [0, n); below `min_parallel` jobs the caller does them alone.
    void run(size_t n, const std::function<void(size_t, unsigned)>& fn, size_t min_parallel = 8)
    {
        if (n == 0)
            return;
        if (m_lanes == 1 || n < min_parallel)
        {
            for (size_t i = 0; i < n; ++i)
                fn(i, 0);
            return;
        }
        {
            std::lock_guard lk(m_mx);
            m_fn = &fn;
            m_n = n;
            m_next.store(0, std::memory_order_relaxed);
            m_done.store(0, std::memory_order_relaxed);
            ++m_epoch;
        }
        m_cv.notify_all();
        take(0, &fn, n);
        // The batch is over once every job is done and no worker still holds it: one that took the batch late
        // must not see the next batch's jobs under this one's function.
        for (;;)
        {
            if (m_done.load(std::memory_order_acquire) >= n)
            {
                std::lock_guard lk(m_mx);
                if (m_active == 0)
                {
                    m_fn = nullptr;
                    return;
                }
            }
            std::this_thread::yield();
        }
    }

private:
    void take(unsigned lane, const std::function<void(size_t, unsigned)>* fn, size_t n)
    {
        for (size_t i; (i = m_next.fetch_add(1, std::memory_order_relaxed)) < n;)
        {
            (*fn)(i, lane);
            m_done.fetch_add(1, std::memory_order_release);
        }
    }

    void work(unsigned lane)
    {
        uint64_t seen = 0;
        for (;;)
        {
            const std::function<void(size_t, unsigned)>* fn = nullptr;
            size_t n = 0;
            {
                std::unique_lock lk(m_mx);
                m_cv.wait(lk, [&] { return m_epoch != seen; });
                seen = m_epoch;
                if (m_stop)
                    return;
                if (!m_fn)
                    continue;
                fn = m_fn;
                n = m_n;
                ++m_active;
            }
            take(lane, fn, n);
            std::lock_guard lk(m_mx);
            --m_active;
        }
    }

    unsigned m_lanes;
    std::vector<std::thread> m_threads;
    std::mutex m_mx;
    std::condition_variable m_cv;
    bool m_stop{false};
    uint64_t m_epoch{0};
    const std::function<void(size_t, unsigned)>* m_fn{nullptr};
    size_t m_n{0};
    std::atomic<size_t> m_next{0};
    std::atomic<size_t> m_done{0};
    unsigned m_active{0};
};

}   // namespace socketley
