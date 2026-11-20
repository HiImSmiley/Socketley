#pragma once
// A thread of a runtime's own for the slow work a script's call hands it (a password's hash, a DNS question), and
// the loop's end of it: the call's coroutine waits, the work runs there, and its answer settles the call on the loop.
#ifndef SOCKETLEY_NO_LUA

#include <functional>
#include <vector>

#include "../loop/event_loop.h"
#include "../loop/file_io.h"
#include "../loop/hash_pool.h"

// A thread a script's calls do slow work on, and the loop's end of it, freed only once the ring owes it nothing: a
// call that waits hands its work here and is settled on the loop when it is done.
class lua_lane final : public io_handler
{
public:
    // Jobs of one runtime under way at once, past which a call is made on the spot.
    static constexpr size_t max_jobs = 64;

    lua_lane(event_loop& loop, const char* name) : m_loop(loop), m_fio(loop, this)
    {
        reap(loop);
        m_pool.name(name);
        if (!m_pool.attach(m_fio))
            m_pool.stop();
    }

    ~lua_lane() override { m_loop.deregister_owner(this); }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (req && socketley::file_io::owns_type(req->type))
            m_fio.on_cqe(cqe);
    }

    // Whether a job given now goes to the thread, so its answer comes on a later turn and never under the call.
    bool takes() const { return m_pool.enabled() && m_jobs < max_jobs && !m_retired; }

    // `work` on the thread, then `done` on the loop unless the lane was cancelled meanwhile.
    void submit(std::function<void()> work, std::function<void()> done)
    {
        ++m_jobs;
        const uint64_t epoch = m_epoch;
        m_pool.submit(0, std::move(work), [this, epoch, done = std::move(done)] {
            --m_jobs;
            if (epoch == m_epoch && !m_retired)
                done();
        });
    }

    void cancel() { ++m_epoch; }

    // Let go by its client: freed now when the ring owes it nothing, and by a later lane's reap otherwise.
    void retire()
    {
        m_retired = true;
        m_pool.retire(m_loop);
        if (m_loop.owner_inflight(this) == 0)
            delete this;
        else
            graveyard().push_back(this);
    }

private:
    static std::vector<lua_lane*>& graveyard()
    {
        // Never destroyed, so a lane still owed a completion at exit is not freed under the ring.
        static auto* g = new std::vector<lua_lane*>();
        return *g;
    }

    static void reap(event_loop& loop)
    {
        std::erase_if(graveyard(), [&](lua_lane* l) {
            if (&l->m_loop != &loop || loop.owner_inflight(l) != 0)
                return false;
            delete l;
            return true;
        });
    }

    event_loop& m_loop;
    socketley::file_io m_fio;
    socketley::hash_pool m_pool{1};
    size_t m_jobs{0};
    uint64_t m_epoch{0};
    bool m_retired{false};
};

#endif // SOCKETLEY_NO_LUA
