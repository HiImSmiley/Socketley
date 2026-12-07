#pragma once

#include <memory>
#include <string>
#include <string_view>

#include "../util/logging.h"
#include "retired_runs.h"

class event_loop;

namespace socketley
{

// A runtime instance's run: made and started on the worker's loop at setup, retired at teardown and freed once the
// ring owes it nothing, and given each loop turn. What every instance that keeps a `Run` beside itself wrote out.
template <class Run>
class run_holder
{
public:
    // A run made for `owner` on `loop` and started; one that does not start is said ("<kind> <name>: why") and
    // retired, and false comes back.
    template <class Owner>
    bool setup(const char* kind, Owner& owner, event_loop& loop)
    {
        auto run = std::make_unique<Run>(owner, loop);
        std::string why;
        if (!run->start(why))
        {
            LOG_ERROR((std::string(kind) + " " + std::string(owner.get_name()) + ": " + why).c_str());
            owner.note_start_failure(std::string(kind) + " " + std::string(owner.get_name()) + ": " + why);
            m_graveyard.retire(std::move(run));
            return false;
        }
        m_run = std::move(run);
        return true;
    }

    // The same for a run the caller made, where `Run` is the base of the kinds an instance may hold (a mesh's
    // coordination or node).
    bool setup(const char* kind, std::string_view name, std::unique_ptr<Run> run)
    {
        std::string why;
        if (!run->start(why))
        {
            LOG_ERROR((std::string(kind) + " " + std::string(name) + ": " + why).c_str());
            m_graveyard.retire(std::move(run));
            return false;
        }
        m_run = std::move(run);
        return true;
    }

    // Stopped now; freed once the ring has given back everything it owes the run.
    void teardown() { m_graveyard.retire(std::move(m_run)); }

    // True once every run torn down has been freed.
    bool drained() { return m_graveyard.drain(); }

    void on_loop_turn()
    {
        m_graveyard.reap();
        if (m_run)
            m_run->on_loop_turn();
    }

    Run* get() const { return m_run.get(); }
    Run* operator->() const { return m_run.get(); }
    explicit operator bool() const { return m_run != nullptr; }

private:
    std::unique_ptr<Run> m_run;
    retired_runs<Run> m_graveyard;
};

} // namespace socketley
