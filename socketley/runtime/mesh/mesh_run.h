#pragma once
// What a mesh runtime runs, in either mode: the instance holds one and retires it through retired_runs.
#include <cstdint>
#include <string>
#include <string_view>

#include "../../shared/loop/event_loop.h"

class mesh_instance;

namespace socketley::mesh
{

class mesh_run : public io_handler
{
public:
    ~mesh_run() override = default;
    virtual bool start(std::string& why) = 0;
    virtual void stop() = 0;
    virtual bool drained() const = 0;
    virtual void on_loop_turn() = 0;
    virtual size_t conn_count() const = 0;
    virtual std::string stats() const = 0;
    // A verb the daemon passes on, answered with complete_deferred(ticket, ...): `0\n<text>` done, `1\n<why>` refused.
    virtual void call(uint64_t ticket, std::string_view verb_and_args) = 0;
    // A sibling shard's message, which only a relay sends.
    virtual void shard_note(std::string_view) {}
};

// <state>/mesh/<name>/, made this user's alone.
std::string state_dir(std::string_view runtime);

}   // namespace socketley::mesh
