#pragma once
// One request to each of a runtime's sibling shards at once, answered sibling by sibling and once all have answered.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "shard_call.h"

namespace socketley::ipc
{

// A request made by `make` to each of `count` shards in `mask` but `self`, patiently (call_patiently) or not: `one` is
// told each answer as it comes, ok false for a sibling that could not be reached or did not answer, which is the
// caller's to count as a failure of the whole or to go on without; `done` once after the last, at once when there is
// no sibling.  Nothing is told after `alive` is false.
inline void each_peer(shard_transport& t, uint32_t self, uint32_t count, uint64_t mask,
                      const std::function<std::string(uint32_t peer)>& make,
                      std::function<void(uint32_t peer, bool ok, std::string_view reply)> one, std::function<void()> done,
                      std::shared_ptr<bool> alive, bool patiently = true)
{
    struct state
    {
        size_t pending{0};
        std::function<void(uint32_t, bool, std::string_view)> one;
        std::function<void()> done;
    };
    auto s = std::make_shared<state>();
    s->one = std::move(one);
    s->done = std::move(done);
    std::vector<uint32_t> peers;
    for (uint32_t j = 0; j < count && j < 64; ++j)
        if (j != self && (mask >> j & 1u))
            peers.push_back(j);
    if (peers.empty())
    {
        s->done();
        return;
    }
    s->pending = peers.size();
    for (const uint32_t j : peers)
    {
        auto cb = [alive, s, j](bool ok, std::string_view reply) {
            if (alive && !*alive)
                return;
            s->one(j, ok, reply);
            if (--s->pending == 0)
                s->done();
        };
        if (patiently)
            t.call_patiently(j, make(j), std::move(cb));
        else
            t.call(j, make(j), std::move(cb));
    }
}

}   // namespace socketley::ipc
