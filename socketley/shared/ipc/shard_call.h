#pragma once
// A runtime's requests to its sibling shards: the transport a shard calls them through, and the one that carries them
// on the worker's request channel.
//
// A sibling is the target `name#index`, which the channel resolves to the direct link the shard mesh built and
// otherwise to the daemon's relay, so a crossing is never lost for want of a link.
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#include "request_channel.h"
#include "shard_target.h"

namespace socketley::ipc
{

class shard_transport
{
public:
    virtual ~shard_transport() = default;

    // `cb` is called exactly once, with ok false when the sibling could not be
    // reached or did not answer, and otherwise with its reply.
    virtual void call(uint32_t peer, std::string payload,
                      std::function<void(bool ok, std::string_view reply)> cb) = 0;
    // The same for a request its sibling answers at once without asking anything itself (a broadcast of state): one
    // refused for want of room waits for it instead of failing, which cannot wait on itself.
    virtual void call_patiently(uint32_t peer, std::string payload,
                                std::function<void(bool ok, std::string_view reply)> cb)
    {
        call(peer, std::move(payload), std::move(cb));
    }
};

class channel_transport final : public shard_transport, public request_origin
{
public:
    channel_transport(request_channel* channel, std::string name)
        : m_channel(channel), m_name(std::move(name))
    {
    }

    // Requests still out are dropped unanswered here, since whoever asked has gone before this.
    ~channel_transport() override
    {
        if (m_channel)
            m_channel->drop_origin(this);
        m_pending.clear();
    }

    channel_transport(const channel_transport&)            = delete;
    channel_transport& operator=(const channel_transport&) = delete;

    // Nothing is told to this transport after this, which the channel is told
    // too because an origin is a bare pointer, and every request still out is
    // answered as failed so the work waiting on it can finish during the stop.
    void stop()
    {
        if (m_channel)
            m_channel->drop_origin(this);
        m_channel = nullptr;
        auto owed = std::move(m_pending);
        m_pending.clear();
        m_patient.clear();
        m_patient_waiting.clear();
        for (auto& [cookie, fn] : owed)
            fn(false, {});
    }

    void call(uint32_t peer, std::string payload,
              std::function<void(bool, std::string_view)> cb) override
    {
        if (!m_channel)
        {
            cb(false, {});
            return;
        }
        const uint64_t cookie = next_cookie();
        m_pending.emplace(cookie, std::move(cb));
        if (!m_channel->post(this, cookie, shard_target(m_name, peer), payload, request_class::client))
        {
            auto it = m_pending.find(cookie);
            auto fn = std::move(it->second);
            m_pending.erase(it);
            fn(false, {});
        }
    }

    // A request to another runtime of the daemon, by its name, answered as a shard's call is.
    void ask(const std::string& target, std::string payload, std::function<void(bool, std::string_view)> cb)
    {
        if (!m_channel)
        {
            cb(false, {});
            return;
        }
        const uint64_t cookie = next_cookie();
        m_pending.emplace(cookie, std::move(cb));
        if (!m_channel->post(this, cookie, target, payload, request_class::client))
        {
            auto it = m_pending.find(cookie);
            auto fn = std::move(it->second);
            m_pending.erase(it);
            fn(false, {});
        }
    }

    void call_patiently(uint32_t peer, std::string payload,
                        std::function<void(bool, std::string_view)> cb) override
    {
        if (!m_channel)
        {
            cb(false, {});
            return;
        }
        const uint64_t cookie = next_cookie();
        m_patient.emplace(cookie, patient{peer, std::move(payload)});
        m_pending.emplace(cookie, std::move(cb));
        if (!m_patient_waiting.empty() || patient_full() ||
            !m_channel->post(this, cookie, shard_target(m_name, peer), m_patient.at(cookie).payload,
                             request_class::client))
            wait_patiently(cookie);
    }

    void on_request_reply(uint64_t cookie, request_status status, std::string_view reply) override
    {
        auto it = m_pending.find(cookie);
        if (it == m_pending.end())
            return;
        // A broadcast refused for want of room waits for an answer to make some.
        if (status == request_status::overloaded && m_patient.contains(cookie))
        {
            wait_patiently(cookie);
            return;
        }
        auto fn = std::move(it->second);
        m_pending.erase(it);
        m_patient.erase(cookie);
        fn(status == request_status::ok, reply);
        resume_patient();
        if (m_on_answer)
            m_on_answer();
    }

    // How the transport is woken after a while, for a broadcast that waits with nothing of this transport out.
    using timer_fn = std::function<bool(std::chrono::milliseconds, std::function<void()>)>;
    void set_timer(timer_fn fn) { m_timer = std::move(fn); }

    size_t pending() const { return m_pending.size(); }
    // Told after each answer, when a request may have room again.
    void set_on_answer(std::function<void()> fn) { m_on_answer = std::move(fn); }

private:
    // One counter for the process, so a reply meant for a transport that has
    // gone is never taken for the answer to a request of the next one that
    // lands at the same address.
    static uint64_t next_cookie()
    {
        static uint64_t n = 0;
        return ++n;
    }

    request_channel* m_channel;
    std::string      m_name;
    std::unordered_map<uint64_t, std::function<void(bool, std::string_view)>> m_pending;
    // A patient request's peer and payload, kept to post it again; those refused for room, oldest first.
    struct patient
    {
        uint32_t    peer{0};
        std::string payload;
    };
    std::unordered_map<uint64_t, patient> m_patient;
    std::deque<uint64_t> m_patient_waiting;
    timer_fn m_timer;
    bool m_timer_armed{false};
    std::chrono::milliseconds m_patient_backoff{5};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};

    void wait_patiently(uint64_t cookie)
    {
        m_patient_waiting.push_back(cookie);
        // An answer of this transport wakes it; with none out, a short timer does.
        if (m_pending.size() > m_patient_waiting.size() || m_timer_armed || !m_timer)
            return;
        // From 5 ms, doubled while the table stays full of others' requests up to a second, so it is not a spin.
        std::weak_ptr<bool> alive = m_alive;
        m_timer_armed = m_timer(m_patient_backoff, [this, alive]()
        {
            if (alive.expired())
                return;
            m_timer_armed = false;
            const size_t before = m_patient_waiting.size();
            resume_patient();
            m_patient_backoff = m_patient_waiting.size() < before ? std::chrono::milliseconds(5)
                                : std::min(m_patient_backoff * 2, std::chrono::milliseconds(1000));
        });
    }

    // Broadcasts take at most three quarters of the table of requests awaiting an answer, so a request of work that
    // has begun always finds room.
    bool patient_full() const
    {
        return m_pending.size() - m_patient_waiting.size() >= request_channel::parked_bound() * 3 / 4;
    }

    // Waiting broadcasts posted again while there is room for them.
    void resume_patient()
    {
        while (!m_patient_waiting.empty() && m_channel && !patient_full())
        {
            const uint64_t cookie = m_patient_waiting.front();
            m_patient_waiting.pop_front();
            const auto it = m_patient.find(cookie);
            if (it == m_patient.end())
                continue;
            if (!m_channel->post(this, cookie, shard_target(m_name, it->second.peer), it->second.payload,
                                 request_class::client))
            {
                wait_patiently(cookie);
                return;
            }
        }
    }
    std::function<void()> m_on_answer;
};

}   // namespace socketley::ipc
