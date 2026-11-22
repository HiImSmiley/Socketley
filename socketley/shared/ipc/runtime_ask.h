#pragma once
// A runtime's questions to another runtime of the daemon by name, each answered once to the function given with it:
// the request channel's post with a cookie per question, for a runtime that has no other reason to be an origin.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "request_channel.h"

namespace socketley
{

class runtime_asker : public request_origin
{
public:
    using answer_fn = std::function<void(request_status, std::string_view)>;

    runtime_asker(request_channel& channel, std::string from) : m_channel(channel), m_from(std::move(from)) {}
    ~runtime_asker() override { m_channel.drop_origin(this); }
    runtime_asker(const runtime_asker&) = delete;
    runtime_asker& operator=(const runtime_asker&) = delete;

    // False where the channel would not take it, and `answer` is then never called.
    bool ask(std::string_view target, std::string payload, answer_fn answer,
             request_class cls = request_class::background)
    {
        const uint64_t cookie = ++m_next;
        m_waiting.emplace(cookie, std::move(answer));
        if (!m_channel.post_owned(this, cookie, target, std::move(payload), cls))
        {
            m_waiting.erase(cookie);
            return false;
        }
        return true;
    }

    void on_request_reply(uint64_t cookie, request_status st, std::string_view reply) override
    {
        const auto it = m_waiting.find(cookie);
        if (it == m_waiting.end())
            return;
        answer_fn fn = std::move(it->second);
        m_waiting.erase(it);
        fn(st, reply);
    }
    std::string_view request_from() const override { return m_from; }

private:
    request_channel& m_channel;
    std::string m_from;
    uint64_t m_next{0};
    std::unordered_map<uint64_t, answer_fn> m_waiting;
};

}   // namespace socketley
