#pragma once
// A log line strangers can cause, said at once and then once a minute per key with how often it came since.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

#include "transparent_string.h"

namespace socketley
{

class said_once
{
public:
    explicit said_once(size_t cap = 256) : m_cap(cap) {}

    // Whether `key`'s line is said now, with how often it was held back since it last was in `since`. Past `cap` keys
    // within a minute every further key shares one line, so a flood of new keys, which forged sources are, is no
    // flood of lines.
    bool due(std::string_view key, int64_t now_s, uint64_t& since)
    {
        auto it = m_said.find(key);
        if (it == m_said.end())
        {
            if (m_said.size() >= m_cap && m_swept != now_s)
            {
                m_swept = now_s;
                std::erase_if(m_said, [&](const auto& kv) { return now_s - kv.second.first >= 60; });
            }
            it = m_said.size() >= m_cap ? m_said.try_emplace(std::string()).first : m_said.try_emplace(std::string(key)).first;
        }
        auto& [said, held] = it->second;
        if (said != 0 && now_s - said < 60)
        {
            ++held;
            return false;
        }
        since = held;
        said = now_s;
        held = 0;
        return true;
    }

private:
    size_t m_cap;
    int64_t m_swept{0};
    std::unordered_map<std::string, std::pair<int64_t, uint64_t>, string_hash, string_equal> m_said;
};

}   // namespace socketley
