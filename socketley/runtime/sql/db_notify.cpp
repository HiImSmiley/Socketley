#include "db_notify.h"

#include <algorithm>

namespace socketley::sql::db
{


bool notify_pending::notify(std::string_view channel, std::string_view payload, db_error& err)
{
    if (channel.empty())
    {
        err = db_error{"22023", "channel name cannot be empty"};
        return false;
    }
    if (channel.size() >= 64)
    {
        err = db_error{"22023", "channel name too long"};
        return false;
    }
    // Postgres' NOTIFY_PAYLOAD_MAX_LENGTH: a page less a name and the queue entry's header.
    if (payload.size() >= 8000)
    {
        err = db_error{"22023", "payload string too long"};
        return false;
    }
    const auto same = [&](const auto& n) { return n.first == channel && n.second == payload; };
    if (std::none_of(notes.begin(), notes.end(), same))
        notes.emplace_back(std::string(channel), std::string(payload));
    return true;
}

uint64_t notify_hub::attach(uint32_t pid, deliver d)
{
    const uint64_t id = m_next++;
    m_sessions[id] = listener{pid, std::move(d), {}};
    return id;
}

void notify_hub::detach(uint64_t session) { m_sessions.erase(session); }

void notify_hub::commit(uint64_t session, notify_pending& p)
{
    const auto self = m_sessions.find(session);
    if (self != m_sessions.end())
        for (const auto& [on, channel] : p.listens)
        {
            if (on)
                self->second.channels.insert(channel);
            else if (channel == "*")
                self->second.channels.clear();
            else
                self->second.channels.erase(channel);
        }
    const uint32_t pid = self != m_sessions.end() ? self->second.pid : 0;
    // Each listener in turn, the notifications in the order the transaction gave them.
    std::vector<std::pair<deliver*, notification>> out;
    for (const auto& [ch, payload] : p.notes)
        for (auto& [id, l] : m_sessions)
            if (l.channels.contains(ch))
                out.emplace_back(&l.d, notification{pid, ch, payload});
    p = notify_pending{};
    for (auto& [d, n] : out)
        if (*d)
            (*d)(n);
}

std::vector<std::string> notify_hub::channels(uint64_t session) const
{
    const auto it = m_sessions.find(session);
    if (it == m_sessions.end())
        return {};
    return {it->second.channels.begin(), it->second.channels.end()};
}

}   // namespace socketley::sql::db
