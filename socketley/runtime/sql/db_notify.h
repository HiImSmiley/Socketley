#pragma once
// LISTEN, UNLISTEN and NOTIFY (plan sqldb_P61 6.8): a transaction's notifications and listen changes held until its
// commit, then handed to the listening sessions in commit order -- the same channel and payload once per
// transaction, as Postgres folds them; a rolled back transaction gives none and changes nothing.
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "db_txn.h"

namespace socketley::sql::db
{

struct notification
{
    uint32_t sender_pid{0};
    std::string channel, payload;
};

// What a transaction did with notifications, applied by notify_hub::commit.
struct notify_pending
{
    std::vector<std::pair<std::string, std::string>> notes;   // in the order given, each pair once
    std::vector<std::pair<bool, std::string>> listens;         // LISTEN (true) or UNLISTEN (false); "*" for all
    bool empty() const { return notes.empty() && listens.empty(); }
    // NOTIFY channel, payload: 22023 for an empty channel or a payload past 7999 bytes, as Postgres refuses them.
    bool notify(std::string_view channel, std::string_view payload, db_error& err);
    void listen(std::string_view channel) { listens.emplace_back(true, std::string(channel)); }
    void unlisten(std::string_view channel) { listens.emplace_back(false, std::string(channel)); }
};

class notify_hub
{
public:
    using deliver = std::function<void(const notification&)>;
    // A session, which notifications reach through `d` (it sends them when it is outside a transaction).
    uint64_t attach(uint32_t pid, deliver d);
    void detach(uint64_t session);
    // A transaction of `session` committed: its listen changes first, then its notifications to every session
    // listening on their channels (the sender too, when it listens).
    void commit(uint64_t session, notify_pending& p);
    // pg_listening_channels(), in name order.
    std::vector<std::string> channels(uint64_t session) const;
    size_t sessions() const { return m_sessions.size(); }

private:
    struct listener
    {
        uint32_t pid{0};
        deliver d;
        std::set<std::string> channels;
    };
    std::map<uint64_t, listener> m_sessions;
    uint64_t m_next{1};
};

}   // namespace socketley::sql::db
