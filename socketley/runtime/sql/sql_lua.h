#pragma once
// What a script does in a sql runtime: on_query decides a statement (refuse, route, deadline, log), cached by the
// statement's normalized text with who sends it; on_connect and on_auth decide a connection and a sign-in.  Each
// runs on a coroutine under the script's callback_timeout_ms; one that waits decides from when it answers.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "sql_rules.h"
#include "../../shared/util/transparent_string.h"

class sql_instance;

namespace socketley::sql
{

// What on_query is shown.
struct query_ask
{
    uint64_t fingerprint{0};
    std::string_view text, normalized, kind, tables, user, database, application, client, hint;
    bool in_tx{false};
};

class sql_lua
{
public:
    explicit sql_lua(sql_instance& owner) : m_owner(owner) {}

    bool wants_query() const;
    bool wants_connect() const;
    bool wants_auth() const;

    // The hook's word on one statement: from the cache when it decided this text for these before and did not ask
    // per_call, else now; one that waits or fails decides by `on_error_refuse`.
    verdict query(const query_ask& q, bool on_error_refuse);
    // false refuses the connection; a hook that waits or fails lets it in.
    bool connect(std::string_view address, bool local, bool tls);
    // `done(allowed)`: true or false is the hook's, nil keeps `allowed` as the sign-in decided.
    void auth(std::string_view user, std::string_view method, std::string_view address, bool allowed,
              std::function<void(bool)> done);
    void forget() { m_cache.clear(); }
    uint64_t calls() const { return m_calls; }
    uint64_t cached() const { return m_cached; }
    uint64_t errors() const { return m_errors; }

private:
    sql_instance& m_owner;
    // Keyed by the normalized text, the user, the database and the application whole (never the fingerprint).
    std::unordered_map<std::string, verdict, string_hash, string_equal> m_cache;
    uint64_t m_calls{0}, m_cached{0}, m_errors{0};
};

}   // namespace socketley::sql
