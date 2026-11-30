#pragma once
// --databases: a database a line, `name key=value ...`, and the `console` line of who may use the admin console
// (plan 8.11).  A name the client asks for maps to the server's database and its pool's settings.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql
{

struct database_entry
{
    std::string name;          // what the client asks for; "*" for any
    std::string db;            // the server's database; "*" or empty: the name asked for
    int pool{-1};              // sql_instance::pool_mode, -1 for --pool
    uint32_t pool_size{0};     // 0 for --pool-size
    uint32_t max_client_conn{0};
    uint32_t idle_tx_timeout_s{0};
    std::string role;          // role=replica (P2)
    std::vector<std::pair<std::string, std::string>> other;   // the keys a later phase reads, kept as given
};

class databases
{
public:
    // False with `why` (its line) for a file that cannot be read; the caller keeps the old one.
    bool parse(std::string_view text, std::string& why);
    // The entry for `asked`: its own line, else the `*` line; none when the file names neither.
    const database_entry* find(std::string_view asked) const;
    bool console_user(std::string_view user) const;
    bool configured() const { return m_configured; }
    size_t size() const { return m_entries.size(); }

private:
    std::vector<database_entry> m_entries;
    std::vector<std::string> m_console;
    bool m_configured{false};
};

}   // namespace socketley::sql
