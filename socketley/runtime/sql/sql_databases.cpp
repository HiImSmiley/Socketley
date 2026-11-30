#include "sql_databases.h"

#include <cstdlib>

#include "sql_instance.h"

namespace socketley::sql
{

namespace
{

std::string_view word(std::string_view& line)
{
    size_t i = 0;
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t'))
        ++i;
    line.remove_prefix(i);
    size_t j = 0;
    while (j < line.size() && line[j] != ' ' && line[j] != '\t')
        ++j;
    const std::string_view w = line.substr(0, j);
    line.remove_prefix(j);
    return w;
}

bool number(std::string_view v, uint32_t& out)
{
    const std::string s(v);
    char* end = nullptr;
    const unsigned long n = std::strtoul(s.c_str(), &end, 10);
    if (s.empty() || *end || n > 1000000)
        return false;
    out = static_cast<uint32_t>(n);
    return true;
}

}   // namespace

bool databases::parse(std::string_view text, std::string& why)
{
    m_entries.clear();
    m_console.clear();
    m_configured = true;
    int line_no = 0;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        ++line_no;
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        const std::string_view name = word(line);
        if (name.empty() || name.front() == '#')
            continue;
        const auto bad = [&](const std::string& w) {
            why = "line " + std::to_string(line_no) + ": " + w;
            return false;
        };
        if (name == "console")
        {
            for (std::string_view u = word(line); !u.empty(); u = word(line))
                m_console.emplace_back(u);
            continue;
        }
        database_entry e;
        e.name.assign(name);
        for (std::string_view kv = word(line); !kv.empty(); kv = word(line))
        {
            const size_t eq = kv.find('=');
            if (eq == std::string_view::npos || eq == 0)
                return bad("expected key=value, not " + std::string(kv));
            const std::string_view k = kv.substr(0, eq), v = kv.substr(eq + 1);
            if (k == "db")
                e.db.assign(v);
            else if (k == "pool")
            {
                sql_instance::pool_mode m{};
                if (!sql_instance::pool_of(v, m))
                    return bad("pool= takes session, transaction or statement");
                e.pool = static_cast<int>(m);
            }
            else if (k == "pool_size")
            {
                if (!number(v, e.pool_size) || e.pool_size == 0 || e.pool_size > 10000)
                    return bad("pool_size= takes 1 to 10000");
            }
            else if (k == "max_client_conn")
            {
                if (!number(v, e.max_client_conn))
                    return bad("max_client_conn= takes a number");
            }
            else if (k == "idle_tx_timeout")
            {
                if (!number(v, e.idle_tx_timeout_s))
                    return bad("idle_tx_timeout= takes seconds");
            }
            else if (k == "role")
            {
                if (v != "replica" && v != "primary")
                    return bad("role= takes replica or primary");
                e.role.assign(v);
            }
            else if (k == "min_pool" || k == "reserve_pool" || k == "reserve_after" || k == "max_db_connections" ||
                     k == "max_user_connections" || k == "roles" || k == "peer" || k == "consistency" ||
                     k == "shards" || k == "key" || k == "tables" || k == "reference" || k == "auth" ||
                     k == "max_lag" || k == "weight" || k == "replication")
                e.other.emplace_back(std::string(k), std::string(v));
            else
                return bad("unknown key " + std::string(k));
        }
        for (const auto& x : m_entries)
            if (x.name == e.name)
                return bad("database " + e.name + " is named twice");
        m_entries.push_back(std::move(e));
    }
    return true;
}

const database_entry* databases::find(std::string_view asked) const
{
    const database_entry* any = nullptr;
    for (const auto& e : m_entries)
    {
        if (e.name == asked)
            return &e;
        if (e.name == "*")
            any = &e;
    }
    return any;
}

bool databases::console_user(std::string_view user) const
{
    for (const auto& u : m_console)
        if (u == user)
            return true;
    return false;
}

}   // namespace socketley::sql
