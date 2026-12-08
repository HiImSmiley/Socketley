#pragma once
// A --scrape line that names a database: one round of queries a scrape over sql_client, written as the Prometheus
// text postgres_exporter or mysqld_exporter would answer, so their Grafana dashboards read it unchanged.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../../shared/sql/sql_client.h"

class event_loop;

namespace socketley::metrics
{

struct db_target
{
    sql::target server;
    // The line's own queries from query=: a name and its statement, numeric columns gauges, the others labels.
    std::vector<std::pair<std::string, std::string>> queries;
    // host:port, or the socket's path, as postgres_exporter's `server` label says it.
    std::string address;

    bool operator==(const db_target& o) const
    {
        return server.p == o.server.p && server.host_or_path == o.server.host_or_path && server.port == o.server.port &&
               server.user == o.server.user && server.db == o.server.db && server.password == o.server.password &&
               server.tls == o.server.tls && queries == o.queries;
    }
};

// postgres://user@host[:port][/db][?sslmode=disable|prefer|require|verify-full][&host=/socket/dir] or
// mysql://user@host[:port][/db][?...]; false with `why`.  A password in the url is refused: it goes in credentials=.
bool parse_db_url(std::string_view url, db_target& out, std::string& why);
// `name SQL` a line, `#` a comment; false with `why`.
bool parse_db_queries(std::string_view text, std::vector<std::pair<std::string, std::string>>& out, std::string& why);

// The round's text and, when the server did not answer, why; pg_up or mysql_up then says 0.
using db_done = std::function<void(std::string body, std::string why)>;

class db_scrape
{
public:
    db_scrape(event_loop& loop, db_target t);
    ~db_scrape();
    db_scrape(const db_scrape&) = delete;
    db_scrape& operator=(const db_scrape&) = delete;

    // One round on the connection kept from the last, a new one when that one is gone.
    void run(uint32_t timeout_ms, db_done done);
    // Ends the round and the connection; `done` is not called after.
    void stop();
    // Once the connection stop() ended is freed, which waits for what the ring owes it.
    bool drained() const { return m_ending.expired(); }

    struct round;

private:
    void end_round();

    event_loop& m_loop;
    db_target m_t;
    std::unique_ptr<sql::sql_client> m_client;
    std::weak_ptr<const void> m_ending;
    std::shared_ptr<round> m_round;
    uint64_t m_rounds{0};
    // The connection failed or a round was cut off: the next round opens a new one.
    bool m_drop{false};
};

}   // namespace socketley::metrics
