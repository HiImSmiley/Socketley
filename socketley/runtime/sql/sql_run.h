#pragma once
// What a sql runtime runs on its worker: the listeners, the client and server connections and the pools.
#include <cstdint>
#include <string>
#include <string_view>

#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"

class sql_instance;

namespace socketley::sql
{

class sql_run : public io_handler
{
public:
    sql_run(sql_instance& owner, event_loop& loop);
    ~sql_run() override;
    sql_run(const sql_run&) = delete;
    sql_run& operator=(const sql_run&) = delete;

    bool start(std::string& why);
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool drained() const;
    // No new work from here; the ring's completions still owed are taken until drained().
    void stop();

    size_t conn_count() const { return m_clients; }
    std::string stats() const;
    // A call of socketley.sql or of a sibling shard; false for a payload that is not one.
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload);

private:
    struct listener
    {
        int fd{-1};
        io_request req{};
        bool pending{false};
    };

    void arm_accept(listener& l);
    void accept_done(listener& l, struct io_uring_cqe* cqe);

    sql_instance& m_owner;
    event_loop& m_loop;
    listener m_listen4, m_listen6;
    bool m_stopped{false};
    size_t m_clients{0};
    uint64_t m_accepted{0}, m_refused{0};
};

}   // namespace socketley::sql
