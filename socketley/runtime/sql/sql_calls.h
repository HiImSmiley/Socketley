#pragma once
// One socketley.sql call as the runtime runs it (sql_calls.cpp).
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "sql_session.h"
#include "../../shared/sql/pg_server.h"

namespace socketley::sql
{

class sql_run;

// One call: its statements, in one session, a batch inside BEGIN and COMMIT.
struct core_call final : pg::result_sink
{
    explicit core_call(sql_run& r) : run(r) {}
    sql_run& run;
    uint64_t ticket{0};
    struct stmt
    {
        std::string sql;
        std::vector<std::string> params;
        std::vector<char> nulls;
    };
    std::vector<stmt> stmts;
    bool batch{false}, rows_wanted{true};
    uint8_t phase{0};             // 0 BEGIN, 1 the statements, 2 COMMIT or ROLLBACK, 3 done
    size_t at{0};
    uint32_t max_rows{10000};
    std::unique_ptr<sql_session> session;
    bool failed{false};
    std::string code, message, tag;
    uint64_t count{0};
    std::vector<pg::column> cols;
    std::string rows;
    size_t row_count{0};

    void columns(std::span<const pg::column> c) override { cols.assign(c.begin(), c.end()); }
    void row(std::span<const pg::text_value> values) override;
    void complete(std::string_view t) override;
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error& e) override
    {
        if (failed)
            return;
        failed = true;
        code = e.sqlstate;
        message = e.message;
    }
    void copy_in(uint16_t, bool) override;
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override;
};

}   // namespace socketley::sql
