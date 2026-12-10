#pragma once
// LANGUAGE lua (plan 6.10): the functions CREATE FUNCTION made in Lua, each compiled once into a sandbox of the
// runtime's own (lua_sandbox: base, string, table and math, no file, network, ffi or socketley.*) and called per row
// under the statement's deadline; DO, procedures and AFTER triggers run as coroutines whose sql.query and sql.exec
// yield their statements to the session.  One per process, shared by its databases' engines.
#ifndef SOCKETLEY_NO_LUA

#include <unordered_map>

#include "db_catalog.h"
#include "db_txn.h"
#include "../../shared/lua/lua_sandbox.h"

namespace socketley::sql
{

class sql_lua_fn final : public db::routine_runner
{
public:
    // What one call may allocate beyond what the state holds when it begins.
    static constexpr int64_t heap_max = int64_t{256} << 20;

    bool check(const db::function_desc& f, db::db_error& err) override;
    bool call(const db::function_desc& f, db::eval_context& cx, std::span<const db::datum> args,
              std::span<const bool> nulls, db::datum& out, bool& out_null, db::db_error& err) override;
    bool call_batch(const db::function_desc& f, db::eval_context& cx, std::span<const db::datum* const> args,
                    std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, db::datum* out,
                    uint64_t* out_nulls, size_t& done, db::db_error& err, bool& had) override;
    bool call_rows(const db::function_desc& f, db::eval_context& cx, std::span<const db::datum> args,
                   std::span<const bool> nulls, std::span<const std::string> names,
                   std::span<const db::type_ref> cols, std::vector<db::datum>& values, std::vector<bool>& out_nulls,
                   db::db_error& err) override;
    bool call_trigger(const db::function_desc& f, db::eval_context& cx, const db::trigger_args& t,
                      std::vector<db::datum>& row, std::vector<bool>& nulls, bool& skip, db::db_error& err) override;
    std::unique_ptr<db::routine_task> start_block(std::string_view language, std::string_view code,
                                                  db::db_error& err) override;
    std::unique_ptr<db::routine_task> start_trigger(const db::function_desc& f, db::eval_context& cx,
                                                    const db::trigger_args& t, db::db_error& err) override;
    std::unique_ptr<db::routine_task> start_call(const db::function_desc& f, db::eval_context& cx,
                                                 std::span<const db::datum> args, std::span<const bool> nulls,
                                                 db::db_error& err) override;
    db::routine_step resume(db::routine_task& t, db::eval_context& cx, const db::routine_answer* answer,
                            db::routine_ask& ask, db::db_error& err) override;
    bool results(db::routine_task& t, db::eval_context& cx, std::span<const std::string> names,
                 std::span<const db::type_ref> cols, std::vector<db::datum>& values, std::vector<bool>& nulls,
                 db::db_error& err) override;

    // sql.query and sql.exec: the ask of the task running now, which yields with it; an error where none runs.
    static int lua_ask(lua_State* L);

    // LANGUAGE luau's require("ffi"), from the runtime's --lua-ffi, set before its first call.
    void set_ffi(bool on) { m_ffi = on; }

private:
    // The state of a language, lua's sandbox or luau's, opened on its first use.
    lua_sandbox& box(std::string_view language);
    // The function `f` and its arguments pushed above `top`; false with the compiler's error.
    bool push_call(const db::function_desc& f, db::eval_context& cx, std::span<const db::datum> args,
                   std::span<const bool> nulls, int& top, db::db_error& err);
    // The function and its `nargs` arguments on the stack run under the deadline and the heap bound, its one result
    // left above `top`; false with the stack back at `top`.
    bool run(lua_sandbox& b, db::eval_context& cx, int nargs, int top, db::db_error& err);
    // The function `f`'s body as a Lua function, compiled on its first call; false with 42P13 and Lua's words.
    bool compile(const db::function_desc& f, sol::protected_function& out, db::db_error& err);
    // The function and its arguments on the stack above `top` moved onto a thread of their own, a task of them.
    std::unique_ptr<db::routine_task> make_task(lua_sandbox& b, int top, int nargs);
    // A Lua error's message as the SQL error it is: out of memory, a deadline, a refused ask, or 38000.
    db::db_error lua_failure(db::eval_context& cx, std::string msg);
    // The deadline left to a call or a resume, in milliseconds.
    static uint32_t limit_ms(const db::eval_context& cx);
    // A trigger's table, `old` and `new` pushed: its function's three arguments.
    void push_trigger(lua_State* L, db::eval_context& cx, const db::trigger_args& t);

    struct task;
    task* m_running{nullptr};          // the task a resume runs now, which sql.* may yield
    db::routine_ask* m_ask{nullptr};   // where that resume's ask goes

    bool m_open[2]{};
    bool m_ffi{false};
    lua_sandbox m_box[2];   // lua's, luau's
    // By the function's description, which db::routine_info keeps for the process, one per version of a function.
    std::unordered_map<const db::function_desc*, sol::protected_function> m_fns;
};

}   // namespace socketley::sql

#endif
