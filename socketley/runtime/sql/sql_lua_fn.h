#pragma once
// LANGUAGE lua (plan 6.10): the functions CREATE FUNCTION made in Lua, each compiled once into a sandbox of the
// runtime's own (lua_sandbox: base, string, table and math, no file, network, ffi or socketley.*) and called per row
// under the statement's deadline.  One per process, shared by its databases' engines.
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
    bool call_rows(const db::function_desc& f, db::eval_context& cx, std::span<const db::datum> args,
                   std::span<const bool> nulls, std::span<const std::string> names,
                   std::span<const db::type_ref> cols, std::vector<db::datum>& values, std::vector<bool>& out_nulls,
                   db::db_error& err) override;
    bool run_block(std::string_view code, db::eval_context& cx, db::db_error& err) override;
    bool call_trigger(const db::function_desc& f, db::eval_context& cx, const db::trigger_args& t,
                      std::vector<db::datum>& row, std::vector<bool>& nulls, bool& skip, db::db_error& err) override;

private:
    void open();
    // The function `f` and its arguments pushed above `top`; false with the compiler's error.
    bool push_call(const db::function_desc& f, db::eval_context& cx, std::span<const db::datum> args,
                   std::span<const bool> nulls, int& top, db::db_error& err);
    // The function and its `nargs` arguments on the stack run under the deadline and the heap bound, its one result
    // left above `top`; false with the stack back at `top`.
    bool run(db::eval_context& cx, int nargs, int top, db::db_error& err);
    // The function `f`'s body as a Lua function, compiled on its first call; false with 42P13 and Lua's words.
    bool compile(const db::function_desc& f, sol::protected_function& out, db::db_error& err);

    bool m_open{false};
    lua_sandbox m_box;
    // By the function's description, which db::routine_info keeps for the process, one per version of a function.
    std::unordered_map<const db::function_desc*, sol::protected_function> m_fns;
};

}   // namespace socketley::sql

#endif
