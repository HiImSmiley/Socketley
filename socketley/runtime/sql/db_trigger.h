#pragma once
// Triggers and the functions they run (plan sqldb_P61 6.2 P2): the frame a PL/pgSQL body reads NEW, OLD, TG_* and its
// variables from, the function a name and its argument types mean, and the texts pg_get_triggerdef,
// pg_get_functiondef and pg_get_function_arguments give of them.
#include <optional>
#include <string>
#include <vector>

#include "db_bind.h"
#include "db_plpgsql.h"

namespace socketley::sql::db
{

// A trigger function's frame: NEW's columns, OLD's, then these, then the declared variables.
enum tg_slot : size_t
{
    tg_op, tg_name, tg_when, tg_level, tg_table_name, tg_table_schema, tg_relid, tg_relname, tg_nargs, tg_argv, tg_found,
    tg_count
};

// The frame of a trigger of `r`: NEW and OLD reachable only where `with_new` / `with_old`, TG_* and FOUND with `tg`.
pl_frame trigger_frame(const relation_desc& r, oid row_type, bool with_new, bool with_old, bool tg);
// A DO block's: FOUND alone.
pl_frame block_frame();
// The block's declared variables appended to `f`, their types bound (name%TYPE of a table's column too), a slot each;
// a RECORD or table%ROWTYPE variable's slot is hidden, and the %ROWTYPE one's fields follow every variable's slot.
bool declare_vars(const pl_block& b, const bind_context& cx, pl_frame& f, bind_error& err);
// Record `rec` of `f` given the fields of a row put in it: the slots of its fields, new ones when the shape differs
// from the one it has (the old ones hidden); false when `rec` names no RECORD variable (a %ROWTYPE one keeps its own).
bool pl_shape(pl_frame& f, std::string_view rec, const std::vector<std::string>& names,
              const std::vector<type_ref>& types, bool& changed);
// The slots a target list sets, in order: a record's fields (`rec` set when the list is that one record), or the
// variables and record.field names; false with 42601 for a name that is neither.
bool pl_targets(const pl_frame& f, const std::vector<std::string>& targets, std::vector<size_t>& out,
                const pl_frame::record*& rec, bind_error& err);
// Every FOR over integers in `steps` and below: its statement, in order of the text.
void pl_int_loops(const std::vector<pl_stmt>& steps, std::vector<const pl_stmt*>& out);

// TG_ARGV's text: an array literal of the arguments, numbered from 0 as Postgres numbers them.
std::string trigger_argv(const std::vector<std::string>& args);

// Why a BEFORE ROW trigger cannot run `b`'s body inside the change (a statement other than SELECT ... INTO or PERFORM,
// a RETURN of something else than NEW, OLD or NULL); empty when it can.
std::string before_row_refusal(const pl_block& b);
// Why a query cannot run function `name`'s body `b` (a statement other than SELECT ... INTO or PERFORM); empty when it
// can.
std::string query_function_refusal(const pl_block& b, const std::string& name);
// Whether a PL/pgSQL statement is COMMIT or ROLLBACK.
bool transaction_end(std::string_view sql);

// The function `n` names among the catalog's, by its input argument types when `args` is given; `matches` counts
// those of that name when no signature picks one.
const function_desc* find_function(const catalog_view& cat, const std::vector<std::string>& search_path,
                                   const std::vector<std::string>& n, const std::vector<type_oid>* args, int& matches);
// name(type, ...) as Postgres' messages name a function.
std::string function_signature(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path);
// pg_get_function_arguments (with defaults) and pg_get_function_identity_arguments.
std::string function_arguments(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path,
                               bool identity);
// pg_get_function_result: SETOF t, TABLE(...), or the type.
std::string function_result(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path);
// Whether `f` was written with a SQL-standard body (RETURN expr), which is no SQL statement a string body could hold.
bool sql_standard_body(const function_desc& f);
// pg_get_functiondef: CREATE OR REPLACE FUNCTION as Postgres prints it.
std::string function_definition(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path);
// pg_get_triggerdef: CREATE TRIGGER as Postgres prints it, its table qualified.
std::string trigger_definition(const catalog_view& cat, const relation_desc& r, const trigger_desc& t,
                               const std::vector<std::string>& path);

}   // namespace socketley::sql::db
